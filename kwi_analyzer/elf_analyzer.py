"""Static ELF analysis for CY13. Never load a target binary into the host process."""
from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import re
import struct

# Limit full-member reads and table walks on malformed archive entries.
MAX_ELF_BYTES = 16 * 1024 * 1024
MAX_SECTIONS = 4096
MAX_ENTRIES = 200_000
SHT_DYNAMIC, SHT_NOTE, SHT_DYNSYM = 6, 7, 11
DT_NEEDED, DT_SONAME = 1, 14
ET_EXEC, ET_DYN = 2, 3
PROCESS_FUNCTIONS = re.compile(r'(?:exec[lv]p?e?|fexecve|fork|vfork|clone|posix_spawnp?|system|popen|wait(?:pid|id|3|4)?|kill)')
IPC_FUNCTIONS = re.compile(r'(?:socket(?:pair)?|bind|connect|accept4?|listen|send(?:to|msg)?|recv(?:from|msg)?|pipe2?|mkfifo|shm\w+|sem\w+|msg(?:get|snd|rcv|ctl)|mq_\w+|dbus_\w+)')


def region(data: bytes, offset: int, size: int) -> bytes:
    if offset + size > len(data):
        raise ValueError('ELF region exceeds member')
    return data[offset:offset + size]


def string_at(table: bytes, offset: int) -> str:
    end = table.find(b'\0', offset, offset + 4096)
    if end < 0:
        raise ValueError('invalid or oversized ELF string')
    return table[offset:end].decode('utf-8', 'replace')


def parse_elf(data: bytes) -> dict:
    """Parse standard section tables and the program interpreter for ELF32/64."""
    if len(data) < 16 or data[:4] != b'\x7fELF' or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError('unsupported ELF identification')
    wide = data[4] == 2
    order = '<' if data[5] == 1 else '>'
    header = struct.unpack_from(order + ('HHIQQQIHHHHHH' if wide else 'HHIIIIIHHHHHH'), data, 16)
    kind, machine, _, _, programs, sections, flags, _, ph_size, ph_count, sh_size, sh_count, names = header
    if not sh_count or sh_count > MAX_SECTIONS or ph_count > MAX_SECTIONS or names >= sh_count:
        raise ValueError('missing or unsupported ELF tables')
    section = struct.Struct(order + ('IIQQQQIIQQ' if wide else 'IIIIIIIIII'))
    program = struct.Struct(order + ('IIQQQQQQ' if wide else 'IIIIIIII'))
    if sh_size != section.size or (ph_count and ph_size != program.size):
        raise ValueError('unexpected ELF table stride')
    headers = [section.unpack_from(data, sections + i * sh_size) for i in range(sh_count)]

    def contents(index: int) -> bytes:
        if index >= sh_count:
            raise ValueError('invalid section link')
        return region(data, headers[index][4], headers[index][5])

    interpreter = None
    for index in range(ph_count):
        fields = program.unpack_from(data, programs + index * ph_size)
        if fields[0] == 3:  # PT_INTERP
            interpreter = string_at(region(data, fields[2 if wide else 1], fields[5 if wide else 4]), 0)

    section_names = contents(names) if names else b'\0'
    labels = [string_at(section_names, row[0]) for row in headers]
    result = dict(elf_type=kind, bits=64 if wide else 32, byte_order='little' if order == '<' else 'big',
                  machine=machine, architecture={40: 'ARM', 183: 'AArch64', 3: 'x86', 62: 'x86-64'}.get(machine, 'unknown'),
                  os_abi=data[7], abi_version=data[8], flags=hex(flags), interpreter=interpreter,
                  build_id=None, soname=None, needed=[], imports=[], exports=[],
                  debug_sections=[name for name in labels if name.startswith(('.debug_', '.zdebug_'))],
                  debug_link='.gnu_debuglink' in labels, symbol_table='.symtab' in labels)
    if machine == 40:
        result['arm_eabi'] = flags >> 24  # ARM EABI version occupies the high byte.
    dynamic = struct.Struct(order + ('qQ' if wide else 'iI'))
    symbol = struct.Struct(order + ('IBBHQQ' if wide else 'IIIBBH'))
    remaining = MAX_ENTRIES
    for index, row in enumerate(headers):
        section_type = row[1]
        if section_type == SHT_NOTE and labels[index] == '.note.gnu.build-id':
            note = contents(index)
            name_size, value_size, note_type = struct.unpack_from(order + 'III', note)
            if note_type == 3 and name_size == 4 and note[12:16] == b'GNU\0':
                result['build_id'] = region(note, 16, value_size).hex()
        if section_type not in (SHT_DYNAMIC, SHT_DYNSYM):
            continue
        layout = dynamic if section_type == SHT_DYNAMIC else symbol
        remaining -= row[5] // layout.size
        if remaining < 0 or row[9] != layout.size:
            raise ValueError('invalid or oversized dynamic table')
        strings = contents(row[6])
        for fields in layout.iter_unpack(contents(index)):
            if section_type == SHT_DYNAMIC:
                tag, value = fields
                if tag == 0:
                    break
                if tag == DT_NEEDED:
                    result['needed'].append(string_at(strings, value))
                elif tag == DT_SONAME:
                    result['soname'] = string_at(strings, value)
                continue
            info, visibility, defined = fields[1:4] if wide else fields[3:6]
            # Global and weak dynamic symbols with default or protected visibility.
            if fields[0] and info >> 4 in (1, 2) and visibility & 3 in (0, 3):
                result['exports' if defined else 'imports'].append(string_at(strings, fields[0]))
    return result


class ElfAnalyzer:
    def __init__(self):
        self.reports = {name: [] for name in ('executables', 'libraries', 'dependencies', 'process_references')}

    def observe(self, entry: dict, data: bytes) -> None:
        origin = {key: entry[key] for key in ('component', 'integrity', 'path', 'header_offset')}
        try:
            if len(data) != entry['size']:
                raise ValueError('member exceeds ELF read limit or is truncated')
            metadata = parse_elf(data)
        except (ValueError, struct.error) as error:
            self.reports['dependencies'].append(dict(origin, error=str(error)))
            return
        kind = metadata['elf_type']
        group = 'executables' if kind == ET_EXEC or (kind == ET_DYN and metadata['interpreter'] and not metadata['soname']) else 'libraries'
        if kind not in (ET_EXEC, ET_DYN):
            # Relocatable kernel modules are neither applications nor shared libraries.
            self.reports['dependencies'].append(dict(origin, **metadata))
            return
        self.reports[group].append(dict(origin, **metadata))
        self.reports['dependencies'].append(dict(origin, needed=metadata['needed']))
        imports = metadata['imports']
        references = sorted({match.decode() for match in re.findall(rb'\bPROC_[A-Z0-9_]{1,64}\b', data)})
        process = sorted(name for name in imports if PROCESS_FUNCTIONS.fullmatch(name))
        ipc = sorted(name for name in imports if IPC_FUNCTIONS.fullmatch(name))
        if references or process or ipc or PurePosixPath(entry['path']).name.startswith('PROC_'):
            self.reports['process_references'].append(dict(origin, process_strings=references,
                                                           process_imports=process, ipc_imports=ipc))

    def write(self, analysis_dir: Path) -> None:
        # A matching export is a candidate provider, not a resolved runtime binding.
        applications = {row['path']: row for row in self.reports['executables']
                        if PurePosixPath(row['path']).name.startswith('PROC_')}
        for row in self.reports['process_references']:
            application = applications.get(row['path'])
            if not application:
                continue
            imports = set(application['imports'])
            candidates = []
            for library in self.reports['libraries']:
                name = library['soname'] or PurePosixPath(library['path']).name
                if name not in application['needed']:
                    continue
                matches = sorted(imports.intersection(library['exports']))
                if matches:
                    candidates.append(dict(path=library['path'], component=library['component'],
                                           integrity=library['integrity'], matching_exports=matches))
            row['candidate_providers'] = candidates
        folder = analysis_dir / 'elf'
        folder.mkdir()
        for name, records in self.reports.items():
            with (folder / (name + '.json')).open('x', encoding='utf8') as output:
                json.dump(records, output, indent=2)
                output.write('\n')
