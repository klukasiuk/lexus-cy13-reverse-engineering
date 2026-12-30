"""Read-only TAR inventory. Never execute files or follow embedded links."""
import json
import re
import stat
from pathlib import Path, PurePosixPath
from tarfile import TarInfo


class Inventory:
    """Write one JSON object per entry, keeping component boundaries intact."""

    def __init__(self, path: Path, component: str, integrity: str, observer=None, elf_observer=None):
        self.elf_observer = elf_observer
        self.observer = observer
        self.path = path
        self.component = component
        self.integrity = integrity
        self.count = 0

    def add(self, member: TarInfo, offset: int, preview: bytes = b'', elf_data: bytes | None = None) -> None:
        path = PurePosixPath(member.name)
        name = path.name
        location = '/' + str(path).lstrip('/')
        categories = []
        if location.startswith(('/etc/rc', '/etc/init', '/etc/systemd/', '/lib/systemd/')):
            categories.append('startup')
        if name.endswith(('.service', '.socket')) or '/init.d/' in location or '/xinetd.d/' in location:
            categories.append('service')
        if location.startswith(('/etc/sysconfig/network', '/etc/network/', '/etc/resolv.', '/etc/hosts')):
            categories.append('network configuration')
        if member.isfile():
            if name.endswith(('.ko', '.ko.gz', '.ko.xz')):
                categories.append('kernel module')
            if re.search(r'\.so(?:\.|$)', name):
                categories.append('shared library')
            if member.mode & 0o111:
                categories.append('executable mode')
            if preview.startswith(b'\x7fELF'):
                categories.append('ELF')
        entry = dict(component=self.component, integrity=self.integrity, path=member.name,
                     header_offset=offset, size=member.size, mode=f'{stat.S_IMODE(member.mode):04o}',
                     uid=member.uid, gid=member.gid, categories=categories,
                     tar_type=member.type.decode('ascii', 'replace'))
        if member.issym() or member.islnk():
            entry['link_target'] = member.linkname
        # Report only boot metadata, never copy configuration lines into the inventory.
        if location == '/etc/inittab':
            match = re.search(rb'(?m)^\s*[^:#\s]+:([0-6]):initdefault:', preview)
            if match:
                entry['default_runlevel'] = int(match[1])
            entry['inittab_rc_wait_line_found'] = bool(re.search(rb'(?m)^[^#\n]*:wait:[^\n]*/rc\s+[0-6]', preview))
        if location == '/etc/rc.d/rc':
            entry['sysv_stop_pattern'] = b'/K*' in preview and b'$i stop' in preview
            entry['sysv_start_pattern'] = b'/S*' in preview and b'$i start' in preview
        if 'startup' in categories and re.search(rb'\bsshd\b', preview):
            entry['mentions_sshd'] = True
        if self.elf_observer and 'ELF' in categories:
            self.elf_observer(entry, elf_data or b'')
        if self.observer:
            self.observer(entry, preview)
        self.stream.write(json.dumps(entry) + '\n')
        self.count += 1

    def __enter__(self):
        self.stream = self.path.open('x', encoding='utf-8')
        return self

    def __exit__(self, *exc_info):
        self.stream.close()
