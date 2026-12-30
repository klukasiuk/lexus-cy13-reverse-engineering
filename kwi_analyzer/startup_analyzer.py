"""Collect static boot evidence from bounded TAR previews without executing scripts."""
import json
import posixpath
import re
import shlex
from pathlib import Path, PurePosixPath


def mount_fields(line: str, fstab: bool) -> dict | None:
    """Keep local source, target and filesystem type. Omit options and remote credentials."""
    try:
        words = shlex.split(line, comments=True)
    except ValueError:
        return None
    if fstab and len(words) >= 3:
        source, target, filesystem = words[:3]
    elif words and PurePosixPath(words[0]).name == 'mount':
        filesystem = None
        operands = []
        args = iter(words[1:])
        for arg in args:
            if arg == '-t':
                filesystem = next(args, None)
            elif arg == '-o':
                next(args, None)
            elif arg in (';', '||', '&&', '|') or arg.startswith('>'):
                break
            elif not arg.startswith('-'):
                operands.append(arg)
        if len(operands) != 2:
            return None
        source, target = operands
    else:
        return None
    if not target.startswith('/') and target != 'swap':
        return None
    if not source.startswith('/dev/') and source not in ('none', 'tmpfs', 'proc', 'sysfs', 'devpts'):
        source = '[omitted]'
    return dict(source=source, target=target, filesystem=filesystem)


class StartupAnalyzer:
    def __init__(self):
        self.scripts = []
        self.dependencies = []
        self.mounts = []
        self.applications = {}

    def observe(self, entry: dict, preview: bytes) -> None:
        path = '/' + str(PurePosixPath(entry['path'])).lstrip('/')
        name = PurePosixPath(path).name
        origin = dict(component=entry['component'], integrity=entry['integrity'],
                      path=path, header_offset=entry['header_offset'])
        if name.startswith('PROC_') and 'ELF' in entry['categories']:
            self.applications.setdefault(name, []).append(origin)
        if not (path.startswith(('/etc/rc', '/etc/init', '/etc/event.d/'))
                or path in ('/sbin/init', '/etc/fstab') or name.endswith('.sh')):
            return
        if entry['tar_type'] == '5':
            return
        script = dict(origin, truncated=entry['size'] > len(preview))
        self.scripts.append(script)
        if 'link_target' in entry:
            script['target'] = entry['link_target']
            link = re.fullmatch(r'/etc/(?:rc\.d/)?rc([0-6])\.d/([SK])(\d{2})(.+)', path)
            if link:
                level, action, priority, service = link.groups()
                script.update(runlevel=level, action='start' if action == 'S' else 'stop',
                              priority=int(priority), service=service)
            return
        if path == '/sbin/init':
            script['init_markers'] = sorted(set(
                token.lower().decode() for token in re.findall(rb'upstart|busybox|sysvinit', preview, re.I)))
            return
        if b'\x00' in preview:
            return
        if 'default_runlevel' in entry:
            script['default_runlevel'] = entry['default_runlevel']
        for number, line in enumerate(preview.decode('utf8', 'replace').splitlines(), 1):
            line = line.strip()
            dependency = re.match(r'^#\s*(Required-Start|Should-Start):\s*(.+)', line)
            if dependency:
                self.dependencies.append(dict(origin, line=number, relation=dependency[1],
                                              services=dependency[2].split()))
            if not line or line.startswith('#'):
                continue
            if line.startswith('start on '):
                script.setdefault('events', []).append(line[9:])
                self.dependencies.append(dict(origin, line=number, relation='start on', event=line[9:]))
            if path == '/etc/fstab' or re.match(r'^(?:/\S*/)?mount\s', line):
                mount = mount_fields(line, path == '/etc/fstab')
                if mount:
                    self.mounts.append(dict(origin, line=number, **mount))
            # Match command positions only. Log strings can also contain process names.
            command = re.match(r'^(?:exec\s+|\$\{NOHUP\}\s+)?(\./PROC_\w+|/etc/rc\.d/rc(?:\.sysinit)?|telinit)(?:\s|$)', line)
            if command:
                script.setdefault('commands', []).append(dict(line=number, command=command[1]))
                self.dependencies.append(dict(origin, line=number, relation='command reference',
                                              command=command[1]))
            if 'initdefault' in line and path.startswith('/etc/event.d/'):
                script['reads_initdefault'] = True

    def default_path(self) -> list[str]:
        """Trace only the observed links. Do not evaluate shell branches."""
        lines = ['', '## Candidate default boot path', '']
        scripts = {item['path']: item for item in self.scripts}
        level = scripts.get('/etc/inittab', {}).get('default_runlevel')
        boot = scripts.get('/etc/event.d/rcS', {})
        if level is None or 'startup' not in boot.get('events', []):
            return lines + ['No complete default runlevel selection found.']
        commands = [item['command'] for item in boot.get('commands', [])]
        lines.append('- The startup event selects the rcS job.')
        if '/etc/rc.d/rc.sysinit' in commands:
            lines.append('- rcS references rc.sysinit.')
        if boot.get('reads_initdefault') and 'telinit' in commands:
            lines.append(f'- rcS reads initdefault and references telinit. The configured level is {level}.')
        job = scripts.get(f'/etc/event.d/rc{level}', {})
        if f'runlevel {level}' not in job.get('events', []):
            return lines + ['No matching runlevel job found.']
        if not any(item['command'] == '/etc/rc.d/rc' for item in job.get('commands', [])):
            return lines + ['No SysV dispatch found for this job.']
        lines.append(f'- The rc{level} job references the SysV runner.')
        links = [item for item in self.scripts
                 if item.get('runlevel') == str(level) and item['action'] == 'start']
        for link in sorted(links, key=lambda item: item['priority']):
            lines.append(f"- {link['priority']:02d} `{link['service']}`")
            # Resolve archive-relative names lexically, without touching host paths.
            target = posixpath.normpath(posixpath.join(posixpath.dirname(link['path']), link['target']))
            commands = scripts.get(target, {}).get('commands', [])
            for process in sorted({item['command'] for item in commands if item['command'].startswith('./PROC_')}):
                lines.append(f'  - Script references `{process}`.')
        return lines

    def write(self, folder: Path) -> None:
        for name, records in [('startup_scripts', self.scripts),
                              ('service_dependencies', self.dependencies),
                              ('filesystem_mounts', self.mounts)]:
            (folder / (name + '.json')).write_text(json.dumps(records, indent=2) + '\n', encoding='utf8')
        lines = ['# Static startup evidence', '',
                 'These are archive observations. Execution order and active mounts remain unverified.',
                 'Script scans use the first 64 KiB only.', '']
        if any(item['integrity'] == 'unverified' for item in self.scripts):
            lines.append('Some startup evidence comes from an archive that failed integrity checks.')
        for script in self.scripts:
            if script.get('init_markers'):
                lines.append('- Init binary strings include ' + ', '.join(script['init_markers']) + '.')
            if 'default_runlevel' in script:
                lines.append(f"- inittab selects runlevel {script['default_runlevel']}.")
        lines.extend(self.default_path())
        lines.extend(['', '## Event jobs', ''])
        for script in sorted(self.scripts, key=lambda item: item['path']):
            if 'events' in script:
                commands = ', '.join(item['command'] for item in script.get('commands', []))
                lines.append(f"- `{script['path']}` starts on `{', '.join(script['events'])}`.")
                if commands:
                    lines.append(f'  Command references include `{commands}`.')
        lines.extend(['', '## SysV links', '', 'Priority shows configured ordering within each action. It does not prove dependencies.', ''])
        links = [item for item in self.scripts if 'action' in item]
        for item in sorted(links, key=lambda row: (row['runlevel'], row['action'] != 'stop', row['priority'])):
            lines.append(f"- Runlevel {item['runlevel']} {item['action']} {item['priority']:02d} `{item['service']}`")
        lines.extend(['', '## Application command references', ''])
        for item in self.dependencies:
            command = item.get('command', '')
            if command.startswith('./PROC_'):
                components = ', '.join(app['component'] for app in self.applications.get(command[2:], []))
                lines.append(f"- `{item['path']}` line {item['line']} references `{command}`. Matching ELF component: {components or 'unknown'}.")
        lines.extend(['', 'A script reference cannot establish which process launches the UI.',
                      f'Found {len(self.mounts)} static mount entries. See `filesystem_mounts.json`.'])
        (folder / 'startup_sequence.md').write_text('\n'.join(lines) + '\n', encoding='utf8')
