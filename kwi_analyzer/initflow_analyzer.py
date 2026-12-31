"""Reconstruct the boot / init flow from the Operating System rootfs.

Walks the decoded Operating System TAR and reads the init configuration to map
how the unit comes up: the init system in use, the default runlevel, the Upstart
event jobs (/etc/event.d) including the serial and VGA gettys and single-user
handling, and the SysV service start/stop set for the default runlevel. It
reports specifically whether sshd auto-starts and whether an interactive shell
is reachable on the console. Read-only; strings/config evidence only.
"""
import json
import re
import tarfile
from pathlib import Path

_RUNLEVELS = ('0', '1', '2', '3', '4', '5', '6')
# Upstart job fields we summarise.
_START = re.compile(rb'(?m)^\s*start on\s+(.+?)\s*$')
_STOP = re.compile(rb'(?m)^\s*stop on\s+(.+?)\s*$')
_EXEC = re.compile(rb'(?m)^\s*(exec|respawn)\s+(.+?)\s*$')
_EXEC_COMMENTED = re.compile(rb'(?m)^\s*#\s*(exec|respawn)\b')


class InitFlowAnalyzer:
    def __init__(self):
        self.ok = False
        self.init_system = 'unknown'
        self.default_runlevel = None
        self.event_jobs = {}
        self.sysv_default = {'start': [], 'stop': []}
        self.sshd = {'init_script': False, 'start_links': [], 'kill_links': []}
        self.console_shell = {}

    def scan_os_tar(self, fileobj) -> None:
        try:
            fileobj.seek(0)
            with tarfile.open(fileobj=fileobj, mode='r:') as archive:
                index = {m.name.lstrip('./'): m for m in archive}
                self._analyze(archive, index)
                self.ok = True
        except (tarfile.TarError, OSError, EOFError):
            return

    def _read(self, archive, index, path):
        member = index.get(path)
        if member is None or not member.isfile():
            return None
        try:
            return archive.extractfile(member).read()
        except (tarfile.TarError, OSError):
            return None

    def _analyze(self, archive, index):
        inittab = self._read(archive, index, 'etc/inittab') or b''
        match = re.search(rb'(?m)^id:([0-6]):initdefault:', inittab)
        if match:
            self.default_runlevel = match.group(1).decode()
        has_eventd = any(name.startswith('etc/event.d/') for name in index)
        if has_eventd:
            self.init_system = 'upstart (event.d) with SysV-rc compatibility'
        elif b'upstart' in inittab:
            self.init_system = 'upstart'
        else:
            self.init_system = 'SysV init'

        # Summarise each Upstart event job.
        for name, member in index.items():
            if not name.startswith('etc/event.d/') or not member.isfile():
                continue
            body = self._read(archive, index, name) or b''
            job = name.rsplit('/', 1)[-1]
            start = _START.search(body)
            stop = _STOP.search(body)
            self.event_jobs[job] = {
                'start_on': start.group(1).decode('ascii', 'replace') if start else None,
                'stop_on': stop.group(1).decode('ascii', 'replace') if stop else None,
                'exec_active': bool(_EXEC.search(body)),
                'exec_commented': bool(_EXEC_COMMENTED.search(body)),
                'has_script': b'\nscript' in body or body.startswith(b'script'),
            }

        # Console reachability: serial getty (conditional) and VGA tty gettys.
        serial = self.event_jobs.get('serial', {})
        self.console_shell['serial_getty'] = {
            'present': 'serial' in self.event_jobs,
            'condition': serial.get('start_on'),
            'conditional_on_primary_console': bool(serial.get('start_on')
                                                   and 'serial-console-available' in (serial.get('start_on') or '')),
        }
        vga_active = any(job in self.event_jobs and self.event_jobs[job]['exec_active']
                         for job in ('tty1', 'tty2', 'tty3', 'tty4', 'tty5', 'tty6'))
        self.console_shell['vga_getty_active'] = vga_active
        self.console_shell['single_user_sulogin'] = 'rcS-sulogin' in self.event_jobs or \
            bool(self._read(archive, index, 'etc/event.d/rcS-sulogin'))

        # SysV service set for the default runlevel, plus sshd across all runlevels.
        level = self.default_runlevel or '3'
        for name, member in index.items():
            base = name.rsplit('/', 1)[-1]
            rc = re.match(r'etc/rc\.d/rc([0-6])\.d/([SK])(\d{2})(.+)$', name)
            if not rc:
                continue
            rl, action, order, service = rc.group(1), rc.group(2), rc.group(3), rc.group(4)
            if service == 'sshd':
                (self.sshd['start_links'] if action == 'S' else self.sshd['kill_links']).append(f'rc{rl}.d')
            if rl == level:
                entry = {'order': int(order), 'service': service}
                (self.sysv_default['start'] if action == 'S' else self.sysv_default['stop']).append(entry)
        self.sysv_default['start'].sort(key=lambda item: item['order'])
        self.sysv_default['stop'].sort(key=lambda item: item['order'])
        self.sshd['init_script'] = 'etc/rc.d/init.d/sshd' in index or 'etc/init.d/sshd' in index
        self.sshd['start_links'].sort()
        self.sshd['kill_links'].sort()

    def verdict(self) -> dict:
        return {
            'parsed': self.ok,
            'init_system': self.init_system,
            'default_runlevel': self.default_runlevel,
            'sshd_autostart': bool(self.sshd['start_links']),
            'sshd_disabled_all_runlevels': self.sshd['init_script'] and not self.sshd['start_links'],
            'serial_getty_conditional': self.console_shell.get('serial_getty', {}).get(
                'conditional_on_primary_console', False),
            'vga_getty_active': self.console_shell.get('vga_getty_active', False),
            'single_user_requires_password': self.console_shell.get('single_user_sulogin', False),
            'default_runlevel_services_started': [item['service'] for item in self.sysv_default['start']],
        }

    def write(self, folder: Path) -> None:
        (folder / 'boot_init.json').write_text(json.dumps({
            'confidence': 'observed',
            'note': 'Reconstructed from /etc/inittab, /etc/event.d and /etc/rc.d; not a runtime trace.',
            'event_jobs': dict(sorted(self.event_jobs.items())),
            'sysv_default_runlevel': self.sysv_default,
            'sshd': self.sshd,
            'console_shell': self.console_shell,
            'verdict': self.verdict(),
        }, indent=2) + '\n', encoding='utf-8')
