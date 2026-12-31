"""Manifest and privilege-surface inventory of the Operating System rootfs.

Walks the decoded Operating System component (a TAR holding a standard Linux
root filesystem) and records: a full per-entry manifest (rootfs_manifest.jsonl),
and a summary with the privilege surface -- setuid/setgid files, world-writable
paths, device nodes, non-root-owned files, symlink shape, and which top-level
state directories are real vs. symlinked. TAR metadata (mode, uid, gid) is
preserved, so these reflect on-device permissions. Read-only; evidence only.
"""
import json
import tarfile
from pathlib import Path

# Top-level directories whose writability matters for where added code or
# persistent state could live.
STATE_DIRS = ('tmp', 'var', 'media', 'mnt', 'home', 'root', 'srv', 'opt')


class RootfsAnalyzer:
    def __init__(self):
        self.ok = False
        self.incomplete = False
        self.totals = {'files': 0, 'dirs': 0, 'symlinks': 0, 'hardlinks': 0,
                       'char_devs': 0, 'block_devs': 0, 'fifos': 0}
        self.top_level = {}
        self.setuid = []
        self.setgid = []
        self.world_writable = []
        self.nonroot_owned = []
        self.device_nodes = []
        self.symlinks = []
        self.busybox_applets = 0
        self.state_dirs = {}
        self._manifest = []

    def scan_os_tar(self, fileobj) -> None:
        try:
            fileobj.seek(0)
            with tarfile.open(fileobj=fileobj, mode='r:') as archive:
                for member in archive:
                    self._record(member)
            self.ok = True
        except (tarfile.TarError, OSError, EOFError):
            # A damaged stream (e.g. the CC83 OS anomaly) may end mid-archive.
            self.incomplete = True

    def _record(self, member: tarfile.TarInfo) -> None:
        name = member.name.lstrip('./')
        mode = member.mode & 0o7777
        kind = ('dir' if member.isdir() else 'symlink' if member.issym()
                else 'hardlink' if member.islnk() else 'char' if member.ischr()
                else 'block' if member.isblk() else 'fifo' if member.isfifo() else 'file')
        self._manifest.append({'path': name, 'kind': kind, 'mode': oct(mode),
                               'uid': member.uid, 'gid': member.gid, 'size': member.size,
                               'link': member.linkname or None})
        if name:
            self.top_level[name.split('/')[0]] = self.top_level.get(name.split('/')[0], 0) + 1
        if member.isdir():
            self.totals['dirs'] += 1
        elif member.issym():
            self.totals['symlinks'] += 1
            if len(self.symlinks) < 3000:
                self.symlinks.append({'path': name, 'target': member.linkname})
            if 'busybox' in (member.linkname or ''):
                self.busybox_applets += 1
        elif member.islnk():
            self.totals['hardlinks'] += 1
        elif member.ischr():
            self.totals['char_devs'] += 1
            self.device_nodes.append({'path': name, 'type': 'char',
                                      'major': member.devmajor, 'minor': member.devminor})
        elif member.isblk():
            self.totals['block_devs'] += 1
            self.device_nodes.append({'path': name, 'type': 'block',
                                      'major': member.devmajor, 'minor': member.devminor})
        elif member.isfifo():
            self.totals['fifos'] += 1
        else:
            self.totals['files'] += 1
            if mode & 0o4000:
                self.setuid.append({'path': name, 'mode': oct(mode), 'uid': member.uid, 'gid': member.gid})
            if mode & 0o2000:
                self.setgid.append({'path': name, 'mode': oct(mode), 'uid': member.uid, 'gid': member.gid})
        if not member.issym() and (mode & 0o0002):
            self.world_writable.append({'path': name, 'kind': kind, 'mode': oct(mode)})
        if (member.uid or member.gid) and not member.issym() and len(self.nonroot_owned) < 2000:
            self.nonroot_owned.append({'path': name, 'uid': member.uid, 'gid': member.gid})
        # Track whether each state directory is a real directory or a symlink.
        if '/' not in name and name in STATE_DIRS:
            self.state_dirs[name] = 'symlink -> ' + member.linkname if member.issym() else kind

    def verdict(self) -> dict:
        return {
            'parsed': self.ok,
            'incomplete': self.incomplete,
            'total_entries': sum(self.totals.values()),
            'setuid_count': len(self.setuid),
            'setgid_count': len(self.setgid),
            'world_writable_count': len(self.world_writable),
            'device_node_count': len(self.device_nodes),
            'nonroot_owned_count': len(self.nonroot_owned),
            'busybox_based': self.busybox_applets > 0,
            'busybox_applet_links': self.busybox_applets,
            'state_dirs': self.state_dirs,
        }

    def write(self, folder: Path) -> None:
        if self._manifest:
            with (folder / 'rootfs_manifest.jsonl').open('w', encoding='utf-8') as out:
                for row in self._manifest:
                    out.write(json.dumps(row) + '\n')
        (folder / 'rootfs.json').write_text(json.dumps({
            'confidence': 'observed',
            'note': 'Permissions are from TAR metadata and reflect on-device mode/uid/gid.',
            'totals': self.totals,
            'top_level': dict(sorted(self.top_level.items())),
            'setuid': sorted(self.setuid, key=lambda item: item['path']),
            'setgid': sorted(self.setgid, key=lambda item: item['path']),
            'world_writable': sorted(self.world_writable, key=lambda item: item['path'])[:500],
            'device_nodes': sorted(self.device_nodes, key=lambda item: item['path']),
            'symlinks_sample': self.symlinks[:500],
            'verdict': self.verdict(),
        }, indent=2) + '\n', encoding='utf-8')
