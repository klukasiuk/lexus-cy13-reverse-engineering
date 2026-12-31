"""Accounts and authentication posture of the Operating System rootfs.

Walks the decoded Operating System TAR and reads the account and auth
configuration: /etc/passwd and /etc/shadow (UID-0 accounts, login shells, and
per-account password status -- locked, empty, or a hash with its algorithm),
the sshd_config directives that decide remote login, any authorized_keys and
private host keys shipped in the image, and PAM flags that permit empty
passwords. Raw crypt strings are included so the owner can test their own
firmware offline. Read-only; this reports posture, it does not crack anything.
"""
import json
import tarfile
from pathlib import Path

_NOLOGIN = ('/bin/false', '/sbin/nologin', '/bin/nologin', '/bin/sync',
            '/sbin/shutdown', '/sbin/halt', '')
_HASH_ALGO = {'$1$': 'md5crypt', '$2a$': 'bcrypt', '$2y$': 'bcrypt',
              '$5$': 'sha256crypt', '$6$': 'sha512crypt'}
_SSHD_KEYS = ('PermitRootLogin', 'PasswordAuthentication', 'PermitEmptyPasswords',
              'PubkeyAuthentication', 'ChallengeResponseAuthentication', 'UsePAM',
              'Port', 'Protocol', 'AllowUsers', 'DenyUsers', 'AllowGroups')
# OpenSSH 5.x defaults for directives absent from the config file.
_SSHD_DEFAULT = {'PermitRootLogin': 'yes (default)', 'PasswordAuthentication': 'yes (default)',
                 'PermitEmptyPasswords': 'no (default)', 'PubkeyAuthentication': 'yes (default)'}


class CredentialsAnalyzer:
    def __init__(self):
        self.ok = False
        self.accounts = []
        self.shadow = []
        self.sshd_config = {}
        self.authorized_keys = []
        self.private_host_keys = []
        self.pam_nullok = []
        self.other_services = {}

    def scan_os_tar(self, fileobj) -> None:
        try:
            fileobj.seek(0)
            with tarfile.open(fileobj=fileobj, mode='r:') as archive:
                index = {m.name.lstrip('./'): m for m in archive}
                self._analyze(archive, index)
                self.ok = True
        except (tarfile.TarError, OSError, EOFError):
            return

    def _text(self, archive, index, path):
        member = index.get(path)
        if member is None or not member.isfile():
            return None
        try:
            return archive.extractfile(member).read().decode('utf-8', 'replace')
        except (tarfile.TarError, OSError):
            return None

    def _analyze(self, archive, index):
        passwd = self._text(archive, index, 'etc/passwd') or ''
        for line in passwd.splitlines():
            parts = line.split(':')
            if len(parts) < 7:
                continue
            name, _, uid, gid, _, home, shell = parts[:7]
            self.accounts.append({'name': name, 'uid': int(uid or -1), 'gid': int(gid or -1),
                                  'home': home, 'shell': shell,
                                  'login_shell': shell not in _NOLOGIN})

        shadow = self._text(archive, index, 'etc/shadow') or ''
        for line in shadow.splitlines():
            parts = line.split(':')
            if len(parts) < 2:
                continue
            name, pw = parts[0], parts[1]
            if pw == '':
                status = 'EMPTY'
            elif pw in ('*', '!', '!!') or pw.startswith('!'):
                status = 'locked'
            else:
                algo = next((a for p, a in _HASH_ALGO.items() if pw.startswith(p)), 'descrypt')
                status = 'hash:' + algo
            self.shadow.append({'name': name, 'status': status, 'crypt': pw})

        config = self._text(archive, index, 'etc/ssh/sshd_config') or ''
        seen = {}
        for line in config.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            key = stripped.split(None, 1)[0]
            if key in _SSHD_KEYS and key not in seen:
                seen[key] = stripped.split(None, 1)[1] if ' ' in stripped else ''
        for key in _SSHD_KEYS:
            if key in seen:
                self.sshd_config[key] = seen[key]
            elif key in _SSHD_DEFAULT:
                self.sshd_config[key] = _SSHD_DEFAULT[key]

        for name, member in index.items():
            if name.endswith('authorized_keys') and member.isfile():
                self.authorized_keys.append(name)
            if '/ssh_host_' in '/' + name and name.endswith('_key') and member.isfile():
                self.private_host_keys.append(name)
            if name.startswith('etc/pam.d/') and member.isfile():
                body = self._text(archive, index, name) or ''
                if 'nullok' in body:
                    self.pam_nullok.append(name.rsplit('/', 1)[-1])

        vsftpd = self._text(archive, index, 'etc/vsftpd/vsftpd.conf')
        if vsftpd is not None:
            anon = any(line.strip().lower() == 'anonymous_enable=yes'
                       for line in vsftpd.splitlines())
            self.other_services['vsftpd'] = {'present': True, 'anonymous_enable': anon}

    def verdict(self) -> dict:
        uid0 = sorted(a['name'] for a in self.accounts if a['uid'] == 0)
        login_names = {a['name'] for a in self.accounts if a['login_shell']}
        crackable = sorted(s['name'] for s in self.shadow
                           if s['status'].startswith('hash:')
                           and (s['name'] in login_names or s['name'] == 'root'))
        empty = sorted(s['name'] for s in self.shadow if s['status'] == 'EMPTY')
        return {
            'parsed': self.ok,
            'uid0_accounts': uid0,
            'login_accounts': sorted(login_names),
            'accounts_with_settable_hash': crackable,
            'empty_password_accounts': empty,
            'sshd_permit_root_login': self.sshd_config.get('PermitRootLogin'),
            'sshd_password_auth': self.sshd_config.get('PasswordAuthentication'),
            'sshd_permit_empty_passwords': self.sshd_config.get('PermitEmptyPasswords'),
            'authorized_keys_present': bool(self.authorized_keys),
            'private_host_keys_in_image': sorted(self.private_host_keys),
            'pam_nullok_files': sorted(self.pam_nullok),
        }

    def write(self, folder: Path) -> None:
        (folder / 'accounts_auth.json').write_text(json.dumps({
            'confidence': 'observed',
            'note': ('Raw crypt strings are included for offline testing of the owner\'s own '
                     'firmware. A present hash is not a known password; it is only crackable.'),
            'accounts': self.accounts,
            'shadow_status': self.shadow,
            'sshd_config': self.sshd_config,
            'authorized_keys': self.authorized_keys,
            'private_host_keys': self.private_host_keys,
            'pam_nullok_files': sorted(self.pam_nullok),
            'other_services': self.other_services,
            'verdict': self.verdict(),
        }, indent=2) + '\n', encoding='utf-8')
