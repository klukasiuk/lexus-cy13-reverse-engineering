"""Interpret the U-Boot environment into boot paths and shell-access findings.

Takes the KEY=VALUE pairs that boot_analyzer extracts from the Boot component
and works out how the unit boots and where an interactive shell could appear:
which serial port is the primary Linux console, the default boot path and the
kernel command line it builds, the alternative boot modes (single-user, network,
NFS), and the U-Boot interrupt window. It resolves ${var} references so the
command lines are shown fully expanded.

All of this is read from the default environment in the firmware image; the
on-device environment or straps could differ. Candidate, not a runtime trace.
"""
import re

_VAR = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}')
_RUN = re.compile(r'run\s+([A-Za-z_][A-Za-z0-9_]*)')
# init1/init2/init4 append a runlevel to setargs: "setenv setargs ${setargs} 1 ...".
_SETARGS_APPEND = re.compile(r'setenv\s+setargs\s+\$\{setargs\}\s+(.*)')
# The macros that assemble a kernel command line (bootargs).
_ARG_MACROS = ('na_set', 'nl_set', 'sa_set', 'sl_set', 'ea_set', 'el_set', 'setinitrd_args')
# Named boot modes worth resolving individually.
_MODES = ('single_user', 'network', 'nfs_apl', 'nt_boot', 'nor_boot', 'sd_boot',
          'emmc_boot', 'rescue_boot', 'initrd_boot', 'tp_boot')


def _env_map(pairs):
    """Last value wins (U-Boot keeps the final definition); note duplicates."""
    env, dups = {}, set()
    for pair in pairs:
        key = pair['key']
        if key in env:
            dups.add(key)
        env[key] = pair['value']
    return env, sorted(dups)


def _resolve(value, env, depth=0, seen=frozenset()):
    if depth > 16:
        return value

    def repl(match):
        name = match.group(1)
        if name in env and name not in seen:
            return _resolve(env[name], env, depth + 1, seen | {name})
        return match.group(0)

    return _VAR.sub(repl, value)


def _consoles(con_value):
    """Linux uses the last console= on the command line as /dev/console."""
    consoles = re.findall(r'console=([^\s]+)', con_value)
    return consoles, (consoles[-1] if consoles else None)


def _kv(args, key):
    match = re.search(rf'\b{key}=(\S+)', args)
    return match.group(1) if match else None


def _runlevel(args):
    # A bare single digit 0-6 token is a runlevel request to init.
    match = re.search(r'(?:^|\s)([0-6])(?:\s|$)', args)
    return match.group(1) if match else None


def _effective_runlevel(command, env):
    """Follow the `run X` chain and collect any `setenv setargs ${setargs} ...`
    appends (how init1/init2/init4 inject a runlevel), then read the digit."""
    appended = []
    seen = set()
    queue = _RUN.findall(command)
    while queue:
        name = queue.pop(0)
        if name in seen or name not in env:
            continue
        seen.add(name)
        value = env[name]
        match = _SETARGS_APPEND.search(value)
        if match:
            appended.append(match.group(1))
        queue = _RUN.findall(value) + queue
    return _runlevel(' ' + ' '.join(appended) + ' ')


def analyze_boot_paths(pairs) -> dict:
    env, duplicates = _env_map(pairs)
    con = env.get('con', '')
    consoles, primary = _consoles(con)
    try:
        bootdelay = int(env.get('bootdelay', '').strip())
    except ValueError:
        bootdelay = None

    resolved_args = {name: _resolve(env[name], env) for name in _ARG_MACROS if name in env}
    modes = {}
    for name in _MODES:
        if name not in env:
            continue
        expanded = _resolve(env[name], env)
        modes[name] = {
            'raw': env[name],
            'resolved': expanded,
            'init': _kv(expanded, 'init'),
            'root': _kv(expanded, 'root'),
            # Prefer the runlevel injected via the run-chain; fall back to a literal digit.
            'runlevel': _effective_runlevel(env[name], env) or _runlevel(expanded),
        }

    bootcmd = env.get('bootcmd', '')
    default_target = bootcmd.replace('run ', '').strip() if bootcmd.startswith('run ') else None
    default_args = None
    # The default SD path builds its command line from sl_set.
    if 'sl_set' in resolved_args:
        default_args = resolved_args['sl_set']

    primary_is_serial = bool(primary and primary.startswith('tty'))
    single_user = modes.get('single_user', {})
    findings = {
        'primary_console': primary,
        'primary_console_is_serial': primary_is_serial,
        'all_consoles': consoles,
        'baudrate': env.get('baudrate'),
        'bootdelay': bootdelay,
        'uboot_interrupt_window': (bootdelay is None or bootdelay > 0),
        'serial_login_reachable': primary_is_serial,
        'single_user_runlevel': single_user.get('runlevel'),
        'single_user_requires_password': single_user.get('runlevel') == '1',
        'default_boot_target': default_target,
        'default_init': _kv(default_args or '', 'init'),
        'network_boot_modes': [name for name in ('network', 'nfs_apl', 'nt_boot') if name in modes],
        'nfs_root_present': ('root_nt' in env or any(
            'nfs' in (m.get('root') or '') or 'nfsroot' in m.get('resolved', '')
            for m in modes.values()) or any('nfsroot' in v for v in resolved_args.values())),
        # If the U-Boot prompt is reachable, bootargs can be set to init=/bin/sh
        # for a passwordless root shell. The prompt's reachability is unknown
        # because bootdelay is 0 and entry may depend on boot_sh / a strap.
        'passwordless_root_via_uboot': 'candidate (requires reaching the U-Boot prompt)',
        'uboot_shell_entry_hint': 'auto_boot_sh' if 'auto_boot_sh' in env else None,
    }

    return {
        'confidence': 'candidate',
        'note': ('Boot paths read from the default U-Boot environment in the image; '
                 'the on-device environment, straps or fuses could differ.'),
        'console': {'raw': con, 'consoles': consoles, 'primary': primary, 'baudrate': env.get('baudrate')},
        'bootdelay': bootdelay,
        'default_boot': {'bootcmd': bootcmd, 'target': default_target, 'command_line': default_args},
        'kernel_cmdline_macros': resolved_args,
        'boot_modes': modes,
        'duplicate_keys': duplicates,
        'verdict': findings,
    }
