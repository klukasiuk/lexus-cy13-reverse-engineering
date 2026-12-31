"""Inventory candidate HMI plugin / dynamic-load / extension mechanisms.

Supports the CarPlay / native-app feasibility assessment by scanning recovered
ELF binaries for evidence that the head unit's HMI can load external code at
runtime. That mechanism is what the BMW CIC `bmw-cic-mmi` project repurposed to
add native CarPlay without a root exploit: a coding flag (`REMOTE_HMI=aktiv`)
lets the HMI process load plugins dropped on a USB stick. This module looks for
the CY13 equivalent -- a dynamic loader in an HMI binary, plugin/loadable-module
vocabulary, an app launcher, removable-media load paths, engineering/dev enable
flags, or an embedded script engine.

A matched symbol, string or path is evidence of a *candidate* extension point
only. It does not prove that a reachable, loadable-plugin path exists, nor that
it can be enabled without root. Read-only; strings are reported for human review.
"""
import json
import re
from pathlib import Path

# Binary-name fragments that mark an HMI / UI / app-framework component. These
# are the processes the CY13 'ipod' strings were found in (PROC_HMI, PROC_MMP,
# PROC_UIEIF, PROC_DISPLAY) plus generic UI/launcher names.
HMI_NAME_HINTS = ('hmi', 'mmp', 'uieif', 'uief', 'display', 'menu', 'launcher', 'appmgr')

# Token groups, matched case-insensitively against each binary's bytes. Tokens
# are chosen to be specific enough to avoid the noise that bare substrings
# ('lua', 'debug', 'app') would produce.
TOKENS = {
    # Runtime code loading -- the prerequisite for any in-process plugin.
    'dynamic_load': [b'dlopen', b'dlmopen'],
    # Explicit plugin / loadable-module vocabulary.
    'plugin_vocab': [b'plugin', b'addon', b'add-on', b'loadable', b'register_module',
                     b'registerplugin', b'pluginmanager', b'plugin_manager'],
    # Application launcher / registry that could start an added app.
    'app_launch': [b'applauncher', b'app_launcher', b'launch_app', b'appmanager',
                   b'app_manager', b'application registry'],
    # Loading code or content from removable / mounted media.
    'removable_load': [b'/media/', b'autorun', b'sideload', b'removable', b'usb_storage'],
    # Candidate engineering / developer enable flags (CIC used one coding bit).
    'dev_flag': [b'engineering', b'developer', b'factory_mode', b'service_menu',
                 b'eng_menu', b'debug_menu', b'dealer_menu'],
    # Embedded script engines -- an alternative in-process extension surface.
    'script_engine': [b'.lua', b'liblua', b'lua5', b'duktape', b'spidermonkey',
                      b'javascriptcore', b'libv8', b'qtscript'],
}

_HMI_TAG = ' [hmi]'
_PRINTABLE = re.compile(rb'[ -~]{4,}')
_MAX_STRINGS = 300        # cap stored evidence strings per category
_STR_TRUNC = 180          # truncate each stored string


class HmiPluginAnalyzer:
    def __init__(self):
        self.hits = {group: set() for group in TOKENS}
        self.hmi_binaries = set()
        self.plugin_strings = set()
        self.so_path_strings = set()

    def observe(self, entry: dict, data: bytes) -> None:
        """Scan one recovered ELF's bytes and name for extension-point evidence."""
        if not data:
            return
        base = entry['path'].rsplit('/', 1)[-1]
        is_hmi = any(hint in base.lower() for hint in HMI_NAME_HINTS)
        if is_hmi:
            self.hmi_binaries.add(base)
        low = data.lower()
        for group, tokens in TOKENS.items():
            if any(token in low for token in tokens):
                # Tag HMI binaries so the verdict can weight an in-HMI loader.
                self.hits[group].add(base + (_HMI_TAG if is_hmi else ''))
        # Extract concrete, auditable strings when a cheap pre-check passes.
        if b'plugin' in low or b'addon' in low:
            self._collect(data, (b'plugin', b'addon'), self.plugin_strings)
        if b'.so' in low:
            self._collect_so(data)

    def _collect(self, data: bytes, needles, sink: set) -> None:
        for run in _PRINTABLE.findall(data):
            if len(sink) >= _MAX_STRINGS:
                return
            low = run.lower()
            if any(needle in low for needle in needles):
                sink.add(run[:_STR_TRUNC].decode('ascii', 'replace'))

    def _collect_so(self, data: bytes) -> None:
        # Absolute-path .so references are the interesting ones; bare DT_NEEDED
        # names (libfoo.so.1) are ignored by requiring a leading '/'.
        for run in _PRINTABLE.findall(data):
            if len(self.so_path_strings) >= _MAX_STRINGS:
                return
            if b'.so' in run and run.startswith(b'/'):
                self.so_path_strings.add(run[:_STR_TRUNC].decode('ascii', 'replace'))

    def verdict(self) -> dict:
        def in_hmi(group: str) -> bool:
            return any(_HMI_TAG in name for name in self.hits[group])

        plugin_paths = sorted(s for s in self.so_path_strings
                              if '/plugin' in s.lower() or '/addon' in s.lower())
        return {
            'dynamic_loading_present': bool(self.hits['dynamic_load']),
            'dynamic_loading_in_hmi': in_hmi('dynamic_load'),
            'plugin_vocab_present': bool(self.hits['plugin_vocab']),
            'plugin_vocab_in_hmi': in_hmi('plugin_vocab'),
            'app_launcher_present': bool(self.hits['app_launch']),
            'removable_media_load_candidate': bool(self.hits['removable_load']),
            'dev_flag_candidates': sorted(self.hits['dev_flag']),
            'script_engine_present': bool(self.hits['script_engine']),
            'candidate_plugin_paths': plugin_paths,
            'hmi_binaries_seen': sorted(self.hmi_binaries),
        }

    def write(self, folder: Path) -> None:
        (folder / 'hmi_plugin.json').write_text(json.dumps({
            'confidence': 'candidate',
            'note': ('Evidence of a candidate extension point only. A matched symbol, '
                     'string or path does not prove a reachable loadable-plugin path, '
                     'nor that it can be enabled without root. No-root plugin loading '
                     '(as on BMW CIC via REMOTE_HMI + USB) is not established by strings.'),
            'token_hits': {group: sorted(names) for group, names in self.hits.items()},
            'plugin_context_strings': sorted(self.plugin_strings),
            'absolute_so_paths': sorted(self.so_path_strings),
            'verdict': self.verdict(),
        }, indent=2) + '\n', encoding='utf-8')
