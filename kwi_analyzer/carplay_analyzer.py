"""Inventory Apple-device (iPod / iAP / CarPlay) and USB-role evidence.

Supports a CarPlay feasibility assessment by scanning recovered ELF binaries
and kernel modules for Apple-integration strings and USB class/host-controller
indicators, and by scanning the decompressed kernel for USB host/gadget/role
support. Presence of a string or module is evidence only; it does not prove a
working feature. Read-only.
"""
import json
import tarfile
import zlib
from pathlib import Path

# USB class / role kernel modules, matched by file name (lower-cased).
USB_MODULES = {
    'host_class': {'usbhid.ko', 'usbnet.ko', 'snd-usb-audio.ko', 'snd-usbmidi-lib.ko',
                   'cdc_ether.ko', 'cdc_ncm.ko', 'cdc_acm.ko', 'asix.ko', 'ax88179_178a.ko'},
    'gadget': {'g_ether.ko', 'g_serial.ko', 'g_mass_storage.ko', 'gadgetfs.ko', 'g_file_storage.ko'},
    'role_otg': {'musb_hdrc.ko', 'phy-rcar-usb.ko', 'renesas_usbhs.ko', 'r8a66597_hcd.ko'},
}
# Apple-integration tokens, matched case-insensitively. Each is specific enough
# to avoid the false positives that bare 'mfi'/'ncm'/'apple' substrings produce.
APPLE_TOKENS = {
    'carplay': [b'carplay'],
    'iap2': [b'iap2'],
    'airplay': [b'airplay'],
    'ipod_auth_ic': [b'certification control ic', b'ipod-ic'],
    'ipod': [b'ipod'],
}
# USB host / gadget / role indicators inside the decompressed kernel image.
KERNEL_USB = {
    'host_controller': [b'usb host controller', b'r-mobile ehci', b'r-mobile ohci', b'ehci_hcd', b'ohci_hcd'],
    'gadget': [b'storage gadget', b'gadget'],
    'otg_role': [b'dr_mode', b'_otg', b'peripheral'],
    'ncm': [b'cdc_ncm', b'ncm'],
}


class CarPlayAnalyzer:
    def __init__(self):
        self.usb_modules = {group: set() for group in USB_MODULES}
        self.apple = {group: set() for group in APPLE_TOKENS}
        self.kernel_usb = {}

    def observe(self, entry: dict, data: bytes) -> None:
        """Scan one recovered ELF's bytes and name for USB/Apple indicators."""
        if not data:
            return
        base = entry['path'].rsplit('/', 1)[-1].lower()
        for group, names in USB_MODULES.items():
            if base in names:
                self.usb_modules[group].add(base)
        low = data.lower()
        for group, tokens in APPLE_TOKENS.items():
            if any(token in low for token in tokens):
                self.apple[group].add(entry['path'].rsplit('/', 1)[-1])

    def scan_kernel_tar(self, fileobj) -> None:
        """Find the uImage in a decoded Kernel TAR, decompress it and scan it."""
        try:
            fileobj.seek(0)
            with tarfile.open(fileobj=fileobj, mode='r:') as archive:
                for member in archive:
                    if member.isfile() and 'uImage' in member.name:
                        kernel = self._inflate_uimage(archive.extractfile(member).read())
                        if kernel:
                            low = kernel.lower()
                            for group, tokens in KERNEL_USB.items():
                                hits = sum(low.count(token) for token in tokens)
                                if hits:
                                    self.kernel_usb[group] = hits
                        return
        except (tarfile.TarError, OSError, ValueError):
            return

    @staticmethod
    def _inflate_uimage(raw: bytes) -> bytes | None:
        body = raw[64:]  # skip the 64-byte legacy U-Boot header
        start = body.find(b'\x1f\x8b\x08')
        if start < 0:
            return None
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body[start:])
        except zlib.error:
            return None

    def verdict(self) -> dict:
        return {
            'usb_host_capable': bool(self.kernel_usb.get('host_controller') or self.usb_modules['host_class']),
            'ipod_support': bool(self.apple['ipod'] or self.apple['ipod_auth_ic']),
            'ipod_auth_ic': sorted(self.apple['ipod_auth_ic']),
            'iap2': bool(self.apple['iap2']),
            'carplay': bool(self.apple['carplay']),
            'airplay': bool(self.apple['airplay']),
        }

    def write(self, folder: Path) -> None:
        (folder / 'carplay.json').write_text(json.dumps({
            'confidence': 'candidate',
            'note': 'Presence of strings and modules only; not proof of a working feature.',
            'usb_modules': {group: sorted(names) for group, names in self.usb_modules.items()},
            'kernel_usb': self.kernel_usb,
            'apple_integration': {group: sorted(names) for group, names in self.apple.items()},
            'verdict': self.verdict(),
        }, indent=2) + '\n', encoding='utf-8')
