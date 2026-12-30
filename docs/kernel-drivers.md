# Identified kernel drivers

[Documentation index](README.md) · [SSH and networking](ssh-and-networking.md)

The following modules were located in GZIP-valid Device Driver and Audio archives. Presence on the update medium is confirmed; loading on real hardware is not.

## USB networking

| Module | Component | Candidate function |
| --- | --- | --- |
| `asix.ko` | Device Driver | ASIX USB–Ethernet driver family |
| `cdc_ether.ko` | Device Driver | USB CDC Ethernet |
| `usbnet.ko` | Device Driver, Audio | Generic Linux USB networking framework; two archive locations |
| `cdc_ncm.ko` | Audio | USB CDC Network Control Model |
| `mccildkcdcncm.ko` | Audio | Additional CDC NCM-related vendor module; precise behavior unverified |

Observed archive-relative locations: Device Driver modules under `./lib/modules/2.6.35.7/kernel/drivers/net/usb/`; Audio modules under `./opt/ftl/dev/`.

A module's existence does not establish supported USB device IDs, kernel compatibility, automatic loading, port routing, DHCP behavior or usable network access. The two `usbnet.ko` copies may differ; equivalence is not assumed. No specific commercially available USB adapter has been verified.

## Graphics and display

| Module | Component | Candidate function |
| --- | --- | --- |
| `pvrsrvkm.ko` | Device Driver | PowerVR graphics kernel module |
| `shmobilelfb.ko` | Device Driver | SH-Mobile-related framebuffer driver |

Both appear under `./lib/modules/2.6.35.7/kernel/opt/`. A graphics driver build identifier contains `r8a7740_linux`, consistent with the Renesas R-Mobile A1 hypothesis. The exact silicon and graphics configuration remain physically unverified.

## Accessory integration

| Module | Component | Observation |
| --- | --- | --- |
| `KdvIpdCt.ko` | Audio | Module metadata describes an iPod Certification Control IC Driver credited to MICWARE CO., LTD. |

The module and companion `libipd_ct.so` are evidence of legacy accessory-integration software, not proof of installed authentication hardware or CarPlay support.

## Research checklist

- [ ] Record module metadata, architecture and aliases from authorized local copies.
- [ ] Compare duplicate module hashes and target kernel ABI.
- [ ] Verify physical board and USB-controller routing on an isolated bench unit.
- [ ] Distinguish available modules from currently loaded drivers using an authorized diagnostic method.

No module loading, firmware modification or live vehicle testing is required for the static inventory above.
