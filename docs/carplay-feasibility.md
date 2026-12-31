# CarPlay feasibility for the CY13 Display Audio

[Project overview](../README.md) · [CY13 container format](firmware-format.md) · [SSH and networking](ssh-and-networking.md) · [System processes](system-processes.md)

Can the 2013 `13LHDAEU` Display Audio unit run Apple CarPlay, and by what route? This note answers from what the firmware itself shows, via the analyzer, so every claim is reproducible from `analysis/carplay.json` and `analysis/hmi_plugin.json`. Findings are marked **confirmed** (seen in the firmware), **candidate** (string/symbol evidence only), or **general** (a property of CarPlay itself, not of this firmware). No hardware access or working CarPlay receiver yet.

## Short answer

- The CarPlay/iAP2 software stack is **not present** in the firmware (confirmed). There is nothing already in the image to simply "activate."
- The CY13 is an **ARMv7 Linux** unit (kernel 2.6.35.7). A Linux userspace daemon that implements CarPlay could, in principle, be added to it, so "absent from firmware" is not by itself fatal.
- A **no-root shortcut** — a supported setting that makes the HMI load an external plugin — does **not** appear available here: the analyzer finds no HMI application-plugin hook (confirmed negative, cross-checked on both versions).
- So the realistic route is to **gain a shell on the unit and install a userspace CarPlay daemon**. That is gated on two unsolved blockers — **root access** and **Apple MFi credentials** — neither of which is firmware signing.

## What the firmware shows (tool-backed)

### CarPlay / Apple-integration inventory — `analysis/carplay.json`

```
USB-host=True  iPod=True  iAP2=False  CarPlay=False  AirPlay=False
```

- **USB host + transport primitives present** (confirmed). Kernel host-controller strings plus host-class modules: `usbhid`, `usbnet`, `snd-usb-audio`, `asix`, `cdc_ether`, and `cdc_ncm`. The NCM (ethernet-over-USB) path that wired CarPlay rides on exists at the module level. No USB gadget/OTG modules.
- **Apple support is iPod/iAP1 only** (confirmed). The Apple authentication-IC driver is `KdvIpdCt.ko`; `ipod` strings appear across `PROC_MMP`, `PROC_HMI`, `PROC_DISPLAY`, `PROC_UIEIF`, `PROC_VRS` and `libipas_apc.so`.
- **No iAP2, no CarPlay, no AirPlay** anywhere in the recovered binaries (confirmed). This is the decisive gap: CarPlay runs over iAP2, and none of it is in the image.

### HMI extension-point inventory — `analysis/hmi_plugin.json`

```
dynload=True (in-HMI=False)  plugin-vocab=True (in-HMI=True)
launcher=False  removable=True  script=False  candidate_plugin_paths=[]
```

Verdict identical on **CC83** (partial OS recovery) and **CC00** (complete, GZIP-valid rootfs), so this is not an artifact of the CC83 OS anomaly.

- **No HMI application-plugin hook** (confirmed negative). The `plugin-vocab in-HMI` flag is tripped only by `PROC_MMP`, and every "plugin" string there is **GStreamer** (`gst-plugin-scanner`, "External PCM Plugin", audio-filter plugins) plus **HAL** addons and **ALSA/GLib** modules — framework-level loadable modules for the media pipeline, not a head-unit app-plugin API.
- The HMI processes (`PROC_HMI`, `PROC_UIEIF`, `PROC_DISPLAY`) do **not** themselves call `dlopen`/`dlmopen` (`dynload in-HMI=False`). No app launcher, no plugin-directory convention, no embedded Lua/JS engine.
- `removable=True` is the **HAL USB auto-mount** stack (`hal-storage-mount`, `hald-addon-storage`) — the unit mounts USB media for music/maps. That is storage mounting, not code-loading from USB.

Conclusion: the firmware exposes no setting + USB-stick plugin path for application code. The only genuine in-process dynamic-plugin system is GStreamer, in the media process — a codec/pipeline surface, and installing an element still needs write access to the plugin directory (i.e. root).

## The routes to CarPlay, in general

There are four known ways a car gets CarPlay on a screen it did not ship with. They are listed here as general categories so the CY13 can be placed against them.

| Tier | Route | What it needs |
| --- | --- | --- |
| 1 | **External interface box** — no firmware change | A box feeds its own video into one of the unit's inputs (reverse camera / external A/V) and audio via AUX, and emulates the unit's own controls. Needs those input and control surfaces to exist; needs no access to the firmware. |
| 2 | **Unlock a factory stack already in the firmware** | The CarPlay stack must already be present and merely disabled; enabling it is a configuration change. |
| 3a | **Native payload via a supported plugin hook, no root** | The HMI must support loading an external module (often gated by a vendor setting) so a payload can be dropped on removable media and run without a shell. |
| 3b | **Native payload via a shell** | Obtain root on the running unit and install a userspace CarPlay daemon directly. |

Two facts about CarPlay itself matter regardless of route (general):

- **Transport.** Wired CarPlay runs iAP2 over USB with NCM (ethernet-over-USB) and link-local IP, the unit acting as USB host. Wireless adds Bluetooth for setup and Wi-Fi for the session.
- **Authentication.** CarPlay requires Apple MFi authentication, done either by a physical MFi coprocessor or in software using an MFi identity (a certificate plus private key). The software path works only if you hold that identity, which is issued to Apple MFi licensees. There is no cert-free bypass.

## Where the CY13 lands

| Tier | CY13 status |
| --- | --- |
| 1 — external box | **Open / untested.** Independent of root and MFi. Feasibility depends on the unit exposing an injectable video input (reverse camera / external A/V), an AUX audio path, and a control bus (AVC-LAN + steering-wheel) a box can emulate — not yet assessed (see next steps). |
| 2 — unlock factory stack | **Ruled out.** No CarPlay/iAP2 in firmware to unlock. |
| 3a — plugin hook, no root | **Ruled out (tool-backed).** No HMI application-plugin hook or setting-driven loader found. |
| 3b — native payload via shell | **Candidate, double-gated.** Architecture fits (Linux, USB-host + NCM present), but blocked on root access and MFi credentials below. |

## Blockers for the native route (3b)

1. **Root / a shell on the running unit — unsolved.** `sshd` (OpenSSH 5.4p1) is in the image but not started; there is no serial access; the `PROC_REPRO` updater checks an RSA-PSS signature, so the update path is not a way in. Candidate avenues not yet tried: the U-Boot `single_user` / `network` / `nfs_apl` boot paths, and any diagnostic/debug service. This is the primary gate. See [SSH and networking](ssh-and-networking.md).
2. **Apple MFi credentials — a licensing wall (general).** CarPlay authentication can be done in software only if you hold an MFi identity (certificate + private key), issued to Apple licensees. The CY13's `KdvIpdCt.ko` is the **iPod-era (iAP1)** auth IC — neither necessary (software auth works with a cert) nor sufficient (it is not an MFi 3.0 CarPlay coprocessor).
3. **Video sink — unmapped.** A native stack must decode the CarPlay H.264 stream and push frames to the display. The CY13 has a PowerVR SGX540 and a video path, but the decode→compositor route has not been traced.

No secure boot (per published assessments of related Denso/R-Car hardware) means that *once root is obtained*, running an added userspace stack is not blocked by signing — the signature guards only the update path, not execution.

## Caveats and limits of this assessment

- The analyzer sees **firmware strings and symbols**, not runtime behavior. A loader using non-obvious vocabulary would be missed.
- An enable setting for an HMI plugin loader might live in a config/coding partition or be set via diagnostics, outside the firmware image, and would be invisible here. "No HMI plugin loader in the parsed firmware" does not fully exclude a hidden enable path.
- Presence of a module or string is capability evidence, not proof of a working feature.

## Next steps

- **Tier 1 (box):** assess the video-input / AUX-audio / AVC-LAN-control surface (CarPlay feasibility steps 5–7) — this decides whether an external box is viable and is independent of the root/MFi blockers.
- **Tier 3b (native):** pursue the **root/shell** question directly (U-Boot single-user and NFS boot paths, diagnostic services, `sshd` enablement) — this is the binding constraint, and the MFi wall is only worth confronting after a shell exists.

_Last updated 2026-12-31. Firmware evidence from `13LHDAEU` CC83 (`LE.40.41`) and CC00 (`LE.23.92`); see [KWI container families](kwi-versions.md)._
