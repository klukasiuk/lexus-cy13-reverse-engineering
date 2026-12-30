# Application executables

[Documentation index](README.md) · [Shared libraries](shared-libraries.md)

Nineteen `PROC_*` executables were identified in GZIP-valid component archives. Eighteen are in the Audio component, and `PROC_BTM` is in the Bluetooth component. All occupy the archive-relative directory `./opt/ftl/apl/`. These are static executable discoveries, not a captured live process list.

| Executable | Component | Candidate responsibility | Evidence |
| --- | --- | --- | --- |
| `PROC_SYSTEM` | Audio | System management | Name; role inferred |
| `PROC_SPC` | Audio | Unknown | Name only |
| `PROC_AUDIO` | Audio | Audio subsystem | ALSA and audio-related dependencies |
| `PROC_VRS` | Audio | Voice recognition | Name; role inferred |
| `PROC_NAVI_CORE` | Audio | Navigation subsystem | Name; role inferred |
| `PROC_CDDB` | Audio | CD metadata | Name; role inferred |
| `PROC_REPRO` | Audio | Playback / reproduction | Name; role inferred |
| `PROC_DISPLAY` | Audio | Display subsystem | Name; role inferred |
| `PROC_DVDDECK` | Audio | DVD deck management | Name; role inferred |
| `PROC_CDP` | Audio | CD playback | Name; role inferred |
| `PROC_EXT` | Audio | Unknown | Name only |
| `PROC_HMI` | Audio | Native HMI | EGL, GLES, OpenVG and display dependencies |
| `PROC_UIEIF` | Audio | UIEngine integration | Direct `libuieplayer.so` dependency |
| `PROC_TMD` | Audio | Unknown | Name only |
| `PROC_MMP` | Audio | Multimedia processing | GStreamer, OpenMAX and ALSA dependencies |
| `PROC_DSV` | Audio | Unknown | Name only |
| `PROC_NAVIIF` | Audio | Navigation interface | Name; role inferred |
| `PROC_DVDP` | Audio | DVD playback | Name; role inferred |
| `PROC_BTM` | Bluetooth | Bluetooth subsystem | Name and component association; role inferred |

## Selected direct ELF dependencies

Confirmed via the `DT_NEEDED` entries of locally recovered ELF files (selected, not exhaustive):

| Executable | Selected dependencies |
| --- | --- |
| `PROC_HMI` | `libEGL.so`, `libGLES_CM.so`, `libOpenVG.so`, `libdisplay_if.so`, `libdismng_if.so`, `libuie_api.so`, `libuie_db.so` |
| `PROC_UIEIF` | `libuieplayer.so`, `libEGL.so`, `libGLES_CM.so`, `libdismng_if.so`, `libuie_db.so` |
| `PROC_MMP` | `libgstreamer-0.10.so.0`, `libgstinterfaces-0.10.so.0`, `libomx_service.so`, `libasound.so.2`, `libasoundex.so` |
| `PROC_AUDIO` | `libasound.so.2`, `libasoundex.so`, `libomx_service.so`, `libaud_dts.so`, `libmmp_prc.so` |

ELF dependencies establish declared linkage; they do not prove a function is called at runtime. The `ftl` directory name is retained as observed; its expansion or architectural meaning has not been established.

## Reproduction and open questions

For independently obtained authorized copies, list the local component TAR members and inspect ELF metadata using `readelf -h`, `readelf -l` and `readelf -d`. This is static analysis and does not execute target binaries. Determine process lifecycle, service ownership, IPC contracts and runtime dependencies separately on an authorized bench unit. No proprietary executable files are included here.
