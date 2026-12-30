# Identified shared libraries

[Documentation index](README.md) · [System processes](system-processes.md)

This is a selected inventory for application-development research, not a complete list of all shared libraries. Library presence, direct ELF linkage and inferred purpose are distinguished below.

| Library / family | Evidence | Relevance / interpretation |
| --- | --- | --- |
| `libEGL.so` | Device Driver archive; `PROC_HMI` and `PROC_UIEIF` dependencies | EGL context/surface management |
| `libGLES_CM.so` | Device Driver archive; both HMI executables link it | OpenGL ES 1.x |
| `libGLESv2.so` | Device Driver archive | OpenGL ES 2.0; main HMI use unverified |
| `libOpenVG.so` | Device Driver archive; `PROC_HMI` dependency | Vector graphics |
| `libOpenVGU.so` | Device Driver archive | OpenVG utilities |
| `libuieplayer.so` | Audio archive; `PROC_UIEIF` dependency; identifying strings | UIEvolution UIEngine for Automotive |
| `libuie_api.so` | Audio archive; `PROC_HMI` dependency | UIEngine-related API; signatures unverified |
| `libuie_db.so` | Audio archive; HMI/UIEIF dependencies | UIEngine-related component |
| `libhmi_if.so` | Audio archive | HMI-related interface, name-based interpretation |
| `libdisplay_if.so` | Audio archive; `PROC_HMI` dependency | Display interface |
| `libdismng_if.so` | Audio archive; HMI/UIEIF dependencies | Display management interface |
| `libdismng_ntv_if.so` | `libgstdispctrlsink.so` dependency | Display-related integration, exact contract unknown |
| `libgstreamer-0.10.so.0` | `PROC_MMP` and display sink dependencies | GStreamer 0.10 runtime |
| `libgstomx.so` | Recovered plugin and configuration research | GStreamer/OpenMAX bridge |
| `libgstapp-0.10.so` | Recovered multimedia libraries | GStreamer application integration |
| `libgstdispctrlsink.so` | Recovered plugin; ELF dependencies inspected | Vendor video output sink |
| `libomx_service.so` | Device Driver archive; MMP/audio dependencies | Vendor OpenMAX service |
| `libasound.so.2` | MMP/audio dependencies; recovered ALSA library | ALSA PCM audio interface |
| `libasoundex.so` | Audio archive; MMP/audio dependencies | Vendor audio extension |
| `libipd_ct.so` | Audio archive | iPod certification-related candidate interface |
| `libipas_*` | Multiple `PROC_*` direct dependencies | Vendor support-library family; individual contracts not mapped |
| `libstdc++.so.6` | `libuieplayer.so` dependency | C++ runtime |
| `libc.so.6` | Multiple application dependencies | glibc runtime |

Other recovered userspace components include GTK 2, X11 and Cairo. Their presence does not establish that the main HMI uses them. No Qt framework was identified during previous inspection; this is not proof of absence across the complete device.

## Paths and analysis method

- Device Driver component: observed graphics/OpenMAX libraries under `./usr/lib/`.
- Audio component: observed proprietary libraries under `./opt/ftl/lib/`, with `libuieplayer.so` under `./opt/ftl/lib/uie/`.
- Use local authorized copies and `readelf -d` to reproduce declared dependencies; `readelf -Ws` can inspect available symbol metadata without executing binaries.

A shared-library filename or exported symbol is not enough to determine a compatible API. Calling convention, signatures, object layout, initialization, licensing and runtime context must be established before independent integration. The repository should not distribute vendor libraries themselves.
