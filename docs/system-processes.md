# Application executables

[Project overview](../README.md) · [Shared libraries](shared-libraries.md)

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

## Process management and IPC

The Audio archive contains five ARM EABI5 executables of particular interest. All use `/lib/ld-linux.so.3`. None has a GNU build ID section, debug sections, a debug link or a full symbol table.

| Executable | Direct dependencies | Dynamic imports | Dynamic exports |
| --- | ---: | ---: | ---: |
| `PROC_SYSTEM` | 37 | 446 | 51 |
| `PROC_HMI` | 31 | 308 | 162 |
| `PROC_DISPLAY` | 70 | 666 | 249 |
| `PROC_AUDIO` | 27 | 184 | 13 |
| `PROC_MMP` | 41 | 428 | 15 |

`PROC_SYSTEM` imports `system` and `wait`. It links to `libipas_sysp.so`, which imports `fork` and `execv`. The library exports 158 names imported by `PROC_SYSTEM`, including `fs_prc_Init`, `fs_ipc_Init` and `fs_msg_Init`. The names suggest a role in process management. Runtime bindings and call order remain unknown.

Both `PROC_SYSTEM` and `PROC_DISPLAY` import POSIX message queue functions including `mq_open`, `mq_send` and `mq_receive`. This does not establish that they share a queue. Neither `PROC_SYSTEM` nor `libipas_sysp.so` contains a literal `PROC_HMI` reference.

## Reproduction and open questions

Run `python kwi_analyzer/kwi_analyzer.py`. The sample yielded 1,470 ELF entries, including 817 from the unverified OS archive. The four reports under `analysis/elf/` retain each entry's component and integrity label.

- `executables.json` and `libraries.json` contain architecture, ABI, interpreter, build ID, debug metadata and dynamic symbols.
- `dependencies.json` lists direct dependencies, other ELF objects and parse errors. The parser needs section tables and reads up to 16 MiB per file.
- `process_references.json` lists literal process names, selected process and IPC imports, and candidate symbol providers for `PROC_*` applications.

The analyzer matches symbol names without resolving versions or runtime search paths. It does not execute firmware code.

## Startup sequence

The recovered OS suggests an Upstart and SysV boot sequence. Its GZIP integrity checks failed, so this reconstruction remains provisional.

1. The init executable contains Upstart strings. The startup event selects `/etc/event.d/rcS`.
2. The job references `rc.sysinit`, reads the default runlevel from `inittab` and calls `telinit`.
3. Runlevel 3 selects `/etc/event.d/rc3`, which calls `/etc/rc.d/rc 3`.
4. The start links list syslog-ng, network, udev-post, ften13pf, crond and local in priority order.
5. The ften13pf script references `PROC_SYSTEM` in two branches. The Audio archive contains the matching ELF executable.

The scripts do not establish which process launches `PROC_HMI`. The kernel's actual init selection, runtime mounts and running services remain unverified.

See the [startup sequence snapshot](startup-sequence.md) for the inferred order. The JSON reports list script metadata, event and command references, and static mount declarations. They omit dynamic shell expansion and mount options.
