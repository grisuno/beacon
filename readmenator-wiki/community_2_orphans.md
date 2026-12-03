# orphans

*Community 2 | 12 files | cohesion 0.00*

## Definition

This community groups 12 file(s) rooted at `root` with dominant language sh (cohesion 0.00). Central symbols: `AA_JITTER_SLEEP`, `AA_SKIP_BIOS`, `AA_SKIP_DEBUGGER`, `AA_SKIP_RAM`, `AA_SKIP_UPTIME`, `BeaconPrintf`, `C2_HOST_A`, `C2_PATH`. Core file: `bof/desktop_vnc/desktop_vnc.c` (67 symbols). Documented purpose: This file is part of Black Basalt Beacon.  Black Basalt Beacon is free software: you can redistribute it and/or modify it under the terms of the GNU General Pub.

## Files

| File | Language | Layer | Symbols | Doc |
|------|----------|-------|---------|-----|
| `app.py` | py | utility | 0 | yes |
| `bof/desktop_vnc/desktop_vnc.c` | c | utility | 67 | no |
| `bof/test/make_table.c` | c | testing | 2 | no |
| `gen_beacon.sh` | sh | utility | 3 | yes |
| `gen_dll.sh` | sh | utility | 0 | yes |
| `gen_dll_rev.sh` | sh | utility | 1 | yes |
| `gen_dll_ss.sh` | sh | utility | 1 | yes |
| `gen_key.sh` | sh | utility | 1 | yes |
| `gen_module.sh` | sh | utility | 2 | yes |
| `generate_hashs.py` | py | utility | 4 | yes |
| `install.sh` | sh | utility | 0 | no |
| `stub.c` | c | testing | 31 | yes |

## Key Symbols

- `desktop` (function, `bof/desktop_vnc/desktop_vnc.c:13`) `* watch the live desktop (MITRE T1021.005). * mode = view (default) or full (mou`
- `WIN32_LEAN_AND_MEAN` (macro, `bof/desktop_vnc/desktop_vnc.c:29`) `#define WIN32_LEAN_AND_MEAN`
- `CALLBACK_OUTPUT` (macro, `bof/desktop_vnc/desktop_vnc.c:33`) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (macro, `bof/desktop_vnc/desktop_vnc.c:34`) `#define CALLBACK_ERROR`
- `DVNC_MAX_B64` (macro, `bof/desktop_vnc/desktop_vnc.c:36`) `#define DVNC_MAX_B64`
- `DVNC_CHUNK` (macro, `bof/desktop_vnc/desktop_vnc.c:37`) `#define DVNC_CHUNK`
- `DVNC_EVENT_NAME` (macro, `bof/desktop_vnc/desktop_vnc.c:38`) `#define DVNC_EVENT_NAME`
- `DVNC_DEFAULT_PORT` (macro, `bof/desktop_vnc/desktop_vnc.c:39`) `#define DVNC_DEFAULT_PORT`
- `DVNC_DEFAULT_SCALE` (macro, `bof/desktop_vnc/desktop_vnc.c:40`) `#define DVNC_DEFAULT_SCALE`
- `DVNC_POLL_MS` (macro, `bof/desktop_vnc/desktop_vnc.c:41`) `#define DVNC_POLL_MS`
- `FIONBIO_IOCTL` (macro, `bof/desktop_vnc/desktop_vnc.c:42`) `#define FIONBIO_IOCTL`
- `BeaconPrintf` (function, `bof/desktop_vnc/desktop_vnc.c:45`) `extern void BeaconPrintf(int type, const char *fmt, ...);`
- `__imp_WSAStartup` (variable, `bof/desktop_vnc/desktop_vnc.c:47`) `extern void *__imp_WSAStartup;`
- `__imp_WSASocketA` (variable, `bof/desktop_vnc/desktop_vnc.c:48`) `extern void *__imp_WSASocketA;`
- `__imp_bind` (variable, `bof/desktop_vnc/desktop_vnc.c:49`) `extern void *__imp_bind;`
- `__imp_listen` (variable, `bof/desktop_vnc/desktop_vnc.c:50`) `extern void *__imp_listen;`
- `__imp_accept` (variable, `bof/desktop_vnc/desktop_vnc.c:51`) `extern void *__imp_accept;`
- `__imp_send` (variable, `bof/desktop_vnc/desktop_vnc.c:52`) `extern void *__imp_send;`
- `__imp_recv` (variable, `bof/desktop_vnc/desktop_vnc.c:53`) `extern void *__imp_recv;`
- `__imp_closesocket` (variable, `bof/desktop_vnc/desktop_vnc.c:54`) `extern void *__imp_closesocket;`
- `__imp_htons` (variable, `bof/desktop_vnc/desktop_vnc.c:55`) `extern void *__imp_htons;`
- `__imp_htonl` (variable, `bof/desktop_vnc/desktop_vnc.c:56`) `extern void *__imp_htonl;`
- `__imp_select` (variable, `bof/desktop_vnc/desktop_vnc.c:57`) `extern void *__imp_select;`
- `__imp_ioctlsocket` (variable, `bof/desktop_vnc/desktop_vnc.c:58`) `extern void *__imp_ioctlsocket;`
- `__imp_LoadLibraryA` (variable, `bof/desktop_vnc/desktop_vnc.c:59`) `extern void *__imp_LoadLibraryA;`
- `__imp_GetModuleHandleA` (variable, `bof/desktop_vnc/desktop_vnc.c:60`) `extern void *__imp_GetModuleHandleA;`
- `__imp_GetProcAddress` (variable, `bof/desktop_vnc/desktop_vnc.c:61`) `extern void *__imp_GetProcAddress;`
- `__imp_VirtualAlloc` (variable, `bof/desktop_vnc/desktop_vnc.c:62`) `extern void *__imp_VirtualAlloc;`
- `__imp_VirtualFree` (variable, `bof/desktop_vnc/desktop_vnc.c:63`) `extern void *__imp_VirtualFree;`
- `__imp_CreateThread` (variable, `bof/desktop_vnc/desktop_vnc.c:64`) `extern void *__imp_CreateThread;`

## Internal vs External Edges

- Internal resolved imports (EXTRACTED): 0
- Cross-boundary resolved imports (EXTRACTED): 0

## Connections

- [INFERRED] shares_context community 1 <-> 2 (strength 0.5): Inferred shared context (layer utility) with no import path between community 1 (root) and community 2 (orphans).

## Risks

- [dataflow DEAD_STORE] `bof/desktop_vnc/desktop_vnc.c:847` `serve_client` `do_ioctl`: `do_ioctl` assigned at line 847 but never read afterwards.
- [dataflow UNCHECKED_ALLOC] `gen_beacon.sh:200` `show_help` `aa`: Result of allocator stored in `aa` is never checked against NULL.
- [dataflow DEAD_STORE] `gen_beacon.sh:4314` `xor_string` `maliciousCmd`: `maliciousCmd` assigned at line 4314 but never read afterwards.
- [dataflow UNCHECKED_ALLOC] `gen_beacon.sh:2057` `xor_string` `sc`: Result of allocator stored in `sc` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `gen_beacon.sh:4365` `xor_string` `s`: Result of allocator stored in `s` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `gen_beacon.sh:2482` `xor_string` `reply`: Result of allocator stored in `reply` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `gen_beacon.sh:2540` `xor_string` `server`: Result of allocator stored in `server` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `gen_beacon.sh:2720` `xor_string` `listenSock`: Result of allocator stored in `listenSock` is never checked against NULL.

## Open Questions

- Why do 3 file(s) lack file-level docs (e.g. `bof/desktop_vnc/desktop_vnc.c`)? What purpose do they serve?
- What would break if the most connected file in orphans changed?
- Should orphans be split, given cohesion 0.00?

## Sources

- `app.py`
- `bof/desktop_vnc/desktop_vnc.c`
- `bof/test/make_table.c`
- `gen_beacon.sh`
- `gen_dll.sh`
- `gen_dll_rev.sh`
- `gen_dll_ss.sh`
- `gen_key.sh`
- `gen_module.sh`
- `generate_hashs.py`
- `install.sh`
- `stub.c`
