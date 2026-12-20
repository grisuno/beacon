# Gotchas

## God Nodes (high connectivity)

These files have the most connections. Changes here have high blast radius.

- `beacon.h` (score: 42.40, imported by 2 files)
- `beacon.c` (score: 29.40)
- `COFFLoader3.c` (score: 27.90)
- `cJSON.c` (score: 14.50)
- `cJSON.h` (score: 7.70, imported by 2 files)
- `bof/desktop_vnc/desktop_vnc.c` (score: 6.70)
- `aes.c` (score: 6.30)

## Blast Radius (change impact)

Editing these files can break the listed number of dependents. Run their tests after any change.

- `aes.h` -- 2 direct, 2 total dependents
- `beacon.h` -- 2 direct, 2 total dependents
- `cJSON.h` -- 2 direct, 2 total dependents
- `COFFLoader.h` -- 1 direct, 1 total dependents
- `bof/blister_loader/beacon.h` -- 1 direct, 1 total dependents
- `bof/calc/beacon.h` -- 1 direct, 1 total dependents
- `bof/etw/beacon.h` -- 1 direct, 1 total dependents
- `bof/whoami/beacon.h` -- 1 direct, 1 total dependents

## Hotspots (complexity + centrality)

- `beacon.c` -- complexity: 0.8, centrality: 1.0, combined: 0.9
- `COFFLoader3.c` -- complexity: 1.0, centrality: 0.2, combined: 0.5
- `beacon.h` -- complexity: 0.0, centrality: 0.8, combined: 0.5
- `cJSON.c` -- complexity: 0.5, centrality: 0.3, combined: 0.4
- `cJSON.h` -- complexity: 0.1, centrality: 0.2, combined: 0.2
- `aes.h` -- complexity: 0.1, centrality: 0.2, combined: 0.1
- `bof/desktop_vnc/desktop_vnc.c` -- complexity: 0.3, centrality: 0.1, combined: 0.1
- `aes.c` -- complexity: 0.2, centrality: 0.1, combined: 0.1
- `generate_hashs.py` -- complexity: 0.0, centrality: 0.2, combined: 0.1
- `bof/blister_loader/blister_loader.c` -- complexity: 0.1, centrality: 0.1, combined: 0.1

## Dataflow Issues (INFERRED, review each lead)

- `beacon.c:1977` `extract_shellcode` [UNCHECKED_ALLOC] `sc`: Result of allocator stored in `sc` is never checked against NULL.
- `beacon.c:2101` `ReverseShell` [UNCHECKED_ALLOC] `s`: Result of allocator stored in `s` is never checked against NULL.
- `beacon.c:2378` `tcp_probe_alive` [UNCHECKED_ALLOC] `s`: Result of allocator stored in `s` is never checked against NULL.
- `beacon.c:2537` `proxy_thread` [UNCHECKED_ALLOC] `server`: Result of allocator stored in `server` is never checked against NULL.
- `beacon.c:2717` `startProxy` [UNCHECKED_ALLOC] `listenSock`: Result of allocator stored in `listenSock` is never checked against NULL.
- `beacon.c:2979` `socks_client_thread` [UNCHECKED_ALLOC] `server`: Result of allocator stored in `server` is never checked against NULL.
- `beacon.c:3062` `startSocks` [UNCHECKED_ALLOC] `listenSock`: Result of allocator stored in `listenSock` is never checked against NULL.
- `beacon.c:4579` `executeUACBypass` [DEAD_STORE] `maliciousCmd`: `maliciousCmd` assigned at line 4579 but never read afterwards.
- `beacon.c:4630` `scanPort` [UNCHECKED_ALLOC] `s`: Result of allocator stored in `s` is never checked against NULL.
- `bof/desktop_vnc/desktop_vnc.c:847` `serve_client` [DEAD_STORE] `do_ioctl`: `do_ioctl` assigned at line 847 but never read afterwards.
