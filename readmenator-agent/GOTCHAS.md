# Gotchas

## God Nodes (high connectivity)

These files have the most connections. Changes here have high blast radius.

- `beacon.h` (score: 42.40, imported by 2 files)
- `lb2/mlkem/params.h` (score: 35.90, imported by 17 files)
- `beacon.c` (score: 32.40)
- `COFFLoader3.c` (score: 29.40)
- `lb2/lb2.c` (score: 15.70)
- `lb2/mlkem/poly.c` (score: 15.50)
- `lb2/mlkem/indcpa.c` (score: 15.30)
- `cJSON.c` (score: 14.50)
- `lb2/mlkem/poly.h` (score: 13.70, imported by 5 files)

## Blast Radius (change impact)

Editing these files can break the listed number of dependents. Run their tests after any change.

- `lb2/mlkem/params.h` -- 17 direct, 18 total dependents
- `lb2/mlkem/poly.h` -- 5 direct, 8 total dependents
- `lb2/common/fips202.h` -- 3 direct, 6 total dependents
- `lb2/common/randombytes.h` -- 4 direct, 4 total dependents
- `lb2/mlkem/polyvec.h` -- 3 direct, 4 total dependents
- `lb2/mlkem/symmetric.h` -- 4 direct, 4 total dependents
- `aes.h` -- 3 direct, 3 total dependents
- `lb2/mlkem/ntt.h` -- 3 direct, 3 total dependents
- `lb2/mlkem/reduce.h` -- 3 direct, 3 total dependents
- `lb2/mlkem/verify.h` -- 3 direct, 3 total dependents

## Hotspots (complexity + centrality)

- `beacon.c` -- complexity: 0.8, centrality: 1.0, combined: 0.9
- `COFFLoader3.c` -- complexity: 1.0, centrality: 0.2, combined: 0.5
- `beacon.h` -- complexity: 0.0, centrality: 0.7, combined: 0.4
- `cJSON.c` -- complexity: 0.5, centrality: 0.3, combined: 0.4
- `lb2/mlkem/params.h` -- complexity: 0.1, centrality: 0.5, combined: 0.3
- `lb2/mlkem/indcpa.c` -- complexity: 0.0, centrality: 0.5, combined: 0.3
- `lb2/lb2.c` -- complexity: 0.2, centrality: 0.4, combined: 0.3
- `lb2/mlkem/poly.c` -- complexity: 0.1, centrality: 0.4, combined: 0.3
- `lb2/mlkem/kem.c` -- complexity: 0.0, centrality: 0.4, combined: 0.3
- `lb2/randombytes_impl.c` -- complexity: 0.0, centrality: 0.4, combined: 0.2

## Dataflow Issues (INFERRED, review each lead)

- `beacon.c:1995` `extract_shellcode` [UNCHECKED_ALLOC] `sc`: Result of allocator stored in `sc` is never checked against NULL.
- `beacon.c:2119` `ReverseShell` [UNCHECKED_ALLOC] `s`: Result of allocator stored in `s` is never checked against NULL.
- `beacon.c:2396` `tcp_probe_alive` [UNCHECKED_ALLOC] `s`: Result of allocator stored in `s` is never checked against NULL.
- `beacon.c:2555` `proxy_thread` [UNCHECKED_ALLOC] `server`: Result of allocator stored in `server` is never checked against NULL.
- `beacon.c:2735` `startProxy` [UNCHECKED_ALLOC] `listenSock`: Result of allocator stored in `listenSock` is never checked against NULL.
- `beacon.c:2997` `socks_client_thread` [UNCHECKED_ALLOC] `server`: Result of allocator stored in `server` is never checked against NULL.
- `beacon.c:3080` `startSocks` [UNCHECKED_ALLOC] `listenSock`: Result of allocator stored in `listenSock` is never checked against NULL.
- `beacon.c:4601` `executeUACBypass` [DEAD_STORE] `maliciousCmd`: `maliciousCmd` assigned at line 4601 but never read afterwards.
- `beacon.c:4652` `scanPort` [UNCHECKED_ALLOC] `s`: Result of allocator stored in `s` is never checked against NULL.
- `bof/desktop_vnc/desktop_vnc.c:677` `random_challenge` [DEAD_STORE] `adv`: `adv` assigned at line 677 but never read afterwards.
