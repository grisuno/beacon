# beacon API Reference

> Generated offline by readmenator: 58 modules, 1216 documented entities, documentation coverage 33.6% (318/946 public items). Deterministic, zero tokens: signatures from source, docs parsed from Google, NumPy, reST, Javadoc/JSDoc/Doxygen, C# XML, and Rustdoc comments.

Navigate: [Interactive architecture and flows](flows.html) | [Architecture and flows (Mermaid)](architecture.md) | [Class hierarchy](classes.md) | [General index](genindex.md) | [Coverage and warnings](COVERAGE.md) | [`api/index.json`](api/index.json) | [HTML browser](index.html)

Languages: c (24), h (24), py (3), sh (7)

## Modules

### `.`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`COFFLoader.h`](modules/COFFLoader.h.md) |  | 0 | 3 | 0.0% |
| [`COFFLoader3.c`](modules/COFFLoader3.c.md) |  | 7 | 28 | 25.0% |
| [`aes.c`](modules/aes.c.md) | aes.c - tiny-AES-c (https://github.com/kokke/tiny-AES-c) | 0 | 23 | 33.3% |
| [`aes.h`](modules/aes.h.md) | #define the macros below to 1/0 to enable/disable the mode of operation. | 1 | 19 | 23.8% |
| [`app`](modules/app.py.md) | app.py | 0 | 0 | 100.0% |
| [`beacon.c`](modules/beacon.c.md) |  | 30 | 170 | 26.9% |
| [`beacon.h`](modules/beacon.h.md) |  | 1 | 2 | 0.0% |
| [`cJSON.c`](modules/cJSON.c.md) |  | 4 | 84 | 6.7% |
| [`cJSON.h`](modules/cJSON.h.md) |  | 3 | 33 | 21.6% |
| [`gen_beacon.sh`](modules/gen_beacon.sh.md) | === beacon-GEN v1.2 === | 0 | 3 | 75.0% |
| [`gen_dll.sh`](modules/gen_dll.sh.md) | 1. | 0 | 0 | 100.0% |
| [`gen_dll_rev.sh`](modules/gen_dll_rev.sh.md) | === DEFAULT CONFIGURATION === | 0 | 1 | 100.0% |
| [`gen_dll_ss.sh`](modules/gen_dll_ss.sh.md) | === DEFAULT CONFIGURATION === | 0 | 1 | 100.0% |
| [`gen_key.sh`](modules/gen_key.sh.md) | === DEFAULT CONFIGURATION === | 0 | 1 | 100.0% |
| [`gen_module.sh`](modules/gen_module.sh.md) | === gen_cmd_dll.sh v1.0 === Generates DLL and obfuscated shellcode to run a command Usage: ./gen_cmd_dll.sh --cmd "powershell..." [--key 0x33] [--output... | 0 | 2 | 100.0% |
| [`generate_hashs`](modules/generate_hashs.py.md) | BOF Bindings Generator for Cobalt Strike Author: Gris Iscomeback Email: grisiscomeback@gmail.com Creation Date: 13/08/2024 License: AGPL v3 | 0 | 4 | 20.0% |
| [`install.sh`](modules/install.sh.md) |  | 0 | 0 | 0.0% |
| [`render_template`](modules/render_template.py.md) | Render a beacon C template with explicit environment values. | 0 | 2 | 100.0% |
| [`stub.c`](modules/stub.c.md) |  | 8 | 20 | 24.1% |

### `bof/blister_loader`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`bof/blister_loader/beacon.h`](modules/bof.blister_loader.beacon.h.md) |  | 1 | 2 | 0.0% |
| [`bof/blister_loader/blister_loader.c`](modules/bof.blister_loader.blister_loader.c.md) |  | 0 | 5 | 0.0% |

### `bof/calc`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`bof/calc/beacon.h`](modules/bof.calc.beacon.h.md) |  | 1 | 2 | 0.0% |
| [`bof/calc/calc.c`](modules/bof.calc.calc.c.md) |  | 0 | 1 | 50.0% |

### `bof/desktop_vnc`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`bof/desktop_vnc/desktop_vnc.c`](modules/bof.desktop_vnc.desktop_vnc.c.md) |  | 2 | 18 | 0.0% |

### `bof/etw`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`bof/etw/beacon.h`](modules/bof.etw.beacon.h.md) |  | 1 | 2 | 0.0% |
| [`bof/etw/etw.c`](modules/bof.etw.etw.c.md) |  | 0 | 1 | 0.0% |

### `bof/whoami`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`bof/whoami/beacon.h`](modules/bof.whoami.beacon.h.md) |  | 1 | 2 | 0.0% |
| [`bof/whoami/whoami.c`](modules/bof.whoami.whoami.c.md) |  | 0 | 1 | 50.0% |

### `lb2`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`lb2/curve25519-donna.c`](modules/lb2.curve25519-donna.c.md) | Copyright 2008, Google Inc. | 3 | 12 | 12.5% |
| [`lb2/lb2.c`](modules/lb2.lb2.c.md) |  | 0 | 20 | 0.0% |
| [`lb2/lb2.h`](modules/lb2.lb2.h.md) |  | 6 | 35 | 0.0% |
| [`lb2/randombytes_impl.c`](modules/lb2.randombytes_impl.c.md) |  | 0 | 1 | 0.0% |

### `lb2/common`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`lb2/common/compat.h`](modules/lb2.common.compat.h.md) | This file serves to solve compatibility issues between different | 0 | 9 | 80.0% |
| [`lb2/common/fips202.c`](modules/lb2.common.fips202.c.md) | Based on the public domain implementation in | 0 | 43 | 90.9% |
| [`lb2/common/fips202.h`](modules/lb2.common.fips202.h.md) | Context for incremental API | 7 | 47 | 83.6% |
| [`lb2/common/randombytes.h`](modules/lb2.common.randombytes.h.md) |  | 0 | 2 | 66.7% |
| [`lb2/common/sha2.c`](modules/lb2.common.sha2.c.md) | Based on the public domain implementation in | 0 | 43 | 56.8% |
| [`lb2/common/sha2.h`](modules/lb2.common.sha2.h.md) | The incremental API allows hashing of individual input blocks; these blocks | 4 | 26 | 93.5% |

### `lb2/mlkem`

| Module | Summary | Types | Callables | Coverage |
|---|---|---|---|---|
| [`lb2/mlkem/api.h`](modules/lb2.mlkem.api.h.md) |  | 0 | 8 | 0.0% |
| [`lb2/mlkem/cbd.c`](modules/lb2.mlkem.cbd.c.md) |  | 0 | 2 | 0.0% |
| [`lb2/mlkem/cbd.h`](modules/lb2.mlkem.cbd.h.md) |  | 0 | 2 | 0.0% |
| [`lb2/mlkem/indcpa.c`](modules/lb2.mlkem.indcpa.c.md) |  | 0 | 6 | 42.9% |
| [`lb2/mlkem/indcpa.h`](modules/lb2.mlkem.indcpa.h.md) |  | 0 | 4 | 0.0% |
| [`lb2/mlkem/kem.c`](modules/lb2.mlkem.kem.c.md) |  | 0 | 5 | 83.3% |
| [`lb2/mlkem/kem.h`](modules/lb2.mlkem.kem.h.md) |  | 0 | 10 | 0.0% |
| [`lb2/mlkem/ntt.c`](modules/lb2.mlkem.ntt.c.md) | Code to generate PQCLEAN_MLKEM768_CLEAN_zetas and zetas_inv used in the number-theoretic transform: | 0 | 5 | 66.7% |
| [`lb2/mlkem/ntt.h`](modules/lb2.mlkem.ntt.h.md) |  | 0 | 3 | 0.0% |
| [`lb2/mlkem/params.h`](modules/lb2.mlkem.params.h.md) | Don't change parameters below this line | 0 | 18 | 15.8% |
| [`lb2/mlkem/poly.c`](modules/lb2.mlkem.poly.c.md) |  | 0 | 15 | 93.8% |
| [`lb2/mlkem/poly.h`](modules/lb2.mlkem.poly.h.md) |  | 1 | 15 | 5.9% |
| [`lb2/mlkem/polyvec.c`](modules/lb2.mlkem.polyvec.c.md) |  | 0 | 9 | 90.0% |
| [`lb2/mlkem/polyvec.h`](modules/lb2.mlkem.polyvec.h.md) |  | 1 | 9 | 0.0% |
| [`lb2/mlkem/reduce.c`](modules/lb2.mlkem.reduce.c.md) |  | 0 | 2 | 66.7% |
| [`lb2/mlkem/reduce.h`](modules/lb2.mlkem.reduce.h.md) |  | 0 | 4 | 0.0% |
| [`lb2/mlkem/symmetric-shake.c`](modules/lb2.mlkem.symmetric-shake.c.md) |  | 0 | 3 | 75.0% |
| [`lb2/mlkem/symmetric.h`](modules/lb2.mlkem.symmetric.h.md) |  | 1 | 11 | 7.7% |
| [`lb2/mlkem/verify.c`](modules/lb2.mlkem.verify.c.md) |  | 0 | 3 | 75.0% |
| [`lb2/mlkem/verify.h`](modules/lb2.mlkem.verify.h.md) |  | 0 | 3 | 0.0% |
