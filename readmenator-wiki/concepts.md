# Concepts

Second-brain semantic layer: nouns map atomically to file sets (EXTRACTED); verbs aggregate structural edges (INFERRED).

| Concept | Files | Mentions | Top Files |
|---------|-------|----------|-----------|
| `bof` | 26 | 37 | `beacon.c`, `bof/calc/beacon.h`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/beacon.h` |
| `get` | 21 | 102 | `COFFLoader3.c`, `aes.c`, `beacon.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c` |
| `imp` | 19 | 307 | `COFFLoader3.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/etw.c`, `bof/test/amsibypass.c` |
| `address` | 16 | 16 | `COFFLoader3.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/etw.c`, `bof/test/amsibypass.c` |
| `load` | 15 | 18 | `COFFLoader3.c`, `beacon.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/amsibypass.c` |
| `proc` | 15 | 16 | `COFFLoader3.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/etw.c`, `bof/test/amsibypass.c` |
| `library` | 14 | 16 | `COFFLoader3.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/amsibypass.c`, `bof/test/cmdwhoami.c` |
| `function` | 13 | 35 | `COFFLoader3.c`, `aes.c`, `beacon.c`, `bof/calc/calc.c`, `bof/test/amsibypass.c` |
| `handle` | 13 | 29 | `COFFLoader3.c`, `beacon.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/etw.c` |
| `beacon` | 12 | 41 | `COFFLoader3.c`, `app.py`, `beacon.c`, `beacon.h`, `bof/calc/beacon.h` |
| `close` | 11 | 18 | `COFFLoader3.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/cmdwhoami.c`, `bof/test/disablelog.c` |
| `output` | 10 | 38 | `COFFLoader3.c`, `beacon.h`, `bof/calc/beacon.h`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/beacon.h` |
| `key` | 10 | 27 | `COFFLoader3.c`, `aes.c`, `aes.h`, `beacon.c`, `bof/desktop_vnc/desktop_vnc.c` |
| `error` | 10 | 15 | `COFFLoader3.c`, `beacon.c`, `beacon.h`, `bof/calc/beacon.h`, `bof/desktop_vnc/desktop_vnc.c` |
| `imports` | 10 | 11 | `bof/calc/calc.c`, `bof/test/amsibypass.c`, `bof/test/loadvnc.c`, `bof/test/persistsvc.c`, `bof/test/sock5.c` |
| `direct` | 9 | 10 | `bof/calc/calc.c`, `bof/test/amsibypass.c`, `bof/test/loadvnc.c`, `bof/test/persistsvc.c`, `bof/test/sock5.c` |
| `module` | 8 | 22 | `COFFLoader3.c`, `beacon.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/etw.c` |
| `virtual` | 8 | 17 | `COFFLoader3.c`, `beacon.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/etw.c`, `bof/test/amsibypass.c` |
| `buffer` | 7 | 94 | `COFFLoader3.c`, `aes.c`, `aes.h`, `beacon.c`, `bof/test/sock5.c` |
| `size` | 7 | 26 | `COFFLoader3.c`, `aes.h`, `beacon.c`, `bof/test/loadvnc.c`, `bof/test/sock5.c` |
| `version` | 7 | 21 | `COFFLoader3.c`, `app.py`, `beacon.c`, `bof/test/sock5.c`, `bof/test/winver.c` |
| `name` | 7 | 19 | `COFFLoader3.c`, `beacon.c`, `bof/calc/calc.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/sock5.c` |
| `gen` | 7 | 16 | `COFFLoader3.c`, `gen_beacon.sh`, `gen_dll.sh`, `gen_dll_rev.sh`, `gen_dll_ss.sh` |
| `callback` | 7 | 15 | `beacon.h`, `bof/calc/beacon.h`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/beacon.h`, `bof/test/beacon.h` |
| `lean` | 7 | 8 | `beacon.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/disablelog.c`, `bof/test/persistsvc.c`, `bof/test/scan_shellcode.c` |
| `mean` | 7 | 8 | `beacon.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/disablelog.c`, `bof/test/persistsvc.c`, `bof/test/scan_shellcode.c` |
| `win32` | 7 | 8 | `beacon.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/disablelog.c`, `bof/test/persistsvc.c`, `bof/test/scan_shellcode.c` |
| `string` | 6 | 43 | `COFFLoader3.c`, `beacon.c`, `cJSON.c`, `cJSON.h`, `gen_beacon.sh` |
| `set` | 6 | 42 | `COFFLoader3.c`, `aes.c`, `aes.h`, `bof/test/persist.c`, `bof/test/sock5.c` |
| `define` | 6 | 26 | `aes.h`, `beacon.c`, `bof/test/loadvnc.c`, `bof/test/sock5.c`, `cJSON.c` |
| `free` | 6 | 20 | `COFFLoader3.c`, `app.py`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/sock5.c`, `bof/test/vncrelay.c` |
| `memory` | 6 | 17 | `COFFLoader3.c`, `beacon.c`, `bof/etw/etw.c`, `bof/test/amsibypass.c`, `bof/test/shellcode.c` |
| `bytes` | 6 | 10 | `aes.c`, `beacon.c`, `bof/test/sock5.c`, `bof/test/upload.c`, `cJSON.c` |
| `next` | 6 | 10 | `COFFLoader3.c`, `aes.c`, `bof/test/scan_shellcode.c`, `bof/test/upload.c`, `cJSON.c` |
| `copy` | 6 | 8 | `COFFLoader3.c`, `app.py`, `bof/etw/etw.c`, `bof/test/amsibypass.c`, `bof/test/shellcode.c` |
| `table` | 6 | 7 | `COFFLoader3.c`, `beacon.c`, `bof/test/make_table.c`, `bof/test/uacbypass.c`, `generate_hashs.py` |
| `create` | 5 | 25 | `COFFLoader3.c`, `beacon.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/scan_shellcode.c`, `cJSON.c` |
| `process` | 5 | 22 | `COFFLoader3.c`, `beacon.c`, `bof/test/disablelog.c`, `bof/test/scan_shellcode.c`, `cJSON.c` |
| `value` | 5 | 22 | `COFFLoader3.c`, `aes.c`, `bof/test/persist.c`, `cJSON.c`, `cJSON.h` |
| `data` | 5 | 18 | `COFFLoader3.c`, `beacon.c`, `bof/test/sock5.c`, `bof/test/upload.c`, `stub.c` |
| `dll` | 5 | 14 | `beacon.c`, `gen_dll.sh`, `gen_dll_rev.sh`, `gen_dll_ss.sh`, `gen_module.sh` |
| `xor` | 5 | 13 | `aes.c`, `beacon.c`, `gen_beacon.sh`, `gen_module.sh`, `stub.c` |
| `port` | 5 | 12 | `beacon.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/sock5.c`, `bof/test/upload.c`, `stub.c` |
| `alloc` | 5 | 10 | `COFFLoader3.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/shellcode.c`, `bof/test/sock5.c`, `bof/test/vncrelay.c` |
| `max` | 5 | 9 | `beacon.c`, `bof/desktop_vnc/desktop_vnc.c`, `bof/test/sock5.c`, `cJSON.c`, `stub.c` |
| `command` | 5 | 8 | `COFFLoader3.c`, `beacon.c`, `bof/test/loadvnc.c`, `bof/test/uacbypass.c`, `gen_module.sh` |
| `usage` | 5 | 8 | `beacon.c`, `gen_dll_rev.sh`, `gen_dll_ss.sh`, `gen_key.sh`, `gen_module.sh` |
| `encrypt` | 5 | 7 | `COFFLoader3.c`, `aes.c`, `aes.h`, `beacon.c`, `bof/test/upload.c` |
| `default` | 5 | 6 | `bof/desktop_vnc/desktop_vnc.c`, `cJSON.c`, `gen_dll_rev.sh`, `gen_dll_ss.sh`, `gen_key.sh` |
| `datap` | 5 | 5 | `beacon.h`, `bof/calc/beacon.h`, `bof/etw/beacon.h`, `bof/test/beacon.h`, `bof/whoami/beacon.h` |

## Verb Edges

| Source | Verb | Target | Strength |
|--------|------|--------|----------|
| `bof` | `consumes` | `beacon` | 1.00 |
| `bof` | `depends_on` | `beacon` | 1.00 |
| `bof` | `consumes` | `callback` | 1.00 |
| `bof` | `depends_on` | `callback` | 1.00 |
| `bof` | `consumes` | `datap` | 1.00 |
| `bof` | `depends_on` | `datap` | 1.00 |
| `bof` | `consumes` | `error` | 1.00 |
| `bof` | `depends_on` | `error` | 1.00 |
| `bof` | `consumes` | `output` | 1.00 |
| `bof` | `depends_on` | `output` | 1.00 |
| `imp` | `consumes` | `beacon` | 0.95 |
| `imp` | `depends_on` | `beacon` | 0.95 |
| `imp` | `consumes` | `callback` | 0.95 |
| `imp` | `depends_on` | `callback` | 0.95 |
| `imp` | `consumes` | `datap` | 0.95 |
| `imp` | `depends_on` | `datap` | 0.95 |
| `imp` | `consumes` | `error` | 0.95 |
| `imp` | `depends_on` | `error` | 0.95 |
| `imp` | `consumes` | `output` | 0.95 |
| `imp` | `depends_on` | `output` | 0.95 |
| `get` | `consumes` | `beacon` | 0.89 |
| `get` | `depends_on` | `beacon` | 0.89 |
| `get` | `consumes` | `callback` | 0.89 |
| `get` | `depends_on` | `callback` | 0.89 |
| `get` | `consumes` | `datap` | 0.89 |
| `get` | `depends_on` | `datap` | 0.89 |
| `get` | `consumes` | `error` | 0.89 |
| `get` | `depends_on` | `error` | 0.89 |
| `get` | `consumes` | `output` | 0.89 |
| `get` | `depends_on` | `output` | 0.89 |
| `imp` | `depends_on` | `bof` | 0.89 |
| `get` | `depends_on` | `bof` | 0.79 |
| `address` | `consumes` | `beacon` | 0.74 |
| `address` | `depends_on` | `beacon` | 0.74 |
| `address` | `consumes` | `callback` | 0.74 |
| `address` | `depends_on` | `callback` | 0.74 |
| `address` | `consumes` | `datap` | 0.74 |
| `address` | `depends_on` | `datap` | 0.74 |
| `address` | `consumes` | `error` | 0.74 |
| `address` | `depends_on` | `error` | 0.74 |
| `address` | `consumes` | `output` | 0.74 |
| `address` | `depends_on` | `output` | 0.74 |
| `load` | `consumes` | `beacon` | 0.74 |
| `load` | `depends_on` | `beacon` | 0.74 |
| `load` | `consumes` | `callback` | 0.74 |
| `load` | `depends_on` | `callback` | 0.74 |
| `load` | `consumes` | `datap` | 0.74 |
| `load` | `depends_on` | `datap` | 0.74 |
| `load` | `consumes` | `error` | 0.74 |
| `load` | `depends_on` | `error` | 0.74 |

## Dialectic Prompts

- Thesis: `address` centralizes 16 files; Antithesis: `bof` pulls 26 files with 14 shared (Jaccard 0.50); Synthesis: should they merge, split by layer, or keep `depends_on` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `close` pulls 11 files with 10 shared (Jaccard 0.59); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `direct` pulls 9 files with 9 shared (Jaccard 0.56); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `function` pulls 13 files with 10 shared (Jaccard 0.53); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `get` pulls 21 files with 16 shared (Jaccard 0.76); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `handle` pulls 13 files with 12 shared (Jaccard 0.71); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `imp` pulls 19 files with 15 shared (Jaccard 0.75); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `imports` pulls 10 files with 9 shared (Jaccard 0.53); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `lean` pulls 7 files with 6 shared (Jaccard 0.35); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 16 files; Antithesis: `library` pulls 14 files with 14 shared (Jaccard 0.88); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
