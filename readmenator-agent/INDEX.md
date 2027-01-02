# Index

| File | Purpose | Subsystem | Symbols | Used by |
|------|---------|-----------|---------|---------|
| `COFFLoader.h` | - | root | 1 | 1 |
| `COFFLoader3.c` | SymbolHash: === Symbol table by hash === | root | 260 | 0 |
| `aes.c` | tiny-AES-c (https://github.com/kokke/tiny-AES-c) | root | 43 | 0 |
| `aes.h` | #define the macros below to 1/0 to enable/disable the mode of operation. | root | 21 | 3 |
| `app.py` | This file is part of Black Basalt Beacon. | root | 0 | 0 |
| `beacon.c` | lb2_http_resp_t: LazyBeacon/2 hybrid post-quantum transport (X25519 + ML-KEM-768 + AES-256-GCM). | root | 220 | 0 |
| `beacon.h` | - | root | 4 | 2 |
| `bof/blister_loader/beacon.h` | - | blister_loader | 4 | 1 |
| `bof/blister_loader/blister_loader.c` | - | blister_loader | 16 | 0 |
| `bof/calc/beacon.h` | - | calc | 4 | 1 |
| `bof/calc/calc.c` | - | calc | 6 | 0 |
| `bof/desktop_vnc/desktop_vnc.c` | - | misc | 74 | 0 |
| `bof/etw/beacon.h` | - | etw | 4 | 1 |
| `bof/etw/etw.c` | __imp_GetModuleHandleA: include <windows.h> include "beacon.h" | etw | 5 | 0 |
| `bof/test/Test.c` | - | test | 1 | 0 |
| `bof/test/amsibypass.c` | - | test | 5 | 0 |
| `bof/test/beacon.h` | - | test | 4 | 15 |
| `bof/test/cmdwhoami.c` | - | test | 4 | 0 |
| `bof/test/disablelog.c` | - | test | 9 | 0 |
| `bof/test/getenv.c` | - | test | 2 | 0 |
| `bof/test/loadvnc.c` | - | test | 8 | 0 |
| `bof/test/make_table.c` | - | test | 2 | 0 |
| `bof/test/persist.c` | - | test | 4 | 0 |
| `bof/test/persistsvc.c` | - | test | 13 | 0 |
| `bof/test/scan_shellcode.c` | __imp_LoadLibraryA: Symbols | test | 9 | 0 |
| `bof/test/shellcode.c` | - | test | 3 | 0 |
| `bof/test/sock5.c` | WSAData: pragma pack(push,1) | test | 41 | 0 |
| `bof/test/uacbypass.c` | - | test | 5 | 0 |
| `bof/test/upload.c` | - | test | 41 | 0 |
| `bof/test/vncrelay.c` | - | test | 8 | 0 |
| `bof/test/winver.c` | - | test | 2 | 0 |
| `bof/whoami/beacon.h` | - | whoami | 4 | 1 |
| `bof/whoami/whoami.c` | - | whoami | 5 | 0 |
| `cJSON.c` | case_insensitive_strcmp: /* This is a safeguard to prevent copy-pasters from using incompatible... | root | 125 | 0 |
| `cJSON.h` | cJSON: #define cJSON_Invalid (0) #define cJSON_False  (1 << 0) #define cJSON_True   (1 << 1)... | root | 37 | 2 |
| `gen_beacon.sh` | === beacon-GEN v1.2 === | root | 3 | 0 |
| `gen_dll.sh` | 1. | root | 0 | 0 |
| `gen_dll_rev.sh` | === DEFAULT CONFIGURATION === | root | 1 | 0 |
| `gen_dll_ss.sh` | === DEFAULT CONFIGURATION === | root | 1 | 0 |
| `gen_key.sh` | === DEFAULT CONFIGURATION === | root | 1 | 0 |
| `gen_module.sh` | === gen_cmd_dll.sh v1.0 === Generates DLL and obfuscated shellcode to run a command Usage... | root | 2 | 0 |
| `generate_hashs.py` | BOF Bindings Generator for Cobalt Strike Author: Gris Iscomeback Email: grisiscomeback@gmail.com... | root | 4 | 0 |
| `install.sh` | - | root | 0 | 0 |
| `lb2/common/compat.h` | This file serves to solve compatibility issues between different | common | 10 | 1 |
| `lb2/common/fips202.c` | Based on the public domain implementation in | common | 51 | 0 |
| `lb2/common/fips202.h` | Context for incremental API | common | 55 | 3 |
| `lb2/common/randombytes.h` | randombytes: Write `n` bytes of high quality random bytes to `buf`  define randombytes... | common | 3 | 4 |
| `lb2/common/sha2.c` | Based on the public domain implementation in | common | 49 | 0 |
| `lb2/common/sha2.h` | The incremental API allows hashing of individual input blocks; these blocks | common | 31 | 2 |
| `lb2/curve25519-donna.c` | Copyright 2008, Google Inc. | lb2 | 25 | 0 |
| `lb2/lb2.c` | ghash_mul: return -1; } int lb2_json_field(const char *json, size_t len, const char *key, const... | lb2 | 44 | 0 |
| `lb2/lb2.h` | - | lb2 | 33 | 2 |
| `lb2/mlkem/api.h` | - | mlkem | 9 | 1 |
| `lb2/mlkem/cbd.c` | load32_littleendian: Name:        load32_littleendian  Description: load 4 bytes into a 32-bit... | mlkem | 4 | 0 |
| `lb2/mlkem/cbd.h` | - | mlkem | 3 | 2 |
| `lb2/mlkem/indcpa.c` | pack_pk: Name:        pack_pk  Description: Serialize the public key as concatenation of the... | mlkem | 13 | 0 |
| `lb2/mlkem/indcpa.h` | - | mlkem | 5 | 2 |
| `lb2/mlkem/kem.c` | PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand: Name... | mlkem | 5 | 0 |
| `lb2/mlkem/kem.h` | - | mlkem | 11 | 1 |
| `lb2/mlkem/ntt.c` | Code to generate PQCLEAN_MLKEM768_CLEAN_zetas and zetas_inv used in the number-theoretic transform: | mlkem | 6 | 0 |
| `lb2/mlkem/ntt.h` | - | mlkem | 5 | 3 |
| `lb2/mlkem/params.h` | Don't change parameters below this line | mlkem | 19 | 17 |
| `lb2/mlkem/poly.c` | PQCLEAN_MLKEM768_CLEAN_poly_compress: Name:        PQCLEAN_MLKEM768_CLEAN_poly_compress... | mlkem | 15 | 0 |
| `lb2/mlkem/poly.h` | poly: Elements of R_q = Z_q[X]/(X^n + 1). | mlkem | 17 | 5 |
| `lb2/mlkem/polyvec.c` | PQCLEAN_MLKEM768_CLEAN_polyvec_compress: Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_compress... | mlkem | 9 | 0 |
| `lb2/mlkem/polyvec.h` | - | mlkem | 11 | 3 |
| `lb2/mlkem/reduce.c` | PQCLEAN_MLKEM768_CLEAN_montgomery_reduce: Name:        PQCLEAN_MLKEM768_CLEAN_montgomery_reduce... | mlkem | 2 | 0 |
| `lb2/mlkem/reduce.h` | - | mlkem | 5 | 3 |
| `lb2/mlkem/symmetric-shake.c` | PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb: Name... | mlkem | 3 | 0 |
| `lb2/mlkem/symmetric.h` | xof_state: ifndef PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H... | mlkem | 13 | 4 |
| `lb2/mlkem/verify.c` | PQCLEAN_MLKEM768_CLEAN_verify: Name:        PQCLEAN_MLKEM768_CLEAN_verify  Description: Compare... | mlkem | 3 | 0 |
| `lb2/mlkem/verify.h` | - | mlkem | 4 | 3 |
| `lb2/randombytes_impl.c` | - | lb2 | 1 | 0 |
| `render_template.py` | Render a beacon C template with explicit environment values. | root | 4 | 0 |
| `stub.c` | === CONFIGURATION ===  === STRUCTURES AND HELLGATE (for analysis evasion only) === | root | 30 | 0 |
