# GraphRAG Community Reports

Entities: 1675 | Relationships: 2530 | Communities: 5 | Themes: 3 | Text units: 1513

Query with `readmenator . ask "<question>"` (local: BM25 + Personalized PageRank; global: map-reduce over these reports) or the MCP tool `readmenator.graphrag`.

## Project overview (`root`, root, rating 7.0)

75 files in 5 communities and 3 themes. Highest-impact communities: bof/test (7.0), lb2/mlkem (6.0), root (3.0). God nodes: beacon.h, lb2/mlkem/params.h, beacon.c, bof/test/beacon.h, COFFLoader3.c.

- [bof/test] rating 7.0: `bof/test/beacon.h` ranks 1 by PageRank, 15 importers, 4 symbols.
- [lb2/mlkem] rating 6.0: `lb2/mlkem/params.h` ranks 1 by PageRank, 17 importers, 19 symbols: Don't change parameters below this line
- [root] rating 3.0: `lb2/common/randombytes.h` ranks 1 by PageRank, 4 importers, 3 symbols: randombytes: Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes
- [unassigned files] rating 2.3: `app.py` ranks 1 by PageRank, 0 importers, 0 symbols: This file is part of Black Basalt Beacon.
- [lb2/common] rating 1.1: `lb2/common/fips202.h` ranks 1 by PageRank, 3 importers, 55 symbols: Context for incremental API
- Key entities: file:COFFLoader3.c, file:bof/test/sock5.c, file:lb2/mlkem/params.h, file:lb2/mlkem/indcpa.c, file:beacon.c, file:cJSON.c
- Children: t0, t1, t2
- Root rating = highest community rating.

## bof/test + root (`t0`, theme, rating 7.0)

Theme of 2 communities and 39 files: bof/test (26 files, rating 7.0); root (13 files, rating 3.0).

- [bof/test] `bof/test/beacon.h` ranks 1 by PageRank, 15 importers, 4 symbols.
- [bof/test] `beacon.h` ranks 2 by PageRank, 2 importers, 4 symbols.
- [root] `lb2/common/randombytes.h` ranks 1 by PageRank, 4 importers, 3 symbols: randombytes: Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes
- [root] `aes.h` ranks 2 by PageRank, 3 importers, 21 symbols: #define the macros below to 1/0 to enable/disable the mode of operation.
- Key entities: file:COFFLoader3.c, file:bof/test/sock5.c, file:beacon.c, file:cJSON.c
- Children: c0, c2
- Theme rating = highest child community rating.

## lb2/mlkem + lb2/common (`t1`, theme, rating 6.0)

Theme of 2 communities and 22 files: lb2/mlkem (18 files, rating 6.0); lb2/common (4 files, rating 1.1).

- [lb2/mlkem] `lb2/mlkem/params.h` ranks 1 by PageRank, 17 importers, 19 symbols: Don't change parameters below this line
- [lb2/mlkem] `lb2/mlkem/poly.h` ranks 2 by PageRank, 5 importers, 17 symbols: poly: Elements of R_q = Z_q[X]/(X^n + 1).
- [lb2/common] `lb2/common/fips202.h` ranks 1 by PageRank, 3 importers, 55 symbols: Context for incremental API
- [lb2/common] `lb2/mlkem/symmetric.h` ranks 2 by PageRank, 4 importers, 13 symbols: xof_state: ifndef PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H include "fips202.h" include "params.h" include <stddef.h> include <stdint.h>
- Key entities: file:lb2/mlkem/params.h, file:lb2/mlkem/indcpa.c, file:lb2/common/fips202.h, file:lb2/common/fips202.c
- Children: c1, c3
- Theme rating = highest child community rating.

## unassigned files (`t2`, theme, rating 2.3)

Theme of 1 communities and 14 files: unassigned files (14 files, rating 2.3).

- [unassigned files] `app.py` ranks 1 by PageRank, 0 importers, 0 symbols: This file is part of Black Basalt Beacon.
- [unassigned files] `bof/desktop_vnc/desktop_vnc.c` ranks 2 by PageRank, 0 importers, 74 symbols.
- Key entities: file:bof/desktop_vnc/desktop_vnc.c, file:stub.c
- Children: c4
- Theme rating = highest child community rating.

## bof/test (`c0`, community, rating 7.0)

26 files under bof/test (c 20, h 6), mostly testing. Core file bof/test/beacon.h (PageRank 0.1157, imported by 15 files). Key abstractions: datap, BEACON_H, CALLBACK_OUTPUT, CALLBACK_ERROR, datap, BEACON_H. Used by root (1).

- `bof/test/beacon.h` ranks 1 by PageRank, 15 importers, 4 symbols.
- `beacon.h` ranks 2 by PageRank, 2 importers, 4 symbols.
- `bof/blister_loader/beacon.h` ranks 3 by PageRank, 1 importers, 4 symbols.
- Hotspot `COFFLoader3.c`: 260 symbols, 7 connections (score 0.52).
- Hotspot `beacon.h`: 4 symbols, 24 connections (score 0.43).
- Surprising bridge: beacon.h <-> compat.h (10 hops across communities).
- Key entities: file:COFFLoader3.c, file:bof/test/sock5.c, file:bof/test/upload.c, file:bof/blister_loader/blister_loader.c, file:bof/test/beacon.h, file:bof/test/persistsvc.c, file:bof/test/disablelog.c, file:bof/test/vncrelay.c
- Rating 7.0/10 = 7 x PageRank share 1.00 + 3 x risk 0.00. Internal imports: 20.

## lb2/mlkem (`c1`, community, rating 6.0)

18 files under lb2/mlkem (h 10, c 8), mostly utility. Core file lb2/mlkem/params.h (PageRank 0.1146, imported by 17 files): Don't change parameters below this line Key abstractions: PQCLEAN_MLKEM768_CLEAN_PARAMS_H, KYBER_N, KYBER_Q, KYBER_SYMBYTES, KYBER_SSBYTES, KYBER_POLYBYTES. Depends on lb2/common (3), root (2). Used by lb2/common (2).

- `lb2/mlkem/params.h` ranks 1 by PageRank, 17 importers, 19 symbols: Don't change parameters below this line
- `lb2/mlkem/poly.h` ranks 2 by PageRank, 5 importers, 17 symbols: poly: Elements of R_q = Z_q[X]/(X^n + 1).
- `lb2/mlkem/polyvec.h` ranks 3 by PageRank, 3 importers, 11 symbols.
- Hotspot `lb2/mlkem/params.h`: 19 symbols, 17 connections (score 0.33).
- Hotspot `lb2/mlkem/indcpa.c`: 13 symbols, 17 connections (score 0.32).
- Dataflow: 1 INFERRED issues (first: DEAD_STORE in PQCLEAN_MLKEM768_CLEAN_indcpa_enc).
- Surprising bridge: beacon.h <-> compat.h (10 hops across communities).
- Key entities: file:lb2/mlkem/params.h, file:lb2/mlkem/indcpa.c, file:lb2/mlkem/poly.c, file:lb2/mlkem/poly.h, file:lb2/mlkem/kem.c, file:lb2/mlkem/polyvec.c, file:lb2/mlkem/polyvec.h, file:lb2/mlkem/kem.h
- Rating 6.0/10 = 7 x PageRank share 0.86 + 3 x risk 0.00. Internal imports: 38.

## root (`c2`, community, rating 3.0)

13 files under root (h 7, c 6), mostly utility. Core file lb2/common/randombytes.h (PageRank 0.0192, imported by 4 files): randombytes: Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes Key abstractions: PQCLEAN_RANDOMBYTES_H, randombytes, randombytes, AES_ctx, CBC, ECB. Depends on bof/test (1). Used by lb2/mlkem (2).

- `lb2/common/randombytes.h` ranks 1 by PageRank, 4 importers, 3 symbols: randombytes: Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes
- `aes.h` ranks 2 by PageRank, 3 importers, 21 symbols: #define the macros below to 1/0 to enable/disable the mode of operation.
- `cJSON.h` ranks 3 by PageRank, 2 importers, 37 symbols: cJSON: #define cJSON_Invalid (0) #define cJSON_False  (1 << 0) #define cJSON_True   (1 << 1) #define cJSON_NULL   (1 << 2) #define cJSON_Number (1 << 3) #define cJSON_String (1 << 4) #define cJSON_Array  (1 << 5) #define cJSON_Object (1...
- Hotspot `beacon.c`: 220 symbols, 34 connections (score 0.94).
- Hotspot `cJSON.c`: 125 symbols, 10 connections (score 0.37).
- Dataflow: 13 INFERRED issues (first: UNCHECKED_ALLOC in extract_shellcode).
- Key entities: file:beacon.c, file:cJSON.c, file:lb2/common/sha2.c, file:lb2/lb2.c, file:aes.c, file:cJSON.h, file:lb2/lb2.h, file:lb2/common/sha2.h
- Rating 3.0/10 = 7 x PageRank share 0.42 + 3 x risk 0.00. Internal imports: 13.

## unassigned files (`c4`, community, rating 2.3)

14 files under root (sh 7, c 4, py 3), mostly utility. Core file app.py (PageRank 0.0084, imported by 0 files): This file is part of Black Basalt Beacon. Key abstractions: api_t, vnc_ctx_t, desktop, WIN32_LEAN_AND_MEAN, CALLBACK_OUTPUT, CALLBACK_ERROR.

- `app.py` ranks 1 by PageRank, 0 importers, 0 symbols: This file is part of Black Basalt Beacon.
- `bof/desktop_vnc/desktop_vnc.c` ranks 2 by PageRank, 0 importers, 74 symbols.
- `bof/test/make_table.c` ranks 3 by PageRank, 0 importers, 2 symbols.
- Hotspot `stub.c`: 30 symbols, 6 connections (score 0.15).
- Hotspot `bof/desktop_vnc/desktop_vnc.c`: 74 symbols, 2 connections (score 0.15).
- Dataflow: 3 INFERRED issues (first: DEAD_STORE in random_challenge).
- Key entities: file:bof/desktop_vnc/desktop_vnc.c, file:stub.c, file:lb2/curve25519-donna.c, file:generate_hashs.py, file:render_template.py, file:gen_beacon.sh, file:gen_module.sh, file:bof/test/make_table.c
- Rating 2.3/10 = 7 x PageRank share 0.32 + 3 x risk 0.00. Internal imports: 0.

## lb2/common (`c3`, community, rating 1.1)

4 files under lb2/common (c 2, h 2), mostly utility. Core file lb2/common/fips202.h (PageRank 0.0239, imported by 3 files): Context for incremental API Key abstractions: shake128incctx, shake128ctx, shake256incctx, shake256ctx, sha3_256incctx, sha3_384incctx. Depends on lb2/mlkem (2). Used by lb2/mlkem (3).

- `lb2/common/fips202.h` ranks 1 by PageRank, 3 importers, 55 symbols: Context for incremental API
- `lb2/mlkem/symmetric.h` ranks 2 by PageRank, 4 importers, 13 symbols: xof_state: ifndef PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H include "fips202.h" include "params.h" include <stddef.h> include <stdint.h>
- `lb2/common/fips202.c` ranks 3 by PageRank, 0 importers, 51 symbols: Based on the public domain implementation in
- Hotspot `lb2/mlkem/symmetric.h`: 13 symbols, 10 connections (score 0.20).
- Hotspot `lb2/common/fips202.c`: 51 symbols, 6 connections (score 0.18).
- Surprising bridge: beacon.h <-> fips202.c (10 hops across communities).
- Key entities: file:lb2/common/fips202.h, file:lb2/common/fips202.c, file:lb2/mlkem/symmetric.h, file:lb2/mlkem/symmetric-shake.c, sym:lb2/common/fips202.h::FIPS202_H@2, sym:lb2/common/fips202.h::PQC_SHAKECTX_BYTES@14, sym:lb2/common/fips202.h::PQC_SHAKEINCCTX_BYTES@13, sym:lb2/common/fips202.h::SHA3_256_RATE@9
- Rating 1.1/10 = 7 x PageRank share 0.15 + 3 x risk 0.00. Internal imports: 4.
