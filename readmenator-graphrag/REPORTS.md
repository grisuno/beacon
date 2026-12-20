# GraphRAG Community Reports

Entities: 1155 | Relationships: 1643 | Communities: 3 | Themes: 2 | Text units: 1023

Query with `readmenator . ask "<question>"` (local: BM25 + Personalized PageRank; global: map-reduce over these reports) or the MCP tool `readmenator.graphrag`.

## Project overview (`root`, root, rating 7.0)

44 files in 3 communities and 2 themes. Highest-impact communities: bof/test (7.0), unassigned files (1.9), root (1.4). God nodes: beacon.h, bof/test/beacon.h, beacon.c, COFFLoader3.c, cJSON.c.

- [bof/test] rating 7.0: `bof/test/beacon.h` ranks 1 by PageRank, 15 importers, 4 symbols.
- [unassigned files] rating 1.9: `app.py` ranks 1 by PageRank, 0 importers, 0 symbols: This file is part of Black Basalt Beacon.
- [root] rating 1.4: `aes.h` ranks 1 by PageRank, 2 importers, 21 symbols: #define the macros below to 1/0 to enable/disable the mode of operation.
- Key entities: file:COFFLoader3.c, file:bof/test/sock5.c, file:bof/desktop_vnc/desktop_vnc.c, file:stub.c, file:beacon.c, file:cJSON.c
- Children: t0, t1
- Root rating = highest community rating.

## bof/test + root (`t0`, theme, rating 7.0)

Theme of 2 communities and 32 files: bof/test (26 files, rating 7.0); root (6 files, rating 1.4).

- [bof/test] `bof/test/beacon.h` ranks 1 by PageRank, 15 importers, 4 symbols.
- [bof/test] `beacon.h` ranks 2 by PageRank, 2 importers, 4 symbols.
- [root] `aes.h` ranks 1 by PageRank, 2 importers, 21 symbols: #define the macros below to 1/0 to enable/disable the mode of operation.
- [root] `cJSON.h` ranks 2 by PageRank, 2 importers, 37 symbols: cJSON: #define cJSON_Invalid (0) #define cJSON_False  (1 << 0) #define cJSON_True   (1 << 1) #define cJSON_NULL   (1 << 2) #define cJSON_Number (1 << 3) #define cJSON_String (1 << 4) #define cJSON_Array  (1 << 5) #define cJSON_Object (1...
- Key entities: file:COFFLoader3.c, file:bof/test/sock5.c, file:beacon.c, file:cJSON.c
- Children: c0, c1
- Theme rating = highest child community rating.

## unassigned files (`t1`, theme, rating 1.9)

Theme of 1 communities and 12 files: unassigned files (12 files, rating 1.9).

- [unassigned files] `app.py` ranks 1 by PageRank, 0 importers, 0 symbols: This file is part of Black Basalt Beacon.
- [unassigned files] `bof/desktop_vnc/desktop_vnc.c` ranks 2 by PageRank, 0 importers, 67 symbols.
- Key entities: file:bof/desktop_vnc/desktop_vnc.c, file:stub.c
- Children: c2
- Theme rating = highest child community rating.

## bof/test (`c0`, community, rating 7.0)

26 files under bof/test (c 20, h 6), mostly testing. Core file bof/test/beacon.h (PageRank 0.2164, imported by 15 files). Key abstractions: datap, BEACON_H, CALLBACK_OUTPUT, CALLBACK_ERROR, datap, BEACON_H. Used by root (1).

- `bof/test/beacon.h` ranks 1 by PageRank, 15 importers, 4 symbols.
- `beacon.h` ranks 2 by PageRank, 2 importers, 4 symbols.
- `bof/blister_loader/beacon.h` ranks 3 by PageRank, 1 importers, 4 symbols.
- Hotspot `COFFLoader3.c`: 259 symbols, 7 connections (score 0.53).
- Hotspot `beacon.h`: 4 symbols, 24 connections (score 0.46).
- Surprising bridge: aes.c <-> beacon.h (5 hops across communities).
- Key entities: file:COFFLoader3.c, file:bof/test/sock5.c, file:bof/test/upload.c, file:bof/blister_loader/blister_loader.c, file:bof/test/beacon.h, file:bof/test/persistsvc.c, file:bof/test/disablelog.c, file:bof/test/scan_shellcode.c
- Rating 7.0/10 = 7 x PageRank share 1.00 + 3 x risk 0.00. Internal imports: 20.

## unassigned files (`c2`, community, rating 1.9)

12 files under root (sh 7, c 3, py 2), mostly utility. Core file app.py (PageRank 0.0157, imported by 0 files): This file is part of Black Basalt Beacon. Key abstractions: api_t, vnc_ctx_t, desktop, WIN32_LEAN_AND_MEAN, CALLBACK_OUTPUT, CALLBACK_ERROR.

- `app.py` ranks 1 by PageRank, 0 importers, 0 symbols: This file is part of Black Basalt Beacon.
- `bof/desktop_vnc/desktop_vnc.c` ranks 2 by PageRank, 0 importers, 67 symbols.
- `bof/test/make_table.c` ranks 3 by PageRank, 0 importers, 2 symbols.
- Hotspot `stub.c`: 31 symbols, 6 connections (score 0.16).
- Hotspot `bof/desktop_vnc/desktop_vnc.c`: 67 symbols, 2 connections (score 0.14).
- Dataflow: 7 INFERRED issues (first: DEAD_STORE in serve_client).
- Key entities: file:bof/desktop_vnc/desktop_vnc.c, file:stub.c, file:generate_hashs.py, file:gen_module.sh, file:gen_beacon.sh, file:bof/test/make_table.c, sym:generate_hashs.py::main@553, file:gen_dll_rev.sh
- Rating 1.9/10 = 7 x PageRank share 0.28 + 3 x risk 0.00. Internal imports: 0.

## root (`c1`, community, rating 1.4)

6 files under root (c 3, h 3), mostly utility. Core file aes.h (PageRank 0.0325, imported by 2 files): #define the macros below to 1/0 to enable/disable the mode of operation. Key abstractions: AES_ctx, CBC, ECB, CTR, AES256, AES_BLOCKLEN. Depends on bof/test (1).

- `aes.h` ranks 1 by PageRank, 2 importers, 21 symbols: #define the macros below to 1/0 to enable/disable the mode of operation.
- `cJSON.h` ranks 2 by PageRank, 2 importers, 37 symbols: cJSON: #define cJSON_Invalid (0) #define cJSON_False  (1 << 0) #define cJSON_True   (1 << 1) #define cJSON_NULL   (1 << 2) #define cJSON_Number (1 << 3) #define cJSON_String (1 << 4) #define cJSON_Array  (1 << 5) #define cJSON_Object (1...
- `COFFLoader.h` ranks 3 by PageRank, 1 importers, 1 symbols.
- Hotspot `beacon.c`: 214 symbols, 32 connections (score 0.93).
- Hotspot `cJSON.c`: 125 symbols, 10 connections (score 0.38).
- Dataflow: 11 INFERRED issues (first: UNCHECKED_ALLOC in extract_shellcode).
- Surprising bridge: aes.c <-> beacon.h (5 hops across communities).
- Key entities: file:beacon.c, file:cJSON.c, file:aes.c, file:cJSON.h, file:aes.h, file:COFFLoader.h, sym:cJSON.c::print@1243, sym:cJSON.h::CJSON_CDECL@44
- Rating 1.4/10 = 7 x PageRank share 0.19 + 3 x risk 0.00. Internal imports: 5.
