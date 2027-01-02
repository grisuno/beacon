# Polyglot Codebase Knowledge Graph

> Generated offline by **readmenator**. 75 files, 1549 symbols, 237 imports. Supports C, C++, Python, Go, Rust, JS/TS, Java, C#, Shell, PHP, Dart, GDScript, Nim, ASM, Ruby, Swift, Kotlin, Scala, Lua, Elixir.
> No LLMs. No tokens. Pure static analysis. See more [here](https://github.com/grisuno/ReadMenator)

**Start here:** Statistics Dashboard for scope, God Nodes for blast radius, Architecture Reference for per-file API. Agents: prefer `readmenator-agent/INDEX.md` + `SYMBOLS.md`.

**Wiki:** prefer `readmenator-wiki/index.md` for progressive disclosure: one synthesis page per community, `connections.json` with EXTRACTED vs INFERRED confidence, `queries.md` log, `REPORT.md` audit.

**Confidence:** EXTRACTED = parsed from source, INFERRED = heuristic bridge, AMBIGUOUS = reported, never hidden. See `readmenator-wiki/REPORT.md`.

**Total Files Parsed:** 75 | **Total Symbols Extracted:** 1549 | **Total Imports:** 237
 | **Resolved Imports:** 83

<!-- ranking_model: v1.0 | weights: {ppr:0.45,auth:0.2,test:0.15,doc:0.1,fresh:0.1} | alpha:0.85 | commit:1c9eb35 | date:2026-07-18 -->


## Table of Contents

1. [Statistics Dashboard](#statistics-dashboard)
2. [Architectural Layers](#architectural-layers)
3. [Architecture Overview](#architecture-overview)
4. [Execution Flows](#execution-flows)
5. [Ranked Context](#ranked-context)
6. [God Nodes](#god-nodes)
7. [Community Analysis](#community-analysis)
8. [Surprising Connections](#surprising-connections)
9. [Suggested Questions](#suggested-questions)
10. [Force-Graph Explorer](#force-graph-explorer)
11. [Corpus Analytics](#corpus-analytics)
12. [Hotspot Analysis](#hotspot-analysis)
13. [Change Impact Analysis](#change-impact-analysis)
14. [Suggested Linting Rules](#suggested-linting-rules)
15. [Dataflow Analysis](#dataflow-analysis)
16. [Concept Graph](#concept-graph)
17. [Orphans](#orphans)
18. [Query Recipes](#query-recipes)
19. [Structural Knowledge Map](#structural-knowledge-map)
20. [UML Class Diagram](#uml-class-diagram)
21. [Code Property Graph](#code-property-graph)
22. [Architecture Reference](#architecture-reference)
    - [C (40 files)](#c-40-files)
    - [H (25 files)](#h-25-files)
    - [PY (3 files)](#py-3-files)
    - [SH (7 files)](#sh-7-files)

---

## Statistics Dashboard

| Metric | Value |
|--------|-------|
| Total Files | 75 |
| Total Symbols | 1549 |
| Total Imports | 237 |
| Call Edges | 84 |
| Inheritance Edges | 0 |
| Languages | 4 |
| Avg Symbols/File | 20.7 |
| Avg Imports/File | 3.2 |
| Resolved Imports | 83 |

### Top Files by Import Count (Fan-Out)

| File | Imports | Symbols | Language |
|------|---------|---------|----------|
| `beacon.c` | 29 | 224 | c |
| `randombytes_impl.c` | 11 | 1 | c |
| `indcpa.c` | 10 | 13 | c |
| `cJSON.c` | 9 | 125 | c |
| `kem.c` | 9 | 5 | c |
| `lb2.c` | 8 | 57 | c |
| `poly.c` | 8 | 15 | c |
| `COFFLoader3.c` | 6 | 274 | c |
| `generate_hashs.py` | 6 | 4 | py |
| `symmetric-shake.c` | 6 | 3 | c |

### Top Files by Imported-By Count (Fan-In)

| File | Imported By | Symbols | Language |
|------|-------------|---------|----------|
| `beacon.h` | 21 | 4 | h |
| `aes.h` | 3 | 21 | h |
| `cJSON.h` | 2 | 37 | h |
| `COFFLoader.h` | 1 | 4 | h |

---

## Architectural Layers

Auto-detected from path patterns, naming conventions, and imported frameworks.

| Layer | Files |
|-------|-------|
| utility | 55 |
| testing | 18 |
| presentation | 2 |

### utility

- `COFFLoader.h` (h, 4 symbols)
- `COFFLoader3.c` (c, 274 symbols)
- `aes.c` (c, 43 symbols)
- `aes.h` (h, 21 symbols)
- `app.py` (py, 0 symbols)
- `beacon.c` (c, 224 symbols)
- `beacon.h` (h, 4 symbols)
- `beacon.h` (h, 4 symbols)
- `blister_loader.c` (c, 16 symbols)
- `beacon.h` (h, 4 symbols)
- `calc.c` (c, 6 symbols)
- `desktop_vnc.c` (c, 76 symbols)
- `beacon.h` (h, 4 symbols)
- `etw.c` (c, 5 symbols)
- `beacon.h` (h, 4 symbols)
- *... and 40 more*

### testing

- `Test.c` (c, 1 symbols)
- `amsibypass.c` (c, 5 symbols)
- `beacon.h` (h, 4 symbols)
- `cmdwhoami.c` (c, 4 symbols)
- `disablelog.c` (c, 9 symbols)
- `getenv.c` (c, 2 symbols)
- `loadvnc.c` (c, 8 symbols)
- `make_table.c` (c, 2 symbols)
- `persist.c` (c, 4 symbols)
- `persistsvc.c` (c, 13 symbols)
- `scan_shellcode.c` (c, 9 symbols)
- `shellcode.c` (c, 3 symbols)
- `sock5.c` (c, 41 symbols)
- `uacbypass.c` (c, 5 symbols)
- `upload.c` (c, 41 symbols)
- *... and 3 more*

### presentation

- `api.h` (h, 9 symbols)
- `render_template.py` (py, 4 symbols)

---

## Architecture Overview

7 components stacked in 3 dependency tiers (weighted Eades-Lin-Smyth ordering: arrows point from dependent to dependency, top to bottom). Labels are import counts, thick arrows the top quartile; 0 transitively implied edges are omitted. Dashed red arrows are upward dependencies: the smallest set of imports that closes every cycle and breaks the layering. Cyan components hold entry points. Interactive version: `readmenator-apidocs/index.html#/flows`.

Upward dependencies to fix first: `lb2/common` -> `lb2/mlkem` (2 imports)

```mermaid
flowchart TB
    classDef cycle fill:#1f1530,stroke:#f472b6,color:#fce7f3,stroke-width:2px;
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    subgraph lane_0["Tier 1 - entry / orchestration"]
        direction LR
        n_c1["lb2/mlkem<br/>18 files, 147 symbols<br/>Core / utility"]:::cycle
        n_d_lb2["lb2<br/>1 files, 25 symbols<br/>Core / utility"]:::default
        n_d_bof["bof<br/>1 files, 76 symbols<br/>Core / utility"]:::default
        n_d__root_["(root)<br/>10 files, 16 symbols<br/>Core / utility"]:::entry
    end
    subgraph lane_1["Tier 2"]
        direction LR
        n_c3["lb2/common<br/>4 files, 122 symbols<br/>Core / utility"]:::cycle
        n_c2["root<br/>13 files, 646 symbols<br/>Core / utility"]:::default
    end
    subgraph lane_2["Tier 3 - foundation"]
        direction LR
        n_c0["bof/test<br/>10 files, 326 symbols<br/>Core / utility"]:::default
    end
    n_c1 ==>|"2"| n_c2
    n_c1 ==>|"3"| n_c3
    n_c2 -->|"1"| n_c0
    n_c1 <-.-|"2 upward"| n_c3
    linkStyle 3 stroke:#f87171,stroke-width:2px;
    n_c1 ~~~ n_c3
    n_c3 ~~~ n_c0
```

---

## Execution Flows

Entry points are scored from `__main__` guards, `main` functions, entry-style names and files, and call-graph sources. Each flow walks resolved calls in call-site order (depth <= 4, <= 40 steps); numbers give the call order, dashed arrows revisit an already expanded callee, red arrows are recursion. Interactive version with zoom and per-node docs: `readmenator-apidocs/index.html#/flows`.

### `cJSON.CJSON_PUBLIC`

`cJSON.c:1134`, score 13: call-graph source with 6 calls; call-graph source with 3 calls; call-graph source with 4 calls.

Call tree:

```mermaid
flowchart LR
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_cJSON_c__CJSON_PUBLIC["cJSON.CJSON_PUBLIC<br/>cJSON.c:95"]:::entry
    n_cJSON_c__CJSON_PUBLIC -.->|"recursion"| n_cJSON_c__CJSON_PUBLIC
    linkStyle 0 stroke:#f87171,stroke-width:2px;
```

### `stub.main`

`stub.c:330`, score 11: `main` in a compiled-language file; entry-style name `main`.

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_stub_c__main["stub.main<br/>=== MAIN ===<br/>stub.c:330"]:::entry
    n_stub_c__anti_analysis["stub.anti_analysis<br/>stub.c:168"]:::default
    n_stub_c__aa_flag["stub.aa_flag<br/>stub.c:158"]:::default
    n_stub_c__download_payload["stub.download_payload<br/>=== DESCARGA === WinHttp (not WinInet): WinIn...<br/>stub.c:246"]:::default
    n_stub_c__base64_decode["stub.base64_decode<br/>stub.c:236"]:::default
    n_stub_c__CryptStringToBinaryA["stub.CryptStringToBinaryA<br/>stub.c:240"]:::default
    n_stub_c__xor_data["stub.xor_data<br/>=== XOR + BASE64 ===<br/>stub.c:204"]:::default
    n_stub_c__verify_stage_sha256["stub.verify_stage_sha256<br/>stub.c:210"]:::default
    n_stub_c__selfDestruct["stub.selfDestruct<br/>stub.c:56"]:::default
    n_stub_c__main -.->|"recursion"| n_stub_c__main
    n_stub_c__main -->|"1"| n_stub_c__anti_analysis
    n_stub_c__anti_analysis -.->|"recursion"| n_stub_c__anti_analysis
    n_stub_c__anti_analysis -->|"1"| n_stub_c__aa_flag
    n_stub_c__main -->|"2"| n_stub_c__download_payload
    n_stub_c__download_payload -.->|"recursion"| n_stub_c__download_payload
    n_stub_c__main -->|"3"| n_stub_c__base64_decode
    n_stub_c__base64_decode -.->|"recursion"| n_stub_c__base64_decode
    n_stub_c__base64_decode -->|"1"| n_stub_c__CryptStringToBinaryA
    n_stub_c__CryptStringToBinaryA -.->|"recursion"| n_stub_c__CryptStringToBinaryA
    n_stub_c__main -->|"4"| n_stub_c__xor_data
    n_stub_c__xor_data -.->|"recursion"| n_stub_c__xor_data
    n_stub_c__main -->|"5"| n_stub_c__verify_stage_sha256
    n_stub_c__main -->|"6"| n_stub_c__selfDestruct
    n_stub_c__selfDestruct -.->|"recursion"| n_stub_c__selfDestruct
    linkStyle 0,2,5,7,9,11,14 stroke:#f87171,stroke-width:2px;
```

### `generate_hashs (__main__)`

`generate_hashs.py:595`, score 8: `if __name__ == "__main__"` guard.

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_generate_hashs_py___main_["generate_hashs (__main__)<br/>generate_hashs.py"]:::entry
    n_generate_hashs_py__main["generate_hashs.main<br/>generate_hashs.py:553"]:::default
    n_generate_hashs_py__generate_coff_loader["generate_hashs.generate_coff_loader<br/>generate_hashs.py:223"]:::default
    n_generate_hashs_py__djb2["generate_hashs.djb2<br/>generate_hashs.py:23"]:::default
    n_generate_hashs_py__generate_bof_test["generate_hashs.generate_bof_test<br/>generate_hashs.py:491"]:::default
    n_generate_hashs_py___main_ -->|"1"| n_generate_hashs_py__main
    n_generate_hashs_py__main -->|"1"| n_generate_hashs_py__generate_coff_loader
    n_generate_hashs_py__generate_coff_loader -->|"1"| n_generate_hashs_py__djb2
    n_generate_hashs_py__main -->|"2"| n_generate_hashs_py__generate_bof_test
```

---

## Ranked Context

Files ranked by composite score for the current query context. The ranking combines Personalized PageRank (query relevance), global authority, test coverage, documentation coverage, and code freshness. Model: v1.0.

| Rank | File | Composite | PPR | Authority | Test | Doc |
|------|------|-----------|-----|-----------|------|-----|
| 1 | `gen_dll_rev.sh` | 0.2000 | 0.0000 | 0.0000 | 0.00 | 2.00 |
| 2 | `gen_dll_ss.sh` | 0.2000 | 0.0000 | 0.0000 | 0.00 | 2.00 |
| 3 | `gen_key.sh` | 0.2000 | 0.0000 | 0.0000 | 0.00 | 2.00 |
| 4 | `gen_module.sh` | 0.1500 | 0.0000 | 0.0000 | 0.00 | 1.50 |
| 5 | `kem.c` | 0.1062 | 0.0095 | 0.0095 | 0.00 | 1.00 |
| 6 | `poly.c` | 0.1062 | 0.0095 | 0.0095 | 0.00 | 1.00 |
| 7 | `polyvec.c` | 0.1062 | 0.0095 | 0.0095 | 0.00 | 1.00 |
| 8 | `reduce.c` | 0.1062 | 0.0095 | 0.0095 | 0.00 | 1.00 |
| 9 | `symmetric-shake.c` | 0.1062 | 0.0095 | 0.0095 | 0.00 | 1.00 |
| 10 | `verify.c` | 0.1062 | 0.0095 | 0.0095 | 0.00 | 1.00 |

---

## God Nodes

Most architecturally central files ranked by combined import/export degree and symbol richness.

| File | Score | Connections | PageRank |
|------|-------|-------------|----------|
| `beacon.h` | 42.4 | | 0.0000 |
| `params.h` | 35.9 | | 0.0000 |
| `beacon.c` | 32.4 | | 0.0000 |
| `beacon.h` | 30.4 | | 0.0000 |
| `COFFLoader3.c` | 29.4 | | 0.0000 |
| `lb2.c` | 15.7 | | 0.0000 |
| `poly.c` | 15.5 | | 0.0095 |
| `indcpa.c` | 15.3 | | 0.0000 |
| `cJSON.c` | 14.5 | | 0.0000 |
| `poly.h` | 13.7 | | 0.0000 |

---

## Community Analysis

Files grouped by import-based community detection. Cohesion measures how tightly connected each community is internally.

### bof/test (Cohesion: 0.97)

**26 files** in this community:

- `COFFLoader3.c` (c, 274 symbols)
- `beacon.h` (h, 4 symbols)
- `beacon.h` (h, 4 symbols)
- `blister_loader.c` (c, 16 symbols)
- `beacon.h` (h, 4 symbols)
- `calc.c` (c, 6 symbols)
- `beacon.h` (h, 4 symbols)
- `etw.c` (c, 5 symbols)
- `Test.c` (c, 1 symbols)
- `amsibypass.c` (c, 5 symbols)
- `beacon.h` (h, 4 symbols)
- `cmdwhoami.c` (c, 4 symbols)
- `disablelog.c` (c, 9 symbols)
- `getenv.c` (c, 2 symbols)
- `loadvnc.c` (c, 8 symbols)
- `persist.c` (c, 4 symbols)
- `persistsvc.c` (c, 13 symbols)
- `scan_shellcode.c` (c, 9 symbols)
- `shellcode.c` (c, 3 symbols)
- `sock5.c` (c, 41 symbols)
- ... and 6 more files

### lb2/mlkem (Cohesion: 0.84)

**18 files** in this community:

- `compat.h` (h, 10 symbols)
- `cbd.c` (c, 4 symbols)
- `cbd.h` (h, 3 symbols)
- `indcpa.c` (c, 13 symbols)
- `indcpa.h` (h, 5 symbols)
- `kem.c` (c, 5 symbols)
- `kem.h` (h, 11 symbols)
- `ntt.c` (c, 6 symbols)
- `ntt.h` (h, 5 symbols)
- `params.h` (h, 19 symbols)
- `poly.c` (c, 15 symbols)
- `poly.h` (h, 17 symbols)
- `polyvec.c` (c, 9 symbols)
- `polyvec.h` (h, 11 symbols)
- `reduce.c` (c, 2 symbols)
- `reduce.h` (h, 5 symbols)
- `verify.c` (c, 3 symbols)
- `verify.h` (h, 4 symbols)

### root (Cohesion: 0.81)

**13 files** in this community:

- `COFFLoader.h` (h, 4 symbols)
- `aes.c` (c, 43 symbols)
- `aes.h` (h, 21 symbols)
- `beacon.c` (c, 224 symbols)
- `cJSON.c` (c, 125 symbols)
- `cJSON.h` (h, 37 symbols)
- `randombytes.h` (h, 3 symbols)
- `sha2.c` (c, 49 symbols)
- `sha2.h` (h, 31 symbols)
- `lb2.c` (c, 57 symbols)
- `lb2.h` (h, 42 symbols)
- `api.h` (h, 9 symbols)
- `randombytes_impl.c` (c, 1 symbols)

### lb2/common (Cohesion: 0.44)

**4 files** in this community:

- `fips202.c` (c, 51 symbols)
- `fips202.h` (h, 55 symbols)
- `symmetric-shake.c` (c, 3 symbols)
- `symmetric.h` (h, 13 symbols)

---

## Surprising Connections

Files in different communities connected through 3+ indirect hops.

- `beacon.h` <-> `compat.h` (10 hops, across 3 communities)
- `beacon.h` <-> `fips202.c` (10 hops, across 4 communities)
- `beacon.h` <-> `compat.h` (10 hops, across 3 communities)
- `beacon.h` <-> `fips202.c` (10 hops, across 4 communities)
- `beacon.h` <-> `compat.h` (10 hops, across 3 communities)

---

## Suggested Questions

Auto-generated exploration prompts based on graph structure:

- What does beacon.h depend on, and what depends on it? (21 connections)
- What does params.h depend on, and what depends on it? (17 connections)
- What does beacon.c depend on, and what depends on it? (5 connections)
- How are the 26 files in 'bof/test' related to each other?
- Why are beacon.h and compat.h connected through 10 hops across 3 communities?

---

## Force-Graph Explorer

Heterogeneous explorer payload (files, communities, layers, externals) rendered with force-graph physics, stable family colors, log2 node sizing, and convex-hull community overlays. Open `readmenator-maps/graph-force.html` (linked from the maps gallery) or run `explorer`.

- Nodes: 128 (community: 4, external: 46, file: 75, layer: 3)
- Edges: 400

---

## Corpus Analytics

Attribution funnel and distributions for the explorer dashboard.

- Files: 75 | With symbols: 72 | Attributed: 61 | God nodes: 10 | Symbols: 1549

- Layer `utility`: 55 files
- Layer `testing`: 18 files
- Layer `presentation`: 2 files

- Language `c`: 40 files
- Language `h`: 25 files
- Language `sh`: 7 files
- Language `py`: 3 files

---

## Hotspot Analysis

Files ranked by combined complexity (symbol count) and centrality (connection count). High-scoring files are architecturally critical and may need refactoring attention.

| File | Complexity | Centrality | Combined | Symbols | Connections |
|------|-----------|------------|----------|---------|-------------|
| `gen_dll_rev.sh` | 0.004 | 0.000 | 0.002 | 1 | 0 |
| `gen_dll_ss.sh` | 0.004 | 0.000 | 0.002 | 1 | 0 |
| `gen_key.sh` | 0.004 | 0.000 | 0.002 | 1 | 0 |
| `gen_module.sh` | 0.007 | 0.000 | 0.003 | 2 | 0 |
| `kem.c` | 0.018 | 0.441 | 0.272 | 5 | 15 |
| `poly.c` | 0.055 | 0.441 | 0.287 | 15 | 15 |
| `polyvec.c` | 0.033 | 0.206 | 0.137 | 9 | 7 |
| `reduce.c` | 0.007 | 0.147 | 0.091 | 2 | 5 |
| `symmetric-shake.c` | 0.011 | 0.265 | 0.163 | 3 | 9 |
| `verify.c` | 0.011 | 0.176 | 0.110 | 3 | 6 |
| `beacon.c` | 0.818 | 1.000 | 0.927 | 224 | 34 |
| `COFFLoader3.c` | 1.000 | 0.206 | 0.523 | 274 | 7 |
| `beacon.h` | 0.015 | 0.706 | 0.429 | 4 | 24 |
| `cJSON.c` | 0.456 | 0.294 | 0.359 | 125 | 10 |
| `params.h` | 0.069 | 0.500 | 0.328 | 19 | 17 |

---

## Dataflow Analysis

Procedural intra-function dataflow findings (zero tokens, regex-based heuristics, all INFERRED). Each lead is grounded at file:line for manual review.

**18 findings** (DEAD_STORE: 8, UNCHECKED_ALLOC: 9, UNINIT_USE: 1).

| File | Function | Line | Kind | Variable | Description |
|------|----------|------|------|----------|-------------|
| `beacon.c` | `extract_shellcode` | 1995 | `UNCHECKED_ALLOC` | `sc` | Result of allocator stored in `sc` is never checked against NULL. |
| `beacon.c` | `ReverseShell` | 2119 | `UNCHECKED_ALLOC` | `s` | Result of allocator stored in `s` is never checked against NULL. |
| `beacon.c` | `tcp_probe_alive` | 2396 | `UNCHECKED_ALLOC` | `s` | Result of allocator stored in `s` is never checked against NULL. |
| `beacon.c` | `proxy_thread` | 2555 | `UNCHECKED_ALLOC` | `server` | Result of allocator stored in `server` is never checked against NULL. |
| `beacon.c` | `startProxy` | 2735 | `UNCHECKED_ALLOC` | `listenSock` | Result of allocator stored in `listenSock` is never checked against NULL. |
| `beacon.c` | `socks_client_thread` | 2997 | `UNCHECKED_ALLOC` | `server` | Result of allocator stored in `server` is never checked against NULL. |
| `beacon.c` | `startSocks` | 3080 | `UNCHECKED_ALLOC` | `listenSock` | Result of allocator stored in `listenSock` is never checked against NULL. |
| `beacon.c` | `executeUACBypass` | 4601 | `DEAD_STORE` | `maliciousCmd` | `maliciousCmd` assigned at line 4601 but never read afterwards. |
| `beacon.c` | `scanPort` | 4652 | `UNCHECKED_ALLOC` | `s` | Result of allocator stored in `s` is never checked against NULL. |
| `bof/desktop_vnc/desktop_vnc.c` | `random_challenge` | 677 | `DEAD_STORE` | `adv` | `adv` assigned at line 677 but never read afterwards. |
| `bof/desktop_vnc/desktop_vnc.c` | `serve_client` | 978 | `DEAD_STORE` | `do_ioctl` | `do_ioctl` assigned at line 978 but never read afterwards. |
| `cJSON.c` | `print_array` | 1654 | `DEAD_STORE` | `output_pointer` | `output_pointer` assigned at line 1654 but never read afterwards. |
| `cJSON.c` | `print_object` | 1887 | `DEAD_STORE` | `output_pointer` | `output_pointer` assigned at line 1887 but never read afterwards. |
| `gen_beacon.sh` | `show_help` | 206 | `UNCHECKED_ALLOC` | `aa` | Result of allocator stored in `aa` is never checked against NULL. |
| `lb2/lb2.c` | `server_auth_tag` | 358 | `UNINIT_USE` | `key` | `key` may be read before initialization (declared line 356). |
| `lb2/lb2.c` | `derive_session_keys` | 385 | `DEAD_STORE` | `o` | `o` assigned at line 385 but never read afterwards. |
| `lb2/lb2.c` | `derive_session_keys` | 402 | `DEAD_STORE` | `io` | `io` assigned at line 402 but never read afterwards. |
| `lb2/mlkem/indcpa.c` | `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` | 274 | `DEAD_STORE` | `nonce` | `nonce` assigned at line 274 but never read afterwards. |

---

## Concept Graph

Semantic second-brain layer: nouns are concept nodes, verbs are edges. Each noun maps atomically to a file set (EXTRACTED); each verb aggregates structural imports, calls, and inherits into consumes, invokes, extends, depends_on, or bridges (INFERRED).

**50 concepts, 100 relations.**

| Concept | Files | Mentions |
|---------|-------|----------|
| `lb2` | 31 | 108 |
| `bof` | 30 | 71 |
| `output` | 23 | 241 |
| `pqclean` | 23 | 170 |
| `get` | 23 | 106 |
| `clean` | 21 | 163 |
| `bytes` | 21 | 111 |
| `mlkem` | 21 | 23 |
| `imp` | 20 | 310 |
| `mlkem768` | 20 | 162 |
| `load` | 19 | 24 |
| `name` | 18 | 89 |
| `address` | 18 | 18 |
| `const` | 16 | 169 |
| `function` | 16 | 63 |
| `proc` | 16 | 17 |
| `key` | 15 | 72 |
| `library` | 15 | 17 |
| `input` | 14 | 172 |
| `beacon` | 14 | 46 |
| `handle` | 13 | 29 |
| `error` | 13 | 18 |
| `pointer` | 12 | 161 |
| `size` | 12 | 117 |
| `define` | 12 | 38 |
| `close` | 12 | 20 |
| `uint8` | 11 | 182 |
| `arguments` | 11 | 72 |
| `array` | 11 | 65 |
| `description` | 10 | 70 |

### Verb Edges

| Source | Verb | Target | Strength | Evidence |
|--------|------|--------|----------|----------|
| `clean` | `depends_on` | `lb2` | 1.00 | 10 |
| `lb2` | `depends_on` | `pqclean` | 1.00 | 10 |
| `pqclean` | `depends_on` | `lb2` | 1.00 | 10 |
| `mlkem` | `depends_on` | `lb2` | 0.98 | 10 |
| `mlkem768` | `depends_on` | `lb2` | 0.98 | 10 |
| `clean` | `depends_on` | `pqclean` | 0.94 | 10 |
| `lb2` | `depends_on` | `mlkem` | 0.94 | 10 |
| `mlkem` | `depends_on` | `pqclean` | 0.94 | 10 |
| `mlkem768` | `depends_on` | `pqclean` | 0.94 | 10 |
| `clean` | `depends_on` | `mlkem` | 0.90 | 10 |
| `lb2` | `depends_on` | `clean` | 0.90 | 10 |
| `lb2` | `depends_on` | `mlkem768` | 0.90 | 10 |
| `clean` | `depends_on` | `mlkem768` | 0.88 | 10 |
| `mlkem` | `depends_on` | `clean` | 0.88 | 10 |
| `mlkem` | `depends_on` | `mlkem768` | 0.88 | 10 |
| `mlkem768` | `depends_on` | `clean` | 0.88 | 10 |
| `mlkem768` | `depends_on` | `mlkem` | 0.88 | 10 |
| `pqclean` | `depends_on` | `clean` | 0.88 | 10 |
| `pqclean` | `depends_on` | `mlkem` | 0.88 | 10 |
| `pqclean` | `depends_on` | `mlkem768` | 0.88 | 10 |
| `const` | `depends_on` | `lb2` | 0.80 | 10 |
| `name` | `depends_on` | `lb2` | 0.76 | 10 |
| `arguments` | `depends_on` | `lb2` | 0.73 | 10 |
| `description` | `depends_on` | `lb2` | 0.73 | 10 |
| `input` | `depends_on` | `lb2` | 0.73 | 10 |
| `arguments` | `depends_on` | `pqclean` | 0.69 | 10 |
| `const` | `depends_on` | `pqclean` | 0.69 | 10 |
| `description` | `depends_on` | `pqclean` | 0.69 | 10 |
| `input` | `depends_on` | `pqclean` | 0.69 | 10 |
| `name` | `depends_on` | `pqclean` | 0.69 | 10 |

### Dialectic Prompts

- Thesis: `address` centralizes 18 files; Antithesis: `bof` pulls 30 files with 17 shared (Jaccard 0.55); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `close` pulls 12 files with 10 shared (Jaccard 0.50); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `direct` pulls 9 files with 9 shared (Jaccard 0.50); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `function` pulls 16 files with 11 shared (Jaccard 0.48); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `get` pulls 23 files with 18 shared (Jaccard 0.78); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `handle` pulls 13 files with 13 shared (Jaccard 0.72); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `imp` pulls 20 files with 16 shared (Jaccard 0.73); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `imports` pulls 10 files with 9 shared (Jaccard 0.47); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `library` pulls 15 files with 15 shared (Jaccard 0.83); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `load` pulls 19 files with 16 shared (Jaccard 0.76); Synthesis: should they merge, split by layer, or keep `bridges` explicit?

---

## Change Impact Analysis

Files sorted by how many other files would be affected if they changed. High-impact files should be changed with caution.

| File | Direct Dependents | Transitive Dependents | Total Impact |
|------|------------------|----------------------|--------------|
| `params.h` | 17 | 1 | 18 |
| `beacon.h` | 15 | 0 | 15 |
| `poly.h` | 5 | 3 | 8 |
| `fips202.h` | 3 | 3 | 6 |
| `randombytes.h` | 4 | 0 | 4 |
| `polyvec.h` | 3 | 1 | 4 |
| `symmetric.h` | 4 | 0 | 4 |
| `aes.h` | 3 | 0 | 3 |
| `ntt.h` | 3 | 0 | 3 |
| `reduce.h` | 3 | 0 | 3 |
| `verify.h` | 3 | 0 | 3 |
| `beacon.h` | 2 | 0 | 2 |
| `cJSON.h` | 2 | 0 | 2 |
| `sha2.h` | 2 | 0 | 2 |
| `lb2.h` | 2 | 0 | 2 |

---

## Suggested Linting Rules

Automatically suggested linting and security rules based on patterns detected in the codebase. These can be exported as Semgrep rules using the `--export-rules` flag.

| Rule ID | Severity | Description | Language | Matches |
|---------|----------|-------------|----------|---------|
| `RM001` | info | Large number of functions in h: 145 total | h | 145 |
| `RM002` | info | Large number of functions in c: 609 total | c | 609 |
| `RM003` | info | Large number of functions in py: 8 total | py | 8 |
| `RM004` | info | Large number of functions in sh: 8 total | sh | 8 |
| `RM005` | info | Print statement found (consider logging instead) | python | 24 |

---

## Orphans

Files with no documentation or low connectivity. These are candidates for documentation investment or cleanup.

- `COFFLoader.h` (4 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `blister_loader.c` (16 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `desktop_vnc.c` (76 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `Test.c` (1 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `cmdwhoami.c` (4 symbols, no doc)
- `disablelog.c` (9 symbols, no doc)
- `getenv.c` (2 symbols, no doc)
- `make_table.c` (2 symbols, no doc)
- `persist.c` (4 symbols, no doc)
- `shellcode.c` (3 symbols, no doc)
- `winver.c` (2 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `install.sh` (0 symbols, no doc)
- `lb2.h` (42 symbols, no doc)
- `api.h` (9 symbols, no doc)
- *... and 8 more*

---

## Query Recipes

Example queries you can run against this knowledge base using the ranking engine:

```
# Find files most relevant to a concept
readmenator query "Where is the import resolver implemented?"

# Rank files by relevance to a topic
readmenator query "How does documentation generation work?"

# Explain why a file ranks highly
readmenator query "explain readmenator/_documentation.py"

# Trace dependency paths with ranked context
readmenator query "path from CLI to exporter"
```

The ranking model uses the following signals:

- **Personalized PageRank** (45% weight): query-specific relevance via seed propagation
- **Global Authority** (20% weight): structural importance via standard PageRank
- **Test Coverage** (15% weight): fraction of symbols referenced in test files
- **Doc Coverage** (10% weight): presence of docstrings and file-level docs
- **Freshness** (10% weight): recent modification activity

Results include score decomposition and justification paths for each ranked item.

---

## Structural Knowledge Map

> **Note:** The visual graph below has been intelligently pruned to the top 300 most relevant nodes to prevent rendering crashes. Full details of all files are documented in the Architecture Reference.

```mermaid
graph LR
    classDef mod fill:#1e1e1e,stroke:#ff6666,stroke-width:2px,color:#fff;
    classDef cls fill:#2d2d2d,stroke:#4ec9b0,stroke-width:2px,color:#fff;
    classDef fn fill:#333,stroke:#dcdcaa,stroke-width:1px,color:#dcdcaa;
    classDef ext fill:#111,stroke:#666,stroke-dasharray:5 5,color:#aaa;
    subgraph community_2 ["root"]
    beacon_c["beacon.c (c)"]
    class beacon_c mod;
    beacon_c__UNICODE_STRING["_UNICODE_STRING"]
    class beacon_c__UNICODE_STRING cls;
    beacon_c --> beacon_c__UNICODE_STRING
    beacon_c__OBJECT_ATTRIBUTES["_OBJECT_ATTRIBUTES"]
    class beacon_c__OBJECT_ATTRIBUTES cls;
    beacon_c --> beacon_c__OBJECT_ATTRIBUTES
    beacon_c__IO_STATUS_BLOCK["_IO_STATUS_BLOCK"]
    class beacon_c__IO_STATUS_BLOCK cls;
    beacon_c --> beacon_c__IO_STATUS_BLOCK
    beacon_c__PROCESS_BASIC_INFORMATION["_PROCESS_BASIC_INFORMATION"]
    class beacon_c__PROCESS_BASIC_INFORMATION cls;
    beacon_c --> beacon_c__PROCESS_BASIC_INFORMATION
    beacon_c__LDR_DATA_TABLE_ENTRY["_LDR_DATA_TABLE_ENTRY"]
    class beacon_c__LDR_DATA_TABLE_ENTRY cls;
    beacon_c --> beacon_c__LDR_DATA_TABLE_ENTRY
    end
    subgraph community_1 ["lb2/mlkem"]
    lb2_mlkem_indcpa_c["indcpa.c (c)"]
    class lb2_mlkem_indcpa_c mod;
    lb2_mlkem_poly_c["poly.c (c)"]
    class lb2_mlkem_poly_c mod;
    lb2_mlkem_kem_c["kem.c (c)"]
    class lb2_mlkem_kem_c mod;
    lb2_lb2_c["lb2.c (c)"]
    class lb2_lb2_c mod;
    lb2_randombytes_impl_c["randombytes_impl.c (c)"]
    class lb2_randombytes_impl_c mod;
    cJSON_c["cJSON.c (c)"]
    class cJSON_c mod;
    end
    subgraph community_3 ["lb2/common"]
    lb2_mlkem_symmetric_shake_c["symmetric-shake.c (c)"]
    class lb2_mlkem_symmetric_shake_c mod;
    end
    subgraph community_0 ["bof/test"]
    COFFLoader3_c["COFFLoader3.c (c)"]
    class COFFLoader3_c mod;
    lb2_mlkem_polyvec_c["polyvec.c (c)"]
    class lb2_mlkem_polyvec_c mod;
    lb2_mlkem_ntt_c["ntt.c (c)"]
    class lb2_mlkem_ntt_c mod;
    lb2_common_fips202_c["fips202.c (c)"]
    class lb2_common_fips202_c mod;
    lb2_common_sha2_c["sha2.c (c)"]
    class lb2_common_sha2_c mod;
    stub_c["stub.c (c)"]
    class stub_c mod;
    lb2_mlkem_symmetric_h["symmetric.h (h)"]
    class lb2_mlkem_symmetric_h mod;
    bof_test_disablelog_c["disablelog.c (c)"]
    class bof_test_disablelog_c mod;
    generate_hashs_py["generate_hashs.py (py)"]
    class generate_hashs_py mod;
    lb2_mlkem_verify_c["verify.c (c)"]
    class lb2_mlkem_verify_c mod;
    lb2_mlkem_polyvec_h["polyvec.h (h)"]
    class lb2_mlkem_polyvec_h mod;
    lb2_mlkem_indcpa_h["indcpa.h (h)"]
    class lb2_mlkem_indcpa_h mod;
    lb2_mlkem_cbd_c["cbd.c (c)"]
    class lb2_mlkem_cbd_c mod;
    render_template_py["render_template.py (py)"]
    class render_template_py mod;
    lb2_mlkem_cbd_h["cbd.h (h)"]
    class lb2_mlkem_cbd_h mod;
    lb2_mlkem_reduce_c["reduce.c (c)"]
    class lb2_mlkem_reduce_c mod;
    bof_test_scan_shellcode_c["scan_shellcode.c (c)"]
    class bof_test_scan_shellcode_c mod;
    bof_test_vncrelay_c["vncrelay.c (c)"]
    class bof_test_vncrelay_c mod;
    lb2_mlkem_verify_h["verify.h (h)"]
    class lb2_mlkem_verify_h mod;
    aes_c["aes.c (c)"]
    class aes_c mod;
    bof_test_sock5_c["sock5.c (c)"]
    class bof_test_sock5_c mod;
    bof_test_upload_c["upload.c (c)"]
    class bof_test_upload_c mod;
    lb2_mlkem_poly_h["poly.h (h)"]
    class lb2_mlkem_poly_h mod;
    bof_blister_loader_blister_loader_c["blister_loader.c (c)"]
    class bof_blister_loader_blister_loader_c mod;
    bof_test_persistsvc_c["persistsvc.c (c)"]
    class bof_test_persistsvc_c mod;
    lb2_mlkem_kem_h["kem.h (h)"]
    class lb2_mlkem_kem_h mod;
    bof_test_loadvnc_c["loadvnc.c (c)"]
    class bof_test_loadvnc_c mod;
    bof_calc_calc_c["calc.c (c)"]
    class bof_calc_calc_c mod;
    bof_etw_etw_c["etw.c (c)"]
    class bof_etw_etw_c mod;
    bof_test_amsibypass_c["amsibypass.c (c)"]
    class bof_test_amsibypass_c mod;
    bof_test_uacbypass_c["uacbypass.c (c)"]
    class bof_test_uacbypass_c mod;
    bof_whoami_whoami_c["whoami.c (c)"]
    class bof_whoami_whoami_c mod;
    lb2_mlkem_ntt_h["ntt.h (h)"]
    class lb2_mlkem_ntt_h mod;
    lb2_mlkem_reduce_h["reduce.h (h)"]
    class lb2_mlkem_reduce_h mod;
    bof_test_cmdwhoami_c["cmdwhoami.c (c)"]
    class bof_test_cmdwhoami_c mod;
    bof_test_persist_c["persist.c (c)"]
    class bof_test_persist_c mod;
    bof_test_shellcode_c["shellcode.c (c)"]
    class bof_test_shellcode_c mod;
    lb2_common_randombytes_h["randombytes.h (h)"]
    class lb2_common_randombytes_h mod;
    bof_test_getenv_c["getenv.c (c)"]
    class bof_test_getenv_c mod;
    bof_test_winver_c["winver.c (c)"]
    class bof_test_winver_c mod;
    bof_desktop_vnc_desktop_vnc_c["desktop_vnc.c (c)"]
    class bof_desktop_vnc_desktop_vnc_c mod;
    lb2_common_fips202_h["fips202.h (h)"]
    class lb2_common_fips202_h mod;
    lb2_lb2_h["lb2.h (h)"]
    class lb2_lb2_h mod;
    lb2_common_sha2_h["sha2.h (h)"]
    class lb2_common_sha2_h mod;
    lb2_curve25519_donna_c["curve25519-donna.c (c)"]
    class lb2_curve25519_donna_c mod;
    aes_h["aes.h (h)"]
    class aes_h mod;
    bof_test_make_table_c["make_table.c (c)"]
    class bof_test_make_table_c mod;
    bof_test_Test_c["Test.c (c)"]
    class bof_test_Test_c mod;
    cJSON_h["cJSON.h (h)"]
    class cJSON_h mod;
    lb2_common_compat_h["compat.h (h)"]
    class lb2_common_compat_h mod;
    lb2_mlkem_api_h["api.h (h)"]
    class lb2_mlkem_api_h mod;
    COFFLoader_h["COFFLoader.h (h)"]
    class COFFLoader_h mod;
    beacon_h["beacon.h (h)"]
    class beacon_h mod;
    bof_blister_loader_beacon_h["beacon.h (h)"]
    class bof_blister_loader_beacon_h mod;
    bof_calc_beacon_h["beacon.h (h)"]
    class bof_calc_beacon_h mod;
    bof_etw_beacon_h["beacon.h (h)"]
    class bof_etw_beacon_h mod;
    bof_test_beacon_h["beacon.h (h)"]
    class bof_test_beacon_h mod;
    bof_whoami_beacon_h["beacon.h (h)"]
    class bof_whoami_beacon_h mod;
    app_py["app.py (py)"]
    class app_py mod;
    lb2_mlkem_params_h["params.h (h)"]
    class lb2_mlkem_params_h mod;
    gen_beacon_sh["gen_beacon.sh (sh)"]
    class gen_beacon_sh mod;
    gen_module_sh["gen_module.sh (sh)"]
    class gen_module_sh mod;
    gen_dll_rev_sh["gen_dll_rev.sh (sh)"]
    class gen_dll_rev_sh mod;
    gen_dll_ss_sh["gen_dll_ss.sh (sh)"]
    class gen_dll_ss_sh mod;
    gen_key_sh["gen_key.sh (sh)"]
    class gen_key_sh mod;
    gen_dll_sh["gen_dll.sh (sh)"]
    class gen_dll_sh mod;
    install_sh["install.sh (sh)"]
    class install_sh mod;
    end
    beacon_c ~~~ lb2_common_randombytes_h
    lb2_lb2_c ~~~ lb2_lb2_h
    lb2_randombytes_impl_c ~~~ lb2_common_sha2_h
    cJSON_c ~~~ aes_h
    lb2_common_sha2_c ~~~ cJSON_h
    aes_c ~~~ lb2_mlkem_api_h
    lb2_common_randombytes_h ~~~ COFFLoader_h
    lb2_mlkem_indcpa_c ~~~ lb2_mlkem_polyvec_h
    lb2_mlkem_poly_c ~~~ lb2_mlkem_indcpa_h
    lb2_mlkem_kem_c ~~~ lb2_mlkem_cbd_c
    lb2_mlkem_polyvec_c ~~~ lb2_mlkem_cbd_h
    lb2_mlkem_ntt_c ~~~ lb2_mlkem_reduce_c
    lb2_mlkem_verify_c ~~~ lb2_mlkem_verify_h
    lb2_mlkem_polyvec_h ~~~ lb2_mlkem_poly_h
    lb2_mlkem_indcpa_h ~~~ lb2_mlkem_kem_h
    lb2_mlkem_cbd_c ~~~ lb2_mlkem_ntt_h
    lb2_mlkem_cbd_h ~~~ lb2_mlkem_reduce_h
    lb2_mlkem_reduce_c ~~~ lb2_common_compat_h
    lb2_mlkem_verify_h ~~~ lb2_mlkem_params_h
    COFFLoader3_c ~~~ bof_blister_loader_blister_loader_c
    bof_test_disablelog_c ~~~ bof_test_persistsvc_c
    bof_test_scan_shellcode_c ~~~ bof_test_loadvnc_c
    bof_test_vncrelay_c ~~~ bof_calc_calc_c
    bof_test_sock5_c ~~~ bof_etw_etw_c
    bof_test_upload_c ~~~ bof_test_amsibypass_c
    bof_blister_loader_blister_loader_c ~~~ bof_test_uacbypass_c
    bof_test_persistsvc_c ~~~ bof_whoami_whoami_c
    bof_test_loadvnc_c ~~~ bof_test_cmdwhoami_c
    bof_calc_calc_c ~~~ bof_test_persist_c
    bof_etw_etw_c ~~~ bof_test_shellcode_c
    bof_test_amsibypass_c ~~~ bof_test_getenv_c
    bof_test_uacbypass_c ~~~ bof_test_winver_c
    bof_whoami_whoami_c ~~~ bof_test_Test_c
    bof_test_cmdwhoami_c ~~~ beacon_h
    bof_test_persist_c ~~~ bof_blister_loader_beacon_h
    bof_test_shellcode_c ~~~ bof_calc_beacon_h
    bof_test_getenv_c ~~~ bof_etw_beacon_h
    bof_test_winver_c ~~~ bof_test_beacon_h
    bof_test_Test_c ~~~ bof_whoami_beacon_h
    stub_c ~~~ app_py
    generate_hashs_py ~~~ gen_beacon_sh
    render_template_py ~~~ gen_module_sh
    bof_desktop_vnc_desktop_vnc_c ~~~ gen_dll_rev_sh
    lb2_curve25519_donna_c ~~~ gen_dll_ss_sh
    bof_test_make_table_c ~~~ gen_key_sh
    app_py ~~~ gen_dll_sh
    gen_beacon_sh ~~~ install_sh
    COFFLoader3_c -- resolved_imports --> beacon_h
    aes_c -- resolved_imports --> aes_h
    beacon_c -- resolved_imports --> aes_h
    beacon_c -- resolved_imports --> cJSON_h
    beacon_c -- resolved_imports --> beacon_h
    beacon_c -- resolved_imports --> COFFLoader_h
    beacon_c -- resolved_imports --> lb2_lb2_h
    bof_blister_loader_blister_loader_c -- resolved_imports --> bof_blister_loader_beacon_h
    bof_calc_calc_c -- resolved_imports --> bof_calc_beacon_h
    bof_etw_etw_c -- resolved_imports --> bof_etw_beacon_h
    bof_test_Test_c -- resolved_imports --> bof_test_beacon_h
    bof_test_amsibypass_c -- resolved_imports --> bof_test_beacon_h
    bof_test_cmdwhoami_c -- resolved_imports --> bof_test_beacon_h
    bof_test_disablelog_c -- resolved_imports --> bof_test_beacon_h
    bof_test_getenv_c -- resolved_imports --> bof_test_beacon_h
    bof_test_loadvnc_c -- resolved_imports --> bof_test_beacon_h
    bof_test_persist_c -- resolved_imports --> bof_test_beacon_h
    bof_test_persistsvc_c -- resolved_imports --> bof_test_beacon_h
    bof_test_scan_shellcode_c -- resolved_imports --> bof_test_beacon_h
    bof_test_shellcode_c -- resolved_imports --> bof_test_beacon_h
    bof_test_sock5_c -- resolved_imports --> bof_test_beacon_h
    bof_test_uacbypass_c -- resolved_imports --> bof_test_beacon_h
    bof_test_upload_c -- resolved_imports --> bof_test_beacon_h
    bof_test_vncrelay_c -- resolved_imports --> bof_test_beacon_h
    bof_test_winver_c -- resolved_imports --> bof_test_beacon_h
    bof_whoami_whoami_c -- resolved_imports --> bof_whoami_beacon_h
    cJSON_c -- resolved_imports --> cJSON_h
    lb2_common_fips202_c -- resolved_imports --> lb2_common_fips202_h
    lb2_common_sha2_c -- resolved_imports --> lb2_common_sha2_h
    lb2_lb2_c -- resolved_imports --> lb2_lb2_h
    lb2_lb2_c -- resolved_imports --> lb2_mlkem_api_h
    lb2_lb2_c -- resolved_imports --> lb2_common_sha2_h
    lb2_lb2_c -- resolved_imports --> lb2_common_randombytes_h
    lb2_lb2_c -- resolved_imports --> aes_h
    lb2_mlkem_cbd_c -- resolved_imports --> lb2_mlkem_cbd_h
    lb2_mlkem_cbd_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_cbd_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_cbd_h -- resolved_imports --> lb2_mlkem_poly_h
    lb2_mlkem_indcpa_c -- resolved_imports --> lb2_mlkem_indcpa_h
    lb2_mlkem_indcpa_c -- resolved_imports --> lb2_mlkem_ntt_h
    lb2_mlkem_indcpa_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_indcpa_c -- resolved_imports --> lb2_mlkem_poly_h
    lb2_mlkem_indcpa_c -- resolved_imports --> lb2_mlkem_polyvec_h
    lb2_mlkem_indcpa_c -- resolved_imports --> lb2_common_randombytes_h
    lb2_mlkem_indcpa_c -- resolved_imports --> lb2_mlkem_symmetric_h
    lb2_mlkem_indcpa_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_indcpa_h -- resolved_imports --> lb2_mlkem_polyvec_h
    lb2_mlkem_kem_c -- resolved_imports --> lb2_mlkem_indcpa_h
    lb2_mlkem_kem_c -- resolved_imports --> lb2_mlkem_kem_h
    lb2_mlkem_kem_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_kem_c -- resolved_imports --> lb2_common_randombytes_h
    lb2_mlkem_kem_c -- resolved_imports --> lb2_mlkem_symmetric_h
    lb2_mlkem_kem_c -- resolved_imports --> lb2_mlkem_verify_h
    lb2_mlkem_kem_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_ntt_c -- resolved_imports --> lb2_mlkem_ntt_h
    lb2_mlkem_ntt_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_ntt_c -- resolved_imports --> lb2_mlkem_reduce_h
    lb2_mlkem_ntt_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_poly_c -- resolved_imports --> lb2_mlkem_cbd_h
    lb2_mlkem_poly_c -- resolved_imports --> lb2_mlkem_ntt_h
    lb2_mlkem_poly_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_poly_c -- resolved_imports --> lb2_mlkem_poly_h
    lb2_mlkem_poly_c -- resolved_imports --> lb2_mlkem_reduce_h
    lb2_mlkem_poly_c -- resolved_imports --> lb2_mlkem_symmetric_h
    lb2_mlkem_poly_c -- resolved_imports --> lb2_mlkem_verify_h
    lb2_mlkem_poly_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_polyvec_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_polyvec_c -- resolved_imports --> lb2_mlkem_poly_h
    lb2_mlkem_polyvec_c -- resolved_imports --> lb2_mlkem_polyvec_h
    lb2_mlkem_polyvec_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_polyvec_h -- resolved_imports --> lb2_mlkem_poly_h
    lb2_mlkem_reduce_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_reduce_c -- resolved_imports --> lb2_mlkem_reduce_h
    lb2_mlkem_reduce_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_symmetric_shake_c -- resolved_imports --> lb2_common_fips202_h
    lb2_mlkem_symmetric_shake_c -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_symmetric_shake_c -- resolved_imports --> lb2_mlkem_symmetric_h
    lb2_mlkem_symmetric_h -- resolved_imports --> lb2_common_fips202_h
    lb2_mlkem_symmetric_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_mlkem_verify_c -- resolved_imports --> lb2_common_compat_h
    lb2_mlkem_verify_c -- resolved_imports --> lb2_mlkem_verify_h
    lb2_mlkem_verify_h -- resolved_imports --> lb2_mlkem_params_h
    lb2_randombytes_impl_c -- resolved_imports --> lb2_common_randombytes_h
    ext_windows_h["windows.h"]
    class ext_windows_h ext;
    COFFLoader_h -.->|imports| ext_windows_h
    COFFLoader3_c -.->|imports| ext_windows_h
    ext_stdio_h["stdio.h"]
    class ext_stdio_h ext;
    COFFLoader3_c -.->|imports| ext_stdio_h
    ext_stdlib_h["stdlib.h"]
    class ext_stdlib_h ext;
    COFFLoader3_c -.->|imports| ext_stdlib_h
    ext_string_h["string.h"]
    class ext_string_h ext;
    COFFLoader3_c -.->|imports| ext_string_h
    ext_stdint_h["stdint.h"]
    class ext_stdint_h ext;
    COFFLoader3_c -.->|imports| ext_stdint_h
    ext_beacon_h["beacon.h"]
    class ext_beacon_h ext;
    COFFLoader3_c -.->|imports| ext_beacon_h
    ext_aes_h["aes.h"]
    class ext_aes_h ext;
    aes_c -.->|imports| ext_aes_h
    aes_c -.->|imports| ext_string_h
    aes_h -.->|imports| ext_stdint_h
    ext_stddef_h["stddef.h"]
    class ext_stddef_h ext;
    aes_h -.->|imports| ext_stddef_h
    ext_os["os"]
    class ext_os ext;
    app_py -.->|imports| ext_os
    ext_winsock2_h["winsock2.h"]
    class ext_winsock2_h ext;
    beacon_c -.->|imports| ext_winsock2_h
    ext_ws2tcpip_h["ws2tcpip.h"]
    class ext_ws2tcpip_h ext;
    beacon_c -.->|imports| ext_ws2tcpip_h
    beacon_c -.->|imports| ext_windows_h
    ext_winnt_h["winnt.h"]
    class ext_winnt_h ext;
    beacon_c -.->|imports| ext_winnt_h
    ext_winhttp_h["winhttp.h"]
    class ext_winhttp_h ext;
    beacon_c -.->|imports| ext_winhttp_h
    ext_wincrypt_h["wincrypt.h"]
    class ext_wincrypt_h ext;
    beacon_c -.->|imports| ext_wincrypt_h
    ext_bcrypt_h["bcrypt.h"]
    class ext_bcrypt_h ext;
    beacon_c -.->|imports| ext_bcrypt_h
    ext_ntstatus_h["ntstatus.h"]
    class ext_ntstatus_h ext;
    beacon_c -.->|imports| ext_ntstatus_h
    ext_tlhelp32_h["tlhelp32.h"]
    class ext_tlhelp32_h ext;
    beacon_c -.->|imports| ext_tlhelp32_h
    beacon_c -.->|imports| ext_stdio_h
    beacon_c -.->|imports| ext_stdlib_h
    beacon_c -.->|imports| ext_string_h
    ext_ctype_h["ctype.h"]
    class ext_ctype_h ext;
    beacon_c -.->|imports| ext_ctype_h
    ext_io_h["io.h"]
    class ext_io_h ext;
    beacon_c -.->|imports| ext_io_h
    ext_process_h["process.h"]
    class ext_process_h ext;
    beacon_c -.->|imports| ext_process_h
    ext_time_h["time.h"]
    class ext_time_h ext;
    beacon_c -.->|imports| ext_time_h
    ext_iphlpapi_h["iphlpapi.h"]
    class ext_iphlpapi_h ext;
    beacon_c -.->|imports| ext_iphlpapi_h
    ext_icmpapi_h["icmpapi.h"]
    class ext_icmpapi_h ext;
    beacon_c -.->|imports| ext_icmpapi_h
    ext_shlobj_h["shlobj.h"]
    class ext_shlobj_h ext;
    beacon_c -.->|imports| ext_shlobj_h
```

---

## UML Class Diagram

Auto-generated Mermaid class diagrams from parsed class-level symbols, split into groups of at most 6 classes so each diagram stays readable. Per-module class diagrams with exact members live in `readmenator-apidocs/modules/`.

#### `COFFLoader3.c`

```mermaid
classDiagram
  direction LR
  class COFFLoader3_c_bof_invocation {
    <<struct>>
    +djb2_hash(const char* str)
    +bof_pin_lock(void)
    +bof_pin_unlock(void)
    +bof_free_resources(void** sections, int section_count,
                              ...
    +bof_pages_protect(void** pages, int page_count, DWORD protection)
    +bof_find_pin_locked(uint32_t id)
    +BofPinSections(void)
    +BofUnpinSections(uint32_t id)
    +BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)
    +create_trampoline(void* target)
  }
  class COFFLoader3_c_COFFSection {
    <<struct>>
    +djb2_hash(const char* str)
    +bof_pin_lock(void)
    +bof_pin_unlock(void)
    +bof_free_resources(void** sections, int section_count,
                              ...
    +bof_pages_protect(void** pages, int page_count, DWORD protection)
    +bof_find_pin_locked(uint32_t id)
    +BofPinSections(void)
    +BofUnpinSections(uint32_t id)
    +BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)
    +create_trampoline(void* target)
  }
  class COFFLoader3_c_COFFRelocation {
    <<struct>>
    +djb2_hash(const char* str)
    +bof_pin_lock(void)
    +bof_pin_unlock(void)
    +bof_free_resources(void** sections, int section_count,
                              ...
    +bof_pages_protect(void** pages, int page_count, DWORD protection)
    +bof_find_pin_locked(uint32_t id)
    +BofPinSections(void)
    +BofUnpinSections(uint32_t id)
    +BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)
    +create_trampoline(void* target)
  }
  class COFFLoader3_c_COFFHeader {
    <<struct>>
    +djb2_hash(const char* str)
    +bof_pin_lock(void)
    +bof_pin_unlock(void)
    +bof_free_resources(void** sections, int section_count,
                              ...
    +bof_pages_protect(void** pages, int page_count, DWORD protection)
    +bof_find_pin_locked(uint32_t id)
    +BofPinSections(void)
    +BofUnpinSections(uint32_t id)
    +BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)
    +create_trampoline(void* target)
  }
  class COFFLoader3_c_bof_pin_entry_t {
    <<struct>>
    +djb2_hash(const char* str)
    +bof_pin_lock(void)
    +bof_pin_unlock(void)
    +bof_free_resources(void** sections, int section_count,
                              ...
    +bof_pages_protect(void** pages, int page_count, DWORD protection)
    +bof_find_pin_locked(uint32_t id)
    +BofPinSections(void)
    +BofUnpinSections(uint32_t id)
    +BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)
    +create_trampoline(void* target)
  }
  class COFFLoader3_c_SymbolHash {
    <<struct>>
    +djb2_hash(const char* str)
    +bof_pin_lock(void)
    +bof_pin_unlock(void)
    +bof_free_resources(void** sections, int section_count,
                              ...
    +bof_pages_protect(void** pages, int page_count, DWORD protection)
    +bof_find_pin_locked(uint32_t id)
    +BofPinSections(void)
    +BofUnpinSections(uint32_t id)
    +BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)
    +create_trampoline(void* target)
  }
```

#### `aes.h`

```mermaid
classDiagram
  direction LR
  class aes_h_AES_ctx {
    <<struct>>
    +AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key);
    +AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv);
    +AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv);
    +AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf);
    +AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf);
    +AES_CBC_encrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);
    +AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);
    +AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);
  }
```

#### `beacon.c`

```mermaid
classDiagram
  direction LR
  class beacon_c__UNICODE_STRING {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c__OBJECT_ATTRIBUTES {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c__IO_STATUS_BLOCK {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c__PROCESS_BASIC_INFORMATION {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c__LDR_DATA_TABLE_ENTRY {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c__PEB_LDR_DATA {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c__PEB {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_ProxySession {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_ProxyThreadData {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_ReverseArgs {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_PortScannerArgs {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_LazyDataType {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_ProxyListener {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_SocksListener {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_SocksConn {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_PacketEncryptionContext {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_PortResult {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_ArpScanArgs {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
  class beacon_c_lb2_http_resp_t {
    <<struct>>
    +bof_capture_reset(void)
    +bof_capture_end(void)
    +bof_capture_debug_line(const char *data, DWORD remaining)
    +bof_capture_append(const char *data, DWORD len)
    +bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)
    +UTF8ToWide(const char* utf8)
    +valid_runtime_client_id(const char* value)
    +init_client_id(void)
    +RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
    +GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...
  }
```

#### `beacon.h`, `bof/blister_loader/beacon.h`, `bof/calc/beacon.h`, `bof/desktop_vnc/desktop_vnc.c`, `bof/etw/beacon.h`

```mermaid
classDiagram
  direction LR
  class beacon_h_datap {
    <<struct>>
  }
  class beacon_h_datap {
    <<struct>>
  }
  class beacon_h_datap {
    <<struct>>
  }
  class desktop_vnc_c_api_t {
    <<struct>>
    +heap_get(SIZE_T size)
    +heap_drop(void *ptr)
    +memzero(void *dst, SIZE_T len)
    +close_handle(HANDLE handle)
    +rows_differ(const unsigned short *a, const unsigned short *b, int words)
    +load_module(const char *name)
    +proc_addr(void *module, const char *name)
    +fill_api(api_t *api)
    +b64_encode(const unsigned char *src, int len, char *dst, int *out_len)
    +emit_b64(const unsigned char *data, int len, const char *header)
  }
  class desktop_vnc_c_vnc_ctx_t {
    <<struct>>
    +heap_get(SIZE_T size)
    +heap_drop(void *ptr)
    +memzero(void *dst, SIZE_T len)
    +close_handle(HANDLE handle)
    +rows_differ(const unsigned short *a, const unsigned short *b, int words)
    +load_module(const char *name)
    +proc_addr(void *module, const char *name)
    +fill_api(api_t *api)
    +b64_encode(const unsigned char *src, int len, char *dst, int *out_len)
    +emit_b64(const unsigned char *data, int len, const char *header)
  }
  class beacon_h_datap {
    <<struct>>
  }
```

#### `bof/test/beacon.h`, `bof/test/loadvnc.c`

```mermaid
classDiagram
  direction LR
  class beacon_h_datap {
    <<struct>>
  }
  class loadvnc_c__PROCESSENTRY32 {
    <<struct>>
    +execute_cmd_hidden(char* cmd)
    +go(char *args, int alen)
  }
```

#### `bof/test/sock5.c`

```mermaid
classDiagram
  direction LR
  class sock5_c_WSAData {
    <<struct>>
    +my_FD_ISSET(SOCKET s, fd_set *set)
    +HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...
    +ProxyThread(LPVOID _)
    +go(char *args, int alen)
  }
  class sock5_c_fd_set {
    <<struct>>
    +my_FD_ISSET(SOCKET s, fd_set *set)
    +HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...
    +ProxyThread(LPVOID _)
    +go(char *args, int alen)
  }
  class sock5_c_timeval {
    <<struct>>
    +my_FD_ISSET(SOCKET s, fd_set *set)
    +HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...
    +ProxyThread(LPVOID _)
    +go(char *args, int alen)
  }
  class sock5_c_in_addr {
    <<struct>>
    +my_FD_ISSET(SOCKET s, fd_set *set)
    +HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...
    +ProxyThread(LPVOID _)
    +go(char *args, int alen)
  }
  class sock5_c_sockaddr_in {
    <<struct>>
    +my_FD_ISSET(SOCKET s, fd_set *set)
    +HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...
    +ProxyThread(LPVOID _)
    +go(char *args, int alen)
  }
  class sock5_c_sockaddr {
    <<struct>>
    +my_FD_ISSET(SOCKET s, fd_set *set)
    +HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...
    +ProxyThread(LPVOID _)
    +go(char *args, int alen)
  }
  class sock5_c_hostent {
    <<struct>>
    +my_FD_ISSET(SOCKET s, fd_set *set)
    +HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...
    +ProxyThread(LPVOID _)
    +go(char *args, int alen)
  }
```

#### `bof/test/upload.c`, `bof/whoami/beacon.h`, `cJSON.c`

```mermaid
classDiagram
  direction LR
  class upload_c_AES_ctx {
    <<struct>>
    +my_strlen(const char *s)
    +my_memcpy(void* dst, const void* src, size_t len)
    +my_memset(void* dst, int val, size_t len)
    +my_contains_dotdot(const char* path)
    +my_strchr(const char *s, int c)
    +xtime(uint8_t x)
    +AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)
    +SubBytes(state_t* state, const uint8_t* sbox)
    +ShiftRows(state_t* state)
    +MixColumns(state_t* state)
  }
  class beacon_h_datap {
    <<struct>>
  }
  class cJSON_c_internal_hooks {
    <<struct>>
    +CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)
    +CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)
    +CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)
    +CJSON_PUBLIC(const char*) cJSON_Version(void)
    +case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)
    +internal_malloc(size_t size)
    +internal_free(void *pointer)
    +internal_realloc(void *pointer, size_t size)
    +cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)
    +CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)
  }
  class cJSON_c_error {
    <<struct>>
    +CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)
    +CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)
    +CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)
    +CJSON_PUBLIC(const char*) cJSON_Version(void)
    +case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)
    +internal_malloc(size_t size)
    +internal_free(void *pointer)
    +internal_realloc(void *pointer, size_t size)
    +cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)
    +CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)
  }
  class cJSON_c_parse_buffer {
    <<struct>>
    +CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)
    +CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)
    +CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)
    +CJSON_PUBLIC(const char*) cJSON_Version(void)
    +case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)
    +internal_malloc(size_t size)
    +internal_free(void *pointer)
    +internal_realloc(void *pointer, size_t size)
    +cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)
    +CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)
  }
  class cJSON_c_printbuffer {
    <<struct>>
    +CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)
    +CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)
    +CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)
    +CJSON_PUBLIC(const char*) cJSON_Version(void)
    +case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)
    +internal_malloc(size_t size)
    +internal_free(void *pointer)
    +internal_realloc(void *pointer, size_t size)
    +cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)
    +CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)
  }
```

#### `cJSON.h`

```mermaid
classDiagram
  direction LR
  class cJSON_h_cJSON {
    <<struct>>
    +sensitive(1) or case insensitive (0) */ CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_bo
  }
  class cJSON_h_cJSON_Hooks {
    <<struct>>
    +sensitive(1) or case insensitive (0) */ CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_bo
  }
```

#### `lb2/common/fips202.h`

```mermaid
classDiagram
  direction LR
  class fips202_h_shake128incctx {
    <<struct>>
    +shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
    +shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
    +shake128_ctx_release(shake128ctx *state);
    +shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
    +shake128_inc_init(shake128incctx *state);
    +shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
    +shake128_inc_finalize(shake128incctx *state);
    +shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
    +shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
    +shake128_inc_ctx_release(shake128incctx *state);
  }
  class fips202_h_shake128ctx {
    <<struct>>
    +shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
    +shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
    +shake128_ctx_release(shake128ctx *state);
    +shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
    +shake128_inc_init(shake128incctx *state);
    +shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
    +shake128_inc_finalize(shake128incctx *state);
    +shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
    +shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
    +shake128_inc_ctx_release(shake128incctx *state);
  }
  class fips202_h_shake256incctx {
    <<struct>>
    +shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
    +shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
    +shake128_ctx_release(shake128ctx *state);
    +shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
    +shake128_inc_init(shake128incctx *state);
    +shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
    +shake128_inc_finalize(shake128incctx *state);
    +shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
    +shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
    +shake128_inc_ctx_release(shake128incctx *state);
  }
  class fips202_h_shake256ctx {
    <<struct>>
    +shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
    +shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
    +shake128_ctx_release(shake128ctx *state);
    +shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
    +shake128_inc_init(shake128incctx *state);
    +shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
    +shake128_inc_finalize(shake128incctx *state);
    +shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
    +shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
    +shake128_inc_ctx_release(shake128incctx *state);
  }
  class fips202_h_sha3_256incctx {
    <<struct>>
    +shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
    +shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
    +shake128_ctx_release(shake128ctx *state);
    +shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
    +shake128_inc_init(shake128incctx *state);
    +shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
    +shake128_inc_finalize(shake128incctx *state);
    +shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
    +shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
    +shake128_inc_ctx_release(shake128incctx *state);
  }
  class fips202_h_sha3_384incctx {
    <<struct>>
    +shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
    +shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
    +shake128_ctx_release(shake128ctx *state);
    +shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
    +shake128_inc_init(shake128incctx *state);
    +shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
    +shake128_inc_finalize(shake128incctx *state);
    +shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
    +shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
    +shake128_inc_ctx_release(shake128incctx *state);
  }
  class fips202_h_sha3_512incctx {
    <<struct>>
    +shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
    +shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
    +shake128_ctx_release(shake128ctx *state);
    +shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
    +shake128_inc_init(shake128incctx *state);
    +shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
    +shake128_inc_finalize(shake128incctx *state);
    +shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
    +shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
    +shake128_inc_ctx_release(shake128incctx *state);
  }
```

---

## Code Property Graph

Machine-readable Code Property Graph (CPG) in JSON-LD format. This block allows AI agents to parse the full structural graph without additional file reads. Compatible with GraphRAG pipelines.

```json
{"@context": "https://schema.org", "analysis": {"communities": [{"cohesion": 0.975, "id": 0, "label": "bof/test", "size": 26}, {"cohesion": 0.844, "id": 1, "label": "lb2/mlkem", "size": 18}, {"cohesion": 0.812, "id": 2, "label": "root", "size": 13}, {"cohesion": 0.444, "id": 3, "label": "lb2/common", "size": 4}], "god_nodes": [{"node_id": "beacon.h", "score": 42.4}, {"node_id": "lb2/mlkem/params.h", "score": 35.9}, {"node_id": "beacon.c", "score": 32.4}, {"node_id": "bof/test/beacon.h", "score": 30.4}, {"node_id": "COFFLoader3.c", "score": 29.4}, {"node_id": "lb2/lb2.c", "score": 15.7}, {"node_id": "lb2/mlkem/poly.c", "score": 15.5}, {"node_id": "lb2/mlkem/indcpa.c", "score": 15.3}, {"node_id": "cJSON.c", "score": 14.5}, {"node_id": "lb2/mlkem/poly.h", "score": 13.7}], "surprising_connections": [{"hops": 10, "source": "bof/blister_loader/beacon.h", "target": "lb2/common/compat.h"}, {"hops": 10, "source": "bof/blister_loader/beacon.h", "target": "lb2/common/fips202.c"}, {"hops": 10, "source": "bof/calc/beacon.h", "target": "lb2/common/compat.h"}, {"hops": 10, "source": "bof/calc/beacon.h", "target": "lb2/common/fips202.c"}, {"hops": 10, "source": "bof/etw/beacon.h", "target": "lb2/common/compat.h"}]}, "edges": [{"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "app.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winsock2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "ws2tcpip.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winnt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winhttp.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "wincrypt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "bcrypt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "ntstatus.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "tlhelp32.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "ctype.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "io.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "process.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "time.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "iphlpapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "icmpapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "shlobj.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "objbase.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "shellapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winioctl.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "setjmp.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "psapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "cJSON.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "COFFLoader.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "lb2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/blister_loader/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/blister_loader/blister_loader.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/blister_loader/blister_loader.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/calc/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/calc/calc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/calc/calc.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/desktop_vnc/desktop_vnc.c", "target": "winsock2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/desktop_vnc/desktop_vnc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/etw/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/etw/etw.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/etw/etw.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/Test.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/amsibypass.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/amsibypass.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/cmdwhoami.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/cmdwhoami.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "tlhelp32.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "psapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "winternl.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/getenv.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/getenv.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/loadvnc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/loadvnc.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/make_table.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/make_table.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persist.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persist.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persistsvc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persistsvc.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/scan_shellcode.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/scan_shellcode.c", "target": "tlhelp32.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/scan_shellcode.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/shellcode.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/shellcode.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/sock5.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/sock5.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/uacbypass.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/uacbypass.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/upload.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/upload.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/vncrelay.c", "target": "winsock2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/vncrelay.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/vncrelay.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/winver.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/winver.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/whoami/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/whoami/whoami.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/whoami/whoami.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "math.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "limits.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "ctype.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "float.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "locale.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "cJSON.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "argparse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "pygments"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "pygments.lexers"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "pygments.formatters"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/compat.h", "target": "malloc.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/fips202.c", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/fips202.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/fips202.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/fips202.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/fips202.c", "target": "fips202.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/fips202.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/fips202.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/randombytes.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/randombytes.h", "target": "crtdefs.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/randombytes.h", "target": "unistd.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/sha2.c", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/sha2.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/sha2.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/sha2.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/sha2.c", "target": "sha2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/sha2.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/common/sha2.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/curve25519-donna.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/curve25519-donna.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "lb2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "api.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "sha2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "randombytes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/lb2.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/api.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/cbd.c", "target": "cbd.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/cbd.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/cbd.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/cbd.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/cbd.h", "target": "poly.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/cbd.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "indcpa.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "ntt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "poly.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "polyvec.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "randombytes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "symmetric.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.h", "target": "polyvec.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/indcpa.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "indcpa.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "kem.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "randombytes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "symmetric.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "verify.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/kem.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/ntt.c", "target": "ntt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/ntt.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/ntt.c", "target": "reduce.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/ntt.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/ntt.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/ntt.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "cbd.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "ntt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "poly.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "reduce.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "symmetric.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "verify.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/poly.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/polyvec.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/polyvec.c", "target": "poly.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/polyvec.c", "target": "polyvec.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/polyvec.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/polyvec.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/polyvec.h", "target": "poly.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/polyvec.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/reduce.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/reduce.c", "target": "reduce.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/reduce.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/reduce.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/reduce.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "fips202.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "symmetric.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric.h", "target": "fips202.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/symmetric.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/verify.c", "target": "compat.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/verify.c", "target": "verify.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/verify.c", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/verify.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/verify.h", "target": "params.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/verify.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/mlkem/verify.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "randombytes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "bcrypt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "errno.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "fcntl.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "unistd.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "lb2/randombytes_impl.c", "target": "sys/random.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "render_template.py", "target": "__future__"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "render_template.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "render_template.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "render_template.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "render_template.py", "target": "pathlib"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "winhttp.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "wincrypt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "process.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "COFFLoader3.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "aes.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "cJSON.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "COFFLoader.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "lb2/lb2.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/blister_loader/blister_loader.c", "target": "bof/blister_loader/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/calc/calc.c", "target": "bof/calc/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/etw/etw.c", "target": "bof/etw/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/Test.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/amsibypass.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/cmdwhoami.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/disablelog.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/getenv.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/loadvnc.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/persist.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/persistsvc.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/scan_shellcode.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/shellcode.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/sock5.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/uacbypass.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/upload.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/vncrelay.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/winver.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/whoami/whoami.c", "target": "bof/whoami/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "cJSON.c", "target": "cJSON.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/common/fips202.c", "target": "lb2/common/fips202.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/common/sha2.c", "target": "lb2/common/sha2.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/lb2.c", "target": "lb2/lb2.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/lb2.c", "target": "lb2/mlkem/api.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/lb2.c", "target": "lb2/common/sha2.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/lb2.c", "target": "lb2/common/randombytes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/lb2.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/cbd.c", "target": "lb2/mlkem/cbd.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/cbd.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/cbd.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/cbd.h", "target": "lb2/mlkem/poly.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.c", "target": "lb2/mlkem/indcpa.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.c", "target": "lb2/mlkem/ntt.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.c", "target": "lb2/mlkem/poly.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.c", "target": "lb2/mlkem/polyvec.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.c", "target": "lb2/common/randombytes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.c", "target": "lb2/mlkem/symmetric.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/indcpa.h", "target": "lb2/mlkem/polyvec.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/kem.c", "target": "lb2/mlkem/indcpa.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/kem.c", "target": "lb2/mlkem/kem.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/kem.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/kem.c", "target": "lb2/common/randombytes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/kem.c", "target": "lb2/mlkem/symmetric.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/kem.c", "target": "lb2/mlkem/verify.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/kem.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/ntt.c", "target": "lb2/mlkem/ntt.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/ntt.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/ntt.c", "target": "lb2/mlkem/reduce.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/ntt.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.c", "target": "lb2/mlkem/cbd.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.c", "target": "lb2/mlkem/ntt.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.c", "target": "lb2/mlkem/poly.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.c", "target": "lb2/mlkem/reduce.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.c", "target": "lb2/mlkem/symmetric.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.c", "target": "lb2/mlkem/verify.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/poly.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/polyvec.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/polyvec.c", "target": "lb2/mlkem/poly.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/polyvec.c", "target": "lb2/mlkem/polyvec.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/polyvec.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/polyvec.h", "target": "lb2/mlkem/poly.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/reduce.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/reduce.c", "target": "lb2/mlkem/reduce.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/reduce.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "lb2/common/fips202.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/symmetric-shake.c", "target": "lb2/mlkem/symmetric.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/symmetric.h", "target": "lb2/common/fips202.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/symmetric.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/verify.c", "target": "lb2/common/compat.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/verify.c", "target": "lb2/mlkem/verify.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/mlkem/verify.h", "target": "lb2/mlkem/params.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "lb2/randombytes_impl.c", "target": "lb2/common/randombytes.h"}], "generator": "readmenator", "metadata": {"edge_count": 404, "file_count": 75, "language_count": 4, "symbol_count": 1549}, "nodes": [{"id": "COFFLoader.h", "kind": "module", "label": "COFFLoader.h", "language": "h", "sha256": "c999a69ecf2b6bdd", "symbol_count": 4, "symbols": [{"kind": "function", "line": 26, "name": "BofPinSections", "signature": "uint32_t BofPinSections(void);"}, {"kind": "function", "line": 27, "name": "BofUnpinSections", "signature": "void BofUnpinSections(uint32_t id);"}, {"kind": "function", "line": 28, "name": "BofFreeSectionsAndExitThread", "signature": "void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code);"}, {"kind": "macro", "line": 21, "name": "COFFLOADER_H", "signature": "#define COFFLOADER_H"}]}, {"id": "COFFLoader3.c", "kind": "module", "label": "COFFLoader3.c", "language": "c", "sha256": "30b1487728d084fd", "symbol_count": 274, "symbols": [{"kind": "struct", "line": 640, "name": "bof_invocation"}, {"kind": "struct", "line": 566, "name": "COFFSection"}, {"kind": "struct", "line": 579, "name": "COFFRelocation"}, {"kind": "struct", "line": 600, "name": "COFFHeader"}, {"kind": "struct", "line": 629, "name": "bof_pin_entry_t"}, {"doc": "=== Symbol table by hash ===", "kind": "struct", "line": 824, "name": "SymbolHash"}, {"doc": "=== BOF persistence: per-invocation pin registry and trampoline pool === define BOF_MAX_PINS 64 define BOF_TRAMPOLINE_SIZE 16 define BOF_TRAMPOLINE_PAGE_SIZE 4096 define BOF_MAX_TRAMPOLINE_PAGES 64", "kind": "type_alias", "line": 626, "name": "bof_invocation_t", "signature": "typedef struct bof_invocation bof_invocation_t;"}, {"doc": "=== DJB2 hash function ===", "kind": "function", "line": 612, "name": "djb2_hash", "signature": "static uint32_t djb2_hash(const char* str)"}, {"kind": "function", "line": 657, "name": "bof_pin_lock", "signature": "static void bof_pin_lock(void)"}, {"kind": "function", "line": 670, "name": "bof_pin_unlock", "signature": "static void bof_pin_unlock(void)"}, {"kind": "function", "line": 674, "name": "bof_free_resources", "signature": "static void bof_free_resources(void** sections, int section_count,\n                              ..."}, {"kind": "function", "line": 687, "name": "bof_pages_protect", "signature": "static int bof_pages_protect(void** pages, int page_count, DWORD protection)"}, {"kind": "function", "line": 697, "name": "bof_find_pin_locked", "signature": "static bof_pin_entry_t* bof_find_pin_locked(uint32_t id)"}, {"doc": "Opt-in: a BOF that spawns a persistent thread calls BofPinSections() so RunCOFF transfers its sections and trampoline pool to the pin instead of VirtualFree'ing them when go() returns.", "kind": "function", "line": 708, "name": "BofPinSections", "signature": "uint32_t BofPinSections(void)"}, {"doc": "Release a pin. When called from the BOF invocation that owns the pin, the resources are handed back to that invocation so RunCOFF's cleanup frees them after the BOF returns (unmapping the BOF's own code mid-call would crash). From any other thread the resources are freed immediately.", "kind": "function", "line": 747, "name": "BofUnpinSections", "signature": "void BofUnpinSections(uint32_t id)"}, {"doc": "Free all pinned resources for id and terminate the calling thread without returning into the BOF's (now unmapped) sections.", "kind": "function", "line": 781, "name": "BofFreeSectionsAndExitThread", "signature": "void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)"}, {"doc": "=== Trampolines === Stubs live in per-invocation RW pages while relocations are applied and are flipped to RX before go() runs. Pinned invocations transfer the pages to their pin entry so a background thread can keep calling through them.", "kind": "function", "line": 1102, "name": "create_trampoline", "signature": "static void* create_trampoline(void* target)"}, {"kind": "function", "line": 1142, "name": "handle_relocation", "signature": "BOOL handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, \n                    ..."}, {"kind": "function", "line": 1282, "name": "get_symbol_name", "signature": "static char* get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)"}, {"kind": "function", "line": 1305, "name": "__attribute__", "signature": "__attribute__((noinline))\nstatic void call_go_aligned(void* func, char* arg1, int arg2)"}, {"doc": "=== Cargador COFF  ===", "kind": "function", "line": 1314, "name": "RunCOFF", "signature": "int RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*..."}, {"kind": "function", "line": 6, "name": "COFF", "signature": "* * PURPOSE * This module implements a custom COFF (Common Object File Format) loader * designed specifically for the LazyOwn RedTeam C2 framework. It enables * dynamic loading and execution of Beacon"}, {"kind": "variable", "line": 312, "name": "__imp_BeaconPrintf", "signature": "extern PVOID __imp_BeaconPrintf;"}, {"kind": "variable", "line": 313, "name": "__imp_BeaconOutput", "signature": "extern PVOID __imp_BeaconOutput;"}, {"kind": "variable", "line": 314, "name": "__imp_BeaconDataParse", "signature": "extern PVOID __imp_BeaconDataParse;"}, {"kind": "variable", "line": 315, "name": "__imp_BeaconDataInt", "signature": "extern PVOID __imp_BeaconDataInt;"}, {"kind": "variable", "line": 316, "name": "__imp_BeaconDataShort", "signature": "extern PVOID __imp_BeaconDataShort;"}, {"kind": "variable", "line": 317, "name": "__imp_BeaconDataExtract", "signature": "extern PVOID __imp_BeaconDataExtract;"}, {"kind": "variable", "line": 318, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 319, "name": "__imp_LoadLibraryW", "signature": "extern PVOID __imp_LoadLibraryW;"}, {"kind": "variable", "line": 320, "name": "__imp_GetModuleHandleA", "signature": "extern PVOID __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 321, "name": "__imp_GetModuleHandleW", "signature": "extern PVOID __imp_GetModuleHandleW;"}, {"kind": "variable", "line": 322, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 323, "name": "__imp_GetLastError", "signature": "extern PVOID __imp_GetLastError;"}, {"kind": "variable", "line": 324, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "variable", "line": 325, "name": "__imp_ExitProcess", "signature": "extern PVOID __imp_ExitProcess;"}, {"kind": "variable", "line": 326, "name": "__imp_ExitThread", "signature": "extern PVOID __imp_ExitThread;"}, {"kind": "variable", "line": 327, "name": "__imp_Sleep", "signature": "extern PVOID __imp_Sleep;"}, {"kind": "variable", "line": 328, "name": "__imp_CreateThread", "signature": "extern PVOID __imp_CreateThread;"}, {"kind": "variable", "line": 329, "name": "__imp_GetCurrentProcess", "signature": "extern PVOID __imp_GetCurrentProcess;"}, {"kind": "variable", "line": 330, "name": "__imp_GetCurrentProcessId", "signature": "extern PVOID __imp_GetCurrentProcessId;"}, {"kind": "variable", "line": 331, "name": "__imp_GetCurrentThreadId", "signature": "extern PVOID __imp_GetCurrentThreadId;"}, {"kind": "variable", "line": 332, "name": "__imp_GetTickCount", "signature": "extern PVOID __imp_GetTickCount;"}, {"kind": "variable", "line": 333, "name": "__imp_GetTickCount64", "signature": "extern PVOID __imp_GetTickCount64;"}, {"kind": "variable", "line": 334, "name": "__imp_CreateFileA", "signature": "extern PVOID __imp_CreateFileA;"}, {"kind": "variable", "line": 335, "name": "__imp_CreateFileW", "signature": "extern PVOID __imp_CreateFileW;"}, {"kind": "variable", "line": 336, "name": "__imp_ReadFile", "signature": "extern PVOID __imp_ReadFile;"}, {"kind": "variable", "line": 337, "name": "__imp_WriteFile", "signature": "extern PVOID __imp_WriteFile;"}, {"kind": "variable", "line": 338, "name": "__imp_SetFilePointer", "signature": "extern PVOID __imp_SetFilePointer;"}, {"kind": "variable", "line": 339, "name": "__imp_SetEndOfFile", "signature": "extern PVOID __imp_SetEndOfFile;"}, {"kind": "variable", "line": 340, "name": "__imp_DeleteFileA", "signature": "extern PVOID __imp_DeleteFileA;"}, {"kind": "variable", "line": 341, "name": "__imp_DeleteFileW", "signature": "extern PVOID __imp_DeleteFileW;"}, {"kind": "variable", "line": 342, "name": "__imp_MoveFileA", "signature": "extern PVOID __imp_MoveFileA;"}, {"kind": "variable", "line": 343, "name": "__imp_MoveFileW", "signature": "extern PVOID __imp_MoveFileW;"}, {"kind": "variable", "line": 344, "name": "__imp_CopyFileA", "signature": "extern PVOID __imp_CopyFileA;"}, {"kind": "variable", "line": 345, "name": "__imp_CopyFileW", "signature": "extern PVOID __imp_CopyFileW;"}, {"kind": "variable", "line": 346, "name": "__imp_GetFileSize", "signature": "extern PVOID __imp_GetFileSize;"}, {"kind": "variable", "line": 347, "name": "__imp_GetFileSizeEx", "signature": "extern PVOID __imp_GetFileSizeEx;"}, {"kind": "variable", "line": 348, "name": "__imp_CreateDirectoryA", "signature": "extern PVOID __imp_CreateDirectoryA;"}, {"kind": "variable", "line": 349, "name": "__imp_CreateDirectoryW", "signature": "extern PVOID __imp_CreateDirectoryW;"}, {"kind": "variable", "line": 350, "name": "__imp_RemoveDirectoryA", "signature": "extern PVOID __imp_RemoveDirectoryA;"}, {"kind": "variable", "line": 351, "name": "__imp_RemoveDirectoryW", "signature": "extern PVOID __imp_RemoveDirectoryW;"}, {"kind": "variable", "line": 352, "name": "__imp_FindFirstFileA", "signature": "extern PVOID __imp_FindFirstFileA;"}, {"kind": "variable", "line": 353, "name": "__imp_FindFirstFileW", "signature": "extern PVOID __imp_FindFirstFileW;"}, {"kind": "variable", "line": 354, "name": "__imp_FindNextFileA", "signature": "extern PVOID __imp_FindNextFileA;"}, {"kind": "variable", "line": 355, "name": "__imp_FindNextFileW", "signature": "extern PVOID __imp_FindNextFileW;"}, {"kind": "variable", "line": 356, "name": "__imp_FindClose", "signature": "extern PVOID __imp_FindClose;"}, {"kind": "variable", "line": 357, "name": "__imp_GetFileAttributesA", "signature": "extern PVOID __imp_GetFileAttributesA;"}, {"kind": "variable", "line": 358, "name": "__imp_GetFileAttributesW", "signature": "extern PVOID __imp_GetFileAttributesW;"}, {"kind": "variable", "line": 359, "name": "__imp_SetFileAttributesA", "signature": "extern PVOID __imp_SetFileAttributesA;"}, {"kind": "variable", "line": 360, "name": "__imp_SetFileAttributesW", "signature": "extern PVOID __imp_SetFileAttributesW;"}, {"kind": "variable", "line": 361, "name": "__imp_GetSystemDirectoryA", "signature": "extern PVOID __imp_GetSystemDirectoryA;"}, {"kind": "variable", "line": 362, "name": "__imp_GetSystemDirectoryW", "signature": "extern PVOID __imp_GetSystemDirectoryW;"}, {"kind": "variable", "line": 363, "name": "__imp_GetWindowsDirectoryA", "signature": "extern PVOID __imp_GetWindowsDirectoryA;"}, {"kind": "variable", "line": 364, "name": "__imp_GetWindowsDirectoryW", "signature": "extern PVOID __imp_GetWindowsDirectoryW;"}, {"kind": "variable", "line": 365, "name": "__imp_GetTempPathA", "signature": "extern PVOID __imp_GetTempPathA;"}, {"kind": "variable", "line": 366, "name": "__imp_GetTempPathW", "signature": "extern PVOID __imp_GetTempPathW;"}, {"kind": "variable", "line": 367, "name": "__imp_GetComputerNameA", "signature": "extern PVOID __imp_GetComputerNameA;"}, {"kind": "variable", "line": 368, "name": "__imp_GetComputerNameW", "signature": "extern PVOID __imp_GetComputerNameW;"}, {"kind": "variable", "line": 369, "name": "__imp_GetUserNameA", "signature": "extern PVOID __imp_GetUserNameA;"}, {"kind": "variable", "line": 370, "name": "__imp_GetUserNameW", "signature": "extern PVOID __imp_GetUserNameW;"}, {"kind": "variable", "line": 371, "name": "__imp_GetVersionExA", "signature": "extern PVOID __imp_GetVersionExA;"}, {"kind": "variable", "line": 372, "name": "__imp_GetVersionExW", "signature": "extern PVOID __imp_GetVersionExW;"}, {"kind": "variable", "line": 373, "name": "__imp_GetNativeSystemInfo", "signature": "extern PVOID __imp_GetNativeSystemInfo;"}, {"kind": "variable", "line": 374, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 375, "name": "__imp_VirtualFree", "signature": "extern PVOID __imp_VirtualFree;"}, {"kind": "variable", "line": 376, "name": "__imp_VirtualProtect", "signature": "extern PVOID __imp_VirtualProtect;"}, {"kind": "variable", "line": 377, "name": "__imp_VirtualQuery", "signature": "extern PVOID __imp_VirtualQuery;"}, {"kind": "variable", "line": 378, "name": "__imp_HeapAlloc", "signature": "extern PVOID __imp_HeapAlloc;"}, {"kind": "variable", "line": 379, "name": "__imp_HeapFree", "signature": "extern PVOID __imp_HeapFree;"}, {"kind": "variable", "line": 380, "name": "__imp_LocalAlloc", "signature": "extern PVOID __imp_LocalAlloc;"}, {"kind": "variable", "line": 381, "name": "__imp_LocalFree", "signature": "extern PVOID __imp_LocalFree;"}, {"kind": "variable", "line": 382, "name": "__imp_GlobalAlloc", "signature": "extern PVOID __imp_GlobalAlloc;"}, {"kind": "variable", "line": 383, "name": "__imp_GlobalFree", "signature": "extern PVOID __imp_GlobalFree;"}, {"kind": "variable", "line": 384, "name": "__imp_RtlMoveMemory", "signature": "extern PVOID __imp_RtlMoveMemory;"}, {"kind": "variable", "line": 385, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}, {"kind": "variable", "line": 386, "name": "__imp_RtlFillMemory", "signature": "extern PVOID __imp_RtlFillMemory;"}, {"kind": "variable", "line": 387, "name": "__imp_RtlZeroMemory", "signature": "extern PVOID __imp_RtlZeroMemory;"}, {"kind": "variable", "line": 388, "name": "__imp_lstrlenA", "signature": "extern PVOID __imp_lstrlenA;"}, {"kind": "variable", "line": 389, "name": "__imp_lstrlenW", "signature": "extern PVOID __imp_lstrlenW;"}, {"kind": "variable", "line": 390, "name": "__imp_lstrcpyA", "signature": "extern PVOID __imp_lstrcpyA;"}, {"kind": "variable", "line": 391, "name": "__imp_lstrcpyW", "signature": "extern PVOID __imp_lstrcpyW;"}, {"kind": "variable", "line": 392, "name": "__imp_lstrcatA", "signature": "extern PVOID __imp_lstrcatA;"}, {"kind": "variable", "line": 393, "name": "__imp_lstrcatW", "signature": "extern PVOID __imp_lstrcatW;"}, {"kind": "variable", "line": 394, "name": "__imp_lstrcmpA", "signature": "extern PVOID __imp_lstrcmpA;"}, {"kind": "variable", "line": 395, "name": "__imp_lstrcmpW", "signature": "extern PVOID __imp_lstrcmpW;"}, {"kind": "variable", "line": 396, "name": "__imp_lstrcmpiA", "signature": "extern PVOID __imp_lstrcmpiA;"}, {"kind": "variable", "line": 397, "name": "__imp_lstrcmpiW", "signature": "extern PVOID __imp_lstrcmpiW;"}, {"kind": "variable", "line": 398, "name": "__imp_MultiByteToWideChar", "signature": "extern PVOID __imp_MultiByteToWideChar;"}, {"kind": "variable", "line": 399, "name": "__imp_WideCharToMultiByte", "signature": "extern PVOID __imp_WideCharToMultiByte;"}, {"kind": "variable", "line": 400, "name": "__imp_FormatMessageA", "signature": "extern PVOID __imp_FormatMessageA;"}, {"kind": "variable", "line": 401, "name": "__imp_FormatMessageW", "signature": "extern PVOID __imp_FormatMessageW;"}, {"kind": "variable", "line": 402, "name": "__imp_GetEnvironmentVariableA", "signature": "extern PVOID __imp_GetEnvironmentVariableA;"}, {"kind": "variable", "line": 403, "name": "__imp_GetEnvironmentVariableW", "signature": "extern PVOID __imp_GetEnvironmentVariableW;"}, {"kind": "variable", "line": 404, "name": "__imp_SetEnvironmentVariableA", "signature": "extern PVOID __imp_SetEnvironmentVariableA;"}, {"kind": "variable", "line": 405, "name": "__imp_SetEnvironmentVariableW", "signature": "extern PVOID __imp_SetEnvironmentVariableW;"}, {"kind": "variable", "line": 406, "name": "__imp_ExpandEnvironmentStringsA", "signature": "extern PVOID __imp_ExpandEnvironmentStringsA;"}, {"kind": "variable", "line": 407, "name": "__imp_ExpandEnvironmentStringsW", "signature": "extern PVOID __imp_ExpandEnvironmentStringsW;"}, {"kind": "variable", "line": 408, "name": "__imp_GetCommandLineA", "signature": "extern PVOID __imp_GetCommandLineA;"}, {"kind": "variable", "line": 409, "name": "__imp_GetCommandLineW", "signature": "extern PVOID __imp_GetCommandLineW;"}, {"kind": "variable", "line": 410, "name": "__imp_GetModuleFileNameA", "signature": "extern PVOID __imp_GetModuleFileNameA;"}, {"kind": "variable", "line": 411, "name": "__imp_GetModuleFileNameW", "signature": "extern PVOID __imp_GetModuleFileNameW;"}, {"kind": "variable", "line": 412, "name": "__imp_GetStartupInfoA", "signature": "extern PVOID __imp_GetStartupInfoA;"}, {"kind": "variable", "line": 413, "name": "__imp_GetStartupInfoW", "signature": "extern PVOID __imp_GetStartupInfoW;"}, {"kind": "variable", "line": 414, "name": "__imp_FreeLibrary", "signature": "extern PVOID __imp_FreeLibrary;"}, {"kind": "variable", "line": 415, "name": "__imp_GetConsoleWindow", "signature": "extern PVOID __imp_GetConsoleWindow;"}, {"kind": "variable", "line": 416, "name": "__imp_AllocConsole", "signature": "extern PVOID __imp_AllocConsole;"}, {"kind": "variable", "line": 417, "name": "__imp_FreeConsole", "signature": "extern PVOID __imp_FreeConsole;"}, {"kind": "variable", "line": 418, "name": "__imp_AttachConsole", "signature": "extern PVOID __imp_AttachConsole;"}, {"kind": "variable", "line": 419, "name": "__imp_IsDebuggerPresent", "signature": "extern PVOID __imp_IsDebuggerPresent;"}, {"kind": "variable", "line": 420, "name": "__imp_CheckRemoteDebuggerPresent", "signature": "extern PVOID __imp_CheckRemoteDebuggerPresent;"}, {"kind": "variable", "line": 421, "name": "__imp_OutputDebugStringA", "signature": "extern PVOID __imp_OutputDebugStringA;"}, {"kind": "variable", "line": 422, "name": "__imp_OutputDebugStringW", "signature": "extern PVOID __imp_OutputDebugStringW;"}, {"kind": "variable", "line": 423, "name": "__imp_OpenProcess", "signature": "extern PVOID __imp_OpenProcess;"}, {"kind": "variable", "line": 424, "name": "__imp_OpenProcessToken", "signature": "extern PVOID __imp_OpenProcessToken;"}, {"kind": "variable", "line": 425, "name": "__imp_DuplicateTokenEx", "signature": "extern PVOID __imp_DuplicateTokenEx;"}, {"kind": "variable", "line": 426, "name": "__imp_ImpersonateLoggedOnUser", "signature": "extern PVOID __imp_ImpersonateLoggedOnUser;"}, {"kind": "variable", "line": 427, "name": "__imp_RevertToSelf", "signature": "extern PVOID __imp_RevertToSelf;"}, {"kind": "variable", "line": 428, "name": "__imp_LookupPrivilegeValueA", "signature": "extern PVOID __imp_LookupPrivilegeValueA;"}, {"kind": "variable", "line": 429, "name": "__imp_LookupPrivilegeValueW", "signature": "extern PVOID __imp_LookupPrivilegeValueW;"}, {"kind": "variable", "line": 430, "name": "__imp_AdjustTokenPrivileges", "signature": "extern PVOID __imp_AdjustTokenPrivileges;"}, {"kind": "variable", "line": 431, "name": "__imp_CreateProcessAsUserA", "signature": "extern PVOID __imp_CreateProcessAsUserA;"}, {"kind": "variable", "line": 432, "name": "__imp_CreateProcessAsUserW", "signature": "extern PVOID __imp_CreateProcessAsUserW;"}, {"kind": "variable", "line": 433, "name": "__imp_RegOpenKeyExA", "signature": "extern PVOID __imp_RegOpenKeyExA;"}, {"kind": "variable", "line": 434, "name": "__imp_RegOpenKeyExW", "signature": "extern PVOID __imp_RegOpenKeyExW;"}, {"kind": "variable", "line": 435, "name": "__imp_RegCreateKeyExA", "signature": "extern PVOID __imp_RegCreateKeyExA;"}, {"kind": "variable", "line": 436, "name": "__imp_RegCreateKeyExW", "signature": "extern PVOID __imp_RegCreateKeyExW;"}, {"kind": "variable", "line": 437, "name": "__imp_RegSetValueExA", "signature": "extern PVOID __imp_RegSetValueExA;"}, {"kind": "variable", "line": 438, "name": "__imp_RegSetValueExW", "signature": "extern PVOID __imp_RegSetValueExW;"}, {"kind": "variable", "line": 439, "name": "__imp_RegQueryValueExA", "signature": "extern PVOID __imp_RegQueryValueExA;"}, {"kind": "variable", "line": 440, "name": "__imp_RegQueryValueExW", "signature": "extern PVOID __imp_RegQueryValueExW;"}, {"kind": "variable", "line": 441, "name": "__imp_RegDeleteValueA", "signature": "extern PVOID __imp_RegDeleteValueA;"}, {"kind": "variable", "line": 442, "name": "__imp_RegDeleteValueW", "signature": "extern PVOID __imp_RegDeleteValueW;"}, {"kind": "variable", "line": 443, "name": "__imp_RegCloseKey", "signature": "extern PVOID __imp_RegCloseKey;"}, {"kind": "variable", "line": 444, "name": "__imp_RegEnumKeyExA", "signature": "extern PVOID __imp_RegEnumKeyExA;"}, {"kind": "variable", "line": 445, "name": "__imp_RegEnumKeyExW", "signature": "extern PVOID __imp_RegEnumKeyExW;"}, {"kind": "variable", "line": 446, "name": "__imp_RegEnumValueA", "signature": "extern PVOID __imp_RegEnumValueA;"}, {"kind": "variable", "line": 447, "name": "__imp_RegEnumValueW", "signature": "extern PVOID __imp_RegEnumValueW;"}, {"kind": "variable", "line": 448, "name": "__imp_CryptAcquireContextA", "signature": "extern PVOID __imp_CryptAcquireContextA;"}, {"kind": "variable", "line": 449, "name": "__imp_CryptAcquireContextW", "signature": "extern PVOID __imp_CryptAcquireContextW;"}, {"kind": "variable", "line": 450, "name": "__imp_CryptCreateHash", "signature": "extern PVOID __imp_CryptCreateHash;"}, {"kind": "variable", "line": 451, "name": "__imp_CryptHashData", "signature": "extern PVOID __imp_CryptHashData;"}, {"kind": "variable", "line": 452, "name": "__imp_CryptDeriveKey", "signature": "extern PVOID __imp_CryptDeriveKey;"}, {"kind": "variable", "line": 453, "name": "__imp_CryptEncrypt", "signature": "extern PVOID __imp_CryptEncrypt;"}, {"kind": "variable", "line": 454, "name": "__imp_CryptDecrypt", "signature": "extern PVOID __imp_CryptDecrypt;"}, {"kind": "variable", "line": 455, "name": "__imp_CryptReleaseContext", "signature": "extern PVOID __imp_CryptReleaseContext;"}, {"kind": "variable", "line": 456, "name": "__imp_CryptDestroyHash", "signature": "extern PVOID __imp_CryptDestroyHash;"}, {"kind": "variable", "line": 457, "name": "__imp_CryptDestroyKey", "signature": "extern PVOID __imp_CryptDestroyKey;"}, {"kind": "variable", "line": 458, "name": "__imp_CryptGenRandom", "signature": "extern PVOID __imp_CryptGenRandom;"}, {"kind": "variable", "line": 459, "name": "__imp_CoInitializeEx", "signature": "extern PVOID __imp_CoInitializeEx;"}, {"kind": "variable", "line": 460, "name": "__imp_CoUninitialize", "signature": "extern PVOID __imp_CoUninitialize;"}, {"kind": "variable", "line": 461, "name": "__imp_CoCreateInstance", "signature": "extern PVOID __imp_CoCreateInstance;"}, {"kind": "variable", "line": 462, "name": "__imp_CoTaskMemFree", "signature": "extern PVOID __imp_CoTaskMemFree;"}, {"kind": "variable", "line": 463, "name": "__imp_IIDFromString", "signature": "extern PVOID __imp_IIDFromString;"}, {"kind": "variable", "line": 464, "name": "__imp_StringFromGUID2", "signature": "extern PVOID __imp_StringFromGUID2;"}, {"kind": "variable", "line": 465, "name": "__imp_VariantInit", "signature": "extern PVOID __imp_VariantInit;"}, {"kind": "variable", "line": 466, "name": "__imp_VariantClear", "signature": "extern PVOID __imp_VariantClear;"}, {"kind": "variable", "line": 467, "name": "__imp_VariantChangeType", "signature": "extern PVOID __imp_VariantChangeType;"}, {"kind": "variable", "line": 468, "name": "__imp_SysAllocString", "signature": "extern PVOID __imp_SysAllocString;"}, {"kind": "variable", "line": 469, "name": "__imp_SysFreeString", "signature": "extern PVOID __imp_SysFreeString;"}, {"kind": "variable", "line": 470, "name": "__imp_SysStringLen", "signature": "extern PVOID __imp_SysStringLen;"}, {"kind": "variable", "line": 471, "name": "__imp_SHGetFolderPathA", "signature": "extern PVOID __imp_SHGetFolderPathA;"}, {"kind": "variable", "line": 472, "name": "__imp_SHGetFolderPathW", "signature": "extern PVOID __imp_SHGetFolderPathW;"}, {"kind": "variable", "line": 473, "name": "__imp_SHGetKnownFolderPath", "signature": "extern PVOID __imp_SHGetKnownFolderPath;"}, {"kind": "variable", "line": 474, "name": "__imp_PathFileExistsA", "signature": "extern PVOID __imp_PathFileExistsA;"}, {"kind": "variable", "line": 475, "name": "__imp_PathFileExistsW", "signature": "extern PVOID __imp_PathFileExistsW;"}, {"kind": "variable", "line": 476, "name": "__imp_PathCombineA", "signature": "extern PVOID __imp_PathCombineA;"}, {"kind": "variable", "line": 477, "name": "__imp_PathCombineW", "signature": "extern PVOID __imp_PathCombineW;"}, {"kind": "variable", "line": 478, "name": "__imp_GetDesktopWindow", "signature": "extern PVOID __imp_GetDesktopWindow;"}, {"kind": "variable", "line": 479, "name": "__imp_GetShellWindow", "signature": "extern PVOID __imp_GetShellWindow;"}, {"kind": "variable", "line": 480, "name": "__imp_FindWindowA", "signature": "extern PVOID __imp_FindWindowA;"}, {"kind": "variable", "line": 481, "name": "__imp_FindWindowW", "signature": "extern PVOID __imp_FindWindowW;"}, {"kind": "variable", "line": 482, "name": "__imp_EnumWindows", "signature": "extern PVOID __imp_EnumWindows;"}, {"kind": "variable", "line": 483, "name": "__imp_GetWindowTextA", "signature": "extern PVOID __imp_GetWindowTextA;"}, {"kind": "variable", "line": 484, "name": "__imp_GetWindowTextW", "signature": "extern PVOID __imp_GetWindowTextW;"}, {"kind": "variable", "line": 485, "name": "__imp_GetClassNameA", "signature": "extern PVOID __imp_GetClassNameA;"}, {"kind": "variable", "line": 486, "name": "__imp_GetClassNameW", "signature": "extern PVOID __imp_GetClassNameW;"}, {"kind": "variable", "line": 487, "name": "__imp_SendMessageA", "signature": "extern PVOID __imp_SendMessageA;"}, {"kind": "variable", "line": 488, "name": "__imp_SendMessageW", "signature": "extern PVOID __imp_SendMessageW;"}, {"kind": "variable", "line": 489, "name": "__imp_EnumProcesses", "signature": "extern PVOID __imp_EnumProcesses;"}, {"kind": "variable", "line": 490, "name": "__imp_EnumProcessModules", "signature": "extern PVOID __imp_EnumProcessModules;"}, {"kind": "variable", "line": 491, "name": "__imp_GetModuleBaseNameA", "signature": "extern PVOID __imp_GetModuleBaseNameA;"}, {"kind": "variable", "line": 492, "name": "__imp_GetModuleBaseNameW", "signature": "extern PVOID __imp_GetModuleBaseNameW;"}, {"kind": "variable", "line": 493, "name": "__imp_GetModuleInformation", "signature": "extern PVOID __imp_GetModuleInformation;"}, {"kind": "variable", "line": 494, "name": "__imp_WSASocketA", "signature": "extern PVOID __imp_WSASocketA;"}, {"kind": "variable", "line": 495, "name": "__imp_WSASocketW", "signature": "extern PVOID __imp_WSASocketW;"}, {"kind": "variable", "line": 496, "name": "__imp_WSAStartup", "signature": "extern PVOID __imp_WSAStartup;"}, {"kind": "variable", "line": 497, "name": "__imp_WSACleanup", "signature": "extern PVOID __imp_WSACleanup;"}, {"kind": "variable", "line": 498, "name": "__imp_bind", "signature": "extern PVOID __imp_bind;"}, {"kind": "variable", "line": 499, "name": "__imp_listen", "signature": "extern PVOID __imp_listen;"}, {"kind": "variable", "line": 500, "name": "__imp_accept", "signature": "extern PVOID __imp_accept;"}, {"kind": "variable", "line": 501, "name": "__imp_connect", "signature": "extern PVOID __imp_connect;"}, {"kind": "variable", "line": 502, "name": "__imp_send", "signature": "extern PVOID __imp_send;"}, {"kind": "variable", "line": 503, "name": "__imp_recv", "signature": "extern PVOID __imp_recv;"}, {"kind": "variable", "line": 504, "name": "__imp_closesocket", "signature": "extern PVOID __imp_closesocket;"}, {"kind": "variable", "line": 505, "name": "__imp_ioctlsocket", "signature": "extern PVOID __imp_ioctlsocket;"}, {"kind": "variable", "line": 506, "name": "__imp_gethostname", "signature": "extern PVOID __imp_gethostname;"}, {"kind": "variable", "line": 507, "name": "__imp_gethostbyname", "signature": "extern PVOID __imp_gethostbyname;"}, {"kind": "variable", "line": 508, "name": "__imp_getaddrinfo", "signature": "extern PVOID __imp_getaddrinfo;"}, {"kind": "variable", "line": 509, "name": "__imp_freeaddrinfo", "signature": "extern PVOID __imp_freeaddrinfo;"}, {"kind": "variable", "line": 510, "name": "__imp_htons", "signature": "extern PVOID __imp_htons;"}, {"kind": "variable", "line": 511, "name": "__imp_ntohs", "signature": "extern PVOID __imp_ntohs;"}, {"kind": "variable", "line": 512, "name": "__imp_htonl", "signature": "extern PVOID __imp_htonl;"}, {"kind": "variable", "line": 513, "name": "__imp_ntohl", "signature": "extern PVOID __imp_ntohl;"}, {"kind": "variable", "line": 514, "name": "__imp_NetUserEnum", "signature": "extern PVOID __imp_NetUserEnum;"}, {"kind": "variable", "line": 515, "name": "__imp_NetLocalGroupEnum", "signature": "extern PVOID __imp_NetLocalGroupEnum;"}, {"kind": "variable", "line": 516, "name": "__imp_NetShareEnum", "signature": "extern PVOID __imp_NetShareEnum;"}, {"kind": "variable", "line": 517, "name": "__imp_NetWkstaUserEnum", "signature": "extern PVOID __imp_NetWkstaUserEnum;"}, {"kind": "variable", "line": 518, "name": "__imp_NetSessionEnum", "signature": "extern PVOID __imp_NetSessionEnum;"}, {"kind": "variable", "line": 519, "name": "__imp_NetApiBufferFree", "signature": "extern PVOID __imp_NetApiBufferFree;"}, {"kind": "variable", "line": 520, "name": "__imp_WNetOpenEnumA", "signature": "extern PVOID __imp_WNetOpenEnumA;"}, {"kind": "variable", "line": 521, "name": "__imp_WNetOpenEnumW", "signature": "extern PVOID __imp_WNetOpenEnumW;"}, {"kind": "variable", "line": 522, "name": "__imp_WNetEnumResourceA", "signature": "extern PVOID __imp_WNetEnumResourceA;"}, {"kind": "variable", "line": 523, "name": "__imp_WNetEnumResourceW", "signature": "extern PVOID __imp_WNetEnumResourceW;"}, {"kind": "variable", "line": 524, "name": "__imp_WNetCloseEnum", "signature": "extern PVOID __imp_WNetCloseEnum;"}, {"kind": "variable", "line": 525, "name": "__imp__stricmp", "signature": "extern PVOID __imp__stricmp;"}, {"kind": "variable", "line": 526, "name": "__imp_Process32Next", "signature": "extern PVOID __imp_Process32Next;"}, {"kind": "variable", "line": 527, "name": "__imp_IsWow64Process", "signature": "extern PVOID __imp_IsWow64Process;"}, {"kind": "variable", "line": 528, "name": "__imp_Process32First", "signature": "extern PVOID __imp_Process32First;"}, {"kind": "variable", "line": 529, "name": "__imp_CreateToolhelp32Snapshot", "signature": "extern PVOID __imp_CreateToolhelp32Snapshot;"}, {"kind": "variable", "line": 530, "name": "__imp_select", "signature": "extern PVOID __imp_select;"}, {"kind": "variable", "line": 531, "name": "__imp_CreateProcessA", "signature": "extern PVOID __imp_CreateProcessA;"}, {"kind": "variable", "line": 532, "name": "__imp_CreateProcessW", "signature": "extern PVOID __imp_CreateProcessW;"}, {"kind": "variable", "line": 533, "name": "__imp_SuspendThread", "signature": "extern PVOID __imp_SuspendThread;"}, {"kind": "variable", "line": 534, "name": "__imp_OpenThread", "signature": "extern PVOID __imp_OpenThread;"}, {"kind": "variable", "line": 535, "name": "__imp_Thread32First", "signature": "extern PVOID __imp_Thread32First;"}, {"kind": "variable", "line": 536, "name": "__imp_Thread32Next", "signature": "extern PVOID __imp_Thread32Next;"}, {"kind": "variable", "line": 537, "name": "__imp_NtQueryInformationThread", "signature": "extern PVOID __imp_NtQueryInformationThread;"}, {"kind": "variable", "line": 541, "name": "g_pNtCreateFileUnhooked", "signature": "extern PVOID g_pNtCreateFileUnhooked;"}, {"kind": "variable", "line": 542, "name": "g_pNtWriteVirtualMemoryUnhooked", "signature": "extern PVOID g_pNtWriteVirtualMemoryUnhooked;"}, {"kind": "variable", "line": 543, "name": "g_pNtProtectVirtualMemoryUnhooked", "signature": "extern PVOID g_pNtProtectVirtualMemoryUnhooked;"}, {"kind": "variable", "line": 544, "name": "g_pNtResumeThreadUnhooked", "signature": "extern PVOID g_pNtResumeThreadUnhooked;"}, {"kind": "variable", "line": 545, "name": "g_pNtCreateThreadExUnhooked", "signature": "extern PVOID g_pNtCreateThreadExUnhooked;"}, {"kind": "macro", "line": 548, "name": "IMAGE_REL_AMD64_ABSOLUTE", "signature": "#define IMAGE_REL_AMD64_ABSOLUTE"}, {"kind": "macro", "line": 549, "name": "IMAGE_REL_AMD64_ADDR64", "signature": "#define IMAGE_REL_AMD64_ADDR64"}, {"kind": "macro", "line": 550, "name": "IMAGE_REL_AMD64_ADDR32", "signature": "#define IMAGE_REL_AMD64_ADDR32"}, {"kind": "macro", "line": 551, "name": "IMAGE_REL_AMD64_ADDR32NB", "signature": "#define IMAGE_REL_AMD64_ADDR32NB"}, {"kind": "macro", "line": 552, "name": "IMAGE_REL_AMD64_REL32", "signature": "#define IMAGE_REL_AMD64_REL32"}, {"kind": "macro", "line": 553, "name": "IMAGE_REL_AMD64_REL32_1", "signature": "#define IMAGE_REL_AMD64_REL32_1"}, {"kind": "macro", "line": 554, "name": "IMAGE_REL_AMD64_REL32_2", "signature": "#define IMAGE_REL_AMD64_REL32_2"}, {"kind": "macro", "line": 555, "name": "IMAGE_REL_AMD64_REL32_3", "signature": "#define IMAGE_REL_AMD64_REL32_3"}, {"kind": "macro", "line": 556, "name": "IMAGE_REL_AMD64_REL32_4", "signature": "#define IMAGE_REL_AMD64_REL32_4"}, {"kind": "macro", "line": 557, "name": "IMAGE_REL_AMD64_REL32_5", "signature": "#define IMAGE_REL_AMD64_REL32_5"}, {"kind": "macro", "line": 558, "name": "IMAGE_REL_AMD64_SECTION", "signature": "#define IMAGE_REL_AMD64_SECTION"}, {"kind": "macro", "line": 559, "name": "IMAGE_REL_AMD64_SECREL", "signature": "#define IMAGE_REL_AMD64_SECREL"}, {"kind": "macro", "line": 560, "name": "IMAGE_REL_AMD64_SECREL7", "signature": "#define IMAGE_REL_AMD64_SECREL7"}, {"kind": "macro", "line": 561, "name": "IMAGE_REL_AMD64_TOKEN", "signature": "#define IMAGE_REL_AMD64_TOKEN"}, {"kind": "macro", "line": 562, "name": "IMAGE_REL_AMD64_SREL32", "signature": "#define IMAGE_REL_AMD64_SREL32"}, {"kind": "macro", "line": 563, "name": "IMAGE_REL_AMD64_PAIR", "signature": "#define IMAGE_REL_AMD64_PAIR"}, {"kind": "macro", "line": 564, "name": "IMAGE_REL_AMD64_SSPAN32", "signature": "#define IMAGE_REL_AMD64_SSPAN32"}, {"kind": "macro", "line": 622, "name": "BOF_MAX_PINS", "signature": "#define BOF_MAX_PINS"}, {"kind": "macro", "line": 623, "name": "BOF_TRAMPOLINE_SIZE", "signature": "#define BOF_TRAMPOLINE_SIZE"}, {"kind": "macro", "line": 624, "name": "BOF_TRAMPOLINE_PAGE_SIZE", "signature": "#define BOF_TRAMPOLINE_PAGE_SIZE"}, {"kind": "macro", "line": 625, "name": "BOF_MAX_TRAMPOLINE_PAGES", "signature": "#define BOF_MAX_TRAMPOLINE_PAGES"}]}, {"doc": "aes.c - tiny-AES-c (https://github.com/kokke/tiny-AES-c)", "id": "aes.c", "kind": "module", "label": "aes.c", "language": "c", "sha256": "12e247148b2d6453", "symbol_count": 43, "symbols": [{"kind": "function", "line": 13, "name": "getSBoxValue", "signature": "static uint8_t getSBoxValue(uint8_t num)"}, {"kind": "function", "line": 35, "name": "getSBoxInvert", "signature": "static uint8_t getSBoxInvert(uint8_t num)"}, {"kind": "function", "line": 57, "name": "Td0", "signature": "static uint8_t Td0(int x)"}, {"kind": "function", "line": 58, "name": "Td1", "signature": "static uint8_t Td1(int x)"}, {"kind": "function", "line": 59, "name": "Td2", "signature": "static uint8_t Td2(int x)"}, {"kind": "function", "line": 60, "name": "Td3", "signature": "static uint8_t Td3(int x)"}, {"kind": "function", "line": 61, "name": "Td4", "signature": "static uint8_t Td4(int x)"}, {"doc": "This function produces Nb(Nr+1) round keys. The round keys are used in each round to decrypt the states.", "kind": "function", "line": 166, "name": "KeyExpansion", "signature": "static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key)"}, {"kind": "function", "line": 239, "name": "AES_init_ctx", "signature": "void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key)"}, {"doc": "if (defined(CBC) && (CBC == 1)) || (defined(CTR) && (CTR == 1))", "kind": "function", "line": 244, "name": "AES_init_ctx_iv", "signature": "void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv)"}, {"kind": "function", "line": 249, "name": "AES_ctx_set_iv", "signature": "void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv)"}, {"doc": "This function adds the round key to state. The round key is added to the state by an XOR function.", "kind": "function", "line": 257, "name": "AddRoundKey", "signature": "static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)"}, {"doc": "The SubBytes Function Substitutes the values in the state matrix with values in an S-box.", "kind": "function", "line": 271, "name": "SubBytes", "signature": "static void SubBytes(state_t* state)"}, {"doc": "The ShiftRows() function shifts the rows in the state to the left. Each row is shifted with different offset. Offset = Row number. So the first row is not shifted.", "kind": "function", "line": 286, "name": "ShiftRows", "signature": "static void ShiftRows(state_t* state)"}, {"kind": "function", "line": 314, "name": "xtime", "signature": "static uint8_t xtime(uint8_t x)"}, {"doc": "MixColumns function mixes the columns of the state matrix", "kind": "function", "line": 320, "name": "MixColumns", "signature": "static void MixColumns(state_t* state)"}, {"doc": "Multiply is used to multiply numbers in the field GF(2^8) Note: The last call to xtime() is unneeded, but often ends up generating a smaller binary The compiler seems to be able to vectorize the operation better this way. See https://github.com/kokke/tiny-AES-c/pull/34 if MULTIPLY_AS_A_FUNCTION", "kind": "function", "line": 340, "name": "Multiply", "signature": "static uint8_t Multiply(uint8_t x, uint8_t y)"}, {"doc": "MixColumns function mixes the columns of the state matrix. The method used to multiply may be difficult to understand for the inexperienced. Please use the references to gain more information.", "kind": "function", "line": 370, "name": "InvMixColumns", "signature": "static void InvMixColumns(state_t* state)"}, {"doc": "The SubBytes Function Substitutes the values in the state matrix with values in an S-box.", "kind": "function", "line": 391, "name": "InvSubBytes", "signature": "static void InvSubBytes(state_t* state)"}, {"kind": "function", "line": 403, "name": "InvShiftRows", "signature": "static void InvShiftRows(state_t* state)"}, {"doc": "Cipher is the main function that encrypts the PlainText.", "kind": "function", "line": 433, "name": "Cipher", "signature": "static void Cipher(state_t* state, const uint8_t* RoundKey)"}, {"doc": "if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)", "kind": "function", "line": 459, "name": "InvCipher", "signature": "static void InvCipher(state_t* state, const uint8_t* RoundKey)"}, {"kind": "function", "line": 490, "name": "AES_ECB_encrypt", "signature": "void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf)"}, {"kind": "function", "line": 496, "name": "AES_ECB_decrypt", "signature": "void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf)"}, {"kind": "function", "line": 512, "name": "XorWithIv", "signature": "static void XorWithIv(uint8_t* buf, const uint8_t* Iv)"}, {"kind": "function", "line": 521, "name": "AES_CBC_encrypt_buffer", "signature": "void AES_CBC_encrypt_buffer(struct AES_ctx *ctx, uint8_t* buf, size_t length)"}, {"kind": "function", "line": 536, "name": "AES_CBC_decrypt_buffer", "signature": "void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)"}, {"doc": "XorWithIv(buf, ctx->Iv); memcpy(ctx->Iv, storeNextIv, AES_BLOCKLEN); buf += AES_BLOCKLEN; } } #endif // #if defined(CBC) && (CBC == 1) #if defined(CTR) && (CTR == 1) /* Symmetrical operation: same function for encrypting as for decrypting. Note any IV/nonce should never be reused with the same key", "kind": "function", "line": 558, "name": "AES_CTR_xcrypt_buffer", "signature": "void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)"}, {"kind": "macro", "line": 5, "name": "Nb", "signature": "#define Nb"}, {"kind": "macro", "line": 9, "name": "KEYLEN_256", "signature": "#define KEYLEN_256"}, {"kind": "macro", "line": 10, "name": "RKLENGTH", "signature": "#define RKLENGTH"}, {"kind": "macro", "line": 11, "name": "BLOCKLEN", "signature": "#define BLOCKLEN"}, {"kind": "macro", "line": 67, "name": "Nb", "signature": "#define Nb"}, {"kind": "macro", "line": 70, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 71, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 73, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 74, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 76, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 77, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 84, "name": "MULTIPLY_AS_A_FUNCTION", "signature": "#define MULTIPLY_AS_A_FUNCTION"}, {"kind": "macro", "line": 163, "name": "getSBoxValue", "signature": "#define getSBoxValue(num)"}, {"kind": "macro", "line": 349, "name": "Multiply", "signature": "#define Multiply(x, y)"}, {"kind": "macro", "line": 365, "name": "getSBoxInvert", "signature": "#define getSBoxInvert(num)"}]}, {"doc": "#define the macros below to 1/0 to enable/disable the mode of operation.", "id": "aes.h", "kind": "module", "label": "aes.h", "language": "h", "sha256": "e1e91ab2bbec246c", "symbol_count": 21, "symbols": [{"kind": "struct", "line": 33, "name": "AES_ctx"}, {"kind": "function", "line": 41, "name": "AES_init_ctx", "signature": "void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key);"}, {"doc": "if (defined(CBC) && (CBC == 1)) || (defined(CTR) && (CTR == 1))", "kind": "function", "line": 43, "name": "AES_init_ctx_iv", "signature": "void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv);"}, {"kind": "function", "line": 44, "name": "AES_ctx_set_iv", "signature": "void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv);"}, {"doc": "if defined(ECB) && (ECB == 1)", "kind": "function", "line": 48, "name": "AES_ECB_encrypt", "signature": "void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf);"}, {"kind": "function", "line": 49, "name": "AES_ECB_decrypt", "signature": "void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf);"}, {"doc": "if defined(CBC) && (CBC == 1)", "kind": "function", "line": 53, "name": "AES_CBC_encrypt_buffer", "signature": "void AES_CBC_encrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);"}, {"kind": "function", "line": 54, "name": "AES_CBC_decrypt_buffer", "signature": "void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);"}, {"doc": "if defined(CTR) && (CTR == 1)", "kind": "function", "line": 58, "name": "AES_CTR_xcrypt_buffer", "signature": "void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);"}, {"kind": "macro", "line": 2, "name": "_AES_H_", "signature": "#define _AES_H_"}, {"kind": "macro", "line": 9, "name": "CBC", "signature": "#define CBC"}, {"kind": "macro", "line": 12, "name": "ECB", "signature": "#define ECB"}, {"kind": "macro", "line": 15, "name": "CTR", "signature": "#define CTR"}, {"kind": "macro", "line": 18, "name": "AES256", "signature": "#define AES256"}, {"kind": "macro", "line": 20, "name": "AES_BLOCKLEN", "signature": "#define AES_BLOCKLEN"}, {"kind": "macro", "line": 23, "name": "AES_KEYLEN", "signature": "#define AES_KEYLEN"}, {"kind": "macro", "line": 24, "name": "AES_keyExpSize", "signature": "#define AES_keyExpSize"}, {"kind": "macro", "line": 26, "name": "AES_KEYLEN", "signature": "#define AES_KEYLEN"}, {"kind": "macro", "line": 27, "name": "AES_keyExpSize", "signature": "#define AES_keyExpSize"}, {"kind": "macro", "line": 29, "name": "AES_KEYLEN", "signature": "#define AES_KEYLEN"}, {"kind": "macro", "line": 30, "name": "AES_keyExpSize", "signature": "#define AES_keyExpSize"}]}, {"doc": "This file is part of Black Basalt Beacon.  Black Basalt Beacon is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.  Black Basalt Beacon is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more details.  You should have received a copy of the GNU General Public License along with Black Basalt Beacon.  If not, see <https://www.gnu.org/licenses/>.  Copyright (c) LazyOwn RedTeam 2025. All rights reserved.", "id": "app.py", "kind": "module", "label": "app.py", "language": "py", "sha256": "57b21bdb023585b8", "symbol_count": 0, "symbols": []}, {"id": "beacon.c", "kind": "module", "label": "beacon.c", "language": "c", "sha256": "36922dfd6c0f6883", "symbol_count": 224, "symbols": [{"kind": "struct", "line": 171, "name": "_UNICODE_STRING"}, {"kind": "struct", "line": 177, "name": "_OBJECT_ATTRIBUTES"}, {"kind": "struct", "line": 186, "name": "_IO_STATUS_BLOCK"}, {"kind": "struct", "line": 349, "name": "_PROCESS_BASIC_INFORMATION"}, {"kind": "struct", "line": 873, "name": "_LDR_DATA_TABLE_ENTRY"}, {"kind": "struct", "line": 883, "name": "_PEB_LDR_DATA"}, {"kind": "struct", "line": 892, "name": "_PEB"}, {"kind": "struct", "line": 359, "name": "ProxySession"}, {"kind": "struct", "line": 367, "name": "ProxyThreadData"}, {"kind": "struct", "line": 376, "name": "ReverseArgs"}, {"kind": "struct", "line": 381, "name": "PortScannerArgs"}, {"kind": "struct", "line": 388, "name": "LazyDataType"}, {"kind": "struct", "line": 396, "name": "ProxyListener"}, {"kind": "struct", "line": 405, "name": "SocksListener"}, {"kind": "struct", "line": 411, "name": "SocksConn"}, {"kind": "struct", "line": 934, "name": "PacketEncryptionContext"}, {"kind": "struct", "line": 948, "name": "PortResult"}, {"kind": "struct", "line": 2386, "name": "ArpScanArgs"}, {"doc": "LazyBeacon/2 hybrid post-quantum transport (X25519 + ML-KEM-768 + AES-256-GCM).", "kind": "struct", "line": 5299, "name": "lb2_http_resp_t"}, {"doc": "================================================================================================= NTAPI TYPE DEFINITIONS (required for NtCreateFile) ================================================================================================= ifndef _NTDEF_", "kind": "type_alias", "line": 153, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"doc": "ifndef _NTSTATUS_DEFINED define _NTSTATUS_DEFINED", "kind": "type_alias", "line": 159, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"kind": "type_alias", "line": 170, "name": "Length", "signature": "typedef struct _UNICODE_STRING { USHORT Length;"}, {"kind": "type_alias", "line": 176, "name": "Length", "signature": "typedef struct _OBJECT_ATTRIBUTES { ULONG Length;"}, {"kind": "type_alias", "line": 185, "name": "Status", "signature": "typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status;"}, {"kind": "type_alias", "line": 347, "name": "ExitStatus", "signature": "typedef struct _PROCESS_BASIC_INFORMATION { LONG ExitStatus;"}, {"doc": "=== ESTRUCTURAS NECESARIAS (MinGW-safe) ===", "kind": "type_alias", "line": 871, "name": "InMemoryOrderLinks", "signature": "typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;"}, {"kind": "type_alias", "line": 882, "name": "Length", "signature": "typedef struct _PEB_LDR_DATA { DWORD Length;"}, {"kind": "type_alias", "line": 891, "name": "Reserved1", "signature": "typedef struct _PEB { BYTE Reserved1[2];"}, {"doc": "ifndef NTSTATUS", "kind": "type_alias", "line": 901, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"kind": "type_alias", "line": 909, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"kind": "function", "line": 47, "name": "bof_capture_reset", "signature": "static void bof_capture_reset(void)"}, {"kind": "function", "line": 64, "name": "bof_capture_end", "signature": "static void bof_capture_end(void)"}, {"kind": "function", "line": 71, "name": "bof_capture_debug_line", "signature": "static BOOL bof_capture_debug_line(const char *data, DWORD remaining)"}, {"kind": "function", "line": 80, "name": "bof_capture_append", "signature": "static void bof_capture_append(const char *data, DWORD len)"}, {"doc": "The C2 /bof/ endpoint serves base64(obj) + CRLF (the upstream wire format shared with the Linux beacon); decode before handing the raw COFF object to RunCOFF.", "kind": "function", "line": 107, "name": "bof_base64_decode", "signature": "static unsigned char *bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)"}, {"doc": "Convierte UTF-8 a wide string", "kind": "function", "line": 211, "name": "UTF8ToWide", "signature": "WCHAR* UTF8ToWide(const char* utf8)"}, {"kind": "function", "line": 268, "name": "valid_runtime_client_id", "signature": "static BOOL valid_runtime_client_id(const char* value)"}, {"kind": "function", "line": 279, "name": "init_client_id", "signature": "static void init_client_id(void)"}, {"doc": "Convierte RVA a offset en archivo", "kind": "function", "line": 512, "name": "RVAtoRawOffset", "signature": "PVOID RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)"}, {"doc": "Encuentra y copia el stub de la syscall", "kind": "function", "line": 518, "name": "GetSyscallStub", "signature": "BOOL GetSyscallStub(\n    LPCSTR functionName,\n    PIMAGE_EXPORT_DIRECTORY exportDirectory,\n    LP..."}, {"doc": "Inicializa los stubs unhooked desde disco", "kind": "function", "line": 553, "name": "InitializeUnhookedSyscalls", "signature": "BOOL InitializeUnhookedSyscalls()"}, {"doc": "Wrapper para reemplazar CreateFileA con NtCreateFile unhooked", "kind": "function", "line": 735, "name": "CreateFileA_Unhooked", "signature": "HANDLE CreateFileA_Unhooked(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURI..."}, {"doc": "Wrapper para reemplazar WriteProcessMemory con NtWriteVirtualMemory unhooked", "kind": "function", "line": 791, "name": "WriteProcessMemory_Unhooked", "signature": "BOOL WriteProcessMemory_Unhooked(\n    HANDLE hProcess,\n    LPVOID lpBaseAddress,\n    LPCVOID lpBu..."}, {"kind": "function", "line": 862, "name": "ExceptionFilter", "signature": "static LONG WINAPI ExceptionFilter(EXCEPTION_POINTERS *ExceptionInfo)"}, {"kind": "function", "line": 940, "name": "get_shell_cmd", "signature": "const char* get_shell_cmd()"}, {"kind": "function", "line": 1024, "name": "__declspec", "signature": "__declspec(dllexport) void BeaconDataParse(datap *parser, char *buffer, int size)"}, {"kind": "function", "line": 1041, "name": "__declspec", "signature": "__declspec(dllexport) char * BeaconDataPtr(datap * parser, int size)"}, {"kind": "function", "line": 1049, "name": "__declspec", "signature": "__declspec(dllexport) int BeaconDataInt(datap * parser)"}, {"kind": "function", "line": 1054, "name": "__declspec", "signature": "__declspec(dllexport) short BeaconDataShort(datap * parser)"}, {"kind": "function", "line": 1059, "name": "__declspec", "signature": "__declspec(dllexport) int BeaconDataLength(datap * parser)"}, {"kind": "function", "line": 1064, "name": "__declspec", "signature": "__declspec(dllexport) char * BeaconDataExtract(datap * parser, int * size)"}, {"kind": "function", "line": 1074, "name": "__declspec", "signature": "__declspec(dllexport) void BeaconPrintf(int type, const char * fmt, ...)"}, {"kind": "function", "line": 1126, "name": "__declspec", "signature": "__declspec(dllexport) void BeaconOutput(int type, const char * data, int len)"}, {"doc": "=== MAP DLL NAME TO REAL DLL ===", "kind": "function", "line": 1152, "name": "MapDllNameToModule", "signature": "HMODULE MapDllNameToModule(char* dllName)"}, {"kind": "function", "line": 1180, "name": "GetSyscallNumber", "signature": "DWORD GetSyscallNumber(PVOID func_addr)"}, {"kind": "function", "line": 1211, "name": "LoadTprtModule", "signature": "static HMODULE LoadTprtModule()"}, {"doc": "Maps syscall number -> stub address inside tprtdll's own NT syscall table.", "kind": "function", "line": 1222, "name": "InitializeTprtSyscalls", "signature": "BOOL InitializeTprtSyscalls()"}, {"kind": "function", "line": 1267, "name": "TprtStub", "signature": "PVOID TprtStub(DWORD ssn)"}, {"kind": "function", "line": 1278, "name": "syscall_origin_mode_name", "signature": "static const char* syscall_origin_mode_name(DWORD mode)"}, {"doc": "Effective syscall origin for the current mode (reported to the C2).", "kind": "function", "line": 1285, "name": "syscall_origin_effective", "signature": "static const char* syscall_origin_effective()"}, {"kind": "function", "line": 1290, "name": "set_syscall_origin", "signature": "BOOL set_syscall_origin(const char* name)"}, {"doc": "Stub for one call, honoring the selected origin.", "kind": "function", "line": 1304, "name": "TprtStubForCall", "signature": "PVOID TprtStubForCall(DWORD ssn)"}, {"kind": "function", "line": 1309, "name": "HellsGate", "signature": "DWORD HellsGate(DWORD ssn)"}, {"kind": "function", "line": 1315, "name": "__attribute__", "signature": "__attribute__((naked))\nNTSTATUS HellDescentRaw(\n    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,\n   ..."}, {"kind": "function", "line": 1331, "name": "HellDescent", "signature": "NTSTATUS HellDescent(\n    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,\n    DWORD64 arg4, DWORD64 arg..."}, {"kind": "function", "line": 1343, "name": "GetProcessIdByName", "signature": "DWORD GetProcessIdByName(const char* processName)"}, {"doc": "=== EJECUTAR TLS CALLBACKS ===", "kind": "function", "line": 1361, "name": "ExecuteTLSCallbacks", "signature": "void ExecuteTLSCallbacks(PVOID moduleBase)"}, {"doc": "=== Loads a module into memory ===", "kind": "function", "line": 1378, "name": "MapModuleToMemory", "signature": "PVOID MapModuleToMemory(unsigned char* fileBuffer, DWORD fileSize)"}, {"doc": "=== Runs the module (DllMain or EntryPoint) ===", "kind": "function", "line": 1467, "name": "ExecuteModule", "signature": "BOOL ExecuteModule(PVOID moduleBase)"}, {"doc": "=== Loads and runs a module from a URL ===", "kind": "function", "line": 1512, "name": "LoadModuleFromURL", "signature": "BOOL LoadModuleFromURL(const char* url)"}, {"doc": "=== XOR ===", "kind": "function", "line": 1556, "name": "xor_string", "signature": "void xor_string(char* data, size_t len, char key)"}, {"doc": "=== ANTI-ANALYSIS ===", "kind": "function", "line": 1563, "name": "anti_analysis", "signature": "BOOL anti_analysis()"}, {"kind": "function", "line": 1593, "name": "load_lazyconf", "signature": "BOOL load_lazyconf()"}, {"kind": "function", "line": 1874, "name": "GetNtdllBase", "signature": "HMODULE GetNtdllBase()"}, {"kind": "function", "line": 1922, "name": "isVMByMAC", "signature": "BOOL isVMByMAC()"}, {"doc": "=== EXTRAER SHELLCODE ===", "kind": "function", "line": 1993, "name": "extract_shellcode", "signature": "int extract_shellcode(const char* input, size_t len, unsigned char** out)"}, {"doc": "Function to convert hex to bytes", "kind": "function", "line": 2024, "name": "hex_char_to_byte", "signature": "BYTE hex_char_to_byte(char c)"}, {"kind": "function", "line": 2031, "name": "hex_to_bytes", "signature": "void hex_to_bytes(const char* hex, BYTE* output, size_t len)"}, {"doc": "=== executeLoader ===", "kind": "function", "line": 2038, "name": "executeLoader", "signature": "void executeLoader(void *arg)"}, {"doc": "======================== SHELL INJECTION FUNCTION ========================", "kind": "function", "line": 2094, "name": "ReverseShell", "signature": "void __cdecl ReverseShell(void* arg)"}, {"doc": "=== Hilo para leer salida del proceso (como en el ejemplo que funciona) ===", "kind": "function", "line": 2203, "name": "ReadFromProcess", "signature": "DWORD WINAPI ReadFromProcess(LPVOID lpParam)"}, {"kind": "function", "line": 2277, "name": "GetJitteredSleep", "signature": "DWORD GetJitteredSleep(DWORD base_ms)"}, {"kind": "function", "line": 2282, "name": "GetUsefulSoftware", "signature": "char* GetUsefulSoftware()"}, {"kind": "function", "line": 2317, "name": "base64_encode", "signature": "char* base64_encode(const unsigned char* data, size_t inputLen)"}, {"kind": "function", "line": 2353, "name": "base64_decode", "signature": "char* base64_decode(const char* input, size_t* out_len)"}, {"kind": "function", "line": 2393, "name": "tcp_probe_alive", "signature": "static int tcp_probe_alive(const char* ip)"}, {"kind": "function", "line": 2430, "name": "arp_scan_thread", "signature": "void WINAPI arp_scan_thread(void* param)"}, {"kind": "function", "line": 2448, "name": "discoverLocalHosts", "signature": "void discoverLocalHosts()"}, {"kind": "function", "line": 2512, "name": "discover_worker", "signature": "void WINAPI discover_worker(void* param)"}, {"kind": "function", "line": 2520, "name": "initProxy", "signature": "void initProxy()"}, {"doc": "Function to relay data between sockets", "kind": "function", "line": 2530, "name": "relay_thread", "signature": "void WINAPI relay_thread(void* param)"}, {"doc": "Your proxy_thread function using your exact structures", "kind": "function", "line": 2551, "name": "proxy_thread", "signature": "void WINAPI proxy_thread(void* param)"}, {"doc": "Thread para aceptar conexiones", "kind": "function", "line": 2622, "name": "proxy_accept_thread", "signature": "void WINAPI proxy_accept_thread(void* param)"}, {"kind": "function", "line": 2690, "name": "startProxy", "signature": "BOOL startProxy(const char* listenAddr, const char* targetAddr)"}, {"kind": "function", "line": 2777, "name": "stopProxy", "signature": "BOOL stopProxy(const char* listenAddr)"}, {"kind": "function", "line": 2829, "name": "cleanupProxy", "signature": "void cleanupProxy()"}, {"doc": "Minimal SOCKS5 (CONNECT) listener for operator-side pivoting.", "kind": "function", "line": 2861, "name": "socks_read_full", "signature": "static BOOL socks_read_full(SOCKET sock, unsigned char* buffer, int length)"}, {"kind": "function", "line": 2873, "name": "socks_write_full", "signature": "static BOOL socks_write_full(SOCKET sock, const unsigned char* buffer, int length)"}, {"kind": "function", "line": 2885, "name": "socks_relay_pair", "signature": "static void socks_relay_pair(SOCKET client, SOCKET server)"}, {"kind": "function", "line": 2903, "name": "socks_client_thread", "signature": "void WINAPI socks_client_thread(void* param)"}, {"kind": "function", "line": 3033, "name": "socks_accept_thread", "signature": "void WINAPI socks_accept_thread(void* param)"}, {"kind": "function", "line": 3056, "name": "startSocks", "signature": "BOOL startSocks(int listenPort)"}, {"kind": "function", "line": 3109, "name": "stopSocks", "signature": "BOOL stopSocks(int listenPort)"}, {"doc": "Simplified function for directory compression", "kind": "function", "line": 3129, "name": "compressDirectory", "signature": "BOOL compressDirectory(const char* dirPath)"}, {"doc": "Para netconfig", "kind": "function", "line": 3139, "name": "getNetworkConfig", "signature": "char* getNetworkConfig()"}, {"kind": "function", "line": 3143, "name": "UploadFileToC2", "signature": "BOOL UploadFileToC2(const char* url, const char* filePath)"}, {"doc": "=== handleUpload: sends from the beacon to the C2 ===", "kind": "function", "line": 3317, "name": "handleUpload", "signature": "BOOL handleUpload(const char* command)"}, {"doc": "Function to check whether a file exists", "kind": "function", "line": 3338, "name": "FileExistsA", "signature": "BOOL FileExistsA(const char* filePath)"}, {"doc": "selfdestruct.c", "kind": "function", "line": 3343, "name": "selfDestruct", "signature": "void selfDestruct()"}, {"kind": "function", "line": 3399, "name": "stristr", "signature": "char* stristr(const char* str, const char* pattern)"}, {"kind": "function", "line": 3415, "name": "isSensitiveFile", "signature": "int isSensitiveFile(const char* filename)"}, {"kind": "function", "line": 3462, "name": "searchCredentials", "signature": "char* searchCredentials(const char* basePath)"}, {"doc": "Ofusca los timestamps de un archivo", "kind": "function", "line": 3591, "name": "obfuscateFileTimestamp", "signature": "BOOL obfuscateFileTimestamp(const char* filepath)"}, {"doc": "Recorre directorios buscando archivos sensibles", "kind": "function", "line": 3621, "name": "obfuscateFileTimestamps", "signature": "void obfuscateFileTimestamps(const char* basePath, int depth)"}, {"doc": "traffic.c", "kind": "function", "line": 3685, "name": "simulateLegitimateTraffic", "signature": "void simulateLegitimateTraffic(void* param)"}, {"kind": "function", "line": 3766, "name": "restartClient", "signature": "void restartClient()"}, {"kind": "function", "line": 3807, "name": "checkDebuggers", "signature": "BOOL checkDebuggers()"}, {"kind": "function", "line": 3869, "name": "MapPEToMemory", "signature": "unsigned char* MapPEToMemory(unsigned char* rawPE, DWORD rawSize, DWORD* mappedSize)"}, {"kind": "function", "line": 3892, "name": "downloadAndExecute", "signature": "BOOL downloadAndExecute(const char* url, const char* targetProcess)"}, {"kind": "function", "line": 3942, "name": "DecryptPacket", "signature": "BOOL DecryptPacket(BYTE* buffer, DWORD* buffer_len)"}, {"kind": "function", "line": 4038, "name": "GetIPs", "signature": "char* GetIPs()"}, {"kind": "function", "line": 4072, "name": "GetHostname", "signature": "char* GetHostname()"}, {"kind": "function", "line": 4088, "name": "GetUsername", "signature": "char* GetUsername()"}, {"kind": "function", "line": 4105, "name": "patchAMSI", "signature": "BOOL patchAMSI(void)"}, {"doc": "==================================================================== PE HELPERS (usando winnt.h) ====================================================================", "kind": "function", "line": 4123, "name": "get_nt_headers", "signature": "PIMAGE_NT_HEADERS get_nt_headers(BYTE* buffer)"}, {"kind": "function", "line": 4132, "name": "is_64bit", "signature": "BOOL is_64bit(BYTE* buffer)"}, {"kind": "function", "line": 4138, "name": "get_image_size", "signature": "DWORD get_image_size(BYTE* buffer)"}, {"kind": "function", "line": 4144, "name": "get_entry_point_rva", "signature": "DWORD get_entry_point_rva(BYTE* buffer)"}, {"kind": "function", "line": 4150, "name": "pe_buffer_to_virtual_image", "signature": "BYTE* pe_buffer_to_virtual_image(BYTE* raw_buffer, DWORD* out_size)"}, {"kind": "function", "line": 4180, "name": "create_suspended_process", "signature": "BOOL create_suspended_process(char* path, PROCESS_INFORMATION* pi)"}, {"kind": "function", "line": 4187, "name": "get_remote_image_base", "signature": "ULONGLONG get_remote_image_base(PROCESS_INFORMATION* pi, BOOL is_32bit_target)"}, {"kind": "function", "line": 4281, "name": "update_remote_entry_point", "signature": "BOOL update_remote_entry_point(PROCESS_INFORMATION* pi, ULONGLONG entry_point_va, BOOL is_32bit)"}, {"doc": "==================================================================== MAIN FUNCTION: overWrite ====================================================================", "kind": "function", "line": 4308, "name": "overWrite", "signature": "void overWrite(const char* targetPath, const char* payloadPath)"}, {"doc": "Limpia el historial de comandos de la consola actual", "kind": "function", "line": 4415, "name": "cleanSystemLogs", "signature": "void cleanSystemLogs()"}, {"doc": "ensurePersistence.c", "kind": "function", "line": 4452, "name": "ensurePersistence", "signature": "BOOL ensurePersistence()"}, {"doc": "isSandboxEnvironment.c", "kind": "function", "line": 4513, "name": "isSandboxEnvironment", "signature": "BOOL isSandboxEnvironment()"}, {"kind": "function", "line": 4583, "name": "tryPrivilegeEscalation", "signature": "void tryPrivilegeEscalation()"}, {"kind": "function", "line": 4588, "name": "executeUACBypass", "signature": "BOOL executeUACBypass(const char* payloadPath)"}, {"kind": "function", "line": 4641, "name": "scanPort", "signature": "void scanPort(void* arg)"}, {"doc": "PortScanner.c", "kind": "function", "line": 4692, "name": "PortScanner", "signature": "void PortScanner(char* targetIP, int* ports, int numPorts)"}, {"kind": "function", "line": 4737, "name": "PortScannerWrapper", "signature": "void PortScannerWrapper(void* arg)"}, {"doc": "=== EARLY BIRD + SYSCALL INJECTION ===", "kind": "function", "line": 4760, "name": "EarlyBirdInject", "signature": "BOOL EarlyBirdInject(unsigned char* shellcode, int shellcode_len)"}, {"kind": "function", "line": 4989, "name": "init_aes_context", "signature": "PacketEncryptionContext* init_aes_context(const char* key_hex)"}, {"doc": "retry_http_request.c", "kind": "function", "line": 5007, "name": "retry_http_request", "signature": "char* retry_http_request(const char* url, const char* method, const char* data, int max_retries)"}, {"doc": "exec_cmd.c", "kind": "function", "line": 5270, "name": "exec_cmd", "signature": "char* exec_cmd(const char* cmd)"}, {"kind": "function", "line": 5312, "name": "lb2_hex_nibble", "signature": "static int lb2_hex_nibble(char c)"}, {"kind": "function", "line": 5319, "name": "lb2_parse_pinned_pubkey", "signature": "static int lb2_parse_pinned_pubkey(const char *hex, uint8_t out[32])"}, {"kind": "function", "line": 5334, "name": "lb2_reset_session", "signature": "static void lb2_reset_session(void)"}, {"kind": "function", "line": 5343, "name": "lb2_http_request", "signature": "static lb2_http_resp_t lb2_http_request(const char *url, const char *method,\n                    ..."}, {"kind": "function", "line": 5448, "name": "lb2_ensure_session", "signature": "static int lb2_ensure_session(void)"}, {"kind": "function", "line": 5487, "name": "lb2_get_remote_command", "signature": "static char *lb2_get_remote_command(void)"}, {"kind": "function", "line": 5520, "name": "lb2_send_report", "signature": "static int lb2_send_report(const char *json_str)"}, {"kind": "function", "line": 5541, "name": "GetC2Command", "signature": "char* GetC2Command(const char* host, const char* path)"}, {"kind": "function", "line": 5547, "name": "DownloadToBuffer", "signature": "unsigned char* DownloadToBuffer(const char* url, DWORD* fileSize)"}, {"kind": "function", "line": 5648, "name": "DownloadFromURL", "signature": "BOOL DownloadFromURL(const char* url, const char* filepath)"}, {"kind": "function", "line": 5679, "name": "encrypt_data", "signature": "char* encrypt_data(const char* data)"}, {"kind": "function", "line": 5684, "name": "isValidUUID", "signature": "BOOL isValidUUID(const char* uuid)"}, {"kind": "function", "line": 5709, "name": "deleteFilesDelay", "signature": "void deleteFilesDelay(void* arg)"}, {"kind": "function", "line": 5723, "name": "executeCommand", "signature": "void executeCommand(void* cmdPtr)"}, {"kind": "function", "line": 5732, "name": "handleAtomic", "signature": "void handleAtomic(char* command)"}, {"doc": "=== handleDownload: descarga del C2 al beacon ===", "kind": "function", "line": 5855, "name": "handleDownload", "signature": "BOOL handleDownload(const char* command)"}, {"kind": "function", "line": 5875, "name": "SerializeBeaconString", "signature": "void SerializeBeaconString(char* buffer, int* offset, const char* str)"}, {"kind": "function", "line": 5884, "name": "BeaconDataSerializeString", "signature": "void BeaconDataSerializeString(char* buffer, int* offset, const char* str)"}, {"kind": "function", "line": 5892, "name": "go", "signature": "void go(unsigned char * bof_data, int bof_size, char * args, int args_len)"}, {"kind": "function", "line": 5915, "name": "hooked", "signature": "int hooked()"}, {"doc": "Main command handling function", "kind": "function", "line": 5982, "name": "handleAdversary", "signature": "void handleAdversary(char* command)"}, {"doc": "main.c", "kind": "function", "line": 6537, "name": "main", "signature": "int main()"}, {"kind": "macro", "line": 1, "name": "PSAPI_VERSION", "signature": "#define PSAPI_VERSION"}, {"kind": "macro", "line": 2, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 41, "name": "BOF_CAPTURE_MAX", "signature": "#define BOF_CAPTURE_MAX"}, {"kind": "macro", "line": 158, "name": "_NTSTATUS_DEFINED", "signature": "#define _NTSTATUS_DEFINED"}, {"kind": "macro", "line": 163, "name": "NT_SUCCESS", "signature": "#define NT_SUCCESS(Status)"}, {"kind": "macro", "line": 194, "name": "OBJ_CASE_INSENSITIVE", "signature": "#define OBJ_CASE_INSENSITIVE"}, {"kind": "macro", "line": 196, "name": "FILE_SYNCHRONOUS_IO_NONALERT", "signature": "#define FILE_SYNCHRONOUS_IO_NONALERT"}, {"kind": "macro", "line": 198, "name": "FILE_NON_DIRECTORY_FILE", "signature": "#define FILE_NON_DIRECTORY_FILE"}, {"kind": "macro", "line": 199, "name": "FILE_DIRECTORY_FILE", "signature": "#define FILE_DIRECTORY_FILE"}, {"kind": "macro", "line": 242, "name": "XOR_KEY", "signature": "#define XOR_KEY"}, {"kind": "macro", "line": 243, "name": "DEBUG", "signature": "#define DEBUG"}, {"kind": "macro", "line": 244, "name": "TIMEOUT", "signature": "#define TIMEOUT"}, {"kind": "macro", "line": 245, "name": "MAX_RESPONSE_SIZE", "signature": "#define MAX_RESPONSE_SIZE"}, {"kind": "macro", "line": 246, "name": "MAX_DOWNLOAD_SIZE", "signature": "#define MAX_DOWNLOAD_SIZE"}, {"kind": "macro", "line": 247, "name": "C2_URL", "signature": "#define C2_URL"}, {"kind": "macro", "line": 248, "name": "LB2_SERVER_PUBKEY_HEX", "signature": "#define LB2_SERVER_PUBKEY_HEX"}, {"kind": "macro", "line": 249, "name": "MALEABLE", "signature": "#define MALEABLE"}, {"kind": "macro", "line": 250, "name": "CLIENT_ID", "signature": "#define CLIENT_ID"}, {"kind": "macro", "line": 251, "name": "LCLIENT_ID", "signature": "#define LCLIENT_ID"}, {"kind": "macro", "line": 252, "name": "SLEEP_BASE", "signature": "#define SLEEP_BASE"}, {"kind": "macro", "line": 253, "name": "MIN_JITTER", "signature": "#define MIN_JITTER"}, {"kind": "macro", "line": 254, "name": "MAX_JITTER", "signature": "#define MAX_JITTER"}, {"kind": "macro", "line": 255, "name": "MAX_RETRIES", "signature": "#define MAX_RETRIES"}, {"kind": "macro", "line": 256, "name": "C2_HOST", "signature": "#define C2_HOST"}, {"kind": "macro", "line": 257, "name": "LC2_HOST", "signature": "#define LC2_HOST"}, {"kind": "macro", "line": 258, "name": "C2_USER", "signature": "#define C2_USER"}, {"kind": "macro", "line": 259, "name": "C2_PASS", "signature": "#define C2_PASS"}, {"kind": "macro", "line": 260, "name": "C2_PORT", "signature": "#define C2_PORT"}, {"kind": "macro", "line": 261, "name": "CONFIG_PATH", "signature": "#define CONFIG_PATH"}, {"kind": "macro", "line": 262, "name": "C2_PATH", "signature": "#define C2_PATH"}, {"kind": "macro", "line": 263, "name": "LC2_PATH", "signature": "#define LC2_PATH"}, {"kind": "macro", "line": 305, "name": "min", "signature": "#define min(a,b)"}, {"kind": "macro", "line": 308, "name": "SECURITY_FLAG_IGNORE_REVOCATION", "signature": "#define SECURITY_FLAG_IGNORE_REVOCATION"}, {"kind": "macro", "line": 311, "name": "INVALID_SOCKET", "signature": "#define INVALID_SOCKET"}, {"kind": "macro", "line": 313, "name": "USER_AGENT", "signature": "#define USER_AGENT"}, {"kind": "macro", "line": 314, "name": "USER_AGENT_A", "signature": "#define USER_AGENT_A"}, {"kind": "macro", "line": 315, "name": "IMAGE_DOS_SIGNATURE", "signature": "#define IMAGE_DOS_SIGNATURE"}, {"kind": "macro", "line": 316, "name": "IMAGE_NT_SIGNATURE", "signature": "#define IMAGE_NT_SIGNATURE"}, {"kind": "macro", "line": 317, "name": "IMAGE_NT_OPTIONAL_HDR32_MAGIC", "signature": "#define IMAGE_NT_OPTIONAL_HDR32_MAGIC"}, {"kind": "macro", "line": 318, "name": "IMAGE_NT_OPTIONAL_HDR64_MAGIC", "signature": "#define IMAGE_NT_OPTIONAL_HDR64_MAGIC"}, {"kind": "macro", "line": 320, "name": "SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE", "signature": "#define SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE"}, {"kind": "macro", "line": 323, "name": "SECURITY_FLAG_IGNORE_INVALID_POLICY", "signature": "#define SECURITY_FLAG_IGNORE_INVALID_POLICY"}, {"kind": "macro", "line": 326, "name": "_SECURITY_PACKAGE_DEFINITION_", "signature": "#define _SECURITY_PACKAGE_DEFINITION_"}, {"kind": "macro", "line": 329, "name": "_PROCESS_BASIC_INFORMATION_", "signature": "#define _PROCESS_BASIC_INFORMATION_"}, {"kind": "macro", "line": 331, "name": "_SP_LSA_MODE_INITIALIZE_DEFINED_", "signature": "#define _SP_LSA_MODE_INITIALIZE_DEFINED_"}, {"kind": "macro", "line": 337, "name": "ProcessBasicInformation", "signature": "#define ProcessBasicInformation"}, {"kind": "macro", "line": 340, "name": "CHECK_ERROR", "signature": "#define CHECK_ERROR(cond, msg)"}, {"kind": "macro", "line": 458, "name": "SYSCALL_STUB_SIZE", "signature": "#define SYSCALL_STUB_SIZE"}, {"kind": "macro", "line": 840, "name": "NUM_USER_AGENTS", "signature": "#define NUM_USER_AGENTS"}, {"kind": "macro", "line": 849, "name": "NUM_URLS", "signature": "#define NUM_URLS"}, {"kind": "macro", "line": 856, "name": "NUM_UAS", "signature": "#define NUM_UAS"}, {"kind": "macro", "line": 905, "name": "NT_SUCCESS", "signature": "#define NT_SUCCESS(Status)"}, {"kind": "macro", "line": 1199, "name": "TPRT_MAX_SSN", "signature": "#define TPRT_MAX_SSN"}, {"kind": "macro", "line": 1200, "name": "TPRT_NAME_XOR", "signature": "#define TPRT_NAME_XOR"}, {"kind": "macro", "line": 1273, "name": "SYSCALL_ORIGIN_AUTO", "signature": "#define SYSCALL_ORIGIN_AUTO"}, {"kind": "macro", "line": 1274, "name": "SYSCALL_ORIGIN_TPRT", "signature": "#define SYSCALL_ORIGIN_TPRT"}, {"kind": "macro", "line": 1275, "name": "SYSCALL_ORIGIN_NTDLL", "signature": "#define SYSCALL_ORIGIN_NTDLL"}]}, {"id": "beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "7bf62900a9cdae47", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/blister_loader/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "6d9b098cdd311906", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/blister_loader/blister_loader.c", "kind": "module", "label": "blister_loader.c", "language": "c", "sha256": "ae2691393f48c2cb", "symbol_count": 16, "symbols": [{"kind": "function", "line": 42, "name": "bl_strlen", "signature": "static int bl_strlen(const char *s)"}, {"kind": "function", "line": 49, "name": "bl_copy", "signature": "static int bl_copy(char *dst, int cap, const char *src)"}, {"kind": "function", "line": 62, "name": "bl_eq_ci", "signature": "static int bl_eq_ci(const char *a, const char *b)"}, {"kind": "function", "line": 76, "name": "bl_starts_ci", "signature": "static int bl_starts_ci(const char *text, const char *prefix)"}, {"kind": "function", "line": 90, "name": "bl_contains", "signature": "static int bl_contains(const char *text, const char *needle)"}, {"kind": "function", "line": 102, "name": "b64_value", "signature": "static int b64_value(unsigned char c)"}, {"kind": "function", "line": 111, "name": "decode_b64_file", "signature": "static int decode_b64_file(\n    CreateFileA_t create_file,\n    ReadFile_t read_file,\n    WriteFil..."}, {"kind": "function", "line": 182, "name": "next_token", "signature": "static int next_token(char **cursor, char *end, char *out, int cap)"}, {"kind": "function", "line": 195, "name": "state_name", "signature": "static const char *state_name(DWORD state)"}, {"kind": "function", "line": 208, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 18, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 19, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "macro", "line": 5, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 8, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}, {"kind": "macro", "line": 12, "name": "ERROR_SERVICE_EXISTS", "signature": "#define ERROR_SERVICE_EXISTS"}, {"kind": "macro", "line": 15, "name": "ERROR_SERVICE_ALREADY_RUNNING", "signature": "#define ERROR_SERVICE_ALREADY_RUNNING"}]}, {"id": "bof/calc/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "999fd68c034ff4ab", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/calc/calc.c", "kind": "module", "label": "calc.c", "language": "c", "sha256": "0af0d47c3a77f7cd", "symbol_count": 6, "symbols": [{"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 34, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_GetModuleHandleA", "signature": "extern FARPROC __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern FARPROC __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_LoadLibraryA", "signature": "extern FARPROC __imp_LoadLibraryA;"}, {"kind": "variable", "line": 29, "name": "__imp_GetComputerNameA", "signature": "extern FARPROC __imp_GetComputerNameA;"}, {"kind": "variable", "line": 30, "name": "__imp_CloseHandle", "signature": "extern FARPROC __imp_CloseHandle;"}]}, {"id": "bof/desktop_vnc/desktop_vnc.c", "kind": "module", "label": "desktop_vnc.c", "language": "c", "sha256": "e920fa879965ec7e", "symbol_count": 76, "symbols": [{"kind": "struct", "line": 107, "name": "api_t"}, {"kind": "struct", "line": 130, "name": "vnc_ctx_t"}, {"kind": "function", "line": 148, "name": "heap_get", "signature": "static void *heap_get(SIZE_T size)"}, {"kind": "function", "line": 154, "name": "heap_drop", "signature": "static void heap_drop(void *ptr)"}, {"kind": "function", "line": 160, "name": "memzero", "signature": "static void memzero(void *dst, SIZE_T len)"}, {"kind": "function", "line": 167, "name": "close_handle", "signature": "static void close_handle(HANDLE handle)"}, {"kind": "function", "line": 173, "name": "rows_differ", "signature": "static int rows_differ(const unsigned short *a, const unsigned short *b, int words)"}, {"kind": "function", "line": 183, "name": "load_module", "signature": "static void *load_module(const char *name)"}, {"kind": "function", "line": 188, "name": "proc_addr", "signature": "static void *proc_addr(void *module, const char *name)"}, {"kind": "function", "line": 195, "name": "fill_api", "signature": "static void fill_api(api_t *api)"}, {"kind": "function", "line": 222, "name": "b64_encode", "signature": "static void b64_encode(const unsigned char *src, int len, char *dst, int *out_len)"}, {"kind": "function", "line": 253, "name": "emit_b64", "signature": "static void emit_b64(const unsigned char *data, int len, const char *header)"}, {"kind": "function", "line": 284, "name": "rle_gray", "signature": "static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray, int count)"}, {"kind": "function", "line": 301, "name": "append_str", "signature": "static void append_str(char **cursor, const char *text)"}, {"kind": "function", "line": 307, "name": "append_int", "signature": "static void append_int(char **cursor, int value)"}, {"kind": "function", "line": 325, "name": "parse_tokens", "signature": "static void parse_tokens(const char *args, char tokens[8][32], int *token_count)"}, {"kind": "function", "line": 344, "name": "token_int", "signature": "static int token_int(const char *token, int fallback)"}, {"kind": "function", "line": 361, "name": "go_snap", "signature": "static void go_snap(const char *args)"}, {"kind": "function", "line": 509, "name": "rgb565_capture", "signature": "static void rgb565_capture(vnc_ctx_t *ctx)"}, {"kind": "function", "line": 566, "name": "sock_send_all", "signature": "static int sock_send_all(SOCKET sock, const char *data, int len)"}, {"kind": "function", "line": 579, "name": "sock_recv_fill", "signature": "static int sock_recv_fill(SOCKET sock, char *buffer, int len)"}, {"kind": "function", "line": 592, "name": "put_u16", "signature": "static void put_u16(char *dst, int value)"}, {"kind": "function", "line": 598, "name": "put_u32", "signature": "static void put_u32(char *dst, int value)"}, {"kind": "function", "line": 606, "name": "bitrev8", "signature": "static unsigned char bitrev8(unsigned char b)"}, {"kind": "function", "line": 614, "name": "make_event_name", "signature": "static void make_event_name(char *out, int cap)"}, {"kind": "function", "line": 629, "name": "vnc_des_encrypt", "signature": "static int vnc_des_encrypt(const char *password, const unsigned char challenge[16], unsigned char..."}, {"kind": "function", "line": 675, "name": "random_challenge", "signature": "static void random_challenge(unsigned char out[16])"}, {"kind": "function", "line": 690, "name": "gen_password", "signature": "static void gen_password(char out[9])"}, {"kind": "function", "line": 703, "name": "rfb_handshake", "signature": "static int rfb_handshake(SOCKET client, vnc_ctx_t *ctx)"}, {"kind": "function", "line": 778, "name": "send_framebuffer_update", "signature": "static void send_framebuffer_update(SOCKET client, vnc_ctx_t *ctx, int incremental)"}, {"kind": "function", "line": 841, "name": "rfb_pointer_event", "signature": "static void rfb_pointer_event(vnc_ctx_t *ctx, const char *msg, unsigned char *prev_mask)"}, {"kind": "function", "line": 871, "name": "rfb_key_event", "signature": "static void rfb_key_event(vnc_ctx_t *ctx, const char *msg)"}, {"kind": "function", "line": 970, "name": "serve_client", "signature": "static void serve_client(SOCKET client, vnc_ctx_t *ctx)"}, {"kind": "function", "line": 1063, "name": "vnc_server_thread", "signature": "static DWORD WINAPI vnc_server_thread(void *arg)"}, {"kind": "function", "line": 1113, "name": "go_serve", "signature": "static void go_serve(const char *args)"}, {"kind": "function", "line": 1268, "name": "go_stop", "signature": "static void go_stop(void)"}, {"kind": "function", "line": 1291, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "function", "line": 13, "name": "desktop", "signature": "* watch the live desktop (MITRE T1021.005). * mode = view (default) or full (mouse + keyboard * injection, a documented lab capability). * stop signal the serve thread (named event) to exit. * * Every"}, {"kind": "function", "line": 45, "name": "BeaconPrintf", "signature": "extern void BeaconPrintf(int type, const char *fmt, ...);"}, {"kind": "function", "line": 46, "name": "BofPinSections", "signature": "extern unsigned int BofPinSections(void);"}, {"kind": "function", "line": 47, "name": "BofUnpinSections", "signature": "extern void BofUnpinSections(unsigned int id);"}, {"kind": "function", "line": 48, "name": "BofFreeSectionsAndExitThread", "signature": "extern void BofFreeSectionsAndExitThread(unsigned int id, unsigned int code);"}, {"kind": "function", "line": 81, "name": "short", "signature": "typedef unsigned short (WINAPI *htons_t)(unsigned short);"}, {"kind": "function", "line": 82, "name": "long", "signature": "typedef unsigned long (WINAPI *htonl_t)(unsigned long);"}, {"kind": "function", "line": 678, "name": "char", "signature": "typedef unsigned char (WINAPI *pSystemFunction036)(void *, unsigned long);"}, {"kind": "variable", "line": 50, "name": "__imp_WSAStartup", "signature": "extern void *__imp_WSAStartup;"}, {"kind": "variable", "line": 51, "name": "__imp_WSASocketA", "signature": "extern void *__imp_WSASocketA;"}, {"kind": "variable", "line": 52, "name": "__imp_bind", "signature": "extern void *__imp_bind;"}, {"kind": "variable", "line": 53, "name": "__imp_listen", "signature": "extern void *__imp_listen;"}, {"kind": "variable", "line": 54, "name": "__imp_accept", "signature": "extern void *__imp_accept;"}, {"kind": "variable", "line": 55, "name": "__imp_send", "signature": "extern void *__imp_send;"}, {"kind": "variable", "line": 56, "name": "__imp_recv", "signature": "extern void *__imp_recv;"}, {"kind": "variable", "line": 57, "name": "__imp_closesocket", "signature": "extern void *__imp_closesocket;"}, {"kind": "variable", "line": 58, "name": "__imp_htons", "signature": "extern void *__imp_htons;"}, {"kind": "variable", "line": 59, "name": "__imp_htonl", "signature": "extern void *__imp_htonl;"}, {"kind": "variable", "line": 60, "name": "__imp_select", "signature": "extern void *__imp_select;"}, {"kind": "variable", "line": 61, "name": "__imp_ioctlsocket", "signature": "extern void *__imp_ioctlsocket;"}, {"kind": "variable", "line": 62, "name": "__imp_LoadLibraryA", "signature": "extern void *__imp_LoadLibraryA;"}, {"kind": "variable", "line": 63, "name": "__imp_GetModuleHandleA", "signature": "extern void *__imp_GetModuleHandleA;"}, {"kind": "variable", "line": 64, "name": "__imp_GetProcAddress", "signature": "extern void *__imp_GetProcAddress;"}, {"kind": "variable", "line": 65, "name": "__imp_VirtualAlloc", "signature": "extern void *__imp_VirtualAlloc;"}, {"kind": "variable", "line": 66, "name": "__imp_VirtualFree", "signature": "extern void *__imp_VirtualFree;"}, {"kind": "variable", "line": 67, "name": "__imp_CreateThread", "signature": "extern void *__imp_CreateThread;"}, {"kind": "variable", "line": 68, "name": "__imp_Sleep", "signature": "extern void *__imp_Sleep;"}, {"kind": "variable", "line": 69, "name": "__imp_CloseHandle", "signature": "extern void *__imp_CloseHandle;"}, {"kind": "variable", "line": 70, "name": "__imp_GetTickCount64", "signature": "extern void *__imp_GetTickCount64;"}, {"kind": "variable", "line": 71, "name": "__imp_GetCurrentProcessId", "signature": "extern void *__imp_GetCurrentProcessId;"}, {"kind": "macro", "line": 30, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 34, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 35, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}, {"kind": "macro", "line": 37, "name": "DVNC_MAX_B64", "signature": "#define DVNC_MAX_B64"}, {"kind": "macro", "line": 38, "name": "DVNC_CHUNK", "signature": "#define DVNC_CHUNK"}, {"kind": "macro", "line": 39, "name": "DVNC_DEFAULT_PORT", "signature": "#define DVNC_DEFAULT_PORT"}, {"kind": "macro", "line": 40, "name": "DVNC_DEFAULT_SCALE", "signature": "#define DVNC_DEFAULT_SCALE"}, {"kind": "macro", "line": 41, "name": "DVNC_POLL_MS", "signature": "#define DVNC_POLL_MS"}, {"kind": "macro", "line": 42, "name": "FIONBIO_IOCTL", "signature": "#define FIONBIO_IOCTL"}]}, {"id": "bof/etw/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "73e4412ef1b359dd", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/etw/etw.c", "kind": "module", "label": "etw.c", "language": "c", "sha256": "5027fc7b285855b1", "symbol_count": 5, "symbols": [{"kind": "function", "line": 26, "name": "go", "signature": "void go(char *a,int l)"}, {"doc": "include <windows.h> include \"beacon.h\"", "kind": "variable", "line": 22, "name": "__imp_GetModuleHandleA", "signature": "extern PVOID __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 23, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 24, "name": "__imp_VirtualProtect", "signature": "extern PVOID __imp_VirtualProtect;"}, {"kind": "variable", "line": 25, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}]}, {"id": "bof/test/Test.c", "kind": "module", "label": "Test.c", "language": "c", "sha256": "67be641c41f23622", "symbol_count": 1, "symbols": [{"kind": "function", "line": 3, "name": "go", "signature": "void go(char *args, int alen)"}]}, {"id": "bof/test/amsibypass.c", "kind": "module", "label": "amsibypass.c", "language": "c", "sha256": "41ce083250555650", "symbol_count": 5, "symbols": [{"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 34, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_VirtualProtect", "signature": "extern PVOID __imp_VirtualProtect;"}, {"kind": "variable", "line": 29, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}]}, {"id": "bof/test/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "7544d638e4621997", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/test/cmdwhoami.c", "kind": "module", "label": "cmdwhoami.c", "language": "c", "sha256": "b9928caaa308aaaa", "symbol_count": 4, "symbols": [{"kind": "function", "line": 43, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}]}, {"id": "bof/test/disablelog.c", "kind": "module", "label": "disablelog.c", "language": "c", "sha256": "4ad92928c1a0bebd", "symbol_count": 9, "symbols": [{"kind": "function", "line": 37, "name": "my_wcscmp", "signature": "static int my_wcscmp(const wchar_t *s1, const wchar_t *s2)"}, {"kind": "function", "line": 69, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 27, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 28, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 29, "name": "__imp_GetModuleHandleA", "signature": "extern PVOID __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 30, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "variable", "line": 31, "name": "__imp_OpenProcess", "signature": "extern PVOID __imp_OpenProcess;"}, {"kind": "macro", "line": 20, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 34, "name": "NT_SUCCESS", "signature": "#define NT_SUCCESS(x)"}]}, {"id": "bof/test/getenv.c", "kind": "module", "label": "getenv.c", "language": "c", "sha256": "dd4b8a3dd497bb23", "symbol_count": 2, "symbols": [{"kind": "function", "line": 25, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_GetEnvironmentVariableA", "signature": "extern PVOID __imp_GetEnvironmentVariableA;"}]}, {"id": "bof/test/loadvnc.c", "kind": "module", "label": "loadvnc.c", "language": "c", "sha256": "f6f6eeee3831e0dd", "symbol_count": 8, "symbols": [{"kind": "struct", "line": 35, "name": "_PROCESSENTRY32"}, {"doc": "================================ MANUAL DEFINITIONS ================================ define TH32CS_SNAPPROCESS 0x00000002", "kind": "type_alias", "line": 34, "name": "dwSize", "signature": "typedef struct _PROCESSENTRY32 { DWORD dwSize;"}, {"doc": "================================ HELPER FUNCTION: RUN HIDDEN COMMAND ================================", "kind": "function", "line": 51, "name": "execute_cmd_hidden", "signature": "void execute_cmd_hidden(char* cmd)"}, {"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 81, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "macro", "line": 33, "name": "TH32CS_SNAPPROCESS", "signature": "#define TH32CS_SNAPPROCESS"}]}, {"id": "bof/test/make_table.c", "kind": "module", "label": "make_table.c", "language": "c", "sha256": "327a669a69de5d0d", "symbol_count": 2, "symbols": [{"kind": "function", "line": 17, "name": "Copyright", "signature": "Copyright (c) LazyOwn RedTeam 2025. All rights reserved.\n*/\n\n#include <stdint.h>\n#include <stdio...."}, {"kind": "function", "line": 34, "name": "main", "signature": "void main()"}]}, {"id": "bof/test/persist.c", "kind": "module", "label": "persist.c", "language": "c", "sha256": "284caba25c0b246f", "symbol_count": 4, "symbols": [{"kind": "function", "line": 27, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_RegOpenKeyExA", "signature": "extern PVOID __imp_RegOpenKeyExA;"}, {"kind": "variable", "line": 24, "name": "__imp_RegSetValueExA", "signature": "extern PVOID __imp_RegSetValueExA;"}, {"kind": "variable", "line": 25, "name": "__imp_RegCloseKey", "signature": "extern PVOID __imp_RegCloseKey;"}]}, {"id": "bof/test/persistsvc.c", "kind": "module", "label": "persistsvc.c", "language": "c", "sha256": "ca8423ed0c48847a", "symbol_count": 13, "symbols": [{"doc": "================================ HELPER FUNCTIONS ================================", "kind": "function", "line": 33, "name": "my_memcpy", "signature": "static void* my_memcpy(void* dst, const void* src, size_t len)"}, {"kind": "function", "line": 40, "name": "my_strlen", "signature": "static int my_strlen(const char* str)"}, {"kind": "function", "line": 47, "name": "my_strcat", "signature": "static char* my_strcat(char* dest, const char* src)"}, {"kind": "function", "line": 55, "name": "my_strcmp", "signature": "static int my_strcmp(const char* s1, const char* s2)"}, {"doc": "================================ SERVICE CONTROL HANDLER ================================", "kind": "function", "line": 82, "name": "ServiceHandler", "signature": "DWORD WINAPI ServiceHandler(DWORD dwControl, DWORD dwEventType, LPVOID lpEventData, LPVOID lpCont..."}, {"doc": "================================ SERVICE MAIN FUNCTION ================================", "kind": "function", "line": 116, "name": "ServiceMain", "signature": "VOID WINAPI ServiceMain(DWORD dwArgc, LPSTR *lpszArgv)"}, {"doc": "================================ BOF MAIN FUNCTION ================================", "kind": "function", "line": 251, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 27, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 28, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "macro", "line": 20, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 65, "name": "RESOLVE_API", "signature": "#define RESOLVE_API(lib, name, type)"}, {"kind": "macro", "line": 131, "name": "cleanup", "signature": "#define cleanup"}, {"kind": "macro", "line": 183, "name": "cleanup", "signature": "#define cleanup"}]}, {"id": "bof/test/scan_shellcode.c", "kind": "module", "label": "scan_shellcode.c", "language": "c", "sha256": "16634d568d42673d", "symbol_count": 9, "symbols": [{"kind": "function", "line": 85, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "Symbols", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CreateToolhelp32Snapshot", "signature": "extern PVOID __imp_CreateToolhelp32Snapshot;"}, {"kind": "variable", "line": 29, "name": "__imp_Process32First", "signature": "extern PVOID __imp_Process32First;"}, {"kind": "variable", "line": 30, "name": "__imp_Process32Next", "signature": "extern PVOID __imp_Process32Next;"}, {"kind": "variable", "line": 31, "name": "__imp_OpenProcess", "signature": "extern PVOID __imp_OpenProcess;"}, {"kind": "variable", "line": 32, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "macro", "line": 20, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}]}, {"id": "bof/test/shellcode.c", "kind": "module", "label": "shellcode.c", "language": "c", "sha256": "14098958c53db569", "symbol_count": 3, "symbols": [{"kind": "function", "line": 26, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 24, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}]}, {"doc": "===== MISSING DECLARATIONS =====", "id": "bof/test/sock5.c", "kind": "module", "label": "sock5.c", "language": "c", "sha256": "d85356b6f0d347b3", "symbol_count": 41, "symbols": [{"doc": "pragma pack(push,1)", "kind": "struct", "line": 16, "name": "WSAData"}, {"kind": "struct", "line": 27, "name": "fd_set"}, {"kind": "struct", "line": 32, "name": "timeval"}, {"kind": "struct", "line": 47, "name": "in_addr"}, {"kind": "struct", "line": 49, "name": "sockaddr_in"}, {"kind": "struct", "line": 56, "name": "sockaddr"}, {"kind": "struct", "line": 58, "name": "hostent"}, {"doc": "#define WIN32_LEAN_AND_MEAN #include <windows.h> #include \"beacon.h\" /* ===== MISSING DECLARATIONS =====", "kind": "type_alias", "line": 6, "name": "SOCKET", "signature": "typedef unsigned __int64 SOCKET;"}, {"doc": "pragma pack(push,1)", "kind": "type_alias", "line": 16, "name": "wVersion", "signature": "typedef struct WSAData { WORD wVersion;"}, {"doc": "pragma pack(pop)", "kind": "type_alias", "line": 26, "name": "fd_count", "signature": "typedef struct fd_set { unsigned int fd_count;"}, {"kind": "type_alias", "line": 31, "name": "tv_sec", "signature": "typedef struct timeval { long tv_sec;"}, {"doc": "define FD_SETSIZE 64 define FD_CLR(fd,set) do { if ((set)->fd_count > 0) { u_int __i;for (__i=0;__i<(set)->fd_count;__i++) { if ((set)->fd_array[__i] == (fd)) { while (__i < (set)->fd_count-1) { (set)->fd_array[__i] = (set)->fd_array[__i+1];__i++;} (set)->fd_count--;break;}}}} while(0) define FD_SET(fd,set)   do { if ((set)->fd_count < FD_SETSIZE) (set)->fd_array[(set)->fd_count++] = (fd); } while(0) define FD_ZERO(set)     (((set)->fd_count = 0)) define FD_ISSET(fd,set) (__builtin_memchr((set)->fd_array,(fd),(set)->fd_count*sizeof(SOCKET))!=NULL)", "kind": "type_alias", "line": 42, "name": "u_short", "signature": "typedef unsigned short u_short;"}, {"kind": "type_alias", "line": 44, "name": "u_int", "signature": "typedef unsigned int u_int;"}, {"kind": "type_alias", "line": 45, "name": "u_long", "signature": "typedef unsigned long u_long;"}, {"doc": "typedef int       (WINAPI *LISTEN)(SOCKET, int); typedef SOCKET    (WINAPI *ACCEPT)(SOCKET, struct sockaddr*, int*); typedef int       (WINAPI *CONNECT)(SOCKET, const struct sockaddr*, int); typedef int       (WINAPI *RECV)(SOCKET, char*, int, int); typedef int       (WINAPI *SEND)(SOCKET, const char*, int, int); typedef int       (WINAPI *SELECT)(int, fd_set*, fd_set*, fd_set*, const struct timeval*); typedef int       (WINAPI *CLOSESOCKET)(SOCKET); typedef int       (WINAPI *WSACLEANUP)(void); typedef int       (WINAPI *WSAGETLASTERROR)(void); typedef ULONG     (WINAPI *HTONL)(ULONG); typedef USHORT    (WINAPI *HTONS)(USHORT); typedef USHORT    (WINAPI *NTOHS)(USHORT); /* ===== HELPERS =====", "kind": "function", "line": 107, "name": "my_FD_ISSET", "signature": "static int my_FD_ISSET(SOCKET s, fd_set *set)"}, {"doc": "typedef USHORT    (WINAPI *NTOHS)(USHORT); /* ===== HELPERS ===== static int my_FD_ISSET(SOCKET s, fd_set *set) { if (!set) return 0; for (u_int i = 0; i < set->fd_count; ++i) if (set->fd_array[i] == s) return 1; return 0; } /* ===== GLOBAL VARIABLE ===== static HANDLE g_hShutdownEvent = NULL; /* ===== SOCKS5 HANDLER (only after confirmed handshake) =====", "kind": "function", "line": 118, "name": "HandleSocks5Connection", "signature": "static void HandleSocks5Connection(SOCKET client_sock,\n    CONNECT pConnect, RECV pRecv, SEND pSe..."}, {"doc": "break; } if (pSend(client_sock, buf, n, 0) != n) { BeaconPrintf(CALLBACK_ERROR, \"[SOCKS5] Failed to forward to client\\n\"); break; } BeaconPrintf(CALLBACK_OUTPUT, \"[SOCKS5] Forwarded %d bytes destination->client\\n\", n); } } pCloseSocket(tgt); BeaconPrintf(CALLBACK_OUTPUT, \"[SOCKS5] Tunnel closed\\n\"); } /* ===== PROXY MAIN THREAD =====", "kind": "function", "line": 261, "name": "ProxyThread", "signature": "DWORD WINAPI ProxyThread(LPVOID _)"}, {"doc": "cleanup_srv: pCloseSocket(srv); cleanup_wsa: pWSACleanup(); cleanup_event: if (g_hShutdownEvent) { ((BOOL (WINAPI*)(HANDLE))__imp_CloseHandle)(g_hShutdownEvent); g_hShutdownEvent = NULL; } return 0; } /* ===== ENTRY POINT BOF =====", "kind": "function", "line": 358, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "}; struct sockaddr { unsigned short sa_family; char sa_data[14]; }; struct hostent { char  *h_name; char **h_aliases; short  h_addrtype; short  h_length; char **h_addr_list; #define h_addr h_addr_list[0] }; /* ===== DIRECT IMPORTS =====", "kind": "variable", "line": 68, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 69, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 70, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 71, "name": "__imp_VirtualFree", "signature": "extern PVOID __imp_VirtualFree;"}, {"kind": "variable", "line": 72, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "macro", "line": 1, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 7, "name": "INVALID_SOCKET", "signature": "#define INVALID_SOCKET"}, {"kind": "macro", "line": 8, "name": "SOCKET_ERROR", "signature": "#define SOCKET_ERROR"}, {"kind": "macro", "line": 9, "name": "AF_INET", "signature": "#define AF_INET"}, {"kind": "macro", "line": 10, "name": "SOCK_STREAM", "signature": "#define SOCK_STREAM"}, {"kind": "macro", "line": 11, "name": "IPPROTO_TCP", "signature": "#define IPPROTO_TCP"}, {"kind": "macro", "line": 12, "name": "INADDR_ANY", "signature": "#define INADDR_ANY"}, {"kind": "macro", "line": 13, "name": "INADDR_LOOPBACK", "signature": "#define INADDR_LOOPBACK"}, {"kind": "macro", "line": 37, "name": "FD_SETSIZE", "signature": "#define FD_SETSIZE"}, {"kind": "macro", "line": 38, "name": "FD_CLR", "signature": "#define FD_CLR(fd,set)"}, {"kind": "macro", "line": 39, "name": "FD_SET", "signature": "#define FD_SET(fd,set)"}, {"kind": "macro", "line": 40, "name": "FD_ZERO", "signature": "#define FD_ZERO(set)"}, {"kind": "macro", "line": 41, "name": "FD_ISSET", "signature": "#define FD_ISSET(fd,set)"}, {"kind": "macro", "line": 64, "name": "h_addr", "signature": "#define h_addr"}, {"kind": "macro", "line": 75, "name": "SOCKS5_LISTEN_PORT", "signature": "#define SOCKS5_LISTEN_PORT"}, {"kind": "macro", "line": 76, "name": "SOCKS5_CONTROL_PORT", "signature": "#define SOCKS5_CONTROL_PORT"}, {"kind": "macro", "line": 77, "name": "MAX_PENDING_CONNECTIONS", "signature": "#define MAX_PENDING_CONNECTIONS"}, {"kind": "macro", "line": 78, "name": "BUFFER_SIZE", "signature": "#define BUFFER_SIZE"}]}, {"id": "bof/test/uacbypass.c", "kind": "module", "label": "uacbypass.c", "language": "c", "sha256": "325c1fe07b9b6249", "symbol_count": 5, "symbols": [{"doc": "================================ HELPER FUNCTION: RUN HIDDEN COMMAND ================================", "kind": "function", "line": 33, "name": "execute_hidden_cmd", "signature": "void execute_hidden_cmd(char* cmd)"}, {"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 61, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS (only if they are in your table) ================================", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}]}, {"doc": "================================ DIRECT IMPORTS ================================", "id": "bof/test/upload.c", "kind": "module", "label": "upload.c", "language": "c", "sha256": "ebd2a804d304f5af", "symbol_count": 41, "symbols": [{"kind": "struct", "line": 46, "name": "AES_ctx"}, {"doc": "================================ MANUAL TYPES ================================", "kind": "type_alias", "line": 14, "name": "uint8_t", "signature": "typedef unsigned char uint8_t;"}, {"kind": "type_alias", "line": 15, "name": "uint32_t", "signature": "typedef unsigned int uint32_t;"}, {"kind": "type_alias", "line": 16, "name": "HINTERNET", "signature": "typedef void* HINTERNET;"}, {"kind": "type_alias", "line": 17, "name": "INTERNET_PORT", "signature": "typedef WORD INTERNET_PORT;"}, {"kind": "type_alias", "line": 18, "name": "HCRYPTPROV", "signature": "typedef ULONG_PTR HCRYPTPROV;"}, {"doc": "================================ HELPER FUNCTIONS ================================", "kind": "function", "line": 53, "name": "my_strlen", "signature": "static int my_strlen(const char *s)"}, {"kind": "function", "line": 59, "name": "my_memcpy", "signature": "static void* my_memcpy(void* dst, const void* src, size_t len)"}, {"kind": "function", "line": 66, "name": "my_memset", "signature": "static void* my_memset(void* dst, int val, size_t len)"}, {"kind": "function", "line": 72, "name": "my_contains_dotdot", "signature": "static BOOL my_contains_dotdot(const char* path)"}, {"kind": "function", "line": 81, "name": "my_strchr", "signature": "static char* my_strchr(const char *s, int c)"}, {"doc": "================================ AES (no global data) ================================", "kind": "function", "line": 93, "name": "xtime", "signature": "static uint8_t xtime(uint8_t x)"}, {"kind": "function", "line": 99, "name": "AddRoundKey", "signature": "static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)"}, {"kind": "function", "line": 106, "name": "SubBytes", "signature": "static void SubBytes(state_t* state, const uint8_t* sbox)"}, {"kind": "function", "line": 113, "name": "ShiftRows", "signature": "static void ShiftRows(state_t* state)"}, {"kind": "function", "line": 121, "name": "MixColumns", "signature": "static void MixColumns(state_t* state)"}, {"kind": "function", "line": 133, "name": "Cipher", "signature": "static void Cipher(state_t* state, const uint8_t* RoundKey, const uint8_t* sbox)"}, {"kind": "function", "line": 146, "name": "KeyExpansion", "signature": "static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key, const uint8_t* sbox, const uint8_..."}, {"kind": "function", "line": 174, "name": "AES_init_ctx", "signature": "void AES_init_ctx(AES_ctx* ctx, const uint8_t* key, const uint8_t* sbox, const uint8_t* Rcon)"}, {"kind": "function", "line": 178, "name": "AES_CFB_encrypt_buffer", "signature": "void AES_CFB_encrypt_buffer(AES_ctx* ctx, uint8_t* iv, uint8_t* buf, uint32_t length, const uint8..."}, {"doc": "================================ BASE64 ================================", "kind": "function", "line": 205, "name": "my_base64_encode", "signature": "static char* my_base64_encode(const uint8_t* data, uint32_t len,\n    LPVOID (WINAPI *pVirtualAllo..."}, {"kind": "function", "line": 231, "name": "ParseUploadArgs", "signature": "static void ParseUploadArgs(const char* args, int alen,\n                            char* local_p..."}, {"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 273, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 8, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 9, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "macro", "line": 1, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 20, "name": "PROV_RSA_AES", "signature": "#define PROV_RSA_AES"}, {"kind": "macro", "line": 21, "name": "CRYPT_VERIFYCONTEXT", "signature": "#define CRYPT_VERIFYCONTEXT"}, {"kind": "macro", "line": 23, "name": "AES_BLOCKLEN", "signature": "#define AES_BLOCKLEN"}, {"kind": "macro", "line": 24, "name": "AES256_KEYLEN", "signature": "#define AES256_KEYLEN"}, {"kind": "macro", "line": 25, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 26, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 27, "name": "Nb", "signature": "#define Nb"}, {"kind": "macro", "line": 29, "name": "SECURITY_FLAG_IGNORE_UNKNOWN_CA", "signature": "#define SECURITY_FLAG_IGNORE_UNKNOWN_CA"}, {"kind": "macro", "line": 30, "name": "SECURITY_FLAG_IGNORE_CERT_CN_INVALID", "signature": "#define SECURITY_FLAG_IGNORE_CERT_CN_INVALID"}, {"kind": "macro", "line": 31, "name": "SECURITY_FLAG_IGNORE_CERT_DATE_INVALID", "signature": "#define SECURITY_FLAG_IGNORE_CERT_DATE_INVALID"}, {"kind": "macro", "line": 32, "name": "WINHTTP_OPTION_SECURITY_FLAGS", "signature": "#define WINHTTP_OPTION_SECURITY_FLAGS"}, {"kind": "macro", "line": 35, "name": "WINHTTP_ACCESS_TYPE_NO_PROXY", "signature": "#define WINHTTP_ACCESS_TYPE_NO_PROXY"}, {"kind": "macro", "line": 39, "name": "WINHTTP_NO_PROXY_NAME", "signature": "#define WINHTTP_NO_PROXY_NAME"}, {"kind": "macro", "line": 43, "name": "WINHTTP_NO_PROXY_BYPASS", "signature": "#define WINHTTP_NO_PROXY_BYPASS"}, {"kind": "macro", "line": 244, "name": "NEXT_TOKEN", "signature": "#define NEXT_TOKEN(dst,lim)"}]}, {"id": "bof/test/vncrelay.c", "kind": "module", "label": "vncrelay.c", "language": "c", "sha256": "d42b5a03dac95df3", "symbol_count": 8, "symbols": [{"doc": "================================ FD_ISSET MANUAL ================================", "kind": "function", "line": 62, "name": "my_FD_ISSET", "signature": "int my_FD_ISSET(SOCKET sock, fd_set *set)"}, {"doc": "================================ RELAY TRAFFIC ================================", "kind": "function", "line": 75, "name": "relay_traffic", "signature": "void relay_traffic(SOCKET client_sock, SOCKET vnc_sock)"}, {"doc": "================================ MAIN FUNCTION -- FIXED! ================================", "kind": "function", "line": 132, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 27, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 28, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 29, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 30, "name": "__imp_VirtualFree", "signature": "extern PVOID __imp_VirtualFree;"}, {"kind": "variable", "line": 31, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}]}, {"id": "bof/test/winver.c", "kind": "module", "label": "winver.c", "language": "c", "sha256": "a7ac4c07b5f48edd", "symbol_count": 2, "symbols": [{"kind": "function", "line": 25, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_GetVersionExA", "signature": "extern PVOID __imp_GetVersionExA;"}]}, {"id": "bof/whoami/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "358a84ac7c8ce3d0", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/whoami/whoami.c", "kind": "module", "label": "whoami.c", "language": "c", "sha256": "2d9d017bba7589d7", "symbol_count": 5, "symbols": [{"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 34, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_GetModuleHandleA", "signature": "extern FARPROC __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern FARPROC __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_LoadLibraryA", "signature": "extern FARPROC __imp_LoadLibraryA;"}, {"kind": "variable", "line": 29, "name": "__imp_GetComputerNameA", "signature": "extern FARPROC __imp_GetComputerNameA;"}]}, {"id": "cJSON.c", "kind": "module", "label": "cJSON.c", "language": "c", "sha256": "1e87d4d42a8960cc", "symbol_count": 125, "symbols": [{"kind": "struct", "line": 157, "name": "internal_hooks"}, {"kind": "struct", "line": 88, "name": "error"}, {"kind": "struct", "line": 291, "name": "parse_buffer"}, {"kind": "struct", "line": 482, "name": "printbuffer"}, {"kind": "function", "line": 95, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)"}, {"kind": "function", "line": 100, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)"}, {"kind": "function", "line": 110, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)"}, {"kind": "function", "line": 125, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(const char*) cJSON_Version(void)"}, {"doc": "/* This is a safeguard to prevent copy-pasters from using incompatible C and header files #if (CJSON_VERSION_MAJOR != 1) || (CJSON_VERSION_MINOR != 7) || (CJSON_VERSION_PATCH != 18) #error cJSON.h and cJSON.c have different versions. Make sure that both have the same. #endif CJSON_PUBLIC(const char*) cJSON_Version(void) { static char version[15]; sprintf(version, \"%i.%i.%i\", CJSON_VERSION_MAJOR, CJSON_VERSION_MINOR, CJSON_VERSION_PATCH); return version; } /* Case insensitive string comparison, doesn't consider two NULL pointers equal though", "kind": "function", "line": 134, "name": "case_insensitive_strcmp", "signature": "static int case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)"}, {"doc": "} return tolower(*string1) - tolower(*string2); } typedef struct internal_hooks { void *(CJSON_CDECL *allocate)(size_t size); void (CJSON_CDECL *deallocate)(void *pointer); void *(CJSON_CDECL *reallocate)(void *pointer, size_t size); } internal_hooks; #if defined(_MSC_VER) /* work around MSVC error C2322: '...' address of dllimport '...' is not static", "kind": "function", "line": 166, "name": "internal_malloc", "signature": "static void * CJSON_CDECL internal_malloc(size_t size)"}, {"kind": "function", "line": 170, "name": "internal_free", "signature": "static void CJSON_CDECL internal_free(void *pointer)"}, {"kind": "function", "line": 174, "name": "internal_realloc", "signature": "static void * CJSON_CDECL internal_realloc(void *pointer, size_t size)"}, {"kind": "function", "line": 189, "name": "cJSON_strdup", "signature": "static unsigned char* cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)"}, {"kind": "function", "line": 210, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)"}, {"doc": "if (hooks->free_fn != NULL) { global_hooks.deallocate = hooks->free_fn; } /* use realloc only if both free and malloc are used global_hooks.reallocate = NULL; if ((global_hooks.allocate == malloc) && (global_hooks.deallocate == free)) { global_hooks.reallocate = realloc; } } /* Internal constructor.", "kind": "function", "line": 242, "name": "cJSON_New_Item", "signature": "static cJSON *cJSON_New_Item(const internal_hooks * const hooks)"}, {"doc": "item->valuestring = NULL; } if (!(item->type & cJSON_StringIsConst) && (item->string != NULL)) { global_hooks.deallocate(item->string); item->string = NULL; } global_hooks.deallocate(item); item = next; } } /* get the decimal point character of the current locale", "kind": "function", "line": 281, "name": "get_decimal_point", "signature": "static unsigned char get_decimal_point(void)"}, {"doc": "size_t offset; size_t depth; /* How deeply nested (in arrays/objects) is the input at the current offset. internal_hooks hooks; } parse_buffer; /* check if the given size is left to read in a given parse buffer (starting with 1) #define can_read(buffer, size) ((buffer != NULL) && (((buffer)->offset + size) <= (buffer)->length)) /* check if the buffer can be accessed at the given index (starting with 0) #define can_access_at_index(buffer, index) ((buffer != NULL) && (((buffer)->offset + index) < (buffer)->length)) #define cannot_access_at_index(buffer, index) (!can_access_at_index(buffer, index)) /* get a pointer to the buffer at the position #define buffer_at_offset(buffer) ((buffer)->content + (buffer)->offset) /* Parse the input text to generate a number, and populate the result into item.", "kind": "function", "line": 309, "name": "parse_number", "signature": "static cJSON_bool parse_number(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "} typedef struct { unsigned char *buffer; size_t length; size_t offset; size_t depth; /* current nesting depth (for formatted printing) cJSON_bool noalloc; cJSON_bool format; /* is this print a formatted print internal_hooks hooks; } printbuffer; /* realloc printbuffer if necessary to have at least \"needed\" bytes more", "kind": "function", "line": 494, "name": "ensure", "signature": "static unsigned char* ensure(printbuffer * const p, size_t needed)"}, {"doc": "p->buffer = NULL; return NULL; } memcpy(newbuffer, p->buffer, p->offset + 1); p->hooks.deallocate(p->buffer); } p->length = newsize; p->buffer = newbuffer; return newbuffer + p->offset; } /* calculate the new length of the string in a printbuffer and update the offset", "kind": "function", "line": 579, "name": "update_offset", "signature": "static void update_offset(printbuffer * const buffer)"}, {"doc": "/* calculate the new length of the string in a printbuffer and update the offset static void update_offset(printbuffer * const buffer) { const unsigned char *buffer_pointer = NULL; if ((buffer == NULL) || (buffer->buffer == NULL)) { return; } buffer_pointer = buffer->buffer + buffer->offset; buffer->offset += strlen((const char*)buffer_pointer); } /* securely comparison of floating-point variables", "kind": "function", "line": 592, "name": "compare_double", "signature": "static cJSON_bool compare_double(double a, double b)"}, {"doc": "} buffer_pointer = buffer->buffer + buffer->offset; buffer->offset += strlen((const char*)buffer_pointer); } /* securely comparison of floating-point variables static cJSON_bool compare_double(double a, double b) { double maxVal = fabs(a) > fabs(b) ? fabs(a) : fabs(b); return (fabs(a - b) <= maxVal * DBL_EPSILON); } /* Render the number nicely from the given item into a string.", "kind": "function", "line": 599, "name": "print_number", "signature": "static cJSON_bool print_number(const cJSON * const item, printbuffer * const output_buffer)"}, {"doc": "output_pointer[i] = '.'; continue; } output_pointer[i] = number_buffer[i]; } output_pointer[i] = '\\0'; output_buffer->offset += (size_t)length; return true; } /* parse 4 digit hexadecimal number", "kind": "function", "line": 669, "name": "parse_hex4", "signature": "static unsigned parse_hex4(const unsigned char * const input)"}, {"doc": "converts a UTF-16 literal to UTF-8 * A literal can be one or two sequences of the form \\uXXXX", "kind": "function", "line": 706, "name": "utf16_literal_to_utf8", "signature": "static unsigned char utf16_literal_to_utf8(const unsigned char * const input_pointer, const unsig..."}, {"doc": "else { (*output_pointer)[0] = (unsigned char)(codepoint & 0x7F); } output_pointer += utf8_length; return sequence_length; fail: return 0; } /* Parse the input text into an unescaped cinput, and populate item.", "kind": "function", "line": 827, "name": "parse_string", "signature": "static cJSON_bool parse_string(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "{ input_buffer->hooks.deallocate(output); output = NULL; } if (input_pointer != NULL) { input_buffer->offset = (size_t)(input_pointer - input_buffer->content); } return false; } /* Render the cstring provided to an escaped version that can be printed.", "kind": "function", "line": 957, "name": "print_string_ptr", "signature": "static cJSON_bool print_string_ptr(const unsigned char * const input, printbuffer * const output_..."}, {"doc": "/* escape and print as unicode codepoint sprintf((char*)output_pointer, \"u%04x\", *input_pointer); output_pointer += 4; break; } } } output[output_length + 1] = '\"'; output[output_length + 2] = '\\0'; return true; } /* Invoke print_string_ptr (which is useful) on an item.", "kind": "function", "line": 1079, "name": "print_string", "signature": "static cJSON_bool print_string(const cJSON * const item, printbuffer * const p)"}, {"doc": "static cJSON_bool print_string(const cJSON * const item, printbuffer * const p) { return print_string_ptr((unsigned char*)item->valuestring, p); } /* Predeclare these prototypes. static cJSON_bool parse_value(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_value(const cJSON * const item, printbuffer * const output_buffer); static cJSON_bool parse_array(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_array(const cJSON * const item, printbuffer * const output_buffer); static cJSON_bool parse_object(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_object(const cJSON * const item, printbuffer * const output_buffer); /* Utility to jump whitespace and cr/lf", "kind": "function", "line": 1093, "name": "buffer_skip_whitespace", "signature": "static parse_buffer *buffer_skip_whitespace(parse_buffer * const buffer)"}, {"doc": "while (can_access_at_index(buffer, 0) && (buffer_at_offset(buffer)[0] <= 32)) { buffer->offset++; } if (buffer->offset == buffer->length) { buffer->offset--; } return buffer; } /* skip the UTF-8 BOM (byte order mark) if it is at the beginning of a buffer", "kind": "function", "line": 1119, "name": "skip_utf8_bom", "signature": "static parse_buffer *skip_utf8_bom(parse_buffer * const buffer)"}, {"kind": "function", "line": 1134, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_ParseWithOpts(const char *value, const char **return_parse_end, cJSON..."}, {"kind": "function", "line": 1236, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_ParseWithLength(const char *value, size_t buffer_length)"}, {"kind": "function", "line": 1243, "name": "print", "signature": "static unsigned char *print(const cJSON * const item, cJSON_bool format, const internal_hooks * c..."}, {"kind": "function", "line": 1316, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(char *) cJSON_PrintUnformatted(const cJSON *item)"}, {"kind": "function", "line": 1321, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(char *) cJSON_PrintBuffered(const cJSON *item, int prebuffer, cJSON_bool fmt)"}, {"kind": "function", "line": 1352, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_PrintPreallocated(cJSON *item, char *buffer, const int length, con..."}, {"doc": "return false; } p.buffer = (unsigned char*)buffer; p.length = (size_t)length; p.offset = 0; p.noalloc = true; p.format = format; p.hooks = global_hooks; return print_value(item, &p); } /* Parser core - when encountering text, process appropriately.", "kind": "function", "line": 1372, "name": "parse_value", "signature": "static cJSON_bool parse_value(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "if (can_access_at_index(input_buffer, 0) && (buffer_at_offset(input_buffer)[0] == '[')) { return parse_array(item, input_buffer); } /* object if (can_access_at_index(input_buffer, 0) && (buffer_at_offset(input_buffer)[0] == '{')) { return parse_object(item, input_buffer); } return false; } /* Render a value to text.", "kind": "function", "line": 1427, "name": "print_value", "signature": "static cJSON_bool print_value(const cJSON * const item, printbuffer * const output_buffer)"}, {"doc": "return print_string(item, output_buffer); case cJSON_Array: return print_array(item, output_buffer); case cJSON_Object: return print_object(item, output_buffer); default: return false; } } /* Build an array from input text.", "kind": "function", "line": 1501, "name": "parse_array", "signature": "static cJSON_bool parse_array(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an array to text", "kind": "function", "line": 1599, "name": "print_array", "signature": "static cJSON_bool print_array(const cJSON * const item, printbuffer * const output_buffer)"}, {"doc": "output_pointer = ensure(output_buffer, 2); if (output_pointer == NULL) { return false; } output_pointer++ = ']'; output_pointer = '\\0'; output_buffer->depth--; return true; } /* Build an object from the text.", "kind": "function", "line": 1661, "name": "parse_object", "signature": "static cJSON_bool parse_object(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an object to text.", "kind": "function", "line": 1780, "name": "print_object", "signature": "static cJSON_bool print_object(const cJSON * const item, printbuffer * const output_buffer)"}, {"kind": "function", "line": 1916, "name": "get_array_item", "signature": "static cJSON* get_array_item(const cJSON *array, size_t index)"}, {"kind": "function", "line": 1935, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_GetArrayItem(const cJSON *array, int index)"}, {"kind": "function", "line": 1945, "name": "get_object_item", "signature": "static cJSON *get_object_item(const cJSON * const object, const char * const name, const cJSON_bo..."}, {"kind": "function", "line": 1977, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_GetObjectItem(const cJSON * const object, const char * const string)"}, {"kind": "function", "line": 1982, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON * const object, const char * c..."}, {"kind": "function", "line": 1987, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string)"}, {"doc": "return get_object_item(object, string, false); } CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON * const object, const char * const string) { return get_object_item(object, string, true); } CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string) { return cJSON_GetObjectItem(object, string) ? 1 : 0; } /* Utility for array list handling.", "kind": "function", "line": 1993, "name": "suffix_object", "signature": "static void suffix_object(cJSON *prev, cJSON *item)"}, {"doc": "CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string) { return cJSON_GetObjectItem(object, string) ? 1 : 0; } /* Utility for array list handling. static void suffix_object(cJSON *prev, cJSON *item) { prev->next = item; item->prev = prev; } /* Utility for handling references.", "kind": "function", "line": 2000, "name": "create_reference", "signature": "static cJSON *create_reference(const cJSON *item, const internal_hooks * const hooks)"}, {"kind": "function", "line": 2021, "name": "add_item_to_array", "signature": "static cJSON_bool add_item_to_array(cJSON *array, cJSON *item)"}, {"doc": "/* Add item to array/object. CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToArray(cJSON *array, cJSON *item) { return add_item_to_array(array, item); } #if defined(__clang__) || (defined(__GNUC__) && ((__GNUC__ > 4) || ((__GNUC__ == 4) && (__GNUC__-MINOR__ > 5)))) #pragma GCC diagnostic push #endif #ifdef __GNUC__ #pragma GCC diagnostic ignored \"-Wcast-qual\" #endif /* helper function to cast away const", "kind": "function", "line": 2066, "name": "cast_away_const", "signature": "static void* cast_away_const(const void* string)"}, {"kind": "function", "line": 2075, "name": "add_item_to_object", "signature": "static cJSON_bool add_item_to_object(cJSON * const object, const char * const string, cJSON * con..."}, {"kind": "function", "line": 2112, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)"}, {"kind": "function", "line": 2123, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToArray(cJSON *array, cJSON *item)"}, {"kind": "function", "line": 2133, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToObject(cJSON *object, const char *string, cJSON ..."}, {"kind": "function", "line": 2143, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddNullToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2155, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddTrueToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2167, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddFalseToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2179, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddBoolToObject(cJSON * const object, const char * const name, const c..."}, {"kind": "function", "line": 2191, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddNumberToObject(cJSON * const object, const char * const name, const..."}, {"kind": "function", "line": 2203, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddStringToObject(cJSON * const object, const char * const name, const..."}, {"kind": "function", "line": 2215, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddRawToObject(cJSON * const object, const char * const name, const ch..."}, {"kind": "function", "line": 2227, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddObjectToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2239, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddArrayToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2251, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemViaPointer(cJSON *parent, cJSON * const item)"}, {"kind": "function", "line": 2287, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromArray(cJSON *array, int which)"}, {"kind": "function", "line": 2297, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_DeleteItemFromArray(cJSON *array, int which)"}, {"kind": "function", "line": 2302, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObject(cJSON *object, const char *string)"}, {"kind": "function", "line": 2309, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObjectCaseSensitive(cJSON *object, const char *string)"}, {"kind": "function", "line": 2316, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_DeleteItemFromObject(cJSON *object, const char *string)"}, {"kind": "function", "line": 2321, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_DeleteItemFromObjectCaseSensitive(cJSON *object, const char *string)"}, {"kind": "function", "line": 2363, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemViaPointer(cJSON * const parent, cJSON * const item, cJ..."}, {"kind": "function", "line": 2413, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInArray(cJSON *array, int which, cJSON *newitem)"}, {"kind": "function", "line": 2423, "name": "replace_item_in_object", "signature": "static cJSON_bool replace_item_in_object(cJSON *object, const char *string, cJSON *replacement, c..."}, {"kind": "function", "line": 2446, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObject(cJSON *object, const char *string, cJSON *newi..."}, {"kind": "function", "line": 2451, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObjectCaseSensitive(cJSON *object, const char *string..."}, {"kind": "function", "line": 2468, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateTrue(void)"}, {"kind": "function", "line": 2479, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateFalse(void)"}, {"kind": "function", "line": 2490, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateBool(cJSON_bool boolean)"}, {"kind": "function", "line": 2501, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateNumber(double num)"}, {"kind": "function", "line": 2526, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateString(const char *string)"}, {"kind": "function", "line": 2543, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateStringReference(const char *string)"}, {"kind": "function", "line": 2555, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateObjectReference(const cJSON *child)"}, {"kind": "function", "line": 2567, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateArrayReference(const cJSON *child)"}, {"kind": "function", "line": 2579, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateRaw(const char *raw)"}, {"kind": "function", "line": 2596, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateArray(void)"}, {"kind": "function", "line": 2607, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateObject(void)"}, {"kind": "function", "line": 2659, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateFloatArray(const float *numbers, int count)"}, {"kind": "function", "line": 2699, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateDoubleArray(const double *numbers, int count)"}, {"kind": "function", "line": 2739, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateStringArray(const char *const *strings, int count)"}, {"kind": "function", "line": 2786, "name": "cJSON_Duplicate_rec", "signature": "cJSON * cJSON_Duplicate_rec(const cJSON *item, size_t depth, cJSON_bool recurse)"}, {"kind": "function", "line": 2873, "name": "skip_oneline_comment", "signature": "static void skip_oneline_comment(char **input)"}, {"kind": "function", "line": 2886, "name": "skip_multiline_comment", "signature": "static void skip_multiline_comment(char **input)"}, {"kind": "function", "line": 2900, "name": "minify_string", "signature": "static void minify_string(char **input, char **output)"}, {"kind": "function", "line": 2922, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_Minify(char *json)"}, {"kind": "function", "line": 2972, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsInvalid(const cJSON * const item)"}, {"kind": "function", "line": 2982, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsFalse(const cJSON * const item)"}, {"kind": "function", "line": 2992, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsTrue(const cJSON * const item)"}, {"kind": "function", "line": 3002, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsBool(const cJSON * const item)"}, {"kind": "function", "line": 3012, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsNull(const cJSON * const item)"}, {"kind": "function", "line": 3022, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsNumber(const cJSON * const item)"}, {"kind": "function", "line": 3032, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsString(const cJSON * const item)"}, {"kind": "function", "line": 3042, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsArray(const cJSON * const item)"}, {"kind": "function", "line": 3052, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsObject(const cJSON * const item)"}, {"kind": "function", "line": 3062, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsRaw(const cJSON * const item)"}, {"kind": "function", "line": 3072, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_..."}, {"kind": "function", "line": 3157, "name": "cJSON_ArrayForEach", "signature": "cJSON_ArrayForEach(a_element, a)"}, {"doc": "doing this twice, once on a and b to prevent true comparison if a subset of b * TODO: Do this the proper way, this is just a fix for now", "kind": "function", "line": 3173, "name": "cJSON_ArrayForEach", "signature": "cJSON_ArrayForEach(b_element, b)"}, {"kind": "function", "line": 3194, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void *) cJSON_malloc(size_t size)"}, {"kind": "function", "line": 3199, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_free(void *object)"}, {"kind": "macro", "line": 28, "name": "_CRT_SECURE_NO_DEPRECATE", "signature": "#define _CRT_SECURE_NO_DEPRECATE"}, {"kind": "macro", "line": 65, "name": "true", "signature": "#define true"}, {"kind": "macro", "line": 70, "name": "false", "signature": "#define false"}, {"kind": "macro", "line": 74, "name": "isinf", "signature": "#define isinf(d)"}, {"kind": "macro", "line": 77, "name": "isnan", "signature": "#define isnan(d)"}, {"kind": "macro", "line": 82, "name": "NAN", "signature": "#define NAN"}, {"kind": "macro", "line": 84, "name": "NAN", "signature": "#define NAN"}, {"kind": "macro", "line": 179, "name": "internal_malloc", "signature": "#define internal_malloc"}, {"kind": "macro", "line": 180, "name": "internal_free", "signature": "#define internal_free"}, {"kind": "macro", "line": 181, "name": "internal_realloc", "signature": "#define internal_realloc"}, {"kind": "macro", "line": 185, "name": "static_strlen", "signature": "#define static_strlen(string_literal)"}, {"kind": "macro", "line": 301, "name": "can_read", "signature": "#define can_read(buffer, size)"}, {"kind": "macro", "line": 303, "name": "can_access_at_index", "signature": "#define can_access_at_index(buffer, index)"}, {"kind": "macro", "line": 304, "name": "cannot_access_at_index", "signature": "#define cannot_access_at_index(buffer, index)"}, {"kind": "macro", "line": 306, "name": "buffer_at_offset", "signature": "#define buffer_at_offset(buffer)"}, {"kind": "macro", "line": 1241, "name": "cjson_min", "signature": "#define cjson_min(a, b)"}]}, {"id": "cJSON.h", "kind": "module", "label": "cJSON.h", "language": "h", "sha256": "b660b400b8461ea8", "symbol_count": 37, "symbols": [{"doc": "#define cJSON_Invalid (0) #define cJSON_False  (1 << 0) #define cJSON_True   (1 << 1) #define cJSON_NULL   (1 << 2) #define cJSON_Number (1 << 3) #define cJSON_String (1 << 4) #define cJSON_Array  (1 << 5) #define cJSON_Object (1 << 6) #define cJSON_Raw    (1 << 7) /* raw json #define cJSON_IsReference 256 #define cJSON_StringIsConst 512 /* The cJSON structure:", "kind": "struct", "line": 92, "name": "cJSON"}, {"kind": "struct", "line": 114, "name": "cJSON_Hooks"}, {"kind": "type_alias", "line": 120, "name": "cJSON_bool", "signature": "typedef int cJSON_bool;"}, {"kind": "function", "line": 249, "name": "sensitive", "signature": "* case_sensitive determines if object keys are treated case sensitive (1) or case insensitive (0) */ CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_bo"}, {"doc": "ifdef __cplusplus", "kind": "variable", "line": 27, "name": "next", "signature": "extern \"C\" { #endif #if !defined(__WINDOWS__) && (defined(WIN32) || defined(WIN64) || defined(_MSC_VER) || defined(_WIN32)) #define __WINDOWS__ #endif #ifdef __WINDOWS__ /* When compiling for windows,"}, {"kind": "macro", "line": 24, "name": "cJSON__h", "signature": "#define cJSON__h"}, {"kind": "macro", "line": 32, "name": "__WINDOWS__", "signature": "#define __WINDOWS__"}, {"kind": "macro", "line": 44, "name": "CJSON_CDECL", "signature": "#define CJSON_CDECL"}, {"kind": "macro", "line": 45, "name": "CJSON_STDCALL", "signature": "#define CJSON_STDCALL"}, {"kind": "macro", "line": 49, "name": "CJSON_EXPORT_SYMBOLS", "signature": "#define CJSON_EXPORT_SYMBOLS"}, {"kind": "macro", "line": 53, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 55, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 57, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 60, "name": "CJSON_CDECL", "signature": "#define CJSON_CDECL"}, {"kind": "macro", "line": 61, "name": "CJSON_STDCALL", "signature": "#define CJSON_STDCALL"}, {"kind": "macro", "line": 64, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 66, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 71, "name": "CJSON_VERSION_MAJOR", "signature": "#define CJSON_VERSION_MAJOR"}, {"kind": "macro", "line": 72, "name": "CJSON_VERSION_MINOR", "signature": "#define CJSON_VERSION_MINOR"}, {"kind": "macro", "line": 73, "name": "CJSON_VERSION_PATCH", "signature": "#define CJSON_VERSION_PATCH"}, {"kind": "macro", "line": 78, "name": "cJSON_Invalid", "signature": "#define cJSON_Invalid"}, {"kind": "macro", "line": 79, "name": "cJSON_False", "signature": "#define cJSON_False"}, {"kind": "macro", "line": 80, "name": "cJSON_True", "signature": "#define cJSON_True"}, {"kind": "macro", "line": 81, "name": "cJSON_NULL", "signature": "#define cJSON_NULL"}, {"kind": "macro", "line": 82, "name": "cJSON_Number", "signature": "#define cJSON_Number"}, {"kind": "macro", "line": 83, "name": "cJSON_String", "signature": "#define cJSON_String"}, {"kind": "macro", "line": 84, "name": "cJSON_Array", "signature": "#define cJSON_Array"}, {"kind": "macro", "line": 85, "name": "cJSON_Object", "signature": "#define cJSON_Object"}, {"kind": "macro", "line": 86, "name": "cJSON_Raw", "signature": "#define cJSON_Raw"}, {"kind": "macro", "line": 88, "name": "cJSON_IsReference", "signature": "#define cJSON_IsReference"}, {"kind": "macro", "line": 89, "name": "cJSON_StringIsConst", "signature": "#define cJSON_StringIsConst"}, {"kind": "macro", "line": 126, "name": "CJSON_NESTING_LIMIT", "signature": "#define CJSON_NESTING_LIMIT"}, {"kind": "macro", "line": 132, "name": "CJSON_CIRCULAR_LIMIT", "signature": "#define CJSON_CIRCULAR_LIMIT"}, {"kind": "macro", "line": 270, "name": "cJSON_SetIntValue", "signature": "#define cJSON_SetIntValue(object, number)"}, {"kind": "macro", "line": 273, "name": "cJSON_SetNumberValue", "signature": "#define cJSON_SetNumberValue(object, number)"}, {"kind": "macro", "line": 278, "name": "cJSON_SetBoolValue", "signature": "#define cJSON_SetBoolValue(object, boolValue)"}, {"kind": "macro", "line": 285, "name": "cJSON_ArrayForEach", "signature": "#define cJSON_ArrayForEach(element, array)"}]}, {"doc": "=== beacon-GEN v1.2 ===", "id": "gen_beacon.sh", "kind": "module", "label": "gen_beacon.sh", "language": "sh", "sha256": "02a89b9732db4866", "symbol_count": 3, "symbols": [{"doc": "=== FUNCIONES ===", "kind": "function", "line": 47, "name": "show_help"}, {"doc": "=== XOR STRING TO BYTES ===", "kind": "function", "line": 242, "name": "xor_string"}, {"kind": "function", "line": 320, "name": "crc32"}]}, {"doc": "1. Generar DLL", "id": "gen_dll.sh", "kind": "module", "label": "gen_dll.sh", "language": "sh", "sha256": "141d825c9678889d", "symbol_count": 0, "symbols": []}, {"doc": "=== DEFAULT CONFIGURATION ===", "id": "gen_dll_rev.sh", "kind": "module", "label": "gen_dll_rev.sh", "language": "sh", "sha256": "cac4b7ee93482f34", "symbol_count": 1, "symbols": [{"doc": "=== USAGE ===", "kind": "function", "line": 12, "name": "usage"}]}, {"doc": "=== DEFAULT CONFIGURATION ===", "id": "gen_dll_ss.sh", "kind": "module", "label": "gen_dll_ss.sh", "language": "sh", "sha256": "8e2701eb6df73daa", "symbol_count": 1, "symbols": [{"doc": "=== USAGE ===", "kind": "function", "line": 10, "name": "usage"}]}, {"doc": "=== DEFAULT CONFIGURATION ===", "id": "gen_key.sh", "kind": "module", "label": "gen_key.sh", "language": "sh", "sha256": "ad30fa886634b88b", "symbol_count": 1, "symbols": [{"doc": "=== USAGE ===", "kind": "function", "line": 10, "name": "usage"}]}, {"doc": "=== gen_cmd_dll.sh v1.0 === Generates DLL and obfuscated shellcode to run a command Usage: ./gen_cmd_dll.sh --cmd \"powershell...\" [--key 0x33] [--output payload]", "id": "gen_module.sh", "kind": "module", "label": "gen_module.sh", "language": "sh", "sha256": "5100dba85d246ece", "symbol_count": 2, "symbols": [{"doc": "=== FUNCTIONS ===", "kind": "function", "line": 18, "name": "show_help"}, {"doc": "Function to obfuscate binary with XOR and convert to \\x..", "kind": "function", "line": 35, "name": "xor_obfuscate"}]}, {"doc": "BOF Bindings Generator for Cobalt Strike Author: Gris Iscomeback Email: grisiscomeback@gmail.com Creation Date: 13/08/2024 License: AGPL v3  Generates: - COFFLoader3.c: full COFF loader with DJB2 hash table - bof_test.c: ready-to-compile BOF with all imports and example", "id": "generate_hashs.py", "kind": "module", "label": "generate_hashs.py", "language": "py", "sha256": "023ebad2d7b8e8cd", "symbol_count": 4, "symbols": [{"kind": "function", "line": 23, "name": "djb2", "signature": "def djb2(s)"}, {"kind": "function", "line": 223, "name": "generate_coff_loader", "signature": "def generate_coff_loader()"}, {"kind": "function", "line": 491, "name": "generate_bof_test", "signature": "def generate_bof_test()"}, {"kind": "function", "line": 553, "name": "main", "signature": "def main()"}]}, {"id": "install.sh", "kind": "module", "label": "install.sh", "language": "sh", "sha256": "c907d80fd6734993", "symbol_count": 0, "symbols": []}, {"doc": "This file serves to solve compatibility issues between different", "id": "lb2/common/compat.h", "kind": "module", "label": "compat.h", "language": "h", "sha256": "147888609f219405", "symbol_count": 10, "symbols": [{"doc": "This file serves to solve compatibility issues between different versions of compilers.  This file is allowed to use #ifdefs and toggle things by compiler versions.  From https://github.com/gcc-mirror/gcc/blob/af73a8b2027d9ab64944d7dbbb48e207d7790ce6/gcc/config/i386/avxintrin.h#L62-L71 /* Unaligned versions of the vector types define UNALIGNED_VECTOR_POLYFILL_GCC \\", "kind": "function", "line": 13, "name": "__attribute__", "signature": "typedef float __m256_u __attribute__ ((__vector_size__ (32), __may_alias__, __aligned__ (1)));"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_COMMON_COMPAT_H", "signature": "#define PQCLEAN_COMMON_COMPAT_H"}, {"kind": "macro", "line": 12, "name": "UNALIGNED_VECTOR_POLYFILL_GCC", "signature": "#define UNALIGNED_VECTOR_POLYFILL_GCC"}, {"kind": "macro", "line": 34, "name": "__m256_u", "signature": "#define __m256_u"}, {"kind": "macro", "line": 35, "name": "__m256d_u", "signature": "#define __m256d_u"}, {"kind": "macro", "line": 36, "name": "__m256i_u", "signature": "#define __m256i_u"}, {"kind": "macro", "line": 52, "name": "PQCLEAN_VLA", "signature": "# define PQCLEAN_VLA(__t,__x,__s)"}, {"kind": "macro", "line": 54, "name": "PQCLEAN_VLA", "signature": "# define PQCLEAN_VLA(__t,__x,__s)"}, {"kind": "macro", "line": 68, "name": "PQCLEAN_PREVENT_BRANCH_HACK", "signature": "# define PQCLEAN_PREVENT_BRANCH_HACK(b)"}, {"kind": "macro", "line": 70, "name": "PQCLEAN_PREVENT_BRANCH_HACK", "signature": "# define PQCLEAN_PREVENT_BRANCH_HACK(b)"}]}, {"doc": "Based on the public domain implementation in", "id": "lb2/common/fips202.c", "kind": "module", "label": "fips202.c", "language": "c", "sha256": "afe6908e0bbf07db", "symbol_count": 51, "symbols": [{"doc": "Name:        load64  Description: Load 8 bytes into uint64_t in little-endian order  Arguments:   - const uint8_t *x: pointer to input byte array  Returns the loaded 64-bit unsigned integer", "kind": "function", "line": 27, "name": "load64", "signature": "static uint64_t load64(const uint8_t *x)"}, {"doc": "Name:        store64  Description: Store a 64-bit integer to a byte array in little-endian order  Arguments:   - uint8_t *x: pointer to the output byte array - uint64_t u: input 64-bit unsigned integer", "kind": "function", "line": 44, "name": "store64", "signature": "static void store64(uint8_t *x, uint64_t u)"}, {"doc": "Name:        KeccakF1600_StatePermute  Description: The Keccak F1600 Permutation  Arguments:   - uint64_t *state: pointer to input/output Keccak state", "kind": "function", "line": 73, "name": "KeccakF1600_StatePermute", "signature": "static void KeccakF1600_StatePermute(uint64_t *state)"}, {"doc": "Name:        keccak_absorb  Description: Absorb step of Keccak; non-incremental, starts by zeroeing the state.  Arguments:   - uint64_t *s: pointer to (uninitialized) output Keccak state - uint32_t r: rate in bytes (e.g., 168 for SHAKE128) - const uint8_t *m: pointer to input to be absorbed into s - size_t mlen: length of input in bytes - uint8_t p: domain-separation byte for different Keccak-derived functions", "kind": "function", "line": 349, "name": "keccak_absorb", "signature": "static void keccak_absorb(uint64_t *s, uint32_t r, const uint8_t *m,\n                          si..."}, {"kind": "function", "line": 391, "name": "squeezed", "signature": "*                                                squeezed (written to h)\n *              - uint64..."}, {"doc": "Name:        keccak_inc_init  Description: Initializes the incremental Keccak state to zero.  Arguments:   - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes.", "kind": "function", "line": 417, "name": "keccak_inc_init", "signature": "static void keccak_inc_init(uint64_t *s_inc)"}, {"doc": "Name:        keccak_inc_absorb  Description: Incremental keccak absorb Preceded by keccak_inc_init, succeeded by keccak_inc_finalize  Arguments:   - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes. - uint32_t r: rate in bytes (e.g., 168 for SHAKE128) - const uint8_t *m: pointer to input to be absorbed into s - size_t mlen: length of input in bytes", "kind": "function", "line": 440, "name": "keccak_inc_absorb", "signature": "static void keccak_inc_absorb(uint64_t *s_inc, uint32_t r, const uint8_t *m,\n                    ..."}, {"doc": "Name:        keccak_inc_finalize  Description: Finalizes Keccak absorb phase, prepares for squeezing  Arguments:   - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes. - uint32_t r: rate in bytes (e.g., 168 for SHAKE128) - uint8_t p: domain-separation byte for different Keccak-derived functions", "kind": "function", "line": 477, "name": "keccak_inc_finalize", "signature": "static void keccak_inc_finalize(uint64_t *s_inc, uint32_t r, uint8_t p)"}, {"doc": "Name:        keccak_inc_squeeze  Description: Incremental Keccak squeeze; can be called on byte-level  Arguments:   - uint8_t *h: pointer to output bytes - size_t outlen: number of bytes to be squeezed - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes. - uint32_t r: rate in bytes (e.g., 168 for SHAKE128)", "kind": "function", "line": 498, "name": "keccak_inc_squeeze", "signature": "static void keccak_inc_squeeze(uint8_t *h, size_t outlen,\n                               uint64_t..."}, {"kind": "function", "line": 525, "name": "shake128_inc_init", "signature": "void shake128_inc_init(shake128incctx *state)"}, {"kind": "function", "line": 533, "name": "shake128_inc_absorb", "signature": "void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 537, "name": "shake128_inc_finalize", "signature": "void shake128_inc_finalize(shake128incctx *state)"}, {"kind": "function", "line": 541, "name": "shake128_inc_squeeze", "signature": "void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state)"}, {"kind": "function", "line": 545, "name": "shake128_inc_ctx_clone", "signature": "void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src)"}, {"kind": "function", "line": 553, "name": "shake128_inc_ctx_release", "signature": "void shake128_inc_ctx_release(shake128incctx *state)"}, {"kind": "function", "line": 557, "name": "shake256_inc_init", "signature": "void shake256_inc_init(shake256incctx *state)"}, {"kind": "function", "line": 565, "name": "shake256_inc_absorb", "signature": "void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 569, "name": "shake256_inc_finalize", "signature": "void shake256_inc_finalize(shake256incctx *state)"}, {"kind": "function", "line": 573, "name": "shake256_inc_squeeze", "signature": "void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state)"}, {"kind": "function", "line": 577, "name": "shake256_inc_ctx_clone", "signature": "void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src)"}, {"kind": "function", "line": 585, "name": "shake256_inc_ctx_release", "signature": "void shake256_inc_ctx_release(shake256incctx *state)"}, {"doc": "Name:        shake128_absorb  Description: Absorb step of the SHAKE128 XOF. non-incremental, starts by zeroeing the state.  Arguments:   - uint64_t *s: pointer to (uninitialized) output Keccak state - const uint8_t *input: pointer to input to be absorbed into s - size_t inlen: length of input in bytes", "kind": "function", "line": 600, "name": "shake128_absorb", "signature": "void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen)"}, {"doc": "Name:        shake128_squeezeblocks  Description: Squeeze step of SHAKE128 XOF. Squeezes full blocks of SHAKE128_RATE bytes each. Modifies the state. Can be called multiple times to keep squeezing, i.e., is incremental.  Arguments:   - uint8_t *output: pointer to output blocks - size_t nblocks: number of blocks to be squeezed (written to output) - shake128ctx *state: pointer to input/output Keccak state", "kind": "function", "line": 620, "name": "shake128_squeezeblocks", "signature": "void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state)"}, {"kind": "function", "line": 624, "name": "shake128_ctx_clone", "signature": "void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src)"}, {"doc": "void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state) { keccak_squeezeblocks(output, nblocks, state->ctx, SHAKE128_RATE); } void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src) { dest->ctx = malloc(PQC_SHAKECTX_BYTES); if (dest->ctx == NULL) { exit(111); } memcpy(dest->ctx, src->ctx, PQC_SHAKECTX_BYTES); } /** Release the allocated state. Call only once.", "kind": "function", "line": 633, "name": "shake128_ctx_release", "signature": "void shake128_ctx_release(shake128ctx *state)"}, {"doc": "Name:        shake256_absorb  Description: Absorb step of the SHAKE256 XOF. non-incremental, starts by zeroeing the state.  Arguments:   - shake256ctx *state: pointer to (uninitialized) output Keccak state - const uint8_t *input: pointer to input to be absorbed into s - size_t inlen: length of input in bytes", "kind": "function", "line": 648, "name": "shake256_absorb", "signature": "void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen)"}, {"doc": "Name:        shake256_squeezeblocks  Description: Squeeze step of SHAKE256 XOF. Squeezes full blocks of SHAKE256_RATE bytes each. Modifies the state. Can be called multiple times to keep squeezing, i.e., is incremental.  Arguments:   - uint8_t *output: pointer to output blocks - size_t nblocks: number of blocks to be squeezed (written to output) - shake256ctx *state: pointer to input/output Keccak state", "kind": "function", "line": 668, "name": "shake256_squeezeblocks", "signature": "void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state)"}, {"kind": "function", "line": 672, "name": "shake256_ctx_clone", "signature": "void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src)"}, {"doc": "void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state) { keccak_squeezeblocks(output, nblocks, state->ctx, SHAKE256_RATE); } void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src) { dest->ctx = malloc(PQC_SHAKECTX_BYTES); if (dest->ctx == NULL) { exit(111); } memcpy(dest->ctx, src->ctx, PQC_SHAKECTX_BYTES); } /** Release the allocated state. Call only once.", "kind": "function", "line": 681, "name": "shake256_ctx_release", "signature": "void shake256_ctx_release(shake256ctx *state)"}, {"doc": "Name:        shake128  Description: SHAKE128 XOF with non-incremental API  Arguments:   - uint8_t *output: pointer to output - size_t outlen: requested output length in bytes - const uint8_t *input: pointer to input - size_t inlen: length of input in bytes", "kind": "function", "line": 695, "name": "shake128", "signature": "void shake128(uint8_t *output, size_t outlen,\n              const uint8_t *input, size_t inlen)"}, {"doc": "Name:        shake256  Description: SHAKE256 XOF with non-incremental API  Arguments:   - uint8_t *output: pointer to output - size_t outlen: requested output length in bytes - const uint8_t *input: pointer to input - size_t inlen: length of input in bytes", "kind": "function", "line": 726, "name": "shake256", "signature": "void shake256(uint8_t *output, size_t outlen,\n              const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 747, "name": "sha3_256_inc_init", "signature": "void sha3_256_inc_init(sha3_256incctx *state)"}, {"kind": "function", "line": 755, "name": "sha3_256_inc_ctx_clone", "signature": "void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src)"}, {"kind": "function", "line": 763, "name": "sha3_256_inc_ctx_release", "signature": "void sha3_256_inc_ctx_release(sha3_256incctx *state)"}, {"kind": "function", "line": 767, "name": "sha3_256_inc_absorb", "signature": "void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 771, "name": "sha3_256_inc_finalize", "signature": "void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state)"}, {"doc": "Name:        sha3_256  Description: SHA3-256 with non-incremental API  Arguments:   - uint8_t *output:      pointer to output - const uint8_t *input: pointer to input - size_t inlen:   length of input in bytes", "kind": "function", "line": 793, "name": "sha3_256", "signature": "void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 808, "name": "sha3_384_inc_init", "signature": "void sha3_384_inc_init(sha3_384incctx *state)"}, {"kind": "function", "line": 816, "name": "sha3_384_inc_ctx_clone", "signature": "void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src)"}, {"kind": "function", "line": 824, "name": "sha3_384_inc_absorb", "signature": "void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 828, "name": "sha3_384_inc_ctx_release", "signature": "void sha3_384_inc_ctx_release(sha3_384incctx *state)"}, {"kind": "function", "line": 832, "name": "sha3_384_inc_finalize", "signature": "void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state)"}, {"doc": "Name:        sha3_384  Description: SHA3-256 with non-incremental API  Arguments:   - uint8_t *output:      pointer to output - const uint8_t *input: pointer to input - size_t inlen:   length of input in bytes", "kind": "function", "line": 854, "name": "sha3_384", "signature": "void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 869, "name": "sha3_512_inc_init", "signature": "void sha3_512_inc_init(sha3_512incctx *state)"}, {"kind": "function", "line": 877, "name": "sha3_512_inc_ctx_clone", "signature": "void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src)"}, {"kind": "function", "line": 885, "name": "sha3_512_inc_absorb", "signature": "void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen)"}, {"kind": "function", "line": 889, "name": "sha3_512_inc_ctx_release", "signature": "void sha3_512_inc_ctx_release(sha3_512incctx *state)"}, {"kind": "function", "line": 893, "name": "sha3_512_inc_finalize", "signature": "void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state)"}, {"doc": "Name:        sha3_512  Description: SHA3-512 with non-incremental API  Arguments:   - uint8_t *output:      pointer to output - const uint8_t *input: pointer to input - size_t inlen:   length of input in bytes", "kind": "function", "line": 915, "name": "sha3_512", "signature": "void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen)"}, {"kind": "macro", "line": 15, "name": "NROUNDS", "signature": "#define NROUNDS"}, {"kind": "macro", "line": 16, "name": "ROL", "signature": "#define ROL(a, offset)"}]}, {"doc": "Context for incremental API", "id": "lb2/common/fips202.h", "kind": "module", "label": "fips202.h", "language": "h", "sha256": "0bd97f672b297c29", "symbol_count": 55, "symbols": [{"doc": "Context for incremental API", "kind": "struct", "line": 17, "name": "shake128incctx"}, {"doc": "Context for non-incremental API", "kind": "struct", "line": 22, "name": "shake128ctx"}, {"doc": "Context for incremental API", "kind": "struct", "line": 27, "name": "shake256incctx"}, {"doc": "Context for non-incremental API", "kind": "struct", "line": 32, "name": "shake256ctx"}, {"doc": "Context for incremental API", "kind": "struct", "line": 37, "name": "sha3_256incctx"}, {"doc": "Context for incremental API", "kind": "struct", "line": 42, "name": "sha3_384incctx"}, {"doc": "Context for incremental API", "kind": "struct", "line": 47, "name": "sha3_512incctx"}, {"doc": "Initialize the state and absorb the provided input.  This function does not support being called multiple times with the same state.", "kind": "function", "line": 56, "name": "shake128_absorb", "signature": "void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times", "kind": "function", "line": 61, "name": "shake128_squeezeblocks", "signature": "void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state); /* Free the state", "kind": "function", "line": 63, "name": "shake128_ctx_release", "signature": "void shake128_ctx_release(shake128ctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state); /* Free the state void shake128_ctx_release(shake128ctx *state); /* Copy the state.", "kind": "function", "line": 65, "name": "shake128_ctx_clone", "signature": "void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state); /* Free the state void shake128_ctx_release(shake128ctx *state); /* Copy the state. void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src); /* Initialize incremental hashing API", "kind": "function", "line": 68, "name": "shake128_inc_init", "signature": "void shake128_inc_init(shake128incctx *state);"}, {"doc": "Absorb more information into the XOF.  Can be called multiple times.", "kind": "function", "line": 73, "name": "shake128_inc_absorb", "signature": "void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);"}, {"doc": "Absorb more information into the XOF.  Can be called multiple times.  void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen); /* Finalize the XOF for squeezing", "kind": "function", "line": 75, "name": "shake128_inc_finalize", "signature": "void shake128_inc_finalize(shake128incctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times", "kind": "function", "line": 80, "name": "shake128_inc_squeeze", "signature": "void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state); /* Copy the context of the SHAKE128 XOF", "kind": "function", "line": 82, "name": "shake128_inc_ctx_clone", "signature": "void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state); /* Copy the context of the SHAKE128 XOF void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src); /* Free the context of the SHAKE128 XOF", "kind": "function", "line": 84, "name": "shake128_inc_ctx_release", "signature": "void shake128_inc_ctx_release(shake128incctx *state);"}, {"doc": "Initialize the state and absorb the provided input.  This function does not support being called multiple times with the same state.", "kind": "function", "line": 91, "name": "shake256_absorb", "signature": "void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times", "kind": "function", "line": 96, "name": "shake256_squeezeblocks", "signature": "void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF", "kind": "function", "line": 98, "name": "shake256_ctx_release", "signature": "void shake256_ctx_release(shake256ctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF void shake256_ctx_release(shake256ctx *state); /* Copy the context held by this XOF", "kind": "function", "line": 100, "name": "shake256_ctx_clone", "signature": "void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF void shake256_ctx_release(shake256ctx *state); /* Copy the context held by this XOF void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src); /* Initialize incremental hashing API", "kind": "function", "line": 103, "name": "shake256_inc_init", "signature": "void shake256_inc_init(shake256incctx *state);"}, {"kind": "function", "line": 104, "name": "shake256_inc_absorb", "signature": "void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF void shake256_ctx_release(shake256ctx *state); /* Copy the context held by this XOF void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src); /* Initialize incremental hashing API void shake256_inc_init(shake256incctx *state); void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen); /* Prepares for squeeze phase", "kind": "function", "line": 106, "name": "shake256_inc_finalize", "signature": "void shake256_inc_finalize(shake256incctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times", "kind": "function", "line": 111, "name": "shake256_inc_squeeze", "signature": "void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state", "kind": "function", "line": 113, "name": "shake256_inc_ctx_clone", "signature": "void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state", "kind": "function", "line": 115, "name": "shake256_inc_ctx_release", "signature": "void shake256_inc_ctx_release(shake256incctx *state);"}, {"doc": "Squeeze output out of the sponge.  Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call", "kind": "function", "line": 118, "name": "shake128", "signature": "void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);"}, {"doc": "Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call", "kind": "function", "line": 122, "name": "shake256", "signature": "void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);"}, {"doc": "/* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state", "kind": "function", "line": 126, "name": "sha3_256_inc_init", "signature": "void sha3_256_inc_init(sha3_256incctx *state);"}, {"doc": "/* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3", "kind": "function", "line": 128, "name": "sha3_256_inc_absorb", "signature": "void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen);"}, {"doc": "/* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state`", "kind": "function", "line": 130, "name": "sha3_256_inc_finalize", "signature": "void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state);"}, {"doc": "void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context", "kind": "function", "line": 132, "name": "sha3_256_inc_ctx_clone", "signature": "void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src);"}, {"doc": "/* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used", "kind": "function", "line": 134, "name": "sha3_256_inc_ctx_release", "signature": "void sha3_256_inc_ctx_release(sha3_256incctx *state);"}, {"kind": "function", "line": 136, "name": "sha3_256", "signature": "void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);"}, {"doc": "/* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state", "kind": "function", "line": 139, "name": "sha3_384_inc_init", "signature": "void sha3_384_inc_init(sha3_384incctx *state);"}, {"doc": "/* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3", "kind": "function", "line": 141, "name": "sha3_384_inc_absorb", "signature": "void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen);"}, {"doc": "/* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state`", "kind": "function", "line": 143, "name": "sha3_384_inc_finalize", "signature": "void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state);"}, {"doc": "/* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context", "kind": "function", "line": 145, "name": "sha3_384_inc_ctx_clone", "signature": "void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src);"}, {"doc": "/* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used", "kind": "function", "line": 147, "name": "sha3_384_inc_ctx_release", "signature": "void sha3_384_inc_ctx_release(sha3_384incctx *state);"}, {"doc": "void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop", "kind": "function", "line": 150, "name": "sha3_384", "signature": "void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen);"}, {"doc": "void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state", "kind": "function", "line": 153, "name": "sha3_512_inc_init", "signature": "void sha3_512_inc_init(sha3_512incctx *state);"}, {"doc": "void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3", "kind": "function", "line": 155, "name": "sha3_512_inc_absorb", "signature": "void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen);"}, {"doc": "void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state`", "kind": "function", "line": 157, "name": "sha3_512_inc_finalize", "signature": "void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state);"}, {"doc": "void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state); /* Copy the context", "kind": "function", "line": 159, "name": "sha3_512_inc_ctx_clone", "signature": "void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src);"}, {"doc": "void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state); /* Copy the context void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src); /* Release the state, don't use if `_finalize` has been used", "kind": "function", "line": 161, "name": "sha3_512_inc_ctx_release", "signature": "void sha3_512_inc_ctx_release(sha3_512incctx *state);"}, {"doc": "void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state); /* Copy the context void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_512_inc_ctx_release(sha3_512incctx *state); /* One-stop SHA3-512 shop", "kind": "function", "line": 164, "name": "sha3_512", "signature": "void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen);"}, {"kind": "macro", "line": 2, "name": "FIPS202_H", "signature": "#define FIPS202_H"}, {"kind": "macro", "line": 7, "name": "SHAKE128_RATE", "signature": "#define SHAKE128_RATE"}, {"kind": "macro", "line": 8, "name": "SHAKE256_RATE", "signature": "#define SHAKE256_RATE"}, {"kind": "macro", "line": 9, "name": "SHA3_256_RATE", "signature": "#define SHA3_256_RATE"}, {"kind": "macro", "line": 10, "name": "SHA3_384_RATE", "signature": "#define SHA3_384_RATE"}, {"kind": "macro", "line": 11, "name": "SHA3_512_RATE", "signature": "#define SHA3_512_RATE"}, {"kind": "macro", "line": 13, "name": "PQC_SHAKEINCCTX_BYTES", "signature": "#define PQC_SHAKEINCCTX_BYTES"}, {"kind": "macro", "line": 14, "name": "PQC_SHAKECTX_BYTES", "signature": "#define PQC_SHAKECTX_BYTES"}]}, {"id": "lb2/common/randombytes.h", "kind": "module", "label": "randombytes.h", "language": "h", "sha256": "48cb93a03b73c37b", "symbol_count": 3, "symbols": [{"doc": "Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes", "kind": "function", "line": 21, "name": "randombytes", "signature": "int randombytes(uint8_t *output, size_t n);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_RANDOMBYTES_H", "signature": "#define PQCLEAN_RANDOMBYTES_H"}, {"kind": "macro", "line": 20, "name": "randombytes", "signature": "#define randombytes"}]}, {"doc": "Based on the public domain implementation in", "id": "lb2/common/sha2.c", "kind": "module", "label": "sha2.c", "language": "c", "sha256": "5d559050a4d0ba5d", "symbol_count": 49, "symbols": [{"kind": "function", "line": 12, "name": "load_bigendian_32", "signature": "static uint32_t load_bigendian_32(const uint8_t *x)"}, {"kind": "function", "line": 17, "name": "load_bigendian_64", "signature": "static uint64_t load_bigendian_64(const uint8_t *x)"}, {"kind": "function", "line": 24, "name": "store_bigendian_32", "signature": "static void store_bigendian_32(uint8_t *x, uint64_t u)"}, {"kind": "function", "line": 34, "name": "store_bigendian_64", "signature": "static void store_bigendian_64(uint8_t *x, uint64_t u)"}, {"kind": "function", "line": 132, "name": "crypto_hashblocks_sha256", "signature": "static size_t crypto_hashblocks_sha256(uint8_t *statebytes,\n                                     ..."}, {"kind": "function", "line": 289, "name": "crypto_hashblocks_sha512", "signature": "static size_t crypto_hashblocks_sha512(uint8_t *statebytes,\n                                     ..."}, {"kind": "function", "line": 497, "name": "sha224_inc_init", "signature": "void sha224_inc_init(sha224ctx *state)"}, {"kind": "function", "line": 510, "name": "sha256_inc_init", "signature": "void sha256_inc_init(sha256ctx *state)"}, {"kind": "function", "line": 523, "name": "sha384_inc_init", "signature": "void sha384_inc_init(sha384ctx *state)"}, {"kind": "function", "line": 536, "name": "sha512_inc_init", "signature": "void sha512_inc_init(sha512ctx *state)"}, {"kind": "function", "line": 549, "name": "sha224_inc_ctx_clone", "signature": "void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein)"}, {"kind": "function", "line": 557, "name": "sha256_inc_ctx_clone", "signature": "void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein)"}, {"kind": "function", "line": 565, "name": "sha384_inc_ctx_clone", "signature": "void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein)"}, {"kind": "function", "line": 573, "name": "sha512_inc_ctx_clone", "signature": "void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein)"}, {"doc": "exit(111); } memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein) { stateout->ctx = malloc(PQC_SHA512CTX_BYTES); if (stateout->ctx == NULL) { exit(111); } memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } /* Destroy the hash state.", "kind": "function", "line": 582, "name": "sha224_inc_ctx_release", "signature": "void sha224_inc_ctx_release(sha224ctx *state)"}, {"doc": "void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein) { stateout->ctx = malloc(PQC_SHA512CTX_BYTES); if (stateout->ctx == NULL) { exit(111); } memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } /* Destroy the hash state. void sha224_inc_ctx_release(sha224ctx *state) { free(state->ctx); } /* Destroy the hash state.", "kind": "function", "line": 587, "name": "sha256_inc_ctx_release", "signature": "void sha256_inc_ctx_release(sha256ctx *state)"}, {"doc": "memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } /* Destroy the hash state. void sha224_inc_ctx_release(sha224ctx *state) { free(state->ctx); } /* Destroy the hash state. void sha256_inc_ctx_release(sha256ctx *state) { free(state->ctx); } /* Destroy the hash state.", "kind": "function", "line": 592, "name": "sha384_inc_ctx_release", "signature": "void sha384_inc_ctx_release(sha384ctx *state)"}, {"doc": "free(state->ctx); } /* Destroy the hash state. void sha256_inc_ctx_release(sha256ctx *state) { free(state->ctx); } /* Destroy the hash state. void sha384_inc_ctx_release(sha384ctx *state) { free(state->ctx); } /* Destroy the hash state.", "kind": "function", "line": 597, "name": "sha512_inc_ctx_release", "signature": "void sha512_inc_ctx_release(sha512ctx *state)"}, {"kind": "function", "line": 601, "name": "sha256_inc_blocks", "signature": "void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks)"}, {"kind": "function", "line": 610, "name": "sha224_inc_blocks", "signature": "void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks)"}, {"kind": "function", "line": 614, "name": "sha512_inc_blocks", "signature": "void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks)"}, {"kind": "function", "line": 623, "name": "sha384_inc_blocks", "signature": "void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks)"}, {"kind": "function", "line": 627, "name": "sha256_inc_finalize", "signature": "void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen)"}, {"kind": "function", "line": 675, "name": "sha224_inc_finalize", "signature": "void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen)"}, {"kind": "function", "line": 684, "name": "sha512_inc_finalize", "signature": "void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen)"}, {"kind": "function", "line": 734, "name": "sha384_inc_finalize", "signature": "void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen)"}, {"kind": "function", "line": 743, "name": "sha224", "signature": "void sha224(uint8_t *out, const uint8_t *in, size_t inlen)"}, {"kind": "function", "line": 750, "name": "sha256", "signature": "void sha256(uint8_t *out, const uint8_t *in, size_t inlen)"}, {"kind": "function", "line": 757, "name": "sha384", "signature": "void sha384(uint8_t *out, const uint8_t *in, size_t inlen)"}, {"kind": "function", "line": 764, "name": "sha512", "signature": "void sha512(uint8_t *out, const uint8_t *in, size_t inlen)"}, {"kind": "macro", "line": 52, "name": "SHR", "signature": "#define SHR(x, c)"}, {"kind": "macro", "line": 53, "name": "ROTR_32", "signature": "#define ROTR_32(x, c)"}, {"kind": "macro", "line": 54, "name": "ROTR_64", "signature": "#define ROTR_64(x, c)"}, {"kind": "macro", "line": 56, "name": "Ch", "signature": "#define Ch(x, y, z)"}, {"kind": "macro", "line": 57, "name": "Maj", "signature": "#define Maj(x, y, z)"}, {"kind": "macro", "line": 59, "name": "Sigma0_32", "signature": "#define Sigma0_32(x)"}, {"kind": "macro", "line": 60, "name": "Sigma1_32", "signature": "#define Sigma1_32(x)"}, {"kind": "macro", "line": 61, "name": "sigma0_32", "signature": "#define sigma0_32(x)"}, {"kind": "macro", "line": 62, "name": "sigma1_32", "signature": "#define sigma1_32(x)"}, {"kind": "macro", "line": 64, "name": "Sigma0_64", "signature": "#define Sigma0_64(x)"}, {"kind": "macro", "line": 65, "name": "Sigma1_64", "signature": "#define Sigma1_64(x)"}, {"kind": "macro", "line": 66, "name": "sigma0_64", "signature": "#define sigma0_64(x)"}, {"kind": "macro", "line": 67, "name": "sigma1_64", "signature": "#define sigma1_64(x)"}, {"kind": "macro", "line": 69, "name": "M_32", "signature": "#define M_32(w0, w14, w9, w1)"}, {"kind": "macro", "line": 70, "name": "M_64", "signature": "#define M_64(w0, w14, w9, w1)"}, {"kind": "macro", "line": 72, "name": "EXPAND_32", "signature": "#define EXPAND_32"}, {"kind": "macro", "line": 90, "name": "EXPAND_64", "signature": "#define EXPAND_64"}, {"kind": "macro", "line": 108, "name": "F_32", "signature": "#define F_32(w, k)"}, {"kind": "macro", "line": 120, "name": "F_64", "signature": "#define F_64(w, k)"}]}, {"doc": "The incremental API allows hashing of individual input blocks; these blocks", "id": "lb2/common/sha2.h", "kind": "module", "label": "sha2.h", "language": "h", "sha256": "bbf5c7e44dfbd849", "symbol_count": 31, "symbols": [{"doc": "The incremental API allows hashing of individual input blocks; these blocks must be exactly 64 bytes each. Use the 'finalize' functions for any remaining bytes (possibly over 64). #define PQC_SHA256CTX_BYTES 40 /* Structure for the incremental API", "kind": "struct", "line": 13, "name": "sha224ctx"}, {"doc": "The incremental API allows hashing of individual input blocks; these blocks must be exactly 64 bytes each. Use the 'finalize' functions for any remaining bytes (possibly over 64). #define PQC_SHA256CTX_BYTES 40 /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha224ctx; /* Structure for the incremental API", "kind": "struct", "line": 18, "name": "sha256ctx"}, {"doc": "#define PQC_SHA256CTX_BYTES 40 /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha224ctx; /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha256ctx; #define PQC_SHA512CTX_BYTES 72 /* Structure for the incremental API", "kind": "struct", "line": 24, "name": "sha384ctx"}, {"doc": "} sha224ctx; /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha256ctx; #define PQC_SHA512CTX_BYTES 72 /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha384ctx; /* Structure for the incremental API", "kind": "struct", "line": 29, "name": "sha512ctx"}, {"doc": "Initialize the incremental hashing API.  Can't be called multiple times.", "kind": "function", "line": 40, "name": "sha224_inc_init", "signature": "void sha224_inc_init(sha224ctx *state);"}, {"doc": "Copy the hashing state", "kind": "function", "line": 45, "name": "sha224_inc_ctx_clone", "signature": "void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein);"}, {"doc": "Absorb blocks", "kind": "function", "line": 50, "name": "sha224_inc_blocks", "signature": "void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks);"}, {"doc": "Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha224ctx.  If not calling this function, call `sha224_inc_ctx_release`", "kind": "function", "line": 59, "name": "sha224_inc_finalize", "signature": "void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen);"}, {"doc": "Destroy the state. Make sure to use this, as this API may not always be stack-based.", "kind": "function", "line": 64, "name": "sha224_inc_ctx_release", "signature": "void sha224_inc_ctx_release(sha224ctx *state);"}, {"doc": "All-in-one sha224 function", "kind": "function", "line": 69, "name": "sha224", "signature": "void sha224(uint8_t *out, const uint8_t *in, size_t inlen);"}, {"doc": "Initialize the incremental hashing API", "kind": "function", "line": 76, "name": "sha256_inc_init", "signature": "void sha256_inc_init(sha256ctx *state);"}, {"doc": "Copy the hashing state", "kind": "function", "line": 81, "name": "sha256_inc_ctx_clone", "signature": "void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein);"}, {"doc": "Absorb blocks", "kind": "function", "line": 86, "name": "sha256_inc_blocks", "signature": "void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks);"}, {"doc": "Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha256ctx.", "kind": "function", "line": 93, "name": "sha256_inc_finalize", "signature": "void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen);"}, {"doc": "Destroy the state. Make sure to use this, as this API may not always be stack-based.", "kind": "function", "line": 98, "name": "sha256_inc_ctx_release", "signature": "void sha256_inc_ctx_release(sha256ctx *state);"}, {"doc": "All-in-one sha256 function", "kind": "function", "line": 103, "name": "sha256", "signature": "void sha256(uint8_t *out, const uint8_t *in, size_t inlen);"}, {"doc": "Initialize the incremental hashing API", "kind": "function", "line": 110, "name": "sha384_inc_init", "signature": "void sha384_inc_init(sha384ctx *state);"}, {"doc": "Copy the hashing state", "kind": "function", "line": 115, "name": "sha384_inc_ctx_clone", "signature": "void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein);"}, {"doc": "Absorb blocks", "kind": "function", "line": 120, "name": "sha384_inc_blocks", "signature": "void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks);"}, {"doc": "Finalize and obtain the digest.  If applicable, this function will free the memory associated with the sha384ctx.", "kind": "function", "line": 127, "name": "sha384_inc_finalize", "signature": "void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen);"}, {"doc": "Destroy the state. Make sure to use this if not calling finalize, as this API may not always be stack-based.", "kind": "function", "line": 132, "name": "sha384_inc_ctx_release", "signature": "void sha384_inc_ctx_release(sha384ctx *state);"}, {"doc": "All-in-one sha384 function", "kind": "function", "line": 137, "name": "sha384", "signature": "void sha384(uint8_t *out, const uint8_t *in, size_t inlen);"}, {"doc": "Initialize the incremental hashing API", "kind": "function", "line": 144, "name": "sha512_inc_init", "signature": "void sha512_inc_init(sha512ctx *state);"}, {"doc": "Copy the hashing state", "kind": "function", "line": 149, "name": "sha512_inc_ctx_clone", "signature": "void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein);"}, {"doc": "Absorb blocks", "kind": "function", "line": 154, "name": "sha512_inc_blocks", "signature": "void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks);"}, {"doc": "Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha512ctx.", "kind": "function", "line": 161, "name": "sha512_inc_finalize", "signature": "void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen);"}, {"doc": "Destroy the state. Make sure to use this if not calling finalize, as this API may not always be stack-based.", "kind": "function", "line": 166, "name": "sha512_inc_ctx_release", "signature": "void sha512_inc_ctx_release(sha512ctx *state);"}, {"doc": "All-in-one sha512 function", "kind": "function", "line": 171, "name": "sha512", "signature": "void sha512(uint8_t *out, const uint8_t *in, size_t inlen);"}, {"kind": "macro", "line": 2, "name": "SHA2_H", "signature": "#define SHA2_H"}, {"kind": "macro", "line": 11, "name": "PQC_SHA256CTX_BYTES", "signature": "#define PQC_SHA256CTX_BYTES"}, {"kind": "macro", "line": 22, "name": "PQC_SHA512CTX_BYTES", "signature": "#define PQC_SHA512CTX_BYTES"}]}, {"doc": "Copyright 2008, Google Inc.", "id": "lb2/curve25519-donna.c", "kind": "module", "label": "curve25519-donna.c", "language": "c", "sha256": "03de7d9881c663a9", "symbol_count": 25, "symbols": [{"doc": "ifdef _MSC_VER define inline __inline endif", "kind": "type_alias", "line": 59, "name": "u8", "signature": "typedef uint8_t u8;"}, {"kind": "type_alias", "line": 61, "name": "s32", "signature": "typedef int32_t s32;"}, {"kind": "type_alias", "line": 62, "name": "limb", "signature": "typedef int64_t limb;"}, {"doc": "Field element representation:  Field elements are written as an array of signed, 64-bit limbs, least significant first. The value of the field element is: x[0] + 2^26·x[1] + x^51·x[2] + 2^102·x[3] + ...  * i.e. the limbs are 26, 25, 26, 25, ... bits wide. /* Sum two numbers: output += in", "kind": "function", "line": 73, "name": "fsum", "signature": "static void fsum(limb *output, const limb *in)"}, {"doc": "Find the difference of two numbers: output = in - output * (note the order of the arguments!).", "kind": "function", "line": 83, "name": "fdifference", "signature": "static void fdifference(limb *output, const limb *in)"}, {"doc": "Find the difference of two numbers: output = in - output * (note the order of the arguments!). static void fdifference(limb *output, const limb *in) { unsigned i; for (i = 0; i < 10; ++i) { output[i] = in[i] - output[i]; } } /* Multiply a number by a scalar: output = in * scalar", "kind": "function", "line": 91, "name": "fscalar_product", "signature": "static void fscalar_product(limb *output, const limb *in, const limb scalar)"}, {"doc": "Multiply two numbers: output = in2 * in  output must be distinct to both inputs. The inputs are reduced coefficient form, the output is not.  * output[x] <= 14 * the largest product of the input limbs.", "kind": "function", "line": 104, "name": "fproduct", "signature": "static void fproduct(limb *output, const limb *in2, const limb *in)"}, {"doc": "Reduce a long form to a short form by taking the input mod 2^255 - 19.  On entry: |output[i]| < 14*2^54 * On exit: |output[0..8]| < 280*2^54", "kind": "function", "line": 211, "name": "freduce_degree", "signature": "static void freduce_degree(limb *output)"}, {"kind": "function", "line": 253, "name": "div_by_2_26", "signature": "static inline limb\ndiv_by_2_26(const limb v)"}, {"kind": "function", "line": 269, "name": "div_by_2_25", "signature": "static inline limb\ndiv_by_2_25(const limb v)"}, {"doc": "Reduce all coefficients of the short form input so that |x| < 2^26.  * On entry: |output[i]| < 280*2^54", "kind": "function", "line": 284, "name": "freduce_coefficients", "signature": "static void freduce_coefficients(limb *output)"}, {"kind": "function", "line": 334, "name": "fmul", "signature": "static void\nfmul(limb *output, const limb *in, const limb *in2)"}, {"doc": "Square a number: output = in**2  output must be distinct from the input. The inputs are reduced coefficient form, the output is not.  * output[x] <= 14 * the largest product of the input limbs.", "kind": "function", "line": 350, "name": "fsquare_inner", "signature": "static void fsquare_inner(limb *output, const limb *in)"}, {"kind": "function", "line": 416, "name": "fsquare", "signature": "static void\nfsquare(limb *output, const limb *in)"}, {"kind": "function", "line": 430, "name": "fexpand", "signature": "static void\nfexpand(limb *output, const u8 *input)"}, {"doc": "F(4, 12, 6, 0x3ffffff); F(5, 16, 0, 0x1ffffff); F(6, 19, 1, 0x3ffffff); F(7, 22, 3, 0x1ffffff); F(8, 25, 4, 0x3ffffff); F(9, 28, 6, 0x1ffffff); #undef F } #if (-32 >> 1) != -16 #error \"This code only works when >> does sign-extension on negative numbers\" #endif /* s32_eq returns 0xffffffff iff a == b and zero otherwise.", "kind": "function", "line": 454, "name": "s32_eq", "signature": "static s32 s32_eq(s32 a, s32 b)"}, {"doc": "s32_gte returns 0xffffffff if a >= b and zero otherwise, where a and b are * both non-negative.", "kind": "function", "line": 466, "name": "s32_gte", "signature": "static s32 s32_gte(s32 a, s32 b)"}, {"kind": "function", "line": 477, "name": "fcontract", "signature": "static void\nfcontract(u8 *output, limb *input_limbs)"}, {"doc": "Input: Q, Q', Q-Q' Output: 2Q, Q+Q'  x2 z3: long form x3 z3: long form x z: short form, destroyed xprime zprime: short form, destroyed qmqp: short form, preserved  On entry and exit, the absolute value of the limbs of all inputs and outputs * are < 2^26.", "kind": "function", "line": 630, "name": "fmonty", "signature": "static void fmonty(limb *x2, limb *z2,  /* output 2Q */\n                   limb *x3, limb *z3,  /..."}, {"kind": "function", "line": 715, "name": "swap_conditional", "signature": "static void\nswap_conditional(limb a[19], limb b[19], limb iswap)"}, {"kind": "function", "line": 782, "name": "crecip", "signature": "static void\ncrecip(limb *out, const limb *z)"}, {"kind": "function", "line": 849, "name": "curve25519_donna", "signature": "int\ncurve25519_donna(u8 *mypublic, const u8 *secret, const u8 *basepoint)"}, {"kind": "macro", "line": 57, "name": "inline", "signature": "#define inline"}, {"kind": "macro", "line": 431, "name": "F", "signature": "#define F(n,start,shift,mask)"}, {"kind": "macro", "line": 599, "name": "F", "signature": "#define F(i, s)"}]}, {"id": "lb2/lb2.c", "kind": "module", "label": "lb2.c", "language": "c", "sha256": "5247b24c5128a1f7", "symbol_count": 57, "symbols": [{"kind": "function", "line": 14, "name": "put_be64", "signature": "static uint64_t put_be64(uint8_t *p, uint64_t v)"}, {"kind": "function", "line": 18, "name": "get_be64", "signature": "static uint64_t get_be64(const uint8_t *p)"}, {"kind": "function", "line": 23, "name": "get_be32", "signature": "static uint32_t get_be32(const uint8_t *p)"}, {"kind": "function", "line": 26, "name": "put_be32", "signature": "static void put_be32(uint8_t *p, uint32_t v)"}, {"kind": "function", "line": 30, "name": "lb2_wipe", "signature": "static void lb2_wipe(void *ptr, size_t len)"}, {"kind": "function", "line": 35, "name": "lb2_all_zero", "signature": "static int lb2_all_zero(const uint8_t *buf, size_t len)"}, {"kind": "function", "line": 40, "name": "lb2_counter_valid", "signature": "static int lb2_counter_valid(uint64_t v)"}, {"kind": "function", "line": 45, "name": "base64_encode", "signature": "static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap)"}, {"kind": "function", "line": 69, "name": "b64_val", "signature": "static int b64_val(int c)"}, {"kind": "function", "line": 77, "name": "base64_decode", "signature": "static int base64_decode(const char *in, size_t len, uint8_t *out, size_t out_cap, size_t *out_len)"}, {"kind": "function", "line": 111, "name": "lb2_session_id_valid", "signature": "int lb2_session_id_valid(const char *id, size_t len)"}, {"kind": "function", "line": 122, "name": "json_string_field", "signature": "static int json_string_field(const char *json, size_t len, const char *key, const char **val, siz..."}, {"kind": "function", "line": 163, "name": "lb2_json_field", "signature": "int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len)"}, {"kind": "function", "line": 167, "name": "json_field_equals", "signature": "static int json_field_equals(const char *json, size_t len, const char *key, const char *expected)"}, {"doc": "return 0; } int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len) { return json_string_field(json, len, key, val, val_len); } static int json_field_equals(const char *json, size_t len, const char *key, const char *expected) { const char *v; size_t vl; if (json_string_field(json, len, key, &v, &vl) != 0) return 0; return vl == strlen(expected) && memcmp(v, expected, vl) == 0; } /* --- AES-256-GCM using tiny-AES-c block primitive ---", "kind": "function", "line": 174, "name": "ghash_mul", "signature": "static void ghash_mul(uint8_t *x, const uint8_t *y)"}, {"kind": "function", "line": 189, "name": "ghash_chunk", "signature": "static void ghash_chunk(uint8_t *y, const uint8_t *h, const uint8_t *data, size_t len)"}, {"kind": "function", "line": 200, "name": "aes_block", "signature": "static void aes_block(const struct AES_ctx *ctx, const uint8_t in[16], uint8_t out[16])"}, {"kind": "function", "line": 204, "name": "aes_gcm_tag", "signature": "static void aes_gcm_tag(const uint8_t key[32], const uint8_t nonce[12],\n                        c..."}, {"kind": "function", "line": 222, "name": "aes_gcm_ctr", "signature": "static void aes_gcm_ctr(const uint8_t key[32], const uint8_t nonce[12],\n                        c..."}, {"kind": "function", "line": 238, "name": "aes_gcm_encrypt", "signature": "static int aes_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],\n                      ..."}, {"kind": "function", "line": 246, "name": "ct_equal", "signature": "static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)"}, {"kind": "function", "line": 251, "name": "aes_gcm_decrypt", "signature": "static int aes_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],\n                      ..."}, {"kind": "function", "line": 262, "name": "hmac_sha256", "signature": "static int hmac_sha256(const uint8_t *key, size_t key_len,\n                       const uint8_t *..."}, {"kind": "function", "line": 283, "name": "hkdf_sha256", "signature": "static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,\n                       const uint8_t *..."}, {"kind": "function", "line": 323, "name": "server_auth_transcript", "signature": "static int server_auth_transcript(const char *hello, size_t hello_len,\n                          ..."}, {"kind": "function", "line": 350, "name": "server_auth_tag", "signature": "static int server_auth_tag(const uint8_t shared_static[32],\n                           const uint..."}, {"kind": "function", "line": 367, "name": "derive_session_keys", "signature": "static int derive_session_keys(const uint8_t shared_x[32], const uint8_t shared_m[32],\n          ..."}, {"kind": "function", "line": 421, "name": "lb2_replay_init", "signature": "void lb2_replay_init(lb2_replay_t *r)"}, {"kind": "function", "line": 425, "name": "replay_accepts", "signature": "static int replay_accepts(const lb2_replay_t *r, uint64_t counter)"}, {"kind": "function", "line": 432, "name": "replay_remember", "signature": "static void replay_remember(lb2_replay_t *r, uint64_t counter)"}, {"kind": "function", "line": 455, "name": "lb2_server_identity_from_private", "signature": "int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32])"}, {"kind": "function", "line": 470, "name": "lb2_server_identity_generate", "signature": "int lb2_server_identity_generate(lb2_server_identity_t *identity)"}, {"kind": "function", "line": 479, "name": "lb2_client_init", "signature": "int lb2_client_init(lb2_client_t *c)"}, {"kind": "function", "line": 495, "name": "lb2_client_hello", "signature": "int lb2_client_hello(lb2_client_t *c, const char **out, size_t *out_len)"}, {"kind": "function", "line": 513, "name": "lb2_client_finish", "signature": "int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len,\n                     ..."}, {"kind": "function", "line": 580, "name": "lb2_seal", "signature": "int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter,\n             const ..."}, {"kind": "function", "line": 609, "name": "lb2_open", "signature": "int lb2_open(const lb2_session_keys_t *keys, int direction,\n             const uint8_t *frame, si..."}, {"kind": "function", "line": 642, "name": "ratchet_derive_key", "signature": "static int ratchet_derive_key(const uint8_t secret[32], const uint8_t *info,\n                    ..."}, {"kind": "function", "line": 648, "name": "ratchet_message_key", "signature": "static int ratchet_message_key(const uint8_t chain[32], uint64_t counter, uint8_t out[32])"}, {"kind": "function", "line": 654, "name": "ratchet_next_chain", "signature": "static int ratchet_next_chain(const uint8_t chain[32], uint8_t out[32])"}, {"kind": "function", "line": 659, "name": "ratchet_epoch_chain", "signature": "static int ratchet_epoch_chain(const uint8_t root[32], const char *label,\n                       ..."}, {"kind": "function", "line": 669, "name": "ratchet_build_aad", "signature": "static int ratchet_build_aad(int direction, uint64_t epoch, uint64_t counter,\n                   ..."}, {"kind": "function", "line": 687, "name": "ratchet_wipe", "signature": "static void ratchet_wipe(lb2_ratchet_t *r)"}, {"kind": "function", "line": 696, "name": "ratchet_skipped_compact", "signature": "static void ratchet_skipped_compact(lb2_ratchet_t *r)"}, {"kind": "function", "line": 711, "name": "ratchet_skipped_add", "signature": "static int ratchet_skipped_add(lb2_ratchet_t *r, uint64_t counter, const uint8_t key[32])"}, {"kind": "function", "line": 727, "name": "ratchet_skipped_take", "signature": "static int ratchet_skipped_take(lb2_ratchet_t *r, uint64_t counter, uint8_t out[32])"}, {"kind": "function", "line": 742, "name": "ratchet_advance_into", "signature": "static int ratchet_advance_into(const lb2_ratchet_t *src, lb2_ratchet_t *next)"}, {"kind": "function", "line": 765, "name": "lb2_ratchet_for_session", "signature": "int lb2_ratchet_for_session(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)"}, {"kind": "function", "line": 786, "name": "lb2_ratchet_init", "signature": "int lb2_ratchet_init(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)"}, {"kind": "function", "line": 790, "name": "lb2_ratchet_advance", "signature": "int lb2_ratchet_advance(lb2_ratchet_t *r)"}, {"kind": "function", "line": 801, "name": "lb2_ratchet_seal", "signature": "int lb2_ratchet_seal(lb2_ratchet_t *r, const uint8_t *plaintext, size_t plaintext_len,\n          ..."}, {"kind": "function", "line": 848, "name": "lb2_ratchet_open", "signature": "int lb2_ratchet_open(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter,\n                     con..."}, {"kind": "function", "line": 919, "name": "lb2_ratchet_seal_frame", "signature": "int lb2_ratchet_seal_frame(lb2_ratchet_t *r, int direction,\n                           const uint..."}, {"kind": "function", "line": 963, "name": "lb2_ratchet_open_frame", "signature": "int lb2_ratchet_open_frame(lb2_ratchet_t *r, int expected_direction,\n                           c..."}, {"kind": "function", "line": 992, "name": "lb2_random_counter", "signature": "uint64_t lb2_random_counter(void)"}, {"kind": "function", "line": 10, "name": "curve25519_donna", "signature": "extern int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);"}, {"kind": "macro", "line": 321, "name": "LB2_SERVER_AUTH_DOMAIN_LEN", "signature": "#define LB2_SERVER_AUTH_DOMAIN_LEN"}]}, {"id": "lb2/lb2.h", "kind": "module", "label": "lb2.h", "language": "h", "sha256": "a3a51c8b67643fec", "symbol_count": 42, "symbols": [{"kind": "struct", "line": 23, "name": "lb2_session_keys_t"}, {"kind": "struct", "line": 29, "name": "lb2_server_identity_t"}, {"kind": "struct", "line": 34, "name": "lb2_client_t"}, {"kind": "struct", "line": 45, "name": "lb2_replay_t"}, {"kind": "struct", "line": 69, "name": "lb2_ratchet_skipped_t"}, {"kind": "struct", "line": 75, "name": "lb2_ratchet_t"}, {"kind": "function", "line": 51, "name": "lb2_client_init", "signature": "int lb2_client_init(lb2_client_t *client);"}, {"kind": "function", "line": 52, "name": "lb2_client_hello", "signature": "int lb2_client_hello(lb2_client_t *client, const char **out, size_t *out_len);"}, {"kind": "function", "line": 53, "name": "lb2_client_finish", "signature": "int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len, const uint8_t pinned_server_pub[32], lb2_session_keys_t *keys);"}, {"kind": "function", "line": 55, "name": "lb2_seal", "signature": "int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *"}, {"kind": "function", "line": 59, "name": "lb2_open", "signature": "int lb2_open(const lb2_session_keys_t *keys, int direction, const uint8_t *frame, size_t frame_len, const uint8_t *aad, size_t aad_len, lb2_replay_t *replay, uint8_t *out, size_t out_cap, size_t *out_"}, {"kind": "function", "line": 64, "name": "lb2_replay_init", "signature": "void lb2_replay_init(lb2_replay_t *replay);"}, {"kind": "function", "line": 65, "name": "lb2_random_counter", "signature": "uint64_t lb2_random_counter(void);"}, {"kind": "function", "line": 66, "name": "lb2_json_field", "signature": "int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len);"}, {"kind": "function", "line": 67, "name": "lb2_session_id_valid", "signature": "int lb2_session_id_valid(const char *id, size_t len);"}, {"kind": "function", "line": 87, "name": "lb2_ratchet_for_session", "signature": "int lb2_ratchet_for_session(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);"}, {"kind": "function", "line": 88, "name": "lb2_ratchet_init", "signature": "int lb2_ratchet_init(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);"}, {"kind": "function", "line": 89, "name": "lb2_ratchet_advance", "signature": "int lb2_ratchet_advance(lb2_ratchet_t *ratchet);"}, {"kind": "function", "line": 90, "name": "lb2_ratchet_seal", "signature": "int lb2_ratchet_seal(lb2_ratchet_t *ratchet, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uint64_t *epoch_out, uin"}, {"kind": "function", "line": 94, "name": "lb2_ratchet_open", "signature": "int lb2_ratchet_open(lb2_ratchet_t *ratchet, uint64_t epoch, uint64_t counter, const uint8_t *blob, size_t blob_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len);"}, {"kind": "function", "line": 98, "name": "lb2_ratchet_seal_frame", "signature": "int lb2_ratchet_seal_frame(lb2_ratchet_t *ratchet, int direction, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uin"}, {"kind": "function", "line": 103, "name": "lb2_ratchet_open_frame", "signature": "int lb2_ratchet_open_frame(lb2_ratchet_t *ratchet, int expected_direction, const uint8_t *frame, size_t frame_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len);"}, {"kind": "function", "line": 107, "name": "lb2_server_identity_from_private", "signature": "int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32]);"}, {"kind": "function", "line": 108, "name": "lb2_server_identity_generate", "signature": "int lb2_server_identity_generate(lb2_server_identity_t *identity);"}, {"kind": "macro", "line": 2, "name": "LB2_H", "signature": "#define LB2_H"}, {"kind": "macro", "line": 5, "name": "LB2_PROTOCOL_ID", "signature": "#define LB2_PROTOCOL_ID"}, {"kind": "macro", "line": 6, "name": "LB2_KEM_SUITE", "signature": "#define LB2_KEM_SUITE"}, {"kind": "macro", "line": 7, "name": "LB2_VERSION", "signature": "#define LB2_VERSION"}, {"kind": "macro", "line": 8, "name": "LB2_MAGIC", "signature": "#define LB2_MAGIC"}, {"kind": "macro", "line": 9, "name": "LB2_HEADER_BYTES", "signature": "#define LB2_HEADER_BYTES"}, {"kind": "macro", "line": 10, "name": "LB2_TAG_BYTES", "signature": "#define LB2_TAG_BYTES"}, {"kind": "macro", "line": 11, "name": "LB2_KEY_BYTES", "signature": "#define LB2_KEY_BYTES"}, {"kind": "macro", "line": 12, "name": "LB2_MLKEM_PK_BYTES", "signature": "#define LB2_MLKEM_PK_BYTES"}, {"kind": "macro", "line": 13, "name": "LB2_MLKEM_SK_BYTES", "signature": "#define LB2_MLKEM_SK_BYTES"}, {"kind": "macro", "line": 14, "name": "LB2_MLKEM_CT_BYTES", "signature": "#define LB2_MLKEM_CT_BYTES"}, {"kind": "macro", "line": 15, "name": "LB2_REPLAY_WINDOW", "signature": "#define LB2_REPLAY_WINDOW"}, {"kind": "macro", "line": 16, "name": "LB2_MAX_FRAME", "signature": "#define LB2_MAX_FRAME"}, {"kind": "macro", "line": 17, "name": "LB2_RATCHET_MAX_SKIPPED", "signature": "#define LB2_RATCHET_MAX_SKIPPED"}, {"kind": "macro", "line": 18, "name": "LB2_RATCHET_ADVANCE_MESSAGES", "signature": "#define LB2_RATCHET_ADVANCE_MESSAGES"}, {"kind": "macro", "line": 19, "name": "LB2_RATCHET_FRAME_MAGIC", "signature": "#define LB2_RATCHET_FRAME_MAGIC"}, {"kind": "macro", "line": 20, "name": "LB2_RATCHET_FRAME_VERSION", "signature": "#define LB2_RATCHET_FRAME_VERSION"}, {"kind": "macro", "line": 21, "name": "LB2_RATCHET_FRAME_HEADER_BYTES", "signature": "#define LB2_RATCHET_FRAME_HEADER_BYTES"}]}, {"id": "lb2/mlkem/api.h", "kind": "module", "label": "api.h", "language": "h", "sha256": "46524b6856c5c6b6", "symbol_count": 9, "symbols": [{"kind": "function", "line": 12, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);"}, {"kind": "function", "line": 14, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);"}, {"kind": "function", "line": 16, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_API_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_API_H"}, {"kind": "macro", "line": 6, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES"}, {"kind": "macro", "line": 7, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES"}, {"kind": "macro", "line": 8, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES"}, {"kind": "macro", "line": 9, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES"}, {"kind": "macro", "line": 10, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME"}]}, {"id": "lb2/mlkem/cbd.c", "kind": "module", "label": "cbd.c", "language": "c", "sha256": "b10e80f19b52b90d", "symbol_count": 4, "symbols": [{"doc": "Name:        load32_littleendian  Description: load 4 bytes into a 32-bit integer in little-endian order  Arguments:   - const uint8_t *x: pointer to input byte array  Returns 32-bit unsigned integer loaded from x", "kind": "function", "line": 15, "name": "load32_littleendian", "signature": "static uint32_t load32_littleendian(const uint8_t x[4])"}, {"doc": "Name:        cbd2  Description: Given an array of uniformly random bytes, compute polynomial with coefficients distributed according to a centered binomial distribution with parameter eta=2  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *buf: pointer to input byte array", "kind": "function", "line": 47, "name": "cbd2", "signature": "static void cbd2(poly *r, const uint8_t buf[2 * KYBER_N / 4])"}, {"kind": "function", "line": 77, "name": "PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4])"}, {"kind": "function", "line": 81, "name": "PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4])"}]}, {"id": "lb2/mlkem/cbd.h", "kind": "module", "label": "cbd.h", "language": "h", "sha256": "e5869b8cf1d433eb", "symbol_count": 3, "symbols": [{"kind": "function", "line": 7, "name": "PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);"}, {"kind": "function", "line": 9, "name": "PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_CBD_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CBD_H"}]}, {"id": "lb2/mlkem/indcpa.c", "kind": "module", "label": "indcpa.c", "language": "c", "sha256": "b1544cd568b20d00", "symbol_count": 13, "symbols": [{"doc": "Name:        pack_pk  Description: Serialize the public key as concatenation of the serialized vector of polynomials pk and the public seed used to generate the matrix A.  Arguments:   uint8_t *r: pointer to the output serialized public key polyvec *pk: pointer to the input public-key polyvec const uint8_t *seed: pointer to the input public seed", "kind": "function", "line": 23, "name": "pack_pk", "signature": "static void pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES],\n                    polyvec *pk,\n    ..."}, {"doc": "Name:        unpack_pk  Description: De-serialize public key from a byte array; approximate inverse of pack_pk  Arguments:   - polyvec *pk: pointer to output public-key polynomial vector - uint8_t *seed: pointer to output seed to generate matrix A - const uint8_t *packedpk: pointer to input serialized public key", "kind": "function", "line": 40, "name": "unpack_pk", "signature": "static void unpack_pk(polyvec *pk,\n                      uint8_t seed[KYBER_SYMBYTES],\n          ..."}, {"doc": "Name:        pack_sk  Description: Serialize the secret key  Arguments:   - uint8_t *r: pointer to output serialized secret key - polyvec *sk: pointer to input vector of polynomials (secret key)", "kind": "function", "line": 55, "name": "pack_sk", "signature": "static void pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk)"}, {"doc": "Name:        unpack_sk  Description: De-serialize the secret key; inverse of pack_sk  Arguments:   - polyvec *sk: pointer to output vector of polynomials (secret key) - const uint8_t *packedsk: pointer to input serialized secret key", "kind": "function", "line": 67, "name": "unpack_sk", "signature": "static void unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEYBYTES])"}, {"doc": "Name:        pack_ciphertext  Description: Serialize the ciphertext as concatenation of the compressed and serialized vector of polynomials b and the compressed and serialized polynomial v  Arguments:   uint8_t *r: pointer to the output serialized ciphertext poly *pk: pointer to the input vector of polynomials b poly *v: pointer to the input polynomial v", "kind": "function", "line": 82, "name": "pack_ciphertext", "signature": "static void pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v)"}, {"doc": "Name:        unpack_ciphertext  Description: De-serialize and decompress ciphertext from a byte array; approximate inverse of pack_ciphertext  Arguments:   - polyvec *b: pointer to the output vector of polynomials b - poly *v: pointer to the output polynomial v - const uint8_t *c: pointer to the input serialized ciphertext", "kind": "function", "line": 97, "name": "unpack_ciphertext", "signature": "static void unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_BYTES])"}, {"doc": "Name:        rej_uniform  Description: Run rejection sampling on uniform random bytes to generate uniform random integers mod q  Arguments:   - int16_t *r: pointer to output buffer - unsigned int len: requested number of 16-bit integers (uniform mod q) - const uint8_t *buf: pointer to input buffer (assumed to be uniformly random bytes) - unsigned int buflen: length of input buffer in bytes  Returns number of sampled 16-bit integers (at most len)", "kind": "function", "line": 115, "name": "rej_uniform", "signature": "static unsigned int rej_uniform(int16_t *r,\n                                unsigned int len,\n   ..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand  Description: Generates public and private key for the CPA-secure public-key encryption scheme underlying Kyber  Arguments:   - uint8_t *pk: pointer to output public key (of length KYBER_INDCPA_PUBLICKEYBYTES bytes) - uint8_t *sk: pointer to output private key (of length KYBER_INDCPA_SECRETKEYBYTES bytes) - const uint8_t *coins: pointer to input randomness (of length KYBER_SYMBYTES bytes)", "kind": "function", "line": 198, "name": "PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand", "signature": "void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],\n      ..."}, {"doc": "Description: Encryption function of the CPA-secure public-key encryption scheme underlying Kyber.  Arguments:   - uint8_t *c: pointer to output ciphertext (of length KYBER_INDCPA_BYTES bytes) - const uint8_t *m: pointer to input message (of length KYBER_INDCPA_MSGBYTES bytes) - const uint8_t *pk: pointer to input public key (of length KYBER_INDCPA_PUBLICKEYBYTES) - const uint8_t *coins: pointer to input random coins used as seed (of length KYBER_SYMBYTES) to deterministically generate all randomness", "kind": "function", "line": 254, "name": "PQCLEAN_MLKEM768_CLEAN_indcpa_enc", "signature": "void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],\n                           ..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_dec  Description: Decryption function of the CPA-secure public-key encryption scheme underlying Kyber.  Arguments:   - uint8_t *m: pointer to output decrypted message (of length KYBER_INDCPA_MSGBYTES) - const uint8_t *c: pointer to input ciphertext (of length KYBER_INDCPA_BYTES) - const uint8_t *sk: pointer to input secret key (of length KYBER_INDCPA_SECRETKEYBYTES)", "kind": "function", "line": 310, "name": "PQCLEAN_MLKEM768_CLEAN_indcpa_dec", "signature": "void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],\n                        ..."}, {"kind": "macro", "line": 139, "name": "gen_a", "signature": "#define gen_a(A,B)"}, {"kind": "macro", "line": 140, "name": "gen_at", "signature": "#define gen_at(A,B)"}, {"kind": "macro", "line": 155, "name": "GEN_MATRIX_NBLOCKS", "signature": "#define GEN_MATRIX_NBLOCKS"}]}, {"id": "lb2/mlkem/indcpa.h", "kind": "module", "label": "indcpa.h", "language": "h", "sha256": "85e61f2a8ab69911", "symbol_count": 5, "symbols": [{"kind": "function", "line": 7, "name": "PQCLEAN_MLKEM768_CLEAN_gen_matrix", "signature": "void PQCLEAN_MLKEM768_CLEAN_gen_matrix(polyvec *a, const uint8_t seed[KYBER_SYMBYTES], int transposed);"}, {"kind": "function", "line": 9, "name": "PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand", "signature": "void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES], const uint8_t coins[KYBER_SYMBYTES]);"}, {"kind": "function", "line": 13, "name": "PQCLEAN_MLKEM768_CLEAN_indcpa_enc", "signature": "void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], const uint8_t coins[KYBER_SYMBYTES]);"}, {"kind": "function", "line": 18, "name": "PQCLEAN_MLKEM768_CLEAN_indcpa_dec", "signature": "void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES]);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_INDCPA_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_INDCPA_H"}]}, {"id": "lb2/mlkem/kem.c", "kind": "module", "label": "kem.c", "language": "c", "sha256": "b347a2d3bf0a50d1", "symbol_count": 5, "symbols": [{"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand  Description: Generates public and private key for CCA-secure Kyber key encapsulation mechanism  Arguments:   - uint8_t *pk: pointer to output public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes) - uint8_t *sk: pointer to output private key (an already allocated array of KYBER_SECRETKEYBYTES bytes) - uint8_t *coins: pointer to input randomness (an already allocated array filled with 2*KYBER_SYMBYTES random bytes)  Returns 0 (success)", "kind": "function", "line": 25, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk,\n        uint8_t *sk,\n        co..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair  Description: Generates public and private key for CCA-secure Kyber key encapsulation mechanism  Arguments:   - uint8_t *pk: pointer to output public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes) - uint8_t *sk: pointer to output private key (an already allocated array of KYBER_SECRETKEYBYTES bytes)  Returns 0 (success)", "kind": "function", "line": 49, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk,\n        uint8_t *sk)"}, {"doc": "Description: Generates cipher text and shared secret for given public key  Arguments:   - uint8_t *ct: pointer to output cipher text (an already allocated array of KYBER_CIPHERTEXTBYTES bytes) - uint8_t *ss: pointer to output shared secret (an already allocated array of KYBER_SSBYTES bytes) - const uint8_t *pk: pointer to input public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes) - const uint8_t *coins: pointer to input randomness (an already allocated array filled with KYBER_SYMBYTES random bytes)  Returns 0 (success)", "kind": "function", "line": 74, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct,\n        uint8_t *ss,\n        const ..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc  Description: Generates cipher text and shared secret for given public key  Arguments:   - uint8_t *ct: pointer to output cipher text (an already allocated array of KYBER_CIPHERTEXTBYTES bytes) - uint8_t *ss: pointer to output shared secret (an already allocated array of KYBER_SSBYTES bytes) - const uint8_t *pk: pointer to input public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes)  Returns 0 (success)", "kind": "function", "line": 110, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct,\n        uint8_t *ss,\n        const uint8_t..."}, {"doc": "Description: Generates shared secret for given cipher text and private key  Arguments:   - uint8_t *ss: pointer to output shared secret (an already allocated array of KYBER_SSBYTES bytes) - const uint8_t *ct: pointer to input cipher text (an already allocated array of KYBER_CIPHERTEXTBYTES bytes) - const uint8_t *sk: pointer to input private key (an already allocated array of KYBER_SECRETKEYBYTES bytes)  Returns 0.  On failure, ss will contain a pseudo-random value.", "kind": "function", "line": 136, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss,\n        const uint8_t *ct,\n        const u..."}]}, {"id": "lb2/mlkem/kem.h", "kind": "module", "label": "kem.h", "language": "h", "sha256": "722132e71eadf913", "symbol_count": 11, "symbols": [{"kind": "function", "line": 13, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);"}, {"kind": "function", "line": 15, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);"}, {"kind": "function", "line": 17, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);"}, {"kind": "function", "line": 19, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);"}, {"kind": "function", "line": 21, "name": "PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec", "signature": "int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_KEM_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_KEM_H"}, {"kind": "macro", "line": 6, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES"}, {"kind": "macro", "line": 7, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES"}, {"kind": "macro", "line": 8, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES"}, {"kind": "macro", "line": 9, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES"}, {"kind": "macro", "line": 11, "name": "PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME", "signature": "#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME"}]}, {"doc": "Code to generate PQCLEAN_MLKEM768_CLEAN_zetas and zetas_inv used in the number-theoretic transform:", "id": "lb2/mlkem/ntt.c", "kind": "module", "label": "ntt.c", "language": "c", "sha256": "9c15195fd0e316f8", "symbol_count": 6, "symbols": [{"kind": "function", "line": 21, "name": "init_ntt", "signature": "void init_ntt()"}, {"doc": "Name:        fqmul  Description: Multiplication followed by Montgomery reduction  Arguments:   - int16_t a: first factor - int16_t b: second factor  Returns 16-bit integer congruent to a*b*R^{-1} mod q", "kind": "function", "line": 68, "name": "fqmul", "signature": "static int16_t fqmul(int16_t a, int16_t b)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_ntt  Description: Inplace number-theoretic transform (NTT) in Rq. input is in standard order, output is in bitreversed order  Arguments:   - int16_t r[256]: pointer to input/output vector of elements of Zq", "kind": "function", "line": 80, "name": "PQCLEAN_MLKEM768_CLEAN_ntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256])"}, {"doc": "Name:        invntt_tomont  Description: Inplace inverse number-theoretic transform in Rq and multiplication by Montgomery factor 2^16. Input is in bitreversed order, output is in standard order  Arguments:   - int16_t r[256]: pointer to input/output vector of elements of Zq", "kind": "function", "line": 106, "name": "PQCLEAN_MLKEM768_CLEAN_invntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256])"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_basemul  Description: Multiplication of polynomials in Zq[X]/(X^2-zeta) used for multiplication of elements in Rq in NTT domain  Arguments:   - int16_t r[2]: pointer to the output polynomial - const int16_t a[2]: pointer to the first factor - const int16_t b[2]: pointer to the second factor - int16_t zeta: integer defining the reduction polynomial", "kind": "function", "line": 140, "name": "PQCLEAN_MLKEM768_CLEAN_basemul", "signature": "void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t..."}, {"kind": "macro", "line": 8, "name": "KYBER_ROOT_OF_UNITY", "signature": "#define KYBER_ROOT_OF_UNITY"}]}, {"id": "lb2/mlkem/ntt.h", "kind": "module", "label": "ntt.h", "language": "h", "sha256": "33f5f701f34e3d2d", "symbol_count": 5, "symbols": [{"kind": "function", "line": 8, "name": "PQCLEAN_MLKEM768_CLEAN_ntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256]);"}, {"kind": "function", "line": 10, "name": "PQCLEAN_MLKEM768_CLEAN_invntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256]);"}, {"kind": "function", "line": 12, "name": "PQCLEAN_MLKEM768_CLEAN_basemul", "signature": "void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);"}, {"kind": "variable", "line": 6, "name": "PQCLEAN_MLKEM768_CLEAN_zetas", "signature": "extern const int16_t PQCLEAN_MLKEM768_CLEAN_zetas[128];"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_NTT_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_NTT_H"}]}, {"doc": "Don't change parameters below this line", "id": "lb2/mlkem/params.h", "kind": "module", "label": "params.h", "language": "h", "sha256": "e487d258dffb36ad", "symbol_count": 19, "symbols": [{"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_PARAMS_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_PARAMS_H"}, {"kind": "macro", "line": 10, "name": "KYBER_N", "signature": "#define KYBER_N"}, {"kind": "macro", "line": 11, "name": "KYBER_Q", "signature": "#define KYBER_Q"}, {"kind": "macro", "line": 13, "name": "KYBER_SYMBYTES", "signature": "#define KYBER_SYMBYTES"}, {"kind": "macro", "line": 14, "name": "KYBER_SSBYTES", "signature": "#define KYBER_SSBYTES"}, {"kind": "macro", "line": 16, "name": "KYBER_POLYBYTES", "signature": "#define KYBER_POLYBYTES"}, {"kind": "macro", "line": 17, "name": "KYBER_POLYVECBYTES", "signature": "#define KYBER_POLYVECBYTES"}, {"kind": "macro", "line": 19, "name": "KYBER_K", "signature": "#define KYBER_K"}, {"kind": "macro", "line": 20, "name": "KYBER_ETA1", "signature": "#define KYBER_ETA1"}, {"kind": "macro", "line": 21, "name": "KYBER_POLYCOMPRESSEDBYTES", "signature": "#define KYBER_POLYCOMPRESSEDBYTES"}, {"kind": "macro", "line": 22, "name": "KYBER_POLYVECCOMPRESSEDBYTES", "signature": "#define KYBER_POLYVECCOMPRESSEDBYTES"}, {"kind": "macro", "line": 24, "name": "KYBER_ETA2", "signature": "#define KYBER_ETA2"}, {"kind": "macro", "line": 26, "name": "KYBER_INDCPA_MSGBYTES", "signature": "#define KYBER_INDCPA_MSGBYTES"}, {"kind": "macro", "line": 27, "name": "KYBER_INDCPA_PUBLICKEYBYTES", "signature": "#define KYBER_INDCPA_PUBLICKEYBYTES"}, {"kind": "macro", "line": 28, "name": "KYBER_INDCPA_SECRETKEYBYTES", "signature": "#define KYBER_INDCPA_SECRETKEYBYTES"}, {"kind": "macro", "line": 29, "name": "KYBER_INDCPA_BYTES", "signature": "#define KYBER_INDCPA_BYTES"}, {"kind": "macro", "line": 31, "name": "KYBER_PUBLICKEYBYTES", "signature": "#define KYBER_PUBLICKEYBYTES"}, {"kind": "macro", "line": 33, "name": "KYBER_SECRETKEYBYTES", "signature": "#define KYBER_SECRETKEYBYTES"}, {"kind": "macro", "line": 34, "name": "KYBER_CIPHERTEXTBYTES", "signature": "#define KYBER_CIPHERTEXTBYTES"}]}, {"id": "lb2/mlkem/poly.c", "kind": "module", "label": "poly.c", "language": "c", "sha256": "f8eff34c7db45807", "symbol_count": 15, "symbols": [{"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_compress  Description: Compression and subsequent serialization of a polynomial  Arguments:   - uint8_t *r: pointer to output byte array (of length KYBER_POLYCOMPRESSEDBYTES) - const poly *a: pointer to input polynomial", "kind": "function", "line": 19, "name": "PQCLEAN_MLKEM768_CLEAN_poly_compress", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_decompress  Description: De-serialization and subsequent decompression of a polynomial; approximate inverse of PQCLEAN_MLKEM768_CLEAN_poly_compress  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *a: pointer to input byte array (of length KYBER_POLYCOMPRESSEDBYTES bytes)", "kind": "function", "line": 57, "name": "PQCLEAN_MLKEM768_CLEAN_poly_decompress", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES])"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_tobytes  Description: Serialization of a polynomial  Arguments:   - uint8_t *r: pointer to output byte array (needs space for KYBER_POLYBYTES bytes) - const poly *a: pointer to input polynomial", "kind": "function", "line": 76, "name": "PQCLEAN_MLKEM768_CLEAN_poly_tobytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_frombytes  Description: De-serialization of a polynomial; inverse of PQCLEAN_MLKEM768_CLEAN_poly_tobytes  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *a: pointer to input byte array (of KYBER_POLYBYTES bytes)", "kind": "function", "line": 102, "name": "PQCLEAN_MLKEM768_CLEAN_poly_frombytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES])"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_frommsg  Description: Convert 32-byte message to polynomial  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *msg: pointer to input message", "kind": "function", "line": 118, "name": "PQCLEAN_MLKEM768_CLEAN_poly_frommsg", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES])"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomsg  Description: Convert polynomial to 32-byte message  Arguments:   - uint8_t *msg: pointer to output message - const poly *a: pointer to input polynomial", "kind": "function", "line": 137, "name": "PQCLEAN_MLKEM768_CLEAN_poly_tomsg", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1  Description: Sample a polynomial deterministically from a seed and a nonce, with output polynomial close to centered binomial distribution with parameter KYBER_ETA1  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *seed: pointer to input seed (of length KYBER_SYMBYTES bytes) - uint8_t nonce: one-byte input nonce", "kind": "function", "line": 169, "name": "PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2  Description: Sample a polynomial deterministically from a seed and a nonce, with output polynomial close to centered binomial distribution with parameter KYBER_ETA2  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *seed: pointer to input seed (of length KYBER_SYMBYTES bytes) - uint8_t nonce: one-byte input nonce", "kind": "function", "line": 187, "name": "PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_ntt  Description: Computes negacyclic number-theoretic transform (NTT) of a polynomial in place; inputs assumed to be in normal order, output in bitreversed order  Arguments:   - uint16_t *r: pointer to in/output polynomial", "kind": "function", "line": 203, "name": "PQCLEAN_MLKEM768_CLEAN_poly_ntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont  Description: Computes inverse of negacyclic number-theoretic transform (NTT) of a polynomial in place; inputs assumed to be in bitreversed order, output in normal order  Arguments:   - uint16_t *a: pointer to in/output polynomial", "kind": "function", "line": 217, "name": "PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery  Description: Multiplication of two polynomials in NTT domain  Arguments:   - poly *r: pointer to output polynomial - const poly *a: pointer to first input polynomial - const poly *b: pointer to second input polynomial", "kind": "function", "line": 230, "name": "PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomont  Description: Inplace conversion of all coefficients of a polynomial from normal domain to Montgomery domain  Arguments:   - poly *r: pointer to input/output polynomial", "kind": "function", "line": 246, "name": "PQCLEAN_MLKEM768_CLEAN_poly_tomont", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_reduce  Description: Applies Barrett reduction to all coefficients of a polynomial for details of the Barrett reduction see comments in reduce.c  Arguments:   - poly *r: pointer to input/output polynomial", "kind": "function", "line": 262, "name": "PQCLEAN_MLKEM768_CLEAN_poly_reduce", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_add  Description: Add two polynomials; no modular reduction is performed  Arguments: - poly *r: pointer to output polynomial - const poly *a: pointer to first input polynomial - const poly *b: pointer to second input polynomial", "kind": "function", "line": 278, "name": "PQCLEAN_MLKEM768_CLEAN_poly_add", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_poly_sub  Description: Subtract two polynomials; no modular reduction is performed  Arguments: - poly *r:       pointer to output polynomial - const poly *a: pointer to first input polynomial - const poly *b: pointer to second input polynomial", "kind": "function", "line": 294, "name": "PQCLEAN_MLKEM768_CLEAN_poly_sub", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b)"}]}, {"id": "lb2/mlkem/poly.h", "kind": "module", "label": "poly.h", "language": "h", "sha256": "f4bc3839c964e94d", "symbol_count": 17, "symbols": [{"doc": "Elements of R_q = Z_q[X]/(X^n + 1). Represents polynomial coeffs[0] + X*coeffs[1] + X^2*coeffs[2] + ... + X^{n-1}*coeffs[n-1]", "kind": "struct", "line": 10, "name": "poly"}, {"kind": "function", "line": 14, "name": "PQCLEAN_MLKEM768_CLEAN_poly_compress", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a);"}, {"kind": "function", "line": 15, "name": "PQCLEAN_MLKEM768_CLEAN_poly_decompress", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES]);"}, {"kind": "function", "line": 17, "name": "PQCLEAN_MLKEM768_CLEAN_poly_tobytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a);"}, {"kind": "function", "line": 18, "name": "PQCLEAN_MLKEM768_CLEAN_poly_frombytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES]);"}, {"kind": "function", "line": 20, "name": "PQCLEAN_MLKEM768_CLEAN_poly_frommsg", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES]);"}, {"kind": "function", "line": 21, "name": "PQCLEAN_MLKEM768_CLEAN_poly_tomsg", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a);"}, {"kind": "function", "line": 23, "name": "PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);"}, {"kind": "function", "line": 25, "name": "PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);"}, {"kind": "function", "line": 27, "name": "PQCLEAN_MLKEM768_CLEAN_poly_ntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r);"}, {"kind": "function", "line": 28, "name": "PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r);"}, {"kind": "function", "line": 29, "name": "PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b);"}, {"kind": "function", "line": 30, "name": "PQCLEAN_MLKEM768_CLEAN_poly_tomont", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r);"}, {"kind": "function", "line": 32, "name": "PQCLEAN_MLKEM768_CLEAN_poly_reduce", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r);"}, {"kind": "function", "line": 34, "name": "PQCLEAN_MLKEM768_CLEAN_poly_add", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b);"}, {"kind": "function", "line": 35, "name": "PQCLEAN_MLKEM768_CLEAN_poly_sub", "signature": "void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_POLY_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_POLY_H"}]}, {"id": "lb2/mlkem/polyvec.c", "kind": "module", "label": "polyvec.c", "language": "c", "sha256": "cc88ca1a98f15b50", "symbol_count": 9, "symbols": [{"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_compress  Description: Compress and serialize vector of polynomials  Arguments:   - uint8_t *r: pointer to output byte array (needs space for KYBER_POLYVECCOMPRESSEDBYTES) - const polyvec *a: pointer to input vector of polynomials", "kind": "function", "line": 15, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_compress", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyv..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_decompress  Description: De-serialize and decompress vector of polynomials; approximate inverse of PQCLEAN_MLKEM768_CLEAN_polyvec_compress  Arguments:   - polyvec *r:       pointer to output vector of polynomials - const uint8_t *a: pointer to input byte array (of length KYBER_POLYVECCOMPRESSEDBYTES)", "kind": "function", "line": 54, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_decompress", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSE..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes  Description: Serialize vector of polynomials  Arguments:   - uint8_t *r: pointer to output byte array (needs space for KYBER_POLYVECBYTES) - const polyvec *a: pointer to input vector of polynomials", "kind": "function", "line": 82, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes  Description: De-serialize vector of polynomials; inverse of PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes  Arguments:   - uint8_t *r:       pointer to output byte array - const polyvec *a: pointer to input vector of polynomials (of length KYBER_POLYVECBYTES)", "kind": "function", "line": 99, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES])"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_ntt  Description: Apply forward NTT to all elements of a vector of polynomials  Arguments:   - polyvec *r: pointer to in/output vector of polynomials", "kind": "function", "line": 113, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_ntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont  Description: Apply inverse NTT to all elements of a vector of polynomials and multiply by Montgomery factor 2^16  Arguments:   - polyvec *r: pointer to in/output vector of polynomials", "kind": "function", "line": 128, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery  Description: Multiply elements of a and b in NTT domain, accumulate into r, and multiply by 2^-16.  Arguments: - poly *r: pointer to output polynomial - const polyvec *a: pointer to first input vector of polynomials - const polyvec *b: pointer to second input vector of polynomials", "kind": "function", "line": 145, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyv..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_reduce  Description: Applies Barrett reduction to each coefficient of each element of a vector of polynomials; for details of the Barrett reduction see comments in reduce.c  Arguments:   - polyvec *r: pointer to input/output polynomial", "kind": "function", "line": 167, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_reduce", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_add  Description: Add vectors of polynomials  Arguments: - polyvec *r: pointer to output vector of polynomials - const polyvec *a: pointer to first input vector of polynomials - const polyvec *b: pointer to second input vector of polynomials", "kind": "function", "line": 183, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_add", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b)"}]}, {"id": "lb2/mlkem/polyvec.h", "kind": "module", "label": "polyvec.h", "language": "h", "sha256": "db739e7ba385edbe", "symbol_count": 11, "symbols": [{"kind": "struct", "line": 7, "name": "polyvec"}, {"kind": "function", "line": 11, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_compress", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);"}, {"kind": "function", "line": 12, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_decompress", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);"}, {"kind": "function", "line": 14, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);"}, {"kind": "function", "line": 15, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);"}, {"kind": "function", "line": 17, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_ntt", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r);"}, {"kind": "function", "line": 18, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r);"}, {"kind": "function", "line": 20, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b);"}, {"kind": "function", "line": 22, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_reduce", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r);"}, {"kind": "function", "line": 24, "name": "PQCLEAN_MLKEM768_CLEAN_polyvec_add", "signature": "void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_POLYVEC_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_POLYVEC_H"}]}, {"id": "lb2/mlkem/reduce.c", "kind": "module", "label": "reduce.c", "language": "c", "sha256": "df74829fac88bad1", "symbol_count": 2, "symbols": [{"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_montgomery_reduce  Description: Montgomery reduction; given a 32-bit integer a, computes 16-bit integer congruent to a * R^-1 mod q, where R=2^16  Arguments:   - int32_t a: input integer to be reduced; has to be in {-q2^15,...,q2^15-1}  Returns:     integer in {-q+1,...,q-1} congruent to a * R^-1 modulo q.", "kind": "function", "line": 16, "name": "PQCLEAN_MLKEM768_CLEAN_montgomery_reduce", "signature": "int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_barrett_reduce  Description: Barrett reduction; given a 16-bit integer a, computes centered representative congruent to a mod q in {-(q-1)/2,...,(q-1)/2}  Arguments:   - int16_t a: input integer to be reduced  Returns:     integer in {-(q-1)/2,...,(q-1)/2} congruent to a modulo q.", "kind": "function", "line": 34, "name": "PQCLEAN_MLKEM768_CLEAN_barrett_reduce", "signature": "int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a)"}]}, {"id": "lb2/mlkem/reduce.h", "kind": "module", "label": "reduce.h", "language": "h", "sha256": "f6ce8eae14b623ce", "symbol_count": 5, "symbols": [{"kind": "function", "line": 9, "name": "PQCLEAN_MLKEM768_CLEAN_montgomery_reduce", "signature": "int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a);"}, {"kind": "function", "line": 11, "name": "PQCLEAN_MLKEM768_CLEAN_barrett_reduce", "signature": "int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_REDUCE_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_REDUCE_H"}, {"kind": "macro", "line": 6, "name": "MONT", "signature": "#define MONT"}, {"kind": "macro", "line": 7, "name": "QINV", "signature": "#define QINV"}]}, {"id": "lb2/mlkem/symmetric-shake.c", "kind": "module", "label": "symmetric-shake.c", "language": "c", "sha256": "7a85a4320ff16c52", "symbol_count": 3, "symbols": [{"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb  Description: Absorb step of the SHAKE128 specialized for the Kyber context.  Arguments:   - xof_state *state: pointer to (uninitialized) output Keccak state - const uint8_t *seed: pointer to KYBER_SYMBYTES input to be absorbed into state - uint8_t i: additional byte of input - uint8_t j: additional byte of input", "kind": "function", "line": 18, "name": "PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb", "signature": "void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *state,\n        const uint8_t seed[KY..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf  Description: Usage of SHAKE256 as a PRF, concatenates secret and public input and then generates outlen bytes of SHAKE256 output  Arguments:   - uint8_t *out: pointer to output - size_t outlen: number of requested output bytes - const uint8_t *key: pointer to the key (of length KYBER_SYMBYTES) - uint8_t nonce: single-byte nonce (public PRF input)", "kind": "function", "line": 42, "name": "PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf", "signature": "void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYB..."}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf  Description: Usage of SHAKE256 as a PRF, concatenates secret and public input and then generates outlen bytes of SHAKE256 output  Arguments:   - uint8_t *out: pointer to output - size_t outlen: number of requested output bytes - const uint8_t *key: pointer to the key (of length KYBER_SYMBYTES) - uint8_t nonce: single-byte nonce (public PRF input)", "kind": "function", "line": 62, "name": "PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf", "signature": "void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KY..."}]}, {"id": "lb2/mlkem/symmetric.h", "kind": "module", "label": "symmetric.h", "language": "h", "sha256": "2d2c80765cea711b", "symbol_count": 13, "symbols": [{"doc": "ifndef PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H include \"fips202.h\" include \"params.h\" include <stddef.h> include <stdint.h>", "kind": "type_alias", "line": 7, "name": "xof_state", "signature": "typedef shake128ctx xof_state;"}, {"kind": "function", "line": 11, "name": "PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb", "signature": "void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *s, const uint8_t seed[KYBER_SYMBYTES], uint8_t x, uint8_t y);"}, {"kind": "function", "line": 16, "name": "PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf", "signature": "void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES], uint8_t nonce);"}, {"kind": "function", "line": 18, "name": "PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf", "signature": "void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES], const uint8_t input[KYBER_CIPHERTEXTBYTES]);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H"}, {"kind": "macro", "line": 20, "name": "XOF_BLOCKBYTES", "signature": "#define XOF_BLOCKBYTES"}, {"kind": "macro", "line": 22, "name": "hash_h", "signature": "#define hash_h(OUT, IN, INBYTES)"}, {"kind": "macro", "line": 23, "name": "hash_g", "signature": "#define hash_g(OUT, IN, INBYTES)"}, {"kind": "macro", "line": 24, "name": "xof_absorb", "signature": "#define xof_absorb(STATE, SEED, X, Y)"}, {"kind": "macro", "line": 25, "name": "xof_squeezeblocks", "signature": "#define xof_squeezeblocks(OUT, OUTBLOCKS, STATE)"}, {"kind": "macro", "line": 26, "name": "xof_ctx_release", "signature": "#define xof_ctx_release(STATE)"}, {"kind": "macro", "line": 27, "name": "prf", "signature": "#define prf(OUT, OUTBYTES, KEY, NONCE)"}, {"kind": "macro", "line": 28, "name": "rkprf", "signature": "#define rkprf(OUT, KEY, INPUT)"}]}, {"id": "lb2/mlkem/verify.c", "kind": "module", "label": "verify.c", "language": "c", "sha256": "e4fbd242b90a6b66", "symbol_count": 3, "symbols": [{"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_verify  Description: Compare two arrays for equality in constant time.  Arguments:   const uint8_t *a: pointer to first byte array const uint8_t *b: pointer to second byte array size_t len:       length of the byte arrays  Returns 0 if the byte arrays are equal, 1 otherwise", "kind": "function", "line": 17, "name": "PQCLEAN_MLKEM768_CLEAN_verify", "signature": "int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_cmov  Description: Copy len bytes from x to r if b is 1; don't modify x if b is 0. Requires b to be in {0,1}; assumes two's complement representation of negative integers. Runs in constant time.  Arguments:   uint8_t *r:       pointer to output byte array const uint8_t *x: pointer to input byte array size_t len:       Amount of bytes to be copied uint8_t b:        Condition bit; has to be in {0,1}", "kind": "function", "line": 41, "name": "PQCLEAN_MLKEM768_CLEAN_cmov", "signature": "void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)"}, {"doc": "Name:        PQCLEAN_MLKEM768_CLEAN_cmov_int16  Description: Copy input v to *r if b is 1, don't modify *r if b is 0. Requires b to be in {0,1}; Runs in constant time.  Arguments:   int16_t *r:       pointer to output int16_t int16_t v:        input int16_t uint8_t b:        Condition bit; has to be in {0,1}", "kind": "function", "line": 64, "name": "PQCLEAN_MLKEM768_CLEAN_cmov_int16", "signature": "void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)"}]}, {"id": "lb2/mlkem/verify.h", "kind": "module", "label": "verify.h", "language": "h", "sha256": "ad23d72bd32ec3c2", "symbol_count": 4, "symbols": [{"kind": "function", "line": 7, "name": "PQCLEAN_MLKEM768_CLEAN_verify", "signature": "int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len);"}, {"kind": "function", "line": 9, "name": "PQCLEAN_MLKEM768_CLEAN_cmov", "signature": "void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);"}, {"kind": "function", "line": 11, "name": "PQCLEAN_MLKEM768_CLEAN_cmov_int16", "signature": "void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b);"}, {"kind": "macro", "line": 2, "name": "PQCLEAN_MLKEM768_CLEAN_VERIFY_H", "signature": "#define PQCLEAN_MLKEM768_CLEAN_VERIFY_H"}]}, {"id": "lb2/randombytes_impl.c", "kind": "module", "label": "randombytes_impl.c", "language": "c", "sha256": "a401de8f02f43a0f", "symbol_count": 1, "symbols": [{"kind": "function", "line": 16, "name": "PQCLEAN_randombytes", "signature": "int PQCLEAN_randombytes(uint8_t *output, size_t n)"}]}, {"doc": "Render a beacon C template with explicit environment values.", "id": "render_template.py", "kind": "module", "label": "render_template.py", "language": "py", "sha256": "5db9b1a294ed5f94", "symbol_count": 4, "symbols": [{"doc": "Render one template, failing closed on unresolved variables.", "kind": "function", "line": 17, "name": "render", "signature": "def render(template, environ)"}, {"doc": "Render template path argv[1] to argv[2] using the process environment.", "kind": "function", "line": 39, "name": "main", "signature": "def main(argv)"}, {"kind": "function", "line": 22, "name": "braced", "signature": "def braced(match)"}, {"kind": "function", "line": 29, "name": "variable", "signature": "def variable(match)"}]}, {"doc": "=== CONFIGURATION ===  === STRUCTURES AND HELLGATE (for analysis evasion only) ===", "id": "stub.c", "kind": "module", "label": "stub.c", "language": "c", "sha256": "0daf8b7c71d60d07", "symbol_count": 30, "symbols": [{"doc": "=== STRUCTURES AND HELLGATE (for analysis evasion only) ===", "kind": "struct", "line": 21, "name": "_UNICODE_STRING"}, {"kind": "struct", "line": 27, "name": "_LDR_DATA_TABLE_ENTRY"}, {"kind": "struct", "line": 37, "name": "_PEB_LDR_DATA"}, {"kind": "struct", "line": 46, "name": "_PEB"}, {"doc": "=== STRUCTURES AND HELLGATE (for analysis evasion only) ===", "kind": "type_alias", "line": 21, "name": "Length", "signature": "typedef struct _UNICODE_STRING { USHORT Length;"}, {"kind": "type_alias", "line": 26, "name": "InMemoryOrderLinks", "signature": "typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;"}, {"kind": "type_alias", "line": 36, "name": "Length", "signature": "typedef struct _PEB_LDR_DATA { DWORD Length;"}, {"kind": "type_alias", "line": 45, "name": "Reserved1", "signature": "typedef struct _PEB { BYTE Reserved1[2];"}, {"kind": "function", "line": 56, "name": "selfDestruct", "signature": "void selfDestruct()"}, {"kind": "function", "line": 112, "name": "GetNtdllBase", "signature": "HMODULE GetNtdllBase()"}, {"kind": "function", "line": 158, "name": "aa_flag", "signature": "static int aa_flag(const char* name, int deflt)"}, {"kind": "function", "line": 168, "name": "anti_analysis", "signature": "BOOL anti_analysis()"}, {"doc": "=== XOR + BASE64 ===", "kind": "function", "line": 204, "name": "xor_data", "signature": "void xor_data(unsigned char* data, size_t len)"}, {"kind": "function", "line": 210, "name": "verify_stage_sha256", "signature": "static BOOL verify_stage_sha256(const unsigned char* data, size_t len)"}, {"kind": "function", "line": 236, "name": "base64_decode", "signature": "BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)"}, {"doc": "=== DESCARGA === WinHttp (not WinInet): WinInet is unsupported in session 0 services (WinRM, scheduled tasks) and silently fails there. Session 0 safe.", "kind": "function", "line": 246, "name": "download_payload", "signature": "HGLOBAL download_payload()"}, {"doc": "=== MAIN ===", "kind": "function", "line": 330, "name": "main", "signature": "int main()"}, {"kind": "function", "line": 240, "name": "CryptStringToBinaryA", "signature": "return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);"}, {"kind": "macro", "line": 12, "name": "C2_URL", "signature": "#define C2_URL"}, {"kind": "macro", "line": 13, "name": "C2_HOST_A", "signature": "#define C2_HOST_A"}, {"kind": "macro", "line": 14, "name": "C2_PORT", "signature": "#define C2_PORT"}, {"kind": "macro", "line": 15, "name": "C2_PATH", "signature": "#define C2_PATH"}, {"kind": "macro", "line": 16, "name": "XOR_KEY", "signature": "#define XOR_KEY"}, {"kind": "macro", "line": 17, "name": "MAX_PAYLOAD_SIZE", "signature": "#define MAX_PAYLOAD_SIZE"}, {"kind": "macro", "line": 18, "name": "STAGE_SHA256", "signature": "#define STAGE_SHA256"}, {"kind": "macro", "line": 151, "name": "AA_SKIP_DEBUGGER", "signature": "#define AA_SKIP_DEBUGGER"}, {"kind": "macro", "line": 152, "name": "AA_SKIP_BIOS", "signature": "#define AA_SKIP_BIOS"}, {"kind": "macro", "line": 153, "name": "AA_SKIP_UPTIME", "signature": "#define AA_SKIP_UPTIME"}, {"kind": "macro", "line": 154, "name": "AA_SKIP_RAM", "signature": "#define AA_SKIP_RAM"}, {"kind": "macro", "line": 155, "name": "AA_JITTER_SLEEP", "signature": "#define AA_JITTER_SLEEP"}]}], "type": "CodePropertyGraph", "version": "1.0"}
```

---

## Architecture Reference

### C (40 files)

#### `COFFLoader3.c`
**Path:** `COFFLoader3.c`

**Functions:**
- `djb2_hash` (line 612) `static uint32_t djb2_hash(const char* str)` - *=== DJB2 hash function ===*
- `bof_pin_lock` (line 657) `static void bof_pin_lock(void)`
- `bof_pin_unlock` (line 670) `static void bof_pin_unlock(void)`
- `bof_free_resources` (line 674) `static void bof_free_resources(void** sections, int section_count,
                              ...`
- `bof_pages_protect` (line 687) `static int bof_pages_protect(void** pages, int page_count, DWORD protection)`
- `bof_find_pin_locked` (line 697) `static bof_pin_entry_t* bof_find_pin_locked(uint32_t id)`
- `BofPinSections` (line 708) `uint32_t BofPinSections(void)` - *Opt-in: a BOF that spawns a persistent thread calls BofPinSections() so RunCOFF transfers its sections and trampoline pool to the pin instead of VirtualFree'ing them when go() returns.*
- `BofUnpinSections` (line 747) `void BofUnpinSections(uint32_t id)` - *Release a pin. When called from the BOF invocation that owns the pin, the resources are handed back to that invocation so RunCOFF's cleanup frees them after the BOF returns (unmapping the BOF's own code mid-call would crash). From any other thread the resources are freed immediately.*
- `BofFreeSectionsAndExitThread` (line 781) `void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code)` - *Free all pinned resources for id and terminate the calling thread without returning into the BOF's (now unmapped) sections.*
- `create_trampoline` (line 1102) `static void* create_trampoline(void* target)` - *=== Trampolines === Stubs live in per-invocation RW pages while relocations are applied and are flipped to RX before go() runs. Pinned invocations transfer the pages to their pin entry so a background thread can keep calling through them.*
- `handle_relocation` (line 1142) `BOOL handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, 
                    ...`
- `get_symbol_name` (line 1282) `static char* get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)`
- `__attribute__` (line 1305) `__attribute__((noinline))
static void call_go_aligned(void* func, char* arg1, int arg2)`
- `RunCOFF` (line 1314) `int RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*...` - *=== Cargador COFF  ===*
- `COFF` (line 6) `* * PURPOSE * This module implements a custom COFF (Common Object File Format) loader * designed specifically for the LazyOwn RedTeam C2 framework. It enables * dynamic loading and execution of Beacon`

**Macros:**
- `IMAGE_REL_AMD64_ABSOLUTE` (line 548) `#define IMAGE_REL_AMD64_ABSOLUTE`
- `IMAGE_REL_AMD64_ADDR64` (line 549) `#define IMAGE_REL_AMD64_ADDR64`
- `IMAGE_REL_AMD64_ADDR32` (line 550) `#define IMAGE_REL_AMD64_ADDR32`
- `IMAGE_REL_AMD64_ADDR32NB` (line 551) `#define IMAGE_REL_AMD64_ADDR32NB`
- `IMAGE_REL_AMD64_REL32` (line 552) `#define IMAGE_REL_AMD64_REL32`
- `IMAGE_REL_AMD64_REL32_1` (line 553) `#define IMAGE_REL_AMD64_REL32_1`
- `IMAGE_REL_AMD64_REL32_2` (line 554) `#define IMAGE_REL_AMD64_REL32_2`
- `IMAGE_REL_AMD64_REL32_3` (line 555) `#define IMAGE_REL_AMD64_REL32_3`
- `IMAGE_REL_AMD64_REL32_4` (line 556) `#define IMAGE_REL_AMD64_REL32_4`
- `IMAGE_REL_AMD64_REL32_5` (line 557) `#define IMAGE_REL_AMD64_REL32_5`
- `IMAGE_REL_AMD64_SECTION` (line 558) `#define IMAGE_REL_AMD64_SECTION`
- `IMAGE_REL_AMD64_SECREL` (line 559) `#define IMAGE_REL_AMD64_SECREL`
- `IMAGE_REL_AMD64_SECREL7` (line 560) `#define IMAGE_REL_AMD64_SECREL7`
- `IMAGE_REL_AMD64_TOKEN` (line 561) `#define IMAGE_REL_AMD64_TOKEN`
- `IMAGE_REL_AMD64_SREL32` (line 562) `#define IMAGE_REL_AMD64_SREL32`
- `IMAGE_REL_AMD64_PAIR` (line 563) `#define IMAGE_REL_AMD64_PAIR`
- `IMAGE_REL_AMD64_SSPAN32` (line 564) `#define IMAGE_REL_AMD64_SSPAN32`
- `BOF_MAX_PINS` (line 622) `#define BOF_MAX_PINS`
- `BOF_TRAMPOLINE_SIZE` (line 623) `#define BOF_TRAMPOLINE_SIZE`
- `BOF_TRAMPOLINE_PAGE_SIZE` (line 624) `#define BOF_TRAMPOLINE_PAGE_SIZE`
- `BOF_MAX_TRAMPOLINE_PAGES` (line 625) `#define BOF_MAX_TRAMPOLINE_PAGES`

**Structs:**
- `bof_invocation` (line 640)
- `COFFSection` (line 566)
- `COFFRelocation` (line 579)
- `COFFHeader` (line 600)
- `bof_pin_entry_t` (line 629)
- `SymbolHash` (line 824) - *=== Symbol table by hash ===*

**Type_Aliases:**
- `bof_invocation_t` (line 626) `typedef struct bof_invocation bof_invocation_t;` - *=== BOF persistence: per-invocation pin registry and trampoline pool === define BOF_MAX_PINS 64 define BOF_TRAMPOLINE_SIZE 16 define BOF_TRAMPOLINE_PAGE_SIZE 4096 define BOF_MAX_TRAMPOLINE_PAGES 64*

**Variables:**
- `__imp_BeaconPrintf` (line 312) `extern PVOID __imp_BeaconPrintf;`
- `__imp_BeaconOutput` (line 313) `extern PVOID __imp_BeaconOutput;`
- `__imp_BeaconDataParse` (line 314) `extern PVOID __imp_BeaconDataParse;`
- `__imp_BeaconDataInt` (line 315) `extern PVOID __imp_BeaconDataInt;`
- `__imp_BeaconDataShort` (line 316) `extern PVOID __imp_BeaconDataShort;`
- `__imp_BeaconDataExtract` (line 317) `extern PVOID __imp_BeaconDataExtract;`
- `__imp_LoadLibraryA` (line 318) `extern PVOID __imp_LoadLibraryA;`
- `__imp_LoadLibraryW` (line 319) `extern PVOID __imp_LoadLibraryW;`
- `__imp_GetModuleHandleA` (line 320) `extern PVOID __imp_GetModuleHandleA;`
- `__imp_GetModuleHandleW` (line 321) `extern PVOID __imp_GetModuleHandleW;`
- `__imp_GetProcAddress` (line 322) `extern PVOID __imp_GetProcAddress;`
- `__imp_GetLastError` (line 323) `extern PVOID __imp_GetLastError;`
- `__imp_CloseHandle` (line 324) `extern PVOID __imp_CloseHandle;`
- `__imp_ExitProcess` (line 325) `extern PVOID __imp_ExitProcess;`
- `__imp_ExitThread` (line 326) `extern PVOID __imp_ExitThread;`
- `__imp_Sleep` (line 327) `extern PVOID __imp_Sleep;`
- `__imp_CreateThread` (line 328) `extern PVOID __imp_CreateThread;`
- `__imp_GetCurrentProcess` (line 329) `extern PVOID __imp_GetCurrentProcess;`
- `__imp_GetCurrentProcessId` (line 330) `extern PVOID __imp_GetCurrentProcessId;`
- `__imp_GetCurrentThreadId` (line 331) `extern PVOID __imp_GetCurrentThreadId;`
- `__imp_GetTickCount` (line 332) `extern PVOID __imp_GetTickCount;`
- `__imp_GetTickCount64` (line 333) `extern PVOID __imp_GetTickCount64;`
- `__imp_CreateFileA` (line 334) `extern PVOID __imp_CreateFileA;`
- `__imp_CreateFileW` (line 335) `extern PVOID __imp_CreateFileW;`
- `__imp_ReadFile` (line 336) `extern PVOID __imp_ReadFile;`
- `__imp_WriteFile` (line 337) `extern PVOID __imp_WriteFile;`
- `__imp_SetFilePointer` (line 338) `extern PVOID __imp_SetFilePointer;`
- `__imp_SetEndOfFile` (line 339) `extern PVOID __imp_SetEndOfFile;`
- `__imp_DeleteFileA` (line 340) `extern PVOID __imp_DeleteFileA;`
- `__imp_DeleteFileW` (line 341) `extern PVOID __imp_DeleteFileW;`
- `__imp_MoveFileA` (line 342) `extern PVOID __imp_MoveFileA;`
- `__imp_MoveFileW` (line 343) `extern PVOID __imp_MoveFileW;`
- `__imp_CopyFileA` (line 344) `extern PVOID __imp_CopyFileA;`
- `__imp_CopyFileW` (line 345) `extern PVOID __imp_CopyFileW;`
- `__imp_GetFileSize` (line 346) `extern PVOID __imp_GetFileSize;`
- `__imp_GetFileSizeEx` (line 347) `extern PVOID __imp_GetFileSizeEx;`
- `__imp_CreateDirectoryA` (line 348) `extern PVOID __imp_CreateDirectoryA;`
- `__imp_CreateDirectoryW` (line 349) `extern PVOID __imp_CreateDirectoryW;`
- `__imp_RemoveDirectoryA` (line 350) `extern PVOID __imp_RemoveDirectoryA;`
- `__imp_RemoveDirectoryW` (line 351) `extern PVOID __imp_RemoveDirectoryW;`
- `__imp_FindFirstFileA` (line 352) `extern PVOID __imp_FindFirstFileA;`
- `__imp_FindFirstFileW` (line 353) `extern PVOID __imp_FindFirstFileW;`
- `__imp_FindNextFileA` (line 354) `extern PVOID __imp_FindNextFileA;`
- `__imp_FindNextFileW` (line 355) `extern PVOID __imp_FindNextFileW;`
- `__imp_FindClose` (line 356) `extern PVOID __imp_FindClose;`
- `__imp_GetFileAttributesA` (line 357) `extern PVOID __imp_GetFileAttributesA;`
- `__imp_GetFileAttributesW` (line 358) `extern PVOID __imp_GetFileAttributesW;`
- `__imp_SetFileAttributesA` (line 359) `extern PVOID __imp_SetFileAttributesA;`
- `__imp_SetFileAttributesW` (line 360) `extern PVOID __imp_SetFileAttributesW;`
- `__imp_GetSystemDirectoryA` (line 361) `extern PVOID __imp_GetSystemDirectoryA;`
- `__imp_GetSystemDirectoryW` (line 362) `extern PVOID __imp_GetSystemDirectoryW;`
- `__imp_GetWindowsDirectoryA` (line 363) `extern PVOID __imp_GetWindowsDirectoryA;`
- `__imp_GetWindowsDirectoryW` (line 364) `extern PVOID __imp_GetWindowsDirectoryW;`
- `__imp_GetTempPathA` (line 365) `extern PVOID __imp_GetTempPathA;`
- `__imp_GetTempPathW` (line 366) `extern PVOID __imp_GetTempPathW;`
- `__imp_GetComputerNameA` (line 367) `extern PVOID __imp_GetComputerNameA;`
- `__imp_GetComputerNameW` (line 368) `extern PVOID __imp_GetComputerNameW;`
- `__imp_GetUserNameA` (line 369) `extern PVOID __imp_GetUserNameA;`
- `__imp_GetUserNameW` (line 370) `extern PVOID __imp_GetUserNameW;`
- `__imp_GetVersionExA` (line 371) `extern PVOID __imp_GetVersionExA;`
- `__imp_GetVersionExW` (line 372) `extern PVOID __imp_GetVersionExW;`
- `__imp_GetNativeSystemInfo` (line 373) `extern PVOID __imp_GetNativeSystemInfo;`
- `__imp_VirtualAlloc` (line 374) `extern PVOID __imp_VirtualAlloc;`
- `__imp_VirtualFree` (line 375) `extern PVOID __imp_VirtualFree;`
- `__imp_VirtualProtect` (line 376) `extern PVOID __imp_VirtualProtect;`
- `__imp_VirtualQuery` (line 377) `extern PVOID __imp_VirtualQuery;`
- `__imp_HeapAlloc` (line 378) `extern PVOID __imp_HeapAlloc;`
- `__imp_HeapFree` (line 379) `extern PVOID __imp_HeapFree;`
- `__imp_LocalAlloc` (line 380) `extern PVOID __imp_LocalAlloc;`
- `__imp_LocalFree` (line 381) `extern PVOID __imp_LocalFree;`
- `__imp_GlobalAlloc` (line 382) `extern PVOID __imp_GlobalAlloc;`
- `__imp_GlobalFree` (line 383) `extern PVOID __imp_GlobalFree;`
- `__imp_RtlMoveMemory` (line 384) `extern PVOID __imp_RtlMoveMemory;`
- `__imp_RtlCopyMemory` (line 385) `extern PVOID __imp_RtlCopyMemory;`
- `__imp_RtlFillMemory` (line 386) `extern PVOID __imp_RtlFillMemory;`
- `__imp_RtlZeroMemory` (line 387) `extern PVOID __imp_RtlZeroMemory;`
- `__imp_lstrlenA` (line 388) `extern PVOID __imp_lstrlenA;`
- `__imp_lstrlenW` (line 389) `extern PVOID __imp_lstrlenW;`
- `__imp_lstrcpyA` (line 390) `extern PVOID __imp_lstrcpyA;`
- `__imp_lstrcpyW` (line 391) `extern PVOID __imp_lstrcpyW;`
- `__imp_lstrcatA` (line 392) `extern PVOID __imp_lstrcatA;`
- `__imp_lstrcatW` (line 393) `extern PVOID __imp_lstrcatW;`
- `__imp_lstrcmpA` (line 394) `extern PVOID __imp_lstrcmpA;`
- `__imp_lstrcmpW` (line 395) `extern PVOID __imp_lstrcmpW;`
- `__imp_lstrcmpiA` (line 396) `extern PVOID __imp_lstrcmpiA;`
- `__imp_lstrcmpiW` (line 397) `extern PVOID __imp_lstrcmpiW;`
- `__imp_MultiByteToWideChar` (line 398) `extern PVOID __imp_MultiByteToWideChar;`
- `__imp_WideCharToMultiByte` (line 399) `extern PVOID __imp_WideCharToMultiByte;`
- `__imp_FormatMessageA` (line 400) `extern PVOID __imp_FormatMessageA;`
- `__imp_FormatMessageW` (line 401) `extern PVOID __imp_FormatMessageW;`
- `__imp_GetEnvironmentVariableA` (line 402) `extern PVOID __imp_GetEnvironmentVariableA;`
- `__imp_GetEnvironmentVariableW` (line 403) `extern PVOID __imp_GetEnvironmentVariableW;`
- `__imp_SetEnvironmentVariableA` (line 404) `extern PVOID __imp_SetEnvironmentVariableA;`
- `__imp_SetEnvironmentVariableW` (line 405) `extern PVOID __imp_SetEnvironmentVariableW;`
- `__imp_ExpandEnvironmentStringsA` (line 406) `extern PVOID __imp_ExpandEnvironmentStringsA;`
- `__imp_ExpandEnvironmentStringsW` (line 407) `extern PVOID __imp_ExpandEnvironmentStringsW;`
- `__imp_GetCommandLineA` (line 408) `extern PVOID __imp_GetCommandLineA;`
- `__imp_GetCommandLineW` (line 409) `extern PVOID __imp_GetCommandLineW;`
- `__imp_GetModuleFileNameA` (line 410) `extern PVOID __imp_GetModuleFileNameA;`
- `__imp_GetModuleFileNameW` (line 411) `extern PVOID __imp_GetModuleFileNameW;`
- `__imp_GetStartupInfoA` (line 412) `extern PVOID __imp_GetStartupInfoA;`
- `__imp_GetStartupInfoW` (line 413) `extern PVOID __imp_GetStartupInfoW;`
- `__imp_FreeLibrary` (line 414) `extern PVOID __imp_FreeLibrary;`
- `__imp_GetConsoleWindow` (line 415) `extern PVOID __imp_GetConsoleWindow;`
- `__imp_AllocConsole` (line 416) `extern PVOID __imp_AllocConsole;`
- `__imp_FreeConsole` (line 417) `extern PVOID __imp_FreeConsole;`
- `__imp_AttachConsole` (line 418) `extern PVOID __imp_AttachConsole;`
- `__imp_IsDebuggerPresent` (line 419) `extern PVOID __imp_IsDebuggerPresent;`
- `__imp_CheckRemoteDebuggerPresent` (line 420) `extern PVOID __imp_CheckRemoteDebuggerPresent;`
- `__imp_OutputDebugStringA` (line 421) `extern PVOID __imp_OutputDebugStringA;`
- `__imp_OutputDebugStringW` (line 422) `extern PVOID __imp_OutputDebugStringW;`
- `__imp_OpenProcess` (line 423) `extern PVOID __imp_OpenProcess;`
- `__imp_OpenProcessToken` (line 424) `extern PVOID __imp_OpenProcessToken;`
- `__imp_DuplicateTokenEx` (line 425) `extern PVOID __imp_DuplicateTokenEx;`
- `__imp_ImpersonateLoggedOnUser` (line 426) `extern PVOID __imp_ImpersonateLoggedOnUser;`
- `__imp_RevertToSelf` (line 427) `extern PVOID __imp_RevertToSelf;`
- `__imp_LookupPrivilegeValueA` (line 428) `extern PVOID __imp_LookupPrivilegeValueA;`
- `__imp_LookupPrivilegeValueW` (line 429) `extern PVOID __imp_LookupPrivilegeValueW;`
- `__imp_AdjustTokenPrivileges` (line 430) `extern PVOID __imp_AdjustTokenPrivileges;`
- `__imp_CreateProcessAsUserA` (line 431) `extern PVOID __imp_CreateProcessAsUserA;`
- `__imp_CreateProcessAsUserW` (line 432) `extern PVOID __imp_CreateProcessAsUserW;`
- `__imp_RegOpenKeyExA` (line 433) `extern PVOID __imp_RegOpenKeyExA;`
- `__imp_RegOpenKeyExW` (line 434) `extern PVOID __imp_RegOpenKeyExW;`
- `__imp_RegCreateKeyExA` (line 435) `extern PVOID __imp_RegCreateKeyExA;`
- `__imp_RegCreateKeyExW` (line 436) `extern PVOID __imp_RegCreateKeyExW;`
- `__imp_RegSetValueExA` (line 437) `extern PVOID __imp_RegSetValueExA;`
- `__imp_RegSetValueExW` (line 438) `extern PVOID __imp_RegSetValueExW;`
- `__imp_RegQueryValueExA` (line 439) `extern PVOID __imp_RegQueryValueExA;`
- `__imp_RegQueryValueExW` (line 440) `extern PVOID __imp_RegQueryValueExW;`
- `__imp_RegDeleteValueA` (line 441) `extern PVOID __imp_RegDeleteValueA;`
- `__imp_RegDeleteValueW` (line 442) `extern PVOID __imp_RegDeleteValueW;`
- `__imp_RegCloseKey` (line 443) `extern PVOID __imp_RegCloseKey;`
- `__imp_RegEnumKeyExA` (line 444) `extern PVOID __imp_RegEnumKeyExA;`
- `__imp_RegEnumKeyExW` (line 445) `extern PVOID __imp_RegEnumKeyExW;`
- `__imp_RegEnumValueA` (line 446) `extern PVOID __imp_RegEnumValueA;`
- `__imp_RegEnumValueW` (line 447) `extern PVOID __imp_RegEnumValueW;`
- `__imp_CryptAcquireContextA` (line 448) `extern PVOID __imp_CryptAcquireContextA;`
- `__imp_CryptAcquireContextW` (line 449) `extern PVOID __imp_CryptAcquireContextW;`
- `__imp_CryptCreateHash` (line 450) `extern PVOID __imp_CryptCreateHash;`
- `__imp_CryptHashData` (line 451) `extern PVOID __imp_CryptHashData;`
- `__imp_CryptDeriveKey` (line 452) `extern PVOID __imp_CryptDeriveKey;`
- `__imp_CryptEncrypt` (line 453) `extern PVOID __imp_CryptEncrypt;`
- `__imp_CryptDecrypt` (line 454) `extern PVOID __imp_CryptDecrypt;`
- `__imp_CryptReleaseContext` (line 455) `extern PVOID __imp_CryptReleaseContext;`
- `__imp_CryptDestroyHash` (line 456) `extern PVOID __imp_CryptDestroyHash;`
- `__imp_CryptDestroyKey` (line 457) `extern PVOID __imp_CryptDestroyKey;`
- `__imp_CryptGenRandom` (line 458) `extern PVOID __imp_CryptGenRandom;`
- `__imp_CoInitializeEx` (line 459) `extern PVOID __imp_CoInitializeEx;`
- `__imp_CoUninitialize` (line 460) `extern PVOID __imp_CoUninitialize;`
- `__imp_CoCreateInstance` (line 461) `extern PVOID __imp_CoCreateInstance;`
- `__imp_CoTaskMemFree` (line 462) `extern PVOID __imp_CoTaskMemFree;`
- `__imp_IIDFromString` (line 463) `extern PVOID __imp_IIDFromString;`
- `__imp_StringFromGUID2` (line 464) `extern PVOID __imp_StringFromGUID2;`
- `__imp_VariantInit` (line 465) `extern PVOID __imp_VariantInit;`
- `__imp_VariantClear` (line 466) `extern PVOID __imp_VariantClear;`
- `__imp_VariantChangeType` (line 467) `extern PVOID __imp_VariantChangeType;`
- `__imp_SysAllocString` (line 468) `extern PVOID __imp_SysAllocString;`
- `__imp_SysFreeString` (line 469) `extern PVOID __imp_SysFreeString;`
- `__imp_SysStringLen` (line 470) `extern PVOID __imp_SysStringLen;`
- `__imp_SHGetFolderPathA` (line 471) `extern PVOID __imp_SHGetFolderPathA;`
- `__imp_SHGetFolderPathW` (line 472) `extern PVOID __imp_SHGetFolderPathW;`
- `__imp_SHGetKnownFolderPath` (line 473) `extern PVOID __imp_SHGetKnownFolderPath;`
- `__imp_PathFileExistsA` (line 474) `extern PVOID __imp_PathFileExistsA;`
- `__imp_PathFileExistsW` (line 475) `extern PVOID __imp_PathFileExistsW;`
- `__imp_PathCombineA` (line 476) `extern PVOID __imp_PathCombineA;`
- `__imp_PathCombineW` (line 477) `extern PVOID __imp_PathCombineW;`
- `__imp_GetDesktopWindow` (line 478) `extern PVOID __imp_GetDesktopWindow;`
- `__imp_GetShellWindow` (line 479) `extern PVOID __imp_GetShellWindow;`
- `__imp_FindWindowA` (line 480) `extern PVOID __imp_FindWindowA;`
- `__imp_FindWindowW` (line 481) `extern PVOID __imp_FindWindowW;`
- `__imp_EnumWindows` (line 482) `extern PVOID __imp_EnumWindows;`
- `__imp_GetWindowTextA` (line 483) `extern PVOID __imp_GetWindowTextA;`
- `__imp_GetWindowTextW` (line 484) `extern PVOID __imp_GetWindowTextW;`
- `__imp_GetClassNameA` (line 485) `extern PVOID __imp_GetClassNameA;`
- `__imp_GetClassNameW` (line 486) `extern PVOID __imp_GetClassNameW;`
- `__imp_SendMessageA` (line 487) `extern PVOID __imp_SendMessageA;`
- `__imp_SendMessageW` (line 488) `extern PVOID __imp_SendMessageW;`
- `__imp_EnumProcesses` (line 489) `extern PVOID __imp_EnumProcesses;`
- `__imp_EnumProcessModules` (line 490) `extern PVOID __imp_EnumProcessModules;`
- `__imp_GetModuleBaseNameA` (line 491) `extern PVOID __imp_GetModuleBaseNameA;`
- `__imp_GetModuleBaseNameW` (line 492) `extern PVOID __imp_GetModuleBaseNameW;`
- `__imp_GetModuleInformation` (line 493) `extern PVOID __imp_GetModuleInformation;`
- `__imp_WSASocketA` (line 494) `extern PVOID __imp_WSASocketA;`
- `__imp_WSASocketW` (line 495) `extern PVOID __imp_WSASocketW;`
- `__imp_WSAStartup` (line 496) `extern PVOID __imp_WSAStartup;`
- `__imp_WSACleanup` (line 497) `extern PVOID __imp_WSACleanup;`
- `__imp_bind` (line 498) `extern PVOID __imp_bind;`
- `__imp_listen` (line 499) `extern PVOID __imp_listen;`
- `__imp_accept` (line 500) `extern PVOID __imp_accept;`
- `__imp_connect` (line 501) `extern PVOID __imp_connect;`
- `__imp_send` (line 502) `extern PVOID __imp_send;`
- `__imp_recv` (line 503) `extern PVOID __imp_recv;`
- `__imp_closesocket` (line 504) `extern PVOID __imp_closesocket;`
- `__imp_ioctlsocket` (line 505) `extern PVOID __imp_ioctlsocket;`
- `__imp_gethostname` (line 506) `extern PVOID __imp_gethostname;`
- `__imp_gethostbyname` (line 507) `extern PVOID __imp_gethostbyname;`
- `__imp_getaddrinfo` (line 508) `extern PVOID __imp_getaddrinfo;`
- `__imp_freeaddrinfo` (line 509) `extern PVOID __imp_freeaddrinfo;`
- `__imp_htons` (line 510) `extern PVOID __imp_htons;`
- `__imp_ntohs` (line 511) `extern PVOID __imp_ntohs;`
- `__imp_htonl` (line 512) `extern PVOID __imp_htonl;`
- `__imp_ntohl` (line 513) `extern PVOID __imp_ntohl;`
- `__imp_NetUserEnum` (line 514) `extern PVOID __imp_NetUserEnum;`
- `__imp_NetLocalGroupEnum` (line 515) `extern PVOID __imp_NetLocalGroupEnum;`
- `__imp_NetShareEnum` (line 516) `extern PVOID __imp_NetShareEnum;`
- `__imp_NetWkstaUserEnum` (line 517) `extern PVOID __imp_NetWkstaUserEnum;`
- `__imp_NetSessionEnum` (line 518) `extern PVOID __imp_NetSessionEnum;`
- `__imp_NetApiBufferFree` (line 519) `extern PVOID __imp_NetApiBufferFree;`
- `__imp_WNetOpenEnumA` (line 520) `extern PVOID __imp_WNetOpenEnumA;`
- `__imp_WNetOpenEnumW` (line 521) `extern PVOID __imp_WNetOpenEnumW;`
- `__imp_WNetEnumResourceA` (line 522) `extern PVOID __imp_WNetEnumResourceA;`
- `__imp_WNetEnumResourceW` (line 523) `extern PVOID __imp_WNetEnumResourceW;`
- `__imp_WNetCloseEnum` (line 524) `extern PVOID __imp_WNetCloseEnum;`
- `__imp__stricmp` (line 525) `extern PVOID __imp__stricmp;`
- `__imp_Process32Next` (line 526) `extern PVOID __imp_Process32Next;`
- `__imp_IsWow64Process` (line 527) `extern PVOID __imp_IsWow64Process;`
- `__imp_Process32First` (line 528) `extern PVOID __imp_Process32First;`
- `__imp_CreateToolhelp32Snapshot` (line 529) `extern PVOID __imp_CreateToolhelp32Snapshot;`
- `__imp_select` (line 530) `extern PVOID __imp_select;`
- `__imp_CreateProcessA` (line 531) `extern PVOID __imp_CreateProcessA;`
- `__imp_CreateProcessW` (line 532) `extern PVOID __imp_CreateProcessW;`
- `__imp_SuspendThread` (line 533) `extern PVOID __imp_SuspendThread;`
- `__imp_OpenThread` (line 534) `extern PVOID __imp_OpenThread;`
- `__imp_Thread32First` (line 535) `extern PVOID __imp_Thread32First;`
- `__imp_Thread32Next` (line 536) `extern PVOID __imp_Thread32Next;`
- `__imp_NtQueryInformationThread` (line 537) `extern PVOID __imp_NtQueryInformationThread;`
- `g_pNtCreateFileUnhooked` (line 541) `extern PVOID g_pNtCreateFileUnhooked;`
- `g_pNtWriteVirtualMemoryUnhooked` (line 542) `extern PVOID g_pNtWriteVirtualMemoryUnhooked;`
- `g_pNtProtectVirtualMemoryUnhooked` (line 543) `extern PVOID g_pNtProtectVirtualMemoryUnhooked;`
- `g_pNtResumeThreadUnhooked` (line 544) `extern PVOID g_pNtResumeThreadUnhooked;`
- `g_pNtCreateThreadExUnhooked` (line 545) `extern PVOID g_pNtCreateThreadExUnhooked;`

#### `aes.c`
**Path:** `aes.c`
**File Doc:** *aes.c - tiny-AES-c (https://github.com/kokke/tiny-AES-c)*

**Functions:**
- `getSBoxValue` (line 13) `static uint8_t getSBoxValue(uint8_t num)`
- `getSBoxInvert` (line 35) `static uint8_t getSBoxInvert(uint8_t num)`
- `Td0` (line 57) `static uint8_t Td0(int x)`
- `Td1` (line 58) `static uint8_t Td1(int x)`
- `Td2` (line 59) `static uint8_t Td2(int x)`
- `Td3` (line 60) `static uint8_t Td3(int x)`
- `Td4` (line 61) `static uint8_t Td4(int x)`
- `KeyExpansion` (line 166) `static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key)` - *This function produces Nb(Nr+1) round keys. The round keys are used in each round to decrypt the states.*
- `AES_init_ctx` (line 239) `void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key)`
- `AES_init_ctx_iv` (line 244) `void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv)` - *if (defined(CBC) && (CBC == 1)) || (defined(CTR) && (CTR == 1))*
- `AES_ctx_set_iv` (line 249) `void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv)`
- `AddRoundKey` (line 257) `static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)` - *This function adds the round key to state. The round key is added to the state by an XOR function.*
- `SubBytes` (line 271) `static void SubBytes(state_t* state)` - *The SubBytes Function Substitutes the values in the state matrix with values in an S-box.*
- `ShiftRows` (line 286) `static void ShiftRows(state_t* state)` - *The ShiftRows() function shifts the rows in the state to the left. Each row is shifted with different offset. Offset = Row number. So the first row is not shifted.*
- `xtime` (line 314) `static uint8_t xtime(uint8_t x)`
- `MixColumns` (line 320) `static void MixColumns(state_t* state)` - *MixColumns function mixes the columns of the state matrix*
- `Multiply` (line 340) `static uint8_t Multiply(uint8_t x, uint8_t y)` - *Multiply is used to multiply numbers in the field GF(2^8) Note: The last call to xtime() is unneeded, but often ends up generating a smaller binary The compiler seems to be able to vectorize the operation better this way. See https://github.com/kokke/tiny-AES-c/pull/34 if MULTIPLY_AS_A_FUNCTION*
- `InvMixColumns` (line 370) `static void InvMixColumns(state_t* state)` - *MixColumns function mixes the columns of the state matrix. The method used to multiply may be difficult to understand for the inexperienced. Please use the references to gain more information.*
- `InvSubBytes` (line 391) `static void InvSubBytes(state_t* state)` - *The SubBytes Function Substitutes the values in the state matrix with values in an S-box.*
- `InvShiftRows` (line 403) `static void InvShiftRows(state_t* state)`
- `Cipher` (line 433) `static void Cipher(state_t* state, const uint8_t* RoundKey)` - *Cipher is the main function that encrypts the PlainText.*
- `InvCipher` (line 459) `static void InvCipher(state_t* state, const uint8_t* RoundKey)` - *if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)*
- `AES_ECB_encrypt` (line 490) `void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf)`
- `AES_ECB_decrypt` (line 496) `void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf)`
- `XorWithIv` (line 512) `static void XorWithIv(uint8_t* buf, const uint8_t* Iv)`
- `AES_CBC_encrypt_buffer` (line 521) `void AES_CBC_encrypt_buffer(struct AES_ctx *ctx, uint8_t* buf, size_t length)`
- `AES_CBC_decrypt_buffer` (line 536) `void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)`
- `AES_CTR_xcrypt_buffer` (line 558) `void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)` - *XorWithIv(buf, ctx->Iv); memcpy(ctx->Iv, storeNextIv, AES_BLOCKLEN); buf += AES_BLOCKLEN; } } #endif // #if defined(CBC) && (CBC == 1) #if defined(CTR) && (CTR == 1) /* Symmetrical operation: same function for encrypting as for decrypting. Note any IV/nonce should never be reused with the same key*

**Macros:**
- `Nb` (line 5) `#define Nb`
- `KEYLEN_256` (line 9) `#define KEYLEN_256`
- `RKLENGTH` (line 10) `#define RKLENGTH`
- `BLOCKLEN` (line 11) `#define BLOCKLEN`
- `Nb` (line 67) `#define Nb`
- `Nk` (line 70) `#define Nk`
- `Nr` (line 71) `#define Nr`
- `Nk` (line 73) `#define Nk`
- `Nr` (line 74) `#define Nr`
- `Nk` (line 76) `#define Nk`
- `Nr` (line 77) `#define Nr`
- `MULTIPLY_AS_A_FUNCTION` (line 84) `#define MULTIPLY_AS_A_FUNCTION`
- `getSBoxValue` (line 163) `#define getSBoxValue(num)`
- `Multiply` (line 349) `#define Multiply(x, y)`
- `getSBoxInvert` (line 365) `#define getSBoxInvert(num)`

#### `beacon.c`
**Path:** `beacon.c`

**Functions:**
- `bof_capture_reset` (line 47) `static void bof_capture_reset(void)`
- `bof_capture_end` (line 64) `static void bof_capture_end(void)`
- `bof_capture_debug_line` (line 71) `static BOOL bof_capture_debug_line(const char *data, DWORD remaining)`
- `bof_capture_append` (line 80) `static void bof_capture_append(const char *data, DWORD len)`
- `bof_base64_decode` (line 107) `static unsigned char *bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)` - *The C2 /bof/ endpoint serves base64(obj) + CRLF (the upstream wire format shared with the Linux beacon); decode before handing the raw COFF object to RunCOFF.*
- `UTF8ToWide` (line 211) `WCHAR* UTF8ToWide(const char* utf8)` - *Convierte UTF-8 a wide string*
- `valid_runtime_client_id` (line 268) `static BOOL valid_runtime_client_id(const char* value)`
- `init_client_id` (line 279) `static void init_client_id(void)`
- `RVAtoRawOffset` (line 512) `PVOID RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)` - *Convierte RVA a offset en archivo*
- `GetSyscallStub` (line 518) `BOOL GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...` - *Encuentra y copia el stub de la syscall*
- `InitializeUnhookedSyscalls` (line 553) `BOOL InitializeUnhookedSyscalls()` - *Inicializa los stubs unhooked desde disco*
- `CreateFileA_Unhooked` (line 735) `HANDLE CreateFileA_Unhooked(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURI...` - *Wrapper para reemplazar CreateFileA con NtCreateFile unhooked*
- `WriteProcessMemory_Unhooked` (line 791) `BOOL WriteProcessMemory_Unhooked(
    HANDLE hProcess,
    LPVOID lpBaseAddress,
    LPCVOID lpBu...` - *Wrapper para reemplazar WriteProcessMemory con NtWriteVirtualMemory unhooked*
- `ExceptionFilter` (line 862) `static LONG WINAPI ExceptionFilter(EXCEPTION_POINTERS *ExceptionInfo)`
- `get_shell_cmd` (line 940) `const char* get_shell_cmd()`
- `__declspec` (line 1024) `__declspec(dllexport) void BeaconDataParse(datap *parser, char *buffer, int size)`
- `__declspec` (line 1041) `__declspec(dllexport) char * BeaconDataPtr(datap * parser, int size)`
- `__declspec` (line 1049) `__declspec(dllexport) int BeaconDataInt(datap * parser)`
- `__declspec` (line 1054) `__declspec(dllexport) short BeaconDataShort(datap * parser)`
- `__declspec` (line 1059) `__declspec(dllexport) int BeaconDataLength(datap * parser)`
- `__declspec` (line 1064) `__declspec(dllexport) char * BeaconDataExtract(datap * parser, int * size)`
- `__declspec` (line 1074) `__declspec(dllexport) void BeaconPrintf(int type, const char * fmt, ...)`
- `__declspec` (line 1126) `__declspec(dllexport) void BeaconOutput(int type, const char * data, int len)`
- `MapDllNameToModule` (line 1152) `HMODULE MapDllNameToModule(char* dllName)` - *=== MAP DLL NAME TO REAL DLL ===*
- `GetSyscallNumber` (line 1180) `DWORD GetSyscallNumber(PVOID func_addr)`
- `LoadTprtModule` (line 1211) `static HMODULE LoadTprtModule()`
- `InitializeTprtSyscalls` (line 1222) `BOOL InitializeTprtSyscalls()` - *Maps syscall number -> stub address inside tprtdll's own NT syscall table.*
- `TprtStub` (line 1267) `PVOID TprtStub(DWORD ssn)`
- `syscall_origin_mode_name` (line 1278) `static const char* syscall_origin_mode_name(DWORD mode)`
- `syscall_origin_effective` (line 1285) `static const char* syscall_origin_effective()` - *Effective syscall origin for the current mode (reported to the C2).*
- `set_syscall_origin` (line 1290) `BOOL set_syscall_origin(const char* name)`
- `TprtStubForCall` (line 1304) `PVOID TprtStubForCall(DWORD ssn)` - *Stub for one call, honoring the selected origin.*
- `HellsGate` (line 1309) `DWORD HellsGate(DWORD ssn)`
- `__attribute__` (line 1315) `__attribute__((naked))
NTSTATUS HellDescentRaw(
    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,
   ...`
- `HellDescent` (line 1331) `NTSTATUS HellDescent(
    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,
    DWORD64 arg4, DWORD64 arg...`
- `GetProcessIdByName` (line 1343) `DWORD GetProcessIdByName(const char* processName)`
- `ExecuteTLSCallbacks` (line 1361) `void ExecuteTLSCallbacks(PVOID moduleBase)` - *=== EJECUTAR TLS CALLBACKS ===*
- `MapModuleToMemory` (line 1378) `PVOID MapModuleToMemory(unsigned char* fileBuffer, DWORD fileSize)` - *=== Loads a module into memory ===*
- `ExecuteModule` (line 1467) `BOOL ExecuteModule(PVOID moduleBase)` - *=== Runs the module (DllMain or EntryPoint) ===*
- `LoadModuleFromURL` (line 1512) `BOOL LoadModuleFromURL(const char* url)` - *=== Loads and runs a module from a URL ===*
- `xor_string` (line 1556) `void xor_string(char* data, size_t len, char key)` - *=== XOR ===*
- `anti_analysis` (line 1563) `BOOL anti_analysis()` - *=== ANTI-ANALYSIS ===*
- `load_lazyconf` (line 1593) `BOOL load_lazyconf()`
- `GetNtdllBase` (line 1874) `HMODULE GetNtdllBase()`
- `isVMByMAC` (line 1922) `BOOL isVMByMAC()`
- `extract_shellcode` (line 1993) `int extract_shellcode(const char* input, size_t len, unsigned char** out)` - *=== EXTRAER SHELLCODE ===*
- `hex_char_to_byte` (line 2024) `BYTE hex_char_to_byte(char c)` - *Function to convert hex to bytes*
- `hex_to_bytes` (line 2031) `void hex_to_bytes(const char* hex, BYTE* output, size_t len)`
- `executeLoader` (line 2038) `void executeLoader(void *arg)` - *=== executeLoader ===*
- `ReverseShell` (line 2094) `void __cdecl ReverseShell(void* arg)` - *======================== SHELL INJECTION FUNCTION ========================*
- `ReadFromProcess` (line 2203) `DWORD WINAPI ReadFromProcess(LPVOID lpParam)` - *=== Hilo para leer salida del proceso (como en el ejemplo que funciona) ===*
- `GetJitteredSleep` (line 2277) `DWORD GetJitteredSleep(DWORD base_ms)`
- `GetUsefulSoftware` (line 2282) `char* GetUsefulSoftware()`
- `base64_encode` (line 2317) `char* base64_encode(const unsigned char* data, size_t inputLen)`
- `base64_decode` (line 2353) `char* base64_decode(const char* input, size_t* out_len)`
- `tcp_probe_alive` (line 2393) `static int tcp_probe_alive(const char* ip)`
- `arp_scan_thread` (line 2430) `void WINAPI arp_scan_thread(void* param)`
- `discoverLocalHosts` (line 2448) `void discoverLocalHosts()`
- `discover_worker` (line 2512) `void WINAPI discover_worker(void* param)`
- `initProxy` (line 2520) `void initProxy()`
- `relay_thread` (line 2530) `void WINAPI relay_thread(void* param)` - *Function to relay data between sockets*
- `proxy_thread` (line 2551) `void WINAPI proxy_thread(void* param)` - *Your proxy_thread function using your exact structures*
- `proxy_accept_thread` (line 2622) `void WINAPI proxy_accept_thread(void* param)` - *Thread para aceptar conexiones*
- `startProxy` (line 2690) `BOOL startProxy(const char* listenAddr, const char* targetAddr)`
- `stopProxy` (line 2777) `BOOL stopProxy(const char* listenAddr)`
- `cleanupProxy` (line 2829) `void cleanupProxy()`
- `socks_read_full` (line 2861) `static BOOL socks_read_full(SOCKET sock, unsigned char* buffer, int length)` - *Minimal SOCKS5 (CONNECT) listener for operator-side pivoting.*
- `socks_write_full` (line 2873) `static BOOL socks_write_full(SOCKET sock, const unsigned char* buffer, int length)`
- `socks_relay_pair` (line 2885) `static void socks_relay_pair(SOCKET client, SOCKET server)`
- `socks_client_thread` (line 2903) `void WINAPI socks_client_thread(void* param)`
- `socks_accept_thread` (line 3033) `void WINAPI socks_accept_thread(void* param)`
- `startSocks` (line 3056) `BOOL startSocks(int listenPort)`
- `stopSocks` (line 3109) `BOOL stopSocks(int listenPort)`
- `compressDirectory` (line 3129) `BOOL compressDirectory(const char* dirPath)` - *Simplified function for directory compression*
- `getNetworkConfig` (line 3139) `char* getNetworkConfig()` - *Para netconfig*
- `UploadFileToC2` (line 3143) `BOOL UploadFileToC2(const char* url, const char* filePath)`
- `handleUpload` (line 3317) `BOOL handleUpload(const char* command)` - *=== handleUpload: sends from the beacon to the C2 ===*
- `FileExistsA` (line 3338) `BOOL FileExistsA(const char* filePath)` - *Function to check whether a file exists*
- `selfDestruct` (line 3343) `void selfDestruct()` - *selfdestruct.c*
- `stristr` (line 3399) `char* stristr(const char* str, const char* pattern)`
- `isSensitiveFile` (line 3415) `int isSensitiveFile(const char* filename)`
- `searchCredentials` (line 3462) `char* searchCredentials(const char* basePath)`
- `obfuscateFileTimestamp` (line 3591) `BOOL obfuscateFileTimestamp(const char* filepath)` - *Ofusca los timestamps de un archivo*
- `obfuscateFileTimestamps` (line 3621) `void obfuscateFileTimestamps(const char* basePath, int depth)` - *Recorre directorios buscando archivos sensibles*
- `simulateLegitimateTraffic` (line 3685) `void simulateLegitimateTraffic(void* param)` - *traffic.c*
- `restartClient` (line 3766) `void restartClient()`
- `checkDebuggers` (line 3807) `BOOL checkDebuggers()`
- `MapPEToMemory` (line 3869) `unsigned char* MapPEToMemory(unsigned char* rawPE, DWORD rawSize, DWORD* mappedSize)`
- `downloadAndExecute` (line 3892) `BOOL downloadAndExecute(const char* url, const char* targetProcess)`
- `DecryptPacket` (line 3942) `BOOL DecryptPacket(BYTE* buffer, DWORD* buffer_len)`
- `GetIPs` (line 4038) `char* GetIPs()`
- `GetHostname` (line 4072) `char* GetHostname()`
- `GetUsername` (line 4088) `char* GetUsername()`
- `patchAMSI` (line 4105) `BOOL patchAMSI(void)`
- `get_nt_headers` (line 4123) `PIMAGE_NT_HEADERS get_nt_headers(BYTE* buffer)` - *==================================================================== PE HELPERS (usando winnt.h) ====================================================================*
- `is_64bit` (line 4132) `BOOL is_64bit(BYTE* buffer)`
- `get_image_size` (line 4138) `DWORD get_image_size(BYTE* buffer)`
- `get_entry_point_rva` (line 4144) `DWORD get_entry_point_rva(BYTE* buffer)`
- `pe_buffer_to_virtual_image` (line 4150) `BYTE* pe_buffer_to_virtual_image(BYTE* raw_buffer, DWORD* out_size)`
- `create_suspended_process` (line 4180) `BOOL create_suspended_process(char* path, PROCESS_INFORMATION* pi)`
- `get_remote_image_base` (line 4187) `ULONGLONG get_remote_image_base(PROCESS_INFORMATION* pi, BOOL is_32bit_target)`
- `update_remote_entry_point` (line 4281) `BOOL update_remote_entry_point(PROCESS_INFORMATION* pi, ULONGLONG entry_point_va, BOOL is_32bit)`
- `overWrite` (line 4308) `void overWrite(const char* targetPath, const char* payloadPath)` - *==================================================================== MAIN FUNCTION: overWrite ====================================================================*
- `cleanSystemLogs` (line 4415) `void cleanSystemLogs()` - *Limpia el historial de comandos de la consola actual*
- `ensurePersistence` (line 4452) `BOOL ensurePersistence()` - *ensurePersistence.c*
- `isSandboxEnvironment` (line 4513) `BOOL isSandboxEnvironment()` - *isSandboxEnvironment.c*
- `tryPrivilegeEscalation` (line 4583) `void tryPrivilegeEscalation()`
- `executeUACBypass` (line 4588) `BOOL executeUACBypass(const char* payloadPath)`
- `scanPort` (line 4641) `void scanPort(void* arg)`
- `PortScanner` (line 4692) `void PortScanner(char* targetIP, int* ports, int numPorts)` - *PortScanner.c*
- `PortScannerWrapper` (line 4737) `void PortScannerWrapper(void* arg)`
- `EarlyBirdInject` (line 4760) `BOOL EarlyBirdInject(unsigned char* shellcode, int shellcode_len)` - *=== EARLY BIRD + SYSCALL INJECTION ===*
- `init_aes_context` (line 4989) `PacketEncryptionContext* init_aes_context(const char* key_hex)`
- `retry_http_request` (line 5007) `char* retry_http_request(const char* url, const char* method, const char* data, int max_retries)` - *retry_http_request.c*
- `exec_cmd` (line 5270) `char* exec_cmd(const char* cmd)` - *exec_cmd.c*
- `lb2_hex_nibble` (line 5312) `static int lb2_hex_nibble(char c)`
- `lb2_parse_pinned_pubkey` (line 5319) `static int lb2_parse_pinned_pubkey(const char *hex, uint8_t out[32])`
- `lb2_reset_session` (line 5334) `static void lb2_reset_session(void)`
- `lb2_http_request` (line 5343) `static lb2_http_resp_t lb2_http_request(const char *url, const char *method,
                    ...`
- `lb2_ensure_session` (line 5448) `static int lb2_ensure_session(void)`
- `lb2_get_remote_command` (line 5487) `static char *lb2_get_remote_command(void)`
- `lb2_send_report` (line 5520) `static int lb2_send_report(const char *json_str)`
- `GetC2Command` (line 5541) `char* GetC2Command(const char* host, const char* path)`
- `DownloadToBuffer` (line 5547) `unsigned char* DownloadToBuffer(const char* url, DWORD* fileSize)`
- `DownloadFromURL` (line 5648) `BOOL DownloadFromURL(const char* url, const char* filepath)`
- `encrypt_data` (line 5679) `char* encrypt_data(const char* data)`
- `isValidUUID` (line 5684) `BOOL isValidUUID(const char* uuid)`
- `deleteFilesDelay` (line 5709) `void deleteFilesDelay(void* arg)`
- `executeCommand` (line 5723) `void executeCommand(void* cmdPtr)`
- `handleAtomic` (line 5732) `void handleAtomic(char* command)`
- `handleDownload` (line 5855) `BOOL handleDownload(const char* command)` - *=== handleDownload: descarga del C2 al beacon ===*
- `SerializeBeaconString` (line 5875) `void SerializeBeaconString(char* buffer, int* offset, const char* str)`
- `BeaconDataSerializeString` (line 5884) `void BeaconDataSerializeString(char* buffer, int* offset, const char* str)`
- `go` (line 5892) `void go(unsigned char * bof_data, int bof_size, char * args, int args_len)`
- `hooked` (line 5915) `int hooked()`
- `handleAdversary` (line 5982) `void handleAdversary(char* command)` - *Main command handling function*
- `main` (line 6537) `int main()` - *main.c*

**Macros:**
- `PSAPI_VERSION` (line 1) `#define PSAPI_VERSION`
- `WIN32_LEAN_AND_MEAN` (line 2) `#define WIN32_LEAN_AND_MEAN`
- `BOF_CAPTURE_MAX` (line 41) `#define BOF_CAPTURE_MAX`
- `_NTSTATUS_DEFINED` (line 158) `#define _NTSTATUS_DEFINED`
- `NT_SUCCESS` (line 163) `#define NT_SUCCESS(Status)`
- `OBJ_CASE_INSENSITIVE` (line 194) `#define OBJ_CASE_INSENSITIVE`
- `FILE_SYNCHRONOUS_IO_NONALERT` (line 196) `#define FILE_SYNCHRONOUS_IO_NONALERT`
- `FILE_NON_DIRECTORY_FILE` (line 198) `#define FILE_NON_DIRECTORY_FILE`
- `FILE_DIRECTORY_FILE` (line 199) `#define FILE_DIRECTORY_FILE`
- `XOR_KEY` (line 242) `#define XOR_KEY`
- `DEBUG` (line 243) `#define DEBUG`
- `TIMEOUT` (line 244) `#define TIMEOUT`
- `MAX_RESPONSE_SIZE` (line 245) `#define MAX_RESPONSE_SIZE`
- `MAX_DOWNLOAD_SIZE` (line 246) `#define MAX_DOWNLOAD_SIZE`
- `C2_URL` (line 247) `#define C2_URL`
- `LB2_SERVER_PUBKEY_HEX` (line 248) `#define LB2_SERVER_PUBKEY_HEX`
- `MALEABLE` (line 249) `#define MALEABLE`
- `CLIENT_ID` (line 250) `#define CLIENT_ID`
- `LCLIENT_ID` (line 251) `#define LCLIENT_ID`
- `SLEEP_BASE` (line 252) `#define SLEEP_BASE`
- `MIN_JITTER` (line 253) `#define MIN_JITTER`
- `MAX_JITTER` (line 254) `#define MAX_JITTER`
- `MAX_RETRIES` (line 255) `#define MAX_RETRIES`
- `C2_HOST` (line 256) `#define C2_HOST`
- `LC2_HOST` (line 257) `#define LC2_HOST`
- `C2_USER` (line 258) `#define C2_USER`
- `C2_PASS` (line 259) `#define C2_PASS`
- `C2_PORT` (line 260) `#define C2_PORT`
- `CONFIG_PATH` (line 261) `#define CONFIG_PATH`
- `C2_PATH` (line 262) `#define C2_PATH`
- `LC2_PATH` (line 263) `#define LC2_PATH`
- `min` (line 305) `#define min(a,b)`
- `SECURITY_FLAG_IGNORE_REVOCATION` (line 308) `#define SECURITY_FLAG_IGNORE_REVOCATION`
- `INVALID_SOCKET` (line 311) `#define INVALID_SOCKET`
- `USER_AGENT` (line 313) `#define USER_AGENT`
- `USER_AGENT_A` (line 314) `#define USER_AGENT_A`
- `IMAGE_DOS_SIGNATURE` (line 315) `#define IMAGE_DOS_SIGNATURE`
- `IMAGE_NT_SIGNATURE` (line 316) `#define IMAGE_NT_SIGNATURE`
- `IMAGE_NT_OPTIONAL_HDR32_MAGIC` (line 317) `#define IMAGE_NT_OPTIONAL_HDR32_MAGIC`
- `IMAGE_NT_OPTIONAL_HDR64_MAGIC` (line 318) `#define IMAGE_NT_OPTIONAL_HDR64_MAGIC`
- `SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE` (line 320) `#define SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE`
- `SECURITY_FLAG_IGNORE_INVALID_POLICY` (line 323) `#define SECURITY_FLAG_IGNORE_INVALID_POLICY`
- `_SECURITY_PACKAGE_DEFINITION_` (line 326) `#define _SECURITY_PACKAGE_DEFINITION_`
- `_PROCESS_BASIC_INFORMATION_` (line 329) `#define _PROCESS_BASIC_INFORMATION_`
- `_SP_LSA_MODE_INITIALIZE_DEFINED_` (line 331) `#define _SP_LSA_MODE_INITIALIZE_DEFINED_`
- `ProcessBasicInformation` (line 337) `#define ProcessBasicInformation`
- `CHECK_ERROR` (line 340) `#define CHECK_ERROR(cond, msg)`
- `SYSCALL_STUB_SIZE` (line 458) `#define SYSCALL_STUB_SIZE`
- `NUM_USER_AGENTS` (line 840) `#define NUM_USER_AGENTS`
- `NUM_URLS` (line 849) `#define NUM_URLS`
- `NUM_UAS` (line 856) `#define NUM_UAS`
- `NT_SUCCESS` (line 905) `#define NT_SUCCESS(Status)`
- `TPRT_MAX_SSN` (line 1199) `#define TPRT_MAX_SSN`
- `TPRT_NAME_XOR` (line 1200) `#define TPRT_NAME_XOR`
- `SYSCALL_ORIGIN_AUTO` (line 1273) `#define SYSCALL_ORIGIN_AUTO`
- `SYSCALL_ORIGIN_TPRT` (line 1274) `#define SYSCALL_ORIGIN_TPRT`
- `SYSCALL_ORIGIN_NTDLL` (line 1275) `#define SYSCALL_ORIGIN_NTDLL`

**Structs:**
- `_UNICODE_STRING` (line 171)
- `_OBJECT_ATTRIBUTES` (line 177)
- `_IO_STATUS_BLOCK` (line 186)
- `_PROCESS_BASIC_INFORMATION` (line 349)
- `_LDR_DATA_TABLE_ENTRY` (line 873)
- `_PEB_LDR_DATA` (line 883)
- `_PEB` (line 892)
- `ProxySession` (line 359)
- `ProxyThreadData` (line 367)
- `ReverseArgs` (line 376)
- `PortScannerArgs` (line 381)
- `LazyDataType` (line 388)
- `ProxyListener` (line 396)
- `SocksListener` (line 405)
- `SocksConn` (line 411)
- `PacketEncryptionContext` (line 934)
- `PortResult` (line 948)
- `ArpScanArgs` (line 2386)
- `lb2_http_resp_t` (line 5299) - *LazyBeacon/2 hybrid post-quantum transport (X25519 + ML-KEM-768 + AES-256-GCM).*

**Type_Aliases:**
- `NTSTATUS` (line 153) `typedef LONG NTSTATUS;` - *================================================================================================= NTAPI TYPE DEFINITIONS (required for NtCreateFile) ================================================================================================= ifndef _NTDEF_*
- `NTSTATUS` (line 159) `typedef LONG NTSTATUS;` - *ifndef _NTSTATUS_DEFINED define _NTSTATUS_DEFINED*
- `Length` (line 170) `typedef struct _UNICODE_STRING { USHORT Length;`
- `Length` (line 176) `typedef struct _OBJECT_ATTRIBUTES { ULONG Length;`
- `Status` (line 185) `typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status;`
- `ExitStatus` (line 347) `typedef struct _PROCESS_BASIC_INFORMATION { LONG ExitStatus;`
- `InMemoryOrderLinks` (line 871) `typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;` - *=== ESTRUCTURAS NECESARIAS (MinGW-safe) ===*
- `Length` (line 882) `typedef struct _PEB_LDR_DATA { DWORD Length;`
- `Reserved1` (line 891) `typedef struct _PEB { BYTE Reserved1[2];`
- `NTSTATUS` (line 901) `typedef LONG NTSTATUS;` - *ifndef NTSTATUS*
- `NTSTATUS` (line 909) `typedef LONG NTSTATUS;`

#### `blister_loader.c`
**Path:** `bof/blister_loader/blister_loader.c`

**Functions:**
- `bl_strlen` (line 42) `static int bl_strlen(const char *s)`
- `bl_copy` (line 49) `static int bl_copy(char *dst, int cap, const char *src)`
- `bl_eq_ci` (line 62) `static int bl_eq_ci(const char *a, const char *b)`
- `bl_starts_ci` (line 76) `static int bl_starts_ci(const char *text, const char *prefix)`
- `bl_contains` (line 90) `static int bl_contains(const char *text, const char *needle)`
- `b64_value` (line 102) `static int b64_value(unsigned char c)`
- `decode_b64_file` (line 111) `static int decode_b64_file(
    CreateFileA_t create_file,
    ReadFile_t read_file,
    WriteFil...`
- `next_token` (line 182) `static int next_token(char **cursor, char *end, char *out, int cap)`
- `state_name` (line 195) `static const char *state_name(DWORD state)`
- `go` (line 208) `void go(char *args, int alen)`

**Macros:**
- `CALLBACK_OUTPUT` (line 5) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 8) `#define CALLBACK_ERROR`
- `ERROR_SERVICE_EXISTS` (line 12) `#define ERROR_SERVICE_EXISTS`
- `ERROR_SERVICE_ALREADY_RUNNING` (line 15) `#define ERROR_SERVICE_ALREADY_RUNNING`

**Variables:**
- `__imp_LoadLibraryA` (line 18) `extern PVOID __imp_LoadLibraryA;`
- `__imp_GetProcAddress` (line 19) `extern PVOID __imp_GetProcAddress;`

#### `calc.c`
**Path:** `bof/calc/calc.c`

**Functions:**
- `go` (line 34) `void go(char *args, int alen)` - *================================ MAIN FUNCTION ================================*

**Variables:**
- `__imp_GetModuleHandleA` (line 26) `extern FARPROC __imp_GetModuleHandleA;` - *================================ DIRECT IMPORTS ================================*
- `__imp_GetProcAddress` (line 27) `extern FARPROC __imp_GetProcAddress;`
- `__imp_LoadLibraryA` (line 28) `extern FARPROC __imp_LoadLibraryA;`
- `__imp_GetComputerNameA` (line 29) `extern FARPROC __imp_GetComputerNameA;`
- `__imp_CloseHandle` (line 30) `extern FARPROC __imp_CloseHandle;`

#### `desktop_vnc.c`
**Path:** `bof/desktop_vnc/desktop_vnc.c`

**Functions:**
- `heap_get` (line 148) `static void *heap_get(SIZE_T size)`
- `heap_drop` (line 154) `static void heap_drop(void *ptr)`
- `memzero` (line 160) `static void memzero(void *dst, SIZE_T len)`
- `close_handle` (line 167) `static void close_handle(HANDLE handle)`
- `rows_differ` (line 173) `static int rows_differ(const unsigned short *a, const unsigned short *b, int words)`
- `load_module` (line 183) `static void *load_module(const char *name)`
- `proc_addr` (line 188) `static void *proc_addr(void *module, const char *name)`
- `fill_api` (line 195) `static void fill_api(api_t *api)`
- `b64_encode` (line 222) `static void b64_encode(const unsigned char *src, int len, char *dst, int *out_len)`
- `emit_b64` (line 253) `static void emit_b64(const unsigned char *data, int len, const char *header)`
- `rle_gray` (line 284) `static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray, int count)`
- `append_str` (line 301) `static void append_str(char **cursor, const char *text)`
- `append_int` (line 307) `static void append_int(char **cursor, int value)`
- `parse_tokens` (line 325) `static void parse_tokens(const char *args, char tokens[8][32], int *token_count)`
- `token_int` (line 344) `static int token_int(const char *token, int fallback)`
- `go_snap` (line 361) `static void go_snap(const char *args)`
- `rgb565_capture` (line 509) `static void rgb565_capture(vnc_ctx_t *ctx)`
- `sock_send_all` (line 566) `static int sock_send_all(SOCKET sock, const char *data, int len)`
- `sock_recv_fill` (line 579) `static int sock_recv_fill(SOCKET sock, char *buffer, int len)`
- `put_u16` (line 592) `static void put_u16(char *dst, int value)`
- `put_u32` (line 598) `static void put_u32(char *dst, int value)`
- `bitrev8` (line 606) `static unsigned char bitrev8(unsigned char b)`
- `make_event_name` (line 614) `static void make_event_name(char *out, int cap)`
- `vnc_des_encrypt` (line 629) `static int vnc_des_encrypt(const char *password, const unsigned char challenge[16], unsigned char...`
- `random_challenge` (line 675) `static void random_challenge(unsigned char out[16])`
- `gen_password` (line 690) `static void gen_password(char out[9])`
- `rfb_handshake` (line 703) `static int rfb_handshake(SOCKET client, vnc_ctx_t *ctx)`
- `send_framebuffer_update` (line 778) `static void send_framebuffer_update(SOCKET client, vnc_ctx_t *ctx, int incremental)`
- `rfb_pointer_event` (line 841) `static void rfb_pointer_event(vnc_ctx_t *ctx, const char *msg, unsigned char *prev_mask)`
- `rfb_key_event` (line 871) `static void rfb_key_event(vnc_ctx_t *ctx, const char *msg)`
- `serve_client` (line 970) `static void serve_client(SOCKET client, vnc_ctx_t *ctx)`
- `vnc_server_thread` (line 1063) `static DWORD WINAPI vnc_server_thread(void *arg)`
- `go_serve` (line 1113) `static void go_serve(const char *args)`
- `go_stop` (line 1268) `static void go_stop(void)`
- `go` (line 1291) `void go(char *args, int alen)`
- `desktop` (line 13) `* watch the live desktop (MITRE T1021.005). * mode = view (default) or full (mouse + keyboard * injection, a documented lab capability). * stop signal the serve thread (named event) to exit. * * Every`
- `BeaconPrintf` (line 45) `extern void BeaconPrintf(int type, const char *fmt, ...);`
- `BofPinSections` (line 46) `extern unsigned int BofPinSections(void);`
- `BofUnpinSections` (line 47) `extern void BofUnpinSections(unsigned int id);`
- `BofFreeSectionsAndExitThread` (line 48) `extern void BofFreeSectionsAndExitThread(unsigned int id, unsigned int code);`
- `short` (line 81) `typedef unsigned short (WINAPI *htons_t)(unsigned short);`
- `long` (line 82) `typedef unsigned long (WINAPI *htonl_t)(unsigned long);`
- `char` (line 678) `typedef unsigned char (WINAPI *pSystemFunction036)(void *, unsigned long);`

**Macros:**
- `WIN32_LEAN_AND_MEAN` (line 30) `#define WIN32_LEAN_AND_MEAN`
- `CALLBACK_OUTPUT` (line 34) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 35) `#define CALLBACK_ERROR`
- `DVNC_MAX_B64` (line 37) `#define DVNC_MAX_B64`
- `DVNC_CHUNK` (line 38) `#define DVNC_CHUNK`
- `DVNC_DEFAULT_PORT` (line 39) `#define DVNC_DEFAULT_PORT`
- `DVNC_DEFAULT_SCALE` (line 40) `#define DVNC_DEFAULT_SCALE`
- `DVNC_POLL_MS` (line 41) `#define DVNC_POLL_MS`
- `FIONBIO_IOCTL` (line 42) `#define FIONBIO_IOCTL`

**Structs:**
- `api_t` (line 107)
- `vnc_ctx_t` (line 130)

**Variables:**
- `__imp_WSAStartup` (line 50) `extern void *__imp_WSAStartup;`
- `__imp_WSASocketA` (line 51) `extern void *__imp_WSASocketA;`
- `__imp_bind` (line 52) `extern void *__imp_bind;`
- `__imp_listen` (line 53) `extern void *__imp_listen;`
- `__imp_accept` (line 54) `extern void *__imp_accept;`
- `__imp_send` (line 55) `extern void *__imp_send;`
- `__imp_recv` (line 56) `extern void *__imp_recv;`
- `__imp_closesocket` (line 57) `extern void *__imp_closesocket;`
- `__imp_htons` (line 58) `extern void *__imp_htons;`
- `__imp_htonl` (line 59) `extern void *__imp_htonl;`
- `__imp_select` (line 60) `extern void *__imp_select;`
- `__imp_ioctlsocket` (line 61) `extern void *__imp_ioctlsocket;`
- `__imp_LoadLibraryA` (line 62) `extern void *__imp_LoadLibraryA;`
- `__imp_GetModuleHandleA` (line 63) `extern void *__imp_GetModuleHandleA;`
- `__imp_GetProcAddress` (line 64) `extern void *__imp_GetProcAddress;`
- `__imp_VirtualAlloc` (line 65) `extern void *__imp_VirtualAlloc;`
- `__imp_VirtualFree` (line 66) `extern void *__imp_VirtualFree;`
- `__imp_CreateThread` (line 67) `extern void *__imp_CreateThread;`
- `__imp_Sleep` (line 68) `extern void *__imp_Sleep;`
- `__imp_CloseHandle` (line 69) `extern void *__imp_CloseHandle;`
- `__imp_GetTickCount64` (line 70) `extern void *__imp_GetTickCount64;`
- `__imp_GetCurrentProcessId` (line 71) `extern void *__imp_GetCurrentProcessId;`

#### `etw.c`
**Path:** `bof/etw/etw.c`

**Functions:**
- `go` (line 26) `void go(char *a,int l)`

**Variables:**
- `__imp_GetModuleHandleA` (line 22) `extern PVOID __imp_GetModuleHandleA;` - *include <windows.h> include "beacon.h"*
- `__imp_GetProcAddress` (line 23) `extern PVOID __imp_GetProcAddress;`
- `__imp_VirtualProtect` (line 24) `extern PVOID __imp_VirtualProtect;`
- `__imp_RtlCopyMemory` (line 25) `extern PVOID __imp_RtlCopyMemory;`

#### `Test.c`
**Path:** `bof/test/Test.c`

**Functions:**
- `go` (line 3) `void go(char *args, int alen)`

#### `amsibypass.c`
**Path:** `bof/test/amsibypass.c`

**Functions:**
- `go` (line 34) `void go(char *args, int alen)` - *================================ MAIN FUNCTION ================================*

**Variables:**
- `__imp_LoadLibraryA` (line 26) `extern PVOID __imp_LoadLibraryA;` - *================================ DIRECT IMPORTS ================================*
- `__imp_GetProcAddress` (line 27) `extern PVOID __imp_GetProcAddress;`
- `__imp_VirtualProtect` (line 28) `extern PVOID __imp_VirtualProtect;`
- `__imp_RtlCopyMemory` (line 29) `extern PVOID __imp_RtlCopyMemory;`

#### `cmdwhoami.c`
**Path:** `bof/test/cmdwhoami.c`

**Functions:**
- `go` (line 43) `void go(char *args, int alen)`

**Variables:**
- `__imp_LoadLibraryA` (line 26) `extern PVOID __imp_LoadLibraryA;`
- `__imp_GetProcAddress` (line 27) `extern PVOID __imp_GetProcAddress;`
- `__imp_CloseHandle` (line 28) `extern PVOID __imp_CloseHandle;`

#### `disablelog.c`
**Path:** `bof/test/disablelog.c`

**Functions:**
- `my_wcscmp` (line 37) `static int my_wcscmp(const wchar_t *s1, const wchar_t *s2)`
- `go` (line 69) `void go(char *args, int alen)`

**Macros:**
- `WIN32_LEAN_AND_MEAN` (line 20) `#define WIN32_LEAN_AND_MEAN`
- `NT_SUCCESS` (line 34) `#define NT_SUCCESS(x)`

**Variables:**
- `__imp_LoadLibraryA` (line 27) `extern PVOID __imp_LoadLibraryA;`
- `__imp_GetProcAddress` (line 28) `extern PVOID __imp_GetProcAddress;`
- `__imp_GetModuleHandleA` (line 29) `extern PVOID __imp_GetModuleHandleA;`
- `__imp_CloseHandle` (line 30) `extern PVOID __imp_CloseHandle;`
- `__imp_OpenProcess` (line 31) `extern PVOID __imp_OpenProcess;`

#### `getenv.c`
**Path:** `bof/test/getenv.c`

**Functions:**
- `go` (line 25) `void go(char *args, int alen)`

**Variables:**
- `__imp_GetEnvironmentVariableA` (line 23) `extern PVOID __imp_GetEnvironmentVariableA;`

#### `loadvnc.c`
**Path:** `bof/test/loadvnc.c`

**Functions:**
- `execute_cmd_hidden` (line 51) `void execute_cmd_hidden(char* cmd)` - *================================ HELPER FUNCTION: RUN HIDDEN COMMAND ================================*
- `go` (line 81) `void go(char *args, int alen)` - *================================ MAIN FUNCTION ================================*

**Macros:**
- `TH32CS_SNAPPROCESS` (line 33) `#define TH32CS_SNAPPROCESS`

**Structs:**
- `_PROCESSENTRY32` (line 35)

**Type_Aliases:**
- `dwSize` (line 34) `typedef struct _PROCESSENTRY32 { DWORD dwSize;` - *================================ MANUAL DEFINITIONS ================================ define TH32CS_SNAPPROCESS 0x00000002*

**Variables:**
- `__imp_LoadLibraryA` (line 26) `extern PVOID __imp_LoadLibraryA;` - *================================ DIRECT IMPORTS ================================*
- `__imp_GetProcAddress` (line 27) `extern PVOID __imp_GetProcAddress;`
- `__imp_CloseHandle` (line 28) `extern PVOID __imp_CloseHandle;`

#### `make_table.c`
**Path:** `bof/test/make_table.c`

**Functions:**
- `Copyright` (line 17) `Copyright (c) LazyOwn RedTeam 2025. All rights reserved.
*/

#include <stdint.h>
#include <stdio....`
- `main` (line 34) `void main()`

#### `persist.c`
**Path:** `bof/test/persist.c`

**Functions:**
- `go` (line 27) `void go(char *args, int alen)`

**Variables:**
- `__imp_RegOpenKeyExA` (line 23) `extern PVOID __imp_RegOpenKeyExA;`
- `__imp_RegSetValueExA` (line 24) `extern PVOID __imp_RegSetValueExA;`
- `__imp_RegCloseKey` (line 25) `extern PVOID __imp_RegCloseKey;`

#### `persistsvc.c`
**Path:** `bof/test/persistsvc.c`

**Functions:**
- `my_memcpy` (line 33) `static void* my_memcpy(void* dst, const void* src, size_t len)` - *================================ HELPER FUNCTIONS ================================*
- `my_strlen` (line 40) `static int my_strlen(const char* str)`
- `my_strcat` (line 47) `static char* my_strcat(char* dest, const char* src)`
- `my_strcmp` (line 55) `static int my_strcmp(const char* s1, const char* s2)`
- `ServiceHandler` (line 82) `DWORD WINAPI ServiceHandler(DWORD dwControl, DWORD dwEventType, LPVOID lpEventData, LPVOID lpCont...` - *================================ SERVICE CONTROL HANDLER ================================*
- `ServiceMain` (line 116) `VOID WINAPI ServiceMain(DWORD dwArgc, LPSTR *lpszArgv)` - *================================ SERVICE MAIN FUNCTION ================================*
- `go` (line 251) `void go(char *args, int alen)` - *================================ BOF MAIN FUNCTION ================================*

**Macros:**
- `WIN32_LEAN_AND_MEAN` (line 20) `#define WIN32_LEAN_AND_MEAN`
- `RESOLVE_API` (line 65) `#define RESOLVE_API(lib, name, type)`
- `cleanup` (line 131) `#define cleanup`
- `cleanup` (line 183) `#define cleanup`

**Variables:**
- `__imp_LoadLibraryA` (line 27) `extern PVOID __imp_LoadLibraryA;` - *================================ DIRECT IMPORTS ================================*
- `__imp_GetProcAddress` (line 28) `extern PVOID __imp_GetProcAddress;`

#### `scan_shellcode.c`
**Path:** `bof/test/scan_shellcode.c`

**Functions:**
- `go` (line 85) `void go(char *args, int alen)`

**Macros:**
- `WIN32_LEAN_AND_MEAN` (line 20) `#define WIN32_LEAN_AND_MEAN`

**Variables:**
- `__imp_LoadLibraryA` (line 26) `extern PVOID __imp_LoadLibraryA;` - *Symbols*
- `__imp_GetProcAddress` (line 27) `extern PVOID __imp_GetProcAddress;`
- `__imp_CreateToolhelp32Snapshot` (line 28) `extern PVOID __imp_CreateToolhelp32Snapshot;`
- `__imp_Process32First` (line 29) `extern PVOID __imp_Process32First;`
- `__imp_Process32Next` (line 30) `extern PVOID __imp_Process32Next;`
- `__imp_OpenProcess` (line 31) `extern PVOID __imp_OpenProcess;`
- `__imp_CloseHandle` (line 32) `extern PVOID __imp_CloseHandle;`

#### `shellcode.c`
**Path:** `bof/test/shellcode.c`

**Functions:**
- `go` (line 26) `void go(char *args, int alen)`

**Variables:**
- `__imp_VirtualAlloc` (line 23) `extern PVOID __imp_VirtualAlloc;`
- `__imp_RtlCopyMemory` (line 24) `extern PVOID __imp_RtlCopyMemory;`

#### `sock5.c`
**Path:** `bof/test/sock5.c`
**File Doc:** *===== MISSING DECLARATIONS =====*

**Functions:**
- `my_FD_ISSET` (line 107) `static int my_FD_ISSET(SOCKET s, fd_set *set)` - *typedef int       (WINAPI *LISTEN)(SOCKET, int); typedef SOCKET    (WINAPI *ACCEPT)(SOCKET, struct sockaddr*, int*); typedef int       (WINAPI *CONNECT)(SOCKET, const struct sockaddr*, int); typedef int       (WINAPI *RECV)(SOCKET, char*, int, int); typedef int       (WINAPI *SEND)(SOCKET, const char*, int, int); typedef int       (WINAPI *SELECT)(int, fd_set*, fd_set*, fd_set*, const struct timeval*); typedef int       (WINAPI *CLOSESOCKET)(SOCKET); typedef int       (WINAPI *WSACLEANUP)(void); typedef int       (WINAPI *WSAGETLASTERROR)(void); typedef ULONG     (WINAPI *HTONL)(ULONG); typedef USHORT    (WINAPI *HTONS)(USHORT); typedef USHORT    (WINAPI *NTOHS)(USHORT); /* ===== HELPERS =====*
- `HandleSocks5Connection` (line 118) `static void HandleSocks5Connection(SOCKET client_sock,
    CONNECT pConnect, RECV pRecv, SEND pSe...` - *typedef USHORT    (WINAPI *NTOHS)(USHORT); /* ===== HELPERS ===== static int my_FD_ISSET(SOCKET s, fd_set *set) { if (!set) return 0; for (u_int i = 0; i < set->fd_count; ++i) if (set->fd_array[i] == s) return 1; return 0; } /* ===== GLOBAL VARIABLE ===== static HANDLE g_hShutdownEvent = NULL; /* ===== SOCKS5 HANDLER (only after confirmed handshake) =====*
- `ProxyThread` (line 261) `DWORD WINAPI ProxyThread(LPVOID _)` - *break; } if (pSend(client_sock, buf, n, 0) != n) { BeaconPrintf(CALLBACK_ERROR, "[SOCKS5] Failed to forward to client\n"); break; } BeaconPrintf(CALLBACK_OUTPUT, "[SOCKS5] Forwarded %d bytes destination->client\n", n); } } pCloseSocket(tgt); BeaconPrintf(CALLBACK_OUTPUT, "[SOCKS5] Tunnel closed\n"); } /* ===== PROXY MAIN THREAD =====*
- `go` (line 358) `void go(char *args, int alen)` - *cleanup_srv: pCloseSocket(srv); cleanup_wsa: pWSACleanup(); cleanup_event: if (g_hShutdownEvent) { ((BOOL (WINAPI*)(HANDLE))__imp_CloseHandle)(g_hShutdownEvent); g_hShutdownEvent = NULL; } return 0; } /* ===== ENTRY POINT BOF =====*

**Macros:**
- `WIN32_LEAN_AND_MEAN` (line 1) `#define WIN32_LEAN_AND_MEAN`
- `INVALID_SOCKET` (line 7) `#define INVALID_SOCKET`
- `SOCKET_ERROR` (line 8) `#define SOCKET_ERROR`
- `AF_INET` (line 9) `#define AF_INET`
- `SOCK_STREAM` (line 10) `#define SOCK_STREAM`
- `IPPROTO_TCP` (line 11) `#define IPPROTO_TCP`
- `INADDR_ANY` (line 12) `#define INADDR_ANY`
- `INADDR_LOOPBACK` (line 13) `#define INADDR_LOOPBACK`
- `FD_SETSIZE` (line 37) `#define FD_SETSIZE`
- `FD_CLR` (line 38) `#define FD_CLR(fd,set)`
- `FD_SET` (line 39) `#define FD_SET(fd,set)`
- `FD_ZERO` (line 40) `#define FD_ZERO(set)`
- `FD_ISSET` (line 41) `#define FD_ISSET(fd,set)`
- `h_addr` (line 64) `#define h_addr`
- `SOCKS5_LISTEN_PORT` (line 75) `#define SOCKS5_LISTEN_PORT`
- `SOCKS5_CONTROL_PORT` (line 76) `#define SOCKS5_CONTROL_PORT`
- `MAX_PENDING_CONNECTIONS` (line 77) `#define MAX_PENDING_CONNECTIONS`
- `BUFFER_SIZE` (line 78) `#define BUFFER_SIZE`

**Structs:**
- `WSAData` (line 16) - *pragma pack(push,1)*
- `fd_set` (line 27)
- `timeval` (line 32)
- `in_addr` (line 47)
- `sockaddr_in` (line 49)
- `sockaddr` (line 56)
- `hostent` (line 58)

**Type_Aliases:**
- `SOCKET` (line 6) `typedef unsigned __int64 SOCKET;` - *#define WIN32_LEAN_AND_MEAN #include <windows.h> #include "beacon.h" /* ===== MISSING DECLARATIONS =====*
- `wVersion` (line 16) `typedef struct WSAData { WORD wVersion;` - *pragma pack(push,1)*
- `fd_count` (line 26) `typedef struct fd_set { unsigned int fd_count;` - *pragma pack(pop)*
- `tv_sec` (line 31) `typedef struct timeval { long tv_sec;`
- `u_short` (line 42) `typedef unsigned short u_short;` - *define FD_SETSIZE 64 define FD_CLR(fd,set) do { if ((set)->fd_count > 0) { u_int __i;for (__i=0;__i<(set)->fd_count;__i++) { if ((set)->fd_array[__i] == (fd)) { while (__i < (set)->fd_count-1) { (set)->fd_array[__i] = (set)->fd_array[__i+1];__i++;} (set)->fd_count--;break;}}}} while(0) define FD_SET(fd,set)   do { if ((set)->fd_count < FD_SETSIZE) (set)->fd_array[(set)->fd_count++] = (fd); } while(0) define FD_ZERO(set)     (((set)->fd_count = 0)) define FD_ISSET(fd,set) (__builtin_memchr((set)->fd_array,(fd),(set)->fd_count*sizeof(SOCKET))!=NULL)*
- `u_int` (line 44) `typedef unsigned int u_int;`
- `u_long` (line 45) `typedef unsigned long u_long;`

**Variables:**
- `__imp_LoadLibraryA` (line 68) `extern PVOID __imp_LoadLibraryA;` - *}; struct sockaddr { unsigned short sa_family; char sa_data[14]; }; struct hostent { char  *h_name; char **h_aliases; short  h_addrtype; short  h_length; char **h_addr_list; #define h_addr h_addr_list[0] }; /* ===== DIRECT IMPORTS =====*
- `__imp_GetProcAddress` (line 69) `extern PVOID __imp_GetProcAddress;`
- `__imp_VirtualAlloc` (line 70) `extern PVOID __imp_VirtualAlloc;`
- `__imp_VirtualFree` (line 71) `extern PVOID __imp_VirtualFree;`
- `__imp_CloseHandle` (line 72) `extern PVOID __imp_CloseHandle;`

#### `uacbypass.c`
**Path:** `bof/test/uacbypass.c`

**Functions:**
- `execute_hidden_cmd` (line 33) `void execute_hidden_cmd(char* cmd)` - *================================ HELPER FUNCTION: RUN HIDDEN COMMAND ================================*
- `go` (line 61) `void go(char *args, int alen)` - *================================ MAIN FUNCTION ================================*

**Variables:**
- `__imp_LoadLibraryA` (line 26) `extern PVOID __imp_LoadLibraryA;` - *================================ DIRECT IMPORTS (only if they are in your table) ================================*
- `__imp_GetProcAddress` (line 27) `extern PVOID __imp_GetProcAddress;`
- `__imp_CloseHandle` (line 28) `extern PVOID __imp_CloseHandle;`

#### `upload.c`
**Path:** `bof/test/upload.c`
**File Doc:** *================================ DIRECT IMPORTS ================================*

**Functions:**
- `my_strlen` (line 53) `static int my_strlen(const char *s)` - *================================ HELPER FUNCTIONS ================================*
- `my_memcpy` (line 59) `static void* my_memcpy(void* dst, const void* src, size_t len)`
- `my_memset` (line 66) `static void* my_memset(void* dst, int val, size_t len)`
- `my_contains_dotdot` (line 72) `static BOOL my_contains_dotdot(const char* path)`
- `my_strchr` (line 81) `static char* my_strchr(const char *s, int c)`
- `xtime` (line 93) `static uint8_t xtime(uint8_t x)` - *================================ AES (no global data) ================================*
- `AddRoundKey` (line 99) `static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)`
- `SubBytes` (line 106) `static void SubBytes(state_t* state, const uint8_t* sbox)`
- `ShiftRows` (line 113) `static void ShiftRows(state_t* state)`
- `MixColumns` (line 121) `static void MixColumns(state_t* state)`
- `Cipher` (line 133) `static void Cipher(state_t* state, const uint8_t* RoundKey, const uint8_t* sbox)`
- `KeyExpansion` (line 146) `static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key, const uint8_t* sbox, const uint8_...`
- `AES_init_ctx` (line 174) `void AES_init_ctx(AES_ctx* ctx, const uint8_t* key, const uint8_t* sbox, const uint8_t* Rcon)`
- `AES_CFB_encrypt_buffer` (line 178) `void AES_CFB_encrypt_buffer(AES_ctx* ctx, uint8_t* iv, uint8_t* buf, uint32_t length, const uint8...`
- `my_base64_encode` (line 205) `static char* my_base64_encode(const uint8_t* data, uint32_t len,
    LPVOID (WINAPI *pVirtualAllo...` - *================================ BASE64 ================================*
- `ParseUploadArgs` (line 231) `static void ParseUploadArgs(const char* args, int alen,
                            char* local_p...`
- `go` (line 273) `void go(char *args, int alen)` - *================================ MAIN FUNCTION ================================*

**Macros:**
- `WIN32_LEAN_AND_MEAN` (line 1) `#define WIN32_LEAN_AND_MEAN`
- `PROV_RSA_AES` (line 20) `#define PROV_RSA_AES`
- `CRYPT_VERIFYCONTEXT` (line 21) `#define CRYPT_VERIFYCONTEXT`
- `AES_BLOCKLEN` (line 23) `#define AES_BLOCKLEN`
- `AES256_KEYLEN` (line 24) `#define AES256_KEYLEN`
- `Nr` (line 25) `#define Nr`
- `Nk` (line 26) `#define Nk`
- `Nb` (line 27) `#define Nb`
- `SECURITY_FLAG_IGNORE_UNKNOWN_CA` (line 29) `#define SECURITY_FLAG_IGNORE_UNKNOWN_CA`
- `SECURITY_FLAG_IGNORE_CERT_CN_INVALID` (line 30) `#define SECURITY_FLAG_IGNORE_CERT_CN_INVALID`
- `SECURITY_FLAG_IGNORE_CERT_DATE_INVALID` (line 31) `#define SECURITY_FLAG_IGNORE_CERT_DATE_INVALID`
- `WINHTTP_OPTION_SECURITY_FLAGS` (line 32) `#define WINHTTP_OPTION_SECURITY_FLAGS`
- `WINHTTP_ACCESS_TYPE_NO_PROXY` (line 35) `#define WINHTTP_ACCESS_TYPE_NO_PROXY`
- `WINHTTP_NO_PROXY_NAME` (line 39) `#define WINHTTP_NO_PROXY_NAME`
- `WINHTTP_NO_PROXY_BYPASS` (line 43) `#define WINHTTP_NO_PROXY_BYPASS`
- `NEXT_TOKEN` (line 244) `#define NEXT_TOKEN(dst,lim)`

**Structs:**
- `AES_ctx` (line 46)

**Type_Aliases:**
- `uint8_t` (line 14) `typedef unsigned char uint8_t;` - *================================ MANUAL TYPES ================================*
- `uint32_t` (line 15) `typedef unsigned int uint32_t;`
- `HINTERNET` (line 16) `typedef void* HINTERNET;`
- `INTERNET_PORT` (line 17) `typedef WORD INTERNET_PORT;`
- `HCRYPTPROV` (line 18) `typedef ULONG_PTR HCRYPTPROV;`

**Variables:**
- `__imp_LoadLibraryA` (line 8) `extern PVOID __imp_LoadLibraryA;` - *================================ DIRECT IMPORTS ================================*
- `__imp_GetProcAddress` (line 9) `extern PVOID __imp_GetProcAddress;`

#### `vncrelay.c`
**Path:** `bof/test/vncrelay.c`

**Functions:**
- `my_FD_ISSET` (line 62) `int my_FD_ISSET(SOCKET sock, fd_set *set)` - *================================ FD_ISSET MANUAL ================================*
- `relay_traffic` (line 75) `void relay_traffic(SOCKET client_sock, SOCKET vnc_sock)` - *================================ RELAY TRAFFIC ================================*
- `go` (line 132) `void go(char *args, int alen)` - *================================ MAIN FUNCTION -- FIXED! ================================*

**Variables:**
- `__imp_LoadLibraryA` (line 27) `extern PVOID __imp_LoadLibraryA;` - *================================ DIRECT IMPORTS ================================*
- `__imp_GetProcAddress` (line 28) `extern PVOID __imp_GetProcAddress;`
- `__imp_VirtualAlloc` (line 29) `extern PVOID __imp_VirtualAlloc;`
- `__imp_VirtualFree` (line 30) `extern PVOID __imp_VirtualFree;`
- `__imp_CloseHandle` (line 31) `extern PVOID __imp_CloseHandle;`

#### `winver.c`
**Path:** `bof/test/winver.c`

**Functions:**
- `go` (line 25) `void go(char *args, int alen)`

**Variables:**
- `__imp_GetVersionExA` (line 23) `extern PVOID __imp_GetVersionExA;`

#### `whoami.c`
**Path:** `bof/whoami/whoami.c`

**Functions:**
- `go` (line 34) `void go(char *args, int alen)` - *================================ MAIN FUNCTION ================================*

**Variables:**
- `__imp_GetModuleHandleA` (line 26) `extern FARPROC __imp_GetModuleHandleA;` - *================================ DIRECT IMPORTS ================================*
- `__imp_GetProcAddress` (line 27) `extern FARPROC __imp_GetProcAddress;`
- `__imp_LoadLibraryA` (line 28) `extern FARPROC __imp_LoadLibraryA;`
- `__imp_GetComputerNameA` (line 29) `extern FARPROC __imp_GetComputerNameA;`

#### `cJSON.c`
**Path:** `cJSON.c`

**Functions:**
- `CJSON_PUBLIC` (line 95) `CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)`
- `CJSON_PUBLIC` (line 100) `CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)`
- `CJSON_PUBLIC` (line 110) `CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)`
- `CJSON_PUBLIC` (line 125) `CJSON_PUBLIC(const char*) cJSON_Version(void)`
- `case_insensitive_strcmp` (line 134) `static int case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)` - */* This is a safeguard to prevent copy-pasters from using incompatible C and header files #if (CJSON_VERSION_MAJOR != 1) || (CJSON_VERSION_MINOR != 7) || (CJSON_VERSION_PATCH != 18) #error cJSON.h and cJSON.c have different versions. Make sure that both have the same. #endif CJSON_PUBLIC(const char*) cJSON_Version(void) { static char version[15]; sprintf(version, "%i.%i.%i", CJSON_VERSION_MAJOR, CJSON_VERSION_MINOR, CJSON_VERSION_PATCH); return version; } /* Case insensitive string comparison, doesn't consider two NULL pointers equal though*
- `internal_malloc` (line 166) `static void * CJSON_CDECL internal_malloc(size_t size)` - *} return tolower(*string1) - tolower(*string2); } typedef struct internal_hooks { void *(CJSON_CDECL *allocate)(size_t size); void (CJSON_CDECL *deallocate)(void *pointer); void *(CJSON_CDECL *reallocate)(void *pointer, size_t size); } internal_hooks; #if defined(_MSC_VER) /* work around MSVC error C2322: '...' address of dllimport '...' is not static*
- `internal_free` (line 170) `static void CJSON_CDECL internal_free(void *pointer)`
- `internal_realloc` (line 174) `static void * CJSON_CDECL internal_realloc(void *pointer, size_t size)`
- `cJSON_strdup` (line 189) `static unsigned char* cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)`
- `CJSON_PUBLIC` (line 210) `CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)`
- `cJSON_New_Item` (line 242) `static cJSON *cJSON_New_Item(const internal_hooks * const hooks)` - *if (hooks->free_fn != NULL) { global_hooks.deallocate = hooks->free_fn; } /* use realloc only if both free and malloc are used global_hooks.reallocate = NULL; if ((global_hooks.allocate == malloc) && (global_hooks.deallocate == free)) { global_hooks.reallocate = realloc; } } /* Internal constructor.*
- `get_decimal_point` (line 281) `static unsigned char get_decimal_point(void)` - *item->valuestring = NULL; } if (!(item->type & cJSON_StringIsConst) && (item->string != NULL)) { global_hooks.deallocate(item->string); item->string = NULL; } global_hooks.deallocate(item); item = next; } } /* get the decimal point character of the current locale*
- `parse_number` (line 309) `static cJSON_bool parse_number(cJSON * const item, parse_buffer * const input_buffer)` - *size_t offset; size_t depth; /* How deeply nested (in arrays/objects) is the input at the current offset. internal_hooks hooks; } parse_buffer; /* check if the given size is left to read in a given parse buffer (starting with 1) #define can_read(buffer, size) ((buffer != NULL) && (((buffer)->offset + size) <= (buffer)->length)) /* check if the buffer can be accessed at the given index (starting with 0) #define can_access_at_index(buffer, index) ((buffer != NULL) && (((buffer)->offset + index) < (buffer)->length)) #define cannot_access_at_index(buffer, index) (!can_access_at_index(buffer, index)) /* get a pointer to the buffer at the position #define buffer_at_offset(buffer) ((buffer)->content + (buffer)->offset) /* Parse the input text to generate a number, and populate the result into item.*
- `ensure` (line 494) `static unsigned char* ensure(printbuffer * const p, size_t needed)` - *} typedef struct { unsigned char *buffer; size_t length; size_t offset; size_t depth; /* current nesting depth (for formatted printing) cJSON_bool noalloc; cJSON_bool format; /* is this print a formatted print internal_hooks hooks; } printbuffer; /* realloc printbuffer if necessary to have at least "needed" bytes more*
- `update_offset` (line 579) `static void update_offset(printbuffer * const buffer)` - *p->buffer = NULL; return NULL; } memcpy(newbuffer, p->buffer, p->offset + 1); p->hooks.deallocate(p->buffer); } p->length = newsize; p->buffer = newbuffer; return newbuffer + p->offset; } /* calculate the new length of the string in a printbuffer and update the offset*
- `compare_double` (line 592) `static cJSON_bool compare_double(double a, double b)` - */* calculate the new length of the string in a printbuffer and update the offset static void update_offset(printbuffer * const buffer) { const unsigned char *buffer_pointer = NULL; if ((buffer == NULL) || (buffer->buffer == NULL)) { return; } buffer_pointer = buffer->buffer + buffer->offset; buffer->offset += strlen((const char*)buffer_pointer); } /* securely comparison of floating-point variables*
- `print_number` (line 599) `static cJSON_bool print_number(const cJSON * const item, printbuffer * const output_buffer)` - *} buffer_pointer = buffer->buffer + buffer->offset; buffer->offset += strlen((const char*)buffer_pointer); } /* securely comparison of floating-point variables static cJSON_bool compare_double(double a, double b) { double maxVal = fabs(a) > fabs(b) ? fabs(a) : fabs(b); return (fabs(a - b) <= maxVal * DBL_EPSILON); } /* Render the number nicely from the given item into a string.*
- `parse_hex4` (line 669) `static unsigned parse_hex4(const unsigned char * const input)` - *output_pointer[i] = '.'; continue; } output_pointer[i] = number_buffer[i]; } output_pointer[i] = '\0'; output_buffer->offset += (size_t)length; return true; } /* parse 4 digit hexadecimal number*
- `utf16_literal_to_utf8` (line 706) `static unsigned char utf16_literal_to_utf8(const unsigned char * const input_pointer, const unsig...` - *converts a UTF-16 literal to UTF-8 * A literal can be one or two sequences of the form \uXXXX*
- `parse_string` (line 827) `static cJSON_bool parse_string(cJSON * const item, parse_buffer * const input_buffer)` - *else { (*output_pointer)[0] = (unsigned char)(codepoint & 0x7F); } output_pointer += utf8_length; return sequence_length; fail: return 0; } /* Parse the input text into an unescaped cinput, and populate item.*
- `print_string_ptr` (line 957) `static cJSON_bool print_string_ptr(const unsigned char * const input, printbuffer * const output_...` - *{ input_buffer->hooks.deallocate(output); output = NULL; } if (input_pointer != NULL) { input_buffer->offset = (size_t)(input_pointer - input_buffer->content); } return false; } /* Render the cstring provided to an escaped version that can be printed.*
- `print_string` (line 1079) `static cJSON_bool print_string(const cJSON * const item, printbuffer * const p)` - */* escape and print as unicode codepoint sprintf((char*)output_pointer, "u%04x", *input_pointer); output_pointer += 4; break; } } } output[output_length + 1] = '"'; output[output_length + 2] = '\0'; return true; } /* Invoke print_string_ptr (which is useful) on an item.*
- `buffer_skip_whitespace` (line 1093) `static parse_buffer *buffer_skip_whitespace(parse_buffer * const buffer)` - *static cJSON_bool print_string(const cJSON * const item, printbuffer * const p) { return print_string_ptr((unsigned char*)item->valuestring, p); } /* Predeclare these prototypes. static cJSON_bool parse_value(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_value(const cJSON * const item, printbuffer * const output_buffer); static cJSON_bool parse_array(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_array(const cJSON * const item, printbuffer * const output_buffer); static cJSON_bool parse_object(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_object(const cJSON * const item, printbuffer * const output_buffer); /* Utility to jump whitespace and cr/lf*
- `skip_utf8_bom` (line 1119) `static parse_buffer *skip_utf8_bom(parse_buffer * const buffer)` - *while (can_access_at_index(buffer, 0) && (buffer_at_offset(buffer)[0] <= 32)) { buffer->offset++; } if (buffer->offset == buffer->length) { buffer->offset--; } return buffer; } /* skip the UTF-8 BOM (byte order mark) if it is at the beginning of a buffer*
- `CJSON_PUBLIC` (line 1134) `CJSON_PUBLIC(cJSON *) cJSON_ParseWithOpts(const char *value, const char **return_parse_end, cJSON...`
- `CJSON_PUBLIC` (line 1236) `CJSON_PUBLIC(cJSON *) cJSON_ParseWithLength(const char *value, size_t buffer_length)`
- `print` (line 1243) `static unsigned char *print(const cJSON * const item, cJSON_bool format, const internal_hooks * c...`
- `CJSON_PUBLIC` (line 1316) `CJSON_PUBLIC(char *) cJSON_PrintUnformatted(const cJSON *item)`
- `CJSON_PUBLIC` (line 1321) `CJSON_PUBLIC(char *) cJSON_PrintBuffered(const cJSON *item, int prebuffer, cJSON_bool fmt)`
- `CJSON_PUBLIC` (line 1352) `CJSON_PUBLIC(cJSON_bool) cJSON_PrintPreallocated(cJSON *item, char *buffer, const int length, con...`
- `parse_value` (line 1372) `static cJSON_bool parse_value(cJSON * const item, parse_buffer * const input_buffer)` - *return false; } p.buffer = (unsigned char*)buffer; p.length = (size_t)length; p.offset = 0; p.noalloc = true; p.format = format; p.hooks = global_hooks; return print_value(item, &p); } /* Parser core - when encountering text, process appropriately.*
- `print_value` (line 1427) `static cJSON_bool print_value(const cJSON * const item, printbuffer * const output_buffer)` - *if (can_access_at_index(input_buffer, 0) && (buffer_at_offset(input_buffer)[0] == '[')) { return parse_array(item, input_buffer); } /* object if (can_access_at_index(input_buffer, 0) && (buffer_at_offset(input_buffer)[0] == '{')) { return parse_object(item, input_buffer); } return false; } /* Render a value to text.*
- `parse_array` (line 1501) `static cJSON_bool parse_array(cJSON * const item, parse_buffer * const input_buffer)` - *return print_string(item, output_buffer); case cJSON_Array: return print_array(item, output_buffer); case cJSON_Object: return print_object(item, output_buffer); default: return false; } } /* Build an array from input text.*
- `print_array` (line 1599) `static cJSON_bool print_array(const cJSON * const item, printbuffer * const output_buffer)` - *input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an array to text*
- `parse_object` (line 1661) `static cJSON_bool parse_object(cJSON * const item, parse_buffer * const input_buffer)` - *output_pointer = ensure(output_buffer, 2); if (output_pointer == NULL) { return false; } output_pointer++ = ']'; output_pointer = '\0'; output_buffer->depth--; return true; } /* Build an object from the text.*
- `print_object` (line 1780) `static cJSON_bool print_object(const cJSON * const item, printbuffer * const output_buffer)` - *input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an object to text.*
- `get_array_item` (line 1916) `static cJSON* get_array_item(const cJSON *array, size_t index)`
- `CJSON_PUBLIC` (line 1935) `CJSON_PUBLIC(cJSON *) cJSON_GetArrayItem(const cJSON *array, int index)`
- `get_object_item` (line 1945) `static cJSON *get_object_item(const cJSON * const object, const char * const name, const cJSON_bo...`
- `CJSON_PUBLIC` (line 1977) `CJSON_PUBLIC(cJSON *) cJSON_GetObjectItem(const cJSON * const object, const char * const string)`
- `CJSON_PUBLIC` (line 1982) `CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON * const object, const char * c...`
- `CJSON_PUBLIC` (line 1987) `CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string)`
- `suffix_object` (line 1993) `static void suffix_object(cJSON *prev, cJSON *item)` - *return get_object_item(object, string, false); } CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON * const object, const char * const string) { return get_object_item(object, string, true); } CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string) { return cJSON_GetObjectItem(object, string) ? 1 : 0; } /* Utility for array list handling.*
- `create_reference` (line 2000) `static cJSON *create_reference(const cJSON *item, const internal_hooks * const hooks)` - *CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string) { return cJSON_GetObjectItem(object, string) ? 1 : 0; } /* Utility for array list handling. static void suffix_object(cJSON *prev, cJSON *item) { prev->next = item; item->prev = prev; } /* Utility for handling references.*
- `add_item_to_array` (line 2021) `static cJSON_bool add_item_to_array(cJSON *array, cJSON *item)`
- `cast_away_const` (line 2066) `static void* cast_away_const(const void* string)` - */* Add item to array/object. CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToArray(cJSON *array, cJSON *item) { return add_item_to_array(array, item); } #if defined(__clang__) || (defined(__GNUC__) && ((__GNUC__ > 4) || ((__GNUC__ == 4) && (__GNUC__-MINOR__ > 5)))) #pragma GCC diagnostic push #endif #ifdef __GNUC__ #pragma GCC diagnostic ignored "-Wcast-qual" #endif /* helper function to cast away const*
- `add_item_to_object` (line 2075) `static cJSON_bool add_item_to_object(cJSON * const object, const char * const string, cJSON * con...`
- `CJSON_PUBLIC` (line 2112) `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)`
- `CJSON_PUBLIC` (line 2123) `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToArray(cJSON *array, cJSON *item)`
- `CJSON_PUBLIC` (line 2133) `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToObject(cJSON *object, const char *string, cJSON ...`
- `CJSON_PUBLIC` (line 2143) `CJSON_PUBLIC(cJSON*) cJSON_AddNullToObject(cJSON * const object, const char * const name)`
- `CJSON_PUBLIC` (line 2155) `CJSON_PUBLIC(cJSON*) cJSON_AddTrueToObject(cJSON * const object, const char * const name)`
- `CJSON_PUBLIC` (line 2167) `CJSON_PUBLIC(cJSON*) cJSON_AddFalseToObject(cJSON * const object, const char * const name)`
- `CJSON_PUBLIC` (line 2179) `CJSON_PUBLIC(cJSON*) cJSON_AddBoolToObject(cJSON * const object, const char * const name, const c...`
- `CJSON_PUBLIC` (line 2191) `CJSON_PUBLIC(cJSON*) cJSON_AddNumberToObject(cJSON * const object, const char * const name, const...`
- `CJSON_PUBLIC` (line 2203) `CJSON_PUBLIC(cJSON*) cJSON_AddStringToObject(cJSON * const object, const char * const name, const...`
- `CJSON_PUBLIC` (line 2215) `CJSON_PUBLIC(cJSON*) cJSON_AddRawToObject(cJSON * const object, const char * const name, const ch...`
- `CJSON_PUBLIC` (line 2227) `CJSON_PUBLIC(cJSON*) cJSON_AddObjectToObject(cJSON * const object, const char * const name)`
- `CJSON_PUBLIC` (line 2239) `CJSON_PUBLIC(cJSON*) cJSON_AddArrayToObject(cJSON * const object, const char * const name)`
- `CJSON_PUBLIC` (line 2251) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemViaPointer(cJSON *parent, cJSON * const item)`
- `CJSON_PUBLIC` (line 2287) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromArray(cJSON *array, int which)`
- `CJSON_PUBLIC` (line 2297) `CJSON_PUBLIC(void) cJSON_DeleteItemFromArray(cJSON *array, int which)`
- `CJSON_PUBLIC` (line 2302) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObject(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (line 2309) `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObjectCaseSensitive(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (line 2316) `CJSON_PUBLIC(void) cJSON_DeleteItemFromObject(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (line 2321) `CJSON_PUBLIC(void) cJSON_DeleteItemFromObjectCaseSensitive(cJSON *object, const char *string)`
- `CJSON_PUBLIC` (line 2363) `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemViaPointer(cJSON * const parent, cJSON * const item, cJ...`
- `CJSON_PUBLIC` (line 2413) `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInArray(cJSON *array, int which, cJSON *newitem)`
- `replace_item_in_object` (line 2423) `static cJSON_bool replace_item_in_object(cJSON *object, const char *string, cJSON *replacement, c...`
- `CJSON_PUBLIC` (line 2446) `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObject(cJSON *object, const char *string, cJSON *newi...`
- `CJSON_PUBLIC` (line 2451) `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObjectCaseSensitive(cJSON *object, const char *string...`
- `CJSON_PUBLIC` (line 2468) `CJSON_PUBLIC(cJSON *) cJSON_CreateTrue(void)`
- `CJSON_PUBLIC` (line 2479) `CJSON_PUBLIC(cJSON *) cJSON_CreateFalse(void)`
- `CJSON_PUBLIC` (line 2490) `CJSON_PUBLIC(cJSON *) cJSON_CreateBool(cJSON_bool boolean)`
- `CJSON_PUBLIC` (line 2501) `CJSON_PUBLIC(cJSON *) cJSON_CreateNumber(double num)`
- `CJSON_PUBLIC` (line 2526) `CJSON_PUBLIC(cJSON *) cJSON_CreateString(const char *string)`
- `CJSON_PUBLIC` (line 2543) `CJSON_PUBLIC(cJSON *) cJSON_CreateStringReference(const char *string)`
- `CJSON_PUBLIC` (line 2555) `CJSON_PUBLIC(cJSON *) cJSON_CreateObjectReference(const cJSON *child)`
- `CJSON_PUBLIC` (line 2567) `CJSON_PUBLIC(cJSON *) cJSON_CreateArrayReference(const cJSON *child)`
- `CJSON_PUBLIC` (line 2579) `CJSON_PUBLIC(cJSON *) cJSON_CreateRaw(const char *raw)`
- `CJSON_PUBLIC` (line 2596) `CJSON_PUBLIC(cJSON *) cJSON_CreateArray(void)`
- `CJSON_PUBLIC` (line 2607) `CJSON_PUBLIC(cJSON *) cJSON_CreateObject(void)`
- `CJSON_PUBLIC` (line 2659) `CJSON_PUBLIC(cJSON *) cJSON_CreateFloatArray(const float *numbers, int count)`
- `CJSON_PUBLIC` (line 2699) `CJSON_PUBLIC(cJSON *) cJSON_CreateDoubleArray(const double *numbers, int count)`
- `CJSON_PUBLIC` (line 2739) `CJSON_PUBLIC(cJSON *) cJSON_CreateStringArray(const char *const *strings, int count)`
- `cJSON_Duplicate_rec` (line 2786) `cJSON * cJSON_Duplicate_rec(const cJSON *item, size_t depth, cJSON_bool recurse)`
- `skip_oneline_comment` (line 2873) `static void skip_oneline_comment(char **input)`
- `skip_multiline_comment` (line 2886) `static void skip_multiline_comment(char **input)`
- `minify_string` (line 2900) `static void minify_string(char **input, char **output)`
- `CJSON_PUBLIC` (line 2922) `CJSON_PUBLIC(void) cJSON_Minify(char *json)`
- `CJSON_PUBLIC` (line 2972) `CJSON_PUBLIC(cJSON_bool) cJSON_IsInvalid(const cJSON * const item)`
- `CJSON_PUBLIC` (line 2982) `CJSON_PUBLIC(cJSON_bool) cJSON_IsFalse(const cJSON * const item)`
- `CJSON_PUBLIC` (line 2992) `CJSON_PUBLIC(cJSON_bool) cJSON_IsTrue(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3002) `CJSON_PUBLIC(cJSON_bool) cJSON_IsBool(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3012) `CJSON_PUBLIC(cJSON_bool) cJSON_IsNull(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3022) `CJSON_PUBLIC(cJSON_bool) cJSON_IsNumber(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3032) `CJSON_PUBLIC(cJSON_bool) cJSON_IsString(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3042) `CJSON_PUBLIC(cJSON_bool) cJSON_IsArray(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3052) `CJSON_PUBLIC(cJSON_bool) cJSON_IsObject(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3062) `CJSON_PUBLIC(cJSON_bool) cJSON_IsRaw(const cJSON * const item)`
- `CJSON_PUBLIC` (line 3072) `CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_...`
- `cJSON_ArrayForEach` (line 3157) `cJSON_ArrayForEach(a_element, a)`
- `cJSON_ArrayForEach` (line 3173) `cJSON_ArrayForEach(b_element, b)` - *doing this twice, once on a and b to prevent true comparison if a subset of b * TODO: Do this the proper way, this is just a fix for now*
- `CJSON_PUBLIC` (line 3194) `CJSON_PUBLIC(void *) cJSON_malloc(size_t size)`
- `CJSON_PUBLIC` (line 3199) `CJSON_PUBLIC(void) cJSON_free(void *object)`

**Macros:**
- `_CRT_SECURE_NO_DEPRECATE` (line 28) `#define _CRT_SECURE_NO_DEPRECATE`
- `true` (line 65) `#define true`
- `false` (line 70) `#define false`
- `isinf` (line 74) `#define isinf(d)`
- `isnan` (line 77) `#define isnan(d)`
- `NAN` (line 82) `#define NAN`
- `NAN` (line 84) `#define NAN`
- `internal_malloc` (line 179) `#define internal_malloc`
- `internal_free` (line 180) `#define internal_free`
- `internal_realloc` (line 181) `#define internal_realloc`
- `static_strlen` (line 185) `#define static_strlen(string_literal)`
- `can_read` (line 301) `#define can_read(buffer, size)`
- `can_access_at_index` (line 303) `#define can_access_at_index(buffer, index)`
- `cannot_access_at_index` (line 304) `#define cannot_access_at_index(buffer, index)`
- `buffer_at_offset` (line 306) `#define buffer_at_offset(buffer)`
- `cjson_min` (line 1241) `#define cjson_min(a, b)`

**Structs:**
- `internal_hooks` (line 157)
- `error` (line 88)
- `parse_buffer` (line 291)
- `printbuffer` (line 482)

#### `fips202.c`
**Path:** `lb2/common/fips202.c`
**File Doc:** *Based on the public domain implementation in*

**Functions:**
- `load64` (line 27) `static uint64_t load64(const uint8_t *x)` - *Name:        load64  Description: Load 8 bytes into uint64_t in little-endian order  Arguments:   - const uint8_t *x: pointer to input byte array  Returns the loaded 64-bit unsigned integer*
- `store64` (line 44) `static void store64(uint8_t *x, uint64_t u)` - *Name:        store64  Description: Store a 64-bit integer to a byte array in little-endian order  Arguments:   - uint8_t *x: pointer to the output byte array - uint64_t u: input 64-bit unsigned integer*
- `KeccakF1600_StatePermute` (line 73) `static void KeccakF1600_StatePermute(uint64_t *state)` - *Name:        KeccakF1600_StatePermute  Description: The Keccak F1600 Permutation  Arguments:   - uint64_t *state: pointer to input/output Keccak state*
- `keccak_absorb` (line 349) `static void keccak_absorb(uint64_t *s, uint32_t r, const uint8_t *m,
                          si...` - *Name:        keccak_absorb  Description: Absorb step of Keccak; non-incremental, starts by zeroeing the state.  Arguments:   - uint64_t *s: pointer to (uninitialized) output Keccak state - uint32_t r: rate in bytes (e.g., 168 for SHAKE128) - const uint8_t *m: pointer to input to be absorbed into s - size_t mlen: length of input in bytes - uint8_t p: domain-separation byte for different Keccak-derived functions*
- `squeezed` (line 391) `*                                                squeezed (written to h)
 *              - uint64...`
- `keccak_inc_init` (line 417) `static void keccak_inc_init(uint64_t *s_inc)` - *Name:        keccak_inc_init  Description: Initializes the incremental Keccak state to zero.  Arguments:   - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes.*
- `keccak_inc_absorb` (line 440) `static void keccak_inc_absorb(uint64_t *s_inc, uint32_t r, const uint8_t *m,
                    ...` - *Name:        keccak_inc_absorb  Description: Incremental keccak absorb Preceded by keccak_inc_init, succeeded by keccak_inc_finalize  Arguments:   - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes. - uint32_t r: rate in bytes (e.g., 168 for SHAKE128) - const uint8_t *m: pointer to input to be absorbed into s - size_t mlen: length of input in bytes*
- `keccak_inc_finalize` (line 477) `static void keccak_inc_finalize(uint64_t *s_inc, uint32_t r, uint8_t p)` - *Name:        keccak_inc_finalize  Description: Finalizes Keccak absorb phase, prepares for squeezing  Arguments:   - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes. - uint32_t r: rate in bytes (e.g., 168 for SHAKE128) - uint8_t p: domain-separation byte for different Keccak-derived functions*
- `keccak_inc_squeeze` (line 498) `static void keccak_inc_squeeze(uint8_t *h, size_t outlen,
                               uint64_t...` - *Name:        keccak_inc_squeeze  Description: Incremental Keccak squeeze; can be called on byte-level  Arguments:   - uint8_t *h: pointer to output bytes - size_t outlen: number of bytes to be squeezed - uint64_t *s_inc: pointer to input/output incremental state First 25 values represent Keccak state. 26th value represents either the number of absorbed bytes that have not been permuted, or not-yet-squeezed bytes. - uint32_t r: rate in bytes (e.g., 168 for SHAKE128)*
- `shake128_inc_init` (line 525) `void shake128_inc_init(shake128incctx *state)`
- `shake128_inc_absorb` (line 533) `void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen)`
- `shake128_inc_finalize` (line 537) `void shake128_inc_finalize(shake128incctx *state)`
- `shake128_inc_squeeze` (line 541) `void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state)`
- `shake128_inc_ctx_clone` (line 545) `void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src)`
- `shake128_inc_ctx_release` (line 553) `void shake128_inc_ctx_release(shake128incctx *state)`
- `shake256_inc_init` (line 557) `void shake256_inc_init(shake256incctx *state)`
- `shake256_inc_absorb` (line 565) `void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen)`
- `shake256_inc_finalize` (line 569) `void shake256_inc_finalize(shake256incctx *state)`
- `shake256_inc_squeeze` (line 573) `void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state)`
- `shake256_inc_ctx_clone` (line 577) `void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src)`
- `shake256_inc_ctx_release` (line 585) `void shake256_inc_ctx_release(shake256incctx *state)`
- `shake128_absorb` (line 600) `void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen)` - *Name:        shake128_absorb  Description: Absorb step of the SHAKE128 XOF. non-incremental, starts by zeroeing the state.  Arguments:   - uint64_t *s: pointer to (uninitialized) output Keccak state - const uint8_t *input: pointer to input to be absorbed into s - size_t inlen: length of input in bytes*
- `shake128_squeezeblocks` (line 620) `void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state)` - *Name:        shake128_squeezeblocks  Description: Squeeze step of SHAKE128 XOF. Squeezes full blocks of SHAKE128_RATE bytes each. Modifies the state. Can be called multiple times to keep squeezing, i.e., is incremental.  Arguments:   - uint8_t *output: pointer to output blocks - size_t nblocks: number of blocks to be squeezed (written to output) - shake128ctx *state: pointer to input/output Keccak state*
- `shake128_ctx_clone` (line 624) `void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src)`
- `shake128_ctx_release` (line 633) `void shake128_ctx_release(shake128ctx *state)` - *void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state) { keccak_squeezeblocks(output, nblocks, state->ctx, SHAKE128_RATE); } void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src) { dest->ctx = malloc(PQC_SHAKECTX_BYTES); if (dest->ctx == NULL) { exit(111); } memcpy(dest->ctx, src->ctx, PQC_SHAKECTX_BYTES); } /** Release the allocated state. Call only once.*
- `shake256_absorb` (line 648) `void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen)` - *Name:        shake256_absorb  Description: Absorb step of the SHAKE256 XOF. non-incremental, starts by zeroeing the state.  Arguments:   - shake256ctx *state: pointer to (uninitialized) output Keccak state - const uint8_t *input: pointer to input to be absorbed into s - size_t inlen: length of input in bytes*
- `shake256_squeezeblocks` (line 668) `void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state)` - *Name:        shake256_squeezeblocks  Description: Squeeze step of SHAKE256 XOF. Squeezes full blocks of SHAKE256_RATE bytes each. Modifies the state. Can be called multiple times to keep squeezing, i.e., is incremental.  Arguments:   - uint8_t *output: pointer to output blocks - size_t nblocks: number of blocks to be squeezed (written to output) - shake256ctx *state: pointer to input/output Keccak state*
- `shake256_ctx_clone` (line 672) `void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src)`
- `shake256_ctx_release` (line 681) `void shake256_ctx_release(shake256ctx *state)` - *void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state) { keccak_squeezeblocks(output, nblocks, state->ctx, SHAKE256_RATE); } void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src) { dest->ctx = malloc(PQC_SHAKECTX_BYTES); if (dest->ctx == NULL) { exit(111); } memcpy(dest->ctx, src->ctx, PQC_SHAKECTX_BYTES); } /** Release the allocated state. Call only once.*
- `shake128` (line 695) `void shake128(uint8_t *output, size_t outlen,
              const uint8_t *input, size_t inlen)` - *Name:        shake128  Description: SHAKE128 XOF with non-incremental API  Arguments:   - uint8_t *output: pointer to output - size_t outlen: requested output length in bytes - const uint8_t *input: pointer to input - size_t inlen: length of input in bytes*
- `shake256` (line 726) `void shake256(uint8_t *output, size_t outlen,
              const uint8_t *input, size_t inlen)` - *Name:        shake256  Description: SHAKE256 XOF with non-incremental API  Arguments:   - uint8_t *output: pointer to output - size_t outlen: requested output length in bytes - const uint8_t *input: pointer to input - size_t inlen: length of input in bytes*
- `sha3_256_inc_init` (line 747) `void sha3_256_inc_init(sha3_256incctx *state)`
- `sha3_256_inc_ctx_clone` (line 755) `void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src)`
- `sha3_256_inc_ctx_release` (line 763) `void sha3_256_inc_ctx_release(sha3_256incctx *state)`
- `sha3_256_inc_absorb` (line 767) `void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen)`
- `sha3_256_inc_finalize` (line 771) `void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state)`
- `sha3_256` (line 793) `void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen)` - *Name:        sha3_256  Description: SHA3-256 with non-incremental API  Arguments:   - uint8_t *output:      pointer to output - const uint8_t *input: pointer to input - size_t inlen:   length of input in bytes*
- `sha3_384_inc_init` (line 808) `void sha3_384_inc_init(sha3_384incctx *state)`
- `sha3_384_inc_ctx_clone` (line 816) `void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src)`
- `sha3_384_inc_absorb` (line 824) `void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen)`
- `sha3_384_inc_ctx_release` (line 828) `void sha3_384_inc_ctx_release(sha3_384incctx *state)`
- `sha3_384_inc_finalize` (line 832) `void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state)`
- `sha3_384` (line 854) `void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen)` - *Name:        sha3_384  Description: SHA3-256 with non-incremental API  Arguments:   - uint8_t *output:      pointer to output - const uint8_t *input: pointer to input - size_t inlen:   length of input in bytes*
- `sha3_512_inc_init` (line 869) `void sha3_512_inc_init(sha3_512incctx *state)`
- `sha3_512_inc_ctx_clone` (line 877) `void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src)`
- `sha3_512_inc_absorb` (line 885) `void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen)`
- `sha3_512_inc_ctx_release` (line 889) `void sha3_512_inc_ctx_release(sha3_512incctx *state)`
- `sha3_512_inc_finalize` (line 893) `void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state)`
- `sha3_512` (line 915) `void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen)` - *Name:        sha3_512  Description: SHA3-512 with non-incremental API  Arguments:   - uint8_t *output:      pointer to output - const uint8_t *input: pointer to input - size_t inlen:   length of input in bytes*

**Macros:**
- `NROUNDS` (line 15) `#define NROUNDS`
- `ROL` (line 16) `#define ROL(a, offset)`

#### `sha2.c`
**Path:** `lb2/common/sha2.c`
**File Doc:** *Based on the public domain implementation in*

**Functions:**
- `load_bigendian_32` (line 12) `static uint32_t load_bigendian_32(const uint8_t *x)`
- `load_bigendian_64` (line 17) `static uint64_t load_bigendian_64(const uint8_t *x)`
- `store_bigendian_32` (line 24) `static void store_bigendian_32(uint8_t *x, uint64_t u)`
- `store_bigendian_64` (line 34) `static void store_bigendian_64(uint8_t *x, uint64_t u)`
- `crypto_hashblocks_sha256` (line 132) `static size_t crypto_hashblocks_sha256(uint8_t *statebytes,
                                     ...`
- `crypto_hashblocks_sha512` (line 289) `static size_t crypto_hashblocks_sha512(uint8_t *statebytes,
                                     ...`
- `sha224_inc_init` (line 497) `void sha224_inc_init(sha224ctx *state)`
- `sha256_inc_init` (line 510) `void sha256_inc_init(sha256ctx *state)`
- `sha384_inc_init` (line 523) `void sha384_inc_init(sha384ctx *state)`
- `sha512_inc_init` (line 536) `void sha512_inc_init(sha512ctx *state)`
- `sha224_inc_ctx_clone` (line 549) `void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein)`
- `sha256_inc_ctx_clone` (line 557) `void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein)`
- `sha384_inc_ctx_clone` (line 565) `void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein)`
- `sha512_inc_ctx_clone` (line 573) `void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein)`
- `sha224_inc_ctx_release` (line 582) `void sha224_inc_ctx_release(sha224ctx *state)` - *exit(111); } memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein) { stateout->ctx = malloc(PQC_SHA512CTX_BYTES); if (stateout->ctx == NULL) { exit(111); } memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } /* Destroy the hash state.*
- `sha256_inc_ctx_release` (line 587) `void sha256_inc_ctx_release(sha256ctx *state)` - *void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein) { stateout->ctx = malloc(PQC_SHA512CTX_BYTES); if (stateout->ctx == NULL) { exit(111); } memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } /* Destroy the hash state. void sha224_inc_ctx_release(sha224ctx *state) { free(state->ctx); } /* Destroy the hash state.*
- `sha384_inc_ctx_release` (line 592) `void sha384_inc_ctx_release(sha384ctx *state)` - *memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } /* Destroy the hash state. void sha224_inc_ctx_release(sha224ctx *state) { free(state->ctx); } /* Destroy the hash state. void sha256_inc_ctx_release(sha256ctx *state) { free(state->ctx); } /* Destroy the hash state.*
- `sha512_inc_ctx_release` (line 597) `void sha512_inc_ctx_release(sha512ctx *state)` - *free(state->ctx); } /* Destroy the hash state. void sha256_inc_ctx_release(sha256ctx *state) { free(state->ctx); } /* Destroy the hash state. void sha384_inc_ctx_release(sha384ctx *state) { free(state->ctx); } /* Destroy the hash state.*
- `sha256_inc_blocks` (line 601) `void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks)`
- `sha224_inc_blocks` (line 610) `void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks)`
- `sha512_inc_blocks` (line 614) `void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks)`
- `sha384_inc_blocks` (line 623) `void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks)`
- `sha256_inc_finalize` (line 627) `void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen)`
- `sha224_inc_finalize` (line 675) `void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen)`
- `sha512_inc_finalize` (line 684) `void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen)`
- `sha384_inc_finalize` (line 734) `void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen)`
- `sha224` (line 743) `void sha224(uint8_t *out, const uint8_t *in, size_t inlen)`
- `sha256` (line 750) `void sha256(uint8_t *out, const uint8_t *in, size_t inlen)`
- `sha384` (line 757) `void sha384(uint8_t *out, const uint8_t *in, size_t inlen)`
- `sha512` (line 764) `void sha512(uint8_t *out, const uint8_t *in, size_t inlen)`

**Macros:**
- `SHR` (line 52) `#define SHR(x, c)`
- `ROTR_32` (line 53) `#define ROTR_32(x, c)`
- `ROTR_64` (line 54) `#define ROTR_64(x, c)`
- `Ch` (line 56) `#define Ch(x, y, z)`
- `Maj` (line 57) `#define Maj(x, y, z)`
- `Sigma0_32` (line 59) `#define Sigma0_32(x)`
- `Sigma1_32` (line 60) `#define Sigma1_32(x)`
- `sigma0_32` (line 61) `#define sigma0_32(x)`
- `sigma1_32` (line 62) `#define sigma1_32(x)`
- `Sigma0_64` (line 64) `#define Sigma0_64(x)`
- `Sigma1_64` (line 65) `#define Sigma1_64(x)`
- `sigma0_64` (line 66) `#define sigma0_64(x)`
- `sigma1_64` (line 67) `#define sigma1_64(x)`
- `M_32` (line 69) `#define M_32(w0, w14, w9, w1)`
- `M_64` (line 70) `#define M_64(w0, w14, w9, w1)`
- `EXPAND_32` (line 72) `#define EXPAND_32`
- `EXPAND_64` (line 90) `#define EXPAND_64`
- `F_32` (line 108) `#define F_32(w, k)`
- `F_64` (line 120) `#define F_64(w, k)`

#### `curve25519-donna.c`
**Path:** `lb2/curve25519-donna.c`
**File Doc:** *Copyright 2008, Google Inc.*

**Functions:**
- `fsum` (line 73) `static void fsum(limb *output, const limb *in)` - *Field element representation:  Field elements are written as an array of signed, 64-bit limbs, least significant first. The value of the field element is: x[0] + 2^26·x[1] + x^51·x[2] + 2^102·x[3] + ...  * i.e. the limbs are 26, 25, 26, 25, ... bits wide. /* Sum two numbers: output += in*
- `fdifference` (line 83) `static void fdifference(limb *output, const limb *in)` - *Find the difference of two numbers: output = in - output * (note the order of the arguments!).*
- `fscalar_product` (line 91) `static void fscalar_product(limb *output, const limb *in, const limb scalar)` - *Find the difference of two numbers: output = in - output * (note the order of the arguments!). static void fdifference(limb *output, const limb *in) { unsigned i; for (i = 0; i < 10; ++i) { output[i] = in[i] - output[i]; } } /* Multiply a number by a scalar: output = in * scalar*
- `fproduct` (line 104) `static void fproduct(limb *output, const limb *in2, const limb *in)` - *Multiply two numbers: output = in2 * in  output must be distinct to both inputs. The inputs are reduced coefficient form, the output is not.  * output[x] <= 14 * the largest product of the input limbs.*
- `freduce_degree` (line 211) `static void freduce_degree(limb *output)` - *Reduce a long form to a short form by taking the input mod 2^255 - 19.  On entry: |output[i]| < 14*2^54 * On exit: |output[0..8]| < 280*2^54*
- `div_by_2_26` (line 253) `static inline limb
div_by_2_26(const limb v)`
- `div_by_2_25` (line 269) `static inline limb
div_by_2_25(const limb v)`
- `freduce_coefficients` (line 284) `static void freduce_coefficients(limb *output)` - *Reduce all coefficients of the short form input so that |x| < 2^26.  * On entry: |output[i]| < 280*2^54*
- `fmul` (line 334) `static void
fmul(limb *output, const limb *in, const limb *in2)`
- `fsquare_inner` (line 350) `static void fsquare_inner(limb *output, const limb *in)` - *Square a number: output = in**2  output must be distinct from the input. The inputs are reduced coefficient form, the output is not.  * output[x] <= 14 * the largest product of the input limbs.*
- `fsquare` (line 416) `static void
fsquare(limb *output, const limb *in)`
- `fexpand` (line 430) `static void
fexpand(limb *output, const u8 *input)`
- `s32_eq` (line 454) `static s32 s32_eq(s32 a, s32 b)` - *F(4, 12, 6, 0x3ffffff); F(5, 16, 0, 0x1ffffff); F(6, 19, 1, 0x3ffffff); F(7, 22, 3, 0x1ffffff); F(8, 25, 4, 0x3ffffff); F(9, 28, 6, 0x1ffffff); #undef F } #if (-32 >> 1) != -16 #error "This code only works when >> does sign-extension on negative numbers" #endif /* s32_eq returns 0xffffffff iff a == b and zero otherwise.*
- `s32_gte` (line 466) `static s32 s32_gte(s32 a, s32 b)` - *s32_gte returns 0xffffffff if a >= b and zero otherwise, where a and b are * both non-negative.*
- `fcontract` (line 477) `static void
fcontract(u8 *output, limb *input_limbs)`
- `fmonty` (line 630) `static void fmonty(limb *x2, limb *z2,  /* output 2Q */
                   limb *x3, limb *z3,  /...` - *Input: Q, Q', Q-Q' Output: 2Q, Q+Q'  x2 z3: long form x3 z3: long form x z: short form, destroyed xprime zprime: short form, destroyed qmqp: short form, preserved  On entry and exit, the absolute value of the limbs of all inputs and outputs * are < 2^26.*
- `swap_conditional` (line 715) `static void
swap_conditional(limb a[19], limb b[19], limb iswap)`
- `crecip` (line 782) `static void
crecip(limb *out, const limb *z)`
- `curve25519_donna` (line 849) `int
curve25519_donna(u8 *mypublic, const u8 *secret, const u8 *basepoint)`

**Macros:**
- `inline` (line 57) `#define inline`
- `F` (line 431) `#define F(n,start,shift,mask)`
- `F` (line 599) `#define F(i, s)`

**Type_Aliases:**
- `u8` (line 59) `typedef uint8_t u8;` - *ifdef _MSC_VER define inline __inline endif*
- `s32` (line 61) `typedef int32_t s32;`
- `limb` (line 62) `typedef int64_t limb;`

#### `lb2.c`
**Path:** `lb2/lb2.c`

**Functions:**
- `put_be64` (line 14) `static uint64_t put_be64(uint8_t *p, uint64_t v)`
- `get_be64` (line 18) `static uint64_t get_be64(const uint8_t *p)`
- `get_be32` (line 23) `static uint32_t get_be32(const uint8_t *p)`
- `put_be32` (line 26) `static void put_be32(uint8_t *p, uint32_t v)`
- `lb2_wipe` (line 30) `static void lb2_wipe(void *ptr, size_t len)`
- `lb2_all_zero` (line 35) `static int lb2_all_zero(const uint8_t *buf, size_t len)`
- `lb2_counter_valid` (line 40) `static int lb2_counter_valid(uint64_t v)`
- `base64_encode` (line 45) `static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap)`
- `b64_val` (line 69) `static int b64_val(int c)`
- `base64_decode` (line 77) `static int base64_decode(const char *in, size_t len, uint8_t *out, size_t out_cap, size_t *out_len)`
- `lb2_session_id_valid` (line 111) `int lb2_session_id_valid(const char *id, size_t len)`
- `json_string_field` (line 122) `static int json_string_field(const char *json, size_t len, const char *key, const char **val, siz...`
- `lb2_json_field` (line 163) `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len)`
- `json_field_equals` (line 167) `static int json_field_equals(const char *json, size_t len, const char *key, const char *expected)`
- `ghash_mul` (line 174) `static void ghash_mul(uint8_t *x, const uint8_t *y)` - *return 0; } int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len) { return json_string_field(json, len, key, val, val_len); } static int json_field_equals(const char *json, size_t len, const char *key, const char *expected) { const char *v; size_t vl; if (json_string_field(json, len, key, &v, &vl) != 0) return 0; return vl == strlen(expected) && memcmp(v, expected, vl) == 0; } /* --- AES-256-GCM using tiny-AES-c block primitive ---*
- `ghash_chunk` (line 189) `static void ghash_chunk(uint8_t *y, const uint8_t *h, const uint8_t *data, size_t len)`
- `aes_block` (line 200) `static void aes_block(const struct AES_ctx *ctx, const uint8_t in[16], uint8_t out[16])`
- `aes_gcm_tag` (line 204) `static void aes_gcm_tag(const uint8_t key[32], const uint8_t nonce[12],
                        c...`
- `aes_gcm_ctr` (line 222) `static void aes_gcm_ctr(const uint8_t key[32], const uint8_t nonce[12],
                        c...`
- `aes_gcm_encrypt` (line 238) `static int aes_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      ...`
- `ct_equal` (line 246) `static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)`
- `aes_gcm_decrypt` (line 251) `static int aes_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                      ...`
- `hmac_sha256` (line 262) `static int hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *...`
- `hkdf_sha256` (line 283) `static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *...`
- `server_auth_transcript` (line 323) `static int server_auth_transcript(const char *hello, size_t hello_len,
                          ...`
- `server_auth_tag` (line 350) `static int server_auth_tag(const uint8_t shared_static[32],
                           const uint...`
- `derive_session_keys` (line 367) `static int derive_session_keys(const uint8_t shared_x[32], const uint8_t shared_m[32],
          ...`
- `lb2_replay_init` (line 421) `void lb2_replay_init(lb2_replay_t *r)`
- `replay_accepts` (line 425) `static int replay_accepts(const lb2_replay_t *r, uint64_t counter)`
- `replay_remember` (line 432) `static void replay_remember(lb2_replay_t *r, uint64_t counter)`
- `lb2_server_identity_from_private` (line 455) `int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32])`
- `lb2_server_identity_generate` (line 470) `int lb2_server_identity_generate(lb2_server_identity_t *identity)`
- `lb2_client_init` (line 479) `int lb2_client_init(lb2_client_t *c)`
- `lb2_client_hello` (line 495) `int lb2_client_hello(lb2_client_t *c, const char **out, size_t *out_len)`
- `lb2_client_finish` (line 513) `int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len,
                     ...`
- `lb2_seal` (line 580) `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter,
             const ...`
- `lb2_open` (line 609) `int lb2_open(const lb2_session_keys_t *keys, int direction,
             const uint8_t *frame, si...`
- `ratchet_derive_key` (line 642) `static int ratchet_derive_key(const uint8_t secret[32], const uint8_t *info,
                    ...`
- `ratchet_message_key` (line 648) `static int ratchet_message_key(const uint8_t chain[32], uint64_t counter, uint8_t out[32])`
- `ratchet_next_chain` (line 654) `static int ratchet_next_chain(const uint8_t chain[32], uint8_t out[32])`
- `ratchet_epoch_chain` (line 659) `static int ratchet_epoch_chain(const uint8_t root[32], const char *label,
                       ...`
- `ratchet_build_aad` (line 669) `static int ratchet_build_aad(int direction, uint64_t epoch, uint64_t counter,
                   ...`
- `ratchet_wipe` (line 687) `static void ratchet_wipe(lb2_ratchet_t *r)`
- `ratchet_skipped_compact` (line 696) `static void ratchet_skipped_compact(lb2_ratchet_t *r)`
- `ratchet_skipped_add` (line 711) `static int ratchet_skipped_add(lb2_ratchet_t *r, uint64_t counter, const uint8_t key[32])`
- `ratchet_skipped_take` (line 727) `static int ratchet_skipped_take(lb2_ratchet_t *r, uint64_t counter, uint8_t out[32])`
- `ratchet_advance_into` (line 742) `static int ratchet_advance_into(const lb2_ratchet_t *src, lb2_ratchet_t *next)`
- `lb2_ratchet_for_session` (line 765) `int lb2_ratchet_for_session(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)`
- `lb2_ratchet_init` (line 786) `int lb2_ratchet_init(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)`
- `lb2_ratchet_advance` (line 790) `int lb2_ratchet_advance(lb2_ratchet_t *r)`
- `lb2_ratchet_seal` (line 801) `int lb2_ratchet_seal(lb2_ratchet_t *r, const uint8_t *plaintext, size_t plaintext_len,
          ...`
- `lb2_ratchet_open` (line 848) `int lb2_ratchet_open(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter,
                     con...`
- `lb2_ratchet_seal_frame` (line 919) `int lb2_ratchet_seal_frame(lb2_ratchet_t *r, int direction,
                           const uint...`
- `lb2_ratchet_open_frame` (line 963) `int lb2_ratchet_open_frame(lb2_ratchet_t *r, int expected_direction,
                           c...`
- `lb2_random_counter` (line 992) `uint64_t lb2_random_counter(void)`
- `curve25519_donna` (line 10) `extern int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);`

**Macros:**
- `LB2_SERVER_AUTH_DOMAIN_LEN` (line 321) `#define LB2_SERVER_AUTH_DOMAIN_LEN`

#### `cbd.c`
**Path:** `lb2/mlkem/cbd.c`

**Functions:**
- `load32_littleendian` (line 15) `static uint32_t load32_littleendian(const uint8_t x[4])` - *Name:        load32_littleendian  Description: load 4 bytes into a 32-bit integer in little-endian order  Arguments:   - const uint8_t *x: pointer to input byte array  Returns 32-bit unsigned integer loaded from x*
- `cbd2` (line 47) `static void cbd2(poly *r, const uint8_t buf[2 * KYBER_N / 4])` - *Name:        cbd2  Description: Given an array of uniformly random bytes, compute polynomial with coefficients distributed according to a centered binomial distribution with parameter eta=2  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *buf: pointer to input byte array*
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (line 77) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4])`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (line 81) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4])`

#### `indcpa.c`
**Path:** `lb2/mlkem/indcpa.c`

**Functions:**
- `pack_pk` (line 23) `static void pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES],
                    polyvec *pk,
    ...` - *Name:        pack_pk  Description: Serialize the public key as concatenation of the serialized vector of polynomials pk and the public seed used to generate the matrix A.  Arguments:   uint8_t *r: pointer to the output serialized public key polyvec *pk: pointer to the input public-key polyvec const uint8_t *seed: pointer to the input public seed*
- `unpack_pk` (line 40) `static void unpack_pk(polyvec *pk,
                      uint8_t seed[KYBER_SYMBYTES],
          ...` - *Name:        unpack_pk  Description: De-serialize public key from a byte array; approximate inverse of pack_pk  Arguments:   - polyvec *pk: pointer to output public-key polynomial vector - uint8_t *seed: pointer to output seed to generate matrix A - const uint8_t *packedpk: pointer to input serialized public key*
- `pack_sk` (line 55) `static void pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk)` - *Name:        pack_sk  Description: Serialize the secret key  Arguments:   - uint8_t *r: pointer to output serialized secret key - polyvec *sk: pointer to input vector of polynomials (secret key)*
- `unpack_sk` (line 67) `static void unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEYBYTES])` - *Name:        unpack_sk  Description: De-serialize the secret key; inverse of pack_sk  Arguments:   - polyvec *sk: pointer to output vector of polynomials (secret key) - const uint8_t *packedsk: pointer to input serialized secret key*
- `pack_ciphertext` (line 82) `static void pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v)` - *Name:        pack_ciphertext  Description: Serialize the ciphertext as concatenation of the compressed and serialized vector of polynomials b and the compressed and serialized polynomial v  Arguments:   uint8_t *r: pointer to the output serialized ciphertext poly *pk: pointer to the input vector of polynomials b poly *v: pointer to the input polynomial v*
- `unpack_ciphertext` (line 97) `static void unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_BYTES])` - *Name:        unpack_ciphertext  Description: De-serialize and decompress ciphertext from a byte array; approximate inverse of pack_ciphertext  Arguments:   - polyvec *b: pointer to the output vector of polynomials b - poly *v: pointer to the output polynomial v - const uint8_t *c: pointer to the input serialized ciphertext*
- `rej_uniform` (line 115) `static unsigned int rej_uniform(int16_t *r,
                                unsigned int len,
   ...` - *Name:        rej_uniform  Description: Run rejection sampling on uniform random bytes to generate uniform random integers mod q  Arguments:   - int16_t *r: pointer to output buffer - unsigned int len: requested number of 16-bit integers (uniform mod q) - const uint8_t *buf: pointer to input buffer (assumed to be uniformly random bytes) - unsigned int buflen: length of input buffer in bytes  Returns number of sampled 16-bit integers (at most len)*
- `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` (line 198) `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
      ...` - *Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand  Description: Generates public and private key for the CPA-secure public-key encryption scheme underlying Kyber  Arguments:   - uint8_t *pk: pointer to output public key (of length KYBER_INDCPA_PUBLICKEYBYTES bytes) - uint8_t *sk: pointer to output private key (of length KYBER_INDCPA_SECRETKEYBYTES bytes) - const uint8_t *coins: pointer to input randomness (of length KYBER_SYMBYTES bytes)*
- `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` (line 254) `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],
                           ...` - *Description: Encryption function of the CPA-secure public-key encryption scheme underlying Kyber.  Arguments:   - uint8_t *c: pointer to output ciphertext (of length KYBER_INDCPA_BYTES bytes) - const uint8_t *m: pointer to input message (of length KYBER_INDCPA_MSGBYTES bytes) - const uint8_t *pk: pointer to input public key (of length KYBER_INDCPA_PUBLICKEYBYTES) - const uint8_t *coins: pointer to input random coins used as seed (of length KYBER_SYMBYTES) to deterministically generate all randomness*
- `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` (line 310) `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],
                        ...` - *Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_dec  Description: Decryption function of the CPA-secure public-key encryption scheme underlying Kyber.  Arguments:   - uint8_t *m: pointer to output decrypted message (of length KYBER_INDCPA_MSGBYTES) - const uint8_t *c: pointer to input ciphertext (of length KYBER_INDCPA_BYTES) - const uint8_t *sk: pointer to input secret key (of length KYBER_INDCPA_SECRETKEYBYTES)*

**Macros:**
- `gen_a` (line 139) `#define gen_a(A,B)`
- `gen_at` (line 140) `#define gen_at(A,B)`
- `GEN_MATRIX_NBLOCKS` (line 155) `#define GEN_MATRIX_NBLOCKS`

#### `kem.c`
**Path:** `lb2/mlkem/kem.c`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` (line 25) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk,
        uint8_t *sk,
        co...` - *Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand  Description: Generates public and private key for CCA-secure Kyber key encapsulation mechanism  Arguments:   - uint8_t *pk: pointer to output public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes) - uint8_t *sk: pointer to output private key (an already allocated array of KYBER_SECRETKEYBYTES bytes) - uint8_t *coins: pointer to input randomness (an already allocated array filled with 2*KYBER_SYMBYTES random bytes)  Returns 0 (success)*
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (line 49) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk,
        uint8_t *sk)` - *Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair  Description: Generates public and private key for CCA-secure Kyber key encapsulation mechanism  Arguments:   - uint8_t *pk: pointer to output public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes) - uint8_t *sk: pointer to output private key (an already allocated array of KYBER_SECRETKEYBYTES bytes)  Returns 0 (success)*
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` (line 74) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct,
        uint8_t *ss,
        const ...` - *Description: Generates cipher text and shared secret for given public key  Arguments:   - uint8_t *ct: pointer to output cipher text (an already allocated array of KYBER_CIPHERTEXTBYTES bytes) - uint8_t *ss: pointer to output shared secret (an already allocated array of KYBER_SSBYTES bytes) - const uint8_t *pk: pointer to input public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes) - const uint8_t *coins: pointer to input randomness (an already allocated array filled with KYBER_SYMBYTES random bytes)  Returns 0 (success)*
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (line 110) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct,
        uint8_t *ss,
        const uint8_t...` - *Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc  Description: Generates cipher text and shared secret for given public key  Arguments:   - uint8_t *ct: pointer to output cipher text (an already allocated array of KYBER_CIPHERTEXTBYTES bytes) - uint8_t *ss: pointer to output shared secret (an already allocated array of KYBER_SSBYTES bytes) - const uint8_t *pk: pointer to input public key (an already allocated array of KYBER_PUBLICKEYBYTES bytes)  Returns 0 (success)*
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (line 136) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss,
        const uint8_t *ct,
        const u...` - *Description: Generates shared secret for given cipher text and private key  Arguments:   - uint8_t *ss: pointer to output shared secret (an already allocated array of KYBER_SSBYTES bytes) - const uint8_t *ct: pointer to input cipher text (an already allocated array of KYBER_CIPHERTEXTBYTES bytes) - const uint8_t *sk: pointer to input private key (an already allocated array of KYBER_SECRETKEYBYTES bytes)  Returns 0.  On failure, ss will contain a pseudo-random value.*

#### `ntt.c`
**Path:** `lb2/mlkem/ntt.c`
**File Doc:** *Code to generate PQCLEAN_MLKEM768_CLEAN_zetas and zetas_inv used in the number-theoretic transform:*

**Functions:**
- `init_ntt` (line 21) `void init_ntt()`
- `fqmul` (line 68) `static int16_t fqmul(int16_t a, int16_t b)` - *Name:        fqmul  Description: Multiplication followed by Montgomery reduction  Arguments:   - int16_t a: first factor - int16_t b: second factor  Returns 16-bit integer congruent to a*b*R^{-1} mod q*
- `PQCLEAN_MLKEM768_CLEAN_ntt` (line 80) `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256])` - *Name:        PQCLEAN_MLKEM768_CLEAN_ntt  Description: Inplace number-theoretic transform (NTT) in Rq. input is in standard order, output is in bitreversed order  Arguments:   - int16_t r[256]: pointer to input/output vector of elements of Zq*
- `PQCLEAN_MLKEM768_CLEAN_invntt` (line 106) `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256])` - *Name:        invntt_tomont  Description: Inplace inverse number-theoretic transform in Rq and multiplication by Montgomery factor 2^16. Input is in bitreversed order, output is in standard order  Arguments:   - int16_t r[256]: pointer to input/output vector of elements of Zq*
- `PQCLEAN_MLKEM768_CLEAN_basemul` (line 140) `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t...` - *Name:        PQCLEAN_MLKEM768_CLEAN_basemul  Description: Multiplication of polynomials in Zq[X]/(X^2-zeta) used for multiplication of elements in Rq in NTT domain  Arguments:   - int16_t r[2]: pointer to the output polynomial - const int16_t a[2]: pointer to the first factor - const int16_t b[2]: pointer to the second factor - int16_t zeta: integer defining the reduction polynomial*

**Macros:**
- `KYBER_ROOT_OF_UNITY` (line 8) `#define KYBER_ROOT_OF_UNITY`

#### `poly.c`
**Path:** `lb2/mlkem/poly.c`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_poly_compress` (line 19) `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_compress  Description: Compression and subsequent serialization of a polynomial  Arguments:   - uint8_t *r: pointer to output byte array (of length KYBER_POLYCOMPRESSEDBYTES) - const poly *a: pointer to input polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_decompress` (line 57) `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES])` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_decompress  Description: De-serialization and subsequent decompression of a polynomial; approximate inverse of PQCLEAN_MLKEM768_CLEAN_poly_compress  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *a: pointer to input byte array (of length KYBER_POLYCOMPRESSEDBYTES bytes)*
- `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` (line 76) `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_tobytes  Description: Serialization of a polynomial  Arguments:   - uint8_t *r: pointer to output byte array (needs space for KYBER_POLYBYTES bytes) - const poly *a: pointer to input polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` (line 102) `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES])` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_frombytes  Description: De-serialization of a polynomial; inverse of PQCLEAN_MLKEM768_CLEAN_poly_tobytes  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *a: pointer to input byte array (of KYBER_POLYBYTES bytes)*
- `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` (line 118) `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES])` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_frommsg  Description: Convert 32-byte message to polynomial  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *msg: pointer to input message*
- `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` (line 137) `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomsg  Description: Convert polynomial to 32-byte message  Arguments:   - uint8_t *msg: pointer to output message - const poly *a: pointer to input polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` (line 169) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1  Description: Sample a polynomial deterministically from a seed and a nonce, with output polynomial close to centered binomial distribution with parameter KYBER_ETA1  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *seed: pointer to input seed (of length KYBER_SYMBYTES bytes) - uint8_t nonce: one-byte input nonce*
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` (line 187) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2  Description: Sample a polynomial deterministically from a seed and a nonce, with output polynomial close to centered binomial distribution with parameter KYBER_ETA2  Arguments:   - poly *r: pointer to output polynomial - const uint8_t *seed: pointer to input seed (of length KYBER_SYMBYTES bytes) - uint8_t nonce: one-byte input nonce*
- `PQCLEAN_MLKEM768_CLEAN_poly_ntt` (line 203) `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_ntt  Description: Computes negacyclic number-theoretic transform (NTT) of a polynomial in place; inputs assumed to be in normal order, output in bitreversed order  Arguments:   - uint16_t *r: pointer to in/output polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` (line 217) `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont  Description: Computes inverse of negacyclic number-theoretic transform (NTT) of a polynomial in place; inputs assumed to be in bitreversed order, output in normal order  Arguments:   - uint16_t *a: pointer to in/output polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` (line 230) `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery  Description: Multiplication of two polynomials in NTT domain  Arguments:   - poly *r: pointer to output polynomial - const poly *a: pointer to first input polynomial - const poly *b: pointer to second input polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_tomont` (line 246) `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomont  Description: Inplace conversion of all coefficients of a polynomial from normal domain to Montgomery domain  Arguments:   - poly *r: pointer to input/output polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_reduce` (line 262) `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_reduce  Description: Applies Barrett reduction to all coefficients of a polynomial for details of the Barrett reduction see comments in reduce.c  Arguments:   - poly *r: pointer to input/output polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_add` (line 278) `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_add  Description: Add two polynomials; no modular reduction is performed  Arguments: - poly *r: pointer to output polynomial - const poly *a: pointer to first input polynomial - const poly *b: pointer to second input polynomial*
- `PQCLEAN_MLKEM768_CLEAN_poly_sub` (line 294) `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b)` - *Name:        PQCLEAN_MLKEM768_CLEAN_poly_sub  Description: Subtract two polynomials; no modular reduction is performed  Arguments: - poly *r:       pointer to output polynomial - const poly *a: pointer to first input polynomial - const poly *b: pointer to second input polynomial*

#### `polyvec.c`
**Path:** `lb2/mlkem/polyvec.c`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` (line 15) `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyv...` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_compress  Description: Compress and serialize vector of polynomials  Arguments:   - uint8_t *r: pointer to output byte array (needs space for KYBER_POLYVECCOMPRESSEDBYTES) - const polyvec *a: pointer to input vector of polynomials*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` (line 54) `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSE...` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_decompress  Description: De-serialize and decompress vector of polynomials; approximate inverse of PQCLEAN_MLKEM768_CLEAN_polyvec_compress  Arguments:   - polyvec *r:       pointer to output vector of polynomials - const uint8_t *a: pointer to input byte array (of length KYBER_POLYVECCOMPRESSEDBYTES)*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` (line 82) `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a)` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes  Description: Serialize vector of polynomials  Arguments:   - uint8_t *r: pointer to output byte array (needs space for KYBER_POLYVECBYTES) - const polyvec *a: pointer to input vector of polynomials*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` (line 99) `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES])` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes  Description: De-serialize vector of polynomials; inverse of PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes  Arguments:   - uint8_t *r:       pointer to output byte array - const polyvec *a: pointer to input vector of polynomials (of length KYBER_POLYVECBYTES)*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` (line 113) `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r)` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_ntt  Description: Apply forward NTT to all elements of a vector of polynomials  Arguments:   - polyvec *r: pointer to in/output vector of polynomials*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` (line 128) `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r)` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont  Description: Apply inverse NTT to all elements of a vector of polynomials and multiply by Montgomery factor 2^16  Arguments:   - polyvec *r: pointer to in/output vector of polynomials*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` (line 145) `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyv...` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery  Description: Multiply elements of a and b in NTT domain, accumulate into r, and multiply by 2^-16.  Arguments: - poly *r: pointer to output polynomial - const polyvec *a: pointer to first input vector of polynomials - const polyvec *b: pointer to second input vector of polynomials*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` (line 167) `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r)` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_reduce  Description: Applies Barrett reduction to each coefficient of each element of a vector of polynomials; for details of the Barrett reduction see comments in reduce.c  Arguments:   - polyvec *r: pointer to input/output polynomial*
- `PQCLEAN_MLKEM768_CLEAN_polyvec_add` (line 183) `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b)` - *Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_add  Description: Add vectors of polynomials  Arguments: - polyvec *r: pointer to output vector of polynomials - const polyvec *a: pointer to first input vector of polynomials - const polyvec *b: pointer to second input vector of polynomials*

#### `reduce.c`
**Path:** `lb2/mlkem/reduce.c`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` (line 16) `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a)` - *Name:        PQCLEAN_MLKEM768_CLEAN_montgomery_reduce  Description: Montgomery reduction; given a 32-bit integer a, computes 16-bit integer congruent to a * R^-1 mod q, where R=2^16  Arguments:   - int32_t a: input integer to be reduced; has to be in {-q2^15,...,q2^15-1}  Returns:     integer in {-q+1,...,q-1} congruent to a * R^-1 modulo q.*
- `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` (line 34) `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a)` - *Name:        PQCLEAN_MLKEM768_CLEAN_barrett_reduce  Description: Barrett reduction; given a 16-bit integer a, computes centered representative congruent to a mod q in {-(q-1)/2,...,(q-1)/2}  Arguments:   - int16_t a: input integer to be reduced  Returns:     integer in {-(q-1)/2,...,(q-1)/2} congruent to a modulo q.*

#### `symmetric-shake.c`
**Path:** `lb2/mlkem/symmetric-shake.c`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` (line 18) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *state,
        const uint8_t seed[KY...` - *Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb  Description: Absorb step of the SHAKE128 specialized for the Kyber context.  Arguments:   - xof_state *state: pointer to (uninitialized) output Keccak state - const uint8_t *seed: pointer to KYBER_SYMBYTES input to be absorbed into state - uint8_t i: additional byte of input - uint8_t j: additional byte of input*
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` (line 42) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYB...` - *Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf  Description: Usage of SHAKE256 as a PRF, concatenates secret and public input and then generates outlen bytes of SHAKE256 output  Arguments:   - uint8_t *out: pointer to output - size_t outlen: number of requested output bytes - const uint8_t *key: pointer to the key (of length KYBER_SYMBYTES) - uint8_t nonce: single-byte nonce (public PRF input)*
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` (line 62) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KY...` - *Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf  Description: Usage of SHAKE256 as a PRF, concatenates secret and public input and then generates outlen bytes of SHAKE256 output  Arguments:   - uint8_t *out: pointer to output - size_t outlen: number of requested output bytes - const uint8_t *key: pointer to the key (of length KYBER_SYMBYTES) - uint8_t nonce: single-byte nonce (public PRF input)*

#### `verify.c`
**Path:** `lb2/mlkem/verify.c`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_verify` (line 17) `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)` - *Name:        PQCLEAN_MLKEM768_CLEAN_verify  Description: Compare two arrays for equality in constant time.  Arguments:   const uint8_t *a: pointer to first byte array const uint8_t *b: pointer to second byte array size_t len:       length of the byte arrays  Returns 0 if the byte arrays are equal, 1 otherwise*
- `PQCLEAN_MLKEM768_CLEAN_cmov` (line 41) `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)` - *Name:        PQCLEAN_MLKEM768_CLEAN_cmov  Description: Copy len bytes from x to r if b is 1; don't modify x if b is 0. Requires b to be in {0,1}; assumes two's complement representation of negative integers. Runs in constant time.  Arguments:   uint8_t *r:       pointer to output byte array const uint8_t *x: pointer to input byte array size_t len:       Amount of bytes to be copied uint8_t b:        Condition bit; has to be in {0,1}*
- `PQCLEAN_MLKEM768_CLEAN_cmov_int16` (line 64) `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)` - *Name:        PQCLEAN_MLKEM768_CLEAN_cmov_int16  Description: Copy input v to *r if b is 1, don't modify *r if b is 0. Requires b to be in {0,1}; Runs in constant time.  Arguments:   int16_t *r:       pointer to output int16_t int16_t v:        input int16_t uint8_t b:        Condition bit; has to be in {0,1}*

#### `randombytes_impl.c`
**Path:** `lb2/randombytes_impl.c`

**Functions:**
- `PQCLEAN_randombytes` (line 16) `int PQCLEAN_randombytes(uint8_t *output, size_t n)`

#### `stub.c`
**Path:** `stub.c`
**File Doc:** *=== CONFIGURATION ===  === STRUCTURES AND HELLGATE (for analysis evasion only) ===*

**Functions:**
- `selfDestruct` (line 56) `void selfDestruct()`
- `GetNtdllBase` (line 112) `HMODULE GetNtdllBase()`
- `aa_flag` (line 158) `static int aa_flag(const char* name, int deflt)`
- `anti_analysis` (line 168) `BOOL anti_analysis()`
- `xor_data` (line 204) `void xor_data(unsigned char* data, size_t len)` - *=== XOR + BASE64 ===*
- `verify_stage_sha256` (line 210) `static BOOL verify_stage_sha256(const unsigned char* data, size_t len)`
- `base64_decode` (line 236) `BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)`
- `download_payload` (line 246) `HGLOBAL download_payload()` - *=== DESCARGA === WinHttp (not WinInet): WinInet is unsupported in session 0 services (WinRM, scheduled tasks) and silently fails there. Session 0 safe.*
- `main` (line 330) `int main()` - *=== MAIN ===*
- `CryptStringToBinaryA` (line 240) `return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);`

**Macros:**
- `C2_URL` (line 12) `#define C2_URL`
- `C2_HOST_A` (line 13) `#define C2_HOST_A`
- `C2_PORT` (line 14) `#define C2_PORT`
- `C2_PATH` (line 15) `#define C2_PATH`
- `XOR_KEY` (line 16) `#define XOR_KEY`
- `MAX_PAYLOAD_SIZE` (line 17) `#define MAX_PAYLOAD_SIZE`
- `STAGE_SHA256` (line 18) `#define STAGE_SHA256`
- `AA_SKIP_DEBUGGER` (line 151) `#define AA_SKIP_DEBUGGER`
- `AA_SKIP_BIOS` (line 152) `#define AA_SKIP_BIOS`
- `AA_SKIP_UPTIME` (line 153) `#define AA_SKIP_UPTIME`
- `AA_SKIP_RAM` (line 154) `#define AA_SKIP_RAM`
- `AA_JITTER_SLEEP` (line 155) `#define AA_JITTER_SLEEP`

**Structs:**
- `_UNICODE_STRING` (line 21) - *=== STRUCTURES AND HELLGATE (for analysis evasion only) ===*
- `_LDR_DATA_TABLE_ENTRY` (line 27)
- `_PEB_LDR_DATA` (line 37)
- `_PEB` (line 46)

**Type_Aliases:**
- `Length` (line 21) `typedef struct _UNICODE_STRING { USHORT Length;` - *=== STRUCTURES AND HELLGATE (for analysis evasion only) ===*
- `InMemoryOrderLinks` (line 26) `typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;`
- `Length` (line 36) `typedef struct _PEB_LDR_DATA { DWORD Length;`
- `Reserved1` (line 45) `typedef struct _PEB { BYTE Reserved1[2];`

### H (25 files)

#### `COFFLoader.h`
**Path:** `COFFLoader.h`

**Imported by:** `beacon.c`

**Functions:**
- `BofPinSections` (line 26) `uint32_t BofPinSections(void);`
- `BofUnpinSections` (line 27) `void BofUnpinSections(uint32_t id);`
- `BofFreeSectionsAndExitThread` (line 28) `void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code);`

**Macros:**
- `COFFLOADER_H` (line 21) `#define COFFLOADER_H`

#### `aes.h`
**Path:** `aes.h`
**File Doc:** *#define the macros below to 1/0 to enable/disable the mode of operation.*

**Imported by:** `aes.c`, `beacon.c`, `lb2.c`

**Functions:**
- `AES_init_ctx` (line 41) `void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key);`
- `AES_init_ctx_iv` (line 43) `void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv);` - *if (defined(CBC) && (CBC == 1)) || (defined(CTR) && (CTR == 1))*
- `AES_ctx_set_iv` (line 44) `void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv);`
- `AES_ECB_encrypt` (line 48) `void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf);` - *if defined(ECB) && (ECB == 1)*
- `AES_ECB_decrypt` (line 49) `void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf);`
- `AES_CBC_encrypt_buffer` (line 53) `void AES_CBC_encrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);` - *if defined(CBC) && (CBC == 1)*
- `AES_CBC_decrypt_buffer` (line 54) `void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);`
- `AES_CTR_xcrypt_buffer` (line 58) `void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);` - *if defined(CTR) && (CTR == 1)*

**Macros:**
- `_AES_H_` (line 2) `#define _AES_H_`
- `CBC` (line 9) `#define CBC`
- `ECB` (line 12) `#define ECB`
- `CTR` (line 15) `#define CTR`
- `AES256` (line 18) `#define AES256`
- `AES_BLOCKLEN` (line 20) `#define AES_BLOCKLEN`
- `AES_KEYLEN` (line 23) `#define AES_KEYLEN`
- `AES_keyExpSize` (line 24) `#define AES_keyExpSize`
- `AES_KEYLEN` (line 26) `#define AES_KEYLEN`
- `AES_keyExpSize` (line 27) `#define AES_keyExpSize`
- `AES_KEYLEN` (line 29) `#define AES_KEYLEN`
- `AES_keyExpSize` (line 30) `#define AES_keyExpSize`

**Structs:**
- `AES_ctx` (line 33)

#### `beacon.h`
**Path:** `beacon.h`

**Imported by:** `COFFLoader3.c`, `beacon.c`, `blister_loader.c`, `calc.c`, `etw.c`

**Macros:**
- `BEACON_H` (line 21) `#define BEACON_H`
- `CALLBACK_OUTPUT` (line 41) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 42) `#define CALLBACK_ERROR`

**Structs:**
- `datap` (line 25)

#### `beacon.h`
**Path:** `bof/blister_loader/beacon.h`

**Macros:**
- `BEACON_H` (line 21) `#define BEACON_H`
- `CALLBACK_OUTPUT` (line 41) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 42) `#define CALLBACK_ERROR`

**Structs:**
- `datap` (line 25)

#### `beacon.h`
**Path:** `bof/calc/beacon.h`

**Macros:**
- `BEACON_H` (line 21) `#define BEACON_H`
- `CALLBACK_OUTPUT` (line 41) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 42) `#define CALLBACK_ERROR`

**Structs:**
- `datap` (line 25)

#### `beacon.h`
**Path:** `bof/etw/beacon.h`

**Macros:**
- `BEACON_H` (line 21) `#define BEACON_H`
- `CALLBACK_OUTPUT` (line 41) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 42) `#define CALLBACK_ERROR`

**Structs:**
- `datap` (line 25)

#### `beacon.h`
**Path:** `bof/test/beacon.h`

**Macros:**
- `BEACON_H` (line 21) `#define BEACON_H`
- `CALLBACK_OUTPUT` (line 41) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 42) `#define CALLBACK_ERROR`

**Structs:**
- `datap` (line 25)

#### `beacon.h`
**Path:** `bof/whoami/beacon.h`

**Macros:**
- `BEACON_H` (line 21) `#define BEACON_H`
- `CALLBACK_OUTPUT` (line 41) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 42) `#define CALLBACK_ERROR`

**Structs:**
- `datap` (line 25)

#### `cJSON.h`
**Path:** `cJSON.h`

**Imported by:** `beacon.c`, `cJSON.c`

**Functions:**
- `sensitive` (line 249) `* case_sensitive determines if object keys are treated case sensitive (1) or case insensitive (0) */ CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_bo`

**Macros:**
- `cJSON__h` (line 24) `#define cJSON__h`
- `__WINDOWS__` (line 32) `#define __WINDOWS__`
- `CJSON_CDECL` (line 44) `#define CJSON_CDECL`
- `CJSON_STDCALL` (line 45) `#define CJSON_STDCALL`
- `CJSON_EXPORT_SYMBOLS` (line 49) `#define CJSON_EXPORT_SYMBOLS`
- `CJSON_PUBLIC` (line 53) `#define CJSON_PUBLIC(type)`
- `CJSON_PUBLIC` (line 55) `#define CJSON_PUBLIC(type)`
- `CJSON_PUBLIC` (line 57) `#define CJSON_PUBLIC(type)`
- `CJSON_CDECL` (line 60) `#define CJSON_CDECL`
- `CJSON_STDCALL` (line 61) `#define CJSON_STDCALL`
- `CJSON_PUBLIC` (line 64) `#define CJSON_PUBLIC(type)`
- `CJSON_PUBLIC` (line 66) `#define CJSON_PUBLIC(type)`
- `CJSON_VERSION_MAJOR` (line 71) `#define CJSON_VERSION_MAJOR`
- `CJSON_VERSION_MINOR` (line 72) `#define CJSON_VERSION_MINOR`
- `CJSON_VERSION_PATCH` (line 73) `#define CJSON_VERSION_PATCH`
- `cJSON_Invalid` (line 78) `#define cJSON_Invalid`
- `cJSON_False` (line 79) `#define cJSON_False`
- `cJSON_True` (line 80) `#define cJSON_True`
- `cJSON_NULL` (line 81) `#define cJSON_NULL`
- `cJSON_Number` (line 82) `#define cJSON_Number`
- `cJSON_String` (line 83) `#define cJSON_String`
- `cJSON_Array` (line 84) `#define cJSON_Array`
- `cJSON_Object` (line 85) `#define cJSON_Object`
- `cJSON_Raw` (line 86) `#define cJSON_Raw`
- `cJSON_IsReference` (line 88) `#define cJSON_IsReference`
- `cJSON_StringIsConst` (line 89) `#define cJSON_StringIsConst`
- `CJSON_NESTING_LIMIT` (line 126) `#define CJSON_NESTING_LIMIT`
- `CJSON_CIRCULAR_LIMIT` (line 132) `#define CJSON_CIRCULAR_LIMIT`
- `cJSON_SetIntValue` (line 270) `#define cJSON_SetIntValue(object, number)`
- `cJSON_SetNumberValue` (line 273) `#define cJSON_SetNumberValue(object, number)`
- `cJSON_SetBoolValue` (line 278) `#define cJSON_SetBoolValue(object, boolValue)`
- `cJSON_ArrayForEach` (line 285) `#define cJSON_ArrayForEach(element, array)`

**Structs:**
- `cJSON` (line 92) - *#define cJSON_Invalid (0) #define cJSON_False  (1 << 0) #define cJSON_True   (1 << 1) #define cJSON_NULL   (1 << 2) #define cJSON_Number (1 << 3) #define cJSON_String (1 << 4) #define cJSON_Array  (1 << 5) #define cJSON_Object (1 << 6) #define cJSON_Raw    (1 << 7) /* raw json #define cJSON_IsReference 256 #define cJSON_StringIsConst 512 /* The cJSON structure:*
- `cJSON_Hooks` (line 114)

**Type_Aliases:**
- `cJSON_bool` (line 120) `typedef int cJSON_bool;`

**Variables:**
- `next` (line 27) `extern "C" { #endif #if !defined(__WINDOWS__) && (defined(WIN32) || defined(WIN64) || defined(_MSC_VER) || defined(_WIN32)) #define __WINDOWS__ #endif #ifdef __WINDOWS__ /* When compiling for windows,` - *ifdef __cplusplus*

#### `compat.h`
**Path:** `lb2/common/compat.h`
**File Doc:** *This file serves to solve compatibility issues between different*

**Functions:**
- `__attribute__` (line 13) `typedef float __m256_u __attribute__ ((__vector_size__ (32), __may_alias__, __aligned__ (1)));` - *This file serves to solve compatibility issues between different versions of compilers.  This file is allowed to use #ifdefs and toggle things by compiler versions.  From https://github.com/gcc-mirror/gcc/blob/af73a8b2027d9ab64944d7dbbb48e207d7790ce6/gcc/config/i386/avxintrin.h#L62-L71 /* Unaligned versions of the vector types define UNALIGNED_VECTOR_POLYFILL_GCC \*

**Macros:**
- `PQCLEAN_COMMON_COMPAT_H` (line 2) `#define PQCLEAN_COMMON_COMPAT_H`
- `UNALIGNED_VECTOR_POLYFILL_GCC` (line 12) `#define UNALIGNED_VECTOR_POLYFILL_GCC`
- `__m256_u` (line 34) `#define __m256_u`
- `__m256d_u` (line 35) `#define __m256d_u`
- `__m256i_u` (line 36) `#define __m256i_u`
- `PQCLEAN_VLA` (line 52) `# define PQCLEAN_VLA(__t,__x,__s)`
- `PQCLEAN_VLA` (line 54) `# define PQCLEAN_VLA(__t,__x,__s)`
- `PQCLEAN_PREVENT_BRANCH_HACK` (line 68) `# define PQCLEAN_PREVENT_BRANCH_HACK(b)`
- `PQCLEAN_PREVENT_BRANCH_HACK` (line 70) `# define PQCLEAN_PREVENT_BRANCH_HACK(b)`

#### `fips202.h`
**Path:** `lb2/common/fips202.h`
**File Doc:** *Context for incremental API*

**Functions:**
- `shake128_absorb` (line 56) `void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);` - *Initialize the state and absorb the provided input.  This function does not support being called multiple times with the same state.*
- `shake128_squeezeblocks` (line 61) `void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times*
- `shake128_ctx_release` (line 63) `void shake128_ctx_release(shake128ctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state); /* Free the state*
- `shake128_ctx_clone` (line 65) `void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state); /* Free the state void shake128_ctx_release(shake128ctx *state); /* Copy the state.*
- `shake128_inc_init` (line 68) `void shake128_inc_init(shake128incctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state); /* Free the state void shake128_ctx_release(shake128ctx *state); /* Copy the state. void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src); /* Initialize incremental hashing API*
- `shake128_inc_absorb` (line 73) `void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);` - *Absorb more information into the XOF.  Can be called multiple times.*
- `shake128_inc_finalize` (line 75) `void shake128_inc_finalize(shake128incctx *state);` - *Absorb more information into the XOF.  Can be called multiple times.  void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen); /* Finalize the XOF for squeezing*
- `shake128_inc_squeeze` (line 80) `void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times*
- `shake128_inc_ctx_clone` (line 82) `void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state); /* Copy the context of the SHAKE128 XOF*
- `shake128_inc_ctx_release` (line 84) `void shake128_inc_ctx_release(shake128incctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state); /* Copy the context of the SHAKE128 XOF void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src); /* Free the context of the SHAKE128 XOF*
- `shake256_absorb` (line 91) `void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen);` - *Initialize the state and absorb the provided input.  This function does not support being called multiple times with the same state.*
- `shake256_squeezeblocks` (line 96) `void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times*
- `shake256_ctx_release` (line 98) `void shake256_ctx_release(shake256ctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF*
- `shake256_ctx_clone` (line 100) `void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF void shake256_ctx_release(shake256ctx *state); /* Copy the context held by this XOF*
- `shake256_inc_init` (line 103) `void shake256_inc_init(shake256incctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF void shake256_ctx_release(shake256ctx *state); /* Copy the context held by this XOF void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src); /* Initialize incremental hashing API*
- `shake256_inc_absorb` (line 104) `void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen);`
- `shake256_inc_finalize` (line 106) `void shake256_inc_finalize(shake256incctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state); /* Free the context held by this XOF void shake256_ctx_release(shake256ctx *state); /* Copy the context held by this XOF void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src); /* Initialize incremental hashing API void shake256_inc_init(shake256incctx *state); void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen); /* Prepares for squeeze phase*
- `shake256_inc_squeeze` (line 111) `void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times*
- `shake256_inc_ctx_clone` (line 113) `void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state*
- `shake256_inc_ctx_release` (line 115) `void shake256_inc_ctx_release(shake256incctx *state);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state*
- `shake128` (line 118) `void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);` - *Squeeze output out of the sponge.  Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call*
- `shake256` (line 122) `void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);` - *Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state); /* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call*
- `sha3_256_inc_init` (line 126) `void sha3_256_inc_init(sha3_256incctx *state);` - */* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state*
- `sha3_256_inc_absorb` (line 128) `void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen);` - */* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3*
- `sha3_256_inc_finalize` (line 130) `void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state);` - */* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state`*
- `sha3_256_inc_ctx_clone` (line 132) `void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src);` - *void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context*
- `sha3_256_inc_ctx_release` (line 134) `void sha3_256_inc_ctx_release(sha3_256incctx *state);` - */* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used*
- `sha3_256` (line 136) `void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);`
- `sha3_384_inc_init` (line 139) `void sha3_384_inc_init(sha3_384incctx *state);` - */* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state*
- `sha3_384_inc_absorb` (line 141) `void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen);` - */* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3*
- `sha3_384_inc_finalize` (line 143) `void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state);` - */* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state); /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state`*
- `sha3_384_inc_ctx_clone` (line 145) `void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src);` - */* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context*
- `sha3_384_inc_ctx_release` (line 147) `void sha3_384_inc_ctx_release(sha3_384incctx *state);` - */* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state); void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used*
- `sha3_384` (line 150) `void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen);` - *void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop*
- `sha3_512_inc_init` (line 153) `void sha3_512_inc_init(sha3_512incctx *state);` - *void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state*
- `sha3_512_inc_absorb` (line 155) `void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen);` - *void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3*
- `sha3_512_inc_finalize` (line 157) `void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state);` - *void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state`*
- `sha3_512_inc_ctx_clone` (line 159) `void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src);` - *void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state); /* Copy the context*
- `sha3_512_inc_ctx_release` (line 161) `void sha3_512_inc_ctx_release(sha3_512incctx *state);` - *void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state); /* Copy the context void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src); /* Release the state, don't use if `_finalize` has been used*
- `sha3_512` (line 164) `void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen);` - *void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void sha3_512_inc_init(sha3_512incctx *state); /* Absorb blocks into SHA3 void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the function and free `state` void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state); /* Copy the context void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src); /* Release the state, don't use if `_finalize` has been used void sha3_512_inc_ctx_release(sha3_512incctx *state); /* One-stop SHA3-512 shop*

**Macros:**
- `FIPS202_H` (line 2) `#define FIPS202_H`
- `SHAKE128_RATE` (line 7) `#define SHAKE128_RATE`
- `SHAKE256_RATE` (line 8) `#define SHAKE256_RATE`
- `SHA3_256_RATE` (line 9) `#define SHA3_256_RATE`
- `SHA3_384_RATE` (line 10) `#define SHA3_384_RATE`
- `SHA3_512_RATE` (line 11) `#define SHA3_512_RATE`
- `PQC_SHAKEINCCTX_BYTES` (line 13) `#define PQC_SHAKEINCCTX_BYTES`
- `PQC_SHAKECTX_BYTES` (line 14) `#define PQC_SHAKECTX_BYTES`

**Structs:**
- `shake128incctx` (line 17) - *Context for incremental API*
- `shake128ctx` (line 22) - *Context for non-incremental API*
- `shake256incctx` (line 27) - *Context for incremental API*
- `shake256ctx` (line 32) - *Context for non-incremental API*
- `sha3_256incctx` (line 37) - *Context for incremental API*
- `sha3_384incctx` (line 42) - *Context for incremental API*
- `sha3_512incctx` (line 47) - *Context for incremental API*

#### `randombytes.h`
**Path:** `lb2/common/randombytes.h`

**Functions:**
- `randombytes` (line 21) `int randombytes(uint8_t *output, size_t n);` - *Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes*

**Macros:**
- `PQCLEAN_RANDOMBYTES_H` (line 2) `#define PQCLEAN_RANDOMBYTES_H`
- `randombytes` (line 20) `#define randombytes`

#### `sha2.h`
**Path:** `lb2/common/sha2.h`
**File Doc:** *The incremental API allows hashing of individual input blocks; these blocks*

**Functions:**
- `sha224_inc_init` (line 40) `void sha224_inc_init(sha224ctx *state);` - *Initialize the incremental hashing API.  Can't be called multiple times.*
- `sha224_inc_ctx_clone` (line 45) `void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein);` - *Copy the hashing state*
- `sha224_inc_blocks` (line 50) `void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks);` - *Absorb blocks*
- `sha224_inc_finalize` (line 59) `void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen);` - *Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha224ctx.  If not calling this function, call `sha224_inc_ctx_release`*
- `sha224_inc_ctx_release` (line 64) `void sha224_inc_ctx_release(sha224ctx *state);` - *Destroy the state. Make sure to use this, as this API may not always be stack-based.*
- `sha224` (line 69) `void sha224(uint8_t *out, const uint8_t *in, size_t inlen);` - *All-in-one sha224 function*
- `sha256_inc_init` (line 76) `void sha256_inc_init(sha256ctx *state);` - *Initialize the incremental hashing API*
- `sha256_inc_ctx_clone` (line 81) `void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein);` - *Copy the hashing state*
- `sha256_inc_blocks` (line 86) `void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks);` - *Absorb blocks*
- `sha256_inc_finalize` (line 93) `void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen);` - *Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha256ctx.*
- `sha256_inc_ctx_release` (line 98) `void sha256_inc_ctx_release(sha256ctx *state);` - *Destroy the state. Make sure to use this, as this API may not always be stack-based.*
- `sha256` (line 103) `void sha256(uint8_t *out, const uint8_t *in, size_t inlen);` - *All-in-one sha256 function*
- `sha384_inc_init` (line 110) `void sha384_inc_init(sha384ctx *state);` - *Initialize the incremental hashing API*
- `sha384_inc_ctx_clone` (line 115) `void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein);` - *Copy the hashing state*
- `sha384_inc_blocks` (line 120) `void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks);` - *Absorb blocks*
- `sha384_inc_finalize` (line 127) `void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen);` - *Finalize and obtain the digest.  If applicable, this function will free the memory associated with the sha384ctx.*
- `sha384_inc_ctx_release` (line 132) `void sha384_inc_ctx_release(sha384ctx *state);` - *Destroy the state. Make sure to use this if not calling finalize, as this API may not always be stack-based.*
- `sha384` (line 137) `void sha384(uint8_t *out, const uint8_t *in, size_t inlen);` - *All-in-one sha384 function*
- `sha512_inc_init` (line 144) `void sha512_inc_init(sha512ctx *state);` - *Initialize the incremental hashing API*
- `sha512_inc_ctx_clone` (line 149) `void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein);` - *Copy the hashing state*
- `sha512_inc_blocks` (line 154) `void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks);` - *Absorb blocks*
- `sha512_inc_finalize` (line 161) `void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen);` - *Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha512ctx.*
- `sha512_inc_ctx_release` (line 166) `void sha512_inc_ctx_release(sha512ctx *state);` - *Destroy the state. Make sure to use this if not calling finalize, as this API may not always be stack-based.*
- `sha512` (line 171) `void sha512(uint8_t *out, const uint8_t *in, size_t inlen);` - *All-in-one sha512 function*

**Macros:**
- `SHA2_H` (line 2) `#define SHA2_H`
- `PQC_SHA256CTX_BYTES` (line 11) `#define PQC_SHA256CTX_BYTES`
- `PQC_SHA512CTX_BYTES` (line 22) `#define PQC_SHA512CTX_BYTES`

**Structs:**
- `sha224ctx` (line 13) - *The incremental API allows hashing of individual input blocks; these blocks must be exactly 64 bytes each. Use the 'finalize' functions for any remaining bytes (possibly over 64). #define PQC_SHA256CTX_BYTES 40 /* Structure for the incremental API*
- `sha256ctx` (line 18) - *The incremental API allows hashing of individual input blocks; these blocks must be exactly 64 bytes each. Use the 'finalize' functions for any remaining bytes (possibly over 64). #define PQC_SHA256CTX_BYTES 40 /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha224ctx; /* Structure for the incremental API*
- `sha384ctx` (line 24) - *#define PQC_SHA256CTX_BYTES 40 /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha224ctx; /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha256ctx; #define PQC_SHA512CTX_BYTES 72 /* Structure for the incremental API*
- `sha512ctx` (line 29) - *} sha224ctx; /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha256ctx; #define PQC_SHA512CTX_BYTES 72 /* Structure for the incremental API typedef struct { uint8_t *ctx; } sha384ctx; /* Structure for the incremental API*

#### `lb2.h`
**Path:** `lb2/lb2.h`

**Functions:**
- `lb2_client_init` (line 51) `int lb2_client_init(lb2_client_t *client);`
- `lb2_client_hello` (line 52) `int lb2_client_hello(lb2_client_t *client, const char **out, size_t *out_len);`
- `lb2_client_finish` (line 53) `int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len, const uint8_t pinned_server_pub[32], lb2_session_keys_t *keys);`
- `lb2_seal` (line 55) `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *`
- `lb2_open` (line 59) `int lb2_open(const lb2_session_keys_t *keys, int direction, const uint8_t *frame, size_t frame_len, const uint8_t *aad, size_t aad_len, lb2_replay_t *replay, uint8_t *out, size_t out_cap, size_t *out_`
- `lb2_replay_init` (line 64) `void lb2_replay_init(lb2_replay_t *replay);`
- `lb2_random_counter` (line 65) `uint64_t lb2_random_counter(void);`
- `lb2_json_field` (line 66) `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len);`
- `lb2_session_id_valid` (line 67) `int lb2_session_id_valid(const char *id, size_t len);`
- `lb2_ratchet_for_session` (line 87) `int lb2_ratchet_for_session(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);`
- `lb2_ratchet_init` (line 88) `int lb2_ratchet_init(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);`
- `lb2_ratchet_advance` (line 89) `int lb2_ratchet_advance(lb2_ratchet_t *ratchet);`
- `lb2_ratchet_seal` (line 90) `int lb2_ratchet_seal(lb2_ratchet_t *ratchet, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uint64_t *epoch_out, uin`
- `lb2_ratchet_open` (line 94) `int lb2_ratchet_open(lb2_ratchet_t *ratchet, uint64_t epoch, uint64_t counter, const uint8_t *blob, size_t blob_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len);`
- `lb2_ratchet_seal_frame` (line 98) `int lb2_ratchet_seal_frame(lb2_ratchet_t *ratchet, int direction, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uin`
- `lb2_ratchet_open_frame` (line 103) `int lb2_ratchet_open_frame(lb2_ratchet_t *ratchet, int expected_direction, const uint8_t *frame, size_t frame_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len);`
- `lb2_server_identity_from_private` (line 107) `int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32]);`
- `lb2_server_identity_generate` (line 108) `int lb2_server_identity_generate(lb2_server_identity_t *identity);`

**Macros:**
- `LB2_H` (line 2) `#define LB2_H`
- `LB2_PROTOCOL_ID` (line 5) `#define LB2_PROTOCOL_ID`
- `LB2_KEM_SUITE` (line 6) `#define LB2_KEM_SUITE`
- `LB2_VERSION` (line 7) `#define LB2_VERSION`
- `LB2_MAGIC` (line 8) `#define LB2_MAGIC`
- `LB2_HEADER_BYTES` (line 9) `#define LB2_HEADER_BYTES`
- `LB2_TAG_BYTES` (line 10) `#define LB2_TAG_BYTES`
- `LB2_KEY_BYTES` (line 11) `#define LB2_KEY_BYTES`
- `LB2_MLKEM_PK_BYTES` (line 12) `#define LB2_MLKEM_PK_BYTES`
- `LB2_MLKEM_SK_BYTES` (line 13) `#define LB2_MLKEM_SK_BYTES`
- `LB2_MLKEM_CT_BYTES` (line 14) `#define LB2_MLKEM_CT_BYTES`
- `LB2_REPLAY_WINDOW` (line 15) `#define LB2_REPLAY_WINDOW`
- `LB2_MAX_FRAME` (line 16) `#define LB2_MAX_FRAME`
- `LB2_RATCHET_MAX_SKIPPED` (line 17) `#define LB2_RATCHET_MAX_SKIPPED`
- `LB2_RATCHET_ADVANCE_MESSAGES` (line 18) `#define LB2_RATCHET_ADVANCE_MESSAGES`
- `LB2_RATCHET_FRAME_MAGIC` (line 19) `#define LB2_RATCHET_FRAME_MAGIC`
- `LB2_RATCHET_FRAME_VERSION` (line 20) `#define LB2_RATCHET_FRAME_VERSION`
- `LB2_RATCHET_FRAME_HEADER_BYTES` (line 21) `#define LB2_RATCHET_FRAME_HEADER_BYTES`

**Structs:**
- `lb2_session_keys_t` (line 23)
- `lb2_server_identity_t` (line 29)
- `lb2_client_t` (line 34)
- `lb2_replay_t` (line 45)
- `lb2_ratchet_skipped_t` (line 69)
- `lb2_ratchet_t` (line 75)

#### `api.h`
**Path:** `lb2/mlkem/api.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (line 12) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (line 14) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (line 16) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_API_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_API_H`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` (line 6) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` (line 7) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` (line 8) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` (line 9) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` (line 10) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME`

#### `cbd.h`
**Path:** `lb2/mlkem/cbd.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (line 7) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (line 9) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_CBD_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_CBD_H`

#### `indcpa.h`
**Path:** `lb2/mlkem/indcpa.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_gen_matrix` (line 7) `void PQCLEAN_MLKEM768_CLEAN_gen_matrix(polyvec *a, const uint8_t seed[KYBER_SYMBYTES], int transposed);`
- `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` (line 9) `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES], const uint8_t coins[KYBER_SYMBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` (line 13) `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], const uint8_t coins[KYBER_SYMBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` (line 18) `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES]);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_INDCPA_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_INDCPA_H`

#### `kem.h`
**Path:** `lb2/mlkem/kem.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` (line 13) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (line 15) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` (line 17) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (line 19) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (line 21) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_KEM_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_KEM_H`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` (line 6) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` (line 7) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` (line 8) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` (line 9) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES`
- `PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` (line 11) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME`

#### `ntt.h`
**Path:** `lb2/mlkem/ntt.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_ntt` (line 8) `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256]);`
- `PQCLEAN_MLKEM768_CLEAN_invntt` (line 10) `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256]);`
- `PQCLEAN_MLKEM768_CLEAN_basemul` (line 12) `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_NTT_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_NTT_H`

**Variables:**
- `PQCLEAN_MLKEM768_CLEAN_zetas` (line 6) `extern const int16_t PQCLEAN_MLKEM768_CLEAN_zetas[128];`

#### `params.h`
**Path:** `lb2/mlkem/params.h`
**File Doc:** *Don't change parameters below this line*

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_PARAMS_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_PARAMS_H`
- `KYBER_N` (line 10) `#define KYBER_N`
- `KYBER_Q` (line 11) `#define KYBER_Q`
- `KYBER_SYMBYTES` (line 13) `#define KYBER_SYMBYTES`
- `KYBER_SSBYTES` (line 14) `#define KYBER_SSBYTES`
- `KYBER_POLYBYTES` (line 16) `#define KYBER_POLYBYTES`
- `KYBER_POLYVECBYTES` (line 17) `#define KYBER_POLYVECBYTES`
- `KYBER_K` (line 19) `#define KYBER_K`
- `KYBER_ETA1` (line 20) `#define KYBER_ETA1`
- `KYBER_POLYCOMPRESSEDBYTES` (line 21) `#define KYBER_POLYCOMPRESSEDBYTES`
- `KYBER_POLYVECCOMPRESSEDBYTES` (line 22) `#define KYBER_POLYVECCOMPRESSEDBYTES`
- `KYBER_ETA2` (line 24) `#define KYBER_ETA2`
- `KYBER_INDCPA_MSGBYTES` (line 26) `#define KYBER_INDCPA_MSGBYTES`
- `KYBER_INDCPA_PUBLICKEYBYTES` (line 27) `#define KYBER_INDCPA_PUBLICKEYBYTES`
- `KYBER_INDCPA_SECRETKEYBYTES` (line 28) `#define KYBER_INDCPA_SECRETKEYBYTES`
- `KYBER_INDCPA_BYTES` (line 29) `#define KYBER_INDCPA_BYTES`
- `KYBER_PUBLICKEYBYTES` (line 31) `#define KYBER_PUBLICKEYBYTES`
- `KYBER_SECRETKEYBYTES` (line 33) `#define KYBER_SECRETKEYBYTES`
- `KYBER_CIPHERTEXTBYTES` (line 34) `#define KYBER_CIPHERTEXTBYTES`

#### `poly.h`
**Path:** `lb2/mlkem/poly.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_poly_compress` (line 14) `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a);`
- `PQCLEAN_MLKEM768_CLEAN_poly_decompress` (line 15) `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` (line 17) `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a);`
- `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` (line 18) `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` (line 20) `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` (line 21) `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a);`
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` (line 23) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);`
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` (line 25) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);`
- `PQCLEAN_MLKEM768_CLEAN_poly_ntt` (line 27) `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` (line 28) `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` (line 29) `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b);`
- `PQCLEAN_MLKEM768_CLEAN_poly_tomont` (line 30) `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_reduce` (line 32) `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_add` (line 34) `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b);`
- `PQCLEAN_MLKEM768_CLEAN_poly_sub` (line 35) `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_POLY_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_POLY_H`

**Structs:**
- `poly` (line 10) - *Elements of R_q = Z_q[X]/(X^n + 1). Represents polynomial coeffs[0] + X*coeffs[1] + X^2*coeffs[2] + ... + X^{n-1}*coeffs[n-1]*

#### `polyvec.h`
**Path:** `lb2/mlkem/polyvec.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` (line 11) `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` (line 12) `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` (line 14) `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` (line 15) `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` (line 17) `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` (line 18) `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` (line 20) `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` (line 22) `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_add` (line 24) `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_POLYVEC_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_POLYVEC_H`

**Structs:**
- `polyvec` (line 7)

#### `reduce.h`
**Path:** `lb2/mlkem/reduce.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` (line 9) `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a);`
- `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` (line 11) `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_REDUCE_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_REDUCE_H`
- `MONT` (line 6) `#define MONT`
- `QINV` (line 7) `#define QINV`

#### `symmetric.h`
**Path:** `lb2/mlkem/symmetric.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` (line 11) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *s, const uint8_t seed[KYBER_SYMBYTES], uint8_t x, uint8_t y);`
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` (line 16) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES], uint8_t nonce);`
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` (line 18) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES], const uint8_t input[KYBER_CIPHERTEXTBYTES]);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H`
- `XOF_BLOCKBYTES` (line 20) `#define XOF_BLOCKBYTES`
- `hash_h` (line 22) `#define hash_h(OUT, IN, INBYTES)`
- `hash_g` (line 23) `#define hash_g(OUT, IN, INBYTES)`
- `xof_absorb` (line 24) `#define xof_absorb(STATE, SEED, X, Y)`
- `xof_squeezeblocks` (line 25) `#define xof_squeezeblocks(OUT, OUTBLOCKS, STATE)`
- `xof_ctx_release` (line 26) `#define xof_ctx_release(STATE)`
- `prf` (line 27) `#define prf(OUT, OUTBYTES, KEY, NONCE)`
- `rkprf` (line 28) `#define rkprf(OUT, KEY, INPUT)`

**Type_Aliases:**
- `xof_state` (line 7) `typedef shake128ctx xof_state;` - *ifndef PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H include "fips202.h" include "params.h" include <stddef.h> include <stdint.h>*

#### `verify.h`
**Path:** `lb2/mlkem/verify.h`

**Functions:**
- `PQCLEAN_MLKEM768_CLEAN_verify` (line 7) `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len);`
- `PQCLEAN_MLKEM768_CLEAN_cmov` (line 9) `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);`
- `PQCLEAN_MLKEM768_CLEAN_cmov_int16` (line 11) `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b);`

**Macros:**
- `PQCLEAN_MLKEM768_CLEAN_VERIFY_H` (line 2) `#define PQCLEAN_MLKEM768_CLEAN_VERIFY_H`

### PY (3 files)

#### `app.py`
**Path:** `app.py`
**File Doc:** *This file is part of Black Basalt Beacon.  Black Basalt Beacon is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.  Black Basalt Beacon is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more details.  You should have received a copy of the GNU General Public License along with Black Basalt Beacon.  If not, see <https://www.gnu.org/licenses/>.  Copyright (c) LazyOwn RedTeam 2025. All rights reserved.*

*No symbols extracted*

#### `generate_hashs.py`
**Path:** `generate_hashs.py`
**File Doc:** *BOF Bindings Generator for Cobalt Strike Author: Gris Iscomeback Email: grisiscomeback@gmail.com Creation Date: 13/08/2024 License: AGPL v3  Generates: - COFFLoader3.c: full COFF loader with DJB2 hash table - bof_test.c: ready-to-compile BOF with all imports and example*

**Functions:**
- `djb2` (line 23) `def djb2(s)`
- `generate_coff_loader` (line 223) `def generate_coff_loader()`
- `generate_bof_test` (line 491) `def generate_bof_test()`
- `main` (line 553) `def main()`

#### `render_template.py`
**Path:** `render_template.py`
**File Doc:** *Render a beacon C template with explicit environment values.*

**Functions:**
- `render` (line 17) `def render(template, environ)` - *Render one template, failing closed on unresolved variables.*
- `main` (line 39) `def main(argv)` - *Render template path argv[1] to argv[2] using the process environment.*
- `braced` (line 22) `def braced(match)`
- `variable` (line 29) `def variable(match)`

### SH (7 files)

#### `gen_beacon.sh`
**Path:** `gen_beacon.sh`
**File Doc:** *=== beacon-GEN v1.2 ===*

**Functions:**
- `show_help` (line 47) - *=== FUNCIONES ===*
- `xor_string` (line 242) - *=== XOR STRING TO BYTES ===*
- `crc32` (line 320)

#### `gen_dll.sh`
**Path:** `gen_dll.sh`
**File Doc:** *1. Generar DLL*

*No symbols extracted*

#### `gen_dll_rev.sh`
**Path:** `gen_dll_rev.sh`
**File Doc:** *=== DEFAULT CONFIGURATION ===*

**Functions:**
- `usage` (line 12) - *=== USAGE ===*

#### `gen_dll_ss.sh`
**Path:** `gen_dll_ss.sh`
**File Doc:** *=== DEFAULT CONFIGURATION ===*

**Functions:**
- `usage` (line 10) - *=== USAGE ===*

#### `gen_key.sh`
**Path:** `gen_key.sh`
**File Doc:** *=== DEFAULT CONFIGURATION ===*

**Functions:**
- `usage` (line 10) - *=== USAGE ===*

#### `gen_module.sh`
**Path:** `gen_module.sh`
**File Doc:** *=== gen_cmd_dll.sh v1.0 === Generates DLL and obfuscated shellcode to run a command Usage: ./gen_cmd_dll.sh --cmd "powershell..." [--key 0x33] [--output payload]*

**Functions:**
- `show_help` (line 18) - *=== FUNCTIONS ===*
- `xor_obfuscate` (line 35) - *Function to obfuscate binary with XOR and convert to \x..*

#### `install.sh`
**Path:** `install.sh`

*No symbols extracted*
