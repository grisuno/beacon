# Polyglot Codebase Knowledge Graph

> Generated offline by **readmenator**. 44 files, 1023 symbols, 114 imports. Supports C, C++, Python, Go, Rust, JS/TS, Java, C#, Shell, PHP, Dart, GDScript, Nim, ASM, Ruby, Swift, Kotlin, Scala, Lua, Elixir.
> No LLMs. No tokens. Pure static analysis. See more [here](https://github.com/grisuno/ReadMenator)

**Start here:** Statistics Dashboard for scope, God Nodes for blast radius, Architecture Reference for per-file API. Agents: prefer `readmenator-agent/INDEX.md` + `SYMBOLS.md`.

**Wiki:** prefer `readmenator-wiki/index.md` for progressive disclosure: one synthesis page per community, `connections.json` with EXTRACTED vs INFERRED confidence, `queries.md` log, `REPORT.md` audit.

**Confidence:** EXTRACTED = parsed from source, INFERRED = heuristic bridge, AMBIGUOUS = reported, never hidden. See `readmenator-wiki/REPORT.md`.

**Total Files Parsed:** 44 | **Total Symbols Extracted:** 1023 | **Total Imports:** 114
 | **Resolved Imports:** 26

<!-- ranking_model: v1.0 | weights: {ppr:0.45,auth:0.2,test:0.15,doc:0.1,fresh:0.1} | alpha:0.85 | commit:d2a4aaa | date:2026-07-18 -->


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
    - [C (26 files)](#c-26-files)
    - [H (9 files)](#h-9-files)
    - [PY (2 files)](#py-2-files)
    - [SH (7 files)](#sh-7-files)

---

## Statistics Dashboard

| Metric | Value |
|--------|-------|
| Total Files | 44 |
| Total Symbols | 1023 |
| Total Imports | 114 |
| Call Edges | 58 |
| Inheritance Edges | 0 |
| Languages | 4 |
| Avg Symbols/File | 23.2 |
| Avg Imports/File | 2.6 |
| Resolved Imports | 26 |

### Top Files by Import Count (Fan-Out)

| File | Imports | Symbols | Language |
|------|---------|---------|----------|
| `beacon.c` | 28 | 214 | c |
| `cJSON.c` | 9 | 125 | c |
| `COFFLoader3.c` | 6 | 259 | c |
| `generate_hashs.py` | 6 | 4 | py |
| `stub.c` | 6 | 31 | c |
| `disablelog.c` | 5 | 9 | c |
| `scan_shellcode.c` | 3 | 9 | c |
| `vncrelay.c` | 3 | 8 | c |
| `aes.c` | 2 | 43 | c |
| `aes.h` | 2 | 21 | h |

### Top Files by Imported-By Count (Fan-In)

| File | Imported By | Symbols | Language |
|------|-------------|---------|----------|
| `beacon.h` | 21 | 4 | h |
| `aes.h` | 2 | 21 | h |
| `cJSON.h` | 2 | 37 | h |
| `COFFLoader.h` | 1 | 1 | h |

---

## Architectural Layers

Auto-detected from path patterns, naming conventions, and imported frameworks.

| Layer | Files |
|-------|-------|
| utility | 26 |
| testing | 18 |

### utility

- `COFFLoader.h` (h, 1 symbols)
- `COFFLoader3.c` (c, 259 symbols)
- `aes.c` (c, 43 symbols)
- `aes.h` (h, 21 symbols)
- `app.py` (py, 0 symbols)
- `beacon.c` (c, 214 symbols)
- `beacon.h` (h, 4 symbols)
- `beacon.h` (h, 4 symbols)
- `blister_loader.c` (c, 16 symbols)
- `beacon.h` (h, 4 symbols)
- `calc.c` (c, 6 symbols)
- `desktop_vnc.c` (c, 67 symbols)
- `beacon.h` (h, 4 symbols)
- `etw.c` (c, 5 symbols)
- `beacon.h` (h, 4 symbols)
- *... and 11 more*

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

---

## Architecture Overview

4 components stacked in 2 dependency tiers (weighted Eades-Lin-Smyth ordering: arrows point from dependent to dependency, top to bottom). Labels are import counts, thick arrows the top quartile; 0 transitively implied edges are omitted. Dashed red arrows are upward dependencies: the smallest set of imports that closes every cycle and breaks the layering. Cyan components hold entry points. Interactive version: `readmenator-apidocs/index.html#/flows`.

```mermaid
flowchart TB
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    subgraph lane_0["Tier 1 - entry / orchestration"]
        direction LR
        n_d_bof["bof<br/>1 files, 67 symbols<br/>Core / utility"]:::default
        n_d__root_["(root)<br/>9 files, 12 symbols<br/>Core / utility"]:::entry
        n_c1["root<br/>6 files, 441 symbols<br/>Core / utility"]:::default
    end
    subgraph lane_1["Tier 2 - foundation"]
        direction LR
        n_c0["bof/test<br/>10 files, 311 symbols<br/>Core / utility"]:::default
    end
    n_c1 -->|"1"| n_c0
    n_d_bof ~~~ n_c0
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

`stub.c:328`, score 11: `main` in a compiled-language file; entry-style name `main`.

Call tree:

```mermaid
flowchart LR
    classDef default fill:#111827,stroke:#38bdf8,color:#e5e7eb;
    classDef entry fill:#0e7490,stroke:#22d3ee,color:#ecfeff,stroke-width:2px;
    n_stub_c__main["stub.main<br/>=== MAIN ===<br/>stub.c:328"]:::entry
    n_stub_c__anti_analysis["stub.anti_analysis<br/>stub.c:168"]:::default
    n_stub_c__aa_flag["stub.aa_flag<br/>stub.c:158"]:::default
    n_stub_c__download_payload["stub.download_payload<br/>=== DESCARGA === WinHttp (not WinInet): WinIn...<br/>stub.c:244"]:::default
    n_stub_c__base64_decode["stub.base64_decode<br/>stub.c:234"]:::default
    n_stub_c__CryptStringToBinaryA["stub.CryptStringToBinaryA<br/>stub.c:238"]:::default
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
| 5 | `beacon.h` | 0.1278 | 0.1967 | 0.1967 | 0.00 | 0.00 |
| 6 | `app.py` | 0.1000 | 0.0000 | 0.0000 | 0.00 | 1.00 |
| 7 | `gen_beacon.sh` | 0.1000 | 0.0000 | 0.0000 | 0.00 | 1.00 |
| 8 | `gen_dll.sh` | 0.1000 | 0.0000 | 0.0000 | 0.00 | 1.00 |
| 9 | `beacon.h` | 0.0930 | 0.1431 | 0.1431 | 0.00 | 0.00 |
| 10 | `uacbypass.c` | 0.0726 | 0.0194 | 0.0194 | 0.00 | 0.60 |

---

## God Nodes

Most architecturally central files ranked by combined import/export degree and symbol richness.

| File | Score | Connections | PageRank |
|------|-------|-------------|----------|
| `beacon.h` | 42.4 | | 0.1967 |
| `beacon.h` | 30.4 | | 0.1431 |
| `beacon.c` | 29.4 | | 0.0000 |
| `COFFLoader3.c` | 27.9 | | 0.0000 |
| `cJSON.c` | 14.5 | | 0.0000 |
| `sock5.c` | 8.1 | | 0.0000 |
| `upload.c` | 8.1 | | 0.0000 |
| `cJSON.h` | 7.7 | | 0.0000 |
| `desktop_vnc.c` | 6.7 | | 0.0000 |
| `aes.c` | 6.3 | | 0.0000 |

---

## Community Analysis

Files grouped by import-based community detection. Cohesion measures how tightly connected each community is internally.

### bof/test (Cohesion: 0.97)

**26 files** in this community:

- `COFFLoader3.c` (c, 259 symbols)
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

### root (Cohesion: 0.83)

**6 files** in this community:

- `COFFLoader.h` (h, 1 symbols)
- `aes.c` (c, 43 symbols)
- `aes.h` (h, 21 symbols)
- `beacon.c` (c, 214 symbols)
- `cJSON.c` (c, 125 symbols)
- `cJSON.h` (h, 37 symbols)

---

## Surprising Connections

Files in different communities connected through 3+ indirect hops.

- `aes.c` <-> `beacon.h` (5 hops, across 2 communities)
- `aes.c` <-> `beacon.h` (5 hops, across 2 communities)
- `aes.c` <-> `beacon.h` (5 hops, across 2 communities)
- `aes.c` <-> `beacon.h` (5 hops, across 2 communities)
- `aes.c` <-> `beacon.h` (5 hops, across 2 communities)

---

## Suggested Questions

Auto-generated exploration prompts based on graph structure:

- What does beacon.h depend on, and what depends on it? (21 connections)
- What does beacon.h depend on, and what depends on it? (15 connections)
- What does beacon.c depend on, and what depends on it? (4 connections)
- How are the 26 files in 'bof/test' related to each other?
- Why are aes.c and beacon.h connected through 5 hops across 2 communities?

---

## Force-Graph Explorer

Heterogeneous explorer payload (files, communities, layers, externals) rendered with force-graph physics, stable family colors, log2 node sizing, and convex-hull community overlays. Open `readmenator-maps/graph-force.html` (linked from the maps gallery) or run `explorer`.

- Nodes: 86 (community: 2, external: 38, file: 44, layer: 2)
- Edges: 216

---

## Corpus Analytics

Attribution funnel and distributions for the explorer dashboard.

- Files: 44 | With symbols: 41 | Attributed: 32 | God nodes: 10 | Symbols: 1023

- Layer `utility`: 26 files
- Layer `testing`: 18 files

- Language `c`: 26 files
- Language `h`: 9 files
- Language `sh`: 7 files
- Language `py`: 2 files

---

## Hotspot Analysis

Files ranked by combined complexity (symbol count) and centrality (connection count). High-scoring files are architecturally critical and may need refactoring attention.

| File | Complexity | Centrality | Combined | Symbols | Connections |
|------|-----------|------------|----------|---------|-------------|
| `gen_dll_rev.sh` | 0.004 | 0.000 | 0.002 | 1 | 0 |
| `gen_dll_ss.sh` | 0.004 | 0.000 | 0.002 | 1 | 0 |
| `gen_key.sh` | 0.004 | 0.000 | 0.002 | 1 | 0 |
| `gen_module.sh` | 0.008 | 0.000 | 0.003 | 2 | 0 |
| `beacon.h` | 0.015 | 0.750 | 0.456 | 4 | 24 |
| `app.py` | 0.000 | 0.031 | 0.019 | 0 | 1 |
| `gen_beacon.sh` | 0.012 | 0.000 | 0.005 | 3 | 0 |
| `gen_dll.sh` | 0.000 | 0.000 | 0.000 | 0 | 0 |
| `beacon.h` | 0.015 | 0.500 | 0.306 | 4 | 16 |
| `uacbypass.c` | 0.019 | 0.094 | 0.064 | 5 | 3 |
| `beacon.c` | 0.826 | 1.000 | 0.930 | 214 | 32 |
| `COFFLoader3.c` | 1.000 | 0.219 | 0.531 | 259 | 7 |
| `cJSON.c` | 0.483 | 0.312 | 0.381 | 125 | 10 |
| `stub.c` | 0.120 | 0.188 | 0.160 | 31 | 6 |
| `cJSON.h` | 0.143 | 0.156 | 0.151 | 37 | 5 |

---

## Dataflow Analysis

Procedural intra-function dataflow findings (zero tokens, regex-based heuristics, all INFERRED). Each lead is grounded at file:line for manual review.

**18 findings** (DEAD_STORE: 5, UNCHECKED_ALLOC: 13).

| File | Function | Line | Kind | Variable | Description |
|------|----------|------|------|----------|-------------|
| `beacon.c` | `extract_shellcode` | 1977 | `UNCHECKED_ALLOC` | `sc` | Result of allocator stored in `sc` is never checked against NULL. |
| `beacon.c` | `ReverseShell` | 2101 | `UNCHECKED_ALLOC` | `s` | Result of allocator stored in `s` is never checked against NULL. |
| `beacon.c` | `tcp_probe_alive` | 2378 | `UNCHECKED_ALLOC` | `s` | Result of allocator stored in `s` is never checked against NULL. |
| `beacon.c` | `proxy_thread` | 2537 | `UNCHECKED_ALLOC` | `server` | Result of allocator stored in `server` is never checked against NULL. |
| `beacon.c` | `startProxy` | 2717 | `UNCHECKED_ALLOC` | `listenSock` | Result of allocator stored in `listenSock` is never checked against NULL. |
| `beacon.c` | `socks_client_thread` | 2979 | `UNCHECKED_ALLOC` | `server` | Result of allocator stored in `server` is never checked against NULL. |
| `beacon.c` | `startSocks` | 3062 | `UNCHECKED_ALLOC` | `listenSock` | Result of allocator stored in `listenSock` is never checked against NULL. |
| `beacon.c` | `executeUACBypass` | 4579 | `DEAD_STORE` | `maliciousCmd` | `maliciousCmd` assigned at line 4579 but never read afterwards. |
| `beacon.c` | `scanPort` | 4630 | `UNCHECKED_ALLOC` | `s` | Result of allocator stored in `s` is never checked against NULL. |
| `bof/desktop_vnc/desktop_vnc.c` | `serve_client` | 847 | `DEAD_STORE` | `do_ioctl` | `do_ioctl` assigned at line 847 but never read afterwards. |
| `cJSON.c` | `print_array` | 1654 | `DEAD_STORE` | `output_pointer` | `output_pointer` assigned at line 1654 but never read afterwards. |
| `cJSON.c` | `print_object` | 1887 | `DEAD_STORE` | `output_pointer` | `output_pointer` assigned at line 1887 but never read afterwards. |
| `gen_beacon.sh` | `show_help` | 200 | `UNCHECKED_ALLOC` | `aa` | Result of allocator stored in `aa` is never checked against NULL. |
| `gen_beacon.sh` | `xor_string` | 4872 | `DEAD_STORE` | `maliciousCmd` | `maliciousCmd` assigned at line 4872 but never read afterwards. |
| `gen_beacon.sh` | `xor_string` | 2270 | `UNCHECKED_ALLOC` | `sc` | Result of allocator stored in `sc` is never checked against NULL. |
| `gen_beacon.sh` | `xor_string` | 4923 | `UNCHECKED_ALLOC` | `s` | Result of allocator stored in `s` is never checked against NULL. |
| `gen_beacon.sh` | `xor_string` | 3272 | `UNCHECKED_ALLOC` | `server` | Result of allocator stored in `server` is never checked against NULL. |
| `gen_beacon.sh` | `xor_string` | 3355 | `UNCHECKED_ALLOC` | `listenSock` | Result of allocator stored in `listenSock` is never checked against NULL. |

---

## Concept Graph

Semantic second-brain layer: nouns are concept nodes, verbs are edges. Each noun maps atomically to a file set (EXTRACTED); each verb aggregates structural imports, calls, and inherits into consumes, invokes, extends, depends_on, or bridges (INFERRED).

**50 concepts, 100 relations.**

| Concept | Files | Mentions |
|---------|-------|----------|
| `bof` | 28 | 39 |
| `get` | 22 | 103 |
| `imp` | 20 | 309 |
| `address` | 18 | 18 |
| `load` | 16 | 20 |
| `proc` | 16 | 17 |
| `library` | 15 | 17 |
| `beacon` | 13 | 44 |
| `function` | 13 | 35 |
| `handle` | 13 | 29 |
| `output` | 12 | 40 |
| `error` | 12 | 19 |
| `close` | 11 | 18 |
| `key` | 10 | 27 |
| `imports` | 10 | 11 |
| `callback` | 9 | 19 |
| `direct` | 9 | 10 |
| `module` | 8 | 23 |
| `name` | 8 | 22 |
| `virtual` | 8 | 17 |
| `buffer` | 7 | 94 |
| `set` | 7 | 43 |
| `size` | 7 | 26 |
| `version` | 7 | 21 |
| `gen` | 7 | 16 |
| `next` | 7 | 11 |
| `copy` | 7 | 9 |
| `lean` | 7 | 8 |
| `mean` | 7 | 8 |
| `win32` | 7 | 8 |

### Verb Edges

| Source | Verb | Target | Strength | Evidence |
|--------|------|--------|----------|----------|
| `bof` | `consumes` | `beacon` | 1.00 | 10 |
| `bof` | `depends_on` | `beacon` | 1.00 | 10 |
| `bof` | `consumes` | `callback` | 1.00 | 10 |
| `bof` | `depends_on` | `callback` | 1.00 | 10 |
| `bof` | `consumes` | `datap` | 1.00 | 10 |
| `bof` | `depends_on` | `datap` | 1.00 | 10 |
| `bof` | `consumes` | `error` | 1.00 | 10 |
| `bof` | `depends_on` | `error` | 1.00 | 10 |
| `bof` | `consumes` | `output` | 1.00 | 10 |
| `bof` | `depends_on` | `output` | 1.00 | 10 |
| `imp` | `consumes` | `beacon` | 0.95 | 10 |
| `imp` | `depends_on` | `beacon` | 0.95 | 10 |
| `imp` | `consumes` | `callback` | 0.95 | 10 |
| `imp` | `depends_on` | `callback` | 0.95 | 10 |
| `imp` | `consumes` | `datap` | 0.95 | 10 |
| `imp` | `depends_on` | `datap` | 0.95 | 10 |
| `imp` | `consumes` | `error` | 0.95 | 10 |
| `imp` | `depends_on` | `error` | 0.95 | 10 |
| `imp` | `consumes` | `output` | 0.95 | 10 |
| `imp` | `depends_on` | `output` | 0.95 | 10 |
| `get` | `consumes` | `beacon` | 0.90 | 10 |
| `get` | `depends_on` | `beacon` | 0.90 | 10 |
| `get` | `consumes` | `callback` | 0.90 | 10 |
| `get` | `depends_on` | `callback` | 0.90 | 10 |
| `get` | `consumes` | `datap` | 0.90 | 10 |
| `get` | `depends_on` | `datap` | 0.90 | 10 |
| `get` | `consumes` | `error` | 0.90 | 10 |
| `get` | `depends_on` | `error` | 0.90 | 10 |
| `get` | `consumes` | `output` | 0.90 | 10 |
| `get` | `depends_on` | `output` | 0.90 | 10 |

### Dialectic Prompts

- Thesis: `address` centralizes 18 files; Antithesis: `bof` pulls 28 files with 16 shared (Jaccard 0.53); Synthesis: should they merge, split by layer, or keep `depends_on` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `close` pulls 11 files with 10 shared (Jaccard 0.53); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `direct` pulls 9 files with 9 shared (Jaccard 0.50); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `function` pulls 13 files with 11 shared (Jaccard 0.55); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `get` pulls 22 files with 18 shared (Jaccard 0.82); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `handle` pulls 13 files with 13 shared (Jaccard 0.72); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `imp` pulls 20 files with 16 shared (Jaccard 0.73); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `imports` pulls 10 files with 9 shared (Jaccard 0.47); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `lean` pulls 7 files with 7 shared (Jaccard 0.39); Synthesis: should they merge, split by layer, or keep `bridges` explicit?
- Thesis: `address` centralizes 18 files; Antithesis: `library` pulls 15 files with 15 shared (Jaccard 0.83); Synthesis: should they merge, split by layer, or keep `bridges` explicit?

---

## Change Impact Analysis

Files sorted by how many other files would be affected if they changed. High-impact files should be changed with caution.

| File | Direct Dependents | Transitive Dependents | Total Impact |
|------|------------------|----------------------|--------------|
| `beacon.h` | 15 | 0 | 15 |
| `aes.h` | 2 | 0 | 2 |
| `beacon.h` | 2 | 0 | 2 |
| `cJSON.h` | 2 | 0 | 2 |
| `COFFLoader.h` | 1 | 0 | 1 |
| `beacon.h` | 1 | 0 | 1 |
| `beacon.h` | 1 | 0 | 1 |
| `beacon.h` | 1 | 0 | 1 |
| `beacon.h` | 1 | 0 | 1 |
| `COFFLoader3.c` | 0 | 0 | 0 |
| `aes.c` | 0 | 0 | 0 |
| `app.py` | 0 | 0 | 0 |
| `beacon.c` | 0 | 0 | 0 |
| `blister_loader.c` | 0 | 0 | 0 |
| `calc.c` | 0 | 0 | 0 |

---

## Suggested Linting Rules

Automatically suggested linting and security rules based on patterns detected in the codebase. These can be exported as Semgrep rules using the `--export-rules` flag.

| Rule ID | Severity | Description | Language | Matches |
|---------|----------|-------------|----------|---------|
| `RM006` | error | Hardcoded credential detected | multi | 4 |
| `RM001` | info | Large number of functions in h: 9 total | h | 9 |
| `RM002` | info | Large number of functions in c: 375 total | c | 375 |
| `RM003` | info | Large number of functions in py: 4 total | py | 4 |
| `RM004` | info | Large number of functions in sh: 8 total | sh | 8 |
| `RM005` | info | Print statement found (consider logging instead) | python | 22 |

---

## Orphans

Files with no documentation or low connectivity. These are candidates for documentation investment or cleanup.

- `beacon.h` (4 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `COFFLoader.h` (1 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `blister_loader.c` (16 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `desktop_vnc.c` (67 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `Test.c` (1 symbols, no doc)
- `cmdwhoami.c` (4 symbols, no doc)
- `disablelog.c` (9 symbols, no doc)
- `getenv.c` (2 symbols, no doc)
- `make_table.c` (2 symbols, no doc)
- `persist.c` (4 symbols, no doc)
- `shellcode.c` (3 symbols, no doc)
- `winver.c` (2 symbols, no doc)
- `beacon.h` (4 symbols, no doc)
- `install.sh` (0 symbols, no doc)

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
    subgraph community_1 ["root"]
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
    cJSON_c["cJSON.c (c)"]
    class cJSON_c mod;
    end
    subgraph community_0 ["bof/test"]
    COFFLoader3_c["COFFLoader3.c (c)"]
    class COFFLoader3_c mod;
    stub_c["stub.c (c)"]
    class stub_c mod;
    bof_test_disablelog_c["disablelog.c (c)"]
    class bof_test_disablelog_c mod;
    generate_hashs_py["generate_hashs.py (py)"]
    class generate_hashs_py mod;
    bof_test_scan_shellcode_c["scan_shellcode.c (c)"]
    class bof_test_scan_shellcode_c mod;
    bof_test_vncrelay_c["vncrelay.c (c)"]
    class bof_test_vncrelay_c mod;
    aes_c["aes.c (c)"]
    class aes_c mod;
    bof_test_sock5_c["sock5.c (c)"]
    class bof_test_sock5_c mod;
    bof_test_upload_c["upload.c (c)"]
    class bof_test_upload_c mod;
    bof_blister_loader_blister_loader_c["blister_loader.c (c)"]
    class bof_blister_loader_blister_loader_c mod;
    bof_test_persistsvc_c["persistsvc.c (c)"]
    class bof_test_persistsvc_c mod;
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
    bof_test_cmdwhoami_c["cmdwhoami.c (c)"]
    class bof_test_cmdwhoami_c mod;
    bof_test_persist_c["persist.c (c)"]
    class bof_test_persist_c mod;
    bof_test_shellcode_c["shellcode.c (c)"]
    class bof_test_shellcode_c mod;
    bof_test_getenv_c["getenv.c (c)"]
    class bof_test_getenv_c mod;
    bof_test_winver_c["winver.c (c)"]
    class bof_test_winver_c mod;
    bof_desktop_vnc_desktop_vnc_c["desktop_vnc.c (c)"]
    class bof_desktop_vnc_desktop_vnc_c mod;
    aes_h["aes.h (h)"]
    class aes_h mod;
    bof_test_make_table_c["make_table.c (c)"]
    class bof_test_make_table_c mod;
    bof_test_Test_c["Test.c (c)"]
    class bof_test_Test_c mod;
    cJSON_h["cJSON.h (h)"]
    class cJSON_h mod;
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
    COFFLoader_h["COFFLoader.h (h)"]
    class COFFLoader_h mod;
    app_py["app.py (py)"]
    class app_py mod;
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
    stub_c ~~~ gen_module_sh
    generate_hashs_py ~~~ gen_dll_rev_sh
    bof_desktop_vnc_desktop_vnc_c ~~~ gen_dll_ss_sh
    bof_test_make_table_c ~~~ gen_key_sh
    app_py ~~~ gen_dll_sh
    gen_beacon_sh ~~~ install_sh
    COFFLoader3_c -- resolved_imports --> beacon_h
    aes_c -- resolved_imports --> aes_h
    beacon_c -- resolved_imports --> aes_h
    beacon_c -- resolved_imports --> cJSON_h
    beacon_c -- resolved_imports --> beacon_h
    beacon_c -- resolved_imports --> COFFLoader_h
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
    ext_bcrypt_h["bcrypt.h"]
    class ext_bcrypt_h ext;
    beacon_c -.->|imports| ext_bcrypt_h
    ext_shlobj_h["shlobj.h"]
    class ext_shlobj_h ext;
    beacon_c -.->|imports| ext_shlobj_h
```

---

## UML Class Diagram

Auto-generated Mermaid class diagrams from parsed class-level symbols, split into groups of at most 6 classes so each diagram stays readable. Per-module class diagrams with exact members live in `readmenator-apidocs/modules/`.

#### `COFFLoader3.c`, `aes.h`

```mermaid
classDiagram
  direction LR
  class COFFLoader3_c_COFFSection {
    <<struct>>
    +djb2_hash(const char* str)
    +create_trampoline(void* target)
    +handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, 
                    ...
    +get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)
    +__attribute__((noinline))
static void call_go_aligned(void* func, char* arg1, int arg2)
    +RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*...
    +COFF(Common Object File Format) loader * designed specifically for the LazyOwn RedTeam C2 framework. It enables * dynamic loading and execution of Beacon
  }
  class COFFLoader3_c_COFFRelocation {
    <<struct>>
    +djb2_hash(const char* str)
    +create_trampoline(void* target)
    +handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, 
                    ...
    +get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)
    +__attribute__((noinline))
static void call_go_aligned(void* func, char* arg1, int arg2)
    +RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*...
    +COFF(Common Object File Format) loader * designed specifically for the LazyOwn RedTeam C2 framework. It enables * dynamic loading and execution of Beacon
  }
  class COFFLoader3_c_COFFHeader {
    <<struct>>
    +djb2_hash(const char* str)
    +create_trampoline(void* target)
    +handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, 
                    ...
    +get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)
    +__attribute__((noinline))
static void call_go_aligned(void* func, char* arg1, int arg2)
    +RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*...
    +COFF(Common Object File Format) loader * designed specifically for the LazyOwn RedTeam C2 framework. It enables * dynamic loading and execution of Beacon
  }
  class COFFLoader3_c_SymbolHash {
    <<struct>>
    +djb2_hash(const char* str)
    +create_trampoline(void* target)
    +handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, 
                    ...
    +get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)
    +__attribute__((noinline))
static void call_go_aligned(void* func, char* arg1, int arg2)
    +RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*...
    +COFF(Common Object File Format) loader * designed specifically for the LazyOwn RedTeam C2 framework. It enables * dynamic loading and execution of Beacon
  }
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

#### `cJSON.h`, `stub.c`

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
  class stub_c__UNICODE_STRING {
    <<struct>>
    +selfDestruct()
    +GetNtdllBase()
    +aa_flag(const char* name, int deflt)
    +anti_analysis()
    +xor_data(unsigned char* data, size_t len)
    +verify_stage_sha256(const unsigned char* data, size_t len)
    +base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)
    +download_payload()
    +main()
    +CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);
  }
  class stub_c__LDR_DATA_TABLE_ENTRY {
    <<struct>>
    +selfDestruct()
    +GetNtdllBase()
    +aa_flag(const char* name, int deflt)
    +anti_analysis()
    +xor_data(unsigned char* data, size_t len)
    +verify_stage_sha256(const unsigned char* data, size_t len)
    +base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)
    +download_payload()
    +main()
    +CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);
  }
  class stub_c__PEB_LDR_DATA {
    <<struct>>
    +selfDestruct()
    +GetNtdllBase()
    +aa_flag(const char* name, int deflt)
    +anti_analysis()
    +xor_data(unsigned char* data, size_t len)
    +verify_stage_sha256(const unsigned char* data, size_t len)
    +base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)
    +download_payload()
    +main()
    +CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);
  }
  class stub_c__PEB {
    <<struct>>
    +selfDestruct()
    +GetNtdllBase()
    +aa_flag(const char* name, int deflt)
    +anti_analysis()
    +xor_data(unsigned char* data, size_t len)
    +verify_stage_sha256(const unsigned char* data, size_t len)
    +base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)
    +download_payload()
    +main()
    +CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);
  }
```

---

## Code Property Graph

Machine-readable Code Property Graph (CPG) in JSON-LD format. This block allows AI agents to parse the full structural graph without additional file reads. Compatible with GraphRAG pipelines.

```json
{"@context": "https://schema.org", "analysis": {"communities": [{"cohesion": 0.975, "id": 0, "label": "bof/test", "size": 26}, {"cohesion": 0.833, "id": 1, "label": "root", "size": 6}], "god_nodes": [{"node_id": "beacon.h", "score": 42.4}, {"node_id": "bof/test/beacon.h", "score": 30.4}, {"node_id": "beacon.c", "score": 29.4}, {"node_id": "COFFLoader3.c", "score": 27.9}, {"node_id": "cJSON.c", "score": 14.5}, {"node_id": "bof/test/sock5.c", "score": 8.1}, {"node_id": "bof/test/upload.c", "score": 8.1}, {"node_id": "cJSON.h", "score": 7.7}, {"node_id": "bof/desktop_vnc/desktop_vnc.c", "score": 6.7}, {"node_id": "aes.c", "score": 6.3}], "surprising_connections": [{"hops": 5, "source": "aes.c", "target": "bof/blister_loader/beacon.h"}, {"hops": 5, "source": "aes.c", "target": "bof/calc/beacon.h"}, {"hops": 5, "source": "aes.c", "target": "bof/etw/beacon.h"}, {"hops": 5, "source": "aes.c", "target": "bof/test/beacon.h"}, {"hops": 5, "source": "aes.c", "target": "bof/whoami/beacon.h"}]}, "edges": [{"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "COFFLoader3.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.h", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "aes.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "app.py", "target": "os"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winsock2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "ws2tcpip.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winnt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winhttp.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "wincrypt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "ntstatus.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "tlhelp32.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "ctype.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "io.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "process.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "time.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "iphlpapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "icmpapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "bcrypt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "shlobj.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "objbase.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "shellapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "winioctl.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "setjmp.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "psapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "cJSON.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.c", "target": "COFFLoader.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/blister_loader/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/blister_loader/blister_loader.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/blister_loader/blister_loader.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/calc/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/calc/calc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/calc/calc.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/desktop_vnc/desktop_vnc.c", "target": "winsock2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/desktop_vnc/desktop_vnc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/etw/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/etw/etw.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/etw/etw.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/Test.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/amsibypass.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/amsibypass.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/cmdwhoami.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/cmdwhoami.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "tlhelp32.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "psapi.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "winternl.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/disablelog.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/getenv.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/getenv.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/loadvnc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/loadvnc.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/make_table.c", "target": "stdint.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/make_table.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persist.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persist.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persistsvc.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/persistsvc.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/scan_shellcode.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/scan_shellcode.c", "target": "tlhelp32.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/scan_shellcode.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/shellcode.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/shellcode.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/sock5.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/sock5.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/uacbypass.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/uacbypass.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/upload.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/upload.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/vncrelay.c", "target": "winsock2.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/vncrelay.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/vncrelay.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/winver.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/test/winver.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/whoami/beacon.h", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/whoami/whoami.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "bof/whoami/whoami.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "string.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "math.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "limits.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "ctype.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "float.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "locale.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.c", "target": "cJSON.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "cJSON.h", "target": "stddef.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "argparse"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "sys"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "re"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "pygments"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "pygments.lexers"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "generate_hashs.py", "target": "pygments.formatters"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "windows.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "winhttp.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "wincrypt.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "stdio.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "stdlib.h"}, {"confidence": "EXTRACTED", "relation": "imports", "source": "stub.c", "target": "process.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "COFFLoader3.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "aes.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "aes.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "cJSON.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "beacon.c", "target": "COFFLoader.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/blister_loader/blister_loader.c", "target": "bof/blister_loader/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/calc/calc.c", "target": "bof/calc/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/etw/etw.c", "target": "bof/etw/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/Test.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/amsibypass.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/cmdwhoami.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/disablelog.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/getenv.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/loadvnc.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/persist.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/persistsvc.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/scan_shellcode.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/shellcode.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/sock5.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/uacbypass.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/upload.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/vncrelay.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/test/winver.c", "target": "bof/test/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "bof/whoami/whoami.c", "target": "bof/whoami/beacon.h"}, {"confidence": "EXTRACTED", "relation": "resolved_imports", "source": "cJSON.c", "target": "cJSON.h"}], "generator": "readmenator", "metadata": {"edge_count": 198, "file_count": 44, "language_count": 4, "symbol_count": 1023}, "nodes": [{"id": "COFFLoader.h", "kind": "module", "label": "COFFLoader.h", "language": "h", "sha256": "fb8f42ff4d8704ce", "symbol_count": 1, "symbols": [{"kind": "macro", "line": 21, "name": "COFFLOADER_H", "signature": "#define COFFLOADER_H"}]}, {"id": "COFFLoader3.c", "kind": "module", "label": "COFFLoader3.c", "language": "c", "sha256": "7018e3df5cf8d263", "symbol_count": 259, "symbols": [{"kind": "struct", "line": 566, "name": "COFFSection"}, {"kind": "struct", "line": 579, "name": "COFFRelocation"}, {"kind": "struct", "line": 600, "name": "COFFHeader"}, {"doc": "=== Symbol table by hash ===", "kind": "struct", "line": 622, "name": "SymbolHash"}, {"doc": "=== DJB2 hash function ===", "kind": "function", "line": 612, "name": "djb2_hash", "signature": "static uint32_t djb2_hash(const char* str)"}, {"kind": "function", "line": 893, "name": "create_trampoline", "signature": "static void* create_trampoline(void* target)"}, {"kind": "function", "line": 920, "name": "handle_relocation", "signature": "BOOL handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, \n                    ..."}, {"kind": "function", "line": 1060, "name": "get_symbol_name", "signature": "static char* get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)"}, {"kind": "function", "line": 1083, "name": "__attribute__", "signature": "__attribute__((noinline))\nstatic void call_go_aligned(void* func, char* arg1, int arg2)"}, {"doc": "=== Cargador COFF  ===", "kind": "function", "line": 1092, "name": "RunCOFF", "signature": "int RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*..."}, {"kind": "function", "line": 6, "name": "COFF", "signature": "* * PURPOSE * This module implements a custom COFF (Common Object File Format) loader * designed specifically for the LazyOwn RedTeam C2 framework. It enables * dynamic loading and execution of Beacon"}, {"kind": "variable", "line": 312, "name": "__imp_BeaconPrintf", "signature": "extern PVOID __imp_BeaconPrintf;"}, {"kind": "variable", "line": 313, "name": "__imp_BeaconOutput", "signature": "extern PVOID __imp_BeaconOutput;"}, {"kind": "variable", "line": 314, "name": "__imp_BeaconDataParse", "signature": "extern PVOID __imp_BeaconDataParse;"}, {"kind": "variable", "line": 315, "name": "__imp_BeaconDataInt", "signature": "extern PVOID __imp_BeaconDataInt;"}, {"kind": "variable", "line": 316, "name": "__imp_BeaconDataShort", "signature": "extern PVOID __imp_BeaconDataShort;"}, {"kind": "variable", "line": 317, "name": "__imp_BeaconDataExtract", "signature": "extern PVOID __imp_BeaconDataExtract;"}, {"kind": "variable", "line": 318, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 319, "name": "__imp_LoadLibraryW", "signature": "extern PVOID __imp_LoadLibraryW;"}, {"kind": "variable", "line": 320, "name": "__imp_GetModuleHandleA", "signature": "extern PVOID __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 321, "name": "__imp_GetModuleHandleW", "signature": "extern PVOID __imp_GetModuleHandleW;"}, {"kind": "variable", "line": 322, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 323, "name": "__imp_GetLastError", "signature": "extern PVOID __imp_GetLastError;"}, {"kind": "variable", "line": 324, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "variable", "line": 325, "name": "__imp_ExitProcess", "signature": "extern PVOID __imp_ExitProcess;"}, {"kind": "variable", "line": 326, "name": "__imp_ExitThread", "signature": "extern PVOID __imp_ExitThread;"}, {"kind": "variable", "line": 327, "name": "__imp_Sleep", "signature": "extern PVOID __imp_Sleep;"}, {"kind": "variable", "line": 328, "name": "__imp_CreateThread", "signature": "extern PVOID __imp_CreateThread;"}, {"kind": "variable", "line": 329, "name": "__imp_GetCurrentProcess", "signature": "extern PVOID __imp_GetCurrentProcess;"}, {"kind": "variable", "line": 330, "name": "__imp_GetCurrentProcessId", "signature": "extern PVOID __imp_GetCurrentProcessId;"}, {"kind": "variable", "line": 331, "name": "__imp_GetCurrentThreadId", "signature": "extern PVOID __imp_GetCurrentThreadId;"}, {"kind": "variable", "line": 332, "name": "__imp_GetTickCount", "signature": "extern PVOID __imp_GetTickCount;"}, {"kind": "variable", "line": 333, "name": "__imp_GetTickCount64", "signature": "extern PVOID __imp_GetTickCount64;"}, {"kind": "variable", "line": 334, "name": "__imp_CreateFileA", "signature": "extern PVOID __imp_CreateFileA;"}, {"kind": "variable", "line": 335, "name": "__imp_CreateFileW", "signature": "extern PVOID __imp_CreateFileW;"}, {"kind": "variable", "line": 336, "name": "__imp_ReadFile", "signature": "extern PVOID __imp_ReadFile;"}, {"kind": "variable", "line": 337, "name": "__imp_WriteFile", "signature": "extern PVOID __imp_WriteFile;"}, {"kind": "variable", "line": 338, "name": "__imp_SetFilePointer", "signature": "extern PVOID __imp_SetFilePointer;"}, {"kind": "variable", "line": 339, "name": "__imp_SetEndOfFile", "signature": "extern PVOID __imp_SetEndOfFile;"}, {"kind": "variable", "line": 340, "name": "__imp_DeleteFileA", "signature": "extern PVOID __imp_DeleteFileA;"}, {"kind": "variable", "line": 341, "name": "__imp_DeleteFileW", "signature": "extern PVOID __imp_DeleteFileW;"}, {"kind": "variable", "line": 342, "name": "__imp_MoveFileA", "signature": "extern PVOID __imp_MoveFileA;"}, {"kind": "variable", "line": 343, "name": "__imp_MoveFileW", "signature": "extern PVOID __imp_MoveFileW;"}, {"kind": "variable", "line": 344, "name": "__imp_CopyFileA", "signature": "extern PVOID __imp_CopyFileA;"}, {"kind": "variable", "line": 345, "name": "__imp_CopyFileW", "signature": "extern PVOID __imp_CopyFileW;"}, {"kind": "variable", "line": 346, "name": "__imp_GetFileSize", "signature": "extern PVOID __imp_GetFileSize;"}, {"kind": "variable", "line": 347, "name": "__imp_GetFileSizeEx", "signature": "extern PVOID __imp_GetFileSizeEx;"}, {"kind": "variable", "line": 348, "name": "__imp_CreateDirectoryA", "signature": "extern PVOID __imp_CreateDirectoryA;"}, {"kind": "variable", "line": 349, "name": "__imp_CreateDirectoryW", "signature": "extern PVOID __imp_CreateDirectoryW;"}, {"kind": "variable", "line": 350, "name": "__imp_RemoveDirectoryA", "signature": "extern PVOID __imp_RemoveDirectoryA;"}, {"kind": "variable", "line": 351, "name": "__imp_RemoveDirectoryW", "signature": "extern PVOID __imp_RemoveDirectoryW;"}, {"kind": "variable", "line": 352, "name": "__imp_FindFirstFileA", "signature": "extern PVOID __imp_FindFirstFileA;"}, {"kind": "variable", "line": 353, "name": "__imp_FindFirstFileW", "signature": "extern PVOID __imp_FindFirstFileW;"}, {"kind": "variable", "line": 354, "name": "__imp_FindNextFileA", "signature": "extern PVOID __imp_FindNextFileA;"}, {"kind": "variable", "line": 355, "name": "__imp_FindNextFileW", "signature": "extern PVOID __imp_FindNextFileW;"}, {"kind": "variable", "line": 356, "name": "__imp_FindClose", "signature": "extern PVOID __imp_FindClose;"}, {"kind": "variable", "line": 357, "name": "__imp_GetFileAttributesA", "signature": "extern PVOID __imp_GetFileAttributesA;"}, {"kind": "variable", "line": 358, "name": "__imp_GetFileAttributesW", "signature": "extern PVOID __imp_GetFileAttributesW;"}, {"kind": "variable", "line": 359, "name": "__imp_SetFileAttributesA", "signature": "extern PVOID __imp_SetFileAttributesA;"}, {"kind": "variable", "line": 360, "name": "__imp_SetFileAttributesW", "signature": "extern PVOID __imp_SetFileAttributesW;"}, {"kind": "variable", "line": 361, "name": "__imp_GetSystemDirectoryA", "signature": "extern PVOID __imp_GetSystemDirectoryA;"}, {"kind": "variable", "line": 362, "name": "__imp_GetSystemDirectoryW", "signature": "extern PVOID __imp_GetSystemDirectoryW;"}, {"kind": "variable", "line": 363, "name": "__imp_GetWindowsDirectoryA", "signature": "extern PVOID __imp_GetWindowsDirectoryA;"}, {"kind": "variable", "line": 364, "name": "__imp_GetWindowsDirectoryW", "signature": "extern PVOID __imp_GetWindowsDirectoryW;"}, {"kind": "variable", "line": 365, "name": "__imp_GetTempPathA", "signature": "extern PVOID __imp_GetTempPathA;"}, {"kind": "variable", "line": 366, "name": "__imp_GetTempPathW", "signature": "extern PVOID __imp_GetTempPathW;"}, {"kind": "variable", "line": 367, "name": "__imp_GetComputerNameA", "signature": "extern PVOID __imp_GetComputerNameA;"}, {"kind": "variable", "line": 368, "name": "__imp_GetComputerNameW", "signature": "extern PVOID __imp_GetComputerNameW;"}, {"kind": "variable", "line": 369, "name": "__imp_GetUserNameA", "signature": "extern PVOID __imp_GetUserNameA;"}, {"kind": "variable", "line": 370, "name": "__imp_GetUserNameW", "signature": "extern PVOID __imp_GetUserNameW;"}, {"kind": "variable", "line": 371, "name": "__imp_GetVersionExA", "signature": "extern PVOID __imp_GetVersionExA;"}, {"kind": "variable", "line": 372, "name": "__imp_GetVersionExW", "signature": "extern PVOID __imp_GetVersionExW;"}, {"kind": "variable", "line": 373, "name": "__imp_GetNativeSystemInfo", "signature": "extern PVOID __imp_GetNativeSystemInfo;"}, {"kind": "variable", "line": 374, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 375, "name": "__imp_VirtualFree", "signature": "extern PVOID __imp_VirtualFree;"}, {"kind": "variable", "line": 376, "name": "__imp_VirtualProtect", "signature": "extern PVOID __imp_VirtualProtect;"}, {"kind": "variable", "line": 377, "name": "__imp_VirtualQuery", "signature": "extern PVOID __imp_VirtualQuery;"}, {"kind": "variable", "line": 378, "name": "__imp_HeapAlloc", "signature": "extern PVOID __imp_HeapAlloc;"}, {"kind": "variable", "line": 379, "name": "__imp_HeapFree", "signature": "extern PVOID __imp_HeapFree;"}, {"kind": "variable", "line": 380, "name": "__imp_LocalAlloc", "signature": "extern PVOID __imp_LocalAlloc;"}, {"kind": "variable", "line": 381, "name": "__imp_LocalFree", "signature": "extern PVOID __imp_LocalFree;"}, {"kind": "variable", "line": 382, "name": "__imp_GlobalAlloc", "signature": "extern PVOID __imp_GlobalAlloc;"}, {"kind": "variable", "line": 383, "name": "__imp_GlobalFree", "signature": "extern PVOID __imp_GlobalFree;"}, {"kind": "variable", "line": 384, "name": "__imp_RtlMoveMemory", "signature": "extern PVOID __imp_RtlMoveMemory;"}, {"kind": "variable", "line": 385, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}, {"kind": "variable", "line": 386, "name": "__imp_RtlFillMemory", "signature": "extern PVOID __imp_RtlFillMemory;"}, {"kind": "variable", "line": 387, "name": "__imp_RtlZeroMemory", "signature": "extern PVOID __imp_RtlZeroMemory;"}, {"kind": "variable", "line": 388, "name": "__imp_lstrlenA", "signature": "extern PVOID __imp_lstrlenA;"}, {"kind": "variable", "line": 389, "name": "__imp_lstrlenW", "signature": "extern PVOID __imp_lstrlenW;"}, {"kind": "variable", "line": 390, "name": "__imp_lstrcpyA", "signature": "extern PVOID __imp_lstrcpyA;"}, {"kind": "variable", "line": 391, "name": "__imp_lstrcpyW", "signature": "extern PVOID __imp_lstrcpyW;"}, {"kind": "variable", "line": 392, "name": "__imp_lstrcatA", "signature": "extern PVOID __imp_lstrcatA;"}, {"kind": "variable", "line": 393, "name": "__imp_lstrcatW", "signature": "extern PVOID __imp_lstrcatW;"}, {"kind": "variable", "line": 394, "name": "__imp_lstrcmpA", "signature": "extern PVOID __imp_lstrcmpA;"}, {"kind": "variable", "line": 395, "name": "__imp_lstrcmpW", "signature": "extern PVOID __imp_lstrcmpW;"}, {"kind": "variable", "line": 396, "name": "__imp_lstrcmpiA", "signature": "extern PVOID __imp_lstrcmpiA;"}, {"kind": "variable", "line": 397, "name": "__imp_lstrcmpiW", "signature": "extern PVOID __imp_lstrcmpiW;"}, {"kind": "variable", "line": 398, "name": "__imp_MultiByteToWideChar", "signature": "extern PVOID __imp_MultiByteToWideChar;"}, {"kind": "variable", "line": 399, "name": "__imp_WideCharToMultiByte", "signature": "extern PVOID __imp_WideCharToMultiByte;"}, {"kind": "variable", "line": 400, "name": "__imp_FormatMessageA", "signature": "extern PVOID __imp_FormatMessageA;"}, {"kind": "variable", "line": 401, "name": "__imp_FormatMessageW", "signature": "extern PVOID __imp_FormatMessageW;"}, {"kind": "variable", "line": 402, "name": "__imp_GetEnvironmentVariableA", "signature": "extern PVOID __imp_GetEnvironmentVariableA;"}, {"kind": "variable", "line": 403, "name": "__imp_GetEnvironmentVariableW", "signature": "extern PVOID __imp_GetEnvironmentVariableW;"}, {"kind": "variable", "line": 404, "name": "__imp_SetEnvironmentVariableA", "signature": "extern PVOID __imp_SetEnvironmentVariableA;"}, {"kind": "variable", "line": 405, "name": "__imp_SetEnvironmentVariableW", "signature": "extern PVOID __imp_SetEnvironmentVariableW;"}, {"kind": "variable", "line": 406, "name": "__imp_ExpandEnvironmentStringsA", "signature": "extern PVOID __imp_ExpandEnvironmentStringsA;"}, {"kind": "variable", "line": 407, "name": "__imp_ExpandEnvironmentStringsW", "signature": "extern PVOID __imp_ExpandEnvironmentStringsW;"}, {"kind": "variable", "line": 408, "name": "__imp_GetCommandLineA", "signature": "extern PVOID __imp_GetCommandLineA;"}, {"kind": "variable", "line": 409, "name": "__imp_GetCommandLineW", "signature": "extern PVOID __imp_GetCommandLineW;"}, {"kind": "variable", "line": 410, "name": "__imp_GetModuleFileNameA", "signature": "extern PVOID __imp_GetModuleFileNameA;"}, {"kind": "variable", "line": 411, "name": "__imp_GetModuleFileNameW", "signature": "extern PVOID __imp_GetModuleFileNameW;"}, {"kind": "variable", "line": 412, "name": "__imp_GetStartupInfoA", "signature": "extern PVOID __imp_GetStartupInfoA;"}, {"kind": "variable", "line": 413, "name": "__imp_GetStartupInfoW", "signature": "extern PVOID __imp_GetStartupInfoW;"}, {"kind": "variable", "line": 414, "name": "__imp_FreeLibrary", "signature": "extern PVOID __imp_FreeLibrary;"}, {"kind": "variable", "line": 415, "name": "__imp_GetConsoleWindow", "signature": "extern PVOID __imp_GetConsoleWindow;"}, {"kind": "variable", "line": 416, "name": "__imp_AllocConsole", "signature": "extern PVOID __imp_AllocConsole;"}, {"kind": "variable", "line": 417, "name": "__imp_FreeConsole", "signature": "extern PVOID __imp_FreeConsole;"}, {"kind": "variable", "line": 418, "name": "__imp_AttachConsole", "signature": "extern PVOID __imp_AttachConsole;"}, {"kind": "variable", "line": 419, "name": "__imp_IsDebuggerPresent", "signature": "extern PVOID __imp_IsDebuggerPresent;"}, {"kind": "variable", "line": 420, "name": "__imp_CheckRemoteDebuggerPresent", "signature": "extern PVOID __imp_CheckRemoteDebuggerPresent;"}, {"kind": "variable", "line": 421, "name": "__imp_OutputDebugStringA", "signature": "extern PVOID __imp_OutputDebugStringA;"}, {"kind": "variable", "line": 422, "name": "__imp_OutputDebugStringW", "signature": "extern PVOID __imp_OutputDebugStringW;"}, {"kind": "variable", "line": 423, "name": "__imp_OpenProcess", "signature": "extern PVOID __imp_OpenProcess;"}, {"kind": "variable", "line": 424, "name": "__imp_OpenProcessToken", "signature": "extern PVOID __imp_OpenProcessToken;"}, {"kind": "variable", "line": 425, "name": "__imp_DuplicateTokenEx", "signature": "extern PVOID __imp_DuplicateTokenEx;"}, {"kind": "variable", "line": 426, "name": "__imp_ImpersonateLoggedOnUser", "signature": "extern PVOID __imp_ImpersonateLoggedOnUser;"}, {"kind": "variable", "line": 427, "name": "__imp_RevertToSelf", "signature": "extern PVOID __imp_RevertToSelf;"}, {"kind": "variable", "line": 428, "name": "__imp_LookupPrivilegeValueA", "signature": "extern PVOID __imp_LookupPrivilegeValueA;"}, {"kind": "variable", "line": 429, "name": "__imp_LookupPrivilegeValueW", "signature": "extern PVOID __imp_LookupPrivilegeValueW;"}, {"kind": "variable", "line": 430, "name": "__imp_AdjustTokenPrivileges", "signature": "extern PVOID __imp_AdjustTokenPrivileges;"}, {"kind": "variable", "line": 431, "name": "__imp_CreateProcessAsUserA", "signature": "extern PVOID __imp_CreateProcessAsUserA;"}, {"kind": "variable", "line": 432, "name": "__imp_CreateProcessAsUserW", "signature": "extern PVOID __imp_CreateProcessAsUserW;"}, {"kind": "variable", "line": 433, "name": "__imp_RegOpenKeyExA", "signature": "extern PVOID __imp_RegOpenKeyExA;"}, {"kind": "variable", "line": 434, "name": "__imp_RegOpenKeyExW", "signature": "extern PVOID __imp_RegOpenKeyExW;"}, {"kind": "variable", "line": 435, "name": "__imp_RegCreateKeyExA", "signature": "extern PVOID __imp_RegCreateKeyExA;"}, {"kind": "variable", "line": 436, "name": "__imp_RegCreateKeyExW", "signature": "extern PVOID __imp_RegCreateKeyExW;"}, {"kind": "variable", "line": 437, "name": "__imp_RegSetValueExA", "signature": "extern PVOID __imp_RegSetValueExA;"}, {"kind": "variable", "line": 438, "name": "__imp_RegSetValueExW", "signature": "extern PVOID __imp_RegSetValueExW;"}, {"kind": "variable", "line": 439, "name": "__imp_RegQueryValueExA", "signature": "extern PVOID __imp_RegQueryValueExA;"}, {"kind": "variable", "line": 440, "name": "__imp_RegQueryValueExW", "signature": "extern PVOID __imp_RegQueryValueExW;"}, {"kind": "variable", "line": 441, "name": "__imp_RegDeleteValueA", "signature": "extern PVOID __imp_RegDeleteValueA;"}, {"kind": "variable", "line": 442, "name": "__imp_RegDeleteValueW", "signature": "extern PVOID __imp_RegDeleteValueW;"}, {"kind": "variable", "line": 443, "name": "__imp_RegCloseKey", "signature": "extern PVOID __imp_RegCloseKey;"}, {"kind": "variable", "line": 444, "name": "__imp_RegEnumKeyExA", "signature": "extern PVOID __imp_RegEnumKeyExA;"}, {"kind": "variable", "line": 445, "name": "__imp_RegEnumKeyExW", "signature": "extern PVOID __imp_RegEnumKeyExW;"}, {"kind": "variable", "line": 446, "name": "__imp_RegEnumValueA", "signature": "extern PVOID __imp_RegEnumValueA;"}, {"kind": "variable", "line": 447, "name": "__imp_RegEnumValueW", "signature": "extern PVOID __imp_RegEnumValueW;"}, {"kind": "variable", "line": 448, "name": "__imp_CryptAcquireContextA", "signature": "extern PVOID __imp_CryptAcquireContextA;"}, {"kind": "variable", "line": 449, "name": "__imp_CryptAcquireContextW", "signature": "extern PVOID __imp_CryptAcquireContextW;"}, {"kind": "variable", "line": 450, "name": "__imp_CryptCreateHash", "signature": "extern PVOID __imp_CryptCreateHash;"}, {"kind": "variable", "line": 451, "name": "__imp_CryptHashData", "signature": "extern PVOID __imp_CryptHashData;"}, {"kind": "variable", "line": 452, "name": "__imp_CryptDeriveKey", "signature": "extern PVOID __imp_CryptDeriveKey;"}, {"kind": "variable", "line": 453, "name": "__imp_CryptEncrypt", "signature": "extern PVOID __imp_CryptEncrypt;"}, {"kind": "variable", "line": 454, "name": "__imp_CryptDecrypt", "signature": "extern PVOID __imp_CryptDecrypt;"}, {"kind": "variable", "line": 455, "name": "__imp_CryptReleaseContext", "signature": "extern PVOID __imp_CryptReleaseContext;"}, {"kind": "variable", "line": 456, "name": "__imp_CryptDestroyHash", "signature": "extern PVOID __imp_CryptDestroyHash;"}, {"kind": "variable", "line": 457, "name": "__imp_CryptDestroyKey", "signature": "extern PVOID __imp_CryptDestroyKey;"}, {"kind": "variable", "line": 458, "name": "__imp_CryptGenRandom", "signature": "extern PVOID __imp_CryptGenRandom;"}, {"kind": "variable", "line": 459, "name": "__imp_CoInitializeEx", "signature": "extern PVOID __imp_CoInitializeEx;"}, {"kind": "variable", "line": 460, "name": "__imp_CoUninitialize", "signature": "extern PVOID __imp_CoUninitialize;"}, {"kind": "variable", "line": 461, "name": "__imp_CoCreateInstance", "signature": "extern PVOID __imp_CoCreateInstance;"}, {"kind": "variable", "line": 462, "name": "__imp_CoTaskMemFree", "signature": "extern PVOID __imp_CoTaskMemFree;"}, {"kind": "variable", "line": 463, "name": "__imp_IIDFromString", "signature": "extern PVOID __imp_IIDFromString;"}, {"kind": "variable", "line": 464, "name": "__imp_StringFromGUID2", "signature": "extern PVOID __imp_StringFromGUID2;"}, {"kind": "variable", "line": 465, "name": "__imp_VariantInit", "signature": "extern PVOID __imp_VariantInit;"}, {"kind": "variable", "line": 466, "name": "__imp_VariantClear", "signature": "extern PVOID __imp_VariantClear;"}, {"kind": "variable", "line": 467, "name": "__imp_VariantChangeType", "signature": "extern PVOID __imp_VariantChangeType;"}, {"kind": "variable", "line": 468, "name": "__imp_SysAllocString", "signature": "extern PVOID __imp_SysAllocString;"}, {"kind": "variable", "line": 469, "name": "__imp_SysFreeString", "signature": "extern PVOID __imp_SysFreeString;"}, {"kind": "variable", "line": 470, "name": "__imp_SysStringLen", "signature": "extern PVOID __imp_SysStringLen;"}, {"kind": "variable", "line": 471, "name": "__imp_SHGetFolderPathA", "signature": "extern PVOID __imp_SHGetFolderPathA;"}, {"kind": "variable", "line": 472, "name": "__imp_SHGetFolderPathW", "signature": "extern PVOID __imp_SHGetFolderPathW;"}, {"kind": "variable", "line": 473, "name": "__imp_SHGetKnownFolderPath", "signature": "extern PVOID __imp_SHGetKnownFolderPath;"}, {"kind": "variable", "line": 474, "name": "__imp_PathFileExistsA", "signature": "extern PVOID __imp_PathFileExistsA;"}, {"kind": "variable", "line": 475, "name": "__imp_PathFileExistsW", "signature": "extern PVOID __imp_PathFileExistsW;"}, {"kind": "variable", "line": 476, "name": "__imp_PathCombineA", "signature": "extern PVOID __imp_PathCombineA;"}, {"kind": "variable", "line": 477, "name": "__imp_PathCombineW", "signature": "extern PVOID __imp_PathCombineW;"}, {"kind": "variable", "line": 478, "name": "__imp_GetDesktopWindow", "signature": "extern PVOID __imp_GetDesktopWindow;"}, {"kind": "variable", "line": 479, "name": "__imp_GetShellWindow", "signature": "extern PVOID __imp_GetShellWindow;"}, {"kind": "variable", "line": 480, "name": "__imp_FindWindowA", "signature": "extern PVOID __imp_FindWindowA;"}, {"kind": "variable", "line": 481, "name": "__imp_FindWindowW", "signature": "extern PVOID __imp_FindWindowW;"}, {"kind": "variable", "line": 482, "name": "__imp_EnumWindows", "signature": "extern PVOID __imp_EnumWindows;"}, {"kind": "variable", "line": 483, "name": "__imp_GetWindowTextA", "signature": "extern PVOID __imp_GetWindowTextA;"}, {"kind": "variable", "line": 484, "name": "__imp_GetWindowTextW", "signature": "extern PVOID __imp_GetWindowTextW;"}, {"kind": "variable", "line": 485, "name": "__imp_GetClassNameA", "signature": "extern PVOID __imp_GetClassNameA;"}, {"kind": "variable", "line": 486, "name": "__imp_GetClassNameW", "signature": "extern PVOID __imp_GetClassNameW;"}, {"kind": "variable", "line": 487, "name": "__imp_SendMessageA", "signature": "extern PVOID __imp_SendMessageA;"}, {"kind": "variable", "line": 488, "name": "__imp_SendMessageW", "signature": "extern PVOID __imp_SendMessageW;"}, {"kind": "variable", "line": 489, "name": "__imp_EnumProcesses", "signature": "extern PVOID __imp_EnumProcesses;"}, {"kind": "variable", "line": 490, "name": "__imp_EnumProcessModules", "signature": "extern PVOID __imp_EnumProcessModules;"}, {"kind": "variable", "line": 491, "name": "__imp_GetModuleBaseNameA", "signature": "extern PVOID __imp_GetModuleBaseNameA;"}, {"kind": "variable", "line": 492, "name": "__imp_GetModuleBaseNameW", "signature": "extern PVOID __imp_GetModuleBaseNameW;"}, {"kind": "variable", "line": 493, "name": "__imp_GetModuleInformation", "signature": "extern PVOID __imp_GetModuleInformation;"}, {"kind": "variable", "line": 494, "name": "__imp_WSASocketA", "signature": "extern PVOID __imp_WSASocketA;"}, {"kind": "variable", "line": 495, "name": "__imp_WSASocketW", "signature": "extern PVOID __imp_WSASocketW;"}, {"kind": "variable", "line": 496, "name": "__imp_WSAStartup", "signature": "extern PVOID __imp_WSAStartup;"}, {"kind": "variable", "line": 497, "name": "__imp_WSACleanup", "signature": "extern PVOID __imp_WSACleanup;"}, {"kind": "variable", "line": 498, "name": "__imp_bind", "signature": "extern PVOID __imp_bind;"}, {"kind": "variable", "line": 499, "name": "__imp_listen", "signature": "extern PVOID __imp_listen;"}, {"kind": "variable", "line": 500, "name": "__imp_accept", "signature": "extern PVOID __imp_accept;"}, {"kind": "variable", "line": 501, "name": "__imp_connect", "signature": "extern PVOID __imp_connect;"}, {"kind": "variable", "line": 502, "name": "__imp_send", "signature": "extern PVOID __imp_send;"}, {"kind": "variable", "line": 503, "name": "__imp_recv", "signature": "extern PVOID __imp_recv;"}, {"kind": "variable", "line": 504, "name": "__imp_closesocket", "signature": "extern PVOID __imp_closesocket;"}, {"kind": "variable", "line": 505, "name": "__imp_ioctlsocket", "signature": "extern PVOID __imp_ioctlsocket;"}, {"kind": "variable", "line": 506, "name": "__imp_gethostname", "signature": "extern PVOID __imp_gethostname;"}, {"kind": "variable", "line": 507, "name": "__imp_gethostbyname", "signature": "extern PVOID __imp_gethostbyname;"}, {"kind": "variable", "line": 508, "name": "__imp_getaddrinfo", "signature": "extern PVOID __imp_getaddrinfo;"}, {"kind": "variable", "line": 509, "name": "__imp_freeaddrinfo", "signature": "extern PVOID __imp_freeaddrinfo;"}, {"kind": "variable", "line": 510, "name": "__imp_htons", "signature": "extern PVOID __imp_htons;"}, {"kind": "variable", "line": 511, "name": "__imp_ntohs", "signature": "extern PVOID __imp_ntohs;"}, {"kind": "variable", "line": 512, "name": "__imp_htonl", "signature": "extern PVOID __imp_htonl;"}, {"kind": "variable", "line": 513, "name": "__imp_ntohl", "signature": "extern PVOID __imp_ntohl;"}, {"kind": "variable", "line": 514, "name": "__imp_NetUserEnum", "signature": "extern PVOID __imp_NetUserEnum;"}, {"kind": "variable", "line": 515, "name": "__imp_NetLocalGroupEnum", "signature": "extern PVOID __imp_NetLocalGroupEnum;"}, {"kind": "variable", "line": 516, "name": "__imp_NetShareEnum", "signature": "extern PVOID __imp_NetShareEnum;"}, {"kind": "variable", "line": 517, "name": "__imp_NetWkstaUserEnum", "signature": "extern PVOID __imp_NetWkstaUserEnum;"}, {"kind": "variable", "line": 518, "name": "__imp_NetSessionEnum", "signature": "extern PVOID __imp_NetSessionEnum;"}, {"kind": "variable", "line": 519, "name": "__imp_NetApiBufferFree", "signature": "extern PVOID __imp_NetApiBufferFree;"}, {"kind": "variable", "line": 520, "name": "__imp_WNetOpenEnumA", "signature": "extern PVOID __imp_WNetOpenEnumA;"}, {"kind": "variable", "line": 521, "name": "__imp_WNetOpenEnumW", "signature": "extern PVOID __imp_WNetOpenEnumW;"}, {"kind": "variable", "line": 522, "name": "__imp_WNetEnumResourceA", "signature": "extern PVOID __imp_WNetEnumResourceA;"}, {"kind": "variable", "line": 523, "name": "__imp_WNetEnumResourceW", "signature": "extern PVOID __imp_WNetEnumResourceW;"}, {"kind": "variable", "line": 524, "name": "__imp_WNetCloseEnum", "signature": "extern PVOID __imp_WNetCloseEnum;"}, {"kind": "variable", "line": 525, "name": "__imp__stricmp", "signature": "extern PVOID __imp__stricmp;"}, {"kind": "variable", "line": 526, "name": "__imp_Process32Next", "signature": "extern PVOID __imp_Process32Next;"}, {"kind": "variable", "line": 527, "name": "__imp_IsWow64Process", "signature": "extern PVOID __imp_IsWow64Process;"}, {"kind": "variable", "line": 528, "name": "__imp_Process32First", "signature": "extern PVOID __imp_Process32First;"}, {"kind": "variable", "line": 529, "name": "__imp_CreateToolhelp32Snapshot", "signature": "extern PVOID __imp_CreateToolhelp32Snapshot;"}, {"kind": "variable", "line": 530, "name": "__imp_select", "signature": "extern PVOID __imp_select;"}, {"kind": "variable", "line": 531, "name": "__imp_CreateProcessA", "signature": "extern PVOID __imp_CreateProcessA;"}, {"kind": "variable", "line": 532, "name": "__imp_CreateProcessW", "signature": "extern PVOID __imp_CreateProcessW;"}, {"kind": "variable", "line": 533, "name": "__imp_SuspendThread", "signature": "extern PVOID __imp_SuspendThread;"}, {"kind": "variable", "line": 534, "name": "__imp_OpenThread", "signature": "extern PVOID __imp_OpenThread;"}, {"kind": "variable", "line": 535, "name": "__imp_Thread32First", "signature": "extern PVOID __imp_Thread32First;"}, {"kind": "variable", "line": 536, "name": "__imp_Thread32Next", "signature": "extern PVOID __imp_Thread32Next;"}, {"kind": "variable", "line": 537, "name": "__imp_NtQueryInformationThread", "signature": "extern PVOID __imp_NtQueryInformationThread;"}, {"kind": "variable", "line": 541, "name": "g_pNtCreateFileUnhooked", "signature": "extern PVOID g_pNtCreateFileUnhooked;"}, {"kind": "variable", "line": 542, "name": "g_pNtWriteVirtualMemoryUnhooked", "signature": "extern PVOID g_pNtWriteVirtualMemoryUnhooked;"}, {"kind": "variable", "line": 543, "name": "g_pNtProtectVirtualMemoryUnhooked", "signature": "extern PVOID g_pNtProtectVirtualMemoryUnhooked;"}, {"kind": "variable", "line": 544, "name": "g_pNtResumeThreadUnhooked", "signature": "extern PVOID g_pNtResumeThreadUnhooked;"}, {"kind": "variable", "line": 545, "name": "g_pNtCreateThreadExUnhooked", "signature": "extern PVOID g_pNtCreateThreadExUnhooked;"}, {"kind": "macro", "line": 548, "name": "IMAGE_REL_AMD64_ABSOLUTE", "signature": "#define IMAGE_REL_AMD64_ABSOLUTE"}, {"kind": "macro", "line": 549, "name": "IMAGE_REL_AMD64_ADDR64", "signature": "#define IMAGE_REL_AMD64_ADDR64"}, {"kind": "macro", "line": 550, "name": "IMAGE_REL_AMD64_ADDR32", "signature": "#define IMAGE_REL_AMD64_ADDR32"}, {"kind": "macro", "line": 551, "name": "IMAGE_REL_AMD64_ADDR32NB", "signature": "#define IMAGE_REL_AMD64_ADDR32NB"}, {"kind": "macro", "line": 552, "name": "IMAGE_REL_AMD64_REL32", "signature": "#define IMAGE_REL_AMD64_REL32"}, {"kind": "macro", "line": 553, "name": "IMAGE_REL_AMD64_REL32_1", "signature": "#define IMAGE_REL_AMD64_REL32_1"}, {"kind": "macro", "line": 554, "name": "IMAGE_REL_AMD64_REL32_2", "signature": "#define IMAGE_REL_AMD64_REL32_2"}, {"kind": "macro", "line": 555, "name": "IMAGE_REL_AMD64_REL32_3", "signature": "#define IMAGE_REL_AMD64_REL32_3"}, {"kind": "macro", "line": 556, "name": "IMAGE_REL_AMD64_REL32_4", "signature": "#define IMAGE_REL_AMD64_REL32_4"}, {"kind": "macro", "line": 557, "name": "IMAGE_REL_AMD64_REL32_5", "signature": "#define IMAGE_REL_AMD64_REL32_5"}, {"kind": "macro", "line": 558, "name": "IMAGE_REL_AMD64_SECTION", "signature": "#define IMAGE_REL_AMD64_SECTION"}, {"kind": "macro", "line": 559, "name": "IMAGE_REL_AMD64_SECREL", "signature": "#define IMAGE_REL_AMD64_SECREL"}, {"kind": "macro", "line": 560, "name": "IMAGE_REL_AMD64_SECREL7", "signature": "#define IMAGE_REL_AMD64_SECREL7"}, {"kind": "macro", "line": 561, "name": "IMAGE_REL_AMD64_TOKEN", "signature": "#define IMAGE_REL_AMD64_TOKEN"}, {"kind": "macro", "line": 562, "name": "IMAGE_REL_AMD64_SREL32", "signature": "#define IMAGE_REL_AMD64_SREL32"}, {"kind": "macro", "line": 563, "name": "IMAGE_REL_AMD64_PAIR", "signature": "#define IMAGE_REL_AMD64_PAIR"}, {"kind": "macro", "line": 564, "name": "IMAGE_REL_AMD64_SSPAN32", "signature": "#define IMAGE_REL_AMD64_SSPAN32"}]}, {"doc": "aes.c - tiny-AES-c (https://github.com/kokke/tiny-AES-c)", "id": "aes.c", "kind": "module", "label": "aes.c", "language": "c", "sha256": "12e247148b2d6453", "symbol_count": 43, "symbols": [{"kind": "function", "line": 13, "name": "getSBoxValue", "signature": "static uint8_t getSBoxValue(uint8_t num)"}, {"kind": "function", "line": 35, "name": "getSBoxInvert", "signature": "static uint8_t getSBoxInvert(uint8_t num)"}, {"kind": "function", "line": 57, "name": "Td0", "signature": "static uint8_t Td0(int x)"}, {"kind": "function", "line": 58, "name": "Td1", "signature": "static uint8_t Td1(int x)"}, {"kind": "function", "line": 59, "name": "Td2", "signature": "static uint8_t Td2(int x)"}, {"kind": "function", "line": 60, "name": "Td3", "signature": "static uint8_t Td3(int x)"}, {"kind": "function", "line": 61, "name": "Td4", "signature": "static uint8_t Td4(int x)"}, {"doc": "This function produces Nb(Nr+1) round keys. The round keys are used in each round to decrypt the states.", "kind": "function", "line": 166, "name": "KeyExpansion", "signature": "static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key)"}, {"kind": "function", "line": 239, "name": "AES_init_ctx", "signature": "void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key)"}, {"doc": "if (defined(CBC) && (CBC == 1)) || (defined(CTR) && (CTR == 1))", "kind": "function", "line": 244, "name": "AES_init_ctx_iv", "signature": "void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv)"}, {"kind": "function", "line": 249, "name": "AES_ctx_set_iv", "signature": "void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv)"}, {"doc": "This function adds the round key to state. The round key is added to the state by an XOR function.", "kind": "function", "line": 257, "name": "AddRoundKey", "signature": "static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)"}, {"doc": "The SubBytes Function Substitutes the values in the state matrix with values in an S-box.", "kind": "function", "line": 271, "name": "SubBytes", "signature": "static void SubBytes(state_t* state)"}, {"doc": "The ShiftRows() function shifts the rows in the state to the left. Each row is shifted with different offset. Offset = Row number. So the first row is not shifted.", "kind": "function", "line": 286, "name": "ShiftRows", "signature": "static void ShiftRows(state_t* state)"}, {"kind": "function", "line": 314, "name": "xtime", "signature": "static uint8_t xtime(uint8_t x)"}, {"doc": "MixColumns function mixes the columns of the state matrix", "kind": "function", "line": 320, "name": "MixColumns", "signature": "static void MixColumns(state_t* state)"}, {"doc": "Multiply is used to multiply numbers in the field GF(2^8) Note: The last call to xtime() is unneeded, but often ends up generating a smaller binary The compiler seems to be able to vectorize the operation better this way. See https://github.com/kokke/tiny-AES-c/pull/34 if MULTIPLY_AS_A_FUNCTION", "kind": "function", "line": 340, "name": "Multiply", "signature": "static uint8_t Multiply(uint8_t x, uint8_t y)"}, {"doc": "MixColumns function mixes the columns of the state matrix. The method used to multiply may be difficult to understand for the inexperienced. Please use the references to gain more information.", "kind": "function", "line": 370, "name": "InvMixColumns", "signature": "static void InvMixColumns(state_t* state)"}, {"doc": "The SubBytes Function Substitutes the values in the state matrix with values in an S-box.", "kind": "function", "line": 391, "name": "InvSubBytes", "signature": "static void InvSubBytes(state_t* state)"}, {"kind": "function", "line": 403, "name": "InvShiftRows", "signature": "static void InvShiftRows(state_t* state)"}, {"doc": "Cipher is the main function that encrypts the PlainText.", "kind": "function", "line": 433, "name": "Cipher", "signature": "static void Cipher(state_t* state, const uint8_t* RoundKey)"}, {"doc": "if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)", "kind": "function", "line": 459, "name": "InvCipher", "signature": "static void InvCipher(state_t* state, const uint8_t* RoundKey)"}, {"kind": "function", "line": 490, "name": "AES_ECB_encrypt", "signature": "void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf)"}, {"kind": "function", "line": 496, "name": "AES_ECB_decrypt", "signature": "void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf)"}, {"kind": "function", "line": 512, "name": "XorWithIv", "signature": "static void XorWithIv(uint8_t* buf, const uint8_t* Iv)"}, {"kind": "function", "line": 521, "name": "AES_CBC_encrypt_buffer", "signature": "void AES_CBC_encrypt_buffer(struct AES_ctx *ctx, uint8_t* buf, size_t length)"}, {"kind": "function", "line": 536, "name": "AES_CBC_decrypt_buffer", "signature": "void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)"}, {"doc": "XorWithIv(buf, ctx->Iv); memcpy(ctx->Iv, storeNextIv, AES_BLOCKLEN); buf += AES_BLOCKLEN; } } #endif // #if defined(CBC) && (CBC == 1) #if defined(CTR) && (CTR == 1) /* Symmetrical operation: same function for encrypting as for decrypting. Note any IV/nonce should never be reused with the same key", "kind": "function", "line": 558, "name": "AES_CTR_xcrypt_buffer", "signature": "void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)"}, {"kind": "macro", "line": 5, "name": "Nb", "signature": "#define Nb"}, {"kind": "macro", "line": 9, "name": "KEYLEN_256", "signature": "#define KEYLEN_256"}, {"kind": "macro", "line": 10, "name": "RKLENGTH", "signature": "#define RKLENGTH"}, {"kind": "macro", "line": 11, "name": "BLOCKLEN", "signature": "#define BLOCKLEN"}, {"kind": "macro", "line": 67, "name": "Nb", "signature": "#define Nb"}, {"kind": "macro", "line": 70, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 71, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 73, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 74, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 76, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 77, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 84, "name": "MULTIPLY_AS_A_FUNCTION", "signature": "#define MULTIPLY_AS_A_FUNCTION"}, {"kind": "macro", "line": 163, "name": "getSBoxValue", "signature": "#define getSBoxValue(num)"}, {"kind": "macro", "line": 349, "name": "Multiply", "signature": "#define Multiply(x, y)"}, {"kind": "macro", "line": 365, "name": "getSBoxInvert", "signature": "#define getSBoxInvert(num)"}]}, {"doc": "#define the macros below to 1/0 to enable/disable the mode of operation.", "id": "aes.h", "kind": "module", "label": "aes.h", "language": "h", "sha256": "e1e91ab2bbec246c", "symbol_count": 21, "symbols": [{"kind": "struct", "line": 33, "name": "AES_ctx"}, {"kind": "function", "line": 41, "name": "AES_init_ctx", "signature": "void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key);"}, {"doc": "if (defined(CBC) && (CBC == 1)) || (defined(CTR) && (CTR == 1))", "kind": "function", "line": 43, "name": "AES_init_ctx_iv", "signature": "void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv);"}, {"kind": "function", "line": 44, "name": "AES_ctx_set_iv", "signature": "void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv);"}, {"doc": "if defined(ECB) && (ECB == 1)", "kind": "function", "line": 48, "name": "AES_ECB_encrypt", "signature": "void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf);"}, {"kind": "function", "line": 49, "name": "AES_ECB_decrypt", "signature": "void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf);"}, {"doc": "if defined(CBC) && (CBC == 1)", "kind": "function", "line": 53, "name": "AES_CBC_encrypt_buffer", "signature": "void AES_CBC_encrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);"}, {"kind": "function", "line": 54, "name": "AES_CBC_decrypt_buffer", "signature": "void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);"}, {"doc": "if defined(CTR) && (CTR == 1)", "kind": "function", "line": 58, "name": "AES_CTR_xcrypt_buffer", "signature": "void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length);"}, {"kind": "macro", "line": 2, "name": "_AES_H_", "signature": "#define _AES_H_"}, {"kind": "macro", "line": 9, "name": "CBC", "signature": "#define CBC"}, {"kind": "macro", "line": 12, "name": "ECB", "signature": "#define ECB"}, {"kind": "macro", "line": 15, "name": "CTR", "signature": "#define CTR"}, {"kind": "macro", "line": 18, "name": "AES256", "signature": "#define AES256"}, {"kind": "macro", "line": 20, "name": "AES_BLOCKLEN", "signature": "#define AES_BLOCKLEN"}, {"kind": "macro", "line": 23, "name": "AES_KEYLEN", "signature": "#define AES_KEYLEN"}, {"kind": "macro", "line": 24, "name": "AES_keyExpSize", "signature": "#define AES_keyExpSize"}, {"kind": "macro", "line": 26, "name": "AES_KEYLEN", "signature": "#define AES_KEYLEN"}, {"kind": "macro", "line": 27, "name": "AES_keyExpSize", "signature": "#define AES_keyExpSize"}, {"kind": "macro", "line": 29, "name": "AES_KEYLEN", "signature": "#define AES_KEYLEN"}, {"kind": "macro", "line": 30, "name": "AES_keyExpSize", "signature": "#define AES_keyExpSize"}]}, {"doc": "This file is part of Black Basalt Beacon.  Black Basalt Beacon is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.  Black Basalt Beacon is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more details.  You should have received a copy of the GNU General Public License along with Black Basalt Beacon.  If not, see <https://www.gnu.org/licenses/>.  Copyright (c) LazyOwn RedTeam 2025. All rights reserved.", "id": "app.py", "kind": "module", "label": "app.py", "language": "py", "sha256": "57b21bdb023585b8", "symbol_count": 0, "symbols": []}, {"id": "beacon.c", "kind": "module", "label": "beacon.c", "language": "c", "sha256": "b40993d0cd7c01d2", "symbol_count": 214, "symbols": [{"kind": "struct", "line": 169, "name": "_UNICODE_STRING"}, {"kind": "struct", "line": 175, "name": "_OBJECT_ATTRIBUTES"}, {"kind": "struct", "line": 184, "name": "_IO_STATUS_BLOCK"}, {"kind": "struct", "line": 339, "name": "_PROCESS_BASIC_INFORMATION"}, {"kind": "struct", "line": 864, "name": "_LDR_DATA_TABLE_ENTRY"}, {"kind": "struct", "line": 874, "name": "_PEB_LDR_DATA"}, {"kind": "struct", "line": 883, "name": "_PEB"}, {"kind": "struct", "line": 349, "name": "ProxySession"}, {"kind": "struct", "line": 357, "name": "ProxyThreadData"}, {"kind": "struct", "line": 366, "name": "ReverseArgs"}, {"kind": "struct", "line": 371, "name": "PortScannerArgs"}, {"kind": "struct", "line": 378, "name": "LazyDataType"}, {"kind": "struct", "line": 386, "name": "ProxyListener"}, {"kind": "struct", "line": 395, "name": "SocksListener"}, {"kind": "struct", "line": 401, "name": "SocksConn"}, {"kind": "struct", "line": 925, "name": "PacketEncryptionContext"}, {"kind": "struct", "line": 939, "name": "PortResult"}, {"kind": "struct", "line": 2368, "name": "ArpScanArgs"}, {"doc": "================================================================================================= NTAPI TYPE DEFINITIONS (required for NtCreateFile) ================================================================================================= ifndef _NTDEF_", "kind": "type_alias", "line": 151, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"doc": "ifndef _NTSTATUS_DEFINED define _NTSTATUS_DEFINED", "kind": "type_alias", "line": 157, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"kind": "type_alias", "line": 168, "name": "Length", "signature": "typedef struct _UNICODE_STRING { USHORT Length;"}, {"kind": "type_alias", "line": 174, "name": "Length", "signature": "typedef struct _OBJECT_ATTRIBUTES { ULONG Length;"}, {"kind": "type_alias", "line": 183, "name": "Status", "signature": "typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status;"}, {"doc": "define CHECK_ERROR(cond, msg)     do {         if (!(cond)) {             printf(\"[-] %s: %lu\\n\", msg, GetLastError());             return FALSE;         }     } while(0)", "kind": "type_alias", "line": 337, "name": "ExitStatus", "signature": "typedef struct _PROCESS_BASIC_INFORMATION { LONG ExitStatus;"}, {"doc": "=== ESTRUCTURAS NECESARIAS (MinGW-safe) ===", "kind": "type_alias", "line": 862, "name": "InMemoryOrderLinks", "signature": "typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;"}, {"kind": "type_alias", "line": 873, "name": "Length", "signature": "typedef struct _PEB_LDR_DATA { DWORD Length;"}, {"kind": "type_alias", "line": 882, "name": "Reserved1", "signature": "typedef struct _PEB { BYTE Reserved1[2];"}, {"doc": "ifndef NTSTATUS", "kind": "type_alias", "line": 892, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"kind": "type_alias", "line": 900, "name": "NTSTATUS", "signature": "typedef LONG NTSTATUS;"}, {"kind": "function", "line": 45, "name": "bof_capture_reset", "signature": "static void bof_capture_reset(void)"}, {"kind": "function", "line": 62, "name": "bof_capture_end", "signature": "static void bof_capture_end(void)"}, {"kind": "function", "line": 69, "name": "bof_capture_debug_line", "signature": "static BOOL bof_capture_debug_line(const char *data, DWORD remaining)"}, {"kind": "function", "line": 78, "name": "bof_capture_append", "signature": "static void bof_capture_append(const char *data, DWORD len)"}, {"doc": "The C2 /bof/ endpoint serves base64(obj) + CRLF (the upstream wire format shared with the Linux beacon); decode before handing the raw COFF object to RunCOFF.", "kind": "function", "line": 105, "name": "bof_base64_decode", "signature": "static unsigned char *bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)"}, {"doc": "Convierte UTF-8 a wide string", "kind": "function", "line": 209, "name": "UTF8ToWide", "signature": "WCHAR* UTF8ToWide(const char* utf8)"}, {"kind": "function", "line": 264, "name": "valid_runtime_client_id", "signature": "static BOOL valid_runtime_client_id(const char* value)"}, {"kind": "function", "line": 275, "name": "init_client_id", "signature": "static void init_client_id(void)"}, {"doc": "Convierte RVA a offset en archivo", "kind": "function", "line": 503, "name": "RVAtoRawOffset", "signature": "PVOID RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)"}, {"doc": "Encuentra y copia el stub de la syscall", "kind": "function", "line": 509, "name": "GetSyscallStub", "signature": "BOOL GetSyscallStub(\n    LPCSTR functionName,\n    PIMAGE_EXPORT_DIRECTORY exportDirectory,\n    LP..."}, {"doc": "Inicializa los stubs unhooked desde disco", "kind": "function", "line": 544, "name": "InitializeUnhookedSyscalls", "signature": "BOOL InitializeUnhookedSyscalls()"}, {"doc": "Wrapper para reemplazar CreateFileA con NtCreateFile unhooked", "kind": "function", "line": 726, "name": "CreateFileA_Unhooked", "signature": "HANDLE CreateFileA_Unhooked(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURI..."}, {"doc": "Wrapper para reemplazar WriteProcessMemory con NtWriteVirtualMemory unhooked", "kind": "function", "line": 782, "name": "WriteProcessMemory_Unhooked", "signature": "BOOL WriteProcessMemory_Unhooked(\n    HANDLE hProcess,\n    LPVOID lpBaseAddress,\n    LPCVOID lpBu..."}, {"kind": "function", "line": 853, "name": "ExceptionFilter", "signature": "static LONG WINAPI ExceptionFilter(EXCEPTION_POINTERS *ExceptionInfo)"}, {"kind": "function", "line": 931, "name": "get_shell_cmd", "signature": "const char* get_shell_cmd()"}, {"kind": "function", "line": 1015, "name": "__declspec", "signature": "__declspec(dllexport) void BeaconDataParse(datap *parser, char *buffer, int size)"}, {"kind": "function", "line": 1032, "name": "__declspec", "signature": "__declspec(dllexport) char * BeaconDataPtr(datap * parser, int size)"}, {"kind": "function", "line": 1040, "name": "__declspec", "signature": "__declspec(dllexport) int BeaconDataInt(datap * parser)"}, {"kind": "function", "line": 1045, "name": "__declspec", "signature": "__declspec(dllexport) short BeaconDataShort(datap * parser)"}, {"kind": "function", "line": 1050, "name": "__declspec", "signature": "__declspec(dllexport) int BeaconDataLength(datap * parser)"}, {"kind": "function", "line": 1055, "name": "__declspec", "signature": "__declspec(dllexport) char * BeaconDataExtract(datap * parser, int * size)"}, {"kind": "function", "line": 1065, "name": "__declspec", "signature": "__declspec(dllexport) void BeaconPrintf(int type, const char * fmt, ...)"}, {"kind": "function", "line": 1117, "name": "__declspec", "signature": "__declspec(dllexport) void BeaconOutput(int type, const char * data, int len)"}, {"doc": "=== MAP DLL NAME TO REAL DLL ===", "kind": "function", "line": 1143, "name": "MapDllNameToModule", "signature": "HMODULE MapDllNameToModule(char* dllName)"}, {"kind": "function", "line": 1171, "name": "GetSyscallNumber", "signature": "DWORD GetSyscallNumber(PVOID func_addr)"}, {"kind": "function", "line": 1202, "name": "LoadTprtModule", "signature": "static HMODULE LoadTprtModule()"}, {"doc": "Maps syscall number -> stub address inside tprtdll's own NT syscall table.", "kind": "function", "line": 1213, "name": "InitializeTprtSyscalls", "signature": "BOOL InitializeTprtSyscalls()"}, {"kind": "function", "line": 1258, "name": "TprtStub", "signature": "PVOID TprtStub(DWORD ssn)"}, {"kind": "function", "line": 1269, "name": "syscall_origin_mode_name", "signature": "static const char* syscall_origin_mode_name(DWORD mode)"}, {"doc": "Effective syscall origin for the current mode (reported to the C2).", "kind": "function", "line": 1276, "name": "syscall_origin_effective", "signature": "static const char* syscall_origin_effective()"}, {"kind": "function", "line": 1281, "name": "set_syscall_origin", "signature": "BOOL set_syscall_origin(const char* name)"}, {"doc": "Stub for one call, honoring the selected origin.", "kind": "function", "line": 1295, "name": "TprtStubForCall", "signature": "PVOID TprtStubForCall(DWORD ssn)"}, {"kind": "function", "line": 1300, "name": "HellsGate", "signature": "DWORD HellsGate(DWORD ssn)"}, {"kind": "function", "line": 1306, "name": "__attribute__", "signature": "__attribute__((naked))\nNTSTATUS HellDescentRaw(\n    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,\n   ..."}, {"kind": "function", "line": 1322, "name": "HellDescent", "signature": "NTSTATUS HellDescent(\n    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,\n    DWORD64 arg4, DWORD64 arg..."}, {"kind": "function", "line": 1334, "name": "GetProcessIdByName", "signature": "DWORD GetProcessIdByName(const char* processName)"}, {"doc": "=== EJECUTAR TLS CALLBACKS ===", "kind": "function", "line": 1352, "name": "ExecuteTLSCallbacks", "signature": "void ExecuteTLSCallbacks(PVOID moduleBase)"}, {"doc": "=== Loads a module into memory ===", "kind": "function", "line": 1369, "name": "MapModuleToMemory", "signature": "PVOID MapModuleToMemory(unsigned char* fileBuffer, DWORD fileSize)"}, {"doc": "=== Runs the module (DllMain or EntryPoint) ===", "kind": "function", "line": 1458, "name": "ExecuteModule", "signature": "BOOL ExecuteModule(PVOID moduleBase)"}, {"doc": "=== Loads and runs a module from a URL ===", "kind": "function", "line": 1503, "name": "LoadModuleFromURL", "signature": "BOOL LoadModuleFromURL(const char* url)"}, {"doc": "=== XOR ===", "kind": "function", "line": 1547, "name": "xor_string", "signature": "void xor_string(char* data, size_t len, char key)"}, {"doc": "=== ANTI-ANALYSIS ===", "kind": "function", "line": 1554, "name": "anti_analysis", "signature": "BOOL anti_analysis()"}, {"kind": "function", "line": 1584, "name": "load_lazyconf", "signature": "BOOL load_lazyconf()"}, {"kind": "function", "line": 1856, "name": "GetNtdllBase", "signature": "HMODULE GetNtdllBase()"}, {"kind": "function", "line": 1904, "name": "isVMByMAC", "signature": "BOOL isVMByMAC()"}, {"doc": "=== EXTRAER SHELLCODE ===", "kind": "function", "line": 1975, "name": "extract_shellcode", "signature": "int extract_shellcode(const char* input, size_t len, unsigned char** out)"}, {"doc": "Function to convert hex to bytes", "kind": "function", "line": 2006, "name": "hex_char_to_byte", "signature": "BYTE hex_char_to_byte(char c)"}, {"kind": "function", "line": 2013, "name": "hex_to_bytes", "signature": "void hex_to_bytes(const char* hex, BYTE* output, size_t len)"}, {"doc": "=== executeLoader ===", "kind": "function", "line": 2020, "name": "executeLoader", "signature": "void executeLoader(void *arg)"}, {"doc": "======================== SHELL INJECTION FUNCTION ========================", "kind": "function", "line": 2076, "name": "ReverseShell", "signature": "void __cdecl ReverseShell(void* arg)"}, {"doc": "=== Hilo para leer salida del proceso (como en el ejemplo que funciona) ===", "kind": "function", "line": 2185, "name": "ReadFromProcess", "signature": "DWORD WINAPI ReadFromProcess(LPVOID lpParam)"}, {"kind": "function", "line": 2259, "name": "GetJitteredSleep", "signature": "DWORD GetJitteredSleep(DWORD base_ms)"}, {"kind": "function", "line": 2264, "name": "GetUsefulSoftware", "signature": "char* GetUsefulSoftware()"}, {"kind": "function", "line": 2299, "name": "base64_encode", "signature": "char* base64_encode(const unsigned char* data, size_t inputLen)"}, {"kind": "function", "line": 2335, "name": "base64_decode", "signature": "char* base64_decode(const char* input, size_t* out_len)"}, {"kind": "function", "line": 2375, "name": "tcp_probe_alive", "signature": "static int tcp_probe_alive(const char* ip)"}, {"kind": "function", "line": 2412, "name": "arp_scan_thread", "signature": "void WINAPI arp_scan_thread(void* param)"}, {"kind": "function", "line": 2430, "name": "discoverLocalHosts", "signature": "void discoverLocalHosts()"}, {"kind": "function", "line": 2494, "name": "discover_worker", "signature": "void WINAPI discover_worker(void* param)"}, {"kind": "function", "line": 2502, "name": "initProxy", "signature": "void initProxy()"}, {"doc": "Function to relay data between sockets", "kind": "function", "line": 2512, "name": "relay_thread", "signature": "void WINAPI relay_thread(void* param)"}, {"doc": "Your proxy_thread function using your exact structures", "kind": "function", "line": 2533, "name": "proxy_thread", "signature": "void WINAPI proxy_thread(void* param)"}, {"doc": "Thread para aceptar conexiones", "kind": "function", "line": 2604, "name": "proxy_accept_thread", "signature": "void WINAPI proxy_accept_thread(void* param)"}, {"kind": "function", "line": 2672, "name": "startProxy", "signature": "BOOL startProxy(const char* listenAddr, const char* targetAddr)"}, {"kind": "function", "line": 2759, "name": "stopProxy", "signature": "BOOL stopProxy(const char* listenAddr)"}, {"kind": "function", "line": 2811, "name": "cleanupProxy", "signature": "void cleanupProxy()"}, {"doc": "Minimal SOCKS5 (CONNECT) listener for operator-side pivoting.", "kind": "function", "line": 2843, "name": "socks_read_full", "signature": "static BOOL socks_read_full(SOCKET sock, unsigned char* buffer, int length)"}, {"kind": "function", "line": 2855, "name": "socks_write_full", "signature": "static BOOL socks_write_full(SOCKET sock, const unsigned char* buffer, int length)"}, {"kind": "function", "line": 2867, "name": "socks_relay_pair", "signature": "static void socks_relay_pair(SOCKET client, SOCKET server)"}, {"kind": "function", "line": 2885, "name": "socks_client_thread", "signature": "void WINAPI socks_client_thread(void* param)"}, {"kind": "function", "line": 3015, "name": "socks_accept_thread", "signature": "void WINAPI socks_accept_thread(void* param)"}, {"kind": "function", "line": 3038, "name": "startSocks", "signature": "BOOL startSocks(int listenPort)"}, {"kind": "function", "line": 3091, "name": "stopSocks", "signature": "BOOL stopSocks(int listenPort)"}, {"doc": "Simplified function for directory compression", "kind": "function", "line": 3111, "name": "compressDirectory", "signature": "BOOL compressDirectory(const char* dirPath)"}, {"doc": "Para netconfig", "kind": "function", "line": 3121, "name": "getNetworkConfig", "signature": "char* getNetworkConfig()"}, {"kind": "function", "line": 3125, "name": "UploadFileToC2", "signature": "BOOL UploadFileToC2(const char* url, const char* filePath)"}, {"doc": "=== handleUpload: sends from the beacon to the C2 ===", "kind": "function", "line": 3297, "name": "handleUpload", "signature": "BOOL handleUpload(const char* command)"}, {"doc": "Function to check whether a file exists", "kind": "function", "line": 3318, "name": "FileExistsA", "signature": "BOOL FileExistsA(const char* filePath)"}, {"doc": "selfdestruct.c", "kind": "function", "line": 3323, "name": "selfDestruct", "signature": "void selfDestruct()"}, {"kind": "function", "line": 3379, "name": "stristr", "signature": "char* stristr(const char* str, const char* pattern)"}, {"kind": "function", "line": 3395, "name": "isSensitiveFile", "signature": "int isSensitiveFile(const char* filename)"}, {"kind": "function", "line": 3442, "name": "searchCredentials", "signature": "char* searchCredentials(const char* basePath)"}, {"doc": "Ofusca los timestamps de un archivo", "kind": "function", "line": 3571, "name": "obfuscateFileTimestamp", "signature": "BOOL obfuscateFileTimestamp(const char* filepath)"}, {"doc": "Recorre directorios buscando archivos sensibles", "kind": "function", "line": 3601, "name": "obfuscateFileTimestamps", "signature": "void obfuscateFileTimestamps(const char* basePath, int depth)"}, {"doc": "traffic.c", "kind": "function", "line": 3665, "name": "simulateLegitimateTraffic", "signature": "void simulateLegitimateTraffic(void* param)"}, {"kind": "function", "line": 3744, "name": "restartClient", "signature": "void restartClient()"}, {"kind": "function", "line": 3785, "name": "checkDebuggers", "signature": "BOOL checkDebuggers()"}, {"kind": "function", "line": 3847, "name": "MapPEToMemory", "signature": "unsigned char* MapPEToMemory(unsigned char* rawPE, DWORD rawSize, DWORD* mappedSize)"}, {"kind": "function", "line": 3870, "name": "downloadAndExecute", "signature": "BOOL downloadAndExecute(const char* url, const char* targetProcess)"}, {"kind": "function", "line": 3920, "name": "DecryptPacket", "signature": "BOOL DecryptPacket(BYTE* buffer, DWORD* buffer_len)"}, {"kind": "function", "line": 4016, "name": "GetIPs", "signature": "char* GetIPs()"}, {"kind": "function", "line": 4050, "name": "GetHostname", "signature": "char* GetHostname()"}, {"kind": "function", "line": 4066, "name": "GetUsername", "signature": "char* GetUsername()"}, {"kind": "function", "line": 4083, "name": "patchAMSI", "signature": "BOOL patchAMSI(void)"}, {"doc": "==================================================================== PE HELPERS (usando winnt.h) ====================================================================", "kind": "function", "line": 4101, "name": "get_nt_headers", "signature": "PIMAGE_NT_HEADERS get_nt_headers(BYTE* buffer)"}, {"kind": "function", "line": 4110, "name": "is_64bit", "signature": "BOOL is_64bit(BYTE* buffer)"}, {"kind": "function", "line": 4116, "name": "get_image_size", "signature": "DWORD get_image_size(BYTE* buffer)"}, {"kind": "function", "line": 4122, "name": "get_entry_point_rva", "signature": "DWORD get_entry_point_rva(BYTE* buffer)"}, {"kind": "function", "line": 4128, "name": "pe_buffer_to_virtual_image", "signature": "BYTE* pe_buffer_to_virtual_image(BYTE* raw_buffer, DWORD* out_size)"}, {"kind": "function", "line": 4158, "name": "create_suspended_process", "signature": "BOOL create_suspended_process(char* path, PROCESS_INFORMATION* pi)"}, {"kind": "function", "line": 4165, "name": "get_remote_image_base", "signature": "ULONGLONG get_remote_image_base(PROCESS_INFORMATION* pi, BOOL is_32bit_target)"}, {"kind": "function", "line": 4259, "name": "update_remote_entry_point", "signature": "BOOL update_remote_entry_point(PROCESS_INFORMATION* pi, ULONGLONG entry_point_va, BOOL is_32bit)"}, {"doc": "==================================================================== MAIN FUNCTION: overWrite ====================================================================", "kind": "function", "line": 4286, "name": "overWrite", "signature": "void overWrite(const char* targetPath, const char* payloadPath)"}, {"doc": "Limpia el historial de comandos de la consola actual", "kind": "function", "line": 4393, "name": "cleanSystemLogs", "signature": "void cleanSystemLogs()"}, {"doc": "ensurePersistence.c", "kind": "function", "line": 4430, "name": "ensurePersistence", "signature": "BOOL ensurePersistence()"}, {"doc": "isSandboxEnvironment.c", "kind": "function", "line": 4491, "name": "isSandboxEnvironment", "signature": "BOOL isSandboxEnvironment()"}, {"kind": "function", "line": 4561, "name": "tryPrivilegeEscalation", "signature": "void tryPrivilegeEscalation()"}, {"kind": "function", "line": 4566, "name": "executeUACBypass", "signature": "BOOL executeUACBypass(const char* payloadPath)"}, {"kind": "function", "line": 4619, "name": "scanPort", "signature": "void scanPort(void* arg)"}, {"doc": "PortScanner.c", "kind": "function", "line": 4670, "name": "PortScanner", "signature": "void PortScanner(char* targetIP, int* ports, int numPorts)"}, {"kind": "function", "line": 4715, "name": "PortScannerWrapper", "signature": "void PortScannerWrapper(void* arg)"}, {"doc": "=== EARLY BIRD + SYSCALL INJECTION ===", "kind": "function", "line": 4738, "name": "EarlyBirdInject", "signature": "BOOL EarlyBirdInject(unsigned char* shellcode, int shellcode_len)"}, {"kind": "function", "line": 4967, "name": "init_aes_context", "signature": "PacketEncryptionContext* init_aes_context(const char* key_hex)"}, {"doc": "retry_http_request.c", "kind": "function", "line": 4985, "name": "retry_http_request", "signature": "char* retry_http_request(const char* url, const char* method, const char* data, int max_retries)"}, {"doc": "exec_cmd.c", "kind": "function", "line": 5239, "name": "exec_cmd", "signature": "char* exec_cmd(const char* cmd)"}, {"doc": "c2.c (replaces the current function)", "kind": "function", "line": 5267, "name": "GetC2Command", "signature": "char* GetC2Command(const char* host, const char* path)"}, {"kind": "function", "line": 5414, "name": "DownloadToBuffer", "signature": "unsigned char* DownloadToBuffer(const char* url, DWORD* fileSize)"}, {"kind": "function", "line": 5508, "name": "DownloadFromURL", "signature": "BOOL DownloadFromURL(const char* url, const char* filepath)"}, {"kind": "function", "line": 5539, "name": "encrypt_data", "signature": "char* encrypt_data(const char* data)"}, {"kind": "function", "line": 5597, "name": "isValidUUID", "signature": "BOOL isValidUUID(const char* uuid)"}, {"kind": "function", "line": 5622, "name": "deleteFilesDelay", "signature": "void deleteFilesDelay(void* arg)"}, {"kind": "function", "line": 5636, "name": "executeCommand", "signature": "void executeCommand(void* cmdPtr)"}, {"kind": "function", "line": 5645, "name": "handleAtomic", "signature": "void handleAtomic(char* command)"}, {"doc": "=== handleDownload: descarga del C2 al beacon ===", "kind": "function", "line": 5768, "name": "handleDownload", "signature": "BOOL handleDownload(const char* command)"}, {"kind": "function", "line": 5788, "name": "SerializeBeaconString", "signature": "void SerializeBeaconString(char* buffer, int* offset, const char* str)"}, {"kind": "function", "line": 5797, "name": "BeaconDataSerializeString", "signature": "void BeaconDataSerializeString(char* buffer, int* offset, const char* str)"}, {"kind": "function", "line": 5805, "name": "go", "signature": "void go(unsigned char * bof_data, int bof_size, char * args, int args_len)"}, {"kind": "function", "line": 5828, "name": "hooked", "signature": "int hooked()"}, {"doc": "Main command handling function", "kind": "function", "line": 5895, "name": "handleAdversary", "signature": "void handleAdversary(char* command)"}, {"doc": "main.c", "kind": "function", "line": 6459, "name": "main", "signature": "int main()"}, {"kind": "macro", "line": 1, "name": "PSAPI_VERSION", "signature": "#define PSAPI_VERSION"}, {"kind": "macro", "line": 2, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 39, "name": "BOF_CAPTURE_MAX", "signature": "#define BOF_CAPTURE_MAX"}, {"kind": "macro", "line": 156, "name": "_NTSTATUS_DEFINED", "signature": "#define _NTSTATUS_DEFINED"}, {"kind": "macro", "line": 161, "name": "NT_SUCCESS", "signature": "#define NT_SUCCESS(Status)"}, {"kind": "macro", "line": 192, "name": "OBJ_CASE_INSENSITIVE", "signature": "#define OBJ_CASE_INSENSITIVE"}, {"kind": "macro", "line": 194, "name": "FILE_SYNCHRONOUS_IO_NONALERT", "signature": "#define FILE_SYNCHRONOUS_IO_NONALERT"}, {"kind": "macro", "line": 196, "name": "FILE_NON_DIRECTORY_FILE", "signature": "#define FILE_NON_DIRECTORY_FILE"}, {"kind": "macro", "line": 197, "name": "FILE_DIRECTORY_FILE", "signature": "#define FILE_DIRECTORY_FILE"}, {"kind": "macro", "line": 240, "name": "XOR_KEY", "signature": "#define XOR_KEY"}, {"kind": "macro", "line": 241, "name": "DEBUG", "signature": "#define DEBUG"}, {"kind": "macro", "line": 242, "name": "TIMEOUT", "signature": "#define TIMEOUT"}, {"kind": "macro", "line": 243, "name": "MAX_RESPONSE_SIZE", "signature": "#define MAX_RESPONSE_SIZE"}, {"kind": "macro", "line": 244, "name": "C2_URL", "signature": "#define C2_URL"}, {"kind": "macro", "line": 245, "name": "MALEABLE", "signature": "#define MALEABLE"}, {"kind": "macro", "line": 246, "name": "CLIENT_ID", "signature": "#define CLIENT_ID"}, {"kind": "macro", "line": 247, "name": "LCLIENT_ID", "signature": "#define LCLIENT_ID"}, {"kind": "macro", "line": 248, "name": "SLEEP_BASE", "signature": "#define SLEEP_BASE"}, {"kind": "macro", "line": 249, "name": "MIN_JITTER", "signature": "#define MIN_JITTER"}, {"kind": "macro", "line": 250, "name": "MAX_JITTER", "signature": "#define MAX_JITTER"}, {"kind": "macro", "line": 251, "name": "MAX_RETRIES", "signature": "#define MAX_RETRIES"}, {"kind": "macro", "line": 252, "name": "C2_HOST", "signature": "#define C2_HOST"}, {"kind": "macro", "line": 253, "name": "LC2_HOST", "signature": "#define LC2_HOST"}, {"kind": "macro", "line": 254, "name": "C2_USER", "signature": "#define C2_USER"}, {"kind": "macro", "line": 255, "name": "C2_PASS", "signature": "#define C2_PASS"}, {"kind": "macro", "line": 256, "name": "C2_PORT", "signature": "#define C2_PORT"}, {"kind": "macro", "line": 257, "name": "CONFIG_PATH", "signature": "#define CONFIG_PATH"}, {"kind": "macro", "line": 258, "name": "C2_PATH", "signature": "#define C2_PATH"}, {"kind": "macro", "line": 259, "name": "LC2_PATH", "signature": "#define LC2_PATH"}, {"kind": "macro", "line": 301, "name": "min", "signature": "#define min(a,b)"}, {"kind": "macro", "line": 304, "name": "SECURITY_FLAG_IGNORE_REVOCATION", "signature": "#define SECURITY_FLAG_IGNORE_REVOCATION"}, {"kind": "macro", "line": 307, "name": "INVALID_SOCKET", "signature": "#define INVALID_SOCKET"}, {"kind": "macro", "line": 309, "name": "USER_AGENT", "signature": "#define USER_AGENT"}, {"kind": "macro", "line": 310, "name": "USER_AGENT_A", "signature": "#define USER_AGENT_A"}, {"kind": "macro", "line": 311, "name": "IMAGE_DOS_SIGNATURE", "signature": "#define IMAGE_DOS_SIGNATURE"}, {"kind": "macro", "line": 312, "name": "IMAGE_NT_SIGNATURE", "signature": "#define IMAGE_NT_SIGNATURE"}, {"kind": "macro", "line": 313, "name": "IMAGE_NT_OPTIONAL_HDR32_MAGIC", "signature": "#define IMAGE_NT_OPTIONAL_HDR32_MAGIC"}, {"kind": "macro", "line": 314, "name": "IMAGE_NT_OPTIONAL_HDR64_MAGIC", "signature": "#define IMAGE_NT_OPTIONAL_HDR64_MAGIC"}, {"kind": "macro", "line": 316, "name": "SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE", "signature": "#define SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE"}, {"kind": "macro", "line": 319, "name": "SECURITY_FLAG_IGNORE_INVALID_POLICY", "signature": "#define SECURITY_FLAG_IGNORE_INVALID_POLICY"}, {"kind": "macro", "line": 322, "name": "_SECURITY_PACKAGE_DEFINITION_", "signature": "#define _SECURITY_PACKAGE_DEFINITION_"}, {"kind": "macro", "line": 325, "name": "_PROCESS_BASIC_INFORMATION_", "signature": "#define _PROCESS_BASIC_INFORMATION_"}, {"kind": "macro", "line": 327, "name": "_SP_LSA_MODE_INITIALIZE_DEFINED_", "signature": "#define _SP_LSA_MODE_INITIALIZE_DEFINED_"}, {"kind": "macro", "line": 333, "name": "ProcessBasicInformation", "signature": "#define ProcessBasicInformation"}, {"kind": "macro", "line": 336, "name": "CHECK_ERROR", "signature": "#define CHECK_ERROR(cond, msg)"}, {"kind": "macro", "line": 449, "name": "SYSCALL_STUB_SIZE", "signature": "#define SYSCALL_STUB_SIZE"}, {"kind": "macro", "line": 831, "name": "NUM_USER_AGENTS", "signature": "#define NUM_USER_AGENTS"}, {"kind": "macro", "line": 840, "name": "NUM_URLS", "signature": "#define NUM_URLS"}, {"kind": "macro", "line": 847, "name": "NUM_UAS", "signature": "#define NUM_UAS"}, {"kind": "macro", "line": 896, "name": "NT_SUCCESS", "signature": "#define NT_SUCCESS(Status)"}, {"kind": "macro", "line": 1190, "name": "TPRT_MAX_SSN", "signature": "#define TPRT_MAX_SSN"}, {"kind": "macro", "line": 1191, "name": "TPRT_NAME_XOR", "signature": "#define TPRT_NAME_XOR"}, {"kind": "macro", "line": 1264, "name": "SYSCALL_ORIGIN_AUTO", "signature": "#define SYSCALL_ORIGIN_AUTO"}, {"kind": "macro", "line": 1265, "name": "SYSCALL_ORIGIN_TPRT", "signature": "#define SYSCALL_ORIGIN_TPRT"}, {"kind": "macro", "line": 1266, "name": "SYSCALL_ORIGIN_NTDLL", "signature": "#define SYSCALL_ORIGIN_NTDLL"}]}, {"id": "beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "7bf62900a9cdae47", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/blister_loader/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "6d9b098cdd311906", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/blister_loader/blister_loader.c", "kind": "module", "label": "blister_loader.c", "language": "c", "sha256": "ae2691393f48c2cb", "symbol_count": 16, "symbols": [{"kind": "function", "line": 42, "name": "bl_strlen", "signature": "static int bl_strlen(const char *s)"}, {"kind": "function", "line": 49, "name": "bl_copy", "signature": "static int bl_copy(char *dst, int cap, const char *src)"}, {"kind": "function", "line": 62, "name": "bl_eq_ci", "signature": "static int bl_eq_ci(const char *a, const char *b)"}, {"kind": "function", "line": 76, "name": "bl_starts_ci", "signature": "static int bl_starts_ci(const char *text, const char *prefix)"}, {"kind": "function", "line": 90, "name": "bl_contains", "signature": "static int bl_contains(const char *text, const char *needle)"}, {"kind": "function", "line": 102, "name": "b64_value", "signature": "static int b64_value(unsigned char c)"}, {"kind": "function", "line": 111, "name": "decode_b64_file", "signature": "static int decode_b64_file(\n    CreateFileA_t create_file,\n    ReadFile_t read_file,\n    WriteFil..."}, {"kind": "function", "line": 182, "name": "next_token", "signature": "static int next_token(char **cursor, char *end, char *out, int cap)"}, {"kind": "function", "line": 195, "name": "state_name", "signature": "static const char *state_name(DWORD state)"}, {"kind": "function", "line": 208, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 18, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 19, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "macro", "line": 5, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 8, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}, {"kind": "macro", "line": 12, "name": "ERROR_SERVICE_EXISTS", "signature": "#define ERROR_SERVICE_EXISTS"}, {"kind": "macro", "line": 15, "name": "ERROR_SERVICE_ALREADY_RUNNING", "signature": "#define ERROR_SERVICE_ALREADY_RUNNING"}]}, {"id": "bof/calc/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "999fd68c034ff4ab", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/calc/calc.c", "kind": "module", "label": "calc.c", "language": "c", "sha256": "0af0d47c3a77f7cd", "symbol_count": 6, "symbols": [{"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 34, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_GetModuleHandleA", "signature": "extern FARPROC __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern FARPROC __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_LoadLibraryA", "signature": "extern FARPROC __imp_LoadLibraryA;"}, {"kind": "variable", "line": 29, "name": "__imp_GetComputerNameA", "signature": "extern FARPROC __imp_GetComputerNameA;"}, {"kind": "variable", "line": 30, "name": "__imp_CloseHandle", "signature": "extern FARPROC __imp_CloseHandle;"}]}, {"id": "bof/desktop_vnc/desktop_vnc.c", "kind": "module", "label": "desktop_vnc.c", "language": "c", "sha256": "beb78a756488d360", "symbol_count": 67, "symbols": [{"kind": "struct", "line": 103, "name": "api_t"}, {"kind": "struct", "line": 126, "name": "vnc_ctx_t"}, {"kind": "function", "line": 141, "name": "heap_get", "signature": "static void *heap_get(SIZE_T size)"}, {"kind": "function", "line": 147, "name": "heap_drop", "signature": "static void heap_drop(void *ptr)"}, {"kind": "function", "line": 153, "name": "memzero", "signature": "static void memzero(void *dst, SIZE_T len)"}, {"kind": "function", "line": 160, "name": "close_handle", "signature": "static void close_handle(HANDLE handle)"}, {"kind": "function", "line": 166, "name": "rows_differ", "signature": "static int rows_differ(const unsigned short *a, const unsigned short *b, int words)"}, {"kind": "function", "line": 176, "name": "load_module", "signature": "static void *load_module(const char *name)"}, {"kind": "function", "line": 181, "name": "proc_addr", "signature": "static void *proc_addr(void *module, const char *name)"}, {"kind": "function", "line": 188, "name": "fill_api", "signature": "static void fill_api(api_t *api)"}, {"kind": "function", "line": 215, "name": "b64_encode", "signature": "static void b64_encode(const unsigned char *src, int len, char *dst, int *out_len)"}, {"kind": "function", "line": 246, "name": "emit_b64", "signature": "static void emit_b64(const unsigned char *data, int len, const char *header)"}, {"kind": "function", "line": 277, "name": "rle_gray", "signature": "static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray, int count)"}, {"kind": "function", "line": 294, "name": "append_str", "signature": "static void append_str(char **cursor, const char *text)"}, {"kind": "function", "line": 300, "name": "append_int", "signature": "static void append_int(char **cursor, int value)"}, {"kind": "function", "line": 318, "name": "parse_tokens", "signature": "static void parse_tokens(const char *args, char tokens[8][32], int *token_count)"}, {"kind": "function", "line": 337, "name": "token_int", "signature": "static int token_int(const char *token, int fallback)"}, {"kind": "function", "line": 354, "name": "go_snap", "signature": "static void go_snap(const char *args)"}, {"kind": "function", "line": 502, "name": "rgb565_capture", "signature": "static void rgb565_capture(vnc_ctx_t *ctx)"}, {"kind": "function", "line": 559, "name": "sock_send_all", "signature": "static int sock_send_all(SOCKET sock, const char *data, int len)"}, {"kind": "function", "line": 572, "name": "sock_recv_fill", "signature": "static int sock_recv_fill(SOCKET sock, char *buffer, int len)"}, {"kind": "function", "line": 585, "name": "put_u16", "signature": "static void put_u16(char *dst, int value)"}, {"kind": "function", "line": 591, "name": "put_u32", "signature": "static void put_u32(char *dst, int value)"}, {"kind": "function", "line": 599, "name": "rfb_handshake", "signature": "static int rfb_handshake(SOCKET client, vnc_ctx_t *ctx)"}, {"kind": "function", "line": 647, "name": "send_framebuffer_update", "signature": "static void send_framebuffer_update(SOCKET client, vnc_ctx_t *ctx, int incremental)"}, {"kind": "function", "line": 710, "name": "rfb_pointer_event", "signature": "static void rfb_pointer_event(vnc_ctx_t *ctx, const char *msg, unsigned char *prev_mask)"}, {"kind": "function", "line": 740, "name": "rfb_key_event", "signature": "static void rfb_key_event(vnc_ctx_t *ctx, const char *msg)"}, {"kind": "function", "line": 839, "name": "serve_client", "signature": "static void serve_client(SOCKET client, vnc_ctx_t *ctx)"}, {"kind": "function", "line": 932, "name": "vnc_server_thread", "signature": "static DWORD WINAPI vnc_server_thread(void *arg)"}, {"kind": "function", "line": 979, "name": "go_serve", "signature": "static void go_serve(const char *args)"}, {"kind": "function", "line": 1111, "name": "go_stop", "signature": "static void go_stop(void)"}, {"kind": "function", "line": 1132, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "function", "line": 13, "name": "desktop", "signature": "* watch the live desktop (MITRE T1021.005). * mode = view (default) or full (mouse + keyboard * injection, a documented lab capability). * stop signal the serve thread (named event) to exit. * * Every"}, {"kind": "function", "line": 45, "name": "BeaconPrintf", "signature": "extern void BeaconPrintf(int type, const char *fmt, ...);"}, {"kind": "function", "line": 77, "name": "short", "signature": "typedef unsigned short (WINAPI *htons_t)(unsigned short);"}, {"kind": "function", "line": 78, "name": "long", "signature": "typedef unsigned long (WINAPI *htonl_t)(unsigned long);"}, {"kind": "variable", "line": 47, "name": "__imp_WSAStartup", "signature": "extern void *__imp_WSAStartup;"}, {"kind": "variable", "line": 48, "name": "__imp_WSASocketA", "signature": "extern void *__imp_WSASocketA;"}, {"kind": "variable", "line": 49, "name": "__imp_bind", "signature": "extern void *__imp_bind;"}, {"kind": "variable", "line": 50, "name": "__imp_listen", "signature": "extern void *__imp_listen;"}, {"kind": "variable", "line": 51, "name": "__imp_accept", "signature": "extern void *__imp_accept;"}, {"kind": "variable", "line": 52, "name": "__imp_send", "signature": "extern void *__imp_send;"}, {"kind": "variable", "line": 53, "name": "__imp_recv", "signature": "extern void *__imp_recv;"}, {"kind": "variable", "line": 54, "name": "__imp_closesocket", "signature": "extern void *__imp_closesocket;"}, {"kind": "variable", "line": 55, "name": "__imp_htons", "signature": "extern void *__imp_htons;"}, {"kind": "variable", "line": 56, "name": "__imp_htonl", "signature": "extern void *__imp_htonl;"}, {"kind": "variable", "line": 57, "name": "__imp_select", "signature": "extern void *__imp_select;"}, {"kind": "variable", "line": 58, "name": "__imp_ioctlsocket", "signature": "extern void *__imp_ioctlsocket;"}, {"kind": "variable", "line": 59, "name": "__imp_LoadLibraryA", "signature": "extern void *__imp_LoadLibraryA;"}, {"kind": "variable", "line": 60, "name": "__imp_GetModuleHandleA", "signature": "extern void *__imp_GetModuleHandleA;"}, {"kind": "variable", "line": 61, "name": "__imp_GetProcAddress", "signature": "extern void *__imp_GetProcAddress;"}, {"kind": "variable", "line": 62, "name": "__imp_VirtualAlloc", "signature": "extern void *__imp_VirtualAlloc;"}, {"kind": "variable", "line": 63, "name": "__imp_VirtualFree", "signature": "extern void *__imp_VirtualFree;"}, {"kind": "variable", "line": 64, "name": "__imp_CreateThread", "signature": "extern void *__imp_CreateThread;"}, {"kind": "variable", "line": 65, "name": "__imp_Sleep", "signature": "extern void *__imp_Sleep;"}, {"kind": "variable", "line": 66, "name": "__imp_CloseHandle", "signature": "extern void *__imp_CloseHandle;"}, {"kind": "variable", "line": 67, "name": "__imp_GetTickCount64", "signature": "extern void *__imp_GetTickCount64;"}, {"kind": "macro", "line": 29, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 33, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 34, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}, {"kind": "macro", "line": 36, "name": "DVNC_MAX_B64", "signature": "#define DVNC_MAX_B64"}, {"kind": "macro", "line": 37, "name": "DVNC_CHUNK", "signature": "#define DVNC_CHUNK"}, {"kind": "macro", "line": 38, "name": "DVNC_EVENT_NAME", "signature": "#define DVNC_EVENT_NAME"}, {"kind": "macro", "line": 39, "name": "DVNC_DEFAULT_PORT", "signature": "#define DVNC_DEFAULT_PORT"}, {"kind": "macro", "line": 40, "name": "DVNC_DEFAULT_SCALE", "signature": "#define DVNC_DEFAULT_SCALE"}, {"kind": "macro", "line": 41, "name": "DVNC_POLL_MS", "signature": "#define DVNC_POLL_MS"}, {"kind": "macro", "line": 42, "name": "FIONBIO_IOCTL", "signature": "#define FIONBIO_IOCTL"}]}, {"id": "bof/etw/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "73e4412ef1b359dd", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/etw/etw.c", "kind": "module", "label": "etw.c", "language": "c", "sha256": "5027fc7b285855b1", "symbol_count": 5, "symbols": [{"kind": "function", "line": 26, "name": "go", "signature": "void go(char *a,int l)"}, {"doc": "include <windows.h> include \"beacon.h\"", "kind": "variable", "line": 22, "name": "__imp_GetModuleHandleA", "signature": "extern PVOID __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 23, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 24, "name": "__imp_VirtualProtect", "signature": "extern PVOID __imp_VirtualProtect;"}, {"kind": "variable", "line": 25, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}]}, {"id": "bof/test/Test.c", "kind": "module", "label": "Test.c", "language": "c", "sha256": "67be641c41f23622", "symbol_count": 1, "symbols": [{"kind": "function", "line": 3, "name": "go", "signature": "void go(char *args, int alen)"}]}, {"id": "bof/test/amsibypass.c", "kind": "module", "label": "amsibypass.c", "language": "c", "sha256": "41ce083250555650", "symbol_count": 5, "symbols": [{"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 34, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_VirtualProtect", "signature": "extern PVOID __imp_VirtualProtect;"}, {"kind": "variable", "line": 29, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}]}, {"id": "bof/test/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "7544d638e4621997", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/test/cmdwhoami.c", "kind": "module", "label": "cmdwhoami.c", "language": "c", "sha256": "b9928caaa308aaaa", "symbol_count": 4, "symbols": [{"kind": "function", "line": 43, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}]}, {"id": "bof/test/disablelog.c", "kind": "module", "label": "disablelog.c", "language": "c", "sha256": "4ad92928c1a0bebd", "symbol_count": 9, "symbols": [{"kind": "function", "line": 37, "name": "my_wcscmp", "signature": "static int my_wcscmp(const wchar_t *s1, const wchar_t *s2)"}, {"kind": "function", "line": 69, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 27, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 28, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 29, "name": "__imp_GetModuleHandleA", "signature": "extern PVOID __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 30, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "variable", "line": 31, "name": "__imp_OpenProcess", "signature": "extern PVOID __imp_OpenProcess;"}, {"kind": "macro", "line": 20, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 34, "name": "NT_SUCCESS", "signature": "#define NT_SUCCESS(x)"}]}, {"id": "bof/test/getenv.c", "kind": "module", "label": "getenv.c", "language": "c", "sha256": "dd4b8a3dd497bb23", "symbol_count": 2, "symbols": [{"kind": "function", "line": 25, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_GetEnvironmentVariableA", "signature": "extern PVOID __imp_GetEnvironmentVariableA;"}]}, {"id": "bof/test/loadvnc.c", "kind": "module", "label": "loadvnc.c", "language": "c", "sha256": "f6f6eeee3831e0dd", "symbol_count": 8, "symbols": [{"kind": "struct", "line": 35, "name": "_PROCESSENTRY32"}, {"doc": "================================ MANUAL DEFINITIONS ================================ define TH32CS_SNAPPROCESS 0x00000002", "kind": "type_alias", "line": 34, "name": "dwSize", "signature": "typedef struct _PROCESSENTRY32 { DWORD dwSize;"}, {"doc": "================================ HELPER FUNCTION: RUN HIDDEN COMMAND ================================", "kind": "function", "line": 51, "name": "execute_cmd_hidden", "signature": "void execute_cmd_hidden(char* cmd)"}, {"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 81, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "macro", "line": 33, "name": "TH32CS_SNAPPROCESS", "signature": "#define TH32CS_SNAPPROCESS"}]}, {"id": "bof/test/make_table.c", "kind": "module", "label": "make_table.c", "language": "c", "sha256": "327a669a69de5d0d", "symbol_count": 2, "symbols": [{"kind": "function", "line": 17, "name": "Copyright", "signature": "Copyright (c) LazyOwn RedTeam 2025. All rights reserved.\n*/\n\n#include <stdint.h>\n#include <stdio...."}, {"kind": "function", "line": 34, "name": "main", "signature": "void main()"}]}, {"id": "bof/test/persist.c", "kind": "module", "label": "persist.c", "language": "c", "sha256": "284caba25c0b246f", "symbol_count": 4, "symbols": [{"kind": "function", "line": 27, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_RegOpenKeyExA", "signature": "extern PVOID __imp_RegOpenKeyExA;"}, {"kind": "variable", "line": 24, "name": "__imp_RegSetValueExA", "signature": "extern PVOID __imp_RegSetValueExA;"}, {"kind": "variable", "line": 25, "name": "__imp_RegCloseKey", "signature": "extern PVOID __imp_RegCloseKey;"}]}, {"id": "bof/test/persistsvc.c", "kind": "module", "label": "persistsvc.c", "language": "c", "sha256": "ca8423ed0c48847a", "symbol_count": 13, "symbols": [{"doc": "================================ HELPER FUNCTIONS ================================", "kind": "function", "line": 33, "name": "my_memcpy", "signature": "static void* my_memcpy(void* dst, const void* src, size_t len)"}, {"kind": "function", "line": 40, "name": "my_strlen", "signature": "static int my_strlen(const char* str)"}, {"kind": "function", "line": 47, "name": "my_strcat", "signature": "static char* my_strcat(char* dest, const char* src)"}, {"kind": "function", "line": 55, "name": "my_strcmp", "signature": "static int my_strcmp(const char* s1, const char* s2)"}, {"doc": "================================ SERVICE CONTROL HANDLER ================================", "kind": "function", "line": 82, "name": "ServiceHandler", "signature": "DWORD WINAPI ServiceHandler(DWORD dwControl, DWORD dwEventType, LPVOID lpEventData, LPVOID lpCont..."}, {"doc": "================================ SERVICE MAIN FUNCTION ================================", "kind": "function", "line": 116, "name": "ServiceMain", "signature": "VOID WINAPI ServiceMain(DWORD dwArgc, LPSTR *lpszArgv)"}, {"doc": "================================ BOF MAIN FUNCTION ================================", "kind": "function", "line": 251, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 27, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 28, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "macro", "line": 20, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 65, "name": "RESOLVE_API", "signature": "#define RESOLVE_API(lib, name, type)"}, {"kind": "macro", "line": 131, "name": "cleanup", "signature": "#define cleanup"}, {"kind": "macro", "line": 183, "name": "cleanup", "signature": "#define cleanup"}]}, {"id": "bof/test/scan_shellcode.c", "kind": "module", "label": "scan_shellcode.c", "language": "c", "sha256": "16634d568d42673d", "symbol_count": 9, "symbols": [{"kind": "function", "line": 85, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "Symbols", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CreateToolhelp32Snapshot", "signature": "extern PVOID __imp_CreateToolhelp32Snapshot;"}, {"kind": "variable", "line": 29, "name": "__imp_Process32First", "signature": "extern PVOID __imp_Process32First;"}, {"kind": "variable", "line": 30, "name": "__imp_Process32Next", "signature": "extern PVOID __imp_Process32Next;"}, {"kind": "variable", "line": 31, "name": "__imp_OpenProcess", "signature": "extern PVOID __imp_OpenProcess;"}, {"kind": "variable", "line": 32, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "macro", "line": 20, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}]}, {"id": "bof/test/shellcode.c", "kind": "module", "label": "shellcode.c", "language": "c", "sha256": "14098958c53db569", "symbol_count": 3, "symbols": [{"kind": "function", "line": 26, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 24, "name": "__imp_RtlCopyMemory", "signature": "extern PVOID __imp_RtlCopyMemory;"}]}, {"doc": "===== MISSING DECLARATIONS =====", "id": "bof/test/sock5.c", "kind": "module", "label": "sock5.c", "language": "c", "sha256": "d85356b6f0d347b3", "symbol_count": 41, "symbols": [{"doc": "pragma pack(push,1)", "kind": "struct", "line": 16, "name": "WSAData"}, {"kind": "struct", "line": 27, "name": "fd_set"}, {"kind": "struct", "line": 32, "name": "timeval"}, {"kind": "struct", "line": 47, "name": "in_addr"}, {"kind": "struct", "line": 49, "name": "sockaddr_in"}, {"kind": "struct", "line": 56, "name": "sockaddr"}, {"kind": "struct", "line": 58, "name": "hostent"}, {"doc": "#define WIN32_LEAN_AND_MEAN #include <windows.h> #include \"beacon.h\" /* ===== MISSING DECLARATIONS =====", "kind": "type_alias", "line": 6, "name": "SOCKET", "signature": "typedef unsigned __int64 SOCKET;"}, {"doc": "pragma pack(push,1)", "kind": "type_alias", "line": 16, "name": "wVersion", "signature": "typedef struct WSAData { WORD wVersion;"}, {"doc": "pragma pack(pop)", "kind": "type_alias", "line": 26, "name": "fd_count", "signature": "typedef struct fd_set { unsigned int fd_count;"}, {"kind": "type_alias", "line": 31, "name": "tv_sec", "signature": "typedef struct timeval { long tv_sec;"}, {"doc": "define FD_SETSIZE 64 define FD_CLR(fd,set) do { if ((set)->fd_count > 0) { u_int __i;for (__i=0;__i<(set)->fd_count;__i++) { if ((set)->fd_array[__i] == (fd)) { while (__i < (set)->fd_count-1) { (set)->fd_array[__i] = (set)->fd_array[__i+1];__i++;} (set)->fd_count--;break;}}}} while(0) define FD_SET(fd,set)   do { if ((set)->fd_count < FD_SETSIZE) (set)->fd_array[(set)->fd_count++] = (fd); } while(0) define FD_ZERO(set)     (((set)->fd_count = 0)) define FD_ISSET(fd,set) (__builtin_memchr((set)->fd_array,(fd),(set)->fd_count*sizeof(SOCKET))!=NULL)", "kind": "type_alias", "line": 42, "name": "u_short", "signature": "typedef unsigned short u_short;"}, {"kind": "type_alias", "line": 44, "name": "u_int", "signature": "typedef unsigned int u_int;"}, {"kind": "type_alias", "line": 45, "name": "u_long", "signature": "typedef unsigned long u_long;"}, {"doc": "typedef int       (WINAPI *LISTEN)(SOCKET, int); typedef SOCKET    (WINAPI *ACCEPT)(SOCKET, struct sockaddr*, int*); typedef int       (WINAPI *CONNECT)(SOCKET, const struct sockaddr*, int); typedef int       (WINAPI *RECV)(SOCKET, char*, int, int); typedef int       (WINAPI *SEND)(SOCKET, const char*, int, int); typedef int       (WINAPI *SELECT)(int, fd_set*, fd_set*, fd_set*, const struct timeval*); typedef int       (WINAPI *CLOSESOCKET)(SOCKET); typedef int       (WINAPI *WSACLEANUP)(void); typedef int       (WINAPI *WSAGETLASTERROR)(void); typedef ULONG     (WINAPI *HTONL)(ULONG); typedef USHORT    (WINAPI *HTONS)(USHORT); typedef USHORT    (WINAPI *NTOHS)(USHORT); /* ===== HELPERS =====", "kind": "function", "line": 107, "name": "my_FD_ISSET", "signature": "static int my_FD_ISSET(SOCKET s, fd_set *set)"}, {"doc": "typedef USHORT    (WINAPI *NTOHS)(USHORT); /* ===== HELPERS ===== static int my_FD_ISSET(SOCKET s, fd_set *set) { if (!set) return 0; for (u_int i = 0; i < set->fd_count; ++i) if (set->fd_array[i] == s) return 1; return 0; } /* ===== GLOBAL VARIABLE ===== static HANDLE g_hShutdownEvent = NULL; /* ===== SOCKS5 HANDLER (only after confirmed handshake) =====", "kind": "function", "line": 118, "name": "HandleSocks5Connection", "signature": "static void HandleSocks5Connection(SOCKET client_sock,\n    CONNECT pConnect, RECV pRecv, SEND pSe..."}, {"doc": "break; } if (pSend(client_sock, buf, n, 0) != n) { BeaconPrintf(CALLBACK_ERROR, \"[SOCKS5] Failed to forward to client\\n\"); break; } BeaconPrintf(CALLBACK_OUTPUT, \"[SOCKS5] Forwarded %d bytes destination->client\\n\", n); } } pCloseSocket(tgt); BeaconPrintf(CALLBACK_OUTPUT, \"[SOCKS5] Tunnel closed\\n\"); } /* ===== PROXY MAIN THREAD =====", "kind": "function", "line": 261, "name": "ProxyThread", "signature": "DWORD WINAPI ProxyThread(LPVOID _)"}, {"doc": "cleanup_srv: pCloseSocket(srv); cleanup_wsa: pWSACleanup(); cleanup_event: if (g_hShutdownEvent) { ((BOOL (WINAPI*)(HANDLE))__imp_CloseHandle)(g_hShutdownEvent); g_hShutdownEvent = NULL; } return 0; } /* ===== ENTRY POINT BOF =====", "kind": "function", "line": 358, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "}; struct sockaddr { unsigned short sa_family; char sa_data[14]; }; struct hostent { char  *h_name; char **h_aliases; short  h_addrtype; short  h_length; char **h_addr_list; #define h_addr h_addr_list[0] }; /* ===== DIRECT IMPORTS =====", "kind": "variable", "line": 68, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 69, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 70, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 71, "name": "__imp_VirtualFree", "signature": "extern PVOID __imp_VirtualFree;"}, {"kind": "variable", "line": 72, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}, {"kind": "macro", "line": 1, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 7, "name": "INVALID_SOCKET", "signature": "#define INVALID_SOCKET"}, {"kind": "macro", "line": 8, "name": "SOCKET_ERROR", "signature": "#define SOCKET_ERROR"}, {"kind": "macro", "line": 9, "name": "AF_INET", "signature": "#define AF_INET"}, {"kind": "macro", "line": 10, "name": "SOCK_STREAM", "signature": "#define SOCK_STREAM"}, {"kind": "macro", "line": 11, "name": "IPPROTO_TCP", "signature": "#define IPPROTO_TCP"}, {"kind": "macro", "line": 12, "name": "INADDR_ANY", "signature": "#define INADDR_ANY"}, {"kind": "macro", "line": 13, "name": "INADDR_LOOPBACK", "signature": "#define INADDR_LOOPBACK"}, {"kind": "macro", "line": 37, "name": "FD_SETSIZE", "signature": "#define FD_SETSIZE"}, {"kind": "macro", "line": 38, "name": "FD_CLR", "signature": "#define FD_CLR(fd,set)"}, {"kind": "macro", "line": 39, "name": "FD_SET", "signature": "#define FD_SET(fd,set)"}, {"kind": "macro", "line": 40, "name": "FD_ZERO", "signature": "#define FD_ZERO(set)"}, {"kind": "macro", "line": 41, "name": "FD_ISSET", "signature": "#define FD_ISSET(fd,set)"}, {"kind": "macro", "line": 64, "name": "h_addr", "signature": "#define h_addr"}, {"kind": "macro", "line": 75, "name": "SOCKS5_LISTEN_PORT", "signature": "#define SOCKS5_LISTEN_PORT"}, {"kind": "macro", "line": 76, "name": "SOCKS5_CONTROL_PORT", "signature": "#define SOCKS5_CONTROL_PORT"}, {"kind": "macro", "line": 77, "name": "MAX_PENDING_CONNECTIONS", "signature": "#define MAX_PENDING_CONNECTIONS"}, {"kind": "macro", "line": 78, "name": "BUFFER_SIZE", "signature": "#define BUFFER_SIZE"}]}, {"id": "bof/test/uacbypass.c", "kind": "module", "label": "uacbypass.c", "language": "c", "sha256": "325c1fe07b9b6249", "symbol_count": 5, "symbols": [{"doc": "================================ HELPER FUNCTION: RUN HIDDEN COMMAND ================================", "kind": "function", "line": 33, "name": "execute_hidden_cmd", "signature": "void execute_hidden_cmd(char* cmd)"}, {"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 61, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS (only if they are in your table) ================================", "kind": "variable", "line": 26, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}]}, {"doc": "================================ DIRECT IMPORTS ================================", "id": "bof/test/upload.c", "kind": "module", "label": "upload.c", "language": "c", "sha256": "ebd2a804d304f5af", "symbol_count": 41, "symbols": [{"kind": "struct", "line": 46, "name": "AES_ctx"}, {"doc": "================================ MANUAL TYPES ================================", "kind": "type_alias", "line": 14, "name": "uint8_t", "signature": "typedef unsigned char uint8_t;"}, {"kind": "type_alias", "line": 15, "name": "uint32_t", "signature": "typedef unsigned int uint32_t;"}, {"kind": "type_alias", "line": 16, "name": "HINTERNET", "signature": "typedef void* HINTERNET;"}, {"kind": "type_alias", "line": 17, "name": "INTERNET_PORT", "signature": "typedef WORD INTERNET_PORT;"}, {"kind": "type_alias", "line": 18, "name": "HCRYPTPROV", "signature": "typedef ULONG_PTR HCRYPTPROV;"}, {"doc": "================================ HELPER FUNCTIONS ================================", "kind": "function", "line": 53, "name": "my_strlen", "signature": "static int my_strlen(const char *s)"}, {"kind": "function", "line": 59, "name": "my_memcpy", "signature": "static void* my_memcpy(void* dst, const void* src, size_t len)"}, {"kind": "function", "line": 66, "name": "my_memset", "signature": "static void* my_memset(void* dst, int val, size_t len)"}, {"kind": "function", "line": 72, "name": "my_contains_dotdot", "signature": "static BOOL my_contains_dotdot(const char* path)"}, {"kind": "function", "line": 81, "name": "my_strchr", "signature": "static char* my_strchr(const char *s, int c)"}, {"doc": "================================ AES (no global data) ================================", "kind": "function", "line": 93, "name": "xtime", "signature": "static uint8_t xtime(uint8_t x)"}, {"kind": "function", "line": 99, "name": "AddRoundKey", "signature": "static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)"}, {"kind": "function", "line": 106, "name": "SubBytes", "signature": "static void SubBytes(state_t* state, const uint8_t* sbox)"}, {"kind": "function", "line": 113, "name": "ShiftRows", "signature": "static void ShiftRows(state_t* state)"}, {"kind": "function", "line": 121, "name": "MixColumns", "signature": "static void MixColumns(state_t* state)"}, {"kind": "function", "line": 133, "name": "Cipher", "signature": "static void Cipher(state_t* state, const uint8_t* RoundKey, const uint8_t* sbox)"}, {"kind": "function", "line": 146, "name": "KeyExpansion", "signature": "static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key, const uint8_t* sbox, const uint8_..."}, {"kind": "function", "line": 174, "name": "AES_init_ctx", "signature": "void AES_init_ctx(AES_ctx* ctx, const uint8_t* key, const uint8_t* sbox, const uint8_t* Rcon)"}, {"kind": "function", "line": 178, "name": "AES_CFB_encrypt_buffer", "signature": "void AES_CFB_encrypt_buffer(AES_ctx* ctx, uint8_t* iv, uint8_t* buf, uint32_t length, const uint8..."}, {"doc": "================================ BASE64 ================================", "kind": "function", "line": 205, "name": "my_base64_encode", "signature": "static char* my_base64_encode(const uint8_t* data, uint32_t len,\n    LPVOID (WINAPI *pVirtualAllo..."}, {"kind": "function", "line": 231, "name": "ParseUploadArgs", "signature": "static void ParseUploadArgs(const char* args, int alen,\n                            char* local_p..."}, {"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 273, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 8, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 9, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "macro", "line": 1, "name": "WIN32_LEAN_AND_MEAN", "signature": "#define WIN32_LEAN_AND_MEAN"}, {"kind": "macro", "line": 20, "name": "PROV_RSA_AES", "signature": "#define PROV_RSA_AES"}, {"kind": "macro", "line": 21, "name": "CRYPT_VERIFYCONTEXT", "signature": "#define CRYPT_VERIFYCONTEXT"}, {"kind": "macro", "line": 23, "name": "AES_BLOCKLEN", "signature": "#define AES_BLOCKLEN"}, {"kind": "macro", "line": 24, "name": "AES256_KEYLEN", "signature": "#define AES256_KEYLEN"}, {"kind": "macro", "line": 25, "name": "Nr", "signature": "#define Nr"}, {"kind": "macro", "line": 26, "name": "Nk", "signature": "#define Nk"}, {"kind": "macro", "line": 27, "name": "Nb", "signature": "#define Nb"}, {"kind": "macro", "line": 29, "name": "SECURITY_FLAG_IGNORE_UNKNOWN_CA", "signature": "#define SECURITY_FLAG_IGNORE_UNKNOWN_CA"}, {"kind": "macro", "line": 30, "name": "SECURITY_FLAG_IGNORE_CERT_CN_INVALID", "signature": "#define SECURITY_FLAG_IGNORE_CERT_CN_INVALID"}, {"kind": "macro", "line": 31, "name": "SECURITY_FLAG_IGNORE_CERT_DATE_INVALID", "signature": "#define SECURITY_FLAG_IGNORE_CERT_DATE_INVALID"}, {"kind": "macro", "line": 32, "name": "WINHTTP_OPTION_SECURITY_FLAGS", "signature": "#define WINHTTP_OPTION_SECURITY_FLAGS"}, {"kind": "macro", "line": 35, "name": "WINHTTP_ACCESS_TYPE_NO_PROXY", "signature": "#define WINHTTP_ACCESS_TYPE_NO_PROXY"}, {"kind": "macro", "line": 39, "name": "WINHTTP_NO_PROXY_NAME", "signature": "#define WINHTTP_NO_PROXY_NAME"}, {"kind": "macro", "line": 43, "name": "WINHTTP_NO_PROXY_BYPASS", "signature": "#define WINHTTP_NO_PROXY_BYPASS"}, {"kind": "macro", "line": 244, "name": "NEXT_TOKEN", "signature": "#define NEXT_TOKEN(dst,lim)"}]}, {"id": "bof/test/vncrelay.c", "kind": "module", "label": "vncrelay.c", "language": "c", "sha256": "d42b5a03dac95df3", "symbol_count": 8, "symbols": [{"doc": "================================ FD_ISSET MANUAL ================================", "kind": "function", "line": 62, "name": "my_FD_ISSET", "signature": "int my_FD_ISSET(SOCKET sock, fd_set *set)"}, {"doc": "================================ RELAY TRAFFIC ================================", "kind": "function", "line": 75, "name": "relay_traffic", "signature": "void relay_traffic(SOCKET client_sock, SOCKET vnc_sock)"}, {"doc": "================================ MAIN FUNCTION -- FIXED! ================================", "kind": "function", "line": 132, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 27, "name": "__imp_LoadLibraryA", "signature": "extern PVOID __imp_LoadLibraryA;"}, {"kind": "variable", "line": 28, "name": "__imp_GetProcAddress", "signature": "extern PVOID __imp_GetProcAddress;"}, {"kind": "variable", "line": 29, "name": "__imp_VirtualAlloc", "signature": "extern PVOID __imp_VirtualAlloc;"}, {"kind": "variable", "line": 30, "name": "__imp_VirtualFree", "signature": "extern PVOID __imp_VirtualFree;"}, {"kind": "variable", "line": 31, "name": "__imp_CloseHandle", "signature": "extern PVOID __imp_CloseHandle;"}]}, {"id": "bof/test/winver.c", "kind": "module", "label": "winver.c", "language": "c", "sha256": "a7ac4c07b5f48edd", "symbol_count": 2, "symbols": [{"kind": "function", "line": 25, "name": "go", "signature": "void go(char *args, int alen)"}, {"kind": "variable", "line": 23, "name": "__imp_GetVersionExA", "signature": "extern PVOID __imp_GetVersionExA;"}]}, {"id": "bof/whoami/beacon.h", "kind": "module", "label": "beacon.h", "language": "h", "sha256": "358a84ac7c8ce3d0", "symbol_count": 4, "symbols": [{"kind": "struct", "line": 25, "name": "datap"}, {"kind": "macro", "line": 21, "name": "BEACON_H", "signature": "#define BEACON_H"}, {"kind": "macro", "line": 41, "name": "CALLBACK_OUTPUT", "signature": "#define CALLBACK_OUTPUT"}, {"kind": "macro", "line": 42, "name": "CALLBACK_ERROR", "signature": "#define CALLBACK_ERROR"}]}, {"id": "bof/whoami/whoami.c", "kind": "module", "label": "whoami.c", "language": "c", "sha256": "2d9d017bba7589d7", "symbol_count": 5, "symbols": [{"doc": "================================ MAIN FUNCTION ================================", "kind": "function", "line": 34, "name": "go", "signature": "void go(char *args, int alen)"}, {"doc": "================================ DIRECT IMPORTS ================================", "kind": "variable", "line": 26, "name": "__imp_GetModuleHandleA", "signature": "extern FARPROC __imp_GetModuleHandleA;"}, {"kind": "variable", "line": 27, "name": "__imp_GetProcAddress", "signature": "extern FARPROC __imp_GetProcAddress;"}, {"kind": "variable", "line": 28, "name": "__imp_LoadLibraryA", "signature": "extern FARPROC __imp_LoadLibraryA;"}, {"kind": "variable", "line": 29, "name": "__imp_GetComputerNameA", "signature": "extern FARPROC __imp_GetComputerNameA;"}]}, {"id": "cJSON.c", "kind": "module", "label": "cJSON.c", "language": "c", "sha256": "1e87d4d42a8960cc", "symbol_count": 125, "symbols": [{"kind": "struct", "line": 157, "name": "internal_hooks"}, {"kind": "struct", "line": 88, "name": "error"}, {"kind": "struct", "line": 291, "name": "parse_buffer"}, {"kind": "struct", "line": 482, "name": "printbuffer"}, {"kind": "function", "line": 95, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)"}, {"kind": "function", "line": 100, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)"}, {"kind": "function", "line": 110, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)"}, {"kind": "function", "line": 125, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(const char*) cJSON_Version(void)"}, {"doc": "/* This is a safeguard to prevent copy-pasters from using incompatible C and header files #if (CJSON_VERSION_MAJOR != 1) || (CJSON_VERSION_MINOR != 7) || (CJSON_VERSION_PATCH != 18) #error cJSON.h and cJSON.c have different versions. Make sure that both have the same. #endif CJSON_PUBLIC(const char*) cJSON_Version(void) { static char version[15]; sprintf(version, \"%i.%i.%i\", CJSON_VERSION_MAJOR, CJSON_VERSION_MINOR, CJSON_VERSION_PATCH); return version; } /* Case insensitive string comparison, doesn't consider two NULL pointers equal though", "kind": "function", "line": 134, "name": "case_insensitive_strcmp", "signature": "static int case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)"}, {"doc": "} return tolower(*string1) - tolower(*string2); } typedef struct internal_hooks { void *(CJSON_CDECL *allocate)(size_t size); void (CJSON_CDECL *deallocate)(void *pointer); void *(CJSON_CDECL *reallocate)(void *pointer, size_t size); } internal_hooks; #if defined(_MSC_VER) /* work around MSVC error C2322: '...' address of dllimport '...' is not static", "kind": "function", "line": 166, "name": "internal_malloc", "signature": "static void * CJSON_CDECL internal_malloc(size_t size)"}, {"kind": "function", "line": 170, "name": "internal_free", "signature": "static void CJSON_CDECL internal_free(void *pointer)"}, {"kind": "function", "line": 174, "name": "internal_realloc", "signature": "static void * CJSON_CDECL internal_realloc(void *pointer, size_t size)"}, {"kind": "function", "line": 189, "name": "cJSON_strdup", "signature": "static unsigned char* cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)"}, {"kind": "function", "line": 210, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)"}, {"doc": "if (hooks->free_fn != NULL) { global_hooks.deallocate = hooks->free_fn; } /* use realloc only if both free and malloc are used global_hooks.reallocate = NULL; if ((global_hooks.allocate == malloc) && (global_hooks.deallocate == free)) { global_hooks.reallocate = realloc; } } /* Internal constructor.", "kind": "function", "line": 242, "name": "cJSON_New_Item", "signature": "static cJSON *cJSON_New_Item(const internal_hooks * const hooks)"}, {"doc": "item->valuestring = NULL; } if (!(item->type & cJSON_StringIsConst) && (item->string != NULL)) { global_hooks.deallocate(item->string); item->string = NULL; } global_hooks.deallocate(item); item = next; } } /* get the decimal point character of the current locale", "kind": "function", "line": 281, "name": "get_decimal_point", "signature": "static unsigned char get_decimal_point(void)"}, {"doc": "size_t offset; size_t depth; /* How deeply nested (in arrays/objects) is the input at the current offset. internal_hooks hooks; } parse_buffer; /* check if the given size is left to read in a given parse buffer (starting with 1) #define can_read(buffer, size) ((buffer != NULL) && (((buffer)->offset + size) <= (buffer)->length)) /* check if the buffer can be accessed at the given index (starting with 0) #define can_access_at_index(buffer, index) ((buffer != NULL) && (((buffer)->offset + index) < (buffer)->length)) #define cannot_access_at_index(buffer, index) (!can_access_at_index(buffer, index)) /* get a pointer to the buffer at the position #define buffer_at_offset(buffer) ((buffer)->content + (buffer)->offset) /* Parse the input text to generate a number, and populate the result into item.", "kind": "function", "line": 309, "name": "parse_number", "signature": "static cJSON_bool parse_number(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "} typedef struct { unsigned char *buffer; size_t length; size_t offset; size_t depth; /* current nesting depth (for formatted printing) cJSON_bool noalloc; cJSON_bool format; /* is this print a formatted print internal_hooks hooks; } printbuffer; /* realloc printbuffer if necessary to have at least \"needed\" bytes more", "kind": "function", "line": 494, "name": "ensure", "signature": "static unsigned char* ensure(printbuffer * const p, size_t needed)"}, {"doc": "p->buffer = NULL; return NULL; } memcpy(newbuffer, p->buffer, p->offset + 1); p->hooks.deallocate(p->buffer); } p->length = newsize; p->buffer = newbuffer; return newbuffer + p->offset; } /* calculate the new length of the string in a printbuffer and update the offset", "kind": "function", "line": 579, "name": "update_offset", "signature": "static void update_offset(printbuffer * const buffer)"}, {"doc": "/* calculate the new length of the string in a printbuffer and update the offset static void update_offset(printbuffer * const buffer) { const unsigned char *buffer_pointer = NULL; if ((buffer == NULL) || (buffer->buffer == NULL)) { return; } buffer_pointer = buffer->buffer + buffer->offset; buffer->offset += strlen((const char*)buffer_pointer); } /* securely comparison of floating-point variables", "kind": "function", "line": 592, "name": "compare_double", "signature": "static cJSON_bool compare_double(double a, double b)"}, {"doc": "} buffer_pointer = buffer->buffer + buffer->offset; buffer->offset += strlen((const char*)buffer_pointer); } /* securely comparison of floating-point variables static cJSON_bool compare_double(double a, double b) { double maxVal = fabs(a) > fabs(b) ? fabs(a) : fabs(b); return (fabs(a - b) <= maxVal * DBL_EPSILON); } /* Render the number nicely from the given item into a string.", "kind": "function", "line": 599, "name": "print_number", "signature": "static cJSON_bool print_number(const cJSON * const item, printbuffer * const output_buffer)"}, {"doc": "output_pointer[i] = '.'; continue; } output_pointer[i] = number_buffer[i]; } output_pointer[i] = '\\0'; output_buffer->offset += (size_t)length; return true; } /* parse 4 digit hexadecimal number", "kind": "function", "line": 669, "name": "parse_hex4", "signature": "static unsigned parse_hex4(const unsigned char * const input)"}, {"doc": "converts a UTF-16 literal to UTF-8 * A literal can be one or two sequences of the form \\uXXXX", "kind": "function", "line": 706, "name": "utf16_literal_to_utf8", "signature": "static unsigned char utf16_literal_to_utf8(const unsigned char * const input_pointer, const unsig..."}, {"doc": "else { (*output_pointer)[0] = (unsigned char)(codepoint & 0x7F); } output_pointer += utf8_length; return sequence_length; fail: return 0; } /* Parse the input text into an unescaped cinput, and populate item.", "kind": "function", "line": 827, "name": "parse_string", "signature": "static cJSON_bool parse_string(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "{ input_buffer->hooks.deallocate(output); output = NULL; } if (input_pointer != NULL) { input_buffer->offset = (size_t)(input_pointer - input_buffer->content); } return false; } /* Render the cstring provided to an escaped version that can be printed.", "kind": "function", "line": 957, "name": "print_string_ptr", "signature": "static cJSON_bool print_string_ptr(const unsigned char * const input, printbuffer * const output_..."}, {"doc": "/* escape and print as unicode codepoint sprintf((char*)output_pointer, \"u%04x\", *input_pointer); output_pointer += 4; break; } } } output[output_length + 1] = '\"'; output[output_length + 2] = '\\0'; return true; } /* Invoke print_string_ptr (which is useful) on an item.", "kind": "function", "line": 1079, "name": "print_string", "signature": "static cJSON_bool print_string(const cJSON * const item, printbuffer * const p)"}, {"doc": "static cJSON_bool print_string(const cJSON * const item, printbuffer * const p) { return print_string_ptr((unsigned char*)item->valuestring, p); } /* Predeclare these prototypes. static cJSON_bool parse_value(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_value(const cJSON * const item, printbuffer * const output_buffer); static cJSON_bool parse_array(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_array(const cJSON * const item, printbuffer * const output_buffer); static cJSON_bool parse_object(cJSON * const item, parse_buffer * const input_buffer); static cJSON_bool print_object(const cJSON * const item, printbuffer * const output_buffer); /* Utility to jump whitespace and cr/lf", "kind": "function", "line": 1093, "name": "buffer_skip_whitespace", "signature": "static parse_buffer *buffer_skip_whitespace(parse_buffer * const buffer)"}, {"doc": "while (can_access_at_index(buffer, 0) && (buffer_at_offset(buffer)[0] <= 32)) { buffer->offset++; } if (buffer->offset == buffer->length) { buffer->offset--; } return buffer; } /* skip the UTF-8 BOM (byte order mark) if it is at the beginning of a buffer", "kind": "function", "line": 1119, "name": "skip_utf8_bom", "signature": "static parse_buffer *skip_utf8_bom(parse_buffer * const buffer)"}, {"kind": "function", "line": 1134, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_ParseWithOpts(const char *value, const char **return_parse_end, cJSON..."}, {"kind": "function", "line": 1236, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_ParseWithLength(const char *value, size_t buffer_length)"}, {"kind": "function", "line": 1243, "name": "print", "signature": "static unsigned char *print(const cJSON * const item, cJSON_bool format, const internal_hooks * c..."}, {"kind": "function", "line": 1316, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(char *) cJSON_PrintUnformatted(const cJSON *item)"}, {"kind": "function", "line": 1321, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(char *) cJSON_PrintBuffered(const cJSON *item, int prebuffer, cJSON_bool fmt)"}, {"kind": "function", "line": 1352, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_PrintPreallocated(cJSON *item, char *buffer, const int length, con..."}, {"doc": "return false; } p.buffer = (unsigned char*)buffer; p.length = (size_t)length; p.offset = 0; p.noalloc = true; p.format = format; p.hooks = global_hooks; return print_value(item, &p); } /* Parser core - when encountering text, process appropriately.", "kind": "function", "line": 1372, "name": "parse_value", "signature": "static cJSON_bool parse_value(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "if (can_access_at_index(input_buffer, 0) && (buffer_at_offset(input_buffer)[0] == '[')) { return parse_array(item, input_buffer); } /* object if (can_access_at_index(input_buffer, 0) && (buffer_at_offset(input_buffer)[0] == '{')) { return parse_object(item, input_buffer); } return false; } /* Render a value to text.", "kind": "function", "line": 1427, "name": "print_value", "signature": "static cJSON_bool print_value(const cJSON * const item, printbuffer * const output_buffer)"}, {"doc": "return print_string(item, output_buffer); case cJSON_Array: return print_array(item, output_buffer); case cJSON_Object: return print_object(item, output_buffer); default: return false; } } /* Build an array from input text.", "kind": "function", "line": 1501, "name": "parse_array", "signature": "static cJSON_bool parse_array(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an array to text", "kind": "function", "line": 1599, "name": "print_array", "signature": "static cJSON_bool print_array(const cJSON * const item, printbuffer * const output_buffer)"}, {"doc": "output_pointer = ensure(output_buffer, 2); if (output_pointer == NULL) { return false; } output_pointer++ = ']'; output_pointer = '\\0'; output_buffer->depth--; return true; } /* Build an object from the text.", "kind": "function", "line": 1661, "name": "parse_object", "signature": "static cJSON_bool parse_object(cJSON * const item, parse_buffer * const input_buffer)"}, {"doc": "input_buffer->offset++; return true; fail: if (head != NULL) { cJSON_Delete(head); } return false; } /* Render an object to text.", "kind": "function", "line": 1780, "name": "print_object", "signature": "static cJSON_bool print_object(const cJSON * const item, printbuffer * const output_buffer)"}, {"kind": "function", "line": 1916, "name": "get_array_item", "signature": "static cJSON* get_array_item(const cJSON *array, size_t index)"}, {"kind": "function", "line": 1935, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_GetArrayItem(const cJSON *array, int index)"}, {"kind": "function", "line": 1945, "name": "get_object_item", "signature": "static cJSON *get_object_item(const cJSON * const object, const char * const name, const cJSON_bo..."}, {"kind": "function", "line": 1977, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_GetObjectItem(const cJSON * const object, const char * const string)"}, {"kind": "function", "line": 1982, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON * const object, const char * c..."}, {"kind": "function", "line": 1987, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string)"}, {"doc": "return get_object_item(object, string, false); } CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON * const object, const char * const string) { return get_object_item(object, string, true); } CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string) { return cJSON_GetObjectItem(object, string) ? 1 : 0; } /* Utility for array list handling.", "kind": "function", "line": 1993, "name": "suffix_object", "signature": "static void suffix_object(cJSON *prev, cJSON *item)"}, {"doc": "CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string) { return cJSON_GetObjectItem(object, string) ? 1 : 0; } /* Utility for array list handling. static void suffix_object(cJSON *prev, cJSON *item) { prev->next = item; item->prev = prev; } /* Utility for handling references.", "kind": "function", "line": 2000, "name": "create_reference", "signature": "static cJSON *create_reference(const cJSON *item, const internal_hooks * const hooks)"}, {"kind": "function", "line": 2021, "name": "add_item_to_array", "signature": "static cJSON_bool add_item_to_array(cJSON *array, cJSON *item)"}, {"doc": "/* Add item to array/object. CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToArray(cJSON *array, cJSON *item) { return add_item_to_array(array, item); } #if defined(__clang__) || (defined(__GNUC__) && ((__GNUC__ > 4) || ((__GNUC__ == 4) && (__GNUC__-MINOR__ > 5)))) #pragma GCC diagnostic push #endif #ifdef __GNUC__ #pragma GCC diagnostic ignored \"-Wcast-qual\" #endif /* helper function to cast away const", "kind": "function", "line": 2066, "name": "cast_away_const", "signature": "static void* cast_away_const(const void* string)"}, {"kind": "function", "line": 2075, "name": "add_item_to_object", "signature": "static cJSON_bool add_item_to_object(cJSON * const object, const char * const string, cJSON * con..."}, {"kind": "function", "line": 2112, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)"}, {"kind": "function", "line": 2123, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToArray(cJSON *array, cJSON *item)"}, {"kind": "function", "line": 2133, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToObject(cJSON *object, const char *string, cJSON ..."}, {"kind": "function", "line": 2143, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddNullToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2155, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddTrueToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2167, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddFalseToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2179, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddBoolToObject(cJSON * const object, const char * const name, const c..."}, {"kind": "function", "line": 2191, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddNumberToObject(cJSON * const object, const char * const name, const..."}, {"kind": "function", "line": 2203, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddStringToObject(cJSON * const object, const char * const name, const..."}, {"kind": "function", "line": 2215, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddRawToObject(cJSON * const object, const char * const name, const ch..."}, {"kind": "function", "line": 2227, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddObjectToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2239, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON*) cJSON_AddArrayToObject(cJSON * const object, const char * const name)"}, {"kind": "function", "line": 2251, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemViaPointer(cJSON *parent, cJSON * const item)"}, {"kind": "function", "line": 2287, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromArray(cJSON *array, int which)"}, {"kind": "function", "line": 2297, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_DeleteItemFromArray(cJSON *array, int which)"}, {"kind": "function", "line": 2302, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObject(cJSON *object, const char *string)"}, {"kind": "function", "line": 2309, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObjectCaseSensitive(cJSON *object, const char *string)"}, {"kind": "function", "line": 2316, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_DeleteItemFromObject(cJSON *object, const char *string)"}, {"kind": "function", "line": 2321, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_DeleteItemFromObjectCaseSensitive(cJSON *object, const char *string)"}, {"kind": "function", "line": 2363, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemViaPointer(cJSON * const parent, cJSON * const item, cJ..."}, {"kind": "function", "line": 2413, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInArray(cJSON *array, int which, cJSON *newitem)"}, {"kind": "function", "line": 2423, "name": "replace_item_in_object", "signature": "static cJSON_bool replace_item_in_object(cJSON *object, const char *string, cJSON *replacement, c..."}, {"kind": "function", "line": 2446, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObject(cJSON *object, const char *string, cJSON *newi..."}, {"kind": "function", "line": 2451, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObjectCaseSensitive(cJSON *object, const char *string..."}, {"kind": "function", "line": 2468, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateTrue(void)"}, {"kind": "function", "line": 2479, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateFalse(void)"}, {"kind": "function", "line": 2490, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateBool(cJSON_bool boolean)"}, {"kind": "function", "line": 2501, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateNumber(double num)"}, {"kind": "function", "line": 2526, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateString(const char *string)"}, {"kind": "function", "line": 2543, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateStringReference(const char *string)"}, {"kind": "function", "line": 2555, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateObjectReference(const cJSON *child)"}, {"kind": "function", "line": 2567, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateArrayReference(const cJSON *child)"}, {"kind": "function", "line": 2579, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateRaw(const char *raw)"}, {"kind": "function", "line": 2596, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateArray(void)"}, {"kind": "function", "line": 2607, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateObject(void)"}, {"kind": "function", "line": 2659, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateFloatArray(const float *numbers, int count)"}, {"kind": "function", "line": 2699, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateDoubleArray(const double *numbers, int count)"}, {"kind": "function", "line": 2739, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON *) cJSON_CreateStringArray(const char *const *strings, int count)"}, {"kind": "function", "line": 2786, "name": "cJSON_Duplicate_rec", "signature": "cJSON * cJSON_Duplicate_rec(const cJSON *item, size_t depth, cJSON_bool recurse)"}, {"kind": "function", "line": 2873, "name": "skip_oneline_comment", "signature": "static void skip_oneline_comment(char **input)"}, {"kind": "function", "line": 2886, "name": "skip_multiline_comment", "signature": "static void skip_multiline_comment(char **input)"}, {"kind": "function", "line": 2900, "name": "minify_string", "signature": "static void minify_string(char **input, char **output)"}, {"kind": "function", "line": 2922, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_Minify(char *json)"}, {"kind": "function", "line": 2972, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsInvalid(const cJSON * const item)"}, {"kind": "function", "line": 2982, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsFalse(const cJSON * const item)"}, {"kind": "function", "line": 2992, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsTrue(const cJSON * const item)"}, {"kind": "function", "line": 3002, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsBool(const cJSON * const item)"}, {"kind": "function", "line": 3012, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsNull(const cJSON * const item)"}, {"kind": "function", "line": 3022, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsNumber(const cJSON * const item)"}, {"kind": "function", "line": 3032, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsString(const cJSON * const item)"}, {"kind": "function", "line": 3042, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsArray(const cJSON * const item)"}, {"kind": "function", "line": 3052, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsObject(const cJSON * const item)"}, {"kind": "function", "line": 3062, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_IsRaw(const cJSON * const item)"}, {"kind": "function", "line": 3072, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_..."}, {"kind": "function", "line": 3157, "name": "cJSON_ArrayForEach", "signature": "cJSON_ArrayForEach(a_element, a)"}, {"doc": "doing this twice, once on a and b to prevent true comparison if a subset of b * TODO: Do this the proper way, this is just a fix for now", "kind": "function", "line": 3173, "name": "cJSON_ArrayForEach", "signature": "cJSON_ArrayForEach(b_element, b)"}, {"kind": "function", "line": 3194, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void *) cJSON_malloc(size_t size)"}, {"kind": "function", "line": 3199, "name": "CJSON_PUBLIC", "signature": "CJSON_PUBLIC(void) cJSON_free(void *object)"}, {"kind": "macro", "line": 28, "name": "_CRT_SECURE_NO_DEPRECATE", "signature": "#define _CRT_SECURE_NO_DEPRECATE"}, {"kind": "macro", "line": 65, "name": "true", "signature": "#define true"}, {"kind": "macro", "line": 70, "name": "false", "signature": "#define false"}, {"kind": "macro", "line": 74, "name": "isinf", "signature": "#define isinf(d)"}, {"kind": "macro", "line": 77, "name": "isnan", "signature": "#define isnan(d)"}, {"kind": "macro", "line": 82, "name": "NAN", "signature": "#define NAN"}, {"kind": "macro", "line": 84, "name": "NAN", "signature": "#define NAN"}, {"kind": "macro", "line": 179, "name": "internal_malloc", "signature": "#define internal_malloc"}, {"kind": "macro", "line": 180, "name": "internal_free", "signature": "#define internal_free"}, {"kind": "macro", "line": 181, "name": "internal_realloc", "signature": "#define internal_realloc"}, {"kind": "macro", "line": 185, "name": "static_strlen", "signature": "#define static_strlen(string_literal)"}, {"kind": "macro", "line": 301, "name": "can_read", "signature": "#define can_read(buffer, size)"}, {"kind": "macro", "line": 303, "name": "can_access_at_index", "signature": "#define can_access_at_index(buffer, index)"}, {"kind": "macro", "line": 304, "name": "cannot_access_at_index", "signature": "#define cannot_access_at_index(buffer, index)"}, {"kind": "macro", "line": 306, "name": "buffer_at_offset", "signature": "#define buffer_at_offset(buffer)"}, {"kind": "macro", "line": 1241, "name": "cjson_min", "signature": "#define cjson_min(a, b)"}]}, {"id": "cJSON.h", "kind": "module", "label": "cJSON.h", "language": "h", "sha256": "b660b400b8461ea8", "symbol_count": 37, "symbols": [{"doc": "#define cJSON_Invalid (0) #define cJSON_False  (1 << 0) #define cJSON_True   (1 << 1) #define cJSON_NULL   (1 << 2) #define cJSON_Number (1 << 3) #define cJSON_String (1 << 4) #define cJSON_Array  (1 << 5) #define cJSON_Object (1 << 6) #define cJSON_Raw    (1 << 7) /* raw json #define cJSON_IsReference 256 #define cJSON_StringIsConst 512 /* The cJSON structure:", "kind": "struct", "line": 92, "name": "cJSON"}, {"kind": "struct", "line": 114, "name": "cJSON_Hooks"}, {"kind": "type_alias", "line": 120, "name": "cJSON_bool", "signature": "typedef int cJSON_bool;"}, {"kind": "function", "line": 249, "name": "sensitive", "signature": "* case_sensitive determines if object keys are treated case sensitive (1) or case insensitive (0) */ CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_bo"}, {"doc": "ifdef __cplusplus", "kind": "variable", "line": 27, "name": "next", "signature": "extern \"C\" { #endif #if !defined(__WINDOWS__) && (defined(WIN32) || defined(WIN64) || defined(_MSC_VER) || defined(_WIN32)) #define __WINDOWS__ #endif #ifdef __WINDOWS__ /* When compiling for windows,"}, {"kind": "macro", "line": 24, "name": "cJSON__h", "signature": "#define cJSON__h"}, {"kind": "macro", "line": 32, "name": "__WINDOWS__", "signature": "#define __WINDOWS__"}, {"kind": "macro", "line": 44, "name": "CJSON_CDECL", "signature": "#define CJSON_CDECL"}, {"kind": "macro", "line": 45, "name": "CJSON_STDCALL", "signature": "#define CJSON_STDCALL"}, {"kind": "macro", "line": 49, "name": "CJSON_EXPORT_SYMBOLS", "signature": "#define CJSON_EXPORT_SYMBOLS"}, {"kind": "macro", "line": 53, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 55, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 57, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 60, "name": "CJSON_CDECL", "signature": "#define CJSON_CDECL"}, {"kind": "macro", "line": 61, "name": "CJSON_STDCALL", "signature": "#define CJSON_STDCALL"}, {"kind": "macro", "line": 64, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 66, "name": "CJSON_PUBLIC", "signature": "#define CJSON_PUBLIC(type)"}, {"kind": "macro", "line": 71, "name": "CJSON_VERSION_MAJOR", "signature": "#define CJSON_VERSION_MAJOR"}, {"kind": "macro", "line": 72, "name": "CJSON_VERSION_MINOR", "signature": "#define CJSON_VERSION_MINOR"}, {"kind": "macro", "line": 73, "name": "CJSON_VERSION_PATCH", "signature": "#define CJSON_VERSION_PATCH"}, {"kind": "macro", "line": 78, "name": "cJSON_Invalid", "signature": "#define cJSON_Invalid"}, {"kind": "macro", "line": 79, "name": "cJSON_False", "signature": "#define cJSON_False"}, {"kind": "macro", "line": 80, "name": "cJSON_True", "signature": "#define cJSON_True"}, {"kind": "macro", "line": 81, "name": "cJSON_NULL", "signature": "#define cJSON_NULL"}, {"kind": "macro", "line": 82, "name": "cJSON_Number", "signature": "#define cJSON_Number"}, {"kind": "macro", "line": 83, "name": "cJSON_String", "signature": "#define cJSON_String"}, {"kind": "macro", "line": 84, "name": "cJSON_Array", "signature": "#define cJSON_Array"}, {"kind": "macro", "line": 85, "name": "cJSON_Object", "signature": "#define cJSON_Object"}, {"kind": "macro", "line": 86, "name": "cJSON_Raw", "signature": "#define cJSON_Raw"}, {"kind": "macro", "line": 88, "name": "cJSON_IsReference", "signature": "#define cJSON_IsReference"}, {"kind": "macro", "line": 89, "name": "cJSON_StringIsConst", "signature": "#define cJSON_StringIsConst"}, {"kind": "macro", "line": 126, "name": "CJSON_NESTING_LIMIT", "signature": "#define CJSON_NESTING_LIMIT"}, {"kind": "macro", "line": 132, "name": "CJSON_CIRCULAR_LIMIT", "signature": "#define CJSON_CIRCULAR_LIMIT"}, {"kind": "macro", "line": 270, "name": "cJSON_SetIntValue", "signature": "#define cJSON_SetIntValue(object, number)"}, {"kind": "macro", "line": 273, "name": "cJSON_SetNumberValue", "signature": "#define cJSON_SetNumberValue(object, number)"}, {"kind": "macro", "line": 278, "name": "cJSON_SetBoolValue", "signature": "#define cJSON_SetBoolValue(object, boolValue)"}, {"kind": "macro", "line": 285, "name": "cJSON_ArrayForEach", "signature": "#define cJSON_ArrayForEach(element, array)"}]}, {"doc": "=== beacon-GEN v1.2 ===", "id": "gen_beacon.sh", "kind": "module", "label": "gen_beacon.sh", "language": "sh", "sha256": "b16f57394810a11a", "symbol_count": 3, "symbols": [{"doc": "=== FUNCIONES ===", "kind": "function", "line": 46, "name": "show_help"}, {"doc": "=== XOR STRING TO BYTES ===", "kind": "function", "line": 231, "name": "xor_string"}, {"kind": "function", "line": 6849, "name": "crc32"}]}, {"doc": "1. Generar DLL", "id": "gen_dll.sh", "kind": "module", "label": "gen_dll.sh", "language": "sh", "sha256": "141d825c9678889d", "symbol_count": 0, "symbols": []}, {"doc": "=== DEFAULT CONFIGURATION ===", "id": "gen_dll_rev.sh", "kind": "module", "label": "gen_dll_rev.sh", "language": "sh", "sha256": "cac4b7ee93482f34", "symbol_count": 1, "symbols": [{"doc": "=== USAGE ===", "kind": "function", "line": 12, "name": "usage"}]}, {"doc": "=== DEFAULT CONFIGURATION ===", "id": "gen_dll_ss.sh", "kind": "module", "label": "gen_dll_ss.sh", "language": "sh", "sha256": "8e2701eb6df73daa", "symbol_count": 1, "symbols": [{"doc": "=== USAGE ===", "kind": "function", "line": 10, "name": "usage"}]}, {"doc": "=== DEFAULT CONFIGURATION ===", "id": "gen_key.sh", "kind": "module", "label": "gen_key.sh", "language": "sh", "sha256": "ad30fa886634b88b", "symbol_count": 1, "symbols": [{"doc": "=== USAGE ===", "kind": "function", "line": 10, "name": "usage"}]}, {"doc": "=== gen_cmd_dll.sh v1.0 === Generates DLL and obfuscated shellcode to run a command Usage: ./gen_cmd_dll.sh --cmd \"powershell...\" [--key 0x33] [--output payload]", "id": "gen_module.sh", "kind": "module", "label": "gen_module.sh", "language": "sh", "sha256": "5100dba85d246ece", "symbol_count": 2, "symbols": [{"doc": "=== FUNCTIONS ===", "kind": "function", "line": 18, "name": "show_help"}, {"doc": "Function to obfuscate binary with XOR and convert to \\x..", "kind": "function", "line": 35, "name": "xor_obfuscate"}]}, {"doc": "BOF Bindings Generator for Cobalt Strike Author: Gris Iscomeback Email: grisiscomeback@gmail.com Creation Date: 13/08/2024 License: AGPL v3  Generates: - COFFLoader3.c: full COFF loader with DJB2 hash table - bof_test.c: ready-to-compile BOF with all imports and example", "id": "generate_hashs.py", "kind": "module", "label": "generate_hashs.py", "language": "py", "sha256": "023ebad2d7b8e8cd", "symbol_count": 4, "symbols": [{"kind": "function", "line": 23, "name": "djb2", "signature": "def djb2(s)"}, {"kind": "function", "line": 223, "name": "generate_coff_loader", "signature": "def generate_coff_loader()"}, {"kind": "function", "line": 491, "name": "generate_bof_test", "signature": "def generate_bof_test()"}, {"kind": "function", "line": 553, "name": "main", "signature": "def main()"}]}, {"id": "install.sh", "kind": "module", "label": "install.sh", "language": "sh", "sha256": "c907d80fd6734993", "symbol_count": 0, "symbols": []}, {"doc": "=== CONFIGURATION ===  === STRUCTURES AND HELLGATE (for analysis evasion only) ===", "id": "stub.c", "kind": "module", "label": "stub.c", "language": "c", "sha256": "58556906a1d55dcb", "symbol_count": 31, "symbols": [{"doc": "=== STRUCTURES AND HELLGATE (for analysis evasion only) ===", "kind": "struct", "line": 21, "name": "_UNICODE_STRING"}, {"kind": "struct", "line": 27, "name": "_LDR_DATA_TABLE_ENTRY"}, {"kind": "struct", "line": 37, "name": "_PEB_LDR_DATA"}, {"kind": "struct", "line": 46, "name": "_PEB"}, {"doc": "=== STRUCTURES AND HELLGATE (for analysis evasion only) ===", "kind": "type_alias", "line": 21, "name": "Length", "signature": "typedef struct _UNICODE_STRING { USHORT Length;"}, {"kind": "type_alias", "line": 26, "name": "InMemoryOrderLinks", "signature": "typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;"}, {"kind": "type_alias", "line": 36, "name": "Length", "signature": "typedef struct _PEB_LDR_DATA { DWORD Length;"}, {"kind": "type_alias", "line": 45, "name": "Reserved1", "signature": "typedef struct _PEB { BYTE Reserved1[2];"}, {"kind": "function", "line": 56, "name": "selfDestruct", "signature": "void selfDestruct()"}, {"kind": "function", "line": 112, "name": "GetNtdllBase", "signature": "HMODULE GetNtdllBase()"}, {"kind": "function", "line": 158, "name": "aa_flag", "signature": "static int aa_flag(const char* name, int deflt)"}, {"kind": "function", "line": 168, "name": "anti_analysis", "signature": "BOOL anti_analysis()"}, {"doc": "=== XOR + BASE64 ===", "kind": "function", "line": 204, "name": "xor_data", "signature": "void xor_data(unsigned char* data, size_t len)"}, {"kind": "function", "line": 210, "name": "verify_stage_sha256", "signature": "static BOOL verify_stage_sha256(const unsigned char* data, size_t len)"}, {"kind": "function", "line": 234, "name": "base64_decode", "signature": "BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)"}, {"doc": "=== DESCARGA === WinHttp (not WinInet): WinInet is unsupported in session 0 services (WinRM, scheduled tasks) and silently fails there. Session 0 safe.", "kind": "function", "line": 244, "name": "download_payload", "signature": "HGLOBAL download_payload()"}, {"doc": "=== MAIN ===", "kind": "function", "line": 328, "name": "main", "signature": "int main()"}, {"kind": "function", "line": 217, "name": "CryptHashData", "signature": "&& CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);"}, {"kind": "function", "line": 238, "name": "CryptStringToBinaryA", "signature": "return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);"}, {"kind": "macro", "line": 12, "name": "C2_URL", "signature": "#define C2_URL"}, {"kind": "macro", "line": 13, "name": "C2_HOST_A", "signature": "#define C2_HOST_A"}, {"kind": "macro", "line": 14, "name": "C2_PORT", "signature": "#define C2_PORT"}, {"kind": "macro", "line": 15, "name": "C2_PATH", "signature": "#define C2_PATH"}, {"kind": "macro", "line": 16, "name": "XOR_KEY", "signature": "#define XOR_KEY"}, {"kind": "macro", "line": 17, "name": "MAX_PAYLOAD_SIZE", "signature": "#define MAX_PAYLOAD_SIZE"}, {"kind": "macro", "line": 18, "name": "STAGE_SHA256", "signature": "#define STAGE_SHA256"}, {"kind": "macro", "line": 151, "name": "AA_SKIP_DEBUGGER", "signature": "#define AA_SKIP_DEBUGGER"}, {"kind": "macro", "line": 152, "name": "AA_SKIP_BIOS", "signature": "#define AA_SKIP_BIOS"}, {"kind": "macro", "line": 153, "name": "AA_SKIP_UPTIME", "signature": "#define AA_SKIP_UPTIME"}, {"kind": "macro", "line": 154, "name": "AA_SKIP_RAM", "signature": "#define AA_SKIP_RAM"}, {"kind": "macro", "line": 155, "name": "AA_JITTER_SLEEP", "signature": "#define AA_JITTER_SLEEP"}]}], "type": "CodePropertyGraph", "version": "1.0"}
```

---

## Architecture Reference

### C (26 files)

#### `COFFLoader3.c`
**Path:** `COFFLoader3.c`

**Functions:**
- `djb2_hash` (line 612) `static uint32_t djb2_hash(const char* str)` - *=== DJB2 hash function ===*
- `create_trampoline` (line 893) `static void* create_trampoline(void* target)`
- `handle_relocation` (line 920) `BOOL handle_relocation(COFFRelocation* rel, void* patch_addr, void* target, 
                    ...`
- `get_symbol_name` (line 1060) `static char* get_symbol_name(COFFSymbol* s, char* strtab, uint32_t strtab_size)`
- `__attribute__` (line 1083) `__attribute__((noinline))
static void call_go_aligned(void* func, char* arg1, int arg2)`
- `RunCOFF` (line 1092) `int RunCOFF(const char* functionname, unsigned char* coff_data, uint32_t filesize, unsigned char*...` - *=== Cargador COFF  ===*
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

**Structs:**
- `COFFSection` (line 566)
- `COFFRelocation` (line 579)
- `COFFHeader` (line 600)
- `SymbolHash` (line 622) - *=== Symbol table by hash ===*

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
- `bof_capture_reset` (line 45) `static void bof_capture_reset(void)`
- `bof_capture_end` (line 62) `static void bof_capture_end(void)`
- `bof_capture_debug_line` (line 69) `static BOOL bof_capture_debug_line(const char *data, DWORD remaining)`
- `bof_capture_append` (line 78) `static void bof_capture_append(const char *data, DWORD len)`
- `bof_base64_decode` (line 105) `static unsigned char *bof_base64_decode(const unsigned char *src, DWORD src_len, DWORD *out_len)` - *The C2 /bof/ endpoint serves base64(obj) + CRLF (the upstream wire format shared with the Linux beacon); decode before handing the raw COFF object to RunCOFF.*
- `UTF8ToWide` (line 209) `WCHAR* UTF8ToWide(const char* utf8)` - *Convierte UTF-8 a wide string*
- `valid_runtime_client_id` (line 264) `static BOOL valid_runtime_client_id(const char* value)`
- `init_client_id` (line 275) `static void init_client_id(void)`
- `RVAtoRawOffset` (line 503) `PVOID RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)` - *Convierte RVA a offset en archivo*
- `GetSyscallStub` (line 509) `BOOL GetSyscallStub(
    LPCSTR functionName,
    PIMAGE_EXPORT_DIRECTORY exportDirectory,
    LP...` - *Encuentra y copia el stub de la syscall*
- `InitializeUnhookedSyscalls` (line 544) `BOOL InitializeUnhookedSyscalls()` - *Inicializa los stubs unhooked desde disco*
- `CreateFileA_Unhooked` (line 726) `HANDLE CreateFileA_Unhooked(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURI...` - *Wrapper para reemplazar CreateFileA con NtCreateFile unhooked*
- `WriteProcessMemory_Unhooked` (line 782) `BOOL WriteProcessMemory_Unhooked(
    HANDLE hProcess,
    LPVOID lpBaseAddress,
    LPCVOID lpBu...` - *Wrapper para reemplazar WriteProcessMemory con NtWriteVirtualMemory unhooked*
- `ExceptionFilter` (line 853) `static LONG WINAPI ExceptionFilter(EXCEPTION_POINTERS *ExceptionInfo)`
- `get_shell_cmd` (line 931) `const char* get_shell_cmd()`
- `__declspec` (line 1015) `__declspec(dllexport) void BeaconDataParse(datap *parser, char *buffer, int size)`
- `__declspec` (line 1032) `__declspec(dllexport) char * BeaconDataPtr(datap * parser, int size)`
- `__declspec` (line 1040) `__declspec(dllexport) int BeaconDataInt(datap * parser)`
- `__declspec` (line 1045) `__declspec(dllexport) short BeaconDataShort(datap * parser)`
- `__declspec` (line 1050) `__declspec(dllexport) int BeaconDataLength(datap * parser)`
- `__declspec` (line 1055) `__declspec(dllexport) char * BeaconDataExtract(datap * parser, int * size)`
- `__declspec` (line 1065) `__declspec(dllexport) void BeaconPrintf(int type, const char * fmt, ...)`
- `__declspec` (line 1117) `__declspec(dllexport) void BeaconOutput(int type, const char * data, int len)`
- `MapDllNameToModule` (line 1143) `HMODULE MapDllNameToModule(char* dllName)` - *=== MAP DLL NAME TO REAL DLL ===*
- `GetSyscallNumber` (line 1171) `DWORD GetSyscallNumber(PVOID func_addr)`
- `LoadTprtModule` (line 1202) `static HMODULE LoadTprtModule()`
- `InitializeTprtSyscalls` (line 1213) `BOOL InitializeTprtSyscalls()` - *Maps syscall number -> stub address inside tprtdll's own NT syscall table.*
- `TprtStub` (line 1258) `PVOID TprtStub(DWORD ssn)`
- `syscall_origin_mode_name` (line 1269) `static const char* syscall_origin_mode_name(DWORD mode)`
- `syscall_origin_effective` (line 1276) `static const char* syscall_origin_effective()` - *Effective syscall origin for the current mode (reported to the C2).*
- `set_syscall_origin` (line 1281) `BOOL set_syscall_origin(const char* name)`
- `TprtStubForCall` (line 1295) `PVOID TprtStubForCall(DWORD ssn)` - *Stub for one call, honoring the selected origin.*
- `HellsGate` (line 1300) `DWORD HellsGate(DWORD ssn)`
- `__attribute__` (line 1306) `__attribute__((naked))
NTSTATUS HellDescentRaw(
    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,
   ...`
- `HellDescent` (line 1322) `NTSTATUS HellDescent(
    DWORD64 arg1, DWORD64 arg2, DWORD64 arg3,
    DWORD64 arg4, DWORD64 arg...`
- `GetProcessIdByName` (line 1334) `DWORD GetProcessIdByName(const char* processName)`
- `ExecuteTLSCallbacks` (line 1352) `void ExecuteTLSCallbacks(PVOID moduleBase)` - *=== EJECUTAR TLS CALLBACKS ===*
- `MapModuleToMemory` (line 1369) `PVOID MapModuleToMemory(unsigned char* fileBuffer, DWORD fileSize)` - *=== Loads a module into memory ===*
- `ExecuteModule` (line 1458) `BOOL ExecuteModule(PVOID moduleBase)` - *=== Runs the module (DllMain or EntryPoint) ===*
- `LoadModuleFromURL` (line 1503) `BOOL LoadModuleFromURL(const char* url)` - *=== Loads and runs a module from a URL ===*
- `xor_string` (line 1547) `void xor_string(char* data, size_t len, char key)` - *=== XOR ===*
- `anti_analysis` (line 1554) `BOOL anti_analysis()` - *=== ANTI-ANALYSIS ===*
- `load_lazyconf` (line 1584) `BOOL load_lazyconf()`
- `GetNtdllBase` (line 1856) `HMODULE GetNtdllBase()`
- `isVMByMAC` (line 1904) `BOOL isVMByMAC()`
- `extract_shellcode` (line 1975) `int extract_shellcode(const char* input, size_t len, unsigned char** out)` - *=== EXTRAER SHELLCODE ===*
- `hex_char_to_byte` (line 2006) `BYTE hex_char_to_byte(char c)` - *Function to convert hex to bytes*
- `hex_to_bytes` (line 2013) `void hex_to_bytes(const char* hex, BYTE* output, size_t len)`
- `executeLoader` (line 2020) `void executeLoader(void *arg)` - *=== executeLoader ===*
- `ReverseShell` (line 2076) `void __cdecl ReverseShell(void* arg)` - *======================== SHELL INJECTION FUNCTION ========================*
- `ReadFromProcess` (line 2185) `DWORD WINAPI ReadFromProcess(LPVOID lpParam)` - *=== Hilo para leer salida del proceso (como en el ejemplo que funciona) ===*
- `GetJitteredSleep` (line 2259) `DWORD GetJitteredSleep(DWORD base_ms)`
- `GetUsefulSoftware` (line 2264) `char* GetUsefulSoftware()`
- `base64_encode` (line 2299) `char* base64_encode(const unsigned char* data, size_t inputLen)`
- `base64_decode` (line 2335) `char* base64_decode(const char* input, size_t* out_len)`
- `tcp_probe_alive` (line 2375) `static int tcp_probe_alive(const char* ip)`
- `arp_scan_thread` (line 2412) `void WINAPI arp_scan_thread(void* param)`
- `discoverLocalHosts` (line 2430) `void discoverLocalHosts()`
- `discover_worker` (line 2494) `void WINAPI discover_worker(void* param)`
- `initProxy` (line 2502) `void initProxy()`
- `relay_thread` (line 2512) `void WINAPI relay_thread(void* param)` - *Function to relay data between sockets*
- `proxy_thread` (line 2533) `void WINAPI proxy_thread(void* param)` - *Your proxy_thread function using your exact structures*
- `proxy_accept_thread` (line 2604) `void WINAPI proxy_accept_thread(void* param)` - *Thread para aceptar conexiones*
- `startProxy` (line 2672) `BOOL startProxy(const char* listenAddr, const char* targetAddr)`
- `stopProxy` (line 2759) `BOOL stopProxy(const char* listenAddr)`
- `cleanupProxy` (line 2811) `void cleanupProxy()`
- `socks_read_full` (line 2843) `static BOOL socks_read_full(SOCKET sock, unsigned char* buffer, int length)` - *Minimal SOCKS5 (CONNECT) listener for operator-side pivoting.*
- `socks_write_full` (line 2855) `static BOOL socks_write_full(SOCKET sock, const unsigned char* buffer, int length)`
- `socks_relay_pair` (line 2867) `static void socks_relay_pair(SOCKET client, SOCKET server)`
- `socks_client_thread` (line 2885) `void WINAPI socks_client_thread(void* param)`
- `socks_accept_thread` (line 3015) `void WINAPI socks_accept_thread(void* param)`
- `startSocks` (line 3038) `BOOL startSocks(int listenPort)`
- `stopSocks` (line 3091) `BOOL stopSocks(int listenPort)`
- `compressDirectory` (line 3111) `BOOL compressDirectory(const char* dirPath)` - *Simplified function for directory compression*
- `getNetworkConfig` (line 3121) `char* getNetworkConfig()` - *Para netconfig*
- `UploadFileToC2` (line 3125) `BOOL UploadFileToC2(const char* url, const char* filePath)`
- `handleUpload` (line 3297) `BOOL handleUpload(const char* command)` - *=== handleUpload: sends from the beacon to the C2 ===*
- `FileExistsA` (line 3318) `BOOL FileExistsA(const char* filePath)` - *Function to check whether a file exists*
- `selfDestruct` (line 3323) `void selfDestruct()` - *selfdestruct.c*
- `stristr` (line 3379) `char* stristr(const char* str, const char* pattern)`
- `isSensitiveFile` (line 3395) `int isSensitiveFile(const char* filename)`
- `searchCredentials` (line 3442) `char* searchCredentials(const char* basePath)`
- `obfuscateFileTimestamp` (line 3571) `BOOL obfuscateFileTimestamp(const char* filepath)` - *Ofusca los timestamps de un archivo*
- `obfuscateFileTimestamps` (line 3601) `void obfuscateFileTimestamps(const char* basePath, int depth)` - *Recorre directorios buscando archivos sensibles*
- `simulateLegitimateTraffic` (line 3665) `void simulateLegitimateTraffic(void* param)` - *traffic.c*
- `restartClient` (line 3744) `void restartClient()`
- `checkDebuggers` (line 3785) `BOOL checkDebuggers()`
- `MapPEToMemory` (line 3847) `unsigned char* MapPEToMemory(unsigned char* rawPE, DWORD rawSize, DWORD* mappedSize)`
- `downloadAndExecute` (line 3870) `BOOL downloadAndExecute(const char* url, const char* targetProcess)`
- `DecryptPacket` (line 3920) `BOOL DecryptPacket(BYTE* buffer, DWORD* buffer_len)`
- `GetIPs` (line 4016) `char* GetIPs()`
- `GetHostname` (line 4050) `char* GetHostname()`
- `GetUsername` (line 4066) `char* GetUsername()`
- `patchAMSI` (line 4083) `BOOL patchAMSI(void)`
- `get_nt_headers` (line 4101) `PIMAGE_NT_HEADERS get_nt_headers(BYTE* buffer)` - *==================================================================== PE HELPERS (usando winnt.h) ====================================================================*
- `is_64bit` (line 4110) `BOOL is_64bit(BYTE* buffer)`
- `get_image_size` (line 4116) `DWORD get_image_size(BYTE* buffer)`
- `get_entry_point_rva` (line 4122) `DWORD get_entry_point_rva(BYTE* buffer)`
- `pe_buffer_to_virtual_image` (line 4128) `BYTE* pe_buffer_to_virtual_image(BYTE* raw_buffer, DWORD* out_size)`
- `create_suspended_process` (line 4158) `BOOL create_suspended_process(char* path, PROCESS_INFORMATION* pi)`
- `get_remote_image_base` (line 4165) `ULONGLONG get_remote_image_base(PROCESS_INFORMATION* pi, BOOL is_32bit_target)`
- `update_remote_entry_point` (line 4259) `BOOL update_remote_entry_point(PROCESS_INFORMATION* pi, ULONGLONG entry_point_va, BOOL is_32bit)`
- `overWrite` (line 4286) `void overWrite(const char* targetPath, const char* payloadPath)` - *==================================================================== MAIN FUNCTION: overWrite ====================================================================*
- `cleanSystemLogs` (line 4393) `void cleanSystemLogs()` - *Limpia el historial de comandos de la consola actual*
- `ensurePersistence` (line 4430) `BOOL ensurePersistence()` - *ensurePersistence.c*
- `isSandboxEnvironment` (line 4491) `BOOL isSandboxEnvironment()` - *isSandboxEnvironment.c*
- `tryPrivilegeEscalation` (line 4561) `void tryPrivilegeEscalation()`
- `executeUACBypass` (line 4566) `BOOL executeUACBypass(const char* payloadPath)`
- `scanPort` (line 4619) `void scanPort(void* arg)`
- `PortScanner` (line 4670) `void PortScanner(char* targetIP, int* ports, int numPorts)` - *PortScanner.c*
- `PortScannerWrapper` (line 4715) `void PortScannerWrapper(void* arg)`
- `EarlyBirdInject` (line 4738) `BOOL EarlyBirdInject(unsigned char* shellcode, int shellcode_len)` - *=== EARLY BIRD + SYSCALL INJECTION ===*
- `init_aes_context` (line 4967) `PacketEncryptionContext* init_aes_context(const char* key_hex)`
- `retry_http_request` (line 4985) `char* retry_http_request(const char* url, const char* method, const char* data, int max_retries)` - *retry_http_request.c*
- `exec_cmd` (line 5239) `char* exec_cmd(const char* cmd)` - *exec_cmd.c*
- `GetC2Command` (line 5267) `char* GetC2Command(const char* host, const char* path)` - *c2.c (replaces the current function)*
- `DownloadToBuffer` (line 5414) `unsigned char* DownloadToBuffer(const char* url, DWORD* fileSize)`
- `DownloadFromURL` (line 5508) `BOOL DownloadFromURL(const char* url, const char* filepath)`
- `encrypt_data` (line 5539) `char* encrypt_data(const char* data)`
- `isValidUUID` (line 5597) `BOOL isValidUUID(const char* uuid)`
- `deleteFilesDelay` (line 5622) `void deleteFilesDelay(void* arg)`
- `executeCommand` (line 5636) `void executeCommand(void* cmdPtr)`
- `handleAtomic` (line 5645) `void handleAtomic(char* command)`
- `handleDownload` (line 5768) `BOOL handleDownload(const char* command)` - *=== handleDownload: descarga del C2 al beacon ===*
- `SerializeBeaconString` (line 5788) `void SerializeBeaconString(char* buffer, int* offset, const char* str)`
- `BeaconDataSerializeString` (line 5797) `void BeaconDataSerializeString(char* buffer, int* offset, const char* str)`
- `go` (line 5805) `void go(unsigned char * bof_data, int bof_size, char * args, int args_len)`
- `hooked` (line 5828) `int hooked()`
- `handleAdversary` (line 5895) `void handleAdversary(char* command)` - *Main command handling function*
- `main` (line 6459) `int main()` - *main.c*

**Macros:**
- `PSAPI_VERSION` (line 1) `#define PSAPI_VERSION`
- `WIN32_LEAN_AND_MEAN` (line 2) `#define WIN32_LEAN_AND_MEAN`
- `BOF_CAPTURE_MAX` (line 39) `#define BOF_CAPTURE_MAX`
- `_NTSTATUS_DEFINED` (line 156) `#define _NTSTATUS_DEFINED`
- `NT_SUCCESS` (line 161) `#define NT_SUCCESS(Status)`
- `OBJ_CASE_INSENSITIVE` (line 192) `#define OBJ_CASE_INSENSITIVE`
- `FILE_SYNCHRONOUS_IO_NONALERT` (line 194) `#define FILE_SYNCHRONOUS_IO_NONALERT`
- `FILE_NON_DIRECTORY_FILE` (line 196) `#define FILE_NON_DIRECTORY_FILE`
- `FILE_DIRECTORY_FILE` (line 197) `#define FILE_DIRECTORY_FILE`
- `XOR_KEY` (line 240) `#define XOR_KEY`
- `DEBUG` (line 241) `#define DEBUG`
- `TIMEOUT` (line 242) `#define TIMEOUT`
- `MAX_RESPONSE_SIZE` (line 243) `#define MAX_RESPONSE_SIZE`
- `C2_URL` (line 244) `#define C2_URL`
- `MALEABLE` (line 245) `#define MALEABLE`
- `CLIENT_ID` (line 246) `#define CLIENT_ID`
- `LCLIENT_ID` (line 247) `#define LCLIENT_ID`
- `SLEEP_BASE` (line 248) `#define SLEEP_BASE`
- `MIN_JITTER` (line 249) `#define MIN_JITTER`
- `MAX_JITTER` (line 250) `#define MAX_JITTER`
- `MAX_RETRIES` (line 251) `#define MAX_RETRIES`
- `C2_HOST` (line 252) `#define C2_HOST`
- `LC2_HOST` (line 253) `#define LC2_HOST`
- `C2_USER` (line 254) `#define C2_USER`
- `C2_PASS` (line 255) `#define C2_PASS`
- `C2_PORT` (line 256) `#define C2_PORT`
- `CONFIG_PATH` (line 257) `#define CONFIG_PATH`
- `C2_PATH` (line 258) `#define C2_PATH`
- `LC2_PATH` (line 259) `#define LC2_PATH`
- `min` (line 301) `#define min(a,b)`
- `SECURITY_FLAG_IGNORE_REVOCATION` (line 304) `#define SECURITY_FLAG_IGNORE_REVOCATION`
- `INVALID_SOCKET` (line 307) `#define INVALID_SOCKET`
- `USER_AGENT` (line 309) `#define USER_AGENT`
- `USER_AGENT_A` (line 310) `#define USER_AGENT_A`
- `IMAGE_DOS_SIGNATURE` (line 311) `#define IMAGE_DOS_SIGNATURE`
- `IMAGE_NT_SIGNATURE` (line 312) `#define IMAGE_NT_SIGNATURE`
- `IMAGE_NT_OPTIONAL_HDR32_MAGIC` (line 313) `#define IMAGE_NT_OPTIONAL_HDR32_MAGIC`
- `IMAGE_NT_OPTIONAL_HDR64_MAGIC` (line 314) `#define IMAGE_NT_OPTIONAL_HDR64_MAGIC`
- `SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE` (line 316) `#define SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE`
- `SECURITY_FLAG_IGNORE_INVALID_POLICY` (line 319) `#define SECURITY_FLAG_IGNORE_INVALID_POLICY`
- `_SECURITY_PACKAGE_DEFINITION_` (line 322) `#define _SECURITY_PACKAGE_DEFINITION_`
- `_PROCESS_BASIC_INFORMATION_` (line 325) `#define _PROCESS_BASIC_INFORMATION_`
- `_SP_LSA_MODE_INITIALIZE_DEFINED_` (line 327) `#define _SP_LSA_MODE_INITIALIZE_DEFINED_`
- `ProcessBasicInformation` (line 333) `#define ProcessBasicInformation`
- `CHECK_ERROR` (line 336) `#define CHECK_ERROR(cond, msg)`
- `SYSCALL_STUB_SIZE` (line 449) `#define SYSCALL_STUB_SIZE`
- `NUM_USER_AGENTS` (line 831) `#define NUM_USER_AGENTS`
- `NUM_URLS` (line 840) `#define NUM_URLS`
- `NUM_UAS` (line 847) `#define NUM_UAS`
- `NT_SUCCESS` (line 896) `#define NT_SUCCESS(Status)`
- `TPRT_MAX_SSN` (line 1190) `#define TPRT_MAX_SSN`
- `TPRT_NAME_XOR` (line 1191) `#define TPRT_NAME_XOR`
- `SYSCALL_ORIGIN_AUTO` (line 1264) `#define SYSCALL_ORIGIN_AUTO`
- `SYSCALL_ORIGIN_TPRT` (line 1265) `#define SYSCALL_ORIGIN_TPRT`
- `SYSCALL_ORIGIN_NTDLL` (line 1266) `#define SYSCALL_ORIGIN_NTDLL`

**Structs:**
- `_UNICODE_STRING` (line 169)
- `_OBJECT_ATTRIBUTES` (line 175)
- `_IO_STATUS_BLOCK` (line 184)
- `_PROCESS_BASIC_INFORMATION` (line 339)
- `_LDR_DATA_TABLE_ENTRY` (line 864)
- `_PEB_LDR_DATA` (line 874)
- `_PEB` (line 883)
- `ProxySession` (line 349)
- `ProxyThreadData` (line 357)
- `ReverseArgs` (line 366)
- `PortScannerArgs` (line 371)
- `LazyDataType` (line 378)
- `ProxyListener` (line 386)
- `SocksListener` (line 395)
- `SocksConn` (line 401)
- `PacketEncryptionContext` (line 925)
- `PortResult` (line 939)
- `ArpScanArgs` (line 2368)

**Type_Aliases:**
- `NTSTATUS` (line 151) `typedef LONG NTSTATUS;` - *================================================================================================= NTAPI TYPE DEFINITIONS (required for NtCreateFile) ================================================================================================= ifndef _NTDEF_*
- `NTSTATUS` (line 157) `typedef LONG NTSTATUS;` - *ifndef _NTSTATUS_DEFINED define _NTSTATUS_DEFINED*
- `Length` (line 168) `typedef struct _UNICODE_STRING { USHORT Length;`
- `Length` (line 174) `typedef struct _OBJECT_ATTRIBUTES { ULONG Length;`
- `Status` (line 183) `typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status;`
- `ExitStatus` (line 337) `typedef struct _PROCESS_BASIC_INFORMATION { LONG ExitStatus;` - *define CHECK_ERROR(cond, msg)     do {         if (!(cond)) {             printf("[-] %s: %lu\n", msg, GetLastError());             return FALSE;         }     } while(0)*
- `InMemoryOrderLinks` (line 862) `typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;` - *=== ESTRUCTURAS NECESARIAS (MinGW-safe) ===*
- `Length` (line 873) `typedef struct _PEB_LDR_DATA { DWORD Length;`
- `Reserved1` (line 882) `typedef struct _PEB { BYTE Reserved1[2];`
- `NTSTATUS` (line 892) `typedef LONG NTSTATUS;` - *ifndef NTSTATUS*
- `NTSTATUS` (line 900) `typedef LONG NTSTATUS;`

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
- `heap_get` (line 141) `static void *heap_get(SIZE_T size)`
- `heap_drop` (line 147) `static void heap_drop(void *ptr)`
- `memzero` (line 153) `static void memzero(void *dst, SIZE_T len)`
- `close_handle` (line 160) `static void close_handle(HANDLE handle)`
- `rows_differ` (line 166) `static int rows_differ(const unsigned short *a, const unsigned short *b, int words)`
- `load_module` (line 176) `static void *load_module(const char *name)`
- `proc_addr` (line 181) `static void *proc_addr(void *module, const char *name)`
- `fill_api` (line 188) `static void fill_api(api_t *api)`
- `b64_encode` (line 215) `static void b64_encode(const unsigned char *src, int len, char *dst, int *out_len)`
- `emit_b64` (line 246) `static void emit_b64(const unsigned char *data, int len, const char *header)`
- `rle_gray` (line 277) `static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray, int count)`
- `append_str` (line 294) `static void append_str(char **cursor, const char *text)`
- `append_int` (line 300) `static void append_int(char **cursor, int value)`
- `parse_tokens` (line 318) `static void parse_tokens(const char *args, char tokens[8][32], int *token_count)`
- `token_int` (line 337) `static int token_int(const char *token, int fallback)`
- `go_snap` (line 354) `static void go_snap(const char *args)`
- `rgb565_capture` (line 502) `static void rgb565_capture(vnc_ctx_t *ctx)`
- `sock_send_all` (line 559) `static int sock_send_all(SOCKET sock, const char *data, int len)`
- `sock_recv_fill` (line 572) `static int sock_recv_fill(SOCKET sock, char *buffer, int len)`
- `put_u16` (line 585) `static void put_u16(char *dst, int value)`
- `put_u32` (line 591) `static void put_u32(char *dst, int value)`
- `rfb_handshake` (line 599) `static int rfb_handshake(SOCKET client, vnc_ctx_t *ctx)`
- `send_framebuffer_update` (line 647) `static void send_framebuffer_update(SOCKET client, vnc_ctx_t *ctx, int incremental)`
- `rfb_pointer_event` (line 710) `static void rfb_pointer_event(vnc_ctx_t *ctx, const char *msg, unsigned char *prev_mask)`
- `rfb_key_event` (line 740) `static void rfb_key_event(vnc_ctx_t *ctx, const char *msg)`
- `serve_client` (line 839) `static void serve_client(SOCKET client, vnc_ctx_t *ctx)`
- `vnc_server_thread` (line 932) `static DWORD WINAPI vnc_server_thread(void *arg)`
- `go_serve` (line 979) `static void go_serve(const char *args)`
- `go_stop` (line 1111) `static void go_stop(void)`
- `go` (line 1132) `void go(char *args, int alen)`
- `desktop` (line 13) `* watch the live desktop (MITRE T1021.005). * mode = view (default) or full (mouse + keyboard * injection, a documented lab capability). * stop signal the serve thread (named event) to exit. * * Every`
- `BeaconPrintf` (line 45) `extern void BeaconPrintf(int type, const char *fmt, ...);`
- `short` (line 77) `typedef unsigned short (WINAPI *htons_t)(unsigned short);`
- `long` (line 78) `typedef unsigned long (WINAPI *htonl_t)(unsigned long);`

**Macros:**
- `WIN32_LEAN_AND_MEAN` (line 29) `#define WIN32_LEAN_AND_MEAN`
- `CALLBACK_OUTPUT` (line 33) `#define CALLBACK_OUTPUT`
- `CALLBACK_ERROR` (line 34) `#define CALLBACK_ERROR`
- `DVNC_MAX_B64` (line 36) `#define DVNC_MAX_B64`
- `DVNC_CHUNK` (line 37) `#define DVNC_CHUNK`
- `DVNC_EVENT_NAME` (line 38) `#define DVNC_EVENT_NAME`
- `DVNC_DEFAULT_PORT` (line 39) `#define DVNC_DEFAULT_PORT`
- `DVNC_DEFAULT_SCALE` (line 40) `#define DVNC_DEFAULT_SCALE`
- `DVNC_POLL_MS` (line 41) `#define DVNC_POLL_MS`
- `FIONBIO_IOCTL` (line 42) `#define FIONBIO_IOCTL`

**Structs:**
- `api_t` (line 103)
- `vnc_ctx_t` (line 126)

**Variables:**
- `__imp_WSAStartup` (line 47) `extern void *__imp_WSAStartup;`
- `__imp_WSASocketA` (line 48) `extern void *__imp_WSASocketA;`
- `__imp_bind` (line 49) `extern void *__imp_bind;`
- `__imp_listen` (line 50) `extern void *__imp_listen;`
- `__imp_accept` (line 51) `extern void *__imp_accept;`
- `__imp_send` (line 52) `extern void *__imp_send;`
- `__imp_recv` (line 53) `extern void *__imp_recv;`
- `__imp_closesocket` (line 54) `extern void *__imp_closesocket;`
- `__imp_htons` (line 55) `extern void *__imp_htons;`
- `__imp_htonl` (line 56) `extern void *__imp_htonl;`
- `__imp_select` (line 57) `extern void *__imp_select;`
- `__imp_ioctlsocket` (line 58) `extern void *__imp_ioctlsocket;`
- `__imp_LoadLibraryA` (line 59) `extern void *__imp_LoadLibraryA;`
- `__imp_GetModuleHandleA` (line 60) `extern void *__imp_GetModuleHandleA;`
- `__imp_GetProcAddress` (line 61) `extern void *__imp_GetProcAddress;`
- `__imp_VirtualAlloc` (line 62) `extern void *__imp_VirtualAlloc;`
- `__imp_VirtualFree` (line 63) `extern void *__imp_VirtualFree;`
- `__imp_CreateThread` (line 64) `extern void *__imp_CreateThread;`
- `__imp_Sleep` (line 65) `extern void *__imp_Sleep;`
- `__imp_CloseHandle` (line 66) `extern void *__imp_CloseHandle;`
- `__imp_GetTickCount64` (line 67) `extern void *__imp_GetTickCount64;`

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
- `base64_decode` (line 234) `BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)`
- `download_payload` (line 244) `HGLOBAL download_payload()` - *=== DESCARGA === WinHttp (not WinInet): WinInet is unsupported in session 0 services (WinRM, scheduled tasks) and silently fails there. Session 0 safe.*
- `main` (line 328) `int main()` - *=== MAIN ===*
- `CryptHashData` (line 217) `&& CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);`
- `CryptStringToBinaryA` (line 238) `return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);`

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

### H (9 files)

#### `COFFLoader.h`
**Path:** `COFFLoader.h`

**Imported by:** `beacon.c`

**Macros:**
- `COFFLOADER_H` (line 21) `#define COFFLOADER_H`

#### `aes.h`
**Path:** `aes.h`
**File Doc:** *#define the macros below to 1/0 to enable/disable the mode of operation.*

**Imported by:** `aes.c`, `beacon.c`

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

### PY (2 files)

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

### SH (7 files)

#### `gen_beacon.sh`
**Path:** `gen_beacon.sh`
**File Doc:** *=== beacon-GEN v1.2 ===*

**Functions:**
- `show_help` (line 46) - *=== FUNCIONES ===*
- `xor_string` (line 231) - *=== XOR STRING TO BYTES ===*
- `crc32` (line 6849)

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
