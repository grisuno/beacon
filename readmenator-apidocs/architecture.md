# beacon Architecture and Execution Flows

[Back to index](index.md)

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
