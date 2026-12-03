# Project Memory

> Cross-session context for agents. Sections 1-6 are regenerated from the source tree with zero LLM tokens: declared rules are quoted verbatim with `file:line`, measured baselines come from the scan. Section 7 is written by agents and humans and is preserved across rebuilds.

Generated from 42 files at commit `233a592f1cf9`. Read this first, then `readmenator-wiki/index.md`, then `readmenator . ask "<question>"` for anything specific.

## 1. Purpose and domain

- What it is: beacon-GEN is a next-generation Bash-based configuration engine designed to generate highly customizable, stealthy C2 beacons for offensive operations. (`README.md:18`)
- Domain vocabulary (term, files): `bof` (26), `get` (21), `imp` (19), `address` (16), `load` (15), `proc` (15), `library` (14), `function` (13), `handle` (13), `beacon` (12), `close` (11), `output` (10), `key` (10), `error` (10), `imports` (10)
- Subsystem `bof/test`: 24 files, core `COFFLoader3.c`: SymbolHash: === Symbol table by hash ===
- Subsystem `root`: 6 files, core `beacon.c`: bof_base64_decode: The C2 /bof/ endpoint serves base64(obj) + CRLF (the upstream wire format...
- Business rules that the code cannot show live in section 7: record them there.

## 2. Workflow

Detected commands:
- `python -m pytest -q` (tests/ layout)
- `make windows` (Makefile)
- `make clean` (Makefile)
- `make upx` (Makefile)
- `CI workflow c-cpp.yml` (.github/workflows/c-cpp.yml)
- `CI workflow github-actions-demo.yml` (workflows/github-actions-demo.yml)

Session protocol:
1. Start: read this file, then `readmenator . fresh` (exit 1 means run `readmenator . --rebuild`).
2. Orient: `readmenator-wiki/index.md`; for a question use `readmenator . ask "<question>"` (local = entities + sources, `--global` = community reports).
3. Before editing a file: `grep -n '<file>' readmenator-agent/GOTCHAS.md readmenator-agent/SECURITY.md`.
4. After the change: run the tests above, then `readmenator . --rebuild` so the maps, wiki, and this file stay true.
5. End: record decisions, business rules, and gotchas with `readmenator . remember "<note>" --kind decision`.

## 3. Rules and constraints

Declared:
- none declared in instruction files (add them to AGENTS.md or record them in section 7)

Measured baseline:
- Security findings at medium or above: 0 (see `readmenator-agent/SECURITY.md`); do not add new ones.
- Dependency cycles: 0; layer violations: 0 (see `readmenator-agent/GOTCHAS.md`).

## 4. Style norms

Declared:
- none declared in instruction files (add them to AGENTS.md or record them in section 7)

Measured baseline:
- c: 25 files, 883 symbols; docstrings on 15% of symbols; functions snake_case (46%); types PascalCase (42%); median file 164 lines, max 5903.
- h: 8 files, 79 symbols; docstrings on 8% of symbols; functions snake_case (11%); types PascalCase (0%); median file 44 lines, max 295.
- sh: 7 files, 8 symbols; docstrings on 88% of symbols; functions snake_case (100%); median file 163 lines, max 6712.
- py: 2 files, 4 symbols; docstrings on 0% of symbols; functions snake_case (100%); median file 596 lines, max 596.
- Tests: 17 files under bof/test; follow the existing naming (e.g. `Test.c`).

## 5. Minimum deliverables

Declared:
- none declared in instruction files (add them to AGENTS.md or record them in section 7)

Measured baseline:
- Tests pass: `python -m pytest -q`.
- Docstring coverage stays at or above 15%.
- No new security findings at medium or above (current: 0).
- No new dependency cycles (current: 0).
- Files stay under 300 lines where possible (`readmenator . lint`).
- Docs refreshed: `readmenator . --rebuild`, and decisions recorded in section 7.

## 6. Risks to respect

- God nodes (changes ripple widely): `beacon.h`, `bof/test/beacon.h`, `COFFLoader3.c`, `beacon.c`, `cJSON.c`
- Hotspots (complex and central): `beacon.c`, `COFFLoader3.c`, `beacon.h`, `cJSON.c`, `bof/test/beacon.h`
- Full blast radius: `readmenator-agent/GOTCHAS.md`; findings: `readmenator-agent/SECURITY.md`.

## 7. Session log (preserved across rebuilds)

Append with `readmenator . remember "<note>" --kind <kind>` (kinds: business, decision, rule, workflow, style, deliverable, gotcha, todo, note) or the MCP tool `readmenator.remember`. Record business rules, decisions and their reasons, workflow changes, and anything the next session must not rediscover.

<!-- readmenator:memory:notes:begin -->
<!-- readmenator:memory:notes:end -->
