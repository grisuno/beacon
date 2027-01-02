# Second Brain

*Last synthesized: 2027-01-01 | 75 files | 5 concept pages | offline, zero tokens*

> Raw sources -> readmenator wiki -> links (Karpathy LLM Wiki Pattern, deterministic).
> Start here, then open one community page. Prefer grep over full reads.

## Vault Overview

The codebase centres on `beacon.h`, `params.h`, `beacon.c`. Architecturally it is 3 layers, dominant utility (55 files) across 5 import-based communities. Recorded risk surface: 0 security findings and 0 dependency cycles.

Surprising tissue lives between bof/test, lb2/mlkem, root: 3 extracted cross-community imports and 9 inferred bridges. Follow `connections.json` sorted by strength before refactoring.

Open work clusters around documentation (29% file coverage), 0 security findings, 0 taint paths, and 5 suggested exploration questions in `queries.md`.

## Stats

| Metric | Value |
|--------|-------|
| Files | 75 |
| Symbols | 1504 |
| Resolved imports | 83 |
| Languages | c, h, py, sh |
| Communities | 5 |
| Doc coverage | 29% (22/75 files) |
| Security findings | 0 |
| Estimated read cost | ~23676 tokens (chars/4, offline so $0) |

## Reading Order

1. Skim Stats and God Nodes below for blast radius.
2. Open the largest community page first, then follow Connections.
3. Use `queries.md` for the next question; log the answer there.

```
grep -rn '<keyword>' index.md community_*.md
readmenator query "<question>" --target beacon
```

## Concept Wiki

- [bof/test (26 files, cohesion 0.97)](./community_0_bof_test.md)
- [lb2/mlkem (18 files, cohesion 0.84)](./community_1_lb2_mlkem.md)
- [root (13 files, cohesion 0.81)](./community_2_root.md)
- [lb2/common (4 files, cohesion 0.44)](./community_3_lb2_common.md)
- [orphans (14 files, cohesion 0.00)](./community_4_orphans.md)

## God Nodes

| File | Score |
|------|-------|
| `beacon.h` | 42.4 |
| `lb2/mlkem/params.h` | 35.9 |
| `beacon.c` | 32.0 |
| `bof/test/beacon.h` | 30.4 |
| `COFFLoader3.c` | 28.0 |

## Strongest Connections

- 2 -> 0: depends_on (strength 0.9, EXTRACTED)
- 1 -> 2: depends_on (strength 0.9, EXTRACTED)
- 1 -> 3: depends_on (strength 0.9, EXTRACTED)
- 1 -> 4: shares_context (strength 0.5, INFERRED)
- 2 -> 3: shares_context (strength 0.5, INFERRED)
- 2 -> 4: shares_context (strength 0.5, INFERRED)
- 3 -> 4: shares_context (strength 0.5, INFERRED)
- 0 -> 1: bridges (strength 0.4, INFERRED)
- 0 -> 3: bridges (strength 0.4, INFERRED)
- 0 -> 1: bridges (strength 0.4, INFERRED)

## Navigation Tips

- Obsidian Graph View works: every community page links back here.
- `connections.json` is machine-readable for GraphRAG pipelines.
- `REPORT.md` states what was extracted vs inferred and current limits.
- Regenerate offline: `readmenator . --rebuild` (no network, no tokens).
