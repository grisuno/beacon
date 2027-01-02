# lb2/common

*Community 3 | 4 files | cohesion 0.44*

## Definition

This community groups 4 file(s) rooted at `lb2/common` with dominant language c (cohesion 0.44). Central symbols: `FIPS202_H`, `KeccakF1600_StatePermute`, `NROUNDS`, `PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H`, `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb`, `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf`, `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`, `PQC_SHAKECTX_BYTES`. Core file: `lb2/common/fips202.h` (55 symbols). Documented purpose: Based on the public domain implementation in.

## Files

| File | Language | Layer | Symbols | Doc |
|------|----------|-------|---------|-----|
| `lb2/common/fips202.c` | c | utility | 51 | yes |
| `lb2/common/fips202.h` | h | utility | 55 | yes |
| `lb2/mlkem/symmetric-shake.c` | c | utility | 3 | no |
| `lb2/mlkem/symmetric.h` | h | utility | 13 | no |

## Key Symbols

- `NROUNDS` (macro, `lb2/common/fips202.c:15`) `#define NROUNDS`
- `ROL` (macro, `lb2/common/fips202.c:16`) `#define ROL(a, offset)`
- `load64` (function, `lb2/common/fips202.c:27`) `static uint64_t load64(const uint8_t *x)` - Name:        load64  Description: Load 8 bytes into uint64_t in little-endian order  Arguments:   -
- `store64` (function, `lb2/common/fips202.c:44`) `static void store64(uint8_t *x, uint64_t u)` - Name:        store64  Description: Store a 64-bit integer to a byte array in little-endian order  Ar
- `KeccakF1600_StatePermute` (function, `lb2/common/fips202.c:73`) `static void KeccakF1600_StatePermute(uint64_t *state)` - Name:        KeccakF1600_StatePermute  Description: The Keccak F1600 Permutation  Arguments:   - uin
- `keccak_absorb` (function, `lb2/common/fips202.c:349`) `static void keccak_absorb(uint64_t *s, uint32_t r, const uint8_t *m,` - Name:        keccak_absorb  Description: Absorb step of Keccak; non-incremental, starts by zeroeing
- `squeezed` (function, `lb2/common/fips202.c:391`) `*                                                squeezed (written to h)  *`
- `keccak_inc_init` (function, `lb2/common/fips202.c:417`) `static void keccak_inc_init(uint64_t *s_inc)` - Name:        keccak_inc_init  Description: Initializes the incremental Keccak state to zero.  Argume
- `keccak_inc_absorb` (function, `lb2/common/fips202.c:440`) `static void keccak_inc_absorb(uint64_t *s_inc, uint32_t r, const uint8_t *m,` - Name:        keccak_inc_absorb  Description: Incremental keccak absorb Preceded by keccak_inc_init,
- `keccak_inc_finalize` (function, `lb2/common/fips202.c:477`) `static void keccak_inc_finalize(uint64_t *s_inc, uint32_t r, uint8_t p)` - Name:        keccak_inc_finalize  Description: Finalizes Keccak absorb phase, prepares for squeezing
- `keccak_inc_squeeze` (function, `lb2/common/fips202.c:498`) `static void keccak_inc_squeeze(uint8_t *h, size_t outlen,` - Name:        keccak_inc_squeeze  Description: Incremental Keccak squeeze; can be called on byte-leve
- `shake128_inc_init` (function, `lb2/common/fips202.c:525`) `void shake128_inc_init(shake128incctx *state)`
- `shake128_inc_absorb` (function, `lb2/common/fips202.c:533`) `void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inl`
- `shake128_inc_finalize` (function, `lb2/common/fips202.c:537`) `void shake128_inc_finalize(shake128incctx *state)`
- `shake128_inc_squeeze` (function, `lb2/common/fips202.c:541`) `void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state)`
- `shake128_inc_ctx_clone` (function, `lb2/common/fips202.c:545`) `void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src)`
- `shake128_inc_ctx_release` (function, `lb2/common/fips202.c:553`) `void shake128_inc_ctx_release(shake128incctx *state)`
- `shake256_inc_init` (function, `lb2/common/fips202.c:557`) `void shake256_inc_init(shake256incctx *state)`
- `shake256_inc_absorb` (function, `lb2/common/fips202.c:565`) `void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inl`
- `shake256_inc_finalize` (function, `lb2/common/fips202.c:569`) `void shake256_inc_finalize(shake256incctx *state)`
- `shake256_inc_squeeze` (function, `lb2/common/fips202.c:573`) `void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state)`
- `shake256_inc_ctx_clone` (function, `lb2/common/fips202.c:577`) `void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src)`
- `shake256_inc_ctx_release` (function, `lb2/common/fips202.c:585`) `void shake256_inc_ctx_release(shake256incctx *state)`
- `shake128_absorb` (function, `lb2/common/fips202.c:600`) `void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen)` - Name:        shake128_absorb  Description: Absorb step of the SHAKE128 XOF. non-incremental, starts
- `shake128_squeezeblocks` (function, `lb2/common/fips202.c:620`) `void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state)` - Name:        shake128_squeezeblocks  Description: Squeeze step of SHAKE128 XOF. Squeezes full blocks
- `shake128_ctx_clone` (function, `lb2/common/fips202.c:624`) `void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src)`
- `shake128_ctx_release` (function, `lb2/common/fips202.c:633`) `void shake128_ctx_release(shake128ctx *state)` - void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state) { keccak_squeezeblo
- `shake256_absorb` (function, `lb2/common/fips202.c:648`) `void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen)` - Name:        shake256_absorb  Description: Absorb step of the SHAKE256 XOF. non-incremental, starts
- `shake256_squeezeblocks` (function, `lb2/common/fips202.c:668`) `void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state)` - Name:        shake256_squeezeblocks  Description: Squeeze step of SHAKE256 XOF. Squeezes full blocks
- `shake256_ctx_clone` (function, `lb2/common/fips202.c:672`) `void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src)`

## Internal vs External Edges

- Internal resolved imports (EXTRACTED): 4
- Cross-boundary resolved imports (EXTRACTED): 5

## Connections

- [EXTRACTED] depends_on community 1 <-> 3 (strength 0.9): Extracted import edge crosses communities: lb2/mlkem/indcpa.c imports lb2/mlkem/symmetric.h.
- [INFERRED] shares_context community 2 <-> 3 (strength 0.5): Inferred shared context (language h and layer utility) with no import path between community 2 (root) and community 3 (lb2/common).
- [INFERRED] shares_context community 3 <-> 4 (strength 0.5): Inferred shared context (layer utility) with no import path between community 3 (lb2/common) and community 4 (orphans).
- [INFERRED] bridges community 0 <-> 3 (strength 0.4): Inferred cross-community bridge: bof/blister_loader/beacon.h reaches lb2/common/fips202.c in 10 hops.
- [INFERRED] bridges community 0 <-> 3 (strength 0.4): Inferred cross-community bridge: bof/calc/beacon.h reaches lb2/common/fips202.c in 10 hops.

## Risks

- No scoped security, taint, cycle, or layer risks.

## Open Questions

- Why do 2 file(s) lack file-level docs (e.g. `lb2/mlkem/symmetric-shake.c`)? What purpose do they serve?
- What would break if the most connected file in lb2/common changed?
- Should lb2/common be split, given cohesion 0.44?

## Sources

- `lb2/common/fips202.c`
- `lb2/common/fips202.h`
- `lb2/mlkem/symmetric-shake.c`
- `lb2/mlkem/symmetric.h`
