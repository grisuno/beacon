# lb2/mlkem

*Community 1 | 18 files | cohesion 0.84*

## Definition

This community groups 18 file(s) rooted at `lb2/mlkem` with dominant language h (cohesion 0.84). Central symbols: `GEN_MATRIX_NBLOCKS`, `KYBER_CIPHERTEXTBYTES`, `KYBER_ETA1`, `KYBER_ETA2`, `KYBER_INDCPA_BYTES`, `KYBER_INDCPA_MSGBYTES`, `KYBER_INDCPA_PUBLICKEYBYTES`, `KYBER_INDCPA_SECRETKEYBYTES`. Core file: `lb2/mlkem/params.h` (19 symbols). Documented purpose: This file serves to solve compatibility issues between different.

## Files

| File | Language | Layer | Symbols | Doc |
|------|----------|-------|---------|-----|
| `lb2/common/compat.h` | h | utility | 10 | yes |
| `lb2/mlkem/cbd.c` | c | utility | 4 | no |
| `lb2/mlkem/cbd.h` | h | utility | 3 | no |
| `lb2/mlkem/indcpa.c` | c | utility | 13 | no |
| `lb2/mlkem/indcpa.h` | h | utility | 5 | no |
| `lb2/mlkem/kem.c` | c | utility | 5 | no |
| `lb2/mlkem/kem.h` | h | utility | 11 | no |
| `lb2/mlkem/ntt.c` | c | utility | 6 | yes |
| `lb2/mlkem/ntt.h` | h | utility | 5 | no |
| `lb2/mlkem/params.h` | h | utility | 19 | yes |
| `lb2/mlkem/poly.c` | c | utility | 15 | no |
| `lb2/mlkem/poly.h` | h | utility | 17 | no |
| `lb2/mlkem/polyvec.c` | c | utility | 9 | no |
| `lb2/mlkem/polyvec.h` | h | utility | 11 | no |
| `lb2/mlkem/reduce.c` | c | utility | 2 | no |
| `lb2/mlkem/reduce.h` | h | utility | 5 | no |
| `lb2/mlkem/verify.c` | c | utility | 3 | no |
| `lb2/mlkem/verify.h` | h | utility | 4 | no |

## Key Symbols

- `PQCLEAN_COMMON_COMPAT_H` (macro, `lb2/common/compat.h:2`) `#define PQCLEAN_COMMON_COMPAT_H`
- `UNALIGNED_VECTOR_POLYFILL_GCC` (macro, `lb2/common/compat.h:12`) `#define UNALIGNED_VECTOR_POLYFILL_GCC`
- `__attribute__` (function, `lb2/common/compat.h:13`) `typedef float __m256_u __attribute__ ((__vector_size__ (32), __may_alias__, __al` - This file serves to solve compatibility issues between different versions of compilers.  This file i
- `__m256_u` (macro, `lb2/common/compat.h:34`) `#define __m256_u`
- `__m256d_u` (macro, `lb2/common/compat.h:35`) `#define __m256d_u`
- `__m256i_u` (macro, `lb2/common/compat.h:36`) `#define __m256i_u`
- `PQCLEAN_VLA` (macro, `lb2/common/compat.h:52`) `# define PQCLEAN_VLA(__t,__x,__s)`
- `PQCLEAN_VLA` (macro, `lb2/common/compat.h:54`) `# define PQCLEAN_VLA(__t,__x,__s)`
- `PQCLEAN_PREVENT_BRANCH_HACK` (macro, `lb2/common/compat.h:68`) `# define PQCLEAN_PREVENT_BRANCH_HACK(b)`
- `PQCLEAN_PREVENT_BRANCH_HACK` (macro, `lb2/common/compat.h:70`) `# define PQCLEAN_PREVENT_BRANCH_HACK(b)`
- `load32_littleendian` (function, `lb2/mlkem/cbd.c:15`) `static uint32_t load32_littleendian(const uint8_t x[4])` - Name:        load32_littleendian  Description: load 4 bytes into a 32-bit integer in little-endian o
- `cbd2` (function, `lb2/mlkem/cbd.c:47`) `static void cbd2(poly *r, const uint8_t buf[2 * KYBER_N / 4])` - Name:        cbd2  Description: Given an array of uniformly random bytes, compute polynomial with co
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (function, `lb2/mlkem/cbd.c:77`) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (function, `lb2/mlkem/cbd.c:81`) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2`
- `PQCLEAN_MLKEM768_CLEAN_CBD_H` (macro, `lb2/mlkem/cbd.h:2`) `#define PQCLEAN_MLKEM768_CLEAN_CBD_H`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (function, `lb2/mlkem/cbd.h:7`) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (function, `lb2/mlkem/cbd.h:9`) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2`
- `pack_pk` (function, `lb2/mlkem/indcpa.c:23`) `static void pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES],` - Name:        pack_pk  Description: Serialize the public key as concatenation of the serialized vecto
- `unpack_pk` (function, `lb2/mlkem/indcpa.c:40`) `static void unpack_pk(polyvec *pk,                       uint8_t seed[KYBER_SYMB` - Name:        unpack_pk  Description: De-serialize public key from a byte array; approximate inverse
- `pack_sk` (function, `lb2/mlkem/indcpa.c:55`) `static void pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk)` - Name:        pack_sk  Description: Serialize the secret key  Arguments:   - uint8_t *r: pointer to o
- `unpack_sk` (function, `lb2/mlkem/indcpa.c:67`) `static void unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEY` - Name:        unpack_sk  Description: De-serialize the secret key; inverse of pack_sk  Arguments:   -
- `pack_ciphertext` (function, `lb2/mlkem/indcpa.c:82`) `static void pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v)` - Name:        pack_ciphertext  Description: Serialize the ciphertext as concatenation of the compress
- `unpack_ciphertext` (function, `lb2/mlkem/indcpa.c:97`) `static void unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_` - Name:        unpack_ciphertext  Description: De-serialize and decompress ciphertext from a byte arra
- `rej_uniform` (function, `lb2/mlkem/indcpa.c:115`) `static unsigned int rej_uniform(int16_t *r,                                 unsi` - Name:        rej_uniform  Description: Run rejection sampling on uniform random bytes to generate un
- `gen_a` (macro, `lb2/mlkem/indcpa.c:139`) `#define gen_a(A,B)`
- `gen_at` (macro, `lb2/mlkem/indcpa.c:140`) `#define gen_at(A,B)`
- `GEN_MATRIX_NBLOCKS` (macro, `lb2/mlkem/indcpa.c:155`) `#define GEN_MATRIX_NBLOCKS`
- `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` (function, `lb2/mlkem/indcpa.c:198`) `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLIC` - Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand  Description: Generates public and private
- `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` (function, `lb2/mlkem/indcpa.c:254`) `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],` - Description: Encryption function of the CPA-secure public-key encryption scheme underlying Kyber.  A
- `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` (function, `lb2/mlkem/indcpa.c:310`) `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],` - Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_dec  Description: Decryption function of the CPA-secure p

## Internal vs External Edges

- Internal resolved imports (EXTRACTED): 38
- Cross-boundary resolved imports (EXTRACTED): 7

## Connections

- [EXTRACTED] depends_on community 1 <-> 2 (strength 0.9): Extracted import edge crosses communities: lb2/mlkem/indcpa.c imports lb2/common/randombytes.h.
- [EXTRACTED] depends_on community 1 <-> 3 (strength 0.9): Extracted import edge crosses communities: lb2/mlkem/indcpa.c imports lb2/mlkem/symmetric.h.
- [INFERRED] shares_context community 1 <-> 4 (strength 0.5): Inferred shared context (layer utility) with no import path between community 1 (lb2/mlkem) and community 4 (orphans).
- [INFERRED] bridges community 0 <-> 1 (strength 0.4): Inferred cross-community bridge: bof/blister_loader/beacon.h reaches lb2/common/compat.h in 10 hops.
- [INFERRED] bridges community 0 <-> 1 (strength 0.4): Inferred cross-community bridge: bof/calc/beacon.h reaches lb2/common/compat.h in 10 hops.
- [INFERRED] bridges community 0 <-> 1 (strength 0.4): Inferred cross-community bridge: bof/etw/beacon.h reaches lb2/common/compat.h in 10 hops.

## Risks

- [dataflow DEAD_STORE] `lb2/mlkem/indcpa.c:274` `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` `nonce`: `nonce` assigned at line 274 but never read afterwards.

## Open Questions

- Why do 15 file(s) lack file-level docs (e.g. `lb2/mlkem/cbd.c`)? What purpose do they serve?
- What would break if the most connected file in lb2/mlkem changed?
- Should lb2/mlkem be split, given cohesion 0.84?

## Sources

- `lb2/common/compat.h`
- `lb2/mlkem/cbd.c`
- `lb2/mlkem/cbd.h`
- `lb2/mlkem/indcpa.c`
- `lb2/mlkem/indcpa.h`
- `lb2/mlkem/kem.c`
- `lb2/mlkem/kem.h`
- `lb2/mlkem/ntt.c`
- `lb2/mlkem/ntt.h`
- `lb2/mlkem/params.h`
- `lb2/mlkem/poly.c`
- `lb2/mlkem/poly.h`
- `lb2/mlkem/polyvec.c`
- `lb2/mlkem/polyvec.h`
- `lb2/mlkem/reduce.c`
- `lb2/mlkem/reduce.h`
- `lb2/mlkem/verify.c`
- `lb2/mlkem/verify.h`
