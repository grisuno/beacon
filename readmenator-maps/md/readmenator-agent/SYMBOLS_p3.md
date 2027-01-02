# Symbols (page 3 of 4)
Previous: [SYMBOLS_p2.md](SYMBOLS_p2.md)

| Symbol | Kind | File:Line | Signature |
|--------|------|-----------|-----------|
| `cJSON_SetNumberValue` | macro | `cJSON.h:273` | `#define cJSON_SetNumberValue(object, number)` |
| `cJSON_String` | macro | `cJSON.h:83` | `#define cJSON_String` |
| `cJSON_StringIsConst` | macro | `cJSON.h:89` | `#define cJSON_StringIsConst` |
| `cJSON_True` | macro | `cJSON.h:80` | `#define cJSON_True` |
| `cJSON__h` | macro | `cJSON.h:24` | `#define cJSON__h` |
| `cJSON_bool` | type_alias | `cJSON.h:120` | `typedef int cJSON_bool;` |
| `next` | variable | `cJSON.h:27` | `extern "C" { #endif #if !defined(__WINDOWS__) && (defined(WIN32) \|\| defined(WIN64) \|\| defined(_MSC_VER) \|\|...` |
| `sensitive` | function | `cJSON.h:249` | `* case_sensitive determines if object keys are treated case sensitive (1) or case insensitive (0) */...` |
| `crc32` | function | `gen_beacon.sh:306` | `` |
| `show_help` | function | `gen_beacon.sh:46` | `` |
| `xor_string` | function | `gen_beacon.sh:236` | `` |
| `usage` | function | `gen_dll_rev.sh:12` | `` |
| `usage` | function | `gen_dll_ss.sh:10` | `` |
| `usage` | function | `gen_key.sh:10` | `` |
| `show_help` | function | `gen_module.sh:18` | `` |
| `xor_obfuscate` | function | `gen_module.sh:35` | `` |
| `djb2` | function | `generate_hashs.py:23` | `def djb2(s)` |
| `generate_bof_test` | function | `generate_hashs.py:491` | `def generate_bof_test()` |
| `generate_coff_loader` | function | `generate_hashs.py:223` | `def generate_coff_loader()` |
| `main` | function | `generate_hashs.py:553` | `def main()` |
| `PQCLEAN_COMMON_COMPAT_H` | macro | `lb2/common/compat.h:2` | `#define PQCLEAN_COMMON_COMPAT_H` |
| `PQCLEAN_PREVENT_BRANCH_HACK` | macro | `lb2/common/compat.h:68` | `# define PQCLEAN_PREVENT_BRANCH_HACK(b)` |
| `PQCLEAN_PREVENT_BRANCH_HACK` | macro | `lb2/common/compat.h:70` | `# define PQCLEAN_PREVENT_BRANCH_HACK(b)` |
| `PQCLEAN_VLA` | macro | `lb2/common/compat.h:52` | `# define PQCLEAN_VLA(__t,__x,__s)` |
| `PQCLEAN_VLA` | macro | `lb2/common/compat.h:54` | `# define PQCLEAN_VLA(__t,__x,__s)` |
| `UNALIGNED_VECTOR_POLYFILL_GCC` | macro | `lb2/common/compat.h:12` | `#define UNALIGNED_VECTOR_POLYFILL_GCC` |
| `__attribute__` | function | `lb2/common/compat.h:13` | `typedef float __m256_u __attribute__ ((__vector_size__ (32), __may_alias__, __aligned__ (1)));` |
| `__m256_u` | macro | `lb2/common/compat.h:34` | `#define __m256_u` |
| `__m256d_u` | macro | `lb2/common/compat.h:35` | `#define __m256d_u` |
| `__m256i_u` | macro | `lb2/common/compat.h:36` | `#define __m256i_u` |
| `KeccakF1600_StatePermute` | function | `lb2/common/fips202.c:73` | `static void KeccakF1600_StatePermute(uint64_t *state)` |
| `NROUNDS` | macro | `lb2/common/fips202.c:15` | `#define NROUNDS` |
| `ROL` | macro | `lb2/common/fips202.c:16` | `#define ROL(a, offset)` |
| `keccak_absorb` | function | `lb2/common/fips202.c:349` | `static void keccak_absorb(uint64_t *s, uint32_t r, const uint8_t *m,                           si...` |
| `keccak_inc_absorb` | function | `lb2/common/fips202.c:440` | `static void keccak_inc_absorb(uint64_t *s_inc, uint32_t r, const uint8_t *m,                     ...` |
| `keccak_inc_finalize` | function | `lb2/common/fips202.c:477` | `static void keccak_inc_finalize(uint64_t *s_inc, uint32_t r, uint8_t p)` |
| `keccak_inc_init` | function | `lb2/common/fips202.c:417` | `static void keccak_inc_init(uint64_t *s_inc)` |
| `keccak_inc_squeeze` | function | `lb2/common/fips202.c:498` | `static void keccak_inc_squeeze(uint8_t *h, size_t outlen,                                uint64_t...` |
| `load64` | function | `lb2/common/fips202.c:27` | `static uint64_t load64(const uint8_t *x)` |
| `sha3_256` | function | `lb2/common/fips202.c:793` | `void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen)` |
| `sha3_256_inc_absorb` | function | `lb2/common/fips202.c:767` | `void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen)` |
| `sha3_256_inc_ctx_clone` | function | `lb2/common/fips202.c:755` | `void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src)` |
| `sha3_256_inc_ctx_release` | function | `lb2/common/fips202.c:763` | `void sha3_256_inc_ctx_release(sha3_256incctx *state)` |
| `sha3_256_inc_finalize` | function | `lb2/common/fips202.c:771` | `void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state)` |
| `sha3_256_inc_init` | function | `lb2/common/fips202.c:747` | `void sha3_256_inc_init(sha3_256incctx *state)` |
| `sha3_384` | function | `lb2/common/fips202.c:854` | `void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen)` |
| `sha3_384_inc_absorb` | function | `lb2/common/fips202.c:824` | `void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen)` |
| `sha3_384_inc_ctx_clone` | function | `lb2/common/fips202.c:816` | `void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src)` |
| `sha3_384_inc_ctx_release` | function | `lb2/common/fips202.c:828` | `void sha3_384_inc_ctx_release(sha3_384incctx *state)` |
| `sha3_384_inc_finalize` | function | `lb2/common/fips202.c:832` | `void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state)` |
| `sha3_384_inc_init` | function | `lb2/common/fips202.c:808` | `void sha3_384_inc_init(sha3_384incctx *state)` |
| `sha3_512` | function | `lb2/common/fips202.c:915` | `void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen)` |
| `sha3_512_inc_absorb` | function | `lb2/common/fips202.c:885` | `void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen)` |
| `sha3_512_inc_ctx_clone` | function | `lb2/common/fips202.c:877` | `void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src)` |
| `sha3_512_inc_ctx_release` | function | `lb2/common/fips202.c:889` | `void sha3_512_inc_ctx_release(sha3_512incctx *state)` |
| `sha3_512_inc_finalize` | function | `lb2/common/fips202.c:893` | `void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state)` |
| `sha3_512_inc_init` | function | `lb2/common/fips202.c:869` | `void sha3_512_inc_init(sha3_512incctx *state)` |
| `shake128` | function | `lb2/common/fips202.c:695` | `void shake128(uint8_t *output, size_t outlen,               const uint8_t *input, size_t inlen)` |
| `shake128_absorb` | function | `lb2/common/fips202.c:600` | `void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen)` |
| `shake128_ctx_clone` | function | `lb2/common/fips202.c:624` | `void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src)` |
| `shake128_ctx_release` | function | `lb2/common/fips202.c:633` | `void shake128_ctx_release(shake128ctx *state)` |
| `shake128_inc_absorb` | function | `lb2/common/fips202.c:533` | `void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen)` |
| `shake128_inc_ctx_clone` | function | `lb2/common/fips202.c:545` | `void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src)` |
| `shake128_inc_ctx_release` | function | `lb2/common/fips202.c:553` | `void shake128_inc_ctx_release(shake128incctx *state)` |
| `shake128_inc_finalize` | function | `lb2/common/fips202.c:537` | `void shake128_inc_finalize(shake128incctx *state)` |
| `shake128_inc_init` | function | `lb2/common/fips202.c:525` | `void shake128_inc_init(shake128incctx *state)` |
| `shake128_inc_squeeze` | function | `lb2/common/fips202.c:541` | `void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state)` |
| `shake128_squeezeblocks` | function | `lb2/common/fips202.c:620` | `void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state)` |
| `shake256` | function | `lb2/common/fips202.c:726` | `void shake256(uint8_t *output, size_t outlen,               const uint8_t *input, size_t inlen)` |
| `shake256_absorb` | function | `lb2/common/fips202.c:648` | `void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen)` |
| `shake256_ctx_clone` | function | `lb2/common/fips202.c:672` | `void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src)` |
| `shake256_ctx_release` | function | `lb2/common/fips202.c:681` | `void shake256_ctx_release(shake256ctx *state)` |
| `shake256_inc_absorb` | function | `lb2/common/fips202.c:565` | `void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen)` |
| `shake256_inc_ctx_clone` | function | `lb2/common/fips202.c:577` | `void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src)` |
| `shake256_inc_ctx_release` | function | `lb2/common/fips202.c:585` | `void shake256_inc_ctx_release(shake256incctx *state)` |
| `shake256_inc_finalize` | function | `lb2/common/fips202.c:569` | `void shake256_inc_finalize(shake256incctx *state)` |
| `shake256_inc_init` | function | `lb2/common/fips202.c:557` | `void shake256_inc_init(shake256incctx *state)` |
| `shake256_inc_squeeze` | function | `lb2/common/fips202.c:573` | `void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state)` |
| `shake256_squeezeblocks` | function | `lb2/common/fips202.c:668` | `void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state)` |
| `squeezed` | function | `lb2/common/fips202.c:391` | `*                                                squeezed (written to h)  *              - uint64...` |
| `store64` | function | `lb2/common/fips202.c:44` | `static void store64(uint8_t *x, uint64_t u)` |
| `FIPS202_H` | macro | `lb2/common/fips202.h:2` | `#define FIPS202_H` |
| `PQC_SHAKECTX_BYTES` | macro | `lb2/common/fips202.h:14` | `#define PQC_SHAKECTX_BYTES` |
| `PQC_SHAKEINCCTX_BYTES` | macro | `lb2/common/fips202.h:13` | `#define PQC_SHAKEINCCTX_BYTES` |
| `SHA3_256_RATE` | macro | `lb2/common/fips202.h:9` | `#define SHA3_256_RATE` |
| `SHA3_384_RATE` | macro | `lb2/common/fips202.h:10` | `#define SHA3_384_RATE` |
| `SHA3_512_RATE` | macro | `lb2/common/fips202.h:11` | `#define SHA3_512_RATE` |
| `SHAKE128_RATE` | macro | `lb2/common/fips202.h:7` | `#define SHAKE128_RATE` |
| `SHAKE256_RATE` | macro | `lb2/common/fips202.h:8` | `#define SHAKE256_RATE` |
| `sha3_256` | function | `lb2/common/fips202.h:136` | `void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);` |
| `sha3_256_inc_absorb` | function | `lb2/common/fips202.h:128` | `void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen);` |
| `sha3_256_inc_ctx_clone` | function | `lb2/common/fips202.h:132` | `void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src);` |
| `sha3_256_inc_ctx_release` | function | `lb2/common/fips202.h:134` | `void sha3_256_inc_ctx_release(sha3_256incctx *state);` |
| `sha3_256_inc_finalize` | function | `lb2/common/fips202.h:130` | `void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state);` |
| `sha3_256_inc_init` | function | `lb2/common/fips202.h:126` | `void sha3_256_inc_init(sha3_256incctx *state);` |
| `sha3_256incctx` | struct | `lb2/common/fips202.h:37` | `` |
| `sha3_384` | function | `lb2/common/fips202.h:150` | `void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen);` |
| `sha3_384_inc_absorb` | function | `lb2/common/fips202.h:141` | `void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen);` |
| `sha3_384_inc_ctx_clone` | function | `lb2/common/fips202.h:145` | `void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src);` |
| `sha3_384_inc_ctx_release` | function | `lb2/common/fips202.h:147` | `void sha3_384_inc_ctx_release(sha3_384incctx *state);` |
| `sha3_384_inc_finalize` | function | `lb2/common/fips202.h:143` | `void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state);` |
| `sha3_384_inc_init` | function | `lb2/common/fips202.h:139` | `void sha3_384_inc_init(sha3_384incctx *state);` |
| `sha3_384incctx` | struct | `lb2/common/fips202.h:42` | `` |
| `sha3_512` | function | `lb2/common/fips202.h:164` | `void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen);` |
| `sha3_512_inc_absorb` | function | `lb2/common/fips202.h:155` | `void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen);` |
| `sha3_512_inc_ctx_clone` | function | `lb2/common/fips202.h:159` | `void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src);` |
| `sha3_512_inc_ctx_release` | function | `lb2/common/fips202.h:161` | `void sha3_512_inc_ctx_release(sha3_512incctx *state);` |
| `sha3_512_inc_finalize` | function | `lb2/common/fips202.h:157` | `void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state);` |
| `sha3_512_inc_init` | function | `lb2/common/fips202.h:153` | `void sha3_512_inc_init(sha3_512incctx *state);` |
| `sha3_512incctx` | struct | `lb2/common/fips202.h:47` | `` |
| `shake128` | function | `lb2/common/fips202.h:118` | `void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);` |
| `shake128_absorb` | function | `lb2/common/fips202.h:56` | `void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);` |
| `shake128_ctx_clone` | function | `lb2/common/fips202.h:65` | `void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);` |
| `shake128_ctx_release` | function | `lb2/common/fips202.h:63` | `void shake128_ctx_release(shake128ctx *state);` |
| `shake128_inc_absorb` | function | `lb2/common/fips202.h:73` | `void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);` |
| `shake128_inc_ctx_clone` | function | `lb2/common/fips202.h:82` | `void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);` |
| `shake128_inc_ctx_release` | function | `lb2/common/fips202.h:84` | `void shake128_inc_ctx_release(shake128incctx *state);` |
| `shake128_inc_finalize` | function | `lb2/common/fips202.h:75` | `void shake128_inc_finalize(shake128incctx *state);` |
| `shake128_inc_init` | function | `lb2/common/fips202.h:68` | `void shake128_inc_init(shake128incctx *state);` |
| `shake128_inc_squeeze` | function | `lb2/common/fips202.h:80` | `void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);` |
| `shake128_squeezeblocks` | function | `lb2/common/fips202.h:61` | `void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);` |
| `shake128ctx` | struct | `lb2/common/fips202.h:22` | `` |
| `shake128incctx` | struct | `lb2/common/fips202.h:17` | `` |
| `shake256` | function | `lb2/common/fips202.h:122` | `void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);` |
| `shake256_absorb` | function | `lb2/common/fips202.h:91` | `void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen);` |
| `shake256_ctx_clone` | function | `lb2/common/fips202.h:100` | `void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src);` |
| `shake256_ctx_release` | function | `lb2/common/fips202.h:98` | `void shake256_ctx_release(shake256ctx *state);` |
| `shake256_inc_absorb` | function | `lb2/common/fips202.h:104` | `void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen);` |
| `shake256_inc_ctx_clone` | function | `lb2/common/fips202.h:113` | `void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src);` |
| `shake256_inc_ctx_release` | function | `lb2/common/fips202.h:115` | `void shake256_inc_ctx_release(shake256incctx *state);` |
| `shake256_inc_finalize` | function | `lb2/common/fips202.h:106` | `void shake256_inc_finalize(shake256incctx *state);` |
| `shake256_inc_init` | function | `lb2/common/fips202.h:103` | `void shake256_inc_init(shake256incctx *state);` |
| `shake256_inc_squeeze` | function | `lb2/common/fips202.h:111` | `void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state);` |
| `shake256_squeezeblocks` | function | `lb2/common/fips202.h:96` | `void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state);` |
| `shake256ctx` | struct | `lb2/common/fips202.h:32` | `` |
| `shake256incctx` | struct | `lb2/common/fips202.h:27` | `` |
| `PQCLEAN_RANDOMBYTES_H` | macro | `lb2/common/randombytes.h:2` | `#define PQCLEAN_RANDOMBYTES_H` |
| `randombytes` | macro | `lb2/common/randombytes.h:20` | `#define randombytes` |
| `randombytes` | function | `lb2/common/randombytes.h:21` | `int randombytes(uint8_t *output, size_t n);` |
| `Ch` | macro | `lb2/common/sha2.c:56` | `#define Ch(x, y, z)` |
| `EXPAND_32` | macro | `lb2/common/sha2.c:72` | `#define EXPAND_32` |
| `EXPAND_64` | macro | `lb2/common/sha2.c:90` | `#define EXPAND_64` |
| `F_32` | macro | `lb2/common/sha2.c:108` | `#define F_32(w, k)` |
| `F_64` | macro | `lb2/common/sha2.c:120` | `#define F_64(w, k)` |
| `M_32` | macro | `lb2/common/sha2.c:69` | `#define M_32(w0, w14, w9, w1)` |
| `M_64` | macro | `lb2/common/sha2.c:70` | `#define M_64(w0, w14, w9, w1)` |
| `Maj` | macro | `lb2/common/sha2.c:57` | `#define Maj(x, y, z)` |
| `ROTR_32` | macro | `lb2/common/sha2.c:53` | `#define ROTR_32(x, c)` |
| `ROTR_64` | macro | `lb2/common/sha2.c:54` | `#define ROTR_64(x, c)` |
| `SHR` | macro | `lb2/common/sha2.c:52` | `#define SHR(x, c)` |
| `Sigma0_32` | macro | `lb2/common/sha2.c:59` | `#define Sigma0_32(x)` |
| `Sigma0_64` | macro | `lb2/common/sha2.c:64` | `#define Sigma0_64(x)` |
| `Sigma1_32` | macro | `lb2/common/sha2.c:60` | `#define Sigma1_32(x)` |
| `Sigma1_64` | macro | `lb2/common/sha2.c:65` | `#define Sigma1_64(x)` |
| `crypto_hashblocks_sha256` | function | `lb2/common/sha2.c:132` | `static size_t crypto_hashblocks_sha256(uint8_t *statebytes,                                      ...` |
| `crypto_hashblocks_sha512` | function | `lb2/common/sha2.c:289` | `static size_t crypto_hashblocks_sha512(uint8_t *statebytes,                                      ...` |
| `load_bigendian_32` | function | `lb2/common/sha2.c:12` | `static uint32_t load_bigendian_32(const uint8_t *x)` |
| `load_bigendian_64` | function | `lb2/common/sha2.c:17` | `static uint64_t load_bigendian_64(const uint8_t *x)` |
| `sha224` | function | `lb2/common/sha2.c:743` | `void sha224(uint8_t *out, const uint8_t *in, size_t inlen)` |
| `sha224_inc_blocks` | function | `lb2/common/sha2.c:610` | `void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks)` |
| `sha224_inc_ctx_clone` | function | `lb2/common/sha2.c:549` | `void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein)` |
| `sha224_inc_ctx_release` | function | `lb2/common/sha2.c:582` | `void sha224_inc_ctx_release(sha224ctx *state)` |
| `sha224_inc_finalize` | function | `lb2/common/sha2.c:675` | `void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen)` |
| `sha224_inc_init` | function | `lb2/common/sha2.c:497` | `void sha224_inc_init(sha224ctx *state)` |
| `sha256` | function | `lb2/common/sha2.c:750` | `void sha256(uint8_t *out, const uint8_t *in, size_t inlen)` |
| `sha256_inc_blocks` | function | `lb2/common/sha2.c:601` | `void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks)` |
| `sha256_inc_ctx_clone` | function | `lb2/common/sha2.c:557` | `void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein)` |
| `sha256_inc_ctx_release` | function | `lb2/common/sha2.c:587` | `void sha256_inc_ctx_release(sha256ctx *state)` |
| `sha256_inc_finalize` | function | `lb2/common/sha2.c:627` | `void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen)` |
| `sha256_inc_init` | function | `lb2/common/sha2.c:510` | `void sha256_inc_init(sha256ctx *state)` |
| `sha384` | function | `lb2/common/sha2.c:757` | `void sha384(uint8_t *out, const uint8_t *in, size_t inlen)` |
| `sha384_inc_blocks` | function | `lb2/common/sha2.c:623` | `void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks)` |
| `sha384_inc_ctx_clone` | function | `lb2/common/sha2.c:565` | `void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein)` |
| `sha384_inc_ctx_release` | function | `lb2/common/sha2.c:592` | `void sha384_inc_ctx_release(sha384ctx *state)` |
| `sha384_inc_finalize` | function | `lb2/common/sha2.c:734` | `void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen)` |
| `sha384_inc_init` | function | `lb2/common/sha2.c:523` | `void sha384_inc_init(sha384ctx *state)` |
| `sha512` | function | `lb2/common/sha2.c:764` | `void sha512(uint8_t *out, const uint8_t *in, size_t inlen)` |
| `sha512_inc_blocks` | function | `lb2/common/sha2.c:614` | `void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks)` |
| `sha512_inc_ctx_clone` | function | `lb2/common/sha2.c:573` | `void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein)` |
| `sha512_inc_ctx_release` | function | `lb2/common/sha2.c:597` | `void sha512_inc_ctx_release(sha512ctx *state)` |
| `sha512_inc_finalize` | function | `lb2/common/sha2.c:684` | `void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen)` |
| `sha512_inc_init` | function | `lb2/common/sha2.c:536` | `void sha512_inc_init(sha512ctx *state)` |
| `sigma0_32` | macro | `lb2/common/sha2.c:61` | `#define sigma0_32(x)` |
| `sigma0_64` | macro | `lb2/common/sha2.c:66` | `#define sigma0_64(x)` |
| `sigma1_32` | macro | `lb2/common/sha2.c:62` | `#define sigma1_32(x)` |
| `sigma1_64` | macro | `lb2/common/sha2.c:67` | `#define sigma1_64(x)` |
| `store_bigendian_32` | function | `lb2/common/sha2.c:24` | `static void store_bigendian_32(uint8_t *x, uint64_t u)` |
| `store_bigendian_64` | function | `lb2/common/sha2.c:34` | `static void store_bigendian_64(uint8_t *x, uint64_t u)` |
| `PQC_SHA256CTX_BYTES` | macro | `lb2/common/sha2.h:11` | `#define PQC_SHA256CTX_BYTES` |
| `PQC_SHA512CTX_BYTES` | macro | `lb2/common/sha2.h:22` | `#define PQC_SHA512CTX_BYTES` |
| `SHA2_H` | macro | `lb2/common/sha2.h:2` | `#define SHA2_H` |
| `sha224` | function | `lb2/common/sha2.h:69` | `void sha224(uint8_t *out, const uint8_t *in, size_t inlen);` |
| `sha224_inc_blocks` | function | `lb2/common/sha2.h:50` | `void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks);` |
| `sha224_inc_ctx_clone` | function | `lb2/common/sha2.h:45` | `void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein);` |
| `sha224_inc_ctx_release` | function | `lb2/common/sha2.h:64` | `void sha224_inc_ctx_release(sha224ctx *state);` |
| `sha224_inc_finalize` | function | `lb2/common/sha2.h:59` | `void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen);` |
| `sha224_inc_init` | function | `lb2/common/sha2.h:40` | `void sha224_inc_init(sha224ctx *state);` |
| `sha224ctx` | struct | `lb2/common/sha2.h:13` | `` |
| `sha256` | function | `lb2/common/sha2.h:103` | `void sha256(uint8_t *out, const uint8_t *in, size_t inlen);` |
| `sha256_inc_blocks` | function | `lb2/common/sha2.h:86` | `void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks);` |
| `sha256_inc_ctx_clone` | function | `lb2/common/sha2.h:81` | `void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein);` |
| `sha256_inc_ctx_release` | function | `lb2/common/sha2.h:98` | `void sha256_inc_ctx_release(sha256ctx *state);` |
| `sha256_inc_finalize` | function | `lb2/common/sha2.h:93` | `void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen);` |
| `sha256_inc_init` | function | `lb2/common/sha2.h:76` | `void sha256_inc_init(sha256ctx *state);` |
| `sha256ctx` | struct | `lb2/common/sha2.h:18` | `` |
| `sha384` | function | `lb2/common/sha2.h:137` | `void sha384(uint8_t *out, const uint8_t *in, size_t inlen);` |
| `sha384_inc_blocks` | function | `lb2/common/sha2.h:120` | `void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks);` |
| `sha384_inc_ctx_clone` | function | `lb2/common/sha2.h:115` | `void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein);` |
| `sha384_inc_ctx_release` | function | `lb2/common/sha2.h:132` | `void sha384_inc_ctx_release(sha384ctx *state);` |
| `sha384_inc_finalize` | function | `lb2/common/sha2.h:127` | `void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen);` |
| `sha384_inc_init` | function | `lb2/common/sha2.h:110` | `void sha384_inc_init(sha384ctx *state);` |
| `sha384ctx` | struct | `lb2/common/sha2.h:24` | `` |
| `sha512` | function | `lb2/common/sha2.h:171` | `void sha512(uint8_t *out, const uint8_t *in, size_t inlen);` |
| `sha512_inc_blocks` | function | `lb2/common/sha2.h:154` | `void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks);` |
| `sha512_inc_ctx_clone` | function | `lb2/common/sha2.h:149` | `void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein);` |
| `sha512_inc_ctx_release` | function | `lb2/common/sha2.h:166` | `void sha512_inc_ctx_release(sha512ctx *state);` |
| `sha512_inc_finalize` | function | `lb2/common/sha2.h:161` | `void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen);` |
| `sha512_inc_init` | function | `lb2/common/sha2.h:144` | `void sha512_inc_init(sha512ctx *state);` |
| `sha512ctx` | struct | `lb2/common/sha2.h:29` | `` |
| `F` | macro | `lb2/curve25519-donna.c:426` | `#define F(n,start,shift,mask)` |
| `F` | macro | `lb2/curve25519-donna.c:594` | `#define F(i, s)` |
| `crecip` | function | `lb2/curve25519-donna.c:777` | `static void crecip(limb *out, const limb *z)` |
| `curve25519_donna` | function | `lb2/curve25519-donna.c:844` | `int curve25519_donna(u8 *mypublic, const u8 *secret, const u8 *basepoint)` |
| `div_by_2_25` | function | `lb2/curve25519-donna.c:264` | `static inline limb div_by_2_25(const limb v)` |
| `div_by_2_26` | function | `lb2/curve25519-donna.c:248` | `static inline limb div_by_2_26(const limb v)` |
| `fcontract` | function | `lb2/curve25519-donna.c:472` | `static void fcontract(u8 *output, limb *input_limbs)` |
| `fdifference` | function | `lb2/curve25519-donna.c:78` | `static void fdifference(limb *output, const limb *in)` |
| `fexpand` | function | `lb2/curve25519-donna.c:425` | `static void fexpand(limb *output, const u8 *input)` |
| `fmonty` | function | `lb2/curve25519-donna.c:625` | `static void fmonty(limb *x2, limb *z2,  /* output 2Q */                    limb *x3, limb *z3,  /...` |
| `fmul` | function | `lb2/curve25519-donna.c:329` | `static void fmul(limb *output, const limb *in, const limb *in2)` |
| `fproduct` | function | `lb2/curve25519-donna.c:99` | `static void fproduct(limb *output, const limb *in2, const limb *in)` |
| `freduce_coefficients` | function | `lb2/curve25519-donna.c:279` | `static void freduce_coefficients(limb *output)` |
| `freduce_degree` | function | `lb2/curve25519-donna.c:206` | `static void freduce_degree(limb *output)` |
| `fscalar_product` | function | `lb2/curve25519-donna.c:86` | `static void fscalar_product(limb *output, const limb *in, const limb scalar)` |
| `fsquare` | function | `lb2/curve25519-donna.c:411` | `static void fsquare(limb *output, const limb *in)` |
| `fsquare_inner` | function | `lb2/curve25519-donna.c:345` | `static void fsquare_inner(limb *output, const limb *in)` |
| `fsum` | function | `lb2/curve25519-donna.c:68` | `static void fsum(limb *output, const limb *in)` |
| `inline` | macro | `lb2/curve25519-donna.c:52` | `#define inline` |
| `limb` | type_alias | `lb2/curve25519-donna.c:57` | `typedef int64_t limb;` |
| `s32` | type_alias | `lb2/curve25519-donna.c:56` | `typedef int32_t s32;` |
| `s32_eq` | function | `lb2/curve25519-donna.c:449` | `static s32 s32_eq(s32 a, s32 b)` |
| `s32_gte` | function | `lb2/curve25519-donna.c:461` | `static s32 s32_gte(s32 a, s32 b)` |
| `swap_conditional` | function | `lb2/curve25519-donna.c:710` | `static void swap_conditional(limb a[19], limb b[19], limb iswap)` |
| `u8` | type_alias | `lb2/curve25519-donna.c:54` | `typedef uint8_t u8;` |
| `aes_block` | function | `lb2/lb2.c:171` | `static void aes_block(const struct AES_ctx *ctx, const uint8_t in[16], uint8_t out[16])` |
| `aes_gcm_ctr` | function | `lb2/lb2.c:193` | `static void aes_gcm_ctr(const uint8_t key[32], const uint8_t nonce[12],                         c...` |
| `aes_gcm_decrypt` | function | `lb2/lb2.c:222` | `static int aes_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],                       ...` |
| `aes_gcm_encrypt` | function | `lb2/lb2.c:209` | `static int aes_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],                       ...` |
| `aes_gcm_tag` | function | `lb2/lb2.c:175` | `static void aes_gcm_tag(const uint8_t key[32], const uint8_t nonce[12],                         c...` |
| `b64_val` | function | `lb2/lb2.c:55` | `static int b64_val(int c)` |
| `base64_decode` | function | `lb2/lb2.c:63` | `static int base64_decode(const char *in, size_t len, uint8_t *out, size_t out_cap, size_t *out_len)` |
| `base64_encode` | function | `lb2/lb2.c:31` | `static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap)` |
| `ct_equal` | function | `lb2/lb2.c:217` | `static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)` |
| `curve25519_donna` | function | `lb2/lb2.c:10` | `extern int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);` |
| `derive_session_keys` | function | `lb2/lb2.c:286` | `static int derive_session_keys(const uint8_t shared_x[32], const uint8_t shared_m[32],           ...` |
| `get_be32` | function | `lb2/lb2.c:23` | `static uint32_t get_be32(const uint8_t *p)` |
| `get_be64` | function | `lb2/lb2.c:18` | `static uint64_t get_be64(const uint8_t *p)` |
| `ghash_chunk` | function | `lb2/lb2.c:160` | `static void ghash_chunk(uint8_t *y, const uint8_t *h, const uint8_t *data, size_t len)` |
| `ghash_mul` | function | `lb2/lb2.c:145` | `static void ghash_mul(uint8_t *x, const uint8_t *y)` |
| `hkdf_sha256` | function | `lb2/lb2.c:254` | `static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,                        const uint8_t *...` |
| `hmac_sha256` | function | `lb2/lb2.c:233` | `static int hmac_sha256(const uint8_t *key, size_t key_len,                        const uint8_t *...` |
| `json_field_equals` | function | `lb2/lb2.c:138` | `static int json_field_equals(const char *json, size_t len, const char *key, const char *expected)` |
| `json_string_field` | function | `lb2/lb2.c:108` | `static int json_string_field(const char *json, size_t len, const char *key, const char **val, siz...` |
| `lb2_client_finish` | function | `lb2/lb2.c:400` | `int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len, lb2_session_keys_t *k...` |
| `lb2_client_hello` | function | `lb2/lb2.c:382` | `int lb2_client_hello(lb2_client_t *c, const char **out, size_t *out_len)` |
| `lb2_client_init` | function | `lb2/lb2.c:373` | `int lb2_client_init(lb2_client_t *c)` |
| `lb2_json_field` | function | `lb2/lb2.c:134` | `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len)` |
| `lb2_open` | function | `lb2/lb2.c:452` | `int lb2_open(const lb2_session_keys_t *keys, int direction,              const uint8_t *frame, si...` |
| `lb2_random_counter` | function | `lb2/lb2.c:655` | `uint64_t lb2_random_counter(void)` |
| `lb2_ratchet_advance` | function | `lb2/lb2.c:582` | `int lb2_ratchet_advance(lb2_ratchet_t *r)` |
| `lb2_ratchet_for_session` | function | `lb2/lb2.c:561` | `int lb2_ratchet_for_session(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)` |
| `lb2_ratchet_init` | function | `lb2/lb2.c:578` | `int lb2_ratchet_init(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)` |
| `lb2_ratchet_open` | function | `lb2/lb2.c:632` | `int lb2_ratchet_open(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter,                      con...` |
| `lb2_ratchet_seal` | function | `lb2/lb2.c:601` | `int lb2_ratchet_seal(lb2_ratchet_t *r, const uint8_t *plaintext, size_t plaintext_len,           ...` |
| `lb2_replay_init` | function | `lb2/lb2.c:340` | `void lb2_replay_init(lb2_replay_t *r)` |
| `lb2_seal` | function | `lb2/lb2.c:423` | `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter,              const ...` |
| `lb2_session_id_valid` | function | `lb2/lb2.c:97` | `int lb2_session_id_valid(const char *id, size_t len)` |
| `put_be32` | function | `lb2/lb2.c:26` | `static void put_be32(uint8_t *p, uint32_t v)` |
| `put_be64` | function | `lb2/lb2.c:14` | `static uint64_t put_be64(uint8_t *p, uint64_t v)` |
| `ratchet_derive_key` | function | `lb2/lb2.c:484` | `static int ratchet_derive_key(const uint8_t secret[32], const uint8_t *info,                     ...` |
| `ratchet_epoch_chain` | function | `lb2/lb2.c:501` | `static int ratchet_epoch_chain(const uint8_t root[32], const char *label,                        ...` |
| `ratchet_message_key` | function | `lb2/lb2.c:490` | `static int ratchet_message_key(const uint8_t chain[32], uint64_t counter, uint8_t out[32])` |
| `ratchet_next_chain` | function | `lb2/lb2.c:496` | `static int ratchet_next_chain(const uint8_t chain[32], uint8_t out[32])` |
| `ratchet_recv_key` | function | `lb2/lb2.c:540` | `static int ratchet_recv_key(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter, uint8_t out[32])` |
| `ratchet_skipped_add` | function | `lb2/lb2.c:511` | `static void ratchet_skipped_add(lb2_ratchet_t *r, uint64_t counter, const uint8_t key[32])` |
| `ratchet_skipped_take` | function | `lb2/lb2.c:529` | `static int ratchet_skipped_take(lb2_ratchet_t *r, uint64_t counter, uint8_t out[32])` |
| `replay_accepts` | function | `lb2/lb2.c:344` | `static int replay_accepts(const lb2_replay_t *r, uint64_t counter)` |
| `replay_remember` | function | `lb2/lb2.c:350` | `static void replay_remember(lb2_replay_t *r, uint64_t counter)` |
| `LB2_H` | macro | `lb2/lb2.h:2` | `#define LB2_H` |
| `LB2_HEADER_BYTES` | macro | `lb2/lb2.h:9` | `#define LB2_HEADER_BYTES` |
| `LB2_KEM_SUITE` | macro | `lb2/lb2.h:6` | `#define LB2_KEM_SUITE` |
| `LB2_KEY_BYTES` | macro | `lb2/lb2.h:11` | `#define LB2_KEY_BYTES` |
| `LB2_MAGIC` | macro | `lb2/lb2.h:8` | `#define LB2_MAGIC` |
| `LB2_MAX_FRAME` | macro | `lb2/lb2.h:16` | `#define LB2_MAX_FRAME` |
| `LB2_MLKEM_CT_BYTES` | macro | `lb2/lb2.h:14` | `#define LB2_MLKEM_CT_BYTES` |
| `LB2_MLKEM_PK_BYTES` | macro | `lb2/lb2.h:12` | `#define LB2_MLKEM_PK_BYTES` |
| `LB2_MLKEM_SK_BYTES` | macro | `lb2/lb2.h:13` | `#define LB2_MLKEM_SK_BYTES` |
| `LB2_PROTOCOL_ID` | macro | `lb2/lb2.h:5` | `#define LB2_PROTOCOL_ID` |
| `LB2_RATCHET_MAX_SKIPPED` | macro | `lb2/lb2.h:17` | `#define LB2_RATCHET_MAX_SKIPPED` |
| `LB2_REPLAY_WINDOW` | macro | `lb2/lb2.h:15` | `#define LB2_REPLAY_WINDOW` |
| `LB2_TAG_BYTES` | macro | `lb2/lb2.h:10` | `#define LB2_TAG_BYTES` |
| `LB2_VERSION` | macro | `lb2/lb2.h:7` | `#define LB2_VERSION` |
| `lb2_client_finish` | function | `lb2/lb2.h:44` | `int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len, lb2_session_keys_t *keys);` |
| `lb2_client_hello` | function | `lb2/lb2.h:43` | `int lb2_client_hello(lb2_client_t *client, const char **out, size_t *out_len);` |
| `lb2_client_init` | function | `lb2/lb2.h:42` | `int lb2_client_init(lb2_client_t *client);` |
| `lb2_client_t` | struct | `lb2/lb2.h:25` | `` |
| `lb2_json_field` | function | `lb2/lb2.h:56` | `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len);` |
| `lb2_open` | function | `lb2/lb2.h:49` | `int lb2_open(const lb2_session_keys_t *keys, int direction, const uint8_t *frame, size_t frame_len, const uint8_t...` |
| `lb2_random_counter` | function | `lb2/lb2.h:55` | `uint64_t lb2_random_counter(void);` |
| `lb2_ratchet_advance` | function | `lb2/lb2.h:78` | `int lb2_ratchet_advance(lb2_ratchet_t *ratchet);` |
| `lb2_ratchet_for_session` | function | `lb2/lb2.h:76` | `int lb2_ratchet_for_session(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);` |
| `lb2_ratchet_init` | function | `lb2/lb2.h:77` | `int lb2_ratchet_init(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);` |
| `lb2_ratchet_open` | function | `lb2/lb2.h:83` | `int lb2_ratchet_open(lb2_ratchet_t *ratchet, uint64_t epoch, uint64_t counter, const uint8_t *blob, size_t blob_len...` |
| `lb2_ratchet_seal` | function | `lb2/lb2.h:79` | `int lb2_ratchet_seal(lb2_ratchet_t *ratchet, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad...` |
| `lb2_ratchet_skipped_t` | struct | `lb2/lb2.h:59` | `` |
| `lb2_ratchet_t` | struct | `lb2/lb2.h:65` | `` |
| `lb2_replay_init` | function | `lb2/lb2.h:54` | `void lb2_replay_init(lb2_replay_t *replay);` |
| `lb2_replay_t` | struct | `lb2/lb2.h:36` | `` |
| `lb2_seal` | function | `lb2/lb2.h:45` | `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter, const uint8_t *plaintext, size_t...` |
| `lb2_session_id_valid` | function | `lb2/lb2.h:57` | `int lb2_session_id_valid(const char *id, size_t len);` |
| `lb2_session_keys_t` | struct | `lb2/lb2.h:19` | `` |
| `PQCLEAN_MLKEM768_CLEAN_API_H` | macro | `lb2/mlkem/api.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_API_H` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` | macro | `lb2/mlkem/api.h:10` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` | macro | `lb2/mlkem/api.h:9` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` | macro | `lb2/mlkem/api.h:8` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` | macro | `lb2/mlkem/api.h:7` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` | macro | `lb2/mlkem/api.h:6` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` | function | `lb2/mlkem/api.h:16` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` | function | `lb2/mlkem/api.h:14` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` | function | `lb2/mlkem/api.h:12` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` | function | `lb2/mlkem/cbd.c:77` | `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4])` |
| `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` | function | `lb2/mlkem/cbd.c:81` | `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4])` |
| `cbd2` | function | `lb2/mlkem/cbd.c:47` | `static void cbd2(poly *r, const uint8_t buf[2 * KYBER_N / 4])` |
| `load32_littleendian` | function | `lb2/mlkem/cbd.c:15` | `static uint32_t load32_littleendian(const uint8_t x[4])` |
| `PQCLEAN_MLKEM768_CLEAN_CBD_H` | macro | `lb2/mlkem/cbd.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_CBD_H` |
| `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` | function | `lb2/mlkem/cbd.h:7` | `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` | function | `lb2/mlkem/cbd.h:9` | `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);` |
| `GEN_MATRIX_NBLOCKS` | macro | `lb2/mlkem/indcpa.c:155` | `#define GEN_MATRIX_NBLOCKS` |
| `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` | function | `lb2/mlkem/indcpa.c:310` | `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],                         ...` |
| `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` | function | `lb2/mlkem/indcpa.c:254` | `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],                            ...` |
| `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` | function | `lb2/mlkem/indcpa.c:198` | `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],       ...` |
| `gen_a` | macro | `lb2/mlkem/indcpa.c:139` | `#define gen_a(A,B)` |
| `gen_at` | macro | `lb2/mlkem/indcpa.c:140` | `#define gen_at(A,B)` |
| `pack_ciphertext` | function | `lb2/mlkem/indcpa.c:82` | `static void pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v)` |
| `pack_pk` | function | `lb2/mlkem/indcpa.c:23` | `static void pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES],                     polyvec *pk,     ...` |
| `pack_sk` | function | `lb2/mlkem/indcpa.c:55` | `static void pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk)` |
| `rej_uniform` | function | `lb2/mlkem/indcpa.c:115` | `static unsigned int rej_uniform(int16_t *r,                                 unsigned int len,    ...` |
| `unpack_ciphertext` | function | `lb2/mlkem/indcpa.c:97` | `static void unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_BYTES])` |
| `unpack_pk` | function | `lb2/mlkem/indcpa.c:40` | `static void unpack_pk(polyvec *pk,                       uint8_t seed[KYBER_SYMBYTES],           ...` |
| `unpack_sk` | function | `lb2/mlkem/indcpa.c:67` | `static void unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEYBYTES])` |
| `PQCLEAN_MLKEM768_CLEAN_INDCPA_H` | macro | `lb2/mlkem/indcpa.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_INDCPA_H` |
| `PQCLEAN_MLKEM768_CLEAN_gen_matrix` | function | `lb2/mlkem/indcpa.h:7` | `void PQCLEAN_MLKEM768_CLEAN_gen_matrix(polyvec *a, const uint8_t seed[KYBER_SYMBYTES], int transposed);` |
| `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` | function | `lb2/mlkem/indcpa.h:18` | `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const...` |
| `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` | function | `lb2/mlkem/indcpa.h:13` | `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const...` |
| `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` | function | `lb2/mlkem/indcpa.h:9` | `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t...` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` | function | `lb2/mlkem/kem.c:136` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss,         const uint8_t *ct,         const u...` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` | function | `lb2/mlkem/kem.c:110` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct,         uint8_t *ss,         const uint8_t...` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` | function | `lb2/mlkem/kem.c:74` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct,         uint8_t *ss,         const ...` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` | function | `lb2/mlkem/kem.c:49` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk,         uint8_t *sk)` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` | function | `lb2/mlkem/kem.c:25` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk,         uint8_t *sk,         co...` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` | macro | `lb2/mlkem/kem.h:11` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` | macro | `lb2/mlkem/kem.h:9` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` | macro | `lb2/mlkem/kem.h:8` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` | macro | `lb2/mlkem/kem.h:7` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` |
| `PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` | macro | `lb2/mlkem/kem.h:6` | `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` |
| `PQCLEAN_MLKEM768_CLEAN_KEM_H` | macro | `lb2/mlkem/kem.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_KEM_H` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` | function | `lb2/mlkem/kem.h:21` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` | function | `lb2/mlkem/kem.h:19` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` | function | `lb2/mlkem/kem.h:17` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` | function | `lb2/mlkem/kem.h:15` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);` |
| `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` | function | `lb2/mlkem/kem.h:13` | `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);` |
| `KYBER_ROOT_OF_UNITY` | macro | `lb2/mlkem/ntt.c:8` | `#define KYBER_ROOT_OF_UNITY` |
| `PQCLEAN_MLKEM768_CLEAN_basemul` | function | `lb2/mlkem/ntt.c:140` | `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t...` |
| `PQCLEAN_MLKEM768_CLEAN_invntt` | function | `lb2/mlkem/ntt.c:106` | `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256])` |
| `PQCLEAN_MLKEM768_CLEAN_ntt` | function | `lb2/mlkem/ntt.c:80` | `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256])` |
| `fqmul` | function | `lb2/mlkem/ntt.c:68` | `static int16_t fqmul(int16_t a, int16_t b)` |
| `init_ntt` | function | `lb2/mlkem/ntt.c:21` | `void init_ntt()` |
| `PQCLEAN_MLKEM768_CLEAN_NTT_H` | macro | `lb2/mlkem/ntt.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_NTT_H` |
| `PQCLEAN_MLKEM768_CLEAN_basemul` | function | `lb2/mlkem/ntt.h:12` | `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);` |
| `PQCLEAN_MLKEM768_CLEAN_invntt` | function | `lb2/mlkem/ntt.h:10` | `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256]);` |
| `PQCLEAN_MLKEM768_CLEAN_ntt` | function | `lb2/mlkem/ntt.h:8` | `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256]);` |
| `PQCLEAN_MLKEM768_CLEAN_zetas` | variable | `lb2/mlkem/ntt.h:6` | `extern const int16_t PQCLEAN_MLKEM768_CLEAN_zetas[128];` |
| `KYBER_CIPHERTEXTBYTES` | macro | `lb2/mlkem/params.h:34` | `#define KYBER_CIPHERTEXTBYTES` |
| `KYBER_ETA1` | macro | `lb2/mlkem/params.h:20` | `#define KYBER_ETA1` |
| `KYBER_ETA2` | macro | `lb2/mlkem/params.h:24` | `#define KYBER_ETA2` |
| `KYBER_INDCPA_BYTES` | macro | `lb2/mlkem/params.h:29` | `#define KYBER_INDCPA_BYTES` |
| `KYBER_INDCPA_MSGBYTES` | macro | `lb2/mlkem/params.h:26` | `#define KYBER_INDCPA_MSGBYTES` |
| `KYBER_INDCPA_PUBLICKEYBYTES` | macro | `lb2/mlkem/params.h:27` | `#define KYBER_INDCPA_PUBLICKEYBYTES` |
| `KYBER_INDCPA_SECRETKEYBYTES` | macro | `lb2/mlkem/params.h:28` | `#define KYBER_INDCPA_SECRETKEYBYTES` |
| `KYBER_K` | macro | `lb2/mlkem/params.h:19` | `#define KYBER_K` |
| `KYBER_N` | macro | `lb2/mlkem/params.h:10` | `#define KYBER_N` |
| `KYBER_POLYBYTES` | macro | `lb2/mlkem/params.h:16` | `#define KYBER_POLYBYTES` |
| `KYBER_POLYCOMPRESSEDBYTES` | macro | `lb2/mlkem/params.h:21` | `#define KYBER_POLYCOMPRESSEDBYTES` |
| `KYBER_POLYVECBYTES` | macro | `lb2/mlkem/params.h:17` | `#define KYBER_POLYVECBYTES` |
| `KYBER_POLYVECCOMPRESSEDBYTES` | macro | `lb2/mlkem/params.h:22` | `#define KYBER_POLYVECCOMPRESSEDBYTES` |
| `KYBER_PUBLICKEYBYTES` | macro | `lb2/mlkem/params.h:31` | `#define KYBER_PUBLICKEYBYTES` |
| `KYBER_Q` | macro | `lb2/mlkem/params.h:11` | `#define KYBER_Q` |
| `KYBER_SECRETKEYBYTES` | macro | `lb2/mlkem/params.h:33` | `#define KYBER_SECRETKEYBYTES` |
| `KYBER_SSBYTES` | macro | `lb2/mlkem/params.h:14` | `#define KYBER_SSBYTES` |
| `KYBER_SYMBYTES` | macro | `lb2/mlkem/params.h:13` | `#define KYBER_SYMBYTES` |
| `PQCLEAN_MLKEM768_CLEAN_PARAMS_H` | macro | `lb2/mlkem/params.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_PARAMS_H` |
| `PQCLEAN_MLKEM768_CLEAN_poly_add` | function | `lb2/mlkem/poly.c:278` | `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` | function | `lb2/mlkem/poly.c:230` | `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_compress` | function | `lb2/mlkem/poly.c:19` | `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_decompress` | function | `lb2/mlkem/poly.c:57` | `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES])` |
| `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` | function | `lb2/mlkem/poly.c:102` | `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES])` |
| `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` | function | `lb2/mlkem/poly.c:118` | `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES])` |
| `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` | function | `lb2/mlkem/poly.c:169` | `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...` |
| `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` | function | `lb2/mlkem/poly.c:187` | `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...` |
| `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` | function | `lb2/mlkem/poly.c:217` | `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_ntt` | function | `lb2/mlkem/poly.c:203` | `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_reduce` | function | `lb2/mlkem/poly.c:262` | `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_sub` | function | `lb2/mlkem/poly.c:294` | `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` | function | `lb2/mlkem/poly.c:76` | `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_tomont` | function | `lb2/mlkem/poly.c:246` | `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r)` |
| `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` | function | `lb2/mlkem/poly.c:137` | `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a)` |
| `PQCLEAN_MLKEM768_CLEAN_POLY_H` | macro | `lb2/mlkem/poly.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_POLY_H` |
| `PQCLEAN_MLKEM768_CLEAN_poly_add` | function | `lb2/mlkem/poly.h:34` | `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` | function | `lb2/mlkem/poly.h:29` | `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_compress` | function | `lb2/mlkem/poly.h:14` | `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_decompress` | function | `lb2/mlkem/poly.h:15` | `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES]);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` | function | `lb2/mlkem/poly.h:18` | `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES]);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` | function | `lb2/mlkem/poly.h:20` | `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES]);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` | function | `lb2/mlkem/poly.h:23` | `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` | function | `lb2/mlkem/poly.h:25` | `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` | function | `lb2/mlkem/poly.h:28` | `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_ntt` | function | `lb2/mlkem/poly.h:27` | `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_reduce` | function | `lb2/mlkem/poly.h:32` | `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_sub` | function | `lb2/mlkem/poly.h:35` | `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` | function | `lb2/mlkem/poly.h:17` | `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_tomont` | function | `lb2/mlkem/poly.h:30` | `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r);` |
| `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` | function | `lb2/mlkem/poly.h:21` | `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a);` |
| `poly` | struct | `lb2/mlkem/poly.h:10` | `` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_add` | function | `lb2/mlkem/polyvec.c:183` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b)` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` | function | `lb2/mlkem/polyvec.c:145` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyv...` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` | function | `lb2/mlkem/polyvec.c:15` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyv...` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` | function | `lb2/mlkem/polyvec.c:54` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSE...` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` | function | `lb2/mlkem/polyvec.c:99` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES])` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` | function | `lb2/mlkem/polyvec.c:128` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r)` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` | function | `lb2/mlkem/polyvec.c:113` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r)` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` | function | `lb2/mlkem/polyvec.c:167` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r)` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` | function | `lb2/mlkem/polyvec.c:82` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a)` |
| `PQCLEAN_MLKEM768_CLEAN_POLYVEC_H` | macro | `lb2/mlkem/polyvec.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_POLYVEC_H` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_add` | function | `lb2/mlkem/polyvec.h:24` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` | function | `lb2/mlkem/polyvec.h:20` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` | function | `lb2/mlkem/polyvec.h:11` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` | function | `lb2/mlkem/polyvec.h:12` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` | function | `lb2/mlkem/polyvec.h:15` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` | function | `lb2/mlkem/polyvec.h:18` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` | function | `lb2/mlkem/polyvec.h:17` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` | function | `lb2/mlkem/polyvec.h:22` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` | function | `lb2/mlkem/polyvec.h:14` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);` |
| `polyvec` | struct | `lb2/mlkem/polyvec.h:7` | `` |
| `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` | function | `lb2/mlkem/reduce.c:34` | `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a)` |
| `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` | function | `lb2/mlkem/reduce.c:16` | `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a)` |
| `MONT` | macro | `lb2/mlkem/reduce.h:6` | `#define MONT` |
| `PQCLEAN_MLKEM768_CLEAN_REDUCE_H` | macro | `lb2/mlkem/reduce.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_REDUCE_H` |
| `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` | function | `lb2/mlkem/reduce.h:11` | `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a);` |
| `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` | function | `lb2/mlkem/reduce.h:9` | `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a);` |
| `QINV` | macro | `lb2/mlkem/reduce.h:7` | `#define QINV` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` | function | `lb2/mlkem/symmetric-shake.c:18` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *state,         const uint8_t seed[KY...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` | function | `lb2/mlkem/symmetric-shake.c:42` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYB...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` | function | `lb2/mlkem/symmetric-shake.c:62` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KY...` |
| `PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H` | macro | `lb2/mlkem/symmetric.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` | function | `lb2/mlkem/symmetric.h:11` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *s, const uint8_t seed[KYBER_SYMBYTES], uint8_t x...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` | function | `lb2/mlkem/symmetric.h:16` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES]...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` | function | `lb2/mlkem/symmetric.h:18` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES]...` |
| `XOF_BLOCKBYTES` | macro | `lb2/mlkem/symmetric.h:20` | `#define XOF_BLOCKBYTES` |
| `hash_g` | macro | `lb2/mlkem/symmetric.h:23` | `#define hash_g(OUT, IN, INBYTES)` |
| `hash_h` | macro | `lb2/mlkem/symmetric.h:22` | `#define hash_h(OUT, IN, INBYTES)` |
| `prf` | macro | `lb2/mlkem/symmetric.h:27` | `#define prf(OUT, OUTBYTES, KEY, NONCE)` |
| `rkprf` | macro | `lb2/mlkem/symmetric.h:28` | `#define rkprf(OUT, KEY, INPUT)` |
| `xof_absorb` | macro | `lb2/mlkem/symmetric.h:24` | `#define xof_absorb(STATE, SEED, X, Y)` |
| `xof_ctx_release` | macro | `lb2/mlkem/symmetric.h:26` | `#define xof_ctx_release(STATE)` |
| `xof_squeezeblocks` | macro | `lb2/mlkem/symmetric.h:25` | `#define xof_squeezeblocks(OUT, OUTBLOCKS, STATE)` |
| `xof_state` | type_alias | `lb2/mlkem/symmetric.h:7` | `typedef shake128ctx xof_state;` |
| `PQCLEAN_MLKEM768_CLEAN_cmov` | function | `lb2/mlkem/verify.c:41` | `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)` |
| `PQCLEAN_MLKEM768_CLEAN_cmov_int16` | function | `lb2/mlkem/verify.c:64` | `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)` |
| `PQCLEAN_MLKEM768_CLEAN_verify` | function | `lb2/mlkem/verify.c:17` | `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)` |
| `PQCLEAN_MLKEM768_CLEAN_VERIFY_H` | macro | `lb2/mlkem/verify.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_VERIFY_H` |
| `PQCLEAN_MLKEM768_CLEAN_cmov` | function | `lb2/mlkem/verify.h:9` | `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);` |
| `PQCLEAN_MLKEM768_CLEAN_cmov_int16` | function | `lb2/mlkem/verify.h:11` | `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b);` |
| `PQCLEAN_MLKEM768_CLEAN_verify` | function | `lb2/mlkem/verify.h:7` | `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len);` |
| `PQCLEAN_randombytes` | function | `lb2/randombytes_impl.c:16` | `int PQCLEAN_randombytes(uint8_t *output, size_t n)` |
| `braced` | function | `render_template.py:22` | `def braced(match)` |
| `main` | function | `render_template.py:39` | `def main(argv)` |
| `render` | function | `render_template.py:17` | `def render(template, environ)` |
| `variable` | function | `render_template.py:29` | `def variable(match)` |
| `AA_JITTER_SLEEP` | macro | `stub.c:155` | `#define AA_JITTER_SLEEP` |
| `AA_SKIP_BIOS` | macro | `stub.c:152` | `#define AA_SKIP_BIOS` |
| `AA_SKIP_DEBUGGER` | macro | `stub.c:151` | `#define AA_SKIP_DEBUGGER` |
| `AA_SKIP_RAM` | macro | `stub.c:154` | `#define AA_SKIP_RAM` |
| `AA_SKIP_UPTIME` | macro | `stub.c:153` | `#define AA_SKIP_UPTIME` |

Next: [SYMBOLS_p4.md](SYMBOLS_p4.md)
