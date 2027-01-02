# API (page 2 of 2)
Previous: [API.md](API.md)

## lb2/common/fips202.h
Imported by: `lb2/common/fips202.c`, `lb2/mlkem/symmetric-shake.c`, `lb2/mlkem/symmetric.h`
- `shake128_absorb` (function) `lb2/common/fips202.h:56` `void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);` -- Initialize the state and absorb the provided input.
- `shake128_squeezeblocks` (function) `lb2/common/fips202.h:61` `void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);` -- Squeeze output out of the sponge.
- `shake128_ctx_release` (function) `lb2/common/fips202.h:63` `void shake128_ctx_release(shake128ctx *state);` -- Squeeze output out of the sponge.
- `shake128_ctx_clone` (function) `lb2/common/fips202.h:65` `void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);` -- Squeeze output out of the sponge.
- `shake128_inc_init` (function) `lb2/common/fips202.h:68` `void shake128_inc_init(shake128incctx *state);` -- Squeeze output out of the sponge.
- `shake128_inc_absorb` (function) `lb2/common/fips202.h:73` `void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);` -- Absorb more information into the XOF.
- `shake128_inc_finalize` (function) `lb2/common/fips202.h:75` `void shake128_inc_finalize(shake128incctx *state);` -- Absorb more information into the XOF.
- `shake128_inc_squeeze` (function) `lb2/common/fips202.h:80` `void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);` -- Squeeze output out of the sponge.
- `shake128_inc_ctx_clone` (function) `lb2/common/fips202.h:82` `void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);` -- Squeeze output out of the sponge.
- `shake128_inc_ctx_release` (function) `lb2/common/fips202.h:84` `void shake128_inc_ctx_release(shake128incctx *state);` -- Squeeze output out of the sponge.
- `shake256_absorb` (function) `lb2/common/fips202.h:91` `void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen);` -- Initialize the state and absorb the provided input.
- `shake256_squeezeblocks` (function) `lb2/common/fips202.h:96` `void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state);` -- Squeeze output out of the sponge.
- `shake256_ctx_release` (function) `lb2/common/fips202.h:98` `void shake256_ctx_release(shake256ctx *state);` -- Squeeze output out of the sponge.
- `shake256_ctx_clone` (function) `lb2/common/fips202.h:100` `void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src);` -- Squeeze output out of the sponge.
- `shake256_inc_init` (function) `lb2/common/fips202.h:103` `void shake256_inc_init(shake256incctx *state);` -- Squeeze output out of the sponge.
- `shake256_inc_absorb` (function) `lb2/common/fips202.h:104` `void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen);`
- `shake256_inc_finalize` (function) `lb2/common/fips202.h:106` `void shake256_inc_finalize(shake256incctx *state);` -- Squeeze output out of the sponge.
- `shake256_inc_squeeze` (function) `lb2/common/fips202.h:111` `void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state);` -- Squeeze output out of the sponge.
- `shake256_inc_ctx_clone` (function) `lb2/common/fips202.h:113` `void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src);` -- Squeeze output out of the sponge.
- `shake256_inc_ctx_release` (function) `lb2/common/fips202.h:115` `void shake256_inc_ctx_release(shake256incctx *state);` -- Squeeze output out of the sponge.
- `shake128` (function) `lb2/common/fips202.h:118` `void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);` -- Squeeze output out of the sponge.
- `shake256` (function) `lb2/common/fips202.h:122` `void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);` -- Supports being called multiple times  void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx...
- `sha3_256_inc_init` (function) `lb2/common/fips202.h:126` `void sha3_256_inc_init(sha3_256incctx *state);` -- /* Copy the state void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src); /* Free the state...
- `sha3_256_inc_absorb` (function) `lb2/common/fips202.h:128` `void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen);` -- /* Free the state void shake256_inc_ctx_release(shake256incctx *state); /* One-stop SHAKE128 call void...
- `sha3_256_inc_finalize` (function) `lb2/common/fips202.h:130` `void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state);` -- /* One-stop SHAKE128 call void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /*...
- `sha3_256_inc_ctx_clone` (function) `lb2/common/fips202.h:132` `void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src);` -- void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /* One-stop SHAKE256 call void...
- `sha3_256_inc_ctx_release` (function) `lb2/common/fips202.h:134` `void sha3_256_inc_ctx_release(sha3_256incctx *state);` -- /* One-stop SHAKE256 call void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen); /*...
- `sha3_256` (function) `lb2/common/fips202.h:136` `void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);`
- `sha3_384_inc_init` (function) `lb2/common/fips202.h:139` `void sha3_384_inc_init(sha3_384incctx *state);` -- /* Initialize the incremental hashing state void sha3_256_inc_init(sha3_256incctx *state); /* Absorb blocks into...
- `sha3_384_inc_absorb` (function) `lb2/common/fips202.h:141` `void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen);` -- /* Absorb blocks into SHA3 void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen); /*...
- `sha3_384_inc_finalize` (function) `lb2/common/fips202.h:143` `void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state);` -- /* Obtain the output of the function and free `state` void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx...
- `sha3_384_inc_ctx_clone` (function) `lb2/common/fips202.h:145` `void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src);` -- /* Copy the context void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src); /* Release the...
- `sha3_384_inc_ctx_release` (function) `lb2/common/fips202.h:147` `void sha3_384_inc_ctx_release(sha3_384incctx *state);` -- /* Release the state, don't use if `_finalize` has been used void sha3_256_inc_ctx_release(sha3_256incctx *state)...
- `sha3_384` (function) `lb2/common/fips202.h:150` `void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen);` -- void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void...
- `sha3_512_inc_init` (function) `lb2/common/fips202.h:153` `void sha3_512_inc_init(sha3_512incctx *state);` -- void sha3_384_inc_init(sha3_384incctx *state); /* Absorb blocks into SHA3 void sha3_384_inc_absorb(sha3_384incctx...
- `sha3_512_inc_absorb` (function) `lb2/common/fips202.h:155` `void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen);` -- void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen); /* Obtain the output of the...
- `sha3_512_inc_finalize` (function) `lb2/common/fips202.h:157` `void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state);` -- void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state); /* Copy the context void...
- `sha3_512_inc_ctx_clone` (function) `lb2/common/fips202.h:159` `void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src);` -- void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src); /* Release the state, don't use if...
- `sha3_512_inc_ctx_release` (function) `lb2/common/fips202.h:161` `void sha3_512_inc_ctx_release(sha3_512incctx *state);` -- void sha3_384_inc_ctx_release(sha3_384incctx *state); /* One-stop SHA3-384 shop void sha3_384(uint8_t *output, const...
- `sha3_512` (function) `lb2/common/fips202.h:164` `void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen);` -- void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen); /* Initialize the incremental hashing state void...

## lb2/common/randombytes.h
Imported by: `lb2/lb2.c`, `lb2/mlkem/indcpa.c`, `lb2/mlkem/kem.c`, `lb2/randombytes_impl.c`
- `randombytes` (function) `lb2/common/randombytes.h:21` `int randombytes(uint8_t *output, size_t n);` -- Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes

## lb2/common/sha2.c
Depends on: `lb2/common/sha2.h`
- `load_bigendian_32` (function) `lb2/common/sha2.c:12` `static uint32_t load_bigendian_32(const uint8_t *x)`
- `load_bigendian_64` (function) `lb2/common/sha2.c:17` `static uint64_t load_bigendian_64(const uint8_t *x)`
- `store_bigendian_32` (function) `lb2/common/sha2.c:24` `static void store_bigendian_32(uint8_t *x, uint64_t u)`
- `store_bigendian_64` (function) `lb2/common/sha2.c:34` `static void store_bigendian_64(uint8_t *x, uint64_t u)`
- `crypto_hashblocks_sha256` (function) `lb2/common/sha2.c:132` `static size_t crypto_hashblocks_sha256(uint8_t *statebytes,
                                     ...`
- `crypto_hashblocks_sha512` (function) `lb2/common/sha2.c:289` `static size_t crypto_hashblocks_sha512(uint8_t *statebytes,
                                     ...`
- `sha224_inc_init` (function) `lb2/common/sha2.c:497` `void sha224_inc_init(sha224ctx *state)`
- `sha256_inc_init` (function) `lb2/common/sha2.c:510` `void sha256_inc_init(sha256ctx *state)`
- `sha384_inc_init` (function) `lb2/common/sha2.c:523` `void sha384_inc_init(sha384ctx *state)`
- `sha512_inc_init` (function) `lb2/common/sha2.c:536` `void sha512_inc_init(sha512ctx *state)`
- `sha224_inc_ctx_clone` (function) `lb2/common/sha2.c:549` `void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein)`
- `sha256_inc_ctx_clone` (function) `lb2/common/sha2.c:557` `void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein)`
- `sha384_inc_ctx_clone` (function) `lb2/common/sha2.c:565` `void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein)`
- `sha512_inc_ctx_clone` (function) `lb2/common/sha2.c:573` `void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein)`
- `sha224_inc_ctx_release` (function) `lb2/common/sha2.c:582` `void sha224_inc_ctx_release(sha224ctx *state)` -- exit(111); } memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } void sha512_inc_ctx_clone(sha512ctx...
- `sha256_inc_ctx_release` (function) `lb2/common/sha2.c:587` `void sha256_inc_ctx_release(sha256ctx *state)` -- void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein) { stateout->ctx =...
- `sha384_inc_ctx_release` (function) `lb2/common/sha2.c:592` `void sha384_inc_ctx_release(sha384ctx *state)` -- memcpy(stateout->ctx, statein->ctx, PQC_SHA512CTX_BYTES); } /* Destroy the hash state. void...
- `sha512_inc_ctx_release` (function) `lb2/common/sha2.c:597` `void sha512_inc_ctx_release(sha512ctx *state)` -- free(state->ctx); } /* Destroy the hash state. void sha256_inc_ctx_release(sha256ctx *state) { free(state->ctx); }...
- `sha256_inc_blocks` (function) `lb2/common/sha2.c:601` `void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks)`
- `sha224_inc_blocks` (function) `lb2/common/sha2.c:610` `void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks)`
- `sha512_inc_blocks` (function) `lb2/common/sha2.c:614` `void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks)`
- `sha384_inc_blocks` (function) `lb2/common/sha2.c:623` `void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks)`
- `sha256_inc_finalize` (function) `lb2/common/sha2.c:627` `void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen)`
- `sha224_inc_finalize` (function) `lb2/common/sha2.c:675` `void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen)`
- `sha512_inc_finalize` (function) `lb2/common/sha2.c:684` `void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen)`
- `sha384_inc_finalize` (function) `lb2/common/sha2.c:734` `void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen)`
- `sha224` (function) `lb2/common/sha2.c:743` `void sha224(uint8_t *out, const uint8_t *in, size_t inlen)`
- `sha256` (function) `lb2/common/sha2.c:750` `void sha256(uint8_t *out, const uint8_t *in, size_t inlen)`
- `sha384` (function) `lb2/common/sha2.c:757` `void sha384(uint8_t *out, const uint8_t *in, size_t inlen)`
- `sha512` (function) `lb2/common/sha2.c:764` `void sha512(uint8_t *out, const uint8_t *in, size_t inlen)`

## lb2/common/sha2.h
Imported by: `lb2/common/sha2.c`, `lb2/lb2.c`
- `sha224_inc_init` (function) `lb2/common/sha2.h:40` `void sha224_inc_init(sha224ctx *state);` -- Initialize the incremental hashing API.
- `sha224_inc_ctx_clone` (function) `lb2/common/sha2.h:45` `void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein);` -- Copy the hashing state
- `sha224_inc_blocks` (function) `lb2/common/sha2.h:50` `void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks);` -- Absorb blocks
- `sha224_inc_finalize` (function) `lb2/common/sha2.h:59` `void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen);` -- Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha224ctx.
- `sha224_inc_ctx_release` (function) `lb2/common/sha2.h:64` `void sha224_inc_ctx_release(sha224ctx *state);` -- Destroy the state.
- `sha224` (function) `lb2/common/sha2.h:69` `void sha224(uint8_t *out, const uint8_t *in, size_t inlen);` -- All-in-one sha224 function
- `sha256_inc_init` (function) `lb2/common/sha2.h:76` `void sha256_inc_init(sha256ctx *state);` -- Initialize the incremental hashing API
- `sha256_inc_ctx_clone` (function) `lb2/common/sha2.h:81` `void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein);` -- Copy the hashing state
- `sha256_inc_blocks` (function) `lb2/common/sha2.h:86` `void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks);` -- Absorb blocks
- `sha256_inc_finalize` (function) `lb2/common/sha2.h:93` `void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen);` -- Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha256ctx.
- `sha256_inc_ctx_release` (function) `lb2/common/sha2.h:98` `void sha256_inc_ctx_release(sha256ctx *state);` -- Destroy the state.
- `sha256` (function) `lb2/common/sha2.h:103` `void sha256(uint8_t *out, const uint8_t *in, size_t inlen);` -- All-in-one sha256 function
- `sha384_inc_init` (function) `lb2/common/sha2.h:110` `void sha384_inc_init(sha384ctx *state);` -- Initialize the incremental hashing API
- `sha384_inc_ctx_clone` (function) `lb2/common/sha2.h:115` `void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein);` -- Copy the hashing state
- `sha384_inc_blocks` (function) `lb2/common/sha2.h:120` `void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks);` -- Absorb blocks
- `sha384_inc_finalize` (function) `lb2/common/sha2.h:127` `void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen);` -- Finalize and obtain the digest.
- `sha384_inc_ctx_release` (function) `lb2/common/sha2.h:132` `void sha384_inc_ctx_release(sha384ctx *state);` -- Destroy the state.
- `sha384` (function) `lb2/common/sha2.h:137` `void sha384(uint8_t *out, const uint8_t *in, size_t inlen);` -- All-in-one sha384 function
- `sha512_inc_init` (function) `lb2/common/sha2.h:144` `void sha512_inc_init(sha512ctx *state);` -- Initialize the incremental hashing API
- `sha512_inc_ctx_clone` (function) `lb2/common/sha2.h:149` `void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein);` -- Copy the hashing state
- `sha512_inc_blocks` (function) `lb2/common/sha2.h:154` `void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks);` -- Absorb blocks
- `sha512_inc_finalize` (function) `lb2/common/sha2.h:161` `void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen);` -- Finalize and obtain the digest  If applicable, this function will free the memory associated with the sha512ctx.
- `sha512_inc_ctx_release` (function) `lb2/common/sha2.h:166` `void sha512_inc_ctx_release(sha512ctx *state);` -- Destroy the state.
- `sha512` (function) `lb2/common/sha2.h:171` `void sha512(uint8_t *out, const uint8_t *in, size_t inlen);` -- All-in-one sha512 function

## lb2/curve25519-donna.c
- `fsum` (function) `lb2/curve25519-donna.c:73` `static void fsum(limb *output, const limb *in)` -- Field element representation:  Field elements are written as an array of signed, 64-bit limbs, least significant first.
- `fdifference` (function) `lb2/curve25519-donna.c:83` `static void fdifference(limb *output, const limb *in)` -- Find the difference of two numbers: output = in - output * (note the order of the arguments!).
- `fscalar_product` (function) `lb2/curve25519-donna.c:91` `static void fscalar_product(limb *output, const limb *in, const limb scalar)` -- Find the difference of two numbers: output = in - output * (note the order of the arguments!). static void...
- `fproduct` (function) `lb2/curve25519-donna.c:104` `static void fproduct(limb *output, const limb *in2, const limb *in)` -- Multiply two numbers: output = in2 * in  output must be distinct to both inputs.
- `freduce_degree` (function) `lb2/curve25519-donna.c:211` `static void freduce_degree(limb *output)` -- Reduce a long form to a short form by taking the input mod 2^255 - 19.
- `div_by_2_26` (function) `lb2/curve25519-donna.c:253` `static inline limb
div_by_2_26(const limb v)`
- `div_by_2_25` (function) `lb2/curve25519-donna.c:269` `static inline limb
div_by_2_25(const limb v)`
- `freduce_coefficients` (function) `lb2/curve25519-donna.c:284` `static void freduce_coefficients(limb *output)` -- Reduce all coefficients of the short form input so that |x| < 2^26.  * On entry: |output[i]| < 280*2^54
- `fmul` (function) `lb2/curve25519-donna.c:334` `static void
fmul(limb *output, const limb *in, const limb *in2)`
- `fsquare_inner` (function) `lb2/curve25519-donna.c:350` `static void fsquare_inner(limb *output, const limb *in)` -- Square a number: output = in**2  output must be distinct from the input.
- `fsquare` (function) `lb2/curve25519-donna.c:416` `static void
fsquare(limb *output, const limb *in)`
- `fexpand` (function) `lb2/curve25519-donna.c:430` `static void
fexpand(limb *output, const u8 *input)`
- `s32_eq` (function) `lb2/curve25519-donna.c:454` `static s32 s32_eq(s32 a, s32 b)` -- F(4, 12, 6, 0x3ffffff); F(5, 16, 0, 0x1ffffff); F(6, 19, 1, 0x3ffffff); F(7, 22, 3, 0x1ffffff); F(8, 25, 4...
- `s32_gte` (function) `lb2/curve25519-donna.c:466` `static s32 s32_gte(s32 a, s32 b)` -- s32_gte returns 0xffffffff if a >= b and zero otherwise, where a and b are * both non-negative.
- `fcontract` (function) `lb2/curve25519-donna.c:477` `static void
fcontract(u8 *output, limb *input_limbs)`
- `fmonty` (function) `lb2/curve25519-donna.c:630` `static void fmonty(limb *x2, limb *z2,  /* output 2Q */
                   limb *x3, limb *z3,  /...` -- Input: Q, Q', Q-Q' Output: 2Q, Q+Q'  x2 z3: long form x3 z3: long form x z: short form, destroyed xprime zprime...
- `swap_conditional` (function) `lb2/curve25519-donna.c:715` `static void
swap_conditional(limb a[19], limb b[19], limb iswap)`
- `crecip` (function) `lb2/curve25519-donna.c:782` `static void
crecip(limb *out, const limb *z)`
- `curve25519_donna` (function) `lb2/curve25519-donna.c:849` `int
curve25519_donna(u8 *mypublic, const u8 *secret, const u8 *basepoint)`

## lb2/lb2.c
Depends on: `aes.h`, `lb2/common/randombytes.h`, `lb2/common/sha2.h`, `lb2/lb2.h`, `lb2/mlkem/api.h`
- `curve25519_donna` (function) `lb2/lb2.c:10` `extern int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);`
- `put_be64` (function) `lb2/lb2.c:14` `static uint64_t put_be64(uint8_t *p, uint64_t v)`
- `get_be64` (function) `lb2/lb2.c:18` `static uint64_t get_be64(const uint8_t *p)`
- `get_be32` (function) `lb2/lb2.c:23` `static uint32_t get_be32(const uint8_t *p)`
- `put_be32` (function) `lb2/lb2.c:26` `static void put_be32(uint8_t *p, uint32_t v)`
- `lb2_wipe` (function) `lb2/lb2.c:30` `static void lb2_wipe(void *ptr, size_t len)`
- `lb2_all_zero` (function) `lb2/lb2.c:35` `static int lb2_all_zero(const uint8_t *buf, size_t len)`
- `lb2_counter_valid` (function) `lb2/lb2.c:40` `static int lb2_counter_valid(uint64_t v)`
- `base64_encode` (function) `lb2/lb2.c:45` `static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap)`
- `b64_val` (function) `lb2/lb2.c:69` `static int b64_val(int c)`
- `base64_decode` (function) `lb2/lb2.c:77` `static int base64_decode(const char *in, size_t len, uint8_t *out, size_t out_cap, size_t *out_len)`
- `lb2_session_id_valid` (function) `lb2/lb2.c:111` `int lb2_session_id_valid(const char *id, size_t len)`
- `json_string_field` (function) `lb2/lb2.c:122` `static int json_string_field(const char *json, size_t len, const char *key, const char **val, siz...`
- `lb2_json_field` (function) `lb2/lb2.c:163` `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len)`
- `json_field_equals` (function) `lb2/lb2.c:167` `static int json_field_equals(const char *json, size_t len, const char *key, const char *expected)`
- `ghash_mul` (function) `lb2/lb2.c:174` `static void ghash_mul(uint8_t *x, const uint8_t *y)` -- return 0; } int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len) {...
- `ghash_chunk` (function) `lb2/lb2.c:189` `static void ghash_chunk(uint8_t *y, const uint8_t *h, const uint8_t *data, size_t len)`
- `aes_block` (function) `lb2/lb2.c:200` `static void aes_block(const struct AES_ctx *ctx, const uint8_t in[16], uint8_t out[16])`
- `aes_gcm_tag` (function) `lb2/lb2.c:204` `static void aes_gcm_tag(const uint8_t key[32], const uint8_t nonce[12],
                        c...`
- `aes_gcm_ctr` (function) `lb2/lb2.c:222` `static void aes_gcm_ctr(const uint8_t key[32], const uint8_t nonce[12],
                        c...`
- `aes_gcm_encrypt` (function) `lb2/lb2.c:238` `static int aes_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      ...`
- `ct_equal` (function) `lb2/lb2.c:246` `static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)`
- `aes_gcm_decrypt` (function) `lb2/lb2.c:251` `static int aes_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                      ...`
- `hmac_sha256` (function) `lb2/lb2.c:262` `static int hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *...`
- `hkdf_sha256` (function) `lb2/lb2.c:283` `static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *...`
- `server_auth_transcript` (function) `lb2/lb2.c:323` `static int server_auth_transcript(const char *hello, size_t hello_len,
                          ...`
- `server_auth_tag` (function) `lb2/lb2.c:350` `static int server_auth_tag(const uint8_t shared_static[32],
                           const uint...`
- `derive_session_keys` (function) `lb2/lb2.c:367` `static int derive_session_keys(const uint8_t shared_x[32], const uint8_t shared_m[32],
          ...`
- `lb2_replay_init` (function) `lb2/lb2.c:421` `void lb2_replay_init(lb2_replay_t *r)`
- `replay_accepts` (function) `lb2/lb2.c:425` `static int replay_accepts(const lb2_replay_t *r, uint64_t counter)`
- `replay_remember` (function) `lb2/lb2.c:432` `static void replay_remember(lb2_replay_t *r, uint64_t counter)`
- `lb2_server_identity_from_private` (function) `lb2/lb2.c:455` `int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32])`
- `lb2_server_identity_generate` (function) `lb2/lb2.c:470` `int lb2_server_identity_generate(lb2_server_identity_t *identity)`
- `lb2_client_init` (function) `lb2/lb2.c:479` `int lb2_client_init(lb2_client_t *c)`
- `lb2_client_hello` (function) `lb2/lb2.c:495` `int lb2_client_hello(lb2_client_t *c, const char **out, size_t *out_len)`
- `lb2_client_finish` (function) `lb2/lb2.c:513` `int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len,
                     ...`
- `lb2_seal` (function) `lb2/lb2.c:580` `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter,
             const ...`
- `lb2_open` (function) `lb2/lb2.c:609` `int lb2_open(const lb2_session_keys_t *keys, int direction,
             const uint8_t *frame, si...`
- `ratchet_derive_key` (function) `lb2/lb2.c:642` `static int ratchet_derive_key(const uint8_t secret[32], const uint8_t *info,
                    ...`
- `ratchet_message_key` (function) `lb2/lb2.c:648` `static int ratchet_message_key(const uint8_t chain[32], uint64_t counter, uint8_t out[32])`
- `ratchet_next_chain` (function) `lb2/lb2.c:654` `static int ratchet_next_chain(const uint8_t chain[32], uint8_t out[32])`
- `ratchet_epoch_chain` (function) `lb2/lb2.c:659` `static int ratchet_epoch_chain(const uint8_t root[32], const char *label,
                       ...`
- `ratchet_build_aad` (function) `lb2/lb2.c:669` `static int ratchet_build_aad(int direction, uint64_t epoch, uint64_t counter,
                   ...`
- `ratchet_wipe` (function) `lb2/lb2.c:687` `static void ratchet_wipe(lb2_ratchet_t *r)`
- `ratchet_skipped_compact` (function) `lb2/lb2.c:696` `static void ratchet_skipped_compact(lb2_ratchet_t *r)`
- `ratchet_skipped_add` (function) `lb2/lb2.c:711` `static int ratchet_skipped_add(lb2_ratchet_t *r, uint64_t counter, const uint8_t key[32])`
- `ratchet_skipped_take` (function) `lb2/lb2.c:727` `static int ratchet_skipped_take(lb2_ratchet_t *r, uint64_t counter, uint8_t out[32])`
- `ratchet_advance_into` (function) `lb2/lb2.c:742` `static int ratchet_advance_into(const lb2_ratchet_t *src, lb2_ratchet_t *next)`
- `lb2_ratchet_for_session` (function) `lb2/lb2.c:765` `int lb2_ratchet_for_session(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)`
- `lb2_ratchet_init` (function) `lb2/lb2.c:786` `int lb2_ratchet_init(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)`
- `lb2_ratchet_advance` (function) `lb2/lb2.c:790` `int lb2_ratchet_advance(lb2_ratchet_t *r)`
- `lb2_ratchet_seal` (function) `lb2/lb2.c:801` `int lb2_ratchet_seal(lb2_ratchet_t *r, const uint8_t *plaintext, size_t plaintext_len,
          ...`
- `lb2_ratchet_open` (function) `lb2/lb2.c:848` `int lb2_ratchet_open(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter,
                     con...`
- `lb2_ratchet_seal_frame` (function) `lb2/lb2.c:919` `int lb2_ratchet_seal_frame(lb2_ratchet_t *r, int direction,
                           const uint...`
- `lb2_ratchet_open_frame` (function) `lb2/lb2.c:963` `int lb2_ratchet_open_frame(lb2_ratchet_t *r, int expected_direction,
                           c...`
- `lb2_random_counter` (function) `lb2/lb2.c:992` `uint64_t lb2_random_counter(void)`

## lb2/lb2.h
Imported by: `beacon.c`, `lb2/lb2.c`
- `lb2_client_init` (function) `lb2/lb2.h:51` `int lb2_client_init(lb2_client_t *client);`
- `lb2_client_hello` (function) `lb2/lb2.h:52` `int lb2_client_hello(lb2_client_t *client, const char **out, size_t *out_len);`
- `lb2_client_finish` (function) `lb2/lb2.h:53` `int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len, const uint8_t...`
- `lb2_seal` (function) `lb2/lb2.h:55` `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter, const uint8_t *plaintext, size_t...`
- `lb2_open` (function) `lb2/lb2.h:59` `int lb2_open(const lb2_session_keys_t *keys, int direction, const uint8_t *frame, size_t frame_len, const uint8_t...`
- `lb2_replay_init` (function) `lb2/lb2.h:64` `void lb2_replay_init(lb2_replay_t *replay);`
- `lb2_random_counter` (function) `lb2/lb2.h:65` `uint64_t lb2_random_counter(void);`
- `lb2_json_field` (function) `lb2/lb2.h:66` `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len);`
- `lb2_session_id_valid` (function) `lb2/lb2.h:67` `int lb2_session_id_valid(const char *id, size_t len);`
- `lb2_ratchet_for_session` (function) `lb2/lb2.h:87` `int lb2_ratchet_for_session(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);`
- `lb2_ratchet_init` (function) `lb2/lb2.h:88` `int lb2_ratchet_init(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);`
- `lb2_ratchet_advance` (function) `lb2/lb2.h:89` `int lb2_ratchet_advance(lb2_ratchet_t *ratchet);`
- `lb2_ratchet_seal` (function) `lb2/lb2.h:90` `int lb2_ratchet_seal(lb2_ratchet_t *ratchet, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad...`
- `lb2_ratchet_open` (function) `lb2/lb2.h:94` `int lb2_ratchet_open(lb2_ratchet_t *ratchet, uint64_t epoch, uint64_t counter, const uint8_t *blob, size_t blob_len...`
- `lb2_ratchet_seal_frame` (function) `lb2/lb2.h:98` `int lb2_ratchet_seal_frame(lb2_ratchet_t *ratchet, int direction, const uint8_t *plaintext, size_t plaintext_len...`
- `lb2_ratchet_open_frame` (function) `lb2/lb2.h:103` `int lb2_ratchet_open_frame(lb2_ratchet_t *ratchet, int expected_direction, const uint8_t *frame, size_t frame_len...`
- `lb2_server_identity_from_private` (function) `lb2/lb2.h:107` `int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32]);`
- `lb2_server_identity_generate` (function) `lb2/lb2.h:108` `int lb2_server_identity_generate(lb2_server_identity_t *identity);`

## lb2/mlkem/api.h
Imported by: `lb2/lb2.c`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (function) `lb2/mlkem/api.h:12` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (function) `lb2/mlkem/api.h:14` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (function) `lb2/mlkem/api.h:16` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);`

## lb2/mlkem/cbd.c
Depends on: `lb2/mlkem/cbd.h`, `lb2/mlkem/params.h`
- `load32_littleendian` (function) `lb2/mlkem/cbd.c:15` `static uint32_t load32_littleendian(const uint8_t x[4])` -- Name:        load32_littleendian  Description: load 4 bytes into a 32-bit integer in little-endian order  Arguments...
- `cbd2` (function) `lb2/mlkem/cbd.c:47` `static void cbd2(poly *r, const uint8_t buf[2 * KYBER_N / 4])` -- Name:        cbd2  Description: Given an array of uniformly random bytes, compute polynomial with coefficients...
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (function) `lb2/mlkem/cbd.c:77` `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4])`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (function) `lb2/mlkem/cbd.c:81` `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4])`

## lb2/mlkem/cbd.h
Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`
Imported by: `lb2/mlkem/cbd.c`, `lb2/mlkem/poly.c`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (function) `lb2/mlkem/cbd.h:7` `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (function) `lb2/mlkem/cbd.h:9` `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);`

## lb2/mlkem/indcpa.c
Depends on: `lb2/common/randombytes.h`, `lb2/mlkem/indcpa.h`, `lb2/mlkem/ntt.h`, `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`, `lb2/mlkem/polyvec.h`, `lb2/mlkem/symmetric.h`
- `pack_pk` (function) `lb2/mlkem/indcpa.c:23` `static void pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES],
                    polyvec *pk,
    ...` -- Name:        pack_pk  Description: Serialize the public key as concatenation of the serialized vector of polynomials...
- `unpack_pk` (function) `lb2/mlkem/indcpa.c:40` `static void unpack_pk(polyvec *pk,
                      uint8_t seed[KYBER_SYMBYTES],
          ...` -- Name:        unpack_pk  Description: De-serialize public key from a byte array; approximate inverse of pack_pk...
- `pack_sk` (function) `lb2/mlkem/indcpa.c:55` `static void pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk)` -- Name:        pack_sk  Description: Serialize the secret key  Arguments:   - uint8_t *r: pointer to output serialized...
- `unpack_sk` (function) `lb2/mlkem/indcpa.c:67` `static void unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEYBYTES])` -- Name:        unpack_sk  Description: De-serialize the secret key; inverse of pack_sk  Arguments:   - polyvec *sk...
- `pack_ciphertext` (function) `lb2/mlkem/indcpa.c:82` `static void pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v)` -- Name:        pack_ciphertext  Description: Serialize the ciphertext as concatenation of the compressed and...
- `unpack_ciphertext` (function) `lb2/mlkem/indcpa.c:97` `static void unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_BYTES])` -- Name:        unpack_ciphertext  Description: De-serialize and decompress ciphertext from a byte array; approximate...
- `rej_uniform` (function) `lb2/mlkem/indcpa.c:115` `static unsigned int rej_uniform(int16_t *r,
                                unsigned int len,
   ...` -- Name:        rej_uniform  Description: Run rejection sampling on uniform random bytes to generate uniform random...
- `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` (function) `lb2/mlkem/indcpa.c:198` `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
      ...` -- Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand  Description: Generates public and private key for the...
- `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` (function) `lb2/mlkem/indcpa.c:254` `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],
                           ...` -- Description: Encryption function of the CPA-secure public-key encryption scheme underlying Kyber.
- `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` (function) `lb2/mlkem/indcpa.c:310` `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],
                        ...` -- Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_dec  Description: Decryption function of the CPA-secure public-key...

## lb2/mlkem/indcpa.h
Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/polyvec.h`
Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/kem.c`
- `PQCLEAN_MLKEM768_CLEAN_gen_matrix` (function) `lb2/mlkem/indcpa.h:7` `void PQCLEAN_MLKEM768_CLEAN_gen_matrix(polyvec *a, const uint8_t seed[KYBER_SYMBYTES], int transposed);`
- `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` (function) `lb2/mlkem/indcpa.h:9` `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t...`
- `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` (function) `lb2/mlkem/indcpa.h:13` `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const...`
- `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` (function) `lb2/mlkem/indcpa.h:18` `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const...`

## lb2/mlkem/kem.c
Depends on: `lb2/common/randombytes.h`, `lb2/mlkem/indcpa.h`, `lb2/mlkem/kem.h`, `lb2/mlkem/params.h`, `lb2/mlkem/symmetric.h`, `lb2/mlkem/verify.h`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` (function) `lb2/mlkem/kem.c:25` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk,
        uint8_t *sk,
        co...` -- Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand  Description: Generates public and private key for...
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (function) `lb2/mlkem/kem.c:49` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk,
        uint8_t *sk)` -- Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair  Description: Generates public and private key for CCA-secure...
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` (function) `lb2/mlkem/kem.c:74` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct,
        uint8_t *ss,
        const ...` -- Description: Generates cipher text and shared secret for given public key  Arguments:   - uint8_t *ct: pointer to...
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (function) `lb2/mlkem/kem.c:110` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct,
        uint8_t *ss,
        const uint8_t...` -- Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc  Description: Generates cipher text and shared secret for given...
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (function) `lb2/mlkem/kem.c:136` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss,
        const uint8_t *ct,
        const u...` -- Description: Generates shared secret for given cipher text and private key  Arguments:   - uint8_t *ss: pointer to...

## lb2/mlkem/kem.h
Depends on: `lb2/mlkem/params.h`
Imported by: `lb2/mlkem/kem.c`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` (function) `lb2/mlkem/kem.h:13` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (function) `lb2/mlkem/kem.h:15` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` (function) `lb2/mlkem/kem.h:17` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (function) `lb2/mlkem/kem.h:19` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);`
- `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (function) `lb2/mlkem/kem.h:21` `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);`

## lb2/mlkem/ntt.c
Depends on: `lb2/mlkem/ntt.h`, `lb2/mlkem/params.h`, `lb2/mlkem/reduce.h`
- `init_ntt` (function) `lb2/mlkem/ntt.c:21` `void init_ntt()`
- `fqmul` (function) `lb2/mlkem/ntt.c:68` `static int16_t fqmul(int16_t a, int16_t b)` -- Name:        fqmul  Description: Multiplication followed by Montgomery reduction  Arguments:   - int16_t a: first...
- `PQCLEAN_MLKEM768_CLEAN_ntt` (function) `lb2/mlkem/ntt.c:80` `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256])` -- Name:        PQCLEAN_MLKEM768_CLEAN_ntt  Description: Inplace number-theoretic transform (NTT) in Rq. input is in...
- `PQCLEAN_MLKEM768_CLEAN_invntt` (function) `lb2/mlkem/ntt.c:106` `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256])` -- Name:        invntt_tomont  Description: Inplace inverse number-theoretic transform in Rq and multiplication by...
- `PQCLEAN_MLKEM768_CLEAN_basemul` (function) `lb2/mlkem/ntt.c:140` `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t...` -- Name:        PQCLEAN_MLKEM768_CLEAN_basemul  Description: Multiplication of polynomials in Zq[X]/(X^2-zeta) used for...

## lb2/mlkem/ntt.h
Depends on: `lb2/mlkem/params.h`
Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/ntt.c`, `lb2/mlkem/poly.c`
- `PQCLEAN_MLKEM768_CLEAN_ntt` (function) `lb2/mlkem/ntt.h:8` `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256]);`
- `PQCLEAN_MLKEM768_CLEAN_invntt` (function) `lb2/mlkem/ntt.h:10` `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256]);`
- `PQCLEAN_MLKEM768_CLEAN_basemul` (function) `lb2/mlkem/ntt.h:12` `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);`

## lb2/mlkem/poly.c
Depends on: `lb2/mlkem/cbd.h`, `lb2/mlkem/ntt.h`, `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`, `lb2/mlkem/reduce.h`, `lb2/mlkem/symmetric.h`, `lb2/mlkem/verify.h`
- `PQCLEAN_MLKEM768_CLEAN_poly_compress` (function) `lb2/mlkem/poly.c:19` `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_compress  Description: Compression and subsequent serialization of a...
- `PQCLEAN_MLKEM768_CLEAN_poly_decompress` (function) `lb2/mlkem/poly.c:57` `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES])` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_decompress  Description: De-serialization and subsequent decompression of a...
- `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` (function) `lb2/mlkem/poly.c:76` `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_tobytes  Description: Serialization of a polynomial  Arguments:   - uint8_t...
- `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` (function) `lb2/mlkem/poly.c:102` `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES])` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_frombytes  Description: De-serialization of a polynomial; inverse of...
- `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` (function) `lb2/mlkem/poly.c:118` `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES])` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_frommsg  Description: Convert 32-byte message to polynomial  Arguments...
- `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` (function) `lb2/mlkem/poly.c:137` `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomsg  Description: Convert polynomial to 32-byte message  Arguments...
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` (function) `lb2/mlkem/poly.c:169` `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1  Description: Sample a polynomial deterministically from a...
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` (function) `lb2/mlkem/poly.c:187` `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2  Description: Sample a polynomial deterministically from a...
- `PQCLEAN_MLKEM768_CLEAN_poly_ntt` (function) `lb2/mlkem/poly.c:203` `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_ntt  Description: Computes negacyclic number-theoretic transform (NTT) of a...
- `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` (function) `lb2/mlkem/poly.c:217` `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont  Description: Computes inverse of negacyclic number-theoretic...
- `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` (function) `lb2/mlkem/poly.c:230` `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery  Description: Multiplication of two polynomials in NTT...
- `PQCLEAN_MLKEM768_CLEAN_poly_tomont` (function) `lb2/mlkem/poly.c:246` `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomont  Description: Inplace conversion of all coefficients of a polynomial...
- `PQCLEAN_MLKEM768_CLEAN_poly_reduce` (function) `lb2/mlkem/poly.c:262` `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_reduce  Description: Applies Barrett reduction to all coefficients of a...
- `PQCLEAN_MLKEM768_CLEAN_poly_add` (function) `lb2/mlkem/poly.c:278` `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_add  Description: Add two polynomials; no modular reduction is performed...
- `PQCLEAN_MLKEM768_CLEAN_poly_sub` (function) `lb2/mlkem/poly.c:294` `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b)` -- Name:        PQCLEAN_MLKEM768_CLEAN_poly_sub  Description: Subtract two polynomials; no modular reduction is...

## lb2/mlkem/poly.h
Depends on: `lb2/mlkem/params.h`
Imported by: `lb2/mlkem/cbd.h`, `lb2/mlkem/indcpa.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/polyvec.c`, `lb2/mlkem/polyvec.h`
- `PQCLEAN_MLKEM768_CLEAN_poly_compress` (function) `lb2/mlkem/poly.h:14` `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a);`
- `PQCLEAN_MLKEM768_CLEAN_poly_decompress` (function) `lb2/mlkem/poly.h:15` `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` (function) `lb2/mlkem/poly.h:17` `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a);`
- `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` (function) `lb2/mlkem/poly.h:18` `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` (function) `lb2/mlkem/poly.h:20` `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` (function) `lb2/mlkem/poly.h:21` `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a);`
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` (function) `lb2/mlkem/poly.h:23` `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);`
- `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` (function) `lb2/mlkem/poly.h:25` `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);`
- `PQCLEAN_MLKEM768_CLEAN_poly_ntt` (function) `lb2/mlkem/poly.h:27` `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` (function) `lb2/mlkem/poly.h:28` `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` (function) `lb2/mlkem/poly.h:29` `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b);`
- `PQCLEAN_MLKEM768_CLEAN_poly_tomont` (function) `lb2/mlkem/poly.h:30` `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_reduce` (function) `lb2/mlkem/poly.h:32` `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r);`
- `PQCLEAN_MLKEM768_CLEAN_poly_add` (function) `lb2/mlkem/poly.h:34` `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b);`
- `PQCLEAN_MLKEM768_CLEAN_poly_sub` (function) `lb2/mlkem/poly.h:35` `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b);`

## lb2/mlkem/polyvec.c
Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`, `lb2/mlkem/polyvec.h`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` (function) `lb2/mlkem/polyvec.c:15` `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyv...` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_compress  Description: Compress and serialize vector of polynomials...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` (function) `lb2/mlkem/polyvec.c:54` `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSE...` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_decompress  Description: De-serialize and decompress vector of...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` (function) `lb2/mlkem/polyvec.c:82` `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a)` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes  Description: Serialize vector of polynomials  Arguments...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` (function) `lb2/mlkem/polyvec.c:99` `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES])` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes  Description: De-serialize vector of polynomials; inverse of...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` (function) `lb2/mlkem/polyvec.c:113` `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r)` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_ntt  Description: Apply forward NTT to all elements of a vector of...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` (function) `lb2/mlkem/polyvec.c:128` `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r)` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont  Description: Apply inverse NTT to all elements of a...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` (function) `lb2/mlkem/polyvec.c:145` `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyv...` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery  Description: Multiply elements of a and b in NTT...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` (function) `lb2/mlkem/polyvec.c:167` `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r)` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_reduce  Description: Applies Barrett reduction to each coefficient of...
- `PQCLEAN_MLKEM768_CLEAN_polyvec_add` (function) `lb2/mlkem/polyvec.c:183` `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b)` -- Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_add  Description: Add vectors of polynomials  Arguments: - polyvec *r...

## lb2/mlkem/polyvec.h
Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`
Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/indcpa.h`, `lb2/mlkem/polyvec.c`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` (function) `lb2/mlkem/polyvec.h:11` `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` (function) `lb2/mlkem/polyvec.h:12` `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` (function) `lb2/mlkem/polyvec.h:14` `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` (function) `lb2/mlkem/polyvec.h:15` `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` (function) `lb2/mlkem/polyvec.h:17` `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` (function) `lb2/mlkem/polyvec.h:18` `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` (function) `lb2/mlkem/polyvec.h:20` `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` (function) `lb2/mlkem/polyvec.h:22` `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r);`
- `PQCLEAN_MLKEM768_CLEAN_polyvec_add` (function) `lb2/mlkem/polyvec.h:24` `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);`

## lb2/mlkem/reduce.c
Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/reduce.h`
- `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` (function) `lb2/mlkem/reduce.c:16` `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a)` -- Name:        PQCLEAN_MLKEM768_CLEAN_montgomery_reduce  Description: Montgomery reduction; given a 32-bit integer a...
- `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` (function) `lb2/mlkem/reduce.c:34` `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a)` -- Name:        PQCLEAN_MLKEM768_CLEAN_barrett_reduce  Description: Barrett reduction; given a 16-bit integer a...

## lb2/mlkem/reduce.h
Depends on: `lb2/mlkem/params.h`
Imported by: `lb2/mlkem/ntt.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/reduce.c`
- `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` (function) `lb2/mlkem/reduce.h:9` `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a);`
- `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` (function) `lb2/mlkem/reduce.h:11` `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a);`

## lb2/mlkem/symmetric-shake.c
Depends on: `lb2/common/fips202.h`, `lb2/mlkem/params.h`, `lb2/mlkem/symmetric.h`
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` (function) `lb2/mlkem/symmetric-shake.c:18` `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *state,
        const uint8_t seed[KY...` -- Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb  Description: Absorb step of the SHAKE128 specialized for...
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` (function) `lb2/mlkem/symmetric-shake.c:42` `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYB...` -- Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf  Description: Usage of SHAKE256 as a PRF, concatenates secret...
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` (function) `lb2/mlkem/symmetric-shake.c:62` `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KY...` -- Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf  Description: Usage of SHAKE256 as a PRF, concatenates secret...

## lb2/mlkem/symmetric.h
Depends on: `lb2/common/fips202.h`, `lb2/mlkem/params.h`
Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/kem.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/symmetric-shake.c`
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` (function) `lb2/mlkem/symmetric.h:11` `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *s, const uint8_t seed[KYBER_SYMBYTES], uint8_t x...`
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` (function) `lb2/mlkem/symmetric.h:16` `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES]...`
- `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` (function) `lb2/mlkem/symmetric.h:18` `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES]...`

## lb2/mlkem/verify.c
Depends on: `lb2/common/compat.h`, `lb2/mlkem/verify.h`
- `PQCLEAN_MLKEM768_CLEAN_verify` (function) `lb2/mlkem/verify.c:17` `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)` -- Name:        PQCLEAN_MLKEM768_CLEAN_verify  Description: Compare two arrays for equality in constant time.
- `PQCLEAN_MLKEM768_CLEAN_cmov` (function) `lb2/mlkem/verify.c:41` `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)` -- Name:        PQCLEAN_MLKEM768_CLEAN_cmov  Description: Copy len bytes from x to r if b is 1; don't modify x if b is 0.
- `PQCLEAN_MLKEM768_CLEAN_cmov_int16` (function) `lb2/mlkem/verify.c:64` `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)` -- Name:        PQCLEAN_MLKEM768_CLEAN_cmov_int16  Description: Copy input v to *r if b is 1, don't modify *r if b is 0.

## lb2/mlkem/verify.h
Depends on: `lb2/mlkem/params.h`
Imported by: `lb2/mlkem/kem.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/verify.c`
- `PQCLEAN_MLKEM768_CLEAN_verify` (function) `lb2/mlkem/verify.h:7` `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len);`
- `PQCLEAN_MLKEM768_CLEAN_cmov` (function) `lb2/mlkem/verify.h:9` `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);`
- `PQCLEAN_MLKEM768_CLEAN_cmov_int16` (function) `lb2/mlkem/verify.h:11` `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b);`

## lb2/randombytes_impl.c
Depends on: `lb2/common/randombytes.h`
- `PQCLEAN_randombytes` (function) `lb2/randombytes_impl.c:16` `int PQCLEAN_randombytes(uint8_t *output, size_t n)`

## render_template.py
- `render` (function) `render_template.py:17` `def render(template, environ)` -- Render one template, failing closed on unresolved variables.
- `braced` (function) `render_template.py:22` `def braced(match)`
- `variable` (function) `render_template.py:29` `def variable(match)`
- `main` (function) `render_template.py:39` `def main(argv)` -- Render template path argv[1] to argv[2] using the process environment.

