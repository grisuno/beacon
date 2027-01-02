# `lb2/common/fips202.h`

> Source: [lb2/common/fips202.h:1](../../lb2/common/fips202.h#L1) | language `h` | coverage 83.6% | [API index](../index.md)

Context for incremental API

## Contents

- **Structs:** [`shake128incctx`](#shake128incctx), [`shake128ctx`](#shake128ctx), [`shake256incctx`](#shake256incctx), [`shake256ctx`](#shake256ctx), [`sha3_256incctx`](#sha3_256incctx), [`sha3_384incctx`](#sha3_384incctx), [`sha3_512incctx`](#sha3_512incctx)
- **Functions:** [`shake128_absorb`](#shake128_absorb), [`shake128_squeezeblocks`](#shake128_squeezeblocks), [`shake128_ctx_release`](#shake128_ctx_release), [`shake128_ctx_clone`](#shake128_ctx_clone), [`shake128_inc_init`](#shake128_inc_init), [`shake128_inc_absorb`](#shake128_inc_absorb), [`shake128_inc_finalize`](#shake128_inc_finalize), [`shake128_inc_squeeze`](#shake128_inc_squeeze), [`shake128_inc_ctx_clone`](#shake128_inc_ctx_clone), [`shake128_inc_ctx_release`](#shake128_inc_ctx_release), [`shake256_absorb`](#shake256_absorb), [`shake256_squeezeblocks`](#shake256_squeezeblocks), [`shake256_ctx_release`](#shake256_ctx_release), [`shake256_ctx_clone`](#shake256_ctx_clone), [`shake256_inc_init`](#shake256_inc_init), [`shake256_inc_absorb`](#shake256_inc_absorb), [`shake256_inc_finalize`](#shake256_inc_finalize), [`shake256_inc_squeeze`](#shake256_inc_squeeze), [`shake256_inc_ctx_clone`](#shake256_inc_ctx_clone), [`shake256_inc_ctx_release`](#shake256_inc_ctx_release), [`shake128`](#shake128), [`shake256`](#shake256), [`sha3_256_inc_init`](#sha3_256_inc_init), [`sha3_256_inc_absorb`](#sha3_256_inc_absorb), [`sha3_256_inc_finalize`](#sha3_256_inc_finalize), [`sha3_256_inc_ctx_clone`](#sha3_256_inc_ctx_clone), [`sha3_256_inc_ctx_release`](#sha3_256_inc_ctx_release), [`sha3_256`](#sha3_256), [`sha3_384_inc_init`](#sha3_384_inc_init), [`sha3_384_inc_absorb`](#sha3_384_inc_absorb), [`sha3_384_inc_finalize`](#sha3_384_inc_finalize), [`sha3_384_inc_ctx_clone`](#sha3_384_inc_ctx_clone), [`sha3_384_inc_ctx_release`](#sha3_384_inc_ctx_release), [`sha3_384`](#sha3_384), [`sha3_512_inc_init`](#sha3_512_inc_init), [`sha3_512_inc_absorb`](#sha3_512_inc_absorb), [`sha3_512_inc_finalize`](#sha3_512_inc_finalize), [`sha3_512_inc_ctx_clone`](#sha3_512_inc_ctx_clone), [`sha3_512_inc_ctx_release`](#sha3_512_inc_ctx_release), [`sha3_512`](#sha3_512)
- **Macros:** [`SHAKE128_RATE`](#shake128_rate), [`SHAKE256_RATE`](#shake256_rate), [`SHA3_256_RATE`](#sha3_256_rate), [`SHA3_384_RATE`](#sha3_384_rate), [`SHA3_512_RATE`](#sha3_512_rate), [`PQC_SHAKEINCCTX_BYTES`](#pqc_shakeincctx_bytes), [`PQC_SHAKECTX_BYTES`](#pqc_shakectx_bytes)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class shake128incctx
    <<struct>> shake128incctx
    class shake128ctx
    <<struct>> shake128ctx
    class shake256incctx
    <<struct>> shake256incctx
    class shake256ctx
    <<struct>> shake256ctx
    class sha3_256incctx
    <<struct>> sha3_256incctx
    class sha3_384incctx
    <<struct>> sha3_384incctx
    class sha3_512incctx
    <<struct>> sha3_512incctx
```

## Structs

<a id="shake128incctx"></a>

### `shake128incctx`

`struct` | [lb2/common/fips202.h:17](../../lb2/common/fips202.h#L17)

```c
typedef struct
```

Context for incremental API

---

<a id="shake128ctx"></a>

### `shake128ctx`

`struct` | [lb2/common/fips202.h:22](../../lb2/common/fips202.h#L22)

```c
typedef struct
```

Context for non-incremental API

---

<a id="shake256incctx"></a>

### `shake256incctx`

`struct` | [lb2/common/fips202.h:27](../../lb2/common/fips202.h#L27)

```c
typedef struct
```

Context for incremental API

---

<a id="shake256ctx"></a>

### `shake256ctx`

`struct` | [lb2/common/fips202.h:32](../../lb2/common/fips202.h#L32)

```c
typedef struct
```

Context for non-incremental API

---

<a id="sha3_256incctx"></a>

### `sha3_256incctx`

`struct` | [lb2/common/fips202.h:37](../../lb2/common/fips202.h#L37)

```c
typedef struct
```

Context for incremental API

---

<a id="sha3_384incctx"></a>

### `sha3_384incctx`

`struct` | [lb2/common/fips202.h:42](../../lb2/common/fips202.h#L42)

```c
typedef struct
```

Context for incremental API

---

<a id="sha3_512incctx"></a>

### `sha3_512incctx`

`struct` | [lb2/common/fips202.h:47](../../lb2/common/fips202.h#L47)

```c
typedef struct
```

Context for incremental API

---

## Functions

<a id="shake128_absorb"></a>

### `shake128_absorb`

`function` | [lb2/common/fips202.h:56](../../lb2/common/fips202.h#L56)

```c
void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
```

Initialize the state and absorb the provided input.

This function does not support being called multiple times
with the same state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128ctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb`](lb2.mlkem.symmetric-shake.c.md#pqclean_mlkem768_clean_kyber_shake128_absorb)

---

<a id="shake128_squeezeblocks"></a>

### `shake128_squeezeblocks`

`function` | [lb2/common/fips202.h:61](../../lb2/common/fips202.h#L61)

```c
void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
```

Squeeze output out of the sponge.

Supports being called multiple times

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `nblocks` | `size_t` |  |  |
| `state` | `shake128ctx *` |  |  |

---

<a id="shake128_ctx_release"></a>

### `shake128_ctx_release`

`function` | [lb2/common/fips202.h:63](../../lb2/common/fips202.h#L63)

```c
void shake128_ctx_release(shake128ctx *state);
```

Free the state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128ctx *` |  |  |

---

<a id="shake128_ctx_clone"></a>

### `shake128_ctx_clone`

`function` | [lb2/common/fips202.h:65](../../lb2/common/fips202.h#L65)

```c
void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src);
```

Copy the state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake128ctx *` |  |  |
| `src` | `shake128ctx *` |  |  |

---

<a id="shake128_inc_init"></a>

### `shake128_inc_init`

`function` | [lb2/common/fips202.h:68](../../lb2/common/fips202.h#L68)

```c
void shake128_inc_init(shake128incctx *state);
```

Initialize incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |

---

<a id="shake128_inc_absorb"></a>

### `shake128_inc_absorb`

`function` | [lb2/common/fips202.h:73](../../lb2/common/fips202.h#L73)

```c
void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen);
```

Absorb more information into the XOF.

Can be called multiple times.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="shake128_inc_finalize"></a>

### `shake128_inc_finalize`

`function` | [lb2/common/fips202.h:75](../../lb2/common/fips202.h#L75)

```c
void shake128_inc_finalize(shake128incctx *state);
```

Finalize the XOF for squeezing

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |

---

<a id="shake128_inc_squeeze"></a>

### `shake128_inc_squeeze`

`function` | [lb2/common/fips202.h:80](../../lb2/common/fips202.h#L80)

```c
void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state);
```

Squeeze output out of the sponge.

Supports being called multiple times

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `state` | `shake128incctx *` |  |  |

---

<a id="shake128_inc_ctx_clone"></a>

### `shake128_inc_ctx_clone`

`function` | [lb2/common/fips202.h:82](../../lb2/common/fips202.h#L82)

```c
void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src);
```

Copy the context of the SHAKE128 XOF

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake128incctx *` |  |  |
| `src` | `shake128incctx *` |  |  |

---

<a id="shake128_inc_ctx_release"></a>

### `shake128_inc_ctx_release`

`function` | [lb2/common/fips202.h:84](../../lb2/common/fips202.h#L84)

```c
void shake128_inc_ctx_release(shake128incctx *state);
```

Free the context of the SHAKE128 XOF

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |

---

<a id="shake256_absorb"></a>

### `shake256_absorb`

`function` | [lb2/common/fips202.h:91](../../lb2/common/fips202.h#L91)

```c
void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen);
```

Initialize the state and absorb the provided input.

This function does not support being called multiple times
with the same state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256ctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="shake256_squeezeblocks"></a>

### `shake256_squeezeblocks`

`function` | [lb2/common/fips202.h:96](../../lb2/common/fips202.h#L96)

```c
void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state);
```

Squeeze output out of the sponge.

Supports being called multiple times

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `nblocks` | `size_t` |  |  |
| `state` | `shake256ctx *` |  |  |

---

<a id="shake256_ctx_release"></a>

### `shake256_ctx_release`

`function` | [lb2/common/fips202.h:98](../../lb2/common/fips202.h#L98)

```c
void shake256_ctx_release(shake256ctx *state);
```

Free the context held by this XOF

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256ctx *` |  |  |

---

<a id="shake256_ctx_clone"></a>

### `shake256_ctx_clone`

`function` | [lb2/common/fips202.h:100](../../lb2/common/fips202.h#L100)

```c
void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src);
```

Copy the context held by this XOF

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake256ctx *` |  |  |
| `src` | `shake256ctx *` |  |  |

---

<a id="shake256_inc_init"></a>

### `shake256_inc_init`

`function` | [lb2/common/fips202.h:103](../../lb2/common/fips202.h#L103)

```c
void shake256_inc_init(shake256incctx *state);
```

Initialize incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`](lb2.mlkem.symmetric-shake.c.md#pqclean_mlkem768_clean_kyber_shake256_rkprf)

---

<a id="shake256_inc_absorb"></a>

### `shake256_inc_absorb`

`function` | [lb2/common/fips202.h:104](../../lb2/common/fips202.h#L104)

```c
void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`](lb2.mlkem.symmetric-shake.c.md#pqclean_mlkem768_clean_kyber_shake256_rkprf)

---

<a id="shake256_inc_finalize"></a>

### `shake256_inc_finalize`

`function` | [lb2/common/fips202.h:106](../../lb2/common/fips202.h#L106)

```c
void shake256_inc_finalize(shake256incctx *state);
```

Prepares for squeeze phase

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`](lb2.mlkem.symmetric-shake.c.md#pqclean_mlkem768_clean_kyber_shake256_rkprf)

---

<a id="shake256_inc_squeeze"></a>

### `shake256_inc_squeeze`

`function` | [lb2/common/fips202.h:111](../../lb2/common/fips202.h#L111)

```c
void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state);
```

Squeeze output out of the sponge.

Supports being called multiple times

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `state` | `shake256incctx *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`](lb2.mlkem.symmetric-shake.c.md#pqclean_mlkem768_clean_kyber_shake256_rkprf)

---

<a id="shake256_inc_ctx_clone"></a>

### `shake256_inc_ctx_clone`

`function` | [lb2/common/fips202.h:113](../../lb2/common/fips202.h#L113)

```c
void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src);
```

Copy the state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake256incctx *` |  |  |
| `src` | `shake256incctx *` |  |  |

---

<a id="shake256_inc_ctx_release"></a>

### `shake256_inc_ctx_release`

`function` | [lb2/common/fips202.h:115](../../lb2/common/fips202.h#L115)

```c
void shake256_inc_ctx_release(shake256incctx *state);
```

Free the state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`](lb2.mlkem.symmetric-shake.c.md#pqclean_mlkem768_clean_kyber_shake256_rkprf)

---

<a id="shake128"></a>

### `shake128`

`function` | [lb2/common/fips202.h:118](../../lb2/common/fips202.h#L118)

```c
void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);
```

One-stop SHAKE128 call

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="shake256"></a>

### `shake256`

`function` | [lb2/common/fips202.h:122](../../lb2/common/fips202.h#L122)

```c
void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);
```

One-stop SHAKE256 call

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf`](lb2.mlkem.symmetric-shake.c.md#pqclean_mlkem768_clean_kyber_shake256_prf)

---

<a id="sha3_256_inc_init"></a>

### `sha3_256_inc_init`

`function` | [lb2/common/fips202.h:126](../../lb2/common/fips202.h#L126)

```c
void sha3_256_inc_init(sha3_256incctx *state);
```

Initialize the incremental hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_256incctx *` |  |  |

---

<a id="sha3_256_inc_absorb"></a>

### `sha3_256_inc_absorb`

`function` | [lb2/common/fips202.h:128](../../lb2/common/fips202.h#L128)

```c
void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen);
```

Absorb blocks into SHA3

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_256incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha3_256_inc_finalize"></a>

### `sha3_256_inc_finalize`

`function` | [lb2/common/fips202.h:130](../../lb2/common/fips202.h#L130)

```c
void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state);
```

Obtain the output of the function and free `state`

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `state` | `sha3_256incctx *` |  |  |

---

<a id="sha3_256_inc_ctx_clone"></a>

### `sha3_256_inc_ctx_clone`

`function` | [lb2/common/fips202.h:132](../../lb2/common/fips202.h#L132)

```c
void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src);
```

Copy the context

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `sha3_256incctx *` |  |  |
| `src` | `sha3_256incctx *` |  |  |

---

<a id="sha3_256_inc_ctx_release"></a>

### `sha3_256_inc_ctx_release`

`function` | [lb2/common/fips202.h:134](../../lb2/common/fips202.h#L134)

```c
void sha3_256_inc_ctx_release(sha3_256incctx *state);
```

Release the state, don't use if `_finalize` has been used

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_256incctx *` |  |  |

---

<a id="sha3_256"></a>

### `sha3_256`

`function` | [lb2/common/fips202.h:136](../../lb2/common/fips202.h#L136)

```c
void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha3_384_inc_init"></a>

### `sha3_384_inc_init`

`function` | [lb2/common/fips202.h:139](../../lb2/common/fips202.h#L139)

```c
void sha3_384_inc_init(sha3_384incctx *state);
```

Initialize the incremental hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_384incctx *` |  |  |

---

<a id="sha3_384_inc_absorb"></a>

### `sha3_384_inc_absorb`

`function` | [lb2/common/fips202.h:141](../../lb2/common/fips202.h#L141)

```c
void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen);
```

Absorb blocks into SHA3

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_384incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha3_384_inc_finalize"></a>

### `sha3_384_inc_finalize`

`function` | [lb2/common/fips202.h:143](../../lb2/common/fips202.h#L143)

```c
void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state);
```

Obtain the output of the function and free `state`

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `state` | `sha3_384incctx *` |  |  |

---

<a id="sha3_384_inc_ctx_clone"></a>

### `sha3_384_inc_ctx_clone`

`function` | [lb2/common/fips202.h:145](../../lb2/common/fips202.h#L145)

```c
void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src);
```

Copy the context

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `sha3_384incctx *` |  |  |
| `src` | `sha3_384incctx *` |  |  |

---

<a id="sha3_384_inc_ctx_release"></a>

### `sha3_384_inc_ctx_release`

`function` | [lb2/common/fips202.h:147](../../lb2/common/fips202.h#L147)

```c
void sha3_384_inc_ctx_release(sha3_384incctx *state);
```

Release the state, don't use if `_finalize` has been used

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_384incctx *` |  |  |

---

<a id="sha3_384"></a>

### `sha3_384`

`function` | [lb2/common/fips202.h:150](../../lb2/common/fips202.h#L150)

```c
void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen);
```

One-stop SHA3-384 shop

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha3_512_inc_init"></a>

### `sha3_512_inc_init`

`function` | [lb2/common/fips202.h:153](../../lb2/common/fips202.h#L153)

```c
void sha3_512_inc_init(sha3_512incctx *state);
```

Initialize the incremental hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_512incctx *` |  |  |

---

<a id="sha3_512_inc_absorb"></a>

### `sha3_512_inc_absorb`

`function` | [lb2/common/fips202.h:155](../../lb2/common/fips202.h#L155)

```c
void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen);
```

Absorb blocks into SHA3

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_512incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha3_512_inc_finalize"></a>

### `sha3_512_inc_finalize`

`function` | [lb2/common/fips202.h:157](../../lb2/common/fips202.h#L157)

```c
void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state);
```

Obtain the output of the function and free `state`

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `state` | `sha3_512incctx *` |  |  |

---

<a id="sha3_512_inc_ctx_clone"></a>

### `sha3_512_inc_ctx_clone`

`function` | [lb2/common/fips202.h:159](../../lb2/common/fips202.h#L159)

```c
void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src);
```

Copy the context

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `sha3_512incctx *` |  |  |
| `src` | `sha3_512incctx *` |  |  |

---

<a id="sha3_512_inc_ctx_release"></a>

### `sha3_512_inc_ctx_release`

`function` | [lb2/common/fips202.h:161](../../lb2/common/fips202.h#L161)

```c
void sha3_512_inc_ctx_release(sha3_512incctx *state);
```

Release the state, don't use if `_finalize` has been used

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_512incctx *` |  |  |

---

<a id="sha3_512"></a>

### `sha3_512`

`function` | [lb2/common/fips202.h:164](../../lb2/common/fips202.h#L164)

```c
void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen);
```

One-stop SHA3-512 shop

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

## Macros

<a id="shake128_rate"></a>

### `SHAKE128_RATE`

`macro` | [lb2/common/fips202.h:7](../../lb2/common/fips202.h#L7)

```c
#define SHAKE128_RATE
```

---

<a id="shake256_rate"></a>

### `SHAKE256_RATE`

`macro` | [lb2/common/fips202.h:8](../../lb2/common/fips202.h#L8)

```c
#define SHAKE256_RATE
```

---

<a id="sha3_256_rate"></a>

### `SHA3_256_RATE`

`macro` | [lb2/common/fips202.h:9](../../lb2/common/fips202.h#L9)

```c
#define SHA3_256_RATE
```

---

<a id="sha3_384_rate"></a>

### `SHA3_384_RATE`

`macro` | [lb2/common/fips202.h:10](../../lb2/common/fips202.h#L10)

```c
#define SHA3_384_RATE
```

---

<a id="sha3_512_rate"></a>

### `SHA3_512_RATE`

`macro` | [lb2/common/fips202.h:11](../../lb2/common/fips202.h#L11)

```c
#define SHA3_512_RATE
```

---

<a id="pqc_shakeincctx_bytes"></a>

### `PQC_SHAKEINCCTX_BYTES`

`macro` | [lb2/common/fips202.h:13](../../lb2/common/fips202.h#L13)

```c
#define PQC_SHAKEINCCTX_BYTES
```

---

<a id="pqc_shakectx_bytes"></a>

### `PQC_SHAKECTX_BYTES`

`macro` | [lb2/common/fips202.h:14](../../lb2/common/fips202.h#L14)

```c
#define PQC_SHAKECTX_BYTES
```

---
