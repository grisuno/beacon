# `lb2/common/fips202.c`

> Source: [lb2/common/fips202.c:1](../../lb2/common/fips202.c#L1) | language `c` | coverage 90.9% | [API index](../index.md)

Based on the public domain implementation in

## Contents

- **Functions:** [`squeezed`](#squeezed), [`shake128_inc_init`](#shake128_inc_init), [`shake128_inc_absorb`](#shake128_inc_absorb), [`shake128_inc_finalize`](#shake128_inc_finalize), [`shake128_inc_squeeze`](#shake128_inc_squeeze), [`shake128_inc_ctx_clone`](#shake128_inc_ctx_clone), [`shake128_inc_ctx_release`](#shake128_inc_ctx_release), [`shake256_inc_init`](#shake256_inc_init), [`shake256_inc_absorb`](#shake256_inc_absorb), [`shake256_inc_finalize`](#shake256_inc_finalize), [`shake256_inc_squeeze`](#shake256_inc_squeeze), [`shake256_inc_ctx_clone`](#shake256_inc_ctx_clone), [`shake256_inc_ctx_release`](#shake256_inc_ctx_release), [`shake128_absorb`](#shake128_absorb), [`shake128_squeezeblocks`](#shake128_squeezeblocks), [`shake128_ctx_clone`](#shake128_ctx_clone), [`shake128_ctx_release`](#shake128_ctx_release), [`shake256_absorb`](#shake256_absorb), [`shake256_squeezeblocks`](#shake256_squeezeblocks), [`shake256_ctx_clone`](#shake256_ctx_clone), [`shake256_ctx_release`](#shake256_ctx_release), [`shake128`](#shake128), [`shake256`](#shake256), [`sha3_256_inc_init`](#sha3_256_inc_init), [`sha3_256_inc_ctx_clone`](#sha3_256_inc_ctx_clone), [`sha3_256_inc_ctx_release`](#sha3_256_inc_ctx_release), [`sha3_256_inc_absorb`](#sha3_256_inc_absorb), [`sha3_256_inc_finalize`](#sha3_256_inc_finalize), [`sha3_256`](#sha3_256), [`sha3_384_inc_init`](#sha3_384_inc_init), [`sha3_384_inc_ctx_clone`](#sha3_384_inc_ctx_clone), [`sha3_384_inc_absorb`](#sha3_384_inc_absorb), [`sha3_384_inc_ctx_release`](#sha3_384_inc_ctx_release), [`sha3_384_inc_finalize`](#sha3_384_inc_finalize), [`sha3_384`](#sha3_384), [`sha3_512_inc_init`](#sha3_512_inc_init), [`sha3_512_inc_ctx_clone`](#sha3_512_inc_ctx_clone), [`sha3_512_inc_absorb`](#sha3_512_inc_absorb), [`sha3_512_inc_ctx_release`](#sha3_512_inc_ctx_release), [`sha3_512_inc_finalize`](#sha3_512_inc_finalize), [`sha3_512`](#sha3_512)
- **Macros:** [`NROUNDS`](#nrounds), [`ROL`](#rol)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_common_fips202_c__shake128(["shake128"])
    n_lb2_common_fips202_c__shake128_absorb(["shake128_absorb"])
    n_lb2_common_fips202_c__shake128_ctx_release(["shake128_ctx_release"])
    n_lb2_common_fips202_c__shake128_squeezeblocks(["shake128_squeezeblocks"])
    n_lb2_common_fips202_c__shake256(["shake256"])
    n_lb2_common_fips202_c__shake256_absorb(["shake256_absorb"])
    n_lb2_common_fips202_c__shake256_ctx_release(["shake256_ctx_release"])
    n_lb2_common_fips202_c__shake256_squeezeblocks(["shake256_squeezeblocks"])
    n_lb2_common_fips202_c__sha3_256_inc_finalize(["sha3_256_inc_finalize"])
    n_lb2_common_fips202_c__sha3_256_inc_ctx_release(["sha3_256_inc_ctx_release"])
    n_lb2_common_fips202_c__sha3_384_inc_finalize(["sha3_384_inc_finalize"])
    n_lb2_common_fips202_c__sha3_384_inc_ctx_release(["sha3_384_inc_ctx_release"])
    n_lb2_common_fips202_c__sha3_512_inc_finalize(["sha3_512_inc_finalize"])
    n_lb2_common_fips202_c__sha3_512_inc_ctx_release(["sha3_512_inc_ctx_release"])
    n_lb2_common_fips202_c__shake128 --> n_lb2_common_fips202_c__shake128_absorb
    n_lb2_common_fips202_c__shake128 --> n_lb2_common_fips202_c__shake128_ctx_release
    n_lb2_common_fips202_c__shake128 --> n_lb2_common_fips202_c__shake128_squeezeblocks
    n_lb2_common_fips202_c__shake256 --> n_lb2_common_fips202_c__shake256_absorb
    n_lb2_common_fips202_c__shake256 --> n_lb2_common_fips202_c__shake256_ctx_release
    n_lb2_common_fips202_c__shake256 --> n_lb2_common_fips202_c__shake256_squeezeblocks
    n_lb2_common_fips202_c__sha3_256_inc_finalize --> n_lb2_common_fips202_c__sha3_256_inc_ctx_release
    n_lb2_common_fips202_c__sha3_384_inc_finalize --> n_lb2_common_fips202_c__sha3_384_inc_ctx_release
    n_lb2_common_fips202_c__sha3_512_inc_finalize --> n_lb2_common_fips202_c__sha3_512_inc_ctx_release
```

## Functions

<a id="squeezed"></a>

### `squeezed`

`function` | [lb2/common/fips202.c:391](../../lb2/common/fips202.c#L391)

```c
* squeezed (written to h) * - uint64...
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `h` | `written to` |  |  |

**Returns:** `*`

---

<a id="shake128_inc_init"></a>

### `shake128_inc_init`

`function` | [lb2/common/fips202.c:525](../../lb2/common/fips202.c#L525)

```c
void shake128_inc_init(shake128incctx *state)
```

Initialize incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |

> **Inherited:** Documentation from [`shake128_inc_init`](#shake128_inc_init) (lb2/common/fips202.h:68).

---

<a id="shake128_inc_absorb"></a>

### `shake128_inc_absorb`

`function` | [lb2/common/fips202.c:533](../../lb2/common/fips202.c#L533)

```c
void shake128_inc_absorb(shake128incctx *state, const uint8_t *input, size_t inlen)
```

Absorb more information into the XOF.

Can be called multiple times.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`shake128_inc_absorb`](#shake128_inc_absorb) (lb2/common/fips202.h:73).

---

<a id="shake128_inc_finalize"></a>

### `shake128_inc_finalize`

`function` | [lb2/common/fips202.c:537](../../lb2/common/fips202.c#L537)

```c
void shake128_inc_finalize(shake128incctx *state)
```

Finalize the XOF for squeezing

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |

> **Inherited:** Documentation from [`shake128_inc_finalize`](#shake128_inc_finalize) (lb2/common/fips202.h:75).

---

<a id="shake128_inc_squeeze"></a>

### `shake128_inc_squeeze`

`function` | [lb2/common/fips202.c:541](../../lb2/common/fips202.c#L541)

```c
void shake128_inc_squeeze(uint8_t *output, size_t outlen, shake128incctx *state)
```

Squeeze output out of the sponge.

Supports being called multiple times

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `state` | `shake128incctx *` |  |  |

> **Inherited:** Documentation from [`shake128_inc_squeeze`](#shake128_inc_squeeze) (lb2/common/fips202.h:80).

---

<a id="shake128_inc_ctx_clone"></a>

### `shake128_inc_ctx_clone`

`function` | [lb2/common/fips202.c:545](../../lb2/common/fips202.c#L545)

```c
void shake128_inc_ctx_clone(shake128incctx *dest, const shake128incctx *src)
```

Copy the context of the SHAKE128 XOF

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake128incctx *` |  |  |
| `src` | `shake128incctx *` |  |  |

> **Inherited:** Documentation from [`shake128_inc_ctx_clone`](#shake128_inc_ctx_clone) (lb2/common/fips202.h:82).

---

<a id="shake128_inc_ctx_release"></a>

### `shake128_inc_ctx_release`

`function` | [lb2/common/fips202.c:553](../../lb2/common/fips202.c#L553)

```c
void shake128_inc_ctx_release(shake128incctx *state)
```

Free the context of the SHAKE128 XOF

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128incctx *` |  |  |

> **Inherited:** Documentation from [`shake128_inc_ctx_release`](#shake128_inc_ctx_release) (lb2/common/fips202.h:84).

---

<a id="shake256_inc_init"></a>

### `shake256_inc_init`

`function` | [lb2/common/fips202.c:557](../../lb2/common/fips202.c#L557)

```c
void shake256_inc_init(shake256incctx *state)
```

Initialize incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |

> **Inherited:** Documentation from [`shake256_inc_init`](#shake256_inc_init) (lb2/common/fips202.h:103).

---

<a id="shake256_inc_absorb"></a>

### `shake256_inc_absorb`

`function` | [lb2/common/fips202.c:565](../../lb2/common/fips202.c#L565)

```c
void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="shake256_inc_finalize"></a>

### `shake256_inc_finalize`

`function` | [lb2/common/fips202.c:569](../../lb2/common/fips202.c#L569)

```c
void shake256_inc_finalize(shake256incctx *state)
```

Prepares for squeeze phase

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |

> **Inherited:** Documentation from [`shake256_inc_finalize`](#shake256_inc_finalize) (lb2/common/fips202.h:106).

---

<a id="shake256_inc_squeeze"></a>

### `shake256_inc_squeeze`

`function` | [lb2/common/fips202.c:573](../../lb2/common/fips202.c#L573)

```c
void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state)
```

Squeeze output out of the sponge.

Supports being called multiple times

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `state` | `shake256incctx *` |  |  |

> **Inherited:** Documentation from [`shake256_inc_squeeze`](#shake256_inc_squeeze) (lb2/common/fips202.h:111).

---

<a id="shake256_inc_ctx_clone"></a>

### `shake256_inc_ctx_clone`

`function` | [lb2/common/fips202.c:577](../../lb2/common/fips202.c#L577)

```c
void shake256_inc_ctx_clone(shake256incctx *dest, const shake256incctx *src)
```

Copy the state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake256incctx *` |  |  |
| `src` | `shake256incctx *` |  |  |

> **Inherited:** Documentation from [`shake256_inc_ctx_clone`](#shake256_inc_ctx_clone) (lb2/common/fips202.h:113).

---

<a id="shake256_inc_ctx_release"></a>

### `shake256_inc_ctx_release`

`function` | [lb2/common/fips202.c:585](../../lb2/common/fips202.c#L585)

```c
void shake256_inc_ctx_release(shake256incctx *state)
```

Free the state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256incctx *` |  |  |

> **Inherited:** Documentation from [`shake256_inc_ctx_release`](#shake256_inc_ctx_release) (lb2/common/fips202.h:115).

---

<a id="shake128_absorb"></a>

### `shake128_absorb`

`function` | [lb2/common/fips202.c:600](../../lb2/common/fips202.c#L600)

```c
void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen)
```

**********************************************
Name:        shake128_absorb

Description: Absorb step of the SHAKE128 XOF.
             non-incremental, starts by zeroeing the state.

Arguments:   - uint64_t *s: pointer to (uninitialized) output Keccak state
             - const uint8_t *input: pointer to input to be absorbed
                                           into s
             - size_t inlen: length of input in bytes
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128ctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

*Called by:* [`shake128`](#shake128)

---

<a id="shake128_squeezeblocks"></a>

### `shake128_squeezeblocks`

`function` | [lb2/common/fips202.c:620](../../lb2/common/fips202.c#L620)

```c
void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state)
```

**********************************************
Name:        shake128_squeezeblocks

Description: Squeeze step of SHAKE128 XOF. Squeezes full blocks of
             SHAKE128_RATE bytes each. Modifies the state. Can be called
             multiple times to keep squeezing, i.e., is incremental.

Arguments:   - uint8_t *output: pointer to output blocks
             - size_t nblocks: number of blocks to be squeezed
                                           (written to output)
             - shake128ctx *state: pointer to input/output Keccak state
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `nblocks` | `size_t` |  |  |
| `state` | `shake128ctx *` |  |  |

*Called by:* [`shake128`](#shake128)

---

<a id="shake128_ctx_clone"></a>

### `shake128_ctx_clone`

`function` | [lb2/common/fips202.c:624](../../lb2/common/fips202.c#L624)

```c
void shake128_ctx_clone(shake128ctx *dest, const shake128ctx *src)
```

Copy the state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake128ctx *` |  |  |
| `src` | `shake128ctx *` |  |  |

> **Inherited:** Documentation from [`shake128_ctx_clone`](#shake128_ctx_clone) (lb2/common/fips202.h:65).

---

<a id="shake128_ctx_release"></a>

### `shake128_ctx_release`

`function` | [lb2/common/fips202.c:633](../../lb2/common/fips202.c#L633)

```c
void shake128_ctx_release(shake128ctx *state)
```

Release the allocated state.

Call only once.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake128ctx *` |  |  |

*Called by:* [`shake128`](#shake128)

---

<a id="shake256_absorb"></a>

### `shake256_absorb`

`function` | [lb2/common/fips202.c:648](../../lb2/common/fips202.c#L648)

```c
void shake256_absorb(shake256ctx *state, const uint8_t *input, size_t inlen)
```

**********************************************
Name:        shake256_absorb

Description: Absorb step of the SHAKE256 XOF.
             non-incremental, starts by zeroeing the state.

Arguments:   - shake256ctx *state: pointer to (uninitialized) output Keccak state
             - const uint8_t *input: pointer to input to be absorbed
                                           into s
             - size_t inlen: length of input in bytes
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256ctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

*Called by:* [`shake256`](#shake256)

---

<a id="shake256_squeezeblocks"></a>

### `shake256_squeezeblocks`

`function` | [lb2/common/fips202.c:668](../../lb2/common/fips202.c#L668)

```c
void shake256_squeezeblocks(uint8_t *output, size_t nblocks, shake256ctx *state)
```

**********************************************
Name:        shake256_squeezeblocks

Description: Squeeze step of SHAKE256 XOF. Squeezes full blocks of
             SHAKE256_RATE bytes each. Modifies the state. Can be called
             multiple times to keep squeezing, i.e., is incremental.

Arguments:   - uint8_t *output: pointer to output blocks
             - size_t nblocks: number of blocks to be squeezed
                               (written to output)
             - shake256ctx *state: pointer to input/output Keccak state
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `nblocks` | `size_t` |  |  |
| `state` | `shake256ctx *` |  |  |

*Called by:* [`shake256`](#shake256)

---

<a id="shake256_ctx_clone"></a>

### `shake256_ctx_clone`

`function` | [lb2/common/fips202.c:672](../../lb2/common/fips202.c#L672)

```c
void shake256_ctx_clone(shake256ctx *dest, const shake256ctx *src)
```

Copy the context held by this XOF

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `shake256ctx *` |  |  |
| `src` | `shake256ctx *` |  |  |

> **Inherited:** Documentation from [`shake256_ctx_clone`](#shake256_ctx_clone) (lb2/common/fips202.h:100).

---

<a id="shake256_ctx_release"></a>

### `shake256_ctx_release`

`function` | [lb2/common/fips202.c:681](../../lb2/common/fips202.c#L681)

```c
void shake256_ctx_release(shake256ctx *state)
```

Release the allocated state.

Call only once.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `shake256ctx *` |  |  |

*Called by:* [`shake256`](#shake256)

---

<a id="shake128"></a>

### `shake128`

`function` | [lb2/common/fips202.c:695](../../lb2/common/fips202.c#L695)

```c
void shake128(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen)
```

**********************************************
Name:        shake128

Description: SHAKE128 XOF with non-incremental API

Arguments:   - uint8_t *output: pointer to output
             - size_t outlen: requested output length in bytes
             - const uint8_t *input: pointer to input
             - size_t inlen: length of input in bytes
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

*Calls:* [`shake128_absorb`](#shake128_absorb), [`shake128_ctx_release`](#shake128_ctx_release), [`shake128_squeezeblocks`](#shake128_squeezeblocks)

---

<a id="shake256"></a>

### `shake256`

`function` | [lb2/common/fips202.c:726](../../lb2/common/fips202.c#L726)

```c
void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen)
```

**********************************************
Name:        shake256

Description: SHAKE256 XOF with non-incremental API

Arguments:   - uint8_t *output: pointer to output
             - size_t outlen: requested output length in bytes
             - const uint8_t *input: pointer to input
             - size_t inlen: length of input in bytes
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

*Calls:* [`shake256_absorb`](#shake256_absorb), [`shake256_ctx_release`](#shake256_ctx_release), [`shake256_squeezeblocks`](#shake256_squeezeblocks)

---

<a id="sha3_256_inc_init"></a>

### `sha3_256_inc_init`

`function` | [lb2/common/fips202.c:747](../../lb2/common/fips202.c#L747)

```c
void sha3_256_inc_init(sha3_256incctx *state)
```

Initialize the incremental hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_256incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_256_inc_init`](#sha3_256_inc_init) (lb2/common/fips202.h:126).

---

<a id="sha3_256_inc_ctx_clone"></a>

### `sha3_256_inc_ctx_clone`

`function` | [lb2/common/fips202.c:755](../../lb2/common/fips202.c#L755)

```c
void sha3_256_inc_ctx_clone(sha3_256incctx *dest, const sha3_256incctx *src)
```

Copy the context

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `sha3_256incctx *` |  |  |
| `src` | `sha3_256incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_256_inc_ctx_clone`](#sha3_256_inc_ctx_clone) (lb2/common/fips202.h:132).

---

<a id="sha3_256_inc_ctx_release"></a>

### `sha3_256_inc_ctx_release`

`function` | [lb2/common/fips202.c:763](../../lb2/common/fips202.c#L763)

```c
void sha3_256_inc_ctx_release(sha3_256incctx *state)
```

Release the state, don't use if `_finalize` has been used

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_256incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_256_inc_ctx_release`](#sha3_256_inc_ctx_release) (lb2/common/fips202.h:134).

*Called by:* [`sha3_256_inc_finalize`](#sha3_256_inc_finalize)

---

<a id="sha3_256_inc_absorb"></a>

### `sha3_256_inc_absorb`

`function` | [lb2/common/fips202.c:767](../../lb2/common/fips202.c#L767)

```c
void sha3_256_inc_absorb(sha3_256incctx *state, const uint8_t *input, size_t inlen)
```

Absorb blocks into SHA3

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_256incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha3_256_inc_absorb`](#sha3_256_inc_absorb) (lb2/common/fips202.h:128).

---

<a id="sha3_256_inc_finalize"></a>

### `sha3_256_inc_finalize`

`function` | [lb2/common/fips202.c:771](../../lb2/common/fips202.c#L771)

```c
void sha3_256_inc_finalize(uint8_t *output, sha3_256incctx *state)
```

Obtain the output of the function and free `state`

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `state` | `sha3_256incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_256_inc_finalize`](#sha3_256_inc_finalize) (lb2/common/fips202.h:130).

*Calls:* [`sha3_256_inc_ctx_release`](#sha3_256_inc_ctx_release)

---

<a id="sha3_256"></a>

### `sha3_256`

`function` | [lb2/common/fips202.c:793](../../lb2/common/fips202.c#L793)

```c
void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen)
```

**********************************************
Name:        sha3_256

Description: SHA3-256 with non-incremental API

Arguments:   - uint8_t *output:      pointer to output
             - const uint8_t *input: pointer to input
             - size_t inlen:   length of input in bytes
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha3_384_inc_init"></a>

### `sha3_384_inc_init`

`function` | [lb2/common/fips202.c:808](../../lb2/common/fips202.c#L808)

```c
void sha3_384_inc_init(sha3_384incctx *state)
```

Initialize the incremental hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_384incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_384_inc_init`](#sha3_384_inc_init) (lb2/common/fips202.h:139).

---

<a id="sha3_384_inc_ctx_clone"></a>

### `sha3_384_inc_ctx_clone`

`function` | [lb2/common/fips202.c:816](../../lb2/common/fips202.c#L816)

```c
void sha3_384_inc_ctx_clone(sha3_384incctx *dest, const sha3_384incctx *src)
```

Copy the context

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `sha3_384incctx *` |  |  |
| `src` | `sha3_384incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_384_inc_ctx_clone`](#sha3_384_inc_ctx_clone) (lb2/common/fips202.h:145).

---

<a id="sha3_384_inc_absorb"></a>

### `sha3_384_inc_absorb`

`function` | [lb2/common/fips202.c:824](../../lb2/common/fips202.c#L824)

```c
void sha3_384_inc_absorb(sha3_384incctx *state, const uint8_t *input, size_t inlen)
```

Absorb blocks into SHA3

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_384incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha3_384_inc_absorb`](#sha3_384_inc_absorb) (lb2/common/fips202.h:141).

---

<a id="sha3_384_inc_ctx_release"></a>

### `sha3_384_inc_ctx_release`

`function` | [lb2/common/fips202.c:828](../../lb2/common/fips202.c#L828)

```c
void sha3_384_inc_ctx_release(sha3_384incctx *state)
```

Release the state, don't use if `_finalize` has been used

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_384incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_384_inc_ctx_release`](#sha3_384_inc_ctx_release) (lb2/common/fips202.h:147).

*Called by:* [`sha3_384_inc_finalize`](#sha3_384_inc_finalize)

---

<a id="sha3_384_inc_finalize"></a>

### `sha3_384_inc_finalize`

`function` | [lb2/common/fips202.c:832](../../lb2/common/fips202.c#L832)

```c
void sha3_384_inc_finalize(uint8_t *output, sha3_384incctx *state)
```

Obtain the output of the function and free `state`

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `state` | `sha3_384incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_384_inc_finalize`](#sha3_384_inc_finalize) (lb2/common/fips202.h:143).

*Calls:* [`sha3_384_inc_ctx_release`](#sha3_384_inc_ctx_release)

---

<a id="sha3_384"></a>

### `sha3_384`

`function` | [lb2/common/fips202.c:854](../../lb2/common/fips202.c#L854)

```c
void sha3_384(uint8_t *output, const uint8_t *input, size_t inlen)
```

**********************************************
Name:        sha3_384

Description: SHA3-256 with non-incremental API

Arguments:   - uint8_t *output:      pointer to output
             - const uint8_t *input: pointer to input
             - size_t inlen:   length of input in bytes
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha3_512_inc_init"></a>

### `sha3_512_inc_init`

`function` | [lb2/common/fips202.c:869](../../lb2/common/fips202.c#L869)

```c
void sha3_512_inc_init(sha3_512incctx *state)
```

Initialize the incremental hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_512incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_512_inc_init`](#sha3_512_inc_init) (lb2/common/fips202.h:153).

---

<a id="sha3_512_inc_ctx_clone"></a>

### `sha3_512_inc_ctx_clone`

`function` | [lb2/common/fips202.c:877](../../lb2/common/fips202.c#L877)

```c
void sha3_512_inc_ctx_clone(sha3_512incctx *dest, const sha3_512incctx *src)
```

Copy the context

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dest` | `sha3_512incctx *` |  |  |
| `src` | `sha3_512incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_512_inc_ctx_clone`](#sha3_512_inc_ctx_clone) (lb2/common/fips202.h:159).

---

<a id="sha3_512_inc_absorb"></a>

### `sha3_512_inc_absorb`

`function` | [lb2/common/fips202.c:885](../../lb2/common/fips202.c#L885)

```c
void sha3_512_inc_absorb(sha3_512incctx *state, const uint8_t *input, size_t inlen)
```

Absorb blocks into SHA3

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_512incctx *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha3_512_inc_absorb`](#sha3_512_inc_absorb) (lb2/common/fips202.h:155).

---

<a id="sha3_512_inc_ctx_release"></a>

### `sha3_512_inc_ctx_release`

`function` | [lb2/common/fips202.c:889](../../lb2/common/fips202.c#L889)

```c
void sha3_512_inc_ctx_release(sha3_512incctx *state)
```

Release the state, don't use if `_finalize` has been used

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha3_512incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_512_inc_ctx_release`](#sha3_512_inc_ctx_release) (lb2/common/fips202.h:161).

*Called by:* [`sha3_512_inc_finalize`](#sha3_512_inc_finalize)

---

<a id="sha3_512_inc_finalize"></a>

### `sha3_512_inc_finalize`

`function` | [lb2/common/fips202.c:893](../../lb2/common/fips202.c#L893)

```c
void sha3_512_inc_finalize(uint8_t *output, sha3_512incctx *state)
```

Obtain the output of the function and free `state`

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `state` | `sha3_512incctx *` |  |  |

> **Inherited:** Documentation from [`sha3_512_inc_finalize`](#sha3_512_inc_finalize) (lb2/common/fips202.h:157).

*Calls:* [`sha3_512_inc_ctx_release`](#sha3_512_inc_ctx_release)

---

<a id="sha3_512"></a>

### `sha3_512`

`function` | [lb2/common/fips202.c:915](../../lb2/common/fips202.c#L915)

```c
void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen)
```

**********************************************
Name:        sha3_512

Description: SHA3-512 with non-incremental API

Arguments:   - uint8_t *output:      pointer to output
             - const uint8_t *input: pointer to input
             - size_t inlen:   length of input in bytes
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `input` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

## Macros

<a id="nrounds"></a>

### `NROUNDS`

`macro` | [lb2/common/fips202.c:15](../../lb2/common/fips202.c#L15)

```c
#define NROUNDS
```

---

<a id="rol"></a>

### `ROL`

`macro` | [lb2/common/fips202.c:16](../../lb2/common/fips202.c#L16)

```c
#define ROL(a, offset)
```

---
