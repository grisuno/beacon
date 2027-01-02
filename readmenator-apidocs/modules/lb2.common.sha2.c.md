# `lb2/common/sha2.c`

> Source: [lb2/common/sha2.c:1](../../lb2/common/sha2.c#L1) | language `c` | coverage 56.8% | [API index](../index.md)

Based on the public domain implementation in

## Contents

- **Functions:** [`sha224_inc_init`](#sha224_inc_init), [`sha256_inc_init`](#sha256_inc_init), [`sha384_inc_init`](#sha384_inc_init), [`sha512_inc_init`](#sha512_inc_init), [`sha224_inc_ctx_clone`](#sha224_inc_ctx_clone), [`sha256_inc_ctx_clone`](#sha256_inc_ctx_clone), [`sha384_inc_ctx_clone`](#sha384_inc_ctx_clone), [`sha512_inc_ctx_clone`](#sha512_inc_ctx_clone), [`sha224_inc_ctx_release`](#sha224_inc_ctx_release), [`sha256_inc_ctx_release`](#sha256_inc_ctx_release), [`sha384_inc_ctx_release`](#sha384_inc_ctx_release), [`sha512_inc_ctx_release`](#sha512_inc_ctx_release), [`sha256_inc_blocks`](#sha256_inc_blocks), [`sha224_inc_blocks`](#sha224_inc_blocks), [`sha512_inc_blocks`](#sha512_inc_blocks), [`sha384_inc_blocks`](#sha384_inc_blocks), [`sha256_inc_finalize`](#sha256_inc_finalize), [`sha224_inc_finalize`](#sha224_inc_finalize), [`sha512_inc_finalize`](#sha512_inc_finalize), [`sha384_inc_finalize`](#sha384_inc_finalize), [`sha224`](#sha224), [`sha256`](#sha256), [`sha384`](#sha384), [`sha512`](#sha512)
- **Macros:** [`SHR`](#shr), [`ROTR_32`](#rotr_32), [`ROTR_64`](#rotr_64), [`Ch`](#ch), [`Maj`](#maj), [`Sigma0_32`](#sigma0_32), [`Sigma1_32`](#sigma1_32), [`sigma0_32`](#sigma0_32), [`sigma1_32`](#sigma1_32), [`Sigma0_64`](#sigma0_64), [`Sigma1_64`](#sigma1_64), [`sigma0_64`](#sigma0_64), [`sigma1_64`](#sigma1_64), [`M_32`](#m_32), [`M_64`](#m_64), [`EXPAND_32`](#expand_32), [`EXPAND_64`](#expand_64), [`F_32`](#f_32), [`F_64`](#f_64)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_common_sha2_c__sha224_inc_blocks(["sha224_inc_blocks"])
    n_lb2_common_sha2_c__sha256_inc_blocks(["sha256_inc_blocks"])
    n_lb2_common_sha2_c__sha384_inc_blocks(["sha384_inc_blocks"])
    n_lb2_common_sha2_c__sha512_inc_blocks(["sha512_inc_blocks"])
    n_lb2_common_sha2_c__sha256_inc_finalize(["sha256_inc_finalize"])
    n_lb2_common_sha2_c__sha256_inc_ctx_release(["sha256_inc_ctx_release"])
    n_lb2_common_sha2_c__sha224_inc_finalize(["sha224_inc_finalize"])
    n_lb2_common_sha2_c__sha512_inc_finalize(["sha512_inc_finalize"])
    n_lb2_common_sha2_c__sha512_inc_ctx_release(["sha512_inc_ctx_release"])
    n_lb2_common_sha2_c__sha384_inc_finalize(["sha384_inc_finalize"])
    n_lb2_common_sha2_c__sha224(["sha224"])
    n_lb2_common_sha2_c__sha224_inc_init(["sha224_inc_init"])
    n_lb2_common_sha2_c__sha256(["sha256"])
    n_lb2_common_sha2_c__sha256_inc_init(["sha256_inc_init"])
    n_lb2_common_sha2_c__sha384(["sha384"])
    n_lb2_common_sha2_c__sha384_inc_init(["sha384_inc_init"])
    n_lb2_common_sha2_c__sha512(["sha512"])
    n_lb2_common_sha2_c__sha512_inc_init(["sha512_inc_init"])
    n_lb2_common_sha2_c__sha224_inc_blocks --> n_lb2_common_sha2_c__sha256_inc_blocks
    n_lb2_common_sha2_c__sha384_inc_blocks --> n_lb2_common_sha2_c__sha512_inc_blocks
    n_lb2_common_sha2_c__sha256_inc_finalize --> n_lb2_common_sha2_c__sha256_inc_ctx_release
    n_lb2_common_sha2_c__sha224_inc_finalize --> n_lb2_common_sha2_c__sha256_inc_finalize
    n_lb2_common_sha2_c__sha512_inc_finalize --> n_lb2_common_sha2_c__sha512_inc_ctx_release
    n_lb2_common_sha2_c__sha384_inc_finalize --> n_lb2_common_sha2_c__sha512_inc_finalize
    n_lb2_common_sha2_c__sha224 --> n_lb2_common_sha2_c__sha224_inc_finalize
    n_lb2_common_sha2_c__sha224 --> n_lb2_common_sha2_c__sha224_inc_init
    n_lb2_common_sha2_c__sha256 --> n_lb2_common_sha2_c__sha256_inc_finalize
    n_lb2_common_sha2_c__sha256 --> n_lb2_common_sha2_c__sha256_inc_init
    n_lb2_common_sha2_c__sha384 --> n_lb2_common_sha2_c__sha384_inc_finalize
    n_lb2_common_sha2_c__sha384 --> n_lb2_common_sha2_c__sha384_inc_init
    n_lb2_common_sha2_c__sha512 --> n_lb2_common_sha2_c__sha512_inc_finalize
    n_lb2_common_sha2_c__sha512 --> n_lb2_common_sha2_c__sha512_inc_init
```

## Functions

<a id="sha224_inc_init"></a>

### `sha224_inc_init`

`function` | [lb2/common/sha2.c:497](../../lb2/common/sha2.c#L497)

```c
void sha224_inc_init(sha224ctx *state)
```

Initialize the incremental hashing API.

Can't be called multiple times.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha224ctx *` |  |  |

> **Inherited:** Documentation from [`sha224_inc_init`](#sha224_inc_init) (lb2/common/sha2.h:40).

*Called by:* [`sha224`](#sha224)

---

<a id="sha256_inc_init"></a>

### `sha256_inc_init`

`function` | [lb2/common/sha2.c:510](../../lb2/common/sha2.c#L510)

```c
void sha256_inc_init(sha256ctx *state)
```

Initialize the incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha256ctx *` |  |  |

> **Inherited:** Documentation from [`sha256_inc_init`](#sha256_inc_init) (lb2/common/sha2.h:76).

*Called by:* [`sha256`](#sha256)

---

<a id="sha384_inc_init"></a>

### `sha384_inc_init`

`function` | [lb2/common/sha2.c:523](../../lb2/common/sha2.c#L523)

```c
void sha384_inc_init(sha384ctx *state)
```

Initialize the incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha384ctx *` |  |  |

> **Inherited:** Documentation from [`sha384_inc_init`](#sha384_inc_init) (lb2/common/sha2.h:110).

*Called by:* [`sha384`](#sha384)

---

<a id="sha512_inc_init"></a>

### `sha512_inc_init`

`function` | [lb2/common/sha2.c:536](../../lb2/common/sha2.c#L536)

```c
void sha512_inc_init(sha512ctx *state)
```

Initialize the incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha512ctx *` |  |  |

> **Inherited:** Documentation from [`sha512_inc_init`](#sha512_inc_init) (lb2/common/sha2.h:144).

*Called by:* [`sha512`](#sha512)

---

<a id="sha224_inc_ctx_clone"></a>

### `sha224_inc_ctx_clone`

`function` | [lb2/common/sha2.c:549](../../lb2/common/sha2.c#L549)

```c
void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein)
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha224ctx *` |  |  |
| `statein` | `sha224ctx *` |  |  |

> **Inherited:** Documentation from [`sha224_inc_ctx_clone`](#sha224_inc_ctx_clone) (lb2/common/sha2.h:45).

---

<a id="sha256_inc_ctx_clone"></a>

### `sha256_inc_ctx_clone`

`function` | [lb2/common/sha2.c:557](../../lb2/common/sha2.c#L557)

```c
void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein)
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha256ctx *` |  |  |
| `statein` | `sha256ctx *` |  |  |

> **Inherited:** Documentation from [`sha256_inc_ctx_clone`](#sha256_inc_ctx_clone) (lb2/common/sha2.h:81).

---

<a id="sha384_inc_ctx_clone"></a>

### `sha384_inc_ctx_clone`

`function` | [lb2/common/sha2.c:565](../../lb2/common/sha2.c#L565)

```c
void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein)
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha384ctx *` |  |  |
| `statein` | `sha384ctx *` |  |  |

> **Inherited:** Documentation from [`sha384_inc_ctx_clone`](#sha384_inc_ctx_clone) (lb2/common/sha2.h:115).

---

<a id="sha512_inc_ctx_clone"></a>

### `sha512_inc_ctx_clone`

`function` | [lb2/common/sha2.c:573](../../lb2/common/sha2.c#L573)

```c
void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein)
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha512ctx *` |  |  |
| `statein` | `sha512ctx *` |  |  |

> **Inherited:** Documentation from [`sha512_inc_ctx_clone`](#sha512_inc_ctx_clone) (lb2/common/sha2.h:149).

---

<a id="sha224_inc_ctx_release"></a>

### `sha224_inc_ctx_release`

`function` | [lb2/common/sha2.c:582](../../lb2/common/sha2.c#L582)

```c
void sha224_inc_ctx_release(sha224ctx *state)
```

Destroy the hash state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha224ctx *` |  |  |

---

<a id="sha256_inc_ctx_release"></a>

### `sha256_inc_ctx_release`

`function` | [lb2/common/sha2.c:587](../../lb2/common/sha2.c#L587)

```c
void sha256_inc_ctx_release(sha256ctx *state)
```

Destroy the hash state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha256ctx *` |  |  |

*Called by:* [`sha256_inc_finalize`](#sha256_inc_finalize)

---

<a id="sha384_inc_ctx_release"></a>

### `sha384_inc_ctx_release`

`function` | [lb2/common/sha2.c:592](../../lb2/common/sha2.c#L592)

```c
void sha384_inc_ctx_release(sha384ctx *state)
```

Destroy the hash state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha384ctx *` |  |  |

---

<a id="sha512_inc_ctx_release"></a>

### `sha512_inc_ctx_release`

`function` | [lb2/common/sha2.c:597](../../lb2/common/sha2.c#L597)

```c
void sha512_inc_ctx_release(sha512ctx *state)
```

Destroy the hash state.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha512ctx *` |  |  |

*Called by:* [`sha512_inc_finalize`](#sha512_inc_finalize)

---

<a id="sha256_inc_blocks"></a>

### `sha256_inc_blocks`

`function` | [lb2/common/sha2.c:601](../../lb2/common/sha2.c#L601)

```c
void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks)
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha256ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha256_inc_blocks`](#sha256_inc_blocks) (lb2/common/sha2.h:86).

*Called by:* [`sha224_inc_blocks`](#sha224_inc_blocks)

---

<a id="sha224_inc_blocks"></a>

### `sha224_inc_blocks`

`function` | [lb2/common/sha2.c:610](../../lb2/common/sha2.c#L610)

```c
void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks)
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha224ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha224_inc_blocks`](#sha224_inc_blocks) (lb2/common/sha2.h:50).

*Calls:* [`sha256_inc_blocks`](#sha256_inc_blocks)

---

<a id="sha512_inc_blocks"></a>

### `sha512_inc_blocks`

`function` | [lb2/common/sha2.c:614](../../lb2/common/sha2.c#L614)

```c
void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks)
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha512ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha512_inc_blocks`](#sha512_inc_blocks) (lb2/common/sha2.h:154).

*Called by:* [`sha384_inc_blocks`](#sha384_inc_blocks)

---

<a id="sha384_inc_blocks"></a>

### `sha384_inc_blocks`

`function` | [lb2/common/sha2.c:623](../../lb2/common/sha2.c#L623)

```c
void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks)
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha384ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha384_inc_blocks`](#sha384_inc_blocks) (lb2/common/sha2.h:120).

*Calls:* [`sha512_inc_blocks`](#sha512_inc_blocks)

---

<a id="sha256_inc_finalize"></a>

### `sha256_inc_finalize`

`function` | [lb2/common/sha2.c:627](../../lb2/common/sha2.c#L627)

```c
void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen)
```

Finalize and obtain the digest

If applicable, this function will free the memory associated with the sha256ctx.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `state` | `sha256ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha256_inc_finalize`](#sha256_inc_finalize) (lb2/common/sha2.h:93).

*Calls:* [`sha256_inc_ctx_release`](#sha256_inc_ctx_release)

*Called by:* [`sha224_inc_finalize`](#sha224_inc_finalize), [`sha256`](#sha256)

---

<a id="sha224_inc_finalize"></a>

### `sha224_inc_finalize`

`function` | [lb2/common/sha2.c:675](../../lb2/common/sha2.c#L675)

```c
void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen)
```

Finalize and obtain the digest

If applicable, this function will free the memory associated with the sha224ctx.

If not calling this function, call [`sha224_inc_ctx_release`](#sha224_inc_ctx_release)

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `state` | `sha224ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha224_inc_finalize`](#sha224_inc_finalize) (lb2/common/sha2.h:59).

*Calls:* [`sha256_inc_finalize`](#sha256_inc_finalize)

*Called by:* [`sha224`](#sha224)

---

<a id="sha512_inc_finalize"></a>

### `sha512_inc_finalize`

`function` | [lb2/common/sha2.c:684](../../lb2/common/sha2.c#L684)

```c
void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen)
```

Finalize and obtain the digest

If applicable, this function will free the memory associated with the sha512ctx.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `state` | `sha512ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha512_inc_finalize`](#sha512_inc_finalize) (lb2/common/sha2.h:161).

*Calls:* [`sha512_inc_ctx_release`](#sha512_inc_ctx_release)

*Called by:* [`sha384_inc_finalize`](#sha384_inc_finalize), [`sha512`](#sha512)

---

<a id="sha384_inc_finalize"></a>

### `sha384_inc_finalize`

`function` | [lb2/common/sha2.c:734](../../lb2/common/sha2.c#L734)

```c
void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen)
```

Finalize and obtain the digest.

If applicable, this function will free the memory associated with the sha384ctx.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `state` | `sha384ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha384_inc_finalize`](#sha384_inc_finalize) (lb2/common/sha2.h:127).

*Calls:* [`sha512_inc_finalize`](#sha512_inc_finalize)

*Called by:* [`sha384`](#sha384)

---

<a id="sha224"></a>

### `sha224`

`function` | [lb2/common/sha2.c:743](../../lb2/common/sha2.c#L743)

```c
void sha224(uint8_t *out, const uint8_t *in, size_t inlen)
```

All-in-one sha224 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha224`](#sha224) (lb2/common/sha2.h:69).

*Calls:* [`sha224_inc_finalize`](#sha224_inc_finalize), [`sha224_inc_init`](#sha224_inc_init)

---

<a id="sha256"></a>

### `sha256`

`function` | [lb2/common/sha2.c:750](../../lb2/common/sha2.c#L750)

```c
void sha256(uint8_t *out, const uint8_t *in, size_t inlen)
```

All-in-one sha256 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha256`](#sha256) (lb2/common/sha2.h:103).

*Calls:* [`sha256_inc_finalize`](#sha256_inc_finalize), [`sha256_inc_init`](#sha256_inc_init)

---

<a id="sha384"></a>

### `sha384`

`function` | [lb2/common/sha2.c:757](../../lb2/common/sha2.c#L757)

```c
void sha384(uint8_t *out, const uint8_t *in, size_t inlen)
```

All-in-one sha384 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha384`](#sha384) (lb2/common/sha2.h:137).

*Calls:* [`sha384_inc_finalize`](#sha384_inc_finalize), [`sha384_inc_init`](#sha384_inc_init)

---

<a id="sha512"></a>

### `sha512`

`function` | [lb2/common/sha2.c:764](../../lb2/common/sha2.c#L764)

```c
void sha512(uint8_t *out, const uint8_t *in, size_t inlen)
```

All-in-one sha512 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

> **Inherited:** Documentation from [`sha512`](#sha512) (lb2/common/sha2.h:171).

*Calls:* [`sha512_inc_finalize`](#sha512_inc_finalize), [`sha512_inc_init`](#sha512_inc_init)

---

## Macros

<a id="shr"></a>

### `SHR`

`macro` | [lb2/common/sha2.c:52](../../lb2/common/sha2.c#L52)

```c
#define SHR(x, c)
```

---

<a id="rotr_32"></a>

### `ROTR_32`

`macro` | [lb2/common/sha2.c:53](../../lb2/common/sha2.c#L53)

```c
#define ROTR_32(x, c)
```

---

<a id="rotr_64"></a>

### `ROTR_64`

`macro` | [lb2/common/sha2.c:54](../../lb2/common/sha2.c#L54)

```c
#define ROTR_64(x, c)
```

---

<a id="ch"></a>

### `Ch`

`macro` | [lb2/common/sha2.c:56](../../lb2/common/sha2.c#L56)

```c
#define Ch(x, y, z)
```

---

<a id="maj"></a>

### `Maj`

`macro` | [lb2/common/sha2.c:57](../../lb2/common/sha2.c#L57)

```c
#define Maj(x, y, z)
```

---

<a id="sigma0_32"></a>

### `Sigma0_32`

`macro` | [lb2/common/sha2.c:59](../../lb2/common/sha2.c#L59)

```c
#define Sigma0_32(x)
```

---

<a id="sigma1_32"></a>

### `Sigma1_32`

`macro` | [lb2/common/sha2.c:60](../../lb2/common/sha2.c#L60)

```c
#define Sigma1_32(x)
```

---

<a id="sigma0_32"></a>

### `sigma0_32`

`macro` | [lb2/common/sha2.c:61](../../lb2/common/sha2.c#L61)

```c
#define sigma0_32(x)
```

---

<a id="sigma1_32"></a>

### `sigma1_32`

`macro` | [lb2/common/sha2.c:62](../../lb2/common/sha2.c#L62)

```c
#define sigma1_32(x)
```

---

<a id="sigma0_64"></a>

### `Sigma0_64`

`macro` | [lb2/common/sha2.c:64](../../lb2/common/sha2.c#L64)

```c
#define Sigma0_64(x)
```

---

<a id="sigma1_64"></a>

### `Sigma1_64`

`macro` | [lb2/common/sha2.c:65](../../lb2/common/sha2.c#L65)

```c
#define Sigma1_64(x)
```

---

<a id="sigma0_64"></a>

### `sigma0_64`

`macro` | [lb2/common/sha2.c:66](../../lb2/common/sha2.c#L66)

```c
#define sigma0_64(x)
```

---

<a id="sigma1_64"></a>

### `sigma1_64`

`macro` | [lb2/common/sha2.c:67](../../lb2/common/sha2.c#L67)

```c
#define sigma1_64(x)
```

---

<a id="m_32"></a>

### `M_32`

`macro` | [lb2/common/sha2.c:69](../../lb2/common/sha2.c#L69)

```c
#define M_32(w0, w14, w9, w1)
```

---

<a id="m_64"></a>

### `M_64`

`macro` | [lb2/common/sha2.c:70](../../lb2/common/sha2.c#L70)

```c
#define M_64(w0, w14, w9, w1)
```

---

<a id="expand_32"></a>

### `EXPAND_32`

`macro` | [lb2/common/sha2.c:72](../../lb2/common/sha2.c#L72)

```c
#define EXPAND_32
```

---

<a id="expand_64"></a>

### `EXPAND_64`

`macro` | [lb2/common/sha2.c:90](../../lb2/common/sha2.c#L90)

```c
#define EXPAND_64
```

---

<a id="f_32"></a>

### `F_32`

`macro` | [lb2/common/sha2.c:108](../../lb2/common/sha2.c#L108)

```c
#define F_32(w, k)
```

---

<a id="f_64"></a>

### `F_64`

`macro` | [lb2/common/sha2.c:120](../../lb2/common/sha2.c#L120)

```c
#define F_64(w, k)
```

---
