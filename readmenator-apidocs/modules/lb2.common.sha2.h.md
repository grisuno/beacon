# `lb2/common/sha2.h`

> Source: [lb2/common/sha2.h:1](../../lb2/common/sha2.h#L1) | language `h` | coverage 93.5% | [API index](../index.md)

The incremental API allows hashing of individual input blocks; these blocks

## Contents

- **Structs:** [`sha224ctx`](#sha224ctx), [`sha256ctx`](#sha256ctx), [`sha384ctx`](#sha384ctx), [`sha512ctx`](#sha512ctx)
- **Functions:** [`sha224_inc_init`](#sha224_inc_init), [`sha224_inc_ctx_clone`](#sha224_inc_ctx_clone), [`sha224_inc_blocks`](#sha224_inc_blocks), [`sha224_inc_finalize`](#sha224_inc_finalize), [`sha224_inc_ctx_release`](#sha224_inc_ctx_release), [`sha224`](#sha224), [`sha256_inc_init`](#sha256_inc_init), [`sha256_inc_ctx_clone`](#sha256_inc_ctx_clone), [`sha256_inc_blocks`](#sha256_inc_blocks), [`sha256_inc_finalize`](#sha256_inc_finalize), [`sha256_inc_ctx_release`](#sha256_inc_ctx_release), [`sha256`](#sha256), [`sha384_inc_init`](#sha384_inc_init), [`sha384_inc_ctx_clone`](#sha384_inc_ctx_clone), [`sha384_inc_blocks`](#sha384_inc_blocks), [`sha384_inc_finalize`](#sha384_inc_finalize), [`sha384_inc_ctx_release`](#sha384_inc_ctx_release), [`sha384`](#sha384), [`sha512_inc_init`](#sha512_inc_init), [`sha512_inc_ctx_clone`](#sha512_inc_ctx_clone), [`sha512_inc_blocks`](#sha512_inc_blocks), [`sha512_inc_finalize`](#sha512_inc_finalize), [`sha512_inc_ctx_release`](#sha512_inc_ctx_release), [`sha512`](#sha512)
- **Macros:** [`PQC_SHA256CTX_BYTES`](#pqc_sha256ctx_bytes), [`PQC_SHA512CTX_BYTES`](#pqc_sha512ctx_bytes)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class sha224ctx
    <<struct>> sha224ctx
    class sha256ctx
    <<struct>> sha256ctx
    class sha384ctx
    <<struct>> sha384ctx
    class sha512ctx
    <<struct>> sha512ctx
```

## Structs

<a id="sha224ctx"></a>

### `sha224ctx`

`struct` | [lb2/common/sha2.h:13](../../lb2/common/sha2.h#L13)

```c
typedef struct
```

Structure for the incremental API

---

<a id="sha256ctx"></a>

### `sha256ctx`

`struct` | [lb2/common/sha2.h:18](../../lb2/common/sha2.h#L18)

```c
typedef struct
```

Structure for the incremental API

---

<a id="sha384ctx"></a>

### `sha384ctx`

`struct` | [lb2/common/sha2.h:24](../../lb2/common/sha2.h#L24)

```c
typedef struct
```

Structure for the incremental API

---

<a id="sha512ctx"></a>

### `sha512ctx`

`struct` | [lb2/common/sha2.h:29](../../lb2/common/sha2.h#L29)

```c
typedef struct
```

Structure for the incremental API

---

## Functions

<a id="sha224_inc_init"></a>

### `sha224_inc_init`

`function` | [lb2/common/sha2.h:40](../../lb2/common/sha2.h#L40)

```c
void sha224_inc_init(sha224ctx *state);
```

Initialize the incremental hashing API.

Can't be called multiple times.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha224ctx *` |  |  |

---

<a id="sha224_inc_ctx_clone"></a>

### `sha224_inc_ctx_clone`

`function` | [lb2/common/sha2.h:45](../../lb2/common/sha2.h#L45)

```c
void sha224_inc_ctx_clone(sha224ctx *stateout, const sha224ctx *statein);
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha224ctx *` |  |  |
| `statein` | `sha224ctx *` |  |  |

---

<a id="sha224_inc_blocks"></a>

### `sha224_inc_blocks`

`function` | [lb2/common/sha2.h:50](../../lb2/common/sha2.h#L50)

```c
void sha224_inc_blocks(sha224ctx *state, const uint8_t *in, size_t inblocks);
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha224ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

---

<a id="sha224_inc_finalize"></a>

### `sha224_inc_finalize`

`function` | [lb2/common/sha2.h:59](../../lb2/common/sha2.h#L59)

```c
void sha224_inc_finalize(uint8_t *out, sha224ctx *state, const uint8_t *in, size_t inlen);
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

---

<a id="sha224_inc_ctx_release"></a>

### `sha224_inc_ctx_release`

`function` | [lb2/common/sha2.h:64](../../lb2/common/sha2.h#L64)

```c
void sha224_inc_ctx_release(sha224ctx *state);
```

Destroy the state.

Make sure to use this, as this API may not always be stack-based.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha224ctx *` |  |  |

---

<a id="sha224"></a>

### `sha224`

`function` | [lb2/common/sha2.h:69](../../lb2/common/sha2.h#L69)

```c
void sha224(uint8_t *out, const uint8_t *in, size_t inlen);
```

All-in-one sha224 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha256_inc_init"></a>

### `sha256_inc_init`

`function` | [lb2/common/sha2.h:76](../../lb2/common/sha2.h#L76)

```c
void sha256_inc_init(sha256ctx *state);
```

Initialize the incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha256ctx *` |  |  |

---

<a id="sha256_inc_ctx_clone"></a>

### `sha256_inc_ctx_clone`

`function` | [lb2/common/sha2.h:81](../../lb2/common/sha2.h#L81)

```c
void sha256_inc_ctx_clone(sha256ctx *stateout, const sha256ctx *statein);
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha256ctx *` |  |  |
| `statein` | `sha256ctx *` |  |  |

---

<a id="sha256_inc_blocks"></a>

### `sha256_inc_blocks`

`function` | [lb2/common/sha2.h:86](../../lb2/common/sha2.h#L86)

```c
void sha256_inc_blocks(sha256ctx *state, const uint8_t *in, size_t inblocks);
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha256ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

---

<a id="sha256_inc_finalize"></a>

### `sha256_inc_finalize`

`function` | [lb2/common/sha2.h:93](../../lb2/common/sha2.h#L93)

```c
void sha256_inc_finalize(uint8_t *out, sha256ctx *state, const uint8_t *in, size_t inlen);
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

---

<a id="sha256_inc_ctx_release"></a>

### `sha256_inc_ctx_release`

`function` | [lb2/common/sha2.h:98](../../lb2/common/sha2.h#L98)

```c
void sha256_inc_ctx_release(sha256ctx *state);
```

Destroy the state.

Make sure to use this, as this API may not always be stack-based.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha256ctx *` |  |  |

---

<a id="sha256"></a>

### `sha256`

`function` | [lb2/common/sha2.h:103](../../lb2/common/sha2.h#L103)

```c
void sha256(uint8_t *out, const uint8_t *in, size_t inlen);
```

All-in-one sha256 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha384_inc_init"></a>

### `sha384_inc_init`

`function` | [lb2/common/sha2.h:110](../../lb2/common/sha2.h#L110)

```c
void sha384_inc_init(sha384ctx *state);
```

Initialize the incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha384ctx *` |  |  |

---

<a id="sha384_inc_ctx_clone"></a>

### `sha384_inc_ctx_clone`

`function` | [lb2/common/sha2.h:115](../../lb2/common/sha2.h#L115)

```c
void sha384_inc_ctx_clone(sha384ctx *stateout, const sha384ctx *statein);
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha384ctx *` |  |  |
| `statein` | `sha384ctx *` |  |  |

---

<a id="sha384_inc_blocks"></a>

### `sha384_inc_blocks`

`function` | [lb2/common/sha2.h:120](../../lb2/common/sha2.h#L120)

```c
void sha384_inc_blocks(sha384ctx *state, const uint8_t *in, size_t inblocks);
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha384ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

---

<a id="sha384_inc_finalize"></a>

### `sha384_inc_finalize`

`function` | [lb2/common/sha2.h:127](../../lb2/common/sha2.h#L127)

```c
void sha384_inc_finalize(uint8_t *out, sha384ctx *state, const uint8_t *in, size_t inlen);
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

---

<a id="sha384_inc_ctx_release"></a>

### `sha384_inc_ctx_release`

`function` | [lb2/common/sha2.h:132](../../lb2/common/sha2.h#L132)

```c
void sha384_inc_ctx_release(sha384ctx *state);
```

Destroy the state.

Make sure to use this if not calling finalize, as this API may not always be stack-based.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha384ctx *` |  |  |

---

<a id="sha384"></a>

### `sha384`

`function` | [lb2/common/sha2.h:137](../../lb2/common/sha2.h#L137)

```c
void sha384(uint8_t *out, const uint8_t *in, size_t inlen);
```

All-in-one sha384 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

<a id="sha512_inc_init"></a>

### `sha512_inc_init`

`function` | [lb2/common/sha2.h:144](../../lb2/common/sha2.h#L144)

```c
void sha512_inc_init(sha512ctx *state);
```

Initialize the incremental hashing API

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha512ctx *` |  |  |

---

<a id="sha512_inc_ctx_clone"></a>

### `sha512_inc_ctx_clone`

`function` | [lb2/common/sha2.h:149](../../lb2/common/sha2.h#L149)

```c
void sha512_inc_ctx_clone(sha512ctx *stateout, const sha512ctx *statein);
```

Copy the hashing state

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `stateout` | `sha512ctx *` |  |  |
| `statein` | `sha512ctx *` |  |  |

---

<a id="sha512_inc_blocks"></a>

### `sha512_inc_blocks`

`function` | [lb2/common/sha2.h:154](../../lb2/common/sha2.h#L154)

```c
void sha512_inc_blocks(sha512ctx *state, const uint8_t *in, size_t inblocks);
```

Absorb blocks

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha512ctx *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inblocks` | `size_t` |  |  |

---

<a id="sha512_inc_finalize"></a>

### `sha512_inc_finalize`

`function` | [lb2/common/sha2.h:161](../../lb2/common/sha2.h#L161)

```c
void sha512_inc_finalize(uint8_t *out, sha512ctx *state, const uint8_t *in, size_t inlen);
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

---

<a id="sha512_inc_ctx_release"></a>

### `sha512_inc_ctx_release`

`function` | [lb2/common/sha2.h:166](../../lb2/common/sha2.h#L166)

```c
void sha512_inc_ctx_release(sha512ctx *state);
```

Destroy the state.

Make sure to use this if not calling finalize, as this API may not always be stack-based.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `sha512ctx *` |  |  |

---

<a id="sha512"></a>

### `sha512`

`function` | [lb2/common/sha2.h:171](../../lb2/common/sha2.h#L171)

```c
void sha512(uint8_t *out, const uint8_t *in, size_t inlen);
```

All-in-one sha512 function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `in` | `uint8_t *` |  |  |
| `inlen` | `size_t` |  |  |

---

## Macros

<a id="pqc_sha256ctx_bytes"></a>

### `PQC_SHA256CTX_BYTES`

`macro` | [lb2/common/sha2.h:11](../../lb2/common/sha2.h#L11)

```c
#define PQC_SHA256CTX_BYTES
```

---

<a id="pqc_sha512ctx_bytes"></a>

### `PQC_SHA512CTX_BYTES`

`macro` | [lb2/common/sha2.h:22](../../lb2/common/sha2.h#L22)

```c
#define PQC_SHA512CTX_BYTES
```

---
