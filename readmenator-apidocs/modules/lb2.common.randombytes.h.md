# `lb2/common/randombytes.h`

> Source: [lb2/common/randombytes.h:1](../../lb2/common/randombytes.h#L1) | language `h` | coverage 66.7% | [API index](../index.md)

## Contents

- **Functions:** [`randombytes`](#randombytes)
- **Macros:** [`randombytes`](#randombytes)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_common_randombytes_h__randombytes_21(["randombytes"])
    n_lb2_common_randombytes_h__randombytes(["randombytes"])
    n_lb2_common_randombytes_h__randombytes_21 --> n_lb2_common_randombytes_h__randombytes
```

## Functions

<a id="randombytes"></a>

### `randombytes`

`function` | [lb2/common/randombytes.h:21](../../lb2/common/randombytes.h#L21)

```c
int randombytes(uint8_t *output, size_t n);
```

Write `n` bytes of high quality random bytes to `buf`  define randombytes     PQCLEAN_randombytes

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `uint8_t *` |  |  |
| `n` | `size_t` |  |  |

**Returns:** `int`

*Calls:* [`randombytes`](#randombytes)

---

## Macros

<a id="randombytes"></a>

### `randombytes`

`macro` | [lb2/common/randombytes.h:20](../../lb2/common/randombytes.h#L20)

```c
#define randombytes
```

Write `n` bytes of high quality random bytes to `buf`

*Called by:* [`randombytes`](#randombytes), [`lb2_client_init`](lb2.lb2.c.md#lb2_client_init), [`lb2_random_counter`](lb2.lb2.c.md#lb2_random_counter), [`lb2_server_identity_generate`](lb2.lb2.c.md#lb2_server_identity_generate), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_enc), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_keypair)

---
