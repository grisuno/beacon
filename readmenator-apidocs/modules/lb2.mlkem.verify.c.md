# `lb2/mlkem/verify.c`

> Source: [lb2/mlkem/verify.c:1](../../lb2/mlkem/verify.c#L1) | language `c` | coverage 75.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_verify`](#pqclean_mlkem768_clean_verify), [`PQCLEAN_MLKEM768_CLEAN_cmov`](#pqclean_mlkem768_clean_cmov), [`PQCLEAN_MLKEM768_CLEAN_cmov_int16`](#pqclean_mlkem768_clean_cmov_int16)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_mlkem_verify_c__PQCLEAN_MLKEM768_CLEAN_cmov(["PQCLEAN_MLKEM768_CLEAN_cmov"])
    n_lb2_common_compat_h__PQCLEAN_PREVENT_BRANCH_HACK["compat.PQCLEAN_PREVENT_BRANCH_HACK"]
    n_lb2_mlkem_verify_c__PQCLEAN_MLKEM768_CLEAN_cmov -.-> n_lb2_common_compat_h__PQCLEAN_PREVENT_BRANCH_HACK
```

## Functions

<a id="pqclean_mlkem768_clean_verify"></a>

### `PQCLEAN_MLKEM768_CLEAN_verify`

`function` | [lb2/mlkem/verify.c:17](../../lb2/mlkem/verify.c#L17)

```c
int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_verify

Description: Compare two arrays for equality in constant time.

Arguments:   const uint8_t *a: pointer to first byte array
             const uint8_t *b: pointer to second byte array
             size_t len:       length of the byte arrays

Returns 0 if the byte arrays are equal, 1 otherwise
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `uint8_t *` |  |  |
| `b` | `uint8_t *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

---

<a id="pqclean_mlkem768_clean_cmov"></a>

### `PQCLEAN_MLKEM768_CLEAN_cmov`

`function` | [lb2/mlkem/verify.c:41](../../lb2/mlkem/verify.c#L41)

```c
void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_cmov

Description: Copy len bytes from x to r if b is 1;
             don't modify x if b is 0. Requires b to be in {0,1};
             assumes two's complement representation of negative integers.
             Runs in constant time.

Arguments:   uint8_t *r:       pointer to output byte array
             const uint8_t *x: pointer to input byte array
             size_t len:       Amount of bytes to be copied
             uint8_t b:        Condition bit; has to be in {0,1}
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `uint8_t *` |  |  |
| `x` | `uint8_t *` |  |  |
| `len` | `size_t` |  |  |
| `b` | `uint8_t` |  |  |

*Calls:* [`PQCLEAN_PREVENT_BRANCH_HACK`](lb2.common.compat.h.md#pqclean_prevent_branch_hack)

---

<a id="pqclean_mlkem768_clean_cmov_int16"></a>

### `PQCLEAN_MLKEM768_CLEAN_cmov_int16`

`function` | [lb2/mlkem/verify.c:64](../../lb2/mlkem/verify.c#L64)

```c
void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_cmov_int16

Description: Copy input v to *r if b is 1, don't modify *r if b is 0.
             Requires b to be in {0,1};
             Runs in constant time.

Arguments:   int16_t *r:       pointer to output int16_t
             int16_t v:        input int16_t
             uint8_t b:        Condition bit; has to be in {0,1}
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t *` |  |  |
| `v` | `int16_t` |  |  |
| `b` | `uint16_t` |  |  |

---
