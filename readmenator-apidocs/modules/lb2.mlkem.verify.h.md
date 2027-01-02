# `lb2/mlkem/verify.h`

> Source: [lb2/mlkem/verify.h:1](../../lb2/mlkem/verify.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_verify`](#pqclean_mlkem768_clean_verify), [`PQCLEAN_MLKEM768_CLEAN_cmov`](#pqclean_mlkem768_clean_cmov), [`PQCLEAN_MLKEM768_CLEAN_cmov_int16`](#pqclean_mlkem768_clean_cmov_int16)

## Functions

<a id="pqclean_mlkem768_clean_verify"></a>

### `PQCLEAN_MLKEM768_CLEAN_verify`

`function` | [lb2/mlkem/verify.h:7](../../lb2/mlkem/verify.h#L7)

```c
int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `uint8_t *` |  |  |
| `b` | `uint8_t *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_dec)

---

<a id="pqclean_mlkem768_clean_cmov"></a>

### `PQCLEAN_MLKEM768_CLEAN_cmov`

`function` | [lb2/mlkem/verify.h:9](../../lb2/mlkem/verify.h#L9)

```c
void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `uint8_t *` |  |  |
| `x` | `uint8_t *` |  |  |
| `len` | `size_t` |  |  |
| `b` | `uint8_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_dec)

---

<a id="pqclean_mlkem768_clean_cmov_int16"></a>

### `PQCLEAN_MLKEM768_CLEAN_cmov_int16`

`function` | [lb2/mlkem/verify.h:11](../../lb2/mlkem/verify.h#L11)

```c
void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t *` |  |  |
| `v` | `int16_t` |  |  |
| `b` | `uint16_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_frommsg`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_frommsg)

---
