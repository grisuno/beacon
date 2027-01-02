# `lb2/mlkem/cbd.h`

> Source: [lb2/mlkem/cbd.h:1](../../lb2/mlkem/cbd.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1`](#pqclean_mlkem768_clean_poly_cbd_eta1), [`PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2`](#pqclean_mlkem768_clean_poly_cbd_eta2)

## Functions

<a id="pqclean_mlkem768_clean_poly_cbd_eta1"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1`

`function` | [lb2/mlkem/cbd.h:7](../../lb2/mlkem/cbd.h#L7)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_N` | `uint8_t buf[KYBER_ETA1 * / 4]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_getnoise_eta1)

---

<a id="pqclean_mlkem768_clean_poly_cbd_eta2"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2`

`function` | [lb2/mlkem/cbd.h:9](../../lb2/mlkem/cbd.h#L9)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_N` | `uint8_t buf[KYBER_ETA2 * / 4]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_getnoise_eta2)

---
