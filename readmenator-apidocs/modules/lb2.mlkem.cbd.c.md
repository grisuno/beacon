# `lb2/mlkem/cbd.c`

> Source: [lb2/mlkem/cbd.c:1](../../lb2/mlkem/cbd.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1`](#pqclean_mlkem768_clean_poly_cbd_eta1), [`PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2`](#pqclean_mlkem768_clean_poly_cbd_eta2)

## Functions

<a id="pqclean_mlkem768_clean_poly_cbd_eta1"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1`

`function` | [lb2/mlkem/cbd.c:77](../../lb2/mlkem/cbd.c#L77)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4])
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_N` | `uint8_t buf[KYBER_ETA1 * / 4]` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_cbd_eta2"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2`

`function` | [lb2/mlkem/cbd.c:81](../../lb2/mlkem/cbd.c#L81)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4])
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_N` | `uint8_t buf[KYBER_ETA2 * / 4]` |  |  |

---
