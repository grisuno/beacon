# `lb2/mlkem/polyvec.c`

> Source: [lb2/mlkem/polyvec.c:1](../../lb2/mlkem/polyvec.c#L1) | language `c` | coverage 90.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_polyvec_compress`](#pqclean_mlkem768_clean_polyvec_compress), [`PQCLEAN_MLKEM768_CLEAN_polyvec_decompress`](#pqclean_mlkem768_clean_polyvec_decompress), [`PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes`](#pqclean_mlkem768_clean_polyvec_tobytes), [`PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes`](#pqclean_mlkem768_clean_polyvec_frombytes), [`PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`](#pqclean_mlkem768_clean_polyvec_ntt), [`PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont`](#pqclean_mlkem768_clean_polyvec_invntt_tomont), [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery), [`PQCLEAN_MLKEM768_CLEAN_polyvec_reduce`](#pqclean_mlkem768_clean_polyvec_reduce), [`PQCLEAN_MLKEM768_CLEAN_polyvec_add`](#pqclean_mlkem768_clean_polyvec_add)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(["PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes"])
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_tobytes["poly.PQCLEAN_MLKEM768_CLEAN_poly_tobytes"]
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(["PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes"])
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_frombytes["poly.PQCLEAN_MLKEM768_CLEAN_poly_frombytes"]
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(["PQCLEAN_MLKEM768_CLEAN_polyvec_ntt"])
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_ntt["poly.PQCLEAN_MLKEM768_CLEAN_poly_ntt"]
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(["PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont"])
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont["poly.PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont"]
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(["PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery"])
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_add["poly.PQCLEAN_MLKEM768_CLEAN_poly_add"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery["poly.PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_reduce["poly.PQCLEAN_MLKEM768_CLEAN_poly_reduce"]
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(["PQCLEAN_MLKEM768_CLEAN_polyvec_reduce"])
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_add(["PQCLEAN_MLKEM768_CLEAN_polyvec_add"])
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_tobytes
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_frombytes
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_ntt -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_ntt
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_add
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_reduce
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_reduce -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_reduce
    n_lb2_mlkem_polyvec_c__PQCLEAN_MLKEM768_CLEAN_polyvec_add -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_add
```

## Functions

<a id="pqclean_mlkem768_clean_polyvec_compress"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_compress`

`function` | [lb2/mlkem/polyvec.c:15](../../lb2/mlkem/polyvec.c#L15)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_compress

Description: Compress and serialize vector of polynomials

Arguments:   - uint8_t *r: pointer to output byte array
                           (needs space for KYBER_POLYVECCOMPRESSEDBYTES)
             - const polyvec *a: pointer to input vector of polynomials
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYVECCOMPRESSEDBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `polyvec *` |  |  |

---

<a id="pqclean_mlkem768_clean_polyvec_decompress"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress`

`function` | [lb2/mlkem/polyvec.c:54](../../lb2/mlkem/polyvec.c#L54)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_decompress

Description: De-serialize and decompress vector of polynomials;
             approximate inverse of PQCLEAN_MLKEM768_CLEAN_polyvec_compress

Arguments:   - polyvec *r:       pointer to output vector of polynomials
             - const uint8_t *a: pointer to input byte array
                                 (of length KYBER_POLYVECCOMPRESSEDBYTES)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |
| `KYBER_POLYVECCOMPRESSEDBYTES` | `uint8_t a[ ]` |  |  |

---

<a id="pqclean_mlkem768_clean_polyvec_tobytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes`

`function` | [lb2/mlkem/polyvec.c:82](../../lb2/mlkem/polyvec.c#L82)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes

Description: Serialize vector of polynomials

Arguments:   - uint8_t *r: pointer to output byte array
                           (needs space for KYBER_POLYVECBYTES)
             - const polyvec *a: pointer to input vector of polynomials
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYVECBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `polyvec *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_tobytes`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_tobytes)

---

<a id="pqclean_mlkem768_clean_polyvec_frombytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes`

`function` | [lb2/mlkem/polyvec.c:99](../../lb2/mlkem/polyvec.c#L99)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes

Description: De-serialize vector of polynomials;
             inverse of PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes

Arguments:   - uint8_t *r:       pointer to output byte array
             - const polyvec *a: pointer to input vector of polynomials
                                 (of length KYBER_POLYVECBYTES)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |
| `KYBER_POLYVECBYTES` | `uint8_t a[ ]` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_frombytes`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_frombytes)

---

<a id="pqclean_mlkem768_clean_polyvec_ntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`

`function` | [lb2/mlkem/polyvec.c:113](../../lb2/mlkem/polyvec.c#L113)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_ntt

Description: Apply forward NTT to all elements of a vector of polynomials

Arguments:   - polyvec *r: pointer to in/output vector of polynomials
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_ntt`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_ntt)

---

<a id="pqclean_mlkem768_clean_polyvec_invntt_tomont"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont`

`function` | [lb2/mlkem/polyvec.c:128](../../lb2/mlkem/polyvec.c#L128)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont

Description: Apply inverse NTT to all elements of a vector of polynomials
             and multiply by Montgomery factor 2^16

Arguments:   - polyvec *r: pointer to in/output vector of polynomials
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_invntt_tomont)

---

<a id="pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`

`function` | [lb2/mlkem/polyvec.c:145](../../lb2/mlkem/polyvec.c#L145)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery

Description: Multiply elements of a and b in NTT domain, accumulate into r,
             and multiply by 2^-16.

Arguments: - poly *r: pointer to output polynomial
           - const polyvec *a: pointer to first input vector of polynomials
           - const polyvec *b: pointer to second input vector of polynomials
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `polyvec *` |  |  |
| `b` | `polyvec *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_add`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_add), [`PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_basemul_montgomery), [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_reduce)

---

<a id="pqclean_mlkem768_clean_polyvec_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce`

`function` | [lb2/mlkem/polyvec.c:167](../../lb2/mlkem/polyvec.c#L167)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_reduce

Description: Applies Barrett reduction to each coefficient
             of each element of a vector of polynomials;
             for details of the Barrett reduction see comments in reduce.c

Arguments:   - polyvec *r: pointer to input/output polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_reduce)

---

<a id="pqclean_mlkem768_clean_polyvec_add"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_add`

`function` | [lb2/mlkem/polyvec.c:183](../../lb2/mlkem/polyvec.c#L183)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_add

Description: Add vectors of polynomials

Arguments: - polyvec *r: pointer to output vector of polynomials
           - const polyvec *a: pointer to first input vector of polynomials
           - const polyvec *b: pointer to second input vector of polynomials
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |
| `a` | `polyvec *` |  |  |
| `b` | `polyvec *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_add`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_add)

---
