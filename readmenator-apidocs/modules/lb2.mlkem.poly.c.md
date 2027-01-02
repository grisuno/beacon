# `lb2/mlkem/poly.c`

> Source: [lb2/mlkem/poly.c:1](../../lb2/mlkem/poly.c#L1) | language `c` | coverage 93.8% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_poly_compress`](#pqclean_mlkem768_clean_poly_compress), [`PQCLEAN_MLKEM768_CLEAN_poly_decompress`](#pqclean_mlkem768_clean_poly_decompress), [`PQCLEAN_MLKEM768_CLEAN_poly_tobytes`](#pqclean_mlkem768_clean_poly_tobytes), [`PQCLEAN_MLKEM768_CLEAN_poly_frombytes`](#pqclean_mlkem768_clean_poly_frombytes), [`PQCLEAN_MLKEM768_CLEAN_poly_frommsg`](#pqclean_mlkem768_clean_poly_frommsg), [`PQCLEAN_MLKEM768_CLEAN_poly_tomsg`](#pqclean_mlkem768_clean_poly_tomsg), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`](#pqclean_mlkem768_clean_poly_getnoise_eta1), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2`](#pqclean_mlkem768_clean_poly_getnoise_eta2), [`PQCLEAN_MLKEM768_CLEAN_poly_ntt`](#pqclean_mlkem768_clean_poly_ntt), [`PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`](#pqclean_mlkem768_clean_poly_invntt_tomont), [`PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery`](#pqclean_mlkem768_clean_poly_basemul_montgomery), [`PQCLEAN_MLKEM768_CLEAN_poly_tomont`](#pqclean_mlkem768_clean_poly_tomont), [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](#pqclean_mlkem768_clean_poly_reduce), [`PQCLEAN_MLKEM768_CLEAN_poly_add`](#pqclean_mlkem768_clean_poly_add), [`PQCLEAN_MLKEM768_CLEAN_poly_sub`](#pqclean_mlkem768_clean_poly_sub)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_ntt(["PQCLEAN_MLKEM768_CLEAN_poly_ntt"])
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_reduce(["PQCLEAN_MLKEM768_CLEAN_poly_reduce"])
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_frommsg(["PQCLEAN_MLKEM768_CLEAN_poly_frommsg"])
    n_lb2_mlkem_verify_h__PQCLEAN_MLKEM768_CLEAN_cmov_int16["verify.PQCLEAN_MLKEM768_CLEAN_cmov_int16"]
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(["PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1"])
    n_lb2_mlkem_cbd_h__PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1["cbd.PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1"]
    n_lb2_mlkem_symmetric_h__prf["symmetric.prf"]
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(["PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2"])
    n_lb2_mlkem_cbd_h__PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2["cbd.PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2"]
    n_lb2_mlkem_ntt_h__PQCLEAN_MLKEM768_CLEAN_ntt["ntt.PQCLEAN_MLKEM768_CLEAN_ntt"]
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(["PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont"])
    n_lb2_mlkem_ntt_h__PQCLEAN_MLKEM768_CLEAN_invntt["ntt.PQCLEAN_MLKEM768_CLEAN_invntt"]
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(["PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery"])
    n_lb2_mlkem_ntt_h__PQCLEAN_MLKEM768_CLEAN_basemul["ntt.PQCLEAN_MLKEM768_CLEAN_basemul"]
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_tomont(["PQCLEAN_MLKEM768_CLEAN_poly_tomont"])
    n_lb2_mlkem_reduce_h__PQCLEAN_MLKEM768_CLEAN_montgomery_reduce["reduce.PQCLEAN_MLKEM768_CLEAN_montgomery_reduce"]
    n_lb2_mlkem_reduce_h__PQCLEAN_MLKEM768_CLEAN_barrett_reduce["reduce.PQCLEAN_MLKEM768_CLEAN_barrett_reduce"]
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_ntt --> n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_reduce
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_frommsg -.-> n_lb2_mlkem_verify_h__PQCLEAN_MLKEM768_CLEAN_cmov_int16
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1 -.-> n_lb2_mlkem_cbd_h__PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1 -.-> n_lb2_mlkem_symmetric_h__prf
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2 -.-> n_lb2_mlkem_cbd_h__PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2 -.-> n_lb2_mlkem_symmetric_h__prf
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_ntt -.-> n_lb2_mlkem_ntt_h__PQCLEAN_MLKEM768_CLEAN_ntt
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont -.-> n_lb2_mlkem_ntt_h__PQCLEAN_MLKEM768_CLEAN_invntt
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery -.-> n_lb2_mlkem_ntt_h__PQCLEAN_MLKEM768_CLEAN_basemul
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_tomont -.-> n_lb2_mlkem_reduce_h__PQCLEAN_MLKEM768_CLEAN_montgomery_reduce
    n_lb2_mlkem_poly_c__PQCLEAN_MLKEM768_CLEAN_poly_reduce -.-> n_lb2_mlkem_reduce_h__PQCLEAN_MLKEM768_CLEAN_barrett_reduce
```

## Functions

<a id="pqclean_mlkem768_clean_poly_compress"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_compress`

`function` | [lb2/mlkem/poly.c:19](../../lb2/mlkem/poly.c#L19)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_compress

Description: Compression and subsequent serialization of a polynomial

Arguments:   - uint8_t *r: pointer to output byte array
                           (of length KYBER_POLYCOMPRESSEDBYTES)
             - const poly *a: pointer to input polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYCOMPRESSEDBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `poly *` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_decompress"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_decompress`

`function` | [lb2/mlkem/poly.c:57](../../lb2/mlkem/poly.c#L57)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_decompress

Description: De-serialization and subsequent decompression of a polynomial;
             approximate inverse of PQCLEAN_MLKEM768_CLEAN_poly_compress

Arguments:   - poly *r: pointer to output polynomial
             - const uint8_t *a: pointer to input byte array
                                 (of length KYBER_POLYCOMPRESSEDBYTES bytes)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_POLYCOMPRESSEDBYTES` | `uint8_t a[ ]` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_tobytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_tobytes`

`function` | [lb2/mlkem/poly.c:76](../../lb2/mlkem/poly.c#L76)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_tobytes

Description: Serialization of a polynomial

Arguments:   - uint8_t *r: pointer to output byte array
                           (needs space for KYBER_POLYBYTES bytes)
             - const poly *a: pointer to input polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `poly *` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_frombytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_frombytes`

`function` | [lb2/mlkem/poly.c:102](../../lb2/mlkem/poly.c#L102)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_frombytes

Description: De-serialization of a polynomial;
             inverse of PQCLEAN_MLKEM768_CLEAN_poly_tobytes

Arguments:   - poly *r: pointer to output polynomial
             - const uint8_t *a: pointer to input byte array
                                 (of KYBER_POLYBYTES bytes)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_POLYBYTES` | `uint8_t a[ ]` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_frommsg"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_frommsg`

`function` | [lb2/mlkem/poly.c:118](../../lb2/mlkem/poly.c#L118)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_frommsg

Description: Convert 32-byte message to polynomial

Arguments:   - poly *r: pointer to output polynomial
             - const uint8_t *msg: pointer to input message
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_INDCPA_MSGBYTES` | `uint8_t msg[ ]` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_cmov_int16`](lb2.mlkem.verify.h.md#pqclean_mlkem768_clean_cmov_int16)

---

<a id="pqclean_mlkem768_clean_poly_tomsg"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_tomsg`

`function` | [lb2/mlkem/poly.c:137](../../lb2/mlkem/poly.c#L137)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomsg

Description: Convert polynomial to 32-byte message

Arguments:   - uint8_t *msg: pointer to output message
             - const poly *a: pointer to input polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_MSGBYTES` | `uint8_t msg[ ]` |  |  |
| `a` | `poly *` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_getnoise_eta1"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`

`function` | [lb2/mlkem/poly.c:169](../../lb2/mlkem/poly.c#L169)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1

Description: Sample a polynomial deterministically from a seed and a nonce,
             with output polynomial close to centered binomial distribution
             with parameter KYBER_ETA1

Arguments:   - poly *r: pointer to output polynomial
             - const uint8_t *seed: pointer to input seed
                                    (of length KYBER_SYMBYTES bytes)
             - uint8_t nonce: one-byte input nonce
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_SYMBYTES` | `uint8_t seed[ ]` |  |  |
| `nonce` | `uint8_t` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1`](lb2.mlkem.cbd.h.md#pqclean_mlkem768_clean_poly_cbd_eta1), [`prf`](lb2.mlkem.symmetric.h.md#prf)

---

<a id="pqclean_mlkem768_clean_poly_getnoise_eta2"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2`

`function` | [lb2/mlkem/poly.c:187](../../lb2/mlkem/poly.c#L187)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2

Description: Sample a polynomial deterministically from a seed and a nonce,
             with output polynomial close to centered binomial distribution
             with parameter KYBER_ETA2

Arguments:   - poly *r: pointer to output polynomial
             - const uint8_t *seed: pointer to input seed
                                    (of length KYBER_SYMBYTES bytes)
             - uint8_t nonce: one-byte input nonce
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_SYMBYTES` | `uint8_t seed[ ]` |  |  |
| `nonce` | `uint8_t` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2`](lb2.mlkem.cbd.h.md#pqclean_mlkem768_clean_poly_cbd_eta2), [`prf`](lb2.mlkem.symmetric.h.md#prf)

---

<a id="pqclean_mlkem768_clean_poly_ntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_ntt`

`function` | [lb2/mlkem/poly.c:203](../../lb2/mlkem/poly.c#L203)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_ntt

Description: Computes negacyclic number-theoretic transform (NTT) of
             a polynomial in place;
             inputs assumed to be in normal order, output in bitreversed order

Arguments:   - uint16_t *r: pointer to in/output polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_ntt`](lb2.mlkem.ntt.h.md#pqclean_mlkem768_clean_ntt), [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](#pqclean_mlkem768_clean_poly_reduce)

---

<a id="pqclean_mlkem768_clean_poly_invntt_tomont"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`

`function` | [lb2/mlkem/poly.c:217](../../lb2/mlkem/poly.c#L217)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont

Description: Computes inverse of negacyclic number-theoretic transform (NTT)
             of a polynomial in place;
             inputs assumed to be in bitreversed order, output in normal order

Arguments:   - uint16_t *a: pointer to in/output polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_invntt`](lb2.mlkem.ntt.h.md#pqclean_mlkem768_clean_invntt)

---

<a id="pqclean_mlkem768_clean_poly_basemul_montgomery"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery`

`function` | [lb2/mlkem/poly.c:230](../../lb2/mlkem/poly.c#L230)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery

Description: Multiplication of two polynomials in NTT domain

Arguments:   - poly *r: pointer to output polynomial
             - const poly *a: pointer to first input polynomial
             - const poly *b: pointer to second input polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `poly *` |  |  |
| `b` | `poly *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_basemul`](lb2.mlkem.ntt.h.md#pqclean_mlkem768_clean_basemul)

---

<a id="pqclean_mlkem768_clean_poly_tomont"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_tomont`

`function` | [lb2/mlkem/poly.c:246](../../lb2/mlkem/poly.c#L246)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_tomont

Description: Inplace conversion of all coefficients of a polynomial
             from normal domain to Montgomery domain

Arguments:   - poly *r: pointer to input/output polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_montgomery_reduce`](lb2.mlkem.reduce.h.md#pqclean_mlkem768_clean_montgomery_reduce)

---

<a id="pqclean_mlkem768_clean_poly_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_reduce`

`function` | [lb2/mlkem/poly.c:262](../../lb2/mlkem/poly.c#L262)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_reduce

Description: Applies Barrett reduction to all coefficients of a polynomial
             for details of the Barrett reduction see comments in reduce.c

Arguments:   - poly *r: pointer to input/output polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_barrett_reduce`](lb2.mlkem.reduce.h.md#pqclean_mlkem768_clean_barrett_reduce)

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_ntt`](#pqclean_mlkem768_clean_poly_ntt)

---

<a id="pqclean_mlkem768_clean_poly_add"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_add`

`function` | [lb2/mlkem/poly.c:278](../../lb2/mlkem/poly.c#L278)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_add

Description: Add two polynomials; no modular reduction is performed

Arguments: - poly *r: pointer to output polynomial
           - const poly *a: pointer to first input polynomial
           - const poly *b: pointer to second input polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `poly *` |  |  |
| `b` | `poly *` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_sub"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_sub`

`function` | [lb2/mlkem/poly.c:294](../../lb2/mlkem/poly.c#L294)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_poly_sub

Description: Subtract two polynomials; no modular reduction is performed

Arguments: - poly *r:       pointer to output polynomial
           - const poly *a: pointer to first input polynomial
           - const poly *b: pointer to second input polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `poly *` |  |  |
| `b` | `poly *` |  |  |

---
