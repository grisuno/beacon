# `lb2/mlkem/poly.h`

> Source: [lb2/mlkem/poly.h:1](../../lb2/mlkem/poly.h#L1) | language `h` | coverage 5.9% | [API index](../index.md)

## Contents

- **Structs:** [`poly`](#poly)
- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_poly_compress`](#pqclean_mlkem768_clean_poly_compress), [`PQCLEAN_MLKEM768_CLEAN_poly_decompress`](#pqclean_mlkem768_clean_poly_decompress), [`PQCLEAN_MLKEM768_CLEAN_poly_tobytes`](#pqclean_mlkem768_clean_poly_tobytes), [`PQCLEAN_MLKEM768_CLEAN_poly_frombytes`](#pqclean_mlkem768_clean_poly_frombytes), [`PQCLEAN_MLKEM768_CLEAN_poly_frommsg`](#pqclean_mlkem768_clean_poly_frommsg), [`PQCLEAN_MLKEM768_CLEAN_poly_tomsg`](#pqclean_mlkem768_clean_poly_tomsg), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`](#pqclean_mlkem768_clean_poly_getnoise_eta1), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2`](#pqclean_mlkem768_clean_poly_getnoise_eta2), [`PQCLEAN_MLKEM768_CLEAN_poly_ntt`](#pqclean_mlkem768_clean_poly_ntt), [`PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`](#pqclean_mlkem768_clean_poly_invntt_tomont), [`PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery`](#pqclean_mlkem768_clean_poly_basemul_montgomery), [`PQCLEAN_MLKEM768_CLEAN_poly_tomont`](#pqclean_mlkem768_clean_poly_tomont), [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](#pqclean_mlkem768_clean_poly_reduce), [`PQCLEAN_MLKEM768_CLEAN_poly_add`](#pqclean_mlkem768_clean_poly_add), [`PQCLEAN_MLKEM768_CLEAN_poly_sub`](#pqclean_mlkem768_clean_poly_sub)

## Structs

<a id="poly"></a>

### `poly`

`struct` | [lb2/mlkem/poly.h:10](../../lb2/mlkem/poly.h#L10)

```c
typedef struct
```

Elements of R_q = Z_q[X]/(X^n + 1).

Represents polynomial coeffs[0] + X*coeffs[1] + X^2*coeffs[2] + ... + X^{n-1}*coeffs[n-1]

---

## Functions

<a id="pqclean_mlkem768_clean_poly_compress"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_compress`

`function` | [lb2/mlkem/poly.h:14](../../lb2/mlkem/poly.h#L14)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYCOMPRESSEDBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `poly *` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_decompress"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_decompress`

`function` | [lb2/mlkem/poly.h:15](../../lb2/mlkem/poly.h#L15)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_POLYCOMPRESSEDBYTES` | `uint8_t a[ ]` |  |  |

---

<a id="pqclean_mlkem768_clean_poly_tobytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_tobytes`

`function` | [lb2/mlkem/poly.h:17](../../lb2/mlkem/poly.h#L17)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_tobytes)

---

<a id="pqclean_mlkem768_clean_poly_frombytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_frombytes`

`function` | [lb2/mlkem/poly.h:18](../../lb2/mlkem/poly.h#L18)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_POLYBYTES` | `uint8_t a[ ]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_frombytes)

---

<a id="pqclean_mlkem768_clean_poly_frommsg"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_frommsg`

`function` | [lb2/mlkem/poly.h:20](../../lb2/mlkem/poly.h#L20)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_INDCPA_MSGBYTES` | `uint8_t msg[ ]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc)

---

<a id="pqclean_mlkem768_clean_poly_tomsg"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_tomsg`

`function` | [lb2/mlkem/poly.h:21](../../lb2/mlkem/poly.h#L21)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_MSGBYTES` | `uint8_t msg[ ]` |  |  |
| `a` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_dec)

---

<a id="pqclean_mlkem768_clean_poly_getnoise_eta1"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`

`function` | [lb2/mlkem/poly.h:23](../../lb2/mlkem/poly.h#L23)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_SYMBYTES` | `uint8_t seed[ ]` |  |  |
| `nonce` | `uint8_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_keypair_derand)

---

<a id="pqclean_mlkem768_clean_poly_getnoise_eta2"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2`

`function` | [lb2/mlkem/poly.h:25](../../lb2/mlkem/poly.h#L25)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `KYBER_SYMBYTES` | `uint8_t seed[ ]` |  |  |
| `nonce` | `uint8_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc)

---

<a id="pqclean_mlkem768_clean_poly_ntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_ntt`

`function` | [lb2/mlkem/poly.h:27](../../lb2/mlkem/poly.h#L27)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_ntt)

---

<a id="pqclean_mlkem768_clean_poly_invntt_tomont"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`

`function` | [lb2/mlkem/poly.h:28](../../lb2/mlkem/poly.h#L28)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_dec), [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_invntt_tomont)

---

<a id="pqclean_mlkem768_clean_poly_basemul_montgomery"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery`

`function` | [lb2/mlkem/poly.h:29](../../lb2/mlkem/poly.h#L29)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `poly *` |  |  |
| `b` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery)

---

<a id="pqclean_mlkem768_clean_poly_tomont"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_tomont`

`function` | [lb2/mlkem/poly.h:30](../../lb2/mlkem/poly.h#L30)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_keypair_derand)

---

<a id="pqclean_mlkem768_clean_poly_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_reduce`

`function` | [lb2/mlkem/poly.h:32](../../lb2/mlkem/poly.h#L32)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_dec), [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery), [`PQCLEAN_MLKEM768_CLEAN_polyvec_reduce`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_reduce)

---

<a id="pqclean_mlkem768_clean_poly_add"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_add`

`function` | [lb2/mlkem/poly.h:34](../../lb2/mlkem/poly.h#L34)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `poly *` |  |  |
| `b` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_polyvec_add`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_add), [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](lb2.mlkem.polyvec.c.md#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery)

---

<a id="pqclean_mlkem768_clean_poly_sub"></a>

### `PQCLEAN_MLKEM768_CLEAN_poly_sub`

`function` | [lb2/mlkem/poly.h:35](../../lb2/mlkem/poly.h#L35)

```c
void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `poly *` |  |  |
| `b` | `poly *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_dec)

---
