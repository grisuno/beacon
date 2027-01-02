# `lb2/mlkem/polyvec.h`

> Source: [lb2/mlkem/polyvec.h:1](../../lb2/mlkem/polyvec.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`polyvec`](#polyvec)
- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_polyvec_compress`](#pqclean_mlkem768_clean_polyvec_compress), [`PQCLEAN_MLKEM768_CLEAN_polyvec_decompress`](#pqclean_mlkem768_clean_polyvec_decompress), [`PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes`](#pqclean_mlkem768_clean_polyvec_tobytes), [`PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes`](#pqclean_mlkem768_clean_polyvec_frombytes), [`PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`](#pqclean_mlkem768_clean_polyvec_ntt), [`PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont`](#pqclean_mlkem768_clean_polyvec_invntt_tomont), [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery), [`PQCLEAN_MLKEM768_CLEAN_polyvec_reduce`](#pqclean_mlkem768_clean_polyvec_reduce), [`PQCLEAN_MLKEM768_CLEAN_polyvec_add`](#pqclean_mlkem768_clean_polyvec_add)

## Structs

<a id="polyvec"></a>

### `polyvec`

`struct` | [lb2/mlkem/polyvec.h:7](../../lb2/mlkem/polyvec.h#L7)

```c
typedef struct
```

---

## Functions

<a id="pqclean_mlkem768_clean_polyvec_compress"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_compress`

`function` | [lb2/mlkem/polyvec.h:11](../../lb2/mlkem/polyvec.h#L11)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYVECCOMPRESSEDBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `polyvec *` |  |  |

---

<a id="pqclean_mlkem768_clean_polyvec_decompress"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress`

`function` | [lb2/mlkem/polyvec.h:12](../../lb2/mlkem/polyvec.h#L12)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |
| `KYBER_POLYVECCOMPRESSEDBYTES` | `uint8_t a[ ]` |  |  |

---

<a id="pqclean_mlkem768_clean_polyvec_tobytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes`

`function` | [lb2/mlkem/polyvec.h:14](../../lb2/mlkem/polyvec.h#L14)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_POLYVECBYTES` | `uint8_t r[ ]` |  |  |
| `a` | `polyvec *` |  |  |

---

<a id="pqclean_mlkem768_clean_polyvec_frombytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes`

`function` | [lb2/mlkem/polyvec.h:15](../../lb2/mlkem/polyvec.h#L15)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |
| `KYBER_POLYVECBYTES` | `uint8_t a[ ]` |  |  |

---

<a id="pqclean_mlkem768_clean_polyvec_ntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`

`function` | [lb2/mlkem/polyvec.h:17](../../lb2/mlkem/polyvec.h#L17)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_dec), [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_keypair_derand)

---

<a id="pqclean_mlkem768_clean_polyvec_invntt_tomont"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont`

`function` | [lb2/mlkem/polyvec.h:18](../../lb2/mlkem/polyvec.h#L18)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc)

---

<a id="pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`

`function` | [lb2/mlkem/polyvec.h:20](../../lb2/mlkem/polyvec.h#L20)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `poly *` |  |  |
| `a` | `polyvec *` |  |  |
| `b` | `polyvec *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_dec), [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_keypair_derand)

---

<a id="pqclean_mlkem768_clean_polyvec_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce`

`function` | [lb2/mlkem/polyvec.h:22](../../lb2/mlkem/polyvec.h#L22)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_keypair_derand)

---

<a id="pqclean_mlkem768_clean_polyvec_add"></a>

### `PQCLEAN_MLKEM768_CLEAN_polyvec_add`

`function` | [lb2/mlkem/polyvec.h:24](../../lb2/mlkem/polyvec.h#L24)

```c
void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `polyvec *` |  |  |
| `a` | `polyvec *` |  |  |
| `b` | `polyvec *` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_keypair_derand)

---
