# `lb2/mlkem/indcpa.h`

> Source: [lb2/mlkem/indcpa.h:1](../../lb2/mlkem/indcpa.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_gen_matrix`](#pqclean_mlkem768_clean_gen_matrix), [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](#pqclean_mlkem768_clean_indcpa_keypair_derand), [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](#pqclean_mlkem768_clean_indcpa_dec)

## Functions

<a id="pqclean_mlkem768_clean_gen_matrix"></a>

### `PQCLEAN_MLKEM768_CLEAN_gen_matrix`

`function` | [lb2/mlkem/indcpa.h:7](../../lb2/mlkem/indcpa.h#L7)

```c
void PQCLEAN_MLKEM768_CLEAN_gen_matrix(polyvec *a, const uint8_t seed[KYBER_SYMBYTES], int transposed);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `polyvec *` |  |  |
| `KYBER_SYMBYTES` | `uint8_t seed[ ]` |  |  |
| `transposed` | `int` |  |  |

*Called by:* [`GEN_MATRIX_NBLOCKS`](lb2.mlkem.indcpa.c.md#gen_matrix_nblocks)

---

<a id="pqclean_mlkem768_clean_indcpa_keypair_derand"></a>

### `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`

`function` | [lb2/mlkem/indcpa.h:9](../../lb2/mlkem/indcpa.h#L9)

```c
void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES], const uint8_t coins[KYBER_SYMBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_PUBLICKEYBYTES` | `uint8_t pk[ ]` |  |  |
| `KYBER_INDCPA_SECRETKEYBYTES` | `uint8_t sk[ ]` |  |  |
| `KYBER_SYMBYTES` | `uint8_t coins[ ]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_keypair_derand)

---

<a id="pqclean_mlkem768_clean_indcpa_enc"></a>

### `PQCLEAN_MLKEM768_CLEAN_indcpa_enc`

`function` | [lb2/mlkem/indcpa.h:13](../../lb2/mlkem/indcpa.h#L13)

```c
void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], const uint8_t coins[KYBER_SYMBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_BYTES` | `uint8_t c[ ]` |  |  |
| `KYBER_INDCPA_MSGBYTES` | `uint8_t m[ ]` |  |  |
| `KYBER_INDCPA_PUBLICKEYBYTES` | `uint8_t pk[ ]` |  |  |
| `KYBER_SYMBYTES` | `uint8_t coins[ ]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_dec), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_enc_derand)

---

<a id="pqclean_mlkem768_clean_indcpa_dec"></a>

### `PQCLEAN_MLKEM768_CLEAN_indcpa_dec`

`function` | [lb2/mlkem/indcpa.h:18](../../lb2/mlkem/indcpa.h#L18)

```c
void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_MSGBYTES` | `uint8_t m[ ]` |  |  |
| `KYBER_INDCPA_BYTES` | `uint8_t c[ ]` |  |  |
| `KYBER_INDCPA_SECRETKEYBYTES` | `uint8_t sk[ ]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_dec)

---
