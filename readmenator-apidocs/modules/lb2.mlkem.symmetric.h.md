# `lb2/mlkem/symmetric.h`

> Source: [lb2/mlkem/symmetric.h:1](../../lb2/mlkem/symmetric.h#L1) | language `h` | coverage 7.7% | [API index](../index.md)

## Contents

- **Type Aliases:** [`xof_state`](#xof_state)
- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb`](#pqclean_mlkem768_clean_kyber_shake128_absorb), [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf`](#pqclean_mlkem768_clean_kyber_shake256_prf), [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`](#pqclean_mlkem768_clean_kyber_shake256_rkprf)
- **Macros:** [`XOF_BLOCKBYTES`](#xof_blockbytes), [`hash_h`](#hash_h), [`hash_g`](#hash_g), [`xof_absorb`](#xof_absorb), [`xof_squeezeblocks`](#xof_squeezeblocks), [`xof_ctx_release`](#xof_ctx_release), [`prf`](#prf), [`rkprf`](#rkprf)

## Type Aliases

<a id="xof_state"></a>

### `xof_state`

`type_alias` | [lb2/mlkem/symmetric.h:7](../../lb2/mlkem/symmetric.h#L7)

```c
typedef shake128ctx xof_state;
```

ifndef PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H include "fips202.h" include "params.h" include <stddef.h> include <stdint.h>

---

## Functions

<a id="pqclean_mlkem768_clean_kyber_shake128_absorb"></a>

### `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb`

`function` | [lb2/mlkem/symmetric.h:11](../../lb2/mlkem/symmetric.h#L11)

```c
void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *s, const uint8_t seed[KYBER_SYMBYTES], uint8_t x, uint8_t y);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `s` | `xof_state *` |  |  |
| `KYBER_SYMBYTES` | `uint8_t seed[ ]` |  |  |
| `x` | `uint8_t` |  |  |
| `y` | `uint8_t` |  |  |

---

<a id="pqclean_mlkem768_clean_kyber_shake256_prf"></a>

### `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf`

`function` | [lb2/mlkem/symmetric.h:16](../../lb2/mlkem/symmetric.h#L16)

```c
void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES], uint8_t nonce);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `KYBER_SYMBYTES` | `uint8_t key[ ]` |  |  |
| `nonce` | `uint8_t` |  |  |

---

<a id="pqclean_mlkem768_clean_kyber_shake256_rkprf"></a>

### `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`

`function` | [lb2/mlkem/symmetric.h:18](../../lb2/mlkem/symmetric.h#L18)

```c
void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES], const uint8_t input[KYBER_CIPHERTEXTBYTES]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_SSBYTES` | `uint8_t out[ ]` |  |  |
| `KYBER_SYMBYTES` | `uint8_t key[ ]` |  |  |
| `KYBER_CIPHERTEXTBYTES` | `uint8_t input[ ]` |  |  |

---

## Macros

<a id="xof_blockbytes"></a>

### `XOF_BLOCKBYTES`

`macro` | [lb2/mlkem/symmetric.h:20](../../lb2/mlkem/symmetric.h#L20)

```c
#define XOF_BLOCKBYTES
```

---

<a id="hash_h"></a>

### `hash_h`

`macro` | [lb2/mlkem/symmetric.h:22](../../lb2/mlkem/symmetric.h#L22)

```c
#define hash_h(OUT, IN, INBYTES)
```

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_enc_derand), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_keypair_derand)

---

<a id="hash_g"></a>

### `hash_g`

`macro` | [lb2/mlkem/symmetric.h:23](../../lb2/mlkem/symmetric.h#L23)

```c
#define hash_g(OUT, IN, INBYTES)
```

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.c.md#pqclean_mlkem768_clean_indcpa_keypair_derand), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_dec), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_enc_derand)

---

<a id="xof_absorb"></a>

### `xof_absorb`

`macro` | [lb2/mlkem/symmetric.h:24](../../lb2/mlkem/symmetric.h#L24)

```c
#define xof_absorb(STATE, SEED, X, Y)
```

*Called by:* [`GEN_MATRIX_NBLOCKS`](lb2.mlkem.indcpa.c.md#gen_matrix_nblocks)

---

<a id="xof_squeezeblocks"></a>

### `xof_squeezeblocks`

`macro` | [lb2/mlkem/symmetric.h:25](../../lb2/mlkem/symmetric.h#L25)

```c
#define xof_squeezeblocks(OUT, OUTBLOCKS, STATE)
```

*Called by:* [`GEN_MATRIX_NBLOCKS`](lb2.mlkem.indcpa.c.md#gen_matrix_nblocks)

---

<a id="xof_ctx_release"></a>

### `xof_ctx_release`

`macro` | [lb2/mlkem/symmetric.h:26](../../lb2/mlkem/symmetric.h#L26)

```c
#define xof_ctx_release(STATE)
```

*Called by:* [`GEN_MATRIX_NBLOCKS`](lb2.mlkem.indcpa.c.md#gen_matrix_nblocks)

---

<a id="prf"></a>

### `prf`

`macro` | [lb2/mlkem/symmetric.h:27](../../lb2/mlkem/symmetric.h#L27)

```c
#define prf(OUT, OUTBYTES, KEY, NONCE)
```

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_getnoise_eta1), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_getnoise_eta2)

---

<a id="rkprf"></a>

### `rkprf`

`macro` | [lb2/mlkem/symmetric.h:28](../../lb2/mlkem/symmetric.h#L28)

```c
#define rkprf(OUT, KEY, INPUT)
```

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.kem.c.md#pqclean_mlkem768_clean_crypto_kem_dec)

---
