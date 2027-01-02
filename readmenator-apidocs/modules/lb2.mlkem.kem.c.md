# `lb2/mlkem/kem.c`

> Source: [lb2/mlkem/kem.c:1](../../lb2/mlkem/kem.c#L1) | language `c` | coverage 83.3% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand`](#pqclean_mlkem768_clean_crypto_kem_keypair_derand), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`](#pqclean_mlkem768_clean_crypto_kem_keypair), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`](#pqclean_mlkem768_clean_crypto_kem_enc_derand), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc`](#pqclean_mlkem768_clean_crypto_kem_enc), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](#pqclean_mlkem768_clean_crypto_kem_dec)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(["PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair"])
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(["PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand"])
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(["PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc"])
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(["PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand"])
    n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand["indcpa.PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand"]
    n_lb2_mlkem_symmetric_h__hash_h["symmetric.hash_h"]
    n_lb2_common_randombytes_h__randombytes["randombytes.randombytes"]
    n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_indcpa_enc["indcpa.PQCLEAN_MLKEM768_CLEAN_indcpa_enc"]
    n_lb2_mlkem_symmetric_h__hash_g["symmetric.hash_g"]
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(["PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec"])
    n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_indcpa_dec["indcpa.PQCLEAN_MLKEM768_CLEAN_indcpa_dec"]
    n_lb2_mlkem_symmetric_h__rkprf["symmetric.rkprf"]
    n_lb2_mlkem_verify_h__PQCLEAN_MLKEM768_CLEAN_cmov["verify.PQCLEAN_MLKEM768_CLEAN_cmov"]
    n_lb2_mlkem_verify_h__PQCLEAN_MLKEM768_CLEAN_verify["verify.PQCLEAN_MLKEM768_CLEAN_verify"]
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair --> n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc --> n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand -.-> n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand -.-> n_lb2_mlkem_symmetric_h__hash_h
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair -.-> n_lb2_common_randombytes_h__randombytes
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand -.-> n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_indcpa_enc
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand -.-> n_lb2_mlkem_symmetric_h__hash_g
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand -.-> n_lb2_mlkem_symmetric_h__hash_h
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc -.-> n_lb2_common_randombytes_h__randombytes
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec -.-> n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_indcpa_dec
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec -.-> n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_indcpa_enc
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec -.-> n_lb2_mlkem_symmetric_h__hash_g
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec -.-> n_lb2_mlkem_symmetric_h__rkprf
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec -.-> n_lb2_mlkem_verify_h__PQCLEAN_MLKEM768_CLEAN_cmov
    n_lb2_mlkem_kem_c__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec -.-> n_lb2_mlkem_verify_h__PQCLEAN_MLKEM768_CLEAN_verify
```

## Functions

<a id="pqclean_mlkem768_clean_crypto_kem_keypair_derand"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand`

`function` | [lb2/mlkem/kem.c:25](../../lb2/mlkem/kem.c#L25)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand

Description: Generates public and private key
             for CCA-secure Kyber key encapsulation mechanism

Arguments:   - uint8_t *pk: pointer to output public key
               (an already allocated array of KYBER_PUBLICKEYBYTES bytes)
             - uint8_t *sk: pointer to output private key
               (an already allocated array of KYBER_SECRETKEYBYTES bytes)
             - uint8_t *coins: pointer to input randomness
               (an already allocated array filled with 2*KYBER_SYMBYTES random bytes)
*
Returns 0 (success)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pk` | `uint8_t *` |  |  |
| `sk` | `uint8_t *` |  |  |
| `coins` | `uint8_t *` |  |  |

**Returns:** `int`

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](lb2.mlkem.indcpa.h.md#pqclean_mlkem768_clean_indcpa_keypair_derand), [`hash_h`](lb2.mlkem.symmetric.h.md#hash_h)

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`](#pqclean_mlkem768_clean_crypto_kem_keypair)

---

<a id="pqclean_mlkem768_clean_crypto_kem_keypair"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`

`function` | [lb2/mlkem/kem.c:49](../../lb2/mlkem/kem.c#L49)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair

Description: Generates public and private key
             for CCA-secure Kyber key encapsulation mechanism

Arguments:   - uint8_t *pk: pointer to output public key
               (an already allocated array of KYBER_PUBLICKEYBYTES bytes)
             - uint8_t *sk: pointer to output private key
               (an already allocated array of KYBER_SECRETKEYBYTES bytes)

Returns 0 (success)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pk` | `uint8_t *` |  |  |
| `sk` | `uint8_t *` |  |  |

**Returns:** `int`

*Calls:* [`randombytes`](lb2.common.randombytes.h.md#randombytes), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand`](#pqclean_mlkem768_clean_crypto_kem_keypair_derand)

---

<a id="pqclean_mlkem768_clean_crypto_kem_enc_derand"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`

`function` | [lb2/mlkem/kem.c:74](../../lb2/mlkem/kem.c#L74)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand

Description: Generates cipher text and shared
             secret for given public key

Arguments:   - uint8_t *ct: pointer to output cipher text
               (an already allocated array of KYBER_CIPHERTEXTBYTES bytes)
             - uint8_t *ss: pointer to output shared secret
               (an already allocated array of KYBER_SSBYTES bytes)
             - const uint8_t *pk: pointer to input public key
               (an already allocated array of KYBER_PUBLICKEYBYTES bytes)
             - const uint8_t *coins: pointer to input randomness
               (an already allocated array filled with KYBER_SYMBYTES random bytes)
*
Returns 0 (success)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ct` | `uint8_t *` |  |  |
| `ss` | `uint8_t *` |  |  |
| `pk` | `uint8_t *` |  |  |
| `coins` | `uint8_t *` |  |  |

**Returns:** `int`

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.h.md#pqclean_mlkem768_clean_indcpa_enc), [`hash_g`](lb2.mlkem.symmetric.h.md#hash_g), [`hash_h`](lb2.mlkem.symmetric.h.md#hash_h)

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc`](#pqclean_mlkem768_clean_crypto_kem_enc)

---

<a id="pqclean_mlkem768_clean_crypto_kem_enc"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc`

`function` | [lb2/mlkem/kem.c:110](../../lb2/mlkem/kem.c#L110)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc

Description: Generates cipher text and shared
             secret for given public key

Arguments:   - uint8_t *ct: pointer to output cipher text
               (an already allocated array of KYBER_CIPHERTEXTBYTES bytes)
             - uint8_t *ss: pointer to output shared secret
               (an already allocated array of KYBER_SSBYTES bytes)
             - const uint8_t *pk: pointer to input public key
               (an already allocated array of KYBER_PUBLICKEYBYTES bytes)

Returns 0 (success)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ct` | `uint8_t *` |  |  |
| `ss` | `uint8_t *` |  |  |
| `pk` | `uint8_t *` |  |  |

**Returns:** `int`

*Calls:* [`randombytes`](lb2.common.randombytes.h.md#randombytes), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`](#pqclean_mlkem768_clean_crypto_kem_enc_derand)

---

<a id="pqclean_mlkem768_clean_crypto_kem_dec"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`

`function` | [lb2/mlkem/kem.c:136](../../lb2/mlkem/kem.c#L136)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec

Description: Generates shared secret for given
             cipher text and private key

Arguments:   - uint8_t *ss: pointer to output shared secret
               (an already allocated array of KYBER_SSBYTES bytes)
             - const uint8_t *ct: pointer to input cipher text
               (an already allocated array of KYBER_CIPHERTEXTBYTES bytes)
             - const uint8_t *sk: pointer to input private key
               (an already allocated array of KYBER_SECRETKEYBYTES bytes)

Returns 0.

On failure, ss will contain a pseudo-random value.
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ss` | `uint8_t *` |  |  |
| `ct` | `uint8_t *` |  |  |
| `sk` | `uint8_t *` |  |  |

**Returns:** `int`

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](lb2.mlkem.indcpa.h.md#pqclean_mlkem768_clean_indcpa_dec), [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](lb2.mlkem.indcpa.h.md#pqclean_mlkem768_clean_indcpa_enc), [`hash_g`](lb2.mlkem.symmetric.h.md#hash_g), [`rkprf`](lb2.mlkem.symmetric.h.md#rkprf), [`PQCLEAN_MLKEM768_CLEAN_cmov`](lb2.mlkem.verify.h.md#pqclean_mlkem768_clean_cmov), [`PQCLEAN_MLKEM768_CLEAN_verify`](lb2.mlkem.verify.h.md#pqclean_mlkem768_clean_verify)

---
