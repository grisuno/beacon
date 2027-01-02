# `lb2/mlkem/indcpa.c`

> Source: [lb2/mlkem/indcpa.c:1](../../lb2/mlkem/indcpa.c#L1) | language `c` | coverage 42.9% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](#pqclean_mlkem768_clean_indcpa_keypair_derand), [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](#pqclean_mlkem768_clean_indcpa_enc), [`PQCLEAN_MLKEM768_CLEAN_indcpa_dec`](#pqclean_mlkem768_clean_indcpa_dec)
- **Macros:** [`gen_a`](#gen_a), [`gen_at`](#gen_at), [`GEN_MATRIX_NBLOCKS`](#gen_matrix_nblocks)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(["PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand"])
    n_lb2_mlkem_indcpa_c__gen_a(["gen_a"])
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc(["PQCLEAN_MLKEM768_CLEAN_indcpa_enc"])
    n_lb2_mlkem_indcpa_c__gen_at(["gen_at"])
    n_lb2_mlkem_indcpa_c__GEN_MATRIX_NBLOCKS(["GEN_MATRIX_NBLOCKS"])
    n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_gen_matrix["indcpa.PQCLEAN_MLKEM768_CLEAN_gen_matrix"]
    n_lb2_mlkem_symmetric_h__xof_absorb["symmetric.xof_absorb"]
    n_lb2_mlkem_symmetric_h__xof_ctx_release["symmetric.xof_ctx_release"]
    n_lb2_mlkem_symmetric_h__xof_squeezeblocks["symmetric.xof_squeezeblocks"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1["poly.PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_tomont["poly.PQCLEAN_MLKEM768_CLEAN_poly_tomont"]
    n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_add["polyvec.PQCLEAN_MLKEM768_CLEAN_polyvec_add"]
    n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery["polyvec.PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery"]
    n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_ntt["polyvec.PQCLEAN_MLKEM768_CLEAN_polyvec_ntt"]
    n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_reduce["polyvec.PQCLEAN_MLKEM768_CLEAN_polyvec_reduce"]
    n_lb2_mlkem_symmetric_h__hash_g["symmetric.hash_g"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_add["poly.PQCLEAN_MLKEM768_CLEAN_poly_add"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_frommsg["poly.PQCLEAN_MLKEM768_CLEAN_poly_frommsg"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2["poly.PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont["poly.PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont"]
    n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_reduce["poly.PQCLEAN_MLKEM768_CLEAN_poly_reduce"]
    n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont["polyvec.PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont"]
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand --> n_lb2_mlkem_indcpa_c__gen_a
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc --> n_lb2_mlkem_indcpa_c__gen_at
    n_lb2_mlkem_indcpa_c__GEN_MATRIX_NBLOCKS -.-> n_lb2_mlkem_indcpa_h__PQCLEAN_MLKEM768_CLEAN_gen_matrix
    n_lb2_mlkem_indcpa_c__GEN_MATRIX_NBLOCKS -.-> n_lb2_mlkem_symmetric_h__xof_absorb
    n_lb2_mlkem_indcpa_c__GEN_MATRIX_NBLOCKS -.-> n_lb2_mlkem_symmetric_h__xof_ctx_release
    n_lb2_mlkem_indcpa_c__GEN_MATRIX_NBLOCKS -.-> n_lb2_mlkem_symmetric_h__xof_squeezeblocks
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_tomont
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_add
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_ntt
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_reduce
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand -.-> n_lb2_mlkem_symmetric_h__hash_g
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_add
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_frommsg
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_poly_h__PQCLEAN_MLKEM768_CLEAN_poly_reduce
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_add
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_ntt
    n_lb2_mlkem_indcpa_c__PQCLEAN_MLKEM768_CLEAN_indcpa_enc -.-> n_lb2_mlkem_polyvec_h__PQCLEAN_MLKEM768_CLEAN_polyvec_reduce
```

## Functions

<a id="pqclean_mlkem768_clean_indcpa_keypair_derand"></a>

### `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`

`function` | [lb2/mlkem/indcpa.c:198](../../lb2/mlkem/indcpa.c#L198)

```c
void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES], const uint8_t coins[KYBER_SYMBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand

Description: Generates public and private key for the CPA-secure
             public-key encryption scheme underlying Kyber

Arguments:   - uint8_t *pk: pointer to output public key
                            (of length KYBER_INDCPA_PUBLICKEYBYTES bytes)
             - uint8_t *sk: pointer to output private key
                            (of length KYBER_INDCPA_SECRETKEYBYTES bytes)
             - const uint8_t *coins: pointer to input randomness
                            (of length KYBER_SYMBYTES bytes)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_PUBLICKEYBYTES` | `uint8_t pk[ ]` |  |  |
| `KYBER_INDCPA_SECRETKEYBYTES` | `uint8_t sk[ ]` |  |  |
| `KYBER_SYMBYTES` | `uint8_t coins[ ]` |  |  |

*Calls:* [`gen_a`](#gen_a), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_getnoise_eta1), [`PQCLEAN_MLKEM768_CLEAN_poly_tomont`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_tomont), [`PQCLEAN_MLKEM768_CLEAN_polyvec_add`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_add), [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery), [`PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_ntt), [`PQCLEAN_MLKEM768_CLEAN_polyvec_reduce`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_reduce), [`hash_g`](lb2.mlkem.symmetric.h.md#hash_g)

---

<a id="pqclean_mlkem768_clean_indcpa_enc"></a>

### `PQCLEAN_MLKEM768_CLEAN_indcpa_enc`

`function` | [lb2/mlkem/indcpa.c:254](../../lb2/mlkem/indcpa.c#L254)

```c
void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], const uint8_t coins[KYBER_SYMBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_enc

Description: Encryption function of the CPA-secure
             public-key encryption scheme underlying Kyber.

Arguments:   - uint8_t *c: pointer to output ciphertext
                           (of length KYBER_INDCPA_BYTES bytes)
             - const uint8_t *m: pointer to input message
                                 (of length KYBER_INDCPA_MSGBYTES bytes)
             - const uint8_t *pk: pointer to input public key
                                  (of length KYBER_INDCPA_PUBLICKEYBYTES)
             - const uint8_t *coins: pointer to input random coins used as seed
                                     (of length KYBER_SYMBYTES) to deterministically
                                     generate all randomness
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_BYTES` | `uint8_t c[ ]` |  |  |
| `KYBER_INDCPA_MSGBYTES` | `uint8_t m[ ]` |  |  |
| `KYBER_INDCPA_PUBLICKEYBYTES` | `uint8_t pk[ ]` |  |  |
| `KYBER_SYMBYTES` | `uint8_t coins[ ]` |  |  |

*Calls:* [`gen_at`](#gen_at), [`PQCLEAN_MLKEM768_CLEAN_poly_add`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_add), [`PQCLEAN_MLKEM768_CLEAN_poly_frommsg`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_frommsg), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_getnoise_eta1), [`PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_getnoise_eta2), [`PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_invntt_tomont), [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_reduce), [`PQCLEAN_MLKEM768_CLEAN_polyvec_add`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_add), [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery), [`PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_invntt_tomont), [`PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_ntt), [`PQCLEAN_MLKEM768_CLEAN_polyvec_reduce`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_reduce)

---

<a id="pqclean_mlkem768_clean_indcpa_dec"></a>

### `PQCLEAN_MLKEM768_CLEAN_indcpa_dec`

`function` | [lb2/mlkem/indcpa.c:310](../../lb2/mlkem/indcpa.c#L310)

```c
void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_indcpa_dec

Description: Decryption function of the CPA-secure
             public-key encryption scheme underlying Kyber.

Arguments:   - uint8_t *m: pointer to output decrypted message
                           (of length KYBER_INDCPA_MSGBYTES)
             - const uint8_t *c: pointer to input ciphertext
                                 (of length KYBER_INDCPA_BYTES)
             - const uint8_t *sk: pointer to input secret key
                                  (of length KYBER_INDCPA_SECRETKEYBYTES)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_INDCPA_MSGBYTES` | `uint8_t m[ ]` |  |  |
| `KYBER_INDCPA_BYTES` | `uint8_t c[ ]` |  |  |
| `KYBER_INDCPA_SECRETKEYBYTES` | `uint8_t sk[ ]` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_invntt_tomont), [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_reduce), [`PQCLEAN_MLKEM768_CLEAN_poly_sub`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_sub), [`PQCLEAN_MLKEM768_CLEAN_poly_tomsg`](lb2.mlkem.poly.h.md#pqclean_mlkem768_clean_poly_tomsg), [`PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_basemul_acc_montgomery), [`PQCLEAN_MLKEM768_CLEAN_polyvec_ntt`](lb2.mlkem.polyvec.h.md#pqclean_mlkem768_clean_polyvec_ntt)

---

## Macros

<a id="gen_a"></a>

### `gen_a`

`macro` | [lb2/mlkem/indcpa.c:139](../../lb2/mlkem/indcpa.c#L139)

```c
#define gen_a(A,B)
```

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand`](#pqclean_mlkem768_clean_indcpa_keypair_derand)

---

<a id="gen_at"></a>

### `gen_at`

`macro` | [lb2/mlkem/indcpa.c:140](../../lb2/mlkem/indcpa.c#L140)

```c
#define gen_at(A,B)
```

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_indcpa_enc`](#pqclean_mlkem768_clean_indcpa_enc)

---

<a id="gen_matrix_nblocks"></a>

### `GEN_MATRIX_NBLOCKS`

`macro` | [lb2/mlkem/indcpa.c:155](../../lb2/mlkem/indcpa.c#L155)

```c
#define GEN_MATRIX_NBLOCKS
```

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_gen_matrix`](lb2.mlkem.indcpa.h.md#pqclean_mlkem768_clean_gen_matrix), [`xof_absorb`](lb2.mlkem.symmetric.h.md#xof_absorb), [`xof_ctx_release`](lb2.mlkem.symmetric.h.md#xof_ctx_release), [`xof_squeezeblocks`](lb2.mlkem.symmetric.h.md#xof_squeezeblocks)

---
