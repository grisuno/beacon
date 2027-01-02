# `lb2/mlkem/symmetric-shake.c`

> Source: [lb2/mlkem/symmetric-shake.c:1](../../lb2/mlkem/symmetric-shake.c#L1) | language `c` | coverage 75.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb`](#pqclean_mlkem768_clean_kyber_shake128_absorb), [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf`](#pqclean_mlkem768_clean_kyber_shake256_prf), [`PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`](#pqclean_mlkem768_clean_kyber_shake256_rkprf)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(["PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb"])
    n_lb2_common_fips202_h__shake128_absorb["fips202.shake128_absorb"]
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(["PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf"])
    n_lb2_common_fips202_h__shake256["fips202.shake256"]
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(["PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf"])
    n_lb2_common_fips202_h__shake256_inc_absorb["fips202.shake256_inc_absorb"]
    n_lb2_common_fips202_h__shake256_inc_ctx_release["fips202.shake256_inc_ctx_release"]
    n_lb2_common_fips202_h__shake256_inc_finalize["fips202.shake256_inc_finalize"]
    n_lb2_common_fips202_h__shake256_inc_init["fips202.shake256_inc_init"]
    n_lb2_common_fips202_h__shake256_inc_squeeze["fips202.shake256_inc_squeeze"]
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb -.-> n_lb2_common_fips202_h__shake128_absorb
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf -.-> n_lb2_common_fips202_h__shake256
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf -.-> n_lb2_common_fips202_h__shake256_inc_absorb
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf -.-> n_lb2_common_fips202_h__shake256_inc_ctx_release
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf -.-> n_lb2_common_fips202_h__shake256_inc_finalize
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf -.-> n_lb2_common_fips202_h__shake256_inc_init
    n_lb2_mlkem_symmetric_shake_c__PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf -.-> n_lb2_common_fips202_h__shake256_inc_squeeze
```

## Functions

<a id="pqclean_mlkem768_clean_kyber_shake128_absorb"></a>

### `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb`

`function` | [lb2/mlkem/symmetric-shake.c:18](../../lb2/mlkem/symmetric-shake.c#L18)

```c
void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *state, const uint8_t seed[KYBER_SYMBYTES], uint8_t x, uint8_t y)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb

Description: Absorb step of the SHAKE128 specialized for the Kyber context.

Arguments:   - xof_state *state: pointer to (uninitialized) output Keccak state
             - const uint8_t *seed: pointer to KYBER_SYMBYTES input to be absorbed into state
             - uint8_t i: additional byte of input
             - uint8_t j: additional byte of input
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `state` | `xof_state *` |  |  |
| `KYBER_SYMBYTES` | `uint8_t seed[ ]` |  |  |
| `x` | `uint8_t` |  |  |
| `y` | `uint8_t` |  |  |

*Calls:* [`shake128_absorb`](lb2.common.fips202.h.md#shake128_absorb)

---

<a id="pqclean_mlkem768_clean_kyber_shake256_prf"></a>

### `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf`

`function` | [lb2/mlkem/symmetric-shake.c:42](../../lb2/mlkem/symmetric-shake.c#L42)

```c
void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES], uint8_t nonce)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf

Description: Usage of SHAKE256 as a PRF, concatenates secret and public input
             and then generates outlen bytes of SHAKE256 output

Arguments:   - uint8_t *out: pointer to output
             - size_t outlen: number of requested output bytes
             - const uint8_t *key: pointer to the key (of length KYBER_SYMBYTES)
             - uint8_t nonce: single-byte nonce (public PRF input)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `uint8_t *` |  |  |
| `outlen` | `size_t` |  |  |
| `KYBER_SYMBYTES` | `uint8_t key[ ]` |  |  |
| `nonce` | `uint8_t` |  |  |

*Calls:* [`shake256`](lb2.common.fips202.h.md#shake256)

---

<a id="pqclean_mlkem768_clean_kyber_shake256_rkprf"></a>

### `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf`

`function` | [lb2/mlkem/symmetric-shake.c:62](../../lb2/mlkem/symmetric-shake.c#L62)

```c
void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES], const uint8_t input[KYBER_CIPHERTEXTBYTES])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf

Description: Usage of SHAKE256 as a PRF, concatenates secret and public input
             and then generates outlen bytes of SHAKE256 output

Arguments:   - uint8_t *out: pointer to output
             - size_t outlen: number of requested output bytes
             - const uint8_t *key: pointer to the key (of length KYBER_SYMBYTES)
             - uint8_t nonce: single-byte nonce (public PRF input)
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `KYBER_SSBYTES` | `uint8_t out[ ]` |  |  |
| `KYBER_SYMBYTES` | `uint8_t key[ ]` |  |  |
| `KYBER_CIPHERTEXTBYTES` | `uint8_t input[ ]` |  |  |

*Calls:* [`shake256_inc_absorb`](lb2.common.fips202.h.md#shake256_inc_absorb), [`shake256_inc_ctx_release`](lb2.common.fips202.h.md#shake256_inc_ctx_release), [`shake256_inc_finalize`](lb2.common.fips202.h.md#shake256_inc_finalize), [`shake256_inc_init`](lb2.common.fips202.h.md#shake256_inc_init), [`shake256_inc_squeeze`](lb2.common.fips202.h.md#shake256_inc_squeeze)

---
