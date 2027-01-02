# `lb2/mlkem/ntt.c`

> Source: [lb2/mlkem/ntt.c:1](../../lb2/mlkem/ntt.c#L1) | language `c` | coverage 66.7% | [API index](../index.md)

Code to generate PQCLEAN_MLKEM768_CLEAN_zetas and zetas_inv used in the number-theoretic transform:

## Contents

- **Functions:** [`init_ntt`](#init_ntt), [`PQCLEAN_MLKEM768_CLEAN_ntt`](#pqclean_mlkem768_clean_ntt), [`PQCLEAN_MLKEM768_CLEAN_invntt`](#pqclean_mlkem768_clean_invntt), [`PQCLEAN_MLKEM768_CLEAN_basemul`](#pqclean_mlkem768_clean_basemul)
- **Macros:** [`KYBER_ROOT_OF_UNITY`](#kyber_root_of_unity)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_mlkem_ntt_c__PQCLEAN_MLKEM768_CLEAN_invntt(["PQCLEAN_MLKEM768_CLEAN_invntt"])
    n_lb2_mlkem_reduce_h__PQCLEAN_MLKEM768_CLEAN_barrett_reduce["reduce.PQCLEAN_MLKEM768_CLEAN_barrett_reduce"]
    n_lb2_mlkem_ntt_c__PQCLEAN_MLKEM768_CLEAN_invntt -.-> n_lb2_mlkem_reduce_h__PQCLEAN_MLKEM768_CLEAN_barrett_reduce
```

## Functions

<a id="init_ntt"></a>

### `init_ntt`

`function` | [lb2/mlkem/ntt.c:21](../../lb2/mlkem/ntt.c#L21)

```c
void init_ntt()
```

---

<a id="pqclean_mlkem768_clean_ntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_ntt`

`function` | [lb2/mlkem/ntt.c:80](../../lb2/mlkem/ntt.c#L80)

```c
void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256])
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_ntt

Description: Inplace number-theoretic transform (NTT) in Rq.
             input is in standard order, output is in bitreversed order

Arguments:   - int16_t r[256]: pointer to input/output vector of elements of Zq
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t [256]` |  |  |

---

<a id="pqclean_mlkem768_clean_invntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_invntt`

`function` | [lb2/mlkem/ntt.c:106](../../lb2/mlkem/ntt.c#L106)

```c
void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256])
```

**********************************************
Name:        invntt_tomont

Description: Inplace inverse number-theoretic transform in Rq and
             multiplication by Montgomery factor 2^16.
             Input is in bitreversed order, output is in standard order

Arguments:   - int16_t r[256]: pointer to input/output vector of elements of Zq
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t [256]` |  |  |

*Calls:* [`PQCLEAN_MLKEM768_CLEAN_barrett_reduce`](lb2.mlkem.reduce.h.md#pqclean_mlkem768_clean_barrett_reduce)

---

<a id="pqclean_mlkem768_clean_basemul"></a>

### `PQCLEAN_MLKEM768_CLEAN_basemul`

`function` | [lb2/mlkem/ntt.c:140](../../lb2/mlkem/ntt.c#L140)

```c
void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_basemul

Description: Multiplication of polynomials in Zq[X]/(X^2-zeta)
             used for multiplication of elements in Rq in NTT domain

Arguments:   - int16_t r[2]: pointer to the output polynomial
             - const int16_t a[2]: pointer to the first factor
             - const int16_t b[2]: pointer to the second factor
             - int16_t zeta: integer defining the reduction polynomial
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t [2]` |  |  |
| `a` | `int16_t [2]` |  |  |
| `b` | `int16_t [2]` |  |  |
| `zeta` | `int16_t` |  |  |

---

## Macros

<a id="kyber_root_of_unity"></a>

### `KYBER_ROOT_OF_UNITY`

`macro` | [lb2/mlkem/ntt.c:8](../../lb2/mlkem/ntt.c#L8)

```c
#define KYBER_ROOT_OF_UNITY
```

---
