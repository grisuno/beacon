# `lb2/mlkem/reduce.c`

> Source: [lb2/mlkem/reduce.c:1](../../lb2/mlkem/reduce.c#L1) | language `c` | coverage 66.7% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_montgomery_reduce`](#pqclean_mlkem768_clean_montgomery_reduce), [`PQCLEAN_MLKEM768_CLEAN_barrett_reduce`](#pqclean_mlkem768_clean_barrett_reduce)

## Functions

<a id="pqclean_mlkem768_clean_montgomery_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce`

`function` | [lb2/mlkem/reduce.c:16](../../lb2/mlkem/reduce.c#L16)

```c
int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_montgomery_reduce

Description: Montgomery reduction; given a 32-bit integer a, computes
             16-bit integer congruent to a * R^-1 mod q, where R=2^16

Arguments:   - int32_t a: input integer to be reduced;
                          has to be in {-q2^15,...,q2^15-1}

Returns:     integer in {-q+1,...,q-1} congruent to a * R^-1 modulo q.
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `int32_t` |  |  |

**Returns:** `int16_t`

---

<a id="pqclean_mlkem768_clean_barrett_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_barrett_reduce`

`function` | [lb2/mlkem/reduce.c:34](../../lb2/mlkem/reduce.c#L34)

```c
int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a)
```

**********************************************
Name:        PQCLEAN_MLKEM768_CLEAN_barrett_reduce

Description: Barrett reduction; given a 16-bit integer a, computes
             centered representative congruent to a mod q in {-(q-1)/2,...,(q-1)/2}

Arguments:   - int16_t a: input integer to be reduced

Returns:     integer in {-(q-1)/2,...,(q-1)/2} congruent to a modulo q.
************************************************

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `int16_t` |  |  |

**Returns:** `int16_t`

---
