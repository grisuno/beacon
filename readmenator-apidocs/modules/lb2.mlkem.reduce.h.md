# `lb2/mlkem/reduce.h`

> Source: [lb2/mlkem/reduce.h:1](../../lb2/mlkem/reduce.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_montgomery_reduce`](#pqclean_mlkem768_clean_montgomery_reduce), [`PQCLEAN_MLKEM768_CLEAN_barrett_reduce`](#pqclean_mlkem768_clean_barrett_reduce)
- **Macros:** [`MONT`](#mont), [`QINV`](#qinv)

## Functions

<a id="pqclean_mlkem768_clean_montgomery_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce`

`function` | [lb2/mlkem/reduce.h:9](../../lb2/mlkem/reduce.h#L9)

```c
int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `int32_t` |  |  |

**Returns:** `int16_t`

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_tomont`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_tomont)

---

<a id="pqclean_mlkem768_clean_barrett_reduce"></a>

### `PQCLEAN_MLKEM768_CLEAN_barrett_reduce`

`function` | [lb2/mlkem/reduce.h:11](../../lb2/mlkem/reduce.h#L11)

```c
int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `int16_t` |  |  |

**Returns:** `int16_t`

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_invntt`](lb2.mlkem.ntt.c.md#pqclean_mlkem768_clean_invntt), [`PQCLEAN_MLKEM768_CLEAN_poly_reduce`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_reduce)

---

## Macros

<a id="mont"></a>

### `MONT`

`macro` | [lb2/mlkem/reduce.h:6](../../lb2/mlkem/reduce.h#L6)

```c
#define MONT
```

---

<a id="qinv"></a>

### `QINV`

`macro` | [lb2/mlkem/reduce.h:7](../../lb2/mlkem/reduce.h#L7)

```c
#define QINV
```

---
