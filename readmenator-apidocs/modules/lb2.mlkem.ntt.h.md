# `lb2/mlkem/ntt.h`

> Source: [lb2/mlkem/ntt.h:1](../../lb2/mlkem/ntt.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_ntt`](#pqclean_mlkem768_clean_ntt), [`PQCLEAN_MLKEM768_CLEAN_invntt`](#pqclean_mlkem768_clean_invntt), [`PQCLEAN_MLKEM768_CLEAN_basemul`](#pqclean_mlkem768_clean_basemul)
- **Variables:** [`PQCLEAN_MLKEM768_CLEAN_zetas`](#pqclean_mlkem768_clean_zetas)

## Functions

<a id="pqclean_mlkem768_clean_ntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_ntt`

`function` | [lb2/mlkem/ntt.h:8](../../lb2/mlkem/ntt.h#L8)

```c
void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t [256]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_ntt`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_ntt)

---

<a id="pqclean_mlkem768_clean_invntt"></a>

### `PQCLEAN_MLKEM768_CLEAN_invntt`

`function` | [lb2/mlkem/ntt.h:10](../../lb2/mlkem/ntt.h#L10)

```c
void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t [256]` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_invntt_tomont)

---

<a id="pqclean_mlkem768_clean_basemul"></a>

### `PQCLEAN_MLKEM768_CLEAN_basemul`

`function` | [lb2/mlkem/ntt.h:12](../../lb2/mlkem/ntt.h#L12)

```c
void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `int16_t [2]` |  |  |
| `a` | `int16_t [2]` |  |  |
| `b` | `int16_t [2]` |  |  |
| `zeta` | `int16_t` |  |  |

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery`](lb2.mlkem.poly.c.md#pqclean_mlkem768_clean_poly_basemul_montgomery)

---

## Variables

<a id="pqclean_mlkem768_clean_zetas"></a>

### `PQCLEAN_MLKEM768_CLEAN_zetas`

`variable` `const` `extern` | [lb2/mlkem/ntt.h:6](../../lb2/mlkem/ntt.h#L6)

```c
extern const int16_t PQCLEAN_MLKEM768_CLEAN_zetas[128];
```

---
