# `lb2/curve25519-donna.c`

> Source: [lb2/curve25519-donna.c:1](../../lb2/curve25519-donna.c#L1) | language `c` | coverage 12.5% | [API index](../index.md)

Copyright 2008, Google Inc.

## Contents

- **Type Aliases:** [`u8`](#u8), [`s32`](#s32), [`limb`](#limb)
- **Functions:** [`div_by_2_26`](#div_by_2_26), [`div_by_2_25`](#div_by_2_25), [`fmul`](#fmul), [`fsquare`](#fsquare), [`fexpand`](#fexpand), [`fcontract`](#fcontract), [`swap_conditional`](#swap_conditional), [`crecip`](#crecip), [`curve25519_donna`](#curve25519_donna)
- **Macros:** [`inline`](#inline), [`F`](#f), [`F`](#f)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class u8
    <<type_alias>> u8
    class s32
    <<type_alias>> s32
    class limb
    <<type_alias>> limb
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_curve25519_donna_c__fexpand(["fexpand"])
    n_lb2_curve25519_donna_c__F(["F"])
    n_lb2_curve25519_donna_c__fcontract(["fcontract"])
    n_lb2_curve25519_donna_c__curve25519_donna(["curve25519_donna"])
    n_lb2_curve25519_donna_c__crecip(["crecip"])
    n_lb2_curve25519_donna_c__fmul(["fmul"])
    n_lb2_curve25519_donna_c__fexpand --> n_lb2_curve25519_donna_c__F
    n_lb2_curve25519_donna_c__fcontract --> n_lb2_curve25519_donna_c__F
    n_lb2_curve25519_donna_c__curve25519_donna --> n_lb2_curve25519_donna_c__crecip
    n_lb2_curve25519_donna_c__curve25519_donna --> n_lb2_curve25519_donna_c__fcontract
    n_lb2_curve25519_donna_c__curve25519_donna --> n_lb2_curve25519_donna_c__fexpand
    n_lb2_curve25519_donna_c__curve25519_donna --> n_lb2_curve25519_donna_c__fmul
```

## Type Aliases

<a id="u8"></a>

### `u8`

`type_alias` | [lb2/curve25519-donna.c:59](../../lb2/curve25519-donna.c#L59)

```c
typedef uint8_t u8;
```

ifdef _MSC_VER define inline __inline endif

---

<a id="s32"></a>

### `s32`

`type_alias` | [lb2/curve25519-donna.c:61](../../lb2/curve25519-donna.c#L61)

```c
typedef int32_t s32;
```

---

<a id="limb"></a>

### `limb`

`type_alias` | [lb2/curve25519-donna.c:62](../../lb2/curve25519-donna.c#L62)

```c
typedef int64_t limb;
```

---

## Functions

<a id="div_by_2_26"></a>

### `div_by_2_26`

`function` | [lb2/curve25519-donna.c:253](../../lb2/curve25519-donna.c#L253)

```c
static inline limb div_by_2_26(const limb v)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `v` | `limb` |  |  |

**Returns:** `limb`

---

<a id="div_by_2_25"></a>

### `div_by_2_25`

`function` | [lb2/curve25519-donna.c:269](../../lb2/curve25519-donna.c#L269)

```c
static inline limb div_by_2_25(const limb v)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `v` | `limb` |  |  |

**Returns:** `limb`

---

<a id="fmul"></a>

### `fmul`

`function` | [lb2/curve25519-donna.c:334](../../lb2/curve25519-donna.c#L334)

```c
static void fmul(limb *output, const limb *in, const limb *in2)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `limb *` |  |  |
| `in` | `limb *` |  |  |
| `in2` | `limb *` |  |  |

*Called by:* [`curve25519_donna`](#curve25519_donna)

---

<a id="fsquare"></a>

### `fsquare`

`function` | [lb2/curve25519-donna.c:416](../../lb2/curve25519-donna.c#L416)

```c
static void fsquare(limb *output, const limb *in)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `limb *` |  |  |
| `in` | `limb *` |  |  |

---

<a id="fexpand"></a>

### `fexpand`

`function` | [lb2/curve25519-donna.c:430](../../lb2/curve25519-donna.c#L430)

```c
static void fexpand(limb *output, const u8 *input)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `limb *` |  |  |
| `input` | `u8 *` |  |  |

*Calls:* [`F`](#f)

*Called by:* [`curve25519_donna`](#curve25519_donna)

---

<a id="fcontract"></a>

### `fcontract`

`function` | [lb2/curve25519-donna.c:477](../../lb2/curve25519-donna.c#L477)

```c
static void fcontract(u8 *output, limb *input_limbs)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` | `u8 *` |  |  |
| `input_limbs` | `limb *` |  |  |

*Calls:* [`F`](#f)

*Called by:* [`curve25519_donna`](#curve25519_donna)

---

<a id="swap_conditional"></a>

### `swap_conditional`

`function` | [lb2/curve25519-donna.c:715](../../lb2/curve25519-donna.c#L715)

```c
static void swap_conditional(limb a[19], limb b[19], limb iswap)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `a` | `limb [19]` |  |  |
| `b` | `limb [19]` |  |  |
| `iswap` | `limb` |  |  |

---

<a id="crecip"></a>

### `crecip`

`function` | [lb2/curve25519-donna.c:782](../../lb2/curve25519-donna.c#L782)

```c
static void crecip(limb *out, const limb *z)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `out` | `limb *` |  |  |
| `z` | `limb *` |  |  |

*Called by:* [`curve25519_donna`](#curve25519_donna)

---

<a id="curve25519_donna"></a>

### `curve25519_donna`

`function` | [lb2/curve25519-donna.c:849](../../lb2/curve25519-donna.c#L849)

```c
int curve25519_donna(u8 *mypublic, const u8 *secret, const u8 *basepoint)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `mypublic` | `u8 *` |  |  |
| `secret` | `u8 *` |  |  |
| `basepoint` | `u8 *` |  |  |

**Returns:** `int`

*Calls:* [`crecip`](#crecip), [`fcontract`](#fcontract), [`fexpand`](#fexpand), [`fmul`](#fmul)

---

## Macros

<a id="inline"></a>

### `inline`

`macro` `inline` | [lb2/curve25519-donna.c:57](../../lb2/curve25519-donna.c#L57)

```c
#define inline
```

---

<a id="f"></a>

### `F`

`macro` | [lb2/curve25519-donna.c:431](../../lb2/curve25519-donna.c#L431)

```c
#define F(n,start,shift,mask)
```

*Called by:* [`fcontract`](#fcontract), [`fexpand`](#fexpand)

---

<a id="f"></a>

### `F`

`macro` | [lb2/curve25519-donna.c:599](../../lb2/curve25519-donna.c#L599)

```c
#define F(i, s)
```

---
