# `lb2/common/compat.h`

> Source: [lb2/common/compat.h:1](../../lb2/common/compat.h#L1) | language `h` | coverage 80.0% | [API index](../index.md)

This file serves to solve compatibility issues between different

## Contents

- **Functions:** [`__attribute__`](#__attribute__)
- **Macros:** [`UNALIGNED_VECTOR_POLYFILL_GCC`](#unaligned_vector_polyfill_gcc), [`__m256_u`](#__m256_u), [`__m256d_u`](#__m256d_u), [`__m256i_u`](#__m256i_u), [`PQCLEAN_VLA`](#pqclean_vla), [`PQCLEAN_VLA`](#pqclean_vla), [`PQCLEAN_PREVENT_BRANCH_HACK`](#pqclean_prevent_branch_hack), [`PQCLEAN_PREVENT_BRANCH_HACK`](#pqclean_prevent_branch_hack)

## Functions

<a id="__attribute__"></a>

### `__attribute__`

`function` | [lb2/common/compat.h:13](../../lb2/common/compat.h#L13)

```c
typedef float __m256_u __attribute__ ((__vector_size__ (32), __may_alias__, __aligned__ (1)));
```

This file serves to solve compatibility issues between different versions of compilers.

This file is allowed to use #ifdefs and toggle things by compiler versions.  From https://github.com/gcc-mirror/gcc/blob/af73a8b2027d9ab64944d7dbbb48e207d7790ce6/gcc/config/i386/avxintrin.h#L62-L71 /* Unaligned versions of the vector types define UNALIGNED_VECTOR_POLYFILL_GCC \

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `__aligned__` | `(__vector_size__ (32), __may_alias__, (1))` |  |  |

**Returns:** `typedef float __m256_u`

---

## Macros

<a id="unaligned_vector_polyfill_gcc"></a>

### `UNALIGNED_VECTOR_POLYFILL_GCC`

`macro` | [lb2/common/compat.h:12](../../lb2/common/compat.h#L12)

```c
#define UNALIGNED_VECTOR_POLYFILL_GCC
```

Unaligned versions of the vector types

---

<a id="__m256_u"></a>

### `__m256_u`

`macro` | [lb2/common/compat.h:34](../../lb2/common/compat.h#L34)

```c
#define __m256_u
```

MSVC simply doesn't have these types

---

<a id="__m256d_u"></a>

### `__m256d_u`

`macro` | [lb2/common/compat.h:35](../../lb2/common/compat.h#L35)

```c
#define __m256d_u
```

---

<a id="__m256i_u"></a>

### `__m256i_u`

`macro` | [lb2/common/compat.h:36](../../lb2/common/compat.h#L36)

```c
#define __m256i_u
```

---

<a id="pqclean_vla"></a>

### `PQCLEAN_VLA`

`macro` | [lb2/common/compat.h:52](../../lb2/common/compat.h#L52)

```c
# define PQCLEAN_VLA(__t,__x,__s)
```

Note: _malloca(), which is recommended over deprecated _alloca, requires that you call _freea().

So we stick with _alloca

---

<a id="pqclean_vla"></a>

### `PQCLEAN_VLA`

`macro` | [lb2/common/compat.h:54](../../lb2/common/compat.h#L54)

```c
# define PQCLEAN_VLA(__t,__x,__s)
```

Note: _malloca(), which is recommended over deprecated _alloca, requires that you call _freea().

So we stick with _alloca

> **Inherited:** Documentation from [`PQCLEAN_VLA`](#pqclean_vla) (lb2/common/compat.h:52).

---

<a id="pqclean_prevent_branch_hack"></a>

### `PQCLEAN_PREVENT_BRANCH_HACK`

`macro` | [lb2/common/compat.h:68](../../lb2/common/compat.h#L68)

```c
# define PQCLEAN_PREVENT_BRANCH_HACK(b)
```

Prevent the compiler from 1) inferring that b is 0/1-valued, and 2) handling the two cases with a branch.

This is not necessary when verify.c and kem.c are separate translation units, but we expect that downstream consumers will copy this code and/or change how it is built.

*Called by:* [`PQCLEAN_MLKEM768_CLEAN_cmov`](lb2.mlkem.verify.c.md#pqclean_mlkem768_clean_cmov)

---

<a id="pqclean_prevent_branch_hack"></a>

### `PQCLEAN_PREVENT_BRANCH_HACK`

`macro` | [lb2/common/compat.h:70](../../lb2/common/compat.h#L70)

```c
# define PQCLEAN_PREVENT_BRANCH_HACK(b)
```

Prevent the compiler from 1) inferring that b is 0/1-valued, and 2) handling the two cases with a branch.

This is not necessary when verify.c and kem.c are separate translation units, but we expect that downstream consumers will copy this code and/or change how it is built.

> **Inherited:** Documentation from [`PQCLEAN_PREVENT_BRANCH_HACK`](#pqclean_prevent_branch_hack) (lb2/common/compat.h:68).

---
