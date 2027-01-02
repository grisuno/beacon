# `lb2/mlkem/kem.h`

> Source: [lb2/mlkem/kem.h:1](../../lb2/mlkem/kem.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand`](#pqclean_mlkem768_clean_crypto_kem_keypair_derand), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`](#pqclean_mlkem768_clean_crypto_kem_keypair), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`](#pqclean_mlkem768_clean_crypto_kem_enc_derand), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc`](#pqclean_mlkem768_clean_crypto_kem_enc), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](#pqclean_mlkem768_clean_crypto_kem_dec)
- **Macros:** [`PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES`](#pqclean_mlkem768_clean_crypto_secretkeybytes), [`PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES`](#pqclean_mlkem768_clean_crypto_publickeybytes), [`PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES`](#pqclean_mlkem768_clean_crypto_ciphertextbytes), [`PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES`](#pqclean_mlkem768_clean_crypto_bytes), [`PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME`](#pqclean_mlkem768_clean_crypto_algname)

## Functions

<a id="pqclean_mlkem768_clean_crypto_kem_keypair_derand"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand`

`function` | [lb2/mlkem/kem.h:13](../../lb2/mlkem/kem.h#L13)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pk` | `uint8_t *` |  |  |
| `sk` | `uint8_t *` |  |  |
| `coins` | `uint8_t *` |  |  |

**Returns:** `int`

---

<a id="pqclean_mlkem768_clean_crypto_kem_keypair"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`

`function` | [lb2/mlkem/kem.h:15](../../lb2/mlkem/kem.h#L15)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pk` | `uint8_t *` |  |  |
| `sk` | `uint8_t *` |  |  |

**Returns:** `int`

---

<a id="pqclean_mlkem768_clean_crypto_kem_enc_derand"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand`

`function` | [lb2/mlkem/kem.h:17](../../lb2/mlkem/kem.h#L17)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ct` | `uint8_t *` |  |  |
| `ss` | `uint8_t *` |  |  |
| `pk` | `uint8_t *` |  |  |
| `coins` | `uint8_t *` |  |  |

**Returns:** `int`

---

<a id="pqclean_mlkem768_clean_crypto_kem_enc"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc`

`function` | [lb2/mlkem/kem.h:19](../../lb2/mlkem/kem.h#L19)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ct` | `uint8_t *` |  |  |
| `ss` | `uint8_t *` |  |  |
| `pk` | `uint8_t *` |  |  |

**Returns:** `int`

---

<a id="pqclean_mlkem768_clean_crypto_kem_dec"></a>

### `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`

`function` | [lb2/mlkem/kem.h:21](../../lb2/mlkem/kem.h#L21)

```c
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ss` | `uint8_t *` |  |  |
| `ct` | `uint8_t *` |  |  |
| `sk` | `uint8_t *` |  |  |

**Returns:** `int`

---

## Macros

<a id="pqclean_mlkem768_clean_crypto_secretkeybytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES`

`macro` | [lb2/mlkem/kem.h:6](../../lb2/mlkem/kem.h#L6)

```c
#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES
```

---

<a id="pqclean_mlkem768_clean_crypto_publickeybytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES`

`macro` | [lb2/mlkem/kem.h:7](../../lb2/mlkem/kem.h#L7)

```c
#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES
```

---

<a id="pqclean_mlkem768_clean_crypto_ciphertextbytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES`

`macro` | [lb2/mlkem/kem.h:8](../../lb2/mlkem/kem.h#L8)

```c
#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES
```

---

<a id="pqclean_mlkem768_clean_crypto_bytes"></a>

### `PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES`

`macro` | [lb2/mlkem/kem.h:9](../../lb2/mlkem/kem.h#L9)

```c
#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES
```

---

<a id="pqclean_mlkem768_clean_crypto_algname"></a>

### `PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME`

`macro` | [lb2/mlkem/kem.h:11](../../lb2/mlkem/kem.h#L11)

```c
#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME
```

---
