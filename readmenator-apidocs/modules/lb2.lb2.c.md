# `lb2/lb2.c`

> Source: [lb2/lb2.c:1](../../lb2/lb2.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`curve25519_donna`](#curve25519_donna), [`lb2_session_id_valid`](#lb2_session_id_valid), [`lb2_json_field`](#lb2_json_field), [`lb2_replay_init`](#lb2_replay_init), [`lb2_client_init`](#lb2_client_init), [`lb2_client_hello`](#lb2_client_hello), [`lb2_client_finish`](#lb2_client_finish), [`lb2_seal`](#lb2_seal), [`lb2_open`](#lb2_open), [`lb2_ratchet_for_session`](#lb2_ratchet_for_session), [`lb2_ratchet_init`](#lb2_ratchet_init), [`lb2_ratchet_advance`](#lb2_ratchet_advance), [`lb2_ratchet_seal`](#lb2_ratchet_seal), [`lb2_ratchet_open`](#lb2_ratchet_open), [`lb2_random_counter`](#lb2_random_counter)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_lb2_c__lb2_client_init(["lb2_client_init"])
    n_lb2_lb2_c__curve25519_donna(["curve25519_donna"])
    n_lb2_lb2_c__lb2_client_finish(["lb2_client_finish"])
    n_lb2_lb2_c__lb2_client_hello(["lb2_client_hello"])
    n_lb2_lb2_c__lb2_ratchet_init(["lb2_ratchet_init"])
    n_lb2_lb2_c__lb2_ratchet_for_session(["lb2_ratchet_for_session"])
    n_lb2_common_randombytes_h__randombytes["randombytes.randombytes"]
    n_lb2_mlkem_api_h__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair["api.PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair"]
    n_beacon_c__base64_encode["beacon.base64_encode"]
    n_lb2_mlkem_api_h__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec["api.PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec"]
    n_lb2_lb2_c__lb2_random_counter(["lb2_random_counter"])
    n_lb2_lb2_c__lb2_client_init --> n_lb2_lb2_c__curve25519_donna
    n_lb2_lb2_c__lb2_client_finish --> n_lb2_lb2_c__curve25519_donna
    n_lb2_lb2_c__lb2_client_finish --> n_lb2_lb2_c__lb2_client_hello
    n_lb2_lb2_c__lb2_ratchet_init --> n_lb2_lb2_c__lb2_ratchet_for_session
    n_lb2_lb2_c__lb2_client_init -.-> n_lb2_common_randombytes_h__randombytes
    n_lb2_lb2_c__lb2_client_init -.-> n_lb2_mlkem_api_h__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair
    n_lb2_lb2_c__lb2_client_hello -.-> n_beacon_c__base64_encode
    n_lb2_lb2_c__lb2_client_finish -.-> n_lb2_mlkem_api_h__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec
    n_lb2_lb2_c__lb2_random_counter -.-> n_lb2_common_randombytes_h__randombytes
```

## Functions

<a id="curve25519_donna"></a>

### `curve25519_donna`

`function` `extern` | [lb2/lb2.c:10](../../lb2/lb2.c#L10)

```c
extern int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `mypublic` | `uint8_t *` |  |  |
| `secret` | `uint8_t *` |  |  |
| `basepoint` | `uint8_t *` |  |  |

**Returns:** `int`

*Called by:* [`lb2_client_finish`](#lb2_client_finish), [`lb2_client_init`](#lb2_client_init)

---

<a id="lb2_session_id_valid"></a>

### `lb2_session_id_valid`

`function` | [lb2/lb2.c:97](../../lb2/lb2.c#L97)

```c
int lb2_session_id_valid(const char *id, size_t len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `id` | `char *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

---

<a id="lb2_json_field"></a>

### `lb2_json_field`

`function` | [lb2/lb2.c:134](../../lb2/lb2.c#L134)

```c
int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `json` | `char *` |  |  |
| `len` | `size_t` |  |  |
| `key` | `char *` |  |  |
| `val` | `char **` |  |  |
| `val_len` | `size_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_replay_init"></a>

### `lb2_replay_init`

`function` | [lb2/lb2.c:340](../../lb2/lb2.c#L340)

```c
void lb2_replay_init(lb2_replay_t *r)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_replay_t *` |  |  |

---

<a id="lb2_client_init"></a>

### `lb2_client_init`

`function` | [lb2/lb2.c:373](../../lb2/lb2.c#L373)

```c
int lb2_client_init(lb2_client_t *c)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `c` | `lb2_client_t *` |  |  |

**Returns:** `int`

*Calls:* [`randombytes`](lb2.common.randombytes.h.md#randombytes), [`curve25519_donna`](#curve25519_donna), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`](lb2.mlkem.api.h.md#pqclean_mlkem768_clean_crypto_kem_keypair)

---

<a id="lb2_client_hello"></a>

### `lb2_client_hello`

`function` | [lb2/lb2.c:382](../../lb2/lb2.c#L382)

```c
int lb2_client_hello(lb2_client_t *c, const char **out, size_t *out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `c` | `lb2_client_t *` |  |  |
| `out` | `char **` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `int`

*Calls:* [`base64_encode`](beacon.c.md#base64_encode)

*Called by:* [`lb2_client_finish`](#lb2_client_finish)

---

<a id="lb2_client_finish"></a>

### `lb2_client_finish`

`function` | [lb2/lb2.c:400](../../lb2/lb2.c#L400)

```c
int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len, lb2_session_keys_t *keys)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `c` | `lb2_client_t *` |  |  |
| `reply` | `char *` |  |  |
| `reply_len` | `size_t` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |

**Returns:** `int`

*Calls:* [`curve25519_donna`](#curve25519_donna), [`lb2_client_hello`](#lb2_client_hello), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.api.h.md#pqclean_mlkem768_clean_crypto_kem_dec)

---

<a id="lb2_seal"></a>

### `lb2_seal`

`function` | [lb2/lb2.c:423](../../lb2/lb2.c#L423)

```c
int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `keys` | `lb2_session_keys_t *` |  |  |
| `direction` | `int` |  |  |
| `counter` | `uint64_t` |  |  |
| `plaintext` | `uint8_t *` |  |  |
| `plaintext_len` | `size_t` |  |  |
| `aad` | `uint8_t *` |  |  |
| `aad_len` | `size_t` |  |  |
| `out` | `uint8_t *` |  |  |
| `out_cap` | `size_t` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_open"></a>

### `lb2_open`

`function` | [lb2/lb2.c:452](../../lb2/lb2.c#L452)

```c
int lb2_open(const lb2_session_keys_t *keys, int direction, const uint8_t *frame, size_t frame_len, const uint8_t *aad, size_t aad_len, lb2_replay_t *replay, uint8_t *out, size_t out_cap, size_t *out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `keys` | `lb2_session_keys_t *` |  |  |
| `direction` | `int` |  |  |
| `frame` | `uint8_t *` |  |  |
| `frame_len` | `size_t` |  |  |
| `aad` | `uint8_t *` |  |  |
| `aad_len` | `size_t` |  |  |
| `replay` | `lb2_replay_t *` |  |  |
| `out` | `uint8_t *` |  |  |
| `out_cap` | `size_t` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_ratchet_for_session"></a>

### `lb2_ratchet_for_session`

`function` | [lb2/lb2.c:561](../../lb2/lb2.c#L561)

```c
int lb2_ratchet_for_session(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |
| `role` | `int` |  |  |

**Returns:** `int`

*Called by:* [`lb2_ratchet_init`](#lb2_ratchet_init)

---

<a id="lb2_ratchet_init"></a>

### `lb2_ratchet_init`

`function` | [lb2/lb2.c:578](../../lb2/lb2.c#L578)

```c
int lb2_ratchet_init(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |
| `role` | `int` |  |  |

**Returns:** `int`

*Calls:* [`lb2_ratchet_for_session`](#lb2_ratchet_for_session)

---

<a id="lb2_ratchet_advance"></a>

### `lb2_ratchet_advance`

`function` | [lb2/lb2.c:582](../../lb2/lb2.c#L582)

```c
int lb2_ratchet_advance(lb2_ratchet_t *r)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_ratchet_seal"></a>

### `lb2_ratchet_seal`

`function` | [lb2/lb2.c:601](../../lb2/lb2.c#L601)

```c
int lb2_ratchet_seal(lb2_ratchet_t *r, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uint64_t *epoch_out, uint64_t *counter_out)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |
| `plaintext` | `uint8_t *` |  |  |
| `plaintext_len` | `size_t` |  |  |
| `aad` | `uint8_t *` |  |  |
| `aad_len` | `size_t` |  |  |
| `out` | `uint8_t *` |  |  |
| `out_cap` | `size_t` |  |  |
| `out_len` | `size_t *` |  |  |
| `epoch_out` | `uint64_t *` |  |  |
| `counter_out` | `uint64_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_ratchet_open"></a>

### `lb2_ratchet_open`

`function` | [lb2/lb2.c:632](../../lb2/lb2.c#L632)

```c
int lb2_ratchet_open(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter, const uint8_t *blob, size_t blob_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |
| `epoch` | `uint64_t` |  |  |
| `counter` | `uint64_t` |  |  |
| `blob` | `uint8_t *` |  |  |
| `blob_len` | `size_t` |  |  |
| `aad` | `uint8_t *` |  |  |
| `aad_len` | `size_t` |  |  |
| `out` | `uint8_t *` |  |  |
| `out_cap` | `size_t` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_random_counter"></a>

### `lb2_random_counter`

`function` | [lb2/lb2.c:655](../../lb2/lb2.c#L655)

```c
uint64_t lb2_random_counter(void)
```

**Returns:** `uint64_t`

*Calls:* [`randombytes`](lb2.common.randombytes.h.md#randombytes)

---
