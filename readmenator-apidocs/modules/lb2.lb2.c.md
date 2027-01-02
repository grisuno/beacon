# `lb2/lb2.c`

> Source: [lb2/lb2.c:1](../../lb2/lb2.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`curve25519_donna`](#curve25519_donna), [`lb2_session_id_valid`](#lb2_session_id_valid), [`lb2_json_field`](#lb2_json_field), [`lb2_replay_init`](#lb2_replay_init), [`lb2_server_identity_from_private`](#lb2_server_identity_from_private), [`lb2_server_identity_generate`](#lb2_server_identity_generate), [`lb2_client_init`](#lb2_client_init), [`lb2_client_hello`](#lb2_client_hello), [`lb2_client_finish`](#lb2_client_finish), [`lb2_seal`](#lb2_seal), [`lb2_open`](#lb2_open), [`lb2_ratchet_for_session`](#lb2_ratchet_for_session), [`lb2_ratchet_init`](#lb2_ratchet_init), [`lb2_ratchet_advance`](#lb2_ratchet_advance), [`lb2_ratchet_seal`](#lb2_ratchet_seal), [`lb2_ratchet_open`](#lb2_ratchet_open), [`lb2_ratchet_seal_frame`](#lb2_ratchet_seal_frame), [`lb2_ratchet_open_frame`](#lb2_ratchet_open_frame), [`lb2_random_counter`](#lb2_random_counter)
- **Macros:** [`LB2_SERVER_AUTH_DOMAIN_LEN`](#lb2_server_auth_domain_len)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_lb2_lb2_c__lb2_server_identity_from_private(["lb2_server_identity_from_private"])
    n_lb2_lb2_c__curve25519_donna(["curve25519_donna"])
    n_lb2_lb2_c__lb2_server_identity_generate(["lb2_server_identity_generate"])
    n_lb2_lb2_c__lb2_client_init(["lb2_client_init"])
    n_lb2_lb2_c__lb2_client_finish(["lb2_client_finish"])
    n_lb2_lb2_c__lb2_client_hello(["lb2_client_hello"])
    n_lb2_lb2_c__lb2_ratchet_init(["lb2_ratchet_init"])
    n_lb2_lb2_c__lb2_ratchet_for_session(["lb2_ratchet_for_session"])
    n_lb2_lb2_c__lb2_ratchet_seal(["lb2_ratchet_seal"])
    n_lb2_lb2_c__lb2_ratchet_advance(["lb2_ratchet_advance"])
    n_lb2_lb2_c__lb2_ratchet_seal_frame(["lb2_ratchet_seal_frame"])
    n_lb2_lb2_c__lb2_ratchet_open_frame(["lb2_ratchet_open_frame"])
    n_lb2_lb2_c__lb2_ratchet_open(["lb2_ratchet_open"])
    n_lb2_common_randombytes_h__randombytes["randombytes.randombytes"]
    n_lb2_mlkem_api_h__PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair["api.PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair"]
    n_beacon_c__base64_encode["beacon.base64_encode"]
    n_lb2_mlkem_api_h__PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec["api.PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec"]
    n_lb2_lb2_c__lb2_random_counter(["lb2_random_counter"])
    n_lb2_lb2_c__lb2_server_identity_from_private --> n_lb2_lb2_c__curve25519_donna
    n_lb2_lb2_c__lb2_server_identity_generate --> n_lb2_lb2_c__lb2_server_identity_from_private
    n_lb2_lb2_c__lb2_client_init --> n_lb2_lb2_c__curve25519_donna
    n_lb2_lb2_c__lb2_client_finish --> n_lb2_lb2_c__curve25519_donna
    n_lb2_lb2_c__lb2_client_finish --> n_lb2_lb2_c__lb2_client_hello
    n_lb2_lb2_c__lb2_ratchet_init --> n_lb2_lb2_c__lb2_ratchet_for_session
    n_lb2_lb2_c__lb2_ratchet_seal --> n_lb2_lb2_c__lb2_ratchet_advance
    n_lb2_lb2_c__lb2_ratchet_seal_frame --> n_lb2_lb2_c__lb2_ratchet_seal
    n_lb2_lb2_c__lb2_ratchet_open_frame --> n_lb2_lb2_c__lb2_ratchet_open
    n_lb2_lb2_c__lb2_server_identity_generate -.-> n_lb2_common_randombytes_h__randombytes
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

*Called by:* [`lb2_client_finish`](#lb2_client_finish), [`lb2_client_init`](#lb2_client_init), [`lb2_server_identity_from_private`](#lb2_server_identity_from_private)

---

<a id="lb2_session_id_valid"></a>

### `lb2_session_id_valid`

`function` | [lb2/lb2.c:111](../../lb2/lb2.c#L111)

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

`function` | [lb2/lb2.c:163](../../lb2/lb2.c#L163)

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

`function` | [lb2/lb2.c:421](../../lb2/lb2.c#L421)

```c
void lb2_replay_init(lb2_replay_t *r)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_replay_t *` |  |  |

---

<a id="lb2_server_identity_from_private"></a>

### `lb2_server_identity_from_private`

`function` | [lb2/lb2.c:455](../../lb2/lb2.c#L455)

```c
int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32])
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `identity` | `lb2_server_identity_t *` |  |  |
| `sk` | `uint8_t [32]` |  |  |

**Returns:** `int`

*Calls:* [`curve25519_donna`](#curve25519_donna)

*Called by:* [`lb2_server_identity_generate`](#lb2_server_identity_generate)

---

<a id="lb2_server_identity_generate"></a>

### `lb2_server_identity_generate`

`function` | [lb2/lb2.c:470](../../lb2/lb2.c#L470)

```c
int lb2_server_identity_generate(lb2_server_identity_t *identity)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `identity` | `lb2_server_identity_t *` |  |  |

**Returns:** `int`

*Calls:* [`randombytes`](lb2.common.randombytes.h.md#randombytes), [`lb2_server_identity_from_private`](#lb2_server_identity_from_private)

---

<a id="lb2_client_init"></a>

### `lb2_client_init`

`function` | [lb2/lb2.c:479](../../lb2/lb2.c#L479)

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

`function` | [lb2/lb2.c:495](../../lb2/lb2.c#L495)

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

`function` | [lb2/lb2.c:513](../../lb2/lb2.c#L513)

```c
int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len, const uint8_t pinned_server_pub[32], lb2_session_keys_t *keys)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `c` | `lb2_client_t *` |  |  |
| `reply` | `char *` |  |  |
| `reply_len` | `size_t` |  |  |
| `pinned_server_pub` | `uint8_t [32]` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |

**Returns:** `int`

*Calls:* [`curve25519_donna`](#curve25519_donna), [`lb2_client_hello`](#lb2_client_hello), [`PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec`](lb2.mlkem.api.h.md#pqclean_mlkem768_clean_crypto_kem_dec)

---

<a id="lb2_seal"></a>

### `lb2_seal`

`function` | [lb2/lb2.c:580](../../lb2/lb2.c#L580)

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

`function` | [lb2/lb2.c:609](../../lb2/lb2.c#L609)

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

`function` | [lb2/lb2.c:765](../../lb2/lb2.c#L765)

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

`function` | [lb2/lb2.c:786](../../lb2/lb2.c#L786)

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

`function` | [lb2/lb2.c:790](../../lb2/lb2.c#L790)

```c
int lb2_ratchet_advance(lb2_ratchet_t *r)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |

**Returns:** `int`

*Called by:* [`lb2_ratchet_seal`](#lb2_ratchet_seal)

---

<a id="lb2_ratchet_seal"></a>

### `lb2_ratchet_seal`

`function` | [lb2/lb2.c:801](../../lb2/lb2.c#L801)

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

*Calls:* [`lb2_ratchet_advance`](#lb2_ratchet_advance)

*Called by:* [`lb2_ratchet_seal_frame`](#lb2_ratchet_seal_frame)

---

<a id="lb2_ratchet_open"></a>

### `lb2_ratchet_open`

`function` | [lb2/lb2.c:848](../../lb2/lb2.c#L848)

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

*Called by:* [`lb2_ratchet_open_frame`](#lb2_ratchet_open_frame)

---

<a id="lb2_ratchet_seal_frame"></a>

### `lb2_ratchet_seal_frame`

`function` | [lb2/lb2.c:919](../../lb2/lb2.c#L919)

```c
int lb2_ratchet_seal_frame(lb2_ratchet_t *r, int direction, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uint64_t *epoch_out, uint64_t *counter_out)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |
| `direction` | `int` |  |  |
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

*Calls:* [`lb2_ratchet_seal`](#lb2_ratchet_seal)

---

<a id="lb2_ratchet_open_frame"></a>

### `lb2_ratchet_open_frame`

`function` | [lb2/lb2.c:963](../../lb2/lb2.c#L963)

```c
int lb2_ratchet_open_frame(lb2_ratchet_t *r, int expected_direction, const uint8_t *frame, size_t frame_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `r` | `lb2_ratchet_t *` |  |  |
| `expected_direction` | `int` |  |  |
| `frame` | `uint8_t *` |  |  |
| `frame_len` | `size_t` |  |  |
| `aad` | `uint8_t *` |  |  |
| `aad_len` | `size_t` |  |  |
| `out` | `uint8_t *` |  |  |
| `out_cap` | `size_t` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `int`

*Calls:* [`lb2_ratchet_open`](#lb2_ratchet_open)

---

<a id="lb2_random_counter"></a>

### `lb2_random_counter`

`function` | [lb2/lb2.c:992](../../lb2/lb2.c#L992)

```c
uint64_t lb2_random_counter(void)
```

**Returns:** `uint64_t`

*Calls:* [`randombytes`](lb2.common.randombytes.h.md#randombytes)

---

## Macros

<a id="lb2_server_auth_domain_len"></a>

### `LB2_SERVER_AUTH_DOMAIN_LEN`

`macro` | [lb2/lb2.c:321](../../lb2/lb2.c#L321)

```c
#define LB2_SERVER_AUTH_DOMAIN_LEN
```

---
