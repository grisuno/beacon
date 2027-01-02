# `lb2/lb2.h`

> Source: [lb2/lb2.h:1](../../lb2/lb2.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`lb2_session_keys_t`](#lb2_session_keys_t), [`lb2_client_t`](#lb2_client_t), [`lb2_replay_t`](#lb2_replay_t), [`lb2_ratchet_skipped_t`](#lb2_ratchet_skipped_t), [`lb2_ratchet_t`](#lb2_ratchet_t)
- **Functions:** [`lb2_client_init`](#lb2_client_init), [`lb2_client_hello`](#lb2_client_hello), [`lb2_client_finish`](#lb2_client_finish), [`lb2_seal`](#lb2_seal), [`lb2_open`](#lb2_open), [`lb2_replay_init`](#lb2_replay_init), [`lb2_random_counter`](#lb2_random_counter), [`lb2_json_field`](#lb2_json_field), [`lb2_session_id_valid`](#lb2_session_id_valid), [`lb2_ratchet_for_session`](#lb2_ratchet_for_session), [`lb2_ratchet_init`](#lb2_ratchet_init), [`lb2_ratchet_advance`](#lb2_ratchet_advance), [`lb2_ratchet_seal`](#lb2_ratchet_seal), [`lb2_ratchet_open`](#lb2_ratchet_open)
- **Macros:** [`LB2_PROTOCOL_ID`](#lb2_protocol_id), [`LB2_KEM_SUITE`](#lb2_kem_suite), [`LB2_VERSION`](#lb2_version), [`LB2_MAGIC`](#lb2_magic), [`LB2_HEADER_BYTES`](#lb2_header_bytes), [`LB2_TAG_BYTES`](#lb2_tag_bytes), [`LB2_KEY_BYTES`](#lb2_key_bytes), [`LB2_MLKEM_PK_BYTES`](#lb2_mlkem_pk_bytes), [`LB2_MLKEM_SK_BYTES`](#lb2_mlkem_sk_bytes), [`LB2_MLKEM_CT_BYTES`](#lb2_mlkem_ct_bytes), [`LB2_REPLAY_WINDOW`](#lb2_replay_window), [`LB2_MAX_FRAME`](#lb2_max_frame), [`LB2_RATCHET_MAX_SKIPPED`](#lb2_ratchet_max_skipped)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class lb2_session_keys_t
    <<struct>> lb2_session_keys_t
    class lb2_client_t
    <<struct>> lb2_client_t
    class lb2_replay_t
    <<struct>> lb2_replay_t
    class lb2_ratchet_skipped_t
    <<struct>> lb2_ratchet_skipped_t
    class lb2_ratchet_t
    <<struct>> lb2_ratchet_t
```

## Structs

<a id="lb2_session_keys_t"></a>

### `lb2_session_keys_t`

`struct` | [lb2/lb2.h:19](../../lb2/lb2.h#L19)

```c
typedef struct
```

---

<a id="lb2_client_t"></a>

### `lb2_client_t`

`struct` | [lb2/lb2.h:25](../../lb2/lb2.h#L25)

```c
typedef struct
```

---

<a id="lb2_replay_t"></a>

### `lb2_replay_t`

`struct` | [lb2/lb2.h:36](../../lb2/lb2.h#L36)

```c
typedef struct
```

---

<a id="lb2_ratchet_skipped_t"></a>

### `lb2_ratchet_skipped_t`

`struct` | [lb2/lb2.h:59](../../lb2/lb2.h#L59)

```c
typedef struct
```

---

<a id="lb2_ratchet_t"></a>

### `lb2_ratchet_t`

`struct` | [lb2/lb2.h:65](../../lb2/lb2.h#L65)

```c
typedef struct
```

---

## Functions

<a id="lb2_client_init"></a>

### `lb2_client_init`

`function` | [lb2/lb2.h:42](../../lb2/lb2.h#L42)

```c
int lb2_client_init(lb2_client_t *client);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `client` | `lb2_client_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_client_hello"></a>

### `lb2_client_hello`

`function` | [lb2/lb2.h:43](../../lb2/lb2.h#L43)

```c
int lb2_client_hello(lb2_client_t *client, const char **out, size_t *out_len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `client` | `lb2_client_t *` |  |  |
| `out` | `char **` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_client_finish"></a>

### `lb2_client_finish`

`function` | [lb2/lb2.h:44](../../lb2/lb2.h#L44)

```c
int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len, lb2_session_keys_t *keys);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `client` | `lb2_client_t *` |  |  |
| `reply` | `char *` |  |  |
| `reply_len` | `size_t` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_seal"></a>

### `lb2_seal`

`function` | [lb2/lb2.h:45](../../lb2/lb2.h#L45)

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

`function` | [lb2/lb2.h:49](../../lb2/lb2.h#L49)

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

<a id="lb2_replay_init"></a>

### `lb2_replay_init`

`function` | [lb2/lb2.h:54](../../lb2/lb2.h#L54)

```c
void lb2_replay_init(lb2_replay_t *replay);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `replay` | `lb2_replay_t *` |  |  |

---

<a id="lb2_random_counter"></a>

### `lb2_random_counter`

`function` | [lb2/lb2.h:55](../../lb2/lb2.h#L55)

```c
uint64_t lb2_random_counter(void);
```

**Returns:** `uint64_t`

---

<a id="lb2_json_field"></a>

### `lb2_json_field`

`function` | [lb2/lb2.h:56](../../lb2/lb2.h#L56)

```c
int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len);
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

<a id="lb2_session_id_valid"></a>

### `lb2_session_id_valid`

`function` | [lb2/lb2.h:57](../../lb2/lb2.h#L57)

```c
int lb2_session_id_valid(const char *id, size_t len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `id` | `char *` |  |  |
| `len` | `size_t` |  |  |

**Returns:** `int`

---

<a id="lb2_ratchet_for_session"></a>

### `lb2_ratchet_for_session`

`function` | [lb2/lb2.h:76](../../lb2/lb2.h#L76)

```c
int lb2_ratchet_for_session(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ratchet` | `lb2_ratchet_t *` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |
| `role` | `int` |  |  |

**Returns:** `int`

---

<a id="lb2_ratchet_init"></a>

### `lb2_ratchet_init`

`function` | [lb2/lb2.h:77](../../lb2/lb2.h#L77)

```c
int lb2_ratchet_init(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ratchet` | `lb2_ratchet_t *` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |
| `role` | `int` |  |  |

**Returns:** `int`

---

<a id="lb2_ratchet_advance"></a>

### `lb2_ratchet_advance`

`function` | [lb2/lb2.h:78](../../lb2/lb2.h#L78)

```c
int lb2_ratchet_advance(lb2_ratchet_t *ratchet);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ratchet` | `lb2_ratchet_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_ratchet_seal"></a>

### `lb2_ratchet_seal`

`function` | [lb2/lb2.h:79](../../lb2/lb2.h#L79)

```c
int lb2_ratchet_seal(lb2_ratchet_t *ratchet, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uint64_t *epoch_out, uint64_t *counter_out)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ratchet` | `lb2_ratchet_t *` |  |  |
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

`function` | [lb2/lb2.h:83](../../lb2/lb2.h#L83)

```c
int lb2_ratchet_open(lb2_ratchet_t *ratchet, uint64_t epoch, uint64_t counter, const uint8_t *blob, size_t blob_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ratchet` | `lb2_ratchet_t *` |  |  |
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

## Macros

<a id="lb2_protocol_id"></a>

### `LB2_PROTOCOL_ID`

`macro` | [lb2/lb2.h:5](../../lb2/lb2.h#L5)

```c
#define LB2_PROTOCOL_ID
```

---

<a id="lb2_kem_suite"></a>

### `LB2_KEM_SUITE`

`macro` | [lb2/lb2.h:6](../../lb2/lb2.h#L6)

```c
#define LB2_KEM_SUITE
```

---

<a id="lb2_version"></a>

### `LB2_VERSION`

`macro` | [lb2/lb2.h:7](../../lb2/lb2.h#L7)

```c
#define LB2_VERSION
```

---

<a id="lb2_magic"></a>

### `LB2_MAGIC`

`macro` | [lb2/lb2.h:8](../../lb2/lb2.h#L8)

```c
#define LB2_MAGIC
```

---

<a id="lb2_header_bytes"></a>

### `LB2_HEADER_BYTES`

`macro` | [lb2/lb2.h:9](../../lb2/lb2.h#L9)

```c
#define LB2_HEADER_BYTES
```

---

<a id="lb2_tag_bytes"></a>

### `LB2_TAG_BYTES`

`macro` | [lb2/lb2.h:10](../../lb2/lb2.h#L10)

```c
#define LB2_TAG_BYTES
```

---

<a id="lb2_key_bytes"></a>

### `LB2_KEY_BYTES`

`macro` | [lb2/lb2.h:11](../../lb2/lb2.h#L11)

```c
#define LB2_KEY_BYTES
```

---

<a id="lb2_mlkem_pk_bytes"></a>

### `LB2_MLKEM_PK_BYTES`

`macro` | [lb2/lb2.h:12](../../lb2/lb2.h#L12)

```c
#define LB2_MLKEM_PK_BYTES
```

---

<a id="lb2_mlkem_sk_bytes"></a>

### `LB2_MLKEM_SK_BYTES`

`macro` | [lb2/lb2.h:13](../../lb2/lb2.h#L13)

```c
#define LB2_MLKEM_SK_BYTES
```

---

<a id="lb2_mlkem_ct_bytes"></a>

### `LB2_MLKEM_CT_BYTES`

`macro` | [lb2/lb2.h:14](../../lb2/lb2.h#L14)

```c
#define LB2_MLKEM_CT_BYTES
```

---

<a id="lb2_replay_window"></a>

### `LB2_REPLAY_WINDOW`

`macro` | [lb2/lb2.h:15](../../lb2/lb2.h#L15)

```c
#define LB2_REPLAY_WINDOW
```

---

<a id="lb2_max_frame"></a>

### `LB2_MAX_FRAME`

`macro` | [lb2/lb2.h:16](../../lb2/lb2.h#L16)

```c
#define LB2_MAX_FRAME
```

---

<a id="lb2_ratchet_max_skipped"></a>

### `LB2_RATCHET_MAX_SKIPPED`

`macro` | [lb2/lb2.h:17](../../lb2/lb2.h#L17)

```c
#define LB2_RATCHET_MAX_SKIPPED
```

---
