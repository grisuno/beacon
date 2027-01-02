# `lb2/lb2.h`

> Source: [lb2/lb2.h:1](../../lb2/lb2.h#L1) | language `h` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`lb2_session_keys_t`](#lb2_session_keys_t), [`lb2_server_identity_t`](#lb2_server_identity_t), [`lb2_client_t`](#lb2_client_t), [`lb2_replay_t`](#lb2_replay_t), [`lb2_ratchet_skipped_t`](#lb2_ratchet_skipped_t), [`lb2_ratchet_t`](#lb2_ratchet_t)
- **Functions:** [`lb2_client_init`](#lb2_client_init), [`lb2_client_hello`](#lb2_client_hello), [`lb2_client_finish`](#lb2_client_finish), [`lb2_seal`](#lb2_seal), [`lb2_open`](#lb2_open), [`lb2_replay_init`](#lb2_replay_init), [`lb2_random_counter`](#lb2_random_counter), [`lb2_json_field`](#lb2_json_field), [`lb2_session_id_valid`](#lb2_session_id_valid), [`lb2_ratchet_for_session`](#lb2_ratchet_for_session), [`lb2_ratchet_init`](#lb2_ratchet_init), [`lb2_ratchet_advance`](#lb2_ratchet_advance), [`lb2_ratchet_seal`](#lb2_ratchet_seal), [`lb2_ratchet_open`](#lb2_ratchet_open), [`lb2_ratchet_seal_frame`](#lb2_ratchet_seal_frame), [`lb2_ratchet_open_frame`](#lb2_ratchet_open_frame), [`lb2_server_identity_from_private`](#lb2_server_identity_from_private), [`lb2_server_identity_generate`](#lb2_server_identity_generate)
- **Macros:** [`LB2_PROTOCOL_ID`](#lb2_protocol_id), [`LB2_KEM_SUITE`](#lb2_kem_suite), [`LB2_VERSION`](#lb2_version), [`LB2_MAGIC`](#lb2_magic), [`LB2_HEADER_BYTES`](#lb2_header_bytes), [`LB2_TAG_BYTES`](#lb2_tag_bytes), [`LB2_KEY_BYTES`](#lb2_key_bytes), [`LB2_MLKEM_PK_BYTES`](#lb2_mlkem_pk_bytes), [`LB2_MLKEM_SK_BYTES`](#lb2_mlkem_sk_bytes), [`LB2_MLKEM_CT_BYTES`](#lb2_mlkem_ct_bytes), [`LB2_REPLAY_WINDOW`](#lb2_replay_window), [`LB2_MAX_FRAME`](#lb2_max_frame), [`LB2_RATCHET_MAX_SKIPPED`](#lb2_ratchet_max_skipped), [`LB2_RATCHET_ADVANCE_MESSAGES`](#lb2_ratchet_advance_messages), [`LB2_RATCHET_FRAME_MAGIC`](#lb2_ratchet_frame_magic), [`LB2_RATCHET_FRAME_VERSION`](#lb2_ratchet_frame_version), [`LB2_RATCHET_FRAME_HEADER_BYTES`](#lb2_ratchet_frame_header_bytes)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class lb2_session_keys_t
    <<struct>> lb2_session_keys_t
    class lb2_server_identity_t
    <<struct>> lb2_server_identity_t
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

`struct` | [lb2/lb2.h:23](../../lb2/lb2.h#L23)

```c
typedef struct
```

---

<a id="lb2_server_identity_t"></a>

### `lb2_server_identity_t`

`struct` | [lb2/lb2.h:29](../../lb2/lb2.h#L29)

```c
typedef struct
```

---

<a id="lb2_client_t"></a>

### `lb2_client_t`

`struct` | [lb2/lb2.h:34](../../lb2/lb2.h#L34)

```c
typedef struct
```

---

<a id="lb2_replay_t"></a>

### `lb2_replay_t`

`struct` | [lb2/lb2.h:45](../../lb2/lb2.h#L45)

```c
typedef struct
```

---

<a id="lb2_ratchet_skipped_t"></a>

### `lb2_ratchet_skipped_t`

`struct` | [lb2/lb2.h:69](../../lb2/lb2.h#L69)

```c
typedef struct
```

---

<a id="lb2_ratchet_t"></a>

### `lb2_ratchet_t`

`struct` | [lb2/lb2.h:75](../../lb2/lb2.h#L75)

```c
typedef struct
```

---

## Functions

<a id="lb2_client_init"></a>

### `lb2_client_init`

`function` | [lb2/lb2.h:51](../../lb2/lb2.h#L51)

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

`function` | [lb2/lb2.h:52](../../lb2/lb2.h#L52)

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

`function` | [lb2/lb2.h:53](../../lb2/lb2.h#L53)

```c
int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len, const uint8_t pinned_server_pub[32], lb2_session_keys_t *keys);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `client` | `lb2_client_t *` |  |  |
| `reply` | `char *` |  |  |
| `reply_len` | `size_t` |  |  |
| `pinned_server_pub` | `uint8_t [32]` |  |  |
| `keys` | `lb2_session_keys_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_seal"></a>

### `lb2_seal`

`function` | [lb2/lb2.h:55](../../lb2/lb2.h#L55)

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

`function` | [lb2/lb2.h:59](../../lb2/lb2.h#L59)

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

`function` | [lb2/lb2.h:64](../../lb2/lb2.h#L64)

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

`function` | [lb2/lb2.h:65](../../lb2/lb2.h#L65)

```c
uint64_t lb2_random_counter(void);
```

**Returns:** `uint64_t`

---

<a id="lb2_json_field"></a>

### `lb2_json_field`

`function` | [lb2/lb2.h:66](../../lb2/lb2.h#L66)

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

`function` | [lb2/lb2.h:67](../../lb2/lb2.h#L67)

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

`function` | [lb2/lb2.h:87](../../lb2/lb2.h#L87)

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

`function` | [lb2/lb2.h:88](../../lb2/lb2.h#L88)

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

`function` | [lb2/lb2.h:89](../../lb2/lb2.h#L89)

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

`function` | [lb2/lb2.h:90](../../lb2/lb2.h#L90)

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

`function` | [lb2/lb2.h:94](../../lb2/lb2.h#L94)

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

<a id="lb2_ratchet_seal_frame"></a>

### `lb2_ratchet_seal_frame`

`function` | [lb2/lb2.h:98](../../lb2/lb2.h#L98)

```c
int lb2_ratchet_seal_frame(lb2_ratchet_t *ratchet, int direction, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len, uint64_t *epoch_out, uint64_t *counter_out)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ratchet` | `lb2_ratchet_t *` |  |  |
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

---

<a id="lb2_ratchet_open_frame"></a>

### `lb2_ratchet_open_frame`

`function` | [lb2/lb2.h:103](../../lb2/lb2.h#L103)

```c
int lb2_ratchet_open_frame(lb2_ratchet_t *ratchet, int expected_direction, const uint8_t *frame, size_t frame_len, const uint8_t *aad, size_t aad_len, uint8_t *out, size_t out_cap, size_t *out_len);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ratchet` | `lb2_ratchet_t *` |  |  |
| `expected_direction` | `int` |  |  |
| `frame` | `uint8_t *` |  |  |
| `frame_len` | `size_t` |  |  |
| `aad` | `uint8_t *` |  |  |
| `aad_len` | `size_t` |  |  |
| `out` | `uint8_t *` |  |  |
| `out_cap` | `size_t` |  |  |
| `out_len` | `size_t *` |  |  |

**Returns:** `int`

---

<a id="lb2_server_identity_from_private"></a>

### `lb2_server_identity_from_private`

`function` | [lb2/lb2.h:107](../../lb2/lb2.h#L107)

```c
int lb2_server_identity_from_private(lb2_server_identity_t *identity, const uint8_t sk[32]);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `identity` | `lb2_server_identity_t *` |  |  |
| `sk` | `uint8_t [32]` |  |  |

**Returns:** `int`

---

<a id="lb2_server_identity_generate"></a>

### `lb2_server_identity_generate`

`function` | [lb2/lb2.h:108](../../lb2/lb2.h#L108)

```c
int lb2_server_identity_generate(lb2_server_identity_t *identity);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `identity` | `lb2_server_identity_t *` |  |  |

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

<a id="lb2_ratchet_advance_messages"></a>

### `LB2_RATCHET_ADVANCE_MESSAGES`

`macro` | [lb2/lb2.h:18](../../lb2/lb2.h#L18)

```c
#define LB2_RATCHET_ADVANCE_MESSAGES
```

---

<a id="lb2_ratchet_frame_magic"></a>

### `LB2_RATCHET_FRAME_MAGIC`

`macro` | [lb2/lb2.h:19](../../lb2/lb2.h#L19)

```c
#define LB2_RATCHET_FRAME_MAGIC
```

---

<a id="lb2_ratchet_frame_version"></a>

### `LB2_RATCHET_FRAME_VERSION`

`macro` | [lb2/lb2.h:20](../../lb2/lb2.h#L20)

```c
#define LB2_RATCHET_FRAME_VERSION
```

---

<a id="lb2_ratchet_frame_header_bytes"></a>

### `LB2_RATCHET_FRAME_HEADER_BYTES`

`macro` | [lb2/lb2.h:21](../../lb2/lb2.h#L21)

```c
#define LB2_RATCHET_FRAME_HEADER_BYTES
```

---
