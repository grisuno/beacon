# `stub.c`

> Source: [stub.c:1](../../stub.c#L1) | language `c` | coverage 23.3% | [API index](../index.md)

## Contents

- **Structs:** [`_UNICODE_STRING`](#_unicode_string), [`_LDR_DATA_TABLE_ENTRY`](#_ldr_data_table_entry), [`_PEB_LDR_DATA`](#_peb_ldr_data), [`_PEB`](#_peb)
- **Type Aliases:** [`Length`](#length), [`InMemoryOrderLinks`](#inmemoryorderlinks), [`Length`](#length), [`Reserved1`](#reserved1)
- **Functions:** [`selfDestruct`](#selfdestruct), [`GetNtdllBase`](#getntdllbase), [`anti_analysis`](#anti_analysis), [`xor_data`](#xor_data), [`CryptHashData`](#crypthashdata), [`base64_decode`](#base64_decode), [`CryptStringToBinaryA`](#cryptstringtobinarya), [`download_payload`](#download_payload), [`main`](#main)
- **Macros:** [`C2_URL`](#c2_url), [`C2_HOST_A`](#c2_host_a), [`C2_PORT`](#c2_port), [`C2_PATH`](#c2_path), [`XOR_KEY`](#xor_key), [`MAX_PAYLOAD_SIZE`](#max_payload_size), [`STAGE_SHA256`](#stage_sha256), [`AA_SKIP_DEBUGGER`](#aa_skip_debugger), [`AA_SKIP_BIOS`](#aa_skip_bios), [`AA_SKIP_UPTIME`](#aa_skip_uptime), [`AA_SKIP_RAM`](#aa_skip_ram), [`AA_JITTER_SLEEP`](#aa_jitter_sleep)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class Length
    <<type_alias>> Length
    class _UNICODE_STRING
    <<struct>> _UNICODE_STRING
    class InMemoryOrderLinks
    <<type_alias>> InMemoryOrderLinks
    class _LDR_DATA_TABLE_ENTRY
    <<struct>> _LDR_DATA_TABLE_ENTRY
    class Length
    <<type_alias>> Length
    class _PEB_LDR_DATA
    <<struct>> _PEB_LDR_DATA
    class Reserved1
    <<type_alias>> Reserved1
    class _PEB
    <<struct>> _PEB
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_stub_c__base64_decode(["base64_decode"])
    n_stub_c__CryptStringToBinaryA(["CryptStringToBinaryA"])
    n_stub_c__main(["main"])
    n_stub_c__anti_analysis(["anti_analysis"])
    n_stub_c__download_payload(["download_payload"])
    n_stub_c__selfDestruct(["selfDestruct"])
    n_stub_c__xor_data(["xor_data"])
    n_stub_c__base64_decode --> n_stub_c__CryptStringToBinaryA
    n_stub_c__main --> n_stub_c__anti_analysis
    n_stub_c__main --> n_stub_c__base64_decode
    n_stub_c__main --> n_stub_c__download_payload
    n_stub_c__main --> n_stub_c__selfDestruct
    n_stub_c__main --> n_stub_c__xor_data
```

## Structs

<a id="_unicode_string"></a>

### `_UNICODE_STRING`

`struct` | [stub.c:21](../../stub.c#L21)

```c
typedef struct _UNICODE_STRING
```

=== STRUCTURES AND HELLGATE (for analysis evasion only) ===

---

<a id="_ldr_data_table_entry"></a>

### `_LDR_DATA_TABLE_ENTRY`

`struct` | [stub.c:27](../../stub.c#L27)

```c
typedef struct _LDR_DATA_TABLE_ENTRY
```

---

<a id="_peb_ldr_data"></a>

### `_PEB_LDR_DATA`

`struct` | [stub.c:37](../../stub.c#L37)

```c
typedef struct _PEB_LDR_DATA
```

---

<a id="_peb"></a>

### `_PEB`

`struct` | [stub.c:46](../../stub.c#L46)

```c
typedef struct _PEB
```

---

## Type Aliases

<a id="length"></a>

### `Length`

`type_alias` | [stub.c:21](../../stub.c#L21)

```c
typedef struct _UNICODE_STRING { USHORT Length;
```

=== STRUCTURES AND HELLGATE (for analysis evasion only) ===

---

<a id="inmemoryorderlinks"></a>

### `InMemoryOrderLinks`

`type_alias` | [stub.c:26](../../stub.c#L26)

```c
typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;
```

---

<a id="length"></a>

### `Length`

`type_alias` | [stub.c:36](../../stub.c#L36)

```c
typedef struct _PEB_LDR_DATA { DWORD Length;
```

---

<a id="reserved1"></a>

### `Reserved1`

`type_alias` | [stub.c:45](../../stub.c#L45)

```c
typedef struct _PEB { BYTE Reserved1[2];
```

---

## Functions

<a id="selfdestruct"></a>

### `selfDestruct`

`function` | [stub.c:56](../../stub.c#L56)

```c
void selfDestruct()
```

*Called by:* [`main`](#main)

---

<a id="getntdllbase"></a>

### `GetNtdllBase`

`function` | [stub.c:112](../../stub.c#L112)

```c
HMODULE GetNtdllBase()
```

**Returns:** `HMODULE`

---

<a id="anti_analysis"></a>

### `anti_analysis`

`function` | [stub.c:168](../../stub.c#L168)

```c
BOOL anti_analysis()
```

**Returns:** `BOOL`

*Called by:* [`main`](#main)

---

<a id="xor_data"></a>

### `xor_data`

`function` | [stub.c:204](../../stub.c#L204)

```c
void xor_data(unsigned char* data, size_t len)
```

=== XOR + BASE64 ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `unsigned char*` |  |  |
| `len` | `size_t` |  |  |

*Called by:* [`main`](#main)

---

<a id="crypthashdata"></a>

### `CryptHashData`

`function` | [stub.c:217](../../stub.c#L217)

```c
&& CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `len` | `(DWORD)` |  |  |
| `0` |  |  |  |

**Returns:** `&&`

---

<a id="base64_decode"></a>

### `base64_decode`

`function` | [stub.c:234](../../stub.c#L234)

```c
BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `input` | `LPCSTR` |  |  |
| `input_len` | `DWORD` |  |  |
| `output` | `BYTE**` |  |  |
| `output_len` | `DWORD*` |  |  |

**Returns:** `BOOL`

*Calls:* [`CryptStringToBinaryA`](#cryptstringtobinarya)

*Called by:* [`main`](#main)

---

<a id="cryptstringtobinarya"></a>

### `CryptStringToBinaryA`

`function` | [stub.c:238](../../stub.c#L238)

```c
return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `output` |  |  |  |

**Returns:** `return *output &&`

*Called by:* [`base64_decode`](beacon.c.md#base64_decode), [`base64_decode`](#base64_decode)

---

<a id="download_payload"></a>

### `download_payload`

`function` | [stub.c:244](../../stub.c#L244)

```c
HGLOBAL download_payload()
```

=== DESCARGA === WinHttp (not WinInet): WinInet is unsupported in session 0 services (WinRM, scheduled tasks) and silently fails there.

Session 0 safe.

**Returns:** `HGLOBAL`

*Called by:* [`main`](#main)

---

<a id="main"></a>

### `main`

`function` | [stub.c:328](../../stub.c#L328)

```c
int main()
```

=== MAIN ===

**Returns:** `int`

*Calls:* [`anti_analysis`](#anti_analysis), [`base64_decode`](#base64_decode), [`download_payload`](#download_payload), [`selfDestruct`](#selfdestruct), [`xor_data`](#xor_data)

---

## Macros

<a id="c2_url"></a>

### `C2_URL`

`macro` | [stub.c:12](../../stub.c#L12)

```c
#define C2_URL
```

=== CONFIGURATION ===

---

<a id="c2_host_a"></a>

### `C2_HOST_A`

`macro` | [stub.c:13](../../stub.c#L13)

```c
#define C2_HOST_A
```

---

<a id="c2_port"></a>

### `C2_PORT`

`macro` | [stub.c:14](../../stub.c#L14)

```c
#define C2_PORT
```

---

<a id="c2_path"></a>

### `C2_PATH`

`macro` | [stub.c:15](../../stub.c#L15)

```c
#define C2_PATH
```

---

<a id="xor_key"></a>

### `XOR_KEY`

`macro` | [stub.c:16](../../stub.c#L16)

```c
#define XOR_KEY
```

---

<a id="max_payload_size"></a>

### `MAX_PAYLOAD_SIZE`

`macro` | [stub.c:17](../../stub.c#L17)

```c
#define MAX_PAYLOAD_SIZE
```

---

<a id="stage_sha256"></a>

### `STAGE_SHA256`

`macro` | [stub.c:18](../../stub.c#L18)

```c
#define STAGE_SHA256
```

---

<a id="aa_skip_debugger"></a>

### `AA_SKIP_DEBUGGER`

`macro` | [stub.c:151](../../stub.c#L151)

```c
#define AA_SKIP_DEBUGGER
```

=== ANTI-ANALYSIS (runtime-configurable) === Compile-time defaults come from the build (AA_* env at gen_beacon time, sourced from payload.json anti_analysis); each check can be toggled at runtime per-run with the same-named environment variable set to 1.

Example: set AA_SKIP_BIOS=1&& stub.exe  (skips only the BIOS vendor check)

---

<a id="aa_skip_bios"></a>

### `AA_SKIP_BIOS`

`macro` | [stub.c:152](../../stub.c#L152)

```c
#define AA_SKIP_BIOS
```

---

<a id="aa_skip_uptime"></a>

### `AA_SKIP_UPTIME`

`macro` | [stub.c:153](../../stub.c#L153)

```c
#define AA_SKIP_UPTIME
```

---

<a id="aa_skip_ram"></a>

### `AA_SKIP_RAM`

`macro` | [stub.c:154](../../stub.c#L154)

```c
#define AA_SKIP_RAM
```

---

<a id="aa_jitter_sleep"></a>

### `AA_JITTER_SLEEP`

`macro` | [stub.c:155](../../stub.c#L155)

```c
#define AA_JITTER_SLEEP
```

---
