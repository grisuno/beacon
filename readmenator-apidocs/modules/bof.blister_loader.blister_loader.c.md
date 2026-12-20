# `bof/blister_loader/blister_loader.c`

> Source: [bof/blister_loader/blister_loader.c:1](../../bof/blister_loader/blister_loader.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Functions:** [`go`](#go)
- **Macros:** [`CALLBACK_OUTPUT`](#callback_output), [`CALLBACK_ERROR`](#callback_error), [`ERROR_SERVICE_EXISTS`](#error_service_exists), [`ERROR_SERVICE_ALREADY_RUNNING`](#error_service_already_running)
- **Variables:** [`__imp_LoadLibraryA`](#__imp_loadlibrarya), [`__imp_GetProcAddress`](#__imp_getprocaddress)

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_bof_blister_loader_blister_loader_c__go(["go"])
    n_bof_desktop_vnc_desktop_vnc_c__BeaconPrintf["desktop_vnc.BeaconPrintf"]
    n_bof_blister_loader_blister_loader_c__go -.-> n_bof_desktop_vnc_desktop_vnc_c__BeaconPrintf
```

## Functions

<a id="go"></a>

### `go`

`function` | [bof/blister_loader/blister_loader.c:208](../../bof/blister_loader/blister_loader.c#L208)

```c
void go(char *args, int alen)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `args` | `char *` |  |  |
| `alen` | `int` |  |  |

*Calls:* [`BeaconPrintf`](bof.desktop_vnc.desktop_vnc.c.md#beaconprintf)

---

## Macros

<a id="callback_output"></a>

### `CALLBACK_OUTPUT`

`macro` | [bof/blister_loader/blister_loader.c:5](../../bof/blister_loader/blister_loader.c#L5)

```c
#define CALLBACK_OUTPUT
```

---

<a id="callback_error"></a>

### `CALLBACK_ERROR`

`macro` | [bof/blister_loader/blister_loader.c:8](../../bof/blister_loader/blister_loader.c#L8)

```c
#define CALLBACK_ERROR
```

---

<a id="error_service_exists"></a>

### `ERROR_SERVICE_EXISTS`

`macro` | [bof/blister_loader/blister_loader.c:12](../../bof/blister_loader/blister_loader.c#L12)

```c
#define ERROR_SERVICE_EXISTS
```

---

<a id="error_service_already_running"></a>

### `ERROR_SERVICE_ALREADY_RUNNING`

`macro` | [bof/blister_loader/blister_loader.c:15](../../bof/blister_loader/blister_loader.c#L15)

```c
#define ERROR_SERVICE_ALREADY_RUNNING
```

---

## Variables

<a id="__imp_loadlibrarya"></a>

### `__imp_LoadLibraryA`

`variable` `extern` | [bof/blister_loader/blister_loader.c:18](../../bof/blister_loader/blister_loader.c#L18)

```c
extern PVOID __imp_LoadLibraryA;
```

---

<a id="__imp_getprocaddress"></a>

### `__imp_GetProcAddress`

`variable` `extern` | [bof/blister_loader/blister_loader.c:19](../../bof/blister_loader/blister_loader.c#L19)

```c
extern PVOID __imp_GetProcAddress;
```

---
