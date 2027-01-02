# `bof/desktop_vnc/desktop_vnc.c`

> Source: [bof/desktop_vnc/desktop_vnc.c:1](../../bof/desktop_vnc/desktop_vnc.c#L1) | language `c` | coverage 0.0% | [API index](../index.md)

## Contents

- **Structs:** [`api_t`](#api_t), [`vnc_ctx_t`](#vnc_ctx_t)
- **Functions:** [`desktop`](#desktop), [`BeaconPrintf`](#beaconprintf), [`BofPinSections`](#bofpinsections), [`BofUnpinSections`](#bofunpinsections), [`BofFreeSectionsAndExitThread`](#boffreesectionsandexitthread), [`short`](#short), [`long`](#long), [`char`](#char), [`go`](#go)
- **Macros:** [`WIN32_LEAN_AND_MEAN`](#win32_lean_and_mean), [`CALLBACK_OUTPUT`](#callback_output), [`CALLBACK_ERROR`](#callback_error), [`DVNC_MAX_B64`](#dvnc_max_b64), [`DVNC_CHUNK`](#dvnc_chunk), [`DVNC_DEFAULT_PORT`](#dvnc_default_port), [`DVNC_DEFAULT_SCALE`](#dvnc_default_scale), [`DVNC_POLL_MS`](#dvnc_poll_ms), [`FIONBIO_IOCTL`](#fionbio_ioctl)
- **Variables:** [`__imp_WSAStartup`](#__imp_wsastartup), [`__imp_WSASocketA`](#__imp_wsasocketa), [`__imp_bind`](#__imp_bind), [`__imp_listen`](#__imp_listen), [`__imp_accept`](#__imp_accept), [`__imp_send`](#__imp_send), [`__imp_recv`](#__imp_recv), [`__imp_closesocket`](#__imp_closesocket), [`__imp_htons`](#__imp_htons), [`__imp_htonl`](#__imp_htonl), [`__imp_select`](#__imp_select), [`__imp_ioctlsocket`](#__imp_ioctlsocket), [`__imp_LoadLibraryA`](#__imp_loadlibrarya), [`__imp_GetModuleHandleA`](#__imp_getmodulehandlea), [`__imp_GetProcAddress`](#__imp_getprocaddress), [`__imp_VirtualAlloc`](#__imp_virtualalloc), [`__imp_VirtualFree`](#__imp_virtualfree), [`__imp_CreateThread`](#__imp_createthread), [`__imp_Sleep`](#__imp_sleep), [`__imp_CloseHandle`](#__imp_closehandle), [`__imp_GetTickCount64`](#__imp_gettickcount64), [`__imp_GetCurrentProcessId`](#__imp_getcurrentprocessid)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class api_t
    <<struct>> api_t
    class vnc_ctx_t
    <<struct>> vnc_ctx_t
```

## Call Graph

Solid arrows stay in this module, dashed arrows leave it.

```mermaid
flowchart LR
    n_bof_desktop_vnc_desktop_vnc_c__go(["go"])
    n_bof_desktop_vnc_desktop_vnc_c__BeaconPrintf(["BeaconPrintf"])
    n_bof_desktop_vnc_desktop_vnc_c__go --> n_bof_desktop_vnc_desktop_vnc_c__BeaconPrintf
```

## Structs

<a id="api_t"></a>

### `api_t`

`struct` | [bof/desktop_vnc/desktop_vnc.c:107](../../bof/desktop_vnc/desktop_vnc.c#L107)

```c
typedef struct
```

---

<a id="vnc_ctx_t"></a>

### `vnc_ctx_t`

`struct` | [bof/desktop_vnc/desktop_vnc.c:130](../../bof/desktop_vnc/desktop_vnc.c#L130)

```c
typedef struct
```

---

## Functions

<a id="desktop"></a>

### `desktop`

`function` | [bof/desktop_vnc/desktop_vnc.c:13](../../bof/desktop_vnc/desktop_vnc.c#L13)

```c
* watch the live desktop (MITRE T1021.005). * mode = view (default) or full (mouse + keyboard * injection, a documented lab capability). * stop signal the serve thread (named event) to exit. * * Every
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `T1021` | `MITRE .005` |  |  |

**Returns:** `* watch the live`

---

<a id="beaconprintf"></a>

### `BeaconPrintf`

`function` `extern` | [bof/desktop_vnc/desktop_vnc.c:45](../../bof/desktop_vnc/desktop_vnc.c#L45)

```c
extern void BeaconPrintf(int type, const char *fmt, ...);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `type` | `int` |  |  |
| `fmt` | `char *` |  |  |
| `...` |  |  |  |

*Called by:* [`RunCOFF`](COFFLoader3.c.md#runcoff), [`handle_relocation`](COFFLoader3.c.md#handle_relocation), [`__declspec`](beacon.c.md#__declspec), [`go`](bof.blister_loader.blister_loader.c.md#go), [`go`](bof.calc.calc.c.md#go), [`go`](#go), [`go`](bof.etw.etw.c.md#go), [`go`](bof.whoami.whoami.c.md#go)

---

<a id="bofpinsections"></a>

### `BofPinSections`

`function` `extern` | [bof/desktop_vnc/desktop_vnc.c:46](../../bof/desktop_vnc/desktop_vnc.c#L46)

```c
extern unsigned int BofPinSections(void);
```

**Returns:** `unsigned int`

---

<a id="bofunpinsections"></a>

### `BofUnpinSections`

`function` `extern` | [bof/desktop_vnc/desktop_vnc.c:47](../../bof/desktop_vnc/desktop_vnc.c#L47)

```c
extern void BofUnpinSections(unsigned int id);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `id` | `unsigned int` |  |  |

---

<a id="boffreesectionsandexitthread"></a>

### `BofFreeSectionsAndExitThread`

`function` `extern` | [bof/desktop_vnc/desktop_vnc.c:48](../../bof/desktop_vnc/desktop_vnc.c#L48)

```c
extern void BofFreeSectionsAndExitThread(unsigned int id, unsigned int code);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `id` | `unsigned int` |  |  |
| `code` | `unsigned int` |  |  |

---

<a id="short"></a>

### `short`

`function` | [bof/desktop_vnc/desktop_vnc.c:81](../../bof/desktop_vnc/desktop_vnc.c#L81)

```c
typedef unsigned short (WINAPI *htons_t)(unsigned short);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `htons_t` | `WINAPI *` |  |  |

**Returns:** `typedef unsigned`

---

<a id="long"></a>

### `long`

`function` | [bof/desktop_vnc/desktop_vnc.c:82](../../bof/desktop_vnc/desktop_vnc.c#L82)

```c
typedef unsigned long (WINAPI *htonl_t)(unsigned long);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `htonl_t` | `WINAPI *` |  |  |

**Returns:** `typedef unsigned`

---

<a id="char"></a>

### `char`

`function` | [bof/desktop_vnc/desktop_vnc.c:678](../../bof/desktop_vnc/desktop_vnc.c#L678)

```c
typedef unsigned char (WINAPI *pSystemFunction036)(void *, unsigned long);
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pSystemFunction036` | `WINAPI *` |  |  |

**Returns:** `typedef unsigned`

---

<a id="go"></a>

### `go`

`function` | [bof/desktop_vnc/desktop_vnc.c:1291](../../bof/desktop_vnc/desktop_vnc.c#L1291)

```c
void go(char *args, int alen)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `args` | `char *` |  |  |
| `alen` | `int` |  |  |

*Calls:* [`BeaconPrintf`](#beaconprintf)

---

## Macros

<a id="win32_lean_and_mean"></a>

### `WIN32_LEAN_AND_MEAN`

`macro` | [bof/desktop_vnc/desktop_vnc.c:30](../../bof/desktop_vnc/desktop_vnc.c#L30)

```c
#define WIN32_LEAN_AND_MEAN
```

---

<a id="callback_output"></a>

### `CALLBACK_OUTPUT`

`macro` | [bof/desktop_vnc/desktop_vnc.c:34](../../bof/desktop_vnc/desktop_vnc.c#L34)

```c
#define CALLBACK_OUTPUT
```

---

<a id="callback_error"></a>

### `CALLBACK_ERROR`

`macro` | [bof/desktop_vnc/desktop_vnc.c:35](../../bof/desktop_vnc/desktop_vnc.c#L35)

```c
#define CALLBACK_ERROR
```

---

<a id="dvnc_max_b64"></a>

### `DVNC_MAX_B64`

`macro` | [bof/desktop_vnc/desktop_vnc.c:37](../../bof/desktop_vnc/desktop_vnc.c#L37)

```c
#define DVNC_MAX_B64
```

---

<a id="dvnc_chunk"></a>

### `DVNC_CHUNK`

`macro` | [bof/desktop_vnc/desktop_vnc.c:38](../../bof/desktop_vnc/desktop_vnc.c#L38)

```c
#define DVNC_CHUNK
```

---

<a id="dvnc_default_port"></a>

### `DVNC_DEFAULT_PORT`

`macro` | [bof/desktop_vnc/desktop_vnc.c:39](../../bof/desktop_vnc/desktop_vnc.c#L39)

```c
#define DVNC_DEFAULT_PORT
```

---

<a id="dvnc_default_scale"></a>

### `DVNC_DEFAULT_SCALE`

`macro` | [bof/desktop_vnc/desktop_vnc.c:40](../../bof/desktop_vnc/desktop_vnc.c#L40)

```c
#define DVNC_DEFAULT_SCALE
```

---

<a id="dvnc_poll_ms"></a>

### `DVNC_POLL_MS`

`macro` | [bof/desktop_vnc/desktop_vnc.c:41](../../bof/desktop_vnc/desktop_vnc.c#L41)

```c
#define DVNC_POLL_MS
```

---

<a id="fionbio_ioctl"></a>

### `FIONBIO_IOCTL`

`macro` | [bof/desktop_vnc/desktop_vnc.c:42](../../bof/desktop_vnc/desktop_vnc.c#L42)

```c
#define FIONBIO_IOCTL
```

---

## Variables

<a id="__imp_wsastartup"></a>

### `__imp_WSAStartup`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:50](../../bof/desktop_vnc/desktop_vnc.c#L50)

```c
extern void *__imp_WSAStartup;
```

---

<a id="__imp_wsasocketa"></a>

### `__imp_WSASocketA`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:51](../../bof/desktop_vnc/desktop_vnc.c#L51)

```c
extern void *__imp_WSASocketA;
```

---

<a id="__imp_bind"></a>

### `__imp_bind`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:52](../../bof/desktop_vnc/desktop_vnc.c#L52)

```c
extern void *__imp_bind;
```

---

<a id="__imp_listen"></a>

### `__imp_listen`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:53](../../bof/desktop_vnc/desktop_vnc.c#L53)

```c
extern void *__imp_listen;
```

---

<a id="__imp_accept"></a>

### `__imp_accept`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:54](../../bof/desktop_vnc/desktop_vnc.c#L54)

```c
extern void *__imp_accept;
```

---

<a id="__imp_send"></a>

### `__imp_send`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:55](../../bof/desktop_vnc/desktop_vnc.c#L55)

```c
extern void *__imp_send;
```

---

<a id="__imp_recv"></a>

### `__imp_recv`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:56](../../bof/desktop_vnc/desktop_vnc.c#L56)

```c
extern void *__imp_recv;
```

---

<a id="__imp_closesocket"></a>

### `__imp_closesocket`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:57](../../bof/desktop_vnc/desktop_vnc.c#L57)

```c
extern void *__imp_closesocket;
```

---

<a id="__imp_htons"></a>

### `__imp_htons`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:58](../../bof/desktop_vnc/desktop_vnc.c#L58)

```c
extern void *__imp_htons;
```

---

<a id="__imp_htonl"></a>

### `__imp_htonl`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:59](../../bof/desktop_vnc/desktop_vnc.c#L59)

```c
extern void *__imp_htonl;
```

---

<a id="__imp_select"></a>

### `__imp_select`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:60](../../bof/desktop_vnc/desktop_vnc.c#L60)

```c
extern void *__imp_select;
```

---

<a id="__imp_ioctlsocket"></a>

### `__imp_ioctlsocket`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:61](../../bof/desktop_vnc/desktop_vnc.c#L61)

```c
extern void *__imp_ioctlsocket;
```

---

<a id="__imp_loadlibrarya"></a>

### `__imp_LoadLibraryA`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:62](../../bof/desktop_vnc/desktop_vnc.c#L62)

```c
extern void *__imp_LoadLibraryA;
```

---

<a id="__imp_getmodulehandlea"></a>

### `__imp_GetModuleHandleA`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:63](../../bof/desktop_vnc/desktop_vnc.c#L63)

```c
extern void *__imp_GetModuleHandleA;
```

---

<a id="__imp_getprocaddress"></a>

### `__imp_GetProcAddress`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:64](../../bof/desktop_vnc/desktop_vnc.c#L64)

```c
extern void *__imp_GetProcAddress;
```

---

<a id="__imp_virtualalloc"></a>

### `__imp_VirtualAlloc`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:65](../../bof/desktop_vnc/desktop_vnc.c#L65)

```c
extern void *__imp_VirtualAlloc;
```

---

<a id="__imp_virtualfree"></a>

### `__imp_VirtualFree`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:66](../../bof/desktop_vnc/desktop_vnc.c#L66)

```c
extern void *__imp_VirtualFree;
```

---

<a id="__imp_createthread"></a>

### `__imp_CreateThread`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:67](../../bof/desktop_vnc/desktop_vnc.c#L67)

```c
extern void *__imp_CreateThread;
```

---

<a id="__imp_sleep"></a>

### `__imp_Sleep`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:68](../../bof/desktop_vnc/desktop_vnc.c#L68)

```c
extern void *__imp_Sleep;
```

---

<a id="__imp_closehandle"></a>

### `__imp_CloseHandle`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:69](../../bof/desktop_vnc/desktop_vnc.c#L69)

```c
extern void *__imp_CloseHandle;
```

---

<a id="__imp_gettickcount64"></a>

### `__imp_GetTickCount64`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:70](../../bof/desktop_vnc/desktop_vnc.c#L70)

```c
extern void *__imp_GetTickCount64;
```

---

<a id="__imp_getcurrentprocessid"></a>

### `__imp_GetCurrentProcessId`

`variable` `extern` | [bof/desktop_vnc/desktop_vnc.c:71](../../bof/desktop_vnc/desktop_vnc.c#L71)

```c
extern void *__imp_GetCurrentProcessId;
```

---
