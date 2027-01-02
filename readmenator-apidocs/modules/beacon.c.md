# `beacon.c`

> Source: [beacon.c:1](../../beacon.c#L1) | language `c` | coverage 26.9% | [API index](../index.md)

## Contents

- **Structs:** [`_UNICODE_STRING`](#_unicode_string), [`_OBJECT_ATTRIBUTES`](#_object_attributes), [`_IO_STATUS_BLOCK`](#_io_status_block), [`_PROCESS_BASIC_INFORMATION`](#_process_basic_information), [`ProxySession`](#proxysession), [`ProxyThreadData`](#proxythreaddata), [`ReverseArgs`](#reverseargs), [`PortScannerArgs`](#portscannerargs), [`LazyDataType`](#lazydatatype), [`ProxyListener`](#proxylistener), [`SocksListener`](#sockslistener), [`SocksConn`](#socksconn), [`_LDR_DATA_TABLE_ENTRY`](#_ldr_data_table_entry), [`_PEB_LDR_DATA`](#_peb_ldr_data), [`_PEB`](#_peb), [`PacketEncryptionContext`](#packetencryptioncontext), [`PortResult`](#portresult), [`ArpScanArgs`](#arpscanargs), [`lb2_http_resp_t`](#lb2_http_resp_t)
- **Type Aliases:** [`NTSTATUS`](#ntstatus), [`NTSTATUS`](#ntstatus), [`Length`](#length), [`Length`](#length), [`Status`](#status), [`ExitStatus`](#exitstatus), [`InMemoryOrderLinks`](#inmemoryorderlinks), [`Length`](#length), [`Reserved1`](#reserved1), [`NTSTATUS`](#ntstatus), [`NTSTATUS`](#ntstatus)
- **Functions:** [`UTF8ToWide`](#utf8towide), [`RVAtoRawOffset`](#rvatorawoffset), [`GetSyscallStub`](#getsyscallstub), [`InitializeUnhookedSyscalls`](#initializeunhookedsyscalls), [`CreateFileA_Unhooked`](#createfilea_unhooked), [`WriteProcessMemory_Unhooked`](#writeprocessmemory_unhooked), [`get_shell_cmd`](#get_shell_cmd), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`MapDllNameToModule`](#mapdllnametomodule), [`GetSyscallNumber`](#getsyscallnumber), [`InitializeTprtSyscalls`](#initializetprtsyscalls), [`TprtStub`](#tprtstub), [`set_syscall_origin`](#set_syscall_origin), [`TprtStubForCall`](#tprtstubforcall), [`HellsGate`](#hellsgate), [`__attribute__`](#__attribute__), [`HellDescent`](#helldescent), [`GetProcessIdByName`](#getprocessidbyname), [`ExecuteTLSCallbacks`](#executetlscallbacks), [`MapModuleToMemory`](#mapmoduletomemory), [`ExecuteModule`](#executemodule), [`LoadModuleFromURL`](#loadmodulefromurl), [`xor_string`](#xor_string), [`anti_analysis`](#anti_analysis), [`load_lazyconf`](#load_lazyconf), [`GetNtdllBase`](#getntdllbase), [`isVMByMAC`](#isvmbymac), [`extract_shellcode`](#extract_shellcode), [`hex_char_to_byte`](#hex_char_to_byte), [`hex_to_bytes`](#hex_to_bytes), [`executeLoader`](#executeloader), [`ReverseShell`](#reverseshell), [`ReadFromProcess`](#readfromprocess), [`GetJitteredSleep`](#getjitteredsleep), [`GetUsefulSoftware`](#getusefulsoftware), [`base64_encode`](#base64_encode), [`base64_decode`](#base64_decode), [`arp_scan_thread`](#arp_scan_thread), [`discoverLocalHosts`](#discoverlocalhosts), [`discover_worker`](#discover_worker), [`initProxy`](#initproxy), [`relay_thread`](#relay_thread), [`proxy_thread`](#proxy_thread), [`proxy_accept_thread`](#proxy_accept_thread), [`startProxy`](#startproxy), [`stopProxy`](#stopproxy), [`cleanupProxy`](#cleanupproxy), [`socks_client_thread`](#socks_client_thread), [`socks_accept_thread`](#socks_accept_thread), [`startSocks`](#startsocks), [`stopSocks`](#stopsocks), [`compressDirectory`](#compressdirectory), [`getNetworkConfig`](#getnetworkconfig), [`UploadFileToC2`](#uploadfiletoc2), [`handleUpload`](#handleupload), [`FileExistsA`](#fileexistsa), [`selfDestruct`](#selfdestruct), [`stristr`](#stristr), [`isSensitiveFile`](#issensitivefile), [`searchCredentials`](#searchcredentials), [`obfuscateFileTimestamp`](#obfuscatefiletimestamp), [`obfuscateFileTimestamps`](#obfuscatefiletimestamps), [`simulateLegitimateTraffic`](#simulatelegitimatetraffic), [`restartClient`](#restartclient), [`checkDebuggers`](#checkdebuggers), [`MapPEToMemory`](#mappetomemory), [`downloadAndExecute`](#downloadandexecute), [`DecryptPacket`](#decryptpacket), [`GetIPs`](#getips), [`GetHostname`](#gethostname), [`GetUsername`](#getusername), [`patchAMSI`](#patchamsi), [`get_nt_headers`](#get_nt_headers), [`is_64bit`](#is_64bit), [`get_image_size`](#get_image_size), [`get_entry_point_rva`](#get_entry_point_rva), [`pe_buffer_to_virtual_image`](#pe_buffer_to_virtual_image), [`create_suspended_process`](#create_suspended_process), [`get_remote_image_base`](#get_remote_image_base), [`update_remote_entry_point`](#update_remote_entry_point), [`overWrite`](#overwrite), [`cleanSystemLogs`](#cleansystemlogs), [`ensurePersistence`](#ensurepersistence), [`isSandboxEnvironment`](#issandboxenvironment), [`tryPrivilegeEscalation`](#tryprivilegeescalation), [`executeUACBypass`](#executeuacbypass), [`scanPort`](#scanport), [`PortScanner`](#portscanner), [`PortScannerWrapper`](#portscannerwrapper), [`EarlyBirdInject`](#earlybirdinject), [`init_aes_context`](#init_aes_context), [`retry_http_request`](#retry_http_request), [`exec_cmd`](#exec_cmd), [`GetC2Command`](#getc2command), [`DownloadToBuffer`](#downloadtobuffer), [`DownloadFromURL`](#downloadfromurl), [`encrypt_data`](#encrypt_data), [`isValidUUID`](#isvaliduuid), [`deleteFilesDelay`](#deletefilesdelay), [`executeCommand`](#executecommand), [`handleAtomic`](#handleatomic), [`handleDownload`](#handledownload), [`SerializeBeaconString`](#serializebeaconstring), [`BeaconDataSerializeString`](#beacondataserializestring), [`go`](#go), [`hooked`](#hooked), [`handleAdversary`](#handleadversary), [`main`](#main)
- **Macros:** [`PSAPI_VERSION`](#psapi_version), [`WIN32_LEAN_AND_MEAN`](#win32_lean_and_mean), [`BOF_CAPTURE_MAX`](#bof_capture_max), [`NT_SUCCESS`](#nt_success), [`OBJ_CASE_INSENSITIVE`](#obj_case_insensitive), [`FILE_SYNCHRONOUS_IO_NONALERT`](#file_synchronous_io_nonalert), [`FILE_NON_DIRECTORY_FILE`](#file_non_directory_file), [`FILE_DIRECTORY_FILE`](#file_directory_file), [`XOR_KEY`](#xor_key), [`DEBUG`](#debug), [`TIMEOUT`](#timeout), [`MAX_RESPONSE_SIZE`](#max_response_size), [`MAX_DOWNLOAD_SIZE`](#max_download_size), [`C2_URL`](#c2_url), [`LB2_SERVER_PUBKEY_HEX`](#lb2_server_pubkey_hex), [`MALEABLE`](#maleable), [`CLIENT_ID`](#client_id), [`LCLIENT_ID`](#lclient_id), [`SLEEP_BASE`](#sleep_base), [`MIN_JITTER`](#min_jitter), [`MAX_JITTER`](#max_jitter), [`MAX_RETRIES`](#max_retries), [`C2_HOST`](#c2_host), [`LC2_HOST`](#lc2_host), [`C2_USER`](#c2_user), [`C2_PASS`](#c2_pass), [`C2_PORT`](#c2_port), [`CONFIG_PATH`](#config_path), [`C2_PATH`](#c2_path), [`LC2_PATH`](#lc2_path), [`min`](#min), [`SECURITY_FLAG_IGNORE_REVOCATION`](#security_flag_ignore_revocation), [`INVALID_SOCKET`](#invalid_socket), [`USER_AGENT`](#user_agent), [`USER_AGENT_A`](#user_agent_a), [`IMAGE_DOS_SIGNATURE`](#image_dos_signature), [`IMAGE_NT_SIGNATURE`](#image_nt_signature), [`IMAGE_NT_OPTIONAL_HDR32_MAGIC`](#image_nt_optional_hdr32_magic), [`IMAGE_NT_OPTIONAL_HDR64_MAGIC`](#image_nt_optional_hdr64_magic), [`SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE`](#security_flag_ignore_cert_wrong_usage), [`SECURITY_FLAG_IGNORE_INVALID_POLICY`](#security_flag_ignore_invalid_policy), [`_SECURITY_PACKAGE_DEFINITION_`](#_security_package_definition_), [`_PROCESS_BASIC_INFORMATION_`](#_process_basic_information_), [`ProcessBasicInformation`](#processbasicinformation), [`CHECK_ERROR`](#check_error), [`SYSCALL_STUB_SIZE`](#syscall_stub_size), [`NUM_USER_AGENTS`](#num_user_agents), [`NUM_URLS`](#num_urls), [`NUM_UAS`](#num_uas), [`NT_SUCCESS`](#nt_success), [`TPRT_MAX_SSN`](#tprt_max_ssn), [`TPRT_NAME_XOR`](#tprt_name_xor), [`SYSCALL_ORIGIN_AUTO`](#syscall_origin_auto), [`SYSCALL_ORIGIN_TPRT`](#syscall_origin_tprt), [`SYSCALL_ORIGIN_NTDLL`](#syscall_origin_ntdll)

## Type Diagram

```mermaid
classDiagram
    direction LR
    class NTSTATUS
    <<type_alias>> NTSTATUS
    class NTSTATUS
    <<type_alias>> NTSTATUS
    class Length
    <<type_alias>> Length
    class _UNICODE_STRING
    <<struct>> _UNICODE_STRING
    class Length
    <<type_alias>> Length
    class _OBJECT_ATTRIBUTES
    <<struct>> _OBJECT_ATTRIBUTES
    class Status
    <<type_alias>> Status
    class _IO_STATUS_BLOCK
    <<struct>> _IO_STATUS_BLOCK
    class ExitStatus
    <<type_alias>> ExitStatus
    class _PROCESS_BASIC_INFORMATION
    <<struct>> _PROCESS_BASIC_INFORMATION
    class ProxySession
    <<struct>> ProxySession
    class ProxyThreadData
    <<struct>> ProxyThreadData
    class ReverseArgs
    <<struct>> ReverseArgs
    class PortScannerArgs
    <<struct>> PortScannerArgs
    class LazyDataType
    <<struct>> LazyDataType
    class ProxyListener
    <<struct>> ProxyListener
    class SocksListener
    <<struct>> SocksListener
    class SocksConn
    <<struct>> SocksConn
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
    n_beacon_c__GetSyscallStub(["GetSyscallStub"])
    n_beacon_c__RVAtoRawOffset(["RVAtoRawOffset"])
    n_beacon_c__InitializeUnhookedSyscalls(["InitializeUnhookedSyscalls"])
    n_beacon_c__CreateFileA_Unhooked(["CreateFileA_Unhooked"])
    n_beacon_c__NT_SUCCESS(["NT_SUCCESS"])
    n_beacon_c__UTF8ToWide(["UTF8ToWide"])
    n_beacon_c__WriteProcessMemory_Unhooked(["WriteProcessMemory_Unhooked"])
    n_beacon_c__GetSyscallNumber(["GetSyscallNumber"])
    n_beacon_c__NTSTATUS(["NTSTATUS"])
    n_beacon_c__TprtStubForCall(["TprtStubForCall"])
    n_beacon_c____declspec_1041(["__declspec"])
    n_beacon_c____declspec(["__declspec"])
    n_beacon_c____declspec_1049(["__declspec"])
    n_beacon_c____declspec_1054(["__declspec"])
    n_beacon_c____declspec_1059(["__declspec"])
    n_beacon_c____declspec_1064(["__declspec"])
    n_beacon_c____declspec_1074(["__declspec"])
    n_beacon_c____declspec_1126(["__declspec"])
    n_beacon_c__retry_http_request(["retry_http_request"])
    n_beacon_c__TprtStub(["TprtStub"])
    n_beacon_c__HellsGate(["HellsGate"])
    n_beacon_c__HellDescent(["HellDescent"])
    n_beacon_c__MapModuleToMemory(["MapModuleToMemory"])
    n_beacon_c__MapDllNameToModule(["MapDllNameToModule"])
    n_beacon_c__ExecuteModule(["ExecuteModule"])
    n_beacon_c__ExecuteTLSCallbacks(["ExecuteTLSCallbacks"])
    n_beacon_c__LoadModuleFromURL(["LoadModuleFromURL"])
    n_beacon_c__DownloadToBuffer(["DownloadToBuffer"])
    n_beacon_c__GetSyscallStub --> n_beacon_c__RVAtoRawOffset
    n_beacon_c__InitializeUnhookedSyscalls --> n_beacon_c__GetSyscallStub
    n_beacon_c__InitializeUnhookedSyscalls --> n_beacon_c__RVAtoRawOffset
    n_beacon_c__CreateFileA_Unhooked --> n_beacon_c__NT_SUCCESS
    n_beacon_c__CreateFileA_Unhooked --> n_beacon_c__UTF8ToWide
    n_beacon_c__WriteProcessMemory_Unhooked --> n_beacon_c__GetSyscallNumber
    n_beacon_c__WriteProcessMemory_Unhooked --> n_beacon_c__NTSTATUS
    n_beacon_c__WriteProcessMemory_Unhooked --> n_beacon_c__NT_SUCCESS
    n_beacon_c__WriteProcessMemory_Unhooked --> n_beacon_c__TprtStubForCall
    n_beacon_c____declspec_1041 --> n_beacon_c____declspec
    n_beacon_c____declspec_1049 --> n_beacon_c____declspec
    n_beacon_c____declspec_1054 --> n_beacon_c____declspec
    n_beacon_c____declspec_1059 --> n_beacon_c____declspec
    n_beacon_c____declspec_1064 --> n_beacon_c____declspec
    n_beacon_c____declspec_1074 --> n_beacon_c____declspec
    n_beacon_c____declspec_1126 --> n_beacon_c____declspec
    n_beacon_c____declspec_1126 --> n_beacon_c__retry_http_request
    n_beacon_c__TprtStubForCall --> n_beacon_c__TprtStub
    n_beacon_c__HellsGate --> n_beacon_c__TprtStubForCall
    n_beacon_c__HellDescent --> n_beacon_c__NTSTATUS
    n_beacon_c__MapModuleToMemory --> n_beacon_c__MapDllNameToModule
    n_beacon_c__ExecuteModule --> n_beacon_c__ExecuteTLSCallbacks
    n_beacon_c__LoadModuleFromURL --> n_beacon_c__DownloadToBuffer
    n_beacon_c__LoadModuleFromURL --> n_beacon_c__ExecuteModule
```

## Structs

<a id="_unicode_string"></a>

### `_UNICODE_STRING`

`struct` | [beacon.c:171](../../beacon.c#L171)

```c
typedef struct _UNICODE_STRING
```

---

<a id="_object_attributes"></a>

### `_OBJECT_ATTRIBUTES`

`struct` | [beacon.c:177](../../beacon.c#L177)

```c
typedef struct _OBJECT_ATTRIBUTES
```

---

<a id="_io_status_block"></a>

### `_IO_STATUS_BLOCK`

`struct` | [beacon.c:186](../../beacon.c#L186)

```c
typedef struct _IO_STATUS_BLOCK
```

---

<a id="_process_basic_information"></a>

### `_PROCESS_BASIC_INFORMATION`

`struct` | [beacon.c:349](../../beacon.c#L349)

```c
typedef struct _PROCESS_BASIC_INFORMATION
```

---

<a id="proxysession"></a>

### `ProxySession`

`struct` | [beacon.c:359](../../beacon.c#L359)

```c
typedef struct
```

---

<a id="proxythreaddata"></a>

### `ProxyThreadData`

`struct` | [beacon.c:367](../../beacon.c#L367)

```c
typedef struct
```

---

<a id="reverseargs"></a>

### `ReverseArgs`

`struct` | [beacon.c:376](../../beacon.c#L376)

```c
typedef struct
```

---

<a id="portscannerargs"></a>

### `PortScannerArgs`

`struct` | [beacon.c:381](../../beacon.c#L381)

```c
typedef struct
```

---

<a id="lazydatatype"></a>

### `LazyDataType`

`struct` | [beacon.c:388](../../beacon.c#L388)

```c
typedef struct
```

---

<a id="proxylistener"></a>

### `ProxyListener`

`struct` | [beacon.c:396](../../beacon.c#L396)

```c
typedef struct
```

---

<a id="sockslistener"></a>

### `SocksListener`

`struct` | [beacon.c:405](../../beacon.c#L405)

```c
typedef struct
```

---

<a id="socksconn"></a>

### `SocksConn`

`struct` | [beacon.c:411](../../beacon.c#L411)

```c
typedef struct
```

---

<a id="_ldr_data_table_entry"></a>

### `_LDR_DATA_TABLE_ENTRY`

`struct` | [beacon.c:873](../../beacon.c#L873)

```c
typedef struct _LDR_DATA_TABLE_ENTRY
```

---

<a id="_peb_ldr_data"></a>

### `_PEB_LDR_DATA`

`struct` | [beacon.c:883](../../beacon.c#L883)

```c
typedef struct _PEB_LDR_DATA
```

---

<a id="_peb"></a>

### `_PEB`

`struct` | [beacon.c:892](../../beacon.c#L892)

```c
typedef struct _PEB
```

---

<a id="packetencryptioncontext"></a>

### `PacketEncryptionContext`

`struct` | [beacon.c:934](../../beacon.c#L934)

```c
typedef struct
```

---

<a id="portresult"></a>

### `PortResult`

`struct` | [beacon.c:948](../../beacon.c#L948)

```c
typedef struct
```

---

<a id="arpscanargs"></a>

### `ArpScanArgs`

`struct` | [beacon.c:2386](../../beacon.c#L2386)

```c
typedef struct
```

---

<a id="lb2_http_resp_t"></a>

### `lb2_http_resp_t`

`struct` | [beacon.c:5299](../../beacon.c#L5299)

```c
typedef struct
```

LazyBeacon/2 hybrid post-quantum transport (X25519 + ML-KEM-768 + AES-256-GCM).

---

## Type Aliases

<a id="ntstatus"></a>

### `NTSTATUS`

`type_alias` | [beacon.c:153](../../beacon.c#L153)

```c
typedef LONG NTSTATUS;
```

================================================================================================= NTAPI TYPE DEFINITIONS (required for NtCreateFile) ================================================================================================= ifndef _NTDEF_

---

<a id="ntstatus"></a>

### `NTSTATUS`

`type_alias` | [beacon.c:159](../../beacon.c#L159)

```c
typedef LONG NTSTATUS;
```

ifndef _NTSTATUS_DEFINED define _NTSTATUS_DEFINED

---

<a id="length"></a>

### `Length`

`type_alias` | [beacon.c:170](../../beacon.c#L170)

```c
typedef struct _UNICODE_STRING { USHORT Length;
```

---

<a id="length"></a>

### `Length`

`type_alias` | [beacon.c:176](../../beacon.c#L176)

```c
typedef struct _OBJECT_ATTRIBUTES { ULONG Length;
```

---

<a id="status"></a>

### `Status`

`type_alias` | [beacon.c:185](../../beacon.c#L185)

```c
typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status;
```

---

<a id="exitstatus"></a>

### `ExitStatus`

`type_alias` | [beacon.c:347](../../beacon.c#L347)

```c
typedef struct _PROCESS_BASIC_INFORMATION { LONG ExitStatus;
```

---

<a id="inmemoryorderlinks"></a>

### `InMemoryOrderLinks`

`type_alias` | [beacon.c:871](../../beacon.c#L871)

```c
typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;
```

=== ESTRUCTURAS NECESARIAS (MinGW-safe) ===

---

<a id="length"></a>

### `Length`

`type_alias` | [beacon.c:882](../../beacon.c#L882)

```c
typedef struct _PEB_LDR_DATA { DWORD Length;
```

---

<a id="reserved1"></a>

### `Reserved1`

`type_alias` | [beacon.c:891](../../beacon.c#L891)

```c
typedef struct _PEB { BYTE Reserved1[2];
```

---

<a id="ntstatus"></a>

### `NTSTATUS`

`type_alias` | [beacon.c:901](../../beacon.c#L901)

```c
typedef LONG NTSTATUS;
```

ifndef NTSTATUS

---

<a id="ntstatus"></a>

### `NTSTATUS`

`type_alias` | [beacon.c:909](../../beacon.c#L909)

```c
typedef LONG NTSTATUS;
```

---

## Functions

<a id="utf8towide"></a>

### `UTF8ToWide`

`function` | [beacon.c:211](../../beacon.c#L211)

```c
WCHAR* UTF8ToWide(const char* utf8)
```

Convierte UTF-8 a wide string

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `utf8` | `char*` |  |  |

**Returns:** `WCHAR*`

*Called by:* [`CreateFileA_Unhooked`](#createfilea_unhooked), [`UploadFileToC2`](#uploadfiletoc2), [`load_lazyconf`](#load_lazyconf), [`simulateLegitimateTraffic`](#simulatelegitimatetraffic)

---

<a id="rvatorawoffset"></a>

### `RVAtoRawOffset`

`function` | [beacon.c:512](../../beacon.c#L512)

```c
PVOID RVAtoRawOffset(DWORD_PTR RVA, PIMAGE_SECTION_HEADER section)
```

Convierte RVA a offset en archivo

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `RVA` | `DWORD_PTR` |  |  |
| `section` | `PIMAGE_SECTION_HEADER` |  |  |

**Returns:** `PVOID`

*Called by:* [`GetSyscallStub`](#getsyscallstub), [`InitializeUnhookedSyscalls`](#initializeunhookedsyscalls)

---

<a id="getsyscallstub"></a>

### `GetSyscallStub`

`function` | [beacon.c:518](../../beacon.c#L518)

```c
BOOL GetSyscallStub( LPCSTR functionName, PIMAGE_EXPORT_DIRECTORY exportDirectory, LPVOID fileData, PIMAGE_SECTION_HEADER textSection, PIMAGE_SECTION_HEADER rdataSection, LPVOID syscallStub )
```

Encuentra y copia el stub de la syscall

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `functionName` | `LPCSTR` |  |  |
| `exportDirectory` | `PIMAGE_EXPORT_DIRECTORY` |  |  |
| `fileData` | `LPVOID` |  |  |
| `textSection` | `PIMAGE_SECTION_HEADER` |  |  |
| `rdataSection` | `PIMAGE_SECTION_HEADER` |  |  |
| `syscallStub` | `LPVOID` |  |  |

**Returns:** `BOOL`

*Calls:* [`RVAtoRawOffset`](#rvatorawoffset)

*Called by:* [`InitializeUnhookedSyscalls`](#initializeunhookedsyscalls)

---

<a id="initializeunhookedsyscalls"></a>

### `InitializeUnhookedSyscalls`

`function` | [beacon.c:553](../../beacon.c#L553)

```c
BOOL InitializeUnhookedSyscalls()
```

Inicializa los stubs unhooked desde disco

**Returns:** `BOOL`

*Calls:* [`GetSyscallStub`](#getsyscallstub), [`RVAtoRawOffset`](#rvatorawoffset)

---

<a id="createfilea_unhooked"></a>

### `CreateFileA_Unhooked`

`function` | [beacon.c:735](../../beacon.c#L735)

```c
HANDLE CreateFileA_Unhooked(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
```

Wrapper para reemplazar CreateFileA con NtCreateFile unhooked

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `lpFileName` | `LPCSTR` |  |  |
| `dwDesiredAccess` | `DWORD` |  |  |
| `dwShareMode` | `DWORD` |  |  |
| `lpSecurityAttributes` | `LPSECURITY_ATTRIBUTES` |  |  |
| `dwCreationDisposition` | `DWORD` |  |  |
| `dwFlagsAndAttributes` | `DWORD` |  |  |
| `hTemplateFile` | `HANDLE` |  |  |

**Returns:** `HANDLE`

*Calls:* [`NT_SUCCESS`](#nt_success), [`UTF8ToWide`](#utf8towide)

*Called by:* [`cleanSystemLogs`](#cleansystemlogs), [`downloadAndExecute`](#downloadandexecute), [`obfuscateFileTimestamp`](#obfuscatefiletimestamp), [`obfuscateFileTimestamps`](#obfuscatefiletimestamps), [`overWrite`](#overwrite)

---

<a id="writeprocessmemory_unhooked"></a>

### `WriteProcessMemory_Unhooked`

`function` | [beacon.c:791](../../beacon.c#L791)

```c
BOOL WriteProcessMemory_Unhooked( HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesWritten )
```

Wrapper para reemplazar WriteProcessMemory con NtWriteVirtualMemory unhooked

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `hProcess` | `HANDLE` |  |  |
| `lpBaseAddress` | `LPVOID` |  |  |
| `lpBuffer` | `LPCVOID` |  |  |
| `nSize` | `SIZE_T` |  |  |
| `lpNumberOfBytesWritten` | `SIZE_T*` |  |  |

**Returns:** `BOOL`

*Calls:* [`GetSyscallNumber`](#getsyscallnumber), [`NTSTATUS`](#ntstatus), [`NT_SUCCESS`](#nt_success), [`TprtStubForCall`](#tprtstubforcall)

*Called by:* [`overWrite`](#overwrite), [`patchAMSI`](#patchamsi)

---

<a id="get_shell_cmd"></a>

### `get_shell_cmd`

`function` `const` | [beacon.c:940](../../beacon.c#L940)

```c
const char* get_shell_cmd()
```

**Returns:** `char*`

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1024](../../beacon.c#L1024)

```c
__declspec(dllexport) void BeaconDataParse(datap *parser, char *buffer, int size)
```

*Called by:* [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec), [`__declspec`](#__declspec)

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1041](../../beacon.c#L1041)

```c
__declspec(dllexport) char * BeaconDataPtr(datap * parser, int size)
```

*Calls:* [`__declspec`](#__declspec)

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1049](../../beacon.c#L1049)

```c
__declspec(dllexport) int BeaconDataInt(datap * parser)
```

*Calls:* [`__declspec`](#__declspec)

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1054](../../beacon.c#L1054)

```c
__declspec(dllexport) short BeaconDataShort(datap * parser)
```

*Calls:* [`__declspec`](#__declspec)

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1059](../../beacon.c#L1059)

```c
__declspec(dllexport) int BeaconDataLength(datap * parser)
```

*Calls:* [`__declspec`](#__declspec)

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1064](../../beacon.c#L1064)

```c
__declspec(dllexport) char * BeaconDataExtract(datap * parser, int * size)
```

*Calls:* [`__declspec`](#__declspec)

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1074](../../beacon.c#L1074)

```c
__declspec(dllexport) void BeaconPrintf(int type, const char * fmt, ...)
```

*Calls:* [`__declspec`](#__declspec), [`BeaconPrintf`](bof.desktop_vnc.desktop_vnc.c.md#beaconprintf)

---

<a id="__declspec"></a>

### `__declspec`

`function` | [beacon.c:1126](../../beacon.c#L1126)

```c
__declspec(dllexport) void BeaconOutput(int type, const char * data, int len)
```

*Calls:* [`__declspec`](#__declspec), [`retry_http_request`](#retry_http_request)

---

<a id="mapdllnametomodule"></a>

### `MapDllNameToModule`

`function` | [beacon.c:1152](../../beacon.c#L1152)

```c
HMODULE MapDllNameToModule(char* dllName)
```

=== MAP DLL NAME TO REAL DLL ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dllName` | `char*` |  |  |

**Returns:** `HMODULE`

*Called by:* [`MapModuleToMemory`](#mapmoduletomemory)

---

<a id="getsyscallnumber"></a>

### `GetSyscallNumber`

`function` | [beacon.c:1180](../../beacon.c#L1180)

```c
DWORD GetSyscallNumber(PVOID func_addr)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `func_addr` | `PVOID` |  |  |

**Returns:** `DWORD`

*Called by:* [`WriteProcessMemory_Unhooked`](#writeprocessmemory_unhooked)

---

<a id="initializetprtsyscalls"></a>

### `InitializeTprtSyscalls`

`function` | [beacon.c:1222](../../beacon.c#L1222)

```c
BOOL InitializeTprtSyscalls()
```

Maps syscall number -> stub address inside tprtdll's own NT syscall table.

**Returns:** `BOOL`

---

<a id="tprtstub"></a>

### `TprtStub`

`function` | [beacon.c:1267](../../beacon.c#L1267)

```c
PVOID TprtStub(DWORD ssn)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ssn` | `DWORD` |  |  |

**Returns:** `PVOID`

*Called by:* [`TprtStubForCall`](#tprtstubforcall)

---

<a id="set_syscall_origin"></a>

### `set_syscall_origin`

`function` | [beacon.c:1290](../../beacon.c#L1290)

```c
BOOL set_syscall_origin(const char* name)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `name` | `char*` |  |  |

**Returns:** `BOOL`

---

<a id="tprtstubforcall"></a>

### `TprtStubForCall`

`function` | [beacon.c:1304](../../beacon.c#L1304)

```c
PVOID TprtStubForCall(DWORD ssn)
```

Stub for one call, honoring the selected origin.

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ssn` | `DWORD` |  |  |

**Returns:** `PVOID`

*Calls:* [`TprtStub`](#tprtstub)

*Called by:* [`HellsGate`](#hellsgate), [`WriteProcessMemory_Unhooked`](#writeprocessmemory_unhooked)

---

<a id="hellsgate"></a>

### `HellsGate`

`function` | [beacon.c:1309](../../beacon.c#L1309)

```c
DWORD HellsGate(DWORD ssn)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `ssn` | `DWORD` |  |  |

**Returns:** `DWORD`

*Calls:* [`TprtStubForCall`](#tprtstubforcall)

---

<a id="__attribute__"></a>

### `__attribute__`

`function` | [beacon.c:1315](../../beacon.c#L1315)

```c
__attribute__((naked)) NTSTATUS HellDescentRaw( DWORD64 arg1, DWORD64 arg2, DWORD64 arg3, ...
```

This file serves to solve compatibility issues between different versions of compilers.

This file is allowed to use #ifdefs and toggle things by compiler versions.  From https://github.com/gcc-mirror/gcc/blob/af73a8b2027d9ab64944d7dbbb48e207d7790ce6/gcc/config/i386/avxintrin.h#L62-L71 /* Unaligned versions of the vector types define UNALIGNED_VECTOR_POLYFILL_GCC \

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `naked` |  |  |  |

> **Inherited:** Documentation from [`__attribute__`](#__attribute__) (lb2/common/compat.h:13).

---

<a id="helldescent"></a>

### `HellDescent`

`function` | [beacon.c:1331](../../beacon.c#L1331)

```c
NTSTATUS HellDescent( DWORD64 arg1, DWORD64 arg2, DWORD64 arg3, DWORD64 arg4, DWORD64 arg5, DWORD64 arg6 )
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `arg1` | `DWORD64` |  |  |
| `arg2` | `DWORD64` |  |  |
| `arg3` | `DWORD64` |  |  |
| `arg4` | `DWORD64` |  |  |
| `arg5` | `DWORD64` |  |  |
| `arg6` | `DWORD64` |  |  |

**Returns:** `NTSTATUS`

*Calls:* [`NTSTATUS`](#ntstatus)

---

<a id="getprocessidbyname"></a>

### `GetProcessIdByName`

`function` | [beacon.c:1343](../../beacon.c#L1343)

```c
DWORD GetProcessIdByName(const char* processName)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `processName` | `char*` |  |  |

**Returns:** `DWORD`

---

<a id="executetlscallbacks"></a>

### `ExecuteTLSCallbacks`

`function` | [beacon.c:1361](../../beacon.c#L1361)

```c
void ExecuteTLSCallbacks(PVOID moduleBase)
```

=== EJECUTAR TLS CALLBACKS ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `moduleBase` | `PVOID` |  |  |

*Called by:* [`ExecuteModule`](#executemodule)

---

<a id="mapmoduletomemory"></a>

### `MapModuleToMemory`

`function` | [beacon.c:1378](../../beacon.c#L1378)

```c
PVOID MapModuleToMemory(unsigned char* fileBuffer, DWORD fileSize)
```

=== Loads a module into memory ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `fileBuffer` | `unsigned char*` |  |  |
| `fileSize` | `DWORD` |  |  |

**Returns:** `PVOID`

*Calls:* [`MapDllNameToModule`](#mapdllnametomodule)

*Called by:* [`LoadModuleFromURL`](#loadmodulefromurl)

---

<a id="executemodule"></a>

### `ExecuteModule`

`function` | [beacon.c:1467](../../beacon.c#L1467)

```c
BOOL ExecuteModule(PVOID moduleBase)
```

=== Runs the module (DllMain or EntryPoint) ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `moduleBase` | `PVOID` |  |  |

**Returns:** `BOOL`

*Calls:* [`ExecuteTLSCallbacks`](#executetlscallbacks)

*Called by:* [`LoadModuleFromURL`](#loadmodulefromurl)

---

<a id="loadmodulefromurl"></a>

### `LoadModuleFromURL`

`function` | [beacon.c:1512](../../beacon.c#L1512)

```c
BOOL LoadModuleFromURL(const char* url)
```

=== Loads and runs a module from a URL ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `char*` |  |  |

**Returns:** `BOOL`

*Calls:* [`DownloadToBuffer`](#downloadtobuffer), [`ExecuteModule`](#executemodule), [`MapModuleToMemory`](#mapmoduletomemory)

---

<a id="xor_string"></a>

### `xor_string`

`function` | [beacon.c:1556](../../beacon.c#L1556)

```c
void xor_string(char* data, size_t len, char key)
```

=== XOR ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `char*` |  |  |
| `len` | `size_t` |  |  |
| `key` | `char` |  |  |

---

<a id="anti_analysis"></a>

### `anti_analysis`

`function` | [beacon.c:1563](../../beacon.c#L1563)

```c
BOOL anti_analysis()
```

=== ANTI-ANALYSIS ===

**Returns:** `BOOL`

---

<a id="load_lazyconf"></a>

### `load_lazyconf`

`function` | [beacon.c:1593](../../beacon.c#L1593)

```c
BOOL load_lazyconf()
```

**Returns:** `BOOL`

*Calls:* [`UTF8ToWide`](#utf8towide), [`base64_encode`](#base64_encode)

---

<a id="getntdllbase"></a>

### `GetNtdllBase`

`function` | [beacon.c:1874](../../beacon.c#L1874)

```c
HMODULE GetNtdllBase()
```

**Returns:** `HMODULE`

---

<a id="isvmbymac"></a>

### `isVMByMAC`

`function` | [beacon.c:1922](../../beacon.c#L1922)

```c
BOOL isVMByMAC()
```

**Returns:** `BOOL`

---

<a id="extract_shellcode"></a>

### `extract_shellcode`

`function` | [beacon.c:1993](../../beacon.c#L1993)

```c
int extract_shellcode(const char* input, size_t len, unsigned char** out)
```

=== EXTRAER SHELLCODE ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `input` | `char*` |  |  |
| `len` | `size_t` |  |  |
| `out` | `unsigned char**` |  |  |

**Returns:** `int`

*Called by:* [`executeLoader`](#executeloader)

---

<a id="hex_char_to_byte"></a>

### `hex_char_to_byte`

`function` | [beacon.c:2024](../../beacon.c#L2024)

```c
BYTE hex_char_to_byte(char c)
```

Function to convert hex to bytes

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `c` | `char` |  |  |

**Returns:** `BYTE`

*Called by:* [`hex_to_bytes`](#hex_to_bytes)

---

<a id="hex_to_bytes"></a>

### `hex_to_bytes`

`function` | [beacon.c:2031](../../beacon.c#L2031)

```c
void hex_to_bytes(const char* hex, BYTE* output, size_t len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `hex` | `char*` |  |  |
| `output` | `BYTE*` |  |  |
| `len` | `size_t` |  |  |

*Calls:* [`hex_char_to_byte`](#hex_char_to_byte)

---

<a id="executeloader"></a>

### `executeLoader`

`function` | [beacon.c:2038](../../beacon.c#L2038)

```c
void executeLoader(void *arg)
```

=== executeLoader ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `arg` | `void *` |  |  |

*Calls:* [`DownloadToBuffer`](#downloadtobuffer), [`EarlyBirdInject`](#earlybirdinject), [`extract_shellcode`](#extract_shellcode)

---

<a id="reverseshell"></a>

### `ReverseShell`

`function` | [beacon.c:2094](../../beacon.c#L2094)

```c
void __cdecl ReverseShell(void* arg)
```

SHELL INJECTION FUNCTION

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `arg` | `void*` |  |  |

**Returns:** `void __cdecl`

---

<a id="readfromprocess"></a>

### `ReadFromProcess`

`function` | [beacon.c:2203](../../beacon.c#L2203)

```c
DWORD WINAPI ReadFromProcess(LPVOID lpParam)
```

=== Hilo para leer salida del proceso (como en el ejemplo que funciona) ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `lpParam` | `LPVOID` |  |  |

**Returns:** `DWORD WINAPI`

---

<a id="getjitteredsleep"></a>

### `GetJitteredSleep`

`function` | [beacon.c:2277](../../beacon.c#L2277)

```c
DWORD GetJitteredSleep(DWORD base_ms)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `base_ms` | `DWORD` |  |  |

**Returns:** `DWORD`

---

<a id="getusefulsoftware"></a>

### `GetUsefulSoftware`

`function` | [beacon.c:2282](../../beacon.c#L2282)

```c
char* GetUsefulSoftware()
```

**Returns:** `char*`

---

<a id="base64_encode"></a>

### `base64_encode`

`function` | [beacon.c:2317](../../beacon.c#L2317)

```c
char* base64_encode(const unsigned char* data, size_t inputLen)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `unsigned char*` |  |  |
| `inputLen` | `size_t` |  |  |

**Returns:** `char*`

*Called by:* [`load_lazyconf`](#load_lazyconf), [`lb2_client_hello`](lb2.lb2.c.md#lb2_client_hello)

---

<a id="base64_decode"></a>

### `base64_decode`

`function` | [beacon.c:2353](../../beacon.c#L2353)

```c
char* base64_decode(const char* input, size_t* out_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `input` | `char*` |  |  |
| `out_len` | `size_t*` |  |  |

**Returns:** `char*`

*Calls:* [`CryptStringToBinaryA`](stub.c.md#cryptstringtobinarya)

---

<a id="arp_scan_thread"></a>

### `arp_scan_thread`

`function` | [beacon.c:2430](../../beacon.c#L2430)

```c
void WINAPI arp_scan_thread(void* param)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

**Returns:** `void WINAPI`

---

<a id="discoverlocalhosts"></a>

### `discoverLocalHosts`

`function` | [beacon.c:2448](../../beacon.c#L2448)

```c
void discoverLocalHosts()
```

*Calls:* [`GetIPs`](#getips)

*Called by:* [`discover_worker`](#discover_worker)

---

<a id="discover_worker"></a>

### `discover_worker`

`function` | [beacon.c:2512](../../beacon.c#L2512)

```c
void WINAPI discover_worker(void* param)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

**Returns:** `void WINAPI`

*Calls:* [`discoverLocalHosts`](#discoverlocalhosts)

---

<a id="initproxy"></a>

### `initProxy`

`function` | [beacon.c:2520](../../beacon.c#L2520)

```c
void initProxy()
```

*Called by:* [`startProxy`](#startproxy), [`startSocks`](#startsocks), [`stopProxy`](#stopproxy), [`stopSocks`](#stopsocks)

---

<a id="relay_thread"></a>

### `relay_thread`

`function` | [beacon.c:2530](../../beacon.c#L2530)

```c
void WINAPI relay_thread(void* param)
```

Function to relay data between sockets

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

**Returns:** `void WINAPI`

---

<a id="proxy_thread"></a>

### `proxy_thread`

`function` | [beacon.c:2551](../../beacon.c#L2551)

```c
void WINAPI proxy_thread(void* param)
```

Your proxy_thread function using your exact structures

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

**Returns:** `void WINAPI`

---

<a id="proxy_accept_thread"></a>

### `proxy_accept_thread`

`function` | [beacon.c:2622](../../beacon.c#L2622)

```c
void WINAPI proxy_accept_thread(void* param)
```

Thread para aceptar conexiones

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

**Returns:** `void WINAPI`

---

<a id="startproxy"></a>

### `startProxy`

`function` | [beacon.c:2690](../../beacon.c#L2690)

```c
BOOL startProxy(const char* listenAddr, const char* targetAddr)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `listenAddr` | `char*` |  |  |
| `targetAddr` | `char*` |  |  |

**Returns:** `BOOL`

*Calls:* [`initProxy`](#initproxy)

---

<a id="stopproxy"></a>

### `stopProxy`

`function` | [beacon.c:2777](../../beacon.c#L2777)

```c
BOOL stopProxy(const char* listenAddr)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `listenAddr` | `char*` |  |  |

**Returns:** `BOOL`

*Calls:* [`cleanupProxy`](#cleanupproxy), [`initProxy`](#initproxy)

---

<a id="cleanupproxy"></a>

### `cleanupProxy`

`function` | [beacon.c:2829](../../beacon.c#L2829)

```c
void cleanupProxy()
```

*Called by:* [`stopProxy`](#stopproxy)

---

<a id="socks_client_thread"></a>

### `socks_client_thread`

`function` | [beacon.c:2903](../../beacon.c#L2903)

```c
void WINAPI socks_client_thread(void* param)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

**Returns:** `void WINAPI`

---

<a id="socks_accept_thread"></a>

### `socks_accept_thread`

`function` | [beacon.c:3033](../../beacon.c#L3033)

```c
void WINAPI socks_accept_thread(void* param)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

**Returns:** `void WINAPI`

---

<a id="startsocks"></a>

### `startSocks`

`function` | [beacon.c:3056](../../beacon.c#L3056)

```c
BOOL startSocks(int listenPort)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `listenPort` | `int` |  |  |

**Returns:** `BOOL`

*Calls:* [`initProxy`](#initproxy)

---

<a id="stopsocks"></a>

### `stopSocks`

`function` | [beacon.c:3109](../../beacon.c#L3109)

```c
BOOL stopSocks(int listenPort)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `listenPort` | `int` |  |  |

**Returns:** `BOOL`

*Calls:* [`initProxy`](#initproxy)

---

<a id="compressdirectory"></a>

### `compressDirectory`

`function` | [beacon.c:3129](../../beacon.c#L3129)

```c
BOOL compressDirectory(const char* dirPath)
```

Simplified function for directory compression

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `dirPath` | `char*` |  |  |

**Returns:** `BOOL`

---

<a id="getnetworkconfig"></a>

### `getNetworkConfig`

`function` | [beacon.c:3139](../../beacon.c#L3139)

```c
char* getNetworkConfig()
```

Para netconfig

**Returns:** `char*`

*Calls:* [`exec_cmd`](#exec_cmd)

---

<a id="uploadfiletoc2"></a>

### `UploadFileToC2`

`function` | [beacon.c:3143](../../beacon.c#L3143)

```c
BOOL UploadFileToC2(const char* url, const char* filePath)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `char*` |  |  |
| `filePath` | `char*` |  |  |

**Returns:** `BOOL`

*Calls:* [`UTF8ToWide`](#utf8towide)

*Called by:* [`handleUpload`](#handleupload)

---

<a id="handleupload"></a>

### `handleUpload`

`function` | [beacon.c:3317](../../beacon.c#L3317)

```c
BOOL handleUpload(const char* command)
```

=== handleUpload: sends from the beacon to the C2 ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `command` | `char*` |  |  |

**Returns:** `BOOL`

*Calls:* [`FileExistsA`](#fileexistsa), [`UploadFileToC2`](#uploadfiletoc2)

---

<a id="fileexistsa"></a>

### `FileExistsA`

`function` | [beacon.c:3338](../../beacon.c#L3338)

```c
BOOL FileExistsA(const char* filePath)
```

Function to check whether a file exists

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `filePath` | `char*` |  |  |

**Returns:** `BOOL`

*Called by:* [`handleUpload`](#handleupload)

---

<a id="selfdestruct"></a>

### `selfDestruct`

`function` | [beacon.c:3343](../../beacon.c#L3343)

```c
void selfDestruct()
```

selfdestruct.c

---

<a id="stristr"></a>

### `stristr`

`function` | [beacon.c:3399](../../beacon.c#L3399)

```c
char* stristr(const char* str, const char* pattern)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `str` | `char*` |  |  |
| `pattern` | `char*` |  |  |

**Returns:** `char*`

*Called by:* [`searchCredentials`](#searchcredentials)

---

<a id="issensitivefile"></a>

### `isSensitiveFile`

`function` | [beacon.c:3415](../../beacon.c#L3415)

```c
int isSensitiveFile(const char* filename)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `filename` | `char*` |  |  |

**Returns:** `int`

*Called by:* [`obfuscateFileTimestamps`](#obfuscatefiletimestamps), [`searchCredentials`](#searchcredentials)

---

<a id="searchcredentials"></a>

### `searchCredentials`

`function` | [beacon.c:3462](../../beacon.c#L3462)

```c
char* searchCredentials(const char* basePath)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `basePath` | `char*` |  |  |

**Returns:** `char*`

*Calls:* [`isSensitiveFile`](#issensitivefile), [`stristr`](#stristr)

---

<a id="obfuscatefiletimestamp"></a>

### `obfuscateFileTimestamp`

`function` | [beacon.c:3591](../../beacon.c#L3591)

```c
BOOL obfuscateFileTimestamp(const char* filepath)
```

Ofusca los timestamps de un archivo

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `filepath` | `char*` |  |  |

**Returns:** `BOOL`

*Calls:* [`CreateFileA_Unhooked`](#createfilea_unhooked)

---

<a id="obfuscatefiletimestamps"></a>

### `obfuscateFileTimestamps`

`function` | [beacon.c:3621](../../beacon.c#L3621)

```c
void obfuscateFileTimestamps(const char* basePath, int depth)
```

Recorre directorios buscando archivos sensibles

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `basePath` | `char*` |  |  |
| `depth` | `int` |  |  |

*Calls:* [`CreateFileA_Unhooked`](#createfilea_unhooked), [`isSensitiveFile`](#issensitivefile)

---

<a id="simulatelegitimatetraffic"></a>

### `simulateLegitimateTraffic`

`function` | [beacon.c:3685](../../beacon.c#L3685)

```c
void simulateLegitimateTraffic(void* param)
```

traffic.c

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `param` | `void*` |  |  |

*Calls:* [`UTF8ToWide`](#utf8towide)

---

<a id="restartclient"></a>

### `restartClient`

`function` | [beacon.c:3766](../../beacon.c#L3766)

```c
void restartClient()
```

---

<a id="checkdebuggers"></a>

### `checkDebuggers`

`function` | [beacon.c:3807](../../beacon.c#L3807)

```c
BOOL checkDebuggers()
```

**Returns:** `BOOL`

---

<a id="mappetomemory"></a>

### `MapPEToMemory`

`function` | [beacon.c:3869](../../beacon.c#L3869)

```c
unsigned char* MapPEToMemory(unsigned char* rawPE, DWORD rawSize, DWORD* mappedSize)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `rawPE` | `unsigned char*` |  |  |
| `rawSize` | `DWORD` |  |  |
| `mappedSize` | `DWORD*` |  |  |

**Returns:** `unsigned char*`

---

<a id="downloadandexecute"></a>

### `downloadAndExecute`

`function` | [beacon.c:3892](../../beacon.c#L3892)

```c
BOOL downloadAndExecute(const char* url, const char* targetProcess)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `char*` |  |  |
| `targetProcess` | `char*` |  |  |

**Returns:** `BOOL`

*Calls:* [`CreateFileA_Unhooked`](#createfilea_unhooked), [`DownloadToBuffer`](#downloadtobuffer), [`is_64bit`](#is_64bit), [`overWrite`](#overwrite)

---

<a id="decryptpacket"></a>

### `DecryptPacket`

`function` | [beacon.c:3942](../../beacon.c#L3942)

```c
BOOL DecryptPacket(BYTE* buffer, DWORD* buffer_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buffer` | `BYTE*` |  |  |
| `buffer_len` | `DWORD*` |  |  |

**Returns:** `BOOL`

*Calls:* [`AES_ECB_encrypt`](aes.h.md#aes_ecb_encrypt), [`AES_init_ctx`](aes.h.md#aes_init_ctx)

---

<a id="getips"></a>

### `GetIPs`

`function` | [beacon.c:4038](../../beacon.c#L4038)

```c
char* GetIPs()
```

**Returns:** `char*`

*Called by:* [`discoverLocalHosts`](#discoverlocalhosts)

---

<a id="gethostname"></a>

### `GetHostname`

`function` | [beacon.c:4072](../../beacon.c#L4072)

```c
char* GetHostname()
```

**Returns:** `char*`

---

<a id="getusername"></a>

### `GetUsername`

`function` | [beacon.c:4088](../../beacon.c#L4088)

```c
char* GetUsername()
```

**Returns:** `char*`

---

<a id="patchamsi"></a>

### `patchAMSI`

`function` | [beacon.c:4105](../../beacon.c#L4105)

```c
BOOL patchAMSI(void)
```

**Returns:** `BOOL`

*Calls:* [`WriteProcessMemory_Unhooked`](#writeprocessmemory_unhooked)

---

<a id="get_nt_headers"></a>

### `get_nt_headers`

`function` | [beacon.c:4123](../../beacon.c#L4123)

```c
PIMAGE_NT_HEADERS get_nt_headers(BYTE* buffer)
```

PE HELPERS (usando winnt.h)

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buffer` | `BYTE*` |  |  |

**Returns:** `PIMAGE_NT_HEADERS`

*Called by:* [`get_entry_point_rva`](#get_entry_point_rva), [`get_image_size`](#get_image_size), [`is_64bit`](#is_64bit), [`pe_buffer_to_virtual_image`](#pe_buffer_to_virtual_image)

---

<a id="is_64bit"></a>

### `is_64bit`

`function` | [beacon.c:4132](../../beacon.c#L4132)

```c
BOOL is_64bit(BYTE* buffer)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buffer` | `BYTE*` |  |  |

**Returns:** `BOOL`

*Calls:* [`get_nt_headers`](#get_nt_headers)

*Called by:* [`downloadAndExecute`](#downloadandexecute), [`overWrite`](#overwrite)

---

<a id="get_image_size"></a>

### `get_image_size`

`function` | [beacon.c:4138](../../beacon.c#L4138)

```c
DWORD get_image_size(BYTE* buffer)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buffer` | `BYTE*` |  |  |

**Returns:** `DWORD`

*Calls:* [`get_nt_headers`](#get_nt_headers)

---

<a id="get_entry_point_rva"></a>

### `get_entry_point_rva`

`function` | [beacon.c:4144](../../beacon.c#L4144)

```c
DWORD get_entry_point_rva(BYTE* buffer)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buffer` | `BYTE*` |  |  |

**Returns:** `DWORD`

*Calls:* [`get_nt_headers`](#get_nt_headers)

*Called by:* [`overWrite`](#overwrite)

---

<a id="pe_buffer_to_virtual_image"></a>

### `pe_buffer_to_virtual_image`

`function` | [beacon.c:4150](../../beacon.c#L4150)

```c
BYTE* pe_buffer_to_virtual_image(BYTE* raw_buffer, DWORD* out_size)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `raw_buffer` | `BYTE*` |  |  |
| `out_size` | `DWORD*` |  |  |

**Returns:** `BYTE*`

*Calls:* [`get_nt_headers`](#get_nt_headers)

*Called by:* [`overWrite`](#overwrite)

---

<a id="create_suspended_process"></a>

### `create_suspended_process`

`function` | [beacon.c:4180](../../beacon.c#L4180)

```c
BOOL create_suspended_process(char* path, PROCESS_INFORMATION* pi)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `path` | `char*` |  |  |
| `pi` | `PROCESS_INFORMATION*` |  |  |

**Returns:** `BOOL`

*Called by:* [`overWrite`](#overwrite)

---

<a id="get_remote_image_base"></a>

### `get_remote_image_base`

`function` | [beacon.c:4187](../../beacon.c#L4187)

```c
ULONGLONG get_remote_image_base(PROCESS_INFORMATION* pi, BOOL is_32bit_target)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pi` | `PROCESS_INFORMATION*` |  |  |
| `is_32bit_target` | `BOOL` |  |  |

**Returns:** `ULONGLONG`

*Calls:* [`NTSTATUS`](#ntstatus), [`NT_SUCCESS`](#nt_success)

---

<a id="update_remote_entry_point"></a>

### `update_remote_entry_point`

`function` | [beacon.c:4281](../../beacon.c#L4281)

```c
BOOL update_remote_entry_point(PROCESS_INFORMATION* pi, ULONGLONG entry_point_va, BOOL is_32bit)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `pi` | `PROCESS_INFORMATION*` |  |  |
| `entry_point_va` | `ULONGLONG` |  |  |
| `is_32bit` | `BOOL` |  |  |

**Returns:** `BOOL`

*Called by:* [`overWrite`](#overwrite)

---

<a id="overwrite"></a>

### `overWrite`

`function` | [beacon.c:4308](../../beacon.c#L4308)

```c
void overWrite(const char* targetPath, const char* payloadPath)
```

MAIN FUNCTION: overWrite

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `targetPath` | `char*` |  |  |
| `payloadPath` | `char*` |  |  |

*Calls:* [`CreateFileA_Unhooked`](#createfilea_unhooked), [`DownloadToBuffer`](#downloadtobuffer), [`WriteProcessMemory_Unhooked`](#writeprocessmemory_unhooked), [`create_suspended_process`](#create_suspended_process), [`get_entry_point_rva`](#get_entry_point_rva), [`is_64bit`](#is_64bit), [`pe_buffer_to_virtual_image`](#pe_buffer_to_virtual_image), [`update_remote_entry_point`](#update_remote_entry_point)

*Called by:* [`downloadAndExecute`](#downloadandexecute)

---

<a id="cleansystemlogs"></a>

### `cleanSystemLogs`

`function` | [beacon.c:4415](../../beacon.c#L4415)

```c
void cleanSystemLogs()
```

Limpia el historial de comandos de la consola actual

*Calls:* [`CreateFileA_Unhooked`](#createfilea_unhooked)

---

<a id="ensurepersistence"></a>

### `ensurePersistence`

`function` | [beacon.c:4452](../../beacon.c#L4452)

```c
BOOL ensurePersistence()
```

ensurePersistence.c

**Returns:** `BOOL`

---

<a id="issandboxenvironment"></a>

### `isSandboxEnvironment`

`function` | [beacon.c:4513](../../beacon.c#L4513)

```c
BOOL isSandboxEnvironment()
```

isSandboxEnvironment.c

**Returns:** `BOOL`

---

<a id="tryprivilegeescalation"></a>

### `tryPrivilegeEscalation`

`function` | [beacon.c:4583](../../beacon.c#L4583)

```c
void tryPrivilegeEscalation()
```

---

<a id="executeuacbypass"></a>

### `executeUACBypass`

`function` | [beacon.c:4588](../../beacon.c#L4588)

```c
BOOL executeUACBypass(const char* payloadPath)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `payloadPath` | `char*` |  |  |

**Returns:** `BOOL`

---

<a id="scanport"></a>

### `scanPort`

`function` | [beacon.c:4641](../../beacon.c#L4641)

```c
void scanPort(void* arg)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `arg` | `void*` |  |  |

---

<a id="portscanner"></a>

### `PortScanner`

`function` | [beacon.c:4692](../../beacon.c#L4692)

```c
void PortScanner(char* targetIP, int* ports, int numPorts)
```

PortScanner.c

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `targetIP` | `char*` |  |  |
| `ports` | `int*` |  |  |
| `numPorts` | `int` |  |  |

---

<a id="portscannerwrapper"></a>

### `PortScannerWrapper`

`function` | [beacon.c:4737](../../beacon.c#L4737)

```c
void PortScannerWrapper(void* arg)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `arg` | `void*` |  |  |

---

<a id="earlybirdinject"></a>

### `EarlyBirdInject`

`function` | [beacon.c:4760](../../beacon.c#L4760)

```c
BOOL EarlyBirdInject(unsigned char* shellcode, int shellcode_len)
```

=== EARLY BIRD + SYSCALL INJECTION ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `shellcode` | `unsigned char*` |  |  |
| `shellcode_len` | `int` |  |  |

**Returns:** `BOOL`

*Called by:* [`executeLoader`](#executeloader)

---

<a id="init_aes_context"></a>

### `init_aes_context`

`function` | [beacon.c:4989](../../beacon.c#L4989)

```c
PacketEncryptionContext* init_aes_context(const char* key_hex)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `key_hex` | `char*` |  |  |

**Returns:** `PacketEncryptionContext*`

---

<a id="retry_http_request"></a>

### `retry_http_request`

`function` | [beacon.c:5007](../../beacon.c#L5007)

```c
char* retry_http_request(const char* url, const char* method, const char* data, int max_retries)
```

retry_http_request.c

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `char*` |  |  |
| `method` | `char*` |  |  |
| `data` | `char*` |  |  |
| `max_retries` | `int` |  |  |

**Returns:** `char*`

*Called by:* [`__declspec`](#__declspec)

---

<a id="exec_cmd"></a>

### `exec_cmd`

`function` | [beacon.c:5270](../../beacon.c#L5270)

```c
char* exec_cmd(const char* cmd)
```

exec_cmd.c

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `cmd` | `char*` |  |  |

**Returns:** `char*`

*Called by:* [`getNetworkConfig`](#getnetworkconfig)

---

<a id="getc2command"></a>

### `GetC2Command`

`function` | [beacon.c:5541](../../beacon.c#L5541)

```c
char* GetC2Command(const char* host, const char* path)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `host` | `char*` |  |  |
| `path` | `char*` |  |  |

**Returns:** `char*`

---

<a id="downloadtobuffer"></a>

### `DownloadToBuffer`

`function` | [beacon.c:5547](../../beacon.c#L5547)

```c
unsigned char* DownloadToBuffer(const char* url, DWORD* fileSize)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `char*` |  |  |
| `fileSize` | `DWORD*` |  |  |

**Returns:** `unsigned char*`

*Called by:* [`LoadModuleFromURL`](#loadmodulefromurl), [`downloadAndExecute`](#downloadandexecute), [`executeLoader`](#executeloader), [`overWrite`](#overwrite)

---

<a id="downloadfromurl"></a>

### `DownloadFromURL`

`function` | [beacon.c:5648](../../beacon.c#L5648)

```c
BOOL DownloadFromURL(const char* url, const char* filepath)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `url` | `char*` |  |  |
| `filepath` | `char*` |  |  |

**Returns:** `BOOL`

---

<a id="encrypt_data"></a>

### `encrypt_data`

`function` | [beacon.c:5679](../../beacon.c#L5679)

```c
char* encrypt_data(const char* data)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `data` | `char*` |  |  |

**Returns:** `char*`

---

<a id="isvaliduuid"></a>

### `isValidUUID`

`function` | [beacon.c:5684](../../beacon.c#L5684)

```c
BOOL isValidUUID(const char* uuid)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `uuid` | `char*` |  |  |

**Returns:** `BOOL`

---

<a id="deletefilesdelay"></a>

### `deleteFilesDelay`

`function` | [beacon.c:5709](../../beacon.c#L5709)

```c
void deleteFilesDelay(void* arg)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `arg` | `void*` |  |  |

---

<a id="executecommand"></a>

### `executeCommand`

`function` | [beacon.c:5723](../../beacon.c#L5723)

```c
void executeCommand(void* cmdPtr)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `cmdPtr` | `void*` |  |  |

---

<a id="handleatomic"></a>

### `handleAtomic`

`function` | [beacon.c:5732](../../beacon.c#L5732)

```c
void handleAtomic(char* command)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `command` | `char*` |  |  |

---

<a id="handledownload"></a>

### `handleDownload`

`function` | [beacon.c:5855](../../beacon.c#L5855)

```c
BOOL handleDownload(const char* command)
```

=== handleDownload: descarga del C2 al beacon ===

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `command` | `char*` |  |  |

**Returns:** `BOOL`

---

<a id="serializebeaconstring"></a>

### `SerializeBeaconString`

`function` | [beacon.c:5875](../../beacon.c#L5875)

```c
void SerializeBeaconString(char* buffer, int* offset, const char* str)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buffer` | `char*` |  |  |
| `offset` | `int*` |  |  |
| `str` | `char*` |  |  |

---

<a id="beacondataserializestring"></a>

### `BeaconDataSerializeString`

`function` | [beacon.c:5884](../../beacon.c#L5884)

```c
void BeaconDataSerializeString(char* buffer, int* offset, const char* str)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `buffer` | `char*` |  |  |
| `offset` | `int*` |  |  |
| `str` | `char*` |  |  |

---

<a id="go"></a>

### `go`

`function` | [beacon.c:5892](../../beacon.c#L5892)

```c
void go(unsigned char * bof_data, int bof_size, char * args, int args_len)
```

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `bof_data` | `unsigned char *` |  |  |
| `bof_size` | `int` |  |  |
| `args` | `char *` |  |  |
| `args_len` | `int` |  |  |

---

<a id="hooked"></a>

### `hooked`

`function` | [beacon.c:5915](../../beacon.c#L5915)

```c
int hooked()
```

**Returns:** `int`

---

<a id="handleadversary"></a>

### `handleAdversary`

`function` | [beacon.c:5982](../../beacon.c#L5982)

```c
void handleAdversary(char* command)
```

Main command handling function

**Parameters**

| Name | Type | Default | Description |
|---|---|---|---|
| `command` | `char*` |  |  |

---

<a id="main"></a>

### `main`

`function` | [beacon.c:6537](../../beacon.c#L6537)

```c
int main()
```

main.c

**Returns:** `int`

---

## Macros

<a id="psapi_version"></a>

### `PSAPI_VERSION`

`macro` | [beacon.c:1](../../beacon.c#L1)

```c
#define PSAPI_VERSION
```

---

<a id="win32_lean_and_mean"></a>

### `WIN32_LEAN_AND_MEAN`

`macro` | [beacon.c:2](../../beacon.c#L2)

```c
#define WIN32_LEAN_AND_MEAN
```

---

<a id="bof_capture_max"></a>

### `BOF_CAPTURE_MAX`

`macro` | [beacon.c:41](../../beacon.c#L41)

```c
#define BOF_CAPTURE_MAX
```

BOF OUTPUT CAPTURE (desktop BOF plumbing) While a BOF runs, its BeaconPrintf/BeaconOutput calls stream into a heap buffer the bof: command handler copies into the tasking response, so BOF results reach the operator over the encrypted channel.

---

<a id="nt_success"></a>

### `NT_SUCCESS`

`macro` | [beacon.c:163](../../beacon.c#L163)

```c
#define NT_SUCCESS(Status)
```

*Called by:* [`CreateFileA_Unhooked`](#createfilea_unhooked), [`WriteProcessMemory_Unhooked`](#writeprocessmemory_unhooked), [`get_remote_image_base`](#get_remote_image_base)

---

<a id="obj_case_insensitive"></a>

### `OBJ_CASE_INSENSITIVE`

`macro` | [beacon.c:194](../../beacon.c#L194)

```c
#define OBJ_CASE_INSENSITIVE
```

---

<a id="file_synchronous_io_nonalert"></a>

### `FILE_SYNCHRONOUS_IO_NONALERT`

`macro` | [beacon.c:196](../../beacon.c#L196)

```c
#define FILE_SYNCHRONOUS_IO_NONALERT
```

---

<a id="file_non_directory_file"></a>

### `FILE_NON_DIRECTORY_FILE`

`macro` | [beacon.c:198](../../beacon.c#L198)

```c
#define FILE_NON_DIRECTORY_FILE
```

---

<a id="file_directory_file"></a>

### `FILE_DIRECTORY_FILE`

`macro` | [beacon.c:199](../../beacon.c#L199)

```c
#define FILE_DIRECTORY_FILE
```

---

<a id="xor_key"></a>

### `XOR_KEY`

`macro` | [beacon.c:242](../../beacon.c#L242)

```c
#define XOR_KEY
```

=== CONFIGURATION ===

---

<a id="debug"></a>

### `DEBUG`

`macro` | [beacon.c:243](../../beacon.c#L243)

```c
#define DEBUG
```

---

<a id="timeout"></a>

### `TIMEOUT`

`macro` | [beacon.c:244](../../beacon.c#L244)

```c
#define TIMEOUT
```

---

<a id="max_response_size"></a>

### `MAX_RESPONSE_SIZE`

`macro` | [beacon.c:245](../../beacon.c#L245)

```c
#define MAX_RESPONSE_SIZE
```

---

<a id="max_download_size"></a>

### `MAX_DOWNLOAD_SIZE`

`macro` | [beacon.c:246](../../beacon.c#L246)

```c
#define MAX_DOWNLOAD_SIZE
```

---

<a id="c2_url"></a>

### `C2_URL`

`macro` | [beacon.c:247](../../beacon.c#L247)

```c
#define C2_URL
```

---

<a id="lb2_server_pubkey_hex"></a>

### `LB2_SERVER_PUBKEY_HEX`

`macro` | [beacon.c:248](../../beacon.c#L248)

```c
#define LB2_SERVER_PUBKEY_HEX
```

---

<a id="maleable"></a>

### `MALEABLE`

`macro` | [beacon.c:249](../../beacon.c#L249)

```c
#define MALEABLE
```

---

<a id="client_id"></a>

### `CLIENT_ID`

`macro` | [beacon.c:250](../../beacon.c#L250)

```c
#define CLIENT_ID
```

---

<a id="lclient_id"></a>

### `LCLIENT_ID`

`macro` | [beacon.c:251](../../beacon.c#L251)

```c
#define LCLIENT_ID
```

---

<a id="sleep_base"></a>

### `SLEEP_BASE`

`macro` | [beacon.c:252](../../beacon.c#L252)

```c
#define SLEEP_BASE
```

---

<a id="min_jitter"></a>

### `MIN_JITTER`

`macro` | [beacon.c:253](../../beacon.c#L253)

```c
#define MIN_JITTER
```

---

<a id="max_jitter"></a>

### `MAX_JITTER`

`macro` | [beacon.c:254](../../beacon.c#L254)

```c
#define MAX_JITTER
```

---

<a id="max_retries"></a>

### `MAX_RETRIES`

`macro` | [beacon.c:255](../../beacon.c#L255)

```c
#define MAX_RETRIES
```

---

<a id="c2_host"></a>

### `C2_HOST`

`macro` | [beacon.c:256](../../beacon.c#L256)

```c
#define C2_HOST
```

---

<a id="lc2_host"></a>

### `LC2_HOST`

`macro` | [beacon.c:257](../../beacon.c#L257)

```c
#define LC2_HOST
```

---

<a id="c2_user"></a>

### `C2_USER`

`macro` | [beacon.c:258](../../beacon.c#L258)

```c
#define C2_USER
```

---

<a id="c2_pass"></a>

### `C2_PASS`

`macro` | [beacon.c:259](../../beacon.c#L259)

```c
#define C2_PASS
```

---

<a id="c2_port"></a>

### `C2_PORT`

`macro` | [beacon.c:260](../../beacon.c#L260)

```c
#define C2_PORT
```

---

<a id="config_path"></a>

### `CONFIG_PATH`

`macro` | [beacon.c:261](../../beacon.c#L261)

```c
#define CONFIG_PATH
```

---

<a id="c2_path"></a>

### `C2_PATH`

`macro` | [beacon.c:262](../../beacon.c#L262)

```c
#define C2_PATH
```

---

<a id="lc2_path"></a>

### `LC2_PATH`

`macro` | [beacon.c:263](../../beacon.c#L263)

```c
#define LC2_PATH
```

---

<a id="min"></a>

### `min`

`macro` | [beacon.c:305](../../beacon.c#L305)

```c
#define min(a,b)
```

---

<a id="security_flag_ignore_revocation"></a>

### `SECURITY_FLAG_IGNORE_REVOCATION`

`macro` | [beacon.c:308](../../beacon.c#L308)

```c
#define SECURITY_FLAG_IGNORE_REVOCATION
```

---

<a id="invalid_socket"></a>

### `INVALID_SOCKET`

`macro` | [beacon.c:311](../../beacon.c#L311)

```c
#define INVALID_SOCKET
```

---

<a id="user_agent"></a>

### `USER_AGENT`

`macro` | [beacon.c:313](../../beacon.c#L313)

```c
#define USER_AGENT
```

---

<a id="user_agent_a"></a>

### `USER_AGENT_A`

`macro` | [beacon.c:314](../../beacon.c#L314)

```c
#define USER_AGENT_A
```

---

<a id="image_dos_signature"></a>

### `IMAGE_DOS_SIGNATURE`

`macro` | [beacon.c:315](../../beacon.c#L315)

```c
#define IMAGE_DOS_SIGNATURE
```

---

<a id="image_nt_signature"></a>

### `IMAGE_NT_SIGNATURE`

`macro` | [beacon.c:316](../../beacon.c#L316)

```c
#define IMAGE_NT_SIGNATURE
```

---

<a id="image_nt_optional_hdr32_magic"></a>

### `IMAGE_NT_OPTIONAL_HDR32_MAGIC`

`macro` | [beacon.c:317](../../beacon.c#L317)

```c
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC
```

---

<a id="image_nt_optional_hdr64_magic"></a>

### `IMAGE_NT_OPTIONAL_HDR64_MAGIC`

`macro` | [beacon.c:318](../../beacon.c#L318)

```c
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC
```

---

<a id="security_flag_ignore_cert_wrong_usage"></a>

### `SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE`

`macro` | [beacon.c:320](../../beacon.c#L320)

```c
#define SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE
```

---

<a id="security_flag_ignore_invalid_policy"></a>

### `SECURITY_FLAG_IGNORE_INVALID_POLICY`

`macro` | [beacon.c:323](../../beacon.c#L323)

```c
#define SECURITY_FLAG_IGNORE_INVALID_POLICY
```

---

<a id="_security_package_definition_"></a>

### `_SECURITY_PACKAGE_DEFINITION_`

`macro` | [beacon.c:326](../../beacon.c#L326)

```c
#define _SECURITY_PACKAGE_DEFINITION_
```

---

<a id="_process_basic_information_"></a>

### `_PROCESS_BASIC_INFORMATION_`

`macro` | [beacon.c:329](../../beacon.c#L329)

```c
#define _PROCESS_BASIC_INFORMATION_
```

---

<a id="processbasicinformation"></a>

### `ProcessBasicInformation`

`macro` | [beacon.c:337](../../beacon.c#L337)

```c
#define ProcessBasicInformation
```

---

<a id="check_error"></a>

### `CHECK_ERROR`

`macro` | [beacon.c:340](../../beacon.c#L340)

```c
#define CHECK_ERROR(cond, msg)
```

---

<a id="syscall_stub_size"></a>

### `SYSCALL_STUB_SIZE`

`macro` | [beacon.c:458](../../beacon.c#L458)

```c
#define SYSCALL_STUB_SIZE
```

UNHOOKED SYSCALL STUBS

---

<a id="num_user_agents"></a>

### `NUM_USER_AGENTS`

`macro` | [beacon.c:840](../../beacon.c#L840)

```c
#define NUM_USER_AGENTS
```

---

<a id="num_urls"></a>

### `NUM_URLS`

`macro` | [beacon.c:849](../../beacon.c#L849)

```c
#define NUM_URLS
```

---

<a id="num_uas"></a>

### `NUM_UAS`

`macro` | [beacon.c:856](../../beacon.c#L856)

```c
#define NUM_UAS
```

---

<a id="nt_success"></a>

### `NT_SUCCESS`

`macro` | [beacon.c:905](../../beacon.c#L905)

```c
#define NT_SUCCESS(Status)
```

---

<a id="tprt_max_ssn"></a>

### `TPRT_MAX_SSN`

`macro` | [beacon.c:1199](../../beacon.c#L1199)

```c
#define TPRT_MAX_SSN
```

=== TPRTDLL SYSCALL ORIGIN (TrustedTwin) === Windows 11 24H2+ ships tprtdll.dll (System32, Microsoft-signed, "Trusted App Runtime") with a second complete NT syscall table.

Issuing a syscall through one of its stubs keeps the syscall instruction inside a signed system module instead of our own image, so sensors that hook ntdll stubs never see the call. Falls back to Hell's Gate when the DLL or a stub is absent (pre-24H2 builds).

---

<a id="tprt_name_xor"></a>

### `TPRT_NAME_XOR`

`macro` | [beacon.c:1200](../../beacon.c#L1200)

```c
#define TPRT_NAME_XOR
```

---

<a id="syscall_origin_auto"></a>

### `SYSCALL_ORIGIN_AUTO`

`macro` | [beacon.c:1273](../../beacon.c#L1273)

```c
#define SYSCALL_ORIGIN_AUTO
```

Syscall origin selector: auto (tprtdll when present), forced tprtdll or forced Hell's Gate (direct syscall from HellDescentRaw).

---

<a id="syscall_origin_tprt"></a>

### `SYSCALL_ORIGIN_TPRT`

`macro` | [beacon.c:1274](../../beacon.c#L1274)

```c
#define SYSCALL_ORIGIN_TPRT
```

---

<a id="syscall_origin_ntdll"></a>

### `SYSCALL_ORIGIN_NTDLL`

`macro` | [beacon.c:1275](../../beacon.c#L1275)

```c
#define SYSCALL_ORIGIN_NTDLL
```

---
