# Documentation Coverage

Overall: **21.7%** (108 of 497 public modules, types, and callables). Data members are excluded from the ratio.

[Back to index](index.md)

## By kind

| Kind | Documented | Total | Coverage |
|---|---|---|---|
| function | 67 | 234 | 28.6% |
| macro | 22 | 180 | 12.2% |
| module | 10 | 27 | 37.0% |
| struct | 3 | 40 | 7.5% |
| type_alias | 6 | 16 | 37.5% |

## By module (lowest first)

| Module | Documented | Total | Coverage |
|---|---|---|---|
| [`COFFLoader.h`](modules/COFFLoader.h.md) | 0 | 1 | 0.0% |
| [`beacon.h`](modules/beacon.h.md) | 0 | 4 | 0.0% |
| [`bof/blister_loader/beacon.h`](modules/bof.blister_loader.beacon.h.md) | 0 | 4 | 0.0% |
| [`bof/blister_loader/blister_loader.c`](modules/bof.blister_loader.blister_loader.c.md) | 0 | 6 | 0.0% |
| [`bof/calc/beacon.h`](modules/bof.calc.beacon.h.md) | 0 | 4 | 0.0% |
| [`bof/desktop_vnc/desktop_vnc.c`](modules/bof.desktop_vnc.desktop_vnc.c.md) | 0 | 18 | 0.0% |
| [`bof/etw/beacon.h`](modules/bof.etw.beacon.h.md) | 0 | 4 | 0.0% |
| [`bof/etw/etw.c`](modules/bof.etw.etw.c.md) | 0 | 2 | 0.0% |
| [`bof/whoami/beacon.h`](modules/bof.whoami.beacon.h.md) | 0 | 4 | 0.0% |
| [`install.sh`](modules/install.sh.md) | 0 | 1 | 0.0% |
| [`cJSON.c`](modules/cJSON.c.md) | 6 | 89 | 6.7% |
| [`COFFLoader3.c`](modules/COFFLoader3.c.md) | 3 | 26 | 11.5% |
| [`generate_hashs`](modules/generate_hashs.py.md) | 1 | 5 | 20.0% |
| [`cJSON.h`](modules/cJSON.h.md) | 8 | 37 | 21.6% |
| [`stub.c`](modules/stub.c.md) | 7 | 30 | 23.3% |
| [`aes.h`](modules/aes.h.md) | 5 | 21 | 23.8% |
| [`beacon.c`](modules/beacon.c.md) | 54 | 198 | 27.3% |
| [`aes.c`](modules/aes.c.md) | 8 | 24 | 33.3% |
| [`bof/calc/calc.c`](modules/bof.calc.calc.c.md) | 1 | 2 | 50.0% |
| [`bof/whoami/whoami.c`](modules/bof.whoami.whoami.c.md) | 1 | 2 | 50.0% |
| [`gen_beacon.sh`](modules/gen_beacon.sh.md) | 3 | 4 | 75.0% |
| [`app`](modules/app.py.md) | 1 | 1 | 100.0% |
| [`gen_dll.sh`](modules/gen_dll.sh.md) | 1 | 1 | 100.0% |
| [`gen_dll_rev.sh`](modules/gen_dll_rev.sh.md) | 2 | 2 | 100.0% |
| [`gen_dll_ss.sh`](modules/gen_dll_ss.sh.md) | 2 | 2 | 100.0% |
| [`gen_key.sh`](modules/gen_key.sh.md) | 2 | 2 | 100.0% |
| [`gen_module.sh`](modules/gen_module.sh.md) | 3 | 3 | 100.0% |

## Warnings

DOC001 undocumented public item, DOC002 parameter not documented, DOC003 documented parameter missing from the signature (stale doc), DOC004 return value not documented, DOC005 raised exception not documented.

DOC001: 389

- DOC001 `COFFLoader.h:1` module COFFLoader.h is not documented
- DOC001 `COFFLoader3.c:1` module COFFLoader3.c is not documented
- DOC001 `COFFLoader3.c:6` function COFF is not documented
- DOC001 `COFFLoader3.c:549` macro IMAGE_REL_AMD64_ADDR64 is not documented
- DOC001 `COFFLoader3.c:550` macro IMAGE_REL_AMD64_ADDR32 is not documented
- DOC001 `COFFLoader3.c:551` macro IMAGE_REL_AMD64_ADDR32NB is not documented
- DOC001 `COFFLoader3.c:552` macro IMAGE_REL_AMD64_REL32 is not documented
- DOC001 `COFFLoader3.c:553` macro IMAGE_REL_AMD64_REL32_1 is not documented
- DOC001 `COFFLoader3.c:554` macro IMAGE_REL_AMD64_REL32_2 is not documented
- DOC001 `COFFLoader3.c:555` macro IMAGE_REL_AMD64_REL32_3 is not documented
- DOC001 `COFFLoader3.c:556` macro IMAGE_REL_AMD64_REL32_4 is not documented
- DOC001 `COFFLoader3.c:557` macro IMAGE_REL_AMD64_REL32_5 is not documented
- DOC001 `COFFLoader3.c:558` macro IMAGE_REL_AMD64_SECTION is not documented
- DOC001 `COFFLoader3.c:559` macro IMAGE_REL_AMD64_SECREL is not documented
- DOC001 `COFFLoader3.c:560` macro IMAGE_REL_AMD64_SECREL7 is not documented
- DOC001 `COFFLoader3.c:561` macro IMAGE_REL_AMD64_TOKEN is not documented
- DOC001 `COFFLoader3.c:562` macro IMAGE_REL_AMD64_SREL32 is not documented
- DOC001 `COFFLoader3.c:563` macro IMAGE_REL_AMD64_PAIR is not documented
- DOC001 `COFFLoader3.c:564` macro IMAGE_REL_AMD64_SSPAN32 is not documented
- DOC001 `COFFLoader3.c:566` struct COFFSection is not documented
- DOC001 `COFFLoader3.c:579` struct COFFRelocation is not documented
- DOC001 `COFFLoader3.c:600` struct COFFHeader is not documented
- DOC001 `COFFLoader3.c:920` function handle_relocation is not documented
- DOC001 `COFFLoader3.c:1083` function __attribute__ is not documented
- DOC001 `aes.c:5` macro Nb is not documented
- DOC001 `aes.c:9` macro KEYLEN_256 is not documented
- DOC001 `aes.c:10` macro RKLENGTH is not documented
- DOC001 `aes.c:11` macro BLOCKLEN is not documented
- DOC001 `aes.c:70` macro Nk is not documented
- DOC001 `aes.c:71` macro Nr is not documented
- DOC001 `aes.c:73` macro Nk is not documented
- DOC001 `aes.c:74` macro Nr is not documented
- DOC001 `aes.c:76` macro Nk is not documented
- DOC001 `aes.c:77` macro Nr is not documented
- DOC001 `aes.c:84` macro MULTIPLY_AS_A_FUNCTION is not documented
- DOC001 `aes.c:239` function AES_init_ctx is not documented
- DOC001 `aes.c:249` function AES_ctx_set_iv is not documented
- DOC001 `aes.c:349` macro Multiply is not documented
- DOC001 `aes.c:496` function AES_ECB_decrypt is not documented
- DOC001 `aes.c:536` function AES_CBC_decrypt_buffer is not documented
- DOC001 `aes.h:9` macro CBC is not documented
- DOC001 `aes.h:12` macro ECB is not documented
- DOC001 `aes.h:15` macro CTR is not documented
- DOC001 `aes.h:18` macro AES256 is not documented
- DOC001 `aes.h:20` macro AES_BLOCKLEN is not documented
- DOC001 `aes.h:23` macro AES_KEYLEN is not documented
- DOC001 `aes.h:24` macro AES_keyExpSize is not documented
- DOC001 `aes.h:26` macro AES_KEYLEN is not documented
- DOC001 `aes.h:27` macro AES_keyExpSize is not documented
- DOC001 `aes.h:29` macro AES_KEYLEN is not documented
- DOC001 `aes.h:30` macro AES_keyExpSize is not documented
- DOC001 `aes.h:33` struct AES_ctx is not documented
- DOC001 `aes.h:41` function AES_init_ctx is not documented
- DOC001 `aes.h:44` function AES_ctx_set_iv is not documented
- DOC001 `aes.h:49` function AES_ECB_decrypt is not documented
- DOC001 `aes.h:54` function AES_CBC_decrypt_buffer is not documented
- DOC001 `beacon.c:1` macro PSAPI_VERSION is not documented
- DOC001 `beacon.c:1` module beacon.c is not documented
- DOC001 `beacon.c:2` macro WIN32_LEAN_AND_MEAN is not documented
- DOC001 `beacon.c:161` macro NT_SUCCESS is not documented
- DOC001 `beacon.c:168` type_alias Length is not documented
- DOC001 `beacon.c:169` struct _UNICODE_STRING is not documented
- DOC001 `beacon.c:174` type_alias Length is not documented
- DOC001 `beacon.c:175` struct _OBJECT_ATTRIBUTES is not documented
- DOC001 `beacon.c:183` type_alias Status is not documented
- DOC001 `beacon.c:184` struct _IO_STATUS_BLOCK is not documented
- DOC001 `beacon.c:192` macro OBJ_CASE_INSENSITIVE is not documented
- DOC001 `beacon.c:194` macro FILE_SYNCHRONOUS_IO_NONALERT is not documented
- DOC001 `beacon.c:196` macro FILE_NON_DIRECTORY_FILE is not documented
- DOC001 `beacon.c:197` macro FILE_DIRECTORY_FILE is not documented
- DOC001 `beacon.c:241` macro DEBUG is not documented
- DOC001 `beacon.c:242` macro TIMEOUT is not documented
- DOC001 `beacon.c:243` macro MAX_RESPONSE_SIZE is not documented
- DOC001 `beacon.c:244` macro C2_URL is not documented
- DOC001 `beacon.c:245` macro MALEABLE is not documented
- DOC001 `beacon.c:246` macro CLIENT_ID is not documented
- DOC001 `beacon.c:247` macro LCLIENT_ID is not documented
- DOC001 `beacon.c:248` macro SLEEP_BASE is not documented
- DOC001 `beacon.c:249` macro MIN_JITTER is not documented
- DOC001 `beacon.c:250` macro MAX_JITTER is not documented
- DOC001 `beacon.c:251` macro MAX_RETRIES is not documented
- DOC001 `beacon.c:252` macro C2_HOST is not documented
- DOC001 `beacon.c:253` macro LC2_HOST is not documented
- DOC001 `beacon.c:254` macro C2_USER is not documented
- DOC001 `beacon.c:255` macro C2_PASS is not documented
- DOC001 `beacon.c:256` macro C2_PORT is not documented
- DOC001 `beacon.c:257` macro CONFIG_PATH is not documented
- DOC001 `beacon.c:258` macro C2_PATH is not documented
- DOC001 `beacon.c:259` macro LC2_PATH is not documented
- DOC001 `beacon.c:301` macro min is not documented
- DOC001 `beacon.c:304` macro SECURITY_FLAG_IGNORE_REVOCATION is not documented
- DOC001 `beacon.c:307` macro INVALID_SOCKET is not documented
- DOC001 `beacon.c:309` macro USER_AGENT is not documented
- DOC001 `beacon.c:310` macro USER_AGENT_A is not documented
- DOC001 `beacon.c:311` macro IMAGE_DOS_SIGNATURE is not documented
- DOC001 `beacon.c:312` macro IMAGE_NT_SIGNATURE is not documented
- DOC001 `beacon.c:313` macro IMAGE_NT_OPTIONAL_HDR32_MAGIC is not documented
- DOC001 `beacon.c:314` macro IMAGE_NT_OPTIONAL_HDR64_MAGIC is not documented
- DOC001 `beacon.c:316` macro SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE is not documented
- DOC001 `beacon.c:319` macro SECURITY_FLAG_IGNORE_INVALID_POLICY is not documented
- DOC001 `beacon.c:322` macro _SECURITY_PACKAGE_DEFINITION_ is not documented
- DOC001 `beacon.c:325` macro _PROCESS_BASIC_INFORMATION_ is not documented
- DOC001 `beacon.c:333` macro ProcessBasicInformation is not documented
- DOC001 `beacon.c:336` macro CHECK_ERROR is not documented
- DOC001 `beacon.c:339` struct _PROCESS_BASIC_INFORMATION is not documented
- DOC001 `beacon.c:349` struct ProxySession is not documented
- DOC001 `beacon.c:357` struct ProxyThreadData is not documented
- DOC001 `beacon.c:366` struct ReverseArgs is not documented
- DOC001 `beacon.c:371` struct PortScannerArgs is not documented
- DOC001 `beacon.c:378` struct LazyDataType is not documented
- DOC001 `beacon.c:386` struct ProxyListener is not documented
- DOC001 `beacon.c:395` struct SocksListener is not documented
- DOC001 `beacon.c:401` struct SocksConn is not documented
- DOC001 `beacon.c:831` macro NUM_USER_AGENTS is not documented
- DOC001 `beacon.c:840` macro NUM_URLS is not documented
- DOC001 `beacon.c:847` macro NUM_UAS is not documented
- DOC001 `beacon.c:864` struct _LDR_DATA_TABLE_ENTRY is not documented
- DOC001 `beacon.c:873` type_alias Length is not documented
- DOC001 `beacon.c:874` struct _PEB_LDR_DATA is not documented
- DOC001 `beacon.c:882` type_alias Reserved1 is not documented
- DOC001 `beacon.c:883` struct _PEB is not documented
- DOC001 `beacon.c:896` macro NT_SUCCESS is not documented
- DOC001 `beacon.c:900` type_alias NTSTATUS is not documented
- DOC001 `beacon.c:925` struct PacketEncryptionContext is not documented
- DOC001 `beacon.c:931` function get_shell_cmd is not documented
- DOC001 `beacon.c:939` struct PortResult is not documented
- DOC001 `beacon.c:1015` function __declspec is not documented
- DOC001 `beacon.c:1032` function __declspec is not documented
- DOC001 `beacon.c:1040` function __declspec is not documented
- DOC001 `beacon.c:1045` function __declspec is not documented
- DOC001 `beacon.c:1050` function __declspec is not documented
- DOC001 `beacon.c:1055` function __declspec is not documented
- DOC001 `beacon.c:1065` function __declspec is not documented
- DOC001 `beacon.c:1117` function __declspec is not documented
- DOC001 `beacon.c:1171` function GetSyscallNumber is not documented
- DOC001 `beacon.c:1191` macro TPRT_NAME_XOR is not documented
- DOC001 `beacon.c:1258` function TprtStub is not documented
- DOC001 `beacon.c:1265` macro SYSCALL_ORIGIN_TPRT is not documented
- DOC001 `beacon.c:1266` macro SYSCALL_ORIGIN_NTDLL is not documented
- DOC001 `beacon.c:1281` function set_syscall_origin is not documented
- DOC001 `beacon.c:1300` function HellsGate is not documented
- DOC001 `beacon.c:1306` function __attribute__ is not documented
- DOC001 `beacon.c:1322` function HellDescent is not documented
- DOC001 `beacon.c:1334` function GetProcessIdByName is not documented
- DOC001 `beacon.c:1584` function load_lazyconf is not documented
- DOC001 `beacon.c:1856` function GetNtdllBase is not documented
- DOC001 `beacon.c:1904` function isVMByMAC is not documented
- DOC001 `beacon.c:2013` function hex_to_bytes is not documented
- DOC001 `beacon.c:2259` function GetJitteredSleep is not documented
- DOC001 `beacon.c:2264` function GetUsefulSoftware is not documented
- DOC001 `beacon.c:2299` function base64_encode is not documented
- DOC001 `beacon.c:2335` function base64_decode is not documented
- DOC001 `beacon.c:2368` struct ArpScanArgs is not documented
- DOC001 `beacon.c:2412` function arp_scan_thread is not documented
- DOC001 `beacon.c:2430` function discoverLocalHosts is not documented
- DOC001 `beacon.c:2494` function discover_worker is not documented
- DOC001 `beacon.c:2502` function initProxy is not documented
- DOC001 `beacon.c:2672` function startProxy is not documented
- DOC001 `beacon.c:2759` function stopProxy is not documented
- DOC001 `beacon.c:2811` function cleanupProxy is not documented
- DOC001 `beacon.c:2885` function socks_client_thread is not documented
- DOC001 `beacon.c:3015` function socks_accept_thread is not documented
- DOC001 `beacon.c:3038` function startSocks is not documented
- DOC001 `beacon.c:3091` function stopSocks is not documented
- DOC001 `beacon.c:3125` function UploadFileToC2 is not documented
- DOC001 `beacon.c:3379` function stristr is not documented
- DOC001 `beacon.c:3395` function isSensitiveFile is not documented
- DOC001 `beacon.c:3442` function searchCredentials is not documented
- DOC001 `beacon.c:3744` function restartClient is not documented
- DOC001 `beacon.c:3785` function checkDebuggers is not documented
- DOC001 `beacon.c:3847` function MapPEToMemory is not documented
- DOC001 `beacon.c:3870` function downloadAndExecute is not documented
- DOC001 `beacon.c:3920` function DecryptPacket is not documented
- DOC001 `beacon.c:4016` function GetIPs is not documented
- DOC001 `beacon.c:4050` function GetHostname is not documented
- DOC001 `beacon.c:4066` function GetUsername is not documented
- DOC001 `beacon.c:4083` function patchAMSI is not documented
- DOC001 `beacon.c:4110` function is_64bit is not documented
- DOC001 `beacon.c:4116` function get_image_size is not documented
- DOC001 `beacon.c:4122` function get_entry_point_rva is not documented
- DOC001 `beacon.c:4128` function pe_buffer_to_virtual_image is not documented
- DOC001 `beacon.c:4158` function create_suspended_process is not documented
- DOC001 `beacon.c:4165` function get_remote_image_base is not documented
- DOC001 `beacon.c:4259` function update_remote_entry_point is not documented
- DOC001 `beacon.c:4561` function tryPrivilegeEscalation is not documented
- DOC001 `beacon.c:4566` function executeUACBypass is not documented
- DOC001 `beacon.c:4619` function scanPort is not documented
- DOC001 `beacon.c:4715` function PortScannerWrapper is not documented
- DOC001 `beacon.c:4967` function init_aes_context is not documented
- DOC001 `beacon.c:5414` function DownloadToBuffer is not documented
- DOC001 `beacon.c:5508` function DownloadFromURL is not documented
- DOC001 `beacon.c:5539` function encrypt_data is not documented
- DOC001 `beacon.c:5597` function isValidUUID is not documented
- DOC001 `beacon.c:5622` function deleteFilesDelay is not documented
- DOC001 `beacon.c:5636` function executeCommand is not documented
- DOC001 `beacon.c:5645` function handleAtomic is not documented
- DOC001 `beacon.c:5788` function SerializeBeaconString is not documented
- DOC001 `beacon.c:5797` function BeaconDataSerializeString is not documented
- DOC001 `beacon.c:5805` function go is not documented
- DOC001 `beacon.c:5828` function hooked is not documented
- DOC001 `beacon.h:1` module beacon.h is not documented
- DOC001 `beacon.h:25` struct datap is not documented
- DOC001 `beacon.h:41` macro CALLBACK_OUTPUT is not documented
- DOC001 `beacon.h:42` macro CALLBACK_ERROR is not documented
- DOC001 `bof/blister_loader/beacon.h:1` module bof/blister_loader/beacon.h is not documented
- DOC001 `bof/blister_loader/beacon.h:25` struct datap is not documented
- DOC001 `bof/blister_loader/beacon.h:41` macro CALLBACK_OUTPUT is not documented
- DOC001 `bof/blister_loader/beacon.h:42` macro CALLBACK_ERROR is not documented
- DOC001 `bof/blister_loader/blister_loader.c:1` module bof/blister_loader/blister_loader.c is not documented
- DOC001 `bof/blister_loader/blister_loader.c:5` macro CALLBACK_OUTPUT is not documented
- DOC001 `bof/blister_loader/blister_loader.c:8` macro CALLBACK_ERROR is not documented
- DOC001 `bof/blister_loader/blister_loader.c:12` macro ERROR_SERVICE_EXISTS is not documented
- DOC001 `bof/blister_loader/blister_loader.c:15` macro ERROR_SERVICE_ALREADY_RUNNING is not documented
- DOC001 `bof/blister_loader/blister_loader.c:208` function go is not documented
- DOC001 `bof/calc/beacon.h:1` module bof/calc/beacon.h is not documented
- DOC001 `bof/calc/beacon.h:25` struct datap is not documented
- DOC001 `bof/calc/beacon.h:41` macro CALLBACK_OUTPUT is not documented
- DOC001 `bof/calc/beacon.h:42` macro CALLBACK_ERROR is not documented
- DOC001 `bof/calc/calc.c:1` module bof/calc/calc.c is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:1` module bof/desktop_vnc/desktop_vnc.c is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:13` function desktop is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:29` macro WIN32_LEAN_AND_MEAN is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:33` macro CALLBACK_OUTPUT is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:34` macro CALLBACK_ERROR is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:36` macro DVNC_MAX_B64 is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:37` macro DVNC_CHUNK is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:38` macro DVNC_EVENT_NAME is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:39` macro DVNC_DEFAULT_PORT is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:40` macro DVNC_DEFAULT_SCALE is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:41` macro DVNC_POLL_MS is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:42` macro FIONBIO_IOCTL is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:45` function BeaconPrintf is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:77` function short is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:78` function long is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:103` struct api_t is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:126` struct vnc_ctx_t is not documented
- DOC001 `bof/desktop_vnc/desktop_vnc.c:1132` function go is not documented
- DOC001 `bof/etw/beacon.h:1` module bof/etw/beacon.h is not documented
- DOC001 `bof/etw/beacon.h:25` struct datap is not documented
- DOC001 `bof/etw/beacon.h:41` macro CALLBACK_OUTPUT is not documented
- DOC001 `bof/etw/beacon.h:42` macro CALLBACK_ERROR is not documented
- DOC001 `bof/etw/etw.c:1` module bof/etw/etw.c is not documented
- DOC001 `bof/etw/etw.c:26` function go is not documented
- DOC001 `bof/whoami/beacon.h:1` module bof/whoami/beacon.h is not documented
- DOC001 `bof/whoami/beacon.h:25` struct datap is not documented
- DOC001 `bof/whoami/beacon.h:41` macro CALLBACK_OUTPUT is not documented
- DOC001 `bof/whoami/beacon.h:42` macro CALLBACK_ERROR is not documented
- DOC001 `bof/whoami/whoami.c:1` module bof/whoami/whoami.c is not documented
- DOC001 `cJSON.c:1` module cJSON.c is not documented
- DOC001 `cJSON.c:28` macro _CRT_SECURE_NO_DEPRECATE is not documented
- DOC001 `cJSON.c:65` macro true is not documented
- DOC001 `cJSON.c:70` macro false is not documented
- DOC001 `cJSON.c:74` macro isinf is not documented
- DOC001 `cJSON.c:77` macro isnan is not documented
- DOC001 `cJSON.c:82` macro NAN is not documented
- DOC001 `cJSON.c:84` macro NAN is not documented
- DOC001 `cJSON.c:88` struct error is not documented
- DOC001 `cJSON.c:95` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:100` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:110` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:125` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:157` struct internal_hooks is not documented
- DOC001 `cJSON.c:179` macro internal_malloc is not documented
- DOC001 `cJSON.c:180` macro internal_free is not documented
- DOC001 `cJSON.c:181` macro internal_realloc is not documented
- DOC001 `cJSON.c:210` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:291` struct parse_buffer is not documented
- DOC001 `cJSON.c:304` macro cannot_access_at_index is not documented
- DOC001 `cJSON.c:482` struct printbuffer is not documented
- DOC001 `cJSON.c:1134` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1236` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1241` macro cjson_min is not documented
- DOC001 `cJSON.c:1316` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1321` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1352` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1935` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1977` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1982` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:1987` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2112` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2123` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2133` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2143` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2155` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2167` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2179` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2191` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2203` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2215` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2227` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2239` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2251` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2287` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2297` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2302` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2309` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2316` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2321` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2363` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2413` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2446` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2451` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2468` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2479` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2490` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2501` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2526` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2543` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2555` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2567` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2579` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2596` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2607` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2659` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2699` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2739` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2786` function cJSON_Duplicate_rec is not documented
- DOC001 `cJSON.c:2922` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2972` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2982` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:2992` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3002` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3012` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3022` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3032` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3042` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3052` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3062` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3072` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3194` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.c:3199` function CJSON_PUBLIC is not documented
- DOC001 `cJSON.h:1` module cJSON.h is not documented
- DOC001 `cJSON.h:24` macro cJSON__h is not documented
- DOC001 `cJSON.h:32` macro __WINDOWS__ is not documented
- DOC001 `cJSON.h:45` macro CJSON_STDCALL is not documented
- DOC001 `cJSON.h:49` macro CJSON_EXPORT_SYMBOLS is not documented
- DOC001 `cJSON.h:53` macro CJSON_PUBLIC is not documented
- DOC001 `cJSON.h:55` macro CJSON_PUBLIC is not documented
- DOC001 `cJSON.h:57` macro CJSON_PUBLIC is not documented
- DOC001 `cJSON.h:61` macro CJSON_STDCALL is not documented
- DOC001 `cJSON.h:64` macro CJSON_PUBLIC is not documented
- DOC001 `cJSON.h:66` macro CJSON_PUBLIC is not documented
- DOC001 `cJSON.h:72` macro CJSON_VERSION_MINOR is not documented
- DOC001 `cJSON.h:73` macro CJSON_VERSION_PATCH is not documented
- DOC001 `cJSON.h:79` macro cJSON_False is not documented
- DOC001 `cJSON.h:80` macro cJSON_True is not documented
- DOC001 `cJSON.h:81` macro cJSON_NULL is not documented
- DOC001 `cJSON.h:82` macro cJSON_Number is not documented
- DOC001 `cJSON.h:83` macro cJSON_String is not documented
- DOC001 `cJSON.h:84` macro cJSON_Array is not documented
- DOC001 `cJSON.h:85` macro cJSON_Object is not documented
- DOC001 `cJSON.h:86` macro cJSON_Raw is not documented
- DOC001 `cJSON.h:88` macro cJSON_IsReference is not documented
- DOC001 `cJSON.h:89` macro cJSON_StringIsConst is not documented
- DOC001 `cJSON.h:114` struct cJSON_Hooks is not documented
- DOC001 `cJSON.h:120` type_alias cJSON_bool is not documented
- DOC001 `cJSON.h:126` macro CJSON_NESTING_LIMIT is not documented
- DOC001 `cJSON.h:132` macro CJSON_CIRCULAR_LIMIT is not documented
- DOC001 `cJSON.h:249` function sensitive is not documented
- DOC001 `cJSON.h:273` macro cJSON_SetNumberValue is not documented
- DOC001 `gen_beacon.sh:6849` function crc32 is not documented
- DOC001 `generate_hashs.py:23` function djb2 is not documented
- DOC001 `generate_hashs.py:223` function generate_coff_loader is not documented
- DOC001 `generate_hashs.py:491` function generate_bof_test is not documented
- DOC001 `generate_hashs.py:553` function main is not documented
- DOC001 `install.sh:1` module install.sh is not documented
- DOC001 `stub.c:1` module stub.c is not documented
- DOC001 `stub.c:13` macro C2_HOST_A is not documented
- DOC001 `stub.c:14` macro C2_PORT is not documented
- DOC001 `stub.c:15` macro C2_PATH is not documented
- DOC001 `stub.c:16` macro XOR_KEY is not documented
- DOC001 `stub.c:17` macro MAX_PAYLOAD_SIZE is not documented
- DOC001 `stub.c:18` macro STAGE_SHA256 is not documented
- DOC001 `stub.c:26` type_alias InMemoryOrderLinks is not documented
- DOC001 `stub.c:27` struct _LDR_DATA_TABLE_ENTRY is not documented
- DOC001 `stub.c:36` type_alias Length is not documented
- DOC001 `stub.c:37` struct _PEB_LDR_DATA is not documented
- DOC001 `stub.c:45` type_alias Reserved1 is not documented
- DOC001 `stub.c:46` struct _PEB is not documented
- DOC001 `stub.c:56` function selfDestruct is not documented
- DOC001 `stub.c:112` function GetNtdllBase is not documented
- DOC001 `stub.c:152` macro AA_SKIP_BIOS is not documented
- DOC001 `stub.c:153` macro AA_SKIP_UPTIME is not documented
- DOC001 `stub.c:154` macro AA_SKIP_RAM is not documented
- DOC001 `stub.c:155` macro AA_JITTER_SLEEP is not documented
- DOC001 `stub.c:168` function anti_analysis is not documented
- DOC001 `stub.c:217` function CryptHashData is not documented
- DOC001 `stub.c:234` function base64_decode is not documented
- DOC001 `stub.c:238` function CryptStringToBinaryA is not documented
