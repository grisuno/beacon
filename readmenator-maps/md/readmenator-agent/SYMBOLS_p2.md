# Symbols (page 2 of 4)
Previous: [SYMBOLS.md](SYMBOLS.md)

| Symbol | Kind | File:Line | Signature |
|--------|------|-----------|-----------|
| `downloadAndExecute` | function | `beacon.c:3892` | `BOOL downloadAndExecute(const char* url, const char* targetProcess)` |
| `encrypt_data` | function | `beacon.c:5679` | `char* encrypt_data(const char* data)` |
| `ensurePersistence` | function | `beacon.c:4452` | `BOOL ensurePersistence()` |
| `exec_cmd` | function | `beacon.c:5270` | `char* exec_cmd(const char* cmd)` |
| `executeCommand` | function | `beacon.c:5723` | `void executeCommand(void* cmdPtr)` |
| `executeLoader` | function | `beacon.c:2038` | `void executeLoader(void *arg)` |
| `executeUACBypass` | function | `beacon.c:4588` | `BOOL executeUACBypass(const char* payloadPath)` |
| `extract_shellcode` | function | `beacon.c:1993` | `int extract_shellcode(const char* input, size_t len, unsigned char** out)` |
| `getNetworkConfig` | function | `beacon.c:3139` | `char* getNetworkConfig()` |
| `get_entry_point_rva` | function | `beacon.c:4144` | `DWORD get_entry_point_rva(BYTE* buffer)` |
| `get_image_size` | function | `beacon.c:4138` | `DWORD get_image_size(BYTE* buffer)` |
| `get_nt_headers` | function | `beacon.c:4123` | `PIMAGE_NT_HEADERS get_nt_headers(BYTE* buffer)` |
| `get_remote_image_base` | function | `beacon.c:4187` | `ULONGLONG get_remote_image_base(PROCESS_INFORMATION* pi, BOOL is_32bit_target)` |
| `get_shell_cmd` | function | `beacon.c:940` | `const char* get_shell_cmd()` |
| `go` | function | `beacon.c:5892` | `void go(unsigned char * bof_data, int bof_size, char * args, int args_len)` |
| `handleAdversary` | function | `beacon.c:5982` | `void handleAdversary(char* command)` |
| `handleAtomic` | function | `beacon.c:5732` | `void handleAtomic(char* command)` |
| `handleDownload` | function | `beacon.c:5855` | `BOOL handleDownload(const char* command)` |
| `handleUpload` | function | `beacon.c:3317` | `BOOL handleUpload(const char* command)` |
| `hex_char_to_byte` | function | `beacon.c:2024` | `BYTE hex_char_to_byte(char c)` |
| `hex_to_bytes` | function | `beacon.c:2031` | `void hex_to_bytes(const char* hex, BYTE* output, size_t len)` |
| `hooked` | function | `beacon.c:5915` | `int hooked()` |
| `initProxy` | function | `beacon.c:2520` | `void initProxy()` |
| `init_aes_context` | function | `beacon.c:4989` | `PacketEncryptionContext* init_aes_context(const char* key_hex)` |
| `init_client_id` | function | `beacon.c:279` | `static void init_client_id(void)` |
| `isSandboxEnvironment` | function | `beacon.c:4513` | `BOOL isSandboxEnvironment()` |
| `isSensitiveFile` | function | `beacon.c:3415` | `int isSensitiveFile(const char* filename)` |
| `isVMByMAC` | function | `beacon.c:1922` | `BOOL isVMByMAC()` |
| `isValidUUID` | function | `beacon.c:5684` | `BOOL isValidUUID(const char* uuid)` |
| `is_64bit` | function | `beacon.c:4132` | `BOOL is_64bit(BYTE* buffer)` |
| `lb2_ensure_session` | function | `beacon.c:5448` | `static int lb2_ensure_session(void)` |
| `lb2_get_remote_command` | function | `beacon.c:5487` | `static char *lb2_get_remote_command(void)` |
| `lb2_hex_nibble` | function | `beacon.c:5312` | `static int lb2_hex_nibble(char c)` |
| `lb2_http_request` | function | `beacon.c:5343` | `static lb2_http_resp_t lb2_http_request(const char *url, const char *method,                     ...` |
| `lb2_http_resp_t` | struct | `beacon.c:5299` | `` |
| `lb2_parse_pinned_pubkey` | function | `beacon.c:5319` | `static int lb2_parse_pinned_pubkey(const char *hex, uint8_t out[32])` |
| `lb2_reset_session` | function | `beacon.c:5334` | `static void lb2_reset_session(void)` |
| `lb2_send_report` | function | `beacon.c:5520` | `static int lb2_send_report(const char *json_str)` |
| `load_lazyconf` | function | `beacon.c:1593` | `BOOL load_lazyconf()` |
| `main` | function | `beacon.c:6537` | `int main()` |
| `min` | macro | `beacon.c:305` | `#define min(a,b)` |
| `obfuscateFileTimestamp` | function | `beacon.c:3591` | `BOOL obfuscateFileTimestamp(const char* filepath)` |
| `obfuscateFileTimestamps` | function | `beacon.c:3621` | `void obfuscateFileTimestamps(const char* basePath, int depth)` |
| `overWrite` | function | `beacon.c:4308` | `void overWrite(const char* targetPath, const char* payloadPath)` |
| `patchAMSI` | function | `beacon.c:4105` | `BOOL patchAMSI(void)` |
| `pe_buffer_to_virtual_image` | function | `beacon.c:4150` | `BYTE* pe_buffer_to_virtual_image(BYTE* raw_buffer, DWORD* out_size)` |
| `proxy_accept_thread` | function | `beacon.c:2622` | `void WINAPI proxy_accept_thread(void* param)` |
| `proxy_thread` | function | `beacon.c:2551` | `void WINAPI proxy_thread(void* param)` |
| `relay_thread` | function | `beacon.c:2530` | `void WINAPI relay_thread(void* param)` |
| `restartClient` | function | `beacon.c:3766` | `void restartClient()` |
| `retry_http_request` | function | `beacon.c:5007` | `char* retry_http_request(const char* url, const char* method, const char* data, int max_retries)` |
| `scanPort` | function | `beacon.c:4641` | `void scanPort(void* arg)` |
| `searchCredentials` | function | `beacon.c:3462` | `char* searchCredentials(const char* basePath)` |
| `selfDestruct` | function | `beacon.c:3343` | `void selfDestruct()` |
| `set_syscall_origin` | function | `beacon.c:1290` | `BOOL set_syscall_origin(const char* name)` |
| `simulateLegitimateTraffic` | function | `beacon.c:3685` | `void simulateLegitimateTraffic(void* param)` |
| `socks_accept_thread` | function | `beacon.c:3033` | `void WINAPI socks_accept_thread(void* param)` |
| `socks_client_thread` | function | `beacon.c:2903` | `void WINAPI socks_client_thread(void* param)` |
| `socks_read_full` | function | `beacon.c:2861` | `static BOOL socks_read_full(SOCKET sock, unsigned char* buffer, int length)` |
| `socks_relay_pair` | function | `beacon.c:2885` | `static void socks_relay_pair(SOCKET client, SOCKET server)` |
| `socks_write_full` | function | `beacon.c:2873` | `static BOOL socks_write_full(SOCKET sock, const unsigned char* buffer, int length)` |
| `startProxy` | function | `beacon.c:2690` | `BOOL startProxy(const char* listenAddr, const char* targetAddr)` |
| `startSocks` | function | `beacon.c:3056` | `BOOL startSocks(int listenPort)` |
| `stopProxy` | function | `beacon.c:2777` | `BOOL stopProxy(const char* listenAddr)` |
| `stopSocks` | function | `beacon.c:3109` | `BOOL stopSocks(int listenPort)` |
| `stristr` | function | `beacon.c:3399` | `char* stristr(const char* str, const char* pattern)` |
| `syscall_origin_effective` | function | `beacon.c:1285` | `static const char* syscall_origin_effective()` |
| `syscall_origin_mode_name` | function | `beacon.c:1278` | `static const char* syscall_origin_mode_name(DWORD mode)` |
| `tcp_probe_alive` | function | `beacon.c:2393` | `static int tcp_probe_alive(const char* ip)` |
| `tryPrivilegeEscalation` | function | `beacon.c:4583` | `void tryPrivilegeEscalation()` |
| `update_remote_entry_point` | function | `beacon.c:4281` | `BOOL update_remote_entry_point(PROCESS_INFORMATION* pi, ULONGLONG entry_point_va, BOOL is_32bit)` |
| `valid_runtime_client_id` | function | `beacon.c:268` | `static BOOL valid_runtime_client_id(const char* value)` |
| `xor_string` | function | `beacon.c:1556` | `void xor_string(char* data, size_t len, char key)` |
| `BEACON_H` | macro | `beacon.h:21` | `#define BEACON_H` |
| `CALLBACK_ERROR` | macro | `beacon.h:42` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `beacon.h:41` | `#define CALLBACK_OUTPUT` |
| `datap` | struct | `beacon.h:25` | `` |
| `BEACON_H` | macro | `bof/blister_loader/beacon.h:21` | `#define BEACON_H` |
| `CALLBACK_ERROR` | macro | `bof/blister_loader/beacon.h:42` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `bof/blister_loader/beacon.h:41` | `#define CALLBACK_OUTPUT` |
| `datap` | struct | `bof/blister_loader/beacon.h:25` | `` |
| `CALLBACK_ERROR` | macro | `bof/blister_loader/blister_loader.c:8` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `bof/blister_loader/blister_loader.c:5` | `#define CALLBACK_OUTPUT` |
| `ERROR_SERVICE_ALREADY_RUNNING` | macro | `bof/blister_loader/blister_loader.c:15` | `#define ERROR_SERVICE_ALREADY_RUNNING` |
| `ERROR_SERVICE_EXISTS` | macro | `bof/blister_loader/blister_loader.c:12` | `#define ERROR_SERVICE_EXISTS` |
| `__imp_GetProcAddress` | variable | `bof/blister_loader/blister_loader.c:19` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/blister_loader/blister_loader.c:18` | `extern PVOID __imp_LoadLibraryA;` |
| `b64_value` | function | `bof/blister_loader/blister_loader.c:102` | `static int b64_value(unsigned char c)` |
| `bl_contains` | function | `bof/blister_loader/blister_loader.c:90` | `static int bl_contains(const char *text, const char *needle)` |
| `bl_copy` | function | `bof/blister_loader/blister_loader.c:49` | `static int bl_copy(char *dst, int cap, const char *src)` |
| `bl_eq_ci` | function | `bof/blister_loader/blister_loader.c:62` | `static int bl_eq_ci(const char *a, const char *b)` |
| `bl_starts_ci` | function | `bof/blister_loader/blister_loader.c:76` | `static int bl_starts_ci(const char *text, const char *prefix)` |
| `bl_strlen` | function | `bof/blister_loader/blister_loader.c:42` | `static int bl_strlen(const char *s)` |
| `decode_b64_file` | function | `bof/blister_loader/blister_loader.c:111` | `static int decode_b64_file(     CreateFileA_t create_file,     ReadFile_t read_file,     WriteFil...` |
| `go` | function | `bof/blister_loader/blister_loader.c:208` | `void go(char *args, int alen)` |
| `next_token` | function | `bof/blister_loader/blister_loader.c:182` | `static int next_token(char **cursor, char *end, char *out, int cap)` |
| `state_name` | function | `bof/blister_loader/blister_loader.c:195` | `static const char *state_name(DWORD state)` |
| `BEACON_H` | macro | `bof/calc/beacon.h:21` | `#define BEACON_H` |
| `CALLBACK_ERROR` | macro | `bof/calc/beacon.h:42` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `bof/calc/beacon.h:41` | `#define CALLBACK_OUTPUT` |
| `datap` | struct | `bof/calc/beacon.h:25` | `` |
| `__imp_CloseHandle` | variable | `bof/calc/calc.c:30` | `extern FARPROC __imp_CloseHandle;` |
| `__imp_GetComputerNameA` | variable | `bof/calc/calc.c:29` | `extern FARPROC __imp_GetComputerNameA;` |
| `__imp_GetModuleHandleA` | variable | `bof/calc/calc.c:26` | `extern FARPROC __imp_GetModuleHandleA;` |
| `__imp_GetProcAddress` | variable | `bof/calc/calc.c:27` | `extern FARPROC __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/calc/calc.c:28` | `extern FARPROC __imp_LoadLibraryA;` |
| `go` | function | `bof/calc/calc.c:34` | `void go(char *args, int alen)` |
| `BeaconPrintf` | function | `bof/desktop_vnc/desktop_vnc.c:45` | `extern void BeaconPrintf(int type, const char *fmt, ...);` |
| `BofFreeSectionsAndExitThread` | function | `bof/desktop_vnc/desktop_vnc.c:48` | `extern void BofFreeSectionsAndExitThread(unsigned int id, unsigned int code);` |
| `BofPinSections` | function | `bof/desktop_vnc/desktop_vnc.c:46` | `extern unsigned int BofPinSections(void);` |
| `BofUnpinSections` | function | `bof/desktop_vnc/desktop_vnc.c:47` | `extern void BofUnpinSections(unsigned int id);` |
| `CALLBACK_ERROR` | macro | `bof/desktop_vnc/desktop_vnc.c:35` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `bof/desktop_vnc/desktop_vnc.c:34` | `#define CALLBACK_OUTPUT` |
| `DVNC_CHUNK` | macro | `bof/desktop_vnc/desktop_vnc.c:38` | `#define DVNC_CHUNK` |
| `DVNC_DEFAULT_PORT` | macro | `bof/desktop_vnc/desktop_vnc.c:39` | `#define DVNC_DEFAULT_PORT` |
| `DVNC_DEFAULT_SCALE` | macro | `bof/desktop_vnc/desktop_vnc.c:40` | `#define DVNC_DEFAULT_SCALE` |
| `DVNC_MAX_B64` | macro | `bof/desktop_vnc/desktop_vnc.c:37` | `#define DVNC_MAX_B64` |
| `DVNC_POLL_MS` | macro | `bof/desktop_vnc/desktop_vnc.c:41` | `#define DVNC_POLL_MS` |
| `FIONBIO_IOCTL` | macro | `bof/desktop_vnc/desktop_vnc.c:42` | `#define FIONBIO_IOCTL` |
| `WIN32_LEAN_AND_MEAN` | macro | `bof/desktop_vnc/desktop_vnc.c:30` | `#define WIN32_LEAN_AND_MEAN` |
| `__imp_CloseHandle` | variable | `bof/desktop_vnc/desktop_vnc.c:69` | `extern void *__imp_CloseHandle;` |
| `__imp_CreateThread` | variable | `bof/desktop_vnc/desktop_vnc.c:67` | `extern void *__imp_CreateThread;` |
| `__imp_GetCurrentProcessId` | variable | `bof/desktop_vnc/desktop_vnc.c:71` | `extern void *__imp_GetCurrentProcessId;` |
| `__imp_GetModuleHandleA` | variable | `bof/desktop_vnc/desktop_vnc.c:63` | `extern void *__imp_GetModuleHandleA;` |
| `__imp_GetProcAddress` | variable | `bof/desktop_vnc/desktop_vnc.c:64` | `extern void *__imp_GetProcAddress;` |
| `__imp_GetTickCount64` | variable | `bof/desktop_vnc/desktop_vnc.c:70` | `extern void *__imp_GetTickCount64;` |
| `__imp_LoadLibraryA` | variable | `bof/desktop_vnc/desktop_vnc.c:62` | `extern void *__imp_LoadLibraryA;` |
| `__imp_Sleep` | variable | `bof/desktop_vnc/desktop_vnc.c:68` | `extern void *__imp_Sleep;` |
| `__imp_VirtualAlloc` | variable | `bof/desktop_vnc/desktop_vnc.c:65` | `extern void *__imp_VirtualAlloc;` |
| `__imp_VirtualFree` | variable | `bof/desktop_vnc/desktop_vnc.c:66` | `extern void *__imp_VirtualFree;` |
| `__imp_WSASocketA` | variable | `bof/desktop_vnc/desktop_vnc.c:51` | `extern void *__imp_WSASocketA;` |
| `__imp_WSAStartup` | variable | `bof/desktop_vnc/desktop_vnc.c:50` | `extern void *__imp_WSAStartup;` |
| `__imp_accept` | variable | `bof/desktop_vnc/desktop_vnc.c:54` | `extern void *__imp_accept;` |
| `__imp_bind` | variable | `bof/desktop_vnc/desktop_vnc.c:52` | `extern void *__imp_bind;` |
| `__imp_closesocket` | variable | `bof/desktop_vnc/desktop_vnc.c:57` | `extern void *__imp_closesocket;` |
| `__imp_htonl` | variable | `bof/desktop_vnc/desktop_vnc.c:59` | `extern void *__imp_htonl;` |
| `__imp_htons` | variable | `bof/desktop_vnc/desktop_vnc.c:58` | `extern void *__imp_htons;` |
| `__imp_ioctlsocket` | variable | `bof/desktop_vnc/desktop_vnc.c:61` | `extern void *__imp_ioctlsocket;` |
| `__imp_listen` | variable | `bof/desktop_vnc/desktop_vnc.c:53` | `extern void *__imp_listen;` |
| `__imp_recv` | variable | `bof/desktop_vnc/desktop_vnc.c:56` | `extern void *__imp_recv;` |
| `__imp_select` | variable | `bof/desktop_vnc/desktop_vnc.c:60` | `extern void *__imp_select;` |
| `__imp_send` | variable | `bof/desktop_vnc/desktop_vnc.c:55` | `extern void *__imp_send;` |
| `api_t` | struct | `bof/desktop_vnc/desktop_vnc.c:107` | `` |
| `append_int` | function | `bof/desktop_vnc/desktop_vnc.c:307` | `static void append_int(char **cursor, int value)` |
| `append_str` | function | `bof/desktop_vnc/desktop_vnc.c:301` | `static void append_str(char **cursor, const char *text)` |
| `b64_encode` | function | `bof/desktop_vnc/desktop_vnc.c:222` | `static void b64_encode(const unsigned char *src, int len, char *dst, int *out_len)` |
| `bitrev8` | function | `bof/desktop_vnc/desktop_vnc.c:606` | `static unsigned char bitrev8(unsigned char b)` |
| `char` | function | `bof/desktop_vnc/desktop_vnc.c:678` | `typedef unsigned char (WINAPI *pSystemFunction036)(void *, unsigned long);` |
| `close_handle` | function | `bof/desktop_vnc/desktop_vnc.c:167` | `static void close_handle(HANDLE handle)` |
| `desktop` | function | `bof/desktop_vnc/desktop_vnc.c:13` | `* watch the live desktop (MITRE T1021.005). * mode = view (default) or full (mouse + keyboard * injection, a...` |
| `emit_b64` | function | `bof/desktop_vnc/desktop_vnc.c:253` | `static void emit_b64(const unsigned char *data, int len, const char *header)` |
| `fill_api` | function | `bof/desktop_vnc/desktop_vnc.c:195` | `static void fill_api(api_t *api)` |
| `gen_password` | function | `bof/desktop_vnc/desktop_vnc.c:690` | `static void gen_password(char out[9])` |
| `go` | function | `bof/desktop_vnc/desktop_vnc.c:1291` | `void go(char *args, int alen)` |
| `go_serve` | function | `bof/desktop_vnc/desktop_vnc.c:1113` | `static void go_serve(const char *args)` |
| `go_snap` | function | `bof/desktop_vnc/desktop_vnc.c:361` | `static void go_snap(const char *args)` |
| `go_stop` | function | `bof/desktop_vnc/desktop_vnc.c:1268` | `static void go_stop(void)` |
| `heap_drop` | function | `bof/desktop_vnc/desktop_vnc.c:154` | `static void heap_drop(void *ptr)` |
| `heap_get` | function | `bof/desktop_vnc/desktop_vnc.c:148` | `static void *heap_get(SIZE_T size)` |
| `load_module` | function | `bof/desktop_vnc/desktop_vnc.c:183` | `static void *load_module(const char *name)` |
| `long` | function | `bof/desktop_vnc/desktop_vnc.c:82` | `typedef unsigned long (WINAPI *htonl_t)(unsigned long);` |
| `make_event_name` | function | `bof/desktop_vnc/desktop_vnc.c:614` | `static void make_event_name(char *out, int cap)` |
| `memzero` | function | `bof/desktop_vnc/desktop_vnc.c:160` | `static void memzero(void *dst, SIZE_T len)` |
| `parse_tokens` | function | `bof/desktop_vnc/desktop_vnc.c:325` | `static void parse_tokens(const char *args, char tokens[8][32], int *token_count)` |
| `proc_addr` | function | `bof/desktop_vnc/desktop_vnc.c:188` | `static void *proc_addr(void *module, const char *name)` |
| `put_u16` | function | `bof/desktop_vnc/desktop_vnc.c:592` | `static void put_u16(char *dst, int value)` |
| `put_u32` | function | `bof/desktop_vnc/desktop_vnc.c:598` | `static void put_u32(char *dst, int value)` |
| `random_challenge` | function | `bof/desktop_vnc/desktop_vnc.c:675` | `static void random_challenge(unsigned char out[16])` |
| `rfb_handshake` | function | `bof/desktop_vnc/desktop_vnc.c:703` | `static int rfb_handshake(SOCKET client, vnc_ctx_t *ctx)` |
| `rfb_key_event` | function | `bof/desktop_vnc/desktop_vnc.c:871` | `static void rfb_key_event(vnc_ctx_t *ctx, const char *msg)` |
| `rfb_pointer_event` | function | `bof/desktop_vnc/desktop_vnc.c:841` | `static void rfb_pointer_event(vnc_ctx_t *ctx, const char *msg, unsigned char *prev_mask)` |
| `rgb565_capture` | function | `bof/desktop_vnc/desktop_vnc.c:509` | `static void rgb565_capture(vnc_ctx_t *ctx)` |
| `rle_gray` | function | `bof/desktop_vnc/desktop_vnc.c:284` | `static int rle_gray(unsigned char *dst, int dst_max, const unsigned char *gray, int count)` |
| `rows_differ` | function | `bof/desktop_vnc/desktop_vnc.c:173` | `static int rows_differ(const unsigned short *a, const unsigned short *b, int words)` |
| `send_framebuffer_update` | function | `bof/desktop_vnc/desktop_vnc.c:778` | `static void send_framebuffer_update(SOCKET client, vnc_ctx_t *ctx, int incremental)` |
| `serve_client` | function | `bof/desktop_vnc/desktop_vnc.c:970` | `static void serve_client(SOCKET client, vnc_ctx_t *ctx)` |
| `short` | function | `bof/desktop_vnc/desktop_vnc.c:81` | `typedef unsigned short (WINAPI *htons_t)(unsigned short);` |
| `sock_recv_fill` | function | `bof/desktop_vnc/desktop_vnc.c:579` | `static int sock_recv_fill(SOCKET sock, char *buffer, int len)` |
| `sock_send_all` | function | `bof/desktop_vnc/desktop_vnc.c:566` | `static int sock_send_all(SOCKET sock, const char *data, int len)` |
| `token_int` | function | `bof/desktop_vnc/desktop_vnc.c:344` | `static int token_int(const char *token, int fallback)` |
| `vnc_ctx_t` | struct | `bof/desktop_vnc/desktop_vnc.c:130` | `` |
| `vnc_des_encrypt` | function | `bof/desktop_vnc/desktop_vnc.c:629` | `static int vnc_des_encrypt(const char *password, const unsigned char challenge[16], unsigned char...` |
| `vnc_server_thread` | function | `bof/desktop_vnc/desktop_vnc.c:1063` | `static DWORD WINAPI vnc_server_thread(void *arg)` |
| `BEACON_H` | macro | `bof/etw/beacon.h:21` | `#define BEACON_H` |
| `CALLBACK_ERROR` | macro | `bof/etw/beacon.h:42` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `bof/etw/beacon.h:41` | `#define CALLBACK_OUTPUT` |
| `datap` | struct | `bof/etw/beacon.h:25` | `` |
| `__imp_GetModuleHandleA` | variable | `bof/etw/etw.c:22` | `extern PVOID __imp_GetModuleHandleA;` |
| `__imp_GetProcAddress` | variable | `bof/etw/etw.c:23` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_RtlCopyMemory` | variable | `bof/etw/etw.c:25` | `extern PVOID __imp_RtlCopyMemory;` |
| `__imp_VirtualProtect` | variable | `bof/etw/etw.c:24` | `extern PVOID __imp_VirtualProtect;` |
| `go` | function | `bof/etw/etw.c:26` | `void go(char *a,int l)` |
| `go` | function | `bof/test/Test.c:3` | `void go(char *args, int alen)` |
| `__imp_GetProcAddress` | variable | `bof/test/amsibypass.c:27` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/amsibypass.c:26` | `extern PVOID __imp_LoadLibraryA;` |
| `__imp_RtlCopyMemory` | variable | `bof/test/amsibypass.c:29` | `extern PVOID __imp_RtlCopyMemory;` |
| `__imp_VirtualProtect` | variable | `bof/test/amsibypass.c:28` | `extern PVOID __imp_VirtualProtect;` |
| `go` | function | `bof/test/amsibypass.c:34` | `void go(char *args, int alen)` |
| `BEACON_H` | macro | `bof/test/beacon.h:21` | `#define BEACON_H` |
| `CALLBACK_ERROR` | macro | `bof/test/beacon.h:42` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `bof/test/beacon.h:41` | `#define CALLBACK_OUTPUT` |
| `datap` | struct | `bof/test/beacon.h:25` | `` |
| `__imp_CloseHandle` | variable | `bof/test/cmdwhoami.c:28` | `extern PVOID __imp_CloseHandle;` |
| `__imp_GetProcAddress` | variable | `bof/test/cmdwhoami.c:27` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/cmdwhoami.c:26` | `extern PVOID __imp_LoadLibraryA;` |
| `go` | function | `bof/test/cmdwhoami.c:43` | `void go(char *args, int alen)` |
| `NT_SUCCESS` | macro | `bof/test/disablelog.c:34` | `#define NT_SUCCESS(x)` |
| `WIN32_LEAN_AND_MEAN` | macro | `bof/test/disablelog.c:20` | `#define WIN32_LEAN_AND_MEAN` |
| `__imp_CloseHandle` | variable | `bof/test/disablelog.c:30` | `extern PVOID __imp_CloseHandle;` |
| `__imp_GetModuleHandleA` | variable | `bof/test/disablelog.c:29` | `extern PVOID __imp_GetModuleHandleA;` |
| `__imp_GetProcAddress` | variable | `bof/test/disablelog.c:28` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/disablelog.c:27` | `extern PVOID __imp_LoadLibraryA;` |
| `__imp_OpenProcess` | variable | `bof/test/disablelog.c:31` | `extern PVOID __imp_OpenProcess;` |
| `go` | function | `bof/test/disablelog.c:69` | `void go(char *args, int alen)` |
| `my_wcscmp` | function | `bof/test/disablelog.c:37` | `static int my_wcscmp(const wchar_t *s1, const wchar_t *s2)` |
| `__imp_GetEnvironmentVariableA` | variable | `bof/test/getenv.c:23` | `extern PVOID __imp_GetEnvironmentVariableA;` |
| `go` | function | `bof/test/getenv.c:25` | `void go(char *args, int alen)` |
| `TH32CS_SNAPPROCESS` | macro | `bof/test/loadvnc.c:33` | `#define TH32CS_SNAPPROCESS` |
| `_PROCESSENTRY32` | struct | `bof/test/loadvnc.c:35` | `` |
| `__imp_CloseHandle` | variable | `bof/test/loadvnc.c:28` | `extern PVOID __imp_CloseHandle;` |
| `__imp_GetProcAddress` | variable | `bof/test/loadvnc.c:27` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/loadvnc.c:26` | `extern PVOID __imp_LoadLibraryA;` |
| `dwSize` | type_alias | `bof/test/loadvnc.c:34` | `typedef struct _PROCESSENTRY32 { DWORD dwSize;` |
| `execute_cmd_hidden` | function | `bof/test/loadvnc.c:51` | `void execute_cmd_hidden(char* cmd)` |
| `go` | function | `bof/test/loadvnc.c:81` | `void go(char *args, int alen)` |
| `Copyright` | function | `bof/test/make_table.c:17` | `Copyright (c) LazyOwn RedTeam 2025. All rights reserved. */  #include <stdint.h> #include <stdio....` |
| `main` | function | `bof/test/make_table.c:34` | `void main()` |
| `__imp_RegCloseKey` | variable | `bof/test/persist.c:25` | `extern PVOID __imp_RegCloseKey;` |
| `__imp_RegOpenKeyExA` | variable | `bof/test/persist.c:23` | `extern PVOID __imp_RegOpenKeyExA;` |
| `__imp_RegSetValueExA` | variable | `bof/test/persist.c:24` | `extern PVOID __imp_RegSetValueExA;` |
| `go` | function | `bof/test/persist.c:27` | `void go(char *args, int alen)` |
| `RESOLVE_API` | macro | `bof/test/persistsvc.c:65` | `#define RESOLVE_API(lib, name, type)` |
| `ServiceHandler` | function | `bof/test/persistsvc.c:82` | `DWORD WINAPI ServiceHandler(DWORD dwControl, DWORD dwEventType, LPVOID lpEventData, LPVOID lpCont...` |
| `ServiceMain` | function | `bof/test/persistsvc.c:116` | `VOID WINAPI ServiceMain(DWORD dwArgc, LPSTR *lpszArgv)` |
| `WIN32_LEAN_AND_MEAN` | macro | `bof/test/persistsvc.c:20` | `#define WIN32_LEAN_AND_MEAN` |
| `__imp_GetProcAddress` | variable | `bof/test/persistsvc.c:28` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/persistsvc.c:27` | `extern PVOID __imp_LoadLibraryA;` |
| `cleanup` | macro | `bof/test/persistsvc.c:131` | `#define cleanup` |
| `cleanup` | macro | `bof/test/persistsvc.c:183` | `#define cleanup` |
| `go` | function | `bof/test/persistsvc.c:251` | `void go(char *args, int alen)` |
| `my_memcpy` | function | `bof/test/persistsvc.c:33` | `static void* my_memcpy(void* dst, const void* src, size_t len)` |
| `my_strcat` | function | `bof/test/persistsvc.c:47` | `static char* my_strcat(char* dest, const char* src)` |
| `my_strcmp` | function | `bof/test/persistsvc.c:55` | `static int my_strcmp(const char* s1, const char* s2)` |
| `my_strlen` | function | `bof/test/persistsvc.c:40` | `static int my_strlen(const char* str)` |
| `WIN32_LEAN_AND_MEAN` | macro | `bof/test/scan_shellcode.c:20` | `#define WIN32_LEAN_AND_MEAN` |
| `__imp_CloseHandle` | variable | `bof/test/scan_shellcode.c:32` | `extern PVOID __imp_CloseHandle;` |
| `__imp_CreateToolhelp32Snapshot` | variable | `bof/test/scan_shellcode.c:28` | `extern PVOID __imp_CreateToolhelp32Snapshot;` |
| `__imp_GetProcAddress` | variable | `bof/test/scan_shellcode.c:27` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/scan_shellcode.c:26` | `extern PVOID __imp_LoadLibraryA;` |
| `__imp_OpenProcess` | variable | `bof/test/scan_shellcode.c:31` | `extern PVOID __imp_OpenProcess;` |
| `__imp_Process32First` | variable | `bof/test/scan_shellcode.c:29` | `extern PVOID __imp_Process32First;` |
| `__imp_Process32Next` | variable | `bof/test/scan_shellcode.c:30` | `extern PVOID __imp_Process32Next;` |
| `go` | function | `bof/test/scan_shellcode.c:85` | `void go(char *args, int alen)` |
| `__imp_RtlCopyMemory` | variable | `bof/test/shellcode.c:24` | `extern PVOID __imp_RtlCopyMemory;` |
| `__imp_VirtualAlloc` | variable | `bof/test/shellcode.c:23` | `extern PVOID __imp_VirtualAlloc;` |
| `go` | function | `bof/test/shellcode.c:26` | `void go(char *args, int alen)` |
| `AF_INET` | macro | `bof/test/sock5.c:9` | `#define AF_INET` |
| `BUFFER_SIZE` | macro | `bof/test/sock5.c:78` | `#define BUFFER_SIZE` |
| `FD_CLR` | macro | `bof/test/sock5.c:38` | `#define FD_CLR(fd,set)` |
| `FD_ISSET` | macro | `bof/test/sock5.c:41` | `#define FD_ISSET(fd,set)` |
| `FD_SET` | macro | `bof/test/sock5.c:39` | `#define FD_SET(fd,set)` |
| `FD_SETSIZE` | macro | `bof/test/sock5.c:37` | `#define FD_SETSIZE` |
| `FD_ZERO` | macro | `bof/test/sock5.c:40` | `#define FD_ZERO(set)` |
| `HandleSocks5Connection` | function | `bof/test/sock5.c:118` | `static void HandleSocks5Connection(SOCKET client_sock,     CONNECT pConnect, RECV pRecv, SEND pSe...` |
| `INADDR_ANY` | macro | `bof/test/sock5.c:12` | `#define INADDR_ANY` |
| `INADDR_LOOPBACK` | macro | `bof/test/sock5.c:13` | `#define INADDR_LOOPBACK` |
| `INVALID_SOCKET` | macro | `bof/test/sock5.c:7` | `#define INVALID_SOCKET` |
| `IPPROTO_TCP` | macro | `bof/test/sock5.c:11` | `#define IPPROTO_TCP` |
| `MAX_PENDING_CONNECTIONS` | macro | `bof/test/sock5.c:77` | `#define MAX_PENDING_CONNECTIONS` |
| `ProxyThread` | function | `bof/test/sock5.c:261` | `DWORD WINAPI ProxyThread(LPVOID _)` |
| `SOCKET` | type_alias | `bof/test/sock5.c:6` | `typedef unsigned __int64 SOCKET;` |
| `SOCKET_ERROR` | macro | `bof/test/sock5.c:8` | `#define SOCKET_ERROR` |
| `SOCKS5_CONTROL_PORT` | macro | `bof/test/sock5.c:76` | `#define SOCKS5_CONTROL_PORT` |
| `SOCKS5_LISTEN_PORT` | macro | `bof/test/sock5.c:75` | `#define SOCKS5_LISTEN_PORT` |
| `SOCK_STREAM` | macro | `bof/test/sock5.c:10` | `#define SOCK_STREAM` |
| `WIN32_LEAN_AND_MEAN` | macro | `bof/test/sock5.c:1` | `#define WIN32_LEAN_AND_MEAN` |
| `WSAData` | struct | `bof/test/sock5.c:16` | `` |
| `__imp_CloseHandle` | variable | `bof/test/sock5.c:72` | `extern PVOID __imp_CloseHandle;` |
| `__imp_GetProcAddress` | variable | `bof/test/sock5.c:69` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/sock5.c:68` | `extern PVOID __imp_LoadLibraryA;` |
| `__imp_VirtualAlloc` | variable | `bof/test/sock5.c:70` | `extern PVOID __imp_VirtualAlloc;` |
| `__imp_VirtualFree` | variable | `bof/test/sock5.c:71` | `extern PVOID __imp_VirtualFree;` |
| `fd_count` | type_alias | `bof/test/sock5.c:26` | `typedef struct fd_set { unsigned int fd_count;` |
| `fd_set` | struct | `bof/test/sock5.c:27` | `` |
| `go` | function | `bof/test/sock5.c:358` | `void go(char *args, int alen)` |
| `h_addr` | macro | `bof/test/sock5.c:64` | `#define h_addr` |
| `hostent` | struct | `bof/test/sock5.c:58` | `` |
| `in_addr` | struct | `bof/test/sock5.c:47` | `` |
| `my_FD_ISSET` | function | `bof/test/sock5.c:107` | `static int my_FD_ISSET(SOCKET s, fd_set *set)` |
| `sockaddr` | struct | `bof/test/sock5.c:56` | `` |
| `sockaddr_in` | struct | `bof/test/sock5.c:49` | `` |
| `timeval` | struct | `bof/test/sock5.c:32` | `` |
| `tv_sec` | type_alias | `bof/test/sock5.c:31` | `typedef struct timeval { long tv_sec;` |
| `u_int` | type_alias | `bof/test/sock5.c:44` | `typedef unsigned int u_int;` |
| `u_long` | type_alias | `bof/test/sock5.c:45` | `typedef unsigned long u_long;` |
| `u_short` | type_alias | `bof/test/sock5.c:42` | `typedef unsigned short u_short;` |
| `wVersion` | type_alias | `bof/test/sock5.c:16` | `typedef struct WSAData { WORD wVersion;` |
| `__imp_CloseHandle` | variable | `bof/test/uacbypass.c:28` | `extern PVOID __imp_CloseHandle;` |
| `__imp_GetProcAddress` | variable | `bof/test/uacbypass.c:27` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/uacbypass.c:26` | `extern PVOID __imp_LoadLibraryA;` |
| `execute_hidden_cmd` | function | `bof/test/uacbypass.c:33` | `void execute_hidden_cmd(char* cmd)` |
| `go` | function | `bof/test/uacbypass.c:61` | `void go(char *args, int alen)` |
| `AES256_KEYLEN` | macro | `bof/test/upload.c:24` | `#define AES256_KEYLEN` |
| `AES_BLOCKLEN` | macro | `bof/test/upload.c:23` | `#define AES_BLOCKLEN` |
| `AES_CFB_encrypt_buffer` | function | `bof/test/upload.c:178` | `void AES_CFB_encrypt_buffer(AES_ctx* ctx, uint8_t* iv, uint8_t* buf, uint32_t length, const uint8...` |
| `AES_ctx` | struct | `bof/test/upload.c:46` | `` |
| `AES_init_ctx` | function | `bof/test/upload.c:174` | `void AES_init_ctx(AES_ctx* ctx, const uint8_t* key, const uint8_t* sbox, const uint8_t* Rcon)` |
| `AddRoundKey` | function | `bof/test/upload.c:99` | `static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)` |
| `CRYPT_VERIFYCONTEXT` | macro | `bof/test/upload.c:21` | `#define CRYPT_VERIFYCONTEXT` |
| `Cipher` | function | `bof/test/upload.c:133` | `static void Cipher(state_t* state, const uint8_t* RoundKey, const uint8_t* sbox)` |
| `HCRYPTPROV` | type_alias | `bof/test/upload.c:18` | `typedef ULONG_PTR HCRYPTPROV;` |
| `HINTERNET` | type_alias | `bof/test/upload.c:16` | `typedef void* HINTERNET;` |
| `INTERNET_PORT` | type_alias | `bof/test/upload.c:17` | `typedef WORD INTERNET_PORT;` |
| `KeyExpansion` | function | `bof/test/upload.c:146` | `static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key, const uint8_t* sbox, const uint8_...` |
| `MixColumns` | function | `bof/test/upload.c:121` | `static void MixColumns(state_t* state)` |
| `NEXT_TOKEN` | macro | `bof/test/upload.c:244` | `#define NEXT_TOKEN(dst,lim)` |
| `Nb` | macro | `bof/test/upload.c:27` | `#define Nb` |
| `Nk` | macro | `bof/test/upload.c:26` | `#define Nk` |
| `Nr` | macro | `bof/test/upload.c:25` | `#define Nr` |
| `PROV_RSA_AES` | macro | `bof/test/upload.c:20` | `#define PROV_RSA_AES` |
| `ParseUploadArgs` | function | `bof/test/upload.c:231` | `static void ParseUploadArgs(const char* args, int alen,                             char* local_p...` |
| `SECURITY_FLAG_IGNORE_CERT_CN_INVALID` | macro | `bof/test/upload.c:30` | `#define SECURITY_FLAG_IGNORE_CERT_CN_INVALID` |
| `SECURITY_FLAG_IGNORE_CERT_DATE_INVALID` | macro | `bof/test/upload.c:31` | `#define SECURITY_FLAG_IGNORE_CERT_DATE_INVALID` |
| `SECURITY_FLAG_IGNORE_UNKNOWN_CA` | macro | `bof/test/upload.c:29` | `#define SECURITY_FLAG_IGNORE_UNKNOWN_CA` |
| `ShiftRows` | function | `bof/test/upload.c:113` | `static void ShiftRows(state_t* state)` |
| `SubBytes` | function | `bof/test/upload.c:106` | `static void SubBytes(state_t* state, const uint8_t* sbox)` |
| `WIN32_LEAN_AND_MEAN` | macro | `bof/test/upload.c:1` | `#define WIN32_LEAN_AND_MEAN` |
| `WINHTTP_ACCESS_TYPE_NO_PROXY` | macro | `bof/test/upload.c:35` | `#define WINHTTP_ACCESS_TYPE_NO_PROXY` |
| `WINHTTP_NO_PROXY_BYPASS` | macro | `bof/test/upload.c:43` | `#define WINHTTP_NO_PROXY_BYPASS` |
| `WINHTTP_NO_PROXY_NAME` | macro | `bof/test/upload.c:39` | `#define WINHTTP_NO_PROXY_NAME` |
| `WINHTTP_OPTION_SECURITY_FLAGS` | macro | `bof/test/upload.c:32` | `#define WINHTTP_OPTION_SECURITY_FLAGS` |
| `__imp_GetProcAddress` | variable | `bof/test/upload.c:9` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/upload.c:8` | `extern PVOID __imp_LoadLibraryA;` |
| `go` | function | `bof/test/upload.c:273` | `void go(char *args, int alen)` |
| `my_base64_encode` | function | `bof/test/upload.c:205` | `static char* my_base64_encode(const uint8_t* data, uint32_t len,     LPVOID (WINAPI *pVirtualAllo...` |
| `my_contains_dotdot` | function | `bof/test/upload.c:72` | `static BOOL my_contains_dotdot(const char* path)` |
| `my_memcpy` | function | `bof/test/upload.c:59` | `static void* my_memcpy(void* dst, const void* src, size_t len)` |
| `my_memset` | function | `bof/test/upload.c:66` | `static void* my_memset(void* dst, int val, size_t len)` |
| `my_strchr` | function | `bof/test/upload.c:81` | `static char* my_strchr(const char *s, int c)` |
| `my_strlen` | function | `bof/test/upload.c:53` | `static int my_strlen(const char *s)` |
| `uint32_t` | type_alias | `bof/test/upload.c:15` | `typedef unsigned int uint32_t;` |
| `uint8_t` | type_alias | `bof/test/upload.c:14` | `typedef unsigned char uint8_t;` |
| `xtime` | function | `bof/test/upload.c:93` | `static uint8_t xtime(uint8_t x)` |
| `__imp_CloseHandle` | variable | `bof/test/vncrelay.c:31` | `extern PVOID __imp_CloseHandle;` |
| `__imp_GetProcAddress` | variable | `bof/test/vncrelay.c:28` | `extern PVOID __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/test/vncrelay.c:27` | `extern PVOID __imp_LoadLibraryA;` |
| `__imp_VirtualAlloc` | variable | `bof/test/vncrelay.c:29` | `extern PVOID __imp_VirtualAlloc;` |
| `__imp_VirtualFree` | variable | `bof/test/vncrelay.c:30` | `extern PVOID __imp_VirtualFree;` |
| `go` | function | `bof/test/vncrelay.c:132` | `void go(char *args, int alen)` |
| `my_FD_ISSET` | function | `bof/test/vncrelay.c:62` | `int my_FD_ISSET(SOCKET sock, fd_set *set)` |
| `relay_traffic` | function | `bof/test/vncrelay.c:75` | `void relay_traffic(SOCKET client_sock, SOCKET vnc_sock)` |
| `__imp_GetVersionExA` | variable | `bof/test/winver.c:23` | `extern PVOID __imp_GetVersionExA;` |
| `go` | function | `bof/test/winver.c:25` | `void go(char *args, int alen)` |
| `BEACON_H` | macro | `bof/whoami/beacon.h:21` | `#define BEACON_H` |
| `CALLBACK_ERROR` | macro | `bof/whoami/beacon.h:42` | `#define CALLBACK_ERROR` |
| `CALLBACK_OUTPUT` | macro | `bof/whoami/beacon.h:41` | `#define CALLBACK_OUTPUT` |
| `datap` | struct | `bof/whoami/beacon.h:25` | `` |
| `__imp_GetComputerNameA` | variable | `bof/whoami/whoami.c:29` | `extern FARPROC __imp_GetComputerNameA;` |
| `__imp_GetModuleHandleA` | variable | `bof/whoami/whoami.c:26` | `extern FARPROC __imp_GetModuleHandleA;` |
| `__imp_GetProcAddress` | variable | `bof/whoami/whoami.c:27` | `extern FARPROC __imp_GetProcAddress;` |
| `__imp_LoadLibraryA` | variable | `bof/whoami/whoami.c:28` | `extern FARPROC __imp_LoadLibraryA;` |
| `go` | function | `bof/whoami/whoami.c:34` | `void go(char *args, int alen)` |
| `CJSON_PUBLIC` | function | `cJSON.c:95` | `CJSON_PUBLIC(const char *) cJSON_GetErrorPtr(void)` |
| `CJSON_PUBLIC` | function | `cJSON.c:100` | `CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:110` | `CJSON_PUBLIC(double) cJSON_GetNumberValue(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:125` | `CJSON_PUBLIC(const char*) cJSON_Version(void)` |
| `CJSON_PUBLIC` | function | `cJSON.c:210` | `CJSON_PUBLIC(void) cJSON_InitHooks(cJSON_Hooks* hooks)` |
| `CJSON_PUBLIC` | function | `cJSON.c:1134` | `CJSON_PUBLIC(cJSON *) cJSON_ParseWithOpts(const char *value, const char **return_parse_end, cJSON...` |
| `CJSON_PUBLIC` | function | `cJSON.c:1236` | `CJSON_PUBLIC(cJSON *) cJSON_ParseWithLength(const char *value, size_t buffer_length)` |
| `CJSON_PUBLIC` | function | `cJSON.c:1316` | `CJSON_PUBLIC(char *) cJSON_PrintUnformatted(const cJSON *item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:1321` | `CJSON_PUBLIC(char *) cJSON_PrintBuffered(const cJSON *item, int prebuffer, cJSON_bool fmt)` |
| `CJSON_PUBLIC` | function | `cJSON.c:1352` | `CJSON_PUBLIC(cJSON_bool) cJSON_PrintPreallocated(cJSON *item, char *buffer, const int length, con...` |
| `CJSON_PUBLIC` | function | `cJSON.c:1935` | `CJSON_PUBLIC(cJSON *) cJSON_GetArrayItem(const cJSON *array, int index)` |
| `CJSON_PUBLIC` | function | `cJSON.c:1977` | `CJSON_PUBLIC(cJSON *) cJSON_GetObjectItem(const cJSON * const object, const char * const string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:1982` | `CJSON_PUBLIC(cJSON *) cJSON_GetObjectItemCaseSensitive(const cJSON * const object, const char * c...` |
| `CJSON_PUBLIC` | function | `cJSON.c:1987` | `CJSON_PUBLIC(cJSON_bool) cJSON_HasObjectItem(const cJSON *object, const char *string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2112` | `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemToObject(cJSON *object, const char *string, cJSON *item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2123` | `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToArray(cJSON *array, cJSON *item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2133` | `CJSON_PUBLIC(cJSON_bool) cJSON_AddItemReferenceToObject(cJSON *object, const char *string, cJSON ...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2143` | `CJSON_PUBLIC(cJSON*) cJSON_AddNullToObject(cJSON * const object, const char * const name)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2155` | `CJSON_PUBLIC(cJSON*) cJSON_AddTrueToObject(cJSON * const object, const char * const name)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2167` | `CJSON_PUBLIC(cJSON*) cJSON_AddFalseToObject(cJSON * const object, const char * const name)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2179` | `CJSON_PUBLIC(cJSON*) cJSON_AddBoolToObject(cJSON * const object, const char * const name, const c...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2191` | `CJSON_PUBLIC(cJSON*) cJSON_AddNumberToObject(cJSON * const object, const char * const name, const...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2203` | `CJSON_PUBLIC(cJSON*) cJSON_AddStringToObject(cJSON * const object, const char * const name, const...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2215` | `CJSON_PUBLIC(cJSON*) cJSON_AddRawToObject(cJSON * const object, const char * const name, const ch...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2227` | `CJSON_PUBLIC(cJSON*) cJSON_AddObjectToObject(cJSON * const object, const char * const name)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2239` | `CJSON_PUBLIC(cJSON*) cJSON_AddArrayToObject(cJSON * const object, const char * const name)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2251` | `CJSON_PUBLIC(cJSON *) cJSON_DetachItemViaPointer(cJSON *parent, cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2287` | `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromArray(cJSON *array, int which)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2297` | `CJSON_PUBLIC(void) cJSON_DeleteItemFromArray(cJSON *array, int which)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2302` | `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObject(cJSON *object, const char *string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2309` | `CJSON_PUBLIC(cJSON *) cJSON_DetachItemFromObjectCaseSensitive(cJSON *object, const char *string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2316` | `CJSON_PUBLIC(void) cJSON_DeleteItemFromObject(cJSON *object, const char *string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2321` | `CJSON_PUBLIC(void) cJSON_DeleteItemFromObjectCaseSensitive(cJSON *object, const char *string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2363` | `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemViaPointer(cJSON * const parent, cJSON * const item, cJ...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2413` | `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInArray(cJSON *array, int which, cJSON *newitem)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2446` | `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObject(cJSON *object, const char *string, cJSON *newi...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2451` | `CJSON_PUBLIC(cJSON_bool) cJSON_ReplaceItemInObjectCaseSensitive(cJSON *object, const char *string...` |
| `CJSON_PUBLIC` | function | `cJSON.c:2468` | `CJSON_PUBLIC(cJSON *) cJSON_CreateTrue(void)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2479` | `CJSON_PUBLIC(cJSON *) cJSON_CreateFalse(void)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2490` | `CJSON_PUBLIC(cJSON *) cJSON_CreateBool(cJSON_bool boolean)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2501` | `CJSON_PUBLIC(cJSON *) cJSON_CreateNumber(double num)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2526` | `CJSON_PUBLIC(cJSON *) cJSON_CreateString(const char *string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2543` | `CJSON_PUBLIC(cJSON *) cJSON_CreateStringReference(const char *string)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2555` | `CJSON_PUBLIC(cJSON *) cJSON_CreateObjectReference(const cJSON *child)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2567` | `CJSON_PUBLIC(cJSON *) cJSON_CreateArrayReference(const cJSON *child)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2579` | `CJSON_PUBLIC(cJSON *) cJSON_CreateRaw(const char *raw)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2596` | `CJSON_PUBLIC(cJSON *) cJSON_CreateArray(void)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2607` | `CJSON_PUBLIC(cJSON *) cJSON_CreateObject(void)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2659` | `CJSON_PUBLIC(cJSON *) cJSON_CreateFloatArray(const float *numbers, int count)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2699` | `CJSON_PUBLIC(cJSON *) cJSON_CreateDoubleArray(const double *numbers, int count)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2739` | `CJSON_PUBLIC(cJSON *) cJSON_CreateStringArray(const char *const *strings, int count)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2922` | `CJSON_PUBLIC(void) cJSON_Minify(char *json)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2972` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsInvalid(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2982` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsFalse(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:2992` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsTrue(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3002` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsBool(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3012` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsNull(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3022` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsNumber(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3032` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsString(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3042` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsArray(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3052` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsObject(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3062` | `CJSON_PUBLIC(cJSON_bool) cJSON_IsRaw(const cJSON * const item)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3072` | `CJSON_PUBLIC(cJSON_bool) cJSON_Compare(const cJSON * const a, const cJSON * const b, const cJSON_...` |
| `CJSON_PUBLIC` | function | `cJSON.c:3194` | `CJSON_PUBLIC(void *) cJSON_malloc(size_t size)` |
| `CJSON_PUBLIC` | function | `cJSON.c:3199` | `CJSON_PUBLIC(void) cJSON_free(void *object)` |
| `NAN` | macro | `cJSON.c:82` | `#define NAN` |
| `NAN` | macro | `cJSON.c:84` | `#define NAN` |
| `_CRT_SECURE_NO_DEPRECATE` | macro | `cJSON.c:28` | `#define _CRT_SECURE_NO_DEPRECATE` |
| `add_item_to_array` | function | `cJSON.c:2021` | `static cJSON_bool add_item_to_array(cJSON *array, cJSON *item)` |
| `add_item_to_object` | function | `cJSON.c:2075` | `static cJSON_bool add_item_to_object(cJSON * const object, const char * const string, cJSON * con...` |
| `buffer_at_offset` | macro | `cJSON.c:306` | `#define buffer_at_offset(buffer)` |
| `buffer_skip_whitespace` | function | `cJSON.c:1093` | `static parse_buffer *buffer_skip_whitespace(parse_buffer * const buffer)` |
| `cJSON_ArrayForEach` | function | `cJSON.c:3157` | `cJSON_ArrayForEach(a_element, a)` |
| `cJSON_ArrayForEach` | function | `cJSON.c:3173` | `cJSON_ArrayForEach(b_element, b)` |
| `cJSON_Duplicate_rec` | function | `cJSON.c:2786` | `cJSON * cJSON_Duplicate_rec(const cJSON *item, size_t depth, cJSON_bool recurse)` |
| `cJSON_New_Item` | function | `cJSON.c:242` | `static cJSON *cJSON_New_Item(const internal_hooks * const hooks)` |
| `cJSON_strdup` | function | `cJSON.c:189` | `static unsigned char* cJSON_strdup(const unsigned char* string, const internal_hooks * const hooks)` |
| `can_access_at_index` | macro | `cJSON.c:303` | `#define can_access_at_index(buffer, index)` |
| `can_read` | macro | `cJSON.c:301` | `#define can_read(buffer, size)` |
| `cannot_access_at_index` | macro | `cJSON.c:304` | `#define cannot_access_at_index(buffer, index)` |
| `case_insensitive_strcmp` | function | `cJSON.c:134` | `static int case_insensitive_strcmp(const unsigned char *string1, const unsigned char *string2)` |
| `cast_away_const` | function | `cJSON.c:2066` | `static void* cast_away_const(const void* string)` |
| `cjson_min` | macro | `cJSON.c:1241` | `#define cjson_min(a, b)` |
| `compare_double` | function | `cJSON.c:592` | `static cJSON_bool compare_double(double a, double b)` |
| `create_reference` | function | `cJSON.c:2000` | `static cJSON *create_reference(const cJSON *item, const internal_hooks * const hooks)` |
| `ensure` | function | `cJSON.c:494` | `static unsigned char* ensure(printbuffer * const p, size_t needed)` |
| `error` | struct | `cJSON.c:88` | `` |
| `false` | macro | `cJSON.c:70` | `#define false` |
| `get_array_item` | function | `cJSON.c:1916` | `static cJSON* get_array_item(const cJSON *array, size_t index)` |
| `get_decimal_point` | function | `cJSON.c:281` | `static unsigned char get_decimal_point(void)` |
| `get_object_item` | function | `cJSON.c:1945` | `static cJSON *get_object_item(const cJSON * const object, const char * const name, const cJSON_bo...` |
| `internal_free` | function | `cJSON.c:170` | `static void CJSON_CDECL internal_free(void *pointer)` |
| `internal_free` | macro | `cJSON.c:180` | `#define internal_free` |
| `internal_hooks` | struct | `cJSON.c:157` | `` |
| `internal_malloc` | function | `cJSON.c:166` | `static void * CJSON_CDECL internal_malloc(size_t size)` |
| `internal_malloc` | macro | `cJSON.c:179` | `#define internal_malloc` |
| `internal_realloc` | function | `cJSON.c:174` | `static void * CJSON_CDECL internal_realloc(void *pointer, size_t size)` |
| `internal_realloc` | macro | `cJSON.c:181` | `#define internal_realloc` |
| `isinf` | macro | `cJSON.c:74` | `#define isinf(d)` |
| `isnan` | macro | `cJSON.c:77` | `#define isnan(d)` |
| `minify_string` | function | `cJSON.c:2900` | `static void minify_string(char **input, char **output)` |
| `parse_array` | function | `cJSON.c:1501` | `static cJSON_bool parse_array(cJSON * const item, parse_buffer * const input_buffer)` |
| `parse_buffer` | struct | `cJSON.c:291` | `` |
| `parse_hex4` | function | `cJSON.c:669` | `static unsigned parse_hex4(const unsigned char * const input)` |
| `parse_number` | function | `cJSON.c:309` | `static cJSON_bool parse_number(cJSON * const item, parse_buffer * const input_buffer)` |
| `parse_object` | function | `cJSON.c:1661` | `static cJSON_bool parse_object(cJSON * const item, parse_buffer * const input_buffer)` |
| `parse_string` | function | `cJSON.c:827` | `static cJSON_bool parse_string(cJSON * const item, parse_buffer * const input_buffer)` |
| `parse_value` | function | `cJSON.c:1372` | `static cJSON_bool parse_value(cJSON * const item, parse_buffer * const input_buffer)` |
| `print` | function | `cJSON.c:1243` | `static unsigned char *print(const cJSON * const item, cJSON_bool format, const internal_hooks * c...` |
| `print_array` | function | `cJSON.c:1599` | `static cJSON_bool print_array(const cJSON * const item, printbuffer * const output_buffer)` |
| `print_number` | function | `cJSON.c:599` | `static cJSON_bool print_number(const cJSON * const item, printbuffer * const output_buffer)` |
| `print_object` | function | `cJSON.c:1780` | `static cJSON_bool print_object(const cJSON * const item, printbuffer * const output_buffer)` |
| `print_string` | function | `cJSON.c:1079` | `static cJSON_bool print_string(const cJSON * const item, printbuffer * const p)` |
| `print_string_ptr` | function | `cJSON.c:957` | `static cJSON_bool print_string_ptr(const unsigned char * const input, printbuffer * const output_...` |
| `print_value` | function | `cJSON.c:1427` | `static cJSON_bool print_value(const cJSON * const item, printbuffer * const output_buffer)` |
| `printbuffer` | struct | `cJSON.c:482` | `` |
| `replace_item_in_object` | function | `cJSON.c:2423` | `static cJSON_bool replace_item_in_object(cJSON *object, const char *string, cJSON *replacement, c...` |
| `skip_multiline_comment` | function | `cJSON.c:2886` | `static void skip_multiline_comment(char **input)` |
| `skip_oneline_comment` | function | `cJSON.c:2873` | `static void skip_oneline_comment(char **input)` |
| `skip_utf8_bom` | function | `cJSON.c:1119` | `static parse_buffer *skip_utf8_bom(parse_buffer * const buffer)` |
| `static_strlen` | macro | `cJSON.c:185` | `#define static_strlen(string_literal)` |
| `suffix_object` | function | `cJSON.c:1993` | `static void suffix_object(cJSON *prev, cJSON *item)` |
| `true` | macro | `cJSON.c:65` | `#define true` |
| `update_offset` | function | `cJSON.c:579` | `static void update_offset(printbuffer * const buffer)` |
| `utf16_literal_to_utf8` | function | `cJSON.c:706` | `static unsigned char utf16_literal_to_utf8(const unsigned char * const input_pointer, const unsig...` |
| `CJSON_CDECL` | macro | `cJSON.h:44` | `#define CJSON_CDECL` |
| `CJSON_CDECL` | macro | `cJSON.h:60` | `#define CJSON_CDECL` |
| `CJSON_CIRCULAR_LIMIT` | macro | `cJSON.h:132` | `#define CJSON_CIRCULAR_LIMIT` |
| `CJSON_EXPORT_SYMBOLS` | macro | `cJSON.h:49` | `#define CJSON_EXPORT_SYMBOLS` |
| `CJSON_NESTING_LIMIT` | macro | `cJSON.h:126` | `#define CJSON_NESTING_LIMIT` |
| `CJSON_PUBLIC` | macro | `cJSON.h:53` | `#define CJSON_PUBLIC(type)` |

Next: [SYMBOLS_p3.md](SYMBOLS_p3.md)
