# Symbols (page 4 of 4)
Previous: [SYMBOLS_p3.md](SYMBOLS_p3.md)

| Symbol | Kind | File:Line | Signature |
|--------|------|-----------|-----------|
| `C2_HOST_A` | macro | `stub.c:13` | `#define C2_HOST_A` |
| `C2_PATH` | macro | `stub.c:15` | `#define C2_PATH` |
| `C2_PORT` | macro | `stub.c:14` | `#define C2_PORT` |
| `C2_URL` | macro | `stub.c:12` | `#define C2_URL` |
| `CryptStringToBinaryA` | function | `stub.c:240` | `return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);` |
| `GetNtdllBase` | function | `stub.c:112` | `HMODULE GetNtdllBase()` |
| `InMemoryOrderLinks` | type_alias | `stub.c:26` | `typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;` |
| `Length` | type_alias | `stub.c:21` | `typedef struct _UNICODE_STRING { USHORT Length;` |
| `Length` | type_alias | `stub.c:36` | `typedef struct _PEB_LDR_DATA { DWORD Length;` |
| `MAX_PAYLOAD_SIZE` | macro | `stub.c:17` | `#define MAX_PAYLOAD_SIZE` |
| `Reserved1` | type_alias | `stub.c:45` | `typedef struct _PEB { BYTE Reserved1[2];` |
| `STAGE_SHA256` | macro | `stub.c:18` | `#define STAGE_SHA256` |
| `XOR_KEY` | macro | `stub.c:16` | `#define XOR_KEY` |
| `_LDR_DATA_TABLE_ENTRY` | struct | `stub.c:27` | `` |
| `_PEB` | struct | `stub.c:46` | `` |
| `_PEB_LDR_DATA` | struct | `stub.c:37` | `` |
| `_UNICODE_STRING` | struct | `stub.c:21` | `` |
| `aa_flag` | function | `stub.c:158` | `static int aa_flag(const char* name, int deflt)` |
| `anti_analysis` | function | `stub.c:168` | `BOOL anti_analysis()` |
| `base64_decode` | function | `stub.c:236` | `BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)` |
| `download_payload` | function | `stub.c:246` | `HGLOBAL download_payload()` |
| `main` | function | `stub.c:330` | `int main()` |
| `selfDestruct` | function | `stub.c:56` | `void selfDestruct()` |
| `verify_stage_sha256` | function | `stub.c:210` | `static BOOL verify_stage_sha256(const unsigned char* data, size_t len)` |
| `xor_data` | function | `stub.c:204` | `void xor_data(unsigned char* data, size_t len)` |

