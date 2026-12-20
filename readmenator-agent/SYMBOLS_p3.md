# Symbols (page 3 of 3)
Previous: [SYMBOLS_p2.md](SYMBOLS_p2.md)

| Symbol | Kind | File:Line | Signature |
|--------|------|-----------|-----------|
| `show_help` | function | `gen_module.sh:18` | `` |
| `xor_obfuscate` | function | `gen_module.sh:35` | `` |
| `djb2` | function | `generate_hashs.py:23` | `def djb2(s)` |
| `generate_bof_test` | function | `generate_hashs.py:491` | `def generate_bof_test()` |
| `generate_coff_loader` | function | `generate_hashs.py:223` | `def generate_coff_loader()` |
| `main` | function | `generate_hashs.py:553` | `def main()` |
| `AA_JITTER_SLEEP` | macro | `stub.c:155` | `#define AA_JITTER_SLEEP` |
| `AA_SKIP_BIOS` | macro | `stub.c:152` | `#define AA_SKIP_BIOS` |
| `AA_SKIP_DEBUGGER` | macro | `stub.c:151` | `#define AA_SKIP_DEBUGGER` |
| `AA_SKIP_RAM` | macro | `stub.c:154` | `#define AA_SKIP_RAM` |
| `AA_SKIP_UPTIME` | macro | `stub.c:153` | `#define AA_SKIP_UPTIME` |
| `C2_HOST_A` | macro | `stub.c:13` | `#define C2_HOST_A` |
| `C2_PATH` | macro | `stub.c:15` | `#define C2_PATH` |
| `C2_PORT` | macro | `stub.c:14` | `#define C2_PORT` |
| `C2_URL` | macro | `stub.c:12` | `#define C2_URL` |
| `CryptHashData` | function | `stub.c:217` | `&& CryptHashData(hHash, data, (DWORD)len, 0) && CryptGetHashParam(hHash, HP_HASHVAL, digest, &digest_len, 0);` |
| `CryptStringToBinaryA` | function | `stub.c:238` | `return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);` |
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
| `base64_decode` | function | `stub.c:234` | `BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)` |
| `download_payload` | function | `stub.c:244` | `HGLOBAL download_payload()` |
| `main` | function | `stub.c:328` | `int main()` |
| `selfDestruct` | function | `stub.c:56` | `void selfDestruct()` |
| `verify_stage_sha256` | function | `stub.c:210` | `static BOOL verify_stage_sha256(const unsigned char* data, size_t len)` |
| `xor_data` | function | `stub.c:204` | `void xor_data(unsigned char* data, size_t len)` |

