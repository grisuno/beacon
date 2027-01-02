# Subsystem: root (page 3 of 3)
Previous: [KB_root_p2.md](KB_root_p2.md)

## render_template.py
- Doc: Render a beacon C template with explicit environment values.
- Layer: presentation
- Language: py
- Symbols:
  - `render` (function, line 17) `def render(template, environ)`
  - `main` (function, line 39) `def main(argv)`
  - `braced` (function, line 22) `def braced(match)`
  - `variable` (function, line 29) `def variable(match)`

## stub.c
- Doc: === CONFIGURATION ===  === STRUCTURES AND HELLGATE (for analysis evasion only) ===
- Layer: testing
- Language: c
- Symbols:
  - `_UNICODE_STRING` (struct, line 21)
  - `_LDR_DATA_TABLE_ENTRY` (struct, line 27)
  - `_PEB_LDR_DATA` (struct, line 37)
  - `_PEB` (struct, line 46)
  - `Length` (type_alias, line 21) `typedef struct _UNICODE_STRING { USHORT Length;`
  - `InMemoryOrderLinks` (type_alias, line 26) `typedef struct _LDR_DATA_TABLE_ENTRY { LIST_ENTRY InMemoryOrderLinks;`
  - `Length` (type_alias, line 36) `typedef struct _PEB_LDR_DATA { DWORD Length;`
  - `Reserved1` (type_alias, line 45) `typedef struct _PEB { BYTE Reserved1[2];`
  - `selfDestruct` (function, line 56) `void selfDestruct()`
  - `GetNtdllBase` (function, line 112) `HMODULE GetNtdllBase()`
  - `aa_flag` (function, line 158) `static int aa_flag(const char* name, int deflt)`
  - `anti_analysis` (function, line 168) `BOOL anti_analysis()`
  - `xor_data` (function, line 204) `void xor_data(unsigned char* data, size_t len)`
  - `verify_stage_sha256` (function, line 210) `static BOOL verify_stage_sha256(const unsigned char* data, size_t len)`
  - `base64_decode` (function, line 236) `BOOL base64_decode(LPCSTR input, DWORD input_len, BYTE** output, DWORD* output_len)`
  - `download_payload` (function, line 246) `HGLOBAL download_payload()`
  - `main` (function, line 330) `int main()`
  - `CryptStringToBinaryA` (function, line 240) `return *output && CryptStringToBinaryA(input, input_len, CRYPT_STRING_BASE64, *output, output_len, NULL, NULL);`
  - `C2_URL` (macro, line 12) `#define C2_URL`
  - `C2_HOST_A` (macro, line 13) `#define C2_HOST_A`
  - `C2_PORT` (macro, line 14) `#define C2_PORT`
  - `C2_PATH` (macro, line 15) `#define C2_PATH`
  - `XOR_KEY` (macro, line 16) `#define XOR_KEY`
  - `MAX_PAYLOAD_SIZE` (macro, line 17) `#define MAX_PAYLOAD_SIZE`
  - `STAGE_SHA256` (macro, line 18) `#define STAGE_SHA256`
  - `AA_SKIP_DEBUGGER` (macro, line 151) `#define AA_SKIP_DEBUGGER`
  - `AA_SKIP_BIOS` (macro, line 152) `#define AA_SKIP_BIOS`
  - `AA_SKIP_UPTIME` (macro, line 153) `#define AA_SKIP_UPTIME`
  - `AA_SKIP_RAM` (macro, line 154) `#define AA_SKIP_RAM`
  - `AA_JITTER_SLEEP` (macro, line 155) `#define AA_JITTER_SLEEP`

