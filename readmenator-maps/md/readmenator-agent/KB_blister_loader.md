# Subsystem: blister_loader

## bof/blister_loader/beacon.h
- Layer: utility
- Language: h
- Symbols:
  - `datap` (struct, line 25)
  - `BEACON_H` (macro, line 21) `#define BEACON_H`
  - `CALLBACK_OUTPUT` (macro, line 41) `#define CALLBACK_OUTPUT`
  - `CALLBACK_ERROR` (macro, line 42) `#define CALLBACK_ERROR`
- Imported by: `bof/blister_loader/blister_loader.c`

## bof/blister_loader/blister_loader.c
- Layer: utility
- Language: c
- Symbols:
  - `bl_strlen` (function, line 42) `static int bl_strlen(const char *s)`
  - `bl_copy` (function, line 49) `static int bl_copy(char *dst, int cap, const char *src)`
  - `bl_eq_ci` (function, line 62) `static int bl_eq_ci(const char *a, const char *b)`
  - `bl_starts_ci` (function, line 76) `static int bl_starts_ci(const char *text, const char *prefix)`
  - `bl_contains` (function, line 90) `static int bl_contains(const char *text, const char *needle)`
  - `b64_value` (function, line 102) `static int b64_value(unsigned char c)`
  - `decode_b64_file` (function, line 111) `static int decode_b64_file(
    CreateFileA_t create_file,
    ReadFile_t read_file,
    WriteFil...`
  - `next_token` (function, line 182) `static int next_token(char **cursor, char *end, char *out, int cap)`
  - `state_name` (function, line 195) `static const char *state_name(DWORD state)`
  - `go` (function, line 208) `void go(char *args, int alen)`
  - `__imp_LoadLibraryA` (variable, line 18) `extern PVOID __imp_LoadLibraryA;`
  - `__imp_GetProcAddress` (variable, line 19) `extern PVOID __imp_GetProcAddress;`
  - `CALLBACK_OUTPUT` (macro, line 5) `#define CALLBACK_OUTPUT`
  - `CALLBACK_ERROR` (macro, line 8) `#define CALLBACK_ERROR`
  - `ERROR_SERVICE_EXISTS` (macro, line 12) `#define ERROR_SERVICE_EXISTS`
  - `ERROR_SERVICE_ALREADY_RUNNING` (macro, line 15) `#define ERROR_SERVICE_ALREADY_RUNNING`
- Depends on: `bof/blister_loader/beacon.h`
