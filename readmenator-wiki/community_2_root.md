# root

*Community 2 | 13 files | cohesion 0.81*

## Definition

This community groups 13 file(s) rooted at `root` with dominant language h (cohesion 0.81). Central symbols: `AES256`, `AES_BLOCKLEN`, `AES_CBC_decrypt_buffer`, `AES_CBC_encrypt_buffer`, `AES_CTR_xcrypt_buffer`, `AES_ECB_decrypt`, `AES_ECB_encrypt`, `AES_KEYLEN`. Core file: `beacon.c` (224 symbols). Documented purpose: tiny-AES-c (https://github.com/kokke/tiny-AES-c).

## Files

| File | Language | Layer | Symbols | Doc |
|------|----------|-------|---------|-----|
| `COFFLoader.h` | h | utility | 4 | no |
| `aes.c` | c | utility | 43 | yes |
| `aes.h` | h | utility | 21 | yes |
| `beacon.c` | c | utility | 224 | no |
| `cJSON.c` | c | utility | 125 | no |
| `cJSON.h` | h | utility | 37 | no |
| `lb2/common/randombytes.h` | h | utility | 3 | no |
| `lb2/common/sha2.c` | c | utility | 49 | yes |
| `lb2/common/sha2.h` | h | utility | 31 | yes |
| `lb2/lb2.c` | c | utility | 57 | no |
| `lb2/lb2.h` | h | utility | 42 | no |
| `lb2/mlkem/api.h` | h | presentation | 9 | no |
| `lb2/randombytes_impl.c` | c | utility | 1 | no |

## Key Symbols

- `COFFLOADER_H` (macro, `COFFLoader.h:21`) `#define COFFLOADER_H`
- `BofPinSections` (function, `COFFLoader.h:26`) `uint32_t BofPinSections(void);`
- `BofUnpinSections` (function, `COFFLoader.h:27`) `void BofUnpinSections(uint32_t id);`
- `BofFreeSectionsAndExitThread` (function, `COFFLoader.h:28`) `void BofFreeSectionsAndExitThread(uint32_t id, uint32_t code);`
- `Nb` (macro, `aes.c:5`) `#define Nb`
- `KEYLEN_256` (macro, `aes.c:9`) `#define KEYLEN_256`
- `RKLENGTH` (macro, `aes.c:10`) `#define RKLENGTH`
- `BLOCKLEN` (macro, `aes.c:11`) `#define BLOCKLEN`
- `getSBoxValue` (function, `aes.c:13`) `static uint8_t getSBoxValue(uint8_t num)`
- `getSBoxInvert` (function, `aes.c:35`) `static uint8_t getSBoxInvert(uint8_t num)`
- `Td0` (function, `aes.c:57`) `static uint8_t Td0(int x)`
- `Td1` (function, `aes.c:58`) `static uint8_t Td1(int x)`
- `Td2` (function, `aes.c:59`) `static uint8_t Td2(int x)`
- `Td3` (function, `aes.c:60`) `static uint8_t Td3(int x)`
- `Td4` (function, `aes.c:61`) `static uint8_t Td4(int x)`
- `Nb` (macro, `aes.c:67`) `#define Nb`
- `Nk` (macro, `aes.c:70`) `#define Nk`
- `Nr` (macro, `aes.c:71`) `#define Nr`
- `Nk` (macro, `aes.c:73`) `#define Nk`
- `Nr` (macro, `aes.c:74`) `#define Nr`
- `Nk` (macro, `aes.c:76`) `#define Nk`
- `Nr` (macro, `aes.c:77`) `#define Nr`
- `MULTIPLY_AS_A_FUNCTION` (macro, `aes.c:84`) `#define MULTIPLY_AS_A_FUNCTION`
- `getSBoxValue` (macro, `aes.c:163`) `#define getSBoxValue(num)`
- `KeyExpansion` (function, `aes.c:166`) `static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key)` - This function produces Nb(Nr+1) round keys. The round keys are used in each round to decrypt the sta
- `AES_init_ctx` (function, `aes.c:239`) `void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key)`
- `AES_init_ctx_iv` (function, `aes.c:244`) `void AES_init_ctx_iv(struct AES_ctx* ctx, const uint8_t* key, const uint8_t* iv)` - if (defined(CBC) && (CBC == 1)) \|\| (defined(CTR) && (CTR == 1))
- `AES_ctx_set_iv` (function, `aes.c:249`) `void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv)`
- `AddRoundKey` (function, `aes.c:257`) `static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)` - This function adds the round key to state. The round key is added to the state by an XOR function.
- `SubBytes` (function, `aes.c:271`) `static void SubBytes(state_t* state)` - The SubBytes Function Substitutes the values in the state matrix with values in an S-box.

## Internal vs External Edges

- Internal resolved imports (EXTRACTED): 13
- Cross-boundary resolved imports (EXTRACTED): 3

## Connections

- [EXTRACTED] depends_on community 2 <-> 0 (strength 0.9): Extracted import edge crosses communities: beacon.c imports beacon.h.
- [EXTRACTED] depends_on community 1 <-> 2 (strength 0.9): Extracted import edge crosses communities: lb2/mlkem/indcpa.c imports lb2/common/randombytes.h.
- [INFERRED] shares_context community 2 <-> 3 (strength 0.5): Inferred shared context (layer utility) with no import path between community 2 (root) and community 3 (lb2/common).
- [INFERRED] shares_context community 2 <-> 4 (strength 0.5): Inferred shared context (layer utility) with no import path between community 2 (root) and community 4 (orphans).

## Risks

- [dataflow UNCHECKED_ALLOC] `beacon.c:1995` `extract_shellcode` `sc`: Result of allocator stored in `sc` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `beacon.c:2119` `ReverseShell` `s`: Result of allocator stored in `s` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `beacon.c:2396` `tcp_probe_alive` `s`: Result of allocator stored in `s` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `beacon.c:2555` `proxy_thread` `server`: Result of allocator stored in `server` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `beacon.c:2735` `startProxy` `listenSock`: Result of allocator stored in `listenSock` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `beacon.c:2997` `socks_client_thread` `server`: Result of allocator stored in `server` is never checked against NULL.
- [dataflow UNCHECKED_ALLOC] `beacon.c:3080` `startSocks` `listenSock`: Result of allocator stored in `listenSock` is never checked against NULL.
- [dataflow DEAD_STORE] `beacon.c:4601` `executeUACBypass` `maliciousCmd`: `maliciousCmd` assigned at line 4601 but never read afterwards.
- [dataflow UNCHECKED_ALLOC] `beacon.c:4652` `scanPort` `s`: Result of allocator stored in `s` is never checked against NULL.
- [dataflow DEAD_STORE] `cJSON.c:1654` `print_array` `output_pointer`: `output_pointer` assigned at line 1654 but never read afterwards.
- [dataflow DEAD_STORE] `cJSON.c:1887` `print_object` `output_pointer`: `output_pointer` assigned at line 1887 but never read afterwards.
- [dataflow UNINIT_USE] `lb2/lb2.c:358` `server_auth_tag` `key`: `key` may be read before initialization (declared line 356).
- [dataflow DEAD_STORE] `lb2/lb2.c:385` `derive_session_keys` `o`: `o` assigned at line 385 but never read afterwards.
- [dataflow DEAD_STORE] `lb2/lb2.c:402` `derive_session_keys` `io`: `io` assigned at line 402 but never read afterwards.

## Open Questions

- Why do 9 file(s) lack file-level docs (e.g. `COFFLoader.h`)? What purpose do they serve?
- What would break if the most connected file in root changed?
- Should root be split, given cohesion 0.81?

## Sources

- `COFFLoader.h`
- `aes.c`
- `aes.h`
- `beacon.c`
- `cJSON.c`
- `cJSON.h`
- `lb2/common/randombytes.h`
- `lb2/common/sha2.c`
- `lb2/common/sha2.h`
- `lb2/lb2.c`
- `lb2/lb2.h`
- `lb2/mlkem/api.h`
- `lb2/randombytes_impl.c`
