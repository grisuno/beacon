# Symbols (page 4 of 4)
Previous: [SYMBOLS_p3.md](SYMBOLS_p3.md)

| Symbol | Kind | File:Line | Signature |
|--------|------|-----------|-----------|
| `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` | function | `lb2/mlkem/polyvec.h:18` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` | function | `lb2/mlkem/polyvec.h:17` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` | function | `lb2/mlkem/polyvec.h:22` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r);` |
| `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` | function | `lb2/mlkem/polyvec.h:14` | `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);` |
| `polyvec` | struct | `lb2/mlkem/polyvec.h:7` | `` |
| `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` | function | `lb2/mlkem/reduce.c:34` | `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a)` |
| `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` | function | `lb2/mlkem/reduce.c:16` | `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a)` |
| `MONT` | macro | `lb2/mlkem/reduce.h:6` | `#define MONT` |
| `PQCLEAN_MLKEM768_CLEAN_REDUCE_H` | macro | `lb2/mlkem/reduce.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_REDUCE_H` |
| `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` | function | `lb2/mlkem/reduce.h:11` | `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a);` |
| `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` | function | `lb2/mlkem/reduce.h:9` | `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a);` |
| `QINV` | macro | `lb2/mlkem/reduce.h:7` | `#define QINV` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` | function | `lb2/mlkem/symmetric-shake.c:18` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *state,         const uint8_t seed[KY...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` | function | `lb2/mlkem/symmetric-shake.c:42` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYB...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` | function | `lb2/mlkem/symmetric-shake.c:62` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KY...` |
| `PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H` | macro | `lb2/mlkem/symmetric.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` | function | `lb2/mlkem/symmetric.h:11` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *s, const uint8_t seed[KYBER_SYMBYTES], uint8_t x...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` | function | `lb2/mlkem/symmetric.h:16` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES]...` |
| `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` | function | `lb2/mlkem/symmetric.h:18` | `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES]...` |
| `XOF_BLOCKBYTES` | macro | `lb2/mlkem/symmetric.h:20` | `#define XOF_BLOCKBYTES` |
| `hash_g` | macro | `lb2/mlkem/symmetric.h:23` | `#define hash_g(OUT, IN, INBYTES)` |
| `hash_h` | macro | `lb2/mlkem/symmetric.h:22` | `#define hash_h(OUT, IN, INBYTES)` |
| `prf` | macro | `lb2/mlkem/symmetric.h:27` | `#define prf(OUT, OUTBYTES, KEY, NONCE)` |
| `rkprf` | macro | `lb2/mlkem/symmetric.h:28` | `#define rkprf(OUT, KEY, INPUT)` |
| `xof_absorb` | macro | `lb2/mlkem/symmetric.h:24` | `#define xof_absorb(STATE, SEED, X, Y)` |
| `xof_ctx_release` | macro | `lb2/mlkem/symmetric.h:26` | `#define xof_ctx_release(STATE)` |
| `xof_squeezeblocks` | macro | `lb2/mlkem/symmetric.h:25` | `#define xof_squeezeblocks(OUT, OUTBLOCKS, STATE)` |
| `xof_state` | type_alias | `lb2/mlkem/symmetric.h:7` | `typedef shake128ctx xof_state;` |
| `PQCLEAN_MLKEM768_CLEAN_cmov` | function | `lb2/mlkem/verify.c:41` | `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)` |
| `PQCLEAN_MLKEM768_CLEAN_cmov_int16` | function | `lb2/mlkem/verify.c:64` | `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)` |
| `PQCLEAN_MLKEM768_CLEAN_verify` | function | `lb2/mlkem/verify.c:17` | `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)` |
| `PQCLEAN_MLKEM768_CLEAN_VERIFY_H` | macro | `lb2/mlkem/verify.h:2` | `#define PQCLEAN_MLKEM768_CLEAN_VERIFY_H` |
| `PQCLEAN_MLKEM768_CLEAN_cmov` | function | `lb2/mlkem/verify.h:9` | `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);` |
| `PQCLEAN_MLKEM768_CLEAN_cmov_int16` | function | `lb2/mlkem/verify.h:11` | `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b);` |
| `PQCLEAN_MLKEM768_CLEAN_verify` | function | `lb2/mlkem/verify.h:7` | `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len);` |
| `PQCLEAN_randombytes` | function | `lb2/randombytes_impl.c:16` | `int PQCLEAN_randombytes(uint8_t *output, size_t n)` |
| `braced` | function | `render_template.py:22` | `def braced(match)` |
| `main` | function | `render_template.py:39` | `def main(argv)` |
| `render` | function | `render_template.py:17` | `def render(template, environ)` |
| `variable` | function | `render_template.py:29` | `def variable(match)` |
| `AA_JITTER_SLEEP` | macro | `stub.c:155` | `#define AA_JITTER_SLEEP` |
| `AA_SKIP_BIOS` | macro | `stub.c:152` | `#define AA_SKIP_BIOS` |
| `AA_SKIP_DEBUGGER` | macro | `stub.c:151` | `#define AA_SKIP_DEBUGGER` |
| `AA_SKIP_RAM` | macro | `stub.c:154` | `#define AA_SKIP_RAM` |
| `AA_SKIP_UPTIME` | macro | `stub.c:153` | `#define AA_SKIP_UPTIME` |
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

