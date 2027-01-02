# Subsystem: lb2

## lb2/curve25519-donna.c
- Doc: Copyright 2008, Google Inc.
- Layer: utility
- Language: c
- Symbols:
  - `u8` (type_alias, line 54) `typedef uint8_t u8;`
  - `s32` (type_alias, line 56) `typedef int32_t s32;`
  - `limb` (type_alias, line 57) `typedef int64_t limb;`
  - `fsum` (function, line 68) `static void fsum(limb *output, const limb *in)`
  - `fdifference` (function, line 78) `static void fdifference(limb *output, const limb *in)`
  - `fscalar_product` (function, line 86) `static void fscalar_product(limb *output, const limb *in, const limb scalar)`
  - `fproduct` (function, line 99) `static void fproduct(limb *output, const limb *in2, const limb *in)`
  - `freduce_degree` (function, line 206) `static void freduce_degree(limb *output)`
  - `div_by_2_26` (function, line 248) `static inline limb
div_by_2_26(const limb v)`
  - `div_by_2_25` (function, line 264) `static inline limb
div_by_2_25(const limb v)`
  - `freduce_coefficients` (function, line 279) `static void freduce_coefficients(limb *output)`
  - `fmul` (function, line 329) `static void
fmul(limb *output, const limb *in, const limb *in2)`
  - `fsquare_inner` (function, line 345) `static void fsquare_inner(limb *output, const limb *in)`
  - `fsquare` (function, line 411) `static void
fsquare(limb *output, const limb *in)`
  - `fexpand` (function, line 425) `static void
fexpand(limb *output, const u8 *input)`
  - `s32_eq` (function, line 449) `static s32 s32_eq(s32 a, s32 b)`
  - `s32_gte` (function, line 461) `static s32 s32_gte(s32 a, s32 b)`
  - `fcontract` (function, line 472) `static void
fcontract(u8 *output, limb *input_limbs)`
  - `fmonty` (function, line 625) `static void fmonty(limb *x2, limb *z2,  /* output 2Q */
                   limb *x3, limb *z3,  /...`
  - `swap_conditional` (function, line 710) `static void
swap_conditional(limb a[19], limb b[19], limb iswap)`
  - `crecip` (function, line 777) `static void
crecip(limb *out, const limb *z)`
  - `curve25519_donna` (function, line 844) `int
curve25519_donna(u8 *mypublic, const u8 *secret, const u8 *basepoint)`
  - `inline` (macro, line 52) `#define inline`
  - `F` (macro, line 426) `#define F(n,start,shift,mask)`
  - `F` (macro, line 594) `#define F(i, s)`

## lb2/lb2.c
- Doc: ghash_mul: return -1; } int lb2_json_field(const char *json, size_t len, const char *key, const...
- Layer: utility
- Language: c
- Symbols:
  - `put_be64` (function, line 14) `static uint64_t put_be64(uint8_t *p, uint64_t v)`
  - `get_be64` (function, line 18) `static uint64_t get_be64(const uint8_t *p)`
  - `get_be32` (function, line 23) `static uint32_t get_be32(const uint8_t *p)`
  - `put_be32` (function, line 26) `static void put_be32(uint8_t *p, uint32_t v)`
  - `base64_encode` (function, line 31) `static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap)`
  - `b64_val` (function, line 55) `static int b64_val(int c)`
  - `base64_decode` (function, line 63) `static int base64_decode(const char *in, size_t len, uint8_t *out, size_t out_cap, size_t *out_len)`
  - `lb2_session_id_valid` (function, line 97) `int lb2_session_id_valid(const char *id, size_t len)`
  - `json_string_field` (function, line 108) `static int json_string_field(const char *json, size_t len, const char *key, const char **val, siz...`
  - `lb2_json_field` (function, line 134) `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len)`
  - `json_field_equals` (function, line 138) `static int json_field_equals(const char *json, size_t len, const char *key, const char *expected)`
  - `ghash_mul` (function, line 145) `static void ghash_mul(uint8_t *x, const uint8_t *y)`
  - `ghash_chunk` (function, line 160) `static void ghash_chunk(uint8_t *y, const uint8_t *h, const uint8_t *data, size_t len)`
  - `aes_block` (function, line 171) `static void aes_block(const struct AES_ctx *ctx, const uint8_t in[16], uint8_t out[16])`
  - `aes_gcm_tag` (function, line 175) `static void aes_gcm_tag(const uint8_t key[32], const uint8_t nonce[12],
                        c...`
  - `aes_gcm_ctr` (function, line 193) `static void aes_gcm_ctr(const uint8_t key[32], const uint8_t nonce[12],
                        c...`
  - `aes_gcm_encrypt` (function, line 209) `static int aes_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      ...`
  - `ct_equal` (function, line 217) `static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)`
  - `aes_gcm_decrypt` (function, line 222) `static int aes_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                      ...`
  - `hmac_sha256` (function, line 233) `static int hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *...`
  - `hkdf_sha256` (function, line 254) `static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *...`
  - `derive_session_keys` (function, line 286) `static int derive_session_keys(const uint8_t shared_x[32], const uint8_t shared_m[32],
          ...`
  - `lb2_replay_init` (function, line 340) `void lb2_replay_init(lb2_replay_t *r)`
  - `replay_accepts` (function, line 344) `static int replay_accepts(const lb2_replay_t *r, uint64_t counter)`
  - `replay_remember` (function, line 350) `static void replay_remember(lb2_replay_t *r, uint64_t counter)`
  - `lb2_client_init` (function, line 373) `int lb2_client_init(lb2_client_t *c)`
  - `lb2_client_hello` (function, line 382) `int lb2_client_hello(lb2_client_t *c, const char **out, size_t *out_len)`
  - `lb2_client_finish` (function, line 400) `int lb2_client_finish(lb2_client_t *c, const char *reply, size_t reply_len, lb2_session_keys_t *k...`
  - `lb2_seal` (function, line 423) `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter,
             const ...`
  - `lb2_open` (function, line 452) `int lb2_open(const lb2_session_keys_t *keys, int direction,
             const uint8_t *frame, si...`
  - `ratchet_derive_key` (function, line 484) `static int ratchet_derive_key(const uint8_t secret[32], const uint8_t *info,
                    ...`
  - `ratchet_message_key` (function, line 490) `static int ratchet_message_key(const uint8_t chain[32], uint64_t counter, uint8_t out[32])`
  - `ratchet_next_chain` (function, line 496) `static int ratchet_next_chain(const uint8_t chain[32], uint8_t out[32])`
  - `ratchet_epoch_chain` (function, line 501) `static int ratchet_epoch_chain(const uint8_t root[32], const char *label,
                       ...`
  - `ratchet_skipped_add` (function, line 511) `static void ratchet_skipped_add(lb2_ratchet_t *r, uint64_t counter, const uint8_t key[32])`
  - `ratchet_skipped_take` (function, line 529) `static int ratchet_skipped_take(lb2_ratchet_t *r, uint64_t counter, uint8_t out[32])`
  - `ratchet_recv_key` (function, line 540) `static int ratchet_recv_key(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter, uint8_t out[32])`
  - `lb2_ratchet_for_session` (function, line 561) `int lb2_ratchet_for_session(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)`
  - `lb2_ratchet_init` (function, line 578) `int lb2_ratchet_init(lb2_ratchet_t *r, const lb2_session_keys_t *keys, int role)`
  - `lb2_ratchet_advance` (function, line 582) `int lb2_ratchet_advance(lb2_ratchet_t *r)`
  - `lb2_ratchet_seal` (function, line 601) `int lb2_ratchet_seal(lb2_ratchet_t *r, const uint8_t *plaintext, size_t plaintext_len,
          ...`
  - `lb2_ratchet_open` (function, line 632) `int lb2_ratchet_open(lb2_ratchet_t *r, uint64_t epoch, uint64_t counter,
                     con...`
  - `lb2_random_counter` (function, line 655) `uint64_t lb2_random_counter(void)`
  - `curve25519_donna` (function, line 10) `extern int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);`
- Depends on: `aes.h`, `lb2/common/randombytes.h`, `lb2/common/sha2.h`, `lb2/lb2.h`, `lb2/mlkem/api.h`

## lb2/lb2.h
- Layer: utility
- Language: h
- Symbols:
  - `lb2_session_keys_t` (struct, line 19)
  - `lb2_client_t` (struct, line 25)
  - `lb2_replay_t` (struct, line 36)
  - `lb2_ratchet_skipped_t` (struct, line 59)
  - `lb2_ratchet_t` (struct, line 65)
  - `lb2_client_init` (function, line 42) `int lb2_client_init(lb2_client_t *client);`
  - `lb2_client_hello` (function, line 43) `int lb2_client_hello(lb2_client_t *client, const char **out, size_t *out_len);`
  - `lb2_client_finish` (function, line 44) `int lb2_client_finish(lb2_client_t *client, const char *reply, size_t reply_len, lb2_session_keys_t *keys);`
  - `lb2_seal` (function, line 45) `int lb2_seal(const lb2_session_keys_t *keys, int direction, uint64_t counter, const uint8_t *plaintext, size_t...`
  - `lb2_open` (function, line 49) `int lb2_open(const lb2_session_keys_t *keys, int direction, const uint8_t *frame, size_t frame_len, const uint8_t...`
  - `lb2_replay_init` (function, line 54) `void lb2_replay_init(lb2_replay_t *replay);`
  - `lb2_random_counter` (function, line 55) `uint64_t lb2_random_counter(void);`
  - `lb2_json_field` (function, line 56) `int lb2_json_field(const char *json, size_t len, const char *key, const char **val, size_t *val_len);`
  - `lb2_session_id_valid` (function, line 57) `int lb2_session_id_valid(const char *id, size_t len);`
  - `lb2_ratchet_for_session` (function, line 76) `int lb2_ratchet_for_session(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);`
  - `lb2_ratchet_init` (function, line 77) `int lb2_ratchet_init(lb2_ratchet_t *ratchet, const lb2_session_keys_t *keys, int role);`
  - `lb2_ratchet_advance` (function, line 78) `int lb2_ratchet_advance(lb2_ratchet_t *ratchet);`
  - `lb2_ratchet_seal` (function, line 79) `int lb2_ratchet_seal(lb2_ratchet_t *ratchet, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad...`
  - `lb2_ratchet_open` (function, line 83) `int lb2_ratchet_open(lb2_ratchet_t *ratchet, uint64_t epoch, uint64_t counter, const uint8_t *blob, size_t blob_len...`
  - `LB2_H` (macro, line 2) `#define LB2_H`
  - `LB2_PROTOCOL_ID` (macro, line 5) `#define LB2_PROTOCOL_ID`
  - `LB2_KEM_SUITE` (macro, line 6) `#define LB2_KEM_SUITE`
  - `LB2_VERSION` (macro, line 7) `#define LB2_VERSION`
  - `LB2_MAGIC` (macro, line 8) `#define LB2_MAGIC`
  - `LB2_HEADER_BYTES` (macro, line 9) `#define LB2_HEADER_BYTES`
  - `LB2_TAG_BYTES` (macro, line 10) `#define LB2_TAG_BYTES`
  - `LB2_KEY_BYTES` (macro, line 11) `#define LB2_KEY_BYTES`
  - `LB2_MLKEM_PK_BYTES` (macro, line 12) `#define LB2_MLKEM_PK_BYTES`
  - `LB2_MLKEM_SK_BYTES` (macro, line 13) `#define LB2_MLKEM_SK_BYTES`
  - `LB2_MLKEM_CT_BYTES` (macro, line 14) `#define LB2_MLKEM_CT_BYTES`
  - `LB2_REPLAY_WINDOW` (macro, line 15) `#define LB2_REPLAY_WINDOW`
  - `LB2_MAX_FRAME` (macro, line 16) `#define LB2_MAX_FRAME`
  - `LB2_RATCHET_MAX_SKIPPED` (macro, line 17) `#define LB2_RATCHET_MAX_SKIPPED`
- Imported by: `beacon.c`, `lb2/lb2.c`

## lb2/randombytes_impl.c
- Layer: utility
- Language: c
- Symbols:
  - `PQCLEAN_randombytes` (function, line 16) `int PQCLEAN_randombytes(uint8_t *output, size_t n)`
- Depends on: `lb2/common/randombytes.h`
