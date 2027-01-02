# Subsystem: mlkem

## lb2/mlkem/api.h
- Layer: presentation
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (function, line 12) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (function, line 14) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (function, line 16) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);`
  - `PQCLEAN_MLKEM768_CLEAN_API_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_API_H`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` (macro, line 6) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` (macro, line 7) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` (macro, line 8) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` (macro, line 9) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` (macro, line 10) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME`
- Imported by: `lb2/lb2.c`

## lb2/mlkem/cbd.c
- Doc: load32_littleendian: Name:        load32_littleendian  Description: load 4 bytes into a 32-bit...
- Layer: utility
- Language: c
- Symbols:
  - `load32_littleendian` (function, line 15) `static uint32_t load32_littleendian(const uint8_t x[4])`
  - `cbd2` (function, line 47) `static void cbd2(poly *r, const uint8_t buf[2 * KYBER_N / 4])`
  - `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (function, line 77) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4])`
  - `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (function, line 81) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4])`
- Depends on: `lb2/mlkem/cbd.h`, `lb2/mlkem/params.h`

## lb2/mlkem/cbd.h
- Layer: utility
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1` (function, line 7) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2` (function, line 9) `void PQCLEAN_MLKEM768_CLEAN_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);`
  - `PQCLEAN_MLKEM768_CLEAN_CBD_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_CBD_H`
- Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`
- Imported by: `lb2/mlkem/cbd.c`, `lb2/mlkem/poly.c`

## lb2/mlkem/indcpa.c
- Doc: pack_pk: Name:        pack_pk  Description: Serialize the public key as concatenation of the...
- Layer: utility
- Language: c
- Symbols:
  - `pack_pk` (function, line 23) `static void pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES],
                    polyvec *pk,
    ...`
  - `unpack_pk` (function, line 40) `static void unpack_pk(polyvec *pk,
                      uint8_t seed[KYBER_SYMBYTES],
          ...`
  - `pack_sk` (function, line 55) `static void pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk)`
  - `unpack_sk` (function, line 67) `static void unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEYBYTES])`
  - `pack_ciphertext` (function, line 82) `static void pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v)`
  - `unpack_ciphertext` (function, line 97) `static void unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_BYTES])`
  - `rej_uniform` (function, line 115) `static unsigned int rej_uniform(int16_t *r,
                                unsigned int len,
   ...`
  - `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` (function, line 198) `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
      ...`
  - `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` (function, line 254) `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],
                           ...`
  - `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` (function, line 310) `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],
                        ...`
  - `gen_a` (macro, line 139) `#define gen_a(A,B)`
  - `gen_at` (macro, line 140) `#define gen_at(A,B)`
  - `GEN_MATRIX_NBLOCKS` (macro, line 155) `#define GEN_MATRIX_NBLOCKS`
- Depends on: `lb2/common/randombytes.h`, `lb2/mlkem/indcpa.h`, `lb2/mlkem/ntt.h`, `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`, `lb2/mlkem/polyvec.h`, `lb2/mlkem/symmetric.h`

## lb2/mlkem/indcpa.h
- Layer: utility
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_gen_matrix` (function, line 7) `void PQCLEAN_MLKEM768_CLEAN_gen_matrix(polyvec *a, const uint8_t seed[KYBER_SYMBYTES], int transposed);`
  - `PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand` (function, line 9) `void PQCLEAN_MLKEM768_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t...`
  - `PQCLEAN_MLKEM768_CLEAN_indcpa_enc` (function, line 13) `void PQCLEAN_MLKEM768_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES], const uint8_t m[KYBER_INDCPA_MSGBYTES], const...`
  - `PQCLEAN_MLKEM768_CLEAN_indcpa_dec` (function, line 18) `void PQCLEAN_MLKEM768_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES], const uint8_t c[KYBER_INDCPA_BYTES], const...`
  - `PQCLEAN_MLKEM768_CLEAN_INDCPA_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_INDCPA_H`
- Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/polyvec.h`
- Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/kem.c`

## lb2/mlkem/kem.c
- Doc: PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand: Name...
- Layer: utility
- Language: c
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` (function, line 25) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk,
        uint8_t *sk,
        co...`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (function, line 49) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk,
        uint8_t *sk)`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` (function, line 74) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct,
        uint8_t *ss,
        const ...`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (function, line 110) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct,
        uint8_t *ss,
        const uint8_t...`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (function, line 136) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss,
        const uint8_t *ct,
        const u...`
- Depends on: `lb2/common/randombytes.h`, `lb2/mlkem/indcpa.h`, `lb2/mlkem/kem.h`, `lb2/mlkem/params.h`, `lb2/mlkem/symmetric.h`, `lb2/mlkem/verify.h`

## lb2/mlkem/kem.h
- Layer: utility
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand` (function, line 13) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair` (function, line 15) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand` (function, line 17) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc` (function, line 19) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);`
  - `PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec` (function, line 21) `int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);`
  - `PQCLEAN_MLKEM768_CLEAN_KEM_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_KEM_H`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES` (macro, line 6) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES` (macro, line 7) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES` (macro, line 8) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES` (macro, line 9) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES`
  - `PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME` (macro, line 11) `#define PQCLEAN_MLKEM768_CLEAN_CRYPTO_ALGNAME`
- Depends on: `lb2/mlkem/params.h`
- Imported by: `lb2/mlkem/kem.c`

## lb2/mlkem/ntt.c
- Doc: Code to generate PQCLEAN_MLKEM768_CLEAN_zetas and zetas_inv used in the number-theoretic transform:
- Layer: utility
- Language: c
- Symbols:
  - `init_ntt` (function, line 21) `void init_ntt()`
  - `fqmul` (function, line 68) `static int16_t fqmul(int16_t a, int16_t b)`
  - `PQCLEAN_MLKEM768_CLEAN_ntt` (function, line 80) `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256])`
  - `PQCLEAN_MLKEM768_CLEAN_invntt` (function, line 106) `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256])`
  - `PQCLEAN_MLKEM768_CLEAN_basemul` (function, line 140) `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t...`
  - `KYBER_ROOT_OF_UNITY` (macro, line 8) `#define KYBER_ROOT_OF_UNITY`
- Depends on: `lb2/mlkem/ntt.h`, `lb2/mlkem/params.h`, `lb2/mlkem/reduce.h`

## lb2/mlkem/ntt.h
- Layer: utility
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_ntt` (function, line 8) `void PQCLEAN_MLKEM768_CLEAN_ntt(int16_t r[256]);`
  - `PQCLEAN_MLKEM768_CLEAN_invntt` (function, line 10) `void PQCLEAN_MLKEM768_CLEAN_invntt(int16_t r[256]);`
  - `PQCLEAN_MLKEM768_CLEAN_basemul` (function, line 12) `void PQCLEAN_MLKEM768_CLEAN_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);`
  - `PQCLEAN_MLKEM768_CLEAN_zetas` (variable, line 6) `extern const int16_t PQCLEAN_MLKEM768_CLEAN_zetas[128];`
  - `PQCLEAN_MLKEM768_CLEAN_NTT_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_NTT_H`
- Depends on: `lb2/mlkem/params.h`
- Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/ntt.c`, `lb2/mlkem/poly.c`

## lb2/mlkem/params.h
- Doc: Don't change parameters below this line
- Layer: utility
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_PARAMS_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_PARAMS_H`
  - `KYBER_N` (macro, line 10) `#define KYBER_N`
  - `KYBER_Q` (macro, line 11) `#define KYBER_Q`
  - `KYBER_SYMBYTES` (macro, line 13) `#define KYBER_SYMBYTES`
  - `KYBER_SSBYTES` (macro, line 14) `#define KYBER_SSBYTES`
  - `KYBER_POLYBYTES` (macro, line 16) `#define KYBER_POLYBYTES`
  - `KYBER_POLYVECBYTES` (macro, line 17) `#define KYBER_POLYVECBYTES`
  - `KYBER_K` (macro, line 19) `#define KYBER_K`
  - `KYBER_ETA1` (macro, line 20) `#define KYBER_ETA1`
  - `KYBER_POLYCOMPRESSEDBYTES` (macro, line 21) `#define KYBER_POLYCOMPRESSEDBYTES`
  - `KYBER_POLYVECCOMPRESSEDBYTES` (macro, line 22) `#define KYBER_POLYVECCOMPRESSEDBYTES`
  - `KYBER_ETA2` (macro, line 24) `#define KYBER_ETA2`
  - `KYBER_INDCPA_MSGBYTES` (macro, line 26) `#define KYBER_INDCPA_MSGBYTES`
  - `KYBER_INDCPA_PUBLICKEYBYTES` (macro, line 27) `#define KYBER_INDCPA_PUBLICKEYBYTES`
  - `KYBER_INDCPA_SECRETKEYBYTES` (macro, line 28) `#define KYBER_INDCPA_SECRETKEYBYTES`
  - `KYBER_INDCPA_BYTES` (macro, line 29) `#define KYBER_INDCPA_BYTES`
  - `KYBER_PUBLICKEYBYTES` (macro, line 31) `#define KYBER_PUBLICKEYBYTES`
  - `KYBER_SECRETKEYBYTES` (macro, line 33) `#define KYBER_SECRETKEYBYTES`
  - `KYBER_CIPHERTEXTBYTES` (macro, line 34) `#define KYBER_CIPHERTEXTBYTES`
- Imported by: `lb2/mlkem/cbd.c`, `lb2/mlkem/cbd.h`, `lb2/mlkem/indcpa.c`, `lb2/mlkem/indcpa.h`, `lb2/mlkem/kem.c`, `lb2/mlkem/kem.h`, `lb2/mlkem/ntt.c`, `lb2/mlkem/ntt.h`, `lb2/mlkem/poly.c`, `lb2/mlkem/poly.h`, `lb2/mlkem/polyvec.c`, `lb2/mlkem/polyvec.h`, `lb2/mlkem/reduce.c`, `lb2/mlkem/reduce.h`, `lb2/mlkem/symmetric-shake.c`, `lb2/mlkem/symmetric.h`, `lb2/mlkem/verify.h`

## lb2/mlkem/poly.c
- Doc: PQCLEAN_MLKEM768_CLEAN_poly_compress: Name:        PQCLEAN_MLKEM768_CLEAN_poly_compress...
- Layer: utility
- Language: c
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_poly_compress` (function, line 19) `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_decompress` (function, line 57) `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES])`
  - `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` (function, line 76) `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` (function, line 102) `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES])`
  - `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` (function, line 118) `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES])`
  - `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` (function, line 137) `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` (function, line 169) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...`
  - `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` (function, line 187) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8...`
  - `PQCLEAN_MLKEM768_CLEAN_poly_ntt` (function, line 203) `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` (function, line 217) `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` (function, line 230) `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_tomont` (function, line 246) `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_reduce` (function, line 262) `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_add` (function, line 278) `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b)`
  - `PQCLEAN_MLKEM768_CLEAN_poly_sub` (function, line 294) `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b)`
- Depends on: `lb2/mlkem/cbd.h`, `lb2/mlkem/ntt.h`, `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`, `lb2/mlkem/reduce.h`, `lb2/mlkem/symmetric.h`, `lb2/mlkem/verify.h`

## lb2/mlkem/poly.h
- Doc: poly: Elements of R_q = Z_q[X]/(X^n + 1).
- Layer: utility
- Language: h
- Symbols:
  - `poly` (struct, line 10)
  - `PQCLEAN_MLKEM768_CLEAN_poly_compress` (function, line 14) `void PQCLEAN_MLKEM768_CLEAN_poly_compress(uint8_t r[KYBER_POLYCOMPRESSEDBYTES], const poly *a);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_decompress` (function, line 15) `void PQCLEAN_MLKEM768_CLEAN_poly_decompress(poly *r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES]);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_tobytes` (function, line 17) `void PQCLEAN_MLKEM768_CLEAN_poly_tobytes(uint8_t r[KYBER_POLYBYTES], const poly *a);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_frombytes` (function, line 18) `void PQCLEAN_MLKEM768_CLEAN_poly_frombytes(poly *r, const uint8_t a[KYBER_POLYBYTES]);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_frommsg` (function, line 20) `void PQCLEAN_MLKEM768_CLEAN_poly_frommsg(poly *r, const uint8_t msg[KYBER_INDCPA_MSGBYTES]);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_tomsg` (function, line 21) `void PQCLEAN_MLKEM768_CLEAN_poly_tomsg(uint8_t msg[KYBER_INDCPA_MSGBYTES], const poly *a);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1` (function, line 23) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta1(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2` (function, line 25) `void PQCLEAN_MLKEM768_CLEAN_poly_getnoise_eta2(poly *r, const uint8_t seed[KYBER_SYMBYTES], uint8_t nonce);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_ntt` (function, line 27) `void PQCLEAN_MLKEM768_CLEAN_poly_ntt(poly *r);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont` (function, line 28) `void PQCLEAN_MLKEM768_CLEAN_poly_invntt_tomont(poly *r);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery` (function, line 29) `void PQCLEAN_MLKEM768_CLEAN_poly_basemul_montgomery(poly *r, const poly *a, const poly *b);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_tomont` (function, line 30) `void PQCLEAN_MLKEM768_CLEAN_poly_tomont(poly *r);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_reduce` (function, line 32) `void PQCLEAN_MLKEM768_CLEAN_poly_reduce(poly *r);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_add` (function, line 34) `void PQCLEAN_MLKEM768_CLEAN_poly_add(poly *r, const poly *a, const poly *b);`
  - `PQCLEAN_MLKEM768_CLEAN_poly_sub` (function, line 35) `void PQCLEAN_MLKEM768_CLEAN_poly_sub(poly *r, const poly *a, const poly *b);`
  - `PQCLEAN_MLKEM768_CLEAN_POLY_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_POLY_H`
- Depends on: `lb2/mlkem/params.h`
- Imported by: `lb2/mlkem/cbd.h`, `lb2/mlkem/indcpa.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/polyvec.c`, `lb2/mlkem/polyvec.h`

## lb2/mlkem/polyvec.c
- Doc: PQCLEAN_MLKEM768_CLEAN_polyvec_compress: Name:        PQCLEAN_MLKEM768_CLEAN_polyvec_compress...
- Layer: utility
- Language: c
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` (function, line 15) `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyv...`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` (function, line 54) `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSE...`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` (function, line 82) `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a)`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` (function, line 99) `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES])`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` (function, line 113) `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r)`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` (function, line 128) `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r)`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` (function, line 145) `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyv...`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` (function, line 167) `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r)`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_add` (function, line 183) `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b)`
- Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`, `lb2/mlkem/polyvec.h`

## lb2/mlkem/polyvec.h
- Layer: utility
- Language: h
- Symbols:
  - `polyvec` (struct, line 7)
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_compress` (function, line 11) `void PQCLEAN_MLKEM768_CLEAN_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_decompress` (function, line 12) `void PQCLEAN_MLKEM768_CLEAN_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes` (function, line 14) `void PQCLEAN_MLKEM768_CLEAN_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes` (function, line 15) `void PQCLEAN_MLKEM768_CLEAN_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_ntt` (function, line 17) `void PQCLEAN_MLKEM768_CLEAN_polyvec_ntt(polyvec *r);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont` (function, line 18) `void PQCLEAN_MLKEM768_CLEAN_polyvec_invntt_tomont(polyvec *r);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery` (function, line 20) `void PQCLEAN_MLKEM768_CLEAN_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_reduce` (function, line 22) `void PQCLEAN_MLKEM768_CLEAN_polyvec_reduce(polyvec *r);`
  - `PQCLEAN_MLKEM768_CLEAN_polyvec_add` (function, line 24) `void PQCLEAN_MLKEM768_CLEAN_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);`
  - `PQCLEAN_MLKEM768_CLEAN_POLYVEC_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_POLYVEC_H`
- Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/poly.h`
- Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/indcpa.h`, `lb2/mlkem/polyvec.c`

## lb2/mlkem/reduce.c
- Doc: PQCLEAN_MLKEM768_CLEAN_montgomery_reduce: Name:        PQCLEAN_MLKEM768_CLEAN_montgomery_reduce...
- Layer: utility
- Language: c
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` (function, line 16) `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a)`
  - `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` (function, line 34) `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a)`
- Depends on: `lb2/mlkem/params.h`, `lb2/mlkem/reduce.h`

## lb2/mlkem/reduce.h
- Layer: utility
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_montgomery_reduce` (function, line 9) `int16_t PQCLEAN_MLKEM768_CLEAN_montgomery_reduce(int32_t a);`
  - `PQCLEAN_MLKEM768_CLEAN_barrett_reduce` (function, line 11) `int16_t PQCLEAN_MLKEM768_CLEAN_barrett_reduce(int16_t a);`
  - `PQCLEAN_MLKEM768_CLEAN_REDUCE_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_REDUCE_H`
  - `MONT` (macro, line 6) `#define MONT`
  - `QINV` (macro, line 7) `#define QINV`
- Depends on: `lb2/mlkem/params.h`
- Imported by: `lb2/mlkem/ntt.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/reduce.c`

## lb2/mlkem/symmetric-shake.c
- Doc: PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb: Name...
- Layer: utility
- Language: c
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` (function, line 18) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *state,
        const uint8_t seed[KY...`
  - `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` (function, line 42) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYB...`
  - `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` (function, line 62) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KY...`
- Depends on: `lb2/common/fips202.h`, `lb2/mlkem/params.h`, `lb2/mlkem/symmetric.h`

## lb2/mlkem/symmetric.h
- Doc: xof_state: ifndef PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H...
- Layer: utility
- Language: h
- Symbols:
  - `xof_state` (type_alias, line 7) `typedef shake128ctx xof_state;`
  - `PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb` (function, line 11) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake128_absorb(xof_state *s, const uint8_t seed[KYBER_SYMBYTES], uint8_t x...`
  - `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf` (function, line 16) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_prf(uint8_t *out, size_t outlen, const uint8_t key[KYBER_SYMBYTES]...`
  - `PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf` (function, line 18) `void PQCLEAN_MLKEM768_CLEAN_kyber_shake256_rkprf(uint8_t out[KYBER_SSBYTES], const uint8_t key[KYBER_SYMBYTES]...`
  - `PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_SYMMETRIC_H`
  - `XOF_BLOCKBYTES` (macro, line 20) `#define XOF_BLOCKBYTES`
  - `hash_h` (macro, line 22) `#define hash_h(OUT, IN, INBYTES)`
  - `hash_g` (macro, line 23) `#define hash_g(OUT, IN, INBYTES)`
  - `xof_absorb` (macro, line 24) `#define xof_absorb(STATE, SEED, X, Y)`
  - `xof_squeezeblocks` (macro, line 25) `#define xof_squeezeblocks(OUT, OUTBLOCKS, STATE)`
  - `xof_ctx_release` (macro, line 26) `#define xof_ctx_release(STATE)`
  - `prf` (macro, line 27) `#define prf(OUT, OUTBYTES, KEY, NONCE)`
  - `rkprf` (macro, line 28) `#define rkprf(OUT, KEY, INPUT)`
- Depends on: `lb2/common/fips202.h`, `lb2/mlkem/params.h`
- Imported by: `lb2/mlkem/indcpa.c`, `lb2/mlkem/kem.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/symmetric-shake.c`

## lb2/mlkem/verify.c
- Doc: PQCLEAN_MLKEM768_CLEAN_verify: Name:        PQCLEAN_MLKEM768_CLEAN_verify  Description: Compare...
- Layer: utility
- Language: c
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_verify` (function, line 17) `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len)`
  - `PQCLEAN_MLKEM768_CLEAN_cmov` (function, line 41) `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)`
  - `PQCLEAN_MLKEM768_CLEAN_cmov_int16` (function, line 64) `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b)`
- Depends on: `lb2/common/compat.h`, `lb2/mlkem/verify.h`

## lb2/mlkem/verify.h
- Layer: utility
- Language: h
- Symbols:
  - `PQCLEAN_MLKEM768_CLEAN_verify` (function, line 7) `int PQCLEAN_MLKEM768_CLEAN_verify(const uint8_t *a, const uint8_t *b, size_t len);`
  - `PQCLEAN_MLKEM768_CLEAN_cmov` (function, line 9) `void PQCLEAN_MLKEM768_CLEAN_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);`
  - `PQCLEAN_MLKEM768_CLEAN_cmov_int16` (function, line 11) `void PQCLEAN_MLKEM768_CLEAN_cmov_int16(int16_t *r, int16_t v, uint16_t b);`
  - `PQCLEAN_MLKEM768_CLEAN_VERIFY_H` (macro, line 2) `#define PQCLEAN_MLKEM768_CLEAN_VERIFY_H`
- Depends on: `lb2/mlkem/params.h`
- Imported by: `lb2/mlkem/kem.c`, `lb2/mlkem/poly.c`, `lb2/mlkem/verify.c`
