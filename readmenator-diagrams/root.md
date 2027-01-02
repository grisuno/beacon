# root

root groups 13 files (c, h) around PQCLEAN_RANDOMBYTES_H, randombytes, randombytes, _AES_H_, CBC. tiny-AES-c (https://github.com/kokke/tiny-AES-c)

```mermaid
graph LR
    lb2["lb2"]
    root["root"]
    lb2 -- "calls into" --> root
    root -- "depends on" --> lb2
```

## lb2 (3.1)

lb2 groups 7 files (c, h) around PQCLEAN_RANDOMBYTES_H, randombytes, randombytes, SHA2_H, PQC_SHA256CTX_BYTES. randombytes: Write `n` bytes of high quality random bytes to `buf`  define randombytes...

## root (3.2)

root groups 6 files (c, h) around _AES_H_, CBC, ECB, CTR, AES256. tiny-AES-c (https://github.com/kokke/tiny-AES-c)

**Files**:

- COFFLoader.h
- aes.c
- aes.h
- beacon.c
- cJSON.c
- cJSON.h
- lb2/common/randombytes.h
- lb2/common/sha2.c
- lb2/common/sha2.h
- lb2/lb2.c
- lb2/lb2.h
- lb2/mlkem/api.h
- lb2/randombytes_impl.c
