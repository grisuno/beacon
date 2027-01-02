```mermaid
graph LR
    bof_test["bof/test"]
    lb2_mlkem["lb2/mlkem"]
    root["root"]
    lb2_common["lb2/common"]
    bof_test -- "calls into" --> root
    lb2_mlkem -- "calls into" --> root
    lb2_mlkem -- "calls into" --> lb2_common
    root -- "calls into" --> bof_test
    lb2_common -- "depends on" --> lb2_mlkem
    click bof_test href "./bof_test.md" "Details"
    click root href "./root.md" "Details"
```

## Details

Static architecture map of 75 files (c, h, py, sh) in 4 components: bof/test, lb2/mlkem, root, lb2/common. Structure is extracted statically without LLM calls; component prose may be enriched locally.

### bof/test (1)

bof/test groups 26 files (c, h) around BEACON_H, datap, CALLBACK_OUTPUT, CALLBACK_ERROR, BEACON_H. SymbolHash: === Symbol table by hash ===

**Related Classes/Methods**:

- <a href="../bof/test/beacon.h#L21-L24">bof/test/beacon.h::BEACON_H</a>
- <a href="../bof/test/beacon.h#L25-L40">bof/test/beacon.h::datap</a>
- <a href="../bof/test/beacon.h">bof/test/beacon.h::CALLBACK_OUTPUT</a>
- <a href="../bof/test/beacon.h#L42-L44">bof/test/beacon.h::CALLBACK_ERROR</a>
- <a href="../beacon.h#L21-L24">beacon.h::BEACON_H</a>
- <a href="../beacon.h#L25-L40">beacon.h::datap</a>
- <a href="../beacon.h">beacon.h::CALLBACK_OUTPUT</a>
- <a href="../beacon.h#L42-L44">beacon.h::CALLBACK_ERROR</a>

### lb2/mlkem (2)

lb2/mlkem groups 18 files (c, h) around PQCLEAN_MLKEM768_CLEAN_PARAMS_H, KYBER_N, KYBER_Q, KYBER_SYMBYTES, KYBER_SSBYTES. This file serves to solve compatibility issues between different

**Related Classes/Methods**:

- <a href="../lb2/mlkem/params.h#L2-L9">lb2/mlkem/params.h::PQCLEAN_MLKEM768_CLEAN_PARAMS_H</a>
- <a href="../lb2/mlkem/params.h">lb2/mlkem/params.h::KYBER_N</a>
- <a href="../lb2/mlkem/params.h#L11-L12">lb2/mlkem/params.h::KYBER_Q</a>
- <a href="../lb2/mlkem/params.h">lb2/mlkem/params.h::KYBER_SYMBYTES</a>
- <a href="../lb2/mlkem/params.h#L14-L15">lb2/mlkem/params.h::KYBER_SSBYTES</a>
- <a href="../lb2/mlkem/params.h">lb2/mlkem/params.h::KYBER_POLYBYTES</a>
- <a href="../lb2/mlkem/params.h#L17-L18">lb2/mlkem/params.h::KYBER_POLYVECBYTES</a>
- <a href="../lb2/mlkem/params.h">lb2/mlkem/params.h::KYBER_K</a>

### root (3)

root groups 13 files (c, h) around PQCLEAN_RANDOMBYTES_H, randombytes, randombytes, _AES_H_, CBC. tiny-AES-c (https://github.com/kokke/tiny-AES-c)

**Related Classes/Methods**:

- <a href="../lb2/common/randombytes.h#L2-L19">lb2/common/randombytes.h::PQCLEAN_RANDOMBYTES_H</a>
- <a href="../lb2/common/randombytes.h">lb2/common/randombytes.h::randombytes</a>
- <a href="../lb2/common/randombytes.h#L21-L27">lb2/common/randombytes.h::randombytes</a>
- <a href="../aes.h#L2-L8">aes.h::_AES_H_</a>
- <a href="../aes.h#L9-L11">aes.h::CBC</a>
- <a href="../aes.h#L12-L14">aes.h::ECB</a>
- <a href="../aes.h#L15-L17">aes.h::CTR</a>
- <a href="../aes.h#L18-L19">aes.h::AES256</a>

### lb2/common (4)

lb2/common groups 4 files (c, h) around FIPS202_H, SHAKE128_RATE, SHAKE256_RATE, SHA3_256_RATE, SHA3_384_RATE. Based on the public domain implementation in

**Related Classes/Methods**:

- <a href="../lb2/common/fips202.h#L2-L6">lb2/common/fips202.h::FIPS202_H</a>
- <a href="../lb2/common/fips202.h">lb2/common/fips202.h::SHAKE128_RATE</a>
- <a href="../lb2/common/fips202.h">lb2/common/fips202.h::SHAKE256_RATE</a>
- <a href="../lb2/common/fips202.h">lb2/common/fips202.h::SHA3_256_RATE</a>
- <a href="../lb2/common/fips202.h">lb2/common/fips202.h::SHA3_384_RATE</a>
- <a href="../lb2/common/fips202.h#L11-L12">lb2/common/fips202.h::SHA3_512_RATE</a>
- <a href="../lb2/common/fips202.h">lb2/common/fips202.h::PQC_SHAKEINCCTX_BYTES</a>
- <a href="../lb2/common/fips202.h#L14-L16">lb2/common/fips202.h::PQC_SHAKECTX_BYTES</a>
