# Implant staging and runtime configuration

This repository has two generated artifacts: `gen_beacon.sh` writes the
full `beacon.c` source and a first-stage `stub.c`, and `make windows`
compiles `beacon.exe`. Both generated files embed operational values, so
never commit them with real credentials.

## Build

```sh
./gen_beacon.sh
make windows
```

`make windows` compiles `beacon.c`, `aes.c`, `cJSON.c` and `COFFLoader.o`
into `beacon.exe` with the mingw-w64 toolchain and the WinHTTP, WinTLS
and NTAPI libraries. `make upx` packs the result; `make clean` removes
build outputs. The previous output name `hellbird.exe` is no longer
used.

## First-stage staging

`gen_beacon.sh` generates a stub with:

- `C2_URL` = `http://<c2-host>:${STAGE_PORT:-80}/s/beacon.enc`
- `XOR_KEY` = `0x33`
- a 10 MiB maximum payload size

`STAGE_PORT` selects the staging listener port on the C2. The LazyOwn C2
serves `/s/beacon.enc` with the XOR-obfuscated implant; the stub fetches
it, decodes it in memory and hands execution to the beacon.

## Runtime configuration fetch

`load_lazyconf()` asks the C2 for the current implant configuration over
WinHTTP. The request carries `Authorization: Basic <base64(C2_USER:C2_PASS)>`
built from the credentials embedded at generation time. The response
populates `lazyconf` fields including `rhost`, `ports`,
`reverse_shell_port`, `debug_implant` and the malleable route before
the main loop starts.

Failures are retried; the beacon does not fall back to a different
credential pair. Never print, log or commit the generated credentials:
commit `e6bf199` added ignore rules for build artifacts that contain
baked secrets, and commit `6aa4957` scrubbed the default password from
tracked files.

## Sandbox check

`anti_analysis()` still rejects VMware, VirtualBox and Xen BIOS markers.
QEMU was removed from that list because the WinBox lab runs on QEMU/KVM
by design; see [RECENT_CHANGES.md](RECENT_CHANGES.md).

Related: [DESKTOP_VNC.md](DESKTOP_VNC.md).
