#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$ROOT/blister_loader.x64.o}"
CC="${CC:-x86_64-w64-mingw32-gcc}"

"$CC" -c -fPIC -O2 -fno-stack-protector -nostdlib -fno-builtin \
    -masm=intel -fno-asynchronous-unwind-tables \
    -I"$ROOT" "$ROOT/blister_loader.c" -o "$OUT"

echo "built $OUT"
