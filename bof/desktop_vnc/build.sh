#!/bin/bash
# Build the desktop_vnc COFF BOF for the Windows beacon.
# The object resolves every API through the beacon IAT (COFFLoader3
# g_symbol_table) or dynamic LoadLibraryA/GetProcAddress, so no new
# static imports are introduced.
set -e
x86_64-w64-mingw32-gcc -c -fPIC -O2 -fno-stack-protector desktop_vnc.c -o desktop_vnc.x64.o
echo "built desktop_vnc.x64.o"
