#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR/x86_64/stager.asm"
INC_DIR="$SCRIPT_DIR/x86_64"
OBJ="$SCRIPT_DIR/stager.o"
BIN="$SCRIPT_DIR/stager.bin"
HEADER="$SCRIPT_DIR/stager_blob.h"

echo "[stager] Assembling $SRC..."
nasm -f elf64 -i "$INC_DIR/" "$SRC" -o "$OBJ"

echo "[stager] Extracting raw bytes from .text section..."
objcopy -O binary --only-section=.text "$OBJ" "$BIN"

SIZE=$(stat -c%s "$BIN")
NULLS=$(xxd -c1 -p "$BIN" | awk '/^00$/{c++} END{print c+0}')

echo "[stager] Size: $SIZE bytes"
echo "[stager] Null bytes: $NULLS"

if [ "$NULLS" -ne 0 ]; then
    echo "[stager] ERROR: shellcode contains null bytes!" >&2
    xxd "$BIN" >&2
    exit 1
fi

echo "[stager] Generating $HEADER..."
{
        echo "#ifndef APN_STAGER_BLOB_H"
    echo "#define APN_STAGER_BLOB_H"
    echo
    echo "#include <stddef.h>"
    echo
    echo "static const unsigned char apn_stager_blob[] = {"
    xxd -i < "$BIN" | sed 's/^/    /'
    echo "};"
    echo
    echo "static const size_t apn_stager_blob_len = $SIZE;"
    echo
    echo "#endif"
} > "$HEADER"

echo "[stager] OK"
echo "  raw blob: $BIN"
echo "  C header: $HEADER"
