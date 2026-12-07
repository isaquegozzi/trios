#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gcc -ffreestanding -fno-builtin -nostdlib -static -fno-pie -no-pie -O2 \
    "$DIR/hello_c.c" -o "$DIR/hello_c.elf"
echo "Compilado: $DIR/hello_c.elf"
