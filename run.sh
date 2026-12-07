#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "==> [1/3] Gerando binarios Ring-3 reais (ELF64, PE32+, Mach-O 64-bit)..."
cargo run --quiet -p trios-payloads

echo "==> [2/3] Compilando microkernel bare-metal TriOS (x86_64-unknown-none)..."
(cd crates/trios-kernel && cargo build --release --quiet)

echo "==> [3/3] Compilando e iniciando TriOS KVM Hypervisor..."
exec cargo run --release --quiet -p trios-vmm -- "$@"
