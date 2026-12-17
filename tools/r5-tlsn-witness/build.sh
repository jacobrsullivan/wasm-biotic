#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
build_dir="${R5_TLSN_BUILD_DIR:-${TMPDIR:-/tmp}/wasm-biotic-r5-tlsn-witness}"

mkdir -p "$build_dir/src"
cp "$script_dir/Cargo.toml.pinned" "$build_dir/Cargo.toml"
cp "$script_dir/src/main.rs" "$build_dir/src/main.rs"
if [[ -f "$script_dir/Cargo.lock.pinned" ]]; then
  cp "$script_dir/Cargo.lock.pinned" "$build_dir/Cargo.lock"
  cargo build --locked --release --manifest-path "$build_dir/Cargo.toml"
else
  cargo build --release --manifest-path "$build_dir/Cargo.toml"
  cp "$build_dir/Cargo.lock" "$script_dir/Cargo.lock.pinned"
fi

echo "r5_tlsn_witness_bin=$build_dir/target/release/wasm-biotic-r5-tlsn-witness"
