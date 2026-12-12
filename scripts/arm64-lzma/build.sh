#!/usr/bin/env bash
# Build a private Apple Silicon experiment. The normal Cargo workspace,
# registry sources, lockfile and release artifacts are left alone.
# Run from anywhere with scripts/arm64-lzma/build.sh.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
experiment=$root/scripts/arm64-lzma
if [[ $(rustc -vV | awk '/^host:/{print $2}') != aarch64-apple-darwin ]]; then
    echo "Use a native Apple Silicon Rust toolchain for this experiment." >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
decoder=$(cargo metadata --locked --format-version 1 --filter-platform aarch64-apple-darwin |
    python3 -c '
import json, pathlib, sys
paths = [p["manifest_path"] for p in json.load(sys.stdin)["packages"]
         if p["name"] == "lzma-turbo" and p["version"] == "0.12.2"]
if len(paths) != 1:
    sys.exit("This experiment requires lzma-turbo 0.12.2")
print(pathlib.Path(paths[0]).parent)')
cp -R "$decoder" "$work/decoder"
(
    cd "$work/decoder"
    asm=src/lzma/decode_opt/lzma_dec_opt_aarch64.S
    echo "932891d784e555796de1ba753698df8fccd9cd2d169e01051ae581db89676b53  $asm" | shasum -a 256 -c -
    echo "e5220d0886751cc5d203a37008cb60d765f117d55aa9f0b7a2c75cfd26450b4b  src/lzma/decode_opt/mod.rs" | shasum -a 256 -c -
    patch -p1 < "$experiment/decoder.patch"
)
cp -R Cargo.toml Cargo.lock assets src tests "$work/"
cp "$experiment/differential.rs" "$work/tests/"
cd "$work"
cat >> Cargo.toml <<'TOML'

[patch.crates-io]
lzma-turbo = { path = "decoder" }
TOML
# Only the scratch lockfile changes, to select the patched path dependency.
export CARGO_TARGET_DIR="$work/target"
export CARGO_BUILD_TARGET=aarch64-apple-darwin
cargo build --offline --release
cargo test --locked --offline --test differential --release
mkdir -p "$root/target/arm64-lzma"
cp "$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/release/xaea" "$root/target/arm64-lzma/xaea"
echo "Built $root/target/arm64-lzma/xaea"
