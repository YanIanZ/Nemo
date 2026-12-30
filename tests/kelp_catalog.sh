#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
kelp=$(cd "$1" && pwd)
temp=$(mktemp -d /tmp/nemo-reef.XXXXXXXX)
trap 'rm -rf "$temp"' EXIT
mkdir "$temp/src"
cp tools/kelp/main.rs "$temp/src/"
cat > "$temp/Cargo.toml" <<TOML
[package]
name = "nemo-reef-qa"
version = "0.0.0"
edition = "2021"
publish = false
[dependencies]
nemo = {path="$PWD"}
kelp-server = {path="$kelp"}
TOML
grep -E '^(comfort|tokio) = ' "$kelp/Cargo.toml" >> "$temp/Cargo.toml"
cp "$kelp/Cargo.lock" "$temp/"
cli="$2/nemo-registry"
pk=$("$cli" keygen "$temp/secret")
id=$("$cli" publish "$temp/registry" "$temp/secret" examples/catalog.json)
cargo run --manifest-path "$temp/Cargo.toml" --offline --quiet -- "$temp/registry" "$pk" "$id"
