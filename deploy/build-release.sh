#!/bin/bash
# Builds dist/officeadminstarter.tar.gz for the Proxmox host. Works on Linux, and on Windows in Git Bash.
# Needs Rust, plus Zig and cargo-zigbuild:  pip install ziglang cargo-zigbuild
set -euo pipefail
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
[ -f .tools/env.sh ] && . .tools/env.sh
rustup target add $target
(cd server && cargo-zigbuild zigbuild --release --locked --target $target)
rm -rf dist/officeadminstarter
mkdir -p dist/officeadminstarter
cp server/target/$target/release/officeadminstarter-server deploy/officeadminstarter.service deploy/install.sh deploy/proxmox.sh dist/officeadminstarter/
tar -C dist -czf dist/officeadminstarter.tar.gz officeadminstarter
(cd dist && sha256sum officeadminstarter.tar.gz | tee officeadminstarter.tar.gz.sha256)
