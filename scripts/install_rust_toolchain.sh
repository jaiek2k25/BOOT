#!/usr/bin/env bash
# Install a Rust toolchain WITHOUT rustup or crates.io.
#
# Why this exists: the reference build environment has no rustup, and both
# static.rust-lang.org and crates.io are unreachable from it. npm is reachable,
# and the @rustbin project publishes the upstream toolchain components as npm
# tarballs. This script assembles a working sysroot from those.
#
# It is for environments where rustup cannot run. Prefer rustup everywhere else:
# this pins components by npm package version, and npm is not a package manager
# for compilers.
#
#   ./scripts/install_rust_toolchain.sh              # to /tmp/rust
#   PREFIX=~/.local/rust ./scripts/install_rust_toolchain.sh
#
# Then:  export PATH=$PREFIX/bin:$PATH
#
# WHAT THIS DOES NOT PROVIDE
#   crates. Only the standard library is installed, so the verified core
#   (executor/, zero dependencies) builds and tests fine, but anything needing a
#   third-party crate - pyo3 included - cannot be built. That is why the PyO3
#   binding remains uncompiled while the executor core is verified.

set -euo pipefail

VERSION="${VERSION:-1.88.0}"
TARGET="${TARGET:-x86_64-unknown-linux-gnu}"
PREFIX="${PREFIX:-/tmp/rust}"
WORK="${WORK:-/tmp/rust-dl}"

log() { printf '  %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v npm >/dev/null || die "npm is required (it is the only reachable source here)"
command -v tar >/dev/null || die "tar is required"

mkdir -p "$WORK" "$PREFIX"
cd "$WORK"

fetch() {  # fetch <npm-spec> <label>
  local spec="$1" label="$2"
  log "$label: npm pack $spec"
  rm -f ./*.tgz
  npm pack "$spec" >/dev/null 2>&1 || die "npm pack failed for $spec"
  local tgz
  tgz="$(ls -1 ./*.tgz | head -1)"
  tar -xzf "$tgz"
}

log "Rust ${VERSION} for ${TARGET} -> ${PREFIX}"

# 1. rustc, rustdoc, driver and LLVM shared libraries.
fetch "@rustbin/rustc-${VERSION}-${TARGET}" "compiler"
cp -R package/rustc/. "$PREFIX/"
rm -rf package

# 2. The standard library. Without this every build fails with
#    E0463 "can't find crate for std".
fetch "@rustbin/rust-std-${VERSION}-${TARGET}" "std"
STD_LIB="package/rust-std-${TARGET}/lib/rustlib/${TARGET}/lib"
[ -d "$STD_LIB" ] || die "unexpected rust-std layout: no $STD_LIB"
mkdir -p "$PREFIX/lib/rustlib/${TARGET}"
cp -R "$STD_LIB" "$PREFIX/lib/rustlib/${TARGET}/"
rm -rf package

# 3. cargo.
fetch "@rustbin/cargo-${VERSION}-${TARGET}" "cargo"
if [ -d package/cargo ]; then
  cp -R package/cargo/. "$PREFIX/"
else
  die "unexpected cargo package layout"
fi
rm -rf package

chmod +x "$PREFIX"/bin/* 2>/dev/null || true

export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib:${LD_LIBRARY_PATH:-}"

log "rustc: $(rustc --version)"
log "cargo: $(cargo --version)"
log ""
log "std library objects: $(ls "$PREFIX/lib/rustlib/${TARGET}/lib" | wc -l)"
log ""
log "Add to your environment:"
log "  export PATH=$PREFIX/bin:\$PATH"
log "  export LD_LIBRARY_PATH=$PREFIX/lib:\${LD_LIBRARY_PATH:-}"
log ""
log "Then: cd executor && cargo test"
