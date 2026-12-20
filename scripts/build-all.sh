#!/usr/bin/env bash
# Builds every artifact of cavchat-p2p from the current commit:
#
#   $CCP_DIST/<short-commit>/
#     darwin-arm64/cavchat-p2p          aarch64-apple-darwin
#     darwin-x64/cavchat-p2p            x86_64-apple-darwin
#     linux-x64/cavchat-p2p             x86_64-unknown-linux-musl (static)
#     linux-arm64/cavchat-p2p           aarch64-unknown-linux-musl (static)
#     windows-x64/cavchat-p2p.exe       x86_64-pc-windows-gnu
#     mobile/android/{arm64-v8a,armeabi-v7a,x86_64}/libccp_ffi.so   (with JNI)
#     mobile/ios/{ios-arm64,ios-simulator-arm64}/libccp_ffi.a       (pre-linked)
#     mobile/include/ccp.h
#     SHA256SUMS
#
# The desktop directory names are the ones CavCode's release uses for
# cavs-mesh, so both sidecars ship the same way. The macOS sidecars are
# signed (ad hoc, hardened runtime, identifier cavchat-p2p) before
# SHA256SUMS is written, so the hashes are those of what CavCode ships.
#
#   CCP_DIST          default /Volumes/Data/cavcode-dist/p2p
#   CCP_SKIP          comma list of: desktop, android, ios, smoke
#   ANDROID_NDK_HOME  default ~/Library/Android/sdk/ndk/30.0.15729638
#   CCP_ANDROID_API   default 24
#   IPHONEOS_DEPLOYMENT_TARGET  default 15.0
#   MACOSX_DEPLOYMENT_TARGET    default 11.0
#
# Needs: rustup targets for all of the above, cargo-zigbuild and zig (Linux,
# Windows), cargo-ndk and an NDK (Android), Xcode and llvm-objcopy (iOS),
# cbindgen (header; the committed one is used without it).
#
# iOS: the app may link other Rust static libraries. Two of them in one
# binary collide (rust_eh_personality, std symbols), so libccp_ffi.a is
# pre-linked into one object with `ld -r` keeping only `_ccp_*` global and
# `_rust_eh_personality` weak. See docs/ENGINE_API.md, "iOS linking".
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CCP_SKIP="${CCP_SKIP:-}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/30.0.15729638}"
ANDROID_API="${CCP_ANDROID_API:-24}"
IOS_MIN="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
HEADER="$ROOT/crates/ccp-ffi/include/ccp.h"

COMMIT="$(git rev-parse --short=7 HEAD)"
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  COMMIT="$COMMIT-dirty"
fi
OUT="${CCP_DIST:-/Volumes/Data/cavcode-dist/p2p}/$COMMIT"

skip() { [[ ",$CCP_SKIP," == *",$1,"* ]]; }

# The macOS sidecars are signed here, before SHA256SUMS: ad hoc, with the
# hardened runtime, no entitlements and a fixed identifier. The fixed
# identifier makes the signature deterministic, so signing again (CavCode's
# release does, with the same command) leaves the bytes and the hash
# CavCode pins unchanged. Without it every signing gives a new hash.
sign_darwin() {
  codesign --force --sign - --options runtime --identifier cavchat-p2p "$1"
  codesign --verify --strict "$1"
}
step() { printf '\n==> %s\n' "$*"; }

mkdir -p "$OUT"
echo "output: $OUT"

step "C header"
if command -v cbindgen >/dev/null 2>&1; then
  cbindgen --quiet --config crates/ccp-ffi/cbindgen.toml --crate ccp-ffi --output "$HEADER" crates/ccp-ffi
  git diff --quiet -- "$HEADER" || echo "warning: $HEADER changed; commit it" >&2
else
  echo "cbindgen is not installed; using the committed $HEADER (cargo install cbindgen)"
fi

if ! skip desktop; then
  for spec in "aarch64-apple-darwin:darwin-arm64:cargo build" \
              "x86_64-apple-darwin:darwin-x64:cargo build" \
              "x86_64-unknown-linux-musl:linux-x64:cargo zigbuild" \
              "aarch64-unknown-linux-musl:linux-arm64:cargo zigbuild" \
              "x86_64-pc-windows-gnu:windows-x64:cargo zigbuild"; do
    IFS=: read -r target dir cmd <<<"$spec"
    step "sidecar $dir ($target)"
    $cmd --locked --release -p ccp-sidecar --target "$target"
    exe=cavchat-p2p
    [[ "$target" == *windows* ]] && exe=cavchat-p2p.exe
    mkdir -p "$OUT/$dir"
    cp "target/$target/release/$exe" "$OUT/$dir/$exe"
    if [[ "$dir" == darwin-* ]]; then sign_darwin "$OUT/$dir/$exe"; fi
    ls -l "$OUT/$dir/$exe"
  done
  host_bin="$OUT/darwin-$( [[ "$(uname -m)" == arm64 ]] && echo arm64 || echo x64 )/cavchat-p2p"
  [[ "$(uname -s)" == Darwin ]] && "$host_bin" --version
fi

if ! skip smoke && [[ "$(uname -s)" == Darwin ]]; then
  step "C smoke test against the static library"
  host_target="$( [[ "$(uname -m)" == arm64 ]] && echo aarch64-apple-darwin || echo x86_64-apple-darwin )"
  cargo build --locked --release -p ccp-ffi --target "$host_target"
  mkdir -p target/ccp-smoke
  cc -I crates/ccp-ffi/include crates/ccp-ffi/tests/c/smoke.c "target/$host_target/release/libccp_ffi.a" \
    -framework CoreFoundation -framework Security -framework SystemConfiguration \
    -o target/ccp-smoke/smoke
  target/ccp-smoke/smoke
fi

if ! skip android; then
  step "android (arm64-v8a, armeabi-v7a, x86_64)"
  JNI_DIR="$OUT/mobile/android"
  mkdir -p "$JNI_DIR"
  cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -P "$ANDROID_API" -o "$JNI_DIR" \
    build --locked -p ccp-ffi --release --features jni
  # cargo-ndk also copies dependency cdylibs libccp_ffi.so does not need.
  find "$JNI_DIR" -name '*.so' ! -name 'libccp_ffi.so' -delete
  ls -l "$JNI_DIR"/*/libccp_ffi.so
fi

if ! skip ios; then
  step "ios (aarch64-apple-ios, aarch64-apple-ios-sim)"
  IOS_DIR="$OUT/mobile/ios"
  WORK="$ROOT/target/ccp-ios"
  mkdir -p "$WORK"
  # _rust_eh_personality stays global but weak: with another Rust static
  # library in the app only one personality routine is used. With two, plus
  # ObjC's and C++'s, ld fails with "Too many personality routines for
  # compact unwind".
  printf '_ccp_*\n_rust_eh_personality\n' > "$WORK/exported.txt"
  OBJCOPY="${LLVM_OBJCOPY:-$(command -v llvm-objcopy || ls /opt/homebrew/opt/llvm*/bin/llvm-objcopy 2>/dev/null | head -1)}"
  [[ -x "$OBJCOPY" ]] || { echo "llvm-objcopy is needed (brew install llvm) or set LLVM_OBJCOPY" >&2; exit 1; }
  for spec in "aarch64-apple-ios:ios-arm64:iphoneos:arm64-apple-ios$IOS_MIN" \
              "aarch64-apple-ios-sim:ios-simulator-arm64:iphonesimulator:arm64-apple-ios$IOS_MIN-simulator"; do
    IFS=: read -r target dir sdk triple <<<"$spec"
    IPHONEOS_DEPLOYMENT_TARGET="$IOS_MIN" cargo build --locked -p ccp-ffi --release --target "$target"
    # Pre-link: one object with only _ccp_* global (-x drops local names).
    xcrun --sdk "$sdk" clang -target "$triple" -r -nostdlib \
      -Wl,-all_load "target/$target/release/libccp_ffi.a" \
      -Wl,-exported_symbols_list,"$WORK/exported.txt" -Wl,-x \
      -o "$WORK/ccp-$dir.o" 2> >(grep -v 'ld: warning' >&2 || true)
    "$OBJCOPY" --weaken-symbol=_rust_eh_personality "$WORK/ccp-$dir.o"
    mkdir -p "$IOS_DIR/$dir"
    rm -f "$IOS_DIR/$dir/libccp_ffi.a"
    xcrun libtool -static -o "$IOS_DIR/$dir/libccp_ffi.a" "$WORK/ccp-$dir.o"
    globals="$(nm -gU "$IOS_DIR/$dir/libccp_ffi.a" | awk 'NF==3 {print $3}' | grep -v -e '^_ccp_' -e '^_rust_eh_personality$' || true)"
    if [[ -n "$globals" ]]; then
      echo "unexpected global symbols in $dir:" >&2; echo "$globals" >&2; exit 1
    fi
  done
  ls -l "$IOS_DIR"/*/libccp_ffi.a
fi

mkdir -p "$OUT/mobile/include"
cp "$HEADER" "$OUT/mobile/include/ccp.h"

step "SHA256SUMS"
(
  cd "$OUT"
  find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS
  cat SHA256SUMS
)

step "done: $OUT"
