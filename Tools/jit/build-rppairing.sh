#!/bin/zsh
# Build libhusk_rppairing.a (Husk's on-device RemotePairing host, GPL-2.0-or-later)
# for the current Xcode target. On failure a stub keeps KAGURA linkable.
set -u
ROOT="${0:A:h}"
REPO="${ROOT:A:h:h}"
DEST="$ROOT/third_party/Husk"
PIN="afe83d4"
OUT_DIR="${BUILT_PRODUCTS_DIR:-$ROOT/build/ios}"
OUT="$OUT_DIR/libhusk_rppairing.a"
mkdir -p "$OUT_DIR"

stub() {
    echo "rppairing: $1; building stub" >&2
    local cc=(xcrun --sdk "${PLATFORM_NAME:-iphoneos}" clang)
    "${cc[@]}" -arch "${ARCHS%% *}" -mios-version-min="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}" \
        -isysroot "${SDKROOT:-$(xcrun --sdk "${PLATFORM_NAME:-iphoneos}" --show-sdk-path)}" \
        -I"$REPO/Sources/JIT" -c "$ROOT/rppairing-stub.c" -o "$OUT_DIR/rppairing-stub.o" >/dev/null 2>&1 || return 1
    /usr/bin/libtool -static -o "$OUT" "$OUT_DIR/rppairing-stub.o" >/dev/null 2>&1 || return 1
    return 0
}

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
if [ ! -d "$DEST/src/rppairing-ios" ]; then
    mkdir -p "$ROOT/third_party"
    git clone https://github.com/Leviidev/Husk.git "$DEST" >/dev/null 2>&1 || { stub "Husk fetch failed"; exit $?; }
    git -C "$DEST" checkout --detach "$PIN" >/dev/null 2>&1 || { stub "Husk checkout failed"; exit $?; }
fi
IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}" \
CARGO_TARGET_DIR="$DEST/target" \
cargo build --release --locked --target aarch64-apple-ios \
    --manifest-path "$DEST/src/rppairing-ios/Cargo.toml" >"$OUT_DIR/rppairing-build.log" 2>&1 || {
    tail -20 "$OUT_DIR/rppairing-build.log" >&2
    stub "cargo build failed"
    exit $?
}
cp "$DEST/target/aarch64-apple-ios/release/libhusk_rppairing.a" "$OUT" || { stub "copy failed"; exit $?; }
echo "rppairing: built $OUT"
