#!/bin/zsh
# Build libKGDarwinJIT.a for the current Xcode target.
#
# Henge is fetched at a pinned GPL-2.0-or-later commit rather than vendored.
# If the fetch or compile fails, a stub library is produced so the normal
# KAGURA build still links; the probe then reports "unavailable".
set -u
ROOT="${0:A:h}"
REPO="${ROOT:A:h:h}"
DEST="$ROOT/third_party/Henge"
OUT_DIR="${BUILT_PRODUCTS_DIR:-$ROOT/build/ios}"
OUT="$OUT_DIR/libKGDarwinJIT.a"
mkdir -p "$OUT_DIR"

fail_stub() {
    echo "KGDarwinJIT: $1; building stub" >&2
    local stub="$OUT_DIR/kgdarwinjit-stub.c"
    cat > "$stub" <<'EOF'
#include <errno.h>
#include <stddef.h>
int KGDarwinJITProbeRun(void) { return -1; }
int KGDarwinJITRunCommand(const char *path, int argc, char *const argv[], int *status) {
    (void)path; (void)argc; (void)argv; (void)status;
    errno = ENOTSUP;
    return -1;
}
int KGDarwinJITRunCommandWithFDs(const char *path, int argc, char *const argv[],
                                 const int *fds, size_t count, int *status) {
    (void)fds; (void)count;
    return KGDarwinJITRunCommand(path, argc, argv, status);
}
EOF
    local cc=(xcrun --sdk "${PLATFORM_NAME:-iphoneos}" clang)
    "${cc[@]}" -arch "${ARCHS%% *}" -mios-version-min="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}" \
        -isysroot "${SDKROOT:-$(xcrun --sdk "${PLATFORM_NAME:-iphoneos}" --show-sdk-path)}" \
        -c "$stub" -o "$OUT_DIR/kgdarwinjit-stub.o" >/dev/null 2>&1 || return 1
    /usr/bin/libtool -static -o "$OUT" "$OUT_DIR/kgdarwinjit-stub.o" >/dev/null 2>&1 || return 1
    return 0
}

if [ ! -f "$DEST/core/cpu.h" ]; then
    "$ROOT/fetch-henge.sh" >/dev/null 2>&1 || { fail_stub "Henge fetch failed"; exit $?; }
fi
if ! grep -q hv_user_svc_redirect "$DEST/core/exception.c" 2>/dev/null; then
    git -C "$DEST" checkout -- core/exception.c 2>/dev/null || true
    git -C "$DEST" apply "$ROOT/patches/henge-user-svc.patch" 2>/dev/null || {
        fail_stub "Henge patch failed"; exit $?;
    }
fi
if grep -q '^#define HV_MAX_RAM 8$' "$DEST/core/machine.h" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-max-ram.patch" 2>/dev/null || {
        fail_stub "Henge RAM patch failed"; exit $?;
    }
fi
if ! grep -q hv_run_nested "$DEST/core/dispatch.c" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-nested-run.patch" 2>/dev/null || {
        fail_stub "Henge nested-run patch failed"; exit $?;
    }
fi
if ! grep -q block_probe "$DEST/core/dispatch.c" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-block-probe.patch" 2>/dev/null || {
        fail_stub "Henge block-probe patch failed"; exit $?;
    }
fi
if ! grep -q TARGET_OS_OSX "$DEST/core/dispatch.c" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-ios-jit-protect.patch" 2>/dev/null || {
        fail_stub "Henge iOS JIT patch failed"; exit $?;
    }
fi
if ! grep -q hv_machine_release_ram "$DEST/core/machine.h" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-ram-recycle.patch" 2>/dev/null || {
        fail_stub "Henge RAM recycling patch failed"; exit $?;
    }
fi

# The appex and the app both run this phase; skip when nothing changed.
if [ -f "$OUT" ] && [ "$OUT" -nt "$ROOT/KGMachO.c" ] && \
   [ "$OUT" -nt "$ROOT/KGDarwinJITProbe.c" ] && [ "$OUT" -nt "$ROOT/KGThunk.S" ] && \
   [ "$OUT" -nt "$DEST/core/dispatch.c" ]; then
    echo "KGDarwinJIT: up to date $OUT"
    exit 0
fi

CC=(xcrun --sdk "${PLATFORM_NAME:-iphoneos}" clang)
ARCH="${ARCHS%% *}"; [ -n "$ARCH" ] || ARCH=arm64
SDK="${SDKROOT:-$(xcrun --sdk "${PLATFORM_NAME:-iphoneos}" --show-sdk-path)}"
DEPLOY="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
FLAGS=(-arch "$ARCH" -mios-version-min="$DEPLOY" -isysroot "$SDK" -std=c11 -O2
       -I"$DEST/core" -I"$DEST/host" -I"$DEST/devices" -I"$REPO/Sources/Runtime")

OBJ="$OUT_DIR/kgdarwinjit-obj"
rm -rf "$OBJ"; mkdir -p "$OBJ"
build_status=0
for source in \
    "$DEST/core/classify.c" "$DEST/core/operands.c" "$DEST/core/translate.c" \
    "$DEST/core/dispatch.c" "$DEST/core/mmu.c" "$DEST/core/memop.c" \
    "$DEST/core/exception.c" "$DEST/core/sysreg.c" "$DEST/core/machine.c" \
    "$DEST/host/jit_region.c" "$DEST/host/disk.c"; do
    name=$(basename "$source" .c)
    extra=()
    [ "$name" = "mmu" ] && extra=(-mgeneral-regs-only)
    "${CC[@]}" "${FLAGS[@]}" "${extra[@]}" -c "$source" -o "$OBJ/$name.o" 2>"$OBJ/$name.err" || {
        cat "$OBJ/$name.err" >&2; build_status=1; break;
    }
done
for source in "$DEST/host/enter.S" "$ROOT/guest.S" "$ROOT/brk_ios.S" "$ROOT/KGThunk.S"; do
    [ $build_status -eq 0 ] || break
    name=$(basename "$source" | sed 's/\.[^.]*$//')
    "${CC[@]}" -arch "$ARCH" -mios-version-min="$DEPLOY" -isysroot "$SDK" \
        -c "$source" -o "$OBJ/$name.o" 2>"$OBJ/$name.err" || {
        cat "$OBJ/$name.err" >&2; build_status=1; break;
    }
done
if [ $build_status -eq 0 ]; then
    "${CC[@]}" "${FLAGS[@]}" -c "$ROOT/KGMachO.c" -o "$OBJ/KGMachO.o" 2>"$OBJ/KGMachO.err" || {
        cat "$OBJ/KGMachO.err" >&2; build_status=1;
    }
    "${CC[@]}" "${FLAGS[@]}" -c "$ROOT/KGDarwinJITProbe.c" -o "$OBJ/probe.o" 2>"$OBJ/probe.err" || {
        cat "$OBJ/probe.err" >&2; build_status=1;
    }
fi
if [ $build_status -ne 0 ]; then
    fail_stub "compile failed"
    exit $?
fi
/usr/bin/libtool -static -o "$OUT" "$OBJ"/*.o >/dev/null 2>&1 || { fail_stub "libtool failed"; exit $?; }
echo "KGDarwinJIT: built $OUT"
