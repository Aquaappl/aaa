#!/bin/zsh
# Fetch the pinned Henge source used by the Darwin user-mode harness.
# Henge is GPL-2.0-or-later; it is not vendored into this repository.
set -euo pipefail
ROOT="${0:A:h}"
PIN="b537dbb918c3220a1886cf25d1725ffa218f885e"
DEST="$ROOT/third_party/Henge"

mkdir -p "$ROOT/third_party"
if [ ! -d "$DEST/.git" ]; then
    git clone https://github.com/Leviidev/Henge.git "$DEST"
fi
git -C "$DEST" fetch origin "$PIN"
git -C "$DEST" checkout --detach "$PIN"
if ! grep -q hv_user_svc_redirect "$DEST/core/exception.c" 2>/dev/null; then
    git -C "$DEST" checkout -- core/exception.c 2>/dev/null || true
    git -C "$DEST" apply "$ROOT/patches/henge-user-svc.patch"
fi
if grep -q '^#define HV_MAX_RAM 8$' "$DEST/core/machine.h" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-max-ram.patch"
fi
if ! grep -q hv_run_nested "$DEST/core/dispatch.c" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-nested-run.patch"
fi
if ! grep -q block_probe "$DEST/core/dispatch.c" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-block-probe.patch"
fi
if ! grep -q hv_machine_release_ram "$DEST/core/machine.h" 2>/dev/null; then
    git -C "$DEST" apply "$ROOT/patches/henge-ios-jit-protect.patch"
    git -C "$DEST" apply "$ROOT/patches/henge-ram-recycle.patch"
fi
echo "Henge at $(git -C "$DEST" rev-parse HEAD) (EL0 SVC hook applied)"
