#!/bin/zsh
# Populate Resources/ProcursusBootstrap from a Procursus rootless bootstrap archive.
#
# KAGURA does not redistribute the bootstrap (it is ~170 MB and aggregates many
# separately licensed packages). Supply an archive you obtained yourself, or point
# BOOTSTRAP_URL at one.
#
#   ./Tools/fetch-bootstrap.sh /path/to/bootstrap.tar.zst
#   BOOTSTRAP_URL=https://host/bootstrap.tar.zst ./Tools/fetch-bootstrap.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST="$ROOT/Resources/ProcursusBootstrap"
SRC="${1:-}"
URL="${BOOTSTRAP_URL:-}"

if [ -z "$SRC" ] && [ -z "$URL" ]; then
    sed -n '2,10p' "$0" >&2
    exit 2
fi

if [ -x "$DEST/bin/sh" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "bootstrap already present at $DEST (set FORCE=1 to replace)"
    exit 0
fi

if [ -n "$URL" ]; then
    TMP=$(mktemp "${TMPDIR:-/tmp}/kagura-bootstrap.XXXXXX")
    trap 'rm -f "$TMP"' EXIT
    echo "downloading $URL"
    curl -fL --retry 3 -o "$TMP" "$URL"
    SRC="$TMP"
fi

[ -f "$SRC" ] || { echo "no such archive: $SRC" >&2; exit 1; }

mkdir -p "$DEST"
case "$SRC" in
    *.zst|*.tzst)
        tar --zstd -xf "$SRC" -C "$DEST" 2>/dev/null || zstd -dc "$SRC" | tar -xf - -C "$DEST"
        ;;
    *.xz|*.txz)
        tar -xJf "$SRC" -C "$DEST"
        ;;
    *.gz|*.tgz)
        tar -xzf "$SRC" -C "$DEST"
        ;;
    *)
        tar -xf "$SRC" -C "$DEST"
        ;;
esac

if [ ! -e "$DEST/usr/bin/apt" ] && [ ! -e "$DEST/bin/sh" ]; then
    echo "archive did not look like a rootless bootstrap (no usr/bin/apt or bin/sh)" >&2
    exit 1
fi

echo "bootstrap extracted into $DEST"
