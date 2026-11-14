#!/bin/sh
# Verify that the JIT's apt-key shim selects the same trust store as apt's own
# apt-config for the same configuration file. Both absolute values and apt's
# own relative form (Dir / Dir::Etc expansion) are covered, because apt hands
# its child processes a generated configuration that uses relative paths.
#
# KAGURA_GUEST_ROOT must name a prepared guest test root (see docs/darwin-jit-p0.md)
# that contains Procursus apt-config and its dependencies.
set -eu
: "${KAGURA_GUEST_ROOT:?Set KAGURA_GUEST_ROOT to a prepared guest test root}"
treeroot=$KAGURA_GUEST_ROOT
harness=Tools/darwin-jit/build/macho_harness
fakegpgv=Tools/darwin-jit/build/test_fake_gpgv.macho
aptkeytest=Tools/darwin-jit/build/test_apt_key.macho
test -x "$harness" || { echo "missing $harness (run make -C Tools/darwin-jit macho)" >&2; exit 1; }
test -x "$treeroot/usr/bin/apt-config" || { echo "missing apt-config in $treeroot" >&2; exit 1; }
test -f "$fakegpgv" && test -f "$aptkeytest" || { echo "missing JIT test binaries" >&2; exit 1; }

base=$(mktemp -d "${TMPDIR:-/tmp}/kagura-apt-config.XXXXXXXX")
relative_config="$treeroot/tmp/kagura-relative.conf"
cleanup() { rm -rf "$base"; rm -f "$relative_config"; }
trap cleanup EXIT

# ask apt itself for the effective paths of the same configuration.
apt_paths() {
    KAGURA_GUEST_ROOT="$treeroot" KAGURA_GUEST_FORK=inprocess APT_CONFIG="$1" "$harness" \
        "$treeroot/usr/bin/apt-config" \
        shell TRUST Dir::Etc::trusted/f PARTS Dir::Etc::trustedparts/d 2>&1
}

# run the shim and collect the keyrings it handed to gpgv.
shim_keyrings() {
    root=$1
    config=$2
    rm -f "$root/gpgv-args.txt"
    KAGURA_FAKE_GPGV_ARGS=/var/jb/gpgv-args.txt APT_CONFIG="$config" \
        KAGURA_GUEST_ROOT="$root" KAGURA_GUEST_FORK=inprocess KAGURA_JIT_APT_KEY_SHIM=1 \
        "$harness" "$aptkeytest" o > "$base/shim.txt" 2>&1
    grep -F 'run status=0 halted=1' "$base/shim.txt" > /dev/null
    grep -F 'apt-key oracle ok' "$base/shim.txt" > /dev/null
    test -f "$root/gpgv-args.txt" || { echo "shim did not invoke gpgv" >&2; exit 1; }
    awk 'previous == "--keyring" { print } { previous = $0 }' "$root/gpgv-args.txt"
}

compare() {
    name=$1
    trusted=$2
    parts=$3
    selected=$4
    printf '%s\n%s\n' "$trusted" "$parts" > "$base/expected.txt"
    printf '%s\n' "$selected" | sort > "$base/selected.sorted"
    sort "$base/expected.txt" > "$base/expected.sorted"
    if ! diff -u "$base/expected.sorted" "$base/selected.sorted"; then
        echo "$name: shim trust selection differs from apt-config" >&2
        exit 1
    fi
    echo "$name: apt-config=[$trusted] [$parts]"
    echo "$name: shim keyrings:"
    printf '%s\n' "$selected"
}

# --- absolute values (explicit keyrings selected by configuration) ----------
mkdir -p "$base/root/etc/apt/fragments" "$base/root/usr/bin"
: > "$base/root/etc/apt/file.gpg"
: > "$base/root/etc/apt/fragments/one.gpg"
cp "$fakegpgv" "$base/root/usr/bin/gpgv"
cat > "$base/custom.conf" <<'EOF'
Dir::Etc::trusted "/var/jb/etc/apt/file.gpg";
Dir::Etc::trustedparts "/var/jb/etc/apt/fragments";
EOF

apt_paths "$base/custom.conf" > "$base/apt-config.txt"
grep -F 'run status=0 halted=1' "$base/apt-config.txt" > /dev/null
trusted=$(sed -n "s/^TRUST='\(.*\)'\$/\1/p" "$base/apt-config.txt")
parts=$(sed -n "s/^PARTS='\(.*\)'\$/\1/p" "$base/apt-config.txt")
test -n "$trusted" && test -n "$parts" || { echo "apt-config reported no trust paths" >&2; exit 1; }
compare absolute "$trusted" "${parts%/}/one.gpg" "$(shim_keyrings "$base/root" "$base/custom.conf")"

# --- apt's relative form: Dir::Etc::trusted is relative to Dir::Etc ---------
mkdir -p "$base/root/etc/apt/trusted.gpg.d" "$base/root/tmp" "$treeroot/tmp"
: > "$base/root/etc/apt/trusted.gpg"
: > "$base/root/etc/apt/trusted.gpg.d/one.gpg"
cat > "$relative_config" <<'EOF'
Dir "/";
Dir::Etc "var/jb/etc/apt";
Dir::Etc::trusted "trusted.gpg";
Dir::Etc::trustedparts "trusted.gpg.d";
EOF
cp "$relative_config" "$base/root/tmp/kagura-relative.conf"

apt_paths /var/jb/tmp/kagura-relative.conf > "$base/apt-config-relative.txt"
grep -F 'run status=0 halted=1' "$base/apt-config-relative.txt" > /dev/null
trusted=$(sed -n "s/^TRUST='\(.*\)'\$/\1/p" "$base/apt-config-relative.txt")
parts=$(sed -n "s/^PARTS='\(.*\)'\$/\1/p" "$base/apt-config-relative.txt")
test -n "$trusted" && test -n "$parts" || { echo "apt-config reported no relative trust paths" >&2; exit 1; }
compare relative "$trusted" "${parts%/}/one.gpg" \
    "$(shim_keyrings "$base/root" /var/jb/tmp/kagura-relative.conf)"

echo "jit apt trust configuration matches apt-config"
