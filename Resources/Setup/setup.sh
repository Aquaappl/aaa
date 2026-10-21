#!/bin/sh
# KAGURA-owned setup script. $1 is a private candidate /var/jb directory,
# NOT the active runtime. Avoid fork, command substitutions and set -e.
echo "setup: creating apt directories"
mkdir -p "$1/etc/apt/apt.conf.d" "$1/etc/apt/sources.list.d" "$1/etc/apt/trusted.gpg.d" "$1/usr/share/keyrings" || exit 10
mkdir -p "$1/var/lib/apt/lists/partial" "$1/var/cache/apt/archives/partial" "$1/var/log/apt" || exit 11
echo "setup: creating dpkg directories"
mkdir -p "$1/var/lib/dpkg/info" "$1/var/lib/dpkg/updates" "$1/var/lib/dpkg/triggers" "$1/var/lib/dpkg/alternatives" || exit 12
mkdir -p "$1/tmp" || exit 13
chmod 1777 "$1/tmp" || exit 14
echo "setup: shell phase complete"
exit 0
