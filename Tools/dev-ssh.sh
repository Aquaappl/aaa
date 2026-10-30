#!/bin/bash
# KAGURA device shell over USB (uses KAGURA's built-in SSH server, port 2222).
#
# Requirements on the device side:
#   * KAGURA running in the FOREGROUND (the server stops in background)
#   * launched with KAGURA_SSH=1 (server on) and KAGURA_SSH_PASSWORD=<8+ chars>
#
# Usage:
#   Tools/dev-ssh.sh                  # interactive shell
#   Tools/dev-ssh.sh 'tail -20 ~/tmp/kagura.log'
#   KAGURA_SSH_PASSWORD=... Tools/dev-ssh.sh 'uname -a'
set -e
UDID="${KAGURA_UDID:?Set KAGURA_UDID to the device identifier}"
: "${KAGURA_SSH_PASSWORD:?Set KAGURA_SSH_PASSWORD to the device SSH password}"

# Bring up the USB port forward if it is not answering yet.
if ! nc -z localhost 2222 >/dev/null 2>&1; then
    iproxy -u "$UDID" -l 2222 2222 >/dev/null 2>&1 &
    sleep 1
fi

export SSHPASS="$KAGURA_SSH_PASSWORD"
exec sshpass -e ssh -p 2222 \
    -o ConnectTimeout=10 mobile@localhost "$@"
