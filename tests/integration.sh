#!/bin/sh
# Integration tests: ustack on a TAP device, talking to the Linux kernel.
# Needs root. Usage: tests/integration.sh ./ustack [wrapper...]
set -eu
APP=$1
shift
case "$APP" in
    /*) ;;
    *) APP="$(pwd)/$APP" ;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)
exec python3 "$HERE/integration.py" "$APP" "$@"
