#!/bin/sh
# Run a command with the clock faked to a date when the test fixtures were valid.
# The fixture cert and attestation doc expired in 2023, so the attestation tests
# need this. Installs libfaketime if needed (Debian/Ubuntu or Alpine). Linux only.
#
# Usage: sh scripts/with-faketime.sh <command> [args...]
set -eu

FAKE_DATE="2023-09-18 15:16:05"

find_lib() {
  for dir in /usr/lib /usr/lib64 /usr/local/lib; do
    found=$(find "$dir" -name 'libfaketime.so.1' 2>/dev/null | head -n 1)
    if [ -n "$found" ]; then
      echo "$found"
      return 0
    fi
  done
  return 1
}

lib=$(find_lib || true)
if [ -z "$lib" ]; then
  sudo=""
  if [ "$(id -u)" != "0" ]; then sudo="sudo"; fi
  if command -v apt-get >/dev/null 2>&1; then
    $sudo apt-get update -qq
    DEBIAN_FRONTEND=noninteractive $sudo apt-get install -y -qq libfaketime >/dev/null
  elif command -v apk >/dev/null 2>&1; then
    $sudo apk add --no-cache libfaketime >/dev/null
  fi
  lib=$(find_lib || true)
fi

if [ -z "$lib" ]; then
  echo "with-faketime: libfaketime.so.1 not found and could not be installed" >&2
  exit 1
fi

echo "with-faketime: LD_PRELOAD=$lib FAKETIME=\"$FAKE_DATE\" $*" >&2
LD_PRELOAD="$lib" FAKETIME="$FAKE_DATE" exec "$@"
