#!/bin/sh
# Run a command with the clock faked to a date when the test fixtures were valid.
# The fixture cert and attestation doc expired in 2023, so the attestation tests
# need this. Installs libfaketime if needed (Debian/Ubuntu or Alpine). Linux only.
#
# Usage: sh scripts/with-faketime.sh <command> [args...]
set -eu

# The "@" prefix starts the clock at this time and lets it run. Without it the
# clock is frozen, so Node timers (timeouts, npm retries) never fire and a stuck
# child process hangs until the CI job times out. The fixtures stay valid until
# at least 17:18 that day (the Python tests use that time).
FAKE_DATE="@2023-09-18 15:16:05"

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

# Fail fast, with a clear message, if the preload does not change the clock.
shell_year=$(LD_PRELOAD="$lib" FAKETIME="$FAKE_DATE" date +%Y)
node_year=$(LD_PRELOAD="$lib" FAKETIME="$FAKE_DATE" node -e 'process.stdout.write(String(new Date().getFullYear()))')
echo "with-faketime: faked year as seen by date: $shell_year, by node: $node_year" >&2
if [ "$shell_year" != "2023" ] || [ "$node_year" != "2023" ]; then
  echo "with-faketime: libfaketime did not fake the clock in this environment" >&2
  exit 1
fi

LD_PRELOAD="$lib" FAKETIME="$FAKE_DATE" exec "$@"
