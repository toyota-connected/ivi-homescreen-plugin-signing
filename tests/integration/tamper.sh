#!/usr/bin/env bash
# Copyright 2026 Toyota Connected North America
# SPDX-License-Identifier: Apache-2.0
#
# Sign a plugin, tamper with a byte, verify must fail with exit 2.

set -euo pipefail

: "${HOMESCREEN_KEYGEN:?}"
: "${HOMESCREEN_SIGN_PLUGIN:?}"
: "${HOMESCREEN_TEST_DUMMY:?}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp "$HOMESCREEN_TEST_DUMMY" "$work/plugin.so"
"$HOMESCREEN_KEYGEN" --secret "$work/key.sec" --public "$work/key.pub" >/dev/null
"$HOMESCREEN_SIGN_PLUGIN" --sign --key "$work/key.sec" --input "$work/plugin.so"

# Flip a byte deep in the file (well past the ELF header, almost
# certainly inside .text) by XORing with 0xFF. Using XOR rather than
# writing a constant guarantees the byte actually changes regardless
# of architecture or compiler output.
python3 -c '
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(512)
    b = f.read(1)
    f.seek(512)
    f.write(bytes([b[0] ^ 0xFF]))
' "$work/plugin.so"

set +e
"$HOMESCREEN_SIGN_PLUGIN" --verify --pubkey "$work/key.pub" --input "$work/plugin.so"
rc=$?
set -e

if [[ $rc -ne 2 ]]; then
  echo "expected exit 2, got $rc" >&2
  exit 1
fi
echo "tamper detection OK"
