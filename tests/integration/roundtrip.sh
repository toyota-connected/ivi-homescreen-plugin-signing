#!/usr/bin/env bash
# Copyright 2026 Toyota Connected North America
# SPDX-License-Identifier: Apache-2.0
#
# End-to-end roundtrip: keygen → sign → verify, exercising the actual
# CLI binaries (as opposed to RunKeygenCli / RunSignPluginCli unit
# tests). Required env: HOMESCREEN_KEYGEN, HOMESCREEN_SIGN_PLUGIN,
# HOMESCREEN_TEST_DUMMY.

set -euo pipefail

: "${HOMESCREEN_KEYGEN:?HOMESCREEN_KEYGEN not set}"
: "${HOMESCREEN_SIGN_PLUGIN:?HOMESCREEN_SIGN_PLUGIN not set}"
: "${HOMESCREEN_TEST_DUMMY:?HOMESCREEN_TEST_DUMMY not set}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp "$HOMESCREEN_TEST_DUMMY" "$work/plugin.so"
"$HOMESCREEN_KEYGEN" --secret "$work/key.sec" --public "$work/key.pub" >"$work/fp.txt"

# Fingerprint should be 64 hex chars + newline.
[[ $(wc -c <"$work/fp.txt") -eq 65 ]] || {
  echo "fingerprint length unexpected" >&2
  exit 1
}

"$HOMESCREEN_SIGN_PLUGIN" --sign --key "$work/key.sec" --input "$work/plugin.so"
"$HOMESCREEN_SIGN_PLUGIN" --verify --pubkey "$work/key.pub" --input "$work/plugin.so"

echo "roundtrip OK"
