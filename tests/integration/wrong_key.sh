#!/usr/bin/env bash
# Copyright 2026 Toyota Connected North America
# SPDX-License-Identifier: Apache-2.0
#
# Sign with key A, verify with key B, must fail with exit 2.

set -euo pipefail

: "${HOMESCREEN_KEYGEN:?}"
: "${HOMESCREEN_SIGN_PLUGIN:?}"
: "${HOMESCREEN_TEST_DUMMY:?}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp "$HOMESCREEN_TEST_DUMMY" "$work/plugin.so"
"$HOMESCREEN_KEYGEN" --secret "$work/a.sec" --public "$work/a.pub" >/dev/null
"$HOMESCREEN_KEYGEN" --secret "$work/b.sec" --public "$work/b.pub" >/dev/null

"$HOMESCREEN_SIGN_PLUGIN" --sign --key "$work/a.sec" --input "$work/plugin.so"

set +e
"$HOMESCREEN_SIGN_PLUGIN" --verify --pubkey "$work/b.pub" --input "$work/plugin.so"
rc=$?
set -e

if [[ $rc -ne 2 ]]; then
  echo "expected exit 2, got $rc" >&2
  exit 1
fi
echo "wrong-key detection OK"
