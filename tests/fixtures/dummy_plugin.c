/*
 * Copyright 2026 Toyota Connected North America
 * SPDX-License-Identifier: Apache-2.0
 *
 * Minimal shared object used as a fixture for the signing tools test
 * suite. The signing pipeline is purely byte-level, so this object only
 * needs to be a valid ELF .so — its symbols are never resolved.
 */

/* NOLINTBEGIN(readability-identifier-naming) — C-style snake_case is
 * intentional. */
int homescreen_dummy_plugin_version(void);

int homescreen_dummy_plugin_version(void) {
  return 42;
}
/* NOLINTEND(readability-identifier-naming) */
