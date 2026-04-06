// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#ifndef TOOLS_PLUGIN_SIGNER_H_
#define TOOLS_PLUGIN_SIGNER_H_

#include <string>

#include "ed25519_signer.h"

namespace homescreen::signing {

// Options shared by Sign() and Verify().
struct PluginSignerOptions {
  // Absolute path to objcopy / llvm-objcopy. Defaults to the path baked
  // in at build time via -DHOMESCREEN_DEFAULT_OBJCOPY but can be
  // overridden at run time.
  std::string objcopy_path;
};

// Sign `plugin_path` in place. The signature is embedded in the
// .note.homescreen.sig section, creating it if necessary. The signed
// message is:
//
//   basename(plugin_path) || 0x00 || file_bytes_with_signature_zeroed
//
// Returns true on success. On failure, leaves the original file
// unchanged and populates `error`.
bool SignPlugin(const std::string& plugin_path,
                const SeedBytes& seed,
                const PluginSignerOptions& options,
                std::string* error);

// Verify the signature embedded in `plugin_path` against `pub`. Returns
// true on a valid signature, false otherwise. `error` is populated only
// for I/O / parsing failures, not for a clean signature mismatch.
bool VerifyPlugin(const std::string& plugin_path,
                  const PublicKeyBytes& pub,
                  std::string* error);

}  // namespace homescreen::signing

#endif  // TOOLS_PLUGIN_SIGNER_H_
