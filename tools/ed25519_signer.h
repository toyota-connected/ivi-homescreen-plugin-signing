// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#ifndef TOOLS_ED25519_SIGNER_H_
#define TOOLS_ED25519_SIGNER_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace homescreen::signing {

inline constexpr std::size_t kEd25519SeedSize = 32;
inline constexpr std::size_t kEd25519PublicKeySize = 32;
inline constexpr std::size_t kEd25519SignatureSize = 64;

using SeedBytes = std::array<std::uint8_t, kEd25519SeedSize>;
using PublicKeyBytes = std::array<std::uint8_t, kEd25519PublicKeySize>;
using SignatureBytes = std::array<std::uint8_t, kEd25519SignatureSize>;

// Generate a fresh Ed25519 keypair using OpenSSL's CSPRNG. Populates
// `seed` (private) and `pub` (public). Returns true on success.
bool GenerateKeypair(SeedBytes* seed, PublicKeyBytes* pub, std::string* error);

// Derive the public key from a 32-byte seed. Used by sign_plugin --sign
// when only the seed is supplied on disk.
bool DerivePublicKey(const SeedBytes& seed,
                     PublicKeyBytes* pub,
                     std::string* error);

// Sign `message` (PureEdDSA / RFC 8032 Ed25519) with the private seed.
// `out` is populated with the 64-byte signature on success.
bool Sign(const SeedBytes& seed,
          const std::uint8_t* message,
          std::size_t message_len,
          SignatureBytes* out,
          std::string* error);

// Verify a 64-byte Ed25519 signature against the public key. Returns
// true if the signature is valid, false otherwise. `error` is populated
// only on internal errors (i.e. not on a clean signature mismatch — that
// returns false with a non-error `error` cleared).
bool Verify(const PublicKeyBytes& pub,
            const std::uint8_t* message,
            std::size_t message_len,
            const SignatureBytes& sig,
            std::string* error);

// Compute the SHA-256 fingerprint of the public key, formatted as a
// lowercase hex string. Used to identify which key signed a plugin in
// the homescreen plugins.toml manifest.
std::string PublicKeyFingerprint(const PublicKeyBytes& pub);

}  // namespace homescreen::signing

#endif  // TOOLS_ED25519_SIGNER_H_
