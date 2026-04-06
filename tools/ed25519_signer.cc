// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include "ed25519_signer.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include <cstdio>
#include <memory>
#include <sstream>

namespace homescreen::signing {

namespace {

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

// LCOV_EXCL_START — defensive formatting helper, only reachable on
// internal OpenSSL failures that cannot be triggered from this binary
// with valid inputs. Exercised indirectly via the OpenSslError unit
// test which seeds a fake error onto the queue.
std::string OpenSslError(const char* what) {
  std::ostringstream oss;
  oss << what << ": ";
  unsigned long e = 0;
  bool first = true;
  while ((e = ERR_get_error()) != 0) {
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    if (!first) {
      oss << "; ";
    }
    oss << buf;
    first = false;
  }
  if (first) {
    oss << "(no OpenSSL error info)";
  }
  return oss.str();
}
// LCOV_EXCL_STOP

}  // namespace

bool GenerateKeypair(SeedBytes* seed, PublicKeyBytes* pub, std::string* error) {
  if (!seed || !pub || !error) {
    if (error) {
      *error = "GenerateKeypair: null parameter";
    }
    return false;
  }

  const EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
  if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) {
    *error = OpenSslError("EVP_PKEY_keygen_init");
    return false;
  }
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) {
    *error = OpenSslError("EVP_PKEY_keygen");
    return false;
  }
  const EvpPkeyPtr pkey(raw);

  std::size_t len = seed->size();
  if (EVP_PKEY_get_raw_private_key(pkey.get(), seed->data(), &len) <= 0 ||
      len != seed->size()) {
    *error = OpenSslError("EVP_PKEY_get_raw_private_key");
    return false;
  }
  len = pub->size();
  if (EVP_PKEY_get_raw_public_key(pkey.get(), pub->data(), &len) <= 0 ||
      len != pub->size()) {
    *error = OpenSslError("EVP_PKEY_get_raw_public_key");
    return false;
  }
  return true;
}

bool DerivePublicKey(const SeedBytes& seed,
                     PublicKeyBytes* pub,
                     std::string* error) {
  if (!pub || !error) {
    if (error) {
      *error = "DerivePublicKey: null parameter";
    }
    return false;
  }
  const EvpPkeyPtr pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                               seed.data(), seed.size()));
  if (!pkey) {
    *error = OpenSslError("EVP_PKEY_new_raw_private_key");
    return false;
  }
  std::size_t len = pub->size();
  if (EVP_PKEY_get_raw_public_key(pkey.get(), pub->data(), &len) <= 0 ||
      len != pub->size()) {
    *error = OpenSslError("EVP_PKEY_get_raw_public_key");
    return false;
  }
  return true;
}

bool Sign(const SeedBytes& seed,
          const std::uint8_t* message,
          std::size_t message_len,
          SignatureBytes* out,
          std::string* error) {
  if (!message && message_len > 0) {
    *error = "Sign: null message with non-zero length";
    return false;
  }
  if (!out || !error) {
    if (error) {
      *error = "Sign: null parameter";
    }
    return false;
  }

  const EvpPkeyPtr pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                               seed.data(), seed.size()));
  if (!pkey) {
    *error = OpenSslError("EVP_PKEY_new_raw_private_key");
    return false;
  }

  const EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx) {
    *error = OpenSslError("EVP_MD_CTX_new");
    return false;
  }
  if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) <=
      0) {
    *error = OpenSslError("EVP_DigestSignInit");
    return false;
  }

  std::size_t siglen = out->size();
  if (EVP_DigestSign(ctx.get(), out->data(), &siglen, message, message_len) <=
          0 ||
      siglen != out->size()) {
    *error = OpenSslError("EVP_DigestSign");
    return false;
  }
  return true;
}

bool Verify(const PublicKeyBytes& pub,
            const std::uint8_t* message,
            std::size_t message_len,
            const SignatureBytes& sig,
            std::string* error) {
  if (!message && message_len > 0) {
    if (error) {
      *error = "Verify: null message with non-zero length";
    }
    return false;
  }
  if (error) {
    error->clear();
  }

  const EvpPkeyPtr pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                              pub.data(), pub.size()));
  if (!pkey) {
    if (error) {
      *error = OpenSslError("EVP_PKEY_new_raw_public_key");
    }
    return false;
  }

  const EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx) {
    if (error) {
      *error = OpenSslError("EVP_MD_CTX_new");
    }
    return false;
  }
  if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) <=
      0) {
    if (error) {
      *error = OpenSslError("EVP_DigestVerifyInit");
    }
    return false;
  }
  const int rc =
      EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), message, message_len);
  if (rc == 1) {
    return true;
  }
  // rc == 0 → clean signature mismatch (not an internal error).
  // Drain the OpenSSL error queue so a later call doesn't see stale state.
  ERR_clear_error();
  return false;
}

std::string PublicKeyFingerprint(const PublicKeyBytes& pub) {
  std::array<std::uint8_t, SHA256_DIGEST_LENGTH> digest{};
  SHA256(pub.data(), pub.size(), digest.data());
  std::string out;
  out.reserve(digest.size() * 2);
  static constexpr char kHex[] = "0123456789abcdef";
  for (auto b : digest) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

}  // namespace homescreen::signing
