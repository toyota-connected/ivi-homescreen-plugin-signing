// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <string>

#include <gtest/gtest.h>

#include "ed25519_signer.h"

namespace {

using homescreen::signing::DerivePublicKey;
using homescreen::signing::GenerateKeypair;
using homescreen::signing::kEd25519PublicKeySize;
using homescreen::signing::kEd25519SeedSize;
using homescreen::signing::kEd25519SignatureSize;
using homescreen::signing::PublicKeyBytes;
using homescreen::signing::PublicKeyFingerprint;
using homescreen::signing::SeedBytes;
using homescreen::signing::Sign;
using homescreen::signing::SignatureBytes;
using homescreen::signing::Verify;

TEST(Ed25519, GenerateKeypairProducesDistinctSeeds) {
  SeedBytes a{};
  SeedBytes b{};
  PublicKeyBytes pa{};
  PublicKeyBytes pb{};
  std::string err;
  ASSERT_TRUE(GenerateKeypair(&a, &pa, &err)) << err;
  ASSERT_TRUE(GenerateKeypair(&b, &pb, &err)) << err;
  EXPECT_NE(a, b);
  EXPECT_NE(pa, pb);
  EXPECT_EQ(a.size(), kEd25519SeedSize);
  EXPECT_EQ(pa.size(), kEd25519PublicKeySize);
}

TEST(Ed25519, DerivedPublicKeyMatchesGeneratedPublic) {
  SeedBytes seed{};
  PublicKeyBytes generated{};
  std::string err;
  ASSERT_TRUE(GenerateKeypair(&seed, &generated, &err)) << err;
  PublicKeyBytes derived{};
  ASSERT_TRUE(DerivePublicKey(seed, &derived, &err)) << err;
  EXPECT_EQ(derived, generated);
}

TEST(Ed25519, SignAndVerifyRoundtrip) {
  SeedBytes seed{};
  PublicKeyBytes pub{};
  std::string err;
  ASSERT_TRUE(GenerateKeypair(&seed, &pub, &err)) << err;
  const std::string msg = "hello plugin signing";
  SignatureBytes sig{};
  ASSERT_TRUE(Sign(seed, reinterpret_cast<const std::uint8_t*>(msg.data()),
                   msg.size(), &sig, &err))
      << err;
  EXPECT_EQ(sig.size(), kEd25519SignatureSize);
  EXPECT_TRUE(Verify(pub, reinterpret_cast<const std::uint8_t*>(msg.data()),
                     msg.size(), sig, &err))
      << err;
  EXPECT_TRUE(err.empty());
}

TEST(Ed25519, VerifyEmptyMessageRoundtrip) {
  SeedBytes seed{};
  PublicKeyBytes pub{};
  std::string err;
  ASSERT_TRUE(GenerateKeypair(&seed, &pub, &err));
  SignatureBytes sig{};
  ASSERT_TRUE(Sign(seed, nullptr, 0, &sig, &err));
  EXPECT_TRUE(Verify(pub, nullptr, 0, sig, &err));
}

TEST(Ed25519, VerifyDetectsTamperedMessage) {
  SeedBytes seed{};
  PublicKeyBytes pub{};
  std::string err;
  ASSERT_TRUE(GenerateKeypair(&seed, &pub, &err));
  std::string msg = "original";
  SignatureBytes sig{};
  ASSERT_TRUE(Sign(seed, reinterpret_cast<const std::uint8_t*>(msg.data()),
                   msg.size(), &sig, &err));
  msg[0] ^= 0x01;
  EXPECT_FALSE(Verify(pub, reinterpret_cast<const std::uint8_t*>(msg.data()),
                      msg.size(), sig, &err));
}

TEST(Ed25519, VerifyDetectsTamperedSignature) {
  SeedBytes seed{};
  PublicKeyBytes pub{};
  std::string err;
  ASSERT_TRUE(GenerateKeypair(&seed, &pub, &err));
  const std::string msg = "stable message";
  SignatureBytes sig{};
  ASSERT_TRUE(Sign(seed, reinterpret_cast<const std::uint8_t*>(msg.data()),
                   msg.size(), &sig, &err));
  sig[0] ^= 0x80;
  EXPECT_FALSE(Verify(pub, reinterpret_cast<const std::uint8_t*>(msg.data()),
                      msg.size(), sig, &err));
}

TEST(Ed25519, VerifyDetectsWrongKey) {
  SeedBytes seed_a{};
  PublicKeyBytes pub_a{};
  SeedBytes seed_b{};
  PublicKeyBytes pub_b{};
  std::string err;
  ASSERT_TRUE(GenerateKeypair(&seed_a, &pub_a, &err));
  ASSERT_TRUE(GenerateKeypair(&seed_b, &pub_b, &err));
  const std::string msg = "signed by A";
  SignatureBytes sig{};
  ASSERT_TRUE(Sign(seed_a, reinterpret_cast<const std::uint8_t*>(msg.data()),
                   msg.size(), &sig, &err));
  EXPECT_FALSE(Verify(pub_b, reinterpret_cast<const std::uint8_t*>(msg.data()),
                      msg.size(), sig, &err));
}

TEST(Ed25519, FingerprintIsDeterministicAndHex) {
  PublicKeyBytes pub{};
  pub.fill(0xAB);
  const std::string fp1 = PublicKeyFingerprint(pub);
  const std::string fp2 = PublicKeyFingerprint(pub);
  EXPECT_EQ(fp1, fp2);
  EXPECT_EQ(fp1.size(), 64u);  // SHA-256 in hex.
  for (const char c : fp1) {
    EXPECT_TRUE((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
  }
}

TEST(Ed25519, FingerprintDiffersForDifferentKeys) {
  PublicKeyBytes a{};
  PublicKeyBytes b{};
  a.fill(0x00);
  b.fill(0xFF);
  EXPECT_NE(PublicKeyFingerprint(a), PublicKeyFingerprint(b));
}

TEST(Ed25519, NullParametersRejected) {
  std::string err;
  EXPECT_FALSE(GenerateKeypair(nullptr, nullptr, &err));
  const SeedBytes seed{};
  EXPECT_FALSE(DerivePublicKey(seed, nullptr, &err));
  const PublicKeyBytes pub{};
  SignatureBytes sig{};
  EXPECT_FALSE(Sign(seed, nullptr, 7, &sig, &err));
  EXPECT_FALSE(Verify(pub, nullptr, 7, sig, &err));
}

}  // namespace
