// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include <cstdio>
#include <fstream>
#include <string>

#include <gtest/gtest.h>

#include "ed25519_signer.h"
#include "elf_section.h"
#include "plugin_signer.h"

namespace {

using homescreen::signing::FindSignatureSection;
using homescreen::signing::GenerateKeypair;
using homescreen::signing::kSignaturePayloadSize;
using homescreen::signing::PluginSignerOptions;
using homescreen::signing::PublicKeyBytes;
using homescreen::signing::SeedBytes;
using homescreen::signing::SignatureSectionLocation;
using homescreen::signing::SignPlugin;
using homescreen::signing::VerifyPlugin;

class PluginSignerTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const std::string base =
        std::string(::testing::TempDir()) + "/sig_test_" +
        std::to_string(::getpid()) + "_" +
        ::testing::UnitTest::GetInstance()->current_test_info()->name() + ".so";
    plugin_path_ = base;
    const std::ifstream src(HOMESCREEN_TEST_DUMMY_PLUGIN, std::ios::binary);
    std::ofstream dst(plugin_path_, std::ios::binary);
    dst << src.rdbuf();
    options_.objcopy_path = HOMESCREEN_TEST_OBJCOPY;
    std::string err;
    ASSERT_TRUE(GenerateKeypair(&seed_, &pub_, &err)) << err;
  }

  void TearDown() override { (void)std::remove(plugin_path_.c_str()); }

  std::string plugin_path_;
  SeedBytes seed_{};
  PublicKeyBytes pub_{};
  PluginSignerOptions options_;
};

TEST_F(PluginSignerTest, SignThenVerifySucceeds) {
  std::string err;
  ASSERT_TRUE(SignPlugin(plugin_path_, seed_, options_, &err)) << err;
  SignatureSectionLocation loc{};
  EXPECT_TRUE(FindSignatureSection(plugin_path_, &loc, &err)) << err;
  EXPECT_EQ(loc.size, kSignaturePayloadSize);
  EXPECT_TRUE(VerifyPlugin(plugin_path_, pub_, &err)) << err;
}

TEST_F(PluginSignerTest, ResigningOverwritesPriorSignature) {
  std::string err;
  ASSERT_TRUE(SignPlugin(plugin_path_, seed_, options_, &err)) << err;
  // Generate a fresh key and re-sign with it.
  SeedBytes new_seed{};
  PublicKeyBytes new_pub{};
  ASSERT_TRUE(GenerateKeypair(&new_seed, &new_pub, &err));
  ASSERT_TRUE(SignPlugin(plugin_path_, new_seed, options_, &err)) << err;
  // Old key must no longer verify.
  EXPECT_FALSE(VerifyPlugin(plugin_path_, pub_, &err));
  // New key must.
  EXPECT_TRUE(VerifyPlugin(plugin_path_, new_pub, &err)) << err;
}

TEST_F(PluginSignerTest, TamperedFileFailsVerification) {
  std::string err;
  ASSERT_TRUE(SignPlugin(plugin_path_, seed_, options_, &err)) << err;
  // Flip a byte well outside the signature section: the very first
  // byte after the ELF magic (e.g. EI_CLASS), which is part of the
  // ELF header that gets hashed but is otherwise innocuous.
  std::fstream f(plugin_path_, std::ios::binary | std::ios::in | std::ios::out);
  ASSERT_TRUE(f);
  f.seekp(5);  // EI_DATA byte; flipping does not break libelf parsing badly.
  char b = 0;
  f.read(&b, 1);
  f.seekp(5);
  b ^= 0x10;
  f.write(&b, 1);
  f.close();
  EXPECT_FALSE(VerifyPlugin(plugin_path_, pub_, &err));
}

TEST_F(PluginSignerTest, WrongKeyFailsVerification) {
  std::string err;
  ASSERT_TRUE(SignPlugin(plugin_path_, seed_, options_, &err)) << err;
  SeedBytes other_seed{};
  PublicKeyBytes other_pub{};
  ASSERT_TRUE(GenerateKeypair(&other_seed, &other_pub, &err));
  EXPECT_FALSE(VerifyPlugin(plugin_path_, other_pub, &err));
}

TEST_F(PluginSignerTest, VerifyOnUnsignedPluginFails) {
  std::string err;
  EXPECT_FALSE(VerifyPlugin(plugin_path_, pub_, &err));
  EXPECT_FALSE(err.empty());  // Section not found is an error condition.
}

TEST_F(PluginSignerTest, SignWithBadObjcopyFails) {
  PluginSignerOptions bad = options_;
  bad.objcopy_path = "/nonexistent/path/__no_objcopy__";
  std::string err;
  EXPECT_FALSE(SignPlugin(plugin_path_, seed_, bad, &err));
  EXPECT_FALSE(err.empty());
}

TEST_F(PluginSignerTest, SignOnMissingFileFails) {
  std::string err;
  EXPECT_FALSE(
      SignPlugin("/nonexistent/__no_plugin__.so", seed_, options_, &err));
  EXPECT_FALSE(err.empty());
}

TEST_F(PluginSignerTest, VerifyOnMissingFileFails) {
  std::string err;
  EXPECT_FALSE(VerifyPlugin("/nonexistent/__no_plugin__.so", pub_, &err));
  EXPECT_FALSE(err.empty());
}

TEST_F(PluginSignerTest, NullErrorPointerSafeReturnsFalse) {
  EXPECT_FALSE(SignPlugin(plugin_path_, seed_, options_, nullptr));
  EXPECT_FALSE(VerifyPlugin(plugin_path_, pub_, nullptr));
}

}  // namespace
