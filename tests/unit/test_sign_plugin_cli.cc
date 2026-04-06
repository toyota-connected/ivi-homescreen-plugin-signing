// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "cli.h"
#include "ed25519_signer.h"

namespace {

using homescreen::signing::GenerateKeypair;
using homescreen::signing::PublicKeyBytes;
using homescreen::signing::RunSignPluginCli;
using homescreen::signing::SeedBytes;

struct ArgvBuilder {
  std::vector<std::string> storage;
  std::vector<char*> argv;
  // NOLINTNEXTLINE(google-explicit-constructor): brace-init from {…} is intended.
  ArgvBuilder(std::initializer_list<std::string> args) : storage(args) {
    argv.reserve(storage.size() + 1);
    for (auto& s : storage) {
      argv.push_back(s.data());
    }
    argv.push_back(nullptr);
  }
  // NOLINTNEXTLINE(readability-identifier-naming): mirrors C-style argc.
  int argc() const { return static_cast<int>(storage.size()); }
};

class SignPluginCliTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const std::string base =
        std::string(::testing::TempDir()) + "/spcli_test_" +
        std::to_string(::getpid()) + "_" +
        ::testing::UnitTest::GetInstance()->current_test_info()->name();
    plugin_ = base + ".so";
    sec_ = base + ".sec";
    pub_ = base + ".pub";
    sec_other_ = base + ".other.sec";
    pub_other_ = base + ".other.pub";

    {
      const std::ifstream src(HOMESCREEN_TEST_DUMMY_PLUGIN, std::ios::binary);
      std::ofstream dst(plugin_, std::ios::binary);
      dst << src.rdbuf();
    }

    SeedBytes seed{};
    PublicKeyBytes pub{};
    std::string err;
    ASSERT_TRUE(GenerateKeypair(&seed, &pub, &err));
    WriteRaw(sec_, seed.data(), seed.size());
    WriteRaw(pub_, pub.data(), pub.size());
    ASSERT_TRUE(GenerateKeypair(&seed, &pub, &err));
    WriteRaw(sec_other_, seed.data(), seed.size());
    WriteRaw(pub_other_, pub.data(), pub.size());
  }

  void TearDown() override {
    for (const auto& p : {plugin_, sec_, pub_, sec_other_, pub_other_}) {
      (void)std::remove(p.c_str());
    }
  }

  static void WriteRaw(const std::string& path,
                       const void* data,
                       std::size_t n) {
    std::ofstream f(path, std::ios::binary);
    f.write(static_cast<const char*>(data), static_cast<std::streamsize>(n));
  }

  std::string plugin_;
  std::string sec_;
  std::string pub_;
  std::string sec_other_;
  std::string pub_other_;
};

TEST_F(SignPluginCliTest, SignThenVerifyRoundtrip) {
  {
    ArgvBuilder b{
        "sign_plugin", "--sign", "--key",     sec_,
        "--input",     plugin_,  "--objcopy", HOMESCREEN_TEST_OBJCOPY};
    EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 0);
  }
  {
    ArgvBuilder b{"sign_plugin", "--verify", "--pubkey",
                  pub_,          "--input",  plugin_};
    EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 0);
  }
}

TEST_F(SignPluginCliTest, WrongKeyVerifyExitsTwo) {
  {
    ArgvBuilder b{
        "sign_plugin", "--sign", "--key",     sec_,
        "--input",     plugin_,  "--objcopy", HOMESCREEN_TEST_OBJCOPY};
    ASSERT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 0);
  }
  ArgvBuilder b{"sign_plugin", "--verify", "--pubkey",
                pub_other_,    "--input",  plugin_};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 2);
}

TEST_F(SignPluginCliTest, NoModeExitsTwo) {
  ArgvBuilder b{"sign_plugin", "--input", plugin_};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 2);
}

TEST_F(SignPluginCliTest, SignWithoutKeyExitsTwo) {
  ArgvBuilder b{"sign_plugin", "--sign", "--input", plugin_};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 2);
}

TEST_F(SignPluginCliTest, VerifyWithoutPubkeyExitsTwo) {
  ArgvBuilder b{"sign_plugin", "--verify", "--input", plugin_};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 2);
}

TEST_F(SignPluginCliTest, MissingInputExitsTwo) {
  ArgvBuilder b{"sign_plugin", "--sign", "--key", sec_};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 2);
}

TEST_F(SignPluginCliTest, UnknownArgExitsTwo) {
  ArgvBuilder b{"sign_plugin", "--lol"};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 2);
}

TEST_F(SignPluginCliTest, HelpExitsZero) {
  ArgvBuilder b{"sign_plugin", "--help"};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 0);
}

TEST_F(SignPluginCliTest, ShortSecretFileExitsOne) {
  (void)std::remove(sec_.c_str());
  std::ofstream f(sec_, std::ios::binary);
  f << "too short";
  f.close();
  ArgvBuilder b{"sign_plugin", "--sign", "--key",     sec_,
                "--input",     plugin_,  "--objcopy", HOMESCREEN_TEST_OBJCOPY};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 1);
}

TEST_F(SignPluginCliTest, LongSecretFileExitsOne) {
  std::ofstream f(sec_, std::ios::binary | std::ios::app);
  f.write("XXXX", 4);
  f.close();
  ArgvBuilder b{"sign_plugin", "--sign", "--key",     sec_,
                "--input",     plugin_,  "--objcopy", HOMESCREEN_TEST_OBJCOPY};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 1);
}

TEST_F(SignPluginCliTest, MissingPluginExitsOne) {
  ArgvBuilder b{"sign_plugin", "--sign",
                "--key",       sec_,
                "--input",     "/nonexistent/__no_plugin__.so",
                "--objcopy",   HOMESCREEN_TEST_OBJCOPY};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 1);
}

TEST_F(SignPluginCliTest, MissingPubkeyFileExitsOne) {
  ArgvBuilder b{"sign_plugin", "--verify",
                "--pubkey",    "/nonexistent/__no__.pub",
                "--input",     plugin_};
  EXPECT_EQ(RunSignPluginCli(b.argc(), b.argv.data()), 1);
}

}  // namespace
