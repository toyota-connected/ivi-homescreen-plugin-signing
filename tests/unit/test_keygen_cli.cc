// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "cli.h"
#include "ed25519_signer.h"

namespace {

using homescreen::signing::DerivePublicKey;
using homescreen::signing::kEd25519PublicKeySize;
using homescreen::signing::kEd25519SeedSize;
using homescreen::signing::PublicKeyBytes;
using homescreen::signing::RunKeygenCli;
using homescreen::signing::SeedBytes;

// argv is char** so each arg needs to be writable. This helper builds a
// vector<char*> from a vector<string>, keeping the backing strings alive
// for the duration of the call.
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

class KeygenCliTest : public ::testing::Test {
 protected:
  void SetUp() override {
    base_ = std::string(::testing::TempDir()) + "/keygen_test_" +
            std::to_string(::getpid()) + "_" +
            ::testing::UnitTest::GetInstance()->current_test_info()->name();
    sec_ = base_ + ".sec";
    pub_ = base_ + ".pub";
    (void)std::remove(sec_.c_str());
    (void)std::remove(pub_.c_str());
  }
  void TearDown() override {
    (void)std::remove(sec_.c_str());
    (void)std::remove(pub_.c_str());
  }
  std::string base_;
  std::string sec_;
  std::string pub_;
};

TEST_F(KeygenCliTest, GeneratesKeypairFiles) {
  ArgvBuilder b{"keygen", "--secret", sec_, "--public", pub_};
  EXPECT_EQ(RunKeygenCli(b.argc(), b.argv.data()), 0);

  struct stat st{};
  ASSERT_EQ(stat(sec_.c_str(), &st), 0);
  EXPECT_EQ(st.st_size, static_cast<off_t>(kEd25519SeedSize));
  EXPECT_EQ(st.st_mode & 0777, 0600);
  ASSERT_EQ(stat(pub_.c_str(), &st), 0);
  EXPECT_EQ(st.st_size, static_cast<off_t>(kEd25519PublicKeySize));

  // Sanity: the public file equals the public derived from the secret.
  SeedBytes seed{};
  std::ifstream sf(sec_, std::ios::binary);
  sf.read(reinterpret_cast<char*>(seed.data()), seed.size());
  PublicKeyBytes derived{};
  std::string err;
  ASSERT_TRUE(DerivePublicKey(seed, &derived, &err)) << err;

  PublicKeyBytes from_file{};
  std::ifstream pf(pub_, std::ios::binary);
  pf.read(reinterpret_cast<char*>(from_file.data()), from_file.size());
  EXPECT_EQ(derived, from_file);
}

TEST_F(KeygenCliTest, RefusesOverwriteWithoutForce) {
  ArgvBuilder b1{"keygen", "--secret", sec_, "--public", pub_};
  ASSERT_EQ(RunKeygenCli(b1.argc(), b1.argv.data()), 0);

  ArgvBuilder b2{"keygen", "--secret", sec_, "--public", pub_};
  EXPECT_EQ(RunKeygenCli(b2.argc(), b2.argv.data()), 1);
}

TEST_F(KeygenCliTest, ForceFlagAllowsOverwrite) {
  ArgvBuilder b1{"keygen", "--secret", sec_, "--public", pub_};
  ASSERT_EQ(RunKeygenCli(b1.argc(), b1.argv.data()), 0);

  ArgvBuilder b2{"keygen", "--secret", sec_, "--public", pub_, "--force"};
  EXPECT_EQ(RunKeygenCli(b2.argc(), b2.argv.data()), 0);
}

TEST_F(KeygenCliTest, MissingArgsExitsTwo) {
  ArgvBuilder b{"keygen"};
  EXPECT_EQ(RunKeygenCli(b.argc(), b.argv.data()), 2);
}

TEST_F(KeygenCliTest, UnknownArgExitsTwo) {
  ArgvBuilder b{"keygen", "--lol"};
  EXPECT_EQ(RunKeygenCli(b.argc(), b.argv.data()), 2);
}

TEST_F(KeygenCliTest, HelpFlagExitsZero) {
  ArgvBuilder b{"keygen", "--help"};
  EXPECT_EQ(RunKeygenCli(b.argc(), b.argv.data()), 0);
}

TEST_F(KeygenCliTest, SecretWriteFailureReturnsOne) {
  // Secret path inside a non-existent directory must fail.
  ArgvBuilder b{"keygen", "--secret", "/nonexistent/dir/__no__.sec", "--public",
                pub_};
  EXPECT_EQ(RunKeygenCli(b.argc(), b.argv.data()), 1);
}

TEST_F(KeygenCliTest, PublicWriteFailureReturnsOne) {
  ArgvBuilder b{"keygen", "--secret", sec_, "--public",
                "/nonexistent/dir/__no__.pub"};
  EXPECT_EQ(RunKeygenCli(b.argc(), b.argv.data()), 1);
}

}  // namespace
