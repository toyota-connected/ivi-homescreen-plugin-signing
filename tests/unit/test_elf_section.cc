// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include <cstdio>
#include <fstream>
#include <string>

#include <gtest/gtest.h>

#include "elf_section.h"

namespace {

using homescreen::signing::FindSignatureSection;
using homescreen::signing::SignatureSectionLocation;

TEST(ElfSectionTest, MissingFileReturnsError) {
  SignatureSectionLocation loc{};
  std::string err;
  EXPECT_FALSE(
      FindSignatureSection("/nonexistent/path/__no_such_file__", &loc, &err));
  EXPECT_FALSE(err.empty());
}

TEST(ElfSectionTest, NonElfFileReturnsError) {
  const std::string path =
      std::string(::testing::TempDir()) + "/not_an_elf.bin";
  {
    std::ofstream f(path, std::ios::binary);
    f << "this is not an ELF file at all";
  }
  SignatureSectionLocation loc{};
  std::string err;
  EXPECT_FALSE(FindSignatureSection(path, &loc, &err));
  EXPECT_FALSE(err.empty());
  (void)std::remove(path.c_str());
}

TEST(ElfSectionTest, FixturePluginInitiallyHasNoSignatureSection) {
  SignatureSectionLocation loc{};
  std::string err;
  EXPECT_FALSE(FindSignatureSection(HOMESCREEN_TEST_DUMMY_PLUGIN, &loc, &err));
  EXPECT_FALSE(err.empty());
}

TEST(ElfSectionTest, NullOutPointerIsRejected) {
  std::string err;
  EXPECT_FALSE(
      FindSignatureSection(HOMESCREEN_TEST_DUMMY_PLUGIN, nullptr, &err));
  EXPECT_FALSE(err.empty());
}

}  // namespace
