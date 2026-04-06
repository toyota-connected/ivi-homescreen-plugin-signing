// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include "cli.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

#include "ed25519_signer.h"
#include "plugin_signer.h"

#ifndef HOMESCREEN_DEFAULT_OBJCOPY
#define HOMESCREEN_DEFAULT_OBJCOPY "objcopy"
#endif

namespace homescreen::signing {

namespace {

void PrintUsage(const char* argv0) {
  (void)std::fprintf(
      stderr,
      "Usage:\n"
      "  %s --sign   --key <seed>   --input <plugin.so> [--objcopy <path>]\n"
      "  %s --verify --pubkey <pub> --input <plugin.so>\n"
      "\n"
      "Embeds (or verifies) an Ed25519 signature in the .note.homescreen.sig\n"
      "section of an ELF shared object. Exit codes:\n"
      "  0 success\n"
      "  1 internal / I/O error\n"
      "  2 bad args / signature mismatch\n",
      argv0, argv0);
}

template <std::size_t N>
bool ReadRawKey(const std::string& path,
                std::array<std::uint8_t, N>* out,
                std::string* error) {
  std::ifstream f(path, std::ios::binary);
  if (!f) {
    *error = "open " + path + " failed";
    return false;
  }
  f.read(reinterpret_cast<char*>(out->data()), static_cast<std::streamsize>(N));
  if (!f || static_cast<std::size_t>(f.gcount()) != N) {
    *error = "expected " + std::to_string(N) + " bytes from " + path;
    return false;
  }
  // Refuse trailing data: a too-long key file is almost certainly the
  // wrong file (e.g. a PEM-encoded key passed where a raw seed was
  // expected).
  char extra = 0;
  f.read(&extra, 1);
  if (f.gcount() != 0) {
    *error = "extra trailing bytes in " + path;
    return false;
  }
  return true;
}

void WipeSeed(SeedBytes* seed) {
  volatile std::uint8_t* vp = seed->data();
  for (std::size_t i = 0; i < seed->size(); ++i) {
    vp[i] = 0;
  }
}

}  // namespace

int RunSignPluginCli(int argc, char** argv) {
  enum class Mode : std::uint8_t { kNone, kSign, kVerify };
  Mode mode = Mode::kNone;
  std::string key_path;
  std::string pubkey_path;
  std::string input;
  std::string objcopy_override;

  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--sign") {
      mode = Mode::kSign;
    } else if (a == "--verify") {
      mode = Mode::kVerify;
    } else if (a == "--key" && i + 1 < argc) {
      key_path = argv[++i];
    } else if (a == "--pubkey" && i + 1 < argc) {
      pubkey_path = argv[++i];
    } else if (a == "--input" && i + 1 < argc) {
      input = argv[++i];
    } else if (a == "--objcopy" && i + 1 < argc) {
      objcopy_override = argv[++i];
    } else if (a == "-h" || a == "--help") {
      PrintUsage(argv[0]);
      return 0;
    } else {
      (void)std::fprintf(stderr, "Unknown argument: %s\n", a.c_str());
      PrintUsage(argv[0]);
      return 2;
    }
  }
  if (mode == Mode::kNone || input.empty()) {
    PrintUsage(argv[0]);
    return 2;
  }

  std::string error;
  if (mode == Mode::kSign) {
    if (key_path.empty()) {
      (void)std::fprintf(stderr, "--sign requires --key\n");
      return 2;
    }
    SeedBytes seed{};
    if (!ReadRawKey(key_path, &seed, &error)) {
      (void)std::fprintf(stderr, "sign_plugin: %s\n", error.c_str());
      return 1;
    }
    PluginSignerOptions opts;
    opts.objcopy_path = objcopy_override.empty() ? HOMESCREEN_DEFAULT_OBJCOPY
                                                 : objcopy_override;
    const bool ok = SignPlugin(input, seed, opts, &error);
    WipeSeed(&seed);
    if (!ok) {
      (void)std::fprintf(stderr, "sign_plugin: %s\n", error.c_str());
      return 1;
    }
    return 0;
  }

  // Verify path.
  if (pubkey_path.empty()) {
    (void)std::fprintf(stderr, "--verify requires --pubkey\n");
    return 2;
  }
  PublicKeyBytes pub{};
  if (!ReadRawKey(pubkey_path, &pub, &error)) {
    (void)std::fprintf(stderr, "sign_plugin: %s\n", error.c_str());
    return 1;
  }
  const bool ok = VerifyPlugin(input, pub, &error);
  if (ok) {
    return 0;
  }
  if (!error.empty()) {
    (void)std::fprintf(stderr, "sign_plugin: %s\n", error.c_str());
    return 1;
  }
  (void)std::fprintf(stderr, "sign_plugin: signature mismatch for %s\n",
                     input.c_str());
  return 2;
}

}  // namespace homescreen::signing
