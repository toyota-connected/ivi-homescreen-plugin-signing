// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include "cli.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>

#include "ed25519_signer.h"

namespace homescreen::signing {

namespace {

void PrintUsage(const char* argv0) {
  (void)std::fprintf(
      stderr,
      "Usage: %s --secret <path> --public <path> [--force]\n"
      "\n"
      "Generates a fresh Ed25519 keypair using OpenSSL's CSPRNG.\n"
      "Writes the 32-byte seed to <secret> with mode 0600 and the\n"
      "32-byte public key to <public> with mode 0644. Prints the\n"
      "SHA-256 fingerprint of the public key on stdout.\n",
      argv0);
}

bool WriteRaw(const std::string& path,
              const void* data,
              std::size_t len,
              mode_t mode,
              bool force,
              std::string* error) {
  int flags = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC;
  if (!force) {
    flags |= O_EXCL;
  }
  const int fd = ::open(path.c_str(), flags, mode);
  if (fd < 0) {
    *error = "open(" + path + "): " + std::strerror(errno);
    return false;
  }
  const auto* p = static_cast<const std::uint8_t*>(data);
  std::size_t written = 0;
  while (written < len) {
    const ssize_t n = ::write(fd, p + written, len - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      *error = "write(" + path + "): " + std::strerror(errno);
      (void)::close(fd);
      return false;
    }
    written += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) < 0) {
    *error = "fsync(" + path + "): " + std::strerror(errno);
    (void)::close(fd);
    return false;
  }
  if (::close(fd) < 0) {
    *error = "close(" + path + "): " + std::strerror(errno);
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

int RunKeygenCli(int argc, char** argv) {
  std::string secret_path;
  std::string public_path;
  bool force = false;

  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--secret" && i + 1 < argc) {
      secret_path = argv[++i];
    } else if (a == "--public" && i + 1 < argc) {
      public_path = argv[++i];
    } else if (a == "--force") {
      force = true;
    } else if (a == "-h" || a == "--help") {
      PrintUsage(argv[0]);
      return 0;
    } else {
      (void)std::fprintf(stderr, "Unknown argument: %s\n", a.c_str());
      PrintUsage(argv[0]);
      return 2;
    }
  }
  if (secret_path.empty() || public_path.empty()) {
    PrintUsage(argv[0]);
    return 2;
  }

  SeedBytes seed{};
  PublicKeyBytes pub{};
  std::string error;
  if (!GenerateKeypair(&seed, &pub, &error)) {
    (void)std::fprintf(stderr, "keygen: %s\n", error.c_str());
    return 1;
  }

  if (!WriteRaw(secret_path, seed.data(), seed.size(), 0600, force, &error)) {
    (void)std::fprintf(stderr, "keygen: %s\n", error.c_str());
    WipeSeed(&seed);
    return 1;
  }
  if (!WriteRaw(public_path, pub.data(), pub.size(), 0644, force, &error)) {
    (void)std::fprintf(stderr, "keygen: %s\n", error.c_str());
    WipeSeed(&seed);
    return 1;
  }

  std::cout << PublicKeyFingerprint(pub) << '\n';
  WipeSeed(&seed);
  return 0;
}

}  // namespace homescreen::signing
