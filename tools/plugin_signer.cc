// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include "plugin_signer.h"

#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>

#include "elf_section.h"

extern char** environ;

namespace homescreen::signing {

namespace {

std::string Basename(const std::string& path) {
  const std::size_t slash = path.find_last_of('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

bool ReadFile(const std::string& path,
              std::vector<std::uint8_t>* out,
              std::string* error) {
  std::ifstream f(path, std::ios::binary);
  if (!f) {
    *error = "open " + path + " for reading failed";
    return false;
  }
  f.seekg(0, std::ios::end);
  const std::streampos size = f.tellg();
  if (size < 0) {
    *error = "tellg(" + path + ") failed";
    return false;
  }
  f.seekg(0, std::ios::beg);
  out->resize(static_cast<std::size_t>(size));
  if (size > 0) {
    f.read(reinterpret_cast<char*>(out->data()), size);
    if (!f) {
      *error = "read " + path + " failed";
      return false;
    }
  }
  return true;
}

bool RunObjcopy(const std::string& objcopy_path,
                const std::vector<std::string>& args,
                std::string* error) {
  std::vector<char*> argv;
  argv.reserve(args.size() + 2);
  argv.push_back(const_cast<char*>(objcopy_path.c_str()));
  for (const auto& a : args) {
    argv.push_back(const_cast<char*>(a.c_str()));
  }
  argv.push_back(nullptr);

  pid_t pid = 0;
  const int rc = posix_spawnp(&pid, objcopy_path.c_str(), nullptr, nullptr,
                              argv.data(), environ);
  if (rc != 0) {
    *error = "posix_spawnp(" + objcopy_path + "): " + std::strerror(rc);
    return false;
  }
  int status = 0;
  if (waitpid(pid, &status, 0) < 0) {
    *error = std::string("waitpid: ") + std::strerror(errno);
    return false;
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    *error = objcopy_path + " exited with status " +
             std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return false;
  }
  return true;
}

// Embed (or replace) the .note.homescreen.sig section with the contents
// of `payload_path`. Writes the result to `dst`.
bool EmbedSection(const std::string& objcopy_path,
                  const std::string& src,
                  const std::string& dst,
                  const std::string& payload_path,
                  std::string* error) {
  const std::string section_name(kSignatureSectionName);
  const std::vector<std::string> args = {
      "--remove-section",
      section_name,
      "--add-section",
      section_name + "=" + payload_path,
      "--set-section-flags",
      section_name + "=noload,readonly",
      src,
      dst,
  };
  return RunObjcopy(objcopy_path, args, error);
}

bool WriteAtomic(const std::string& path,
                 const std::vector<std::uint8_t>& data,
                 std::string* error) {
  const std::string tmp = path + ".tmp.signing";
  const int fd =
      ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) {
    *error = "open(" + tmp + "): " + std::strerror(errno);
    return false;
  }
  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      *error = "write(" + tmp + "): " + std::strerror(errno);
      ::close(fd);
      ::unlink(tmp.c_str());
      return false;
    }
    written += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) < 0) {
    *error = "fsync(" + tmp + "): " + std::strerror(errno);
    ::close(fd);
    ::unlink(tmp.c_str());
    return false;
  }
  ::close(fd);
  if (::rename(tmp.c_str(), path.c_str()) < 0) {
    *error = "rename(" + tmp + " -> " + path + "): " + std::strerror(errno);
    ::unlink(tmp.c_str());
    return false;
  }
  return true;
}

std::string MakeTempPath(const std::string& base, const char* suffix) {
  return base + ".sig-tmp-" + std::to_string(::getpid()) + suffix;
}

std::vector<std::uint8_t> BuildMessage(
    const std::string& basename,
    const std::vector<std::uint8_t>& file_bytes) {
  std::vector<std::uint8_t> msg;
  msg.reserve(basename.size() + 1 + file_bytes.size());
  msg.insert(msg.end(), basename.begin(), basename.end());
  msg.push_back(0);
  msg.insert(msg.end(), file_bytes.begin(), file_bytes.end());
  return msg;
}

}  // namespace

bool SignPlugin(const std::string& plugin_path,
                const SeedBytes& seed,
                const PluginSignerOptions& options,
                std::string* error) {
  if (!error) {
    return false;
  }

  // Step 1: write a 64-byte zero payload to a temp file.
  const std::string zero_payload = MakeTempPath(plugin_path, ".zero");
  {
    const std::vector<std::uint8_t> zeros(kSignaturePayloadSize, 0);
    if (!WriteAtomic(zero_payload, zeros, error)) {
      return false;
    }
  }

  // Step 2: produce a copy of the plugin with the zero-filled section
  // embedded. The layout of this file is identical to the final signed
  // file because objcopy is only invoked once.
  const std::string staged = MakeTempPath(plugin_path, ".staged");
  if (!EmbedSection(options.objcopy_path, plugin_path, staged, zero_payload,
                    error)) {
    ::unlink(zero_payload.c_str());
    return false;
  }
  ::unlink(zero_payload.c_str());

  // Step 3: locate the section in the staged file.
  SignatureSectionLocation loc{};
  if (!FindSignatureSection(staged, &loc, error)) {
    ::unlink(staged.c_str());
    return false;
  }
  if (loc.size != kSignaturePayloadSize) {
    *error = "embedded signature section has unexpected size " +
             std::to_string(loc.size);
    ::unlink(staged.c_str());
    return false;
  }

  // Step 4: read the staged file (which contains zeros at loc.offset)
  // and build the canonical signed message.
  std::vector<std::uint8_t> file_bytes;
  if (!ReadFile(staged, &file_bytes, error)) {
    ::unlink(staged.c_str());
    return false;
  }
  if (loc.offset > file_bytes.size() ||
      loc.offset + loc.size > file_bytes.size()) {
    *error = "signature section offset out of bounds";
    ::unlink(staged.c_str());
    return false;
  }
  // Defensive: ensure the staged bytes really are zero before signing.
  for (std::uint64_t i = 0; i < loc.size; ++i) {
    if (file_bytes[loc.offset + i] != 0) {
      *error = "staged signature region is not zero-filled";
      ::unlink(staged.c_str());
      return false;
    }
  }

  const std::vector<std::uint8_t> msg =
      BuildMessage(Basename(plugin_path), file_bytes);

  SignatureBytes sig{};
  if (!Sign(seed, msg.data(), msg.size(), &sig, error)) {
    ::unlink(staged.c_str());
    return false;
  }

  // Step 5: patch the signature bytes into the staged file in place.
  std::memcpy(file_bytes.data() + loc.offset, sig.data(), sig.size());
  if (!WriteAtomic(staged, file_bytes, error)) {
    ::unlink(staged.c_str());
    return false;
  }

  // Step 6: replace the original.
  if (::rename(staged.c_str(), plugin_path.c_str()) < 0) {
    *error = "rename(" + staged + " -> " + plugin_path +
             "): " + std::strerror(errno);
    ::unlink(staged.c_str());
    return false;
  }
  return true;
}

bool VerifyPlugin(const std::string& plugin_path,
                  const PublicKeyBytes& pub,
                  std::string* error) {
  if (!error) {
    return false;
  }

  SignatureSectionLocation loc{};
  if (!FindSignatureSection(plugin_path, &loc, error)) {
    return false;
  }
  if (loc.size != kSignaturePayloadSize) {
    *error =
        "signature section has unexpected size " + std::to_string(loc.size);
    return false;
  }

  std::vector<std::uint8_t> file_bytes;
  if (!ReadFile(plugin_path, &file_bytes, error)) {
    return false;
  }
  if (loc.offset > file_bytes.size() ||
      loc.offset + loc.size > file_bytes.size()) {
    *error = "signature section offset out of bounds";
    return false;
  }

  SignatureBytes sig{};
  std::memcpy(sig.data(), file_bytes.data() + loc.offset, sig.size());
  std::memset(file_bytes.data() + loc.offset, 0, loc.size);

  const std::vector<std::uint8_t> msg =
      BuildMessage(Basename(plugin_path), file_bytes);
  return Verify(pub, msg.data(), msg.size(), sig, error);
}

}  // namespace homescreen::signing
