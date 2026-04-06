// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#include "elf_section.h"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <memory>

#include <gelf.h>
#include <libelf.h>

namespace homescreen::signing {

namespace {

struct FdCloser {
  void operator()(int* fd) const noexcept {
    if (fd && *fd >= 0) {
      ::close(*fd);
    }
    delete fd;
  }
};

struct ElfCloser {
  void operator()(Elf* e) const noexcept {
    if (e) {
      elf_end(e);
    }
  }
};

}  // namespace

bool FindSignatureSection(const std::string& elf_path,
                          SignatureSectionLocation* out,
                          std::string* error) {
  if (!out || !error) {
    if (error) {
      *error = "FindSignatureSection: null out parameter";
    }
    return false;
  }

  if (elf_version(EV_CURRENT) == EV_NONE) {
    *error = "libelf version mismatch";
    return false;
  }

  const std::unique_ptr<int, FdCloser> fd(
      new int(::open(elf_path.c_str(), O_RDONLY | O_CLOEXEC)));
  if (*fd < 0) {
    *error = "open(" + elf_path + "): " + std::strerror(errno);
    return false;
  }

  const std::unique_ptr<Elf, ElfCloser> elf(elf_begin(*fd, ELF_C_READ, nullptr));
  if (!elf) {
    *error = std::string("elf_begin: ") + elf_errmsg(-1);
    return false;
  }

  if (elf_kind(elf.get()) != ELF_K_ELF) {
    *error = elf_path + " is not an ELF file";
    return false;
  }

  std::size_t shstrndx = 0;
  if (elf_getshdrstrndx(elf.get(), &shstrndx) != 0) {
    *error = std::string("elf_getshdrstrndx: ") + elf_errmsg(-1);
    return false;
  }

  Elf_Scn* scn = nullptr;
  while ((scn = elf_nextscn(elf.get(), scn)) != nullptr) {
    GElf_Shdr shdr{};
    if (gelf_getshdr(scn, &shdr) != &shdr) {
      *error = std::string("gelf_getshdr: ") + elf_errmsg(-1);
      return false;
    }
    const char* name = elf_strptr(elf.get(), shstrndx, shdr.sh_name);
    if (name == nullptr) {
      continue;
    }
    if (kSignatureSectionName == name) {
      out->offset = static_cast<std::uint64_t>(shdr.sh_offset);
      out->size = static_cast<std::uint64_t>(shdr.sh_size);
      return true;
    }
  }

  *error = "section " + std::string(kSignatureSectionName) + " not found in " +
           elf_path;
  return false;
}

}  // namespace homescreen::signing
