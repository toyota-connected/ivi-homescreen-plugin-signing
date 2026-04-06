// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#ifndef TOOLS_ELF_SECTION_H_
#define TOOLS_ELF_SECTION_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace homescreen::signing {

// Canonical ELF section name used to carry the Ed25519 plugin signature.
inline constexpr std::string_view kSignatureSectionName =
    ".note.homescreen.sig";

// Length in bytes of an Ed25519 signature payload.
inline constexpr std::size_t kSignaturePayloadSize = 64;

// Result of locating the signature section in an ELF file.
struct SignatureSectionLocation {
  std::uint64_t offset;  // Byte offset of the section payload from BOF.
  std::uint64_t size;    // Section size in bytes.
};

// Locate the signature section in `elf_path` by walking the section header
// table with libelf. On success populates `out` and returns true. On
// failure populates `error` with a human-readable description and returns
// false.
//
// The lookup is read-only and never executes any bytes from the ELF file.
// All offsets are bounds-checked against the file size by callers.
bool FindSignatureSection(const std::string& elf_path,
                          SignatureSectionLocation* out,
                          std::string* error);

}  // namespace homescreen::signing

#endif  // TOOLS_ELF_SECTION_H_
