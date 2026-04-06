#
# Copyright 2026 Toyota Connected North America
# SPDX-License-Identifier: Apache-2.0
#

# Shared static library so the same code is exercised by both CLI tools
# and the unit tests.
add_library(signing_core STATIC
    elf_section.cc
    ed25519_signer.cc
    plugin_signer.cc
    keygen_cli.cc
    sign_plugin_cli.cc)
target_include_directories(signing_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(signing_core
    PUBLIC  OpenSSL::Crypto PkgConfig::LIBELF
    PRIVATE signing_compile_options)
target_compile_definitions(signing_core PRIVATE
    HOMESCREEN_DEFAULT_OBJCOPY=\"${HOMESCREEN_SIGN_OBJCOPY}\")
set_property(TARGET signing_core PROPERTY POSITION_INDEPENDENT_CODE ON)

add_executable(keygen keygen.cc)
target_link_libraries(keygen PRIVATE signing_core signing_compile_options)

add_executable(sign_plugin sign_plugin.cc)
target_link_libraries(sign_plugin PRIVATE signing_core signing_compile_options)

install(TARGETS keygen sign_plugin RUNTIME DESTINATION bin)
