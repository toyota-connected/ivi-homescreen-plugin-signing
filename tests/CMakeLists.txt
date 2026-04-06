#
# Copyright 2026 Toyota Connected North America
# SPDX-License-Identifier: Apache-2.0
#

include(FetchContent)
FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
    URL_HASH SHA256=7b42b4d6ed48810c5362c265a17faebe90dc2373c885e5216439d37927f02926
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# --- Test fixture: tiny dummy plugin .so ---------------------------------

add_library(test_dummy_plugin MODULE fixtures/dummy_plugin.c)
set_target_properties(test_dummy_plugin PROPERTIES
    PREFIX ""
    OUTPUT_NAME "libdummy_plugin"
    SUFFIX ".so")

# --- Unit tests ----------------------------------------------------------

add_executable(signing_unit_tests
    unit/test_elf_section.cc
    unit/test_ed25519_signer.cc
    unit/test_plugin_signer.cc
    unit/test_keygen_cli.cc
    unit/test_sign_plugin_cli.cc)
target_link_libraries(signing_unit_tests
    PRIVATE signing_core GTest::gtest GTest::gtest_main signing_compile_options)
target_compile_definitions(signing_unit_tests PRIVATE
    HOMESCREEN_TEST_OBJCOPY=\"${HOMESCREEN_SIGN_OBJCOPY}\"
    HOMESCREEN_TEST_DUMMY_PLUGIN=\"$<TARGET_FILE:test_dummy_plugin>\")
add_dependencies(signing_unit_tests test_dummy_plugin)

include(GoogleTest)
gtest_discover_tests(signing_unit_tests
    PROPERTIES LABELS unit
    DISCOVERY_TIMEOUT 30)

# --- Integration shell tests --------------------------------------------

set(_int_env
    "HOMESCREEN_SIGN_PLUGIN=$<TARGET_FILE:sign_plugin>"
    "HOMESCREEN_KEYGEN=$<TARGET_FILE:keygen>"
    "HOMESCREEN_TEST_DUMMY=$<TARGET_FILE:test_dummy_plugin>")

add_test(NAME integration_roundtrip
    COMMAND ${CMAKE_COMMAND} -E env ${_int_env}
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/roundtrip.sh)
add_test(NAME integration_tamper
    COMMAND ${CMAKE_COMMAND} -E env ${_int_env}
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/tamper.sh)
add_test(NAME integration_wrong_key
    COMMAND ${CMAKE_COMMAND} -E env ${_int_env}
            ${CMAKE_CURRENT_SOURCE_DIR}/integration/wrong_key.sh)

set_tests_properties(integration_roundtrip integration_tamper integration_wrong_key
    PROPERTIES LABELS integration)
