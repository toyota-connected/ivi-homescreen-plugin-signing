#
# Copyright 2026 Toyota Connected North America
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

cmake_minimum_required(VERSION 3.19)

project(ivi-homescreen-plugin-signing
        VERSION 0.1.0
        DESCRIPTION "Ed25519 keygen + ELF .note signing tools for ivi-homescreen plugins"
        LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

option(BUILD_TESTING "Build unit + integration tests" ON)
option(ENABLE_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

# --- Dependencies --------------------------------------------------------

find_package(OpenSSL 3.0 REQUIRED)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBELF REQUIRED IMPORTED_TARGET libelf)

# Locate objcopy at configure time so the tools can record an absolute
# default. Users may still override it via --objcopy at run time.
find_program(HOMESCREEN_SIGN_OBJCOPY
    NAMES objcopy llvm-objcopy
    DOC "GNU objcopy (or llvm-objcopy) used by sign_plugin to embed the .note.homescreen.sig section")
if(NOT HOMESCREEN_SIGN_OBJCOPY)
    message(FATAL_ERROR "objcopy or llvm-objcopy not found; install binutils or set HOMESCREEN_SIGN_OBJCOPY")
endif()
message(STATUS "Using objcopy: ${HOMESCREEN_SIGN_OBJCOPY}")

# --- Compile flags -------------------------------------------------------

add_library(signing_compile_options INTERFACE)
target_compile_options(signing_compile_options INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
    -Wnon-virtual-dtor -Wold-style-cast -Wcast-align -Wunused
    -Woverloaded-virtual -Wmisleading-indentation -Wnull-dereference
    -Wdouble-promotion -Wformat=2)
if(ENABLE_WARNINGS_AS_ERRORS)
    target_compile_options(signing_compile_options INTERFACE -Werror)
endif()

# --- Subdirs -------------------------------------------------------------

add_subdirectory(tools)

if(BUILD_TESTING)
    enable_testing()
    add_subdirectory(tests)
endif()
