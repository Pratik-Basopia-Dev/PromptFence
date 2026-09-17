# Superbuild for the PromptFence Text Extraction components.
#
# Responsibility: fix the language standard, reject toolchains whose C++20 is too
# incomplete, own the TE_* options, and pull in the shared warning/sanitizer/
# coverage policy before any target is defined. Per-component build rules belong
# in that component's own CMakeLists.txt, not here.
cmake_minimum_required(VERSION 3.20)
project(promptfence_te LANGUAGES CXX
        DESCRIPTION "PromptFence Text Extraction: detection, redaction, extraction")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)          # -std=c++20, never -std=gnu++20
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Reject toolchains whose C++20 is too incomplete for <span> and <bit>.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 11)
  message(FATAL_ERROR "GCC 11 or newer required (found ${CMAKE_CXX_COMPILER_VERSION})")
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 14)
  message(FATAL_ERROR "Clang 14 or newer required (found ${CMAKE_CXX_COMPILER_VERSION})")
elseif(MSVC AND MSVC_VERSION LESS 1929)
  message(FATAL_ERROR "MSVC 19.29 (VS 2019 16.10) or newer required")
endif()

option(TE_BUILD_TESTS "Build the GoogleTest suites" ON)
option(TE_COVERAGE    "Instrument for coverage and define the te-coverage target" OFF)
option(TE_FUZZ        "Build libFuzzer targets (requires Clang)" OFF)
set(TE_SANITIZE "" CACHE STRING "Semicolon list of sanitizers, e.g. address;undefined")

list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)
include(TeWarnings)
include(TeSanitizers)
include(TeCoverage)

if(TE_BUILD_TESTS)
  enable_testing()
  include(FetchContent)
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.15.2          # pinned: a floating tag is not a reproducible build
    GIT_SHALLOW    TRUE)
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  set(BUILD_GMOCK ON CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
endif()

add_subdirectory(libte-detect)

te_define_coverage_target()
