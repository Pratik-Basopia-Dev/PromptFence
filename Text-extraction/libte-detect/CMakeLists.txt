# Builds libte-detect: the static library that resolves a file's type from its
# bytes plus an optional filename hint.
#
# Two source files by design (src/tables.cpp, src/identify.cpp); keep both source
# lists alphabetical. src/ is a PRIVATE include directory: include/te/detect.h is
# the only public header, so any install() rule added here must publish include/
# alone and never src/detect_internal.h.
cmake_minimum_required(VERSION 3.20)

# Allow this directory to be configured directly, not only through the superbuild.
if(NOT DEFINED PROJECT_NAME OR NOT PROJECT_NAME STREQUAL "promptfence_te")
  project(libte_detect LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/../cmake)
  include(TeWarnings)
  include(TeSanitizers)
  include(TeCoverage)
  option(TE_BUILD_TESTS "Build the GoogleTest suites" OFF)
endif()

add_library(libte_detect STATIC
  src/identify.cpp
  src/tables.cpp)
add_library(te::detect ALIAS libte_detect)

target_include_directories(libte_detect
  PUBLIC  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
          $<INSTALL_INTERFACE:include>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_features(libte_detect PUBLIC cxx_std_20)
set_target_properties(libte_detect PROPERTIES OUTPUT_NAME te-detect)
te_set_warnings(libte_detect)
te_apply_sanitizers(libte_detect)
te_apply_coverage(libte_detect)

if(TE_BUILD_TESTS)
  add_executable(te_detect_tests
    test/fixtures.cpp
    test/test_concurrency.cpp
    test/test_identify.cpp
    test/test_tables.cpp)
  find_package(Threads REQUIRED)  # test_concurrency.cpp only; the library needs no threads.
  target_link_libraries(te_detect_tests PRIVATE libte_detect GTest::gtest_main
                                                Threads::Threads)
  target_include_directories(te_detect_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/test)
  te_set_warnings(te_detect_tests)
  te_apply_sanitizers(te_detect_tests)
  te_apply_coverage(te_detect_tests)
  include(GoogleTest)
  gtest_discover_tests(te_detect_tests)
endif()

# TE_FUZZ is the superbuild's name for the same switch; accept either so this
# directory behaves the same standalone and under the superbuild.
option(TE_DETECT_FUZZ "Build the libFuzzer target (requires Clang)" OFF)
if(TE_DETECT_FUZZ OR TE_FUZZ)
  add_subdirectory(fuzz)
endif()
