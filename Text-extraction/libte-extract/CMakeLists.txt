cmake_minimum_required(VERSION 3.20)
project(libte_extract LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ---- Compiler floors ----
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "11")
    message(FATAL_ERROR "GCC 11+ required (found ${CMAKE_CXX_COMPILER_VERSION})")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "14")
    message(FATAL_ERROR "Clang 14+ required (found ${CMAKE_CXX_COMPILER_VERSION})")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC"
       AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "19.29")
    message(FATAL_ERROR "MSVC 19.29+ required (found ${CMAKE_CXX_COMPILER_VERSION})")
endif()

# ---- Strict warnings ----
if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

# ---- 3p root (default: /opt/PromptFence-3p, overridable) ----
set(PF_3P_DIR "/opt/PromptFence-3p" CACHE PATH "Third-party dependencies root")

# ---- xberg FFI (prebuilt shared library) ----
if(NOT TARGET xberg_ffi)
    include(cmake/xberg-ffi.cmake)
endif()

# ---- libte-log (shared logging) ----
if(NOT TARGET libte_log)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../libte-log"
                     "${CMAKE_BINARY_DIR}/libte-log-from-extract" EXCLUDE_FROM_ALL)
endif()

# ---- libte-extract ----
add_library(libte_extract STATIC src/extract.cpp)
set_target_properties(libte_extract PROPERTIES OUTPUT_NAME te-extract)
target_include_directories(libte_extract PUBLIC include)
target_link_libraries(libte_extract PRIVATE xberg_ffi)
target_link_libraries(libte_extract PUBLIC libte_log)

# ---- Tests ----
option(TE_BUILD_TESTS "Build unit tests" ON)
if(TE_BUILD_TESTS)
    enable_testing()

    set(TE_GTEST_DIR "${PF_3P_DIR}/googletest"
        CACHE PATH "GoogleTest source tree")

    if(NOT EXISTS "${TE_GTEST_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "GoogleTest not found at ${TE_GTEST_DIR}")
    endif()

    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    if(NOT TARGET gtest)
        add_subdirectory("${TE_GTEST_DIR}" "${CMAKE_BINARY_DIR}/googletest"
                         EXCLUDE_FROM_ALL)
    endif()

    add_executable(te_extract_tests test/test_extract.cpp)
    target_link_libraries(te_extract_tests PRIVATE libte_extract xberg_ffi gtest_main)
    add_test(NAME te_extract_tests COMMAND te_extract_tests)

    # Ensure the xberg shared library is findable at test time.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        set_tests_properties(te_extract_tests PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:xberg_ffi>")
    endif()
endif()

# ---- Coverage (Linux only) ----
option(TE_COVERAGE "Enable gcov coverage" OFF)
if(TE_COVERAGE)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "Coverage requires GCC or Clang")
    endif()
    target_compile_options(libte_extract PRIVATE --coverage -fprofile-update=atomic)
    target_link_options(libte_extract PRIVATE --coverage)
    target_compile_options(te_extract_tests PRIVATE --coverage -fprofile-update=atomic)
    target_link_options(te_extract_tests PRIVATE --coverage)
endif()
