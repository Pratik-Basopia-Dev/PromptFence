cmake_minimum_required(VERSION 3.20)
project(pfextractd LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ---- Compiler floors ----
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "11")
    message(FATAL_ERROR "GCC 11+ required")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang"
       AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "14")
    message(FATAL_ERROR "Clang 14+ required")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC"
       AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "19.29")
    message(FATAL_ERROR "MSVC 19.29+ required")
endif()

# ---- Strict warnings ----
if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

# ---- 3p root (default: /opt/PromptFence-3p, overridable) ----
set(PF_3P_DIR "/opt/PromptFence-3p" CACHE PATH "Third-party dependencies root")
set(TP "${PF_3P_DIR}")

# ---- 3p: Boost (header-only, from 3p/boost) ----
add_library(boost_headers INTERFACE)
target_include_directories(boost_headers INTERFACE "${TP}/boost")

# ---- 3p: moodycamel::ConcurrentQueue (header-only) ----
add_library(moodycamel INTERFACE)
target_include_directories(moodycamel INTERFACE "${TP}/moodycamel")

# ---- 3p: yaml-cpp ----
set(YAML_CPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(YAML_CPP_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
add_subdirectory("${TP}/yaml-cpp" "${CMAKE_BINARY_DIR}/yaml-cpp" EXCLUDE_FROM_ALL)

# ---- 3p: spdlog (header-only) ----
add_library(spdlog_headers INTERFACE)
target_include_directories(spdlog_headers INTERFACE "${TP}/spdlog/include")

# ---- 3p: xberg FFI (prebuilt shared library) ----
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(XBERG_DIR "${TP}/xberg/xberg-ffi-linux-x86_64")
    set(XBERG_LIB "${XBERG_DIR}/lib/libxberg_ffi.so")
    set(XBERG_SYS_DEPS pthread dl m)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    set(XBERG_DIR "${TP}/xberg/xberg-ffi-macos-arm64")
    set(XBERG_LIB "${XBERG_DIR}/lib/libxberg_ffi.dylib")
    find_library(SYS_LIB System REQUIRED)
    find_library(RESOLV_LIB resolv REQUIRED)
    set(XBERG_SYS_DEPS "${SYS_LIB}" "${RESOLV_LIB}")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(XBERG_DIR "${TP}/xberg/xberg-ffi-windows-x86_64")
    set(XBERG_LIB "${XBERG_DIR}/lib/xberg_ffi.dll")
    set(XBERG_SYS_DEPS ws2_32 userenv bcrypt ntdll advapi32)
endif()

# Extract tarball if needed.
if(NOT EXISTS "${XBERG_LIB}")
    set(_tarball "${XBERG_DIR}.tar.gz")
    if(EXISTS "${_tarball}")
        message(STATUS "Extracting ${_tarball}...")
        execute_process(COMMAND ${CMAKE_COMMAND} -E tar xzf "${_tarball}"
                        WORKING_DIRECTORY "${TP}/xberg")
    else()
        message(FATAL_ERROR "xberg FFI not found at ${XBERG_LIB}")
    endif()
endif()

add_library(xberg_ffi SHARED IMPORTED)
set_target_properties(xberg_ffi PROPERTIES
    IMPORTED_LOCATION "${XBERG_LIB}"
    IMPORTED_NO_SONAME TRUE
    INTERFACE_INCLUDE_DIRECTORIES "${XBERG_DIR}/include"
)
set_property(TARGET xberg_ffi APPEND PROPERTY
    INTERFACE_LINK_LIBRARIES "${XBERG_SYS_DEPS}")

# ---- libte-log (shared logging) ----
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../libte-log"
                 "${CMAKE_BINARY_DIR}/libte-log" EXCLUDE_FROM_ALL)

# ---- pfextractd library (for tests) ----
add_library(pfextractd_lib STATIC
    src/config.cpp
    src/shared_memory.cpp
    src/request_queue.cpp
    src/shm_reader.cpp
    src/xberg_processor.cpp
    src/output_writer.cpp
    src/worker_pool.cpp
    src/server.cpp
)
target_include_directories(pfextractd_lib PUBLIC include)
target_link_libraries(pfextractd_lib PUBLIC
    libte_log
    boost_headers
    moodycamel
    yaml-cpp
    xberg_ffi
)
find_package(Threads REQUIRED)
target_link_libraries(pfextractd_lib PUBLIC Threads::Threads)

# Platform: need rt on Linux for shared memory.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(pfextractd_lib PUBLIC rt)
endif()

# ---- pfextractd executable ----
add_executable(pfextractd src/main.cpp)
target_link_libraries(pfextractd PRIVATE pfextractd_lib)

# ---- Tests ----
option(S2_BUILD_TESTS "Build S2 unit tests" ON)
if(S2_BUILD_TESTS)
    enable_testing()

    set(TE_GTEST_DIR "${TP}/googletest" CACHE PATH "GoogleTest source tree")
    if(NOT EXISTS "${TE_GTEST_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "GoogleTest not found at ${TE_GTEST_DIR}")
    endif()

    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    add_subdirectory("${TE_GTEST_DIR}" "${CMAKE_BINARY_DIR}/googletest"
                     EXCLUDE_FROM_ALL)

    add_executable(s2_tests tests/test_s2.cpp)
    target_link_libraries(s2_tests PRIVATE pfextractd_lib gtest_main)
    add_test(NAME s2_tests COMMAND s2_tests)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        set_tests_properties(s2_tests PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${XBERG_DIR}/lib")
    endif()
endif()
