cmake_minimum_required(VERSION 3.20)
project(pfextractd LANGUAGES C CXX)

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

# ---- Warnings ----
if(MSVC)
    add_compile_options(/W4 /WX /permissive- /utf-8 /Zc:preprocessor)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

# ---- Hardening ----
# Cheap, always-on mitigations for the process that parses hostile input.
option(S2_HARDEN "Enable hardening flags" ON)
if(S2_HARDEN)
    if(MSVC)
        add_compile_options(/GS /guard:cf)
        add_link_options(/guard:cf /DYNAMICBASE /NXCOMPAT)
    else()
        add_compile_options(-fstack-protector-strong)
        # _FORTIFY_SOURCE needs optimisation to do anything and warns without it.
        add_compile_options($<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>)
        if(NOT APPLE)
            add_link_options(-Wl,-z,relro,-z,now -Wl,-z,noexecstack)
        endif()
    endif()
endif()

# ---- Sanitizers ----
# Requirement: ASan/UBSan/TSan legs. TSan matters most here — this is a threaded
# daemon calling a Rust library we assert is thread-safe.
set(S2_SANITIZE "" CACHE STRING "Sanitizer: address, undefined, thread, or empty")
set_property(CACHE S2_SANITIZE PROPERTY STRINGS "" address undefined thread)
if(S2_SANITIZE)
    if(MSVC)
        message(FATAL_ERROR "S2_SANITIZE is not supported with MSVC")
    endif()
    message(STATUS "Sanitizer enabled: ${S2_SANITIZE}")
    add_compile_options(-fsanitize=${S2_SANITIZE} -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=${S2_SANITIZE})
endif()

# ---- 3p root ----
set(PF_3P_DIR "/opt/PromptFence-3p" CACHE PATH "Third-party dependencies root")
set(TP "${PF_3P_DIR}")

add_library(boost_headers INTERFACE)
target_include_directories(boost_headers SYSTEM INTERFACE "${TP}/boost")

add_library(moodycamel INTERFACE)
target_include_directories(moodycamel SYSTEM INTERFACE "${TP}/moodycamel")

set(YAML_CPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(YAML_CPP_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
add_subdirectory("${TP}/yaml-cpp" "${CMAKE_BINARY_DIR}/yaml-cpp" EXCLUDE_FROM_ALL)
# yaml-cpp is 3p code — strip /WX so its warnings don't fail our build.
if(TARGET yaml-cpp)
    get_target_property(_opts yaml-cpp COMPILE_OPTIONS)
    if(_opts)
        list(REMOVE_ITEM _opts "/WX" "-Werror")
        set_target_properties(yaml-cpp PROPERTIES COMPILE_OPTIONS "${_opts}")
    endif()
    # Also disable specific warnings that yaml-cpp triggers on MSVC.
    if(MSVC)
        target_compile_options(yaml-cpp PRIVATE /WX- /wd4267)
    endif()
endif()

# ---- 3p: xberg FFI (prebuilt) ----
# Select by OS *and* architecture. Guessing the arch silently produced an
# x86_64 path on ARM64 hosts.
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _arch)
if(_arch MATCHES "^(x86_64|amd64)$")
    set(_arch_tag "x86_64")
elseif(_arch MATCHES "^(aarch64|arm64)$")
    set(_arch_tag "arm64")
else()
    message(FATAL_ERROR "Unsupported architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    if(_arch_tag STREQUAL "x86_64")
        set(XBERG_PKG "xberg-ffi-linux-x86_64")
    else()
        set(XBERG_PKG "xberg-ffi-linux-aarch64")
    endif()
    set(XBERG_SHARED "lib/libxberg_ffi.so")
    set(XBERG_SYS_DEPS pthread dl m)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    if(NOT _arch_tag STREQUAL "arm64")
        message(FATAL_ERROR
            "No xberg-ffi artifact is published for macOS x86_64 "
            "(only xberg-ffi-macos-arm64 exists). Build xberg-ffi from source "
            "for this target or build on arm64.")
    endif()
    set(XBERG_PKG "xberg-ffi-macos-arm64")
    set(XBERG_SHARED "lib/libxberg_ffi.dylib")
    find_library(SYS_LIB System REQUIRED)
    find_library(RESOLV_LIB resolv REQUIRED)
    set(XBERG_SYS_DEPS "${SYS_LIB}" "${RESOLV_LIB}")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    if(NOT _arch_tag STREQUAL "x86_64")
        message(FATAL_ERROR
            "No xberg-ffi artifact is published for Windows ARM64.")
    endif()
    set(XBERG_PKG "xberg-ffi-windows-x86_64")
    set(XBERG_SHARED "lib/xberg_ffi.dll")
    set(XBERG_SYS_DEPS ws2_32 userenv bcrypt ntdll advapi32)
else()
    message(FATAL_ERROR "Unsupported platform: ${CMAKE_SYSTEM_NAME}")
endif()

set(XBERG_DIR "${TP}/xberg/${XBERG_PKG}")
set(XBERG_LIB "${XBERG_DIR}/${XBERG_SHARED}")

if(NOT EXISTS "${XBERG_LIB}")
    set(_tarball "${XBERG_DIR}.tar.gz")
    if(NOT EXISTS "${_tarball}")
        message(FATAL_ERROR "xberg FFI not found: ${XBERG_LIB}\n"
                            "and no tarball at ${_tarball}")
    endif()
    message(STATUS "Extracting ${_tarball}...")
    execute_process(COMMAND ${CMAKE_COMMAND} -E tar xzf "${_tarball}"
                    WORKING_DIRECTORY "${TP}/xberg"
                    RESULT_VARIABLE _tar_rc)
    if(NOT _tar_rc EQUAL 0)
        message(FATAL_ERROR "Failed to extract ${_tarball}")
    endif()
endif()

add_library(xberg_ffi SHARED IMPORTED)
set_target_properties(xberg_ffi PROPERTIES
    IMPORTED_LOCATION "${XBERG_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${XBERG_DIR}/include")
set_property(TARGET xberg_ffi APPEND PROPERTY
    INTERFACE_LINK_LIBRARIES "${XBERG_SYS_DEPS}")

if(WIN32)
    # MSVC links against an import library, and the published Windows artifact
    # contains only xberg_ffi.dll -- no .lib and no static library. Fail here with
    # the reason rather than at link time with an unresolved-symbol wall.
    find_file(XBERG_IMPLIB NAMES xberg_ffi.dll.lib xberg_ffi.lib
              PATHS "${XBERG_DIR}/lib" NO_DEFAULT_PATH)
    if(NOT XBERG_IMPLIB)
        message(FATAL_ERROR
            "${XBERG_PKG} ships xberg_ffi.dll with no import library, so it "
            "cannot be linked on Windows. Generate one from the DLL's exports "
            "(dumpbin /exports + lib /def:) and set XBERG_IMPLIB, or build "
            "xberg-ffi from source for this target.")
    endif()
    set_target_properties(xberg_ffi PROPERTIES IMPORTED_IMPLIB "${XBERG_IMPLIB}")
else()
    set_target_properties(xberg_ffi PROPERTIES IMPORTED_NO_SONAME TRUE)
endif()

# ---- libte-log (shared logging) ----
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../libte-log"
                 "${CMAKE_BINARY_DIR}/libte-log" EXCLUDE_FROM_ALL)

# ---- libte-detect (MIME detection — used by workers) ----
if(NOT TARGET libte_detect)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../libte-detect"
                     "${CMAKE_BINARY_DIR}/libte-detect" EXCLUDE_FROM_ALL)
endif()

# ---- pfextractd library ----
add_library(pfextractd_lib STATIC
    src/config.cpp
    src/shared_memory.cpp
    src/tmpfs.cpp
    src/request_queue.cpp
    src/status_writer.cpp
    src/payload_reclaimer.cpp
    src/shm_reader.cpp
    src/xberg_processor.cpp
    src/output_writer.cpp
    src/worker_pool.cpp
    src/server.cpp
)
target_include_directories(pfextractd_lib PUBLIC include)
target_link_libraries(pfextractd_lib PUBLIC
    libte_log libte_detect boost_headers moodycamel yaml-cpp xberg_ffi)

find_package(Threads REQUIRED)
target_link_libraries(pfextractd_lib PUBLIC Threads::Threads)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # rt not needed — file-backed mmap only
endif()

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
    if(NOT TARGET gtest)
        add_subdirectory("${TE_GTEST_DIR}" "${CMAKE_BINARY_DIR}/googletest" EXCLUDE_FROM_ALL)
    endif()

    add_executable(s2_tests tests/test_s2.cpp)
    target_link_libraries(s2_tests PRIVATE pfextractd_lib gtest_main)
    # The tests drive the C stdio API directly — fixed-size buffers, /dev/full,
    # guard pages — and MSVC deprecates fopen et al under /W4 /WX. Scoped to the
    # test target only: production code has no raw fopen (see open_for_write in
    # output_writer.cpp), so the strict setting still covers what ships.
    if(MSVC)
        target_compile_definitions(s2_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME s2_tests COMMAND s2_tests)

    # xberg.h is C-only (cbindgen emits an enum and a typedef of the same name,
    # which C++ rejects), so the FFI declarations in xberg_processor.cpp are
    # written by hand. This C translation unit includes the real header and
    # static_asserts that those declarations still match it -- which is what
    # catches a changed signature or handle width at build time.
    add_executable(s2_xberg_abi tests/test_xberg_abi.c)
    set_target_properties(s2_xberg_abi PROPERTIES C_STANDARD 11)
    target_link_libraries(s2_xberg_abi PRIVATE xberg_ffi)
    add_test(NAME s2_xberg_abi COMMAND s2_xberg_abi)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR APPLE)
        set_tests_properties(s2_tests s2_xberg_abi PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${XBERG_DIR}/lib;DYLD_LIBRARY_PATH=${XBERG_DIR}/lib")
    endif()
endif()

# ---- Test tools ----
option(S2_BUILD_TOOLS "Build S2 test tools" ON)
if(S2_BUILD_TOOLS)
    add_executable(inject_request tools/inject_request.cpp)
    target_link_libraries(inject_request PRIVATE pfextractd_lib)
endif()
