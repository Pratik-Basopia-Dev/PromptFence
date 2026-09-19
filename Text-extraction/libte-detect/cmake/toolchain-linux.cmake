# Linux x86_64 native build.  Selected with:
#   cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-linux.cmake
#
# Near-empty by design: native Linux needs no special settings.  The compiler
# is deliberately NOT pinned — a hard-coded g++-11 would break a newer runner;
# the CMakeLists floor already rejects too-old compilers.  x86_64 and aarch64
# are separate native builds on separate machines.

if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR
        "toolchain-linux.cmake was selected on ${CMAKE_HOST_SYSTEM_NAME}. "
        "Use toolchain-macos-universal.cmake or toolchain-windows-msvc.cmake instead.")
endif()
