# macOS universal (arm64 + x86_64).  Selected with:
#   cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-macos-universal.cmake
#
# Produces a fat .a with both slices so a single archive serves Apple Silicon
# and Intel Macs.  Deployment target 13.0 per doc/2026-09-14-te-architecture.md §9.3.

if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin")
    message(FATAL_ERROR
        "toolchain-macos-universal.cmake was selected on ${CMAKE_HOST_SYSTEM_NAME}.")
endif()

set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64" CACHE STRING "Universal archive slices")
set(CMAKE_OSX_DEPLOYMENT_TARGET "13.0"      CACHE STRING "Minimum macOS version")
