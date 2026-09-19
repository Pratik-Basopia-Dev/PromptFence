# Linux x86_64 native build.  Selected with:
#   cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-linux.cmake

if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR
        "toolchain-linux.cmake was selected on ${CMAKE_HOST_SYSTEM_NAME}. "
        "Use toolchain-macos-universal.cmake or toolchain-windows-msvc.cmake instead.")
endif()
