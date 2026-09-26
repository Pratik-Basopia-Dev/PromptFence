# Windows MSVC x64.  Selected with:
#   cmake -S . -B build -G "Visual Studio 17 2022" -A x64
#         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-windows-msvc.cmake

if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Windows")
    message(FATAL_ERROR
        "toolchain-windows-msvc.cmake requires a Windows host.")
endif()

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
    CACHE STRING "Static CRT")

# /utf-8 required by spdlog's bundled fmt.
add_compile_options(/utf-8)
