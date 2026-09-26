# Windows MSVC x64.  Selected with:
#   cmake -S . -B build -G "Visual Studio 17 2022" -A x64 ^
#         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-windows-msvc.cmake
#
# The generator and -A x64 stay on the command line: a toolchain file cannot
# set CMAKE_GENERATOR, and forcing the architecture here would break the
# Visual Studio generator's own -A handling.

if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Windows")
    message(FATAL_ERROR
        "toolchain-windows-msvc.cmake requires a Windows host (found "
        "${CMAKE_HOST_SYSTEM_NAME}).")
endif()

# Static CRT (/MT, /MTd).  Honoured because CMake 3.20 sets CMP0091 to NEW.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
    CACHE STRING "Static CRT")

# /utf-8 required by spdlog's bundled fmt.
add_compile_options(/utf-8)
