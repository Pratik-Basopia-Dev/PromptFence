cmake_minimum_required(VERSION 3.20)
project(libte_log LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ---- Strict warnings ----
if(MSVC)
    add_compile_options(/W4 /WX)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

# ---- 3p root (inherit from parent or default) ----
if(NOT DEFINED PF_3P_DIR)
    set(PF_3P_DIR "/opt/PromptFence-3p" CACHE PATH "Third-party dependencies root")
endif()

# ---- spdlog (header-only from 3p) ----
set(TE_SPDLOG_DIR "${PF_3P_DIR}/spdlog"
    CACHE PATH "spdlog source tree")

if(NOT EXISTS "${TE_SPDLOG_DIR}/include/spdlog/spdlog.h")
    message(FATAL_ERROR "spdlog not found at ${TE_SPDLOG_DIR}")
endif()

# Use spdlog header-only (no compiled library).
add_library(spdlog_header_only INTERFACE)
target_include_directories(spdlog_header_only INTERFACE "${TE_SPDLOG_DIR}/include")

# ---- libte-log ----
add_library(libte_log STATIC src/log.cpp)
set_target_properties(libte_log PROPERTIES OUTPUT_NAME te-log)
target_include_directories(libte_log PUBLIC include)
target_link_libraries(libte_log PUBLIC spdlog_header_only)

# Async logging needs pthreads on Linux/macOS.
find_package(Threads REQUIRED)
target_link_libraries(libte_log PRIVATE Threads::Threads)
