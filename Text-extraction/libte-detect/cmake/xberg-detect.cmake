# Imported target for the xberg-detect-ffi Rust static archive.
#
# Creates:  xberg_detect_ffi  (IMPORTED STATIC)
#
# Selects the correct archive and platform link dependencies automatically.
# The archive must already exist — run 3p/xberg-detect-ffi/build.sh first.

set(_ffi_root "${PF_3P_DIR}/xberg-detect-ffi")

# --- Detect architecture ---
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _arch)
if(_arch MATCHES "^(x86_64|amd64)$")
    set(_arch_tag "x86_64")
elseif(_arch MATCHES "^(aarch64|arm64)$")
    set(_arch_tag "aarch64")
else()
    message(FATAL_ERROR "Unsupported architecture for xberg-detect-ffi: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

# --- Platform archive path ---
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(_ffi_lib "${_ffi_root}/lib/linux-${_arch_tag}/libxberg_detect_ffi.a")
    set(_ffi_deps pthread dl m)

elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    set(_ffi_lib "${_ffi_root}/lib/macos-universal/libxberg_detect_ffi.a")
    find_library(_ffi_system System REQUIRED)
    find_library(_ffi_resolv resolv REQUIRED)
    set(_ffi_deps "${_ffi_system}" "${_ffi_resolv}")

elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(_ffi_lib "${_ffi_root}/lib/windows-x86_64/xberg_detect_ffi.lib")
    set(_ffi_deps ws2_32 userenv bcrypt ntdll advapi32)

else()
    message(FATAL_ERROR "Unsupported platform: ${CMAKE_SYSTEM_NAME}")
endif()

if(NOT EXISTS "${_ffi_lib}")
    message(FATAL_ERROR
        "xberg-detect-ffi archive not found at:\n  ${_ffi_lib}\n"
        "Run  3p/xberg-detect-ffi/build.sh  (or build.ps1 on Windows) first.")
endif()

# --- Imported target ---
add_library(xberg_detect_ffi STATIC IMPORTED)
set_target_properties(xberg_detect_ffi PROPERTIES
    IMPORTED_LOCATION                 "${_ffi_lib}"
    INTERFACE_INCLUDE_DIRECTORIES     "${_ffi_root}/include"
)
set_property(TARGET xberg_detect_ffi APPEND PROPERTY
    INTERFACE_LINK_LIBRARIES "${_ffi_deps}")
