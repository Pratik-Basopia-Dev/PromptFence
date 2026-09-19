# Imported target for the prebuilt xberg FFI shared library.
#
# Creates:  xberg_ffi  (IMPORTED SHARED)
#
# Selects the correct library and platform link dependencies automatically.
# The prebuilt tarballs must be extracted under 3p/xberg/.

set(_xberg_root "${PF_3P_DIR}/xberg")

# --- Platform library path ---
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(_xberg_extract_dir "xberg-ffi-linux-x86_64")
    set(_xberg_lib "${_xberg_root}/${_xberg_extract_dir}/lib/libxberg_ffi.so")
    set(_xberg_deps pthread dl m)

elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    set(_xberg_extract_dir "xberg-ffi-macos-arm64")
    set(_xberg_lib "${_xberg_root}/${_xberg_extract_dir}/lib/libxberg_ffi.dylib")
    find_library(_xberg_system System REQUIRED)
    find_library(_xberg_resolv resolv REQUIRED)
    set(_xberg_deps "${_xberg_system}" "${_xberg_resolv}")

elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(_xberg_extract_dir "xberg-ffi-windows-x86_64")
    set(_xberg_lib "${_xberg_root}/${_xberg_extract_dir}/lib/xberg_ffi.dll")
    set(_xberg_deps ws2_32 userenv bcrypt ntdll advapi32)

else()
    message(FATAL_ERROR "Unsupported platform: ${CMAKE_SYSTEM_NAME}")
endif()

set(_xberg_include "${_xberg_root}/${_xberg_extract_dir}/include")

# Extract tarball if not already done.
if(NOT EXISTS "${_xberg_lib}")
    set(_tarball "${_xberg_root}/${_xberg_extract_dir}.tar.gz")
    if(NOT EXISTS "${_tarball}")
        message(FATAL_ERROR
            "xberg FFI tarball not found at:\n  ${_tarball}\n"
            "Download the prebuilt for your platform into 3p/xberg/.")
    endif()
    message(STATUS "Extracting ${_tarball} ...")
    execute_process(
        COMMAND ${CMAKE_COMMAND} -E tar xzf "${_tarball}"
        WORKING_DIRECTORY "${_xberg_root}"
        RESULT_VARIABLE _tar_result)
    if(NOT _tar_result EQUAL 0)
        message(FATAL_ERROR "Failed to extract ${_tarball}")
    endif()
endif()

if(NOT EXISTS "${_xberg_lib}")
    message(FATAL_ERROR "xberg FFI library not found at:\n  ${_xberg_lib}")
endif()

# --- Imported target ---
add_library(xberg_ffi SHARED IMPORTED)
set_target_properties(xberg_ffi PROPERTIES
    IMPORTED_LOCATION                 "${_xberg_lib}"
    INTERFACE_INCLUDE_DIRECTORIES     "${_xberg_include}"
)
set_property(TARGET xberg_ffi APPEND PROPERTY
    INTERFACE_LINK_LIBRARIES "${_xberg_deps}")

# On Linux, set the SONAME import.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set_target_properties(xberg_ffi PROPERTIES
        IMPORTED_NO_SONAME TRUE)
endif()
