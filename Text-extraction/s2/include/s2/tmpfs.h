/// @file tmpfs.h
/// @brief Cross-platform RAM-backed filesystem: verify, mount, and tear down.
///
/// Provides identical behavior on Linux, macOS, and Windows:
///   - Linux:   mount -t tmpfs (needs CAP_SYS_ADMIN)
///   - macOS:   hdiutil RAM disk + HFS+ format (no root needed)
///   - Windows: page-file-backed VHD via virtdisk.dll (no admin for attach)
///
/// All three are RAM-resident by default, swappable under memory pressure —
/// identical performance semantics.

#ifndef S2_TMPFS_H
#define S2_TMPFS_H

#include <cstddef>
#include <string>

namespace s2 {

/// Check if the given directory is on RAM-backed storage.
/// Linux: statfs + TMPFS_MAGIC.  macOS: RAM disk device.  Windows: DRIVE_RAMDISK.
bool is_tmpfs(const std::string& path) noexcept;

/// Mount a RAM-backed filesystem at @p path with at least @p size bytes.
/// Returns the path to use (may differ from input on macOS/Windows).
/// Throws on unrecoverable failure.  Idempotent: returns immediately if
/// @p path is already RAM-backed.
///
/// @param path   Directory to back with RAM.
/// @param size   Minimum capacity in bytes.
/// @return       The actual usable path (== @p path on Linux, may be a
///               symlink target on macOS, or a drive letter on Windows).
std::string mount_tmpfs(const std::string& path, std::size_t size);

/// Tear down a RAM-backed mount created by mount_tmpfs().
/// Best-effort: logs warnings on failure, never throws.
/// Safe to call even if mount_tmpfs() was never called (no-op).
void unmount_tmpfs(const std::string& path) noexcept;

/// Legacy API: verify + warn.  Does NOT mount.
void ensure_tmpfs(const std::string& path, std::size_t size);

}  // namespace s2

#endif  // S2_TMPFS_H
