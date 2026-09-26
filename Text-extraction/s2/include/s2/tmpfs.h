/// @file tmpfs.h
/// @brief Verify or mount tmpfs at a given path. Cross-platform.

#ifndef S2_TMPFS_H
#define S2_TMPFS_H

#include <cstddef>
#include <string>

namespace s2 {

/// Check if the given directory is on tmpfs (RAM-backed).
/// Linux: statfs + TMPFS_MAGIC.  macOS: statfs + MNT_LOCAL RAM disk.
/// Windows: always returns false (no native tmpfs).
bool is_tmpfs(const std::string& path) noexcept;

/// Ensure the directory at `path` is on tmpfs.
/// If already tmpfs, returns true.  If not, attempts to mount one.
/// `size` is the mount size in bytes (Linux/macOS only).
/// Throws on failure with a clear message (e.g., permission denied).
void ensure_tmpfs(const std::string& path, std::size_t size);

}  // namespace s2

#endif  // S2_TMPFS_H
