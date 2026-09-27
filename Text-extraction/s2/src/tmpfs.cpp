/// @file tmpfs.cpp
/// @brief Cross-platform tmpfs verification.
///
/// When tmpfs: true, the daemon VERIFIES the path is RAM-backed at startup.
/// It does NOT mount — that's the sysadmin's job. If not tmpfs, it logs a
/// warning and continues (no throw, no block).

#include "s2/tmpfs.h"
#include "te/log.h"

#include <filesystem>
#include <string>

#if defined(__linux__)
#include <sys/statfs.h>
#define TMPFS_MAGIC 0x01021994
#elif defined(__APPLE__)
#include <sys/mount.h>
#include <sys/param.h>
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace s2 {

bool is_tmpfs(const std::string& path) noexcept {
#if defined(__linux__)
    struct statfs buf{};
    if (::statfs(path.c_str(), &buf) != 0) return false;
    return buf.f_type == TMPFS_MAGIC;

#elif defined(__APPLE__)
    // macOS has no tmpfs. A RAM disk shows as HFS+/APFS on /dev/diskN.
    // No reliable way to distinguish RAM disk from real disk via statfs.
    // Return false — the warning tells the user to set up a RAM disk.
    (void)path;
    return false;

#elif defined(_WIN32)
    if (path.size() >= 2 && path[1] == ':') {
        std::string root = path.substr(0, 2) + "\\";
        UINT type = GetDriveTypeA(root.c_str());
        return type == DRIVE_RAMDISK;
    }
    return false;

#else
    (void)path;
    return false;
#endif
}

void ensure_tmpfs(const std::string& path, std::size_t size) {
    // Create the directory if it doesn't exist.
    std::error_code ec;
    std::filesystem::create_directories(path, ec);

    if (is_tmpfs(path)) {
        TE_LOG_INFO("tmpfs: '{}' verified as RAM-backed", path);
        return;
    }

    // Not tmpfs — warn but continue. Never throw, never block startup.
    // Mounting is the sysadmin's responsibility, not the daemon's.
    (void)size;

#if defined(__linux__)
    TE_LOG_WARN("tmpfs: '{}' is NOT on tmpfs. Performance will be degraded. "
                "To fix: sudo mount -t tmpfs -o size={},mode=0700 tmpfs {}",
                path, size, path);
#elif defined(__APPLE__)
    TE_LOG_WARN("tmpfs: '{}' is NOT on a RAM disk. Performance will be degraded. "
                "To fix: hdiutil attach -nomount ram://$(({}/512)) | xargs -I{{}} "
                "diskutil erasevolume HFS+ PFData {{}} && mount -t hfs /dev/diskN {}",
                path, size, path);
#elif defined(_WIN32)
    TE_LOG_WARN("tmpfs: '{}' is NOT on a RAM disk. Performance will be degraded. "
                "To fix: install imdisk-toolkit and create a RAM disk.", path);
#else
    TE_LOG_WARN("tmpfs: '{}' is not verified as RAM-backed", path);
#endif
}

}  // namespace s2
