/// @file tmpfs.cpp
/// @brief Cross-platform tmpfs verification and mounting.

#include "s2/tmpfs.h"
#include "te/log.h"

#include <filesystem>
#include <stdexcept>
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
    struct statfs buf{};
    if (::statfs(path.c_str(), &buf) != 0) return false;
    // macOS RAM disks show as "hfs" or "apfs" on a /dev/diskN device
    // created by hdiutil.  There's no TMPFS_MAGIC.  Check f_mntfromname
    // for "devN" pattern which indicates a RAM-backed device.
    std::string from(buf.f_mntfromname);
    return from.find("/dev/disk") != std::string::npos &&
           from.find("ram") != std::string::npos;

#elif defined(_WIN32)
    // Check if the drive is a RAM disk (imdisk sets drive type to DRIVE_RAMDISK = 6).
    if (path.size() >= 2 && path[1] == ':') {
        const std::string root = path.substr(0, 3);  // e.g. "R:\"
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
    // Ignore ec — the directory may need root to create, and the mount
    // command below will create it on some platforms.  If it truly can't
    // be created, the mount or the shm open will fail with a clear error.

    if (is_tmpfs(path)) {
        TE_LOG_INFO("tmpfs: '{}' already on tmpfs", path);
        return;
    }

    TE_LOG_INFO("tmpfs: '{}' not on tmpfs, attempting mount (size={})", path, size);

#if defined(__linux__)
    // mkdir + mount as one command — both may need root.
    const std::string size_str = std::to_string(size);
    const std::string cmd = "mkdir -p " + path + " && mount -t tmpfs -o size=" +
                            size_str + ",mode=0700 tmpfs " + path;
    const int rc = std::system(cmd.c_str());
    if (rc != 0) {
        throw std::runtime_error(
            "tmpfs: failed to mount tmpfs at '" + path + "' (exit " +
            std::to_string(rc) + "). Run as root or: sudo mount -t tmpfs -o size=" +
            size_str + ",mode=0700 tmpfs " + path);
    }
    if (!is_tmpfs(path)) {
        throw std::runtime_error("tmpfs: mounted at '" + path + "' but statfs does not report tmpfs");
    }
    TE_LOG_INFO("tmpfs: mounted at '{}' size={}", path, size);

#elif defined(__APPLE__)
    // Create a RAM disk: hdiutil attach -nomount ram://<sectors>
    // 1 sector = 512 bytes.
    const std::size_t sectors = (size + 511) / 512;
    const std::string create_cmd = "hdiutil attach -nomount ram://" + std::to_string(sectors);

    // Capture the device name from stdout.
    FILE* fp = popen(create_cmd.c_str(), "r");
    if (!fp) {
        throw std::runtime_error("tmpfs: failed to create RAM disk on macOS");
    }
    char dev[128]{};
    if (!fgets(dev, sizeof(dev), fp)) {
        pclose(fp);
        throw std::runtime_error("tmpfs: hdiutil returned no device name");
    }
    pclose(fp);

    // Trim whitespace.
    std::string device(dev);
    while (!device.empty() && (device.back() == '\n' || device.back() == ' '))
        device.pop_back();

    // Format and mount.
    const std::string fmt_cmd = "diskutil erasevolume HFS+ PFTmpfs " + device;
    int rc = std::system(fmt_cmd.c_str());
    if (rc != 0) {
        throw std::runtime_error("tmpfs: failed to format RAM disk " + device);
    }

    // diskutil mounts at /Volumes/PFTmpfs — symlink or bind-mount to target path.
    // Simplest: just use /Volumes/PFTmpfs as the path.
    // For the user's requested path, create a symlink.
    const std::string mount_point = "/Volumes/PFTmpfs";
    if (path != mount_point) {
        std::filesystem::remove_all(path);
        std::filesystem::create_symlink(mount_point, path);
    }
    TE_LOG_INFO("tmpfs: macOS RAM disk at {} -> {}", device, path);

#elif defined(_WIN32)
    // Windows has no tmpfs.  Use a RAM disk via imdisk if available,
    // otherwise fall back to the system temp directory on the fastest drive.
    //
    // imdisk (open-source): imdisk -a -s <size> -m <drive>: -p "/fs:ntfs /q /y"
    // If imdisk is not installed, try creating a VHD in RAM via diskpart.

    // Try imdisk first — most common RAM disk tool on Windows.
    const std::string size_mb = std::to_string(size / (1024 * 1024));
    const std::string drive = path.substr(0, 2);  // e.g. "R:"

    // Check if imdisk is available.
    const int imdisk_check = std::system("where imdisk >nul 2>&1");
    if (imdisk_check == 0) {
        const std::string cmd = "imdisk -a -s " + size_mb + "M -m " + drive +
                                " -p \"/fs:ntfs /q /y\"";
        const int rc = std::system(cmd.c_str());
        if (rc != 0) {
            throw std::runtime_error(
                "tmpfs: imdisk failed to create RAM disk at '" + drive +
                "'. Run as Administrator or install imdisk: "
                "https://sourceforge.net/projects/imdisk-toolkit/");
        }
        std::filesystem::create_directories(path);
        TE_LOG_INFO("tmpfs: Windows RAM disk created at {} via imdisk ({}MB)", drive, size_mb);
    } else {
        // No imdisk — warn and continue on regular disk.
        TE_LOG_WARN("tmpfs: imdisk not found on Windows — '{}' will use regular disk. "
                    "Install imdisk-toolkit for RAM-backed shared memory.", path);
    }

#else
    throw std::runtime_error("tmpfs: unsupported platform");
#endif
}

}  // namespace s2
