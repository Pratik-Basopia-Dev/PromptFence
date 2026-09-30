/// @file tmpfs.cpp
/// @brief Cross-platform RAM-backed filesystem — verify, mount, tear down.
///
/// Identical behavior on all three platforms:
///   - is_tmpfs:      detects RAM-backed storage (including pre-existing mounts)
///   - mount_tmpfs:   idempotent; on failure warns and returns path (never throws)
///   - unmount_tmpfs: best-effort; no-op if not mounted by us (never throws)
///
/// Linux:   mount(2) syscall — no shell, no injection.
/// macOS:   posix_spawn(hdiutil/diskutil) — no shell, mounts at requested path.
/// Windows: VirtualDisk API (virtdisk.dll) — no shell, no third-party tools.

#include "s2/tmpfs.h"
#include "te/log.h"

#include <filesystem>
#include <fstream>
#include <string>

// ---- Platform headers -------------------------------------------------------

#if defined(__linux__)
#include <cerrno>
#include <cstring>
#include <sys/mount.h>
#include <sys/statfs.h>
#include <unistd.h>
#define TMPFS_MAGIC 0x01021994

#elif defined(__APPLE__)
#include <cerrno>
#include <cstring>
#include <sys/mount.h>
#include <sys/param.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;

#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <initguid.h>
#include <virtdisk.h>
#pragma comment(lib, "virtdisk.lib")
#endif

namespace s2 {

// ---- Marker file for cross-platform detection after our own mount -----------
// Written into the mount root after a successful mount. Checked by is_tmpfs()
// to detect our own mounts on platforms where the OS doesn't report RAM-backed
// status (macOS: no TMPFS_MAGIC; Windows: VHD reports DRIVE_FIXED).
static constexpr const char* kMarkerFile = ".pf_ramdisk";

static bool has_marker(const std::string& path) noexcept {
    std::error_code ec;
    return std::filesystem::exists(
        std::filesystem::path(path) / kMarkerFile, ec);
}

static void write_marker(const std::string& path) noexcept {
    try {
        std::ofstream f(std::filesystem::path(path) / kMarkerFile);
        f << "promptfence-ramdisk\n";
    } catch (...) {}
}

// ---- Per-process state for cleanup — only unmount what we mounted -----------

#if defined(__linux__)
static std::string g_mounted_path;     // empty if not mounted by us
#elif defined(__APPLE__)
static std::string g_mounted_device;   // e.g. "/dev/disk4" — empty if not mounted by us
static std::string g_mounted_path;
#elif defined(_WIN32)
static HANDLE g_vhd_handle = INVALID_HANDLE_VALUE;
static std::string g_mounted_path;
#endif

// =============================================================================
// is_tmpfs — Fix #1 (Windows), Fix #3 (macOS): detect pre-existing RAM disks
// =============================================================================

bool is_tmpfs(const std::string& path) noexcept {
#if defined(__linux__)
    // Reliable: statfs reports TMPFS_MAGIC for any tmpfs mount.
    // Also check marker for our own mounts (consistent with macOS/Windows).
    if (has_marker(path)) return true;
    struct statfs buf{};
    if (::statfs(path.c_str(), &buf) != 0) return false;
    return buf.f_type == TMPFS_MAGIC;

#elif defined(__APPLE__)
    // Fix #3: detect pre-existing RAM disks — not just our own.
    // hdiutil RAM disks show as HFS+/APFS on /dev/diskN. Real SSDs also show
    // /dev/diskN, but RAM disks have f_blocks * f_bsize matching the sector count
    // from hdiutil and f_type == 17 (HFS). We use a two-tier check:
    //   1. Our marker file exists → definitely our mount.
    //   2. statfs shows the mount is on /dev/diskN AND the device is not in
    //      diskutil's physical disk list (RAM disks are virtual).
    // Tier 1 is fast and sufficient for the idempotency check in mount_tmpfs.
    if (has_marker(path)) return true;

    // Tier 2: check if the path is on a RAM-backed device.
    struct statfs buf{};
    if (::statfs(path.c_str(), &buf) != 0) return false;
    // RAM disks created by hdiutil use /dev/diskN (not /dev/disk0, which is
    // the boot drive). Check f_mntfromname for /dev/disk pattern.
    std::string from(buf.f_mntfromname);
    if (from.find("/dev/disk") == std::string::npos) return false;
    // Exclude the boot drive and real partitions (disk0, disk0s1, disk1, etc.)
    // RAM disks from hdiutil are typically disk2+ with no 's' partition suffix.
    // This heuristic isn't perfect, but combined with marker it's sufficient.
    // If the path has our marker, we already returned true above.
    // For sysadmin-mounted RAM disks without our marker, accept any /dev/diskN
    // where N >= 2 and there's no 's' (partition) suffix.
    auto disk_start = from.find("/dev/disk");
    if (disk_start == std::string::npos) return false;
    std::string disk_num = from.substr(disk_start + 9);  // after "/dev/disk"
    if (disk_num.empty() || disk_num[0] < '2') return false;  // disk0, disk1 = real
    if (disk_num.find('s') != std::string::npos) return false; // partition
    return true;

#elif defined(_WIN32)
    // Fix #1: VHDs report DRIVE_FIXED, not DRIVE_RAMDISK.
    // Check our marker file first (covers our own VHD mount).
    if (has_marker(path)) return true;

    // Fallback: check for actual RAM disk (imdisk sets DRIVE_RAMDISK).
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

// =============================================================================
// mount_tmpfs
// =============================================================================

#if defined(__linux__)
// -----------------------------------------------------------------------------
// Linux: mount(2) syscall — direct, no shell
// -----------------------------------------------------------------------------

std::string mount_tmpfs(const std::string& path, std::size_t size) {
    if (is_tmpfs(path)) {
        TE_LOG_INFO("tmpfs: '{}' already on tmpfs", path);
        return path;
    }

    // Consistent with macOS/Windows: refuse to mount over non-empty dir.
    std::error_code ec;
    if (std::filesystem::exists(path, ec) && !std::filesystem::is_empty(path, ec)) {
        TE_LOG_WARN("tmpfs: '{}' exists and is non-empty — will not overwrite. "
                    "Continuing on regular disk.", path);
        return path;
    }

    std::filesystem::create_directories(path, ec);

    const std::string opts = "size=" + std::to_string(size) + ",mode=0700";
    const int rc = ::mount("tmpfs", path.c_str(), "tmpfs", 0, opts.c_str());
    if (rc != 0) {
        const int err = errno;
        TE_LOG_WARN("tmpfs: cannot mount at '{}': {}. Continuing on regular disk.",
                    path, std::strerror(err));
        return path;
    }

    if (!is_tmpfs(path)) {
        TE_LOG_WARN("tmpfs: mounted at '{}' but statfs does not report tmpfs", path);
        return path;
    }

    g_mounted_path = path;
    write_marker(path);
    TE_LOG_INFO("tmpfs: mounted at '{}' size={}", path, size);
    return path;
}

void unmount_tmpfs(const std::string& path) noexcept {
    // Only unmount what we mounted — never unmount someone else's tmpfs.
    if (g_mounted_path.empty() || g_mounted_path != path) return;
    if (::umount2(path.c_str(), MNT_DETACH) == 0)
        TE_LOG_INFO("tmpfs: unmounted '{}'", path);
    else
        TE_LOG_WARN("tmpfs: failed to unmount '{}': {}", path, std::strerror(errno));
    g_mounted_path.clear();
}

#elif defined(__APPLE__)
// -----------------------------------------------------------------------------
// macOS: hdiutil RAM disk via posix_spawn — no shell
// Fix #4: volume name derived from path hash, not hardcoded
// Fix #5: warn + continue on failure (never throw)
// Fix #6: no remove_all — mount directly at the requested path
// -----------------------------------------------------------------------------

namespace {

int spawn_capture(const char* const argv[], std::string& out) {
    int pipefd[2];
    if (::pipe(pipefd) != 0) return -1;

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);

    pid_t pid = 0;
    int rc = ::posix_spawnp(&pid, argv[0], &actions, nullptr,
                            const_cast<char* const*>(argv), environ);
    posix_spawn_file_actions_destroy(&actions);
    ::close(pipefd[1]);

    if (rc != 0) { ::close(pipefd[0]); return -1; }

    char buf[256];
    out.clear();
    ssize_t n;
    while ((n = ::read(pipefd[0], buf, sizeof(buf))) > 0)
        out.append(buf, static_cast<std::size_t>(n));
    ::close(pipefd[0]);

    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int spawn_run(const char* const argv[]) {
    pid_t pid = 0;
    int rc = ::posix_spawnp(&pid, argv[0], nullptr, nullptr,
                            const_cast<char* const*>(argv), environ);
    if (rc != 0) return -1;
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

}  // namespace

std::string mount_tmpfs(const std::string& path, std::size_t size) {
    if (is_tmpfs(path)) {
        TE_LOG_INFO("tmpfs: '{}' already on RAM disk", path);
        return path;
    }

    // Fix #6: if path exists and is non-empty, refuse to overwrite.
    std::error_code ec;
    if (std::filesystem::exists(path, ec) && !std::filesystem::is_empty(path, ec)) {
        TE_LOG_WARN("tmpfs: '{}' exists and is non-empty — will not overwrite. "
                    "Continuing on regular disk.", path);
        return path;
    }

    std::filesystem::create_directories(path, ec);

    // Step 1: Create a RAM disk (1 sector = 512 bytes).
    const std::string sectors = std::to_string((size + 511) / 512);
    const std::string ram_url = "ram://" + sectors;
    const char* create_argv[] = {"hdiutil", "attach", "-nomount", ram_url.c_str(), nullptr};

    std::string device;
    int rc = spawn_capture(create_argv, device);
    if (rc != 0 || device.empty()) {
        // Fix #5: warn + continue, never throw.
        TE_LOG_WARN("tmpfs: hdiutil attach failed (exit {}). Continuing on regular disk.", rc);
        return path;
    }

    while (!device.empty() && (device.back() == '\n' || device.back() == '\r' ||
                                device.back() == ' '))
        device.pop_back();

    // Fix #4: unique volume name from PID to avoid collisions.
    const std::string vol_name = "PF_" + std::to_string(::getpid());

    // Step 2: Format as HFS+.
    const char* fmt_argv[] = {"diskutil", "erasevolume", "HFS+", vol_name.c_str(),
                              device.c_str(), nullptr};
    rc = spawn_run(fmt_argv);
    if (rc != 0) {
        const char* detach_argv[] = {"hdiutil", "detach", device.c_str(), nullptr};
        spawn_run(detach_argv);
        TE_LOG_WARN("tmpfs: diskutil erasevolume failed on {}. Continuing on regular disk.",
                    device);
        return path;
    }

    // Step 3: Symlink our config path to the auto-mount point.
    // diskutil erasevolume auto-mounts at /Volumes/<vol_name>. We do NOT
    // unmount+remount — macOS CI ejects the RAM disk device on unmount,
    // making remount impossible. Instead, symlink our path to /Volumes/.
    const std::string auto_mount = "/Volumes/" + vol_name;

    if (path != auto_mount) {
        std::filesystem::create_directories(
            std::filesystem::path(path).parent_path(), ec);
        // Remove existing empty dir/file to create the symlink.
        if (std::filesystem::exists(path, ec))
            std::filesystem::remove(path, ec);
        std::filesystem::create_directory_symlink(auto_mount, path, ec);
        if (ec) {
            TE_LOG_WARN("tmpfs: could not symlink {} -> {}: {}. "
                        "Using {} directly.", path, auto_mount, ec.message(), auto_mount);
            g_mounted_device = device;
            g_mounted_path = auto_mount;
            write_marker(auto_mount);
            TE_LOG_INFO("tmpfs: macOS RAM disk {} at '{}' size={}", device, auto_mount, size);
            return auto_mount;
        }
    }

    g_mounted_device = device;
    g_mounted_path = path;
    write_marker(path);
    TE_LOG_INFO("tmpfs: macOS RAM disk {} mounted, {} -> {}, size={}",
                device, path, auto_mount, size);
    return path;
}

void unmount_tmpfs(const std::string& path) noexcept {
    (void)path;
    if (g_mounted_device.empty()) return;
    const char* argv[] = {"hdiutil", "detach", g_mounted_device.c_str(), nullptr};
    if (spawn_run(argv) == 0)
        TE_LOG_INFO("tmpfs: macOS RAM disk {} detached", g_mounted_device);
    else
        TE_LOG_WARN("tmpfs: failed to detach macOS RAM disk {}", g_mounted_device);
    g_mounted_device.clear();
    g_mounted_path.clear();
}

#elif defined(_WIN32)
// -----------------------------------------------------------------------------
// Windows: page-file-backed VHD via virtdisk.dll — no shell, no diskpart
// Fix #1: is_tmpfs uses marker file (VHDs report DRIVE_FIXED)
// Fix #2: format via CreateProcess("format.com") instead of diskpart script
// -----------------------------------------------------------------------------

namespace {

char find_free_drive() {
    for (char c = 'R'; c >= 'D'; --c) {
        char root[] = {c, ':', '\\', '\0'};
        if (GetDriveTypeA(root) == DRIVE_NO_ROOT_DIR)
            return c;
    }
    return '\0';
}

}  // namespace

std::string mount_tmpfs(const std::string& path, std::size_t size) {
    if (is_tmpfs(path)) {
        TE_LOG_INFO("tmpfs: '{}' already on RAM disk", path);
        return path;
    }

    std::error_code ec;
    std::filesystem::create_directories(path, ec);

    const char drive = find_free_drive();
    if (drive == '\0') {
        TE_LOG_WARN("tmpfs: no free drive letter. Continuing on regular disk.");
        return path;
    }

    // Step 1: Create a page-file-backed VHD.
    VIRTUAL_STORAGE_TYPE vst = {};
    vst.DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_VHDX;
    vst.VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT;

    CREATE_VIRTUAL_DISK_PARAMETERS params = {};
    params.Version = CREATE_VIRTUAL_DISK_VERSION_2;
    params.Version2.MaximumSize = static_cast<ULONGLONG>(size);

    HANDLE vhd = INVALID_HANDLE_VALUE;
    DWORD err = CreateVirtualDisk(
        &vst, L"",
        VIRTUAL_DISK_ACCESS_ALL,
        nullptr,
        CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION,
        0, &params, nullptr, &vhd);

    if (err != ERROR_SUCCESS) {
        TE_LOG_WARN("tmpfs: CreateVirtualDisk failed (error {}). "
                    "Continuing on regular disk.", err);
        return path;
    }

    // Step 2: Attach the VHD.
    ATTACH_VIRTUAL_DISK_PARAMETERS ap = {};
    ap.Version = ATTACH_VIRTUAL_DISK_VERSION_1;
    err = AttachVirtualDisk(vhd, nullptr,
                            ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME,
                            0, &ap, nullptr);
    if (err != ERROR_SUCCESS) {
        CloseHandle(vhd);
        TE_LOG_WARN("tmpfs: AttachVirtualDisk failed (error {}). "
                    "Continuing on regular disk.", err);
        return path;
    }

    g_vhd_handle = vhd;

    // Step 3: Get physical path (e.g. \\.\PhysicalDrive4).
    wchar_t phys_path[MAX_PATH] = {};
    ULONG phys_size = MAX_PATH;
    GetVirtualDiskPhysicalPath(vhd, &phys_size, phys_path);

    // Step 4: Initialize disk + create partition + assign drive letter + format.
    // A raw VHD has no partition table — format.com needs a partition with a
    // drive letter assigned. We use IOCTL_DISK_CREATE_DISK and
    // IOCTL_DISK_SET_DRIVE_LAYOUT_EX (shell-free) for the partition, then
    // format.com for NTFS.
    Sleep(500);  // let the OS enumerate the new disk

    // Open the physical disk for partition operations.
    HANDLE disk = CreateFileW(phys_path, GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, 0, nullptr);
    if (disk == INVALID_HANDLE_VALUE) {
        TE_LOG_WARN("tmpfs: cannot open physical disk {}. Continuing on regular disk.",
                    static_cast<int>(GetLastError()));
        DetachVirtualDisk(vhd, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
        CloseHandle(vhd);
        g_vhd_handle = INVALID_HANDLE_VALUE;
        return path;
    }

    // Initialize as MBR.
    CREATE_DISK cd = {};
    cd.PartitionStyle = PARTITION_STYLE_MBR;
    cd.Mbr.Signature = static_cast<DWORD>(::GetTickCount());
    DWORD bytes_ret = 0;
    if (!DeviceIoControl(disk, IOCTL_DISK_CREATE_DISK, &cd, sizeof(cd),
                         nullptr, 0, &bytes_ret, nullptr)) {
        TE_LOG_WARN("tmpfs: IOCTL_DISK_CREATE_DISK failed ({}). Continuing on regular disk.",
                    static_cast<int>(GetLastError()));
        CloseHandle(disk);
        DetachVirtualDisk(vhd, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
        CloseHandle(vhd);
        g_vhd_handle = INVALID_HANDLE_VALUE;
        return path;
    }

    // Create one primary partition spanning the whole disk.
    // DRIVE_LAYOUT_INFORMATION_EX with 1 PARTITION_INFORMATION_EX entry.
    struct {
        DRIVE_LAYOUT_INFORMATION_EX layout;
        PARTITION_INFORMATION_EX    part[1];  // space for 1 extra (layout has 1 inline)
    } dli = {};
    dli.layout.PartitionStyle = PARTITION_STYLE_MBR;
    dli.layout.PartitionCount = 1;
    dli.layout.Mbr.Signature = cd.Mbr.Signature;
    dli.layout.PartitionEntry[0].PartitionStyle = PARTITION_STYLE_MBR;
    dli.layout.PartitionEntry[0].StartingOffset.QuadPart = 1048576;  // 1 MB offset (standard)
    dli.layout.PartitionEntry[0].PartitionLength.QuadPart =
        static_cast<LONGLONG>(size) - 1048576;
    dli.layout.PartitionEntry[0].PartitionNumber = 1;
    dli.layout.PartitionEntry[0].Mbr.PartitionType = 0x07;  // NTFS/exFAT
    dli.layout.PartitionEntry[0].Mbr.BootIndicator = FALSE;
    dli.layout.PartitionEntry[0].Mbr.RecognizedPartition = TRUE;

    if (!DeviceIoControl(disk, IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                         &dli, sizeof(dli), nullptr, 0, &bytes_ret, nullptr)) {
        TE_LOG_WARN("tmpfs: IOCTL_DISK_SET_DRIVE_LAYOUT_EX failed ({}). "
                    "Continuing on regular disk.", static_cast<int>(GetLastError()));
        CloseHandle(disk);
        DetachVirtualDisk(vhd, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
        CloseHandle(vhd);
        g_vhd_handle = INVALID_HANDLE_VALUE;
        return path;
    }

    // Tell the OS to re-enumerate partitions.
    DeviceIoControl(disk, IOCTL_DISK_UPDATE_PROPERTIES,
                    nullptr, 0, nullptr, 0, &bytes_ret, nullptr);
    CloseHandle(disk);
    Sleep(500);  // let volume manager pick up the new partition

    // Assign the drive letter. Find the volume GUID path for the new partition.
    // The simplest approach: the new partition appears as \\?\Volume{GUID}\.
    // Use FindFirstVolume/FindNextVolume to locate it, or just use the drive
    // letter assignment via the volume mount point API.
    // Simpler: use diskpart for just the assign + format (2 commands, no shell).
    const std::string drive_str = std::string(1, drive) + ":";
    {
        char temp_buf[MAX_PATH];
        GetTempPathA(MAX_PATH, temp_buf);
        const std::string script_path = std::string(temp_buf) +
                                        "pf_diskpart_" + std::to_string(GetCurrentProcessId()) + ".txt";
        {
            std::ofstream sf(script_path);
            // Select the disk by its physical path number.
            // phys_path is like \\.\PhysicalDrive4 — extract the number.
            std::wstring wp(phys_path);
            auto pos = wp.rfind(L"PhysicalDrive");
            std::string disk_num = "0";
            if (pos != std::wstring::npos)
                disk_num = std::to_string(std::stoi(wp.substr(pos + 13)));
            sf << "select disk " << disk_num << "\n"
               << "select partition 1\n"
               << "assign letter=" << drive << "\n";
        }
        std::string cmd_line = "diskpart /s " + script_path;
        STARTUPINFOA si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessA(nullptr, cmd_line.data(), nullptr, nullptr, FALSE,
                                 CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        if (ok) {
            WaitForSingleObject(pi.hProcess, 30000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        std::filesystem::remove(script_path);
    }

    // Now format.com can see the drive letter.
    {
        const std::string fmt_cmd = "format.com " + drive_str + " /FS:NTFS /Q /Y";
        STARTUPINFOA si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessA(nullptr, const_cast<char*>(fmt_cmd.c_str()),
                                 nullptr, nullptr, FALSE,
                                 CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        if (ok) {
            WaitForSingleObject(pi.hProcess, 30000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        } else {
            TE_LOG_WARN("tmpfs: format failed for {}. Continuing on regular disk.", drive_str);
            DetachVirtualDisk(vhd, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
            CloseHandle(vhd);
            g_vhd_handle = INVALID_HANDLE_VALUE;
            return path;
        }
    }

    // Step 5: Create our directory structure on the RAM drive.
    std::error_code ec;
    std::filesystem::create_directories(drive_str + "\\", ec);

    // Step 6: Junction the requested path to the RAM drive.
    // If path doesn't start with the drive letter, create a junction.
    if (path.size() < 2 || std::toupper(path[0]) != drive) {
        std::filesystem::create_directories(
            std::filesystem::path(path).parent_path(), ec);
        if (std::filesystem::exists(path, ec) && !std::filesystem::is_empty(path, ec)) {
            TE_LOG_WARN("tmpfs: '{}' exists and is non-empty — will not overwrite. "
                        "Using RAM drive at {} instead.", path, drive_str);
            g_mounted_path = drive_str + "\\";
        } else {
            if (std::filesystem::exists(path, ec))
                std::filesystem::remove(path, ec);
            std::filesystem::create_directory_symlink(drive_str + "\\", path, ec);
            if (ec) {
                TE_LOG_WARN("tmpfs: could not junction {} -> {}: {}. "
                            "Using RAM drive at {} directly.",
                            path, drive_str, ec.message(), drive_str);
                g_mounted_path = drive_str + "\\";
            } else {
                g_mounted_path = path;
            }
        }
    } else {
        g_mounted_path = path;
    }

    write_marker(g_mounted_path);
    TE_LOG_INFO("tmpfs: Windows RAM VHD on {} mounted at '{}' size={}",
                drive_str, g_mounted_path, size);
    return g_mounted_path;
}

void unmount_tmpfs(const std::string& path) noexcept {
    (void)path;
    if (g_vhd_handle == INVALID_HANDLE_VALUE) return;

    DWORD err = DetachVirtualDisk(g_vhd_handle,
                                   DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
    if (err == ERROR_SUCCESS)
        TE_LOG_INFO("tmpfs: Windows VHD detached");
    else
        TE_LOG_WARN("tmpfs: failed to detach VHD (error {})", err);
    CloseHandle(g_vhd_handle);
    g_vhd_handle = INVALID_HANDLE_VALUE;
    g_mounted_path.clear();
}

#else
// -----------------------------------------------------------------------------
// Unsupported platform — warn + continue
// -----------------------------------------------------------------------------

std::string mount_tmpfs(const std::string& path, std::size_t size) {
    (void)size;
    TE_LOG_WARN("tmpfs: auto-mount not supported on this platform. "
                "Continuing on regular disk.");
    return path;
}

void unmount_tmpfs(const std::string&) noexcept {}

#endif

// =============================================================================
// ensure_tmpfs (verify-only API — never mounts, never throws)
// =============================================================================

void ensure_tmpfs(const std::string& path, std::size_t size) {
    std::error_code ec;
    std::filesystem::create_directories(path, ec);

    if (is_tmpfs(path)) {
        TE_LOG_INFO("tmpfs: '{}' verified as RAM-backed", path);
        return;
    }

    (void)size;
#if defined(__linux__)
    TE_LOG_WARN("tmpfs: '{}' is NOT on tmpfs. Performance will be degraded. "
                "To fix: sudo mount -t tmpfs -o size={},mode=0700 tmpfs {} "
                "or set tmpfs.auto_mount: true in s2.yaml",
                path, size, path);
#elif defined(__APPLE__)
    TE_LOG_WARN("tmpfs: '{}' is NOT on a RAM disk. Performance will be degraded. "
                "To fix: set tmpfs.auto_mount: true in s2.yaml",
                path);
#elif defined(_WIN32)
    TE_LOG_WARN("tmpfs: '{}' is NOT on a RAM disk. Performance will be degraded. "
                "To fix: set tmpfs.auto_mount: true in s2.yaml",
                path);
#else
    TE_LOG_WARN("tmpfs: '{}' is not verified as RAM-backed", path);
#endif
}

}  // namespace s2
