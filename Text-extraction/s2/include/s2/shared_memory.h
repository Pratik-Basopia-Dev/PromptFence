/// @file shared_memory.h
/// @brief Cross-process shared-memory region — file-backed (mmap).
///
/// All regions are regular files mmapped with MAP_SHARED via
/// Boost.Interprocess file_mapping.  The file can live on tmpfs for
/// RAM-speed, or on real disk for low-memory systems.  One code path,
/// cross-platform.

#ifndef S2_SHARED_MEMORY_H
#define S2_SHARED_MEMORY_H

#include <boost/interprocess/file_mapping.hpp>
#include <boost/interprocess/mapped_region.hpp>

#include <cstddef>
#include <cstdint>
#include <string>

namespace s2 {

class shared_memory_region {
public:
    enum class open_mode {
        open_existing,
        open_or_create,
    };

    /// @param path  File path for the backing file (e.g. /tmp/pf_te_input.shm).
    /// @param size  Size in bytes; used only when this call creates the file.
    /// @param mode  Whether creation is permitted.
    shared_memory_region(const std::string& path,
                         std::size_t size,
                         open_mode mode);

    ~shared_memory_region();

    shared_memory_region(shared_memory_region&& o) noexcept;
    shared_memory_region& operator=(shared_memory_region&& o) noexcept;

    shared_memory_region(const shared_memory_region&) = delete;
    shared_memory_region& operator=(const shared_memory_region&) = delete;

    [[nodiscard]] uint8_t* base() noexcept {
        return static_cast<uint8_t*>(region_.get_address());
    }
    [[nodiscard]] const uint8_t* base() const noexcept {
        return static_cast<const uint8_t*>(region_.get_address());
    }

    [[nodiscard]] std::size_t size() const noexcept { return region_.get_size(); }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] bool owns() const noexcept { return created_; }

    [[nodiscard]] bool in_bounds(uint64_t offset, uint64_t len) const noexcept {
        const auto sz = static_cast<uint64_t>(size());
        return offset <= sz && len <= sz - offset;
    }

    static void remove(const std::string& path) noexcept;

    /// Reject empty paths and ".." components.
    static void validate_path(const std::string& path);

private:
    std::string name_;
    bool        created_ = false;
    boost::interprocess::mapped_region region_;
};

}  // namespace s2

#endif  // S2_SHARED_MEMORY_H
