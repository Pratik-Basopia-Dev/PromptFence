/// @file shared_memory.h
/// @brief Cross-process shared-memory region — file-backed or POSIX shm.
///
/// When the name is a bare identifier (no `/`), the region is a POSIX shared
/// memory object mapped into `/dev/shm` on Linux.  When the name is a file
/// path (contains `/`), the region is a regular file mmapped with MAP_SHARED.
/// Both cases produce the same `base()`/`size()` interface; the caller does not
/// need to know which backing is in use.
///
/// The Go side (pfdata) always creates a file-backed region, so S2 uses the
/// file path form for pf_data.  The status ring may use either form.

#ifndef S2_SHARED_MEMORY_H
#define S2_SHARED_MEMORY_H

#include <boost/interprocess/file_mapping.hpp>
#include <boost/interprocess/mapped_region.hpp>
#include <boost/interprocess/shared_memory_object.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <variant>

namespace s2 {

class shared_memory_region {
public:
    enum class open_mode {
        open_existing,
        open_or_create,
    };

    /// @param name  A bare name for POSIX shm, or a file path for file-backed.
    /// @param size  Size in bytes; used only when this call creates the region.
    /// @param mode  Whether creation is permitted.
    shared_memory_region(const std::string& name,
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

    static void remove(const std::string& name) noexcept;

    /// True if @p name contains a path separator, meaning it refers to a file
    /// rather than a POSIX shm object.
    static bool is_file_path(const std::string& name) noexcept;

    /// For bare names (POSIX shm): reject separators and traversal components.
    /// For file paths: only reject empty and ".." components.
    static void validate_name(const std::string& name);

private:
    std::string name_;
    bool        created_   = false;
    bool        file_mode_ = false;

    // Exactly one of these is active, selected by is_file_path(name).
    std::variant<boost::interprocess::shared_memory_object,
                 boost::interprocess::file_mapping> backing_;
    boost::interprocess::mapped_region region_;
};

}  // namespace s2

#endif  // S2_SHARED_MEMORY_H
