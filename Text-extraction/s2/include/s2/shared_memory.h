/// @file shared_memory.h
/// @brief Cross-process shared-memory region backed by Boost.Interprocess.
///
/// Wraps shared_memory_object + mapped_region into a single RAII handle and
/// adds the bounds check that every consumer of an S1-supplied offset needs.

#ifndef S2_SHARED_MEMORY_H
#define S2_SHARED_MEMORY_H

#include <boost/interprocess/shared_memory_object.hpp>
#include <boost/interprocess/mapped_region.hpp>

#include <cstddef>
#include <cstdint>
#include <string>

namespace s2 {

/// RAII wrapper around a named shared-memory region.
class shared_memory_region {
public:
    /// How to obtain the region.
    enum class open_mode {
        /// Open an existing region.  Never resizes it, so a region another
        /// process has already mapped cannot be truncated out from under it.
        open_existing,
        /// Open an existing region, or create and size it if absent.  Only a
        /// region this call actually created is truncated.
        open_or_create,
    };

    /// @param name  OS-visible name.  Must be a bare name — see validate_name().
    /// @param size  Size in bytes, used only when this call creates the region.
    /// @param mode  Whether creation is permitted.
    shared_memory_region(const std::string& name,
                         std::size_t size,
                         open_mode mode);

    ~shared_memory_region();

    /// Move transfers ownership of the OS object, so the source must forget it
    /// or the region would be removed when the source is destroyed.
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

    /// True if this instance created the region and is therefore responsible
    /// for removing it at shutdown.
    [[nodiscard]] bool owns() const noexcept { return created_; }

    /// True if [offset, offset + len) lies entirely inside the region.
    /// Written without an addition so it cannot itself overflow.
    [[nodiscard]] bool in_bounds(uint64_t offset, uint64_t len) const noexcept {
        const auto sz = static_cast<uint64_t>(size());
        return offset <= sz && len <= sz - offset;
    }

    /// Remove the named region from the OS.  Safe to call when absent.
    static void remove(const std::string& name) noexcept;

    /// Reject names that are not a single path component.  A name containing a
    /// separator or a traversal component would escape /dev/shm on Linux and
    /// the shared directory on Windows.  Throws std::invalid_argument.
    static void validate_name(const std::string& name);

private:
    std::string name_;
    bool        created_ = false;
    boost::interprocess::shared_memory_object shm_;
    boost::interprocess::mapped_region        region_;
};

}  // namespace s2

#endif  // S2_SHARED_MEMORY_H
