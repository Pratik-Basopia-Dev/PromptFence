/// @file shared_memory.h
/// @brief Cross-process shared-memory region backed by Boost.Interprocess.
///
/// Wraps shared_memory_object + mapped_region into a single RAII handle.
/// Used for both input (S1→S2) and output (S2→S1/S3) regions.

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
    /// Create or open a named shared-memory region.
    /// @param name   OS-visible name (e.g. "promptfence_te_input").
    /// @param size   Desired size in bytes (for create_only/open_or_create).
    /// @param create If true, create (or open) the region; if false, open existing.
    shared_memory_region(const std::string& name,
                         std::size_t size,
                         bool create);

    ~shared_memory_region() noexcept;

    shared_memory_region(shared_memory_region&&) noexcept;
    shared_memory_region& operator=(shared_memory_region&&) noexcept;

    shared_memory_region(const shared_memory_region&) = delete;
    shared_memory_region& operator=(const shared_memory_region&) = delete;

    /// Base address of the mapped region.
    [[nodiscard]] uint8_t* base() noexcept { return static_cast<uint8_t*>(region_.get_address()); }
    [[nodiscard]] const uint8_t* base() const noexcept { return static_cast<const uint8_t*>(region_.get_address()); }

    /// Size of the mapped region in bytes.
    [[nodiscard]] std::size_t size() const noexcept { return region_.get_size(); }

    /// The OS name of this region.
    [[nodiscard]] const std::string& name() const noexcept { return name_; }

    /// Check if offset + len is within bounds.
    [[nodiscard]] bool in_bounds(uint64_t offset, uint64_t len) const noexcept {
        return offset <= size() && len <= size() - offset;
    }

    /// Remove the named shared-memory object from the OS.
    static void remove(const std::string& name) noexcept;

private:
    std::string name_;
    boost::interprocess::shared_memory_object shm_;
    boost::interprocess::mapped_region        region_;
};

}  // namespace s2

#endif  // S2_SHARED_MEMORY_H
