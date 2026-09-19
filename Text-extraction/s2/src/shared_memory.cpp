/// @file shared_memory.cpp
/// @brief RAII shared-memory region using Boost.Interprocess.

#include "s2/shared_memory.h"
#include "te/log.h"

namespace bi = boost::interprocess;

namespace s2 {

shared_memory_region::shared_memory_region(const std::string& name,
                                           std::size_t size,
                                           bool create)
    : name_(name),
      shm_(),
      region_() {
    if (create) {
        shm_ = bi::shared_memory_object(bi::open_or_create, name.c_str(), bi::read_write);
        shm_.truncate(static_cast<bi::offset_t>(size));
    } else {
        shm_ = bi::shared_memory_object(bi::open_only, name.c_str(), bi::read_write);
    }
    region_ = bi::mapped_region(shm_, bi::read_write);
    TE_LOG_INFO("shm '{}' {} size={}", name_,
                create ? "created" : "opened", region_.get_size());
}

shared_memory_region::~shared_memory_region() noexcept {
    // Region and shm_ are destroyed by their own destructors.
    // We do NOT remove the shm object here — that's the creator's job.
}

shared_memory_region::shared_memory_region(shared_memory_region&& o) noexcept
    : name_(std::move(o.name_)),
      shm_(std::move(o.shm_)),
      region_(std::move(o.region_)) {}

shared_memory_region& shared_memory_region::operator=(shared_memory_region&& o) noexcept {
    if (this != &o) {
        name_   = std::move(o.name_);
        shm_    = std::move(o.shm_);
        region_ = std::move(o.region_);
    }
    return *this;
}

void shared_memory_region::remove(const std::string& name) noexcept {
    bi::shared_memory_object::remove(name.c_str());
    TE_LOG_INFO("shm '{}' removed", name);
}

}  // namespace s2
