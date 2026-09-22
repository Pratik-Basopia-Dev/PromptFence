/// @file inject_request.cpp
/// @brief CLI tool to inject a file into S2's input shared memory ring.
///
/// Usage: inject_request <shm_name> <file_path> [mime_type]
///
/// If mime_type is omitted, uses te::detect() to auto-detect it.
/// Prints the request_id on success.

#include "s2/request.h"
#include "s2/shared_memory.h"
#include "te/detect.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "usage: inject_request <shm_name> <file_path> [mime_type]\n"
                  << "  shm_name:  must match input.shared_memory.name in s2 config\n"
                  << "  file_path: file to extract\n"
                  << "  mime_type: optional, auto-detected if omitted\n";
        return 1;
    }

    const std::string shm_name = argv[1];
    const std::string file_path = argv[2];
    std::string mime;
    if (argc >= 4) mime = argv[3];

    // Read file into memory.
    std::ifstream f(file_path, std::ios::binary | std::ios::ate);
    if (!f) {
        std::cerr << "error: cannot open " << file_path << '\n';
        return 1;
    }
    const auto file_size = static_cast<std::size_t>(f.tellg());
    f.seekg(0);
    std::vector<uint8_t> data(file_size);
    f.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(file_size));
    f.close();

    // Auto-detect MIME if not provided.
    if (mime.empty()) {
        std::array<uint8_t, te::max_mime_len> buf;
        auto r = te::detect(data, buf);
        if (r.st != te::status::ok) {
            std::cerr << "error: MIME detection failed (code "
                      << static_cast<int>(r.st) << ")\n";
            return 1;
        }
        mime = std::string(r.mime);
    }

    std::cerr << "file: " << file_path << " (" << file_size << " bytes)\n";
    std::cerr << "mime: " << mime << '\n';

    // Open or create the shared memory region.
    // In production S0 creates it; for testing, inject_request creates it.
    constexpr std::size_t default_shm_size = 67108864;  // 64 MB
    s2::shared_memory_region shm(shm_name, default_shm_size,
                                  s2::shared_memory_region::open_mode::open_or_create);

    // Init ring header if it looks uninitialized (capacity == 0).
    auto* hdr = reinterpret_cast<s2::ring_header*>(shm.base());
    if (hdr->capacity == 0) {
        constexpr uint64_t ring_slots = 256;
        new (&hdr->write_pos) std::atomic<uint64_t>(0);
        new (&hdr->read_pos)  std::atomic<uint64_t>(0);
        hdr->capacity = ring_slots;
        std::cerr << "initialized ring: capacity=" << ring_slots << '\n';
    }
    const uint64_t capacity = hdr->capacity;

    // Data floor: after header + descriptor slots.
    const uint64_t data_floor = sizeof(s2::ring_header) +
                                capacity * sizeof(s2::request_descriptor);

    // Check there's room for the file + MIME + filename.
    const std::string filename = std::filesystem::path(file_path).filename().string();
    const uint64_t total_payload = file_size + mime.size() + filename.size();

    // Find current write position to compute data offset.
    // Simple approach: use write_pos as a cursor into the data region.
    // (For a real S0 you'd have a proper allocator; this is a test tool.)
    const uint64_t wp = hdr->write_pos.load(std::memory_order_relaxed);

    // Place data after previous requests. Crude but works for testing.
    // Offset = data_floor + wp * (some average size) — just use a high offset.
    const uint64_t base_offset = data_floor + wp * 1024 * 1024;  // 1 MB spacing
    if (base_offset + total_payload > shm.size()) {
        std::cerr << "error: not enough room in shared memory\n";
        return 1;
    }

    // Write file bytes.
    const uint64_t data_offset = base_offset;
    std::memcpy(shm.base() + data_offset, data.data(), file_size);

    // Write MIME string.
    const uint64_t mime_offset = data_offset + file_size;
    std::memcpy(shm.base() + mime_offset, mime.data(), mime.size());

    // Write filename.
    const uint64_t fname_offset = mime_offset + mime.size();
    std::memcpy(shm.base() + fname_offset, filename.data(), filename.size());

    // Build descriptor.
    auto* slots = reinterpret_cast<s2::request_descriptor*>(
        shm.base() + sizeof(s2::ring_header));

    const uint64_t request_id = wp + 1;  // 1-based
    s2::request_descriptor desc{};
    desc.request_id      = request_id;
    desc.data_offset     = data_offset;
    desc.data_size       = file_size;
    desc.flags           = 0;
    desc.mime_offset     = static_cast<uint32_t>(mime_offset);
    desc.mime_len        = static_cast<uint32_t>(mime.size());
    desc.filename_offset = static_cast<uint32_t>(fname_offset);
    desc.filename_len    = static_cast<uint32_t>(filename.size());

    // Write descriptor into the ring slot.
    slots[wp % capacity] = desc;

    // Publish: advance write_pos.
    hdr->write_pos.store(wp + 1, std::memory_order_release);

    std::cout << "request_id=" << request_id << '\n';
    std::cerr << "injected request " << request_id << " into ring slot "
              << (wp % capacity) << '\n';
    return 0;
}
