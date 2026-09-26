/// @file inject_request.cpp
/// @brief CLI tool to inject a raw file into S2's input shared memory ring.
///
/// This tool simulates S0: it reads a file from disk and writes the raw
/// bytes into the shared memory ring.  It does NOT detect MIME or extract
/// text — pfextractd (S2) does that.
///
/// Usage: inject_request <shm_path> <file_path>

#include "s2/request.h"
#include "s2/shared_memory.h"
#include "te/log.h"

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
        std::cerr << "usage: inject_request <shm_path> <file_path>\n";
        return 1;
    }

    te::log::init();

    const std::string shm_name  = argv[1];
    const std::string file_path = argv[2];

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

    std::cerr << "file: " << file_path << " (" << file_size << " bytes)\n";

    // Open or create the shared memory region.
    constexpr std::size_t default_shm_size = 67108864;  // 64 MB
    s2::shared_memory_region shm(shm_name, default_shm_size,
                                  s2::shared_memory_region::open_mode::open_or_create);

    // Init ring header if uninitialized (capacity == 0).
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

    const std::string filename = std::filesystem::path(file_path).filename().string();
    const uint64_t total_payload = file_size + filename.size();

    const uint64_t wp = hdr->write_pos.load(std::memory_order_relaxed);

    // Place data after previous requests (1 MB spacing — test tool heuristic).
    const uint64_t base_offset = data_floor + wp * 1024 * 1024;
    if (base_offset + total_payload > shm.size()) {
        std::cerr << "error: not enough room in shared memory\n";
        return 1;
    }

    // Write raw file bytes.
    const uint64_t data_offset = base_offset;
    std::memcpy(shm.base() + data_offset, data.data(), file_size);

    // Write filename.
    const uint64_t fname_offset = data_offset + file_size;
    std::memcpy(shm.base() + fname_offset, filename.data(), filename.size());

    // Build descriptor — no MIME fields; S2 detects MIME itself.
    auto* slots = reinterpret_cast<s2::request_descriptor*>(
        shm.base() + sizeof(s2::ring_header));

    const uint64_t request_id = wp + 1;
    s2::request_descriptor desc{};
    desc.request_id      = request_id;
    desc.data_offset     = data_offset;
    desc.data_size       = file_size;
    desc.flags           = 0;
    desc.mime_offset     = 0;
    desc.mime_len        = 0;
    desc.filename_offset = static_cast<uint32_t>(fname_offset);
    desc.filename_len    = static_cast<uint32_t>(filename.size());

    slots[wp % capacity] = desc;
    hdr->write_pos.store(wp + 1, std::memory_order_release);

    std::cout << "request_id=" << request_id << '\n';
    std::cerr << "injected request " << request_id << " into ring slot "
              << (wp % capacity) << '\n';
    return 0;
}
