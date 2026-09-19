/// @file test_s2.cpp
/// @brief Unit tests for S2 server components.

#include <gtest/gtest.h>

#include "s2/config.h"
#include "s2/request.h"
#include "s2/request_queue.h"
#include "s2/shared_memory.h"
#include "s2/output_writer.h"
#include "s2/xberg_processor.h"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

// ========================================================================
// Request descriptor layout
// ========================================================================

TEST(Request, DescriptorSize) {
    EXPECT_EQ(sizeof(s2::request_descriptor), 64u);
}

TEST(Request, CompletionStatusSize) {
    EXPECT_EQ(sizeof(s2::completion_status), 64u);
}

// ========================================================================
// Configuration
// ========================================================================

TEST(Config, LoadFromYaml) {
    // Write a temp YAML config.
    auto tmp = std::filesystem::temp_directory_path() / "test_s2_cfg.yaml";
    {
        std::ofstream f(tmp);
        f << "server:\n  workers: 2\n"
          << "input:\n  shared_memory:\n    name: test_in\n    size: 4096\n"
          << "output:\n  mode: disk\n  disk:\n    directory: /tmp/s2_test_out\n"
          << "  shared_memory:\n    name: x\n    size: 1\n"
          << "logging:\n  level: debug\n";
    }
    auto cfg = s2::server_config::load(tmp.string());
    EXPECT_EQ(cfg.workers, 2u);
    EXPECT_EQ(cfg.input_shm.name, "test_in");
    EXPECT_EQ(cfg.input_shm.size, 4096u);
    EXPECT_EQ(cfg.output.mode, s2::output_config::mode_t::disk);
    EXPECT_EQ(cfg.output.disk_dir, "/tmp/s2_test_out");
    EXPECT_EQ(cfg.logging.level, "debug");

    cfg.validate();  // should not throw
    std::filesystem::remove(tmp);
}

TEST(Config, ValidationFailsOnZeroWorkers) {
    s2::server_config cfg;
    cfg.workers = 0;
    cfg.input_shm = {"x", 1024};
    cfg.output.mode = s2::output_config::mode_t::disk;
    cfg.output.disk_dir = "/tmp";
    cfg.xberg.json = "{}";
    EXPECT_THROW(cfg.validate(), std::runtime_error);
}

TEST(Config, ValidationFailsOnEmptyInputName) {
    s2::server_config cfg;
    cfg.workers = 1;
    cfg.input_shm = {"", 1024};
    cfg.output.mode = s2::output_config::mode_t::disk;
    cfg.output.disk_dir = "/tmp";
    cfg.xberg.json = "{}";
    EXPECT_THROW(cfg.validate(), std::runtime_error);
}

TEST(Config, ValidationFailsOnZeroInputSize) {
    s2::server_config cfg;
    cfg.workers = 1;
    cfg.input_shm = {"x", 0};
    cfg.output.mode = s2::output_config::mode_t::disk;
    cfg.output.disk_dir = "/tmp";
    cfg.xberg.json = "{}";
    EXPECT_THROW(cfg.validate(), std::runtime_error);
}

TEST(Config, ValidationFailsOnShmModeNoName) {
    s2::server_config cfg;
    cfg.workers = 1;
    cfg.input_shm = {"x", 1024};
    cfg.output.mode = s2::output_config::mode_t::shared_memory;
    cfg.output.shm = {"", 0};
    cfg.xberg.json = "{}";
    EXPECT_THROW(cfg.validate(), std::runtime_error);
}

TEST(Config, ValidationFailsOnDiskModeNoDir) {
    s2::server_config cfg;
    cfg.workers = 1;
    cfg.input_shm = {"x", 1024};
    cfg.output.mode = s2::output_config::mode_t::disk;
    cfg.output.disk_dir = "";
    cfg.xberg.json = "{}";
    EXPECT_THROW(cfg.validate(), std::runtime_error);
}

// ========================================================================
// Shared memory
// ========================================================================

TEST(SharedMemory, CreateAndAccess) {
    const std::string name = "s2_test_shm_create";
    s2::shared_memory_region::remove(name);

    {
        s2::shared_memory_region shm(name, 4096, true);
        EXPECT_NE(shm.base(), nullptr);
        EXPECT_GE(shm.size(), 4096u);

        // Write and read back.
        std::memset(shm.base(), 0xAB, 64);
        EXPECT_EQ(shm.base()[0], 0xAB);
        EXPECT_EQ(shm.base()[63], 0xAB);
    }

    s2::shared_memory_region::remove(name);
}

TEST(SharedMemory, BoundsCheck) {
    const std::string name = "s2_test_shm_bounds";
    s2::shared_memory_region::remove(name);

    s2::shared_memory_region shm(name, 1024, true);
    EXPECT_TRUE(shm.in_bounds(0, 1024));
    EXPECT_TRUE(shm.in_bounds(1023, 1));
    EXPECT_FALSE(shm.in_bounds(1024, 1));
    EXPECT_FALSE(shm.in_bounds(0, 2048));
    EXPECT_TRUE(shm.in_bounds(0, 0));

    s2::shared_memory_region::remove(name);
}

TEST(SharedMemory, MoveSemantics) {
    const std::string name = "s2_test_shm_move";
    s2::shared_memory_region::remove(name);

    s2::shared_memory_region shm1(name, 4096, true);
    auto* base1 = shm1.base();

    s2::shared_memory_region shm2(std::move(shm1));
    EXPECT_EQ(shm2.base(), base1);

    s2::shared_memory_region::remove(name);
}

// ========================================================================
// Request queue
// ========================================================================

TEST(Queue, EnqueueDequeue) {
    s2::request_queue q(128);
    s2::work_item item{};
    item.desc.request_id = 42;

    EXPECT_TRUE(q.try_enqueue(item));
    EXPECT_EQ(q.size_approx(), 1u);

    s2::work_item out{};
    EXPECT_TRUE(q.try_dequeue(out));
    EXPECT_EQ(out.desc.request_id, 42u);
}

TEST(Queue, EmptyDequeueReturnsFalse) {
    s2::request_queue q(128);
    s2::work_item out{};
    EXPECT_FALSE(q.try_dequeue(out));
}

TEST(Queue, ConcurrentProducersConsumers) {
    s2::request_queue q(4096);
    constexpr int N = 1000;
    std::atomic<int> consumed{0};

    // 4 producers, each enqueue N items.
    std::vector<std::thread> producers;
    for (int p = 0; p < 4; ++p) {
        producers.emplace_back([&q, p] {
            for (int i = 0; i < N; ++i) {
                s2::work_item item{};
                item.desc.request_id = static_cast<uint64_t>(p * N + i);
                while (!q.try_enqueue(item)) {
                    std::this_thread::yield();
                }
            }
        });
    }

    // 4 consumers.
    std::vector<std::thread> consumers;
    std::atomic<bool> done{false};
    for (int c = 0; c < 4; ++c) {
        consumers.emplace_back([&q, &consumed, &done] {
            s2::work_item item{};
            while (!done.load() || q.size_approx() > 0) {
                if (q.try_dequeue(item)) {
                    consumed.fetch_add(1);
                } else {
                    std::this_thread::yield();
                }
            }
        });
    }

    for (auto& t : producers) t.join();
    // Let consumers finish.
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    done.store(true);
    for (auto& t : consumers) t.join();

    EXPECT_EQ(consumed.load(), 4 * N);
}

// ========================================================================
// Output writer — disk mode
// ========================================================================

TEST(OutputWriter, DiskMode) {
    auto dir = std::filesystem::temp_directory_path() / "s2_test_disk_out";
    std::filesystem::remove_all(dir);

    s2::output_config cfg;
    cfg.mode = s2::output_config::mode_t::disk;
    cfg.disk_dir = dir.string();

    s2::output_writer writer(cfg);
    auto wr = writer.write(123, "hello world");
    EXPECT_TRUE(wr.ok);
    EXPECT_EQ(wr.size, 11u);

    // Verify file exists with correct content.
    auto path = dir / "123.txt";
    EXPECT_TRUE(std::filesystem::exists(path));
    std::ifstream in(path);
    std::string content((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
    EXPECT_EQ(content, "hello world");

    std::filesystem::remove_all(dir);
}

TEST(OutputWriter, ShmMode) {
    const std::string name = "s2_test_output_shm";
    s2::shared_memory_region::remove(name);

    s2::output_config cfg;
    cfg.mode = s2::output_config::mode_t::shared_memory;
    cfg.shm = {name, 4096};

    s2::output_writer writer(cfg);

    auto wr1 = writer.write(1, "hello");
    EXPECT_TRUE(wr1.ok);
    EXPECT_EQ(wr1.offset, 0u);
    EXPECT_EQ(wr1.size, 5u);

    auto wr2 = writer.write(2, "world");
    EXPECT_TRUE(wr2.ok);
    EXPECT_EQ(wr2.offset, 5u);
    EXPECT_EQ(wr2.size, 5u);

    s2::shared_memory_region::remove(name);
}

// ========================================================================
// Xberg processor
// ========================================================================

TEST(XbergProcessor, PlainTextExtraction) {
    const char src[] = "hello xberg processor\n";
    auto r = s2::xberg_process(
        {reinterpret_cast<const uint8_t*>(src), sizeof src - 1},
        "text/plain", nullptr,
        R"({"use_cache":false,"extraction_timeout_secs":30,"disable_ocr":false,"ocr_strategy":{"mode":"auto"}})");
    EXPECT_TRUE(r.ok);
    EXPECT_FALSE(r.content.empty());
    EXPECT_NE(r.content.find("hello xberg processor"), std::string::npos);
}

TEST(XbergProcessor, EmptyInputFails) {
    auto r = s2::xberg_process({}, "text/plain", nullptr, "{}");
    EXPECT_FALSE(r.ok);
}

TEST(XbergProcessor, EmptyMimeFails) {
    const uint8_t d[] = "x";
    auto r = s2::xberg_process(d, "", nullptr, "{}");
    EXPECT_FALSE(r.ok);
}

}  // namespace
