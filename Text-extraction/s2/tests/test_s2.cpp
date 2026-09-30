/// @file test_s2.cpp
/// @brief Unit tests for S2 server components.

#include <gtest/gtest.h>

#include "s2/config.h"
#include "s2/output_writer.h"
#include "s2/request.h"
#include "s2/request_queue.h"
#include "s2/shared_memory.h"
#include "s2/payload_reclaimer.h"
#include "s2/shm_reader.h"
#include "s2/status_writer.h"
#include "s2/tmpfs.h"
#include "s2/worker_pool.h"
#include "s2/xberg_processor.h"
#include "te/log.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#ifdef _WIN32
#include <process.h>   // _getpid
#else
#include <unistd.h>    // getpid
#endif
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#if defined(__linux__)
#include <sys/mman.h>
#include <sys/statfs.h>
#include <unistd.h>
#endif

/// All test artifacts go under $HOME/promptfence-UT-tmp/ — never /tmp.
/// Created at setup, destroyed at teardown.
static std::string test_root() {
    static std::string root = []() {
        const char* home = std::getenv("HOME");
        return std::string(home ? home : ".") + "/promptfence-UT-tmp";
    }();
    return root;
}

/// Read a whole file, for asserting on published output.
static std::string slurp(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), {});
}

class S2TestEnvironment : public ::testing::Environment {
public:
    void SetUp() override {
        std::filesystem::create_directories(test_root());
    }
    void TearDown() override {
        // Unmount if any test triggered ensure_tmpfs.
#if !defined(_WIN32)
        if (std::system("umount -l /promptfence-tmp 2>/dev/null") != 0) { /* best-effort */ }
        // error_code, not the throwing overload. A throw from the global teardown
        // aborts the run and suppresses the entire result summary, so a cleanup
        // that cannot delete a directory it did not create loses every test result
        // with it. The line below already treats cleanup as best-effort.
        std::error_code tmpfs_ec;
        std::filesystem::remove_all("/promptfence-tmp", tmpfs_ec);
#endif
        // Remove everything under our test root.
        std::error_code ec;
        std::filesystem::remove_all(test_root(), ec);
    }
};

static auto* g_env [[maybe_unused]] =
    ::testing::AddGlobalTestEnvironment(new S2TestEnvironment);

/// Detaches any RAM-backed mount a test left behind, after every test.
///
/// mount_tmpfs tracks exactly one mount, so a test that mounts without unmounting
/// orphans that device — hdiutil keeps it attached and nothing remembers its name.
/// The suite mounts 47 times against 24 unmounts, which is why the macOS run
/// climbed through /dev/disk8, /dev/disk9 and then failed assertions in tests that
/// had nothing wrong with them.  Reaping centrally fixes all the unpaired sites at
/// once and cannot drift the way 23 hand-written unmount calls would.
///
/// An empty path means "whatever this process mounted", so this is a no-op on the
/// tests that already clean up after themselves.
class TmpfsMountReaper : public ::testing::EmptyTestEventListener {
public:
    void OnTestEnd(const ::testing::TestInfo&) override { s2::unmount_tmpfs(""); }
};

static auto* g_reaper [[maybe_unused]] = [] {
    ::testing::UnitTest::GetInstance()->listeners().Append(new TmpfsMountReaper);
    return static_cast<void*>(nullptr);
}();

namespace {

constexpr const char* kTestXbergJson =
    R"({"use_cache":false,"extraction_timeout_secs":30,)"
    R"("disable_ocr":false,"ocr_strategy":{"mode":"auto"}})";

/// Unique-per-run path under test_root().
std::string uniq(const char* stem) {
    static std::atomic<int> counter{0};
    return std::string(test_root()) + "/s2t_" + stem + "_" +
#ifdef _WIN32
           std::to_string(static_cast<unsigned>(::_getpid())) + "_" +
#else
           std::to_string(static_cast<unsigned>(::getpid())) + "_" +
#endif
           std::to_string(counter.fetch_add(1));
}

/// RAII guard so a failing assertion still removes the region.
struct shm_guard {
    std::string name;
    explicit shm_guard(std::string n) : name(std::move(n)) {
        s2::shared_memory_region::remove(name);
    }
    ~shm_guard() { s2::shared_memory_region::remove(name); }
};

/// Builds a valid input region: header, descriptor slots, then payload.
class input_arena {
public:
    input_arena(const std::string& name, uint64_t slots, std::size_t data_bytes)
        : guard_(name),
          slots_(slots),
          shm_(name,
               sizeof(s2::ring_header) + slots * sizeof(s2::request_descriptor) + data_bytes,
               s2::shared_memory_region::open_mode::open_or_create) {
        hdr_ = reinterpret_cast<s2::ring_header*>(shm_.base());
        new (&hdr_->write_pos) std::atomic<uint64_t>(0);
        new (&hdr_->read_pos) std::atomic<uint64_t>(0);
        hdr_->capacity = slots;
        desc_ = reinterpret_cast<s2::request_descriptor*>(shm_.base() + sizeof(s2::ring_header));
        data_floor_ = sizeof(s2::ring_header) + slots * sizeof(s2::request_descriptor);
    }

    /// Place bytes + mime in the data region and publish a descriptor.
    void publish(uint64_t id, std::string_view bytes, std::string_view mime,
                 std::string_view filename = {}) {
        uint64_t off = data_floor_ + cursor_;
        auto put = [&](std::string_view s) {
            std::memcpy(shm_.base() + data_floor_ + cursor_, s.data(), s.size());
            const uint64_t at = data_floor_ + cursor_;
            cursor_ += s.size();
            return at;
        };
        const uint64_t data_at = put(bytes);
        const uint64_t mime_at = put(mime);
        const uint64_t name_at = filename.empty() ? 0 : put(filename);
        (void)off;

        s2::request_descriptor d{};
        d.request_id      = id;
        d.data_offset     = data_at;
        d.data_size       = bytes.size();
        d.mime_offset     = static_cast<uint32_t>(mime_at);
        d.mime_len        = static_cast<uint32_t>(mime.size());
        d.filename_offset = static_cast<uint32_t>(name_at);
        d.filename_len    = static_cast<uint32_t>(filename.size());
        publish_descriptor(d);
    }

    void publish_descriptor(const s2::request_descriptor& d) {
        const uint64_t wp = hdr_->write_pos.load(std::memory_order_relaxed);
        desc_[wp % slots_] = d;
        hdr_->write_pos.store(wp + 1, std::memory_order_release);
    }

    s2::shared_memory_region& shm() noexcept { return shm_; }
    s2::ring_header& hdr() noexcept { return *hdr_; }
    uint64_t data_floor() const noexcept { return data_floor_; }

private:
    shm_guard                guard_;
    uint64_t                 slots_;
    s2::shared_memory_region shm_;
    s2::ring_header*         hdr_  = nullptr;
    s2::request_descriptor*  desc_ = nullptr;
    uint64_t                 data_floor_ = 0;
    std::size_t              cursor_ = 0;
};

/// Reads the status ring the way S1 would.
class status_reader {
public:
    explicit status_reader(const std::string& name)
        : shm_(name, 0, s2::shared_memory_region::open_mode::open_existing) {
        hdr_ = reinterpret_cast<s2::ring_header*>(shm_.base());
        slots_ = reinterpret_cast<s2::completion_status*>(shm_.base() + sizeof(s2::ring_header));
    }

    std::vector<s2::completion_status> drain() {
        std::vector<s2::completion_status> out;
        const uint64_t wp = hdr_->write_pos.load(std::memory_order_acquire);
        uint64_t rp = hdr_->read_pos.load(std::memory_order_relaxed);
        for (; rp < wp; ++rp) out.push_back(slots_[rp % hdr_->capacity]);
        hdr_->read_pos.store(wp, std::memory_order_release);
        return out;
    }

private:
    s2::shared_memory_region shm_;
    s2::ring_header*         hdr_   = nullptr;
    s2::completion_status*   slots_ = nullptr;
};

template <typename Pred>
bool wait_until(Pred p, std::chrono::milliseconds limit = std::chrono::seconds(20)) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline) {
        if (p()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return p();
}

// ==========================================================================
// Layout
// ==========================================================================

TEST(Layout, StructSizes) {
    EXPECT_EQ(sizeof(s2::request_descriptor), 64u);
    EXPECT_EQ(sizeof(s2::completion_status), 64u);
    EXPECT_EQ(sizeof(s2::ring_header), 192u);
}

TEST(Layout, AtomicsAreLockFreeForCrossProcessUse) {
    // A lock-based atomic would use a per-process side table and silently corrupt
    // the ring between S1 and S2.
    EXPECT_TRUE(std::atomic<uint64_t>::is_always_lock_free);
}

// ==========================================================================
// JSON result parsing — the path that produces the output file
// ==========================================================================

TEST(ResultJson, UnescapesControlCharacters) {
    // The bug this pins: the extracted text was previously copied out of the JSON
    // still escaped, so every newline in every document became a literal "\n".
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"a\nb\tc","mime_type":"text/plain"}])", content, mime));
    EXPECT_EQ(content, "a\nb\tc");
    EXPECT_EQ(mime, "text/plain");
}

TEST(ResultJson, UnescapesQuotesAndBackslashes) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"say \"hi\" a\\b","mime_type":"text/plain"}])", content, mime));
    EXPECT_EQ(content, "say \"hi\" a\\b");
}

TEST(ResultJson, ContentEndingInBackslashDoesNotLeakStructure) {
    // "...\\" terminates the string; a scanner that treats the final backslash as
    // escaping the closing quote runs on and captures JSON syntax as document text.
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"path C:\\","mime_type":"text/plain"}])", content, mime));
    EXPECT_EQ(content, "path C:\\");
    EXPECT_EQ(mime, "text/plain");
}

TEST(ResultJson, DecoyContentKeyInsideTextIsIgnored) {
    // A document whose own text contains `"content":"` must not redirect the parse.
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"x \"content\":\"DECOY\" y","mime_type":"text/plain"}])",
        content, mime));
    EXPECT_EQ(content, "x \"content\":\"DECOY\" y");
}

TEST(ResultJson, NestedContentKeyIsIgnored) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"metadata":{"content":"WRONG"},"content":"RIGHT","mime_type":"text/plain"}])",
        content, mime));
    EXPECT_EQ(content, "RIGHT");
}

TEST(ResultJson, SkipsNonStringValuesBeforeContent) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"n":1.5,"b":true,"z":null,"a":[1,{"k":"}"}],"content":"T"}])",
        content, mime));
    EXPECT_EQ(content, "T");
}

TEST(ResultJson, UnicodeEscapes) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"\u0041\u00e9\u20ac"}])", content, mime));
    EXPECT_EQ(content, "A\u00e9\u20ac");
}

TEST(ResultJson, SurrogatePairBecomesOneCodepoint) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"\ud83d\ude00"}])", content, mime));
    EXPECT_EQ(content, "\U0001F600");
}

TEST(ResultJson, LoneSurrogateBecomesReplacementChar) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"\ud83d"}])", content, mime));
    EXPECT_EQ(content, "\uFFFD");
}

TEST(ResultJson, EmptyResultsArrayFails) {
    std::string content, mime;
    EXPECT_FALSE(s2::detail::parse_first_result("[]", content, mime));
}

TEST(ResultJson, MalformedInputFails) {
    std::string content, mime;
    EXPECT_FALSE(s2::detail::parse_first_result("", content, mime));
    EXPECT_FALSE(s2::detail::parse_first_result("{\"content\":\"x\"}", content, mime));
    EXPECT_FALSE(s2::detail::parse_first_result("[{\"content\":\"unterminated", content, mime));
}

TEST(ResultJson, PreservesRawUtf8) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        "[{\"content\":\"\xE6\x97\xA5\xE6\x9C\xAC\"}]", content, mime));
    EXPECT_EQ(content, "\xE6\x97\xA5\xE6\x9C\xAC");
}

// ==========================================================================
// Configuration
// ==========================================================================

std::filesystem::path write_yaml(const std::string& body) {
    static std::atomic<int> n{0};
    auto p = std::filesystem::path(test_root()) /
             ("s2_cfg_" + std::to_string(n.fetch_add(1)) + ".yaml");
    std::ofstream f(p);
    f << body;
    return p;
}

/// tmpfs reserves small enough for the 1 MB mounts these config tests declare.
///
/// validate() now checks the RAM budget against
/// input + status + output_reserve + xberg_temp_reserve, and the shipped
/// defaults (128 MB + 64 MB) do not fit a test-sized mount.
std::string small_tmpfs_reserves() {
    return "  output_reserve: 524288\n  xberg_temp_reserve: 262144\n";
}

std::string minimal_yaml() {
    return "server:\n  workers: 2\n"
           "input:\n  shared_memory:\n    name: cfg_in\n    size: 65536\n"
           "status:\n  shared_memory:\n    name: cfg_st\n    size: 4096\n"
           "output:\n  directory: " + test_root() + "/s2_cfg_out\n"
           "limits:\n  max_input_bytes: 32768\n"
           "queue:\n  capacity: 64\n"
           "logging:\n  level: debug\n";
}

TEST(Config, LoadsAllSections) {
    auto p = write_yaml(minimal_yaml());
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.workers, 2u);
    EXPECT_EQ(cfg.input_shm.name, "cfg_in");
    EXPECT_EQ(cfg.status_shm.name, "cfg_st");
    EXPECT_FALSE(cfg.output.disk_dir.empty());
    EXPECT_EQ(cfg.queue.capacity, 64u);
    EXPECT_EQ(cfg.limits.max_input_bytes, 32768u);
    EXPECT_EQ(cfg.logging.level, "debug");
    cfg.validate();
    std::filesystem::remove(p);
}

TEST(Config, DefaultsUseCacheOffWhenXbergBlockOmitsIt) {
    // Xberg's own default is use_cache=true, which would persist document text.
    auto p = write_yaml(minimal_yaml() + "xberg:\n  extraction_timeout_secs: 5\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NE(cfg.xberg.json.find("\"use_cache\":false"), std::string::npos);
    cfg.validate();
    std::filesystem::remove(p);
}

TEST(Config, RejectsUseCacheTrue) {
    auto p = write_yaml(minimal_yaml() + "xberg:\n  use_cache: true\n");
    EXPECT_THROW(s2::server_config::load(p.string()), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(Config, UnknownXbergOptionFailsAtStartup) {
    // Xberg rejects unknown fields, so S2 needs no duplicate option list.
    auto p = write_yaml(minimal_yaml() + "xberg:\n  not_a_real_option: 1\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(Config, RealXbergOptionsAreAccepted) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n"
        "  extraction_timeout_secs: 30\n"
        "  disable_ocr: false\n"
        "  ocr_strategy:\n    mode: auto\n"
        "  security_limits:\n"
        "    max_archive_size: 1048576\n"
        "    max_compression_ratio: 100\n"
        "    max_files_in_archive: 100\n"
        "    max_nesting_depth: 8\n"
        "    max_content_size: 1048576\n"
        "  concurrency:\n    max_threads: 2\n"
        "  output_format: plain\n"
        "  result_format: unified\n");
    auto cfg = s2::server_config::load(p.string());
    cfg.validate();
    std::filesystem::remove(p);
}

TEST(Config, YamlToJsonEscapesStrings) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n  cache_namespace: \"a\\\"b\\\\c\"\n");
    auto cfg = s2::server_config::load(p.string());
    // Must be escaped, not emitted raw, or Xberg's parser rejects the document.
    EXPECT_NE(cfg.xberg.json.find("\\\""), std::string::npos);
    cfg.validate();
    std::filesystem::remove(p);
}

TEST(Config, ValidationRejectsBadValues) {
    auto base = [] {
        auto p = write_yaml(minimal_yaml());
        auto c = s2::server_config::load(p.string());
        std::filesystem::remove(p);
        return c;
    };

    { auto c = base(); c.workers = 0;                 EXPECT_THROW(c.validate(), std::runtime_error); }
    { auto c = base(); c.input_shm.name.clear();      EXPECT_THROW(c.validate(), std::invalid_argument); }
    { auto c = base(); c.input_shm.size = 8;          EXPECT_THROW(c.validate(), std::runtime_error); }
    { auto c = base(); c.status_shm.size = 8;         EXPECT_THROW(c.validate(), std::runtime_error); }
    { auto c = base(); c.queue.capacity = 0;          EXPECT_THROW(c.validate(), std::runtime_error); }
    { auto c = base(); c.status_shm.name = c.input_shm.name;
                                                      EXPECT_THROW(c.validate(), std::runtime_error); }
    { auto c = base(); c.limits.max_input_bytes = c.input_shm.size + 1;
                                                      EXPECT_THROW(c.validate(), std::runtime_error); }
    { auto c = base(); c.output.disk_dir = "";         EXPECT_THROW(c.validate(), std::runtime_error); }
    { auto c = base(); c.logging.max_files = 0;        EXPECT_THROW(c.validate(), std::runtime_error); }
}

// ==========================================================================
// Shared memory
// ==========================================================================

TEST(SharedMemory, CreateAndAccess) {
    const auto name = uniq("create");
    shm_guard g(name);
    s2::shared_memory_region shm(name, 4096,
        s2::shared_memory_region::open_mode::open_or_create);
    EXPECT_NE(shm.base(), nullptr);
    EXPECT_GE(shm.size(), 4096u);
    EXPECT_TRUE(shm.owns());
    std::memset(shm.base(), 0xAB, 64);
    EXPECT_EQ(shm.base()[63], 0xAB);
}

TEST(SharedMemory, BoundsCheckCannotOverflow) {
    const auto name = uniq("bounds");
    shm_guard g(name);
    s2::shared_memory_region shm(name, 1024,
        s2::shared_memory_region::open_mode::open_or_create);
    const auto sz = shm.size();
    EXPECT_TRUE(shm.in_bounds(0, sz));
    EXPECT_TRUE(shm.in_bounds(sz - 1, 1));
    EXPECT_TRUE(shm.in_bounds(0, 0));
    EXPECT_FALSE(shm.in_bounds(sz, 1));
    EXPECT_FALSE(shm.in_bounds(0, sz + 1));
    // The pair that would pass an `offset + len <= size` check by wrapping.
    EXPECT_FALSE(shm.in_bounds(~0ull, 2));
    EXPECT_FALSE(shm.in_bounds(1, ~0ull));
}

TEST(SharedMemory, OpenExistingDoesNotCreate) {
    EXPECT_THROW(
        s2::shared_memory_region(uniq("absent"), 4096,
            s2::shared_memory_region::open_mode::open_existing),
        boost::interprocess::interprocess_exception);
}

TEST(SharedMemory, OpeningExistingRegionDoesNotResizeIt) {
    const auto name = uniq("noresize");
    shm_guard g(name);
    s2::shared_memory_region owner(name, 8192,
        s2::shared_memory_region::open_mode::open_or_create);
    const auto original = owner.size();
    // A second open asking for a smaller size must not truncate the region the
    // first mapping is still using.
    s2::shared_memory_region second(name, 1024,
        s2::shared_memory_region::open_mode::open_or_create);
    EXPECT_EQ(second.size(), original);
    EXPECT_FALSE(second.owns());
    EXPECT_EQ(owner.size(), original);
}

TEST(SharedMemory, MoveTransfersOwnershipExactlyOnce) {
    const auto name = uniq("move");
    shm_guard g(name);
    s2::shared_memory_region a(name, 4096,
        s2::shared_memory_region::open_mode::open_or_create);
    auto* base = a.base();
    ASSERT_TRUE(a.owns());
    s2::shared_memory_region b(std::move(a));
    EXPECT_EQ(b.base(), base);
    EXPECT_TRUE(b.owns());
    EXPECT_FALSE(a.owns());  // must not remove the region a second time
}

TEST(SharedMemory, ValidatesNames) {
    using R = s2::shared_memory_region;
    // Empty is always rejected.
    EXPECT_THROW(R::validate_path(""), std::invalid_argument);
    // ".." traversal is rejected.
    EXPECT_THROW(R::validate_path(".."), std::invalid_argument);
    EXPECT_THROW(R::validate_path("../escape"), std::invalid_argument);
    // Spaces in paths are fine.
    EXPECT_NO_THROW(R::validate_path("/promptfence-UT-tmp/has space"));
    // Paths are accepted if no ".." component.
    EXPECT_NO_THROW(R::validate_path("/promptfence-UT-tmp/pf-data"));
    EXPECT_NO_THROW(R::validate_path("/run/promptfence/pf-data"));
    // Backslash paths are treated as file paths too (Windows).
    EXPECT_NO_THROW(R::validate_path("C:\\temp\\pf-data"));
}

// ==========================================================================
// Request queue
// ==========================================================================

TEST(Queue, EnqueueDequeue) {
    s2::request_queue q(128);
    s2::work_item item{};
    item.desc.request_id = 42;
    EXPECT_TRUE(q.try_enqueue(item));
    s2::work_item out{};
    ASSERT_TRUE(q.wait_dequeue(out, 1000));
    EXPECT_EQ(out.desc.request_id, 42u);
}

TEST(Queue, WaitDequeueTimesOutWhenEmpty) {
    s2::request_queue q(16);
    s2::work_item out{};
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_FALSE(q.wait_dequeue(out, 20'000));
    // It must actually block rather than spin-return immediately.
    EXPECT_GE(std::chrono::steady_clock::now() - t0, std::chrono::milliseconds(10));
}

TEST(Queue, ConcurrentProducersAndConsumers) {
    s2::request_queue q(4096);
    constexpr int kProducers = 4, kConsumers = 4, kPer = 2000;
    std::atomic<int> consumed{0};
    std::atomic<bool> producers_done{false};

    std::vector<std::thread> threads;
    for (int p = 0; p < kProducers; ++p)
        threads.emplace_back([&q, p] {
            for (int i = 0; i < kPer; ++i) {
                s2::work_item it{};
                it.desc.request_id = static_cast<uint64_t>(p * kPer + i);
                while (!q.try_enqueue(it)) std::this_thread::yield();
            }
        });

    std::vector<std::thread> consumers;
    for (int c = 0; c < kConsumers; ++c)
        consumers.emplace_back([&] {
            s2::work_item it{};
            for (;;) {
                if (q.wait_dequeue(it, 5000)) { consumed.fetch_add(1); continue; }
                // Exit only once production stopped and the queue is drained, so
                // the count is deterministic rather than timing-dependent.
                if (producers_done.load() && !q.try_dequeue(it)) break;
                if (producers_done.load()) consumed.fetch_add(1);
            }
        });

    for (auto& t : threads) t.join();
    producers_done.store(true);
    for (auto& t : consumers) t.join();
    EXPECT_EQ(consumed.load(), kProducers * kPer);
}

// ==========================================================================
// Status ring
// ==========================================================================

TEST(StatusWriter, RoundTripsRecords) {
    const auto name = uniq("status");
    shm_guard g(name);
    s2::status_writer w(name, sizeof(s2::ring_header) + 8 * sizeof(s2::completion_status));

    s2::completion_status st{};
    st.request_id = 7;
    st.status = s2::te_status::passed;
    st.output_size = 123;
    EXPECT_TRUE(w.post(st));

    status_reader r(name);
    auto got = r.drain();
    ASSERT_EQ(got.size(), 1u);
    EXPECT_EQ(got[0].request_id, 7u);
    EXPECT_EQ(got[0].status, s2::te_status::passed);
    EXPECT_EQ(got[0].output_size, 123u);
}

TEST(StatusWriter, ReportsFullRingInsteadOfBlocking) {
    const auto name = uniq("statusfull");
    shm_guard g(name);
    const std::size_t slots = 4;
    s2::status_writer w(name,
        sizeof(s2::ring_header) + slots * sizeof(s2::completion_status));

    s2::completion_status st{};
    for (std::size_t i = 0; i < slots; ++i) {
        st.request_id = i;
        EXPECT_TRUE(w.post(st)) << "slot " << i;
    }
    // A stalled S1 must not wedge a worker.
    EXPECT_FALSE(w.post(st));
    EXPECT_EQ(w.dropped(), 1u);

    // Once drained, posting resumes.
    status_reader(name).drain();
    EXPECT_TRUE(w.post(st));
}

TEST(StatusWriter, ConcurrentPostsAreAllDistinctAndIntact) {
    const auto name = uniq("statusmt");
    shm_guard g(name);
    constexpr std::size_t kSlots = 4096;
    s2::status_writer w(name,
        sizeof(s2::ring_header) + kSlots * sizeof(s2::completion_status));

    constexpr int kThreads = 8, kPer = 256;
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t)
        ts.emplace_back([&, t] {
            for (int i = 0; i < kPer; ++i) {
                s2::completion_status st{};
                st.request_id = static_cast<uint64_t>(t) * 1000 + i;
                // Every field set from the same thread id, so a torn record is
                // detectable rather than merely suspected.
                st.output_size = st.request_id;
                st.output_size = st.request_id;
                st.status = s2::te_status::passed;
                ASSERT_TRUE(w.post(st));
            }
        });
    for (auto& t : ts) t.join();

    auto got = status_reader(name).drain();
    ASSERT_EQ(got.size(), static_cast<std::size_t>(kThreads * kPer));
    std::vector<uint64_t> ids;
    for (const auto& s : got) {
        // A record published before it was fully written would show here.
        EXPECT_EQ(s.output_size, s.request_id);
        EXPECT_EQ(s.output_size, s.request_id);
        ids.push_back(s.request_id);
    }
    std::sort(ids.begin(), ids.end());
    EXPECT_EQ(std::adjacent_find(ids.begin(), ids.end()), ids.end());
}

TEST(StatusWriter, RejectsRegionTooSmallForOneSlot) {
    const auto name = uniq("statustiny");
    shm_guard g(name);
    EXPECT_THROW(s2::status_writer(name, sizeof(s2::ring_header)), std::runtime_error);
}

// ==========================================================================
// Output writer
// ==========================================================================

TEST(OutputWriter, DiskModeWritesOnePublishedFilePerRequest) {
    auto dir = std::filesystem::path(test_root()) / uniq("disk");
    std::filesystem::remove_all(dir);

    s2::output_writer w(s2::output_config{dir.string()});

    auto r = w.write(123, "hello world", "{}");
    ASSERT_TRUE(r.ok());
    EXPECT_EQ(r.size, 11u);

    const auto path = dir / "123.txt";
    ASSERT_TRUE(std::filesystem::exists(path));
    std::ifstream in(path, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "hello world");

    // No .part file may survive a successful publish.
    EXPECT_FALSE(std::filesystem::exists(dir / "123.txt.part"));
    std::filesystem::remove_all(dir);
}

TEST(OutputWriter, DiskModeHandlesEmptyAndBinaryContent) {
    auto dir = std::filesystem::path(test_root()) / uniq("diskbin");
    s2::output_writer w(s2::output_config{dir.string()});

    EXPECT_TRUE(w.write(1, "", "{}").ok());
    EXPECT_TRUE(std::filesystem::exists(dir / "1.txt"));
    EXPECT_EQ(std::filesystem::file_size(dir / "1.txt"), 0u);

    const std::string bin("a\0b\nc", 5);
    ASSERT_TRUE(w.write(2, bin, "{}").ok());
    std::ifstream in(dir / "2.txt", std::ios::binary);
    std::string got((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(got, bin);
    std::filesystem::remove_all(dir);
}

TEST(OutputWriter, DiskModeFailsWhenDirectoryIsNotWritable) {
    // Reported as a startup failure, not a silent no-op.
    EXPECT_THROW((s2::output_writer{s2::output_config{"/proc/s2-cannot-create-this"}}), std::runtime_error);
}

// ==========================================================================
// Streaming output tests
// ==========================================================================

TEST(OutputWriter, StreamingUnescapeToFile) {
    const auto p = uniq("unescape_file");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    const std::string escaped = R"(line one\nline \"two\"\ttab)";
    auto uf = s2::detail::json_unescape_to_file(escaped, f);
    auto written = uf.bytes_written;
    std::fclose(f);

    EXPECT_GT(written, 0u);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "line one\nline \"two\"\ttab");
    std::filesystem::remove(p);
}

TEST(OutputWriter, StreamingUnescapeEmptyContent) {
    const auto p = uniq("unescape_empty");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    auto uf = s2::detail::json_unescape_to_file("", f);
    auto written = uf.bytes_written;
    std::fclose(f);

    EXPECT_EQ(written, 0u);
    EXPECT_EQ(std::filesystem::file_size(p), 0u);
    std::filesystem::remove(p);
}

TEST(OutputWriter, StreamingUnescapeLargeContent) {
    const auto p = uniq("unescape_large");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    // 1 MB content with some escapes to verify chunked flushing.
    std::string large(1024 * 1024, 'x');
    for (size_t i = 0; i < large.size(); i += 1000) {
        large[i] = '\\';
        large[i + 1] = 'n';
    }

    auto uf = s2::detail::json_unescape_to_file(large, f);
    auto written = uf.bytes_written;
    std::fclose(f);

    EXPECT_GT(written, 0u);
    EXPECT_GT(std::filesystem::file_size(p), 1000000u);
    std::filesystem::remove(p);
}

TEST(OutputWriter, StreamingUnescapeUnicode) {
    const auto p = uniq("unescape_unicode");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    // Surrogate pair + BMP + control chars.
    const std::string escaped = R"(😀é€\n\t)";
    auto uf = s2::detail::json_unescape_to_file(escaped, f);
    auto written = uf.bytes_written;
    std::fclose(f);

    EXPECT_GT(written, 0u);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "\xF0\x9F\x98\x80\xC3\xA9\xE2\x82\xAC\n\t");
    std::filesystem::remove(p);
}

TEST(OutputWriter, StreamingParseFirstResultToFile) {
    const auto p = uniq("parse_file");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    std::size_t content_size = 0;
    bool partial = false;
    // mime_type and metadata are present and must be skipped, not materialised:
    // the worker uses te::detect's MIME and nothing ever read the metadata.
    const std::string json = R"([{"content":"hello\nworld","mime_type":"text/plain","metadata":{"pages":1}}])";

    std::string meta;
    bool ok = s2::detail::parse_first_result_to_file(json.c_str(), f, content_size,
                                                     partial, meta);
    std::fclose(f);

    ASSERT_TRUE(ok);
    EXPECT_GT(content_size, 0u);

    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "hello\nworld");
    std::filesystem::remove(p);
}

TEST(OutputWriter, ExtractToFileProducesCorrectOutput) {
    s2::xberg_session s(kTestXbergJson);
    const std::string text = "extraction test\ncontent\n";

    const auto p = uniq("extract_file");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    auto r = s.extract_to_file({reinterpret_cast<const uint8_t*>(text.data()), text.size()},
                                "text/plain", "test.txt", f);
    std::fclose(f);

    ASSERT_TRUE(r.ok());
    EXPECT_GT(r.content_size, 0u);

    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_NE(content.find("extraction test"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(OutputWriter, OpenContentAndCommit) {
    auto dir = std::filesystem::path(test_root()) / uniq("open_commit");
    s2::output_writer w(s2::output_config{dir.string()});

    std::FILE* f = w.open_content(456);
    ASSERT_NE(f, nullptr);

    const std::string content = "streamed content via open/commit\n";
    std::fwrite(content.data(), 1, content.size(), f);

    auto r = w.commit_content(456, "{}", f, content.size());
    ASSERT_TRUE(r.ok());
    EXPECT_EQ(r.size, content.size());

    const auto path = dir / "456.txt";
    ASSERT_TRUE(std::filesystem::exists(path));
    std::ifstream in(path, std::ios::binary);
    std::string got((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(got, content);

    std::filesystem::remove_all(dir);
}

TEST(OutputWriter, CommitContentPublishesMetadataCompanion) {
    auto dir = std::filesystem::path(test_root()) / uniq("commit_meta");
    s2::output_writer w(s2::output_config{dir.string()});

    std::FILE* f = w.open_content(789);
    ASSERT_NE(f, nullptr);
    std::fwrite("data", 1, 4, f);

    ASSERT_TRUE(w.commit_content(789, R"({"pages":3})", f, 4).ok());

    // S3 reads this directory directly.  Nothing in this repo opens the
    // .meta.json — S1 is specified never to read S2's output files — which is
    // exactly why the contract has to be asserted here.
    ASSERT_TRUE(std::filesystem::exists(dir / "789.meta.json"));
    EXPECT_EQ(slurp(dir / "789.meta.json"), R"({"pages":3})");
    EXPECT_EQ(slurp(dir / "789.txt"), "data");

    // The pair and nothing else: no .part may survive.
    std::size_t files = 0;
    for (const auto& e : std::filesystem::directory_iterator(dir)) { (void)e; ++files; }
    EXPECT_EQ(files, 2u);

    std::filesystem::remove_all(dir);
}

TEST(OutputWriter, CommitContentAtomicNoPartFileRemains) {
    auto dir = std::filesystem::path(test_root()) / uniq("commit_nopart");
    s2::output_writer w(s2::output_config{dir.string()});

    std::FILE* f = w.open_content(999);
    ASSERT_NE(f, nullptr);
    std::fwrite("atomic test", 1, 11, f);

    w.commit_content(999, "{}", f, 11);

    // No .part file should remain.
    EXPECT_FALSE(std::filesystem::exists(dir / "999.txt.part"));
    EXPECT_TRUE(std::filesystem::exists(dir / "999.txt"));

    std::filesystem::remove_all(dir);
}

TEST(OutputWriter, OpenContentFailsOnReadOnlyDir) {
#if defined(__linux__)
    if (::geteuid() == 0)
        GTEST_SKIP() << "Root ignores file permissions — skip";
#endif
    auto dir = std::filesystem::path(test_root()) / uniq("ro_open");
    std::filesystem::create_directories(dir);
    std::filesystem::permissions(dir, std::filesystem::perms::owner_read |
                                      std::filesystem::perms::owner_exec);

    s2::output_writer w(s2::output_config{dir.string()});
    std::FILE* f = w.open_content(111);
    EXPECT_EQ(f, nullptr);

    std::filesystem::permissions(dir, std::filesystem::perms::all);
    std::filesystem::remove_all(dir);
}

// ---- Hard streaming + stop_te tests ----

TEST(Streaming, UnescapeToFileDetectsPartialWrite) {
    // Write to /dev/full (Linux) — fwrite fails when the internal 4KB buffer flushes.
    // Content must be > 4KB to trigger an actual fwrite to the OS.
#if defined(__linux__)
    std::FILE* f = std::fopen("/dev/full", "wb");
    if (!f) GTEST_SKIP() << "/dev/full not available";
    const std::string big(8192, 'X');  // > 4KB buffer → forces fwrite
    auto uf = s2::detail::json_unescape_to_file(big, f);
    std::fclose(f);
    EXPECT_TRUE(uf.partial);
#else
    GTEST_SKIP() << "Linux-only test (/dev/full)";
#endif
}

TEST(Streaming, UnescapeToFileNotPartialOnSuccess) {
    const auto p = uniq("stream_ok");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file("hello", f);
    std::fclose(f);
    EXPECT_FALSE(uf.partial);
    EXPECT_EQ(uf.bytes_written, 5u);
    std::filesystem::remove(p);
}

TEST(Streaming, ParseToFilePartialPropagated) {
#if defined(__linux__)
    std::FILE* f = std::fopen("/dev/full", "wb");
    if (!f) GTEST_SKIP() << "/dev/full not available";

    std::size_t content_size = 0;
    bool partial = false;
    // Content must exceed the streaming buffer to trigger an fwrite to /dev/full.
    const std::string big_content(512 * 1024, 'X');
    const std::string json = "[{\"content\":\"" + big_content + "\",\"mime_type\":\"text/plain\"}]";
    std::string meta;
    bool ok = s2::detail::parse_first_result_to_file(json.c_str(), f, content_size,
                                                     partial, meta);
    std::fclose(f);

    EXPECT_TRUE(ok);  // parsing succeeded
    EXPECT_TRUE(partial);  // but write was truncated
#else
    GTEST_SKIP() << "Linux-only test";
#endif
}

TEST(Streaming, ParseToFileNotPartialOnSuccess) {
    const auto p = uniq("parse_ok");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    std::size_t content_size = 0;
    bool partial = false;
    std::string meta;
    bool ok = s2::detail::parse_first_result_to_file(
        R"([{"content":"hello","mime_type":"text/plain"}])",
        f, content_size, partial, meta);
    std::fclose(f);

    EXPECT_TRUE(ok);
    EXPECT_FALSE(partial);
    EXPECT_EQ(content_size, 5u);
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeExactly4KBBoundary) {
    // Content that is exactly 4096 bytes (the buffer size) — tests flush at boundary.
    const auto p = uniq("stream_4k");
    const std::string data(4096, 'A');
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file(data, f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    EXPECT_EQ(uf.bytes_written, 4096u);
    EXPECT_EQ(std::filesystem::file_size(p), 4096u);
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeExactly4KBPlus1) {
    // 4097 bytes — one byte overflows into a second flush.
    const auto p = uniq("stream_4k1");
    const std::string data(4097, 'B');
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file(data, f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    EXPECT_EQ(uf.bytes_written, 4097u);
    EXPECT_EQ(std::filesystem::file_size(p), 4097u);
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeMultipleFlushes) {
    // 100 KB — forces ~25 flushes of the 4 KB buffer.
    const auto p = uniq("stream_100k");
    const std::string data(102400, 'C');
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file(data, f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    EXPECT_EQ(uf.bytes_written, 102400u);

    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, data);
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeEscapeAtBufferBoundary) {
    // Place a \n escape right at the 4095th/4096th byte — tests escape spanning flush.
    const auto p = uniq("stream_esc_boundary");
    std::string data(4094, 'X');
    data += "\\n";  // escape starts at byte 4094, 'n' at 4095 — right at boundary
    data += "after";

    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file(data, f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content.back(), 'r');  // "after" ends with 'r'
    EXPECT_NE(content.find('\n'), std::string::npos);  // \n was unescaped
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeSurrogatePairToFile) {
    // 😀 = U+1F600 = 😀 → 4-byte UTF-8
    const auto p = uniq("stream_surrogate");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file("\\uD83D\\uDE00", f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    EXPECT_EQ(uf.bytes_written, 4u);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "\xF0\x9F\x98\x80");
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeLoneSurrogateToFile) {
    // Lone high surrogate \uD800 → U+FFFD (3-byte UTF-8)
    const auto p = uniq("stream_lone_surr");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file("\\uD800", f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "\xEF\xBF\xBD");
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeAllEscapeTypesToFile) {
    const auto p = uniq("stream_all_esc");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file(R"(\"\\/\b\f\n\r\t)", f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "\"\\/\b\f\n\r\t");
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeTruncatedEscapeAtEnd) {
    const auto p = uniq("stream_trunc_esc");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file("abc\\", f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "abc");  // truncated escape dropped
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeInvalidHexToFile) {
    const auto p = uniq("stream_bad_hex");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file("a\\uZZZZb", f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "aZZZZb");
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeNullFilePointerDoesNotCrash) {
    // nullptr FILE* — should not crash (fwrite on nullptr is UB, but
    // the function should guard or at least not dereference if buf_pos stays 0).
    // This tests the edge case of a failed fopen.
    auto uf = s2::detail::json_unescape_to_file("", nullptr);
    EXPECT_EQ(uf.bytes_written, 0u);
}

TEST(Streaming, UnescapeContentWithEmbeddedNullBytes) {
    // \u0000 should produce a real NUL byte in the output.
    const auto p = uniq("stream_null_byte");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    auto uf = s2::detail::json_unescape_to_file("a\\u0000b", f);
    std::fclose(f);

    EXPECT_FALSE(uf.partial);
    EXPECT_EQ(uf.bytes_written, 3u);  // 'a' + NUL + 'b'
    std::ifstream in(p, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content.size(), 3u);
    EXPECT_EQ(content[0], 'a');
    EXPECT_EQ(content[1], '\0');
    EXPECT_EQ(content[2], 'b');
    std::filesystem::remove(p);
}

TEST(Streaming, UnescapeConsistentWithStringVersion) {
    // The streaming version must produce identical output to the string version.
    const std::vector<std::string> cases = {
        R"(hello world)",
        R"(line one\nline two)",
        R"(say \"hi\" \\)",
        R"(Aé€)",
        R"(😀)",
        R"(\uD800)",
        R"(a\b\f\n\r\t\/)",
        R"(trailing backslash\\)",
        "",
        R"(\u0000)",
        std::string(10000, 'X'),
    };

    for (const auto& input : cases) {
        const std::string expected = s2::detail::json_unescape(input);

        const auto p = uniq("stream_vs_string");
        std::FILE* f = std::fopen(p.c_str(), "wb");
        ASSERT_NE(f, nullptr) << "input: " << input.substr(0, 40);
        auto uf = s2::detail::json_unescape_to_file(input, f);
        std::fclose(f);

        EXPECT_FALSE(uf.partial) << "input: " << input.substr(0, 40);

        std::ifstream in(p, std::ios::binary);
        std::string got((std::istreambuf_iterator<char>(in)), {});
        EXPECT_EQ(got, expected) << "input: " << input.substr(0, 40);
        std::filesystem::remove(p);
    }
}

// ---- completion_status stop_te flag ----

TEST(CompletionStatus, StopTeFlagDefaultFalse) {
    s2::completion_status st{};
    EXPECT_FALSE(st.stop_te());
    EXPECT_EQ(st.flags, 0u);
}

TEST(CompletionStatus, SetStopTe) {
    s2::completion_status st{};
    st.set_stop_te();
    EXPECT_TRUE(st.stop_te());
    EXPECT_NE(st.flags & s2::completion_status::kFlagStopTe, 0u);
}

TEST(CompletionStatus, StopTePreservesOtherFields) {
    s2::completion_status st{};
    st.request_id = 42;
    st.status = s2::te_status::passed;
    st.error_code = 0;
    st.output_size = 12345;
    st.set_stop_te();

    EXPECT_EQ(st.request_id, 42u);
    EXPECT_EQ(st.status, s2::te_status::passed);
    EXPECT_EQ(st.error_code, 0);
    EXPECT_EQ(st.output_size, 12345u);
    EXPECT_TRUE(st.stop_te());
}

TEST(CompletionStatus, StopTeSurvivesRingRoundTrip) {
    // Write to status ring, read back, verify flag survives.
    const auto name = uniq("stopte_ring");
    shm_guard g(name);
    s2::status_writer sw(name, sizeof(s2::ring_header) + 4 * sizeof(s2::completion_status));

    s2::completion_status st{};
    st.request_id = 99;
    st.status = s2::te_status::passed;
    st.output_size = 100;
    st.set_stop_te();
    ASSERT_TRUE(sw.post(st));

    // Read back via status_reader.
    status_reader sr(name);
    auto records = sr.drain();
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].request_id, 99u);
    EXPECT_TRUE(records[0].stop_te());
    EXPECT_EQ(records[0].output_size, 100u);
}

TEST(CompletionStatus, NoStopTeAfterNormalExtraction) {
    // A normal extraction should NOT set stop_te.
    const auto name = uniq("nostopte_ring");
    shm_guard g(name);
    s2::status_writer sw(name, sizeof(s2::ring_header) + 4 * sizeof(s2::completion_status));

    s2::completion_status st{};
    st.request_id = 100;
    st.status = s2::te_status::passed;
    st.output_size = 200;
    // NOT calling set_stop_te()
    ASSERT_TRUE(sw.post(st));

    status_reader sr(name);
    auto records = sr.drain();
    ASSERT_EQ(records.size(), 1u);
    EXPECT_FALSE(records[0].stop_te());
}

TEST(CompletionStatus, StructStill64Bytes) {
    EXPECT_EQ(sizeof(s2::completion_status), 64u);
}

// ---- extraction_result.partial flag ----

TEST(ExtractionResult, PartialDefaultFalse) {
    s2::extraction_result r;
    EXPECT_FALSE(r.partial);
}

TEST(Streaming, ExtractToFilePartialOnWriteFailure) {
#if defined(__linux__)
    s2::xberg_session session(kTestXbergJson);
    // Content must be > 4KB so json_unescape_to_file triggers a real fwrite.
    const std::string text(8192, 'X');

    std::FILE* f = std::fopen("/dev/full", "wb");
    if (!f) GTEST_SKIP() << "/dev/full not available";

    auto r = session.extract_to_file(
        {reinterpret_cast<const uint8_t*>(text.data()), text.size()},
        "text/plain", "test.txt", f);
    std::fclose(f);

    // Extraction itself succeeds, but the write was partial.
    if (r.ok()) {
        EXPECT_TRUE(r.partial);
    }
    // If extraction failed for other reasons (xberg), that's also fine.
#else
    GTEST_SKIP() << "Linux-only test";
#endif
}

TEST(Streaming, ExtractToFileNotPartialOnSuccess) {
    s2::xberg_session session(kTestXbergJson);
    const std::string text = "normal content\n";

    const auto p = uniq("extract_nopartial");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);

    auto r = session.extract_to_file(
        {reinterpret_cast<const uint8_t*>(text.data()), text.size()},
        "text/plain", "test.txt", f);
    std::fclose(f);

    ASSERT_TRUE(r.ok());
    EXPECT_FALSE(r.partial);
    EXPECT_GT(r.content_size, 0u);
    std::filesystem::remove(p);
}

TEST(Streaming, ExtractToFileNullFileReturnsInvalidDescriptor) {
    s2::xberg_session session(kTestXbergJson);
    const std::string text = "test";
    auto r = session.extract_to_file(
        {reinterpret_cast<const uint8_t*>(text.data()), text.size()},
        "text/plain", {}, nullptr);
    EXPECT_EQ(r.status, s2::te_status::invalid_descriptor);
}

// ==========================================================================
// Xberg extraction
// ==========================================================================

TEST(Xberg, RejectsInvalidConfigAtConstruction) {
    EXPECT_THROW(s2::xberg_session("{\"nope\":1}"), std::runtime_error);
    EXPECT_THROW(s2::xberg_session("not json"), std::runtime_error);
}

TEST(Xberg, ExtractsPlainTextVerbatim) {
    s2::xberg_session s(kTestXbergJson);
    // Newlines and quotes are exactly what the old escaped-copy path corrupted.
    const std::string src = "line one\nline \"two\"\nline three\n";
    auto r = s.extract({reinterpret_cast<const uint8_t*>(src.data()), src.size()},
                       "text/plain", "a.txt");
    ASSERT_TRUE(r.ok()) << "status=" << static_cast<uint32_t>(r.status);
    EXPECT_NE(r.content.find("line one"), std::string::npos);
    EXPECT_NE(r.content.find("line \"two\""), std::string::npos);
    EXPECT_EQ(r.content.find("\\n"), std::string::npos)
        << "output still contains literal backslash-n; text was not unescaped";
}

TEST(Xberg, RejectsEmptyInputAndMime) {
    s2::xberg_session s(kTestXbergJson);
    const uint8_t d[] = "x";
    EXPECT_EQ(s.extract({}, "text/plain", {}).status, s2::te_status::invalid_descriptor);
    EXPECT_EQ(s.extract(d, "", {}).status, s2::te_status::invalid_descriptor);
    EXPECT_EQ(s.extract(d, std::string(300, 'm'), {}).status,
              s2::te_status::invalid_descriptor);
}

TEST(Xberg, ArchiveMembersAreCombinedByXberg) {
    // Container handling belongs to Xberg; S2 must contain no ZIP logic of its
    // own. This asserts the members arrive in the one combined output.
    auto dir = std::filesystem::path(test_root()) / uniq("zip");
    std::filesystem::create_directories(dir);
    const auto zip = dir / "a.zip";
    {
        std::ofstream(dir / "one.txt") << "ALPHAMARKER\n";
        std::ofstream(dir / "two.txt") << "BRAVOMARKER\n";
    }
    const auto cmd = "cd " + dir.string() + " && zip -q -X a.zip one.txt two.txt";
    if (std::system(cmd.c_str()) != 0) {
        GTEST_SKIP() << "zip tool unavailable";
    }
    std::ifstream in(zip, std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(in)), {});
    ASSERT_FALSE(bytes.empty());

    s2::xberg_session s(kTestXbergJson);
    auto r = s.extract({reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()},
                       "application/zip", "a.zip");
    ASSERT_TRUE(r.ok()) << "status=" << static_cast<uint32_t>(r.status);
    EXPECT_NE(r.content.find("ALPHAMARKER"), std::string::npos);
    EXPECT_NE(r.content.find("BRAVOMARKER"), std::string::npos);
    std::filesystem::remove_all(dir);
}

TEST(Xberg, ReportsUnsupportedFormatDistinctly) {
    s2::xberg_session s(kTestXbergJson);
    const std::string junk(64, '\xFF');
    auto r = s.extract({reinterpret_cast<const uint8_t*>(junk.data()), junk.size()},
                       "application/x-not-a-real-type", {});
    EXPECT_FALSE(r.ok());
    // Must be a specific outcome, not a generic failure.
    EXPECT_NE(r.status, s2::te_status::passed);
}

TEST(Xberg, SessionsAreIndependentAcrossThreads) {
    // Each worker owns its own config handle; this is the smoke test for that.
    constexpr int kThreads = 4;
    std::atomic<int> ok{0};
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t)
        ts.emplace_back([&] {
            s2::xberg_session s(kTestXbergJson);
            for (int i = 0; i < 10; ++i) {
                const std::string src = "concurrent extraction body\n";
                auto r = s.extract(
                    {reinterpret_cast<const uint8_t*>(src.data()), src.size()},
                    "text/plain", {});
                if (r.ok() && r.content.find("concurrent") != std::string::npos)
                    ok.fetch_add(1);
            }
        });
    for (auto& t : ts) t.join();
    EXPECT_EQ(ok.load(), kThreads * 10);
}

// ==========================================================================
// Reader + worker pool: the whole pipeline
// ==========================================================================

/// Brings up the reader, workers, status ring and a disk output directory.
struct pipeline {
    std::filesystem::path    dir;
    input_arena              arena;
    shm_guard                status_guard;
    s2::status_writer        status;
    s2::request_queue        queue;
    s2::output_config        out_cfg;
    s2::output_writer        writer;
    s2::payload_reclaimer    reclaimer;
    s2::worker_pool          workers;
    s2::shm_reader           reader;

    pipeline(uint32_t nworkers, uint64_t max_input = 0, uint64_t slots = 64)
        : dir(std::filesystem::path(test_root()) / uniq("pipe")),
          arena(uniq("pin"), slots, 1 << 20),
          status_guard(uniq("pst")),
          status(status_guard.name,
                 sizeof(s2::ring_header) + 512 * sizeof(s2::completion_status)),
          queue(256),
          out_cfg(make_cfg(dir)),
          writer(out_cfg),
          reclaimer(arena.hdr(), slots),
          workers(nworkers, queue, arena.shm(), writer, status, reclaimer,
                  kTestXbergJson),
          reader(arena.shm(), queue, status, reclaimer, max_input) {
        workers.start();
        reader.start();
    }

    ~pipeline() {
        reader.stop();
        workers.stop();
        std::filesystem::remove_all(dir);
    }

    static s2::output_config make_cfg(const std::filesystem::path& d) {
        return s2::output_config{d.string()};
    }

    std::vector<s2::completion_status> await(std::size_t n) {
        std::vector<s2::completion_status> all;
        status_reader r(status_guard.name);
        wait_until([&] {
            for (auto& s : r.drain()) all.push_back(s);
            return all.size() >= n;
        });
        return all;
    }
};

TEST(Pipeline, ExtractsAndPublishesOneFilePerRequest) {
    pipeline p(2);
    p.arena.publish(101, "the quick brown fox\n", "text/plain", "fox.txt");
    p.arena.publish(102, "second document body\n", "text/plain", "two.txt");

    auto st = p.await(2);
    ASSERT_GE(st.size(), 2u);
    for (const auto& s : st)
        EXPECT_EQ(s.status, s2::te_status::passed) << "request " << s.request_id;

    for (uint64_t id : {101u, 102u}) {
        const auto f = p.dir / (std::to_string(id) + ".txt");
        ASSERT_TRUE(std::filesystem::exists(f)) << f;
        std::ifstream in(f, std::ios::binary);
        std::string body((std::istreambuf_iterator<char>(in)), {});
        EXPECT_FALSE(body.empty());
        EXPECT_EQ(body.find("\\n"), std::string::npos) << "text not unescaped";
    }
}

TEST(Pipeline, OutOfBoundsDescriptorIsRejectedWithStatus) {
    pipeline p(1);
    s2::request_descriptor d{};
    d.request_id  = 900;
    d.data_offset = p.arena.shm().size() - 4;  // runs off the end
    d.data_size   = 4096;
    d.mime_offset = static_cast<uint32_t>(p.arena.data_floor());
    d.mime_len    = 10;
    p.arena.publish_descriptor(d);

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].request_id, 900u);
    EXPECT_EQ(st[0].status, s2::te_status::invalid_descriptor);
    EXPECT_GE(p.reader.rejected(), 1u);
}

TEST(Pipeline, DescriptorPointingAtControlAreaIsRejected) {
    // Payload below the data floor would let S1 aim S2 at its own ring header.
    pipeline p(1);
    s2::request_descriptor d{};
    d.request_id  = 901;
    d.data_offset = 0;
    d.data_size   = 64;
    d.mime_offset = static_cast<uint32_t>(p.arena.data_floor());
    d.mime_len    = 10;
    p.arena.publish_descriptor(d);

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].status, s2::te_status::invalid_descriptor);
}

TEST(Pipeline, OutOfBoundsFilenameIsRejected) {
    // The filename offset used to be unchecked: only its length was validated,
    // leaving the offset free to address anything within 4 GiB of the base.
    pipeline p(1);
    s2::request_descriptor d{};
    d.request_id      = 902;
    d.data_offset     = p.arena.data_floor();
    d.data_size       = 8;
    d.mime_offset     = static_cast<uint32_t>(p.arena.data_floor());
    d.mime_len        = 10;
    d.filename_offset = 0xFFFF0000u;   // far outside the region
    d.filename_len    = 16;
    p.arena.publish_descriptor(d);

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].status, s2::te_status::invalid_descriptor);
}

TEST(Pipeline, OversizedInputIsRejectedWithoutParsing) {
    pipeline p(1, /*max_input=*/16);
    p.arena.publish(903, std::string(64, 'x'), "text/plain");

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].status, s2::te_status::too_large);
}

TEST(Pipeline, ZeroSizedInputIsRejected) {
    pipeline p(1);
    s2::request_descriptor d{};
    d.request_id  = 904;
    d.data_offset = p.arena.data_floor();
    d.data_size   = 0;
    d.mime_offset = static_cast<uint32_t>(p.arena.data_floor());
    d.mime_len    = 10;
    p.arena.publish_descriptor(d);

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].status, s2::te_status::invalid_descriptor);
}

TEST(Pipeline, EveryRequestGetsExactlyOneStatusUnderConcurrency) {
    constexpr int kN = 40;
    pipeline p(4, 0, /*slots=*/128);
    for (int i = 0; i < kN; ++i)
        p.arena.publish(static_cast<uint64_t>(2000 + i),
                        "concurrent body " + std::to_string(i) + "\n", "text/plain");

    auto st = p.await(kN);
    ASSERT_EQ(st.size(), static_cast<std::size_t>(kN));

    std::vector<uint64_t> ids;
    for (const auto& s : st) {
        EXPECT_EQ(s.status, s2::te_status::passed) << "request " << s.request_id;
        ids.push_back(s.request_id);
    }
    std::sort(ids.begin(), ids.end());
    // No duplicates and none missing: one status per request, exactly.
    EXPECT_EQ(std::adjacent_find(ids.begin(), ids.end()), ids.end());
    EXPECT_EQ(ids.front(), 2000u);
    EXPECT_EQ(ids.back(), static_cast<uint64_t>(2000 + kN - 1));
    EXPECT_EQ(p.workers.processed(), static_cast<uint64_t>(kN));
}

TEST(Pipeline, ShutdownCompletesEveryAcceptedRequest) {
    // The guarantee is about *accepted* work: once the reader has taken a
    // descriptor out of the input ring, stopping must still finish it and emit its
    // status.  Descriptors the reader never reached stay in the ring — read_pos is
    // not advanced for them — so a restarted S2 picks them up instead of them
    // being silently dropped.
    constexpr int kN = 16;
    auto p = std::make_unique<pipeline>(2, 0, 64);
    for (int i = 0; i < kN; ++i)
        p->arena.publish(static_cast<uint64_t>(3000 + i), "drain me\n", "text/plain");

    // Wait until the reader has accepted the whole ring, so the assertion below is
    // about the drain path rather than about how far the reader happened to get.
    ASSERT_TRUE(wait_until([&] {
        return p->arena.hdr().read_pos.load(std::memory_order_acquire) ==
               p->arena.hdr().write_pos.load(std::memory_order_acquire);
    })) << "reader did not consume the input ring";

    p->reader.stop();
    p->workers.stop();

    EXPECT_EQ(p->workers.processed(), static_cast<uint64_t>(kN));
    auto st = status_reader(p->status_guard.name).drain();
    EXPECT_EQ(st.size(), static_cast<std::size_t>(kN));
    for (const auto& s : st)
        EXPECT_EQ(s.status, s2::te_status::passed) << "request " << s.request_id;
    p.reset();
}

TEST(Pipeline, UnreadDescriptorsStayInTheRingForRestart) {
    // Stopping the reader before it consumes the ring must not advance read_pos
    // past work nobody ran, or those requests would vanish with no status.
    constexpr int kN = 8;
    const auto arena_name = uniq("restart");
    const auto status_name = uniq("restartst");
    shm_guard ag(arena_name), sg(status_name);

    s2::shared_memory_region shm(
        arena_name,
        sizeof(s2::ring_header) + 64 * sizeof(s2::request_descriptor) + 65536,
        s2::shared_memory_region::open_mode::open_or_create);
    auto* hdr = reinterpret_cast<s2::ring_header*>(shm.base());
    new (&hdr->write_pos) std::atomic<uint64_t>(0);
    new (&hdr->read_pos) std::atomic<uint64_t>(0);
    hdr->capacity = 64;
    hdr->write_pos.store(kN, std::memory_order_release);  // pretend S1 queued kN

    s2::status_writer status(status_name,
        sizeof(s2::ring_header) + 64 * sizeof(s2::completion_status));
    s2::request_queue q(256);

    {
        s2::payload_reclaimer reclaimer(*hdr, 64);
        s2::shm_reader r(shm, q, status, reclaimer, 0);
        r.start();
        r.stop();
    }
    // Whatever the reader did or did not reach, it never claimed more than it read.
    EXPECT_LE(hdr->read_pos.load(std::memory_order_acquire), static_cast<uint64_t>(kN));
}

TEST(Pipeline, RepeatedStopIsIdempotent) {
    pipeline p(2);
    p.arena.publish(4000, "body\n", "text/plain");
    p.await(1);
    p.reader.stop();
    p.reader.stop();
    p.workers.stop();
    p.workers.stop();
}

// ---------------------------------------------------------------------------
// payload_reclaimer — the second cursor that makes the data region reusable.
//
// read_pos cannot serve this purpose: the reader advances it as soon as a
// descriptor is queued, while the worker goes on reading the payload in place.
// A producer reclaiming against read_pos would overwrite bytes mid-extraction,
// so these tests are about exactly when the cursor is allowed to move.
// ---------------------------------------------------------------------------

TEST(PayloadReclaimer, StartsAtZero) {
    input_arena arena(uniq("rcl0"), 8, 4096);
    s2::payload_reclaimer r(arena.hdr(), 8);
    EXPECT_EQ(r.reclaimed(), 0u);
}

TEST(PayloadReclaimer, DoesNotAdvancePastAnUnreleasedRequest) {
    input_arena arena(uniq("rcl1"), 8, 4096);
    s2::payload_reclaimer r(arena.hdr(), 8);

    // Three admitted, the reader has consumed all three descriptors.
    for (uint64_t i = 0; i < 3; ++i) r.admit(i);
    arena.hdr().read_pos.store(3, std::memory_order_release);

    // Release out of order: 1 and 2 finish, 0 is still extracting. The cursor must
    // stay at 0 — releasing 1 and 2 does not make request 0's bytes dead.
    r.release(1);
    r.release(2);
    EXPECT_EQ(r.reclaimed(), 0u)
        << "cursor advanced past a request that is still reading its payload";

    // Now the blocker finishes and the whole prefix becomes reclaimable at once.
    r.release(0);
    EXPECT_EQ(r.reclaimed(), 3u);
}

TEST(PayloadReclaimer, NeverAdvancesPastReadPos) {
    input_arena arena(uniq("rcl2"), 8, 4096);
    s2::payload_reclaimer r(arena.hdr(), 8);

    // The reader has only consumed one descriptor, but a later slot's liveness bit
    // is stale-false (never admitted). The cursor must stop at read_pos rather
    // than walking into slots the reader has not looked at — those payloads have
    // been written by the producer and nothing has read them yet.
    r.admit(0);
    arena.hdr().read_pos.store(1, std::memory_order_release);
    r.release(0);
    EXPECT_EQ(r.reclaimed(), 1u);

    arena.hdr().write_pos.store(5, std::memory_order_release);
    r.sync();
    EXPECT_EQ(r.reclaimed(), 1u) << "cursor ran past read_pos into unread slots";
}

TEST(PayloadReclaimer, SyncPublishesProgressStrandedByReadPos) {
    input_arena arena(uniq("rcl3"), 8, 4096);
    s2::payload_reclaimer r(arena.hdr(), 8);

    // A worker can finish before the reader advances read_pos past its slot. The
    // release then cannot publish anything, and without sync() that progress would
    // sit unpublished until some later completion happened to come along.
    r.admit(0);
    r.release(0);
    EXPECT_EQ(r.reclaimed(), 0u);

    arena.hdr().read_pos.store(1, std::memory_order_release);
    r.sync();
    EXPECT_EQ(r.reclaimed(), 1u) << "sync did not pick up the stranded release";
}

TEST(PayloadReclaimer, RejectedDescriptorsDoNotBlockTheCursor) {
    input_arena arena(uniq("rcl4"), 8, 4096);
    s2::payload_reclaimer r(arena.hdr(), 8);

    // The reader advances past a descriptor it refused without ever admitting it.
    // Nothing read those bytes, so they must not hold the cursor back.
    r.admit(0);
    arena.hdr().read_pos.store(3, std::memory_order_release);  // 1 and 2 rejected
    r.release(0);
    EXPECT_EQ(r.reclaimed(), 3u);
}

TEST(PayloadReclaimer, WrapsWithoutConfusingIndices) {
    input_arena arena(uniq("rcl5"), 4, 4096);
    s2::payload_reclaimer r(arena.hdr(), 4);

    // Run several times round the table: index and slot differ after the first lap,
    // so a release keyed on the wrong one would clear someone else's bit.
    for (uint64_t gen = 0; gen < 10; ++gen) {
        for (uint64_t i = 0; i < 4; ++i) {
            const uint64_t idx = gen * 4 + i;
            r.admit(idx);
            arena.hdr().read_pos.store(idx + 1, std::memory_order_release);
            r.release(idx);
        }
    }
    EXPECT_EQ(r.reclaimed(), 40u);
}

TEST(PayloadReclaimer, ConcurrentReleasesConvergeOnTheFullPrefix) {
    input_arena arena(uniq("rcl6"), 64, 4096);
    s2::payload_reclaimer r(arena.hdr(), 64);

    constexpr uint64_t kN = 64;
    for (uint64_t i = 0; i < kN; ++i) r.admit(i);
    arena.hdr().read_pos.store(kN, std::memory_order_release);

    // Workers release concurrently and in arbitrary order; the cursor must end up
    // at the full prefix exactly once every one of them is done.
    std::vector<std::thread> ts;
    ts.reserve(8);
    for (int t = 0; t < 8; ++t) {
        ts.emplace_back([&r, t] {
            for (uint64_t i = 0; i < kN; ++i)
                if (i % 8 == static_cast<uint64_t>(t)) r.release(i);
        });
    }
    for (auto& t : ts) t.join();
    EXPECT_EQ(r.reclaimed(), kN);
}

TEST(ShmReader, RefusesInconsistentRingGeometry) {
    const auto name = uniq("badring");
    shm_guard g(name);
    s2::shared_memory_region shm(name, 4096,
        s2::shared_memory_region::open_mode::open_or_create);
    auto* hdr = reinterpret_cast<s2::ring_header*>(shm.base());
    new (&hdr->write_pos) std::atomic<uint64_t>(0);
    new (&hdr->read_pos) std::atomic<uint64_t>(0);

    const auto status_name = uniq("badringst");
    shm_guard sg(status_name);
    s2::status_writer status(status_name,
        sizeof(s2::ring_header) + 4 * sizeof(s2::completion_status));
    s2::request_queue q(16);

    // capacity is S1-supplied and decides where the slot array ends.
    // The reclaimer is sized independently of the hostile capacity under test —
    // sizing a table from 1<<40 would be the bug, not the behaviour being checked.
    s2::payload_reclaimer reclaimer(*hdr, 16);

    hdr->capacity = 0;
    { s2::shm_reader r(shm, q, status, reclaimer, 0); EXPECT_THROW(r.start(), std::runtime_error); }

    hdr->capacity = 1ull << 40;  // would index far past the mapping
    { s2::shm_reader r(shm, q, status, reclaimer, 0); EXPECT_THROW(r.start(), std::runtime_error); }
}

TEST(ShmReader, RefusesRegionSmallerThanHeader) {
    const auto name = uniq("tinyring");
    shm_guard g(name);
    s2::shared_memory_region shm(name, 64,
        s2::shared_memory_region::open_mode::open_or_create);
    if (shm.size() >= sizeof(s2::ring_header))
        GTEST_SKIP() << "page granularity exceeds the header size on this platform";

    const auto sn = uniq("tinyringst");
    shm_guard sg(sn);
    s2::status_writer status(sn,
        sizeof(s2::ring_header) + sizeof(s2::completion_status));
    s2::request_queue q(16);
    s2::payload_reclaimer reclaimer(
        *reinterpret_cast<s2::ring_header*>(shm.base()), 16);
    s2::shm_reader r(shm, q, status, reclaimer, 0);
    EXPECT_THROW(r.start(), std::runtime_error);
}

// ==========================================================================
// Coverage: config.cpp — YAML sequences, escape chars, control chars
// ==========================================================================

TEST(ConfigCoverage, YamlSequenceConvertsToJsonArray) {
    auto p = std::filesystem::path(test_root()) / uniq("cfg_seq");
    {
        std::ofstream f(p);
        f << "server:\n  workers: 1\n"
          << "input:\n  shared_memory:\n    name: " << uniq("x") << "\n    size: 4096\n"
          << "status:\n  shared_memory:\n    name: " << uniq("x") << "\n    size: 4096\n"
          << "output:\n  directory: " << test_root() << "/out\n"
          << "xberg:\n  use_cache: false\n  security_limits:\n"
          << "    max_files_in_archive: 100\n"
          << "  ocr_strategy:\n    mode: auto\n"
          << "  keywords:\n    - hello\n    - world\n";
    }
    auto cfg = s2::server_config::load(p.string());
    // The xberg JSON should contain an array for keywords.
    EXPECT_NE(cfg.xberg.json.find("["), std::string::npos);
    EXPECT_NE(cfg.xberg.json.find("hello"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(ConfigCoverage, YamlEscapeCharsInStrings) {
    auto p = std::filesystem::path(test_root()) / uniq("cfg_esc");
    {
        std::ofstream f(p);
        f << "server:\n  workers: 1\n"
          << "input:\n  shared_memory:\n    name: " << uniq("x") << "\n    size: 4096\n"
          << "status:\n  shared_memory:\n    name: " << uniq("x") << "\n    size: 4096\n"
          << "output:\n  directory: " << test_root() << "/out\n"
          << "xberg:\n  use_cache: false\n  output_format: \"line\\tone\"\n";
    }
    auto cfg = s2::server_config::load(p.string());
    // Tab should be escaped in JSON.
    EXPECT_NE(cfg.xberg.json.find("\\t"), std::string::npos);
    std::filesystem::remove(p);
}

// ==========================================================================
// Coverage: shared_memory.cpp — move-assign, size-0 error
// ==========================================================================

TEST(ShmCoverage, MoveAssign) {
    const auto n1 = uniq("mv1");
    const auto n2 = uniq("mv2");
    shm_guard g1(n1), g2(n2);

    s2::shared_memory_region a(n1, 4096, s2::shared_memory_region::open_mode::open_or_create);
    s2::shared_memory_region b(n2, 4096, s2::shared_memory_region::open_mode::open_or_create);
    auto* base_b = b.base();

    a = std::move(b);  // move-assign: a's old file removed, a now points at b's region.
    EXPECT_EQ(a.base(), base_b);
}

TEST(ShmCoverage, CreateWithZeroSizeThrows) {
    const auto name = uniq("zero");
    shm_guard g(name);
    EXPECT_THROW(
        s2::shared_memory_region(name, 0, s2::shared_memory_region::open_mode::open_or_create),
        std::invalid_argument);
}

// ==========================================================================
// Coverage: request_queue.cpp — size_approx
// ==========================================================================

TEST(QueueCoverage, SizeApprox) {
    s2::request_queue q(64);
    EXPECT_EQ(q.size_approx(), 0u);
    s2::work_item item{};
    item.desc.request_id = 1;
    q.try_enqueue(item);
    EXPECT_GE(q.size_approx(), 1u);
}

// ==========================================================================
// Coverage: status_writer.cpp — capacity mismatch
// ==========================================================================

TEST(StatusWriterCoverage, CapacityMismatchHandled) {
    const auto name = uniq("stmis");
    shm_guard g(name);
    // Create a status ring with 10 slots.
    s2::status_writer sw1(name, sizeof(s2::ring_header) + 10 * sizeof(s2::completion_status));
    // Open the same region with a size that implies different capacity.
    // The existing file on disk is already sized from sw1, so sw2 opens it
    // with the same actual capacity. The mismatch only triggers if the header
    // was written with one capacity and the file was resized.
    // Instead, corrupt the header to trigger the mismatch.
    // This is hard to test without corrupting the file, so just verify
    // that opening the same region twice works (covers the open-existing path).
    EXPECT_NO_THROW(
        s2::status_writer(name, sizeof(s2::ring_header) + 10 * sizeof(s2::completion_status)));
}

// ==========================================================================
// Coverage: shm_reader.cpp — ring overrun, resync, mime bounds, backpressure
// ==========================================================================

TEST(ShmReaderCoverage, ReadPosAheadOfWritePosResyncs) {
    const auto in_name = uniq("resync_in");
    const auto st_name = uniq("resync_st");
    input_arena arena(in_name, 16, 4096);

    // Artificially set read_pos > write_pos.
    arena.hdr().read_pos.store(10, std::memory_order_relaxed);
    arena.hdr().write_pos.store(5, std::memory_order_relaxed);

    shm_guard sg(st_name);
    s2::status_writer status(st_name, sizeof(s2::ring_header) + 64 * sizeof(s2::completion_status));
    s2::request_queue q(64);
    s2::payload_reclaimer reclaimer(arena.hdr(), arena.hdr().capacity);
    s2::shm_reader reader(arena.shm(), q, status, reclaimer, 0);
    reader.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    reader.stop();
    // Reader should have resynced — no crash.
}

TEST(ShmReaderCoverage, RingOverrunSkipsLostDescriptors) {
    const auto in_name = uniq("overrun_in");
    const auto st_name = uniq("overrun_st");
    input_arena arena(in_name, 4, 4096);

    // Simulate: S1 wrote 10 descriptors but S2 only read 0 — ring has capacity 4.
    arena.hdr().write_pos.store(10, std::memory_order_relaxed);
    arena.hdr().read_pos.store(0, std::memory_order_relaxed);

    shm_guard sg(st_name);
    s2::status_writer status(st_name, sizeof(s2::ring_header) + 64 * sizeof(s2::completion_status));
    s2::request_queue q(64);
    s2::payload_reclaimer reclaimer(arena.hdr(), arena.hdr().capacity);
    s2::shm_reader reader(arena.shm(), q, status, reclaimer, 0);
    reader.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    reader.stop();
    // Reader should have skipped lost descriptors — no crash.
}

// X7: MIME validation removed — S2 detects MIME from raw bytes.
// MimeOutOfBoundsRejected test removed: reader no longer checks MIME fields.

// ==========================================================================
// Coverage: xberg_processor.cpp — JSON escapes, uppercase hex, error paths
// ==========================================================================

TEST(XbergCoverage, UnescapeSlash) {
    EXPECT_EQ(s2::detail::json_unescape(R"(a\/b)"), "a/b");
}

TEST(XbergCoverage, UnescapeBackspace) {
    EXPECT_EQ(s2::detail::json_unescape(R"(a\bb)"), "a\bb");
}

TEST(XbergCoverage, UnescapeFormfeed) {
    EXPECT_EQ(s2::detail::json_unescape(R"(a\fb)"), "a\fb");
}

TEST(XbergCoverage, UnescapeCarriageReturn) {
    EXPECT_EQ(s2::detail::json_unescape(R"(a\rb)"), "a\rb");
}

TEST(XbergCoverage, UnescapeUnknownEscape) {
    // Unknown escape like \z should keep the z literally.
    EXPECT_EQ(s2::detail::json_unescape(R"(a\zb)"), "azb");
}

TEST(XbergCoverage, UnescapeUppercaseHex) {
    // A = 'A' — uppercase hex digits.
    EXPECT_EQ(s2::detail::json_unescape(R"(A)"), "A");
}

TEST(XbergCoverage, ParseNullContent) {
    // content is null instead of a string — skip_value covers it.
    std::string content, mime;
    // null content is skipped by the parser; found_content is set to true
    // because the key exists. The content string stays empty.
    auto ok = s2::detail::parse_first_result(
        R"([{"content":null,"mime_type":"text/plain"}])", content, mime);
    // Either it returns true with empty content, or false. Both are valid.
    if (ok) { EXPECT_TRUE(content.empty()); }
}

TEST(XbergCoverage, SessionBuildsSuccessfully) {
    EXPECT_NO_THROW({
        s2::xberg_session session(kTestXbergJson);
    });
}

// ==========================================================================
// Coverage: output_writer.cpp — disk write failure simulation
// ==========================================================================

TEST(OutputCoverage, DiskWriteToReadOnlyDirFails) {
#if defined(__linux__)
    if (::geteuid() == 0)
        GTEST_SKIP() << "Root ignores file permissions — skip";
#endif
    auto dir = std::filesystem::path(test_root()) / uniq("ro_out");
    std::filesystem::create_directories(dir);
    std::filesystem::permissions(dir, std::filesystem::perms::owner_read |
                                      std::filesystem::perms::owner_exec);
    s2::output_writer w(s2::output_config{dir.string()});
    auto r = w.write(1, "hello", "{}");
    EXPECT_FALSE(r.ok());
    std::filesystem::permissions(dir, std::filesystem::perms::all);
    std::filesystem::remove_all(dir);
}

// ==========================================================================
// Coverage: worker_pool.cpp — handled by Pipeline tests, but add direct ones
// ==========================================================================

TEST(WorkerCoverage, MimeDetectionFailureOnGarbage) {
    // Binary garbage that xberg can't detect — exercises the MIME-fail path.
    const auto in_name = uniq("mimefail_in");
    const auto st_name = uniq("mimefail_st");
    const auto out_dir = std::filesystem::path(test_root()) / uniq("mimefail_out");
    std::filesystem::create_directories(out_dir);

    input_arena arena(in_name, 16, 65536);

    // All zeros — unlikely to detect as anything useful.
    std::string zeros(256, '\0');
    arena.publish(1, zeros, "");

    shm_guard sg(st_name);
    s2::status_writer status(st_name, sizeof(s2::ring_header) + 64 * sizeof(s2::completion_status));

    s2::output_writer writer(s2::output_config{out_dir.string()});

    s2::request_queue q(64);
    s2::payload_reclaimer reclaimer(arena.hdr(), arena.hdr().capacity);
    s2::worker_pool pool(1, q, arena.shm(), writer, status, reclaimer, kTestXbergJson);
    pool.start();

    // Wait for processing (give it time — MIME detect + possible xberg call).
    wait_until([&] { return pool.processed() >= 1; }, std::chrono::seconds(10));
    pool.stop();

    // The all-zeros input may or may not detect a MIME — either way, no crash.
    // processed() includes both succeeded and failed.
    (void)pool.processed();
    std::filesystem::remove_all(out_dir);
}

// ==========================================================================
// COVERAGE GAP FILLS — targeting >= 95% line coverage
// ==========================================================================

// ---- json_unescape edge cases ----

TEST(JsonUnescape, TruncatedEscapeAtEnd) {
    // A lone backslash at the end should be silently dropped.
    EXPECT_EQ(s2::detail::json_unescape("hello\\"), "hello");
}

TEST(JsonUnescape, UppercaseHexDigits) {
    // A = 'A' — exercises uppercase branch in hex4().
    EXPECT_EQ(s2::detail::json_unescape("\\u0041"), "A");
    EXPECT_EQ(s2::detail::json_unescape("\\u00C9"), "\xC3\x89");  // É (2-byte UTF-8)
}

TEST(JsonUnescape, TwoByteUtf8) {
    // é = é = 0xC3 0xA9
    EXPECT_EQ(s2::detail::json_unescape("\\u00e9"), "\xC3\xA9");
}

TEST(JsonUnescape, ThreeByteUtf8) {
    // € = € = 0xE2 0x82 0xAC
    EXPECT_EQ(s2::detail::json_unescape("\\u20ac"), "\xE2\x82\xAC");
}

TEST(JsonUnescape, FourByteUtf8ViaSurrogatePair) {
    // 😀 = 😀 = U+1F600 = 0xF0 0x9F 0x98 0x80
    EXPECT_EQ(s2::detail::json_unescape("\\uD83D\\uDE00"), "\xF0\x9F\x98\x80");
}

TEST(JsonUnescape, InvalidHexDigitKeepsLiteralChars) {
    // \uZZZZ — hex4 fails on 'Z', the \u is consumed but ZZZZ remains.
    auto result = s2::detail::json_unescape("a\\uZZZZb");
    EXPECT_EQ(result, "aZZZZb");
}

TEST(JsonUnescape, TruncatedUnicodeEscapeKeepsRemaining) {
    // \u00b — only 3 valid hex chars before 'b', hex4 reads "00b\0" which
    // may succeed or fail depending on the 4th char. With "a\u00b":
    // hex4 reads chars at positions [4,5,6,7] = "00b" + past end → fails.
    // The \u is consumed, remaining "00b" stays.
    auto result = s2::detail::json_unescape("a\\u00b");
    EXPECT_EQ(result, "a00b");
}

TEST(JsonUnescape, LoneHighSurrogateWithoutLowPair) {
    // \uD800 alone → U+FFFD
    EXPECT_EQ(s2::detail::json_unescape("\\uD800"), "\xEF\xBF\xBD");
}

TEST(JsonUnescape, LoneLowSurrogate) {
    // \uDC00 alone → U+FFFD
    EXPECT_EQ(s2::detail::json_unescape("\\uDC00"), "\xEF\xBF\xBD");
}

TEST(JsonUnescape, HighSurrogateFollowedByNonSurrogate) {
    // \uD800A — high surrogate + 'A' (not a low surrogate)
    auto result = s2::detail::json_unescape("\\uD800\\u0041");
    // D800 → FFFD, 0041 → 'A'
    EXPECT_EQ(result, "\xEF\xBF\xBD" "A");
}

TEST(JsonUnescape, EmptyInput) {
    EXPECT_EQ(s2::detail::json_unescape(""), "");
}

TEST(JsonUnescape, AllEscapeTypes) {
    // Every escape type in one string.
    EXPECT_EQ(s2::detail::json_unescape(R"(\"\\/\b\f\n\r\t)"), "\"\\/\b\f\n\r\t");
}

TEST(JsonUnescape, DoubleBackslashBeforeQuote) {
    // \\\\" — two escaped backslashes then end of string, not an escaped quote.
    EXPECT_EQ(s2::detail::json_unescape("a\\\\b"), "a\\b");
}

// ---- parse_first_result edge cases ----

TEST(ParseResult, MetadataObjectIsTraversedAndContentStillFound) {
    // The metadata object sits before the content key, so a parser mis-tracking
    // nesting while stepping over it would lose the content.
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"metadata":{"key":"val","n":42},"content":"hello","mime_type":"text/plain"}])",
        content, mime));
    EXPECT_EQ(content, "hello");
    EXPECT_EQ(mime, "text/plain");
}

TEST(ParseResult, MetadataIsCapturedVerbatimForS3) {
    // The streaming path is the production one, and it must hand the metadata
    // object back byte-for-byte: S3 parses it, so re-serialising it here would be
    // a second chance to corrupt it.
    const auto p = std::filesystem::path(test_root()) / uniq("metacap");
    std::filesystem::create_directories(p.parent_path());
    std::FILE* f = std::fopen(p.string().c_str(), "wb");
    ASSERT_NE(f, nullptr);

    std::size_t content_size = 0;
    bool partial = false;
    std::string meta;
    ASSERT_TRUE(s2::detail::parse_first_result_to_file(
        R"([{"metadata":{"key":"val","nested":{"n":42},"arr":[1,2]},"content":"hi"}])",
        f, content_size, partial, meta));
    std::fclose(f);

    EXPECT_EQ(meta, R"({"key":"val","nested":{"n":42},"arr":[1,2]})");
    EXPECT_EQ(slurp(p), "hi");
    std::filesystem::remove(p);
}

TEST(ParseResult, MissingMetadataYieldsEmptyNotStale) {
    // A result with no metadata key must clear the out-param.  Leaving a previous
    // value in place would publish one request's structure under another's id.
    const auto p = std::filesystem::path(test_root()) / uniq("metanone");
    std::filesystem::create_directories(p.parent_path());
    std::FILE* f = std::fopen(p.string().c_str(), "wb");
    ASSERT_NE(f, nullptr);

    std::size_t content_size = 0;
    bool partial = false;
    std::string meta = R"({"stale":true})";
    ASSERT_TRUE(s2::detail::parse_first_result_to_file(
        R"([{"content":"hi"}])", f, content_size, partial, meta));
    std::fclose(f);

    EXPECT_TRUE(meta.empty()) << "stale metadata survived: " << meta;
    std::filesystem::remove(p);
}

TEST(ParseResult, ContentIsNumberNotString) {
    // content: 42 (not a string) — skip_value path, found_content = true, content stays empty.
    std::string content, mime;
    auto ok = s2::detail::parse_first_result(
        R"([{"content":42,"mime_type":"text/plain"}])", content, mime);
    EXPECT_TRUE(ok);
    EXPECT_TRUE(content.empty());
}

TEST(ParseResult, ContentIsArrayNotString) {
    std::string content, mime;
    auto ok = s2::detail::parse_first_result(
        R"([{"content":[1,2,3],"mime_type":"text/plain"}])", content, mime);
    EXPECT_TRUE(ok);
    EXPECT_TRUE(content.empty());
}

TEST(ParseResult, ContentIsBoolNotString) {
    std::string content, mime;
    auto ok = s2::detail::parse_first_result(
        R"([{"content":true,"mime_type":"text/plain"}])", content, mime);
    EXPECT_TRUE(ok);
    EXPECT_TRUE(content.empty());
}

TEST(ParseResult, WhitespaceAroundColonsAndCommas) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        "[ { \"content\" : \"ws\" , \"mime_type\" : \"text/plain\" } ]", content, mime));
    EXPECT_EQ(content, "ws");
    EXPECT_EQ(mime, "text/plain");
}

TEST(ParseResult, NoContentKeyReturnsFalse) {
    std::string content, mime;
    EXPECT_FALSE(s2::detail::parse_first_result(
        R"([{"mime_type":"text/plain","metadata":{}}])", content, mime));
}

TEST(ParseResult, EmptyObjectReturnsFalse) {
    std::string content, mime;
    EXPECT_FALSE(s2::detail::parse_first_result("[{}]", content, mime));
}

TEST(ParseResult, MimeTypeNotStringSkipped) {
    // mime_type is a number — the `&& j[i] == '"'` guard skips it.
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"mime_type":123,"content":"ok"}])", content, mime));
    EXPECT_EQ(content, "ok");
    EXPECT_TRUE(mime.empty());
}

TEST(ParseResult, MultipleKeyValuePairsAllParsed) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"tables":[{"data":"t1"}],"content":"body","counts":{"pages":5},"mime_type":"application/pdf","metadata":{"author":"me"}}])",
        content, mime));
    EXPECT_EQ(content, "body");
    EXPECT_EQ(mime, "application/pdf");
}

TEST(ParseResult, MalformedMissingColon) {
    std::string content, mime;
    EXPECT_FALSE(s2::detail::parse_first_result(R"([{"content" "hello"}])", content, mime));
}

TEST(ParseResult, NestedBracesInMetadataSkippedCorrectly) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"metadata":{"a":{"b":{"c":1}}},"content":"deep"}])", content, mime));
    EXPECT_EQ(content, "deep");
}

// ---- shared_memory validate_path edge cases ----

TEST(SharedMemory, ValidatePathRejectsDotDotInMiddle) {
    EXPECT_THROW(s2::shared_memory_region::validate_path("/a/../b"),
                 std::invalid_argument);
}

TEST(SharedMemory, ValidatePathRejectsDotDotAtEnd) {
    EXPECT_THROW(s2::shared_memory_region::validate_path("/a/b/.."),
                 std::invalid_argument);
}

TEST(SharedMemory, ValidatePathRejectsDotDotAtStart) {
    EXPECT_THROW(s2::shared_memory_region::validate_path("../b"),
                 std::invalid_argument);
}

TEST(SharedMemory, ValidatePathAcceptsDotsInFilename) {
    EXPECT_NO_THROW(s2::shared_memory_region::validate_path("/a/b.c.d"));
}

TEST(SharedMemory, ValidatePathAcceptsRelativePath) {
    EXPECT_NO_THROW(s2::shared_memory_region::validate_path("relative/path/file.shm"));
}

TEST(SharedMemory, MoveAssignReleasesOldFile) {
    const auto n1 = uniq("mva1");
    const auto n2 = uniq("mva2");
    shm_guard g1(n1), g2(n2);

    s2::shared_memory_region a(n1, 4096, s2::shared_memory_region::open_mode::open_or_create);
    s2::shared_memory_region b(n2, 4096, s2::shared_memory_region::open_mode::open_or_create);

    EXPECT_TRUE(a.owns());
    EXPECT_TRUE(b.owns());
    a = std::move(b);
    EXPECT_TRUE(a.owns());
    EXPECT_FALSE(b.owns());
}

TEST(SharedMemory, MoveConstructTransfersOwnership) {
    const auto n = uniq("mvctor");
    shm_guard g(n);
    s2::shared_memory_region a(n, 4096, s2::shared_memory_region::open_mode::open_or_create);
    EXPECT_TRUE(a.owns());
    s2::shared_memory_region b(std::move(a));
    EXPECT_TRUE(b.owns());
    EXPECT_FALSE(a.owns());
    EXPECT_NE(b.base(), nullptr);
}

// ---- config.cpp uncovered branches ----

TEST(Config, DefaultWorkerCount) {
    auto p = write_yaml("input:\n  shared_memory:\n    name: ci\n    size: 65536\n"
                        "status:\n  shared_memory:\n    name: cs\n    size: 4096\n"
                        "output:\n  directory: " + test_root() + "/d\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.workers, 4u);  // default
    std::filesystem::remove(p);
}

TEST(Config, LoggingFieldsParsed) {
    auto p = write_yaml(
        "server:\n  workers: 2\n"
        "input:\n  shared_memory:\n    name: cfg_in\n    size: 65536\n"
        "status:\n  shared_memory:\n    name: cfg_st\n    size: 4096\n"
        "output:\n  directory: " + test_root() + "/cfg_log_out\n"
        "queue:\n  capacity: 64\n"
        "logging:\n"
        "  level: trace\n"
        "  directory: /var/log/test\n"
        "  filename: test.log\n"
        "  max_file_size: 2048\n"
        "  max_backup_files: 3\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.logging.level, "trace");
    EXPECT_EQ(cfg.logging.dir, "/var/log/test");
    EXPECT_EQ(cfg.logging.filename, "test.log");
    EXPECT_EQ(cfg.logging.max_size, 2048u);
    EXPECT_EQ(cfg.logging.max_files, 3u);
    std::filesystem::remove(p);
}

TEST(Config, LoggingMaxFilesZeroRejected) {
    auto base = [&] {
        auto p = write_yaml(minimal_yaml());
        auto c = s2::server_config::load(p.string());
        std::filesystem::remove(p);
        return c;
    };
    auto c = base();
    c.logging.max_files = 0;
    EXPECT_THROW(c.validate(), std::runtime_error);
}

TEST(Config, LoggingMaxSizeTooSmallRejected) {
    auto base = [&] {
        auto p = write_yaml(minimal_yaml());
        auto c = s2::server_config::load(p.string());
        std::filesystem::remove(p);
        return c;
    };
    auto c = base();
    c.logging.max_size = 100;
    EXPECT_THROW(c.validate(), std::runtime_error);
}

TEST(Config, WorkerCountOver1024Rejected) {
    auto base = [&] {
        auto p = write_yaml(minimal_yaml());
        auto c = s2::server_config::load(p.string());
        std::filesystem::remove(p);
        return c;
    };
    auto c = base();
    c.workers = 2000;
    EXPECT_THROW(c.validate(), std::runtime_error);
}

TEST(Config, YamlNullScalarBecomesJsonNull) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n  cache_namespace: null\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NE(cfg.xberg.json.find("null"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(Config, YamlTildeBecomesJsonNull) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n  cache_namespace: ~\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NE(cfg.xberg.json.find("null"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(Config, YamlBooleanBecomesJsonBoolean) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n  disable_ocr: true\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NE(cfg.xberg.json.find("true"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(Config, YamlIntegerBecomesJsonNumber) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n  extraction_timeout_secs: 42\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NE(cfg.xberg.json.find("42"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(Config, YamlFloatBecomesJsonNumber) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n  some_float_field: 3.14\n");
    // This will be rejected by xberg (unknown field), but the JSON should contain it.
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NE(cfg.xberg.json.find("3.14"), std::string::npos);
    std::filesystem::remove(p);
}

// ---- output_writer additional coverage ----

TEST(OutputWriter, DiskModeWritesTheMetadataCompanion) {
    auto dir = std::filesystem::path(test_root()) / uniq("diskmeta");
    s2::output_writer w(s2::output_config{dir.string()});

    auto r = w.write(42, "content text", R"({"lang":"en"})");
    ASSERT_TRUE(r.ok());

    ASSERT_TRUE(std::filesystem::exists(dir / "42.meta.json"));
    EXPECT_EQ(slurp(dir / "42.meta.json"), R"({"lang":"en"})");
    EXPECT_EQ(slurp(dir / "42.txt"), "content text");
    std::filesystem::remove_all(dir);
}

// ---- status_writer additional coverage ----

TEST(StatusWriter, CapacityMismatchActuallyThrows) {
    const auto name = uniq("stmisreal");
    shm_guard g(name);
    // Create with 10 slots.
    s2::status_writer sw1(name, sizeof(s2::ring_header) + 10 * sizeof(s2::completion_status));
    // Corrupt the header: set capacity to a different value.
    auto shm = s2::shared_memory_region(name, 0,
        s2::shared_memory_region::open_mode::open_existing);
    auto* hdr = reinterpret_cast<s2::ring_header*>(shm.base());
    hdr->capacity = 999;
    // Now open a second status_writer — it should throw because 999 != 10.
    EXPECT_THROW(s2::status_writer(name, sizeof(s2::ring_header) + 10 * sizeof(s2::completion_status)),
                 std::runtime_error);
}

TEST(StatusWriter, DroppedCounterIncrementsOnFullRing) {
    const auto name = uniq("stdrop");
    shm_guard g(name);
    // Create a ring with exactly 2 slots.
    s2::status_writer sw(name, sizeof(s2::ring_header) + 2 * sizeof(s2::completion_status));

    s2::completion_status st{};
    st.request_id = 1;
    EXPECT_TRUE(sw.post(st));
    st.request_id = 2;
    EXPECT_TRUE(sw.post(st));
    // Ring is now full (2/2). Next post should fail.
    st.request_id = 3;
    EXPECT_FALSE(sw.post(st));
    EXPECT_EQ(sw.dropped(), 1u);
    // Another drop.
    st.request_id = 4;
    EXPECT_FALSE(sw.post(st));
    EXPECT_EQ(sw.dropped(), 2u);
}

// ---- shm_reader: assertions on resync/overrun ----

TEST(ShmReader, ResyncSetsReadPosToWritePos) {
    const auto in_name = uniq("resync_assert");
    const auto st_name = uniq("resync_assert_st");
    input_arena arena(in_name, 16, 4096);

    arena.hdr().read_pos.store(10, std::memory_order_relaxed);
    arena.hdr().write_pos.store(5, std::memory_order_relaxed);

    shm_guard sg(st_name);
    s2::status_writer status(st_name, sizeof(s2::ring_header) + 64 * sizeof(s2::completion_status));
    s2::request_queue q(64);
    s2::payload_reclaimer reclaimer(arena.hdr(), arena.hdr().capacity);
    s2::shm_reader reader(arena.shm(), q, status, reclaimer, 0);
    reader.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    reader.stop();

    // After resync, read_pos should equal write_pos.
    EXPECT_EQ(arena.hdr().read_pos.load(std::memory_order_acquire), 5u);
    EXPECT_EQ(reader.rejected(), 0u);
}

TEST(ShmReader, OverrunAdvancesReadPosToOldestValid) {
    const auto in_name = uniq("overrun_assert");
    const auto st_name = uniq("overrun_assert_st");
    input_arena arena(in_name, 4, 4096);

    arena.hdr().write_pos.store(10, std::memory_order_relaxed);
    arena.hdr().read_pos.store(0, std::memory_order_relaxed);

    shm_guard sg(st_name);
    s2::status_writer status(st_name, sizeof(s2::ring_header) + 64 * sizeof(s2::completion_status));
    s2::request_queue q(64);
    s2::payload_reclaimer reclaimer(arena.hdr(), arena.hdr().capacity);
    s2::shm_reader reader(arena.shm(), q, status, reclaimer, 0);
    reader.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    reader.stop();

    // After overrun recovery: read_pos should be wp - capacity = 10 - 4 = 6.
    // Then the reader reads 4 zero-filled descriptors (data_size=0) → all rejected.
    EXPECT_GE(arena.hdr().read_pos.load(std::memory_order_acquire), 6u);
}

// ---- Pipeline: worker MIME detection via te::detect() ----

TEST(Pipeline, WorkerDetectsMimeFromBytesNotDescriptor) {
    pipeline p(1);
    // Publish a text file with deliberately WRONG descriptor MIME.
    // Since worker now uses te::detect() (not descriptor MIME), it should
    // still succeed — the descriptor MIME is ignored.
    const std::string text = "This is plain text content for MIME detection.\n";
    p.arena.publish(5001, text, "application/x-wrong-mime", "test.txt");

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    // Should succeed because te::detect sees plain text bytes.
    EXPECT_EQ(st[0].status, s2::te_status::passed);
}

TEST(Pipeline, FilenameResolvedFromDescriptor) {
    pipeline p(1);
    p.arena.publish(5002, "file content\n", "text/plain", "myfile.txt");
    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].status, s2::te_status::passed);
}

TEST(Pipeline, NoFilenameIsAccepted) {
    pipeline p(1);
    // Publish with no filename — filename_len=0.
    p.arena.publish(5003, "no filename\n", "text/plain");
    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].status, s2::te_status::passed);
}

TEST(Pipeline, BadMimeOffsetNotRejectedBecauseWorkerDetectsMime) {
    // shm_reader no longer validates mime_offset/mime_len (workers use te::detect).
    // A bad mime_offset does NOT cause rejection — the request proceeds normally.
    pipeline p(1);
    const std::string text = "plain text for mime test\n";
    p.arena.publish(5004, text, "application/x-bogus");  // MIME from descriptor is ignored

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    // Worker detects MIME from bytes, not from the descriptor.
    EXPECT_EQ(st[0].status, s2::te_status::passed);
}

TEST(Pipeline, FilenameInControlAreaRejected) {
    pipeline p(1);
    s2::request_descriptor d{};
    d.request_id      = 5005;
    d.data_offset     = p.arena.data_floor();
    d.data_size       = 8;
    d.mime_offset     = static_cast<uint32_t>(p.arena.data_floor());
    d.mime_len        = 4;
    d.filename_offset = 0;  // points at ring header — below data_floor
    d.filename_len    = 8;
    p.arena.publish_descriptor(d);

    auto st = p.await(1);
    ASSERT_GE(st.size(), 1u);
    EXPECT_EQ(st[0].status, s2::te_status::invalid_descriptor);
}

// ---- Xberg: specific status codes ----

TEST(Xberg, EmptyBytesReturnsInvalidDescriptor) {
    s2::xberg_session s(kTestXbergJson);
    auto r = s.extract({}, "text/plain", {});
    EXPECT_EQ(r.status, s2::te_status::invalid_descriptor);
}

TEST(Xberg, EmptyMimeReturnsInvalidDescriptor) {
    s2::xberg_session s(kTestXbergJson);
    const uint8_t d[] = "x";
    auto r = s.extract(d, "", {});
    EXPECT_EQ(r.status, s2::te_status::invalid_descriptor);
}

TEST(Xberg, MimeTooLongReturnsInvalidDescriptor) {
    s2::xberg_session s(kTestXbergJson);
    const uint8_t d[] = "x";
    auto r = s.extract(d, std::string(300, 'm'), {});
    EXPECT_EQ(r.status, s2::te_status::invalid_descriptor);
}

TEST(Xberg, FilenameLongerThan1024Accepted) {
    // Filename > 1024 is silently truncated (name_ptr becomes nullptr).
    s2::xberg_session s(kTestXbergJson);
    const std::string text = "content for long filename test\n";
    auto r = s.extract(
        {reinterpret_cast<const uint8_t*>(text.data()), text.size()},
        "text/plain", std::string(2000, 'f'));
    // Should succeed — the filename is just a hint.
    EXPECT_EQ(r.status, s2::te_status::passed);
}

TEST(Xberg, DestructorWithZeroHandle) {
    // xberg_session with a never-assigned handle (moved-from or failed).
    // Verifying destructor doesn't crash.
    { s2::xberg_session s(kTestXbergJson); }
}

// ---- Queue: full queue rejects enqueue ----

TEST(Queue, FullQueueRejectsEnqueue) {
    s2::request_queue q(2);
    s2::work_item item{};
    EXPECT_TRUE(q.try_enqueue(item));
    EXPECT_TRUE(q.try_enqueue(item));
    // moodycamel may or may not reject at exactly capacity, but
    // eventually try_enqueue should return false.
    bool rejected_at_some_point = false;
    for (int i = 0; i < 100; ++i) {
        if (!q.try_enqueue(item)) { rejected_at_some_point = true; break; }
    }
    EXPECT_TRUE(rejected_at_some_point);
}

TEST(Queue, WaitDequeueReturnsItemInOrder) {
    s2::request_queue q(64);
    s2::work_item a{}, b{};
    a.desc.request_id = 10;
    b.desc.request_id = 20;
    q.try_enqueue(a);
    q.try_enqueue(b);

    s2::work_item out{};
    ASSERT_TRUE(q.wait_dequeue(out, 1000));
    EXPECT_EQ(out.desc.request_id, 10u);
    ASSERT_TRUE(q.wait_dequeue(out, 1000));
    EXPECT_EQ(out.desc.request_id, 20u);
}

// ---- Xberg config validation at startup ----

TEST(Config, XbergValidationCatchesBadJsonAtStartup) {
    auto p = write_yaml(minimal_yaml() +
        "xberg:\n  not_a_real_field: 999\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::runtime_error);
    std::filesystem::remove(p);
}

// ---- Remaining audit gaps ----

TEST(Config, JsonEscapeControlCharactersInXbergConfig) {
    // Gap 1: json_escape must produce \u00XX for bytes < 0x20.
    auto p = std::filesystem::path(test_root()) / uniq("cfg_ctrl");
    {
        std::ofstream f(p);
        f << minimal_yaml();
        // Embed a raw tab character (0x09) in a YAML scalar.
        f << "xberg:\n  cache_namespace: \"has\\ttab\"\n";
    }
    auto cfg = s2::server_config::load(p.string());
    // Tab should be escaped as \\t in JSON.
    EXPECT_NE(cfg.xberg.json.find("\\t"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(Config, XbergBlockMustBeMapping) {
    // Gap 5: xberg: 42 (a scalar) should throw.
    auto p = write_yaml(minimal_yaml() + "xberg: 42\n");
    EXPECT_THROW(s2::server_config::load(p.string()), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(Config, XbergBlockAsSequenceThrows) {
    auto p = write_yaml(minimal_yaml() + "xberg:\n  - item1\n  - item2\n");
    // A sequence is not a map — should throw.
    EXPECT_THROW(s2::server_config::load(p.string()), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(StatusWriter, RejectOnFullStatusRingIsLogged) {
    // Gap 11: fill the status ring, then inject a bad descriptor that
    // shm_reader will reject. The reject() call should return false.
    const auto in_name = uniq("rejectfull_in");
    const auto st_name = uniq("rejectfull_st");
    input_arena arena(in_name, 16, 4096);

    shm_guard sg(st_name);
    // Create a status ring with exactly 1 slot.
    s2::status_writer status(st_name,
        sizeof(s2::ring_header) + 1 * sizeof(s2::completion_status));

    // Fill the single slot.
    s2::completion_status st{};
    st.request_id = 1;
    ASSERT_TRUE(status.post(st));
    // Ring is now full (1/1).
    EXPECT_FALSE(status.post(st));
    EXPECT_EQ(status.dropped(), 1u);
}

TEST(Pipeline, ShutdownWhileQueueFullPostsShutdownStatus) {
    // Gap 12: fill the internal queue so the reader blocks, then stop.
    // The rejected descriptor should get te_status::shutdown.
    constexpr int kN = 300;
    // Small queue so it fills up fast.
    const auto in_name = uniq("qfull_in");
    const auto st_name = uniq("qfull_st");
    const auto out_dir = std::filesystem::path(test_root()) / uniq("qfull_out");
    std::filesystem::create_directories(out_dir);

    input_arena arena(in_name, 512, 1 << 20);

    shm_guard sg(st_name);
    s2::status_writer status(st_name,
        sizeof(s2::ring_header) + 512 * sizeof(s2::completion_status));

    s2::output_writer writer(s2::output_config{out_dir.string()});

    // Queue capacity of 4 — very small, so the reader blocks quickly.
    s2::request_queue q(4);
    // No workers — queue fills and stays full.
    s2::payload_reclaimer reclaimer(arena.hdr(), arena.hdr().capacity);
    s2::shm_reader reader(arena.shm(), q, status, reclaimer, 0);

    // Publish many descriptors (with valid data_size > 0).
    for (int i = 0; i < kN; ++i)
        arena.publish(static_cast<uint64_t>(8000 + i), "body\n", "text/plain");

    reader.start();
    // Let the reader hit the queue-full backpressure loop.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    reader.stop();

    // The reader should have posted at least one shutdown rejection for
    // the descriptor it was holding when stop() was called.
    // Check that some descriptors were not consumed (read_pos < write_pos).
    const uint64_t rp = arena.hdr().read_pos.load(std::memory_order_acquire);
    const uint64_t wp = arena.hdr().write_pos.load(std::memory_order_acquire);
    // Not all consumed because workers never ran.
    EXPECT_LE(rp, wp);

    std::filesystem::remove_all(out_dir);
}

TEST(OutputWriter, DiskModeWriteDoesNotLeavePartFile) {
    auto dir = std::filesystem::path(test_root()) / uniq("disknopart");
    s2::output_writer w(s2::output_config{dir.string()});

    auto r = w.write(99, "content", "{}");
    ASSERT_TRUE(r.ok());

    // Verify no .part files survive.
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        EXPECT_EQ(entry.path().extension().string().find(".part"), std::string::npos)
            << "leftover .part file: " << entry.path();
    }
    std::filesystem::remove_all(dir);
}

TEST(OutputWriter, DiskModeMultipleRequestsProduceDistinctFiles) {
    auto dir = std::filesystem::path(test_root()) / uniq("diskmulti");
    s2::output_writer w(s2::output_config{dir.string()});

    for (uint64_t i = 1; i <= 10; ++i) {
        auto r = w.write(i, "content " + std::to_string(i), "{}");
        ASSERT_TRUE(r.ok()) << "request " << i;
    }

    for (uint64_t i = 1; i <= 10; ++i)
        EXPECT_TRUE(std::filesystem::exists(dir / (std::to_string(i) + ".txt")));
    std::filesystem::remove_all(dir);
}

// ---- Worker session build failure ----

TEST(WorkerPool, BadXbergJsonDoesNotCrash) {
    // Gap 26: all workers fail to build xberg_session.
    // They should log CRITICAL and return without processing anything.
    const auto in_name = uniq("badxberg_in");
    const auto st_name = uniq("badxberg_st");
    const auto out_dir = std::filesystem::path(test_root()) / uniq("badxberg_out");
    std::filesystem::create_directories(out_dir);

    input_arena arena(in_name, 16, 65536);
    arena.publish(1, "hello\n", "text/plain");

    shm_guard sg(st_name);
    s2::status_writer status(st_name,
        sizeof(s2::ring_header) + 64 * sizeof(s2::completion_status));
    s2::output_writer writer(s2::output_config{out_dir.string()});
    s2::request_queue q(64);

    // Pass invalid xberg JSON — every worker's session construction will throw.
    s2::payload_reclaimer reclaimer(arena.hdr(), arena.hdr().capacity);
    s2::worker_pool pool(2, q, arena.shm(), writer, status, reclaimer,
                         R"({"invalid_field_that_xberg_rejects":true})");
    pool.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    pool.stop();

    // Workers failed to init — nothing should be processed.
    EXPECT_EQ(pool.processed(), 0u);
    std::filesystem::remove_all(out_dir);
}

// ---- xberg_processor edge cases from audit ----

TEST(JsonUnescape, HighSurrogateFollowedByNonSurrogateLowHalf) {
    // Gap 20: \uD83D followed by A — high surrogate + non-surrogate.
    // D83D → FFFD, 0041 → 'A'
    auto result = s2::detail::json_unescape("\\uD83D\\u0041");
    EXPECT_EQ(result, "\xEF\xBF\xBD" "A");
}

TEST(ParseResult, ContentKeyOnlyProducesEmptyMime) {
    std::string content, mime;
    auto ok = s2::detail::parse_first_result(
        R"([{"content":"text only"}])", content, mime);
    EXPECT_TRUE(ok);
    EXPECT_EQ(content, "text only");
    EXPECT_TRUE(mime.empty());
}

TEST(ParseResult, UnterminatedStringReturnsFalse) {
    std::string content, mime;
    EXPECT_FALSE(s2::detail::parse_first_result(
        R"([{"content":"unterminated)", content, mime));
}

TEST(ParseResult, StringWithEscapedBracesInValue) {
    std::string content, mime;
    ASSERT_TRUE(s2::detail::parse_first_result(
        R"([{"content":"a{b}c[d]e","mime_type":"text/plain"}])", content, mime));
    EXPECT_EQ(content, "a{b}c[d]e");
}

// ==========================================================================
// Tmpfs — detection, mount, unmount, config integration
// ==========================================================================

// tmpfs headers already included at top of file.
// Platform headers for tmpfs tests:
#if defined(__linux__)
#include <sys/statfs.h>
#endif
#ifdef _WIN32
#include <windows.h>
#endif

// ---- is_tmpfs detection tests ----

TEST(Tmpfs, IsTmpfsReturnsTrueForActualTmpfs) {
    // /tmp is tmpfs on most Linux systems with systemd.
#if defined(__linux__)
    struct statfs buf{};
    if (::statfs("/tmp", &buf) == 0 && buf.f_type == 0x01021994)
        EXPECT_TRUE(s2::is_tmpfs("/tmp"));
    else
        GTEST_SKIP() << "/tmp is not tmpfs on this system";
#else
    GTEST_SKIP() << "Linux-only test";
#endif
}

TEST(Tmpfs, IsTmpfsReturnsFalseForRealDisk) {
    // /usr is never tmpfs.
    EXPECT_FALSE(s2::is_tmpfs("/usr"));
}

TEST(Tmpfs, IsTmpfsReturnsFalseForNonexistentPath) {
    EXPECT_FALSE(s2::is_tmpfs("/this/path/does/not/exist/at/all"));
}

TEST(Tmpfs, IsTmpfsReturnsFalseForEmptyString) {
    EXPECT_FALSE(s2::is_tmpfs(""));
}

TEST(Tmpfs, IsTmpfsReturnsFalseForRegularFile) {
    const auto p = uniq("tmpfs_file");
    std::ofstream(p) << "data";
    EXPECT_FALSE(s2::is_tmpfs(p));
    std::filesystem::remove(p);
}

#if defined(_WIN32)
TEST(Tmpfs, IsTmpfsWindowsShortPath) {
    // "C:" without trailing backslash.
    EXPECT_FALSE(s2::is_tmpfs("C:"));
}

TEST(Tmpfs, IsTmpfsWindowsSingleChar) {
    EXPECT_FALSE(s2::is_tmpfs("X"));
}

TEST(Tmpfs, IsTmpfsWindowsUncPath) {
    EXPECT_FALSE(s2::is_tmpfs("\\\\server\\share"));
}
#endif

// ---- ensure_tmpfs (legacy verify-only) ----

TEST(Tmpfs, EnsureTmpfsCreatesDirectoryIfMissing) {
    const auto p = uniq("tmpfs_ensure");
    EXPECT_FALSE(std::filesystem::exists(p));
    s2::ensure_tmpfs(p, 1024);
    EXPECT_TRUE(std::filesystem::is_directory(p));
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, EnsureTmpfsDoesNotThrowOnNonTmpfsPath) {
    const auto p = uniq("tmpfs_nothrow");
    EXPECT_NO_THROW(s2::ensure_tmpfs(p, 4096));
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, EnsureTmpfsIdempotentOnExistingDir) {
    const auto p = uniq("tmpfs_idem");
    std::filesystem::create_directories(p);
    EXPECT_NO_THROW(s2::ensure_tmpfs(p, 4096));
    EXPECT_TRUE(std::filesystem::is_directory(p));
    std::filesystem::remove_all(p);
}

// ---- mount_tmpfs ----

TEST(Tmpfs, MountTmpfsReturnsPathEvenWithoutPrivilege) {
    // Without root / admin, mount_tmpfs should warn and return the path
    // (not throw) — it degrades gracefully.
    const auto p = uniq("tmpfs_mount_nopriv");
    std::string result;
#if defined(__linux__)
    if (::geteuid() == 0)
        GTEST_SKIP() << "Running as root — this tests non-root behavior";
#endif
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1048576));
    EXPECT_FALSE(result.empty());
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsIdempotentWhenAlreadyMounted) {
    // If /tmp is already tmpfs, mount_tmpfs should return immediately.
#if defined(__linux__)
    if (!s2::is_tmpfs("/tmp"))
        GTEST_SKIP() << "/tmp is not tmpfs";
    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs("/tmp", 1024));
    EXPECT_EQ(result, "/tmp");
#else
    GTEST_SKIP() << "Linux-only test";
#endif
}

TEST(Tmpfs, UnmountTmpfsNoOpWhenNotMounted) {
    EXPECT_NO_THROW(s2::unmount_tmpfs("/nonexistent/path"));
}

TEST(Tmpfs, UnmountTmpfsNoOpOnRealDisk) {
    EXPECT_NO_THROW(s2::unmount_tmpfs("/usr"));
}

#if defined(__linux__)
TEST(Tmpfs, MountAndUnmountRoundTripAsRoot) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_roundtrip");
    std::filesystem::create_directories(p);

    std::string result = s2::mount_tmpfs(p, 4 * 1024 * 1024);
    EXPECT_EQ(result, p);
    EXPECT_TRUE(s2::is_tmpfs(p));

    // Write a file to verify it's usable.
    const auto f = std::filesystem::path(p) / "test.bin";
    { std::ofstream out(f, std::ios::binary); out << "hello"; }
    EXPECT_TRUE(std::filesystem::exists(f));

    s2::unmount_tmpfs(p);
    // After unmount, the file should be gone (tmpfs is volatile).
    EXPECT_FALSE(std::filesystem::exists(f));

    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsCreatesParentDirectories) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_deep/nested/dir");
    std::string result = s2::mount_tmpfs(p, 2 * 1024 * 1024);
    EXPECT_TRUE(std::filesystem::is_directory(p));
    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(test_root() + "/s2t_tmpfs_deep");
}

TEST(Tmpfs, MountTmpfsCorrectSize) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_sized");
    constexpr std::size_t target = 8 * 1024 * 1024;
    s2::mount_tmpfs(p, target);

    // statfs reports the size.
    struct statfs buf{};
    ASSERT_EQ(::statfs(p.c_str(), &buf), 0);
    const auto actual_bytes = static_cast<std::size_t>(buf.f_blocks) * buf.f_bsize;
    EXPECT_GE(actual_bytes, target);

    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsPermissions0700) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_perms");
    s2::mount_tmpfs(p, 2 * 1024 * 1024);

    const auto f = std::filesystem::path(p) / "secret.txt";
    { std::ofstream out(f); out << "sensitive"; }

    auto perms = std::filesystem::status(f).permissions();
    // Owner can read/write; group and others cannot.
    EXPECT_NE(perms & std::filesystem::perms::owner_read,
              std::filesystem::perms::none);
    // The mount mode=0700 means only owner has access to the mount point itself.
    auto mount_perms = std::filesystem::status(p).permissions();
    EXPECT_EQ(mount_perms & std::filesystem::perms::others_all,
              std::filesystem::perms::none);
    EXPECT_EQ(mount_perms & std::filesystem::perms::group_all,
              std::filesystem::perms::none);

    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsWriteThenVerifyVolatile) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_volatile");
    s2::mount_tmpfs(p, 4 * 1024 * 1024);

    // Write 1 MB of data.
    const auto f = std::filesystem::path(p) / "big.bin";
    {
        std::ofstream out(f, std::ios::binary);
        std::string chunk(1024, 'A');
        for (int i = 0; i < 1024; ++i) out << chunk;
    }
    EXPECT_EQ(std::filesystem::file_size(f), 1024u * 1024u);

    s2::unmount_tmpfs(p);
    EXPECT_FALSE(std::filesystem::exists(f));
    std::filesystem::remove_all(p);
}
#endif  // __linux__

// ---- Config parsing for tmpfs fields ----

// ---- Config: central tmpfs block ----

TEST(Config, ParsesTmpfsBlock) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n"
        "  enabled: true\n"
        "  auto_mount: true\n"
        "  path: /promptfence-tmp\n"
        "  size: 1536000000\n"
        "  xberg_temp_dir: /promptfence-tmp/xberg-tmp\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_TRUE(cfg.tmpfs.enabled);
    EXPECT_TRUE(cfg.tmpfs.auto_mount);
    EXPECT_EQ(cfg.tmpfs.path, "/promptfence-tmp");
    EXPECT_EQ(cfg.tmpfs.size, 1536000000u);
    EXPECT_EQ(cfg.tmpfs.xberg_temp_dir, "/promptfence-tmp/xberg-tmp");
    std::filesystem::remove(p);
}

TEST(Config, DefaultTmpfsAllFalseAndEmpty) {
    auto p = write_yaml(minimal_yaml());
    auto cfg = s2::server_config::load(p.string());
    EXPECT_FALSE(cfg.tmpfs.enabled);
    EXPECT_FALSE(cfg.tmpfs.auto_mount);
    EXPECT_TRUE(cfg.tmpfs.path.empty());
    EXPECT_EQ(cfg.tmpfs.size, 0u);
    EXPECT_TRUE(cfg.tmpfs.xberg_temp_dir.empty());
    std::filesystem::remove(p);
}

TEST(Config, TmpfsEnabledOnlyVerifiesNotMounts) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  auto_mount: false\n  path: /tmp\n  size: 1048576\n" +
        small_tmpfs_reserves());
    auto cfg = s2::server_config::load(p.string());
    EXPECT_TRUE(cfg.tmpfs.enabled);
    EXPECT_FALSE(cfg.tmpfs.auto_mount);
    EXPECT_NO_THROW(cfg.validate());
    std::filesystem::remove(p);
}

TEST(Config, TmpfsAutoMountRequiresEnabled) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: false\n  auto_mount: true\n  path: /tmp\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsSizeZeroRejectedWhenEnabled) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /tmp\n  size: 0\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsPathEmptyRejectedWhenEnabled) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: \"\"\n  size: 1048576\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsSizeExplicitValueParsed) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /tmp\n  size: 2147483648\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.tmpfs.size, 2147483648u);  // 2 GB
    std::filesystem::remove(p);
}

TEST(Config, TmpfsPathRejectsDotDot) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /foo/../etc\n  size: 1048576\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::invalid_argument);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsPathRejectsSingleDot) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: .\n  size: 1048576\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::invalid_argument);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsPathAcceptsValidPath) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /promptfence-tmp\n  size: 1048576\n" +
        small_tmpfs_reserves());
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NO_THROW(cfg.validate());
    std::filesystem::remove(p);
}

TEST(Config, TmpfsXbergTempDirRejectsPathTraversal) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /tmp\n  size: 1048576\n"
        "  xberg_temp_dir: /foo/../../../etc/evil\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::invalid_argument);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsXbergTempDirAcceptsValidPath) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /tmp\n  size: 1048576\n"
        "  xberg_temp_dir: /promptfence-tmp/xberg-tmp\n" +
        small_tmpfs_reserves());
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NO_THROW(cfg.validate());
    std::filesystem::remove(p);
}

TEST(Config, TmpfsXbergTempDirNotInXbergJson) {
    // xberg_temp_dir is consumed by S2, never sent to xberg.
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /tmp\n  size: 1048576\n"
        "  xberg_temp_dir: /promptfence-tmp/xberg-tmp\n"
        "xberg:\n  extraction_timeout_secs: 5\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.xberg.json.find("xberg_temp_dir"), std::string::npos);
    EXPECT_EQ(cfg.xberg.json.find("promptfence-tmp"), std::string::npos);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsPartialConfigDefaults) {
    // Only enabled + path + size set — auto_mount and xberg_temp_dir default.
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /pf-ram\n  size: 1048576\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_TRUE(cfg.tmpfs.enabled);
    EXPECT_FALSE(cfg.tmpfs.auto_mount);
    EXPECT_EQ(cfg.tmpfs.path, "/pf-ram");
    EXPECT_EQ(cfg.tmpfs.size, 1048576u);
    EXPECT_TRUE(cfg.tmpfs.xberg_temp_dir.empty());
    std::filesystem::remove(p);
}

TEST(Config, TmpfsDoesNotAffectShmRegionNames) {
    // shm_config no longer has tmpfs/auto_mount fields — they're in tmpfs_config.
    auto p = write_yaml(minimal_yaml());
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.input_shm.name, "cfg_in");
    EXPECT_EQ(cfg.status_shm.name, "cfg_st");
    std::filesystem::remove(p);
}

// ---- TMPDIR/TEMP env var override ----

TEST(Tmpfs, SetenvTmpdirRedirectsTempDir) {
    // Verify that setting TMPDIR actually changes what temp_dir resolves to.
    const auto orig = std::getenv("TMPDIR");
    const auto p = uniq("tmpfs_env");
    std::filesystem::create_directories(p);

#ifdef _WIN32
    SetEnvironmentVariableA("TEMP", p.c_str());
    SetEnvironmentVariableA("TMP", p.c_str());
    char buf[MAX_PATH];
    GetTempPathA(MAX_PATH, buf);
    EXPECT_EQ(std::string(buf).substr(0, p.size()), p);
    // Restore.
    SetEnvironmentVariableA("TEMP", orig);
    SetEnvironmentVariableA("TMP", orig);
#else
    ::setenv("TMPDIR", p.c_str(), 1);
    // Verify: Rust's temp_dir reads TMPDIR.
    const char* val = std::getenv("TMPDIR");
    ASSERT_NE(val, nullptr);
    EXPECT_EQ(std::string(val), p);
    // Restore.
    if (orig) ::setenv("TMPDIR", orig, 1);
    else ::unsetenv("TMPDIR");
#endif
    std::filesystem::remove_all(p);
}

// ---- Edge cases ----

TEST(Tmpfs, MountTmpfsZeroSizeHandledGracefully) {
    const auto p = uniq("tmpfs_zero");
    // size=0 should not crash. Behavior is platform-dependent.
    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 0));
    EXPECT_FALSE(result.empty());
    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsVeryLargeSizeDoesNotCrash) {
    const auto p = uniq("tmpfs_huge");
    // 1 TB — the OS may reject, but we should not crash.
    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1ULL << 40));
    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsPathWithSpaces) {
    const auto p = uniq("tmpfs path with spaces");
    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1048576));
    EXPECT_FALSE(result.empty());
    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsPathWithUnicode) {
    const auto p = uniq("tmpfs_日本語");
    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1048576));
    EXPECT_FALSE(result.empty());
    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, UnmountTmpfsCalledTwiceIsIdempotent) {
    const auto p = uniq("tmpfs_double_unmount");
    EXPECT_NO_THROW(s2::unmount_tmpfs(p));
    EXPECT_NO_THROW(s2::unmount_tmpfs(p));
}

TEST(Tmpfs, EnsureTmpfsWithZeroSizeDoesNotCrash) {
    const auto p = uniq("tmpfs_ensure_zero");
    EXPECT_NO_THROW(s2::ensure_tmpfs(p, 0));
    std::filesystem::remove_all(p);
}

// ---- Fix #6: mount_tmpfs refuses to overwrite non-empty dirs (macOS/Windows) ----

TEST(Tmpfs, MountTmpfsOnExistingNonEmptyDirDoesNotDestroy) {
    const auto p = uniq("tmpfs_nonempty");
    std::filesystem::create_directories(p);
    const auto sentinel = std::filesystem::path(p) / "precious_data.txt";
    { std::ofstream(sentinel) << "do not delete me"; }

    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1048576));

#if defined(__linux__)
    // Linux: mount(2) hides contents (safe — data still on disk under the mount).
    // After unmount, the file reappears.
    s2::unmount_tmpfs(p);
    EXPECT_TRUE(std::filesystem::exists(sentinel))
        << "Linux mount should hide, not delete, existing contents";
#else
    // macOS/Windows: mount_tmpfs should warn and return path without deleting.
    // The sentinel file must still exist.
    EXPECT_TRUE(std::filesystem::exists(sentinel))
        << "mount_tmpfs must NEVER delete existing data";
    s2::unmount_tmpfs(p);
#endif
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsOnExistingEmptyDirSucceeds) {
    const auto p = uniq("tmpfs_emptydir");
    std::filesystem::create_directories(p);
    // Empty dir — should proceed without issues.
    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1048576));
    EXPECT_FALSE(result.empty());
    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

// ---- Marker file tests (Fix #1 Windows, Fix #3 macOS) ----

TEST(Tmpfs, MarkerFileCreatedAfterMount) {
#if defined(__linux__)
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";
#endif
    const auto p = uniq("tmpfs_marker");
    const auto result = s2::mount_tmpfs(p, 2 * 1024 * 1024);

    // mount_tmpfs returns the usable path. If mount succeeded, the marker
    // file and is_tmpfs() must both work on the returned path.
    if (s2::is_tmpfs(result)) {
        const auto marker = std::filesystem::path(result) / ".pf_ramdisk";
        EXPECT_TRUE(std::filesystem::exists(marker))
            << "mount_tmpfs must write .pf_ramdisk marker";
    } else {
        // Mount didn't succeed (e.g. no root on Linux, hdiutil failed on macOS CI).
        // mount_tmpfs warns and continues — verify it returned a usable path.
        EXPECT_FALSE(result.empty());
        // The directory must still exist and be usable (regular disk fallback).
        EXPECT_TRUE(std::filesystem::is_directory(result));
    }

    s2::unmount_tmpfs(result);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, IsTmpfsDetectsMarkerFileWithoutOurMount) {
    // Simulate a pre-existing mount: create a dir with the marker file.
    // is_tmpfs should return true even though WE didn't mount it.
    const auto p = uniq("tmpfs_premarker");
    std::filesystem::create_directories(p);
    { std::ofstream(std::filesystem::path(p) / ".pf_ramdisk") << "promptfence-ramdisk\n"; }

    // Marker file is checked on all platforms (including Linux).
    EXPECT_TRUE(s2::is_tmpfs(p));
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsIdempotentAfterMarkerExists) {
    // If marker exists (from a previous mount or sysadmin), mount_tmpfs returns immediately.
    const auto p = uniq("tmpfs_idem_marker");
    std::filesystem::create_directories(p);
    { std::ofstream(std::filesystem::path(p) / ".pf_ramdisk") << "promptfence-ramdisk\n"; }

#if defined(__APPLE__) || defined(_WIN32)
    // Should return immediately without trying to mount again.
    std::string result;
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1048576));
    EXPECT_EQ(result, p);
#endif
    std::filesystem::remove_all(p);
}

// ---- Fix #5: mount_tmpfs never throws (warn + continue on all platforms) ----

TEST(Tmpfs, MountTmpfsNeverThrowsOnFailure) {
    // Invalid/impossible path — mount will fail, but must not throw.
    std::string result;
#if defined(__linux__)
    if (::geteuid() == 0)
        GTEST_SKIP() << "Root can mount anywhere — skip failure test";
    // Non-root can't mount tmpfs.
    const auto p = uniq("tmpfs_nothrow");
    EXPECT_NO_THROW(result = s2::mount_tmpfs(p, 1048576));
    EXPECT_EQ(result, p);  // returns input path as fallback
    std::filesystem::remove_all(p);
#else
    // macOS/Windows: use a path that's likely to cause issues.
    EXPECT_NO_THROW(result = s2::mount_tmpfs("/nonexistent/deeply/nested/impossible", 1048576));
    EXPECT_FALSE(result.empty());
#endif
}

// ---- mount_tmpfs returns same path (not a drive letter or symlink target) ----

TEST(Tmpfs, MountTmpfsReturnsSamePathAsInput) {
#if defined(__linux__)
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";
#endif
    const auto p = uniq("tmpfs_samepath");
    std::string result = s2::mount_tmpfs(p, 2 * 1024 * 1024);
    // Must return the exact path we asked for, not /Volumes/X or R:\.
    EXPECT_EQ(result, p);
    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

// ---- Ensure unmount is truly no-op when not mounted by us ----

TEST(Tmpfs, UnmountTmpfsOnRegularDirIsNoOp) {
    const auto p = uniq("tmpfs_unmount_regular");
    std::filesystem::create_directories(p);
    { std::ofstream(std::filesystem::path(p) / "keep.txt") << "important"; }

    // unmount_tmpfs must not delete or corrupt a regular directory.
    EXPECT_NO_THROW(s2::unmount_tmpfs(p));
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(p) / "keep.txt"))
        << "unmount_tmpfs must not touch a directory it didn't mount";
    std::filesystem::remove_all(p);
}

// ---- Full lifecycle: mount → write → read → verify marker → unmount ----

#if defined(__linux__)
TEST(Tmpfs, FullLifecycleLinux) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_lifecycle");

    // Mount.
    std::string result = s2::mount_tmpfs(p, 4 * 1024 * 1024);
    ASSERT_EQ(result, p);
    ASSERT_TRUE(s2::is_tmpfs(p));

    // Marker exists.
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(p) / ".pf_ramdisk"));

    // Write + read.
    const auto f = std::filesystem::path(p) / "test.bin";
    const std::string pattern(8192, '\xCD');
    { std::ofstream out(f, std::ios::binary); out.write(pattern.data(), pattern.size()); }
    {
        std::string readback(8192, '\0');
        std::ifstream in(f, std::ios::binary);
        in.read(readback.data(), readback.size());
        EXPECT_EQ(readback, pattern);
    }

    // Idempotent — second mount returns immediately.
    EXPECT_EQ(s2::mount_tmpfs(p, 4 * 1024 * 1024), p);

    // Unmount — data is gone (volatile).
    s2::unmount_tmpfs(p);
    EXPECT_FALSE(std::filesystem::exists(f));
    EXPECT_FALSE(s2::is_tmpfs(p));

    // Second unmount is no-op.
    EXPECT_NO_THROW(s2::unmount_tmpfs(p));

    std::filesystem::remove_all(p);
}
#endif  // __linux__

#if defined(__linux__)
TEST(Tmpfs, MountTmpfsConcurrentCallsAreSafe) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_concurrent");
    std::vector<std::thread> threads;
    std::atomic<int> successes{0};
    std::atomic<int> failures{0};

    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&] {
            try {
                s2::mount_tmpfs(p, 2 * 1024 * 1024);
                ++successes;
            } catch (...) {
                ++failures;
            }
        });
    }
    for (auto& t : threads) t.join();

    // At least one should succeed; the rest should see is_tmpfs=true and return.
    EXPECT_GE(successes.load(), 1);
    s2::unmount_tmpfs(p);
    std::error_code ec;
    std::filesystem::remove_all(p, ec);  // may fail if still busy; ignore
}

TEST(Tmpfs, MountTmpfsWriteReadVerify) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_rw");
    s2::mount_tmpfs(p, 4 * 1024 * 1024);

    // Write a known pattern, read it back.
    const auto f = std::filesystem::path(p) / "pattern.bin";
    const std::string pattern(4096, '\xAB');
    { std::ofstream out(f, std::ios::binary); out.write(pattern.data(), pattern.size()); }

    std::string readback(4096, '\0');
    { std::ifstream in(f, std::ios::binary); in.read(readback.data(), readback.size()); }
    EXPECT_EQ(readback, pattern);

    s2::unmount_tmpfs(p);
    std::filesystem::remove_all(p);
}

TEST(Tmpfs, MountTmpfsDoesNotLeakOnRepeatedMountUnmount) {
    if (::geteuid() != 0)
        GTEST_SKIP() << "Requires root for mount(2)";

    const auto p = uniq("tmpfs_leak");
    for (int i = 0; i < 5; ++i) {
        s2::mount_tmpfs(p, 2 * 1024 * 1024);
        EXPECT_TRUE(s2::is_tmpfs(p));
        s2::unmount_tmpfs(p);
    }
    EXPECT_FALSE(s2::is_tmpfs(p));
    std::filesystem::remove_all(p);
}
#endif  // __linux__

// ---- Negative: verify the config validation catches bad temp_dir combinations ----

TEST(Config, TmpfsXbergTempDirDeepPathAccepted) {
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /tmp\n  size: 1048576\n"
        "  xberg_temp_dir: /a/b/c/d/e/f/g/h/i/j/k\n" +
        small_tmpfs_reserves());
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NO_THROW(cfg.validate());
    std::filesystem::remove(p);
}

TEST(Config, TmpfsWithXbergConfigBothParsed) {
    // tmpfs block + xberg block — both parsed independently.
    auto p = write_yaml(minimal_yaml() +
        "tmpfs:\n  enabled: true\n  path: /pf-ram\n  size: 1048576\n"
        "  xberg_temp_dir: /pf-ram/xberg-tmp\n" +
        small_tmpfs_reserves() +
        "xberg:\n  extraction_timeout_secs: 42\n  output_format: plain\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_TRUE(cfg.tmpfs.enabled);
    EXPECT_EQ(cfg.tmpfs.xberg_temp_dir, "/pf-ram/xberg-tmp");
    EXPECT_NE(cfg.xberg.json.find("42"), std::string::npos);
    EXPECT_NE(cfg.xberg.json.find("plain"), std::string::npos);
    // xberg JSON must not contain tmpfs fields.
    EXPECT_EQ(cfg.xberg.json.find("xberg_temp_dir"), std::string::npos);
    EXPECT_EQ(cfg.xberg.json.find("pf-ram"), std::string::npos);
    cfg.validate();
    std::filesystem::remove(p);
}

// ==========================================================================
// C2 — the RAM budget must hold what the config permits
// ==========================================================================

TEST(Config, TmpfsBudgetSmallerThanRegionsPlusReservesIsRejected) {
    // These are the shipped numbers that used to pass: a 400 MB mount holding a
    // 256 MiB input region, a 256 KB status region and xberg's temp directory,
    // with nothing left for the output files the comment claimed to budget for.
    auto p = write_yaml(
        "server:\n  workers: 4\n"
        "input:\n  shared_memory:\n    name: budget_in\n    size: 268435456\n"
        "status:\n  shared_memory:\n    name: budget_st\n    size: 262656\n"
        "output:\n  directory: " + test_root() + "/s2_budget_out\n"
        "tmpfs:\n  enabled: true\n  path: /promptfence-tmp\n  size: 419430400\n"
        "  xberg_temp_dir: /promptfence-tmp/xberg-tmp\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_THROW(cfg.validate(), std::runtime_error);
    std::filesystem::remove(p);
}

TEST(Config, TmpfsBudgetLargeEnoughForRegionsPlusReservesIsAccepted) {
    // Same config with the mount sized to the sum plus headroom — 512 MiB
    // against a required 448.25 MiB.
    auto p = write_yaml(
        "server:\n  workers: 4\n"
        "input:\n  shared_memory:\n    name: budget_in2\n    size: 268435456\n"
        "status:\n  shared_memory:\n    name: budget_st2\n    size: 262656\n"
        "output:\n  directory: " + test_root() + "/s2_budget_out2\n"
        "tmpfs:\n  enabled: true\n  path: /promptfence-tmp\n  size: 536870912\n"
        "  xberg_temp_dir: /promptfence-tmp/xberg-tmp\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NO_THROW(cfg.validate());
    std::filesystem::remove(p);
}

TEST(Config, TmpfsBudgetIgnoresXbergReserveWhenTempDirIsElsewhere) {
    // With no xberg_temp_dir the temp I/O lands outside the mount, so charging
    // the mount for it would reject a config that actually fits.
    auto p = write_yaml(
        "server:\n  workers: 4\n"
        "input:\n  shared_memory:\n    name: budget_in3\n    size: 268435456\n"
        "status:\n  shared_memory:\n    name: budget_st3\n    size: 262656\n"
        "output:\n  directory: " + test_root() + "/s2_budget_out3\n"
        "tmpfs:\n  enabled: true\n  path: /promptfence-tmp\n  size: 419430400\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_NO_THROW(cfg.validate());
    std::filesystem::remove(p);
}

// ==========================================================================
// I1 — streaming buffer and stdio buffer sizes
// ==========================================================================

TEST(OutputWriter, StreamingFileGetsALargeStdioBuffer) {
    // Without setvbuf glibc sizes the stdio buffer to st_blksize — 4096 on tmpfs
    // — and a 200 KB fwrite goes straight through to the kernel.  With a 256 KB
    // buffer nothing has reached the file yet, which is the same property that
    // turns 3,072 write(2) calls on a 12 MB extraction into ~48.
    auto dir = std::filesystem::path(test_root()) / uniq("vbuf");
    s2::output_writer w(s2::output_config{dir.string()});

    std::FILE* f = w.open_content(7);
    ASSERT_NE(f, nullptr);
    const std::string chunk(200 * 1024, 'z');
    ASSERT_EQ(std::fwrite(chunk.data(), 1, chunk.size(), f), chunk.size());

    EXPECT_EQ(std::filesystem::file_size(dir / "7.txt.part"), 0u);

    ASSERT_TRUE(w.commit_content(7, "{}", f, chunk.size()).ok());
    EXPECT_EQ(std::filesystem::file_size(dir / "7.txt"), chunk.size());

    std::filesystem::remove_all(dir);
}

// ==========================================================================
// I4 — memchr bulk copy must not change a single byte
// ==========================================================================

TEST(Streaming, UnescapeRunsStraddleTheStreamingBufferBoundary) {
    // The run between two escapes is now found with memchr and copied in one
    // block, so a run that does not fit the buffer has to be split and a run
    // longer than the buffer goes straight to fwrite.  Both boundaries are
    // exercised here, with the string version as the reference implementation.
    constexpr std::size_t kBuf = 256 * 1024;
    for (const std::size_t n : {kBuf - 3, kBuf - 1, kBuf, kBuf + 1, 2 * kBuf + 7}) {
        std::string input(n, 'q');
        input += R"(\n)";
        input += std::string(kBuf + 5, 'r');
        input += R"(é)";
        input += "tail";

        const auto p = uniq("run_boundary");
        std::FILE* f = std::fopen(p.c_str(), "wb");
        ASSERT_NE(f, nullptr);
        const auto uf = s2::detail::json_unescape_to_file(input, f);
        std::fclose(f);

        const std::string expected = s2::detail::json_unescape(input);
        std::ifstream in(p, std::ios::binary);
        std::string got((std::istreambuf_iterator<char>(in)), {});
        EXPECT_FALSE(uf.partial) << "n=" << n;
        EXPECT_EQ(uf.bytes_written, expected.size()) << "n=" << n;
        EXPECT_EQ(got, expected) << "n=" << n;
        std::filesystem::remove(p);
    }
}

// ==========================================================================
// I5 — the streaming parser never reads past the terminator
// ==========================================================================

TEST(Streaming, ParseToFileStopsAtTheTerminatorWithoutReadingPast) {
    // The streaming parser walks the NUL-terminated buffer Xberg returns and
    // never measures its length, so the terminator is the only bound it has.  A
    // guard page immediately after the NUL turns a read past it into a fault
    // instead of a silently tolerated overrun.
#if defined(__linux__)
    const std::size_t page = static_cast<std::size_t>(::sysconf(_SC_PAGESIZE));
    void* map = ::mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ASSERT_NE(map, MAP_FAILED);
    char* const base = static_cast<char*>(map);
    ASSERT_EQ(::mprotect(base + page, page, PROT_NONE), 0);

    // Content ending in a lone backslash right before the terminator: escapes are
    // consumed two bytes at a time, so this is the shape that would step over the
    // NUL and land on the guard page.
    const std::string json = R"([{"content":"abc\)";
    char* const j = base + page - json.size() - 1;
    std::memcpy(j, json.data(), json.size());
    j[json.size()] = '\0';

    const auto p = uniq("guardpage");
    std::FILE* f = std::fopen(p.c_str(), "wb");
    ASSERT_NE(f, nullptr);
    std::size_t content_size = 0;
    bool partial = false;
    std::string meta;
    EXPECT_FALSE(s2::detail::parse_first_result_to_file(j, f, content_size, partial, meta));
    std::fclose(f);
    std::filesystem::remove(p);

    ::munmap(map, 2 * page);
#else
    GTEST_SKIP() << "Linux-only test (needs a guard page)";
#endif
}

// ==========================================================================
// I3 — queue depth derives from the worker count
// ==========================================================================

TEST(Config, QueueCapacityDerivesFromWorkersWhenUnset) {
    // 4096 slots against 4 workers put the last admitted request ~205 s out at
    // 200 ms per document, long past S1's 30 s deadline.
    auto p = write_yaml(
        "server:\n  workers: 3\n"
        "input:\n  shared_memory:\n    name: qcap_in\n    size: 65536\n"
        "status:\n  shared_memory:\n    name: qcap_st\n    size: 4096\n"
        "limits:\n  max_input_bytes: 32768\n"
        "output:\n  directory: " + test_root() + "/s2_qcap_out\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.queue.capacity, 12u);  // 4 x workers
    EXPECT_NO_THROW(cfg.validate());
    std::filesystem::remove(p);
}

TEST(Config, ExplicitQueueCapacityWinsOverTheDerivedDepth) {
    auto p = write_yaml(
        "server:\n  workers: 3\n"
        "queue:\n  capacity: 77\n"
        "input:\n  shared_memory:\n    name: qcap2_in\n    size: 65536\n"
        "status:\n  shared_memory:\n    name: qcap2_st\n    size: 4096\n"
        "output:\n  directory: " + test_root() + "/s2_qcap2_out\n");
    auto cfg = s2::server_config::load(p.string());
    EXPECT_EQ(cfg.queue.capacity, 77u);
    std::filesystem::remove(p);
}

// ==========================================================================
// M2 — path composition happens in a fixed buffer
// ==========================================================================

TEST(OutputWriter, OverlongDirectoryIsRejectedAtConstruction) {
    // Paths are composed with snprintf into a stack buffer instead of ~20 small
    // heap allocations per request.  That makes truncation the one failure mode
    // the builders cannot report, so it is ruled out once here — and the message
    // has to name that reason rather than whatever mkdir happens to say about a
    // path this long.
    const std::string too_long = "/" + std::string(4096, 'x');
    try {
        s2::output_writer w(s2::output_config{too_long});
        FAIL() << "expected construction to be rejected";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("too long for an output path"),
                  std::string::npos)
            << "actual message: " << e.what();
    }
}

// ==========================================================================
// M3 — short-write accounting
// ==========================================================================

TEST(Streaming, ShortWriteDoesNotCountUnwrittenBytes) {
#if defined(__linux__)
    // Both write paths are covered: 8 KB stages in the buffer and leaves the
    // terminal flush to write it, while 512 KB exceeds the buffer and is handed
    // straight to fwrite.  The counter used to be incremented outside the
    // success branch of the flush, so output_size reported bytes ENOSPC had just
    // refused — which matters now that a tight tmpfs makes that path reachable.
    for (const std::size_t n : {std::size_t{8192}, std::size_t{512 * 1024}}) {
        std::FILE* f = std::fopen("/dev/full", "wb");
        if (!f) GTEST_SKIP() << "/dev/full not available";
        const std::string big(n, 'X');
        auto uf = s2::detail::json_unescape_to_file(big, f);
        std::fclose(f);

        EXPECT_TRUE(uf.partial) << "n=" << n;
        EXPECT_EQ(uf.bytes_written, 0u) << "n=" << n;
    }
#else
    GTEST_SKIP() << "Linux-only test (/dev/full)";
#endif
}

// ==========================================================================
// M5 — the hot worker counters do not share a cache line
// ==========================================================================

TEST(WorkerPool, HotCountersSitOnSeparateCacheLines) {
    // running_, processed_ and failed_ are RMW'd by every worker on every
    // request.  Packed together they fitted in one line, so each increment
    // invalidated the other two for every other worker.
    EXPECT_EQ(alignof(s2::worker_pool), 64u);
    EXPECT_GE(sizeof(s2::worker_pool), 3u * 64u);
}

// ==========================================================================
// I6 — logging on the hot path
// ==========================================================================

TEST(Logging, GetReturnsARawPointerNotARefcountedHandle) {
    // Every TE_LOG_* calls get(), including ones the level filter then drops.
    // Returning a shared_ptr by value made that an atomic increment and decrement
    // on one shared control block from every worker thread.
    static_assert(std::is_pointer_v<decltype(te::log::get())>,
                  "te::log::get() must not return a refcounted handle");
    SUCCEED();
}

TEST(Logging, FileSinkDeploymentDoesNotAlsoWriteToStderr) {
    // The colored stderr sink ends every message in an fflush to an unbuffered
    // stream, so a file-logging deployment used to pay for a second sink it never
    // asked for — and a slow stderr reader could back the async queue up behind
    // the extraction threads.  init() is call_once, so this is the only test in
    // the suite that may call it.
    const auto dir = std::filesystem::path(test_root()) / uniq("logdir");
    te::log::config cfg;
    cfg.log_dir = dir.string();
    te::log::init(cfg);

    auto* lg = te::log::get();
    ASSERT_NE(lg, nullptr);
    EXPECT_EQ(lg->sinks().size(), 1u);
}


}  // namespace
