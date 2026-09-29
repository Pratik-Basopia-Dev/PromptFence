/// @file worker_pool.cpp
/// @brief Worker pool — each worker dequeues, extracts via Xberg, writes output.

#include "s2/worker_pool.h"
#include "s2/xberg_processor.h"
#include "te/detect.h"
#include "te/log.h"

#include <array>
#include <chrono>
#include <exception>
#include <memory>
#include <span>
#include <string_view>
#include <utility>

namespace s2 {
namespace {

/// Wake-up interval while idle.  Workers block on the queue's semaphore, so this
/// is only the granularity at which a worker notices a shutdown request, not a
/// polling interval: an enqueued request wakes a worker immediately.
constexpr std::int64_t kDequeueTimeoutUs = 50'000;  // 50 ms

}  // namespace

worker_pool::worker_pool(uint32_t num_workers,
                         request_queue& queue,
                         const shared_memory_region& input_shm,
                         output_writer& writer,
                         status_writer& status,
                         payload_reclaimer& reclaimer,
                         std::string xberg_json)
    : num_workers_(num_workers),
      queue_(queue),
      shm_(input_shm),
      writer_(writer),
      status_(status),
      reclaimer_(reclaimer),
      xberg_json_(std::move(xberg_json)) {}

worker_pool::~worker_pool() {
    stop();
}

void worker_pool::start() {
    running_.store(true, std::memory_order_release);
    threads_.reserve(num_workers_);
    for (uint32_t i = 0; i < num_workers_; ++i)
        threads_.emplace_back(&worker_pool::worker_loop, this, i);
    TE_LOG_INFO("worker_pool started with {} workers", num_workers_);
}

void worker_pool::stop() noexcept {
    running_.store(false, std::memory_order_release);
    for (auto& t : threads_)
        if (t.joinable()) t.join();
    if (!threads_.empty()) {
        threads_.clear();
        TE_LOG_INFO("worker_pool stopped: processed={} failed={}",
                    processed(), failed());
    }
}

void worker_pool::worker_loop(uint32_t worker_id) noexcept {
    // One Xberg config per worker, built once. Previously every request parsed
    // the config JSON and allocated a fresh handle inside Xberg.
    std::unique_ptr<xberg_session> session;
    try {
        session = std::make_unique<xberg_session>(xberg_json_);
    } catch (const std::exception& e) {
        TE_LOG_CRITICAL("worker {}: cannot build xberg config: {}", worker_id, e.what());
        return;
    }

    work_item item;
    for (;;) {
        if (queue_.wait_dequeue(item, kDequeueTimeoutUs)) {
            handle(item.desc, *session);
            // The payload is read in place, so it stays live for the whole
            // extraction — this is the point where the producer may reuse those
            // bytes, and handle() is noexcept so it is reached on every path.
            reclaimer_.release(item.index);
            continue;
        }
        // Timed out with nothing to do. Exit only once the producer has stopped
        // and the queue is drained, so a shutdown never discards accepted work.
        if (!running_.load(std::memory_order_acquire)) {
            while (queue_.try_dequeue(item)) {
                handle(item.desc, *session);
                reclaimer_.release(item.index);
            }
            break;
        }
    }
}

void worker_pool::handle(const request_descriptor& desc, xberg_session& session) noexcept {
    completion_status st{};
    st.request_id = desc.request_id;

    try {
        using clock = std::chrono::steady_clock;
        const auto t_start = clock::now();

        const uint8_t* base = shm_.base();
        const std::span<const uint8_t> bytes(base + desc.data_offset, desc.data_size);

        // Step 1: Detect MIME from the raw bytes using libte-detect.
        // S2 is the MIME authority — the descriptor carries no MIME.
        std::array<uint8_t, te::max_mime_len> mime_buf;
        const auto detect_r = te::detect(bytes, mime_buf);
        const auto t_detect = clock::now();

        if (detect_r.st != te::status::ok) {
            st.status = te_status::unsupported_format;
            failed_.fetch_add(1, std::memory_order_relaxed);
            TE_LOG_WARN("request {}: MIME detection failed code={} bytes={}",
                        desc.request_id, static_cast<int>(detect_r.st), desc.data_size);
        } else {
            const std::string_view mime = detect_r.mime;
            TE_LOG_INFO("request {}: detected mime={} bytes={} detect_ms={}",
                        desc.request_id, mime, desc.data_size,
                        std::chrono::duration_cast<std::chrono::milliseconds>(t_detect - t_start).count());

            // Resolve optional filename from the descriptor.
            std::string_view filename;
            if (desc.filename_len != 0)
                filename = std::string_view(
                    reinterpret_cast<const char*>(base + desc.filename_offset),
                    desc.filename_len);

            // Step 2: Extract text via xberg — stream content directly to file.
            // This eliminates the intermediate std::string copy: xberg's JSON
            // buffer is parsed and unescaped directly into the output file.
            std::FILE* content_file = writer_.open_content(desc.request_id);
            if (!content_file) {
                st.status = te_status::output_failed;
                failed_.fetch_add(1, std::memory_order_relaxed);
                TE_LOG_ERROR("request {}: cannot open output file", desc.request_id);
            } else {
                const auto result = session.extract_to_file(
                    bytes, mime, filename, content_file);

                if (!result.ok()) {
                    std::fclose(content_file);
                    st.status     = result.status;
                    st.error_code = result.error_code;
                    failed_.fetch_add(1, std::memory_order_relaxed);
                    TE_LOG_WARN("request {}: extraction failed status={} code={} bytes={}",
                                desc.request_id, static_cast<uint32_t>(result.status),
                                result.error_code, desc.data_size);
                } else {
                    // Step 3: Commit the content file (.part → final).
                    const auto wr = writer_.commit_content(
                        desc.request_id, result.metadata, content_file,
                        result.content_size);
                    st.status      = wr.status;
                    st.output_size = wr.size;
                    if (result.partial) {
                        st.set_stop_te();
                        TE_LOG_WARN("request {}: content truncated (partial write), "
                                    "bytes_written={} stop_te=true",
                                    desc.request_id, result.content_size);
                    }
                    if (!wr.ok()) {
                        failed_.fetch_add(1, std::memory_order_relaxed);
                        TE_LOG_ERROR("request {}: output write failed", desc.request_id);
                    }

                    const auto t_end = clock::now();
                    auto ms = [](auto a, auto b) {
                        return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count();
                    };
                    TE_LOG_INFO("request {}: total={}ms detect={}ms output_size={}",
                                desc.request_id, ms(t_start, t_end),
                                ms(t_start, t_detect), wr.size);
                }
            }
        }
    } catch (const std::exception& e) {
        st.status = te_status::internal_error;
        failed_.fetch_add(1, std::memory_order_relaxed);
        TE_LOG_ERROR("request {}: worker exception: {}", desc.request_id, e.what());
    } catch (...) {
        st.status = te_status::internal_error;
        failed_.fetch_add(1, std::memory_order_relaxed);
        TE_LOG_ERROR("request {}: unknown worker exception", desc.request_id);
    }

    // Exactly one status per accepted request, on every path.
    if (!status_.post(st))
        TE_LOG_ERROR("request {}: status ring full, completion dropped", desc.request_id);

    processed_.fetch_add(1, std::memory_order_relaxed);
}

}  // namespace s2
