/// @file server.h
/// @brief Top-level S2 server — owns all components and manages lifecycle.

#ifndef S2_SERVER_H
#define S2_SERVER_H

#include "s2/payload_reclaimer.h"
#include "s2/config.h"
#include "s2/output_writer.h"
#include "s2/request_queue.h"
#include "s2/shared_memory.h"
#include "s2/shm_reader.h"
#include "s2/status_writer.h"
#include "s2/worker_pool.h"

#include <memory>

namespace s2 {

class server {
public:
    explicit server(server_config cfg);
    ~server();

    server(const server&) = delete;
    server& operator=(const server&) = delete;

    /// Bring up every component, then block until stop() is called or a
    /// termination signal arrives.
    void run();

    /// Begin a graceful shutdown.  Safe to call from any thread.
    void stop() noexcept;

private:
    void shutdown() noexcept;

    server_config cfg_;
    request_queue queue_;
    std::string   tmpfs_path_;  ///< Non-empty if we mounted tmpfs (for cleanup).

    // Declared in dependency order: the members below hold references to the
    // ones above, and destruction runs in reverse, so the threads are joined
    // before the mapping they read is unmapped.
    std::unique_ptr<shared_memory_region> input_shm_;
    /// Declared before the users below so it outlives them: the reader and the
    /// workers hold references to it and are destroyed first.
    std::unique_ptr<payload_reclaimer>    reclaimer_;
    std::unique_ptr<status_writer>        status_;
    std::unique_ptr<output_writer>        writer_;
    std::unique_ptr<worker_pool>          workers_;
    std::unique_ptr<shm_reader>           reader_;
};

}  // namespace s2

#endif  // S2_SERVER_H
