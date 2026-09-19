/// @file server.h
/// @brief Top-level S2 server — owns all components, handles lifecycle.

#ifndef S2_SERVER_H
#define S2_SERVER_H

#include "s2/config.h"
#include "s2/output_writer.h"
#include "s2/request_queue.h"
#include "s2/shared_memory.h"
#include "s2/shm_reader.h"
#include "s2/worker_pool.h"

#include <memory>

namespace s2 {

class server {
public:
    explicit server(server_config cfg);

    /// Start all components (reader, workers).  Blocks until stop() is called.
    void run();

    /// Signal graceful shutdown.
    void stop() noexcept;

private:
    server_config cfg_;

    std::unique_ptr<shared_memory_region> input_shm_;
    request_queue                         queue_;
    std::unique_ptr<output_writer>        writer_;
    std::unique_ptr<shm_reader>           reader_;
    std::unique_ptr<worker_pool>          workers_;
};

}  // namespace s2

#endif  // S2_SERVER_H
