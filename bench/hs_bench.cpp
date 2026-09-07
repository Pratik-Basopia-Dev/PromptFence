// Vectorscan/Hyperscan block-mode benchmark: scan one input against N patterns.
// Usage: hs_bench <patterns_file> <input_file>
#include <hs/hs.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <chrono>

static int on_match(unsigned, unsigned long long, unsigned long long, unsigned, void *ctx) {
    (*static_cast<long *>(ctx))++;
    return 0; // continue
}

static std::string slurp(const char *path) {
    std::ifstream f(path, std::ios::binary);
    std::stringstream ss; ss << f.rdbuf();
    return ss.str();
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s patterns input\n", argv[0]); return 2; }
    std::vector<std::string> pats;
    { std::ifstream pf(argv[1]); std::string line;
      while (std::getline(pf, line)) if (!line.empty()) pats.push_back(line); }
    std::string input = slurp(argv[2]);
    size_t N = pats.size();

    std::vector<const char *> exprs(N);
    std::vector<unsigned> flags(N), ids(N);
    for (size_t i = 0; i < N; i++) { exprs[i] = pats[i].c_str(); flags[i] = HS_FLAG_DOTALL; ids[i] = (unsigned)i; }

    hs_database_t *db = nullptr; hs_compile_error_t *cerr = nullptr;
    auto t0 = std::chrono::steady_clock::now();
    hs_error_t rc = hs_compile_multi(exprs.data(), flags.data(), ids.data(), (unsigned)N,
                                     HS_MODE_BLOCK, nullptr, &db, &cerr);
    auto t1 = std::chrono::steady_clock::now();
    if (rc != HS_SUCCESS) {
        fprintf(stderr, "compile failed: %s\n", cerr ? cerr->message : "?");
        hs_free_compile_error(cerr); return 1;
    }
    double compile_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    size_t db_bytes = 0; hs_database_size(db, &db_bytes);
    hs_scratch_t *scratch = nullptr;
    if (hs_alloc_scratch(db, &scratch) != HS_SUCCESS) { fprintf(stderr, "scratch fail\n"); return 1; }
    size_t scratch_bytes = 0; hs_scratch_size(scratch, &scratch_bytes);

    // warmup
    long m = 0;
    hs_scan(db, input.data(), (unsigned)input.size(), 0, scratch, on_match, &m);

    // timed: repeat full-input scans until >=1.0s or 500 iters
    long matches = 0; long iters = 0;
    auto b0 = std::chrono::steady_clock::now();
    double elapsed = 0;
    while (elapsed < 1.0 && iters < 500) {
        m = 0;
        hs_scan(db, input.data(), (unsigned)input.size(), 0, scratch, on_match, &m);
        matches = m; iters++;
        elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - b0).count();
    }
    double mbps = (double)input.size() * iters / (1024.0 * 1024.0) / elapsed;
    double per_scan_ms = elapsed / iters * 1000.0;

    printf("engine=vectorscan patterns=%zu input_bytes=%zu compile_ms=%.2f db_kb=%.1f scratch_kb=%.1f "
           "per_scan_ms=%.4f mbps=%.1f matches=%ld iters=%ld\n",
           N, input.size(), compile_ms, db_bytes / 1024.0, scratch_bytes / 1024.0,
           per_scan_ms, mbps, matches, iters);

    hs_free_scratch(scratch); hs_free_database(db);
    return 0;
}
