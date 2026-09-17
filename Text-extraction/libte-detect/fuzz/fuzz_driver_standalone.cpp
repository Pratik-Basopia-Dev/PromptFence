// A libFuzzer-free driver for fuzz_identify.cpp.
//
// Why it exists: libFuzzer needs Clang, and a toolchain old enough to lack it (or
// a CI image without the runtime) would otherwise leave the harness's invariants
// completely unexercised. This driver calls the *same* LLVMFuzzerTestOneInput, so
// the invariants are written once. It has no coverage feedback and no corpus
// minimisation -- it is not a substitute for libFuzzer, it is a smoke test that
// the harness holds under ASan/UBSan on any compiler.
//
// Inputs are deterministic (fixed seed, xorshift64), so a failure is
// reproducible: the printed iteration index plus the seed identifies the input.
// Structured prefixes are prepended to a fraction of the inputs because pure
// random bytes essentially never form a ZIP end-of-central-directory record, and
// the zip walker is the code that most needs the exercise.
//
// Usage: te_detect_fuzz_standalone [iterations] [seed]
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

namespace {

std::uint64_t next(std::uint64_t& s) noexcept {
  s ^= s << 13;
  s ^= s >> 7;
  s ^= s << 17;
  return s;
}

// Prefixes worth planting: each one steers a random tail into a different parser.
const char* const kSeeds[] = {
    "PK\x03\x04", "PK\x05\x06", "%PDF-1.7\n", "{\"a\":1}", "<?xml version=\"1.0\"?>",
    "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "\x89PNG\r\n\x1a\n", "\x1f\x8b\x08",
    "{\\rtf1", "SQLite format 3", "PAR1", "hello world\n", "\xef\xbb\xbf",
};
constexpr std::size_t kSeedCount = sizeof(kSeeds) / sizeof(kSeeds[0]);

}  // namespace

int main(int argc, char** argv) {
  const long iterations = (argc > 1) ? std::strtol(argv[1], nullptr, 10) : 200000;
  std::uint64_t state = (argc > 2) ? std::strtoull(argv[2], nullptr, 10) : 0x9E3779B97F4A7C15ULL;
  if (iterations <= 0) {
    std::fputs("usage: te_detect_fuzz_standalone [iterations] [seed]\n", stderr);
    return 2;
  }

  std::vector<std::uint8_t> buf;
  for (long i = 0; i < iterations; ++i) {
    const std::size_t len = static_cast<std::size_t>(next(state) % 4096U);
    buf.clear();
    buf.reserve(len);
    // Half the inputs start from a known magic prefix; the rest are pure noise.
    if ((next(state) & 1U) != 0U) {
      const char* seed = kSeeds[next(state) % kSeedCount];
      const std::size_t n = std::strlen(seed);
      for (std::size_t k = 0; k < n && buf.size() < len; ++k) {
        buf.push_back(static_cast<std::uint8_t>(seed[k]));
      }
    }
    while (buf.size() < len) buf.push_back(static_cast<std::uint8_t>(next(state) & 0xFFU));
    if (LLVMFuzzerTestOneInput(buf.data(), buf.size()) != 0) {
      std::fprintf(stderr, "harness returned non-zero at iteration %ld\n", i);
      return 1;
    }
  }
  std::printf("standalone fuzz driver: %ld iterations, no invariant violation\n", iterations);
  return 0;
}
