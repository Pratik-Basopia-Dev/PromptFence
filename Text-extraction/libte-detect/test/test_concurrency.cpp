// identify() under concurrent load.
//
// The thread-safety claim is structural: every byte of state the library reads
// is `constexpr`/`const` static data, and identify() writes only its own stack.
// A test cannot prove the absence of state, but these three can fail if it
// existed:
//   * concurrent callers must agree with the single-threaded answer, so hidden
//     mutable state that a second thread perturbs shows up as a mismatch;
//   * the returned views must be the *same* static addresses in every thread, so
//     a per-call or lazily-initialised buffer shows up as a differing pointer;
//   * TSan reports any unsynchronised write on these paths even when the answers
//     happen to agree, which is the part the assertions cannot cover.
//
// Test code may allocate; the library under test may not.
#include <te/detect.h>

#include "fixtures.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <string>
#include <thread>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::identify;
using te::detect::Verdict;
using te::detect::test::build_zip;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;

constexpr int kThreads = 8;
constexpr int kIterations = 2000;

struct Sample {
  std::vector<std::byte> data;
  std::string            hint;
  Format                 expected;
};

std::vector<Sample> samples() {
  std::vector<Sample> s;
  s.push_back({bytes_of("%PDF-1.7\n"), "a.txt", Format::Pdf});
  s.push_back({bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}), "b.png",
               Format::RasterPng});
  s.push_back({build_zip({{"[Content_Types].xml", "<T/>"}, {"word/document.xml", "<d/>"}}),
               "c.docx", Format::OoxmlWord});
  s.push_back({bytes_of("{\"a\":1}"), "d.json", Format::Json});
  s.push_back({bytes_of("plain prose\n"), "", Format::PlainText});
  s.push_back({bytes_of({0x00, 0x01, 0x02, 0x03}), "e.bin", Format::Binary});
  return s;
}

/// Inputs chosen to make the threads traverse *different* code paths rather than
/// hammering one: signature match, zip walk, text heuristic, hint-only lookup,
/// truncated prefixes, and empty input. A shared cache or scratch buffer anywhere
/// in the library would be contended by this mix and would disagree.
std::vector<std::pair<std::vector<std::byte>, std::string>> varied_inputs() {
  std::vector<std::pair<std::vector<std::byte>, std::string>> v;
  const auto zip = build_zip({{"mimetype", "application/vnd.oasis.opendocument.text"},
                              {"content.xml", "<o/>"}});
  v.emplace_back(zip, "x.odt");
  v.emplace_back(std::vector<std::byte>(zip.begin(), zip.begin() + 20), "x.odt");
  v.emplace_back(build_zip({{"a.txt", "hello"}}), "");
  v.emplace_back(build_zip({{"a.txt", "hello"}}), "pptx");
  v.emplace_back(bytes_of("%PDF"), "");
  v.emplace_back(bytes_of("\x1f\x8b\x08"), "z.gz");
  v.emplace_back(concat({repeat(std::byte{'x'}, 257), bytes_of("ustar\0"), repeat(std::byte{0}, 8)}),
                 "t.tar");
  v.emplace_back(bytes_of("<html><body>hi</body></html>"), "p.html");
  v.emplace_back(bytes_of("\xef\xbb\xbfhello"), "");
  v.emplace_back(std::vector<std::byte>{}, "q.xlsx");
  v.emplace_back(std::vector<std::byte>{}, "");
  v.emplace_back(bytes_of("{\"cells\":[]}"), "n.ipynb");
  return v;
}

bool same(const Verdict& a, const Verdict& b) noexcept {
  return a.format == b.format && a.mime == b.mime && a.extension == b.extension &&
         a.is_container == b.is_container && a.is_encrypted == b.is_encrypted &&
         a.is_signed == b.is_signed;
}

/// Every thread reads the same immutable buffers and must reach the same
/// verdicts. A disagreement means hidden mutable state; TSan additionally
/// reports any unsynchronised access even when the answers happen to agree.
TEST(Concurrency, ManyThreadsSharingBuffersAllAgree) {
  const std::vector<Sample> in = samples();
  std::atomic<int> mismatches{0};
  std::vector<std::thread> threads;
  threads.reserve(kThreads);

  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&in, &mismatches] {
      for (int i = 0; i < kIterations; ++i) {
        for (const Sample& s : in) {
          const Verdict v = identify(span_of(s.data), s.hint);
          if (v.format != s.expected) mismatches.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (std::thread& th : threads) th.join();
  EXPECT_EQ(mismatches.load(), 0)
      << "concurrent callers disagreed, which means the library holds mutable state";
}

/// The whole Verdict — not just the format — must match the single-threaded
/// answer, over inputs that exercise different paths concurrently.
TEST(Concurrency, VariedInputsMatchTheSingleThreadedVerdict) {
  const auto in = varied_inputs();
  std::vector<Verdict> baseline;
  baseline.reserve(in.size());
  for (const auto& [data, hint] : in) baseline.push_back(identify(span_of(data), hint));

  std::atomic<int> mismatches{0};
  std::vector<std::thread> threads;
  threads.reserve(kThreads);
  for (int t = 0; t < kThreads; ++t) {
    // Each thread starts at a different offset in the input list so the threads
    // are in different parsers at the same moment, not marching in lockstep.
    threads.emplace_back([&in, &baseline, &mismatches, t] {
      const std::size_t n = in.size();
      for (int i = 0; i < kIterations; ++i) {
        for (std::size_t k = 0; k < n; ++k) {
          const std::size_t j = (k + static_cast<std::size_t>(t)) % n;
          const Verdict v = identify(span_of(in[j].first), in[j].second);
          if (!same(v, baseline[j])) mismatches.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (std::thread& th : threads) th.join();
  EXPECT_EQ(mismatches.load(), 0)
      << "a verdict differed from the single-threaded answer for the same input";
}

/// The returned views must be usable from any thread after the call, and must
/// compare equal across threads because they are the same static storage.
TEST(Concurrency, ReturnedViewsAreTheSameStaticStorageInEveryThread) {
  const auto pdf = bytes_of("%PDF-1.7\n");
  const char* baseline = identify(span_of(pdf), {}).mime.data();
  std::atomic<int> differing{0};
  std::vector<std::thread> threads;
  threads.reserve(kThreads);
  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&pdf, baseline, &differing] {
      for (int i = 0; i < kIterations; ++i) {
        if (identify(span_of(pdf), {}).mime.data() != baseline) {
          differing.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (std::thread& th : threads) th.join();
  EXPECT_EQ(differing.load(), 0)
      << "a per-call address would mean the views are not static storage, and a Verdict "
         "could not outlive head (§10.2)";
}

}  // namespace
