// libFuzzer entry point for te::detect::identify.
//
// identify() is documented as a total function: noexcept, allocation-free, and
// defined for every possible input. "Total" is not directly observable, so this
// harness asserts the four consequences of it that a bug would break, and lets
// ASan/UBSan be the oracle for everything else (an out-of-bounds read in the zip
// walker, the signature matcher or the UTF-8 validator surfaces as a sanitizer
// report; an unbounded loop surfaces as a libFuzzer timeout).
//
// The load-bearing invariant is #3. `Verdict::mime` and `Verdict::extension` must
// point into the library's own static tables, never into `head`, `filename_hint`,
// or a stack scratch buffer. So the harness copies the input onto the heap,
// releases it *before* reading the verdict, and reads every byte of both views:
// if a view ever escaped from the input or from a local, this is a
// use-after-free/use-after-scope and ASan says so on the very first input that
// reaches that path.
//
// This file may allocate freely; it is not part of the library.
#include <te/detect.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

namespace {

// A sink the optimiser may not discard, so the reads below really happen.
volatile unsigned char g_sink = 0;

void read_every_byte(std::string_view v) noexcept {
  for (const char c : v) g_sink = static_cast<unsigned char>(c);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  // Split the input: the first byte chooses how many trailing bytes become the
  // filename hint, so the fuzzer explores the hint parser and the content
  // parsers together rather than one at a time.
  const std::size_t rest = (size == 0) ? 0 : size - 1;
  const std::size_t hint_len = (rest == 0) ? 0 : static_cast<std::size_t>(data[0]) % (rest + 1);
  const std::size_t body_len = rest - hint_len;

  // Exact-sized heap copies: ASan gives each one redzones, so a one-past-the-end
  // read inside the library is a heap-buffer-overflow rather than a silent read
  // of the fuzzer's own buffer.
  auto* body = static_cast<std::byte*>(std::malloc(body_len == 0 ? 1 : body_len));
  auto* hint = static_cast<char*>(std::malloc(hint_len == 0 ? 1 : hint_len));
  if (body == nullptr || hint == nullptr) std::abort();  // OOM: nothing to test.
  for (std::size_t i = 0; i < body_len; ++i) {
    body[i] = static_cast<std::byte>(data[1 + i]);
  }
  for (std::size_t i = 0; i < hint_len; ++i) {
    hint[i] = static_cast<char>(data[1 + body_len + i]);
  }

  // Invariant 1: identify() returns for every input. A hang or crash here is the
  // failure; there is nothing to assert.
  const te::detect::Verdict v =
      te::detect::identify(std::span<const std::byte>{body, body_len},
                           std::string_view{hint, hint_len});

  // Invariant 2: the format is a real enumerator, so a caller may index its own
  // tables by it without a bounds check.
  if (v.format >= te::detect::Format::kCount) __builtin_trap();

  // Invariant 3: the verdict outlives the input. Free both buffers first, then
  // touch every byte the verdict points at.
  std::free(body);
  std::free(hint);
  read_every_byte(v.mime);
  read_every_byte(v.extension);

  // Invariant 4: every format has a MIME type — including Unknown, which reports
  // application/octet-stream rather than nothing. An empty mime would mean a
  // consumer got a verdict it cannot act on, i.e. a silently-ignored failure.
  if (v.mime.empty()) __builtin_trap();

  // The table strings are NUL-terminated string literals in static storage, so
  // one past the end of each view is readable. If a view ever pointed at
  // non-terminated storage, ASan reports this read.
  g_sink = static_cast<unsigned char>(v.mime.data()[v.mime.size()]);
  if (!v.extension.empty()) {
    g_sink = static_cast<unsigned char>(v.extension.data()[v.extension.size()]);
  }

  // is_container is a property of the format alone, so it must not depend on the
  // bytes: a container flag set for a non-archive format would let a caller
  // recurse into something that is not an archive.
  const bool archive = v.format >= te::detect::Format::ArchiveZip &&
                       v.format <= te::detect::Format::ArchiveRar;
  if (v.is_container != archive) __builtin_trap();

  return 0;
}
