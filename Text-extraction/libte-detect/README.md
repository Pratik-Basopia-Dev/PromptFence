# libte-detect

A dependency-free static C++20 library that turns *a prefix of a file's bytes plus
an optional filename* into an authoritative file-type verdict.

One public header, one function:

```cpp
#include <te/detect.h>

te::detect::Verdict v = te::detect::identify(head, filename_hint);
//   v.format        Format enumerator: what the caller must *do* with the bytes
//   v.mime          resolved MIME type
//   v.extension     canonical extension, lowercase, no dot
//   v.is_container  generic archive: the caller *may* recurse
//   v.is_encrypted  an encrypted ZIP entry, or a compound file carrying an
//                   OOXML EncryptedPackage stream. NOT set by the CFB magic
//                   alone: a plain legacy .doc is a compound file and is not
//                   encrypted.
//   v.is_signed     OPC or ODF signature part present
//   v.structure_incomplete
//                   the container could not be fully enumerated, so the two
//                   flags above are lower bounds: true is reliable, false
//                   means "not observed", not "absent"
```

`structure_incomplete` is the one field a security decision must not ignore. It is
set when the central directory could not be read — truncated, malformed, or only a
prefix of the file was supplied — or when the 4096-entry visit cap was reached
before the directory ended. An archive can hide an encrypted entry behind 4200
padding entries, and one flipped byte in the end record makes the directory
unreadable; in both cases `is_encrypted` is false because nothing was observed, not
because nothing is there.

`identify()` is the only public symbol. There is no state to construct, no handle
to own, and no initialisation call.

## What it answers

- **What is this, structurally?** `Format` is deliberately coarser than the MIME
  list: it names the *shape* (plain text, OOXML, ODF, raster image, generic
  archive, …) so a consumer dispatches on an enumerator instead of string-matching
  a MIME type. `mime` and `extension` carry the specific type.
- **Content wins over the name.** A PDF renamed `notes.txt` resolves to
  `Format::Pdf`. The hint is consulted only where the bytes genuinely cannot
  decide — chiefly *which* member of the ZIP family a bare ZIP is — and never to
  override the bytes. When a ZIP's structure could not be read, the hint still
  names the family (that is the useful common-case answer for a prefix), but the
  verdict says so through `structure_incomplete` instead of presenting the hint's
  answer as though the bytes had confirmed it.
- **Is it an archive worth recursing into, is it encrypted, is it signed — and was
  the answer actually observed?** Four booleans, so the caller does not re-parse the
  container to find out, and is not left reading an absence of evidence as evidence
  of absence.

## What it deliberately does not do

- **It does not open, read, or map anything.** It sees exactly the buffer you hand
  it. Acquiring bytes is the caller's job and the caller's capability.
- **It does not guess.** Unrecognised input is `Format::Unknown` with MIME
  `application/octet-stream` — never a plausible-looking answer for something it
  did not recognise. Signatures of three bytes or fewer are not trusted on their
  own, because `BM` and `BZh` are printable ASCII that occur in ordinary text: each
  carries a second structural check (a BMP's DIB header size and declared file
  size, bzip2's level digit and block magic, gzip's method byte, the JPEG segment
  marker after the SOI), and a pattern whose corroboration fails is not a match. A
  CSV whose first column is `BMI` is text.
- **It does not extract text, parse documents, or decompress.** The ZIP walker
  reads the central directory, and nothing is ever inflated. There is exactly one
  read of entry *content*: the OCF `mimetype` entry, which the format requires to
  be the first entry and STORED, and which is read only after the central
  directory's local-header offset (+42) and the local header's own method field
  (+8) have both been checked to agree. Nothing else in an archive is read.
- **It does not chase text structure.** The text path recognises `<?xml`, `<svg`,
  `<!DOCTYPE html` and `<html` after an optional BOM and up to 512 bytes of leading
  whitespace, so an SVG renamed `.txt` is still `Format::Svg` — which matters
  because Svg is block-listed and PlainText is not. `Json`, `JsonLines` and
  `Notebook` are **hint-only**: telling them apart, or telling them from prose that
  opens with a brace, needs a parser. Without a matching hint they resolve to
  `PlainText`, which is in the same redactable-by-byte-replacement group, so the
  loss is precision rather than safety. A `.ipynb` renamed `.json` reports `Json`.
- **It does not validate.** "This is a PNG" means the bytes begin like a PNG, not
  that the PNG is well-formed. A verdict is a routing decision, not a
  certification.
- **A prefix may yield a less specific answer, and that is the contract, not a
  bug.** Magic-byte families need only a few bytes, but ZIP-family
  discrimination needs the central directory, which lives at the *end* of the
  file. Given the first 4 KiB of a `.docx` you get `Format::ArchiveZip` (or the
  hint's answer), not `OoxmlWord`. Pass the whole buffer when you have it; in a
  shared-memory pipeline it is already mapped, so passing all of it is free.

## Guarantees

These are enforced mechanically, not by review:

| Guarantee | How it is enforced |
| --- | --- |
| `noexcept` on every path | on the declaration; `static_assert(noexcept(...))` in the suite |
| Zero allocation | `scripts/check-no-syscalls.sh` fails if the archive references `malloc`/`operator new` |
| No file descriptor, no socket, no subprocess, no `dlopen`, no `mmap` | same script: the archive's undefined symbols must all be on an allowlist of `memchr`, `memcmp`, `strlen` and compiler bookkeeping |
| No logging of any kind | same allowlist — no `printf`-family symbol, no stream, no logger is linked. A ZIP entry name is a filename from inside a user's container, i.e. content, and there is no code here that could emit one |
| Thread-safe with no synchronisation | all state is `constexpr`/`const` static data; `test/test_concurrency.cpp` runs 8 threads over varied inputs and compares against the single-threaded verdicts, under TSan |
| Returned views outlive the input | every `string_view` points into the library's own static tables — never into `head` or `filename_hint`. The fuzz harness frees the input buffer *before* reading the verdict, so an escaping view is an ASan use-after-free |
| 100% line, function, and branch coverage | `scripts/check-coverage.sh`, which fails below the floor and additionally rejects any branch that was never taken |

`Verdict` is trivially copyable and owns nothing.

## The one lifetime rule

**`head` and `filename_hint` must stay alive for the duration of the call — and
only for the duration of the call.**

The library reads them and copies nothing out of them, so the returned `Verdict`
is safe to keep, copy, and return long after the buffer is freed or unmapped:

```cpp
Verdict v;
{
  MappedFile f = map(path);          // bytes valid only inside this scope
  v = te::detect::identify(f.bytes(), path.filename().string());
}
use(v.mime);                         // fine: v.mime points into static storage
```

That is the whole rule. There is no matching rule about `Verdict`, because there
is nothing in it to invalidate.

`Format`'s numeric values are **not** stable ABI. Do not serialise them, store
them, or send them across a version boundary; new enumerators are inserted before
`kCount`.

## Building and linking

Requires C++20: GCC 11+, Clang 14+, MSVC 19.29+. Apple Clang is matched by the
same `Clang` branch of the superbuild's version check, so its floor is AppleClang
14 — and it is untested here, as are MSVC and every non-`linux-x86_64` target (see
Platforms). No third-party dependency, no `find_package` in the library, nothing to
vendor.

As an installed package:

```bash
cmake -S Text-extraction -B build -DCMAKE_BUILD_TYPE=Release -DTE_BUILD_TESTS=OFF
cmake --build build -j"$(nproc)"
cmake --install build --prefix /opt/promptfence
```

```cmake
find_package(teDetect REQUIRED CONFIG)   # CMAKE_PREFIX_PATH=/opt/promptfence
target_link_libraries(your_target PRIVATE te::detect)
```

Or in-tree, where the same `te::detect` name works:

```cmake
add_subdirectory(Text-extraction/libte-detect)
target_link_libraries(your_target PRIVATE te::detect)
```

The install tree contains exactly six files: `lib/libte-detect.a`,
`include/te/detect.h`, and four CMake package files. **`src/detect_internal.h` is
not installed and must never be.** It declares `ZipEntry`, whose `name` is a
`string_view` aliasing the caller's buffer; a consumer handed that type could
build a value whose views dangle the moment the input buffer dies. The public
header is the entire surface, and `src/` is a `PRIVATE` include directory so the
exported target cannot leak it.

## Tests and gates

**These five commands are the release gate. A CI job for this component must run
exactly them, from a clean checkout, and fail the build on any non-zero exit.** No
CI configuration is checked in here on purpose — the commands are the contract, and
they are runnable by hand in the same form.

```bash
cd Text-extraction

# 1. Suite (165 tests)
cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-11
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure

# 2. ASan + UBSan
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DTE_SANITIZE="address;undefined" \
  -DCMAKE_CXX_COMPILER=g++-11
cmake --build build-asan -j"$(nproc)" && ctest --test-dir build-asan --output-on-failure

# 3. TSan (its own build directory: ASan and TSan cannot be combined).
#    `setarch -R` is required, not optional, on kernels whose ASLR entropy TSan
#    rejects -- including stock WSL2. Without it TSan aborts with "unexpected
#    memory mapping" while gtest_discover_tests runs the binary at build time, and
#    make then DELETES the executable, after which `ctest --test-dir build-tsan`
#    reports te_detect_tests_NOT_BUILT and runs nothing while looking green-ish.
setarch -R cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE=Debug -DTE_SANITIZE=thread \
  -DCMAKE_CXX_COMPILER=g++-11
setarch -R cmake --build build-tsan -j"$(nproc)"
setarch -R ctest --test-dir build-tsan --output-on-failure

# 4, 5. Gates
./scripts/check-no-syscalls.sh build/libte-detect/libte-detect.a
./scripts/check-coverage.sh            # deletes and rebuilds build-cov, floor 100%
```

`check-coverage.sh` rebuilds from scratch every time on purpose: capturing gcov
data over an incremental tree produces "overwriting an existing profile data with
a different timestamp" and silently bogus counts, and a gate that can pass on
stale data is not a gate. Coverage also requires `-fprofile-update=atomic`
(applied by `cmake/TeCoverage.cmake`) because the concurrency test's threads
otherwise corrupt the non-atomic counters.

Both scripts are **Linux-only CI tooling** — they need GNU `nm`, `lcov` 1.14, and
`gcov-11`. The library itself has no such constraint.

### Fuzzing

```bash
cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ -DTE_DETECT_FUZZ=ON -DTE_SANITIZE="address;undefined"
cmake --build build-fuzz -j"$(nproc)"
./build-fuzz/libte-detect/fuzz/te_detect_fuzz libte-detect/fuzz/corpus \
  -runs=200000 -max_len=8192 -print_final_stats=1
```

`fuzz/corpus/` holds 18 committed seeds, generated from the test fixtures by
`te_detect_make_corpus` (see `fuzz/corpus/README.md` for the command). They are not
a nicety: from an empty corpus a random tail after `PK\x05\x06` essentially never
satisfies the end-record plausibility check, so the central-directory walk, the
Zip64 record, the `mimetype` content read and the CFB directory scan are all
unreachable for the fuzzer.

`te_detect_fuzz` is libFuzzer and needs Clang. `te_detect_fuzz_standalone`, built
by any compiler, drives the *same* `LLVMFuzzerTestOneInput` with deterministic
pseudo-random inputs, so the harness's invariants are still exercised on a
toolchain without libFuzzer. Both assert the total-function property: identify()
returns, the format is in range, `mime` is never empty, `is_container` is true
only for archive formats, and the verdict's views are read only after the input
buffer has been freed.

## Platforms

**Verified on `linux-x86_64` only** (GCC 11, this kernel): that is where the suite,
both sanitizer builds and both gates were actually run. Everything below is
inspection, not measurement. Source-portable by construction to
`linux-aarch64`, `macos-x86_64`, `macos-arm64`, and `windows-x86_64`: there is no
`#ifdef` on target, no endianness assumption (all multi-byte fields are read
byte-wise as little-endian), no dependence on `char`'s signedness, and no
platform API. Warnings are configured as errors for all four toolchains, but only
GCC's have been exercised; MSVC `/W4 /WX /permissive-` on this code is the residual
build risk.

## Layout

```text
libte-detect/
├── include/te/detect.h     the entire public surface
├── src/detect_internal.h   internal declarations — never installed
├── src/tables.cpp          static format/extension/signature tables and lookups
├── src/identify.cpp        hint parsing, text heuristic, ZIP walk, precedence
├── test/                   fixtures + the GoogleTest suites
└── fuzz/                   libFuzzer harness, standalone driver, corpus + generator
```

Test code may allocate freely and does. The library may not, and does not.
