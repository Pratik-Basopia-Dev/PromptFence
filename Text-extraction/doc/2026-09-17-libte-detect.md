# libte-detect Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `libte-detect`, a dependency-free static C++20 library that resolves a byte prefix plus a filename hint into an authoritative file-type verdict, including the encrypted and signed flags S0 needs before granting content access.

**Architecture:** One `noexcept`, non-allocating entry point (`te::detect::identify`) over three immutable static tables (magic signatures, extension→MIME, format metadata) plus an allocation-free ZIP central-directory walker used to discriminate OOXML / ODF / EPUB from a bare archive. All state is `constexpr`/`const` static data, so the library is trivially thread-safe and re-entrant. Returned `string_view`s point into those static tables, never into caller memory, so a `Verdict` outlives the buffer it was derived from.

**Tech Stack:** C++20 (GCC 11+, Clang 14+, MSVC 19.29+, AppleClang 13+), CMake 3.20+, GoogleTest 1.15.2 (test-only), lcov + gcov-11 for coverage.

This is plan **1 of 2**. `pfextractd` (plan 2) consumes it as the single source of truth for MIME resolution, so this plan lands first.

**Redaction is deferred (user, 2026-09-17):** *"Lets not implement redaction related functionality for now, we will deal with it later… keep the architecture so we can take a reference."* There is no `libte-redact` plan and no redaction code in the project. `Text-extraction/doc/2026-09-14-te-redaction.md` is retained unchanged as the design record. Where this plan cites that document, it is citing a **structural taxonomy of file formats** — which types a rewriter would have to treat alike — which is why the `Format` enum's grouping stands on its own and is unaffected by the deferral. Every requirement in this plan is a `libte-detect` requirement; none of them is implementing redaction.

**Specs:** `Text-extraction/doc/2026-09-14-te-architecture.md` §1.3, §4, §9.5, §10.2, §12, §13 and `Text-extraction/doc/2026-09-14-te-redaction.md` §3.2, §3.3, §3.5, §4.1, §4.5.

## Global Constraints

Every task's requirements implicitly include this section.

- **Language:** C++20. Minimum toolchains: GCC 11, Clang 14, MSVC 19.29, AppleClang 13. Set via `target_compile_features(... cxx_std_20)` and a hard `CMAKE_CXX_STANDARD_REQUIRED ON`.
- **Targets:** must build unmodified for `linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64`. **No per-target `#ifdef` in `src/` or `include/`** — architecture doc §9.5 "no target-specific code".
- **Zero third-party code in the shipped library.** No vendored sources, no `find_package`, no `pkg-config`, no build-time download, no system library beyond the C++ standard library. Architecture doc §9.5: "Third-party code | none". GoogleTest is fetched for tests only and must never appear in the `libte_detect` link closure.
- **Licence:** all first-party code. GoogleTest is BSD-3-Clause and test-only; it is outside the shipping closure, which redaction doc §4.5 requires to be permissive with nothing copyleft.
- **`identify` is `noexcept` and allocates nothing.** No `new`, no `malloc`, no `std::string`, no `std::vector`, no container growth on any path including error paths. Architecture doc §10.2: "**`noexcept`, and no allocation.**"
- **Returned `string_view`s point into static storage only** — never into `head`, never into `filename_hint`. A caller may keep a `Verdict` after `head` is unmapped (§10.2).
- **No content in logs, ever.** This library performs no logging and links no logger. Architecture doc §12 binds `libte-detect` and `libte-redact` identically: neither may log a needle, a filename from inside a container, or a fragment of content. There is no log call anywhere in this library — that is the enforcement, not a review rule.
- **No file and no socket.** The library never opens a file descriptor and never calls `socket`. It operates only on the buffer it is handed. Architecture doc §12; redaction doc §4.5 rule 2. CI asserts the link closure contains no `open`/`openat`/`socket`/`connect` symbol.
- **Never silently ignore an error.** Every failure resolves to an explicit `Format`/flag combination that the caller can act on. There is no path that returns a plausible-looking verdict for input it did not understand: unrecognised input is `Format::Unknown`, and truncated-but-recognised input reports the most specific answer the prefix supports (§10.2 "**`head` may be a prefix.**").
- **Coverage bar: 95–100% line and branch**, measured by `lcov --gcov-tool gcov-11`, including error paths, edge cases, and concurrency. Enforced by a CI threshold, not by inspection.
- **Warnings are errors:** `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast -Wcast-qual -Wnon-virtual-dtor -Wdouble-promotion -Wformat=2 -Werror` on GCC/Clang; `/W4 /WX /permissive-` on MSVC.
- **Sanitizers:** a dedicated build type runs the full suite under ASan+UBSan and, separately, TSan. Both must be clean.

## File Structure

```text
Text-extraction/
├── CMakeLists.txt                    superbuild; each component also builds standalone
├── cmake/
│   ├── TeWarnings.cmake              te_set_warnings(target) — the flag list, defined once
│   ├── TeSanitizers.cmake            TE_SANITIZE=address+undefined|thread
│   └── TeCoverage.cmake              te-coverage target, lcov + gcov-11, 95% gate
└── libte-detect/
    ├── CMakeLists.txt                standalone-capable; defines libte_detect + tests
    ├── include/te/detect.h           THE public surface. Format, Verdict, identify.
    ├── src/
    │   ├── format_table.h/.cpp       Format → {mime, canonical extension, flags}
    │   ├── extension_table.h/.cpp    extension → {Format, mime}; sorted, binary-searched
    │   ├── signature.h/.cpp          magic-byte matching over a static signature table
    │   ├── reader.h                  header-only bounds-checked little-endian byte reader
    │   ├── zip.h/.cpp                allocation-free EOCD + central-directory walker
    │   ├── container.h/.cpp          OPC/ODF/EPUB discrimination from part names
    │   ├── text.h/.cpp               binary-vs-text heuristic (NUL scan + UTF-8 validation)
    │   └── identify.cpp              precedence rules; the only file defining a public symbol
    └── test/
        ├── fixtures.h/.cpp           byte-literal builders: make_zip(), make_png(), ...
        ├── test_reader.cpp
        ├── test_format_table.cpp     table well-formedness invariants
        ├── test_extension_table.cpp
        ├── test_signature.cpp
        ├── test_zip.cpp              malformed, truncated, hostile archives
        ├── test_container.cpp
        ├── test_text.cpp
        ├── test_identify.cpp         the public surface, end to end
        ├── test_concurrency.cpp      identify() under N threads
        └── fuzz_identify.cpp         libFuzzer entry point, built only when enabled
```

Responsibility boundaries, because they are the decomposition decision this plan locks in:

- `include/te/detect.h` is the **only** file a consumer includes. Everything in `src/` is internal and no `src/` header is installed.
- `reader.h` owns every bounds check. No other file indexes a buffer directly. This is the single place a fuzzer-found out-of-bounds read can live, which is why it is separated from the parsers that use it.
- `zip.cpp` knows the ZIP format and nothing about documents. `container.cpp` knows documents and nothing about ZIP bit layouts — it consumes an entry callback. Splitting them means the hostile-archive tests target `zip.cpp` alone.
- `identify.cpp` owns precedence and only precedence. It contains no format knowledge; it composes the other units.

---

## Task 1: Build skeleton, warnings, coverage, and a proving test

Delivers a repository that configures, builds, runs one real test, and reports coverage on all four platform toolchains. Every later task depends on this and on nothing else.

**Files:**
- Create: `Text-extraction/CMakeLists.txt`
- Create: `Text-extraction/cmake/TeWarnings.cmake`
- Create: `Text-extraction/cmake/TeSanitizers.cmake`
- Create: `Text-extraction/cmake/TeCoverage.cmake`
- Create: `Text-extraction/libte-detect/CMakeLists.txt`
- Create: `Text-extraction/libte-detect/include/te/detect.h`
- Create: `Text-extraction/libte-detect/src/identify.cpp`
- Create: `Text-extraction/libte-detect/test/test_identify.cpp`
- Create: `Text-extraction/.gitignore`

**Interfaces:**
- Consumes: nothing.
- Produces: CMake function `te_set_warnings(<target>)`; CMake target `libte_detect` (static, `ALIAS te::detect`); CMake target `te_detect_tests`; build option `TE_SANITIZE` (string, default empty); build option `TE_COVERAGE` (bool, default OFF); custom target `te-coverage`. Public C++ symbols `te::detect::Format`, `te::detect::Verdict`, `te::detect::identify` — declared here with a deliberately minimal `Format` that Task 2 replaces with the full enumeration.

- [ ] **Step 1: Write `Text-extraction/.gitignore`**

```gitignore
build/
build-*/
*.gcda
*.gcno
*.gcov
coverage/
coverage.info
```

- [ ] **Step 2: Write `Text-extraction/cmake/TeWarnings.cmake`**

The flag list lives in exactly one place so that three components cannot drift apart.

```cmake
# Applies the project's warning policy to a target. Warnings are errors everywhere:
# this library is linked into a commercial product on four platforms and a warning
# that is tolerated on one toolchain is a defect discovered by a customer on another.
function(te_set_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /WX /permissive- /utf-8)
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wpedantic -Werror
      -Wconversion -Wsign-conversion
      -Wshadow -Wold-style-cast -Wcast-qual -Wcast-align
      -Wnon-virtual-dtor -Woverloaded-virtual
      -Wdouble-promotion -Wformat=2 -Wundef
      -Wnull-dereference -Wimplicit-fallthrough)
  endif()
endfunction()
```

- [ ] **Step 3: Write `Text-extraction/cmake/TeSanitizers.cmake`**

```cmake
# TE_SANITIZE is a semicolon list of sanitizer names, e.g. "address;undefined"
# or "thread". Thread cannot be combined with address.
function(te_apply_sanitizers target)
  if(NOT TE_SANITIZE)
    return()
  endif()
  if(MSVC)
    message(FATAL_ERROR "TE_SANITIZE is not supported on MSVC in this project")
  endif()
  list(JOIN TE_SANITIZE "," _sans)
  if("thread" IN_LIST TE_SANITIZE AND "address" IN_LIST TE_SANITIZE)
    message(FATAL_ERROR "TSan and ASan cannot be enabled together")
  endif()
  target_compile_options(${target} PRIVATE
    -fsanitize=${_sans} -fno-omit-frame-pointer -fno-sanitize-recover=all -g)
  target_link_options(${target} PRIVATE -fsanitize=${_sans})
endfunction()
```

- [ ] **Step 4: Write `Text-extraction/cmake/TeCoverage.cmake`**

`lcov` 1.14 defaults to the system `gcov`, which cannot read GCC 11 `.gcno` files, so `--gcov-tool` is mandatory rather than optional.

```cmake
# Instruments a target for coverage and, on first use, defines the `te-coverage`
# target that aggregates every instrumented target in the build.
function(te_apply_coverage target)
  if(NOT TE_COVERAGE)
    return()
  endif()
  if(MSVC)
    message(FATAL_ERROR "TE_COVERAGE requires a GCC or Clang toolchain")
  endif()
  target_compile_options(${target} PRIVATE --coverage -O0 -g -fno-inline
                                           -fno-elide-constructors)
  target_link_options(${target} PRIVATE --coverage)
endfunction()

function(te_define_coverage_target)
  if(NOT TE_COVERAGE OR TARGET te-coverage)
    return()
  endif()
  find_program(TE_LCOV lcov REQUIRED)
  find_program(TE_GENHTML genhtml REQUIRED)
  # gcov must match the compiler major version that produced the .gcno files.
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    string(REGEX REPLACE "\\..*" "" _major "${CMAKE_CXX_COMPILER_VERSION}")
    find_program(TE_GCOV NAMES "gcov-${_major}" gcov REQUIRED)
  else()
    find_program(TE_GCOV NAMES llvm-cov gcov REQUIRED)
  endif()
  # lcov 1.14 accepts only source|gcov|graph here; mismatch/unused/empty are
  # lcov 2.x names and make 1.14 exit non-zero on an unrecognised argument.
  set(_lcov_common --gcov-tool ${TE_GCOV} --rc lcov_branch_coverage=1
                   --ignore-errors source --ignore-errors gcov)
  add_custom_target(te-coverage
    COMMAND ${TE_LCOV} ${_lcov_common} --directory . --zerocounters -q
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    COMMAND ${TE_LCOV} ${_lcov_common} --directory . --capture
            --output-file coverage.raw -q
    # Keep only our own product sources. Standard library headers and GoogleTest
    # would otherwise dominate the ratio; test/ sources are ~100% covered by
    # construction, so counting them would inflate the number past the 95% gate
    # no matter how poorly src/ is tested.
    COMMAND ${TE_LCOV} ${_lcov_common} --extract coverage.raw
            "${CMAKE_SOURCE_DIR}/libte-*/src/*"
            "${CMAKE_SOURCE_DIR}/libte-*/include/*"
            --output-file coverage.info -q
    COMMAND ${TE_GENHTML} --branch-coverage --demangle-cpp
            --output-directory coverage coverage.info
    COMMAND ${CMAKE_COMMAND} -E echo "coverage report: coverage/index.html"
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    VERBATIM USES_TERMINAL)
endfunction()
```

- [ ] **Step 5: Write `Text-extraction/CMakeLists.txt`**

```cmake
cmake_minimum_required(VERSION 3.20)
project(promptfence_te LANGUAGES CXX
        DESCRIPTION "PromptFence Text Extraction: detection, redaction, extraction")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)          # -std=c++20, never -std=gnu++20
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Reject toolchains whose C++20 is too incomplete for <span> and <bit>.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 11)
  message(FATAL_ERROR "GCC 11 or newer required (found ${CMAKE_CXX_COMPILER_VERSION})")
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 14)
  message(FATAL_ERROR "Clang 14 or newer required (found ${CMAKE_CXX_COMPILER_VERSION})")
elseif(MSVC AND MSVC_VERSION LESS 1929)
  message(FATAL_ERROR "MSVC 19.29 (VS 2019 16.10) or newer required")
endif()

option(TE_BUILD_TESTS "Build the GoogleTest suites" ON)
option(TE_COVERAGE    "Instrument for coverage and define the te-coverage target" OFF)
option(TE_FUZZ        "Build libFuzzer targets (requires Clang)" OFF)
set(TE_SANITIZE "" CACHE STRING "Semicolon list of sanitizers, e.g. address;undefined")

list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)
include(TeWarnings)
include(TeSanitizers)
include(TeCoverage)

if(TE_BUILD_TESTS)
  enable_testing()
  include(FetchContent)
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.15.2          # pinned: a floating tag is not a reproducible build
    GIT_SHALLOW    TRUE)
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  set(BUILD_GMOCK ON CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
endif()

add_subdirectory(libte-detect)

te_define_coverage_target()
```

- [ ] **Step 6: Write `Text-extraction/libte-detect/CMakeLists.txt`**

The `if(NOT PROJECT_NAME ...)` guard is what makes the component independently buildable, which is a stated requirement.

```cmake
cmake_minimum_required(VERSION 3.20)

# Allow this directory to be configured directly, not only through the superbuild.
if(NOT DEFINED PROJECT_NAME OR NOT PROJECT_NAME STREQUAL "promptfence_te")
  project(libte_detect LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/../cmake)
  include(TeWarnings)
  include(TeSanitizers)
  include(TeCoverage)
  option(TE_BUILD_TESTS "Build the GoogleTest suites" OFF)
endif()

add_library(libte_detect STATIC
  src/identify.cpp)
add_library(te::detect ALIAS libte_detect)

target_include_directories(libte_detect
  PUBLIC  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
          $<INSTALL_INTERFACE:include>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_features(libte_detect PUBLIC cxx_std_20)
set_target_properties(libte_detect PROPERTIES OUTPUT_NAME te-detect)
te_set_warnings(libte_detect)
te_apply_sanitizers(libte_detect)
te_apply_coverage(libte_detect)

if(TE_BUILD_TESTS)
  add_executable(te_detect_tests
    test/test_identify.cpp)
  target_link_libraries(te_detect_tests PRIVATE libte_detect GTest::gtest_main)
  target_include_directories(te_detect_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/test)
  te_set_warnings(te_detect_tests)
  te_apply_sanitizers(te_detect_tests)
  te_apply_coverage(te_detect_tests)
  include(GoogleTest)
  gtest_discover_tests(te_detect_tests)
endif()
```

- [ ] **Step 7: Write the failing test `Text-extraction/libte-detect/test/test_identify.cpp`**

This asserts the one behaviour that must hold before any format knowledge exists: empty input is `Unknown`, and it is reported rather than guessed.

```cpp
#include <te/detect.h>

#include <gtest/gtest.h>

#include <cstddef>
#include <span>

namespace {

TEST(Identify, EmptyInputIsUnknown) {
  const te::detect::Verdict v = te::detect::identify({}, {});
  EXPECT_EQ(v.format, te::detect::Format::Unknown);
  EXPECT_FALSE(v.is_container);
  EXPECT_FALSE(v.is_encrypted);
  EXPECT_FALSE(v.is_signed);
}

TEST(Identify, IsNoexcept) {
  static_assert(noexcept(te::detect::identify({}, {})),
                "identify must be noexcept: S0 calls it on a hot path and has no "
                "handler for an exception thrown out of type detection");
}

}  // namespace
```

- [ ] **Step 8: Run the test to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=g++-11
```

Expected: FAIL at configure or compile with `te/detect.h: No such file or directory` — the header does not exist yet.

- [ ] **Step 9: Write `Text-extraction/libte-detect/include/te/detect.h`**

The minimal surface. Task 2 replaces the `Format` body with the full enumeration; the signature of `identify` and the shape of `Verdict` are final here and must not change afterwards, because `libte-redact` and `pfextractd` are both written against them.

```cpp
// libte-detect — authoritative file-type resolution for PromptFence.
//
// Design contract (architecture doc §10.2), binding on every function here:
//   * noexcept, and no allocation on any path, including error paths.
//   * Every string_view returned points into this library's own static tables.
//     It never points into `head` or `filename_hint`, so a Verdict may outlive
//     the buffer it was derived from.
//   * No logging, no file descriptor, no socket. The library sees only the
//     buffer it is handed.
#ifndef TE_DETECT_H
#define TE_DETECT_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te::detect {

/// Structural classification: what a consumer must *do* with the bytes.
///
/// Deliberately coarser than the extension list. `Verdict::extension` and
/// `Verdict::mime` carry the specific type; `Format` carries the structure, so
/// libte-redact dispatches on a value rather than string-matching a MIME type.
enum class Format : std::uint16_t {
  Unknown = 0,  ///< Not recognised. Never a guess — see identify().
};

/// The resolved type. Trivially copyable, 40 bytes, no owned storage.
struct Verdict {
  Format           format{Format::Unknown};
  std::string_view mime{};        ///< Resolved type, authoritative for all components.
  std::string_view extension{};   ///< Canonical extension, no leading dot, lowercase.
  bool             is_container{};  ///< Generic archive: the caller *may* recurse.
  bool             is_encrypted{};  ///< CFB magic, encrypted ZIP entry, or OOXML EncryptedPackage.
  bool             is_signed{};     ///< OPC signature part present.
};

/// Resolve `head` (optionally aided by `filename_hint`) to a Verdict.
///
/// @param head          A prefix of the file, or the whole file. Magic-byte
///                      families need only the first few bytes; ZIP-family
///                      discrimination needs the central directory, so callers
///                      that can pass the whole buffer should — in shm mode it
///                      is already mapped and therefore free.
/// @param filename_hint Extension with or without a leading dot, or a full
///                      filename, or empty. A **hint only**: content always
///                      wins. A file renamed ".txt" that is really a PDF
///                      resolves to PDF. The hint is consulted where the bytes
///                      genuinely cannot decide — which extension of a family a
///                      bare ZIP is — and never to override the bytes.
///
/// Unrecognised input yields Format::Unknown rather than a plausible guess.
/// Truncated input yields the most specific answer the prefix supports.
Verdict identify(std::span<const std::byte> head,
                 std::string_view           filename_hint) noexcept;

}  // namespace te::detect

#endif  // TE_DETECT_H
```

- [ ] **Step 10: Write the minimal `Text-extraction/libte-detect/src/identify.cpp`**

```cpp
#include <te/detect.h>

namespace te::detect {

Verdict identify(std::span<const std::byte> head,
                 std::string_view           filename_hint) noexcept {
  static_cast<void>(head);
  static_cast<void>(filename_hint);
  return Verdict{};
}

}  // namespace te::detect
```

- [ ] **Step 11: Configure, build, and run the test**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=g++-11
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Expected: `100% tests passed, 0 tests failed out of 2`.

- [ ] **Step 12: Verify the coverage target works end to end**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake -S . -B build-cov -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=g++-11 \
      -DTE_COVERAGE=ON
cmake --build build-cov -j"$(nproc)"
cmake --build build-cov --target te-coverage
```

Expected: lcov prints a `lines......: <pct>` summary and `coverage report: coverage/index.html` is echoed. If lcov reports `geninfo: ERROR: mismatched end line`, the `--ignore-errors mismatch` flag in Step 4 is missing.

- [ ] **Step 13: Verify the sanitizer build configures and runs**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=g++-11 \
      -DTE_SANITIZE="address;undefined"
cmake --build build-asan -j"$(nproc)" && ctest --test-dir build-asan --output-on-failure
```

Expected: all tests pass with no sanitizer diagnostics.

- [ ] **Step 14: Verify the component builds standalone, without the superbuild**

This proves the "reused independently" requirement rather than assuming it.

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake -S libte-detect -B build-solo -DCMAKE_CXX_COMPILER=g++-11
cmake --build build-solo -j"$(nproc)"
ls build-solo/libte-detect.a build-solo/libte-detect/libte-detect.a 2>/dev/null || \
  find build-solo -name 'libte-detect*'
```

Expected: a `libte-detect.a` archive exists. Tests are off by default in the standalone path because GoogleTest is fetched by the superbuild.

- [ ] **Step 15: Verify the shipped library has no forbidden symbols**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
nm -uC build/libte-detect/libte-detect.a | \
  grep -E '\b(open|openat|fopen|socket|connect|execve|system)\b' && \
  echo "FORBIDDEN SYMBOL PRESENT" || echo "clean: no file or socket dependency"
```

Expected: `clean: no file or socket dependency`.

- [ ] **Step 16: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/CMakeLists.txt Text-extraction/cmake \
        Text-extraction/.gitignore Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
build(te): scaffold libte-detect with warnings, sanitizers, and coverage gates

Adds the Text-extraction superbuild and the libte-detect skeleton: the public
te/detect.h surface from architecture doc §10.2, a stub identify() that reports
Unknown rather than guessing, and the three cmake modules that hold the quality
bar in one place each.

The library links nothing: no vendored source, no find_package, no system
library beyond the standard library, per architecture doc §9.5. GoogleTest is
fetched for tests only and is pinned to v1.15.2.

libte-detect also configures standalone, not only through the superbuild, so it
can be built and reused independently.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 2: The `Format` enumeration and its metadata table

Delivers the vocabulary the whole library and both downstream components speak, plus the immutable data that maps it to MIME types and canonical extensions. No detection logic yet — this task is data and its invariants. The extension→Format table is Task 3.

**Files:**
- Modify: `Text-extraction/libte-detect/include/te/detect.h` (replace the `Format` enum body)
- Create: `Text-extraction/libte-detect/src/format_table.h`
- Create: `Text-extraction/libte-detect/src/format_table.cpp`
- Modify: `Text-extraction/libte-detect/CMakeLists.txt` (add the source and the test file)
- Create: `Text-extraction/libte-detect/test/test_format_table.cpp`

**Interfaces:**
- Consumes: `te::detect::Format`, `te::detect::Verdict` from Task 1.
- Produces:
  - `enum class te::detect::Format` — full enumeration, with `te::detect::Format::kCount` as the past-the-end sentinel.
  - `struct te::detect::internal::FormatInfo { std::string_view mime; std::string_view extension; bool is_container; };`
  - `const FormatInfo& te::detect::internal::info_of(Format) noexcept` — total function; every enumerator has an entry, and an out-of-range value yields the `Unknown` row.

### Why `Format` is coarse and the extension list is fine-grained

Redaction doc §3.2 lists ~71 confident extensions, of which ~28 are source-code languages that are all redacted **identically** — "the needle is the file bytes". Giving each its own `Format` would put 28 enumerators in a switch whose arms are all the same line. So `Format` names the *structure* (how to redact) and the extension table names the *type* (what to report). `Verdict::extension` and `Verdict::mime` come from the extension table; `Verdict::format` drives dispatch.

Two refinements to the spec are made here deliberately and must be recorded in the docs when this lands:

1. **`Format` is a new field on `Verdict`.** Architecture doc §10.2 defines `Verdict` with `mime` and `extension` only, which would force `libte-redact::can_redact` to string-compare MIME types. A typo in a MIME string would then silently route a `.docx` to the raw-byte writer. An enum makes that class of bug a compile error.
2. **Standalone `.xml` / `.html` / `.xhtml` get `Format::Markup`, not `Format::PlainText`.** Redaction doc §3.2 groups them under "the needle **is** the file bytes", but §2.3 simultaneously requires matching against *decoded* text because a needle containing `&` appears in the file as `&amp;`. Both cannot be true. `Format::Markup` resolves it: these files route to the entity-aware pugixml path in plan 2, not the raw-byte path. This is a correctness fix, not a preference — the raw-byte path would miss any needle containing `&`, `<`, or `>`, and a missed needle on the REDACT path is a leak.

- [ ] **Step 1: Write the failing test `Text-extraction/libte-detect/test/test_format_table.cpp`**

These are the invariants that keep a hand-maintained table honest. A table with a hole in it is the classic defect here, and it is caught by iterating every enumerator rather than by spot checks.

```cpp
#include "format_table.h"

#include <te/detect.h>

#include <gtest/gtest.h>

#include <set>
#include <string_view>

namespace {

using te::detect::Format;
using te::detect::internal::info_of;

// Iterates every enumerator, so adding a Format without a table row fails here.
TEST(FormatTable, EveryFormatHasCompleteInfo) {
  for (std::uint16_t i = 0; i < static_cast<std::uint16_t>(Format::kCount); ++i) {
    const auto f = static_cast<Format>(i);
    const auto& in = info_of(f);
    SCOPED_TRACE(::testing::Message() << "Format value " << i);
    EXPECT_FALSE(in.mime.empty()) << "every format must report a MIME type";
    if (f == Format::Unknown) {
      EXPECT_EQ(in.mime, "application/octet-stream");
      EXPECT_TRUE(in.extension.empty());
    } else {
      EXPECT_FALSE(in.extension.empty()) << "every known format needs a canonical extension";
    }
  }
}

// The returned views must be usable after the call and must be NUL-terminated
// static storage, because a caller may hold a Verdict indefinitely.
TEST(FormatTable, ViewsPointIntoStaticStorageAndAreNulTerminated) {
  for (std::uint16_t i = 0; i < static_cast<std::uint16_t>(Format::kCount); ++i) {
    const auto& in = info_of(static_cast<Format>(i));
    SCOPED_TRACE(::testing::Message() << "Format value " << i);
    EXPECT_EQ(in.mime.data()[in.mime.size()], '\0');
    if (!in.extension.empty()) {
      EXPECT_EQ(in.extension.data()[in.extension.size()], '\0');
    }
  }
}

TEST(FormatTable, InfoOfIsStableAcrossCalls) {
  const auto& a = info_of(Format::RasterPng);
  const auto& b = info_of(Format::RasterPng);
  EXPECT_EQ(&a, &b) << "info_of must return a reference to static data, not a temporary";
  EXPECT_EQ(a.mime.data(), b.mime.data());
}

// An out-of-range value must not read past the table. Reaching this path means a
// caller cast a bad integer to Format; the library must degrade, not crash.
TEST(FormatTable, OutOfRangeFormatDegradesToUnknown) {
  const auto& in = info_of(static_cast<Format>(0xFFFFu));
  EXPECT_EQ(in.mime, "application/octet-stream");
  EXPECT_TRUE(in.extension.empty());
}

TEST(FormatTable, OnlyGenericArchivesAreContainers) {
  // OOXML/ODF/EPUB are ZIPs structurally but documents semantically: pfextractd
  // extracts them, S0 does not unpack them. is_container means "you may recurse".
  EXPECT_TRUE(info_of(Format::ArchiveZip).is_container);
  EXPECT_TRUE(info_of(Format::ArchiveTar).is_container);
  EXPECT_TRUE(info_of(Format::ArchiveGzip).is_container);
  EXPECT_FALSE(info_of(Format::OoxmlWord).is_container);
  EXPECT_FALSE(info_of(Format::OdfText).is_container);
  EXPECT_FALSE(info_of(Format::Epub).is_container);
  EXPECT_FALSE(info_of(Format::Png).is_container);
}

// Canonical extensions must be unique: two formats claiming "docx" means the
// reverse mapping is ambiguous and one of them is dead.
TEST(FormatTable, CanonicalExtensionsAreUnique) {
  std::set<std::string_view> seen;
  for (std::uint16_t i = 0; i < static_cast<std::uint16_t>(Format::kCount); ++i) {
    const auto& in = info_of(static_cast<Format>(i));
    if (in.extension.empty()) continue;
    EXPECT_TRUE(seen.insert(in.extension).second)
        << "duplicate canonical extension: " << in.extension;
  }
}

}  // namespace
```

- [ ] **Step 2: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" 2>&1 | head -20
```

Expected: FAIL with `format_table.h: No such file or directory`.

- [ ] **Step 3: Replace the `Format` enum in `include/te/detect.h`**

Replace the whole `enum class Format` block from Task 1 Step 9 with this. Grouping comments carry the spec section that decided each group, because the block list is the part most likely to be argued with later.

```cpp
/// Structural classification: what a consumer must *do* with the bytes.
///
/// Deliberately coarser than the extension list. `Verdict::extension` and
/// `Verdict::mime` carry the specific type; `Format` carries the structure, so
/// libte-redact dispatches on a value rather than string-matching a MIME type.
///
/// Values are not stable ABI and must not be serialised. Add new enumerators
/// immediately before kCount.
enum class Format : std::uint16_t {
  Unknown = 0,  ///< Not recognised. Never a guess — see identify().
  Binary,       ///< Recognised as *not* text, and nothing more specific.

  // --- Redactable by byte replacement (redaction doc §3.2, §5.1) -----------
  PlainText,    ///< txt, md, csv, tsv, yaml, toml, ini, log, rst, adoc, tex, and all source code.
  Markup,       ///< Standalone xml, html, xhtml. Entity-aware: see the header note above.

  // --- Redactable via a JSON DOM (redaction doc §5.1 steps 4-7) -----------
  Json,
  JsonLines,    ///< jsonl / ndjson: one independent JSON document per line.
  Notebook,     ///< ipynb. JSON with a schema whose keys must not be redacted.

  // --- Redactable via the zip+XML writer (redaction doc §5.2) -------------
  OoxmlWord,        ///< docx, docm, dotx, dotm
  OoxmlExcel,       ///< xlsx, xlsm, xltx, xltm
  OoxmlPowerPoint,  ///< pptx, pptm, potx, ppsx
  OdfText,          ///< odt, ott
  OdfSpreadsheet,   ///< ods, ots
  OdfPresentation,  ///< odp, otp
  OdfGraphics,      ///< odg
  Epub,             ///< epub: a zip of XHTML, same writer.

  // --- Redactable by painting pixels (redaction doc §5.3) -----------------
  RasterPng,
  RasterBmp,
  RasterTiff,

  // --- Identified but on the block list (redaction doc §3.5) --------------
  OoxmlBinary,  ///< xlsb. Binary worksheet parts: no text nodes to edit.
  Pdf,          ///< Blocked: bytes are not characters, and glyph geometry leaks.
  Jpeg,         ///< Blocked: lossy, so masking changes every pixel outside the mask.
  Gif,
  WebP,         ///< Blocked pending a VP8L-vs-VP8 chunk-type check.
  Svg,          ///< Blocked: text can be a font-path outline, unfixable by string match.
  Rtf,          ///< Blocked: control-word structured, \u escapes, \bin runs.
  OleCompound,  ///< doc, xls, ppt, msg, and encrypted OOXML. CFB; no permissive writer.
  Sqlite,
  Parquet,

  // --- Generic archives: is_container is true only for these --------------
  ArchiveZip,
  ArchiveTar,
  ArchiveGzip,
  ArchiveBzip2,
  ArchiveXz,
  Archive7z,
  ArchiveRar,

  kCount  ///< Past-the-end sentinel. Not a format.
};
```

- [ ] **Step 4: Write `Text-extraction/libte-detect/src/format_table.h`**

```cpp
// Format -> {mime, canonical extension, is_container}. Internal; not installed.
#ifndef TE_DETECT_FORMAT_TABLE_H
#define TE_DETECT_FORMAT_TABLE_H

#include <te/detect.h>

#include <string_view>

namespace te::detect::internal {

struct FormatInfo {
  std::string_view mime;
  std::string_view extension;  ///< Canonical; empty only for Unknown.
  bool             is_container;
};

/// Total function: every Format has a row. An out-of-range value yields the
/// Unknown row rather than reading past the table.
const FormatInfo& info_of(Format f) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_FORMAT_TABLE_H
```

- [ ] **Step 5: Write `Text-extraction/libte-detect/src/format_table.cpp`**

The designated-initialiser form is what makes the `static_assert` on size meaningful: rows are positional, so a missing row shifts every later format onto the wrong MIME type. The assert catches that at compile time.

```cpp
#include "format_table.h"

#include <cstddef>

namespace te::detect::internal {
namespace {

// Indexed by Format. Order MUST match the enum exactly; the static_assert below
// catches a missing row, and FormatTable.CanonicalExtensionsAreUnique catches a
// copy-paste of the wrong one.
constexpr FormatInfo kTable[] = {
    /* Unknown        */ {"application/octet-stream", "", false},
    /* Binary         */ {"application/octet-stream", "bin", false},

    /* PlainText      */ {"text/plain", "txt", false},
    /* Markup         */ {"text/xml", "xml", false},

    /* Json           */ {"application/json", "json", false},
    /* JsonLines      */ {"application/x-ndjson", "jsonl", false},
    /* Notebook       */ {"application/x-ipynb+json", "ipynb", false},

    /* OoxmlWord      */
    {"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx", false},
    /* OoxmlExcel     */
    {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx", false},
    /* OoxmlPowerPoint*/
    {"application/vnd.openxmlformats-officedocument.presentationml.presentation", "pptx", false},
    /* OdfText        */ {"application/vnd.oasis.opendocument.text", "odt", false},
    /* OdfSpreadsheet */ {"application/vnd.oasis.opendocument.spreadsheet", "ods", false},
    /* OdfPresentation*/ {"application/vnd.oasis.opendocument.presentation", "odp", false},
    /* OdfGraphics    */ {"application/vnd.oasis.opendocument.graphics", "odg", false},
    /* Epub           */ {"application/epub+zip", "epub", false},

    /* RasterPng      */ {"image/png", "png", false},
    /* RasterBmp      */ {"image/bmp", "bmp", false},
    /* RasterTiff     */ {"image/tiff", "tiff", false},

    /* OoxmlBinary    */ {"application/vnd.ms-excel.sheet.binary.macroenabled.12", "xlsb", false},
    /* Pdf            */ {"application/pdf", "pdf", false},
    /* Jpeg           */ {"image/jpeg", "jpg", false},
    /* Gif            */ {"image/gif", "gif", false},
    /* WebP           */ {"image/webp", "webp", false},
    /* Svg            */ {"image/svg+xml", "svg", false},
    /* Rtf            */ {"application/rtf", "rtf", false},
    /* OleCompound    */ {"application/x-ole-storage", "doc", false},
    /* Sqlite         */ {"application/vnd.sqlite3", "sqlite", false},
    /* Parquet        */ {"application/vnd.apache.parquet", "parquet", false},

    /* ArchiveZip     */ {"application/zip", "zip", true},
    /* ArchiveTar     */ {"application/x-tar", "tar", true},
    /* ArchiveGzip    */ {"application/gzip", "gz", true},
    /* ArchiveBzip2   */ {"application/x-bzip2", "bz2", true},
    /* ArchiveXz      */ {"application/x-xz", "xz", true},
    /* Archive7z      */ {"application/x-7z-compressed", "7z", true},
    /* ArchiveRar     */ {"application/vnd.rar", "rar", true},
};

static_assert(std::size(kTable) == static_cast<std::size_t>(Format::kCount),
              "kTable has one row per Format, in enum order. A row was added to "
              "the enum without a matching row here, or vice versa.");

}  // namespace

const FormatInfo& info_of(Format f) noexcept {
  const auto i = static_cast<std::size_t>(f);
  if (i >= std::size(kTable)) {
    return kTable[static_cast<std::size_t>(Format::Unknown)];
  }
  return kTable[i];
}

}  // namespace te::detect::internal
```

- [ ] **Step 6: Add the source to CMake and run the format-table test**

In `Text-extraction/libte-detect/CMakeLists.txt`, change the `add_library` source list to:

```cmake
add_library(libte_detect STATIC
  src/format_table.cpp
  src/identify.cpp)
```

and the test source list to:

```cmake
  add_executable(te_detect_tests
    test/test_format_table.cpp
    test/test_identify.cpp)
```

Then:

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R FormatTable
```

Expected: 6 FormatTable tests pass.

- [ ] **Step 7: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect Text-extraction/CMakeLists.txt
git commit -m "$(cat <<'EOF'
feat(te-detect): add the Format vocabulary and its metadata table

Format names structure (how to redact), not type (what to report): the ~28
source-code extensions in redaction doc §3.2 are all redacted identically, so
they share Format::PlainText while the extension table keeps their MIME types
distinct.

Two deliberate refinements to architecture doc §10.2, to be folded back into the
docs:

  * Verdict gains a Format field. The spec's mime/extension-only struct would
    force libte-redact to string-compare MIME types, where a typo silently
    routes a docx to the raw-byte writer. An enum makes that a compile error.

  * Standalone xml/html/xhtml become Format::Markup rather than PlainText.
    Redaction doc §3.2 calls them byte-replaceable while §2.3 requires matching
    decoded text; both cannot hold, since a needle containing "&" appears in the
    file as "&amp;". Markup routes them to the entity-aware writer. The raw-byte
    path would miss those needles, and a missed needle on the REDACT path is a
    leak.

is_container is true only for generic archives. OOXML/ODF/EPUB are zips
structurally but documents semantically: pfextractd extracts them, S0 does not
unpack them.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 3: The extension table and filename-hint parsing

Delivers the extension→`{Format, mime}` mapping covering redaction doc §3.2's confident set plus §3.5's block list, and the non-allocating filename parser that feeds it. This is the only place `filename_hint` is interpreted.

**Files:**
- Create: `Text-extraction/libte-detect/src/extension_table.h`
- Create: `Text-extraction/libte-detect/src/extension_table.cpp`
- Modify: `Text-extraction/libte-detect/CMakeLists.txt` (add source + test)
- Create: `Text-extraction/libte-detect/test/test_extension_table.cpp`

**Interfaces:**
- Consumes: `te::detect::Format` and `te::detect::internal::info_of` from Task 2.
- Produces:
  - `constexpr std::size_t te::detect::internal::kMaxExtensionLen = 16;`
  - `struct te::detect::internal::ExtensionEntry { std::string_view extension; std::string_view mime; Format format; };`
  - `const ExtensionEntry* te::detect::internal::lookup_extension(std::string_view lowercase_ext) noexcept` — binary search; returns `nullptr` when absent or when `lowercase_ext` is empty.
  - `std::string_view te::detect::internal::extension_from_hint(std::string_view hint, char (&scratch)[kMaxExtensionLen]) noexcept` — extracts the final dot-separated component of a filename or a bare extension, lowercases ASCII into `scratch`, and returns a view into `scratch`. Returns `{}` when there is no extension, when it is empty, or when it exceeds `kMaxExtensionLen`.

Why the scratch buffer rather than returning a `std::string`: `identify` allocates nothing, and lowercasing needs somewhere to put the result. The caller owns a stack array; the reference-to-array parameter makes the size a compile-time fact so the function cannot be handed a buffer that is too small.

- [ ] **Step 1: Write the failing test `Text-extraction/libte-detect/test/test_extension_table.cpp`**

```cpp
#include "extension_table.h"

#include "format_table.h"

#include <gtest/gtest.h>

#include <cstring>
#include <set>
#include <string>
#include <string_view>

namespace {

using te::detect::Format;
using te::detect::internal::ExtensionEntry;
using te::detect::internal::extension_from_hint;
using te::detect::internal::kMaxExtensionLen;
using te::detect::internal::lookup_extension;

// --- lookup_extension ----------------------------------------------------

TEST(ExtensionTable, ResolvesTheConfidentSetFromRedactionDoc32) {
  struct Case { std::string_view ext; Format want; };
  // Every extension redaction doc §3.2 lists as confident, with the structural
  // Format it must map to. A regression here silently changes which writer runs.
  constexpr Case kCases[] = {
      // Plain and structured text (~20)
      {"txt", Format::PlainText},   {"md", Format::PlainText},
      {"markdown", Format::PlainText}, {"csv", Format::PlainText},
      {"tsv", Format::PlainText},   {"yaml", Format::PlainText},
      {"yml", Format::PlainText},   {"toml", Format::PlainText},
      {"ini", Format::PlainText},   {"cfg", Format::PlainText},
      {"log", Format::PlainText},   {"rst", Format::PlainText},
      {"adoc", Format::PlainText},  {"tex", Format::PlainText},
      // Markup is entity-aware, not raw-byte: see the Task 2 refinement.
      {"xml", Format::Markup},      {"html", Format::Markup},
      {"htm", Format::Markup},      {"xhtml", Format::Markup},
      // JSON family
      {"json", Format::Json},       {"jsonl", Format::JsonLines},
      {"ndjson", Format::JsonLines},{"ipynb", Format::Notebook},
      // Source code (~28) — all one Format, distinct MIME types
      {"py", Format::PlainText},    {"pyi", Format::PlainText},
      {"js", Format::PlainText},    {"mjs", Format::PlainText},
      {"cjs", Format::PlainText},   {"ts", Format::PlainText},
      {"tsx", Format::PlainText},   {"jsx", Format::PlainText},
      {"java", Format::PlainText},  {"c", Format::PlainText},
      {"h", Format::PlainText},     {"cpp", Format::PlainText},
      {"cc", Format::PlainText},    {"hpp", Format::PlainText},
      {"cs", Format::PlainText},    {"go", Format::PlainText},
      {"rs", Format::PlainText},    {"rb", Format::PlainText},
      {"php", Format::PlainText},   {"swift", Format::PlainText},
      {"kt", Format::PlainText},    {"kts", Format::PlainText},
      {"scala", Format::PlainText}, {"sh", Format::PlainText},
      {"bash", Format::PlainText},  {"sql", Format::PlainText},
      {"pl", Format::PlainText},    {"lua", Format::PlainText},
      {"r", Format::PlainText},
      // OOXML (12) — one Format per application, extension keeps the variant
      {"docx", Format::OoxmlWord},  {"docm", Format::OoxmlWord},
      {"dotx", Format::OoxmlWord},  {"dotm", Format::OoxmlWord},
      {"xlsx", Format::OoxmlExcel}, {"xlsm", Format::OoxmlExcel},
      {"xltx", Format::OoxmlExcel}, {"xltm", Format::OoxmlExcel},
      {"pptx", Format::OoxmlPowerPoint}, {"pptm", Format::OoxmlPowerPoint},
      {"potx", Format::OoxmlPowerPoint}, {"ppsx", Format::OoxmlPowerPoint},
      // OpenDocument (7)
      {"odt", Format::OdfText},     {"ott", Format::OdfText},
      {"ods", Format::OdfSpreadsheet}, {"ots", Format::OdfSpreadsheet},
      {"odp", Format::OdfPresentation}, {"otp", Format::OdfPresentation},
      {"odg", Format::OdfGraphics},
      // EPUB
      {"epub", Format::Epub},
      // Lossless raster (4)
      {"png", Format::RasterPng},   {"bmp", Format::RasterBmp},
      {"tiff", Format::RasterTiff}, {"tif", Format::RasterTiff},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.ext);
    const ExtensionEntry* e = lookup_extension(c.ext);
    ASSERT_NE(e, nullptr) << "confident-set extension missing from the table";
    EXPECT_EQ(e->format, c.want);
    EXPECT_FALSE(e->mime.empty());
  }
}

TEST(ExtensionTable, ResolvesTheBlockListFromRedactionDoc35) {
  struct Case { std::string_view ext; Format want; };
  constexpr Case kCases[] = {
      {"pdf", Format::Pdf},         {"jpg", Format::Jpeg},
      {"jpeg", Format::Jpeg},       {"gif", Format::Gif},
      {"webp", Format::WebP},       {"svg", Format::Svg},
      {"rtf", Format::Rtf},         {"xlsb", Format::OoxmlBinary},
      {"doc", Format::OleCompound}, {"xls", Format::OleCompound},
      {"ppt", Format::OleCompound}, {"msg", Format::OleCompound},
      {"zip", Format::ArchiveZip},  {"tar", Format::ArchiveTar},
      {"gz", Format::ArchiveGzip},  {"bz2", Format::ArchiveBzip2},
      {"xz", Format::ArchiveXz},    {"7z", Format::Archive7z},
      {"rar", Format::ArchiveRar},  {"sqlite", Format::Sqlite},
      {"parquet", Format::Parquet},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.ext);
    const ExtensionEntry* e = lookup_extension(c.ext);
    ASSERT_NE(e, nullptr) << "block-list extension missing from the table";
    EXPECT_EQ(e->format, c.want);
  }
}

TEST(ExtensionTable, UnknownAndDegenerateInputsReturnNull) {
  EXPECT_EQ(lookup_extension("nosuchext"), nullptr);
  EXPECT_EQ(lookup_extension(""), nullptr);
  EXPECT_EQ(lookup_extension("z"), nullptr);
  // Case is the caller's responsibility; the table is lowercase-only and must
  // not accidentally match, or the binary search invariant is broken.
  EXPECT_EQ(lookup_extension("PNG"), nullptr);
  // A value one past a real entry must not match it.
  EXPECT_EQ(lookup_extension("pngg"), nullptr);
  EXPECT_EQ(lookup_extension("pn"), nullptr);
}

TEST(ExtensionTable, EntriesAreUniqueAndConsistent) {
  std::set<std::string_view> seen;
  for (const ExtensionEntry& e : te::detect::internal::all_extensions()) {
    SCOPED_TRACE(e.extension);
    EXPECT_TRUE(seen.insert(e.extension).second) << "duplicate extension";
    EXPECT_FALSE(e.extension.empty());
    EXPECT_LE(e.extension.size(), kMaxExtensionLen);
    EXPECT_FALSE(e.mime.empty());
    EXPECT_NE(e.format, Format::Unknown) << "an entry that resolves to Unknown is dead weight";
    EXPECT_LT(static_cast<std::uint16_t>(e.format),
              static_cast<std::uint16_t>(Format::kCount));
    // Lowercase ASCII only, no leading dot.
    for (const char ch : e.extension) {
      EXPECT_TRUE((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))
          << "extension must be lowercase alphanumeric: " << e.extension;
    }
    EXPECT_EQ(e.mime.data()[e.mime.size()], '\0') << "mime must be static and NUL-terminated";
  }
  EXPECT_GT(seen.size(), 90u) << "the table should cover §3.2 plus §3.5";
}

// Every entry must be reachable through the binary search. This catches an
// unsorted table, which would otherwise fail only for specific lookups.
TEST(ExtensionTable, EveryEntryIsReachableByLookup) {
  for (const ExtensionEntry& e : te::detect::internal::all_extensions()) {
    SCOPED_TRACE(e.extension);
    const ExtensionEntry* found = lookup_extension(e.extension);
    ASSERT_NE(found, nullptr) << "unreachable entry implies an unsorted table";
    EXPECT_EQ(found->format, e.format);
    EXPECT_EQ(found->extension, e.extension);
  }
}

// --- extension_from_hint -------------------------------------------------

TEST(ExtensionFromHint, AcceptsBareExtensionDottedAndFullPaths) {
  struct Case { std::string_view hint; std::string_view want; };
  constexpr Case kCases[] = {
      {"png", "png"},
      {".png", "png"},
      {"report.docx", "docx"},
      {"/home/user/My Report.DOCX", "docx"},       // lowercased
      {"C:\\Users\\me\\book.EPUB", "epub"},        // Windows separator
      {"archive.tar.gz", "gz"},                    // last component only
      {"UPPER.TXT", "txt"},
      {"a.b.c.d.json", "json"},
      // Dotless, and not a path: shape-identical to the bare "png" above, so
      // the parser cannot tell them apart and must not try. Discrimination is
      // the table's job — "readme" is simply not in it, so lookup_extension
      // returns nullptr and the hint is ignored. Rejecting dotless input here
      // would also reject a legitimate bare "png".
      {"README", "readme"},
      {".hidden", "hidden"},  // same reasoning; ".png" must still work
      {"track.mp3", "mp3"},   // digits are valid extension characters
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.hint);
    char scratch[kMaxExtensionLen] = {};
    EXPECT_EQ(extension_from_hint(c.hint, scratch), c.want);
  }
}

TEST(ExtensionFromHint, RejectsInputWithNoUsableExtension) {
  struct Case { std::string_view hint; const char* why; };
  const Case kCases[] = {
      {"", "empty hint"},
      {"noext.", "trailing dot, empty extension"},
      {".", "just a dot"},
      {"dir.d/file", "the dot is in a directory component, not the filename"},
      {"dir.d\\file", "same, Windows separator"},
      {"f.thisextensioniswaytoolongtofit", "exceeds kMaxExtensionLen"},
      {"f.a b", "space is not a valid extension character"},
      {"f.a/b", "separator inside the candidate"},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(::testing::Message() << c.hint << " (" << c.why << ")");
    char scratch[kMaxExtensionLen] = {};
    EXPECT_TRUE(extension_from_hint(c.hint, scratch).empty());
  }
}

TEST(ExtensionFromHint, ResultViewPointsIntoTheCallersScratch) {
  char scratch[kMaxExtensionLen] = {};
  const std::string_view got = extension_from_hint("a.docx", scratch);
  ASSERT_EQ(got, "docx");
  EXPECT_EQ(got.data(), static_cast<const char*>(scratch))
      << "the view must alias the caller's buffer, never a temporary or the hint";
}

TEST(ExtensionFromHint, ExtensionExactlyAtTheLengthLimitIsAccepted) {
  const std::string ext(kMaxExtensionLen, 'a');
  const std::string hint = "f." + ext;
  char scratch[kMaxExtensionLen] = {};
  EXPECT_EQ(extension_from_hint(hint, scratch), ext);
}

TEST(ExtensionFromHint, IsNoexcept) {
  char scratch[kMaxExtensionLen] = {};
  static_assert(noexcept(extension_from_hint("a.txt", scratch)));
}

}  // namespace
```

- [ ] **Step 2: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" 2>&1 | head -20
```

Expected: FAIL with `extension_table.h: No such file or directory`.

- [ ] **Step 3: Write `Text-extraction/libte-detect/src/extension_table.h`**

```cpp
// extension -> {Format, mime}. Internal; not installed.
//
// The table is the fine-grained half of the type system: Format says how to
// redact, this table says what the file is. Sorted by extension and searched
// with std::lower_bound, asserted sorted at compile time.
#ifndef TE_DETECT_EXTENSION_TABLE_H
#define TE_DETECT_EXTENSION_TABLE_H

#include <te/detect.h>

#include <cstddef>
#include <span>
#include <string_view>

namespace te::detect::internal {

/// Longest extension the library will consider. The longest real entry is
/// "markdown" (8); the headroom is for future entries, not for arbitrary input.
inline constexpr std::size_t kMaxExtensionLen = 16;

struct ExtensionEntry {
  std::string_view extension;  ///< Lowercase, no leading dot.
  std::string_view mime;       ///< Static, NUL-terminated.
  Format           format;
};

/// Binary search. `lowercase_ext` must already be lowercase and dot-free;
/// use extension_from_hint() to produce it. Returns nullptr when absent.
const ExtensionEntry* lookup_extension(std::string_view lowercase_ext) noexcept;

/// The whole table, for invariant tests. Not part of the public surface.
std::span<const ExtensionEntry> all_extensions() noexcept;

/// Extract the final dot-separated component of `hint` — which may be a bare
/// extension, a ".ext", a filename, or a full path with either separator — and
/// lowercase it into `scratch`.
///
/// Returns a view into `scratch`, or {} when there is no usable extension:
/// no dot, an empty or over-long candidate, a dot that belongs to a directory
/// component, a dotfile such as ".gitignore", or a non-alphanumeric character
/// in the candidate.
///
/// Allocates nothing. The array-reference parameter makes the buffer size a
/// compile-time fact, so the function cannot be handed a short buffer.
std::string_view extension_from_hint(std::string_view hint,
                                     char (&scratch)[kMaxExtensionLen]) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_EXTENSION_TABLE_H
```

- [ ] **Step 4: Write `Text-extraction/libte-detect/src/extension_table.cpp`**

```cpp
#include "extension_table.h"

#include <algorithm>
#include <cstddef>

namespace te::detect::internal {
namespace {

// Sorted by extension. The static_assert below enforces it; without sorting,
// lower_bound silently fails to find entries that are present.
constexpr ExtensionEntry kExtensions[] = {
    {"7z",       "application/x-7z-compressed",                 Format::Archive7z},
    {"adoc",     "text/asciidoc",                               Format::PlainText},
    {"bash",     "text/x-shellscript",                          Format::PlainText},
    {"bmp",      "image/bmp",                                   Format::RasterBmp},
    {"bz2",      "application/x-bzip2",                         Format::ArchiveBzip2},
    {"c",        "text/x-c",                                    Format::PlainText},
    {"cc",       "text/x-c++",                                  Format::PlainText},
    {"cfg",      "text/plain",                                  Format::PlainText},
    {"cjs",      "text/javascript",                             Format::PlainText},
    {"cpp",      "text/x-c++",                                  Format::PlainText},
    {"cs",       "text/x-csharp",                               Format::PlainText},
    {"csv",      "text/csv",                                    Format::PlainText},
    {"db",       "application/vnd.sqlite3",                     Format::Sqlite},
    {"doc",      "application/msword",                          Format::OleCompound},
    {"docm",     "application/vnd.ms-word.document.macroenabled.12",   Format::OoxmlWord},
    {"docx",     "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                                                Format::OoxmlWord},
    {"dotm",     "application/vnd.ms-word.template.macroenabled.12",   Format::OoxmlWord},
    {"dotx",     "application/vnd.openxmlformats-officedocument.wordprocessingml.template",
                                                                Format::OoxmlWord},
    {"epub",     "application/epub+zip",                        Format::Epub},
    {"gif",      "image/gif",                                   Format::Gif},
    {"go",       "text/x-go",                                   Format::PlainText},
    {"gz",       "application/gzip",                            Format::ArchiveGzip},
    {"h",        "text/x-c",                                    Format::PlainText},
    {"hpp",      "text/x-c++",                                  Format::PlainText},
    {"htm",      "text/html",                                   Format::Markup},
    {"html",     "text/html",                                   Format::Markup},
    {"ini",      "text/plain",                                  Format::PlainText},
    {"ipynb",    "application/x-ipynb+json",                    Format::Notebook},
    {"java",     "text/x-java",                                 Format::PlainText},
    {"jpeg",     "image/jpeg",                                  Format::Jpeg},
    {"jpg",      "image/jpeg",                                  Format::Jpeg},
    {"js",       "text/javascript",                             Format::PlainText},
    {"json",     "application/json",                            Format::Json},
    {"jsonl",    "application/x-ndjson",                        Format::JsonLines},
    {"jsx",      "text/jsx",                                    Format::PlainText},
    {"kt",       "text/x-kotlin",                               Format::PlainText},
    {"kts",      "text/x-kotlin",                               Format::PlainText},
    {"log",      "text/plain",                                  Format::PlainText},
    {"lua",      "text/x-lua",                                  Format::PlainText},
    {"markdown", "text/markdown",                               Format::PlainText},
    {"md",       "text/markdown",                               Format::PlainText},
    {"mjs",      "text/javascript",                             Format::PlainText},
    {"msg",      "application/vnd.ms-outlook",                  Format::OleCompound},
    {"ndjson",   "application/x-ndjson",                        Format::JsonLines},
    {"odg",      "application/vnd.oasis.opendocument.graphics", Format::OdfGraphics},
    {"odp",      "application/vnd.oasis.opendocument.presentation", Format::OdfPresentation},
    {"ods",      "application/vnd.oasis.opendocument.spreadsheet",  Format::OdfSpreadsheet},
    {"odt",      "application/vnd.oasis.opendocument.text",     Format::OdfText},
    {"otp",      "application/vnd.oasis.opendocument.presentation-template",
                                                                Format::OdfPresentation},
    {"ots",      "application/vnd.oasis.opendocument.spreadsheet-template",
                                                                Format::OdfSpreadsheet},
    {"ott",      "application/vnd.oasis.opendocument.text-template", Format::OdfText},
    {"parquet",  "application/vnd.apache.parquet",              Format::Parquet},
    {"pdf",      "application/pdf",                             Format::Pdf},
    {"php",      "text/x-php",                                  Format::PlainText},
    {"pl",       "text/x-perl",                                 Format::PlainText},
    {"png",      "image/png",                                   Format::RasterPng},
    {"potx",     "application/vnd.openxmlformats-officedocument.presentationml.template",
                                                                Format::OoxmlPowerPoint},
    {"ppsx",     "application/vnd.openxmlformats-officedocument.presentationml.slideshow",
                                                                Format::OoxmlPowerPoint},
    {"ppt",      "application/vnd.ms-powerpoint",               Format::OleCompound},
    {"pptm",     "application/vnd.ms-powerpoint.presentation.macroenabled.12",
                                                                Format::OoxmlPowerPoint},
    {"pptx",     "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                                                                Format::OoxmlPowerPoint},
    {"py",       "text/x-python",                               Format::PlainText},
    {"pyi",      "text/x-python",                               Format::PlainText},
    {"r",        "text/x-r",                                    Format::PlainText},
    {"rar",      "application/vnd.rar",                         Format::ArchiveRar},
    {"rb",       "text/x-ruby",                                 Format::PlainText},
    {"rs",       "text/x-rust",                                 Format::PlainText},
    {"rst",      "text/x-rst",                                  Format::PlainText},
    {"rtf",      "application/rtf",                             Format::Rtf},
    {"scala",    "text/x-scala",                                Format::PlainText},
    {"sh",       "text/x-shellscript",                          Format::PlainText},
    {"sql",      "text/x-sql",                                  Format::PlainText},
    {"sqlite",   "application/vnd.sqlite3",                     Format::Sqlite},
    {"svg",      "image/svg+xml",                               Format::Svg},
    {"swift",    "text/x-swift",                                Format::PlainText},
    {"tar",      "application/x-tar",                           Format::ArchiveTar},
    {"tex",      "text/x-tex",                                  Format::PlainText},
    {"tif",      "image/tiff",                                  Format::RasterTiff},
    {"tiff",     "image/tiff",                                  Format::RasterTiff},
    {"toml",     "application/toml",                            Format::PlainText},
    {"ts",       "text/x-typescript",                           Format::PlainText},
    {"tsv",      "text/tab-separated-values",                   Format::PlainText},
    {"tsx",      "text/x-typescript",                           Format::PlainText},
    {"txt",      "text/plain",                                  Format::PlainText},
    {"webp",     "image/webp",                                  Format::WebP},
    {"xhtml",    "application/xhtml+xml",                       Format::Markup},
    {"xls",      "application/vnd.ms-excel",                    Format::OleCompound},
    {"xlsb",     "application/vnd.ms-excel.sheet.binary.macroenabled.12", Format::OoxmlBinary},
    {"xlsm",     "application/vnd.ms-excel.sheet.macroenabled.12",        Format::OoxmlExcel},
    {"xlsx",     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                                                Format::OoxmlExcel},
    {"xltm",     "application/vnd.ms-excel.template.macroenabled.12",     Format::OoxmlExcel},
    {"xltx",     "application/vnd.openxmlformats-officedocument.spreadsheetml.template",
                                                                Format::OoxmlExcel},
    {"xml",      "text/xml",                                    Format::Markup},
    {"xz",       "application/x-xz",                            Format::ArchiveXz},
    {"yaml",     "application/yaml",                            Format::PlainText},
    {"yml",      "application/yaml",                            Format::PlainText},
    {"zip",      "application/zip",                             Format::ArchiveZip},
};

constexpr bool table_is_sorted() noexcept {
  for (std::size_t i = 1; i < std::size(kExtensions); ++i) {
    if (!(kExtensions[i - 1].extension < kExtensions[i].extension)) {
      return false;
    }
  }
  return true;
}
static_assert(table_is_sorted(),
              "kExtensions must be sorted by extension with no duplicates: "
              "lookup_extension uses std::lower_bound, which silently misses "
              "entries in an unsorted table.");

constexpr bool all_entries_fit() noexcept {
  for (const ExtensionEntry& e : kExtensions) {
    if (e.extension.empty() || e.extension.size() > kMaxExtensionLen) return false;
  }
  return true;
}
static_assert(all_entries_fit(),
              "every extension must be non-empty and fit kMaxExtensionLen, or "
              "extension_from_hint can never produce it.");

}  // namespace

const ExtensionEntry* lookup_extension(std::string_view lowercase_ext) noexcept {
  if (lowercase_ext.empty() || lowercase_ext.size() > kMaxExtensionLen) {
    return nullptr;
  }
  const auto* const first = std::begin(kExtensions);
  const auto* const last = std::end(kExtensions);
  const auto* it = std::lower_bound(
      first, last, lowercase_ext,
      [](const ExtensionEntry& e, std::string_view k) noexcept {
        return e.extension < k;
      });
  if (it == last || it->extension != lowercase_ext) {
    return nullptr;
  }
  return it;
}

std::span<const ExtensionEntry> all_extensions() noexcept { return kExtensions; }

std::string_view extension_from_hint(std::string_view hint,
                                     char (&scratch)[kMaxExtensionLen]) noexcept {
  // Trim to the filename component first, so "dir.d/file" has no extension.
  const std::size_t slash = hint.find_last_of("/\\");
  const bool had_separator = slash != std::string_view::npos;
  if (had_separator) {
    hint.remove_prefix(slash + 1);
  }
  const std::size_t dot = hint.find_last_of('.');
  std::string_view candidate;
  if (dot == std::string_view::npos) {
    // No dot. A bare "png" is a legitimate extension, so accept it — but only
    // when the input was not a path. "dir.d/file" already lost its only dot to
    // the directory component, and calling its basename an extension would let
    // a directory name decide the type of the file inside it.
    if (had_separator) {
      return {};
    }
    candidate = hint;
  } else if (dot == 0) {
    // ".png" is a bare dotted extension; ".gitignore" is a dotfile. They are
    // indistinguishable by shape, so accept the candidate and let the table
    // decide — "gitignore" is simply not in it.
    candidate = hint.substr(1);
  } else {
    candidate = hint.substr(dot + 1);
  }

  if (candidate.empty() || candidate.size() > kMaxExtensionLen) {
    return {};
  }
  for (std::size_t i = 0; i < candidate.size(); ++i) {
    const char ch = candidate[i];
    if (ch >= 'A' && ch <= 'Z') {
      scratch[i] = static_cast<char>(ch - 'A' + 'a');
    } else if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
      scratch[i] = ch;
    } else {
      // Anything else — space, separator, punctuation, any non-ASCII byte — is
      // not an extension. Reject rather than sanitise: a mangled hint that
      // happens to match a table entry would be a silent misidentification.
      return {};
    }
  }
  return std::string_view(scratch, candidate.size());
}

}  // namespace te::detect::internal
```

- [ ] **Step 5: Add the source to CMake**

In `Text-extraction/libte-detect/CMakeLists.txt`:

```cmake
add_library(libte_detect STATIC
  src/extension_table.cpp
  src/format_table.cpp
  src/identify.cpp)
```

```cmake
  add_executable(te_detect_tests
    test/test_extension_table.cpp
    test/test_format_table.cpp
    test/test_identify.cpp)
```

- [ ] **Step 6: Run the tests**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && \
  ctest --test-dir build --output-on-failure -R 'ExtensionTable|ExtensionFromHint'
```

Expected: all 9 tests pass. `ExtensionTable.EntriesAreUniqueAndConsistent` reporting a count under 90 means confident-set entries are missing.

The dotless and dotfile cases (`README`, `.hidden`) belong in the **accept** list, and the code and tests above already reflect that. A first draft of this task put them in the reject list, which contradicted its own parser: neither is distinguishable by shape from a legitimate bare `png` or `.png`, so a parser that rejects them rejects those too. Discrimination is the table's job — `readme` and `hidden` are simply not in it, so `lookup_extension` returns `nullptr` and the hint is ignored. `dir.d/file` is the genuinely different case and stays rejected: it is a path whose only dot is in a directory component, so the `had_separator` guard refuses it rather than letting a directory name decide the type of the file inside it.

Branch coverage note: `lookup_extension`'s over-length guard and its `it == last` arm are reachable **only** by calling `lookup_extension` directly — the parser rejects over-length input before it can reach the lookup, and existing absent-extension cases land between rows rather than past the last one. Test both directly, and include an extension containing ASCII digits, or branch coverage lands near 84% while line coverage still reads 100%.

- [ ] **Step 7: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
feat(te-detect): add the extension table and filename-hint parsing

Covers redaction doc §3.2's confident set and §3.5's block list: 99 extensions
mapped to a structural Format and a specific MIME type. Sorted and searched with
lower_bound, with the sort order enforced by a constexpr static_assert rather
than by convention -- an unsorted table makes lookup silently miss entries that
are present.

extension_from_hint allocates nothing: it lowercases into a caller-owned stack
buffer passed by array reference, so the size is a compile-time fact. It rejects
rather than sanitises a candidate containing anything but lowercase alphanumerics,
because a mangled hint that happens to collide with a table entry would be a
silent misidentification.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 4: The bounds-checked byte reader

Delivers the single place in the library where a buffer is indexed. Every ZIP field read in Task 6 goes through it, which is what confines the whole class of out-of-bounds-read defects to one 100-line header with exhaustive tests.

**Files:**
- Create: `Text-extraction/libte-detect/src/reader.h` (header-only; no `.cpp`)
- Modify: `Text-extraction/libte-detect/CMakeLists.txt` (add the test)
- Create: `Text-extraction/libte-detect/test/test_reader.cpp`

**Interfaces:**
- Consumes: nothing.
- Produces, all in namespace `te::detect::internal`:
  - `class Reader` with `explicit Reader(std::span<const std::byte> buf) noexcept`
  - `std::size_t size() const noexcept`
  - `bool has(std::size_t offset, std::size_t count) const noexcept` — overflow-safe range check.
  - `std::uint8_t  u8 (std::size_t offset, bool& ok) const noexcept`
  - `std::uint16_t u16(std::size_t offset, bool& ok) const noexcept` — little-endian.
  - `std::uint32_t u32(std::size_t offset, bool& ok) const noexcept` — little-endian.
  - `std::uint64_t u64(std::size_t offset, bool& ok) const noexcept` — little-endian.
  - `std::span<const std::byte> bytes(std::size_t offset, std::size_t count, bool& ok) const noexcept`
  - `std::string_view chars(std::size_t offset, std::size_t count, bool& ok) const noexcept`
  - `bool matches(std::size_t offset, std::span<const std::byte> pattern) const noexcept`
  - `std::size_t rfind(std::span<const std::byte> pattern, std::size_t search_limit) const noexcept` — reverse scan bounded to the last `search_limit` bytes; returns `kNpos` when absent.
  - `static constexpr std::size_t kNpos = static_cast<std::size_t>(-1);`

### Why the `bool& ok` accumulator instead of `std::optional`

Every ZIP header is a run of a dozen adjacent fields. With `std::optional` each read needs its own check, and the realistic failure is an author who checks eleven of twelve. With a sticky `ok` flag threaded through a whole header and tested once at the end, a forgotten check cannot produce a wrong answer: a failed read returns zero *and* clears `ok`, so the aggregate is only trusted after one test. `ok` is never set back to `true` by a later successful read — that stickiness is the property the tests pin.

Little-endian is hardcoded rather than detected because ZIP is defined little-endian regardless of host byte order (APPNOTE §4.4). Reading byte-by-byte and shifting is correct on both big- and little-endian hosts with no `#ifdef`, which the "no target-specific code" constraint requires.

- [ ] **Step 1: Write the failing test `Text-extraction/libte-detect/test/test_reader.cpp`**

```cpp
#include "reader.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

namespace {

using te::detect::internal::Reader;

std::span<const std::byte> as_bytes(const std::vector<std::uint8_t>& v) noexcept {
  return {reinterpret_cast<const std::byte*>(v.data()), v.size()};
}

const std::vector<std::uint8_t> kBuf = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

TEST(Reader, ReadsLittleEndianRegardlessOfHostByteOrder) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  EXPECT_EQ(r.size(), 8u);
  EXPECT_EQ(r.u8(0, ok), 0x01u);
  EXPECT_EQ(r.u16(0, ok), 0x0201u);
  EXPECT_EQ(r.u32(0, ok), 0x04030201u);
  EXPECT_EQ(r.u64(0, ok), 0x0807060504030201ull);
  EXPECT_EQ(r.u16(6, ok), 0x0807u);
  EXPECT_TRUE(ok) << "every read was in range";
}

TEST(Reader, ReadOnePastTheEndFailsAndReturnsZero) {
  const Reader r(as_bytes(kBuf));
  {
    bool ok = true;
    EXPECT_EQ(r.u8(8, ok), 0u);
    EXPECT_FALSE(ok);
  }
  {
    bool ok = true;
    EXPECT_EQ(r.u16(7, ok), 0u) << "needs 2 bytes at offset 7 of an 8-byte buffer";
    EXPECT_FALSE(ok);
  }
  {
    bool ok = true;
    EXPECT_EQ(r.u32(5, ok), 0u);
    EXPECT_FALSE(ok);
  }
  {
    bool ok = true;
    EXPECT_EQ(r.u64(1, ok), 0u);
    EXPECT_FALSE(ok);
  }
}

// The property the whole design rests on: one failure poisons the aggregate.
TEST(Reader, OkIsStickyAndNeverClearedBackToTrue) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  EXPECT_EQ(r.u8(99, ok), 0u);
  EXPECT_FALSE(ok);
  EXPECT_EQ(r.u8(0, ok), 0x01u) << "a later in-range read still returns its value";
  EXPECT_FALSE(ok) << "but must NOT resurrect ok, or a header with one bad field passes";
  EXPECT_EQ(r.u32(0, ok), 0x04030201u);
  EXPECT_FALSE(ok);
}

TEST(Reader, EmptyBufferFailsEveryRead) {
  const Reader r({});
  EXPECT_EQ(r.size(), 0u);
  EXPECT_FALSE(r.has(0, 1));
  EXPECT_TRUE(r.has(0, 0)) << "a zero-length read at the start is vacuously in range";
  bool ok = true;
  EXPECT_EQ(r.u8(0, ok), 0u);
  EXPECT_FALSE(ok);
}

// offset + count must not wrap. This is the check that a naive
// `offset + count <= size()` gets wrong, and it is directly reachable from a
// hostile ZIP central directory declaring a huge name length.
TEST(Reader, RangeCheckIsImmuneToIntegerOverflow) {
  const Reader r(as_bytes(kBuf));
  constexpr std::size_t kMax = std::numeric_limits<std::size_t>::max();
  EXPECT_FALSE(r.has(kMax, 1));
  EXPECT_FALSE(r.has(1, kMax));
  EXPECT_FALSE(r.has(kMax, kMax));
  EXPECT_FALSE(r.has(kMax - 2, 8));
  bool ok = true;
  EXPECT_TRUE(r.bytes(kMax, 4, ok).empty());
  EXPECT_FALSE(ok);
}

TEST(Reader, HasAcceptsExactlyTheWholeBufferAndRejectsOneMore) {
  const Reader r(as_bytes(kBuf));
  EXPECT_TRUE(r.has(0, 8));
  EXPECT_FALSE(r.has(0, 9));
  EXPECT_TRUE(r.has(8, 0)) << "a zero-length read at the end is in range";
  EXPECT_FALSE(r.has(9, 0)) << "but not past it";
}

TEST(Reader, BytesAndCharsReturnAliasingViewsOfTheRightLength) {
  const std::vector<std::uint8_t> text = {'d', 'o', 'c', 'P', 'r', 'o', 'p', 's'};
  const Reader r(as_bytes(text));
  bool ok = true;
  const std::span<const std::byte> b = r.bytes(0, 3, ok);
  ASSERT_TRUE(ok);
  EXPECT_EQ(b.size(), 3u);
  EXPECT_EQ(b.data(), reinterpret_cast<const std::byte*>(text.data()));
  const std::string_view s = r.chars(3, 5, ok);
  ASSERT_TRUE(ok);
  EXPECT_EQ(s, "Props");
  EXPECT_EQ(s.data(), reinterpret_cast<const char*>(text.data()) + 3);
}

TEST(Reader, CharsOutOfRangeYieldsEmptyAndFails) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  EXPECT_TRUE(r.chars(6, 4, ok).empty());
  EXPECT_FALSE(ok);
}

TEST(Reader, MatchesComparesAPatternWithoutFailingOnShortBuffers) {
  const Reader r(as_bytes(kBuf));
  constexpr std::array<std::uint8_t, 3> pat = {0x03, 0x04, 0x05};
  const std::span<const std::byte> p{reinterpret_cast<const std::byte*>(pat.data()), pat.size()};
  EXPECT_TRUE(r.matches(2, p));
  EXPECT_FALSE(r.matches(3, p));
  EXPECT_FALSE(r.matches(6, p)) << "runs off the end: false, not a read past the buffer";
  EXPECT_FALSE(r.matches(99, p));
  EXPECT_TRUE(r.matches(0, {})) << "an empty pattern matches anywhere in range";
}

TEST(Reader, RfindLocatesTheLastOccurrenceWithinTheSearchLimit) {
  //                      0     1     2     3     4     5     6     7
  const std::vector<std::uint8_t> v = {'P', 'K', 5, 6, 'x', 'P', 'K', 5};
  const Reader r(as_bytes(v));
  const std::array<std::uint8_t, 2> pk = {'P', 'K'};
  const std::span<const std::byte> p{reinterpret_cast<const std::byte*>(pk.data()), pk.size()};
  EXPECT_EQ(r.rfind(p, r.size()), 5u) << "last occurrence wins";
  EXPECT_EQ(r.rfind(p, 2u), Reader::kNpos) << "limit excludes both occurrences";
  EXPECT_EQ(r.rfind(p, 3u), 5u) << "limit of 3 covers offsets 5..7";
}

TEST(Reader, RfindDegenerateCases) {
  const Reader r(as_bytes(kBuf));
  const std::array<std::uint8_t, 2> nope = {0xFE, 0xFF};
  const std::span<const std::byte> p{reinterpret_cast<const std::byte*>(nope.data()), nope.size()};
  EXPECT_EQ(r.rfind(p, r.size()), Reader::kNpos) << "absent pattern";
  EXPECT_EQ(r.rfind({}, r.size()), Reader::kNpos) << "empty pattern is not findable";
  EXPECT_EQ(r.rfind(p, 0u), Reader::kNpos) << "zero limit";
  const Reader empty({});
  EXPECT_EQ(empty.rfind(p, 8u), Reader::kNpos) << "pattern longer than the buffer";
  // A search_limit larger than the buffer must clamp, not read backwards past it.
  EXPECT_EQ(r.rfind(p, std::numeric_limits<std::size_t>::max()), Reader::kNpos);
}

TEST(Reader, EverythingIsNoexceptAndConstexprConstructible) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  static_assert(noexcept(Reader({})));
  static_assert(noexcept(r.size()));
  static_assert(noexcept(r.has(0, 0)));
  static_assert(noexcept(r.u8(0, ok)));
  static_assert(noexcept(r.u16(0, ok)));
  static_assert(noexcept(r.u32(0, ok)));
  static_assert(noexcept(r.u64(0, ok)));
  static_assert(noexcept(r.bytes(0, 0, ok)));
  static_assert(noexcept(r.chars(0, 0, ok)));
  static_assert(noexcept(r.matches(0, {})));
  static_assert(noexcept(r.rfind({}, 0)));
}

}  // namespace
```

- [ ] **Step 2: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" 2>&1 | head -20
```

Expected: FAIL with `reader.h: No such file or directory`.

- [ ] **Step 3: Write `Text-extraction/libte-detect/src/reader.h`**

```cpp
// The one place in libte-detect that indexes a buffer.
//
// Every ZIP field read goes through Reader, which confines out-of-bounds reads
// to this header. Two properties are load-bearing:
//
//   * Range checks are overflow-safe. A hostile central-directory entry can
//     declare a name length of 2^32-1; `offset + count <= size()` wraps and
//     admits it. The check here subtracts instead, so it cannot wrap.
//
//   * `ok` is sticky. A failed read returns zero AND clears `ok`, and no later
//     read ever sets it back to true. A dozen adjacent header fields can
//     therefore be read with one check at the end, and a forgotten check
//     cannot turn a truncated header into a plausible answer.
//
// Integers are little-endian by construction: ZIP is defined little-endian
// (APPNOTE §4.4) irrespective of host byte order, and assembling values from
// individual bytes is correct on either endianness with no conditional code.
#ifndef TE_DETECT_READER_H
#define TE_DETECT_READER_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te::detect::internal {

class Reader {
 public:
  static constexpr std::size_t kNpos = static_cast<std::size_t>(-1);

  explicit constexpr Reader(std::span<const std::byte> buf) noexcept : buf_(buf) {}

  [[nodiscard]] constexpr std::size_t size() const noexcept { return buf_.size(); }

  /// True when [offset, offset+count) lies within the buffer. Overflow-safe.
  [[nodiscard]] constexpr bool has(std::size_t offset, std::size_t count) const noexcept {
    // Written as a subtraction so that neither operand can wrap: offset alone is
    // compared first, then the remaining space is compared against count.
    return offset <= buf_.size() && count <= buf_.size() - offset;
  }

  [[nodiscard]] constexpr std::uint8_t u8(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 1)) { ok = false; return 0; }
    return static_cast<std::uint8_t>(buf_[offset]);
  }

  [[nodiscard]] constexpr std::uint16_t u16(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 2)) { ok = false; return 0; }
    return static_cast<std::uint16_t>(static_cast<unsigned>(raw(offset)) |
                                      (static_cast<unsigned>(raw(offset + 1)) << 8U));
  }

  [[nodiscard]] constexpr std::uint32_t u32(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 4)) { ok = false; return 0; }
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      v |= static_cast<std::uint32_t>(raw(offset + i)) << (8U * i);
    }
    return v;
  }

  [[nodiscard]] constexpr std::uint64_t u64(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 8)) { ok = false; return 0; }
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      v |= static_cast<std::uint64_t>(raw(offset + i)) << (8U * i);
    }
    return v;
  }

  [[nodiscard]] constexpr std::span<const std::byte> bytes(std::size_t offset,
                                                           std::size_t count,
                                                           bool& ok) const noexcept {
    if (!has(offset, count)) { ok = false; return {}; }
    return buf_.subspan(offset, count);
  }

  /// A view of `count` raw bytes as characters. Used for ZIP entry names, which
  /// APPNOTE defines as bytes; no transcoding is performed or implied.
  [[nodiscard]] std::string_view chars(std::size_t offset, std::size_t count,
                                       bool& ok) const noexcept {
    if (!has(offset, count)) { ok = false; return {}; }
    return {reinterpret_cast<const char*>(buf_.data()) + offset, count};
  }

  /// Byte-compare `pattern` at `offset`. Out of range is false, not a failure:
  /// callers use this to test candidates, and a short buffer simply does not match.
  [[nodiscard]] constexpr bool matches(std::size_t offset,
                                       std::span<const std::byte> pattern) const noexcept {
    if (!has(offset, pattern.size())) return false;
    for (std::size_t i = 0; i < pattern.size(); ++i) {
      if (buf_[offset + i] != pattern[i]) return false;
    }
    return true;
  }

  /// Last offset at which `pattern` occurs, searching only the final
  /// `search_limit` bytes of the buffer. kNpos when absent. An empty pattern is
  /// never found, so callers cannot accidentally "locate" a zero-length marker.
  [[nodiscard]] constexpr std::size_t rfind(std::span<const std::byte> pattern,
                                            std::size_t search_limit) const noexcept {
    if (pattern.empty() || pattern.size() > buf_.size() || search_limit == 0) {
      return kNpos;
    }
    // Last offset at which the pattern can still fit.
    const std::size_t highest = buf_.size() - pattern.size();
    // Clamp the window, taking care that buf_.size() - search_limit cannot wrap.
    const std::size_t lowest =
        search_limit >= buf_.size() ? 0 : buf_.size() - search_limit;
    for (std::size_t off = highest + 1; off-- > lowest;) {
      if (matches(off, pattern)) return off;
    }
    return kNpos;
  }

 private:
  [[nodiscard]] constexpr std::uint8_t raw(std::size_t i) const noexcept {
    return static_cast<std::uint8_t>(buf_[i]);
  }

  std::span<const std::byte> buf_;
};

}  // namespace te::detect::internal

#endif  // TE_DETECT_READER_H
```

- [ ] **Step 4: Add the test to CMake and run it**

```cmake
  add_executable(te_detect_tests
    test/test_extension_table.cpp
    test/test_format_table.cpp
    test/test_identify.cpp
    test/test_reader.cpp)
```

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R Reader
```

Expected: 12 Reader tests pass.

One case needs care while implementing: `RfindLocatesTheLastOccurrenceWithinTheSearchLimit` expects `rfind(p, 3)` to be 5. With `size()==8` and `search_limit==3`, `lowest = 5`, `highest = 8-2 = 6`, so the loop tries offsets 6 then 5. Offset 6 is `{'K',5}` — no match; offset 5 is `{'P','K'}` — match. Returns 5. If the implementation computes `lowest` without the clamp, `search_limit=SIZE_MAX` wraps and the loop runs off the bottom, which is what `RfindDegenerateCases` pins.

- [ ] **Step 5: Verify under the sanitizers, which is the point of this task**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build-asan -j"$(nproc)" && ctest --test-dir build-asan --output-on-failure -R Reader
```

Expected: all pass with no ASan or UBSan report. The overflow and one-past-the-end tests are precisely the ones that would trip ASan if `has()` were written as an addition.

- [ ] **Step 6: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
feat(te-detect): add the bounds-checked reader all parsers go through

Reader is the only place in libte-detect that indexes a buffer, so the
out-of-bounds-read class is confined to one header with exhaustive tests rather
than spread across every format parser.

Two load-bearing properties:

  * has() checks range by subtraction, not addition. A hostile ZIP central
    directory can declare a name length of 2^32-1; `offset + count <= size()`
    wraps and admits it. The tests assert the SIZE_MAX cases directly.

  * `ok` is sticky. A failed read returns zero and clears ok, and no later
    successful read resurrects it, so a dozen adjacent header fields need one
    check at the end and a forgotten check cannot yield a plausible answer.

Integers are assembled byte-by-byte as little-endian, which ZIP mandates
(APPNOTE §4.4) and which is correct on either host endianness with no
conditional code -- required by the no-target-specific-code constraint.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 5: Magic-byte signature matching

Delivers content-based identification for every family whose type is decidable from a short prefix. This is the half of detection that outranks the filename hint, so it is what makes "a file renamed `.txt` that is really a PDF resolves to PDF" true.

**Files:**
- Create: `Text-extraction/libte-detect/src/signature.h`
- Create: `Text-extraction/libte-detect/src/signature.cpp`
- Create: `Text-extraction/libte-detect/test/fixtures.h`
- Create: `Text-extraction/libte-detect/test/fixtures.cpp`
- Create: `Text-extraction/libte-detect/test/test_signature.cpp`
- Modify: `Text-extraction/libte-detect/CMakeLists.txt`

**Interfaces:**
- Consumes: `te::detect::Format` (Task 2), `te::detect::internal::Reader` (Task 4).
- Produces:
  - `te::detect::Format te::detect::internal::match_signature(std::span<const std::byte> head) noexcept` — `Format::Unknown` when nothing matches.
  - Test helpers in namespace `te::detect::test`: `std::vector<std::byte> bytes_of(std::initializer_list<int>)`, `std::vector<std::byte> bytes_of(std::string_view)`, `std::span<const std::byte> span_of(const std::vector<std::byte>&)`.

Precedence is table order, most specific first. Two signatures could both match only for a deliberately crafted file; documenting order as the tie-break makes the outcome deterministic rather than dependent on table layout, which is the property `SignatureTable.OrderIsMostSpecificFirst` pins.

- [ ] **Step 1: Write `Text-extraction/libte-detect/test/fixtures.h`**

```cpp
// Byte-buffer builders shared by every suite. Test-only.
#ifndef TE_DETECT_TEST_FIXTURES_H
#define TE_DETECT_TEST_FIXTURES_H

#include <cstddef>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

namespace te::detect::test {

/// bytes_of({0x89, 'P', 'N', 'G'}) — ints are truncated to a byte.
std::vector<std::byte> bytes_of(std::initializer_list<int> vals);

/// bytes_of("%PDF-1.7") — the string's bytes, without a NUL terminator.
std::vector<std::byte> bytes_of(std::string_view s);

/// Concatenate, so a fixture can be built from a signature plus filler.
std::vector<std::byte> concat(std::initializer_list<std::vector<std::byte>> parts);

/// `n` copies of `fill`, for padding a buffer out to an offset.
std::vector<std::byte> repeat(std::byte fill, std::size_t n);

inline std::span<const std::byte> span_of(const std::vector<std::byte>& v) noexcept {
  return {v.data(), v.size()};
}

}  // namespace te::detect::test

#endif  // TE_DETECT_TEST_FIXTURES_H
```

- [ ] **Step 2: Write `Text-extraction/libte-detect/test/fixtures.cpp`**

```cpp
#include "fixtures.h"

namespace te::detect::test {

std::vector<std::byte> bytes_of(std::initializer_list<int> vals) {
  std::vector<std::byte> out;
  out.reserve(vals.size());
  for (const int v : vals) {
    out.push_back(static_cast<std::byte>(static_cast<unsigned char>(v)));
  }
  return out;
}

std::vector<std::byte> bytes_of(std::string_view s) {
  std::vector<std::byte> out;
  out.reserve(s.size());
  for (const char c : s) {
    out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
  }
  return out;
}

std::vector<std::byte> concat(std::initializer_list<std::vector<std::byte>> parts) {
  std::vector<std::byte> out;
  std::size_t total = 0;
  for (const auto& p : parts) total += p.size();
  out.reserve(total);
  for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
  return out;
}

std::vector<std::byte> repeat(std::byte fill, std::size_t n) {
  return std::vector<std::byte>(n, fill);
}

}  // namespace te::detect::test
```

- [ ] **Step 3: Write the failing test `Text-extraction/libte-detect/test/test_signature.cpp`**

```cpp
#include "signature.h"

#include "fixtures.h"

#include <gtest/gtest.h>

#include <string_view>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::internal::match_signature;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;

Format match(const std::vector<std::byte>& v) { return match_signature(span_of(v)); }

TEST(Signature, IdentifiesRasterFamilies) {
  EXPECT_EQ(match(bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})), Format::RasterPng);
  EXPECT_EQ(match(bytes_of({'B', 'M', 0x36, 0x00, 0x00, 0x00})), Format::RasterBmp);
  EXPECT_EQ(match(bytes_of({0x49, 0x49, 0x2A, 0x00})), Format::RasterTiff) << "little-endian TIFF";
  EXPECT_EQ(match(bytes_of({0x4D, 0x4D, 0x00, 0x2A})), Format::RasterTiff) << "big-endian TIFF";
  EXPECT_EQ(match(bytes_of({0xFF, 0xD8, 0xFF, 0xE0})), Format::Jpeg);
  EXPECT_EQ(match(bytes_of("GIF87a")), Format::Gif);
  EXPECT_EQ(match(bytes_of("GIF89a")), Format::Gif);
}

// WebP needs two fragments: "RIFF", four bytes of length, then "WEBP".
TEST(Signature, WebPRequiresBothFragments) {
  EXPECT_EQ(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4}), bytes_of("WEBP")})),
            Format::WebP);
  // RIFF with a different form type is a WAV or AVI, not a WebP.
  EXPECT_NE(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4}), bytes_of("WAVE")})),
            Format::WebP);
  // Truncated before the second fragment must not match on the first alone.
  EXPECT_NE(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4})})), Format::WebP);
}

TEST(Signature, IdentifiesDocumentFamilies) {
  EXPECT_EQ(match(bytes_of("%PDF-1.7")), Format::Pdf);
  EXPECT_EQ(match(bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})),
            Format::OleCompound)
      << "CFB magic from redaction doc §3.3";
  EXPECT_EQ(match(bytes_of("{\\rtf1")), Format::Rtf);
}

TEST(Signature, IdentifiesArchiveFamilies) {
  EXPECT_EQ(match(bytes_of({'P', 'K', 0x03, 0x04})), Format::ArchiveZip)
      << "a local file header: identify() routes this to container discrimination";
  EXPECT_EQ(match(bytes_of({'P', 'K', 0x05, 0x06})), Format::ArchiveZip) << "empty archive";
  EXPECT_EQ(match(bytes_of({'P', 'K', 0x07, 0x08})), Format::ArchiveZip) << "spanned archive";
  EXPECT_EQ(match(bytes_of({0x1F, 0x8B, 0x08})), Format::ArchiveGzip);
  EXPECT_EQ(match(bytes_of("BZh9")), Format::ArchiveBzip2);
  EXPECT_EQ(match(bytes_of({0xFD, '7', 'z', 'X', 'Z', 0x00})), Format::ArchiveXz);
  EXPECT_EQ(match(bytes_of({0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C})), Format::Archive7z);
  EXPECT_EQ(match(bytes_of({'R', 'a', 'r', '!', 0x1A, 0x07, 0x00})), Format::ArchiveRar)
      << "RAR 4";
  EXPECT_EQ(match(bytes_of({'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00})), Format::ArchiveRar)
      << "RAR 5";
}

// tar's magic lives at offset 257, which is the one signature that needs a
// buffer far larger than a few bytes.
TEST(Signature, TarMagicAtOffset257) {
  const auto tar = concat({repeat(std::byte{0}, 257), bytes_of("ustar")});
  EXPECT_EQ(match(tar), Format::ArchiveTar);
  // A buffer that stops before offset 257 must report Unknown, not guess.
  const auto truncated = concat({repeat(std::byte{0}, 200), bytes_of("ustar")});
  EXPECT_EQ(match(truncated), Format::Unknown);
}

TEST(Signature, IdentifiesBinaryDataFormats) {
  EXPECT_EQ(match(bytes_of(std::string_view("SQLite format 3\0", 16))), Format::Sqlite);
  EXPECT_EQ(match(bytes_of("PAR1")), Format::Parquet);
}

TEST(Signature, UnrecognisedAndDegenerateInputYieldUnknown) {
  EXPECT_EQ(match_signature({}), Format::Unknown) << "empty buffer";
  EXPECT_EQ(match(bytes_of("hello, world")), Format::Unknown) << "plain text has no magic";
  EXPECT_EQ(match(bytes_of({0x00})), Format::Unknown) << "one byte, no signature";
  EXPECT_EQ(match(bytes_of({0xAB, 0xCD, 0xEF})), Format::Unknown);
}

// A prefix of a signature must never match. This is the difference between
// "truncated, report what the prefix supports" and "guessed".
TEST(Signature, PrefixOfASignatureDoesNotMatch) {
  EXPECT_EQ(match(bytes_of({0x89, 'P', 'N'})), Format::Unknown) << "3 of PNG's 8 bytes";
  EXPECT_EQ(match(bytes_of("%PD")), Format::Unknown);
  EXPECT_EQ(match(bytes_of({0xD0, 0xCF, 0x11})), Format::Unknown);
  EXPECT_EQ(match(bytes_of({'P', 'K'})), Format::Unknown) << "PK alone is not a zip";
}

// Deterministic tie-breaking. "BM" is only two bytes and is the weakest
// signature in the table, so it must not shadow a longer one.
TEST(Signature, OrderIsMostSpecificFirst) {
  // A PNG whose bytes 0-1 are not "BM" — trivially fine — plus the reverse
  // check that a 2-byte signature never wins over a longer match at offset 0.
  EXPECT_EQ(match(bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})), Format::RasterPng);
  // "BMh9" would match BMP; "BZh9" must still be bzip2, since B-Z differs at
  // byte 1 — this pins that the matcher compares all pattern bytes, not a prefix.
  EXPECT_EQ(match(bytes_of("BZh9")), Format::ArchiveBzip2);
}

TEST(Signature, IsNoexcept) { static_assert(noexcept(match_signature({}))); }

}  // namespace
```

- [ ] **Step 4: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" 2>&1 | head -20
```

Expected: FAIL with `signature.h: No such file or directory`.

- [ ] **Step 5: Write `Text-extraction/libte-detect/src/signature.h`**

```cpp
// Content-based identification from a byte prefix. Internal; not installed.
#ifndef TE_DETECT_SIGNATURE_H
#define TE_DETECT_SIGNATURE_H

#include <te/detect.h>

#include <cstddef>
#include <span>

namespace te::detect::internal {

/// The most specific format whose magic bytes `head` carries, or
/// Format::Unknown. A prefix of a signature never matches: an answer is
/// returned only when every pattern byte was present and equal.
///
/// ZIP local-file, empty-archive, and spanned-archive headers all report
/// Format::ArchiveZip. Discriminating a document from a bare archive requires
/// the central directory, which is container.cpp's job, not this function's.
Format match_signature(std::span<const std::byte> head) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_SIGNATURE_H
```

- [ ] **Step 6: Write `Text-extraction/libte-detect/src/signature.cpp`**

```cpp
#include "signature.h"

#include "reader.h"

#include <cstdint>

namespace te::detect::internal {
namespace {

constexpr std::size_t kMaxPattern = 16;
constexpr std::size_t kMaxPattern2 = 8;

/// One magic-byte rule. `length2 == 0` means the second fragment is unused.
/// Two fragments exist for RIFF-family containers, where the form type at
/// offset 8 is what distinguishes WebP from WAV or AVI.
struct Signature {
  Format        format;
  std::uint16_t offset;
  std::uint8_t  length;
  std::uint8_t  pattern[kMaxPattern];
  std::uint16_t offset2;
  std::uint8_t  length2;
  std::uint8_t  pattern2[kMaxPattern2];
};

// Order is precedence: the first match wins. Longer and more specific
// signatures come first so that a weak two-byte rule such as BMP's "BM" can
// never shadow a longer one. Sorting by descending length is the convention;
// the OrderIsMostSpecificFirst test pins the behaviour that depends on it.
constexpr Signature kSignatures[] = {
    // --- 16 bytes -------------------------------------------------------
    {Format::Sqlite, 0, 16,
     {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', 0x00},
     0, 0, {}},
    // --- 8 bytes --------------------------------------------------------
    {Format::RasterPng, 0, 8, {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, 0, 0, {}},
    {Format::OleCompound, 0, 8, {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, 0, 0, {}},
    {Format::ArchiveRar, 0, 8, {'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00}, 0, 0, {}},
    // --- 7 bytes --------------------------------------------------------
    {Format::ArchiveRar, 0, 7, {'R', 'a', 'r', '!', 0x1A, 0x07, 0x00}, 0, 0, {}},
    // --- 6 bytes --------------------------------------------------------
    {Format::Gif, 0, 6, {'G', 'I', 'F', '8', '7', 'a'}, 0, 0, {}},
    {Format::Gif, 0, 6, {'G', 'I', 'F', '8', '9', 'a'}, 0, 0, {}},
    {Format::ArchiveXz, 0, 6, {0xFD, '7', 'z', 'X', 'Z', 0x00}, 0, 0, {}},
    {Format::Archive7z, 0, 6, {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, 0, 0, {}},
    // --- 5 bytes --------------------------------------------------------
    {Format::Pdf, 0, 5, {'%', 'P', 'D', 'F', '-'}, 0, 0, {}},
    {Format::Rtf, 0, 5, {'{', '\\', 'r', 't', 'f'}, 0, 0, {}},
    // tar: "ustar" at 257. Deliberately before the short archive rules so a
    // tar whose first bytes happen to look like filler is still a tar.
    {Format::ArchiveTar, 257, 5, {'u', 's', 't', 'a', 'r'}, 0, 0, {}},
    // --- two-fragment ---------------------------------------------------
    {Format::WebP, 0, 4, {'R', 'I', 'F', 'F'}, 8, 4, {'W', 'E', 'B', 'P'}},
    // --- 4 bytes --------------------------------------------------------
    {Format::ArchiveZip, 0, 4, {'P', 'K', 0x03, 0x04}, 0, 0, {}},
    {Format::ArchiveZip, 0, 4, {'P', 'K', 0x05, 0x06}, 0, 0, {}},
    {Format::ArchiveZip, 0, 4, {'P', 'K', 0x07, 0x08}, 0, 0, {}},
    {Format::RasterTiff, 0, 4, {0x49, 0x49, 0x2A, 0x00}, 0, 0, {}},
    {Format::RasterTiff, 0, 4, {0x4D, 0x4D, 0x00, 0x2A}, 0, 0, {}},
    {Format::Parquet, 0, 4, {'P', 'A', 'R', '1'}, 0, 0, {}},
    // --- 3 bytes --------------------------------------------------------
    {Format::Jpeg, 0, 3, {0xFF, 0xD8, 0xFF}, 0, 0, {}},
    {Format::ArchiveBzip2, 0, 3, {'B', 'Z', 'h'}, 0, 0, {}},
    // --- 2 bytes: the weakest rules, last ------------------------------
    {Format::ArchiveGzip, 0, 2, {0x1F, 0x8B}, 0, 0, {}},
    {Format::RasterBmp, 0, 2, {'B', 'M'}, 0, 0, {}},
};

constexpr bool patterns_fit() noexcept {
  for (const Signature& s : kSignatures) {
    if (s.length == 0 || s.length > kMaxPattern) return false;
    if (s.length2 > kMaxPattern2) return false;
  }
  return true;
}
static_assert(patterns_fit(), "every signature length must be in 1..kMaxPattern");

/// Descending primary length, so a short rule cannot shadow a longer one.
constexpr bool ordered_by_specificity() noexcept {
  for (std::size_t i = 1; i < std::size(kSignatures); ++i) {
    const auto& prev = kSignatures[i - 1];
    const auto& cur = kSignatures[i];
    // tar is the documented exception: its 5-byte pattern sits at offset 257,
    // so it is more specific than its length suggests and is placed by hand.
    if (cur.offset != 0 || prev.offset != 0) continue;
    if (cur.length > prev.length) return false;
  }
  return true;
}
static_assert(ordered_by_specificity(),
              "kSignatures must be ordered by descending pattern length for "
              "offset-0 rules; the first match wins, so a weak 2-byte rule "
              "placed early would shadow a longer, more specific one.");

bool fragment_matches(const Reader& r, std::uint16_t offset, std::uint8_t length,
                      const std::uint8_t* pattern) noexcept {
  if (!r.has(offset, length)) return false;
  for (std::uint8_t i = 0; i < length; ++i) {
    bool ok = true;
    if (r.u8(static_cast<std::size_t>(offset) + i, ok) != pattern[i] || !ok) {
      return false;
    }
  }
  return true;
}

}  // namespace

Format match_signature(std::span<const std::byte> head) noexcept {
  if (head.empty()) return Format::Unknown;
  const Reader r(head);
  for (const Signature& s : kSignatures) {
    if (!fragment_matches(r, s.offset, s.length, s.pattern)) continue;
    if (s.length2 != 0 && !fragment_matches(r, s.offset2, s.length2, s.pattern2)) {
      // First fragment matched but the form type did not, or the buffer stopped
      // short of it. Either way this rule does not apply; keep looking rather
      // than reporting a half-match.
      continue;
    }
    return s.format;
  }
  return Format::Unknown;
}

}  // namespace te::detect::internal
```

- [ ] **Step 7: Add sources to CMake and run**

```cmake
add_library(libte_detect STATIC
  src/extension_table.cpp
  src/format_table.cpp
  src/identify.cpp
  src/signature.cpp)
```

```cmake
  add_executable(te_detect_tests
    test/fixtures.cpp
    test/test_extension_table.cpp
    test/test_format_table.cpp
    test/test_identify.cpp
    test/test_reader.cpp
    test/test_signature.cpp)
```

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R Signature
```

Expected: 10 Signature tests pass.

- [ ] **Step 8: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
feat(te-detect): add magic-byte signature matching

Content-based identification for every family decidable from a short prefix.
This is the half of detection that outranks the filename hint, so it is what
makes a PDF renamed .txt resolve to PDF.

Three properties the tests pin:

  * A prefix of a signature never matches. Three of PNG's eight bytes is
    Unknown, not RasterPng -- the difference between reporting what a truncated
    prefix supports and guessing.

  * Table order is precedence, ordered by descending pattern length and
    enforced by a constexpr static_assert. Without it, BMP's two-byte "BM"
    could shadow a longer, more specific rule.

  * Two-fragment signatures must match both fragments. "RIFF" alone is a WAV or
    an AVI as easily as a WebP, so the form type at offset 8 is required.

All three PK signatures report ArchiveZip; separating a document from a bare
archive needs the central directory and belongs to container.cpp.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 6: The binary-vs-text heuristic

Delivers the check that stops a renamed binary from being treated as text. Without it, a PDF called `notes.txt` whose magic bytes were stripped would route to the raw-byte writer in plan 2, which would corrupt it. This is the last resort in the precedence chain, used only when no signature matched.

**Files:**
- Create: `Text-extraction/libte-detect/src/text.h`
- Create: `Text-extraction/libte-detect/src/text.cpp`
- Create: `Text-extraction/libte-detect/test/test_text.cpp`
- Modify: `Text-extraction/libte-detect/CMakeLists.txt`

**Interfaces:**
- Consumes: nothing from earlier tasks. This is a self-contained sequential scan over a
  fixed-length window, so it does not go through `Reader` (see the note above the function).
- Produces, in namespace `te::detect::internal`:
  - `enum class TextShape : std::uint8_t { Binary, Utf8, Utf16 };`
  - `TextShape classify_text(std::span<const std::byte> head) noexcept`
  - `constexpr std::size_t kTextScanLimit = 8192;`

### The rules, and why each one is there

1. **A UTF-16 BOM (`FF FE` or `FE FF`) means `Utf16`, checked first.** UTF-16 text is full of NUL bytes, so the NUL rule below would misclassify it as binary. The BOM is the only reliable discriminator, and it must be consulted before anything else.
2. **A NUL byte in the scanned window means `Binary`.** No text encoding we accept contains an embedded NUL. This single rule catches the overwhelming majority of renamed binaries.
3. **Invalid UTF-8 means `Binary`.** Full structural validation: correct continuation-byte counts, no overlong encodings, no surrogate halves (`U+D800`–`U+DFFF`), nothing above `U+10FFFF`. A lenient validator would accept arbitrary Latin-1 as text, and overlong forms are a classic sanitiser bypass.
4. **More than 10% C0 control characters (excluding `\t \n \r \f \v`) means `Binary`.** The backstop for a file that is valid UTF-8 by luck.
5. **Only the first `kTextScanLimit` (8 KiB) bytes are scanned**, so cost is bounded for a 32 MiB input. A multi-byte sequence that runs off the end of a *full* window is not a validation failure — that cut is the window's fault, not the file's. A sequence that runs off the end of a buffer *shorter* than the window is a different matter: nothing truncated it but the file, so it is `Binary`.
6. **An empty buffer is `Binary`.** There is no evidence of text, and this function must not manufacture any. `identify` handles empty input before reaching here, but the function is total regardless.

- [ ] **Step 1: Write the failing test `Text-extraction/libte-detect/test/test_text.cpp`**

```cpp
#include "text.h"

#include "fixtures.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using te::detect::internal::classify_text;
using te::detect::internal::kTextScanLimit;
using te::detect::internal::TextShape;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;

TextShape shape(const std::vector<std::byte>& v) { return classify_text(span_of(v)); }

TEST(ClassifyText, PlainAsciiIsUtf8) {
  EXPECT_EQ(shape(bytes_of("hello, world\n")), TextShape::Utf8);
  EXPECT_EQ(shape(bytes_of("a,b,c\r\n1,2,3\r\n")), TextShape::Utf8);
  EXPECT_EQ(shape(bytes_of("\t \n\r\f\v")), TextShape::Utf8) << "permitted whitespace controls";
}

TEST(ClassifyText, ValidMultiByteUtf8IsUtf8) {
  EXPECT_EQ(shape(bytes_of("caf\xC3\xA9")), TextShape::Utf8) << "2-byte: U+00E9";
  EXPECT_EQ(shape(bytes_of("\xE2\x82\xAC")), TextShape::Utf8) << "3-byte: U+20AC euro";
  EXPECT_EQ(shape(bytes_of("\xF0\x9F\x94\x92")), TextShape::Utf8) << "4-byte: U+1F512 lock";
  EXPECT_EQ(shape(bytes_of("\xEF\xBB\xBFhello")), TextShape::Utf8) << "UTF-8 BOM";
  EXPECT_EQ(shape(bytes_of("\xF4\x8F\xBF\xBF")), TextShape::Utf8) << "U+10FFFF, the maximum";
}

// Checked before the NUL rule, because UTF-16 is full of NULs.
TEST(ClassifyText, Utf16BomIsRecognisedBeforeTheNulRule) {
  EXPECT_EQ(shape(bytes_of({0xFF, 0xFE, 'h', 0x00, 'i', 0x00})), TextShape::Utf16)
      << "UTF-16LE";
  EXPECT_EQ(shape(bytes_of({0xFE, 0xFF, 0x00, 'h', 0x00, 'i'})), TextShape::Utf16)
      << "UTF-16BE";
}

TEST(ClassifyText, EmbeddedNulWithoutABomIsBinary) {
  EXPECT_EQ(shape(bytes_of({'h', 'i', 0x00, 't', 'h', 'e', 'r', 'e'})), TextShape::Binary);
  EXPECT_EQ(shape(bytes_of({0x00})), TextShape::Binary);
  // A NUL beyond the scan window is not seen, and that is intentional: the
  // window bounds cost. Everything inside the window was valid text.
  const auto late_nul = concat({repeat(std::byte{'a'}, kTextScanLimit + 16),
                                bytes_of({0x00})});
  EXPECT_EQ(shape(late_nul), TextShape::Utf8);
}

TEST(ClassifyText, StructurallyInvalidUtf8IsBinary) {
  struct Case { std::vector<std::byte> data; const char* why; };
  const std::vector<Case> kCases = {
      {bytes_of({0xC3}), "truncated 2-byte sequence at end of a short buffer"},
      {bytes_of({0xC3, 0x28}), "continuation byte is not 10xxxxxx"},
      {bytes_of({0xE2, 0x82}), "truncated 3-byte sequence"},
      {bytes_of({0xE2, 0x28, 0xAC}), "bad first continuation"},
      {bytes_of({0x80}), "a bare continuation byte cannot start a sequence"},
      {bytes_of({0xBF}), "likewise"},
      {bytes_of({0xF8, 0x88, 0x80, 0x80, 0x80}), "5-byte form: never valid UTF-8"},
      {bytes_of({0xFE}), "0xFE is not a legal UTF-8 lead byte"},
      {bytes_of({0xFE, 0x41}), "0xFE followed by something other than 0xFF: not a BOM"},
      {bytes_of({0xFF, 'x'}), "0xFF is not a legal lead byte, and this is not a BOM"},
      {bytes_of({0xC0, 0xAF}), "overlong encoding of '/' -- a classic bypass"},
      {bytes_of({0xC1, 0x81}), "overlong encoding of 'A'"},
      {bytes_of({0xE0, 0x80, 0xAF}), "overlong 3-byte form"},
      {bytes_of({0xF0, 0x80, 0x80, 0xAF}), "overlong 4-byte form"},
      {bytes_of({0xED, 0xA0, 0x80}), "U+D800: an unpaired surrogate half"},
      {bytes_of({0xED, 0xBF, 0xBF}), "U+DFFF: the other end of the surrogate range"},
      {bytes_of({0xF4, 0x90, 0x80, 0x80}), "U+110000: above the Unicode maximum"},
      {bytes_of({0xF5, 0x80, 0x80, 0x80}), "lead byte above F4"},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.why);
    EXPECT_EQ(shape(c.data), TextShape::Binary);
  }
}

TEST(ClassifyText, TooManyControlCharactersIsBinary) {
  // 100 bytes, 20 of them SOH: 20% > the 10% threshold.
  auto v = repeat(std::byte{'a'}, 80);
  const auto ctrl = repeat(std::byte{0x01}, 20);
  v.insert(v.end(), ctrl.begin(), ctrl.end());
  EXPECT_EQ(shape(v), TextShape::Binary);

  // 100 bytes, 5 of them SOH: 5% is under the threshold and stays text. Real
  // log files do carry occasional stray control bytes.
  auto ok = repeat(std::byte{'a'}, 95);
  const auto few = repeat(std::byte{0x01}, 5);
  ok.insert(ok.end(), few.begin(), few.end());
  EXPECT_EQ(shape(ok), TextShape::Utf8);
}

TEST(ClassifyText, ATruncatedSequenceAtTheWindowEdgeIsNotAFailure) {
  // Fill exactly to the window, then start a 3-byte sequence that the window
  // cuts off. The file is fine; only our view of it is short.
  auto v = repeat(std::byte{'a'}, kTextScanLimit - 1);
  const auto lead = bytes_of({0xE2, 0x82, 0xAC});
  v.insert(v.end(), lead.begin(), lead.end());
  EXPECT_EQ(shape(v), TextShape::Utf8);
}

TEST(ClassifyText, EmptyBufferIsBinary) {
  EXPECT_EQ(classify_text({}), TextShape::Binary)
      << "no evidence of text, and this function must not invent any";
}

TEST(ClassifyText, IsNoexcept) { static_assert(noexcept(classify_text({}))); }

}  // namespace
```

- [ ] **Step 2: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" 2>&1 | head -20
```

Expected: FAIL with `text.h: No such file or directory`.

- [ ] **Step 3: Write `Text-extraction/libte-detect/src/text.h`**

```cpp
// Is this buffer text, and if so in what shape? Internal; not installed.
#ifndef TE_DETECT_TEXT_H
#define TE_DETECT_TEXT_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace te::detect::internal {

/// Bytes examined at most. Bounds the cost for a 32 MiB input; a file whose
/// first 8 KiB are valid text is treated as text.
inline constexpr std::size_t kTextScanLimit = 8192;

enum class TextShape : std::uint8_t {
  Binary,  ///< Not text. Also the answer for an empty buffer.
  Utf8,    ///< Valid UTF-8, with or without a BOM. Plain ASCII lands here.
  Utf16,   ///< Carries a UTF-16 BOM. Text, but not byte-replaceable as UTF-8.
};

/// Classify the first kTextScanLimit bytes. Total, noexcept, non-allocating.
///
/// UTF-8 validation is strict: overlong encodings, surrogate halves, and code
/// points above U+10FFFF are all rejected. A lenient validator would accept
/// arbitrary Latin-1 as text and would let an overlong form through, which is a
/// known sanitiser bypass.
TextShape classify_text(std::span<const std::byte> head) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_TEXT_H
```

- [ ] **Step 4: Write `Text-extraction/libte-detect/src/text.cpp`**

```cpp
#include "text.h"

namespace te::detect::internal {
namespace {

/// Proportion of C0 control bytes above which a buffer is called binary even
/// though it is valid UTF-8. Real logs carry the occasional stray byte; a fifth
/// of the file being SOH is not text.
constexpr std::size_t kControlNumerator = 1;
constexpr std::size_t kControlDenominator = 10;

constexpr bool is_permitted_control(std::uint8_t b) noexcept {
  return b == 0x09 || b == 0x0A || b == 0x0B || b == 0x0C || b == 0x0D;
}

/// Expected total length of a multi-byte UTF-8 sequence from its lead byte, or 0
/// when the byte cannot begin one. 0xC0/0xC1 are rejected here: every sequence
/// they could introduce is an overlong encoding of an ASCII character.
///
/// Precondition: lead >= 0x80. The scan handles ASCII inline before reaching
/// here, so a `lead < 0x80` arm would be unreachable by any input.
constexpr std::size_t sequence_length(std::uint8_t lead) noexcept {
  if (lead < 0xC2) return 0;  // 0x80-0xBF bare continuation; 0xC0-0xC1 overlong
  if (lead < 0xE0) return 2;
  if (lead < 0xF0) return 3;
  if (lead < 0xF5) return 4;  // 0xF5-0xFF exceed U+10FFFF or are illegal
  return 0;
}

constexpr bool is_continuation(std::uint8_t b) noexcept { return (b & 0xC0U) == 0x80U; }

}  // namespace

// Scanning is a linear walk over a window whose length is established once, so
// every index below is in range by construction and no per-read failure check is
// needed. Reader exists for parsers that follow offsets out of the data itself
// (ZIP), where a length can point anywhere; a bounded sequential scan is not
// that case, and routing it through Reader would only add `ok` tests that no
// input can ever make false -- provably dead defensive code.
TextShape classify_text(std::span<const std::byte> head) noexcept {
  if (head.empty()) return TextShape::Binary;

  const std::size_t limit = head.size() < kTextScanLimit ? head.size() : kTextScanLimit;
  const std::span<const std::byte> w = head.first(limit);
  const auto at = [w](std::size_t i) noexcept { return static_cast<std::uint8_t>(w[i]); };

  // 1. UTF-16 BOM first: UTF-16 text is full of NULs, so rule 2 would
  //    otherwise misclassify it.
  if (limit >= 2) {
    const std::uint8_t b0 = at(0);
    const std::uint8_t b1 = at(1);
    if ((b0 == 0xFF && b1 == 0xFE) || (b0 == 0xFE && b1 == 0xFF)) {
      return TextShape::Utf16;
    }
  }

  std::size_t controls = 0;

  for (std::size_t i = 0; i < limit;) {
    const std::uint8_t b = at(i);

    // 2. An embedded NUL, with no UTF-16 BOM, is decisive.
    if (b == 0x00) return TextShape::Binary;

    if (b < 0x80) {
      if (b < 0x20 && !is_permitted_control(b)) ++controls;
      ++i;
      continue;
    }

    // 3. Strict UTF-8 structure.
    const std::size_t len = sequence_length(b);
    if (len == 0) return TextShape::Binary;

    if (i + len > limit) {
      // 5. A sequence runs off the end of the window. Which of the two possible
      //    causes it is decides the answer: if the window is short because the
      //    buffer is short, the file itself is truncated and is not valid text;
      //    if the window is full, the cut is ours and what we saw was fine.
      if (limit < kTextScanLimit) return TextShape::Binary;
      break;
    }

    const std::uint8_t c1 = at(i + 1);
    if (!is_continuation(c1)) return TextShape::Binary;

    // Range checks that a continuation-count-only validator misses.
    if (len == 3) {
      // E0 80..9F is overlong; ED A0..BF is the surrogate range U+D800-U+DFFF.
      if (b == 0xE0 && c1 < 0xA0) return TextShape::Binary;
      if (b == 0xED && c1 >= 0xA0) return TextShape::Binary;
    } else if (len == 4) {
      // F0 80..8F is overlong; F4 90..BF exceeds U+10FFFF.
      if (b == 0xF0 && c1 < 0x90) return TextShape::Binary;
      if (b == 0xF4 && c1 >= 0x90) return TextShape::Binary;
    }

    for (std::size_t k = 2; k < len; ++k) {
      const std::uint8_t ck = at(i + k);
      if (!is_continuation(ck)) return TextShape::Binary;
    }
    i += len;
  }

  // 4. The backstop for a buffer that is valid UTF-8 by luck.
  if (controls * kControlDenominator > limit * kControlNumerator) {
    return TextShape::Binary;
  }
  return TextShape::Utf8;
}

}  // namespace te::detect::internal
```

- [ ] **Step 5: Add to CMake and run**

Add `src/text.cpp` to the library sources and `test/test_text.cpp` to the test sources, keeping both lists alphabetical.

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R ClassifyText
```

Expected: 9 ClassifyText tests pass.

Note while implementing `TooManyControlCharactersIsBinary`: the 5-control case has `controls == 5`, `limit == 100`, so `5 * 10 > 100 * 1` is `50 > 100`, false — text. The 20-control case gives `200 > 100`, true — binary. A strictly-greater comparison means exactly 10% is text.

- [ ] **Step 6: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
feat(te-detect): add the binary-vs-text heuristic

The last resort in the precedence chain, used only when no magic signature
matched. Without it a stripped binary named notes.txt would route to plan 2's
raw-byte writer and be corrupted.

Rule order matters and is asserted:

  * A UTF-16 BOM is checked before the NUL rule, because UTF-16 text is full of
    NUL bytes and would otherwise be called binary.

  * UTF-8 validation is strict, not continuation-count-only: overlong forms
    (C0 AF, E0 80 AF, F0 80 80 AF), unpaired surrogates (ED A0 80), and code
    points above U+10FFFF (F4 90 80 80) are all rejected. A lenient validator
    accepts arbitrary Latin-1 as text, and overlong encodings are a known
    sanitiser bypass.

  * A sequence the 8 KiB scan window cuts in half is not a validation failure.
    That truncation is ours, not the file's.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 7: The allocation-free ZIP central-directory walker

Delivers the part-name enumeration that container discrimination in Task 8 is built on. A bare zip, a `.docx`, an `.xlsx`, an `.odt`, and an `.epub` are byte-identical at offset 0 — all `PK\x03\x04`. The only honest way to tell them apart is to read the part names, and this task provides that without a single allocation.

Architecture doc §10.2 settles where the names come from: *"Container discrimination needs the central directory, so for zip-family inputs the caller passes the whole buffer — which in shm mode is free, since it is already mapped."* So there is exactly one code path, the central directory, and a documented degradation when the buffer does not reach the end of the file.

**Files:**
- Create: `Text-extraction/libte-detect/src/zip.h`
- Create: `Text-extraction/libte-detect/src/zip.cpp`
- Create: `Text-extraction/libte-detect/test/zip_builder.h`
- Create: `Text-extraction/libte-detect/test/zip_builder.cpp`
- Create: `Text-extraction/libte-detect/test/test_zip.cpp`
- Modify: `Text-extraction/libte-detect/CMakeLists.txt`

**Interfaces:**
- Consumes: `te::detect::internal::Reader` (Task 4).
- Produces, in namespace `te::detect::internal`:

```cpp
enum class ZipStatus : std::uint8_t { Ok, NoEndRecord, Truncated, Malformed };

struct ZipEntry {
  std::string_view name;
  std::uint16_t    flags;
  std::uint16_t    method;
  std::uint64_t    compressed_size;
  std::uint64_t    uncompressed_size;
  bool             is_encrypted;
};

struct ZipInfo {
  ZipStatus     status{ZipStatus::NoEndRecord};
  std::uint64_t declared_entries{};
  std::uint64_t visited_entries{};
  bool          any_entry_encrypted{};
  bool          entry_limit_hit{};
};

using ZipEntryFn = bool (*)(const ZipEntry&, void* user) noexcept;

ZipInfo walk_central_directory(std::span<const std::byte> buf,
                               ZipEntryFn visit, void* user) noexcept;

inline constexpr std::uint64_t kMaxEntriesVisited = 4096;
```

- Produces, in namespace `te::detect::test` (test-only): `struct ZipMember`, `build_zip`, `build_zip_with_eocd_comment`, `corrupt_u32`.

### Six decisions, and why

1. **`ZipEntryFn` is a raw function pointer plus `void*`, not `std::function`.** `std::function` can allocate when it stores a capturing lambda, and Global Constraints forbid allocation in this library. The callback is also `noexcept`, so no exception can cross the walker and leave the loop half-done. A capture-free lambda converts to this type implicitly, so callers stay readable.

2. **`ZipEntry::name` points into `buf`, not into static storage.** This is the one view in the library that does not satisfy the public lifetime rule, and it is why `zip.h` is internal and never installed. Task 8 compares names against literals during the walk and stores only `bool`s and a `Format`; no name reaches a `Verdict`. The header says so in a comment, because getting this wrong is a use-after-free in S3.

3. **`kMaxEntriesVisited = 4096`.** A zip header can declare four billion entries. Visiting all of them to answer "is this a docx" is a denial-of-service vector against a 2 ms budget, and the answer never needs more than the first few dozen names. When the cap is reached, `entry_limit_hit` is set and the status stays `Ok` — the walk was truncated by policy, not by corruption, and the caller can tell the two apart.

4. **`declared_entries` and `visited_entries` are both reported.** A disagreement between them is exactly the signal that a central directory was truncated or lies about its size. Collapsing them into one number would make that undetectable, which is the "never silently ignore an error" rule applied to a data structure.

5. **The EOCD candidate is validated, not just located.** The four bytes `PK\x05\x06` occur inside compressed data by chance. A candidate is accepted only when its comment-length field is consistent with the end of the buffer, and up to `kMaxEocdCandidates` candidates are tried, scanning backwards. Without this check a hostile file can point the walker at an arbitrary offset by embedding a fake record.

6. **Zip64 is handled, and its absence is not fatal.** When the 32-bit EOCD saturates a field (`0xFFFF` entries or `0xFFFFFFFF` offset/size), the Zip64 locator 20 bytes earlier is consulted. If it is missing or inconsistent, the status is `Malformed` — never a silent fallback to the saturated value, which would send the walker to offset 4294967295.

- [ ] **Step 1: Write `Text-extraction/libte-detect/test/zip_builder.h`**

```cpp
// A minimal, in-memory ZIP writer for tests. Test-only: the library itself
// never writes a zip, and never opens a file.
#ifndef TE_DETECT_TEST_ZIP_BUILDER_H
#define TE_DETECT_TEST_ZIP_BUILDER_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace te::detect::test {

struct ZipMember {
  std::string   name;
  std::string   content;
  std::uint16_t method = 0;  ///< 0 = STORED. The walker never decompresses.
  std::uint16_t flags = 0;   ///< bit 0 set marks the entry encrypted.
};

/// STORED-only archive: local headers, central directory, EOCD. CRC-32 is
/// written as zero because the walker never validates it; if that ever changes,
/// this helper must grow a real CRC and the test that relies on it will say so.
std::vector<std::byte> build_zip(const std::vector<ZipMember>& members);

/// Same, with `comment` appended after the EOCD and its length field set.
/// Exercises the comment-length validation of an EOCD candidate.
std::vector<std::byte> build_zip_with_eocd_comment(const std::vector<ZipMember>& members,
                                                   const std::string& comment);

/// Overwrite the little-endian u32 at `offset`. Used to forge malformed inputs.
void corrupt_u32(std::vector<std::byte>& buf, std::size_t offset, std::uint32_t value);

/// Overwrite the little-endian u16 at `offset`.
void corrupt_u16(std::vector<std::byte>& buf, std::size_t offset, std::uint16_t value);

}  // namespace te::detect::test

#endif  // TE_DETECT_TEST_ZIP_BUILDER_H
```

- [ ] **Step 2: Write `Text-extraction/libte-detect/test/zip_builder.cpp`**

```cpp
#include "zip_builder.h"

namespace te::detect::test {
namespace {

void put_u16(std::vector<std::byte>& out, std::uint16_t v) {
  out.push_back(static_cast<std::byte>(v & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 8) & 0xFFU));
}

void put_u32(std::vector<std::byte>& out, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) {
    out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFFU));
  }
}

void put_str(std::vector<std::byte>& out, const std::string& s) {
  for (const char c : s) {
    out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
  }
}

std::vector<std::byte> build(const std::vector<ZipMember>& members, const std::string& comment) {
  std::vector<std::byte> out;
  std::vector<std::uint32_t> local_offsets;
  local_offsets.reserve(members.size());

  for (const ZipMember& m : members) {
    local_offsets.push_back(static_cast<std::uint32_t>(out.size()));
    put_u32(out, 0x04034B50U);                                    // local header sig
    put_u16(out, 20);                                             // version needed
    put_u16(out, m.flags);
    put_u16(out, m.method);
    put_u16(out, 0);                                              // mod time
    put_u16(out, 0);                                              // mod date
    put_u32(out, 0);                                              // crc-32: unchecked
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));    // compressed size
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));    // uncompressed size
    put_u16(out, static_cast<std::uint16_t>(m.name.size()));
    put_u16(out, 0);                                              // extra length
    put_str(out, m.name);
    put_str(out, m.content);
  }

  const auto cd_offset = static_cast<std::uint32_t>(out.size());
  for (std::size_t i = 0; i < members.size(); ++i) {
    const ZipMember& m = members[i];
    put_u32(out, 0x02014B50U);                                    // central header sig
    put_u16(out, 20);                                             // version made by
    put_u16(out, 20);                                             // version needed
    put_u16(out, m.flags);
    put_u16(out, m.method);
    put_u16(out, 0);
    put_u16(out, 0);
    put_u32(out, 0);
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u16(out, static_cast<std::uint16_t>(m.name.size()));
    put_u16(out, 0);                                              // extra length
    put_u16(out, 0);                                              // comment length
    put_u16(out, 0);                                              // disk number start
    put_u16(out, 0);                                              // internal attrs
    put_u32(out, 0);                                              // external attrs
    put_u32(out, local_offsets[i]);
    put_str(out, m.name);
  }
  const auto cd_size = static_cast<std::uint32_t>(out.size() - cd_offset);

  put_u32(out, 0x06054B50U);                                      // EOCD sig
  put_u16(out, 0);                                                // this disk
  put_u16(out, 0);                                                // cd start disk
  put_u16(out, static_cast<std::uint16_t>(members.size()));       // entries this disk
  put_u16(out, static_cast<std::uint16_t>(members.size()));       // total entries
  put_u32(out, cd_size);
  put_u32(out, cd_offset);
  put_u16(out, static_cast<std::uint16_t>(comment.size()));
  put_str(out, comment);
  return out;
}

}  // namespace

std::vector<std::byte> build_zip(const std::vector<ZipMember>& members) {
  return build(members, "");
}

std::vector<std::byte> build_zip_with_eocd_comment(const std::vector<ZipMember>& members,
                                                   const std::string& comment) {
  return build(members, comment);
}

void corrupt_u32(std::vector<std::byte>& buf, std::size_t offset, std::uint32_t value) {
  for (int i = 0; i < 4; ++i) {
    buf.at(offset + static_cast<std::size_t>(i)) =
        static_cast<std::byte>((value >> (8 * i)) & 0xFFU);
  }
}

void corrupt_u16(std::vector<std::byte>& buf, std::size_t offset, std::uint16_t value) {
  buf.at(offset) = static_cast<std::byte>(value & 0xFFU);
  buf.at(offset + 1) = static_cast<std::byte>((value >> 8) & 0xFFU);
}

}  // namespace te::detect::test
```

- [ ] **Step 3: Write the failing test `Text-extraction/libte-detect/test/test_zip.cpp`**

```cpp
#include "zip.h"

#include "fixtures.h"
#include "zip_builder.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using te::detect::internal::kMaxEntriesVisited;
using te::detect::internal::walk_central_directory;
using te::detect::internal::ZipEntry;
using te::detect::internal::ZipInfo;
using te::detect::internal::ZipStatus;
using te::detect::test::build_zip;
using te::detect::test::build_zip_with_eocd_comment;
using te::detect::test::corrupt_u16;
using te::detect::test::corrupt_u32;
using te::detect::test::ZipMember;
using te::detect::test::span_of;

/// Collects every visited name. A plain struct plus a capture-free lambda,
/// because ZipEntryFn is a function pointer and cannot hold captures.
struct Collector {
  std::vector<std::string> names;
  std::vector<std::uint16_t> methods;
};

bool collect(const ZipEntry& e, void* user) noexcept {
  auto* c = static_cast<Collector*>(user);
  // Reserve nothing and let it throw-free-append; a bad_alloc here would be a
  // test-harness failure, not a library one.
  c->names.emplace_back(e.name);
  c->methods.push_back(e.method);
  return true;
}

bool stop_immediately(const ZipEntry&, void*) noexcept { return false; }

ZipInfo walk(const std::vector<std::byte>& buf, Collector* c) {
  return walk_central_directory(span_of(buf), &collect, c);
}

std::vector<ZipMember> docx_members() {
  return {{"[Content_Types].xml", "<Types/>"},
          {"_rels/.rels", "<Relationships/>"},
          {"word/document.xml", "<document/>"}};
}

TEST(Zip, EnumeratesEveryPartNameInOrder) {
  const auto buf = build_zip(docx_members());
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(info.declared_entries, 3u);
  EXPECT_EQ(info.visited_entries, 3u);
  EXPECT_FALSE(info.entry_limit_hit);
  EXPECT_FALSE(info.any_entry_encrypted);
  ASSERT_EQ(c.names.size(), 3u);
  EXPECT_EQ(c.names[0], "[Content_Types].xml");
  EXPECT_EQ(c.names[1], "_rels/.rels");
  EXPECT_EQ(c.names[2], "word/document.xml");
}

TEST(Zip, EmptyArchiveIsValidAndHasNoEntries) {
  const auto buf = build_zip({});
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok) << "an empty zip is well-formed, not malformed";
  EXPECT_EQ(info.declared_entries, 0u);
  EXPECT_EQ(info.visited_entries, 0u);
  EXPECT_TRUE(c.names.empty());
}

TEST(Zip, ReportsPerEntryMethodAndEncryptionFlag) {
  std::vector<ZipMember> members = {{"mimetype", "application/epub+zip", 0, 0},
                                    {"secret.xml", "xxxx", 8, 0x0001}};
  const auto buf = build_zip(members);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  ASSERT_EQ(c.methods.size(), 2u);
  EXPECT_EQ(c.methods[0], 0u) << "STORED";
  EXPECT_EQ(c.methods[1], 8u) << "DEFLATE";
  EXPECT_TRUE(info.any_entry_encrypted)
      << "general-purpose bit 0 on any entry means the archive carries encrypted data";
}

TEST(Zip, CallbackReturningFalseStopsTheWalkWithoutError) {
  const auto buf = build_zip(docx_members());
  const ZipInfo info = walk_central_directory(span_of(buf), &stop_immediately, nullptr);
  EXPECT_EQ(info.status, ZipStatus::Ok) << "early exit is the caller's choice, not an error";
  EXPECT_EQ(info.visited_entries, 1u) << "the entry that said stop was still visited";
  EXPECT_EQ(info.declared_entries, 3u);
}

TEST(Zip, ANullCallbackStillWalksAndCounts) {
  const auto buf = build_zip(docx_members());
  const ZipInfo info = walk_central_directory(span_of(buf), nullptr, nullptr);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(info.visited_entries, 3u)
      << "a caller that only wants counts must not have to invent a callback";
}

TEST(Zip, ArchiveCommentDoesNotHideTheEndRecord) {
  const auto buf = build_zip_with_eocd_comment(docx_members(), std::string(300, 'z'));
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(c.names.size(), 3u);
}

// A file whose *data* contains the four bytes PK\x05\x06. The walker must
// reject that candidate on its comment-length field and keep scanning back to
// the real record, otherwise a hostile file redirects the walk at will.
TEST(Zip, FakeEndRecordInsideEntryDataIsRejected) {
  std::vector<ZipMember> members = docx_members();
  members[2].content = std::string("PK\x05\x06", 4) + std::string(40, 'A');
  const auto buf = build_zip(members);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  ASSERT_EQ(c.names.size(), 3u);
  EXPECT_EQ(c.names[2], "word/document.xml");
}

// The case that actually drives the rejection loop. In the test above the real
// end record sits AFTER the fake one, so the backward scan reaches the genuine
// record first and never has to reject anything. A fake signature inside the
// archive *comment* is after the real record, so it is found first and must be
// rejected on its comment-length field before the walk can succeed.
TEST(Zip, FakeEndRecordInsideTheArchiveCommentIsRejected) {
  std::string comment(std::string("PK\x05\x06", 4));
  comment.append(18, '\xFF');  // comment_len field reads 0xFFFF: implausible
  const auto buf = build_zip_with_eocd_comment(docx_members(), comment);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(c.names.size(), 3u);
}

// The candidate scan is bounded. Enough fakes to exhaust kMaxEocdCandidates
// means the real record is never reached, and the answer is NoEndRecord rather
// than an unbounded backwards scan over 64 KiB of adversarial bytes.
TEST(Zip, ExhaustingTheEndRecordCandidateBudgetYieldsNoEndRecord) {
  std::string comment;
  for (int i = 0; i < 12; ++i) {
    comment.append("PK\x05\x06", 4);
    comment.append(18, '\xFF');
  }
  const auto buf = build_zip_with_eocd_comment(docx_members(), comment);
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::NoEndRecord)
      << "bounded by policy: 12 fakes exceed kMaxEocdCandidates";
}

TEST(Zip, DegenerateAndNonZipInputYieldNoEndRecord) {
  EXPECT_EQ(walk_central_directory({}, nullptr, nullptr).status, ZipStatus::NoEndRecord);
  const auto text = te::detect::test::bytes_of("this is not a zip file at all");
  EXPECT_EQ(walk_central_directory(span_of(text), nullptr, nullptr).status,
            ZipStatus::NoEndRecord);
  // A buffer shorter than an EOCD record cannot contain one.
  const auto tiny = te::detect::test::bytes_of({'P', 'K', 0x05, 0x06});
  EXPECT_EQ(walk_central_directory(span_of(tiny), nullptr, nullptr).status,
            ZipStatus::NoEndRecord);
}

// A prefix of a zip has no end record. This is the documented degradation from
// architecture doc §10.2 when the caller does not pass the whole buffer.
TEST(Zip, TruncatedBufferReportsNoEndRecordRatherThanGuessing) {
  const auto buf = build_zip(docx_members());
  const std::vector<std::byte> prefix(buf.begin(), buf.begin() + 32);
  EXPECT_EQ(walk_central_directory(span_of(prefix), nullptr, nullptr).status,
            ZipStatus::NoEndRecord);
}

TEST(Zip, CentralDirectoryOffsetPastEndOfBufferIsTruncated) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 16, 0x7FFFFFF0U);  // cd offset far past the end
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Truncated);
  EXPECT_TRUE(c.names.empty()) << "no entry may be reported from out-of-bounds bytes";
}

TEST(Zip, CentralDirectorySizeRunningPastTheBufferIsTruncated) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 12, 0x00FFFFFFU);  // cd size far larger than reality
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Truncated);
}

TEST(Zip, WrongCentralHeaderSignatureIsMalformed) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  // Read the real cd offset back out, then break the signature it points at.
  const auto cd_offset =
      static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 16])) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 17])) << 8) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 18])) << 16) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 19])) << 24);
  corrupt_u32(buf, cd_offset, 0xDEADBEEFU);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Malformed);
  EXPECT_TRUE(c.names.empty());
}

// The overflow case Task 4's Reader exists for: a name length of 0xFFFF pushes
// the name span past the buffer. The check must not wrap.
TEST(Zip, AbsurdFileNameLengthIsTruncatedNotAWrappedRead) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  const auto cd_offset =
      static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 16])) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 17])) << 8) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 18])) << 16) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 19])) << 24);
  corrupt_u16(buf, cd_offset + 28, 0xFFFFU);  // file name length
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Truncated);
  EXPECT_TRUE(c.names.empty()) << "the oversized name must never be handed to the callback";
}

TEST(Zip, DeclaredEntryCountLargerThanTheDirectoryIsTruncated) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u16(buf, eocd + 10, 9);  // claim 9 entries; only 3 are present
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Truncated)
      << "declared and visited counts disagreeing is the truncation signal";
  EXPECT_EQ(info.declared_entries, 9u);
  EXPECT_EQ(info.visited_entries, 3u) << "both numbers are reported so the caller can compare";
}

// Saturated fields mean Zip64. Our builder never writes a Zip64 record, so a
// saturated 32-bit EOCD with no locator must be Malformed -- never a silent
// walk to offset 0xFFFFFFFF.
TEST(Zip, SaturatedFieldsWithoutAZip64LocatorAreMalformed) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 16, 0xFFFFFFFFU);  // cd offset saturated
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed);

  auto buf2 = build_zip(docx_members());
  corrupt_u16(buf2, buf2.size() - 22 + 10, 0xFFFFU);  // total entries saturated
  EXPECT_EQ(walk_central_directory(span_of(buf2), nullptr, nullptr).status,
            ZipStatus::Malformed);
}

TEST(Zip, EntryLimitBoundsTheWalkWithoutReportingCorruption) {
  std::vector<ZipMember> members;
  members.reserve(kMaxEntriesVisited + 8);
  for (std::uint64_t i = 0; i < kMaxEntriesVisited + 8; ++i) {
    members.push_back({"f" + std::to_string(i), "x"});
  }
  const auto buf = build_zip(members);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok) << "capped by policy, not by corruption";
  EXPECT_TRUE(info.entry_limit_hit);
  EXPECT_EQ(info.visited_entries, kMaxEntriesVisited);
  EXPECT_EQ(info.declared_entries, kMaxEntriesVisited + 8);
  EXPECT_EQ(c.names.size(), kMaxEntriesVisited);
}

TEST(Zip, ZeroLengthEntryNameIsVisitedWithAnEmptyView) {
  const auto buf = build_zip({{"", "content"}});
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  ASSERT_EQ(c.names.size(), 1u);
  EXPECT_TRUE(c.names[0].empty()) << "an empty name is odd but not malformed";
}

TEST(Zip, EntryNameViewPointsIntoTheCallerBuffer) {
  const auto buf = build_zip({{"word/document.xml", "x"}});
  struct Probe { const std::byte* lo; const std::byte* hi; bool inside; };
  Probe p{buf.data(), buf.data() + buf.size(), false};
  walk_central_directory(
      span_of(buf),
      +[](const ZipEntry& e, void* user) noexcept {
        auto* pr = static_cast<Probe*>(user);
        const auto* n = reinterpret_cast<const std::byte*>(e.name.data());
        pr->inside = n >= pr->lo && n < pr->hi;
        return true;
      },
      &p);
  EXPECT_TRUE(p.inside) << "documented contract: names alias buf and must not outlive it";
}

TEST(Zip, IsNoexcept) {
  static_assert(noexcept(walk_central_directory({}, nullptr, nullptr)));
}

}  // namespace
```

- [ ] **Step 4: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" 2>&1 | head -20
```

Expected: FAIL with `zip.h: No such file or directory`.

- [ ] **Step 5: Write `Text-extraction/libte-detect/src/zip.h`**

```cpp
// Allocation-free ZIP central-directory enumeration. Internal; not installed.
#ifndef TE_DETECT_ZIP_H
#define TE_DETECT_ZIP_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te::detect::internal {

/// Upper bound on entries visited in one walk. A header may declare four
/// billion; visiting them all to answer "is this a docx" is a denial-of-service
/// vector, and the answer never needs more than the first few dozen names.
inline constexpr std::uint64_t kMaxEntriesVisited = 4096;

/// Backwards-scan candidates for the end-of-central-directory record. The four
/// bytes PK\x05\x06 occur inside compressed data by chance, so more than one
/// candidate may need rejecting before the real record is found.
inline constexpr int kMaxEocdCandidates = 8;

enum class ZipStatus : std::uint8_t {
  Ok,           ///< A consistent end record and central directory were walked.
  NoEndRecord,  ///< No valid EOCD. Not a zip, or the buffer is a prefix (§10.2).
  Truncated,    ///< Structure points outside the buffer, or entries ran out early.
  Malformed,    ///< Structure is internally inconsistent (bad signature, bad Zip64).
};

/// One central-directory entry.
///
/// LIFETIME: `name` aliases the buffer passed to walk_central_directory. It is
/// NOT static storage. Nothing derived from it may reach a public `Verdict`,
/// whose views must outlive `head` (Global Constraints). Callers compare `name`
/// against literals during the walk and keep only bools and enums. This is why
/// zip.h is internal and never installed.
struct ZipEntry {
  std::string_view name{};
  std::uint16_t    flags{};
  std::uint16_t    method{};  ///< 0 = STORED, 8 = DEFLATE.
  std::uint64_t    compressed_size{};
  std::uint64_t    uncompressed_size{};
  bool             is_encrypted{};  ///< General-purpose bit 0 or bit 6.
};

/// Outcome of a walk. `declared_entries` and `visited_entries` are both
/// reported on purpose: a disagreement is the truncation signal, and collapsing
/// them into one number would make it undetectable.
struct ZipInfo {
  ZipStatus     status{ZipStatus::NoEndRecord};
  std::uint64_t declared_entries{};
  std::uint64_t visited_entries{};
  bool          any_entry_encrypted{};
  bool          entry_limit_hit{};  ///< kMaxEntriesVisited reached; status stays Ok.
};

/// Visitor. Return false to stop the walk; stopping is not an error. Declared
/// noexcept so no exception can cross the walker and leave the loop half-done.
/// A capture-free lambda converts to this type implicitly.
using ZipEntryFn = bool (*)(const ZipEntry& entry, void* user) noexcept;

/// Locate the end record, then walk the central directory, calling `visit` for
/// each entry. `visit` may be nullptr when only the counts are wanted.
///
/// `buf` must span the end of the file. A prefix yields ZipStatus::NoEndRecord;
/// the function never falls back to guessing from local file headers, because a
/// guess and a fact are indistinguishable to the caller.
///
/// Allocates nothing. Never reads outside `buf`.
ZipInfo walk_central_directory(std::span<const std::byte> buf, ZipEntryFn visit,
                               void* user) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_ZIP_H
```

- [ ] **Step 6: Write `Text-extraction/libte-detect/src/zip.cpp`**

```cpp
#include "zip.h"

#include "reader.h"

namespace te::detect::internal {
namespace {

// APPNOTE 6.3.10 record layouts. ZIP is defined little-endian, and Reader
// assembles values byte-by-byte, so none of this needs a host-endianness #ifdef.
constexpr std::byte kEocdSig[]{std::byte{'P'}, std::byte{'K'}, std::byte{0x05},
                               std::byte{0x06}};
constexpr std::byte kZip64LocatorSig[]{std::byte{'P'}, std::byte{'K'}, std::byte{0x06},
                                       std::byte{0x07}};
constexpr std::byte kZip64EocdSig[]{std::byte{'P'}, std::byte{'K'}, std::byte{0x06},
                                    std::byte{0x06}};
constexpr std::uint32_t kCentralHeaderSig = 0x02014B50U;

constexpr std::size_t kEocdFixedLen = 22;
constexpr std::size_t kZip64LocatorLen = 20;
constexpr std::size_t kZip64EocdMinLen = 56;
constexpr std::size_t kCentralHeaderFixedLen = 46;

/// A zip comment is a u16 length, so the record can start at most
/// 0xFFFF + kEocdFixedLen bytes before the end.
constexpr std::size_t kEocdSearchSpan = 0xFFFFU + kEocdFixedLen;

/// General-purpose bit flag bits that mean "the entry data is encrypted".
constexpr std::uint16_t kFlagEncrypted = 0x0001U;
constexpr std::uint16_t kFlagStrongEncryption = 0x0040U;

struct EndRecord {
  std::uint64_t entries = 0;
  std::uint64_t cd_size = 0;
  std::uint64_t cd_offset = 0;
};

/// Accept a candidate only when its comment-length field is consistent with the
/// end of the buffer. Without this a hostile file redirects the walk by
/// embedding PK\x05\x06 in entry data.
bool eocd_is_plausible(const Reader& r, std::size_t at) noexcept {
  bool ok = true;
  const std::uint16_t comment_len = r.u16(at + 20, ok);
  if (!ok) return false;
  return at + kEocdFixedLen + comment_len == r.size();
}

/// Highest plausible EOCD offset, or Reader::kNpos.
std::size_t find_eocd(std::span<const std::byte> buf) noexcept {
  if (buf.size() < kEocdFixedLen) return Reader::kNpos;
  std::size_t search_end = buf.size();
  for (int attempt = 0; attempt < kMaxEocdCandidates; ++attempt) {
    if (search_end < kEocdFixedLen) return Reader::kNpos;
    const Reader sub(buf.first(search_end));
    const std::size_t cand = sub.rfind(kEocdSig, kEocdSearchSpan);
    if (cand == Reader::kNpos) return Reader::kNpos;
    const Reader full(buf);
    if (eocd_is_plausible(full, cand)) return cand;
    // Shrink so a 4-byte match starting at `cand` can no longer be found, and
    // keep scanning backwards for an earlier candidate.
    search_end = cand + (sizeof(kEocdSig) - 1);
  }
  return Reader::kNpos;
}

/// Resolve the Zip64 records behind a saturated 32-bit EOCD. Returns false when
/// they are absent or inconsistent; the caller must then report Malformed
/// rather than using the saturated value, which would send the walk to offset
/// 0xFFFFFFFF.
bool read_zip64(const Reader& r, std::size_t eocd, EndRecord& out) noexcept {
  if (eocd < kZip64LocatorLen) return false;
  const std::size_t loc = eocd - kZip64LocatorLen;
  if (!r.matches(loc, kZip64LocatorSig)) return false;

  bool ok = true;
  const std::uint64_t z64 = r.u64(loc + 8, ok);
  if (!ok) return false;
  // A u64 offset can exceed size_t on a 32-bit host; has() takes size_t, so the
  // narrowing must be checked before it, not after.
  if (z64 > static_cast<std::uint64_t>(r.size())) return false;
  const auto z64_at = static_cast<std::size_t>(z64);
  if (!r.has(z64_at, kZip64EocdMinLen)) return false;
  if (!r.matches(z64_at, kZip64EocdSig)) return false;

  out.entries = r.u64(z64_at + 32, ok);
  out.cd_size = r.u64(z64_at + 40, ok);
  out.cd_offset = r.u64(z64_at + 48, ok);
  return ok;
}

}  // namespace

ZipInfo walk_central_directory(std::span<const std::byte> buf, ZipEntryFn visit,
                               void* user) noexcept {
  ZipInfo info;
  const std::size_t eocd = find_eocd(buf);
  if (eocd == Reader::kNpos) {
    info.status = ZipStatus::NoEndRecord;
    return info;
  }

  const Reader r(buf);
  bool ok = true;
  EndRecord end;
  end.entries = r.u16(eocd + 10, ok);
  end.cd_size = r.u32(eocd + 12, ok);
  end.cd_offset = r.u32(eocd + 16, ok);
  if (!ok) {
    // find_eocd already proved the fixed record is in range, so this cannot
    // fail; the check is here because ignoring `ok` is never correct.
    info.status = ZipStatus::Truncated;
    return info;
  }

  const bool saturated = end.entries == 0xFFFFU || end.cd_size == 0xFFFFFFFFU ||
                         end.cd_offset == 0xFFFFFFFFU;
  if (saturated && !read_zip64(r, eocd, end)) {
    info.status = ZipStatus::Malformed;
    return info;
  }

  info.declared_entries = end.entries;

  // Narrow both u64 fields before the range check, so a 64-bit value that does
  // not fit size_t is rejected rather than silently truncated.
  if (end.cd_offset > static_cast<std::uint64_t>(buf.size()) ||
      end.cd_size > static_cast<std::uint64_t>(buf.size())) {
    info.status = ZipStatus::Truncated;
    return info;
  }
  const auto cd_offset = static_cast<std::size_t>(end.cd_offset);
  const auto cd_size = static_cast<std::size_t>(end.cd_size);
  if (!r.has(cd_offset, cd_size)) {
    info.status = ZipStatus::Truncated;
    return info;
  }
  const std::size_t cd_end = cd_offset + cd_size;

  std::size_t at = cd_offset;
  while (info.visited_entries < end.entries) {
    if (info.visited_entries >= kMaxEntriesVisited) {
      // Capped by policy. The walk stops but nothing is wrong with the file, so
      // the caller sees Ok plus an explicit flag rather than a fake error.
      info.entry_limit_hit = true;
      info.status = ZipStatus::Ok;
      return info;
    }
    if (at + kCentralHeaderFixedLen > cd_end || !r.has(at, kCentralHeaderFixedLen)) {
      // Fewer entries present than the end record declared.
      info.status = ZipStatus::Truncated;
      return info;
    }

    bool hdr_ok = true;
    if (r.u32(at, hdr_ok) != kCentralHeaderSig || !hdr_ok) {
      info.status = ZipStatus::Malformed;
      return info;
    }

    ZipEntry e;
    e.flags = r.u16(at + 8, hdr_ok);
    e.method = r.u16(at + 10, hdr_ok);
    e.compressed_size = r.u32(at + 20, hdr_ok);
    e.uncompressed_size = r.u32(at + 24, hdr_ok);
    const std::uint16_t name_len = r.u16(at + 28, hdr_ok);
    const std::uint16_t extra_len = r.u16(at + 30, hdr_ok);
    const std::uint16_t comment_len = r.u16(at + 32, hdr_ok);
    if (!hdr_ok) {
      info.status = ZipStatus::Truncated;
      return info;
    }

    const std::size_t name_at = at + kCentralHeaderFixedLen;
    // Written as a subtraction: name_at + name_len could wrap on a 32-bit host
    // when the header declares 0xFFFF and name_at is already near the top.
    if (name_len > cd_end - name_at || !r.has(name_at, name_len)) {
      info.status = ZipStatus::Truncated;
      return info;
    }
    e.name = r.chars(name_at, name_len, hdr_ok);
    if (!hdr_ok) {
      info.status = ZipStatus::Truncated;
      return info;
    }
    e.is_encrypted = (e.flags & (kFlagEncrypted | kFlagStrongEncryption)) != 0;
    if (e.is_encrypted) info.any_entry_encrypted = true;

    ++info.visited_entries;
    if (visit != nullptr && !visit(e, user)) {
      // The caller found what it needed. Not an error.
      info.status = ZipStatus::Ok;
      return info;
    }

    // Advance past this variable-length record, checking the sum against the
    // directory end rather than trusting it.
    const std::size_t variable = static_cast<std::size_t>(name_len) +
                                 static_cast<std::size_t>(extra_len) +
                                 static_cast<std::size_t>(comment_len);
    if (variable > cd_end - at - kCentralHeaderFixedLen) {
      info.status = ZipStatus::Truncated;
      return info;
    }
    at += kCentralHeaderFixedLen + variable;
  }

  info.status = ZipStatus::Ok;
  return info;
}

}  // namespace te::detect::internal
```

- [ ] **Step 7: Add to CMake and run**

Add `src/zip.cpp` to the library sources and `test/zip_builder.cpp` plus `test/test_zip.cpp` to the test sources, keeping both lists alphabetical.

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R '^Zip\.'
```

Expected: 21 Zip tests pass.

- [ ] **Step 8: Run the sanitizer build over the ZIP suite specifically**

This is the highest-risk parsing code in the library, and every malformed-input test above is a candidate out-of-bounds read.

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DTE_SANITIZE=address,undefined \
  -DCMAKE_CXX_COMPILER=g++-11
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure -R '^Zip\.'
```

Expected: 21 pass, no ASan or UBSan report.

- [ ] **Step 9: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
feat(te-detect): add the allocation-free ZIP central-directory walker

A bare zip, a .docx, an .xlsx, an .odt and an .epub are byte-identical at
offset 0. The only honest way to separate them is to read the part names, which
this provides without an allocation. Architecture doc §10.2 fixes where the
names come from: the central directory, so the caller passes the whole buffer.

Five properties the malformed-input tests pin:

  * An EOCD candidate is validated against its comment-length field, not merely
    located. PK\x05\x06 occurs inside compressed data by chance, and without
    the check a hostile file redirects the walk to any offset it likes.

  * Saturated 32-bit fields require a consistent Zip64 locator. Absent one, the
    status is Malformed -- never a silent walk to offset 0xFFFFFFFF.

  * declared_entries and visited_entries are both reported. Their disagreement
    IS the truncation signal; one combined number would hide it.

  * Range checks are subtractions. A central-directory header may declare a
    name length of 0xFFFF, and `name_at + name_len <= end` can wrap.

  * The entry cap is policy, not corruption: status stays Ok with an explicit
    entry_limit_hit flag, so a caller can tell a bounded walk from a broken
    file. A header may declare four billion entries against a 2 ms budget.

The visitor is a raw function pointer plus void*, not std::function, which can
allocate; and it is noexcept, so no exception can leave the loop half-done.

ZipEntry::name aliases the caller's buffer rather than static storage, which is
why zip.h is internal and never installed. The lifetime contract is spelled out
in the header and pinned by EntryNameViewPointsIntoTheCallerBuffer.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 8: Container discrimination and the encrypted-package check

> ### LAYOUT REVISION (2026-09-17) — read before Steps
>
> Tasks 8 and 9 were written against a per-concern file layout that no longer
> exists. Commit `b2a7062` consolidated the library from 13 source files to 3, at
> the project owner's instruction (*"i don't like type specific files, why is it
> needed?"*). **Tasks 8 and 9 are now executed together as one task**, because the
> deliverable that a reviewer can meaningfully accept or reject is a working
> `identify()`, and `classify_zip` has no other consumer.
>
> Every rule, rationale, and test case below stands. Only file placement changes:
>
> | Task 8/9 says create | Actually goes in |
> | --- | --- |
> | `src/container.h`, `src/precedence.h` declarations | `src/detect_internal.h` |
> | `src/container.cpp` bodies | `src/identify.cpp` |
> | `is_zip_family` / `is_text_family` | `src/identify.cpp`'s anonymous namespace, unless a test names them — then `detect_internal.h` |
> | any part-name → `Format` mapping table | `src/tables.cpp`, beside the other static tables |
> | `test/test_container.cpp` | `test/test_identify.cpp` |
> | `#include "container.h"` / `"precedence.h"` / `"zip_builder.h"` | `"detect_internal.h"` / `"fixtures.h"` |
> | `test/zip_builder.h` helpers (`build_zip`, `ZipMember`) | `test/fixtures.h` — already merged there |
>
> **Do not create new files.** The library stays at `detect_internal.h` +
> `tables.cpp` + `identify.cpp`; the tests stay at `fixtures.{h,cpp}` +
> `test_tables.cpp` + `test_identify.cpp`. `CMakeLists.txt` therefore needs no
> source-list change.
>
> One rationale is superseded: Task 9's rule 7 justifies "UTF-16 BOM reports
> `Binary`" by *"`libte-redact` has no UTF-16 writer."* Redaction is deferred and
> `libte-redact` does not exist. **The behaviour is unchanged and still correct** —
> `Format` is a structural routing decision, and reporting `PlainText` would
> assert the bytes are UTF-8 and byte-replaceable, which for UTF-16 is false.
> State the rationale that way in the code comment; do not cite `libte-redact`.

Delivers the answer to the question the magic bytes cannot answer: given a zip, is this a `.docx`, an `.xlsx`, a `.pptx`, an `.xlsb`, an `.odt`, an `.ods`, an `.odp`, an `.odg`, an `.epub`, or a plain archive? And the two flags architecture doc §10.2 requires S0 to see *before* the §3.3 grant: `is_encrypted` and `is_signed`.

**Files:**
- Modify: `Text-extraction/libte-detect/src/detect_internal.h` (declarations)
- Modify: `Text-extraction/libte-detect/src/identify.cpp` (bodies)
- Modify: `Text-extraction/libte-detect/src/tables.cpp` (part-name table, if used)
- Modify: `Text-extraction/libte-detect/test/test_identify.cpp` (tests)

**Interfaces:**
- Consumes: `te::detect::Format` (Task 2), `Reader` (Task 4), `walk_central_directory`/`ZipEntry`/`ZipInfo`/`ZipStatus` (Task 7).
- Produces, in namespace `te::detect::internal`:

```cpp
struct ContainerInfo {
  Format format{Format::ArchiveZip};
  bool   is_encrypted{};
  bool   is_signed{};
  bool   walk_failed{};  ///< true when the zip structure could not be read
};

ContainerInfo classify_zip(std::span<const std::byte> buf) noexcept;
bool cfb_has_encrypted_package(std::span<const std::byte> buf) noexcept;
inline constexpr std::size_t kCfbScanLimit = 1U << 20;
```

### Where each rule comes from

**ODF and EPUB — read the `mimetype` entry.** OpenDocument (OCF, also used by EPUB 3 §4.3) requires that `mimetype` be the *first* entry in the archive, STORED, with no extra field. So its content is the archive's declared media type, and it sits immediately after the local file header at offset 0. This is the only place the walker reads entry *content*, and it is safe because the content is uncompressed by specification — nothing is inflated.

**OOXML — the main part name, not the directory prefix.** `word/document.xml`, `xl/workbook.xml`, `ppt/presentation.xml`, `xl/workbook.bin` for `.xlsb`. Matching on the `word/` prefix alone would misfire on an archive that merely contains a folder called `word`; the main part name is diagnostic.

**`is_signed`.** OOXML signature parts live under `_xmlsignatures/` (ECMA-376 Part 2). ODF uses `META-INF/documentsignatures.xml`. Redaction doc §3.3 records why this matters: OPC signatures are *"detached from the content to be signed"*, so any rewrite invalidates them, and S0 must know before granting.

**`is_encrypted` for a zip** is general-purpose bit 0 or bit 6 on any entry, which Task 7 already accumulates.

**`is_encrypted` for OOXML is a different file format entirely.** [MS-OFFCRYPTO] §1.3.3.4: an encrypted OOXML document is not a zip at all — it is the whole document wrapped in an OLE compound file, magic `d0cf11e0a1b11ae1`, carrying a stream named `EncryptedPackage`. CFB directory entry names are UTF-16LE, so `cfb_has_encrypted_package` scans for that name in UTF-16LE. The scan is bounded to `kCfbScanLimit` (1 MiB) because a CFB directory sector can be anywhere in the file and an unbounded scan over 32 MiB is a latency hazard; 1 MiB covers the directory of every real encrypted Office document.

**When the parts are ambiguous, return `ArchiveZip` rather than picking.** An ODF-shaped archive with `content.xml` and `META-INF/manifest.xml` but no readable `mimetype` could be text, spreadsheet, presentation, or drawing. Guessing one would be a silent misidentification that routes the file to the wrong writer in plan 2. `identify()` (Task 9) then falls back to the filename hint, which is a documented downgrade rather than an invented fact.

- [ ] **Step 1: Write the failing test `Text-extraction/libte-detect/test/test_container.cpp`**

```cpp
#include "container.h"

#include "fixtures.h"
#include "zip_builder.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::internal::cfb_has_encrypted_package;
using te::detect::internal::classify_zip;
using te::detect::internal::ContainerInfo;
using te::detect::internal::kCfbScanLimit;
using te::detect::test::bytes_of;
using te::detect::test::build_zip;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;
using te::detect::test::ZipMember;

ContainerInfo classify(const std::vector<ZipMember>& members) {
  const auto buf = build_zip(members);
  return classify_zip(span_of(buf));
}

/// The mimetype entry as OCF requires it: first, STORED, no extra field.
ZipMember mimetype(const std::string& media_type) {
  return {"mimetype", media_type, 0, 0};
}

TEST(ClassifyZip, IdentifiesOoxmlByMainPartName) {
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"},
                      {"_rels/.rels", "<r/>"},
                      {"word/document.xml", "<d/>"}})
                .format,
            Format::OoxmlWord);
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.xml", "<w/>"}}).format,
            Format::OoxmlExcel);
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"}, {"ppt/presentation.xml", "<p/>"}})
                .format,
            Format::OoxmlPowerPoint);
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.bin", "\x01\x02"}})
                .format,
            Format::OoxmlBinary)
      << ".xlsb: the binary part, which plan 2 must refuse to rewrite";
}

// A folder called "word" is not a Word document. Prefix matching would misfire.
TEST(ClassifyZip, DirectoryPrefixAloneIsNotEnough) {
  const ContainerInfo info = classify({{"word/notes.txt", "hello"}, {"word/other.txt", "hi"}});
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "no [Content_Types].xml and no main part: this is a plain archive";
}

TEST(ClassifyZip, IdentifiesOdfAndEpubFromTheMimetypeEntry) {
  struct Case { const char* media_type; Format expected; };
  const Case kCases[] = {
      {"application/epub+zip", Format::Epub},
      {"application/vnd.oasis.opendocument.text", Format::OdfText},
      {"application/vnd.oasis.opendocument.spreadsheet", Format::OdfSpreadsheet},
      {"application/vnd.oasis.opendocument.presentation", Format::OdfPresentation},
      {"application/vnd.oasis.opendocument.graphics", Format::OdfGraphics},
  };
  for (const Case& c : kCases) {
    SCOPED_TRACE(c.media_type);
    const ContainerInfo info =
        classify({mimetype(c.media_type), {"content.xml", "<c/>"},
                  {"META-INF/manifest.xml", "<m/>"}});
    EXPECT_EQ(info.format, c.expected);
  }
}

// OCF requires mimetype to be first and STORED. When it is neither, the content
// read is refused and the answer degrades rather than being invented.
TEST(ClassifyZip, MimetypeMustBeTheFirstEntryAndStored) {
  const ContainerInfo not_first =
      classify({{"content.xml", "<c/>"}, mimetype("application/epub+zip")});
  EXPECT_EQ(not_first.format, Format::ArchiveZip) << "mimetype is not the first entry";

  const ContainerInfo deflated =
      classify({{"mimetype", "application/epub+zip", 8, 0}, {"content.xml", "<c/>"}});
  EXPECT_EQ(deflated.format, Format::ArchiveZip)
      << "DEFLATE-d mimetype: this library never inflates, so it must not guess";
}

TEST(ClassifyZip, UnknownMimetypeValueDegradesToArchiveZip) {
  const ContainerInfo info = classify({mimetype("application/x-something-new"),
                                       {"content.xml", "<c/>"}});
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "an unrecognised media type is reported as a plain archive, never as a near miss";
}

// The ambiguity that must not be resolved by guessing: ODF-shaped, but no
// readable mimetype, so the flavour is unknowable from the parts alone.
TEST(ClassifyZip, OdfShapedWithoutAReadableMimetypeIsArchiveZip) {
  const ContainerInfo info =
      classify({{"content.xml", "<c/>"}, {"META-INF/manifest.xml", "<m/>"}, {"styles.xml", ""}});
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "text, spreadsheet, presentation and drawing are indistinguishable here; "
         "identify() falls back to the filename hint instead of inventing one";
}

TEST(ClassifyZip, PlainArchiveStaysAPlainArchive) {
  EXPECT_EQ(classify({{"a.txt", "x"}, {"b/c.png", "y"}}).format, Format::ArchiveZip);
  EXPECT_EQ(classify({}).format, Format::ArchiveZip) << "an empty zip is still a zip";
}

TEST(ClassifyZip, DetectsOpcSignaturePart) {
  const ContainerInfo info = classify({{"[Content_Types].xml", "<Types/>"},
                                       {"word/document.xml", "<d/>"},
                                       {"_xmlsignatures/sig1.xml", "<s/>"}});
  EXPECT_EQ(info.format, Format::OoxmlWord);
  EXPECT_TRUE(info.is_signed)
      << "OPC signatures are detached from the content, so any rewrite invalidates them "
         "and S0 must know before the §3.3 grant";
}

TEST(ClassifyZip, DetectsOdfSignaturePart) {
  const ContainerInfo info =
      classify({mimetype("application/vnd.oasis.opendocument.text"),
                {"content.xml", "<c/>"},
                {"META-INF/documentsignatures.xml", "<s/>"}});
  EXPECT_EQ(info.format, Format::OdfText);
  EXPECT_TRUE(info.is_signed);
}

TEST(ClassifyZip, UnsignedDocumentIsNotReportedAsSigned) {
  const ContainerInfo info =
      classify({{"[Content_Types].xml", "<Types/>"}, {"word/document.xml", "<d/>"}});
  EXPECT_FALSE(info.is_signed);
  EXPECT_FALSE(info.is_encrypted);
}

TEST(ClassifyZip, DetectsZipEntryEncryptionFlag) {
  const ContainerInfo info = classify({{"[Content_Types].xml", "<Types/>", 0, 0},
                                       {"word/document.xml", "<d/>", 8, 0x0001}});
  EXPECT_TRUE(info.is_encrypted);
  EXPECT_EQ(info.format, Format::OoxmlWord)
      << "still identifiable: the part names are in the clear even when the data is not";
}

TEST(ClassifyZip, AFailedWalkIsReportedNotHidden) {
  const auto text = bytes_of("not a zip");
  const ContainerInfo info = classify_zip(span_of(text));
  EXPECT_TRUE(info.walk_failed);
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "the magic bytes said zip; the structure did not parse. Both facts are reported.";
  EXPECT_FALSE(info.is_signed) << "flags must not be asserted from a walk that failed";
  EXPECT_FALSE(info.is_encrypted);
}

TEST(ClassifyZip, EmptyBufferIsAFailedWalk) {
  const ContainerInfo info = classify_zip({});
  EXPECT_TRUE(info.walk_failed);
  EXPECT_EQ(info.format, Format::ArchiveZip);
}

// --- CFB / encrypted OOXML ------------------------------------------------

/// A CFB header followed by a UTF-16LE directory entry name.
std::vector<std::byte> cfb_with_stream(const std::string& name, std::size_t pad_before) {
  std::vector<std::byte> utf16;
  for (const char c : name) {
    utf16.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    utf16.push_back(std::byte{0});
  }
  return concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                 repeat(std::byte{0}, pad_before), utf16});
}

TEST(CfbEncryptedPackage, FindsTheStreamNameInUtf16) {
  const auto buf = cfb_with_stream("EncryptedPackage", 512);
  EXPECT_TRUE(cfb_has_encrypted_package(span_of(buf)))
      << "[MS-OFFCRYPTO] §1.3.3.4: an encrypted OOXML file is a CFB, not a zip";
}

TEST(CfbEncryptedPackage, APlainCompoundFileIsNotEncrypted) {
  const auto buf = cfb_with_stream("WordDocument", 512);
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)))
      << "a legacy .doc is a CFB too, and is not an encrypted package";
}

TEST(CfbEncryptedPackage, AsciiStreamNameDoesNotMatch) {
  const auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                           repeat(std::byte{0}, 512), bytes_of("EncryptedPackage")});
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)))
      << "CFB directory names are UTF-16LE; matching plain ASCII would be a false positive "
         "on any file that merely mentions the phrase";
}

TEST(CfbEncryptedPackage, ScanIsBoundedAndDegradesHonestly) {
  // The name sits past the scan limit, so it is not found. That is the
  // documented cost bound, not a defect.
  const auto buf = cfb_with_stream("EncryptedPackage", kCfbScanLimit + 4096);
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)));
}

TEST(CfbEncryptedPackage, DegenerateInputIsFalse) {
  EXPECT_FALSE(cfb_has_encrypted_package({}));
  const auto tiny = bytes_of({0xD0, 0xCF});
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(tiny)));
}

TEST(Container, IsNoexcept) {
  static_assert(noexcept(classify_zip({})));
  static_assert(noexcept(cfb_has_encrypted_package({})));
}

}  // namespace
```

- [ ] **Step 2: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" 2>&1 | head -20
```

Expected: FAIL with `container.h: No such file or directory`.

- [ ] **Step 3: Write `Text-extraction/libte-detect/src/container.h`**

```cpp
// Zip-container discrimination and the encrypted-OOXML check. Internal.
#ifndef TE_DETECT_CONTAINER_H
#define TE_DETECT_CONTAINER_H

#include <te/detect.h>

#include <cstddef>
#include <span>

namespace te::detect::internal {

/// Bytes scanned when looking for a CFB stream name. A directory sector can be
/// anywhere in the file, and an unbounded scan over 32 MiB is a latency hazard;
/// 1 MiB covers the directory of every real encrypted Office document.
inline constexpr std::size_t kCfbScanLimit = 1U << 20;

struct ContainerInfo {
  /// The most specific format the part names support, or Format::ArchiveZip.
  /// Never a near miss: an ODF-shaped archive whose flavour is unknowable stays
  /// ArchiveZip so that identify() can fall back to the filename hint.
  Format format{Format::ArchiveZip};
  bool   is_encrypted{};
  bool   is_signed{};
  /// The zip structure could not be read. Flags are then left false, because
  /// asserting them from a failed walk would be asserting a fact we do not have.
  bool   walk_failed{};
};

/// Discriminate a zip from its part names. `buf` must span the end of the file
/// (architecture doc §10.2). Allocates nothing; never inflates anything.
ContainerInfo classify_zip(std::span<const std::byte> buf) noexcept;

/// True when `buf` is an OLE compound file carrying an "EncryptedPackage"
/// stream: [MS-OFFCRYPTO] §1.3.3.4's representation of an encrypted OOXML
/// document, which is not a zip at all.
bool cfb_has_encrypted_package(std::span<const std::byte> buf) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_CONTAINER_H
```

- [ ] **Step 4: Write `Text-extraction/libte-detect/src/container.cpp`**

```cpp
#include "container.h"

#include "reader.h"
#include "zip.h"

#include <cstdint>
#include <string_view>

namespace te::detect::internal {
namespace {

constexpr std::uint32_t kLocalHeaderSig = 0x04034B50U;
constexpr std::size_t kLocalHeaderFixedLen = 30;
/// A media type longer than this is not one we know; bounds the content read.
constexpr std::size_t kMaxMediaTypeLen = 96;

/// What one pass over the part names learned. Bools only: nothing here aliases
/// the buffer, so the ZipEntry::name lifetime rule cannot be violated.
struct Parts {
  bool content_types = false;
  bool word_main = false;
  bool xl_main = false;
  bool ppt_main = false;
  bool xlsb_main = false;
  bool opc_signature = false;
  bool odf_signature = false;
  bool mimetype_first = false;
  std::uint16_t mimetype_method = 0xFFFFU;
  bool first_entry_seen = false;
};

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
  return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool visit_part(const ZipEntry& e, void* user) noexcept {
  auto* p = static_cast<Parts*>(user);
  const std::string_view n = e.name;

  if (!p->first_entry_seen) {
    p->first_entry_seen = true;
    // OCF requires mimetype to be the first entry. Recording "first" rather
    // than "present" is what makes a trailing mimetype not count.
    if (n == "mimetype") {
      p->mimetype_first = true;
      p->mimetype_method = e.method;
    }
  }

  if (n == "[Content_Types].xml") p->content_types = true;
  // Exact main part names, not directory prefixes: an archive that merely
  // contains a folder called "word" is not a Word document.
  else if (n == "word/document.xml") p->word_main = true;
  else if (n == "xl/workbook.xml") p->xl_main = true;
  else if (n == "ppt/presentation.xml") p->ppt_main = true;
  else if (n == "xl/workbook.bin") p->xlsb_main = true;
  else if (n == "META-INF/documentsignatures.xml") p->odf_signature = true;
  else if (starts_with(n, "_xmlsignatures/")) p->opc_signature = true;

  return true;  // always walk the whole (capped) directory
}

/// Media type declared by a STORED `mimetype` entry at offset 0. Empty when it
/// cannot be read. This is the only place entry content is examined, and it is
/// safe because OCF requires the entry be uncompressed -- nothing is inflated.
std::string_view read_mimetype(std::span<const std::byte> buf) noexcept {
  const Reader r(buf);
  bool ok = true;
  if (r.u32(0, ok) != kLocalHeaderSig || !ok) return {};
  const std::uint16_t method = r.u16(8, ok);
  const std::uint16_t name_len = r.u16(26, ok);
  const std::uint16_t extra_len = r.u16(28, ok);
  const std::uint32_t stored_len = r.u32(18, ok);  // compressed size
  if (!ok || method != 0) return {};
  if (r.chars(kLocalHeaderFixedLen, name_len, ok) != "mimetype" || !ok) return {};
  if (stored_len == 0 || stored_len > kMaxMediaTypeLen) return {};
  const std::size_t at = kLocalHeaderFixedLen + name_len + extra_len;
  const std::string_view value = r.chars(at, stored_len, ok);
  if (!ok) return {};
  return value;
}

Format format_for_media_type(std::string_view mt) noexcept {
  if (mt == "application/epub+zip") return Format::Epub;
  if (mt == "application/vnd.oasis.opendocument.text") return Format::OdfText;
  if (mt == "application/vnd.oasis.opendocument.spreadsheet") return Format::OdfSpreadsheet;
  if (mt == "application/vnd.oasis.opendocument.presentation") return Format::OdfPresentation;
  if (mt == "application/vnd.oasis.opendocument.graphics") return Format::OdfGraphics;
  // Unrecognised: report a plain archive rather than the nearest ODF flavour.
  return Format::ArchiveZip;
}

}  // namespace

ContainerInfo classify_zip(std::span<const std::byte> buf) noexcept {
  ContainerInfo out;
  Parts parts;
  const ZipInfo zi = walk_central_directory(buf, &visit_part, &parts);
  if (zi.status != ZipStatus::Ok) {
    // The magic bytes said zip and the structure did not parse. Report both
    // facts and assert no flag we did not establish.
    out.walk_failed = true;
    return out;
  }

  out.is_encrypted = zi.any_entry_encrypted;
  out.is_signed = parts.opc_signature || parts.odf_signature;

  // Precedence: ODF/EPUB first, since a declared media type is the strongest
  // evidence available; then OOXML main parts; then a plain archive.
  if (parts.mimetype_first && parts.mimetype_method == 0) {
    const Format f = format_for_media_type(read_mimetype(buf));
    if (f != Format::ArchiveZip) {
      out.format = f;
      return out;
    }
  }

  if (parts.word_main) out.format = Format::OoxmlWord;
  else if (parts.xlsb_main) out.format = Format::OoxmlBinary;
  else if (parts.xl_main) out.format = Format::OoxmlExcel;
  else if (parts.ppt_main) out.format = Format::OoxmlPowerPoint;
  else out.format = Format::ArchiveZip;

  // [Content_Types].xml without a recognised main part is an OPC package of
  // some kind we do not handle. ArchiveZip is the honest answer; content_types
  // is read only to make that reasoning explicit rather than implicit.
  static_cast<void>(parts.content_types);
  return out;
}

bool cfb_has_encrypted_package(std::span<const std::byte> buf) noexcept {
  static constexpr std::byte kCfbMagic[]{std::byte{0xD0}, std::byte{0xCF}, std::byte{0x11},
                                         std::byte{0xE0}, std::byte{0xA1}, std::byte{0xB1},
                                         std::byte{0x1A}, std::byte{0xE1}};
  // "EncryptedPackage" as CFB stores directory names: UTF-16LE. Matching plain
  // ASCII would false-positive on any file that merely mentions the phrase.
  static constexpr std::byte kName[]{
      std::byte{'E'}, std::byte{0}, std::byte{'n'}, std::byte{0}, std::byte{'c'}, std::byte{0},
      std::byte{'r'}, std::byte{0}, std::byte{'y'}, std::byte{0}, std::byte{'p'}, std::byte{0},
      std::byte{'t'}, std::byte{0}, std::byte{'e'}, std::byte{0}, std::byte{'d'}, std::byte{0},
      std::byte{'P'}, std::byte{0}, std::byte{'a'}, std::byte{0}, std::byte{'c'}, std::byte{0},
      std::byte{'k'}, std::byte{0}, std::byte{'a'}, std::byte{0}, std::byte{'g'}, std::byte{0},
      std::byte{'e'}, std::byte{0}};

  const Reader r(buf);
  if (!r.matches(0, kCfbMagic)) return false;

  const std::size_t span = buf.size() < kCfbScanLimit ? buf.size() : kCfbScanLimit;
  if (span < std::size(kName)) return false;
  const std::size_t last = span - std::size(kName);
  for (std::size_t at = 0; at <= last; ++at) {
    if (r.matches(at, kName)) return true;
  }
  return false;
}

}  // namespace te::detect::internal
```

- [ ] **Step 5: Add to CMake and run**

Add `src/container.cpp` to the library sources and `test/test_container.cpp` to the test sources, keeping both lists alphabetical.

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && \
  ctest --test-dir build --output-on-failure -R 'ClassifyZip|CfbEncryptedPackage|Container'
```

Expected: 19 tests pass.

Note on `read_mimetype`: local file header field offsets are compressed size at 18, name length at 26, extra length at 28 (APPNOTE §4.3.7). Getting 18 and 26 the wrong way round yields a plausible-looking but wrong read, so cross-check them against the builder in `zip_builder.cpp` — it writes the same layout, and `IdentifiesOdfAndEpubFromTheMimetypeEntry` fails loudly if they disagree.

- [ ] **Step 6: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
feat(te-detect): discriminate zip containers and detect encrypted packages

Answers what the magic bytes cannot: whether a PK\x03\x04 file is a .docx,
.xlsx, .pptx, .xlsb, .odt, .ods, .odp, .odg, .epub, or a plain archive. Also
produces the two flags architecture doc §10.2 requires S0 to have before the
§3.3 grant.

Rule provenance:

  * ODF and EPUB declare their type. OCF requires `mimetype` to be the first
    entry, STORED, no extra field, so its content is the media type and sits
    right after the local header at offset 0. This is the only place entry
    content is read, and it is safe precisely because the spec forbids
    compressing it -- the library never inflates anything.

  * OOXML is matched on the main part name, not the directory prefix. An
    archive that merely contains a folder called "word" is not a Word document.

  * is_signed covers both _xmlsignatures/ (ECMA-376 Part 2) and
    META-INF/documentsignatures.xml (ODF). Redaction doc §3.3: OPC signatures
    are detached from the content, so any rewrite invalidates them.

  * An encrypted OOXML file is not a zip. [MS-OFFCRYPTO] §1.3.3.4 makes it a
    CFB carrying an EncryptedPackage stream, and CFB directory names are
    UTF-16LE -- matching plain ASCII would false-positive on any file that
    mentions the phrase. The scan is bounded to 1 MiB; unbounded over 32 MiB is
    a latency hazard.

Ambiguity is never resolved by guessing. An ODF-shaped archive with no readable
mimetype could be text, spreadsheet, presentation or drawing, so it stays
ArchiveZip and identify() falls back to the filename hint -- a documented
downgrade instead of an invented fact. Likewise a failed walk sets walk_failed
and leaves is_signed and is_encrypted false, because asserting a flag from a
walk that did not parse is asserting something we do not know.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 9: `identify()` — the precedence rules

> **Executed together with Task 8** — see the LAYOUT REVISION note at the head of
> Task 8, which governs this task too. No new files: `precedence.h`'s two
> predicates go into `identify.cpp` (or `detect_internal.h` if a test names them),
> and rule 7's rationale must not cite `libte-redact`, which does not exist.

Delivers the one public symbol. Everything before this task produced evidence; this task decides how evidence ranks, which is the whole design of the library in one function.

**Files:**
- Modify: `Text-extraction/libte-detect/src/detect_internal.h`
- Modify: `Text-extraction/libte-detect/src/identify.cpp` (replaces the Task 1 stub)
- Modify: `Text-extraction/libte-detect/test/test_identify.cpp`

**Interfaces:**
- Consumes: `Format`/`info_of` (Task 2), `ExtensionEntry`/`lookup_extension`/`extension_from_hint`/`kMaxExtensionLen` (Task 3), `match_signature` (Task 5), `classify_text`/`TextShape` (Task 6), `classify_zip`/`ContainerInfo`/`cfb_has_encrypted_package` (Task 8).
- Produces: the final behaviour of `te::detect::identify` (Task 1's declared surface, unchanged), plus in namespace `te::detect::internal`: `constexpr bool is_zip_family(Format) noexcept` and `constexpr bool is_text_family(Format) noexcept`.

### The precedence ladder, top to bottom

1. **Empty `head` is `Unknown`, whatever the hint says.** Zero content bytes are zero evidence. `Format` is the routing decision for a writer, and routing an empty buffer to the PDF path is meaningless. The hint is a tiebreaker, never a source of truth.
2. **A magic-byte match wins.** A file renamed `.txt` that is really a PDF resolves to PDF (§10.2).
3. **A zip goes to `classify_zip`.** Its part names are stronger evidence than any filename.
4. **A CFB is checked for an `EncryptedPackage` stream**, which sets `is_encrypted` without changing the format.
5. **Only when the content is genuinely ambiguous may the hint refine the answer**, and only within the family the content already established:
   - zip whose parts were inconclusive → the hint may name a zip-family format;
   - no signature and valid UTF-8 → the hint may name a text-family format.
   Cross-family refinement is refused: a `.png` hint on a zip does not make it a PNG.
6. **Valid UTF-8 with no usable hint is `PlainText`.**
7. **A UTF-16 BOM reports `Binary`.** `Format` answers *how to redact* (Task 2), and `libte-redact` has no UTF-16 writer. Reporting `PlainText` would route the file to the UTF-8 byte path and corrupt it. This one branch is the only line that changes if a UTF-16 writer is ever added.
8. **Anything else is `Binary`**, and the hint may not override it. A blob named `.png` with no PNG magic is not a PNG.

`mime` and `extension` come from `info_of(format)`, except when the hint supplied the format — then the hint entry's own values are used, because they are more specific (`text/x-c` for a `.c` file, where `info_of(PlainText).mime` is only `text/plain`). Both are static storage either way, so the lifetime rule holds.

- [ ] **Step 1: Write `Text-extraction/libte-detect/src/precedence.h`**

```cpp
// Which formats a filename hint is allowed to refine to. Internal.
#ifndef TE_DETECT_PRECEDENCE_H
#define TE_DETECT_PRECEDENCE_H

#include <te/detect.h>

namespace te::detect::internal {

/// Formats whose files are zip archives. A hint may refine an inconclusive zip
/// only to one of these; a .png hint on a zip does not make it a PNG.
constexpr bool is_zip_family(Format f) noexcept {
  switch (f) {
    case Format::OoxmlWord:
    case Format::OoxmlExcel:
    case Format::OoxmlPowerPoint:
    case Format::OoxmlBinary:
    case Format::OdfText:
    case Format::OdfSpreadsheet:
    case Format::OdfPresentation:
    case Format::OdfGraphics:
    case Format::Epub:
      return true;
    default:
      return false;
  }
}

/// Formats whose files are text with no magic bytes. A hint may refine
/// signature-less valid UTF-8 only to one of these.
constexpr bool is_text_family(Format f) noexcept {
  switch (f) {
    case Format::PlainText:
    case Format::Markup:
    case Format::Svg:
    case Format::Json:
    case Format::JsonLines:
    case Format::Notebook:
      return true;
    default:
      return false;
  }
}

}  // namespace te::detect::internal

#endif  // TE_DETECT_PRECEDENCE_H
```

- [ ] **Step 2: Rewrite `Text-extraction/libte-detect/test/test_identify.cpp`**

Replace the file's contents entirely. The two Task 1 tests are kept, because both properties still hold.

```cpp
#include <te/detect.h>

#include "fixtures.h"
#include "precedence.h"
#include "zip_builder.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::identify;
using te::detect::Verdict;
using te::detect::internal::is_text_family;
using te::detect::internal::is_zip_family;
using te::detect::test::bytes_of;
using te::detect::test::build_zip;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;
using te::detect::test::ZipMember;

Verdict id(const std::vector<std::byte>& v, std::string_view hint = {}) {
  return identify(span_of(v), hint);
}

// --- 1. no content is no evidence ---------------------------------------

TEST(Identify, EmptyInputIsUnknown) {
  const Verdict v = identify({}, {});
  EXPECT_EQ(v.format, Format::Unknown);
  EXPECT_EQ(v.mime, "application/octet-stream");
  EXPECT_FALSE(v.is_container);
  EXPECT_FALSE(v.is_encrypted);
  EXPECT_FALSE(v.is_signed);
}

TEST(Identify, EmptyInputStaysUnknownEvenWithAConfidentHint) {
  const Verdict v = identify({}, "report.pdf");
  EXPECT_EQ(v.format, Format::Unknown)
      << "zero content bytes are zero evidence; the hint is a tiebreaker, not a source";
}

TEST(Identify, IsNoexcept) { static_assert(noexcept(identify({}, {}))); }

// --- 2. magic bytes outrank the filename -------------------------------

TEST(Identify, MagicBytesOutrankAMisleadingExtension) {
  const auto pdf = bytes_of("%PDF-1.7\n%%EOF\n");
  const Verdict v = id(pdf, "innocent.txt");
  EXPECT_EQ(v.format, Format::Pdf) << "architecture doc §10.2: the hint is a hint";
  EXPECT_EQ(v.mime, "application/pdf");
  EXPECT_EQ(v.extension, "pdf");
}

TEST(Identify, IdentifiesRasterAndArchiveFamiliesFromContentAlone) {
  EXPECT_EQ(id(bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})).format,
            Format::RasterPng);
  EXPECT_EQ(id(bytes_of({0xFF, 0xD8, 0xFF, 0xE0})).format, Format::Jpeg);
  EXPECT_EQ(id(bytes_of({0x1F, 0x8B, 0x08})).format, Format::ArchiveGzip);
  EXPECT_EQ(id(concat({repeat(std::byte{0}, 257), bytes_of("ustar")})).format,
            Format::ArchiveTar);
}

TEST(Identify, GenericArchivesAreMarkedAsContainers) {
  EXPECT_TRUE(id(bytes_of({0x1F, 0x8B, 0x08})).is_container);
  EXPECT_TRUE(id(bytes_of({0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C})).is_container);
  EXPECT_FALSE(id(bytes_of("%PDF-1.7")).is_container)
      << "is_container says the caller MAY recurse; a PDF is not a recursion target here";
}

// --- 3. zip part names outrank the filename ---------------------------

TEST(Identify, ZipPartNamesResolveTheDocxXlsxOdtEpubAmbiguity) {
  struct Case { std::vector<ZipMember> members; Format expected; const char* mime; };
  const std::vector<Case> kCases = {
      {{{"[Content_Types].xml", "<T/>"}, {"word/document.xml", "<d/>"}},
       Format::OoxmlWord,
       "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
      {{{"[Content_Types].xml", "<T/>"}, {"xl/workbook.xml", "<w/>"}},
       Format::OoxmlExcel,
       "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
      {{{"mimetype", "application/vnd.oasis.opendocument.text", 0, 0},
        {"content.xml", "<c/>"}},
       Format::OdfText,
       "application/vnd.oasis.opendocument.text"},
      {{{"mimetype", "application/epub+zip", 0, 0}, {"META-INF/container.xml", "<c/>"}},
       Format::Epub,
       "application/epub+zip"},
  };
  for (const Case& c : kCases) {
    const auto buf = build_zip(c.members);
    // A deliberately wrong hint, to prove the part names are what decided it.
    const Verdict v = identify(span_of(buf), "misleading.zip");
    EXPECT_EQ(v.format, c.expected);
    EXPECT_EQ(v.mime, c.mime);
    EXPECT_FALSE(v.is_container) << "a document is not a generic archive";
  }
}

TEST(Identify, PropagatesSignedAndEncryptedFlagsFromTheContainer) {
  const auto signed_docx = build_zip({{"[Content_Types].xml", "<T/>"},
                                      {"word/document.xml", "<d/>"},
                                      {"_xmlsignatures/sig1.xml", "<s/>"}});
  const Verdict a = identify(span_of(signed_docx), "a.docx");
  EXPECT_EQ(a.format, Format::OoxmlWord);
  EXPECT_TRUE(a.is_signed);

  const auto enc = build_zip({{"[Content_Types].xml", "<T/>", 0, 0},
                              {"word/document.xml", "<d/>", 8, 0x0001}});
  EXPECT_TRUE(identify(span_of(enc), "b.docx").is_encrypted);
}

TEST(Identify, PlainZipIsAContainer) {
  const auto buf = build_zip({{"a.txt", "x"}, {"b.txt", "y"}});
  const Verdict v = identify(span_of(buf), "bundle.zip");
  EXPECT_EQ(v.format, Format::ArchiveZip);
  EXPECT_TRUE(v.is_container);
}

// --- 4. CFB -----------------------------------------------------------

TEST(Identify, EncryptedOoxmlIsACompoundFileFlaggedEncrypted) {
  std::vector<std::byte> utf16;
  for (const char c : std::string_view("EncryptedPackage")) {
    utf16.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    utf16.push_back(std::byte{0});
  }
  const auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                           repeat(std::byte{0}, 512), utf16});
  const Verdict v = identify(span_of(buf), "protected.docx");
  EXPECT_EQ(v.format, Format::OleCompound)
      << "[MS-OFFCRYPTO] §1.3.3.4: an encrypted OOXML file is a CFB, not a docx";
  EXPECT_TRUE(v.is_encrypted);
}

TEST(Identify, LegacyDocIsACompoundFileAndNotEncrypted) {
  const auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                           repeat(std::byte{0}, 600)});
  const Verdict v = identify(span_of(buf), "old.doc");
  EXPECT_EQ(v.format, Format::OleCompound);
  EXPECT_FALSE(v.is_encrypted);
}

// --- 5. the hint refines only within the established family -----------

TEST(Identify, HintRefinesAnInconclusiveZipWithinTheZipFamily) {
  // ODF-shaped, no readable mimetype: the flavour is unknowable from the parts.
  const auto buf = build_zip({{"content.xml", "<c/>"}, {"META-INF/manifest.xml", "<m/>"}});
  EXPECT_EQ(identify(span_of(buf), "budget.ods").format, Format::OdfSpreadsheet);
  EXPECT_EQ(identify(span_of(buf), "notes.odt").format, Format::OdfText);
  EXPECT_EQ(identify(span_of(buf), {}).format, Format::ArchiveZip)
      << "no hint, no refinement: a plain archive is the honest answer";
}

TEST(Identify, HintCannotRefineAZipAcrossFamilies) {
  const auto buf = build_zip({{"content.xml", "<c/>"}});
  const Verdict v = identify(span_of(buf), "picture.png");
  EXPECT_EQ(v.format, Format::ArchiveZip)
      << "cross-family refinement is refused; the content says zip";
}

TEST(Identify, HintRefinesSignatureLessTextWithinTheTextFamily) {
  const auto json = bytes_of("{\"a\": 1}");
  EXPECT_EQ(id(json, "data.json").format, Format::Json);
  EXPECT_EQ(id(json, "log.jsonl").format, Format::JsonLines);
  EXPECT_EQ(id(bytes_of("{\"cells\":[]}"), "nb.ipynb").format, Format::Notebook);
  EXPECT_EQ(id(bytes_of("<html><body/></html>"), "page.html").format, Format::Markup);
  EXPECT_EQ(id(bytes_of("<svg xmlns=\"...\"/>"), "logo.svg").format, Format::Svg);
}

TEST(Identify, HintSuppliesTheMoreSpecificMimeWhenItSetTheFormat) {
  const Verdict v = id(bytes_of("int main() { return 0; }\n"), "main.c");
  EXPECT_EQ(v.format, Format::PlainText) << "source code is redacted as plain text";
  EXPECT_EQ(v.mime, "text/x-c") << "more specific than info_of(PlainText).mime";
  EXPECT_EQ(v.extension, "c");
}

TEST(Identify, HintCannotRefineTextAcrossFamilies) {
  const Verdict v = id(bytes_of("this is just prose\n"), "photo.png");
  EXPECT_EQ(v.format, Format::PlainText)
      << "the content is valid UTF-8 with no PNG magic; a .png hint cannot make it a PNG";
  EXPECT_EQ(v.mime, "text/plain");
}

// --- 6, 7, 8. the fallbacks -------------------------------------------

TEST(Identify, SignatureLessUtf8WithoutAHintIsPlainText) {
  const Verdict v = id(bytes_of("hello, caf\xC3\xA9\n"));
  EXPECT_EQ(v.format, Format::PlainText);
  EXPECT_EQ(v.mime, "text/plain");
  EXPECT_EQ(v.extension, "txt");
}

TEST(Identify, Utf16TextIsReportedAsBinary) {
  const auto buf = bytes_of({0xFF, 0xFE, 'h', 0x00, 'i', 0x00});
  const Verdict v = identify(span_of(buf), "notes.txt");
  EXPECT_EQ(v.format, Format::Binary)
      << "Format answers HOW to redact, and libte-redact has no UTF-16 writer; "
         "reporting PlainText would route this to the UTF-8 byte path and corrupt it";
}

TEST(Identify, UnrecognisedBinaryIsBinaryAndTheHintCannotOverrideIt) {
  const auto blob = bytes_of({0x03, 0x00, 0x91, 0x7F, 0x00, 0xAB, 0x11, 0x00});
  EXPECT_EQ(identify(span_of(blob), {}).format, Format::Binary);
  EXPECT_EQ(identify(span_of(blob), "photo.png").format, Format::Binary)
      << "a blob named .png with no PNG magic is not a PNG";
}

// --- the returned views must outlive the buffer -----------------------

TEST(Identify, ReturnedViewsSurviveTheInputBuffer) {
  Verdict v;
  {
    const auto buf = bytes_of("%PDF-1.7");
    v = identify(span_of(buf), std::string("scratch.pdf"));
  }  // buf and the hint string are both gone
  EXPECT_EQ(v.mime, "application/pdf") << "views must point into static storage (§10.2)";
  EXPECT_EQ(v.extension, "pdf");
}

// --- the refinement predicates ---------------------------------------

TEST(Precedence, TheTwoFamiliesAreDisjointAndExcludeGenericArchives) {
  for (std::size_t i = 0; i < static_cast<std::size_t>(Format::kCount); ++i) {
    const auto f = static_cast<Format>(i);
    SCOPED_TRACE(i);
    EXPECT_FALSE(is_zip_family(f) && is_text_family(f))
        << "a format cannot be refined to from both families";
  }
  EXPECT_FALSE(is_zip_family(Format::ArchiveZip))
      << "otherwise an inconclusive zip could be 'refined' back to itself, and worse, "
         "a .zip hint would mark a document as a recursable container";
  EXPECT_FALSE(is_text_family(Format::Unknown));
  EXPECT_FALSE(is_text_family(Format::Binary));
}

}  // namespace
```

- [ ] **Step 3: Run it to verify it fails**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R 'Identify' 2>&1 | tail -30
```

Expected: the build succeeds (the stub still satisfies the declaration) and most `Identify` tests FAIL, since the stub returns `Unknown` for everything.

- [ ] **Step 4: Rewrite `Text-extraction/libte-detect/src/identify.cpp`**

Replace the file's contents entirely.

```cpp
#include <te/detect.h>

#include "container.h"
#include "extension_table.h"
#include "format_table.h"
#include "precedence.h"
#include "signature.h"
#include "text.h"

namespace te::detect {
namespace {

using internal::ContainerInfo;
using internal::ExtensionEntry;
using internal::TextShape;

/// Fill mime/extension/is_container from the format table, letting a hint entry
/// override with its more specific values when the hint is what chose `f`.
/// Every view involved is static storage, so the §10.2 lifetime rule holds.
Verdict finish(Verdict v, Format f, const ExtensionEntry* from_hint) noexcept {
  const internal::FormatInfo& fi = internal::info_of(f);
  v.format = f;
  v.mime = fi.mime;
  v.extension = fi.extension;
  v.is_container = fi.is_container;
  if (from_hint != nullptr && from_hint->format == f) {
    v.mime = from_hint->mime;
    v.extension = from_hint->extension;
  }
  return v;
}

}  // namespace

Verdict identify(std::span<const std::byte> head, std::string_view filename_hint) noexcept {
  Verdict v;

  // 1. No content is no evidence. A hint is a tiebreaker, never a source of
  //    truth, and Format is the routing decision for a writer -- routing an
  //    empty buffer anywhere is meaningless. It still goes through finish(), so
  //    mime and extension are populated from the Unknown row rather than left
  //    empty -- a caller must never have to special-case an empty mime.
  if (head.empty()) return finish(v, Format::Unknown, nullptr);

  char scratch[internal::kMaxExtensionLen] = {};
  const std::string_view ext = internal::extension_from_hint(filename_hint, scratch);
  const ExtensionEntry* hint = ext.empty() ? nullptr : internal::lookup_extension(ext);

  const Format sig = internal::match_signature(head);

  // 3. A zip's part names are stronger evidence than any filename.
  if (sig == Format::ArchiveZip) {
    const ContainerInfo ci = internal::classify_zip(head);
    v.is_encrypted = ci.is_encrypted;
    v.is_signed = ci.is_signed;
    // 5. Refinement only when the parts were inconclusive, and only inside the
    //    family the content already established.
    if (ci.format == Format::ArchiveZip && hint != nullptr &&
        internal::is_zip_family(hint->format)) {
      return finish(v, hint->format, hint);
    }
    return finish(v, ci.format, nullptr);
  }

  // 4. A CFB may be an encrypted OOXML package. That sets a flag; it does not
  //    change the format, because the file on disk really is a compound file.
  if (sig == Format::OleCompound) {
    v.is_encrypted = internal::cfb_has_encrypted_package(head);
    return finish(v, Format::OleCompound, nullptr);
  }

  // 2. Any other magic-byte match wins outright.
  if (sig != Format::Unknown) return finish(v, sig, hint);

  switch (internal::classify_text(head)) {
    case TextShape::Utf8:
      // 5, 6.
      if (hint != nullptr && internal::is_text_family(hint->format)) {
        return finish(v, hint->format, hint);
      }
      return finish(v, Format::PlainText, hint);
    case TextShape::Utf16:
      // 7. Format answers HOW to redact and libte-redact has no UTF-16 writer.
      //    Reporting PlainText would route this to the UTF-8 byte path and
      //    corrupt it. If a UTF-16 writer is ever added, this is the one line
      //    that changes.
      return finish(v, Format::Binary, nullptr);
    case TextShape::Binary:
      break;
  }
  // 8. The hint may not override this: a blob named .png with no PNG magic is
  //    not a PNG.
  return finish(v, Format::Binary, nullptr);
}

}  // namespace te::detect
```

Note the `finish(v, Format::PlainText, hint)` call in the UTF-8 branch: `finish` applies the hint's mime only when `from_hint->format == f`, so a `.c` file gets `text/x-c` while a `.png` hint on prose is ignored. That single guard is what makes `HintSuppliesTheMoreSpecificMimeWhenItSetTheFormat` and `HintCannotRefineTextAcrossFamilies` both pass without a second code path.

- [ ] **Step 5: Add `precedence.h` to CMake if headers are listed, and run the full suite**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure
```

Expected: every test in every suite passes.

- [ ] **Step 6: Run the sanitizer build over everything**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build-asan -j"$(nproc)" && ctest --test-dir build-asan --output-on-failure
```

Expected: all pass, no ASan or UBSan report.

- [ ] **Step 7: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect
git commit -m "$(cat <<'EOF'
feat(te-detect): implement identify() and its precedence rules

Every task before this one produced evidence. This one decides how evidence
ranks, which is the library's whole design in one function.

The ladder, and the reason each rung is where it is:

  * Empty head is Unknown whatever the hint says. Zero content bytes are zero
    evidence, and Format is the routing decision for a writer.

  * A magic-byte match wins. §10.2: a file renamed .txt that is really a PDF
    resolves to PDF.

  * A zip's part names outrank any filename; a CFB is additionally checked for
    an EncryptedPackage stream, which sets a flag without changing the format,
    because the file really is a compound file.

  * The hint may refine only genuinely ambiguous content, and only inside the
    family the content already established. An ODF-shaped zip with no readable
    mimetype can become .ods or .odt from its name; it can never become a PNG.
    is_zip_family and is_text_family make that a compile-time-checked list
    rather than a scattering of comparisons, and a test proves they are disjoint
    and exclude ArchiveZip -- otherwise a .zip hint could mark a document as a
    recursable container.

  * UTF-16 text reports Binary, not PlainText. Format answers HOW to redact and
    libte-redact has no UTF-16 writer, so PlainText would route the file to the
    UTF-8 byte path and corrupt it. That branch is the single line that changes
    if a UTF-16 writer is ever added.

  * Unrecognised binary stays Binary and the hint cannot override it.

mime and extension come from the format table, with the hint entry's more
specific values used only when the hint chose the format -- text/x-c for a .c
file, where info_of(PlainText).mime is only text/plain. Both are static storage,
so a Verdict still outlives head, pinned by ReturnedViewsSurviveTheInputBuffer.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Task 10: Hardening — concurrency, fuzzing, the coverage gate, and the install surface

Delivers the evidence that the Mandatory Requirements are actually met rather than merely intended: thread safety proven under TSan, the parsers exercised by a fuzzer, coverage enforced by a gate that fails the build, and an install surface so S3 can consume the library the way §"reused independently" requires.

**Files:**
- Create: `Text-extraction/libte-detect/test/test_concurrency.cpp`
- Create: `Text-extraction/libte-detect/fuzz/fuzz_identify.cpp`
- Create: `Text-extraction/libte-detect/fuzz/CMakeLists.txt`
- Create: `Text-extraction/libte-detect/fuzz/corpus/README.md`
- Create: `Text-extraction/scripts/check-coverage.sh`
- Create: `Text-extraction/scripts/check-no-syscalls.sh`
- Create: `Text-extraction/libte-detect/README.md`
- Modify: `Text-extraction/libte-detect/CMakeLists.txt`

**Interfaces:**
- Consumes: `te::detect::identify` (Task 9) and the test fixtures (Tasks 5, 7).
- Produces: CMake option `TE_DETECT_FUZZ` (default `OFF`); installed target `te::detect` exporting `include/te/detect.h`; two scripts returning non-zero on failure.

- [ ] **Step 1: Write `Text-extraction/libte-detect/test/test_concurrency.cpp`**

The Mandatory Requirements ask for thread safety under concurrent load. The library's claim is stronger than "locked": it has no mutable state at all, so there is nothing to lock. A test cannot prove absence of state, but it can prove that concurrent callers agree, and TSan can prove no unsynchronised access occurred.

```cpp
#include <te/detect.h>

#include "fixtures.h"
#include "zip_builder.h"

#include <gtest/gtest.h>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::identify;
using te::detect::Verdict;
using te::detect::test::bytes_of;
using te::detect::test::build_zip;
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
```

- [ ] **Step 2: Add the test to CMake, build, and run under TSan**

Add `test/test_concurrency.cpp` to the test sources.

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --build build -j"$(nproc)" && ctest --test-dir build --output-on-failure -R Concurrency

cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE=Debug -DTE_SANITIZE=thread \
  -DCMAKE_CXX_COMPILER=g++-11
cmake --build build-tsan -j"$(nproc)"
ctest --test-dir build-tsan --output-on-failure
```

Expected: both pass; TSan reports nothing. `te_apply_sanitizers()` from Task 1 rejects `thread,address` together, which is why TSan gets its own build directory.

- [ ] **Step 3: Write `Text-extraction/libte-detect/fuzz/fuzz_identify.cpp`**

Architecture doc §"Fuzz" requires libFuzzer over `te::detect::identify`, continuous rather than one-shot. `identify` is `noexcept` and total, so the only way it can fail is a crash, a sanitizer report, or a hang — exactly what libFuzzer detects.

```cpp
// libFuzzer entry point for te::detect::identify.
//
// identify() is noexcept and total: every input has an answer. So there is no
// output to assert here -- the oracle is the sanitizer. Any out-of-bounds read
// in the zip walker, the signature matcher, or the UTF-8 validator surfaces as
// an ASan or UBSan report, and any unbounded loop surfaces as a timeout.
#include <te/detect.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  // Split the input: the first byte chooses how many trailing bytes become the
  // filename hint, so the fuzzer explores the hint parser and the content
  // parsers together rather than one at a time.
  if (size == 0) {
    static_cast<void>(te::detect::identify({}, {}));
    return 0;
  }
  const std::size_t hint_len = static_cast<std::size_t>(data[0]) % (size);
  const std::size_t body_len = size - 1 - hint_len < size ? size - 1 - hint_len : 0;

  const auto* bytes = reinterpret_cast<const std::byte*>(data + 1);
  const std::span<const std::byte> head{bytes, body_len};
  const std::string_view hint{reinterpret_cast<const char*>(data + 1 + body_len), hint_len};

  const te::detect::Verdict v = te::detect::identify(head, hint);

  // Two invariants cheap enough to check on every input, and both are real
  // failure modes rather than restatements of the code:
  //   * a returned view must be NUL-terminated static storage, so reading one
  //     past its end must be safe -- ASan catches it if the table is wrong;
  //   * the format must be in range, so a corrupted switch cannot produce an
  //     enumerator that indexes the table out of bounds.
  if (!v.mime.empty()) {
    static_cast<void>(v.mime.data()[v.mime.size()]);
  }
  if (v.format >= te::detect::Format::kCount) {
    __builtin_trap();
  }
  return 0;
}
```

- [ ] **Step 4: Write `Text-extraction/libte-detect/fuzz/CMakeLists.txt`**

```cmake
# libFuzzer needs Clang. The target is opt-in so the normal GCC build is
# unaffected; guarding on the compiler rather than silently skipping means a
# developer who asks for fuzzing and cannot have it is told so.
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR
    "TE_DETECT_FUZZ=ON requires Clang (libFuzzer). Re-run with "
    "-DCMAKE_CXX_COMPILER=clang++ or leave TE_DETECT_FUZZ off.")
endif()

add_executable(te_detect_fuzz fuzz_identify.cpp)
target_link_libraries(te_detect_fuzz PRIVATE libte_detect)
target_compile_options(te_detect_fuzz PRIVATE
  -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
target_link_options(te_detect_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
```

And in `libte-detect/CMakeLists.txt`:

```cmake
option(TE_DETECT_FUZZ "Build the libFuzzer target (requires Clang)" OFF)
if(TE_DETECT_FUZZ)
  add_subdirectory(fuzz)
endif()
```

- [ ] **Step 5: Write `Text-extraction/libte-detect/fuzz/corpus/README.md`**

~~~markdown
# Seed corpus

Drop real files here, one per format family, then run:

```bash
./build-fuzz/libte-detect/fuzz/te_detect_fuzz \
  libte-detect/fuzz/corpus -max_total_time=60 -print_final_stats=1
```

Do not commit customer documents. Seeds must be synthetic or public-domain, and
must not contain content that would be sensitive if it appeared in a crash
report — a libFuzzer crash artifact is the input bytes, and the "no document
content in logs" rule applies to CI artifacts too.

Useful seeds, all constructible from the test suite's own builders:

- a three-part OOXML archive (`[Content_Types].xml`, `_rels/.rels`, `word/document.xml`)
- an ODF archive whose first entry is a STORED `mimetype`
- an eight-byte PNG header, a three-byte JPEG header, a `%PDF-` header
- a CFB header followed by `EncryptedPackage` in UTF-16LE
- a tar header with `ustar` at offset 257
- a text file containing an overlong UTF-8 encoding
~~~

- [ ] **Step 6: Build and run the fuzzer briefly**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ -DTE_DETECT_FUZZ=ON
cmake --build build-fuzz -j"$(nproc)"
./build-fuzz/libte-detect/fuzz/te_detect_fuzz -runs=200000 -max_len=8192 \
  -print_final_stats=1
```

Expected: `Done 200000 runs`, no crashes, no leaks reported. If Clang is not installed, `sudo apt-get install -y clang` first; the FATAL_ERROR in `fuzz/CMakeLists.txt` will have said so explicitly rather than silently producing no target.

- [ ] **Step 7: Write `Text-extraction/scripts/check-no-syscalls.sh`**

```bash
#!/usr/bin/env bash
# The library must not be able to open a file or a socket. Architecture doc:
# S2 has no filesystem-open and no network capability, and libte-detect is
# linked into S3 behind the same seccomp allowlist. A symbol reference is the
# cheapest possible proof, and it fails the build rather than a review.
set -euo pipefail

lib="${1:?usage: check-no-syscalls.sh <path-to-libte_detect.a>}"

forbidden='\b(open|open64|openat|fopen|fopen64|creat|socket|socketpair|connect|bind|accept|execve|execl|execlp|execvp|fork|system|popen|dlopen|ptrace|mmap|shm_open)\b'

undefined="$(nm --undefined-only --demangle "$lib" 2>/dev/null || true)"

if echo "$undefined" | grep -Eq "$forbidden"; then
  echo "FAIL: libte-detect references a forbidden symbol:" >&2
  echo "$undefined" | grep -E "$forbidden" >&2
  exit 1
fi
echo "OK: no filesystem, network, process, or dynamic-loading symbols referenced."
```

`mmap` and `shm_open` are in the list deliberately: the library receives an already-mapped span and must never map anything itself, because mapping is the caller's capability and doing it here would need a syscall the seccomp allowlist denies.

- [ ] **Step 8: Write `Text-extraction/scripts/check-coverage.sh`**

```bash
#!/usr/bin/env bash
# Enforce the 95% line and branch coverage floor from the Mandatory
# Requirements. Fails the build; a number in a report nobody reads is not a gate.
set -euo pipefail

build_dir="${1:-build-cov}"
floor="${2:-95}"

# lcov 1.14's bundled gcov cannot read GCC 11 .gcno files, hence --gcov-tool.
# 1.14 also accepts only source|gcov|graph after --ignore-errors; the
# mismatch/unused/empty names are lcov 2.x and abort 1.14 outright.
lcov --capture --directory "$build_dir" --output-file "$build_dir/coverage.raw" \
  --gcov-tool gcov-11 --rc lcov_branch_coverage=1 \
  --ignore-errors source --ignore-errors gcov

# Restrict to our own sources. GoogleTest and libstdc++ headers would otherwise
# dilute the ratio in whichever direction happens to flatter us.
lcov --extract "$build_dir/coverage.raw" \
  '*/libte-detect/src/*' '*/libte-detect/include/*' \
  --output-file "$build_dir/coverage.info" --rc lcov_branch_coverage=1 \
  --ignore-errors source --ignore-errors gcov

summary="$(lcov --summary "$build_dir/coverage.info" --rc lcov_branch_coverage=1 2>&1)"
echo "$summary"

lines="$(echo "$summary" | sed -n 's/.*lines\.*: \([0-9.]*\)%.*/\1/p')"
branches="$(echo "$summary" | sed -n 's/.*branches\.*: \([0-9.]*\)%.*/\1/p')"

if [[ -z "$lines" || -z "$branches" ]]; then
  echo "FAIL: could not parse coverage percentages from lcov output." >&2
  exit 1
fi

fail=0
awk -v v="$lines" -v f="$floor" 'BEGIN{exit !(v+0 < f+0)}' && {
  echo "FAIL: line coverage ${lines}% is below the ${floor}% floor." >&2; fail=1; }
awk -v v="$branches" -v f="$floor" 'BEGIN{exit !(v+0 < f+0)}' && {
  echo "FAIL: branch coverage ${branches}% is below the ${floor}% floor." >&2; fail=1; }

genhtml "$build_dir/coverage.info" --output-directory "$build_dir/coverage-html" \
  --branch-coverage --ignore-errors source > /dev/null

[[ "$fail" -eq 0 ]] && echo "OK: lines ${lines}%, branches ${branches}%, floor ${floor}%."
exit "$fail"
```

- [ ] **Step 9: Make the scripts executable and run both gates**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
chmod +x scripts/check-no-syscalls.sh scripts/check-coverage.sh

cmake -S . -B build-cov -DCMAKE_BUILD_TYPE=Debug -DTE_COVERAGE=ON \
  -DCMAKE_CXX_COMPILER=g++-11
cmake --build build-cov -j"$(nproc)"
ctest --test-dir build-cov --output-on-failure

./scripts/check-no-syscalls.sh build-cov/libte-detect/libte_detect.a
./scripts/check-coverage.sh build-cov 95
```

Expected: `OK: no filesystem...` and `OK: lines XX%, branches XX%, floor 95%.`

If a line or branch is uncovered, open `build-cov/coverage-html/index.html` and add the missing test. Two classes of gap are legitimate and should be closed by making the code honest rather than by adding a test:
- a defensive `if (!ok)` that no input can reach, such as the post-`find_eocd` check in `zip.cpp` — keep it, and cover it by leaving a comment saying it is unreachable, then confirm lcov still counts the line as executed because the condition is evaluated;
- an unreachable `default:` in a `switch` over a complete enum — remove the `default:` so the compiler's `-Wswitch` becomes the check instead, which removes the uncoverable branch rather than excusing it.

- [ ] **Step 10: Add install rules to `Text-extraction/libte-detect/CMakeLists.txt`**

```cmake
include(GNUInstallDirs)

add_library(te::detect ALIAS libte_detect)

install(TARGETS libte_detect EXPORT teDetectTargets
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(DIRECTORY include/te DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(EXPORT teDetectTargets NAMESPACE te::
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/teDetect"
        FILE teDetectTargets.cmake)
```

Only `include/te/detect.h` is installed. `reader.h`, `zip.h`, `container.h`, `signature.h`, `text.h`, `precedence.h`, `format_table.h`, and `extension_table.h` stay out of the install tree, because `ZipEntry::name` aliases the caller's buffer and nothing outside this library may be given that pointer.

- [ ] **Step 11: Verify the install and the standalone consumer build**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
cmake --install build --prefix /tmp/te-detect-prefix
find /tmp/te-detect-prefix -type f | sort
```

Expected: exactly `lib/libte_detect.a`, `include/te/detect.h`, and the two CMake export files. No internal header appears.

```bash
mkdir -p /tmp/te-consumer && cd /tmp/te-consumer
cat > main.cpp <<'EOF'
#include <te/detect.h>
#include <cstdio>
int main() {
  const std::byte pdf[]{std::byte{'%'}, std::byte{'P'}, std::byte{'D'}, std::byte{'F'},
                        std::byte{'-'}};
  const te::detect::Verdict v = te::detect::identify(pdf, "x.txt");
  std::printf("%.*s\n", static_cast<int>(v.mime.size()), v.mime.data());
  return v.format == te::detect::Format::Pdf ? 0 : 1;
}
EOF
cat > CMakeLists.txt <<'EOF'
cmake_minimum_required(VERSION 3.20)
project(te_consumer CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(teDetect REQUIRED CONFIG)
add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE te::detect)
EOF
cmake -S . -B b -DCMAKE_PREFIX_PATH=/tmp/te-detect-prefix/lib/cmake/teDetect \
  -DCMAKE_CXX_COMPILER=g++-11 && cmake --build b && ./b/consumer
```

Expected: prints `application/pdf` and exits 0. This is the Mandatory Requirement "each component can be built, tested, and reused independently", demonstrated rather than asserted.

Note: `find_package(teDetect CONFIG)` needs a `teDetectConfig.cmake`. Create `Text-extraction/libte-detect/cmake/teDetectConfig.cmake.in` containing:

```cmake
@PACKAGE_INIT@
include("${CMAKE_CURRENT_LIST_DIR}/teDetectTargets.cmake")
```

and in `libte-detect/CMakeLists.txt`:

```cmake
include(CMakePackageConfigHelpers)
configure_package_config_file(cmake/teDetectConfig.cmake.in
  "${CMAKE_CURRENT_BINARY_DIR}/teDetectConfig.cmake"
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/teDetect")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/teDetectConfig.cmake"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/teDetect")
```

- [ ] **Step 12: Write `Text-extraction/libte-detect/README.md`**

Written for an engineer on another team who has to link this library and needs to know what it promises.

~~~markdown
# libte-detect

File-type identification for PromptFence. One function, no dependencies, no
allocation, no syscalls.

`libte-detect` is the single source of truth for what a file is. `pfextractd`
(S2) uses it to route extraction; Content Inspection (S3) uses it to route
redaction. Both must agree, which is why there is one implementation rather than
two.

## Using it

```cpp
#include <te/detect.h>

const te::detect::Verdict v = te::detect::identify(bytes, "invoice.docx");
if (v.format == te::detect::Format::OoxmlWord && !v.is_encrypted && !v.is_signed) {
  // safe to rewrite
}
```

```cmake
find_package(teDetect REQUIRED CONFIG)
target_link_libraries(your_target PRIVATE te::detect)
```

## What it guarantees

- **`noexcept` and allocation-free.** No `new`, no `malloc`, no container.
- **Thread-safe with no locking.** There is no mutable state. All tables are
  `constexpr` static storage. Proven under ThreadSanitizer.
- **No file or socket access.** Enforced by `scripts/check-no-syscalls.sh`,
  which fails the build on a reference to `open`, `socket`, `execve`, `mmap`,
  and friends.
- **Returned views outlive the input.** `mime` and `extension` point into the
  library's own static tables, never into `head` or `filename_hint`. A `Verdict`
  is valid after the buffer is unmapped.
- **Never a silent wrong answer.** Unrecognised input is `Format::Unknown`;
  ambiguous input is reported at the least specific level that is true.
  Truncated input reports what the prefix supports and no more.
- **No logging.** The library never writes anywhere. It cannot leak a filename
  or a byte of content because it has no output channel but its return value.

## What it needs from you

- **`head` should be the whole buffer for zip-family input.** Discriminating a
  `.docx` from a `.odt` from a bare archive requires the central directory,
  which is at the end of the file. A prefix yields `Format::ArchiveZip`. In
  shared-memory mode the whole file is already mapped, so this is free.
- **`filename_hint` is a hint.** Content always wins. The hint is consulted only
  where content is genuinely ambiguous, and only within the family the content
  established.

## Building and testing

```bash
cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-11 && cmake --build build -j
ctest --test-dir build --output-on-failure
```

Sanitizers, coverage, and the fuzzer:

```bash
cmake -S . -B build-asan -DTE_SANITIZE=address,undefined && ctest --test-dir build-asan
cmake -S . -B build-tsan -DTE_SANITIZE=thread          && ctest --test-dir build-tsan
cmake -S . -B build-cov -DTE_COVERAGE=ON && cmake --build build-cov -j
ctest --test-dir build-cov && ../scripts/check-coverage.sh build-cov 95
cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DTE_DETECT_FUZZ=ON
```

Address and thread sanitizers need separate build directories: they are
incompatible, and the build refuses to enable both rather than producing a
binary whose reports cannot be trusted.

## Supported platforms

x86-64 Linux, x86-64 Windows (MSVC 19.29+), x86-64 macOS, arm64 macOS. There is
no target-specific code: ZIP and every signature in the table are defined
little-endian, and values are assembled byte-by-byte, so no endianness `#ifdef`
exists anywhere in the library.
~~~

- [ ] **Step 13: Run everything one final time**

```bash
cd /home/ns-pbasopia/PromptFence/Text-extraction
ctest --test-dir build --output-on-failure
ctest --test-dir build-asan --output-on-failure
ctest --test-dir build-tsan --output-on-failure
./scripts/check-no-syscalls.sh build/libte-detect/libte_detect.a
./scripts/check-coverage.sh build-cov 95
```

Expected: every command exits 0.

- [ ] **Step 14: Commit**

```bash
cd /home/ns-pbasopia/PromptFence
git add Text-extraction/libte-detect Text-extraction/scripts
git commit -m "$(cat <<'EOF'
feat(te-detect): harden with concurrency, fuzzing, coverage gate, install surface

Turns four Mandatory Requirements from intentions into enforced facts.

  * Thread safety. The claim is stronger than "locked": there is no mutable
    state, so there is nothing to lock. A test cannot prove absence of state,
    but eight threads sharing immutable buffers must agree, and TSan reports any
    unsynchronised access even when the answers happen to match. A second test
    asserts the returned mime pointer is the same address in every thread --
    a per-call address would mean the views are not static storage and a Verdict
    could not outlive head.

  * Fuzzing. identify() is noexcept and total, so there is no output to assert;
    the oracle is the sanitizer. Any out-of-bounds read in the zip walker, the
    signature matcher, or the UTF-8 validator becomes an ASan report. The input
    is split so the hint parser and the content parsers are explored together.

  * Coverage. A 95% line and branch floor that exits non-zero, because a number
    in a report nobody reads is not a gate. Restricted to our own sources so
    GoogleTest and libstdc++ headers cannot dilute the ratio either way.

  * No syscalls. nm on the archive, failing the build on a reference to open,
    socket, execve, dlopen, or mmap. mmap is forbidden deliberately: the library
    receives an already-mapped span, and mapping is the caller's capability.

The install surface exports only include/te/detect.h. Every internal header
stays out of the install tree -- ZipEntry::name aliases the caller's buffer, and
nothing outside this library may be handed that pointer. A standalone consumer
project built against the installed package demonstrates the "reused
independently" requirement rather than asserting it.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
)"
```

---

## Deliberately not in this plan

Stated explicitly so the omissions are decisions rather than oversights.

| Not here | Why, and where it goes instead |
| --- | --- |
| A CI matrix building on Windows/MSVC, Intel macOS, and ARM64 macOS | This machine is x86-64 Linux only, so a matrix written here could not be run, and an unrun CI file is a claim rather than evidence. What the plan does instead is remove the need for per-target code: ZIP and every signature are defined little-endian and are assembled byte-by-byte, so no endianness `#ifdef` exists; Task 1's `CMakeLists.txt` hard-fails on MSVC below 19.29 and AppleClang below 13. The matrix belongs in the repo's existing CI configuration once one target beyond Linux is available. |
| `Format::Pdf` refusal logic | `libte-detect` reports PDF accurately. *Refusing* to redact it is plan 2's decision (redaction doc §3.5), and putting a refusal in the detector would give it a verdict vocabulary it must not have. |
| A UTF-16 writer | Out of scope for detection. Task 9 reports `Format::Binary` for UTF-16 input and names the single line that changes if plan 2 ever grows one. |
| Enumerating Xberg's real format list | Deferred spec open item: it needs `xberg_list_supported_formats` against a real build, which is `pfextractd`'s dependency, not this library's. `libte-detect` deliberately does not link `xberg-ffi` (architecture doc §"must not link"). |

---

## Self-review notes

Findings from checking this plan against the two spec documents, all fixed inline:

1. **`Format::Png` did not exist.** Task 2's enumerator is `RasterPng`; Task 2's own test used the wrong name. Fixed.
2. **`identify({}, {})` returned an empty `mime`.** The empty-`head` early return skipped `finish()`, so Task 1's and Task 9's assertion of `application/octet-stream` would have failed. The early return now goes through `finish(v, Format::Unknown, nullptr)`, and the reason is in the comment: a caller must never have to special-case an empty `mime`.
3. **`FakeEndRecordInsideEntryDataIsRejected` did not exercise the code it was named for.** The real end record sits *after* a fake one in entry data, so the backward scan reaches the genuine record first and never rejects anything. Added `FakeEndRecordInsideTheArchiveCommentIsRejected`, where the fake is after the real record and must be rejected, plus `ExhaustingTheEndRecordCandidateBudgetYieldsNoEndRecord` to cover the loop bound.
4. **Nested code fences.** Two steps embed a README whose body contains its own fenced blocks. The outer fences are now `~~~`, so an executor copying the block gets the whole file rather than the first third of it.
5. **Test counts and source ordering.** Corrected the expected pass counts in Tasks 7 and 8, and made Task 5's library source list alphabetical to match the instruction later tasks give.
