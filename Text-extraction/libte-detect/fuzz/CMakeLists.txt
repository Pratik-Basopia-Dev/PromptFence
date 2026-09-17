# Fuzzing targets for identify(). Built only when TE_DETECT_FUZZ (or the
# superbuild's TE_FUZZ) is ON.
#
# Two targets from one harness:
#   te_detect_fuzz             libFuzzer, coverage-guided. Needs Clang.
#   te_detect_fuzz_standalone  same LLVMFuzzerTestOneInput, deterministic driver,
#                              any compiler. Not a replacement -- it exists so the
#                              harness's invariants are still exercised on a
#                              toolchain without libFuzzer.
#
# The sanitizers are the oracle, and they must instrument libte_detect itself, not
# just the harness: an out-of-bounds read happens on a load inside the library, so
# configuring without -DTE_SANITIZE=address;undefined leaves most of the value on
# the table. Hence the warning below rather than a silent weak run.

if("thread" IN_LIST TE_SANITIZE)
  message(FATAL_ERROR
    "The fuzz targets rely on AddressSanitizer as their oracle and cannot be "
    "built with TE_SANITIZE=thread. Use a separate build directory.")
endif()
if(NOT "address" IN_LIST TE_SANITIZE)
  message(WARNING
    "TE_DETECT_FUZZ is ON but TE_SANITIZE does not include 'address'. The harness "
    "will still check its invariants, but an out-of-bounds read inside "
    "libte_detect will not be detected. Re-configure with "
    "-DTE_SANITIZE=address;undefined for a meaningful run.")
endif()

# The seed-corpus generator. It writes files, so it is deliberately a separate
# executable that links the *test* fixtures; nothing here is part of the library.
# Without seeds a coverage-guided run essentially never reaches the central
# directory walk, because a random tail after PK\x05\x06 does not satisfy
# eocd_is_plausible.
add_executable(te_detect_make_corpus make_corpus.cpp ../test/fixtures.cpp)
target_include_directories(te_detect_make_corpus PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../test)
target_link_libraries(te_detect_make_corpus PRIVATE libte_detect)
te_set_warnings(te_detect_make_corpus)

add_executable(te_detect_fuzz_standalone fuzz_identify.cpp fuzz_driver_standalone.cpp)
target_link_libraries(te_detect_fuzz_standalone PRIVATE libte_detect)
te_set_warnings(te_detect_fuzz_standalone)
te_apply_sanitizers(te_detect_fuzz_standalone)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_executable(te_detect_fuzz fuzz_identify.cpp)
  target_link_libraries(te_detect_fuzz PRIVATE libte_detect)
  te_set_warnings(te_detect_fuzz)
  te_apply_sanitizers(te_detect_fuzz)
  target_compile_options(te_detect_fuzz PRIVATE -fsanitize=fuzzer -fno-omit-frame-pointer -g)
  target_link_options(te_detect_fuzz PRIVATE -fsanitize=fuzzer)
  # libte_detect must carry the coverage instrumentation too, or libFuzzer sees
  # only the harness's own edges and its mutations are effectively blind: measured
  # 22 edges without this line, 144 with it, over the same 200k runs. Applied here
  # (to the parent's target) so it exists only in a fuzz build directory.
  target_compile_options(libte_detect PRIVATE -fsanitize=fuzzer-no-link)
else()
  # Loud, because a developer who asked for fuzzing and cannot have the real
  # fuzzer must be told rather than left wondering why no target appeared.
  message(WARNING
    "libFuzzer requires Clang; only te_detect_fuzz_standalone was created. "
    "Re-run with -DCMAKE_CXX_COMPILER=clang++ (Clang 14 or newer) to build "
    "te_detect_fuzz.")
endif()
