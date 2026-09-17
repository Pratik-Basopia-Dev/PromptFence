# The project's coverage policy: te_apply_coverage() instruments one target and
# te_define_coverage_target() defines the aggregating `te-coverage` target.
#
# Before editing: only product code is measured (see the --extract scope below) --
# widening it to test/ inflates the ratio and defeats the gate. gcov must match
# the compiler major version, and coverage must be captured on a clean build tree
# or gcov emits a profiling error and bogus counts.

# Instruments a single target. Optimisation and inlining are off so that line and
# branch counts map back to source.
function(te_apply_coverage target)
  if(NOT TE_COVERAGE)
    return()
  endif()
  if(MSVC)
    message(FATAL_ERROR "TE_COVERAGE requires a GCC or Clang toolchain")
  endif()
  # -fprofile-update=atomic is not optional here. The default counter update is a
  # non-atomic read-modify-write, so test_concurrency.cpp's eight threads racing
  # through identify() corrupt the counters: lcov then reports "negative counts
  # found in tracefile" and understates coverage (measured: 98.9% lines / 94.7%
  # branches with racy counters vs 100%/100% with atomic ones, same tests). Atomic
  # counters cost throughput in an -O0 coverage build and nothing in a real one.
  target_compile_options(${target} PRIVATE --coverage -fprofile-update=atomic
                                           -O0 -g -fno-inline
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
  set(_lcov_common --gcov-tool ${TE_GCOV} --rc lcov_branch_coverage=1
                   --ignore-errors source --ignore-errors gcov)
  add_custom_target(te-coverage
    COMMAND ${TE_LCOV} ${_lcov_common} --directory . --zerocounters -q
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    COMMAND ${TE_LCOV} ${_lcov_common} --directory . --capture
            --output-file coverage.raw -q
    # Keep only product code sources (src/ and include/ trees): test files are
    # ~100% covered by construction, so counting them inflates the ratio and defeats
    # the gate, whose floor is 100% (see scripts/check-coverage.sh). Standard library
    # headers and GoogleTest are also excluded.
    COMMAND ${TE_LCOV} ${_lcov_common} --extract coverage.raw
            "${CMAKE_SOURCE_DIR}/libte-*/src/*" "${CMAKE_SOURCE_DIR}/libte-*/include/*"
            --output-file coverage.info -q
    COMMAND ${TE_GENHTML} --branch-coverage --demangle-cpp
            --output-directory coverage coverage.info
    COMMAND ${CMAKE_COMMAND} -E echo "coverage report: coverage/index.html"
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    VERBATIM USES_TERMINAL)
endfunction()
