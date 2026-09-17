#!/usr/bin/env bash
# Gate: line, function, and branch coverage of the shipped sources, enforced at
# 100% by default. Fails the build; a number in a report nobody reads is not a
# gate.
#
# The build directory is deleted and reconfigured from scratch on every run, and
# that is not paranoia. Capturing coverage over an incremental build makes gcov
# emit
#     libgcov profiling error: ... overwriting an existing profile data with a
#     different timestamp
# and then report counts that are a mixture of two builds -- which can read as a
# pass on code that was never executed. A gate that can report success on stale
# data is not a gate, so the only supported mode here is clean.
#
# Toolchain notes for this environment, learned the hard way:
#   * lcov here is 1.14. It accepts only source|gcov|graph after
#     --ignore-errors; the mismatch/unused/empty names are lcov 2.x and make 1.14
#     abort outright.
#   * lcov 1.14's bundled gcov cannot read GCC 11 .gcno files, hence --gcov-tool.
#   * gcovr is not usable here: its interpreter has no _lzma module.
# The lcov invocation deliberately mirrors cmake/TeCoverage.cmake rather than
# inventing a second way to call lcov -- if one changes, change both.
#
# Linux-only CI tooling (lcov, gcov-11, GNU coreutils). The library is portable;
# this script need not be.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${1:-build-cov}"
floor="${2:-100}"
cxx="${CXX:-g++-11}"

cd "$repo_root"

for tool in lcov genhtml gcov-11 cmake ctest; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "FAIL: required tool '$tool' not found on PATH." >&2; exit 1; }
done

lcov_common=(--gcov-tool gcov-11 --rc lcov_branch_coverage=1
             --ignore-errors source --ignore-errors gcov)

# --- Clean build ------------------------------------------------------------
echo "== configuring a clean coverage build in '${build_dir}' (${cxx})"
rm -rf "$build_dir"
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Debug -DTE_COVERAGE=ON \
  -DTE_BUILD_TESTS=ON -DCMAKE_CXX_COMPILER="$cxx" > /dev/null
cmake --build "$build_dir" -j"$(nproc)" > /dev/null
ctest --test-dir "$build_dir" --output-on-failure

# --- Capture ----------------------------------------------------------------
lcov "${lcov_common[@]}" --capture --directory "$build_dir" \
  --output-file "$build_dir/coverage.raw" -q

# Product code only. Widening this to test/ or to GoogleTest inflates the ratio
# and defeats the gate. The library is two source files plus one internal header
# under src/, and one public header under include/.
lcov "${lcov_common[@]}" --extract "$build_dir/coverage.raw" \
  "${repo_root}/libte-*/src/*" "${repo_root}/libte-*/include/*" \
  --output-file "$build_dir/coverage.info" -q

if [[ ! -s "$build_dir/coverage.info" ]]; then
  echo "FAIL: coverage.info is empty -- the --extract pattern matched no source." >&2
  echo "      Check the paths against the real tree before trusting any number." >&2
  exit 1
fi

echo "== files measured"
grep '^SF:' "$build_dir/coverage.info" | sed 's|^SF:|   |'

summary="$(lcov --summary "$build_dir/coverage.info" --rc lcov_branch_coverage=1 2>&1)"
echo "$summary"

lines="$(sed -n 's/.*lines\.*: \([0-9.]*\)%.*/\1/p' <<< "$summary")"
functions="$(sed -n 's/.*functions\.*: \([0-9.]*\)%.*/\1/p' <<< "$summary")"
branches="$(sed -n 's/.*branches\.*: \([0-9.]*\)%.*/\1/p' <<< "$summary")"

if [[ -z "$lines" || -z "$functions" || -z "$branches" ]]; then
  echo "FAIL: could not parse coverage percentages from lcov output." >&2
  exit 1
fi

fail=0
check() {  # check <name> <actual>
  if awk -v v="$2" -v f="$floor" 'BEGIN{exit !(v+0 < f+0)}'; then
    echo "FAIL: $1 coverage is ${2}%, required ${floor}%." >&2
    fail=1
  fi
}
check lines     "$lines"
check functions "$functions"
check branches  "$branches"

# --- Untaken branches -------------------------------------------------------
# The percentage is rounded, so 100.0% can still hide a single untaken branch in a
# large file. BRDA:<line>,<block>,<branch>,<taken>; taken is 0 when the branch was
# evaluated but never went that way, and '-' when the line never ran at all.
# Either one is a real gap: reachable-but-untested (write the test) or provably
# dead (delete the code). There is no third category.
untaken="$(awk -F: '
  /^SF:/   { file = $2 }
  /^BRDA:/ { n = split($2, a, ","); if (a[n] == "0" || a[n] == "-")
               printf "   %s:%s  block %s branch %s (taken=%s)\n", file, a[1], a[2], a[3], a[n] }
' "$build_dir/coverage.info")"

if [[ -n "$untaken" ]]; then
  echo "FAIL: branches present in the report but never taken:" >&2
  echo "$untaken" >&2
  fail=1
else
  echo "OK: no BRDA entry with taken=0 or taken=- (every branch went both ways)."
fi

genhtml "$build_dir/coverage.info" --output-directory "$build_dir/coverage-html" \
  --branch-coverage --demangle-cpp --ignore-errors source > /dev/null
echo "   html report: ${build_dir}/coverage-html/index.html"

if [[ "$fail" -eq 0 ]]; then
  echo "OK: lines ${lines}%, functions ${functions}%, branches ${branches}%, floor ${floor}%."
fi
exit "$fail"
