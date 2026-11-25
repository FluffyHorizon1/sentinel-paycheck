#!/usr/bin/env bash
# Build the C++17 scorer (native/) with one definition of the hardening flags, shared by `make native`,
# deploy/Dockerfile.api and CI.
#
#   scripts/build-native.sh [release|sanitize] [--build-dir DIR] [--test] [--no-check]
#
#   release   (default) -O2+ with the hardening flags below; the artefact is checked by
#             scripts/check-elf-hardening.sh (full RELRO, NX stack, no TEXTREL, no RWX segments, ...).
#   sanitize  -DPAYCHECK_SANITIZE=ON (ASan + UBSan as defined in native/CMakeLists.txt) for ctest only;
#             _FORTIFY_SOURCE is left off because it interferes with ASan interception.
#   --test    run ctest after building.
#
# Flags follow the OpenSSF "Compiler Options Hardening Guide for C and C++" (2024). native/CMakeLists.txt already
# applies a hardening profile (stack protector, FORTIFY_SOURCE=3, _GLIBCXX_ASSERTIONS, full RELRO, -z defs,
# hidden visibility, -ffp-contract=off, -Werror); this script restates the critical subset so that the guarantee
# does not depend on one file, adds the flags the profile lacks, and then *verifies* the artefact. Each optional
# flag is probed first, so one script works with Debian bookworm's GCC 12 (image build) and Ubuntu 24.04's GCC 13
# (CI) without tripping the project's -Werror.
# Deliberately NOT used:
#   -Wl,-z,nodlopen    the scorer is a shared library that Python loads with dlopen (ctypes).
#   -ffast-math/-Ofast break IEEE-754 semantics and therefore bit-parity with the Python scorer
#                      (docs/specs/MODEL_FORMAT.md requires |delta| <= 1e-12); -ffp-contract=off goes further and
#                      forbids FMA contraction, which differs between x86-64 and arm64.
#   CMAKE_SKIP_RPATH   test executables need their build-tree RUNPATH; the shipped .so gets none (CMake adds one
#                      only for build-tree library dependencies) and check-elf-hardening.sh fails if it ever does.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${PAYCHECK_NATIVE_SRC:-$ROOT/native}"
MODE="release"
BUILD_DIR=""
RUN_TESTS=0
RUN_CHECK=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    release|sanitize) MODE="$1"; shift ;;
    --build-dir) BUILD_DIR="$2"; shift 2 ;;
    --test) RUN_TESTS=1; shift ;;
    --no-check) RUN_CHECK=0; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -f "$SRC_DIR/CMakeLists.txt" ]] || { echo "error: $SRC_DIR/CMakeLists.txt not found" >&2; exit 1; }
if [[ -z "$BUILD_DIR" ]]; then
  if [[ "$MODE" == release ]]; then BUILD_DIR="$SRC_DIR/build"; else BUILD_DIR="$SRC_DIR/build-sanitize"; fi
fi

CXX="${CXX:-c++}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"
probe_dir="$(mktemp -d)"
trap 'rm -rf "$probe_dir"' EXIT
printf 'int main() { return 0; }\n' > "$probe_dir/probe.cpp"

# Accept a flag only if the compiler (and linker) take it without even a warning.
supported() {
  "$CXX" -Werror "$@" "$probe_dir/probe.cpp" -o "$probe_dir/probe" >/dev/null 2>&1
}

cxxflags=(-Wformat -Werror=format-security -ffp-contract=off -fno-strict-overflow -fno-delete-null-pointer-checks)
# shellcheck disable=SC2054  # the commas belong to -Wl,<option> linker syntax, they do not separate elements
ldflags=(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,--as-needed -Wl,--no-copy-dt-needed-entries)
cmake_mode_args=()

if [[ "$MODE" == release ]]; then
  build_type="Release"
  cxxflags+=(-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -D_GLIBCXX_ASSERTIONS
             -fstack-protector-strong -fstack-clash-protection)
  for flag in -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3; do
    if supported -O2 "$flag"; then cxxflags+=("$flag"); else echo "note: $CXX does not support $flag (skipped)"; fi
  done
  case "$(uname -m)" in
    x86_64|amd64)  arch_flag=-fcf-protection=full ;;      # Intel CET: IBT + shadow stack markings
    aarch64|arm64) arch_flag=-mbranch-protection=standard ;; # PAC + BTI
    *)             arch_flag="" ;;
  esac
  if [[ -n "$arch_flag" ]] && supported "$arch_flag"; then cxxflags+=("$arch_flag"); fi
  cmake_mode_args+=(-DPAYCHECK_SANITIZE=OFF)
else
  build_type="RelWithDebInfo"
  cxxflags+=(-fno-omit-frame-pointer)
  cmake_mode_args+=(-DPAYCHECK_SANITIZE=ON)
fi
read -r -a extra_flags <<<"${PAYCHECK_EXTRA_CXXFLAGS:-}"
cxxflags+=(${extra_flags[@]+"${extra_flags[@]}"})

generator=()
if command -v ninja >/dev/null 2>&1; then generator=(-G Ninja); fi

echo "==> configuring $MODE build in $BUILD_DIR"
echo "    CXXFLAGS: ${cxxflags[*]}"
echo "    LDFLAGS:  ${ldflags[*]}"
cmake -S "$SRC_DIR" -B "$BUILD_DIR" ${generator[@]+"${generator[@]}"} \
  -DCMAKE_BUILD_TYPE="$build_type" \
  -DCMAKE_CXX_FLAGS="${cxxflags[*]}" \
  -DCMAKE_SHARED_LINKER_FLAGS="${ldflags[*]}" \
  -DCMAKE_MODULE_LINKER_FLAGS="${ldflags[*]}" \
  -DCMAKE_EXE_LINKER_FLAGS="${ldflags[*]} -pie" \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  "${cmake_mode_args[@]}"
cmake --build "$BUILD_DIR" --parallel "$JOBS"

if [[ "$RUN_TESTS" == 1 ]]; then
  echo "==> ctest ($MODE)"
  if [[ "$MODE" == sanitize ]]; then
    export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=1:strict_string_checks=1:detect_stack_use_after_return=1}"
    export UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}"
  fi
  ctest --test-dir "$BUILD_DIR" --output-on-failure --parallel "$JOBS"
fi

if [[ "$MODE" == release && "$RUN_CHECK" == 1 ]]; then
  mapfile -t libs < <(find "$BUILD_DIR" -maxdepth 2 -name 'libpaycheck_scorer.so*' -type f)
  [[ ${#libs[@]} -gt 0 ]] || { echo "error: libpaycheck_scorer.so not produced in $BUILD_DIR" >&2; exit 1; }
  "$ROOT/scripts/check-elf-hardening.sh" "${libs[@]}"
fi
