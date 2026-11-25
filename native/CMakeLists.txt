# PayCheck (Team Sentinel, CITY2165) - native PCTREE/1 scorer (header-only C++17 + C ABI shared library).
#
#   cmake -S native -B native/build && cmake --build native/build -j2 && ctest --test-dir native/build
#   cmake -S native -B native/build-sanitize -DPAYCHECK_SANITIZE=ON && cmake --build native/build-sanitize -j2 \
#     && ctest --test-dir native/build-sanitize --output-on-failure
#
# Hardening follows the OpenSSF "Compiler Options Hardening Guide for C and C++" (stack protector,
# FORTIFY_SOURCE=3, libstdc++ assertions, full RELRO, immediate binding, non-executable stack, hidden
# visibility) plus -ffp-contract=off so that no FMA contraction can change results versus Python.
cmake_minimum_required(VERSION 3.20)
project(paycheck_scorer VERSION 1.0.0 LANGUAGES CXX)

option(PAYCHECK_SANITIZE "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(PAYCHECK_BUILD_TESTS "Build the C++ unit tests (ctest)" ON)
option(PAYCHECK_BUILD_FUZZ "Build the libFuzzer harness when the toolchain supports -fsanitize=fuzzer" ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
# The optimisation level is part of the hardening profile below, not of the CMake build type.
set(CMAKE_CXX_FLAGS_RELEASE "")
set(CMAKE_CXX_FLAGS_DEBUG "-g")
set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "-g")
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

include(CheckCXXCompilerFlag)
include(CheckCXXSourceCompiles)
include(CheckPIESupported)
check_pie_supported()

add_library(paycheck_hardening INTERFACE)
target_compile_options(paycheck_hardening INTERFACE
  -fstack-protector-strong -fPIC -fvisibility=hidden -ffp-contract=off
  -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wold-style-cast -Wcast-qual
  -Wformat=2 -Wimplicit-fallthrough -Werror)
target_compile_definitions(paycheck_hardening INTERFACE _GLIBCXX_ASSERTIONS)
foreach(flag -fstack-clash-protection -fcf-protection=full)
  string(MAKE_C_IDENTIFIER "HAVE${flag}" var)
  check_cxx_compiler_flag(${flag} ${var})
  if(${var})
    target_compile_options(paycheck_hardening INTERFACE ${flag})
  endif()
endforeach()
target_link_options(paycheck_hardening INTERFACE -Wl,-z,relro,-z,now,-z,noexecstack)

if(PAYCHECK_SANITIZE)
  # ASan/UBSan replace FORTIFY's checked libc wrappers with stronger instrumentation; float-cast-overflow
  # and float-divide-by-zero are not part of -fsanitize=undefined on GCC and are enabled explicitly.
  set(PAYCHECK_SANITIZERS "address,undefined,float-cast-overflow,float-divide-by-zero")
  target_compile_options(paycheck_hardening INTERFACE
    -O1 -U_FORTIFY_SOURCE -fsanitize=${PAYCHECK_SANITIZERS} -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(paycheck_hardening INTERFACE -fsanitize=${PAYCHECK_SANITIZERS})
else()
  # Ubuntu's GCC predefines _FORTIFY_SOURCE; undefine first so the explicit level does not warn (-Werror).
  target_compile_options(paycheck_hardening INTERFACE -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3)
endif()

add_library(paycheck_pctree INTERFACE)
target_include_directories(paycheck_pctree INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(paycheck_scorer SHARED src/capi.cpp)
target_link_libraries(paycheck_scorer PRIVATE paycheck_pctree paycheck_hardening)
set_target_properties(paycheck_scorer PROPERTIES OUTPUT_NAME paycheck_scorer
                      LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/exports.map)
target_link_options(paycheck_scorer PRIVATE -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/exports.map)
if(NOT PAYCHECK_SANITIZE)
  target_link_options(paycheck_scorer PRIVATE -Wl,-z,defs)  # no undefined symbols in the shipped library
endif()

set(PAYCHECK_CORPUS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus)

if(PAYCHECK_BUILD_TESTS)
  enable_testing()

  add_executable(pctree_tests tests/test_pctree.cpp)
  target_link_libraries(pctree_tests PRIVATE paycheck_pctree paycheck_hardening)
  add_test(NAME pctree_unit COMMAND pctree_tests ${PAYCHECK_CORPUS_DIR})

  # Same suite with the strtod fallback compiled in, so the non-from_chars path is tested too.
  add_executable(pctree_tests_strtod tests/test_pctree.cpp)
  target_compile_definitions(pctree_tests_strtod PRIVATE PAYCHECK_PCTREE_FORCE_STRTOD=1)
  target_link_libraries(pctree_tests_strtod PRIVATE paycheck_pctree paycheck_hardening)
  add_test(NAME pctree_unit_strtod COMMAND pctree_tests_strtod ${PAYCHECK_CORPUS_DIR})

  add_executable(pctree_capi_tests tests/test_capi.cpp)
  target_link_libraries(pctree_capi_tests PRIVATE paycheck_scorer paycheck_pctree paycheck_hardening)
  add_test(NAME pctree_capi COMMAND pctree_capi_tests ${PAYCHECK_CORPUS_DIR})

  # The C ABI's score-time output checks are unreachable through the shipped library (the parser's output bound
  # rejects every model that could reach them), so this executable compiles src/capi.cpp itself with the bound
  # compiled out to exercise them. It is never installed; capi.cpp refuses the bypass macro unless the second,
  # test-only definition is present too.
  add_executable(pctree_capi_unbounded_tests tests/test_capi_unbounded.cpp src/capi.cpp)
  target_compile_definitions(pctree_capi_unbounded_tests PRIVATE PAYCHECK_PCTREE_UNSAFE_NO_OUTPUT_BOUND_FOR_TESTING=1
                             PAYCHECK_CAPI_UNBOUNDED_TEST_EXECUTABLE=1)
  target_link_libraries(pctree_capi_unbounded_tests PRIVATE paycheck_pctree paycheck_hardening)
  add_test(NAME pctree_capi_unbounded COMMAND pctree_capi_unbounded_tests)

  # The fuzz harness compiled with a replay/mutation driver: runs everywhere (GCC included), so the
  # corpus and thousands of deterministic mutations are exercised under ASan/UBSan on every build.
  add_executable(pctree_fuzz_replay fuzz/pctree_fuzz.cpp)
  target_compile_definitions(pctree_fuzz_replay PRIVATE PAYCHECK_FUZZ_STANDALONE=1)
  target_link_libraries(pctree_fuzz_replay PRIVATE paycheck_pctree paycheck_hardening)
  add_test(NAME pctree_fuzz_replay
           COMMAND pctree_fuzz_replay --mutations 4000 ${PAYCHECK_CORPUS_DIR}/valid ${PAYCHECK_CORPUS_DIR}/malformed)
endif()

if(PAYCHECK_BUILD_FUZZ AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer,address")
  set(CMAKE_REQUIRED_LINK_OPTIONS "-fsanitize=fuzzer,address")
  check_cxx_source_compiles(
    "#include <cstddef>\n#include <cstdint>\nextern \"C\" int LLVMFuzzerTestOneInput(const std::uint8_t*, std::size_t) { return 0; }"
    PAYCHECK_HAVE_LIBFUZZER)
  unset(CMAKE_REQUIRED_FLAGS)
  unset(CMAKE_REQUIRED_LINK_OPTIONS)
  if(PAYCHECK_HAVE_LIBFUZZER)
    add_executable(pctree_fuzz fuzz/pctree_fuzz.cpp)
    target_link_libraries(pctree_fuzz PRIVATE paycheck_pctree paycheck_hardening)
    target_compile_options(pctree_fuzz PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(pctree_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
    message(STATUS "libFuzzer harness enabled: pctree_fuzz")
  else()
    message(STATUS "clang found but libFuzzer runtime unavailable: skipping pctree_fuzz (replay driver still built)")
  endif()
elseif(PAYCHECK_BUILD_FUZZ)
  message(STATUS "libFuzzer harness requires clang (configure with CXX=clang++); replay driver still built")
endif()
