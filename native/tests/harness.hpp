// Minimal, dependency-free test harness for the native scorer tests (run through ctest).
#ifndef PAYCHECK_TESTS_HARNESS_HPP
#define PAYCHECK_TESTS_HARNESS_HPP

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace pctest {

struct TestCase {
  const char* name;
  void (*fn)();
};

inline std::vector<TestCase>& registry() {
  static std::vector<TestCase> tests;
  return tests;
}

inline int& failures() {
  static int count = 0;
  return count;
}

inline long& checks() {
  static long count = 0;
  return count;
}

inline std::string& corpus_dir() {
  static std::string dir;
  return dir;
}

struct Registrar {
  Registrar(const char* name, void (*fn)()) { registry().push_back(TestCase{name, fn}); }
};

inline void report(bool ok, const char* expr, const char* file, int line) {
  ++checks();
  if (!ok) {
    ++failures();
    std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", file, line, expr);
  }
}

inline bool same_double(double a, double b) {
  return (std::isnan(a) && std::isnan(b)) || a == b;
}

inline std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

inline int run_all(int argc, char** argv) {
  if (argc > 1) corpus_dir() = argv[1];
  for (const TestCase& test : registry()) {
    const int before = failures();
    test.fn();
    std::printf("[%s] %s\n", failures() == before ? " OK " : "FAIL", test.name);
  }
  std::printf("%ld checks, %d failures\n", checks(), failures());
  return failures() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

}  // namespace pctest

#define PCT_TEST(name)                                                   \
  static void name();                                                    \
  static const ::pctest::Registrar name##_registrar_instance(#name, &name); \
  static void name()

#define PCT_CHECK(cond) ::pctest::report(static_cast<bool>(cond), #cond, __FILE__, __LINE__)
#define PCT_CHECK_DEQ(a, b) ::pctest::report(::pctest::same_double((a), (b)), #a " == " #b, __FILE__, __LINE__)
#define PCT_CHECK_NEAR(a, b, tol) ::pctest::report(std::fabs((a) - (b)) <= (tol), #a " ~= " #b, __FILE__, __LINE__)

#endif  // PAYCHECK_TESTS_HARNESS_HPP
