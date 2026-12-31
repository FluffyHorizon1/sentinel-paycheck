// libFuzzer harness for the PCTREE/1 parser and evaluator.
//
//   clang++ build (CMake, PAYCHECK_BUILD_FUZZ=ON):  ./pctree_fuzz -max_len=262144 native/tests/corpus/valid
//   any compiler (PAYCHECK_FUZZ_STANDALONE):       ./pctree_fuzz_replay [--mutations N] FILE_OR_DIR...
//
// Properties checked for every input (a violation aborts, which the fuzzer reports as a crash):
//   * parsing terminates without memory errors or undefined behaviour (ASan/UBSan);
//   * an accepted model satisfies output_bound(m) <= kMaxOutputBound, and the bound is sound: for every probe
//     |raw|, |bias| and sum_f |contrib_f| are finite and <= the bound (up to rounding), and the final output
//     lies in [0, 1] (valid_prediction, and predict_batch reports every row valid);
//   * the Saabas identity bias + sum(contrib) == raw holds up to rounding;
//   * batch evaluation equals row-by-row evaluation bit for bit.
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "paycheck/pctree.hpp"

namespace {

namespace pt = paycheck::pctree;

[[noreturn]] void violation(const char* what) {
  std::fprintf(stderr, "pctree_fuzz invariant violated: %s\n", what);
  std::abort();
}

// Rounding-error bound for bias + sum(contrib) - raw: each visited node value enters at most twice and
// every addition contributes at most one ulp of a partial sum bounded by the visited magnitudes.
double identity_bound(const pt::Model& m, const double* x) {
  double magnitude = 1.0 + std::fabs(m.base_score());
  double steps = static_cast<double>(m.n_features()) + 2.0;
  for (const pt::Tree& tree : m.trees()) {
    std::size_t n = 0;
    magnitude += std::fabs(tree.values[0]);
    while (tree.nodes[n].feature >= 0) {
      const pt::Node& node = tree.nodes[n];
      n = static_cast<std::size_t>(pt::round_to_float32(x[static_cast<std::size_t>(node.feature)]) <= node.threshold
                                       ? node.left
                                       : node.right);
      magnitude += 2.0 * std::fabs(tree.values[n]);
      steps += 3.0;
    }
  }
  return 4.0 * steps * std::numeric_limits<double>::epsilon() * magnitude;
}

void exercise(const pt::Model& m, const std::uint8_t* data, std::size_t size) {
  const std::size_t n = m.n_features();
  std::vector<double> rows(n * 4U, 0.0);
  for (std::size_t i = 0; i < n; ++i) {
    rows[n + i] = 1.0;
    rows[2U * n + i] = -1e30;
    // Derive one adversarial row from the input bytes (finite values only).
    double v = 0.0;
    if (size >= sizeof v) {
      std::memcpy(&v, data + (i * 7U) % (size - sizeof v + 1U), sizeof v);
    }
    rows[3U * n + i] = std::isfinite(v) ? v : 0.5;
  }
  const double bound = pt::output_bound(m);
  if (!(bound <= pt::kMaxOutputBound)) violation("accepted model exceeds the output bound");
  // Every computed partial sum is within a factor (1 + k * 2^-53) of a sum of terms bounded by `bound`, with
  // k <= 2,000 * 65,535 additions; 1e-6 covers that with room to spare, 1e-300 covers subnormal rounding.
  const double limit = bound * (1.0 + 1e-6) + 1e-300;
  std::vector<double> contrib(n);
  std::vector<double> batch(4U);
  if (!m.predict_batch(rows.data(), 4U, batch.data())) violation("batch evaluation reported an invalid output");
  for (std::size_t r = 0; r < 4U; ++r) {
    const double* x = rows.data() + r * n;
    const pt::Prediction p = m.predict(x);
    if (!std::isfinite(p.raw)) violation("non-finite raw output");
    if (!(p.value >= 0.0 && p.value <= 1.0)) violation("final output outside [0, 1]");
    if (!pt::valid_prediction(p)) violation("valid_prediction disagrees with the explicit checks");
    if (!(std::fabs(p.raw) <= limit)) violation("raw output exceeds the static output bound");
    if (batch[r] != p.value) violation("batch and single-row outputs differ");
    const double bias = m.contributions(x, contrib.data());
    if (!(std::fabs(bias) <= limit)) violation("bias is non-finite or exceeds the static output bound");
    double total = bias;
    double magnitude = 0.0;
    for (const double c : contrib) {
      if (!std::isfinite(c)) violation("non-finite contribution");
      total += c;
      magnitude += std::fabs(c);
    }
    if (!(magnitude <= limit)) violation("contributions exceed the static output bound");
    if (!(std::fabs(total - p.raw) <= identity_bound(m, x))) violation("Saabas identity");
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  // The seed corpus uses three features; also try the count declared by the input itself so mutated
  // headers with other counts still reach the tree parser.
  std::size_t declared = 3;
  const std::size_t at = text.find("\nn_features ");
  if (at != std::string_view::npos) {
    std::int64_t v = 0;
    const std::size_t start = at + 12U;
    const std::size_t end = text.find('\n', start);
    if (end != std::string_view::npos && pt::detail::parse_uint(text.substr(start, end - start), v) && v > 0 &&
        static_cast<std::uint64_t>(v) <= pt::kMaxFeatures) {
      declared = static_cast<std::size_t>(v);
    }
  }
  pt::Model model;
  pt::ParseError err;
  if (pt::try_parse(text, declared, nullptr, model, err)) {
    exercise(model, data, size);
  } else if (err.message == nullptr || err.message[0] == '\0') {
    violation("rejection without a diagnostic");
  }
  return 0;
}

#if defined(PAYCHECK_FUZZ_STANDALONE)
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>

namespace {

std::uint64_t splitmix64(std::uint64_t& state) {
  std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31U);
}

std::string mutate(const std::string& seed, std::uint64_t& rng) {
  // Huge finite values (1e308, DBL_MAX) and values at the output bound (1e30 and its binary64 neighbours) make
  // mutants that overflow without the bound, and mutants that sit exactly on the accept/reject boundary.
  static const char* const kTokens[] = {"-1", "0", "1", "3", "65535", "65536", "2000", "2001", "nan", "inf", "1e400",
                                        "2e-324", "5e-324", "-0.0", "0.5", "1.5", "-2", "4294967296", "end", "node",
                                        "tree", "cal", "", "1e308", "-1e308", "1.7976931348623157e+308",
                                        "-1.7976931348623157e+308", "1e30", "-1e30", "1.0000000000000002e+30",
                                        "9.999999999999999e+29", "3.333333333333333e+29", "3.333333333333334e+29",
                                        "5e29", "1e29"};
  std::string s = seed;
  const std::uint64_t ops = 1U + splitmix64(rng) % 6U;
  for (std::uint64_t k = 0; k < ops && !s.empty(); ++k) {
    const std::size_t pos = static_cast<std::size_t>(splitmix64(rng) % s.size());
    switch (splitmix64(rng) % 7U) {
      case 0:
        s[pos] = static_cast<char>(splitmix64(rng) % 256U);
        break;
      case 1:
        s.erase(pos, 1U + static_cast<std::size_t>(splitmix64(rng) % 16U));
        break;
      case 2:
        s.insert(pos, 1U, " -.\n0123456789e"[splitmix64(rng) % 15U]);
        break;
      case 3: {
        const std::size_t len = std::min<std::size_t>(s.size() - pos, 1U + static_cast<std::size_t>(splitmix64(rng) % 128U));
        s.insert(pos, s.substr(pos, len));
        break;
      }
      case 4:
        s.resize(pos);
        break;
      case 5: {  // swap two records
        const std::size_t a = s.rfind('\n', pos);
        const std::size_t b = s.find('\n', pos);
        if (a != std::string::npos && b != std::string::npos && b + 1U < s.size()) {
          const std::size_t c = s.find('\n', b + 1U);
          if (c != std::string::npos) {
            const std::string first = s.substr(a + 1U, b - a);
            const std::string second = s.substr(b + 1U, c - b);
            s.replace(a + 1U, c - a, second + first);
          }
        }
        break;
      }
      default: {
        const std::size_t end = s.find_first_of(" \n", pos);
        const std::size_t len = (end == std::string::npos ? s.size() : end) - pos;
        s.replace(pos, len, kTokens[splitmix64(rng) % (sizeof kTokens / sizeof kTokens[0])]);
        break;
      }
    }
  }
  return s;
}

// cpp/path-injection: collect() opens paths taken from argv. pctree_fuzz_replay is a
// local developer and CI driver, not a network service and not part of the shipped
// scorer library. The operator who starts it already has filesystem access; the
// arguments are the corpus files or directories they asked to replay. Each path is
// canonicalised before use, and only a regular file is opened, so a relative or
// symlink argument cannot be read until it has been resolved.
std::filesystem::path resolved_operator_path(const std::filesystem::path& raw) {
  std::error_code ec;
  if (raw.empty()) {
    return {};
  }
  const std::filesystem::path resolved = std::filesystem::weakly_canonical(raw, ec);
  return ec ? raw.lexically_normal() : resolved;
}

void collect(const std::filesystem::path& p, std::vector<std::string>& inputs) {
  std::error_code ec;
  const std::filesystem::path resolved = resolved_operator_path(p);
  if (std::filesystem::is_directory(resolved, ec)) {
    std::vector<std::filesystem::path> files;
    for (const auto& entry : std::filesystem::directory_iterator(resolved, ec)) {
      if (entry.is_regular_file()) files.push_back(entry.path());
    }
    std::sort(files.begin(), files.end());
    for (const auto& f : files) collect(f, inputs);
    return;
  }
  if (!std::filesystem::is_regular_file(resolved, ec)) {
    return;
  }
  std::ifstream in(resolved, std::ios::binary);
  inputs.emplace_back(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void run(const std::string& input) {
  LLVMFuzzerTestOneInput(reinterpret_cast<const std::uint8_t*>(input.data()), input.size());
}

}  // namespace

int main(int argc, char** argv) {
  long mutations = 0;
  std::vector<std::string> inputs;
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--mutations") == 0 && i + 1 < argc) {
      mutations = std::strtol(argv[++i], nullptr, 10);
      continue;
    }
    collect(argv[i], inputs);
  }
  std::uint64_t rng = 0x5045434b5452454bULL;
  long executed = 0;
  for (const std::string& input : inputs) {
    run(input);
    ++executed;
    for (long m = 0; m < mutations; ++m) {
      run(mutate(input, rng));
      ++executed;
    }
  }
  std::printf("pctree_fuzz_replay: %zu inputs, %ld executions, no invariant violations\n", inputs.size(), executed);
  return inputs.empty() ? EXIT_FAILURE : EXIT_SUCCESS;
}
#endif
