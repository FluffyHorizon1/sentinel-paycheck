// Unit tests for paycheck/pctree.hpp: valid models, the float32 decision rule, numerics shared with the
// Python scorer, the malformed corpus (native/tests/corpus, shared with the Python test-suite), resource
// limits and deterministic mutation robustness. Built twice: with std::from_chars and with the strtod
// fallback (PAYCHECK_PCTREE_FORCE_STRTOD).
#include <algorithm>
#include <array>
#include <cfloat>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "harness.hpp"
#include "paycheck/pctree.hpp"

namespace pt = paycheck::pctree;

namespace {

const std::vector<std::string_view> kNames = {"f0", "f1", "f2"};

const char* const kHeader3 =
    "n_features 3\n"
    "feature 0 f0\n"
    "feature 1 f1\n"
    "feature 2 f2\n";

std::string rf_text(bool calibrated) {
  std::string t = "PCTREE 1\nkind rf\n";
  t += kHeader3;
  t += "aggregation mean\nbase_score 0.0\nmax_samples 0\n";
  t += calibrated ? "calibration isotonic 3\ncal 0.1 0.05\ncal 0.5 0.4\ncal 0.9 0.95\n" : "calibration none 0\n";
  t +=
      "n_trees 2\n"
      "tree 0 5\n"
      "node 0 0 0.5 1 2 0.4\n"
      "node 1 -1 0.0 -1 -1 0.1\n"
      "node 2 1 -1.25 3 4 0.7\n"
      "node 3 -1 0.0 -1 -1 0.2\n"
      "node 4 -1 0.0 -1 -1 0.9\n"
      "tree 1 3\n"
      "node 0 2 0.1 1 2 0.5\n"
      "node 1 -1 0.0 -1 -1 0.25\n"
      "node 2 -1 0.0 -1 -1 0.75\n"
      "end\n";
  return t;
}

std::string gb_text() {
  std::string t = "PCTREE 1\nkind gb\n";
  t += kHeader3;
  t +=
      "aggregation sum_logit\nbase_score -0.5\nmax_samples 0\ncalibration none 0\n"
      "n_trees 2\n"
      "tree 0 3\n"
      "node 0 1 2.5 1 2 0.01\n"
      "node 1 -1 0.0 -1 -1 -0.2\n"
      "node 2 -1 0.0 -1 -1 0.3\n"
      "tree 1 5\n"
      "node 0 0 0.1 1 2 0.0\n"
      "node 1 2 -3.0 3 4 -0.05\n"
      "node 2 -1 0.0 -1 -1 0.25\n"
      "node 3 -1 0.0 -1 -1 -0.1\n"
      "node 4 -1 0.0 -1 -1 0.0\n"
      "end\n";
  return t;
}

std::string iforest_text() {
  std::string t = "PCTREE 1\nkind iforest\n";
  t += kHeader3;
  t +=
      "aggregation iforest\nbase_score 0.0\nmax_samples 256\ncalibration none 0\n"
      "n_trees 2\n"
      "tree 0 3\n"
      "node 0 0 0.0 1 2 1.0\n"
      "node 1 -1 0.0 -1 -1 1.0\n"
      "node 2 -1 0.0 -1 -1 5.5\n"
      "tree 1 1\n"
      "node 0 -1 0.0 -1 -1 3.0\n"
      "end\n";
  return t;
}

bool parse(const std::string& text, pt::Model& model, pt::ParseError& err) {
  return pt::try_parse(text, kNames.size(), &kNames, model, err);
}

pt::Model must_parse(const std::string& text) {
  pt::Model model;
  pt::ParseError err;
  const bool ok = parse(text, model, err);
  if (!ok) std::fprintf(stderr, "unexpected parse failure: line %zu: %s\n", err.line, err.message);
  PCT_CHECK(ok);
  return model;
}

double identity_gap(const pt::Model& model, const double* x) {
  std::vector<double> contrib(model.n_features());
  const double bias = model.contributions(x, contrib.data());
  double total = bias;
  for (const double c : contrib) total += c;
  return std::fabs(total - model.predict(x).raw);
}

// Floating-point error bound for the Saabas identity: every visited node value enters at most twice, plus
// the final per-feature sum, each addition contributing at most one ulp of a partial sum <= magnitude.
double identity_bound(const pt::Model& model, const double* x) {
  double magnitude = 1.0 + std::fabs(model.base_score());
  double steps = static_cast<double>(model.n_features()) + 2.0;
  for (const pt::Tree& tree : model.trees()) {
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

std::vector<std::string> corpus_files(const std::string& sub) {
  std::vector<std::string> files;
  const std::filesystem::path dir = std::filesystem::path(pctest::corpus_dir()) / sub;
  std::error_code ec;
  for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
    if (entry.is_regular_file()) files.push_back(entry.path().string());
  }
  std::sort(files.begin(), files.end());
  return files;
}

std::uint64_t bits(double v) {
  std::uint64_t b = 0;
  std::memcpy(&b, &v, sizeof b);
  return b;
}

}  // namespace

PCT_TEST(rf_predictions_and_contributions) {
  const pt::Model m = must_parse(rf_text(false));
  PCT_CHECK(m.kind() == pt::Kind::kRandomForest);
  PCT_CHECK(m.n_features() == 3U && m.n_trees() == 2U && !m.calibrated());
  const double a[3] = {0.0, 0.0, 0.0};
  PCT_CHECK_DEQ(m.predict(a).raw, (0.1 + 0.25) / 2.0);
  const double b[3] = {1.0, -2.0, 0.2};
  PCT_CHECK_DEQ(m.predict(b).raw, (0.2 + 0.75) / 2.0);
  PCT_CHECK_DEQ(m.predict(b).value, m.predict(b).raw);
  double contrib[3] = {0.0, 0.0, 0.0};
  const double bias = m.contributions(b, contrib);
  PCT_CHECK_DEQ(bias, (0.4 + 0.5) / 2.0);
  PCT_CHECK_DEQ(contrib[0], (0.7 - 0.4) / 2.0);
  PCT_CHECK_DEQ(contrib[1], (0.2 - 0.7) / 2.0);
  PCT_CHECK_DEQ(contrib[2], (0.75 - 0.5) / 2.0);
  PCT_CHECK(identity_gap(m, b) <= 1e-15);
}

PCT_TEST(float32_decision_rule_matches_sklearn) {
  // Threshold 0.1 (binary64). float32(0.1) = 0.100000001490116... > 0.1, so x = 0.1 goes RIGHT under the
  // scikit-learn rule although a naive double comparison would send it left.
  const pt::Model m = must_parse(rf_text(false));
  const double at[3] = {0.0, 0.0, 0.1};
  PCT_CHECK_DEQ(m.predict(at).raw, (0.1 + 0.75) / 2.0);
  const double below_f32[3] = {0.0, 0.0, static_cast<double>(std::nextafter(0.1F, 0.0F))};
  PCT_CHECK_DEQ(m.predict(below_f32).raw, (0.1 + 0.25) / 2.0);
  const double just_below_double[3] = {0.0, 0.0, std::nextafter(0.1, 0.0)};  // rounds to 0.1f > 0.1
  PCT_CHECK_DEQ(m.predict(just_below_double).raw, (0.1 + 0.75) / 2.0);
}

PCT_TEST(round_to_float32_saturates_like_numpy) {
  const double fmax = static_cast<double>(FLT_MAX);
  const double tie = 0x1.ffffffp+127;
  const double inf = std::numeric_limits<double>::infinity();
  PCT_CHECK_DEQ(pt::round_to_float32(fmax), fmax);
  PCT_CHECK_DEQ(pt::round_to_float32(std::nextafter(fmax, inf)), fmax);
  PCT_CHECK_DEQ(pt::round_to_float32(std::nextafter(tie, 0.0)), fmax);
  PCT_CHECK_DEQ(pt::round_to_float32(tie), inf);
  PCT_CHECK_DEQ(pt::round_to_float32(-tie), -inf);
  PCT_CHECK_DEQ(pt::round_to_float32(-std::nextafter(tie, 0.0)), -fmax);
  PCT_CHECK_DEQ(pt::round_to_float32(1e300), inf);
  PCT_CHECK_DEQ(pt::round_to_float32(7.006e-46), 0.0);                    // below half the min subnormal
  PCT_CHECK_DEQ(pt::round_to_float32(1e-45), 1.401298464324817e-45);      // rounds to the min subnormal
  PCT_CHECK_DEQ(pt::round_to_float32(0.1), 0.10000000149011612);
  PCT_CHECK_DEQ(pt::round_to_float32(-0.0), -0.0);
}

PCT_TEST(gb_sigmoid_and_contributions) {
  const pt::Model m = must_parse(gb_text());
  const double x[3] = {0.0, 0.0, 0.0};
  const pt::Prediction p = m.predict(x);
  PCT_CHECK_DEQ(p.raw, (-0.5 + -0.2) + 0.0);
  PCT_CHECK_DEQ(p.value, 1.0 / (1.0 + std::exp(0.7)));
  PCT_CHECK_NEAR(p.value, 0.3318122278318339, 1e-16);
  double contrib[3] = {0.0, 0.0, 0.0};
  const double bias = m.contributions(x, contrib);
  PCT_CHECK_DEQ(bias, (-0.5 + 0.01) + 0.0);
  PCT_CHECK_DEQ(contrib[1], -0.2 - 0.01);
  PCT_CHECK_DEQ(contrib[0], -0.05 - 0.0);
  PCT_CHECK_DEQ(contrib[2], 0.0 - -0.05);
  PCT_CHECK(identity_gap(m, x) <= 1e-15);
  const double extreme[3] = {1e30, 1e30, 1e30};
  PCT_CHECK(std::isfinite(m.predict(extreme).value));
}

PCT_TEST(sigmoid_overflow_is_exact_zero) {
  PCT_CHECK_DEQ(pt::sigmoid(-1000.0), 0.0);
  PCT_CHECK_DEQ(pt::sigmoid(1000.0), 1.0);
  PCT_CHECK_DEQ(pt::sigmoid(0.0), 0.5);
}

PCT_TEST(iforest_score_matches_reference) {
  PCT_CHECK_DEQ(pt::average_path_length(0), 0.0);
  PCT_CHECK_DEQ(pt::average_path_length(1), 0.0);
  PCT_CHECK_DEQ(pt::average_path_length(2), 1.0);
  PCT_CHECK_DEQ(pt::average_path_length(256), 10.244770920119917);  // == sklearn _average_path_length([256])
  const pt::Model m = must_parse(iforest_text());
  const double x[3] = {-1.0, 0.0, 0.0};
  const pt::Prediction p = m.predict(x);
  PCT_CHECK_DEQ(p.raw, 2.0);
  PCT_CHECK_DEQ(p.value, 0.8734387579118306);
  PCT_CHECK(p.value > 0.0 && p.value <= 1.0);
  PCT_CHECK(identity_gap(m, x) <= 1e-15);
}

PCT_TEST(isotonic_calibration_matches_numpy_interp) {
  const pt::Model m = must_parse(rf_text(true));
  PCT_CHECK(m.calibrated());
  const double a[3] = {0.0, 0.0, 0.0};  // raw 0.175
  PCT_CHECK_DEQ(m.predict(a).value, (0.4 - 0.05) / (0.5 - 0.1) * (0.175 - 0.1) + 0.05);
  const std::vector<double> xs = {0.1, 0.5, 0.9};
  const std::vector<double> ys = {0.05, 0.4, 0.95};
  PCT_CHECK_DEQ(pt::interp_breakpoints(-1.0, xs, ys), 0.05);
  PCT_CHECK_DEQ(pt::interp_breakpoints(0.1, xs, ys), 0.05);
  PCT_CHECK_DEQ(pt::interp_breakpoints(0.5, xs, ys), 0.4);
  PCT_CHECK_DEQ(pt::interp_breakpoints(0.9, xs, ys), 0.95);
  PCT_CHECK_DEQ(pt::interp_breakpoints(2.0, xs, ys), 0.95);
  const std::vector<double> one_x = {0.3};
  const std::vector<double> one_y = {0.7};
  PCT_CHECK_DEQ(pt::interp_breakpoints(0.0, one_x, one_y), 0.7);
  PCT_CHECK_DEQ(pt::interp_breakpoints(0.9, one_x, one_y), 0.7);
}

PCT_TEST(number_tokens_match_python_float) {
  struct Case {
    const char* token;
    std::uint64_t bits;
    bool accepted;
  };
  // Expected values generated with paycheck.ml.model_format._parse_float (CPython float()).
  const Case cases[] = {
      {"0.1", 0x3fb999999999999aULL, true},
      {"-0.0", 0x8000000000000000ULL, true},
      {"5e-324", 0x0000000000000001ULL, true},
      {"2.5e-324", 0x0000000000000001ULL, true},
      {"2.4703282292062328e-324", 0x0000000000000001ULL, true},
      {"2.4703282292062327e-324", 0, false},
      {"2e-324", 0, false},
      {"1e-310", 0x000012688b70e62bULL, true},
      {"1.7976931348623157e+308", 0x7fefffffffffffffULL, true},
      {"1.7976931348623158e+308", 0x7fefffffffffffffULL, true},
      {"1.7976931348623159e+308", 0, false},
      {"1e400", 0, false},
      {"1e-400", 0, false},
      {"123456789012345678901234567890", 0x45f8ee90ff6c373eULL, true},
      {"0.30000000000000004", 0x3fd3333333333334ULL, true},
      {"1E5", 0x40f86a0000000000ULL, true},
      {"1e+0000000000000000000000000000000000000000001", 0x4024000000000000ULL, true},
      {"0e-999999", 0x0000000000000000ULL, true},
      {"0.0000000000000000000000000000000000000000000000001e-300", 0, false},
      {"-2.2250738585072014e-308", 0x8010000000000000ULL, true},
      {"9007199254740993", 0x4340000000000000ULL, true},
      {"inf", 0, false},
      {"nan", 0, false},
      {"infinity", 0, false},
      {".5", 0, false},
      {"5.", 0, false},
      {"+1", 0, false},
      {"00.5", 0, false},
      {"1e", 0, false},
      {"1e+", 0, false},
      {"0x1p3", 0, false},
      {"1_0", 0, false},
      {"--1", 0, false},
      {"", 0, false},
      {"0.10000000000000000000000000000000000000000000000000000000000000001", 0, false},  // > 64 chars
  };
  for (const Case& c : cases) {
    double v = 0.0;
    const bool ok = pt::detail::parse_double(c.token, v);
    PCT_CHECK(ok == c.accepted);
    if (ok && c.accepted) PCT_CHECK(bits(v) == c.bits);
  }
  std::int64_t i = 0;
  PCT_CHECK(pt::detail::parse_uint("0", i) && i == 0);
  PCT_CHECK(pt::detail::parse_uint("2147483647", i) && i == 2147483647);
  PCT_CHECK(!pt::detail::parse_uint("01", i));
  PCT_CHECK(!pt::detail::parse_uint("-1", i));
  PCT_CHECK(!pt::detail::parse_uint("+1", i));
  PCT_CHECK(!pt::detail::parse_uint("99999999999999999999", i));
  PCT_CHECK(!pt::detail::parse_uint("9999999999999999999", i));  // 19 digits, > INT64_MAX
  PCT_CHECK(pt::detail::parse_child("-1", i) && i == -1);
  PCT_CHECK(!pt::detail::parse_child("-0", i));
  PCT_CHECK(!pt::detail::parse_child("-2", i));
}

PCT_TEST(malformed_corpus_is_rejected) {
  const std::vector<std::string> files = corpus_files("malformed");
  PCT_CHECK(files.size() >= 60U);
  for (const std::string& path : files) {
    const std::string text = pctest::read_file(path);
    pt::Model model;
    pt::ParseError err;
    const bool ok = parse(text, model, err);
    if (ok) std::fprintf(stderr, "malformed input accepted: %s\n", path.c_str());
    PCT_CHECK(!ok);
    PCT_CHECK(err.message != nullptr && std::strlen(err.message) > 0U && std::strlen(err.message) < 80U);
    PCT_CHECK(std::strstr(err.message, "garbage") == nullptr);  // diagnostics never echo input
  }
}

PCT_TEST(valid_corpus_is_accepted) {
  const std::vector<std::string> files = corpus_files("valid");
  PCT_CHECK(files.size() >= 4U);
  for (const std::string& path : files) {
    const pt::Model m = must_parse(pctest::read_file(path));
    const double probes[4][3] = {{0.0, 0.0, 0.0}, {1.0, -1.0, 0.5}, {-3.0, 2.0, 7.0}, {1e30, -1e30, 0.1}};
    for (const auto& x : probes) {
      const pt::Prediction p = m.predict(x);
      PCT_CHECK(std::isfinite(p.raw) && p.value >= 0.0 && p.value <= 1.0);
      PCT_CHECK(identity_gap(m, x) <= identity_bound(m, x));
    }
  }
}

PCT_TEST(schema_names_and_count_are_enforced) {
  const std::string text = rf_text(false);
  pt::Model m;
  pt::ParseError err;
  PCT_CHECK(!pt::try_parse(text, 4, nullptr, m, err));
  const std::vector<std::string_view> wrong = {"f0", "f1", "g2"};
  PCT_CHECK(!pt::try_parse(text, 3, &wrong, m, err));
  const std::vector<std::string_view> reordered = {"f1", "f0", "f2"};
  PCT_CHECK(!pt::try_parse(text, 3, &reordered, m, err));
  PCT_CHECK(pt::try_parse(text, 3, nullptr, m, err));
}

PCT_TEST(resource_limits) {
  pt::Model m;
  pt::ParseError err;
  {  // > 64 MiB is rejected before any byte is examined
    std::string huge(pt::kMaxFileBytes + 1U, 'a');
    PCT_CHECK(!pt::try_parse(huge, 3, &kNames, m, err));
    PCT_CHECK(std::strcmp(err.message, "model file exceeds 64 MiB") == 0);
  }
  const std::string head = std::string("PCTREE 1\nkind rf\n") + kHeader3 +
                           "aggregation mean\nbase_score 0.0\nmax_samples 0\ncalibration none 0\n";
  auto forest = [&head](std::size_t trees) {
    std::string t = head + "n_trees " + std::to_string(trees) + "\n";
    for (std::size_t i = 0; i < trees; ++i) t += "tree " + std::to_string(i) + " 1\nnode 0 -1 0.0 -1 -1 0.5\n";
    return t + "end\n";
  };
  PCT_CHECK(parse(forest(2000), m, err));
  PCT_CHECK(!parse(forest(2001), m, err));
  // 65,535 nodes: a maximal-depth chain (32,767 splits); traversal is iterative and bounded.
  std::string chain = head + "n_trees 1\ntree 0 65535\n";
  for (std::size_t i = 0; i < 65535U; ++i) {
    if (i % 2U == 0U && i + 2U < 65535U) {
      chain += "node " + std::to_string(i) + " 0 " + std::to_string(i / 2U) + ".0 " + std::to_string(i + 1U) + " " +
               std::to_string(i + 2U) + " 0.5\n";
    } else {
      chain += "node " + std::to_string(i) + " -1 0.0 -1 -1 " + (i == 65534U ? "1.0" : "0.0") + "\n";
    }
  }
  chain += "end\n";
  PCT_CHECK(parse(chain, m, err));
  const double deep[3] = {1e9, 0.0, 0.0};
  PCT_CHECK_DEQ(m.predict(deep).raw, 1.0);
  std::string too_many = chain;
  too_many.replace(too_many.find("tree 0 65535"), 12, "tree 0 65536");
  PCT_CHECK(!parse(too_many, m, err));
  // A declared count far larger than the data must fail without allocating for the declared size.
  std::string declared = head + "n_trees 1\ntree 0 65535\nnode 0 -1 0.0 -1 -1 0.5\nend\n";
  PCT_CHECK(!parse(declared, m, err));
}

PCT_TEST(wide_models_round_on_the_fly_identically) {
  // > 512 features takes the allocation-free "round at every visit" path instead of pre-rounding the row.
  for (const std::size_t n : {std::size_t{3}, std::size_t{600}}) {
    std::string t = "PCTREE 1\nkind gb\nn_features " + std::to_string(n) + "\n";
    std::vector<std::string> names;
    for (std::size_t i = 0; i < n; ++i) {
      names.push_back("f" + std::to_string(i));
      t += "feature " + std::to_string(i) + " " + names.back() + "\n";
    }
    const std::string last = std::to_string(n - 1U);
    t += "aggregation sum_logit\nbase_score 0.0\nmax_samples 0\ncalibration none 0\nn_trees 1\ntree 0 3\nnode 0 " + last +
         " 0.1 1 2 0.0\nnode 1 -1 0.0 -1 -1 -1.0\nnode 2 -1 0.0 -1 -1 1.0\nend\n";
    const std::vector<std::string_view> schema(names.begin(), names.end());
    pt::Model m;
    pt::ParseError err;
    PCT_CHECK(pt::try_parse(t, n, &schema, m, err));
    std::vector<double> x(n, 0.0);
    x[n - 1U] = 0.1;  // float32(0.1) > 0.1: right branch on both paths
    PCT_CHECK_DEQ(m.predict(x.data()).raw, 1.0);
    x[n - 1U] = std::nextafter(0.1, 0.0);  // still rounds to float32(0.1): right
    PCT_CHECK_DEQ(m.predict(x.data()).raw, 1.0);
    x[n - 1U] = static_cast<double>(std::nextafter(0.1F, 0.0F));
    PCT_CHECK_DEQ(m.predict(x.data()).raw, -1.0);
    std::vector<double> contrib(n);
    PCT_CHECK_DEQ(m.contributions(x.data(), contrib.data()), 0.0);
    PCT_CHECK_DEQ(contrib[n - 1U], -1.0);
  }
}

PCT_TEST(failed_parse_leaves_output_untouched) {
  pt::Model m = must_parse(gb_text());
  pt::ParseError err;
  PCT_CHECK(!parse("PCTREE 2\n", m, err));
  PCT_CHECK(m.kind() == pt::Kind::kGradientBoosting && m.n_trees() == 2U);
  PCT_CHECK(err.line == 1U);
}

// ------------------------------------------------------------------------------------------------
// Output bound (B8): W = |base| + sum_t (2 I_t + 1) M_t must be <= kMaxOutputBound
// ------------------------------------------------------------------------------------------------

namespace {

// kind gb over f0..f2; every tree is a stump on f0 at 0.5 with node values {root, left leaf, right leaf}.
std::string gb_stumps(const std::string& base, const std::vector<std::array<std::string, 3>>& trees) {
  std::string t = "PCTREE 1\nkind gb\n";
  t += kHeader3;
  t += "aggregation sum_logit\nbase_score " + base + "\nmax_samples 0\ncalibration none 0\n";
  t += "n_trees " + std::to_string(trees.size()) + "\n";
  for (std::size_t i = 0; i < trees.size(); ++i) {
    t += "tree " + std::to_string(i) + " 3\nnode 0 0 0.5 1 2 " + trees[i][0] + "\nnode 1 -1 0.0 -1 -1 " + trees[i][1] +
         "\nnode 2 -1 0.0 -1 -1 " + trees[i][2] + "\n";
  }
  return t + "end\n";
}

// Single-leaf trees of the given kind (gb or iforest) with the given leaf values.
std::string leaves(const std::string& kind, const std::string& base, const std::vector<std::string>& values) {
  const bool gb = kind == "gb";
  std::string t = "PCTREE 1\nkind " + kind + "\n";
  t += kHeader3;
  t += std::string("aggregation ") + (gb ? "sum_logit" : "iforest") + "\nbase_score " + base + "\nmax_samples " +
       (gb ? "0" : "256") + "\ncalibration none 0\nn_trees " + std::to_string(values.size()) + "\n";
  for (std::size_t i = 0; i < values.size(); ++i) {
    t += "tree " + std::to_string(i) + " 1\nnode 0 -1 0.0 -1 -1 " + values[i] + "\n";
  }
  return t + "end\n";
}

bool accepted(const std::string& text) {
  pt::Model m;
  pt::ParseError err;
  return parse(text, m, err);
}

}  // namespace

PCT_TEST(output_bound_definition) {
  // Node values of every node count (internal ones feed the contributions), scaled by 2 * internal + 1.
  PCT_CHECK_DEQ(pt::output_bound(must_parse(gb_text())), (0.5 + 3.0 * 0.3) + 5.0 * 0.25);
  PCT_CHECK_DEQ(pt::output_bound(must_parse(rf_text(false))), (0.0 + 5.0 * 0.9) + 3.0 * 0.75);
  PCT_CHECK_DEQ(pt::output_bound(must_parse(iforest_text())), (0.0 + 3.0 * 5.5) + 1.0 * 3.0);
  PCT_CHECK_DEQ(pt::kMaxOutputBound, 1e30);
  PCT_CHECK(pt::kMaxOutputBound < static_cast<double>(FLT_MAX));
  for (const std::string& path : corpus_files("valid")) {
    PCT_CHECK(pt::output_bound(must_parse(pctest::read_file(path))) <= pt::kMaxOutputBound);
  }
}

PCT_TEST(output_bound_rejects_overflowing_models) {
  // B8 proof of concept (review stream B): +-1e308 leaves make raw +-inf (probability a silent 1 or 0) and the
  // Saabas contributions NaN. Every value is finite, so only the output bound can reject it.
  const std::string poc = gb_stumps("0.0", {{"-1e308", "1e308", "-1e308"}, {"-1e308", "1e308", "-1e308"},
                                            {"1e308", "-1e308", "1e308"}});
  pt::Model m;
  pt::ParseError err;
  PCT_CHECK(!parse(poc, m, err));
  PCT_CHECK(std::strcmp(err.message, "worst-case model output exceeds the output bound") == 0 && err.line == 0U);
  // Exactly at the limit is accepted, the next binary64 value is not: through a leaf, the base score or both.
  PCT_CHECK(accepted(leaves("gb", "0.0", {"1e30"})));
  PCT_CHECK(!accepted(leaves("gb", "0.0", {"1.0000000000000002e+30"})));
  PCT_CHECK(accepted(leaves("gb", "-1e30", {"0.0"})));
  PCT_CHECK(!accepted(leaves("gb", "-1.0000000000000002e+30", {"0.0"})));
  PCT_CHECK(accepted(leaves("gb", "5e29", {"-5e29"})));  // 5e29 + 5e29 == 1e30 exactly
  // The verdict follows binary64 arithmetic in tree order (identically in both parsers): a term below half an
  // ulp of the running bound (ulp(1e30) = 2^47) is absorbed, a larger one is not.
  PCT_CHECK(accepted(leaves("gb", "5e29", {"-5e29", "5e-324"})));
  PCT_CHECK(!accepted(leaves("gb", "5e29", {"-5e29", "1e15"})));
  // The rounded product decides: 3 * fl(1e30 / 3) rounds to exactly 1e30, 3 * its successor does not.
  PCT_CHECK(accepted(gb_stumps("0.0", {{"0.0", "3.333333333333333e+29", "0.0"}})));
  PCT_CHECK(!accepted(gb_stumps("0.0", {{"0.0", "3.333333333333334e+29", "0.0"}})));
  // Internal node values count even when every leaf is 0 (they enter the bias and the contributions).
  PCT_CHECK(!accepted(gb_stumps("0.0", {{"4e29", "0.0", "0.0"}})));
  PCT_CHECK(accepted(gb_stumps("0.0", {{"3e29", "0.0", "0.0"}})));
  // Isolation Forest path lengths: an overflowing sum would give a silent anomaly score of exactly 0.
  PCT_CHECK(accepted(leaves("iforest", "0.0", {"1e30"})));
  PCT_CHECK(!accepted(leaves("iforest", "0.0", {"1e30", "1e30"})));
  PCT_CHECK(!accepted(leaves("iforest", "0.0", {"1.7976931348623157e+308", "1.7976931348623157e+308"})));
}

PCT_TEST(models_at_the_bound_evaluate_finitely) {
  // W == 1e30 exactly: the largest outputs a model can have, all finite; probabilities saturate legitimately.
  const pt::Model m = must_parse(gb_stumps("0.0", {{"0.0", "3.333333333333333e+29", "-3.333333333333333e+29"}}));
  PCT_CHECK_DEQ(pt::output_bound(m), 1e30);
  const double rows[2][3] = {{0.0, 0.0, 0.0}, {1.0, 0.0, 0.0}};
  double batch[2] = {0.0, 0.0};
  PCT_CHECK(m.predict_batch(&rows[0][0], 2, batch));
  for (int r = 0; r < 2; ++r) {
    const pt::Prediction p = m.predict(rows[r]);
    PCT_CHECK(pt::valid_prediction(p) && std::fabs(p.raw) <= 1e30 && batch[r] == p.value);
    double contrib[3] = {0.0, 0.0, 0.0};
    const double bias = m.contributions(rows[r], contrib);
    PCT_CHECK(std::isfinite(bias) && std::isfinite(contrib[0]) && contrib[1] == 0.0 && contrib[2] == 0.0);
  }
  PCT_CHECK_DEQ(m.predict(rows[0]).value, 1.0);
  PCT_CHECK_DEQ(m.predict(rows[1]).value, 0.0);
  const double nan = std::numeric_limits<double>::quiet_NaN();
  const double inf = std::numeric_limits<double>::infinity();
  PCT_CHECK(!pt::valid_prediction(pt::Prediction{inf, 1.0}) && !pt::valid_prediction(pt::Prediction{-inf, 0.0}));
  PCT_CHECK(!pt::valid_prediction(pt::Prediction{0.0, nan}) && !pt::valid_prediction(pt::Prediction{nan, 0.5}));
  PCT_CHECK(!pt::valid_prediction(pt::Prediction{0.0, 1.5}) && pt::valid_prediction(pt::Prediction{-1e30, 0.0}));
}

namespace {

std::uint64_t splitmix64(std::uint64_t& state) {
  std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31U);
}

std::string mutate(const std::string& seed, std::uint64_t& rng) {
  static const char* const kInteresting[] = {"-1", "0", "1", "65535", "65536", "2000", "2001", "nan", "inf",
                                             "1e400", "2e-324", "-0.0", "1.5", "-2", "4294967296", ""};
  std::string s = seed;
  const std::uint64_t ops = 1U + splitmix64(rng) % 4U;
  for (std::uint64_t k = 0; k < ops && !s.empty(); ++k) {
    const std::size_t pos = static_cast<std::size_t>(splitmix64(rng) % s.size());
    switch (splitmix64(rng) % 6U) {
      case 0:
        s[pos] = static_cast<char>(s[pos] ^ static_cast<char>(1U << (splitmix64(rng) % 7U)));
        break;
      case 1:
        s.erase(pos, 1U + static_cast<std::size_t>(splitmix64(rng) % 8U));
        break;
      case 2:
        s.insert(pos, 1U, " 0123456789-.e\nabcdefz_"[splitmix64(rng) % 23U]);
        break;
      case 3: {
        const std::size_t len = std::min<std::size_t>(s.size() - pos, 1U + static_cast<std::size_t>(splitmix64(rng) % 64U));
        s.insert(pos, s.substr(pos, len));
        break;
      }
      case 4:
        s.resize(pos);
        break;
      default: {
        const std::size_t end = s.find_first_of(" \n", pos);
        const std::size_t len = (end == std::string::npos ? s.size() : end) - pos;
        s.replace(pos, len, kInteresting[splitmix64(rng) % (sizeof kInteresting / sizeof kInteresting[0])]);
        break;
      }
    }
  }
  return s;
}

}  // namespace

PCT_TEST(mutations_never_break_invariants) {
  std::vector<std::string> seeds = {rf_text(false), rf_text(true), gb_text(), iforest_text()};
  for (const std::string& path : corpus_files("valid")) seeds.push_back(pctest::read_file(path));
  std::uint64_t rng = 20261125U;
  long accepted = 0;
  for (const std::string& seed : seeds) {
    for (int i = 0; i < 1500; ++i) {
      const std::string text = mutate(seed, rng);
      pt::Model m;
      pt::ParseError err;
      if (!parse(text, m, err)) {
        PCT_CHECK(err.message != nullptr && err.message[0] != '\0');
        continue;
      }
      ++accepted;
      const double x[3] = {static_cast<double>(splitmix64(rng) % 7U) - 3.0, 0.1, -1.25};
      const pt::Prediction p = m.predict(x);
      PCT_CHECK(std::isfinite(p.raw) && p.value >= 0.0 && p.value <= 1.0);
      PCT_CHECK(identity_gap(m, x) <= identity_bound(m, x));
    }
  }
  PCT_CHECK(accepted > 0);
}

int main(int argc, char** argv) { return pctest::run_all(argc, argv); }
