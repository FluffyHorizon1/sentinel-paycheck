// Score-time output checks of the C ABI (B8 defence in depth).
//
// The parser's output bound makes a non-finite output impossible for every model it accepts, so these checks
// cannot be reached through the shipped library. This executable compiles src/capi.cpp itself with the bound
// removed (PAYCHECK_PCTREE_UNSAFE_NO_OUTPUT_BOUND_FOR_TESTING together with PAYCHECK_CAPI_UNBOUNDED_TEST_EXECUTABLE,
// see native/CMakeLists.txt; capi.cpp refuses to compile with the first alone), loads the review's overflow
// models and asserts that every entry point fails closed with PC_ERR_NON_FINITE_OUTPUT and writes nothing.
#include <cmath>
#include <cstring>
#include <string>

#include "harness.hpp"
#include "paycheck/pctree_capi.h"

#if !defined(PAYCHECK_PCTREE_UNSAFE_NO_OUTPUT_BOUND_FOR_TESTING)
#error "this test must be built with the output bound compiled out"
#endif

namespace {

const char* const kHeader =
    "n_features 3\n"
    "feature 0 f0\n"
    "feature 1 f1\n"
    "feature 2 f2\n";

// Three stumps on f0 at 0.5. x0 <= 0.5: raw = +inf, probability 1.0 and contribution inf + -inf = NaN;
// x0 > 0.5: raw = -inf, probability 0.0, contributions 0 but bias -inf.
std::string gb_overflow() {
  return std::string("PCTREE 1\nkind gb\n") + kHeader +
         "aggregation sum_logit\nbase_score 0.0\nmax_samples 0\ncalibration none 0\nn_trees 3\n"
         "tree 0 3\nnode 0 0 0.5 1 2 -1e308\nnode 1 -1 0.0 -1 -1 1e308\nnode 2 -1 0.0 -1 -1 -1e308\n"
         "tree 1 3\nnode 0 0 0.5 1 2 -1e308\nnode 1 -1 0.0 -1 -1 1e308\nnode 2 -1 0.0 -1 -1 -1e308\n"
         "tree 2 3\nnode 0 0 0.5 1 2 1e308\nnode 1 -1 0.0 -1 -1 -1e308\nnode 2 -1 0.0 -1 -1 1e308\n"
         "end\n";
}

// Path lengths summing to +inf: raw = +inf and a silent anomaly score of exp2(-inf) = 0.
std::string iforest_overflow() {
  return std::string("PCTREE 1\nkind iforest\n") + kHeader +
         "aggregation iforest\nbase_score 0.0\nmax_samples 256\ncalibration none 0\nn_trees 2\n"
         "tree 0 1\nnode 0 -1 0.0 -1 -1 1.7976931348623157e+308\n"
         "tree 1 1\nnode 0 -1 0.0 -1 -1 1.7976931348623157e+308\n"
         "end\n";
}

void* load(const std::string& text) {
  char err[128];
  void* h = pc_model_load(text.data(), text.size(), 3, err, sizeof err);
  PCT_CHECK(h != nullptr);
  return h;
}

constexpr double kSentinel = 12345.0;

}  // namespace

PCT_TEST(predict_fails_closed_on_non_finite_raw) {
  void* h = load(gb_overflow());
  const double left[3] = {0.0, 0.0, 0.0};   // raw +inf: would be a silent probability of 1
  const double right[3] = {1.0, 0.0, 0.0};  // raw -inf: would be a silent probability of 0
  for (const double* x : {left, right}) {
    double raw = kSentinel;
    double fin = kSentinel;
    PCT_CHECK(pc_model_predict(h, x, 3, &raw, &fin) == PC_ERR_NON_FINITE_OUTPUT);
    PCT_CHECK(raw == kSentinel && fin == kSentinel);  // nothing written
  }
  pc_model_free(h);
}

PCT_TEST(contributions_fail_closed_on_nan_or_infinite_bias) {
  void* h = load(gb_overflow());
  const double left[3] = {0.0, 0.0, 0.0};   // contribution NaN
  const double right[3] = {1.0, 0.0, 0.0};  // contributions 0, bias -inf
  for (const double* x : {left, right}) {
    double contrib[3] = {kSentinel, kSentinel, kSentinel};
    double bias = kSentinel;
    PCT_CHECK(pc_model_contributions(h, x, 3, contrib, &bias) == PC_ERR_NON_FINITE_OUTPUT);
    PCT_CHECK(bias == kSentinel && contrib[0] == kSentinel && contrib[1] == kSentinel && contrib[2] == kSentinel);
  }
  pc_model_free(h);
}

PCT_TEST(batch_fails_closed_and_writes_nothing) {
  void* h = load(gb_overflow());
  const double rows[2][3] = {{0.0, 0.0, 0.0}, {1.0, 0.0, 0.0}};
  double out[2] = {kSentinel, kSentinel};
  PCT_CHECK(pc_model_predict_batch(h, &rows[0][0], 2, 3, out) == PC_ERR_NON_FINITE_OUTPUT);
  PCT_CHECK(out[0] == kSentinel && out[1] == kSentinel);
  pc_model_free(h);
}

PCT_TEST(iforest_overflow_is_not_a_silent_zero_score) {
  void* h = load(iforest_overflow());
  const double x[3] = {0.0, 0.0, 0.0};
  double raw = kSentinel;
  double fin = kSentinel;
  PCT_CHECK(pc_model_predict(h, x, 3, &raw, &fin) == PC_ERR_NON_FINITE_OUTPUT);
  PCT_CHECK(raw == kSentinel && fin == kSentinel);
  double out[1] = {kSentinel};
  PCT_CHECK(pc_model_predict_batch(h, x, 1, 3, out) == PC_ERR_NON_FINITE_OUTPUT && out[0] == kSentinel);
  pc_model_free(h);
}

PCT_TEST(finite_models_are_unaffected) {
  // The checks only reject invalid results: a large but finite model still scores normally in this build.
  void* h = load(std::string("PCTREE 1\nkind gb\n") + kHeader +
                 "aggregation sum_logit\nbase_score 0.0\nmax_samples 0\ncalibration none 0\nn_trees 1\n"
                 "tree 0 3\nnode 0 0 0.5 1 2 0.0\nnode 1 -1 0.0 -1 -1 1e300\nnode 2 -1 0.0 -1 -1 -1e300\nend\n");
  const double x[3] = {0.0, 0.0, 0.0};
  double raw = 0.0;
  double fin = 0.0;
  PCT_CHECK(pc_model_predict(h, x, 3, &raw, &fin) == PC_OK && raw == 1e300 && fin == 1.0);
  double contrib[3];
  double bias = 0.0;
  PCT_CHECK(pc_model_contributions(h, x, 3, contrib, &bias) == PC_OK && contrib[0] == 1e300 && bias == 0.0);
  pc_model_free(h);
}

int main(int argc, char** argv) { return pctest::run_all(argc, argv); }
