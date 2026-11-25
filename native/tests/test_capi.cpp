// Tests of the exported C ABI (linked against libpaycheck_scorer.so): argument validation, error-buffer
// handling, handle checks and agreement between the single-row, contribution and batch entry points.
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "harness.hpp"
#include "paycheck/pctree_capi.h"

namespace {

const char* const kModel =
    "PCTREE 1\n"
    "kind gb\n"
    "n_features 3\n"
    "feature 0 f0\n"
    "feature 1 f1\n"
    "feature 2 f2\n"
    "aggregation sum_logit\n"
    "base_score -0.5\n"
    "max_samples 0\n"
    "calibration isotonic 2\n"
    "cal 0.2 0.1\n"
    "cal 0.8 0.9\n"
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

void* load_ok() {
  char err[128];
  void* h = pc_model_load(kModel, std::strlen(kModel), 3, err, sizeof err);
  PCT_CHECK(h != nullptr);
  return h;
}

}  // namespace

PCT_TEST(version_string) {
  const char* v = pc_version();
  PCT_CHECK(v != nullptr && std::strncmp(v, "pctree/1 ", 9) == 0);
  PCT_CHECK(std::strcmp(v, "pctree/1 libpaycheck_scorer/1.1.0") == 0);
  PCT_CHECK(PC_ERR_NON_FINITE_OUTPUT == -6);
}

PCT_TEST(load_enforces_the_output_bound) {
  // B8 proof of concept: every value is finite, but the worst-case sum is not; refused before any scoring.
  std::string poc(kModel);
  poc.replace(poc.find("node 1 -1 0.0 -1 -1 -0.2"), 24, "node 1 -1 0.0 -1 -1 1e308");
  char err[128];
  PCT_CHECK(pc_model_load(poc.data(), poc.size(), 3, err, sizeof err) == nullptr);
  PCT_CHECK(std::strstr(err, "output bound") != nullptr);
}

PCT_TEST(wide_model_contributions_use_heap_scratch) {
  // > 512 features: contributions are computed into heap scratch memory, with the same results.
  const std::size_t n = 600;
  std::string text = "PCTREE 1\nkind gb\nn_features " + std::to_string(n) + "\n";
  for (std::size_t i = 0; i < n; ++i) text += "feature " + std::to_string(i) + " f" + std::to_string(i) + "\n";
  text += "aggregation sum_logit\nbase_score 0.25\nmax_samples 0\ncalibration none 0\nn_trees 1\ntree 0 3\n"
          "node 0 599 0.1 1 2 0.5\nnode 1 -1 0.0 -1 -1 -1.0\nnode 2 -1 0.0 -1 -1 1.0\nend\n";
  char err[128];
  void* h = pc_model_load(text.data(), text.size(), n, err, sizeof err);
  PCT_CHECK(h != nullptr);
  std::vector<double> x(n, 0.0);
  std::vector<double> contrib(n, 12345.0);
  double bias = 0.0;
  PCT_CHECK(pc_model_contributions(h, x.data(), n, contrib.data(), &bias) == PC_OK);
  PCT_CHECK(bias == 0.75 && contrib[599] == -1.5 && contrib[0] == 0.0);
  double raw = 0.0;
  double fin = 0.0;
  PCT_CHECK(pc_model_predict(h, x.data(), n, &raw, &fin) == PC_OK && raw == -0.75);
  pc_model_free(h);
}

PCT_TEST(load_reports_errors_without_echo) {
  char err[128];
  std::memset(err, 'x', sizeof err);
  PCT_CHECK(pc_model_load(kModel, std::strlen(kModel), 4, err, sizeof err) == nullptr);
  PCT_CHECK(std::strstr(err, "feature count") != nullptr);
  const std::string bad = std::string(kModel) + "SECRET-CONTENT\n";
  PCT_CHECK(pc_model_load(bad.data(), bad.size(), 3, err, sizeof err) == nullptr);
  PCT_CHECK(std::strstr(err, "SECRET") == nullptr);
  PCT_CHECK(pc_model_load(nullptr, 10, 3, err, sizeof err) == nullptr);
  // Oversized length is rejected before the buffer is read.
  const char tiny[1] = {'P'};
  PCT_CHECK(pc_model_load(tiny, std::size_t{1} << 40U, 3, err, sizeof err) == nullptr);
  PCT_CHECK(std::strstr(err, "64 MiB") != nullptr);
  // Error buffer edge cases: errlen 0 leaves the buffer alone, errlen 1 writes only the terminator.
  char small[8];
  std::memset(small, 'x', sizeof small);
  PCT_CHECK(pc_model_load(kModel, 3, 3, small, 0) == nullptr);
  PCT_CHECK(small[0] == 'x');
  PCT_CHECK(pc_model_load(kModel, 3, 3, small, 1) == nullptr);
  PCT_CHECK(small[0] == '\0');
  PCT_CHECK(pc_model_load(kModel, 3, 3, small, sizeof small) == nullptr);
  PCT_CHECK(std::strlen(small) == sizeof small - 1U);
  PCT_CHECK(pc_model_load(kModel, 3, 3, nullptr, 64) == nullptr);
}

PCT_TEST(schema_entry_point) {
  char err[128];
  const char* good[] = {"f0", "f1", "f2"};
  void* h = pc_model_load_with_schema(kModel, std::strlen(kModel), good, 3, err, sizeof err);
  PCT_CHECK(h != nullptr);
  pc_model_free(h);
  const char* wrong[] = {"f0", "f2", "f1"};
  PCT_CHECK(pc_model_load_with_schema(kModel, std::strlen(kModel), wrong, 3, err, sizeof err) == nullptr);
  const char* with_null[] = {"f0", nullptr, "f2"};
  PCT_CHECK(pc_model_load_with_schema(kModel, std::strlen(kModel), with_null, 3, err, sizeof err) == nullptr);
  const std::string long_name(200, 'a');
  const char* too_long[] = {"f0", "f1", long_name.c_str()};
  PCT_CHECK(pc_model_load_with_schema(kModel, std::strlen(kModel), too_long, 3, err, sizeof err) == nullptr);
  PCT_CHECK(pc_model_load_with_schema(kModel, std::strlen(kModel), good, 0, err, sizeof err) == nullptr);
  PCT_CHECK(pc_model_load_with_schema(kModel, std::strlen(kModel), nullptr, 3, err, sizeof err) == nullptr);
}

PCT_TEST(predict_validates_arguments) {
  void* h = load_ok();
  PCT_CHECK(pc_model_num_features(h) == 3U);
  PCT_CHECK(pc_model_kind(h) == PC_KIND_GB);
  const double x[3] = {0.0, 0.0, 0.0};
  double raw = 12345.0;
  double fin = 12345.0;
  PCT_CHECK(pc_model_predict(nullptr, x, 3, &raw, &fin) == PC_ERR_NULL_ARGUMENT);
  PCT_CHECK(pc_model_predict(h, nullptr, 3, &raw, &fin) == PC_ERR_NULL_ARGUMENT);
  PCT_CHECK(pc_model_predict(h, x, 3, nullptr, &fin) == PC_ERR_NULL_ARGUMENT);
  PCT_CHECK(pc_model_predict(h, x, 2, &raw, &fin) == PC_ERR_DIMENSION);
  PCT_CHECK(pc_model_predict(h, x, 4, &raw, &fin) == PC_ERR_DIMENSION);
  const double nan_x[3] = {0.0, std::numeric_limits<double>::quiet_NaN(), 0.0};
  const double inf_x[3] = {0.0, 0.0, -std::numeric_limits<double>::infinity()};
  PCT_CHECK(pc_model_predict(h, nan_x, 3, &raw, &fin) == PC_ERR_NON_FINITE);
  PCT_CHECK(pc_model_predict(h, inf_x, 3, &raw, &fin) == PC_ERR_NON_FINITE);
  PCT_CHECK(raw == 12345.0 && fin == 12345.0);  // outputs untouched on error
  std::uint64_t foreign[8] = {0, 0, 0, 0, 0, 0, 0, 0};
  PCT_CHECK(pc_model_predict(foreign, x, 3, &raw, &fin) == PC_ERR_BAD_HANDLE);
  PCT_CHECK(pc_model_kind(foreign) == PC_ERR_BAD_HANDLE);
  PCT_CHECK(pc_model_num_features(foreign) == 0U);
  pc_model_free(foreign);  // ignored: not a live handle
  PCT_CHECK(pc_model_predict(h, x, 3, &raw, &fin) == PC_OK);
  PCT_CHECK(raw == -0.7);
  const double p = 1.0 / (1.0 + std::exp(0.7));  // 0.3318..., calibrated through (0.2,0.1)-(0.8,0.9)
  PCT_CHECK(fin == (0.9 - 0.1) / (0.8 - 0.2) * (p - 0.2) + 0.1);
  pc_model_free(h);
  pc_model_free(nullptr);
}

PCT_TEST(contributions_and_batch_agree) {
  void* h = load_ok();
  const double x[3] = {0.05, 3.0, -5.0};
  double contrib[3];
  double bias = 0.0;
  PCT_CHECK(pc_model_contributions(h, x, 3, nullptr, &bias) == PC_ERR_NULL_ARGUMENT);
  PCT_CHECK(pc_model_contributions(h, x, 3, contrib, nullptr) == PC_ERR_NULL_ARGUMENT);
  PCT_CHECK(pc_model_contributions(h, x, 2, contrib, &bias) == PC_ERR_DIMENSION);
  PCT_CHECK(pc_model_contributions(h, x, 3, contrib, &bias) == PC_OK);
  double raw = 0.0;
  double fin = 0.0;
  PCT_CHECK(pc_model_predict(h, x, 3, &raw, &fin) == PC_OK);
  PCT_CHECK(std::fabs(bias + contrib[0] + contrib[1] + contrib[2] - raw) <= 1e-15);

  const double rows[4][3] = {{0.0, 0.0, 0.0}, {0.05, 3.0, -5.0}, {1.0, 1.0, 1.0}, {-1e30, 1e30, 0.1}};
  double out[4];
  PCT_CHECK(pc_model_predict_batch(h, &rows[0][0], 4, 3, out) == PC_OK);
  for (int r = 0; r < 4; ++r) {
    PCT_CHECK(pc_model_predict(h, rows[r], 3, &raw, &fin) == PC_OK);
    PCT_CHECK(out[r] == fin);
  }
  PCT_CHECK(pc_model_predict_batch(h, nullptr, 0, 3, nullptr) == PC_OK);
  PCT_CHECK(pc_model_predict_batch(h, &rows[0][0], 4, 2, out) == PC_ERR_DIMENSION);
  PCT_CHECK(pc_model_predict_batch(h, nullptr, 4, 3, out) == PC_ERR_NULL_ARGUMENT);
  PCT_CHECK(pc_model_predict_batch(h, &rows[0][0], std::numeric_limits<std::size_t>::max() / 2U, 3, out) ==
            PC_ERR_DIMENSION);
  const double bad_rows[2][3] = {{0.0, 0.0, 0.0}, {0.0, std::numeric_limits<double>::quiet_NaN(), 0.0}};
  PCT_CHECK(pc_model_predict_batch(h, &bad_rows[0][0], 2, 3, out) == PC_ERR_NON_FINITE);
  pc_model_free(h);
}

int main(int argc, char** argv) { return pctest::run_all(argc, argv); }
