// PayCheck (Team Sentinel, CITY2165) - header-only PCTREE/1 parser and tree-ensemble scorer (C++17).
//
// Normative format: docs/specs/MODEL_FORMAT.md. This header implements exactly the language accepted by
// paycheck/ml/model_format.py (same lexical grammar, same semantic rules, same limits) and exactly the
// arithmetic of paycheck/ml/pyscorer.py (same operation order, same C library exp/log/pow), so the Python
// and native scorers agree bit for bit. Both properties are tested (native/tests, tests/native).
//
// Security properties
//   * Bounded: input <= 64 MiB, <= 2,000 trees, <= 65,535 nodes per tree, tokens <= 64 characters;
//     allocations are capped by the bytes actually present, never by declared counts alone.
//   * Total: every input is either rejected with a ParseError or yields a Model whose evaluation
//     terminates (child ids strictly increase along every path) and never reads out of bounds
//     (every index is range-checked at parse time; evaluation then needs no checks).
//   * Finite: a model is accepted only if its static worst-case output bound (output_bound(), identical to
//     paycheck.ml.model_format.output_bound) is <= kMaxOutputBound, so for every finite input the raw output,
//     the final output, the bias and every contribution are finite. valid_prediction() and the bool result of
//     predict_batch() re-check this at score time (defence in depth; the C ABI fails closed on a violation).
//   * No echo: ParseError::message is a static string; input bytes never appear in diagnostics.
//   * Locale-independent number parsing (std::from_chars); the strtod fallback can only reject, never
//     misread, under a foreign LC_NUMERIC.
//   * No exceptions escape try_parse(); evaluation functions are noexcept and allocation-free.
//   * float32 decision rule implemented without undefined behaviour: out-of-range doubles are saturated
//     explicitly with IEEE round-to-nearest-even semantics instead of relying on a UB float conversion.
#ifndef PAYCHECK_PCTREE_HPP
#define PAYCHECK_PCTREE_HPP

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#if !defined(PAYCHECK_PCTREE_FORCE_STRTOD) && defined(__cpp_lib_to_chars) && (__cpp_lib_to_chars >= 201611L)
#define PAYCHECK_PCTREE_FROM_CHARS_DOUBLE 1
#else
#define PAYCHECK_PCTREE_FROM_CHARS_DOUBLE 0
#endif

namespace paycheck::pctree {

inline constexpr std::size_t kMaxFileBytes = std::size_t{64} * 1024U * 1024U;
inline constexpr std::size_t kMaxTrees = 2000;
inline constexpr std::size_t kMaxNodesPerTree = 65535;
inline constexpr std::size_t kMaxFeatures = 65535;
inline constexpr std::size_t kMaxCalibrationPoints = 65536;
inline constexpr std::int64_t kMaxSamplesLimit = 2147483647;
inline constexpr std::size_t kMaxNameLength = 64;
inline constexpr std::size_t kMaxNumberToken = 64;
inline constexpr std::size_t kMaxIntDigits = 19;
inline constexpr std::size_t kMaxTokens = 8;
inline constexpr std::size_t kMinNodeRecordBytes = 20;  // "node 0 -1 0 -1 -1 0\n"
inline constexpr std::size_t kMinCalRecordBytes = 8;    // "cal 0 0\n"
inline constexpr double kEulerGamma = 0.5772156649015329;  // == numpy.euler_gamma
// Upper limit for output_bound(): below FLT_MAX (3.4e38) and 278 decimal orders below DBL_MAX, at least 17 orders
// above any model the PayCheck exporter produces (docs/specs/MODEL_FORMAT.md, "Output bound").
inline constexpr double kMaxOutputBound = 1e30;
inline constexpr const char* kVersion = "pctree/1 libpaycheck_scorer/1.1.0";

enum class Kind : std::uint8_t { kRandomForest = 0, kGradientBoosting = 1, kIsolationForest = 2 };

struct ParseError {
  std::size_t line = 0;         // 1-based record number; 0 when not tied to a record
  const char* message = "";     // static description of the violated rule (never input bytes)
};

struct Node {
  double threshold = 0.0;
  std::int32_t feature = -1;  // -1 marks a leaf
  std::int32_t left = -1;
  std::int32_t right = -1;
};

struct Tree {
  std::vector<Node> nodes;
  std::vector<double> values;  // value of every node (internal nodes too: Saabas contributions)
};

struct Prediction {
  double raw = 0.0;    // rf: mean leaf fraction; gb: log-odds; iforest: mean path length E[h]
  double value = 0.0;  // rf/gb: calibrated probability in [0, 1]; iforest: 2^(-E[h]/c(psi)) in [0, 1]
};

// ------------------------------------------------------------------------------------------------
// Numerics shared with paycheck/ml/pyscorer.py
// ------------------------------------------------------------------------------------------------

// Nearest float32 (as double) with IEEE round-to-nearest-even and overflow to +-inf, as numpy's
// astype(float32). The explicit saturation avoids the undefined behaviour of converting an
// out-of-range double to float ([conv.double]/2).
inline double round_to_float32(double x) noexcept {
  constexpr double kFltMax = static_cast<double>(std::numeric_limits<float>::max());
  constexpr double kOverflowTie = 0x1.ffffffp+127;  // midpoint of FLT_MAX and 2^128: ties go to inf
  if (x >= kOverflowTie) return std::numeric_limits<double>::infinity();
  if (x <= -kOverflowTie) return -std::numeric_limits<double>::infinity();
  if (x > kFltMax) return kFltMax;
  if (x < -kFltMax) return -kFltMax;
  return static_cast<double>(static_cast<float>(x));
}

// c(n), operation order identical to sklearn.ensemble._iforest._average_path_length.
inline double average_path_length(std::int64_t n) noexcept {
  if (n <= 1) return 0.0;
  if (n == 2) return 1.0;
  const double nd = static_cast<double>(n);
  return 2.0 * (std::log(nd - 1.0) + kEulerGamma) - 2.0 * (nd - 1.0) / nd;
}

// scipy.special.expit; exp overflow yields exactly 0.0.
inline double sigmoid(double raw) noexcept { return 1.0 / (1.0 + std::exp(-raw)); }

// numpy.interp(p, xs, ys) for strictly increasing xs (validated at parse time).
inline double interp_breakpoints(double p, const std::vector<double>& xs, const std::vector<double>& ys) noexcept {
  const std::size_t k = xs.size();
  if (k == 1) return ys[0];
  const auto it = std::upper_bound(xs.begin(), xs.end(), p);
  if (it == xs.begin()) return ys[0];
  const std::size_t j = static_cast<std::size_t>(it - xs.begin()) - 1U;
  if (j >= k - 1U) return ys[k - 1U];
  if (xs[j] == p) return ys[j];
  const double slope = (ys[j + 1U] - ys[j]) / (xs[j + 1U] - xs[j]);
  return slope * (p - xs[j]) + ys[j];
}

inline bool inputs_finite(const double* x, std::size_t n) noexcept {
  for (std::size_t i = 0; i < n; ++i) {
    if (!std::isfinite(x[i])) return false;
  }
  return true;
}

// A usable prediction: finite raw output and a final output in [0, 1] (NaN fails both tests). Always true for a
// model accepted by the parser (output bound); checked again at score time so that a violated invariant can
// never surface as a silently saturated 0 or 1.
[[nodiscard]] inline bool valid_prediction(const Prediction& p) noexcept {
  return std::isfinite(p.raw) && p.value >= 0.0 && p.value <= 1.0;
}

// ------------------------------------------------------------------------------------------------
// Model
// ------------------------------------------------------------------------------------------------

class Model;
namespace detail {
inline bool parse_impl(std::string_view text, std::size_t expected_features,
                       const std::vector<std::string_view>* expected_names, Model& out, ParseError& err);
}  // namespace detail

class Model {
 public:
  Model() = default;

  [[nodiscard]] Kind kind() const noexcept { return kind_; }
  [[nodiscard]] std::size_t n_features() const noexcept { return names_.size(); }
  [[nodiscard]] std::size_t n_trees() const noexcept { return trees_.size(); }
  [[nodiscard]] const std::vector<std::string>& feature_names() const noexcept { return names_; }
  [[nodiscard]] const std::vector<Tree>& trees() const noexcept { return trees_; }
  [[nodiscard]] double base_score() const noexcept { return base_score_; }
  [[nodiscard]] std::int64_t max_samples() const noexcept { return max_samples_; }
  [[nodiscard]] bool calibrated() const noexcept { return !cal_x_.empty(); }

  // x must point to n_features() finite doubles (the C ABI validates this).
  [[nodiscard]] Prediction predict(const double* x) const noexcept {
    if (names_.size() <= kStackRow) {
      std::array<double, kStackRow> rounded;  // only the first n_features() entries are written and read
      round_row(x, rounded.data());
      return predict_impl<PreRounded>(rounded.data());
    }
    return predict_impl<RoundOnTheFly>(x);
  }

  // Saabas decomposition: writes n_features() contributions to contrib and returns the bias, so that
  // bias + sum(contrib) == predict(x).raw up to rounding. Same operation order as PyScorer.
  double contributions(const double* x, double* contrib) const noexcept {
    if (names_.size() <= kStackRow) {
      std::array<double, kStackRow> rounded;
      round_row(x, rounded.data());
      return contributions_impl<PreRounded>(rounded.data(), contrib);
    }
    return contributions_impl<RoundOnTheFly>(x, contrib);
  }

  // X is row-major (rows x n_features()), all finite; writes rows final values. Returns whether every row gave a
  // valid_prediction() (always true for a parsed model; the C ABI fails closed otherwise).
  //
  // Tree-major over blocks of kBatchBlock rows: one tree's nodes stay cache-resident while the block's rows
  // traverse it (large forests do not fit in L2, so row-major traversal is memory-bound). Each row still
  // accumulates init + v_0 + v_1 + ... in tree order, in out[r] itself (no allocation), so every value is
  // bit-identical to predict(row).value.
  [[nodiscard]] bool predict_batch(const double* x, std::size_t rows, double* out) const noexcept {
    const std::size_t n = names_.size();
    const double init = (kind_ == Kind::kGradientBoosting) ? base_score_ : 0.0;
    bool valid = true;
    for (std::size_t start = 0; start < rows; start += kBatchBlock) {
      const std::size_t end = std::min(rows, start + kBatchBlock);
      for (std::size_t r = start; r < end; ++r) out[r] = init;
      for (const Tree& tree : trees_) {
        const double* values = tree.values.data();
        for (std::size_t r = start; r < end; ++r) out[r] += values[leaf_index<RoundOnTheFly>(tree, x + r * n)];
      }
      for (std::size_t r = start; r < end; ++r) {
        const Prediction p = finish(out[r]);
        valid = valid && valid_prediction(p);
        out[r] = p.value;
      }
    }
    return valid;
  }

 private:
  friend bool detail::parse_impl(std::string_view, std::size_t, const std::vector<std::string_view>*, Model&,
                                 ParseError&);

  // The float32 cast is a pure function of the input, so rounding the row once up front (inputs of at most
  // kStackRow features, allocation-free on the stack) and rounding at every node visit give identical
  // results; the former removes the conversion from each split's dependency chain.
  static constexpr std::size_t kStackRow = 512;
  static constexpr std::size_t kBatchBlock = 64;

  struct PreRounded {
    static double get(const double* x, std::size_t f) noexcept { return x[f]; }
  };
  struct RoundOnTheFly {
    static double get(const double* x, std::size_t f) noexcept { return round_to_float32(x[f]); }
  };

  void round_row(const double* x, double* out) const noexcept {
    for (std::size_t i = 0; i < names_.size(); ++i) out[i] = round_to_float32(x[i]);
  }

  template <class Input>
  static std::size_t leaf_index(const Tree& tree, const double* x) noexcept {
    const Node* nodes = tree.nodes.data();
    std::size_t n = 0;
    while (nodes[n].feature >= 0) {
      const Node& node = nodes[n];
      const double xv = Input::get(x, static_cast<std::size_t>(node.feature));
      n = static_cast<std::size_t>(xv <= node.threshold ? node.left : node.right);
    }
    return n;
  }

  template <class Input>
  [[nodiscard]] Prediction predict_impl(const double* x) const noexcept {
    double acc = (kind_ == Kind::kGradientBoosting) ? base_score_ : 0.0;
    for (const Tree& tree : trees_) acc += tree.values[leaf_index<Input>(tree, x)];
    return finish(acc);
  }

  template <class Input>
  double contributions_impl(const double* x, double* contrib) const noexcept {
    std::fill(contrib, contrib + names_.size(), 0.0);
    double bias = (kind_ == Kind::kGradientBoosting) ? base_score_ : 0.0;
    for (const Tree& tree : trees_) {
      const Node* nodes = tree.nodes.data();
      const double* values = tree.values.data();
      bias += values[0];
      std::size_t n = 0;
      while (nodes[n].feature >= 0) {
        const Node& node = nodes[n];
        const auto f = static_cast<std::size_t>(node.feature);
        const std::size_t child = static_cast<std::size_t>(Input::get(x, f) <= node.threshold ? node.left : node.right);
        contrib[f] += values[child] - values[n];
        n = child;
      }
    }
    if (kind_ != Kind::kGradientBoosting) {
      const double t = static_cast<double>(trees_.size());
      for (std::size_t i = 0; i < names_.size(); ++i) contrib[i] /= t;
      bias /= t;
    }
    return bias;
  }

  [[nodiscard]] Prediction finish(double acc) const noexcept {
    const double t = static_cast<double>(trees_.size());
    // exp2, not pow(2.0, .): LLVM rewrites pow(2.0, y) into exp2(y) even under strict FP semantics while GCC
    // keeps pow, and glibc's two functions may differ in the last bit; calling exp2 explicitly (as the Python
    // scorer does) keeps every compiler bit-identical to Python.
    if (kind_ == Kind::kIsolationForest) return Prediction{acc / t, std::exp2(-(acc / (t * c_)))};
    double raw = acc;
    double p = 0.0;
    if (kind_ == Kind::kRandomForest) {
      raw = acc / t;
      p = raw;
    } else {
      p = sigmoid(acc);
    }
    if (!cal_x_.empty()) p = interp_breakpoints(p, cal_x_, cal_y_);
    return Prediction{raw, std::min(std::max(p, 0.0), 1.0)};
  }

  Kind kind_ = Kind::kRandomForest;
  std::vector<std::string> names_;
  double base_score_ = 0.0;
  std::int64_t max_samples_ = 0;
  double c_ = 0.0;
  std::vector<double> cal_x_;
  std::vector<double> cal_y_;
  std::vector<Tree> trees_;
};

// Static worst-case output bound W (docs/specs/MODEL_FORMAT.md, "Output bound"): with I_t the number of internal
// nodes of tree t and M_t the largest |value| over all of its nodes (internal nodes included),
//
//     W = |base_score|;  for t = 0 .. T-1:  W = W + (2 * I_t + 1) * M_t      (binary64, in tree order)
//
// For every input, |raw accumulator| <= |base| + sum M_t, |bias| <= |base| + sum M_t and, because a root-to-leaf
// path has at most I_t edges each contributing |v_child - v_node| <= 2 M_t, sum_f |contrib_f| <= sum 2 I_t M_t;
// all three are <= W, and so is every partial sum. The float32-rounded inputs only select branches and never
// enter the arithmetic, so the bound holds for every input. Each step is one rounded multiply and one rounded
// add (FMA contraction is forbidden, -ffp-contract=off): paycheck.ml.model_format.output_bound performs exactly
// these operations, so both parsers reach the same verdict bit for bit. max() of absolute values is exact.
[[nodiscard]] inline double output_bound(const Model& model) noexcept {
  double bound = std::fabs(model.base_score());
  for (const Tree& tree : model.trees()) {
    std::size_t internal = 0;
    double largest = 0.0;
    for (std::size_t i = 0; i < tree.nodes.size(); ++i) {
      if (tree.nodes[i].feature >= 0) ++internal;
      largest = std::max(largest, std::fabs(tree.values[i]));
    }
    const double scale = static_cast<double>(2U * internal + 1U);  // <= 65,535: exact
    bound = bound + scale * largest;
  }
  return bound;
}

// ------------------------------------------------------------------------------------------------
// Parser
// ------------------------------------------------------------------------------------------------

namespace detail {

inline constexpr bool is_digit(char c) noexcept { return c >= '0' && c <= '9'; }

// 0|[1-9][0-9]* (at most 19 digits, value fits int64).
inline bool parse_uint(std::string_view tok, std::int64_t& out) noexcept {
  if (tok.empty() || tok.size() > kMaxIntDigits) return false;
  if (tok[0] == '0' && tok.size() > 1U) return false;
  for (const char c : tok) {
    if (!is_digit(c)) return false;
  }
  std::int64_t v = 0;
  const char* end = tok.data() + tok.size();
  const auto r = std::from_chars(tok.data(), end, v);
  if (r.ec != std::errc() || r.ptr != end) return false;
  out = v;
  return true;
}

// -1|0|[1-9][0-9]*
inline bool parse_child(std::string_view tok, std::int64_t& out) noexcept {
  if (tok == "-1") {
    out = -1;
    return true;
  }
  return parse_uint(tok, out);
}

// -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)? ; reports whether the significand has a non-zero digit.
inline bool float_grammar(std::string_view tok, bool& nonzero_significand) noexcept {
  nonzero_significand = false;
  const std::size_t n = tok.size();
  if (n == 0 || n > kMaxNumberToken) return false;
  std::size_t i = 0;
  if (tok[i] == '-') ++i;
  if (i >= n || !is_digit(tok[i])) return false;
  if (tok[i] == '0') {
    ++i;
    if (i < n && is_digit(tok[i])) return false;
  } else {
    while (i < n && is_digit(tok[i])) {
      nonzero_significand = nonzero_significand || tok[i] != '0';
      ++i;
    }
  }
  if (i < n && tok[i] == '.') {
    ++i;
    if (i >= n || !is_digit(tok[i])) return false;
    while (i < n && is_digit(tok[i])) {
      nonzero_significand = nonzero_significand || tok[i] != '0';
      ++i;
    }
  }
  if (i < n && (tok[i] == 'e' || tok[i] == 'E')) {
    ++i;
    if (i < n && (tok[i] == '+' || tok[i] == '-')) ++i;
    if (i >= n || !is_digit(tok[i])) return false;
    while (i < n && is_digit(tok[i])) ++i;
  }
  return i == n;
}

// Correctly rounded, locale-independent conversion; rejects overflow and underflow-to-zero exactly as
// paycheck.ml.model_format._parse_float does (subnormal results are accepted by both).
inline bool parse_double(std::string_view tok, double& out) noexcept {
  bool nonzero = false;
  if (!float_grammar(tok, nonzero)) return false;
  double v = 0.0;
#if PAYCHECK_PCTREE_FROM_CHARS_DOUBLE
  const char* end = tok.data() + tok.size();
  const auto r = std::from_chars(tok.data(), end, v, std::chars_format::general);
  if (r.ec != std::errc() || r.ptr != end) return false;  // includes result_out_of_range
#else
  std::array<char, kMaxNumberToken + 1U> buf{};
  std::memcpy(buf.data(), tok.data(), tok.size());
  buf[tok.size()] = '\0';
  char* end = nullptr;
  errno = 0;
  v = std::strtod(buf.data(), &end);
  // A locale whose decimal point is not '.' stops early: that rejects (fails closed), never misreads.
  if (end != buf.data() + tok.size()) return false;
  if (errno == ERANGE && (v == 0.0 || std::isinf(v))) return false;
#endif
  if (!std::isfinite(v)) return false;
  if (v == 0.0 && nonzero) return false;
  out = v;
  return true;
}

// [a-z][a-z0-9_]{0,63}
inline bool valid_name(std::string_view name) noexcept {
  if (name.empty() || name.size() > kMaxNameLength) return false;
  if (name[0] < 'a' || name[0] > 'z') return false;
  for (const char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || is_digit(c) || c == '_';
    if (!ok) return false;
  }
  return true;
}

class Records {
 public:
  explicit Records(std::string_view text) noexcept : text_(text) {}

  // Next '\n'-terminated record split on single spaces. Returns false (with err set) on end of input or
  // on a record that is empty, has leading/trailing/repeated spaces or more than kMaxTokens tokens.
  bool next(std::array<std::string_view, kMaxTokens>& tokens, std::size_t& count, ParseError& err) noexcept {
    if (pos_ >= text_.size()) {
      err = ParseError{line_ + 1U, "unexpected end of file"};
      return false;
    }
    const std::size_t nl = text_.find('\n', pos_);
    if (nl == std::string_view::npos) {  // unreachable: the caller checks the final newline first
      err = ParseError{line_ + 1U, "final record is not newline-terminated"};
      return false;
    }
    const std::string_view record = text_.substr(pos_, nl - pos_);
    pos_ = nl + 1U;
    ++line_;
    count = 0;
    std::size_t start = 0;
    for (;;) {
      const std::size_t sp = record.find(' ', start);
      const std::string_view tok =
          record.substr(start, sp == std::string_view::npos ? std::string_view::npos : sp - start);
      if (tok.empty() || count == kMaxTokens) {
        err = ParseError{line_, "malformed record"};
        return false;
      }
      tokens[count++] = tok;
      if (sp == std::string_view::npos) return true;
      start = sp + 1U;
    }
  }

  [[nodiscard]] std::size_t line() const noexcept { return line_; }
  [[nodiscard]] bool at_end() const noexcept { return pos_ == text_.size(); }
  [[nodiscard]] std::size_t remaining_bytes() const noexcept { return text_.size() - pos_; }

 private:
  std::string_view text_;
  std::size_t pos_ = 0;
  std::size_t line_ = 0;
};

inline bool fail(ParseError& err, std::size_t line, const char* message) noexcept {
  err = ParseError{line, message};
  return false;
}

// "<keyword> <value>"
inline bool keyword_record(Records& in, std::string_view keyword, std::string_view& value, ParseError& err) noexcept {
  std::array<std::string_view, kMaxTokens> tok{};
  std::size_t count = 0;
  if (!in.next(tok, count, err)) return false;
  if (count != 2U || tok[0] != keyword) return fail(err, in.line(), "unexpected record");
  value = tok[1];
  return true;
}

inline bool uint_record(Records& in, std::string_view keyword, std::int64_t& value, ParseError& err) noexcept {
  std::string_view arg;
  if (!keyword_record(in, keyword, arg, err)) return false;
  if (!parse_uint(arg, value)) return fail(err, in.line(), "malformed integer");
  return true;
}

inline bool validate_tree(const Tree& tree, Kind kind, std::size_t n_features, std::size_t line,
                          ParseError& err) {
  const std::size_t n = tree.nodes.size();
  std::vector<std::uint8_t> parents(n, 0);
  for (std::size_t i = 0; i < n; ++i) {
    const Node& node = tree.nodes[i];
    const double value = tree.values[i];
    if (!std::isfinite(node.threshold) || !std::isfinite(value)) return fail(err, line, "non-finite number");
    if (node.feature == -1) {
      if (node.left != -1 || node.right != -1) return fail(err, line, "leaf node must have left = right = -1");
      if (node.threshold != 0.0) return fail(err, line, "leaf node threshold must be 0");
    } else {
      if (node.feature < 0 || static_cast<std::size_t>(node.feature) >= n_features) {
        return fail(err, line, "internal node feature index out of range");
      }
      if (node.left < 0 || node.right < 0 || static_cast<std::size_t>(node.left) <= i ||
          static_cast<std::size_t>(node.right) <= i) {
        return fail(err, line, "child index must be greater than its parent");
      }
      const auto l = static_cast<std::size_t>(node.left);
      const auto r = static_cast<std::size_t>(node.right);
      if (l >= n || r >= n) return fail(err, line, "child index out of range");
      if (l == r) return fail(err, line, "left and right child must differ");
      if (parents[l] < 2U) ++parents[l];
      if (parents[r] < 2U) ++parents[r];
    }
    if (kind == Kind::kRandomForest && !(value >= 0.0 && value <= 1.0)) {
      return fail(err, line, "rf node values must lie in [0, 1]");
    }
    if (kind == Kind::kIsolationForest && !(value >= 0.0)) {
      return fail(err, line, "iforest node values must be non-negative");
    }
  }
  if (parents[0] != 0U) return fail(err, line, "every non-root node must have exactly one parent");
  for (std::size_t i = 1; i < n; ++i) {
    if (parents[i] != 1U) return fail(err, line, "every non-root node must have exactly one parent");
  }
  return true;
}

inline bool parse_impl(std::string_view text, std::size_t expected_features,
                       const std::vector<std::string_view>* expected_names, Model& out, ParseError& err) {
  if (text.size() > kMaxFileBytes) return fail(err, 0, "model file exceeds 64 MiB");
  for (const char c : text) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte > 0x7FU) return fail(err, 0, "model file is not ASCII");
    if (c == '\r' || c == '\t') return fail(err, 0, "carriage returns and tabs are not permitted");
  }
  if (text.empty() || text.back() != '\n') return fail(err, 0, "final record is not newline-terminated");

  Records in(text);
  std::array<std::string_view, kMaxTokens> tok{};
  std::size_t count = 0;
  Model m;

  if (!in.next(tok, count, err)) return false;
  if (count != 2U || tok[0] != "PCTREE" || tok[1] != "1") return fail(err, in.line(), "bad magic or unsupported version");

  std::string_view arg;
  if (!keyword_record(in, "kind", arg, err)) return false;
  if (arg == "rf") {
    m.kind_ = Kind::kRandomForest;
  } else if (arg == "gb") {
    m.kind_ = Kind::kGradientBoosting;
  } else if (arg == "iforest") {
    m.kind_ = Kind::kIsolationForest;
  } else {
    return fail(err, in.line(), "unknown model kind");
  }

  std::int64_t n_features = 0;
  if (!uint_record(in, "n_features", n_features, err)) return false;
  if (n_features < 1 || static_cast<std::uint64_t>(n_features) > kMaxFeatures) {
    return fail(err, in.line(), "feature count out of range");
  }
  const auto n_feat = static_cast<std::size_t>(n_features);
  if (n_feat != expected_features) return fail(err, in.line(), "feature count does not match the expected schema");
  m.names_.reserve(n_feat);
  for (std::size_t i = 0; i < n_feat; ++i) {
    if (!in.next(tok, count, err)) return false;
    std::int64_t index = 0;
    if (count != 3U || tok[0] != "feature" || !parse_uint(tok[1], index) || static_cast<std::uint64_t>(index) != i ||
        !valid_name(tok[2])) {
      return fail(err, in.line(), "malformed or out-of-order feature record");
    }
    m.names_.emplace_back(tok[2]);
  }

  if (!keyword_record(in, "aggregation", arg, err)) return false;
  Kind aggregation_kind = Kind::kRandomForest;  // the kind that the aggregation implies
  if (arg == "mean") {
    aggregation_kind = Kind::kRandomForest;
  } else if (arg == "sum_logit") {
    aggregation_kind = Kind::kGradientBoosting;
  } else if (arg == "iforest") {
    aggregation_kind = Kind::kIsolationForest;
  } else {
    return fail(err, in.line(), "unknown aggregation");
  }
  const std::size_t aggregation_line = in.line();

  if (!keyword_record(in, "base_score", arg, err)) return false;
  if (!parse_double(arg, m.base_score_)) return fail(err, in.line(), "malformed number");
  const std::size_t base_line = in.line();

  if (!uint_record(in, "max_samples", m.max_samples_, err)) return false;
  if (m.max_samples_ > kMaxSamplesLimit) return fail(err, in.line(), "max_samples out of range");
  const std::size_t samples_line = in.line();

  // calibration <none|isotonic> <K>
  if (!in.next(tok, count, err)) return false;
  std::int64_t k = 0;
  if (count != 3U || tok[0] != "calibration" || !parse_uint(tok[2], k)) {
    return fail(err, in.line(), "malformed calibration record");
  }
  const std::size_t calibration_line = in.line();
  if (tok[1] == "none") {
    if (k != 0) return fail(err, in.line(), "calibration none must declare 0 breakpoints");
  } else if (tok[1] == "isotonic") {
    if (k < 1 || static_cast<std::uint64_t>(k) > kMaxCalibrationPoints) {
      return fail(err, in.line(), "calibration breakpoint count out of range");
    }
    const auto kk = static_cast<std::size_t>(k);
    const std::size_t cap = std::min(kk, in.remaining_bytes() / kMinCalRecordBytes + 1U);
    m.cal_x_.reserve(cap);
    m.cal_y_.reserve(cap);
    for (std::size_t i = 0; i < kk; ++i) {
      if (!in.next(tok, count, err)) return false;
      double x = 0.0;
      double y = 0.0;
      if (count != 3U || tok[0] != "cal" || !parse_double(tok[1], x) || !parse_double(tok[2], y)) {
        return fail(err, in.line(), "malformed cal record");
      }
      m.cal_x_.push_back(x);
      m.cal_y_.push_back(y);
    }
  } else {
    return fail(err, in.line(), "unknown calibration method");
  }

  std::int64_t n_trees = 0;
  if (!uint_record(in, "n_trees", n_trees, err)) return false;
  if (n_trees < 1 || static_cast<std::uint64_t>(n_trees) > kMaxTrees) return fail(err, in.line(), "tree count out of range");
  const auto n_tr = static_cast<std::size_t>(n_trees);
  m.trees_.reserve(n_tr);
  std::vector<std::size_t> tree_lines;
  tree_lines.reserve(n_tr);
  for (std::size_t t = 0; t < n_tr; ++t) {
    if (!in.next(tok, count, err)) return false;
    std::int64_t index = 0;
    std::int64_t n_nodes = 0;
    if (count != 3U || tok[0] != "tree" || !parse_uint(tok[1], index) || !parse_uint(tok[2], n_nodes)) {
      return fail(err, in.line(), "malformed tree record");
    }
    if (static_cast<std::uint64_t>(index) != t) return fail(err, in.line(), "tree records out of order");
    if (n_nodes < 1 || static_cast<std::uint64_t>(n_nodes) > kMaxNodesPerTree) {
      return fail(err, in.line(), "node count out of range");
    }
    tree_lines.push_back(in.line());
    const auto nn = static_cast<std::size_t>(n_nodes);
    Tree tree;
    const std::size_t cap = std::min(nn, in.remaining_bytes() / kMinNodeRecordBytes + 1U);
    tree.nodes.reserve(cap);
    tree.values.reserve(cap);
    for (std::size_t i = 0; i < nn; ++i) {
      if (!in.next(tok, count, err)) return false;
      std::int64_t id = 0;
      std::int64_t feature = 0;
      std::int64_t left = 0;
      std::int64_t right = 0;
      Node node;
      double value = 0.0;
      if (count != 7U || tok[0] != "node" || !parse_uint(tok[1], id) || !parse_child(tok[2], feature) ||
          !parse_double(tok[3], node.threshold) || !parse_child(tok[4], left) || !parse_child(tok[5], right) ||
          !parse_double(tok[6], value)) {
        return fail(err, in.line(), "malformed node record");
      }
      if (static_cast<std::uint64_t>(id) != i) return fail(err, in.line(), "node records out of order");
      if (feature >= static_cast<std::int64_t>(kMaxFeatures) || left > static_cast<std::int64_t>(kMaxNodesPerTree) ||
          right > static_cast<std::int64_t>(kMaxNodesPerTree)) {
        return fail(err, in.line(), "node index out of range");
      }
      node.feature = static_cast<std::int32_t>(feature);
      node.left = static_cast<std::int32_t>(left);
      node.right = static_cast<std::int32_t>(right);
      tree.nodes.push_back(node);
      tree.values.push_back(value);
    }
    m.trees_.push_back(std::move(tree));
  }

  if (!in.next(tok, count, err)) return false;
  if (count != 1U || tok[0] != "end") return fail(err, in.line(), "expected 'end' record");
  if (!in.at_end()) return fail(err, in.line() + 1U, "trailing data after 'end'");

  // ---- semantic validation (mirrors TreeModel.validate) ----
  if (aggregation_kind != m.kind_) return fail(err, aggregation_line, "aggregation does not match model kind");
  {
    std::vector<std::string_view> sorted(m.names_.begin(), m.names_.end());
    std::sort(sorted.begin(), sorted.end());
    if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end()) return fail(err, 0, "duplicate feature name");
  }
  if (m.kind_ != Kind::kGradientBoosting && m.base_score_ != 0.0) {
    return fail(err, base_line, "base_score must be 0 for rf and iforest");
  }
  if (m.kind_ == Kind::kIsolationForest) {
    if (m.max_samples_ < 2) return fail(err, samples_line, "iforest max_samples must be within 2..2147483647");
  } else if (m.max_samples_ != 0) {
    return fail(err, samples_line, "max_samples must be 0 for rf and gb");
  }
  if (!m.cal_x_.empty()) {
    if (m.kind_ == Kind::kIsolationForest) return fail(err, calibration_line, "calibration is only defined for rf and gb");
    const std::size_t kk = m.cal_x_.size();
    for (std::size_t i = 0; i < kk; ++i) {
      if (!(m.cal_y_[i] >= 0.0 && m.cal_y_[i] <= 1.0)) return fail(err, calibration_line, "calibration y must lie in [0, 1]");
    }
    for (std::size_t i = 0; i + 1U < kk; ++i) {
      if (!(m.cal_x_[i] < m.cal_x_[i + 1U])) return fail(err, calibration_line, "calibration x must be strictly increasing");
      if (!(m.cal_y_[i] <= m.cal_y_[i + 1U])) return fail(err, calibration_line, "calibration y must be non-decreasing");
      const double slope = (m.cal_y_[i + 1U] - m.cal_y_[i]) / (m.cal_x_[i + 1U] - m.cal_x_[i]);
      if (!std::isfinite(slope)) return fail(err, calibration_line, "calibration segment slope overflows");
    }
  }
  for (std::size_t t = 0; t < n_tr; ++t) {
    if (!validate_tree(m.trees_[t], m.kind_, n_feat, tree_lines[t], err)) return false;
  }
#if !defined(PAYCHECK_PCTREE_UNSAFE_NO_OUTPUT_BOUND_FOR_TESTING)
  // NaN-safe form: a NaN bound (impossible, every value is finite here) would be rejected as well.
  if (!(output_bound(m) <= kMaxOutputBound)) return fail(err, 0, "worst-case model output exceeds the output bound");
#endif
  if (expected_names != nullptr) {
    if (expected_names->size() != n_feat) return fail(err, 0, "feature count does not match the expected schema");
    for (std::size_t i = 0; i < n_feat; ++i) {
      if ((*expected_names)[i] != m.names_[i]) return fail(err, 0, "feature names do not match the expected schema");
    }
  }
  m.c_ = (m.kind_ == Kind::kIsolationForest) ? average_path_length(m.max_samples_) : 0.0;
  out = std::move(m);
  return true;
}

}  // namespace detail

// Parse and validate a PCTREE/1 document. `expected_names`, when non-null, must equal the file's feature
// names exactly (order included). On failure `out` is left untouched. Never throws.
[[nodiscard]] inline bool try_parse(std::string_view text, std::size_t expected_features,
                                    const std::vector<std::string_view>* expected_names, Model& out,
                                    ParseError& err) noexcept {
  try {
    return detail::parse_impl(text, expected_features, expected_names, out, err);
  } catch (const std::bad_alloc&) {
    err = ParseError{0, "out of memory while parsing model"};
  } catch (...) {
    err = ParseError{0, "internal error while parsing model"};
  }
  return false;
}

}  // namespace paycheck::pctree

#endif  // PAYCHECK_PCTREE_HPP
