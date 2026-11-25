// PayCheck (Team Sentinel, CITY2165) - C ABI wrapper around paycheck/pctree.hpp.
// Every entry point is noexcept and validates its arguments before touching them (see pctree_capi.h).
#include "paycheck/pctree_capi.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <new>
#include <string_view>
#include <utility>
#include <vector>

#include "paycheck/pctree.hpp"

namespace {

namespace pt = paycheck::pctree;

constexpr std::uint64_t kHandleMagic = 0x3145455254435050ULL;  // "PPCTREE1"

struct Handle {
  std::uint64_t magic = kHandleMagic;
  pt::Model model;
};

// Best-effort type check for handles crossing the ABI (catches NULL, foreign pointers and double free
// in sanitizer builds; the Python binding never passes a stale handle).
Handle* as_handle(void* p) noexcept {
  auto* h = static_cast<Handle*>(p);
  return (h != nullptr && h->magic == kHandleMagic) ? h : nullptr;
}

void write_error(char* err, std::size_t errlen, const pt::ParseError& e) noexcept {
  if (err == nullptr || errlen == 0) return;
  int written = 0;
  if (e.line > 0) {
    written = std::snprintf(err, errlen, "line %zu: %s", e.line, e.message);
  } else {
    written = std::snprintf(err, errlen, "%s", e.message);
  }
  if (written < 0) err[0] = '\0';
}

void* load(const char* text, std::size_t len, std::size_t expected_features,
           const std::vector<std::string_view>* names, char* err, std::size_t errlen) noexcept {
  if (err != nullptr && errlen > 0) err[0] = '\0';
  if (text == nullptr) {
    write_error(err, errlen, pt::ParseError{0, "model text pointer is NULL"});
    return nullptr;
  }
  if (len > pt::kMaxFileBytes) {
    write_error(err, errlen, pt::ParseError{0, "model file exceeds 64 MiB"});
    return nullptr;
  }
  pt::Model model;
  pt::ParseError perr;
  if (!pt::try_parse(std::string_view(text, len), expected_features, names, model, perr)) {
    write_error(err, errlen, perr);
    return nullptr;
  }
  auto* handle = new (std::nothrow) Handle;
  if (handle == nullptr) {
    write_error(err, errlen, pt::ParseError{0, "out of memory while loading model"});
    return nullptr;
  }
  handle->model = std::move(model);
  return handle;
}

}  // namespace

extern "C" {

PC_API void* pc_model_load(const char* text, size_t len, size_t expected_features, char* err,
                           size_t errlen) noexcept {
  return load(text, len, expected_features, nullptr, err, errlen);
}

PC_API void* pc_model_load_with_schema(const char* text, size_t len, const char* const* names, size_t n_names,
                                       char* err, size_t errlen) noexcept {
  if (err != nullptr && errlen > 0) err[0] = '\0';
  if (names == nullptr || n_names == 0 || n_names > pt::kMaxFeatures) {
    write_error(err, errlen, pt::ParseError{0, "invalid feature schema"});
    return nullptr;
  }
  try {
    std::vector<std::string_view> schema;
    schema.reserve(n_names);
    for (std::size_t i = 0; i < n_names; ++i) {
      if (names[i] == nullptr) {
        write_error(err, errlen, pt::ParseError{0, "invalid feature schema"});
        return nullptr;
      }
      // Bounded scan: a schema name longer than any legal feature name can never match.
      const void* nul = std::memchr(names[i], '\0', pt::kMaxNameLength + 1U);
      if (nul == nullptr) {
        write_error(err, errlen, pt::ParseError{0, "feature names do not match the expected schema"});
        return nullptr;
      }
      schema.emplace_back(names[i], static_cast<std::size_t>(static_cast<const char*>(nul) - names[i]));
    }
    return load(text, len, n_names, &schema, err, errlen);
  } catch (...) {
    write_error(err, errlen, pt::ParseError{0, "out of memory while loading model"});
    return nullptr;
  }
}

PC_API void pc_model_free(void* model) noexcept {
  Handle* h = as_handle(model);
  if (h == nullptr) return;
  h->magic = 0;
  delete h;
}

PC_API int pc_model_predict(void* model, const double* x, size_t n, double* out_raw, double* out_final) noexcept {
  if (model == nullptr || x == nullptr || out_raw == nullptr || out_final == nullptr) return PC_ERR_NULL_ARGUMENT;
  const Handle* h = as_handle(model);
  if (h == nullptr) return PC_ERR_BAD_HANDLE;
  if (n != h->model.n_features()) return PC_ERR_DIMENSION;
  if (!pt::inputs_finite(x, n)) return PC_ERR_NON_FINITE;
  const pt::Prediction p = h->model.predict(x);
  *out_raw = p.raw;
  *out_final = p.value;
  return PC_OK;
}

PC_API int pc_model_contributions(void* model, const double* x, size_t n, double* contrib_out,
                                  double* bias_out) noexcept {
  if (model == nullptr || x == nullptr || contrib_out == nullptr || bias_out == nullptr) return PC_ERR_NULL_ARGUMENT;
  const Handle* h = as_handle(model);
  if (h == nullptr) return PC_ERR_BAD_HANDLE;
  if (n != h->model.n_features()) return PC_ERR_DIMENSION;
  if (!pt::inputs_finite(x, n)) return PC_ERR_NON_FINITE;
  *bias_out = h->model.contributions(x, contrib_out);
  return PC_OK;
}

PC_API int pc_model_predict_batch(void* model, const double* X, size_t rows, size_t n, double* out_final) noexcept {
  if (model == nullptr) return PC_ERR_NULL_ARGUMENT;
  const Handle* h = as_handle(model);
  if (h == nullptr) return PC_ERR_BAD_HANDLE;
  if (n != h->model.n_features()) return PC_ERR_DIMENSION;
  if (rows == 0) return PC_OK;
  if (X == nullptr || out_final == nullptr) return PC_ERR_NULL_ARGUMENT;
  if (rows > std::numeric_limits<std::size_t>::max() / n) return PC_ERR_DIMENSION;
  if (!pt::inputs_finite(X, rows * n)) return PC_ERR_NON_FINITE;
  h->model.predict_batch(X, rows, out_final);
  return PC_OK;
}

PC_API size_t pc_model_num_features(void* model) noexcept {
  const Handle* h = as_handle(model);
  return h == nullptr ? 0U : h->model.n_features();
}

PC_API int pc_model_kind(void* model) noexcept {
  const Handle* h = as_handle(model);
  if (h == nullptr) return PC_ERR_BAD_HANDLE;
  return static_cast<int>(h->model.kind());
}

PC_API const char* pc_version(void) noexcept { return pt::kVersion; }

}  // extern "C"
