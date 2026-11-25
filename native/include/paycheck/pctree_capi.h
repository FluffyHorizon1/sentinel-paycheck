/* PayCheck (Team Sentinel, CITY2165) - C ABI of libpaycheck_scorer.so (PCTREE/1 tree-ensemble scorer).
 *
 * Contract for every function:
 *   - No C++ exception ever crosses this boundary (all entry points are noexcept and catch everything).
 *   - Inputs are validated before use: NULL pointers, a stale/foreign handle, a feature count that differs
 *     from the model's, size overflow in rows * n, and NaN/infinite feature values are reported as
 *     negative status codes; nothing is computed in that case.
 *   - Outputs are validated before they are returned: a non-finite raw output, bias or contribution, or a
 *     final output outside [0, 1], is PC_ERR_NON_FINITE_OUTPUT. The parser's output bound makes this
 *     impossible for any model it accepts; the check is defence in depth, so a violated invariant fails
 *     closed instead of surfacing as a saturated probability of 0 or 1.
 *   - Output buffers are written only on PC_OK (results are computed into private scratch memory first) and
 *     are sized by the caller from the *model* (pc_model_num_features), never from untrusted data.
 *   - A loaded model is immutable: concurrent calls on the same handle are safe; pc_model_free must not
 *     race with other calls on that handle.
 *   - Error text written to `err` is a fixed description plus a record number; it never echoes model bytes.
 */
#ifndef PAYCHECK_PCTREE_CAPI_H
#define PAYCHECK_PCTREE_CAPI_H

#include <stddef.h>

#if defined(__GNUC__)
#define PC_API __attribute__((visibility("default")))
#else
#define PC_API
#endif

#ifdef __cplusplus
#define PC_NOEXCEPT noexcept
extern "C" {
#else
#define PC_NOEXCEPT
#endif

#define PC_OK 0
#define PC_ERR_NULL_ARGUMENT (-1) /* a required pointer argument was NULL */
#define PC_ERR_BAD_HANDLE (-2)    /* the handle is not a live model handle */
#define PC_ERR_DIMENSION (-3)     /* n differs from the model's feature count, or rows * n overflows */
#define PC_ERR_NON_FINITE (-4)    /* a feature value is NaN or infinite */
#define PC_ERR_INTERNAL (-5)      /* unexpected internal failure (including out of memory for scratch space) */
#define PC_ERR_NON_FINITE_OUTPUT (-6) /* the model produced a non-finite or out-of-range output (never written) */

#define PC_KIND_RF 0
#define PC_KIND_GB 1
#define PC_KIND_IFOREST 2

/* Parse and validate a PCTREE/1 document of `len` bytes (need not be NUL-terminated). Returns an opaque
 * handle, or NULL with a NUL-terminated message in err[0..errlen) (err may be NULL / errlen 0). */
PC_API void* pc_model_load(const char* text, size_t len, size_t expected_features, char* err,
                           size_t errlen) PC_NOEXCEPT;

/* As pc_model_load, additionally requiring the feature names to equal names[0..n_names) in order. */
PC_API void* pc_model_load_with_schema(const char* text, size_t len, const char* const* names, size_t n_names,
                                       char* err, size_t errlen) PC_NOEXCEPT;

/* Release a handle; NULL and foreign pointers are ignored. */
PC_API void pc_model_free(void* model) PC_NOEXCEPT;

/* One row x[0..n): raw output and final output (see paycheck/pctree.hpp Prediction). */
PC_API int pc_model_predict(void* model, const double* x, size_t n, double* out_raw, double* out_final) PC_NOEXCEPT;

/* Saabas contributions: contrib_out[0..n) and *bias_out, with *bias_out + sum(contrib_out) == raw. */
PC_API int pc_model_contributions(void* model, const double* x, size_t n, double* contrib_out,
                                  double* bias_out) PC_NOEXCEPT;

/* Row-major X[0..rows*n): final outputs into out_final[0..rows). rows == 0 is a no-op. */
PC_API int pc_model_predict_batch(void* model, const double* X, size_t rows, size_t n,
                                  double* out_final) PC_NOEXCEPT;

/* Feature count of a live handle (0 for an invalid handle). */
PC_API size_t pc_model_num_features(void* model) PC_NOEXCEPT;

/* PC_KIND_* of a live handle, or PC_ERR_BAD_HANDLE. */
PC_API int pc_model_kind(void* model) PC_NOEXCEPT;

/* Static version string, e.g. "pctree/1 libpaycheck_scorer/1.1.0" (1.1.0: output bound, PC_ERR_NON_FINITE_OUTPUT). */
PC_API const char* pc_version(void) PC_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#endif /* PAYCHECK_PCTREE_CAPI_H */
