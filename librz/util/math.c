// SPDX-FileCopyrightText: 2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>

/**
 * \brief Initialize a Welford Sums object.
 *
 * \param wf Pointer to the WelfordSums object to initialize.
 * \param gep_repl The geometric calculations are not valid for variables <= 0.0.
 *        If even a single one of them is used, the whole calculation becomes invalid.
 *        \p geo_repl can be set to define a value to replace these invalid ones with.
 *        So the end result is still usable.
 */
RZ_API void rz_math_welford_init(RZ_BORROW RzMathWelfordSums *wf, double geo_repl) {
	rz_return_if_fail(wf);
	memset(wf, 0, sizeof(RzMathWelfordSums));
	wf->geo_repl = geo_repl;
}

/**
 * \brief Sets \p wf to zero.
 */
RZ_API void rz_math_welford_clear(RZ_BORROW RzMathWelfordSums *wf) {
	rz_return_if_fail(wf);
	memset(wf, 0, sizeof(RzMathWelfordSums));
}

/**
 * \brief Adds a variable to the sums.
 *
 * \param wf The Welford sums to add the variable to.
 * \param var The original sample. Only geometric statistics use the configured replacement.
 */
RZ_API void rz_math_welford_push(RZ_BORROW RzMathWelfordSums *wf, double var) {
	rz_return_if_fail(wf);
	const double geo_var = var <= 0.0 && wf->geo_repl ? wf->geo_repl : var;
	wf->n++;

	// See Knuth TAOCP vol 2, 3rd edition, page 232
	if (wf->n == 1) {
		wf->amean = var;
		wf->asums = 0.0;
		wf->gmean = geo_var;
		wf->ln_v_sums = log(geo_var);
		wf->gsums = 0.0;
	} else {
		// Arithmetic
		double old_amean = wf->amean;
		wf->amean = old_amean + (var - old_amean) / wf->n;
		wf->asums += (var - old_amean) * (var - wf->amean);

		// Geometric
		double old_gmean = wf->gmean;
		wf->ln_v_sums += log(geo_var);
		wf->gmean = exp(wf->ln_v_sums / wf->n);
		wf->gsums += log(geo_var / old_gmean) * log(geo_var / wf->gmean);
	}
}

/**
 * \brief Returns the number of variables added.
 */
RZ_API ut64 rz_math_welford_n(const RzMathWelfordSums *wf) {
	rz_return_val_if_fail(wf, 0);
	return wf->n;
}

/**
 * \brief Get the arithmetic mean.
 *
 * \param wf The WelfordSums to get the arithmetic mean from.
 *
 * \return The arithmetic mean, or 0.0 in case of failure or if n == 0.
 */
RZ_API double rz_math_welford_amean(const RzMathWelfordSums *wf) {
	rz_return_val_if_fail(wf, 0.0);
	return (wf->n > 0) ? wf->amean : 0.0;
}

/**
 * \brief Get the geometric mean.
 *
 * \param wf The WelfordSums to get the geometric mean from.
 *
 * \return The geometric mean, or 0.0 in case of failure or if n == 0.
 */
RZ_API double rz_math_welford_gmean(const RzMathWelfordSums *wf) {
	rz_return_val_if_fail(wf, 0.0);
	return (wf->n > 0) ? wf->gmean : 0.0;
}

/**
 * \brief Get the arithmetic variance.
 *
 * \param wf The WelfordSums to get the arithmetic variance from.
 *
 * \return The arithmetic variance, or 0.0 in case of failure or if n == 0.
 */
RZ_API double rz_math_welford_avar(const RzMathWelfordSums *wf) {
	rz_return_val_if_fail(wf, 0.0);
	return ((wf->n > 1) ? wf->asums / wf->n : 0.0);
}

/**
 * \brief Get the arithmetic standard deviation.
 * Note: This is not the sample standard deviation!
 *
 * \param wf The WelfordSums to get the arithmetic standard deviation from.
 *
 * \return The arithmetic standard deviation, or 0.0 in case of failure or if n <= 1.
 */
RZ_API double rz_math_welford_astddev(const RzMathWelfordSums *wf) {
	rz_return_val_if_fail(wf, 0.0);
	return sqrt(rz_math_welford_avar(wf));
}

/**
 * \brief Get the geometric **sample** standard deviation.
 *
 * \param wf The WelfordSums to get the geometric standard deviation from.
 *
 * \return The geometric sample standard deviation, or 0.0 in case of failure or if n <= 1.
 */
RZ_API double rz_math_welford_gstddev(const RzMathWelfordSums *wf) {
	rz_return_val_if_fail(wf, 0.0);
	return (wf->n > 1) ? exp(sqrt(wf->gsums / (wf->n - 1))) : 0.0;
}
