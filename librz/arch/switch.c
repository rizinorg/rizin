// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2019 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

/**
 * \brief Create an empty switch at \p addr, or return NULL on allocation failure.
 * \return A switch to release with rz_analysis_switch_op_free().
 */
RZ_API RZ_OWN RzAnalysisSwitchOp *rz_analysis_switch_op_new(ut64 addr, ut64 min_val, ut64 max_val, ut64 def_val) {
	RzAnalysisSwitchOp *swop = RZ_NEW0(RzAnalysisSwitchOp);
	if (!swop) {
		return NULL;
	}
	swop->cases = rz_pvector_new(free);
	if (!swop->cases) {
		free(swop);
		return NULL;
	}
	swop->addr = addr;
	swop->min_val = min_val;
	swop->def_val = def_val;
	swop->max_val = max_val;
	return swop;
}

RZ_API RzAnalysisCaseOp *rz_analysis_case_op_new(ut64 addr, ut64 val, ut64 jump) {
	RzAnalysisCaseOp *c = RZ_NEW0(RzAnalysisCaseOp);
	if (c) {
		c->addr = addr;
		c->value = val;
		c->jump = jump;
	}
	return c;
}

/** \brief Release the switch and all of its cases. */
RZ_API void rz_analysis_switch_op_free(RZ_NULLABLE RZ_OWN RzAnalysisSwitchOp *swop) {
	if (swop) {
		rz_pvector_free(swop->cases);
		rz_type_free(swop->enum_type);
		free(swop);
	}
}

/**
 * \brief Append a case, even when another value has the same destination.
 * \return A case owned by \p swop, or NULL if the case could not be added.
 */
RZ_API RZ_BORROW RzAnalysisCaseOp *rz_analysis_switch_op_add_case(RZ_NONNULL RZ_BORROW RzAnalysisSwitchOp *swop, ut64 addr, ut64 value, ut64 jump) {
	rz_return_val_if_fail(swop && addr != UT64_MAX, NULL);
	RzAnalysisCaseOp *caseop = rz_analysis_case_op_new(addr, value, jump);
	if (caseop && !rz_pvector_push(swop->cases, caseop)) {
		free(caseop);
		return NULL;
	}
	return caseop;
}
