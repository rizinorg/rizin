// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_IL_PURE_PRIVATE_H
#define RZ_IL_PURE_PRIVATE_H

#include <rz_il/rz_il_vm.h>

RZ_IPI bool rz_il_evaluate_pure(RZ_NONNULL RzILVM *vm, RZ_NONNULL RzILOpPure *op, RZ_NONNULL RZ_OUT RzILVal *out);

/**
 * Helpers for pure op handlers (see RzILOpPureHandler) to write their result
 * into \p out and return whether they succeeded.
 */

/**
 * \param bv the resulting bitvector, ownership is transferred into \p out, NULL on error
 */
static inline bool pure_result_bitv(RZ_OUT RzILVal *out, RZ_NULLABLE RZ_OWN RzBitVector *bv) {
	out->type = RZ_IL_TYPE_PURE_BITVECTOR;
	out->data.bv = bv;
	return bv != NULL;
}

/**
 * \param f the resulting float, ownership is transferred into \p out, NULL on error
 */
static inline bool pure_result_float(RZ_OUT RzILVal *out, RZ_NULLABLE RZ_OWN RzFloat *f) {
	out->type = RZ_IL_TYPE_PURE_FLOAT;
	out->data.f = f;
	return f != NULL;
}

static inline bool pure_result_bool(RZ_OUT RzILVal *out, RzILBool b) {
	out->type = RZ_IL_TYPE_PURE_BOOL;
	out->data.b = b;
	return true;
}

#endif // RZ_IL_PURE_PRIVATE_H
