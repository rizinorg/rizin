// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il/rz_il_opcodes.h>
#include <rz_il/rz_il_vm.h>
#include "il_pure.h"

/**
 * \brief also known as b0
 */
bool rz_il_handler_bool_false(RzILVM *vm, RzILOpBool *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	return pure_result_bool(out, false);
}

/**
 * \brief also known as b1
 */
bool rz_il_handler_bool_true(RzILVM *vm, RzILOpBool *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	return pure_result_bool(out, true);
}

bool rz_il_handler_bool_and(RzILVM *vm, RzILOpBool *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	RzILOpArgsBoolAnd *op_and = &op->op.booland;
	RzILBool x, y;
	bool ok_x = rz_il_evaluate_bool(vm, op_and->x, &x);
	bool ok_y = rz_il_evaluate_bool(vm, op_and->y, &y);

	if (!ok_x || !ok_y) {
		return false;
	}
	return pure_result_bool(out, x && y);
}

bool rz_il_handler_bool_or(RzILVM *vm, RzILOpBool *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	RzILOpArgsBoolOr *op_or = &op->op.boolor;
	RzILBool x, y;
	bool ok_x = rz_il_evaluate_bool(vm, op_or->x, &x);
	bool ok_y = rz_il_evaluate_bool(vm, op_or->y, &y);

	if (!ok_x || !ok_y) {
		return false;
	}
	return pure_result_bool(out, x || y);
}

bool rz_il_handler_bool_xor(RzILVM *vm, RzILOpBool *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	RzILOpArgsBoolXor *op_xor = &op->op.boolxor;
	RzILBool x, y;
	bool ok_x = rz_il_evaluate_bool(vm, op_xor->x, &x);
	bool ok_y = rz_il_evaluate_bool(vm, op_xor->y, &y);

	if (!ok_x || !ok_y) {
		return false;
	}
	return pure_result_bool(out, x != y);
}

/**
 * \brief also known as boolean not
 */
bool rz_il_handler_bool_inv(RzILVM *vm, RzILOpBool *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	RzILOpArgsBoolInv *op_inv = &op->op.boolinv;
	RzILBool x;
	bool ok = rz_il_evaluate_bool(vm, op_inv->x, &x);

	if (!ok) {
		return false;
	}
	return pure_result_bool(out, !x);
}
