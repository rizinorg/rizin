// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il/rz_il_opcodes.h>
#include <rz_il/rz_il_vm.h>
#include "il_pure.h"

bool rz_il_handler_ite(RzILVM *vm, RzILOpPure *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	RzILOpArgsIte *op_ite = &op->op.ite;

	RzILBool condition;
	if (!rz_il_evaluate_bool(vm, op_ite->condition, &condition)) {
		return false;
	}
	if (condition) {
		return rz_il_evaluate_pure(vm, op_ite->x, out); // true branch
	}
	return rz_il_evaluate_pure(vm, op_ite->y, out); // false branch
}

bool rz_il_handler_var(RzILVM *vm, RzILOpPure *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);

	RzILOpArgsVar *var_op = &op->op.var;
	RzILVal *val = rz_il_vm_get_var_value(vm, var_op->kind, var_op->v);
	if (!val) {
		RZ_LOG_ERROR("RzIL: reading value of variable \"%s\" of kind %s failed.\n",
			var_op->v, rz_il_var_kind_name(var_op->kind));
		return false;
	}

	if (var_op->kind == RZ_IL_VAR_KIND_GLOBAL) {
		rz_il_vm_event_add(vm, rz_il_event_var_read_new(var_op->v, val));
	}

	switch (val->type) {
	case RZ_IL_TYPE_PURE_BOOL:
		return pure_result_bool(out, val->data.b);
	case RZ_IL_TYPE_PURE_BITVECTOR:
		return pure_result_bitv(out, rz_bv_dup(val->data.bv));
	case RZ_IL_TYPE_PURE_FLOAT:
		return pure_result_float(out, rz_float_dup(val->data.f));
	default:
		return false;
	}
}

bool rz_il_handler_let(RzILVM *vm, RzILOpPure *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);
	RzILOpArgsLet *args = &op->op.let;
	RzILVal *v = rz_il_evaluate_val(vm, args->exp);
	if (!v) {
		return false;
	}
	RzILLocalPurePrev prev = rz_il_vm_push_local_pure_var(vm, args->name, v);
	bool r = rz_il_evaluate_pure(vm, args->body, out);
	rz_il_vm_pop_local_pure_var(vm, args->name, prev);
	return r;
}

bool rz_il_handler_pure_unimplemented(RzILVM *vm, RzILOpPure *op, RZ_OUT RzILVal *out) {
	rz_return_val_if_fail(vm && op && out, false);
	RZ_LOG_ERROR("RzIL: unimplemented op handler (%d).\n", (int)op->code);
	return false;
}

bool rz_il_handler_effect_unimplemented(RzILVM *vm, RzILOpEffect *op) {
	rz_return_val_if_fail(vm && op, false);
	RZ_LOG_ERROR("RzIL: unimplemented op handler (%d).\n", (int)op->code);
	return false;
}
