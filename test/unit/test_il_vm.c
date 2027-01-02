// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il.h>
#include <rz_util.h>
#include <rz_util/rz_graph_drawable.h>
#include "minunit.h"
#include "rz_il/rz_il_events.h"
#include "rz_il/rz_il_opcodes.h"

static bool test_rzil_vm_init() {
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);
	mu_assert_eq(vm->addr_size, 8, "VM Init");
	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_global_vars() {
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);

	// 1. create variables
	RzILVar *var_r1 = rz_il_vm_create_global_var(vm, "r1", rz_il_sort_pure_bool());
	RzILVar *var_r2 = rz_il_vm_create_global_var(vm, "r2", rz_il_sort_pure_bv(32));
	mu_assert_notnull(var_r1, "Create var 1");
	mu_assert_notnull(var_r2, "Create var 2");

	// check name
	mu_assert_streq(var_r1->name, "r1", "var r1 name");
	mu_assert_streq(var_r2->name, "r2", "var r2 name");

	// check type
	mu_assert_true(rz_il_sort_pure_eq(var_r1->sort, rz_il_sort_pure_bool()), "var r1 sort");
	mu_assert_true(rz_il_sort_pure_eq(var_r2->sort, rz_il_sort_pure_bv(32)), "var r2 sort");

	// find vars from vm
	RzILVar *find_var_r1 = rz_il_vm_get_var(vm, RZ_IL_VAR_KIND_GLOBAL, "r1");
	RzILVar *find_var_r2 = rz_il_vm_get_var(vm, RZ_IL_VAR_KIND_GLOBAL, "r2");
	mu_assert_ptreq(var_r1, find_var_r1, "Store and find r1");
	mu_assert_ptreq(var_r2, find_var_r2, "Store and find r2");

	// initial contents
	RzILVal *val_r1 = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, "r1");
	mu_assert_eq(val_r1->type, RZ_IL_TYPE_PURE_BOOL, "val type");
	mu_assert_false(val_r1->data.b->b, "val content");
	RzILVal *val_r2 = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, "r2");
	mu_assert_eq(val_r2->type, RZ_IL_TYPE_PURE_BITVECTOR, "val type");
	mu_assert_eq(rz_bv_len(val_r2->data.bv), 32, "val bv len");
	mu_assert_eq(rz_bv_to_ut64(val_r2->data.bv), 0, "val bv content");

	// bind value to var
	rz_il_vm_set_global_var(vm, "r1", rz_il_value_new_bool(rz_il_bool_new(true)));
	rz_il_vm_set_global_var(vm, "r2", rz_il_value_new_bitv(rz_bv_new_from_ut64(32, 123)));
	val_r1 = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, "r1");
	mu_assert_eq(val_r1->type, RZ_IL_TYPE_PURE_BOOL, "val type");
	mu_assert_true(val_r1->data.b->b, "val content");
	val_r2 = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, "r2");
	mu_assert_eq(val_r2->type, RZ_IL_TYPE_PURE_BITVECTOR, "val type");
	mu_assert_eq(rz_bv_len(val_r2->data.bv), 32, "val bv len");
	mu_assert_eq(rz_bv_to_ut64(val_r2->data.bv), 123, "val bv content");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_labels() {
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);
	// create label
	RzBitVector *addr = rz_bv_new_from_ut64(16, 233);
	RzILEffectLabel *blackhole = rz_il_vm_create_label(vm, "blackhole", addr);

	// default type is LABEL_ADDR
	mu_assert_eq(blackhole->type, EFFECT_LABEL_ADDR, "Label type");
	mu_assert_streq(blackhole->label_id, "blackhole", "Label name");

	bool is_equal_bv = rz_bv_cmp(blackhole->addr, addr) == 0 ? true : false;
	mu_assert("Label address correct", is_equal_bv);

	// find label
	RzILEffectLabel *find_blackhole = rz_il_vm_find_label_by_name(vm, "blackhole");
	mu_assert_ptreq(blackhole, find_blackhole, "Find Label");

	RzBitVector *find_addr = rz_il_hash_find_addr_by_lblname(vm, "blackhole");
	is_equal_bv = rz_bv_cmp(find_addr, addr) == 0 ? true : false;
	mu_assert("Find address equal", is_equal_bv);

	// create label lazy (without giving an address)
	RzILEffectLabel *lazy = rz_il_vm_create_label_lazy(vm, "lazy");
	RzILEffectLabel *find_lazy = rz_il_vm_find_label_by_name(vm, "lazy");
	mu_assert_ptreq(lazy, find_lazy, "Find lazy label");

	RzBitVector *lazy_addr = rz_il_hash_find_addr_by_lblname(vm, "lazy");
	mu_assert_null(lazy_addr, "Lazy label have NULL address");

	// update the address of lazy label
	rz_il_vm_update_label(vm, "lazy", addr);
	lazy_addr = rz_il_hash_find_addr_by_lblname(vm, "lazy");
	is_equal_bv = rz_bv_cmp(lazy_addr, addr) == 0 ? true : false;
	mu_assert_true(is_equal_bv, "Update lazy label successfully");

	rz_bv_free(addr);
	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_root_evaluation() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	// (ite (add 23 19)
	//	true
	//	false)
	// evaluate (add 23 19) will get a bitvector, but condition require a bool
	RzILOpBitVector *arg1 = rz_il_op_new_bitv_from_st64(16, 23);
	RzILOpBitVector *arg2 = rz_il_op_new_bitv_from_st64(16, 19);
	RzILOpBitVector *add = rz_il_op_new_add(arg1, arg2);
	RzILOpBool *condition = rz_il_op_new_bool_inv(rz_il_op_new_eq(add, rz_il_op_new_bitv_from_ut64(16, 0)));
	RzILOpBool *true_val = rz_il_op_new_b1();
	RzILOpBool *false_val = rz_il_op_new_b0();
	RzILOpBitVector *ite_root = rz_il_op_new_ite(condition, true_val, false_val);

	// Partially evaluate `condition` only
	RzILBool *condition_res = rz_il_evaluate_bool(vm, ite_root->op.ite.condition);
	mu_assert_notnull(condition_res, "boolean eval success");
	mu_assert_eq(condition_res->b, true, "Evaluate boolean condition");
	rz_il_bool_free(condition_res);

	// Evaluate the whole ite expression
	RzILVal *ite_val = rz_il_evaluate_val(vm, ite_root);
	mu_assert_eq(ite_val->type, RZ_IL_TYPE_PURE_BOOL, "Return a Bool Val");
	mu_assert_eq(ite_val->data.b->b, true, "Return a True");
	rz_il_value_free(ite_val);

	rz_il_op_pure_free(ite_root);
	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_step() {
	RzILVM *vm = rz_il_vm_new(0, 16, false, RZ_IL_EVENT_EXC_NONE);

	RzILVar *var_r1 = rz_il_vm_create_global_var(vm, "r1", rz_il_sort_pure_bv(32));
	rz_il_vm_create_global_var(vm, "r2", rz_il_sort_pure_bv(32));

	// fallthrough
	RzILOpEffect *op = rz_il_op_new_set("r1", false, rz_il_op_new_bitv_from_ut64(32, 42));
	bool succ = rz_il_vm_step(vm, op, 0x321);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");
	RzILVal *val = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, var_r1->name);
	mu_assert_notnull(val, "get val");
	mu_assert_eq(val->type, RZ_IL_TYPE_PURE_BITVECTOR, "set bv");
	mu_assert_eq(rz_bv_len(val->data.bv), 32, "set bv len");
	mu_assert_eq(rz_bv_to_ut64(val->data.bv), 42, "set bv val");
	RzBitVector *pc = vm->pc;
	mu_assert_notnull(pc, "pc");
	mu_assert_eq(rz_bv_to_ut64(pc), 0x321, "fallthrough pc");

	// jump overriding fallthrough
	op = rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(16, 0x678));
	succ = rz_il_vm_step(vm, op, 0x123);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");
	pc = vm->pc;
	mu_assert_notnull(pc, "pc");
	mu_assert_eq(rz_bv_to_ut64(pc), 0x678, "jumped pc");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_halt_on_exc() {
	ut64 expected_last_pc = 0x332; // The PC of the halting (div 0) instruction
	RzILEventException halt_for = RZ_IL_EVENT_EXC_DIV_ZERO;
	do {
		RzILVM *vm = rz_il_vm_new(0, 16, false, halt_for);

		RzILVar *var_r1 = rz_il_vm_create_global_var(vm, "r1", rz_il_sort_pure_bv(32));
		RzILVar *var_r2 = rz_il_vm_create_global_var(vm, "r2", rz_il_sort_pure_bv(32));

		RzILOpEffect *op = rz_il_op_new_set("r1", false, rz_il_op_new_bitv_from_ut64(32, 42));
		bool succ = rz_il_vm_step(vm, op, 0x331);
		rz_il_op_effect_free(op);
		mu_assert_true(succ, "success set r1");

		op = rz_il_op_new_set("r2", false, rz_il_op_new_bitv_from_ut64(32, 0));
		succ = rz_il_vm_step(vm, op, 0x332);
		rz_il_op_effect_free(op);
		mu_assert_true(succ, "success set r2");

		RzILOpPure *r1 = rz_il_op_new_var(var_r1->name, RZ_IL_VAR_KIND_GLOBAL);
		mu_assert_notnull(r1, "get val");
		RzILOpPure *r2 = rz_il_op_new_var(var_r2->name, RZ_IL_VAR_KIND_GLOBAL);
		mu_assert_notnull(r2, "get val");

		op = rz_il_op_new_set("r2", false, rz_il_op_new_div(r1, r2));
		succ = rz_il_vm_step(vm, op, 0x333);
		rz_il_op_effect_free(op);

		if (halt_for == RZ_IL_EVENT_EXC_DIV_ZERO) {
			mu_assert_false(succ, "VM did not halt after div0.");
			mu_assert_true(vm->halt, "VM halt flag not set.");
		} else {
			mu_assert_true(succ, "VM did halt after div0, but should not have.");
			mu_assert_false(vm->halt, "VM halt flag is set.");
		}
		RzBitVector *pc = vm->pc;
		mu_assert_notnull(pc, "pc");
		mu_assert_eq(rz_bv_to_ut64(pc), expected_last_pc, "VM pc doesn't match.");

		rz_il_vm_free(vm);

		// Do it again, this time don't halt on div 0
		// Expected PC is now one past div0 instruction (fallthrough address).
		expected_last_pc++;
		halt_for = RZ_IL_EVENT_EXC_NONE;
	} while (expected_last_pc == 0x334);

	mu_end;
}
static bool test_rzil_vm_op_let() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	// simple case:
	//   let preanswer = 41 in preanswer + 1
	RzILOpBitVector *op = rz_il_op_new_let("preanswer",
		rz_il_op_new_bitv_from_ut64(16, 41),
		rz_il_op_new_add(rz_il_op_new_var("preanswer", RZ_IL_VAR_KIND_LOCAL_PURE), rz_il_op_new_bitv_from_ut64(16, 1)));
	RzBitVector *r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 16, "eval len");
	mu_assert_eq(rz_bv_to_ut64(r), 42, "eval val");
	rz_bv_free(r);
	RzPVector *vars = rz_il_var_set_get_all(&vm->local_pure_vars);
	mu_assert_notnull(vars, "vars vector");
	mu_assert_eq(rz_pvector_len(vars), 0, "cleanup");
	rz_pvector_free(vars);

	// complex case with shadowing
	// let y = 0x23 in
	//   let x = 0xaaaa in
	//     y + cast 8 (let y = x + 0x2212 in y - x)
	op = rz_il_op_new_let("y", rz_il_op_new_bitv_from_ut64(8, 0x23),
		rz_il_op_new_let("x", rz_il_op_new_bitv_from_ut64(16, 0xaaaa),
			rz_il_op_new_add(
				rz_il_op_new_var("y", RZ_IL_VAR_KIND_LOCAL_PURE),
				rz_il_op_new_cast(8, rz_il_op_new_b0(),
					rz_il_op_new_let("y",
						rz_il_op_new_add(rz_il_op_new_var("x", RZ_IL_VAR_KIND_LOCAL_PURE), rz_il_op_new_bitv_from_ut64(16, 0x2212)),
						rz_il_op_new_sub(rz_il_op_new_var("y", RZ_IL_VAR_KIND_LOCAL_PURE), rz_il_op_new_var("x", RZ_IL_VAR_KIND_LOCAL_PURE)))))));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 8, "eval len");
	mu_assert_eq(rz_bv_to_ut64(r), 0x35, "eval val");
	rz_bv_free(r);
	vars = rz_il_var_set_get_all(&vm->local_pure_vars);
	mu_assert_notnull(vars, "vars vector");
	mu_assert_eq(rz_pvector_len(vars), 0, "cleanup");
	rz_pvector_free(vars);

	// var and set for local pure vars should not emit events because everything is local
	mu_assert_eq(rz_pvector_len(vm->events), 0, "no events");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_cast() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	// 8 -> 8
	RzILOpPure *op = rz_il_op_new_cast(8, rz_il_op_new_b0(), rz_il_op_new_bitv_from_ut64(8, 0x42));
	RzBitVector *r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 8, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0x42, "eval val");
	rz_bv_free(r);

	// 8 -> 4
	op = rz_il_op_new_cast(4, rz_il_op_new_b0(), rz_il_op_new_bitv_from_ut64(8, 0x42));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 4, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0x2, "eval val");
	rz_bv_free(r);

	// 8 -> 13 (false)
	op = rz_il_op_new_cast(13, rz_il_op_new_b0(), rz_il_op_new_bitv_from_ut64(8, 0x42));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 13, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0x42, "eval val");
	rz_bv_free(r);

	// 8 -> 13 (true)
	op = rz_il_op_new_cast(13, rz_il_op_new_b1(), rz_il_op_new_bitv_from_ut64(8, 0x42));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 13, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0x1f42, "eval val");
	rz_bv_free(r);

	mu_assert_eq(rz_pvector_len(vm->events), 0, "no events");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_unsigned() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	// msb not set, filled with 0
	RzILOpPure *op = rz_il_op_new_unsigned(13, rz_il_op_new_bitv_from_ut64(8, 0x42));
	RzBitVector *r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 13, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0x42, "eval val");
	rz_bv_free(r);

	// msb set, still filled with 0
	op = rz_il_op_new_unsigned(13, rz_il_op_new_bitv_from_ut64(8, 0xf2));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 13, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0xf2, "eval val");
	rz_bv_free(r);

	mu_assert_eq(rz_pvector_len(vm->events), 0, "no events");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_signed() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	// msb not set, filled with 0
	RzILOpPure *op = rz_il_op_new_signed(13, rz_il_op_new_bitv_from_ut64(8, 0x42));
	RzBitVector *r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 13, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0x42, "eval val");
	rz_bv_free(r);

	// msb set, filled with 1
	op = rz_il_op_new_signed(13, rz_il_op_new_bitv_from_ut64(8, 0xf2));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 13, "eval length");
	mu_assert_eq(rz_bv_to_ut64(r), 0x1ff2, "eval val");
	rz_bv_free(r);

	mu_assert_eq(rz_pvector_len(vm->events), 0, "no events");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_set() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	RzILVar *var_r1 = rz_il_vm_create_global_var(vm, "r1", rz_il_sort_pure_bv(32));
	rz_il_vm_create_global_var(vm, "r2", rz_il_sort_pure_bv(32));

	// set global
	RzILOpEffect *op = rz_il_op_new_set("r1", false, rz_il_op_new_bitv_from_ut64(32, 42));
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);
	RzILVal *val = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, var_r1->name);
	mu_assert_true(succ, "success");
	mu_assert_notnull(val, "get val");
	mu_assert_eq(val->type, RZ_IL_TYPE_PURE_BITVECTOR, "set bv");
	mu_assert_eq(rz_bv_len(val->data.bv), 32, "set bv len");
	mu_assert_eq(rz_bv_to_ut64(val->data.bv), 42, "set bv val");
	RzPVector *vars = rz_il_var_set_get_all(&vm->local_vars);
	mu_assert_notnull(vars, "vars vector");
	mu_assert_eq(rz_pvector_len(vars), 0, "cleanup");
	rz_pvector_free(vars);

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	RzILEvent *ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_VAR_WRITE, "event type");
	mu_assert_streq(ev->data.var_write.variable, "r1", "event var");
	RzBitVector *ref = rz_bv_new_from_ut64(32, 0);
	mu_assert_eq(ev->data.var_write.old_value->type, RZ_IL_TYPE_PURE_BITVECTOR, "event old value type");
	mu_assert_true(rz_bv_eq(ev->data.var_write.old_value->data.bv, ref), "event value");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(32, 42);
	mu_assert_eq(ev->data.var_write.new_value->type, RZ_IL_TYPE_PURE_BITVECTOR, "event old value type");
	mu_assert_true(rz_bv_eq(ev->data.var_write.new_value->data.bv, ref), "event value");
	rz_bv_free(ref);
	rz_il_vm_clear_events(vm);

	// set local temporarily
	op = rz_il_op_new_seq(
		rz_il_op_new_set("r1", true, rz_il_op_new_bitv_from_ut64(32, 2)),
		rz_il_op_new_set("r1", false,
			rz_il_op_new_div(rz_il_op_new_var("r1", RZ_IL_VAR_KIND_GLOBAL), rz_il_op_new_var("r1", RZ_IL_VAR_KIND_LOCAL))));
	succ = rz_il_vm_step(vm, op, 1); // use step here because it also clears the local vars
	rz_il_op_effect_free(op);
	val = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, var_r1->name);
	mu_assert_true(succ, "success");
	mu_assert_notnull(val, "get val");
	mu_assert_eq(val->type, RZ_IL_TYPE_PURE_BITVECTOR, "set bv");
	mu_assert_eq(rz_bv_len(val->data.bv), 32, "set bv len");
	mu_assert_eq(rz_bv_to_ut64(val->data.bv), 21, "set bv val");
	vars = rz_il_var_set_get_all(&vm->local_vars);
	mu_assert_notnull(vars, "vars vector");
	mu_assert_eq(rz_pvector_len(vars), 0, "cleanup");
	rz_pvector_free(vars);

	mu_assert_eq(rz_pvector_len(vm->events), 3, "events count");

	ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_PC_WRITE, "event type"); // pc write done by the step
	ref = rz_bv_new_from_ut64(8, 0);
	mu_assert_true(rz_bv_eq(ev->data.pc_write.old_pc, ref), "old pc");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(8, 1);
	mu_assert_true(rz_bv_eq(ev->data.pc_write.new_pc, ref), "new pc");
	rz_bv_free(ref);

	ev = rz_pvector_at(vm->events, 1);
	mu_assert_eq(ev->type, RZ_IL_EVENT_VAR_READ, "event type");
	mu_assert_streq(ev->data.var_write.variable, "r1", "event var");
	ref = rz_bv_new_from_ut64(32, 42);
	mu_assert_eq(ev->data.var_read.value->type, RZ_IL_TYPE_PURE_BITVECTOR, "event old value type");
	mu_assert_true(rz_bv_eq(ev->data.var_read.value->data.bv, ref), "event value");
	rz_bv_free(ref);

	ev = rz_pvector_at(vm->events, 2);
	mu_assert_eq(ev->type, RZ_IL_EVENT_VAR_WRITE, "event type");
	mu_assert_streq(ev->data.var_write.variable, "r1", "event var");
	ref = rz_bv_new_from_ut64(32, 42);
	mu_assert_eq(ev->data.var_write.old_value->type, RZ_IL_TYPE_PURE_BITVECTOR, "event old value type");
	mu_assert_true(rz_bv_eq(ev->data.var_write.old_value->data.bv, ref), "event value");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(32, 21);
	mu_assert_eq(ev->data.var_write.old_value->type, RZ_IL_TYPE_PURE_BITVECTOR, "event old value type");
	mu_assert_true(rz_bv_eq(ev->data.var_write.new_value->data.bv, ref), "event value");
	rz_bv_free(ref);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_jmp() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	RzILOpEffect *op = rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(8, 0x42));
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");
	mu_assert_eq(rz_bv_to_ut64(vm->pc), 0x42, "jumped");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_goto_addr() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	RzBitVector *dst = rz_bv_new_from_ut64(8, 0x42);
	rz_il_vm_create_label(vm, "beach", dst);
	rz_bv_free(dst);

	RzILOpEffect *op = rz_il_op_new_goto("beach");
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");
	mu_assert_eq(rz_bv_to_ut64(vm->pc), 0x42, "wentto");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_blk() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	RzILVar *var = rz_il_vm_create_global_var(vm, "leetbap", rz_il_sort_pure_bv(8));
	rz_il_vm_set_global_var(vm, var->name, rz_il_value_new_bitv(rz_bv_new_from_ut64(8, 0x42)));
	RzILOpEffect *data_eff = rz_il_op_new_set("leetbap", false, rz_il_op_new_bitv_from_ut64(8, 0x13));

	RzBitVector *dst = rz_bv_new_from_ut64(8, 0x07);
	rz_il_vm_create_label(vm, "beach", dst);
	rz_bv_free(dst);
	RzILOpEffect *ctrl_eff = rz_il_op_new_goto("beach");

	RzILOpEffect *op = rz_il_op_new_blk("newblk", data_eff, ctrl_eff);
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);

	mu_assert_true(succ, "op failed");
	RzILVal *val = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, var->name);
	mu_assert_notnull(val, "val null");
	mu_assert_eq(val->type, RZ_IL_TYPE_PURE_BITVECTOR, "type not bv");
	mu_assert_eq(rz_bv_len(val->data.bv), 8, "len not correct");
	mu_assert_eq(rz_bv_to_ut64(val->data.bv), 0x13, "bitv not correct");
	mu_assert_eq(rz_bv_to_ut64(vm->pc), 0x07, "wrong pc");

	rz_il_vm_free(vm);
	mu_end;
}

/**
 * \brief Test a loop
 *
 * Equivalent C code:
 *
 * ```c
 * unsigned short leetbap = 42;
 * unsigned char i = 7;
 * while (i - 1 != 0) {
 *     leetbap = leetbap * 3;
 *     i = i - 1;
 * }
 * ```
 *
 * In the end, leetbap == 30618
 */
static bool test_rzil_vm_op_repeat() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	RzILVar *var = rz_il_vm_create_global_var(vm, "leetbap", rz_il_sort_pure_bv(16));
	rz_il_vm_set_global_var(vm, var->name, rz_il_value_new_bitv(rz_bv_new_from_ut64(16, 42)));
	RzILVar *count = rz_il_vm_create_global_var(vm, "i", rz_il_sort_pure_bv(8));
	rz_il_vm_set_global_var(vm, count->name, rz_il_value_new_bitv(rz_bv_new_from_ut64(8, 7)));

	RzILOpBitVector *sub = rz_il_op_new_sub(rz_il_op_new_var("i", RZ_IL_VAR_KIND_GLOBAL), rz_il_op_new_bitv_from_ut64(8, 1));
	RzILOpBitVector *mul = rz_il_op_new_mul(rz_il_op_new_var("leetbap", RZ_IL_VAR_KIND_GLOBAL), rz_il_op_new_bitv_from_ut64(16, 3));

	RzILOpEffect *mul_eff = rz_il_op_new_set("leetbap", false, mul);
	RzILOpEffect *sub_eff = rz_il_op_new_set("i", false, rz_il_op_pure_dup(sub));
	RzILOpEffect *data_seq = rz_il_op_new_seq(mul_eff, sub_eff);
	RzILOpBool *c = rz_il_op_new_non_zero(sub);

	RzILOpEffect *op = rz_il_op_new_repeat(c, data_seq);
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);

	mu_assert_true(succ, "op failed");
	RzILVal *val = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, var->name);
	mu_assert_notnull(val, "leetbap null");
	mu_assert_eq(val->type, RZ_IL_TYPE_PURE_BITVECTOR, "leetbap type not bv");
	mu_assert_eq(rz_bv_len(val->data.bv), 16, "leetbap len not correct");
	mu_assert_eq(rz_bv_to_ut64(val->data.bv), 30618, "leetbap bitv not correct");
	RzILVal *val2 = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, count->name);
	mu_assert_notnull(val2, "i null");
	mu_assert_eq(val2->type, RZ_IL_TYPE_PURE_BITVECTOR, "i type not bv");
	mu_assert_eq(rz_bv_len(val2->data.bv), 8, "i len not correct");
	mu_assert_eq(rz_bv_to_ut64(val2->data.bv), 1, "i bitv not correct");

	rz_il_vm_free(vm);
	mu_end;
}

static void hook_test(RzILVM *vm, RzILOpEffect *op) {
	rz_il_vm_set_global_var(vm, "myvar", rz_il_value_new_bitv(rz_bv_new_from_ut64(32, 0xc0ffee)));
}

static bool test_rzil_vm_op_goto_hook() {
	RzILVM *vm = rz_il_vm_new(0, 8, false, RZ_IL_EVENT_EXC_NONE);

	rz_il_vm_create_global_var(vm, "myvar", rz_il_sort_pure_bv(32));

	RzBitVector *dst = rz_bv_new_from_ut64(8, 0x42);
	RzILEffectLabel *label = rz_il_vm_create_label_lazy(vm, "beach");
	label->type = EFFECT_LABEL_HOOK;
	label->hook = hook_test;
	rz_bv_free(dst);

	RzILOpEffect *op = rz_il_op_new_goto("beach");
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");

	// check the effect we implemented in hook_test
	RzILVal *val = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, "myvar");
	mu_assert_eq(val->type, RZ_IL_TYPE_PURE_BITVECTOR, "val type");
	mu_assert_eq(rz_bv_to_ut64(val->data.bv), 0xc0ffee, "val contents");

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_load() {
	const ut8 data[] = { 0x10, 0x11, 0x12, 0x42, 0x14, 0x15 };
	RzILVM *vm = rz_il_vm_new(0, 12, false, RZ_IL_EVENT_EXC_NONE);
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_buf_set_overflow_byte(buf, 0xaa);
	rz_il_vm_add_mem(vm, 0, rz_il_mem_new_owned(buf, 16));

	RzILOpPure *op = rz_il_op_new_load(0, rz_il_op_new_bitv_from_ut64(16, 3));
	RzBitVector *res = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(res, "eval res");
	mu_assert_eq(rz_bv_len(res), 8, "res byte size");
	mu_assert_eq(rz_bv_to_ut64(res), 0x42, "res value");
	rz_bv_free(res);

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	RzILEvent *ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_MEM_READ, "event type");
	RzBitVector *ref = rz_bv_new_from_ut64(16, 3);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.address, ref), "event addr");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(8, 0x42);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.value, ref), "event value");
	rz_bv_free(ref);
	rz_il_vm_clear_events(vm);

	op = rz_il_op_new_load(0, rz_il_op_new_bitv_from_ut64(16, 100));
	res = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(res, "eval res");
	mu_assert_eq(rz_bv_len(res), 8, "res byte size");
	mu_assert_eq(rz_bv_to_ut64(res), 0xaa, "res value (overflow)");
	rz_bv_free(res);

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_MEM_READ, "event type");
	ref = rz_bv_new_from_ut64(16, 100);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.address, ref), "event addr");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(8, 0xaa);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.value, ref), "event value");
	rz_bv_free(ref);
	rz_il_vm_clear_events(vm);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_store() {
	ut8 data[] = { 0x10, 0x11, 0x12, 0x42, 0x14, 0x15 };
	RzILVM *vm = rz_il_vm_new(0, 12, false, RZ_IL_EVENT_EXC_NONE);
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_il_vm_add_mem(vm, 0, rz_il_mem_new_owned(buf, 16));

	RzILOpEffect *op = rz_il_op_new_store(0, rz_il_op_new_bitv_from_ut64(16, 2), rz_il_op_new_bitv_from_ut64(8, 0xab));
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");
	ut8 expect[] = { 0x10, 0x11, 0xab, 0x42, 0x14, 0x15 };
	mu_assert_memeq(data, expect, sizeof(expect), "stored");

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	RzILEvent *ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_MEM_WRITE, "event type");
	RzBitVector *ref = rz_bv_new_from_ut64(16, 2);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.address, ref), "event addr");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(8, 0x12);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.old_value, ref), "event old value");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(8, 0xab);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.new_value, ref), "event new value");
	rz_bv_free(ref);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_loadw_le() {
	const ut8 data[] = { 0x0, 0x1, 0x2, 0x42, 0x4, 0x5 };
	RzILVM *vm = rz_il_vm_new(0, 12, false, RZ_IL_EVENT_EXC_NONE);
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_buf_set_overflow_byte(buf, 0xaa);
	rz_il_vm_add_mem(vm, 0, rz_il_mem_new_owned(buf, 16));

	RzILOpPure *op = rz_il_op_new_loadw(0, rz_il_op_new_bitv_from_ut64(16, 3), 16);
	RzBitVector *res = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(res, "eval res");
	mu_assert_eq(rz_bv_len(res), 16, "res byte size");
	mu_assert_eq(rz_bv_to_ut64(res), 0x442, "res value");
	rz_bv_free(res);

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	RzILEvent *ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_MEM_READ, "event type");
	RzBitVector *ref = rz_bv_new_from_ut64(16, 3);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.address, ref), "event addr");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(16, 0x442);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.value, ref), "event value");
	rz_bv_free(ref);
	rz_il_vm_clear_events(vm);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_storew_le() {
	ut8 data[] = { 0x0, 0x1, 0x2, 0x42, 0x4, 0x5 };
	RzILVM *vm = rz_il_vm_new(0, 12, false, RZ_IL_EVENT_EXC_NONE);
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_il_vm_add_mem(vm, 0, rz_il_mem_new_owned(buf, 16));

	RzILOpEffect *op = rz_il_op_new_storew(0, rz_il_op_new_bitv_from_ut64(16, 2), rz_il_op_new_bitv_from_ut64(16, 0xabcd));
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");
	ut8 expect[] = { 0x0, 0x1, 0xcd, 0xab, 0x4, 0x5 };
	mu_assert_memeq(data, expect, sizeof(expect), "stored");

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	RzILEvent *ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_MEM_WRITE, "event type");
	RzBitVector *ref = rz_bv_new_from_ut64(16, 2);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.address, ref), "event addr");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(16, 0x4202);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.old_value, ref), "event old value");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(16, 0xabcd);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.new_value, ref), "event new value");
	rz_bv_free(ref);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_loadw_be() {
	const ut8 data[] = { 0x0, 0x1, 0x2, 0x42, 0x4, 0x5 };
	RzILVM *vm = rz_il_vm_new(0, 12, true, RZ_IL_EVENT_EXC_NONE);
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_buf_set_overflow_byte(buf, 0xaa);
	rz_il_vm_add_mem(vm, 0, rz_il_mem_new_owned(buf, 16));

	RzILOpPure *op = rz_il_op_new_loadw(0, rz_il_op_new_bitv_from_ut64(16, 3), 16);
	RzBitVector *res = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(res, "eval res");
	mu_assert_eq(rz_bv_len(res), 16, "res byte size");
	mu_assert_eq(rz_bv_to_ut64(res), 0x4204, "res value");

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	RzILEvent *ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_MEM_READ, "event type");
	RzBitVector *ref = rz_bv_new_from_ut64(16, 3);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.address, ref), "event addr");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(16, 0x4204);
	mu_assert_true(rz_bv_eq(ev->data.mem_read.value, ref), "event value");
	rz_bv_free(ref);
	rz_il_vm_clear_events(vm);
	rz_bv_free(res);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_storew_be() {
	ut8 data[] = { 0x0, 0x1, 0x2, 0x42, 0x4, 0x5 };
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);
	RzBuffer *buf = rz_buf_new_with_pointers(data, sizeof(data), false);
	rz_il_vm_add_mem(vm, 0, rz_il_mem_new_owned(buf, 16));

	RzILOpEffect *op = rz_il_op_new_storew(0, rz_il_op_new_bitv_from_ut64(16, 2), rz_il_op_new_bitv_from_ut64(16, 0xabcd));
	bool succ = rz_il_evaluate_effect(vm, op);
	rz_il_op_effect_free(op);
	mu_assert_true(succ, "success");
	ut8 expect[] = { 0x0, 0x1, 0xab, 0xcd, 0x4, 0x5 };
	mu_assert_memeq(data, expect, sizeof(expect), "stored");

	mu_assert_eq(rz_pvector_len(vm->events), 1, "events count");
	RzILEvent *ev = rz_pvector_at(vm->events, 0);
	mu_assert_eq(ev->type, RZ_IL_EVENT_MEM_WRITE, "event type");
	RzBitVector *ref = rz_bv_new_from_ut64(16, 2);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.address, ref), "event addr");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(16, 0x242);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.old_value, ref), "event old value");
	rz_bv_free(ref);
	ref = rz_bv_new_from_ut64(16, 0xabcd);
	mu_assert_true(rz_bv_eq(ev->data.mem_write.new_value, ref), "event new value");
	rz_bv_free(ref);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_append() {
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);

	RzILOpPure *op = rz_il_op_new_append(rz_il_op_new_bitv_from_ut64(16, 0xc0ff), rz_il_op_new_bitv_from_ut64(8, 0xee));
	RzBitVector *r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 24, "eval len");
	mu_assert_eq(rz_bv_to_ut64(r), 0xc0ffee, "eval val");
	rz_bv_free(r);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_shiftr() {
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);

	RzILOpPure *op = rz_il_op_new_shiftr(rz_il_op_new_b0(),
		rz_il_op_new_bitv_from_ut64(16, 0xc0ff), rz_il_op_new_bitv_from_ut64(4, 3));
	RzBitVector *r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 16, "eval len");
	mu_assert_eq(rz_bv_to_ut64(r), 0xc0ff >> 3, "eval val");
	rz_bv_free(r);

	op = rz_il_op_new_shiftr(rz_il_op_new_b1(),
		rz_il_op_new_bitv_from_ut64(16, 0xc0ff), rz_il_op_new_bitv_from_ut64(4, 3));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 16, "eval len");
	mu_assert_eq(rz_bv_to_ut64(r), (0xc0ff >> 3) | (uint16_t)(0xffff << (16 - 3)), "eval val");
	rz_bv_free(r);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_shiftl() {
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);

	RzILOpPure *op = rz_il_op_new_shiftl(rz_il_op_new_b0(),
		rz_il_op_new_bitv_from_ut64(16, 0xc0ff), rz_il_op_new_bitv_from_ut64(4, 3));
	RzBitVector *r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 16, "eval len");
	mu_assert_eq(rz_bv_to_ut64(r), (uint16_t)(0xc0ff << 3), "eval val");
	rz_bv_free(r);

	op = rz_il_op_new_shiftl(rz_il_op_new_b1(),
		rz_il_op_new_bitv_from_ut64(16, 0xc0ff), rz_il_op_new_bitv_from_ut64(4, 3));
	r = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_notnull(r, "eval");
	mu_assert_eq(rz_bv_len(r), 16, "eval len");
	mu_assert_eq(rz_bv_to_ut64(r), (uint16_t)(0xc0ff << 3) | (0xffff >> (16 - 3)), "eval val");
	rz_bv_free(r);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_compare() {
	RzILVM *vm = rz_il_vm_new(0, 8, true, RZ_IL_EVENT_EXC_NONE);
#define TEST_COMPARE(sign, name, lv, rv, expect) \
	do { \
		RzILOpBool *op = rz_il_op_new_##sign##name(rz_il_op_new_bitv_from_##sign##t64(32, lv), rz_il_op_new_bitv_from_##sign##t64(32, rv)); \
		RzILBool *r = rz_il_evaluate_bool(vm, op); \
		rz_il_op_pure_free(op); \
		mu_assert_notnull(r, "eval"); \
		mu_assert_##expect(r->b, "eval val"); \
		rz_il_bool_free(r); \
	} while (0);

	TEST_COMPARE(u, le, 100, 100, true);
	TEST_COMPARE(u, le, 100, 101, true);
	TEST_COMPARE(u, le, 101, 100, false);
	TEST_COMPARE(u, le, -1, 100, false);
	TEST_COMPARE(u, le, -42, -13, true);
	TEST_COMPARE(u, lt, 100, 100, false);
	TEST_COMPARE(u, lt, 100, 101, true);
	TEST_COMPARE(u, lt, 101, 100, false);
	TEST_COMPARE(u, lt, -1, 100, false);
	TEST_COMPARE(u, lt, -42, -13, true);
	TEST_COMPARE(u, ge, 100, 100, true);
	TEST_COMPARE(u, ge, 100, 101, false);
	TEST_COMPARE(u, ge, 101, 100, true);
	TEST_COMPARE(u, ge, -1, 100, true);
	TEST_COMPARE(u, ge, -42, -13, false);
	TEST_COMPARE(u, gt, 100, 100, false);
	TEST_COMPARE(u, gt, 100, 101, false);
	TEST_COMPARE(u, gt, 101, 100, true);
	TEST_COMPARE(u, gt, -1, 100, true);
	TEST_COMPARE(u, gt, -42, -13, false);

	TEST_COMPARE(s, le, 100, 100, true);
	TEST_COMPARE(s, le, 100, 101, true);
	TEST_COMPARE(s, le, 101, 100, false);
	TEST_COMPARE(s, le, -1, 100, true);
	TEST_COMPARE(s, le, -42, -13, true);
	TEST_COMPARE(s, lt, 100, 100, false);
	TEST_COMPARE(s, lt, 100, 101, true);
	TEST_COMPARE(s, lt, 101, 100, false);
	TEST_COMPARE(s, lt, -1, 100, true);
	TEST_COMPARE(s, lt, -42, -13, true);
	TEST_COMPARE(s, ge, 100, 100, true);
	TEST_COMPARE(s, ge, 100, 101, false);
	TEST_COMPARE(s, ge, 101, 100, true);
	TEST_COMPARE(s, ge, -1, 100, false);
	TEST_COMPARE(s, ge, -42, -13, false);
	TEST_COMPARE(s, gt, 100, 100, false);
	TEST_COMPARE(s, gt, 100, 101, false);
	TEST_COMPARE(s, gt, 101, 100, true);
	TEST_COMPARE(s, gt, -1, 100, false);
	TEST_COMPARE(s, gt, -42, -13, false);

#undef TEST_COMPARE
	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_float() {
	RzILVM *vm = rz_il_vm_new(0, 64, false, RZ_IL_EVENT_EXC_NONE);

	// let f = 2.14 in
	//   (ite (is_fneg f)
	//	  (neg (fbits f))
	//	  (fbits (fsucc f))
	RzILOpBitVector *op;
	op = rz_il_op_new_let("f",
		rz_il_op_new_float_from_f64(2.14),
		rz_il_op_new_ite(
			rz_il_op_new_is_fneg(rz_il_op_new_var("f", RZ_IL_VAR_KIND_LOCAL_PURE)),
			rz_il_op_new_neg(
				rz_il_op_new_fbits(rz_il_op_new_var("f", RZ_IL_VAR_KIND_LOCAL_PURE))),
			rz_il_op_new_fbits(
				rz_il_op_new_fsucc(rz_il_op_new_var("f", RZ_IL_VAR_KIND_LOCAL_PURE)))));

	RzBitVector *bv = rz_il_evaluate_bitv(vm, op);
	rz_il_op_pure_free(op);
	mu_assert_eq(rz_bv_to_ut64(bv), 0x40011EB851EB8520, "test let float operations");
	rz_bv_free(bv);

	// let x = 11.25 in
	// let y = 15.02 in
	//  (fmul (fabs (x - y)) x)
	RzILOpFloat *fop;
	fop = rz_il_op_new_let("x",
		rz_il_op_new_float(RZ_FLOAT_IEEE754_BIN_64,
			rz_il_op_new_bitv_from_ut64(64, 0x4026800000000000)),
		rz_il_op_new_let("y",
			rz_il_op_new_float(RZ_FLOAT_IEEE754_BIN_64,
				rz_il_op_new_bitv_from_ut64(64, 0x402E0A3D70A3D70A)),
			rz_il_op_new_fmul(RZ_FLOAT_RMODE_RNE,
				rz_il_op_new_fabs(
					(rz_il_op_new_fsub(RZ_FLOAT_RMODE_RNE,
						rz_il_op_new_var("x", RZ_IL_VAR_KIND_LOCAL_PURE),
						rz_il_op_new_var("y", RZ_IL_VAR_KIND_LOCAL_PURE)))),
				rz_il_op_new_var("x", RZ_IL_VAR_KIND_LOCAL_PURE))));

	RzFloat *expect_f = rz_float_new_from_f64((15.02 - 11.25) * 11.25);
	RzFloat *act_f = rz_il_evaluate_float(vm, fop);

	rz_il_op_pure_free(fop);
	mu_assert_false(rz_float_cmp(expect_f, act_f), "float calc gets the same result in c");
	rz_float_free(expect_f);
	rz_float_free(act_f);

	// test float -> bool operations
	RzFloat *pinf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_64, false);
	RzFloat *nan = rz_float_new_qnan(RZ_FLOAT_IEEE754_BIN_64);
	RzFloat *zero = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_64, false);

	// bind value to var, ownership transfered
	rz_il_vm_create_global_var(vm, "inf", rz_il_sort_pure_float(RZ_FLOAT_IEEE754_BIN_64));
	rz_il_vm_create_global_var(vm, "nan", rz_il_sort_pure_float(RZ_FLOAT_IEEE754_BIN_64));
	rz_il_vm_create_global_var(vm, "zero", rz_il_sort_pure_float(RZ_FLOAT_IEEE754_BIN_64));
	rz_il_vm_set_global_var(vm, "inf", rz_il_value_new_float(pinf));
	rz_il_vm_set_global_var(vm, "nan", rz_il_value_new_float(nan));
	rz_il_vm_set_global_var(vm, "zero", rz_il_value_new_float(zero));

	// is true (and (and is_inf is_nan) is_zero)
	RzILOpBool *bop = rz_il_op_new_bool_and(
		rz_il_op_new_bool_and(
			rz_il_op_new_is_inf(rz_il_op_new_var("inf", RZ_IL_VAR_KIND_GLOBAL)),
			rz_il_op_new_is_nan(rz_il_op_new_var("nan", RZ_IL_VAR_KIND_GLOBAL))),
		rz_il_op_new_is_fzero(rz_il_op_new_var("zero", RZ_IL_VAR_KIND_GLOBAL)));

	RzILBool *bool_ = rz_il_evaluate_bool(vm, bop);
	rz_il_op_pure_free(bop);
	mu_assert_true(bool_->b, "test fbasic bool operations");
	rz_il_bool_free(bool_);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_fcast() {
	// cast of float
	RzILVM *vm = rz_il_vm_new(0, 64, false, RZ_IL_EVENT_EXC_NONE);
	RzFloat *act_float;
	RzFloat *expect_float;

	// (cast-float 1)
	RzILOpFloat *op1 = rz_il_op_new_fcast_float(
		RZ_FLOAT_IEEE754_BIN_64,
		RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_bitv_from_ut64(64, 1));
	act_float = rz_il_evaluate_float(vm, op1);
	expect_float = rz_float_new_from_f64(1.0);
	rz_il_op_pure_free(op1);
	mu_assert_false(rz_float_cmp(act_float, expect_float), "cast-float 1");
	rz_float_free(act_float);
	rz_float_free(expect_float);

	// (cast-sfloat -1)
	op1 = rz_il_op_new_fcast_sfloat(
		RZ_FLOAT_IEEE754_BIN_64,
		RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_bitv_from_st64(64, -1));
	act_float = rz_il_evaluate_float(vm, op1);
	expect_float = rz_float_new_from_f64(-1.0);
	rz_il_op_pure_free(op1);
	mu_assert_false(rz_float_cmp(act_float, expect_float), "cast-sfloat -1");
	rz_float_free(act_float);
	rz_float_free(expect_float);

	// (cast-float -1)
	op1 = rz_il_op_new_fcast_float(
		RZ_FLOAT_IEEE754_BIN_64,
		RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_bitv_from_ut64(64, -1));
	act_float = rz_il_evaluate_float(vm, op1);
	expect_float = rz_float_new_from_ut64_as_f64(0x43F0000000000000);
	rz_il_op_pure_free(op1);
	mu_assert_false(rz_float_cmp(act_float, expect_float), "cast-float -1");
	rz_float_free(act_float);
	rz_float_free(expect_float);

	// (cast-int (cast-float 1))
	RzILOpBitVector *op2 = rz_il_op_new_fcast_int(
		64,
		RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_fcast_float(
			RZ_FLOAT_IEEE754_BIN_64,
			RZ_FLOAT_RMODE_RNE,
			rz_il_op_new_bitv_from_ut64(64, 1)));
	RzBitVector *bv = rz_il_evaluate_bitv(vm, op2);
	rz_il_op_pure_free(op2);
	mu_assert_eq(rz_bv_to_ut64(bv), 1, "cast-int cast-float 1");
	rz_bv_free(bv);

	// (convert 64 (cast-float 32 1))
	op1 = rz_il_op_new_fconvert(
		RZ_FLOAT_IEEE754_BIN_64,
		RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_fcast_float(
			RZ_FLOAT_IEEE754_BIN_32,
			RZ_FLOAT_RMODE_RNE,
			rz_il_op_new_bitv_from_ut64(32, 1)));
	act_float = rz_il_evaluate_float(vm, op1);
	expect_float = rz_float_new_from_f64(1.0);

	rz_il_op_pure_free(op1);
	mu_assert_false(rz_float_cmp(act_float, expect_float), "fconvert 64-float -> 32 float");
	rz_float_free(expect_float);
	rz_float_free(act_float);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_op_fexcept() {
	/**
	 * test for execute fexcept op in rzil vm
	 * 1. div by zero
	 * 2. overflow
	 * 3. underflow
	 * 4. inexact result
	 */

	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	RzFloat *result;
	RzILBool *e;
	RzILOpFloat *op;
	RzILOpBool *eop;

	// 1. Test division by zero
	op = rz_il_op_new_fdiv(RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_float_from_f64(1.0),
		rz_il_op_new_float_from_f64(0.0));
	result = rz_il_evaluate_float(vm, op);

	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_DIV_ZERO, op);
	e = rz_il_evaluate_bool(vm, eop);

	mu_assert_true(rz_float_is_inf(result), "div by zero should result in infinity");
	mu_assert_true(e->b, "div by zero exception should be set");
	mu_assert_eq(rz_pvector_len(vm->events), 1, "div by zero exception event");
	rz_float_free(result);
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);
	rz_il_vm_clear_events(vm);

	// 2. Test overflow
	op = rz_il_op_new_fmul(RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_float_from_f64(1e308),
		rz_il_op_new_float_from_f64(1e308));
	result = rz_il_evaluate_float(vm, op);
	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_OVERFLOW, op);
	e = rz_il_evaluate_bool(vm, eop);

	mu_assert_true(rz_float_is_inf(result), "overflow should result in infinity");
	mu_assert_true(e->b, "overflow exception should be set");
	mu_assert_eq(rz_pvector_len(vm->events), 1, "overflow exception event");
	rz_float_free(result);
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);
	rz_il_vm_clear_events(vm);

	// 3. Test underflow
	op = rz_il_op_new_fmul(RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_float_from_f64(1e-308),
		rz_il_op_new_float_from_f64(1e-308));
	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_UNDERFLOW, op);
	e = rz_il_evaluate_bool(vm, eop);
	mu_assert_true(e->b, "underflow exception should be set");
	mu_assert_eq(rz_pvector_len(vm->events), 1, "underflow exception event");
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);
	rz_il_vm_clear_events(vm);

	// 4. Test inexact result
	op = rz_il_op_new_fdiv(RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_float_from_f64(1.0),
		rz_il_op_new_float_from_f64(3.0));
	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_INEXACT, op);
	e = rz_il_evaluate_bool(vm, eop);
	mu_assert_true(e->b, "inexact exception should be set");
	mu_assert_eq(rz_pvector_len(vm->events), 1, "inexact exception event");
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);
	rz_il_vm_clear_events(vm);

	// Querying an exception that is not present must not emit an event.
	op = rz_il_op_new_fdiv(RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_float_from_f64(1.0),
		rz_il_op_new_float_from_f64(1.0));
	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_INVALID_OP, op);
	e = rz_il_evaluate_bool(vm, eop);
	mu_assert_false(e->b, "invalid-operation exception should be clear");
	mu_assert_eq(rz_pvector_len(vm->events), 0, "absent float exception emits no event");
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);

	// Float conversions must preserve exceptions from nested operations.
	op = rz_il_op_new_fconvert(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_fconvert(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE,
			rz_il_op_new_float_from_f64(1.0 + 0x1p-30)));
	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_INEXACT, op);
	e = rz_il_evaluate_bool(vm, eop);
	mu_assert_true(e->b, "float conversion preserves nested inexact exception");
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);
	rz_il_vm_clear_events(vm);

	// Arithmetic composition must preserve exceptions raised by child operations.
	op = rz_il_op_new_fadd(RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_float_from_f32(0.0f),
		rz_il_op_new_fmul(RZ_FLOAT_RMODE_RNE,
			rz_il_op_new_float_from_f32(1e38f),
			rz_il_op_new_float_from_f32(1e38f)));
	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_OVERFLOW, op);
	e = rz_il_evaluate_bool(vm, eop);
	mu_assert_true(e->b, "float arithmetic preserves nested overflow exception");
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);
	rz_il_vm_clear_events(vm);

	op = rz_il_op_new_fconvert(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_fsub(RZ_FLOAT_RMODE_RNE,
			rz_il_op_new_float_from_f64(F64_PINF),
			rz_il_op_new_float_from_f64(F64_PINF)));
	eop = rz_il_op_new_fexcept(RZ_FLOAT_E_INVALID_OP, op);
	e = rz_il_evaluate_bool(vm, eop);
	mu_assert_true(e->b, "float conversion preserves nested invalid-operation exception");
	rz_il_op_pure_free(eop);
	rz_il_bool_free(e);

	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_binary80_full_precision() {
	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	RzFloatRPrecision original_precision = rz_float_ext80_get_rounding_precision();
	mu_assert_true(original_precision != RZ_FLOAT_RPREC_UNK, "initial binary80 precision is valid");

	const struct {
		RzFloatRPrecision ambient_precision;
		long double input;
	} mul_cases[] = {
		{ RZ_FLOAT_RPREC_32, 1.0L + 0x1.8p-23L },
		{ RZ_FLOAT_RPREC_64, 1.0L + 0x1.8p-52L },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mul_cases); i++) {
		mu_assert_true(rz_float_ext80_set_rounding_precision(mul_cases[i].ambient_precision), "set reduced ambient precision");
		RzILOpFloat *op = rz_il_op_new_fmul(RZ_FLOAT_RMODE_RNE,
			rz_il_op_new_float_from_f80(mul_cases[i].input),
			rz_il_op_new_float_from_f80(1.0L));
		RzFloat *actual = rz_il_evaluate_float(vm, op);
		RzFloat *expected = rz_float_new_from_f80(mul_cases[i].input);
		mu_assert_notnull(actual, "binary80 multiply");
		mu_assert_false(rz_float_cmp(actual, expected), "RzIL binary80 multiply uses full precision");
		mu_assert_eq(rz_float_ext80_get_rounding_precision(), mul_cases[i].ambient_precision, "multiply restores ambient precision");
		rz_float_free(actual);
		rz_float_free(expected);
		rz_il_op_pure_free(op);
	}

	mu_assert_true(rz_float_ext80_set_rounding_precision(RZ_FLOAT_RPREC_80), "set full precision for reference sqrt");
	RzFloat *sqrt_input = rz_float_new_from_f80(2.0L);
	RzFloat *expected = rz_float_sqrt(sqrt_input, RZ_FLOAT_RMODE_RNE);
	rz_float_free(sqrt_input);
	mu_assert_notnull(expected, "full-precision sqrt reference");
	mu_assert_true(rz_float_ext80_set_rounding_precision(RZ_FLOAT_RPREC_32), "set reduced precision before RzIL sqrt");
	RzILOpFloat *op = rz_il_op_new_fsqrt(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f80(2.0L));
	RzFloat *actual = rz_il_evaluate_float(vm, op);
	mu_assert_notnull(actual, "binary80 sqrt");
	mu_assert_false(rz_float_cmp(actual, expected), "RzIL binary80 sqrt uses full precision");
	mu_assert_eq(rz_float_ext80_get_rounding_precision(), RZ_FLOAT_RPREC_32, "sqrt restores ambient precision");
	rz_float_free(actual);
	rz_float_free(expected);
	rz_il_op_pure_free(op);

	mu_assert_true(rz_float_ext80_set_rounding_precision(RZ_FLOAT_RPREC_32), "set reduced precision before RzIL FMA");
	op = rz_il_op_new_fmad(RZ_FLOAT_RMODE_RNE,
		rz_il_op_new_float_from_f80(1.0L),
		rz_il_op_new_float_from_f80(1.0L),
		rz_il_op_new_float_from_f80(0x1p-30L));
	actual = rz_il_evaluate_float(vm, op);
	expected = rz_float_new_from_f80(1.0L + 0x1p-30L);
	mu_assert_notnull(actual, "binary80 fused multiply-add");
	mu_assert_false(rz_float_cmp(actual, expected), "RzIL binary80 FMA uses full precision");
	mu_assert_eq(rz_float_ext80_get_rounding_precision(), RZ_FLOAT_RPREC_32, "FMA restores ambient precision");
	rz_float_free(actual);
	rz_float_free(expected);
	rz_il_op_pure_free(op);

	mu_assert_true(rz_float_ext80_set_rounding_precision(original_precision), "restore initial binary80 precision");
	rz_il_vm_free(vm);
	mu_end;
}

static bool runtime_rmode_result_is(RzILVM *vm, RzILOpFloat *op, const char *expected) {
	if (!op) {
		return false;
	}
	RzFloat *actual = rz_il_evaluate_float(vm, op);
	char *hex = actual ? rz_float_as_hex_string(actual, true) : NULL;
	bool matches = hex && !strcmp(hex, expected);
	free(hex);
	rz_float_free(actual);
	rz_il_op_pure_free(op);
	return matches;
}

static bool test_rzil_vm_float_rmode_arguments() {
	RzILOpFloat *op = rz_il_op_new_fadd(
		RZ_FLOAT_RMODE_RTZ,
		rz_il_op_new_float_from_f32(1.0f),
		rz_il_op_new_float_from_f32(2.0f));
	mu_assert_notnull(op, "static-rmode op");
	mu_assert_eq(op->code, RZ_IL_OP_FADD, "static constructor uses base opcode");
	mu_assert_eq(op->op.fadd.rmode.kind, RZ_IL_OP_ARG_FLOAT_RMODE_STATIC, "static rmode tag");
	mu_assert_eq(op->op.fadd.rmode.value.static_mode, RZ_FLOAT_RMODE_RTZ, "static rmode value");

	RzILOpPure *copy = rz_il_op_pure_dup(op);
	mu_assert_notnull(copy, "static-rmode op copy");
	mu_assert_eq(copy->code, RZ_IL_OP_FADD, "copied static op keeps base opcode");
	mu_assert_eq(copy->op.fadd.rmode.kind, RZ_IL_OP_ARG_FLOAT_RMODE_STATIC, "copied static rmode tag");
	mu_assert_eq(copy->op.fadd.rmode.value.static_mode, RZ_FLOAT_RMODE_RTZ, "copied static rmode value");

	RzStrBuf text;
	rz_strbuf_init(&text);
	rz_il_op_pure_stringify(copy, &text, false);
	mu_assert_strcontains(rz_strbuf_get(&text), "(+. rtz ", "static rmode keeps the canonical compact form");
	rz_strbuf_fini(&text);

	PJ *pj = pj_new();
	rz_il_op_pure_json(copy, pj);
	char *json = pj_drain(pj);
	mu_assert_strcontains(json, "\"opcode\":\"+.\"", "static rmode keeps the canonical JSON opcode");
	mu_assert_strcontains(json, "\"rmode\":\"rtz\"", "static rmode stays a JSON string");
	free(json);
	rz_il_op_pure_free(copy);
	rz_il_op_pure_free(op);

	op = rz_il_op_new_fmod_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE),
		rz_il_op_new_float_from_f32(5.0f),
		rz_il_op_new_float_from_f32(2.0f));
	rz_strbuf_init(&text);
	rz_il_op_pure_stringify(op, &text, false);
	mu_assert_strcontains(rz_strbuf_get(&text), "(%. (bv 32", "dynamic fmod keeps the canonical compact opcode");
	rz_strbuf_fini(&text);
	rz_strbuf_init(&text);
	rz_il_op_pure_stringify(op, &text, true);
	mu_assert_strcontains(rz_strbuf_get(&text), "(%.\n", "dynamic fmod keeps the canonical pretty opcode");
	rz_strbuf_fini(&text);
	rz_il_op_pure_free(op);
	mu_end;
}

/* Every mu_assert has its own message buffer and MSVC does not share their
 * stack slots in a large function. So the checks are split over several test
 * functions, to not overflow the 1 MiB stack on Windows. */
static bool test_rzil_vm_all_float_rmode_payloads() {
	RzILValidateGlobalContext *validate_ctx = rz_il_validate_global_context_new_empty(32);
	RzILSortPure sort;

#define CHECK_DYNAMIC_RMODE_OP(op_expr, expected_code, member) \
	do { \
		RzILOpPure *dyn_op = (RzILOpPure *)(op_expr); \
		mu_assert_notnull(dyn_op, "dynamic-rmode constructor"); \
		mu_assert_eq(dyn_op->code, expected_code, "dynamic constructor uses the base opcode"); \
		mu_assert_eq(dyn_op->op.member.rmode.kind, RZ_IL_OP_ARG_FLOAT_RMODE_DYNAMIC, "dynamic rmode tag"); \
		mu_assert_eq(dyn_op->op.member.rmode.value.dynamic_mode->code, RZ_IL_OP_BITV, "dynamic rmode child"); \
		RzILValidateReport report = NULL; \
		mu_assert_true(rz_il_validate_pure(dyn_op, validate_ctx, &sort, &report), "dynamic-rmode payload validates"); \
		mu_assert_null(report, "no dynamic-rmode validation report"); \
		RzILOpPure *dyn_copy = rz_il_op_pure_dup(dyn_op); \
		mu_assert_notnull(dyn_copy, "dynamic-rmode payload copy"); \
		mu_assert_eq(dyn_copy->op.member.rmode.kind, RZ_IL_OP_ARG_FLOAT_RMODE_DYNAMIC, "copied dynamic rmode tag"); \
		mu_assert_ptrneq(dyn_copy->op.member.rmode.value.dynamic_mode, dyn_op->op.member.rmode.value.dynamic_mode, "dynamic rmode child is deep-copied"); \
		RzStrBuf compact; \
		rz_strbuf_init(&compact); \
		rz_il_op_pure_stringify(dyn_op, &compact, false); \
		mu_assert_strcontains(rz_strbuf_get(&compact), "(bv 32", "compact export includes the dynamic rmode child"); \
		rz_strbuf_fini(&compact); \
		PJ *pj = pj_new(); \
		rz_il_op_pure_json(dyn_op, pj); \
		char *json = pj_drain(pj); \
		mu_assert_strcontains(json, "\"rmode\":{\"opcode\":\"bitv\"", "JSON export represents the dynamic rmode as an IL child"); \
		free(json); \
		RzILStringifyCtx stringify_ctx = { .indent = 0, .indent_inc = 2 }; \
		RzStrBuf unicode; \
		rz_strbuf_init(&unicode); \
		mu_assert_true(rz_il_op_pure_stringify_unicode(&stringify_ctx, dyn_op, &unicode), "Unicode dynamic-rmode export"); \
		rz_strbuf_fini(&unicode); \
		RzGraph *graph = rz_il_op_pure_graph(dyn_op, "dynamic-rmode"); \
		mu_assert_notnull(graph, "graph dynamic-rmode export"); \
		rz_graph_free(graph); \
		rz_il_op_pure_free(dyn_copy); \
		rz_il_op_pure_free(dyn_op); \
	} while (0)

	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcast_int_dyn_rmode(32, rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(1.0f)),
		RZ_IL_OP_FCAST_INT, fcast_int);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcast_sint_dyn_rmode(32, rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(-1.0f)),
		RZ_IL_OP_FCAST_SINT, fcast_sint);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcast_float_dyn_rmode(RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_bitv_from_ut64(32, 1)),
		RZ_IL_OP_FCAST_FLOAT, fcast_float);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcast_sfloat_dyn_rmode(RZ_FLOAT_IEEE754_BIN_32, rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_bitv_from_st64(32, -1)),
		RZ_IL_OP_FCAST_SFLOAT, fcast_sfloat);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fconvert_dyn_rmode(RZ_FLOAT_IEEE754_BIN_64, rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(1.0f)),
		RZ_IL_OP_FCONVERT, fconvert);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_frsqrt_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(1.0f)),
		RZ_IL_OP_FRSQRT, frsqrt);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fhypot_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(3.0f), rz_il_op_new_float_from_f32(4.0f)),
		RZ_IL_OP_FHYPOT, fhypot);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fpow_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(2.0f), rz_il_op_new_float_from_f32(3.0f)),
		RZ_IL_OP_FPOW, fpow);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fmad_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(1.0f), rz_il_op_new_float_from_f32(2.0f), rz_il_op_new_float_from_f32(3.0f)),
		RZ_IL_OP_FMAD, fmad);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_frootn_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(4.0f), rz_il_op_new_bitv_from_ut64(32, 2)),
		RZ_IL_OP_FROOTN, frootn);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fpown_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(2.0f), rz_il_op_new_bitv_from_ut64(32, 3)),
		RZ_IL_OP_FPOWN, fpown);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcompound_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f), rz_il_op_new_bitv_from_ut64(32, 2)),
		RZ_IL_OP_FCOMPOUND, fcompound);

	rz_il_validate_global_context_free(validate_ctx);
	mu_end;
}

static bool test_rzil_vm_exp_log_rmode_payloads() {
	RzILValidateGlobalContext *validate_ctx = rz_il_validate_global_context_new_empty(32);
	RzILSortPure sort;

	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fexp_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FEXP, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fexpm1_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FEXPM1, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fexp2_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FEXP2, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fexp2m1_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FEXP2M1, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fexp10_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FEXP10, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fexp10m1_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FEXP10M1, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_flog_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FLOG, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_flog2_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FLOG2, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_flog10_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FLOG10, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_flogp1_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FLOGP1, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_flog2p1_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FLOG2P1, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_flog10p1_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FLOG10P1, unop_float_alg);

	rz_il_validate_global_context_free(validate_ctx);
	mu_end;
}

static bool test_rzil_vm_trig_rmode_payloads() {
	RzILValidateGlobalContext *validate_ctx = rz_il_validate_global_context_new_empty(32);
	RzILSortPure sort;

	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fsin_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FSIN, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcos_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FCOS, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_ftan_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FTAN, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fsinpi_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FSINPI, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcospi_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FCOSPI, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_ftanpi_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FTANPI, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fasin_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FASIN, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_facos_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FACOS, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fatan_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FATAN, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fasinpi_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FASINPI, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_facospi_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FACOSPI, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fatanpi_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FATANPI, unop_float_alg);

	rz_il_validate_global_context_free(validate_ctx);
	mu_end;
}

static bool test_rzil_vm_hyp_rmode_payloads() {
	RzILValidateGlobalContext *validate_ctx = rz_il_validate_global_context_new_empty(32);
	RzILSortPure sort;

	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fsinh_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FSINH, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fcosh_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FCOSH, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_ftanh_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FTANH, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fasinh_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FASINH, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_facosh_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FACOSH, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fatanh_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(0.5f)),
		RZ_IL_OP_FATANH, unop_float_alg);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fatan2_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(1.0f), rz_il_op_new_float_from_f32(2.0f)),
		RZ_IL_OP_FATAN2, fatan2);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fatan2pi_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(1.0f), rz_il_op_new_float_from_f32(2.0f)),
		RZ_IL_OP_FATAN2PI, fatan2);
	CHECK_DYNAMIC_RMODE_OP(
		rz_il_op_new_fpowr_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE), rz_il_op_new_float_from_f32(1.0f), rz_il_op_new_float_from_f32(2.0f)),
		RZ_IL_OP_FPOWR, binop_float_alg);

	rz_il_validate_global_context_free(validate_ctx);
	mu_end;
}

#undef CHECK_DYNAMIC_RMODE_OP

static bool test_rzil_vm_runtime_rmode_helpers() {
	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	const struct {
		ut32 mode;
		const char *expected;
	} add_cases[] = {
		{ RZ_FLOAT_RMODE_RNE, "0x3f800000" },
		{ RZ_FLOAT_RMODE_RNA, "0x3f800001" },
		{ RZ_FLOAT_RMODE_RTP, "0x3f800001" },
		{ RZ_FLOAT_RMODE_RTN, "0x3f800000" },
		{ RZ_FLOAT_RMODE_RTZ, "0x3f800000" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(add_cases); i++) {
		RzILOpFloat *op = rz_il_op_new_fadd_dyn_rmode(
			rz_il_op_new_bitv_from_ut64(32, add_cases[i].mode),
			rz_il_op_new_float_from_f32(1.0f),
			rz_il_op_new_float_from_f32(0x1p-24f));
		mu_assert_true(runtime_rmode_result_is(vm, op, add_cases[i].expected), "runtime fadd rounding-mode selection");
	}

	RzILOpFloat *op = rz_il_op_new_fadd_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_UNK + 1),
		rz_il_op_new_float_from_f32(1.0f),
		rz_il_op_new_float_from_f32(0x1p-24f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3f800000"), "invalid runtime rounding mode falls back to RNE");

	op = rz_il_op_new_fadd(
		(RzFloatRMode)(RZ_FLOAT_RMODE_UNK + 1),
		rz_il_op_new_float_from_f32(1.0f),
		rz_il_op_new_float_from_f32(0x1p-24f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3f800000"), "invalid static rounding mode falls back to RNE");

	op = rz_il_op_new_fadd_dyn_rmode(
		rz_il_op_new_add(
			rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTP),
			rz_il_op_new_bitv_from_ut64(32, 0)),
		rz_il_op_new_float_from_f32(1.0f),
		rz_il_op_new_float_from_f32(0x1p-24f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3f800001"), "runtime rounding-mode expressions are evaluated");

	RzILOpFloat *bad_op = rz_il_op_new_fadd_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(8, RZ_FLOAT_RMODE_RNE),
		rz_il_op_new_float_from_f32(1.0f),
		rz_il_op_new_float_from_f32(0.0f));
	RzFloat *bad_result = rz_il_evaluate_float(vm, bad_op);
	mu_assert_null(bad_result, "non-32-bit runtime rounding mode fails direct evaluation");
	rz_il_op_pure_free(bad_op);

	op = rz_il_op_new_fconvert_dyn_rmode(
		RZ_FLOAT_IEEE754_BIN_32,
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTP),
		rz_il_op_new_float_from_f64(1.0 + 0x1p-24));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3f800001"), "runtime fconvert rounding mode");

	op = rz_il_op_new_fround_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNA),
		rz_il_op_new_float_from_f64(0.5));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3ff0000000000000"), "runtime fround rounding mode");

	op = rz_il_op_new_fsqrt_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTZ),
		rz_il_op_new_float_from_f64(4.0));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x4000000000000000"), "runtime fsqrt rounding mode");

	op = rz_il_op_new_fsub_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE),
		rz_il_op_new_float_from_f32(3.0f),
		rz_il_op_new_float_from_f32(2.0f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3f800000"), "runtime fsub rounding mode");

	op = rz_il_op_new_fmul_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE),
		rz_il_op_new_float_from_f32(3.0f),
		rz_il_op_new_float_from_f32(2.0f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x40c00000"), "runtime fmul rounding mode");

	op = rz_il_op_new_fdiv_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE),
		rz_il_op_new_float_from_f32(6.0f),
		rz_il_op_new_float_from_f32(2.0f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x40400000"), "runtime fdiv rounding mode");

	op = rz_il_op_new_fmod_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE),
		rz_il_op_new_float_from_f32(5.0f),
		rz_il_op_new_float_from_f32(2.0f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3f800000"), "runtime fmod rounding mode");

	RzILOpBitVector *cast_int_op = rz_il_op_new_fcast_int_dyn_rmode(
		32,
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTP),
		rz_il_op_new_float_from_f32(1.125f));
	RzBitVector *cast_int = rz_il_evaluate_bitv(vm, cast_int_op);
	mu_assert_notnull(cast_int, "runtime unsigned float-to-integer cast");
	mu_assert_eq(rz_bv_to_ut64(cast_int), 2, "runtime unsigned float-to-integer rounding mode");
	rz_bv_free(cast_int);
	rz_il_op_pure_free(cast_int_op);

	RzILOpBitVector *cast_sint_op = rz_il_op_new_fcast_sint_dyn_rmode(
		32,
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTN),
		rz_il_op_new_float_from_f32(-0.125f));
	RzBitVector *cast_sint = rz_il_evaluate_bitv(vm, cast_sint_op);
	mu_assert_notnull(cast_sint, "runtime signed float-to-integer cast");
	mu_assert_eq(rz_bv_to_ut32(cast_sint), UT32_MAX, "runtime signed float-to-integer rounding mode");
	rz_bv_free(cast_sint);
	rz_il_op_pure_free(cast_sint_op);

	op = rz_il_op_new_fcast_float_dyn_rmode(
		RZ_FLOAT_IEEE754_BIN_32,
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTP),
		rz_il_op_new_bitv_from_ut64(32, 134217730));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x4d000001"), "runtime unsigned integer-to-float rounding mode");

	op = rz_il_op_new_fcast_sfloat_dyn_rmode(
		RZ_FLOAT_IEEE754_BIN_32,
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTP),
		rz_il_op_new_bitv_from_ut64(32, 134217730));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x4d000001"), "runtime signed integer-to-float rounding mode");

	op = rz_il_op_new_fmad_dyn_rmode(
		rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTP),
		rz_il_op_new_float_from_f32(1.0f),
		rz_il_op_new_float_from_f32(1.0f),
		rz_il_op_new_float_from_f32(0x1p-24f));
	mu_assert_true(runtime_rmode_result_is(vm, op, "0x3f800001"), "runtime fused multiply-add rounding mode");

	rz_il_vm_free(vm);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_begin.h>

static bool test_rzil_opbuilder_float_rmode_aliases() {
	RzILOpFloat *op = FMOD(
		RZ_FLOAT_RMODE_RNE,
		F32(5.0f),
		F32(2.0f));
	mu_assert_notnull(op, "static fmod opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FMOD, "static fmod alias maps to fmod");
	rz_il_op_pure_free(op);

	op = FRSQRT_DYN_RMODE(
		U32(RZ_FLOAT_RMODE_RNE),
		F32(1.0f));
	mu_assert_notnull(op, "dynamic frsqrt opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FRSQRT, "dynamic frsqrt alias maps to frsqrt");
	rz_il_op_pure_free(op);

	op = FMAD_DYN_RMODE(
		U32(RZ_FLOAT_RMODE_RNE),
		F32(1.0f),
		F32(2.0f),
		F32(3.0f));
	mu_assert_notnull(op, "dynamic fmad opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FMAD, "dynamic fmad alias maps to fmad");
	rz_il_op_pure_free(op);

	op = FEXP(RZ_FLOAT_RMODE_RNE, F64(1.0));
	mu_assert_notnull(op, "static fexp opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FEXP, "static fexp alias maps to fexp");
	rz_il_op_pure_free(op);

	op = FLOG2P1_DYN_RMODE(U32(RZ_FLOAT_RMODE_RNE), F32(1.0f));
	mu_assert_notnull(op, "dynamic flog2p1 opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FLOG2P1, "dynamic flog2p1 alias maps to flog2p1");
	rz_il_op_pure_free(op);

	op = FATANH(RZ_FLOAT_RMODE_RTZ, F32(0.5f));
	mu_assert_notnull(op, "static fatanh opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FATANH, "static fatanh alias maps to fatanh");
	rz_il_op_pure_free(op);

	op = FATAN2(RZ_FLOAT_RMODE_RNE, F32(1.0f), F32(2.0f));
	mu_assert_notnull(op, "static fatan2 opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FATAN2, "static fatan2 alias maps to fatan2");
	rz_il_op_pure_free(op);

	op = FATAN2PI_DYN_RMODE(U32(RZ_FLOAT_RMODE_RNE), F32(1.0f), F32(2.0f));
	mu_assert_notnull(op, "dynamic fatan2pi opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FATAN2PI, "dynamic fatan2pi alias maps to fatan2pi");
	rz_il_op_pure_free(op);

	op = FPOWR_DYN_RMODE(U32(RZ_FLOAT_RMODE_RNE), F32(2.0f), F32(3.0f));
	mu_assert_notnull(op, "dynamic fpowr opbuilder alias");
	mu_assert_eq(op->code, RZ_IL_OP_FPOWR, "dynamic fpowr alias maps to fpowr");
	rz_il_op_pure_free(op);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>

static bool test_rzil_vm_runtime_rmode_avoids_let_capture() {
	const char *name = "_rz_il_runtime_rmode";
	RzILOpFloat *op = rz_il_op_new_let(
		name,
		rz_il_op_new_bitv_from_ut64(32, 0x3f800000),
		rz_il_op_new_fadd_dyn_rmode(
			rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTZ),
			rz_il_op_new_float(
				RZ_FLOAT_IEEE754_BIN_32,
				rz_il_op_new_var(name, RZ_IL_VAR_KIND_LOCAL_PURE)),
			rz_il_op_new_float_from_f32(0.0f)));

	RzILValidateGlobalContext *ctx = rz_il_validate_global_context_new_empty(32);
	RzILSortPure sort;
	RzILValidateReport report = NULL;
	mu_assert_true(rz_il_validate_pure(op, ctx, &sort, &report), "same-named outer let validates");
	mu_assert_true(rz_il_sort_pure_eq(sort, rz_il_sort_pure_float(RZ_FLOAT_IEEE754_BIN_32)), "captured expression sort");
	mu_assert_null(report, "no validation report");
	rz_il_validate_global_context_free(ctx);

	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	RzFloat *result = rz_il_evaluate_float(vm, op);
	char *hex = result ? rz_float_as_hex_string(result, true) : NULL;
	mu_assert_streq(hex, "0x3f800000", "runtime rmode does not capture the outer let value");
	free(hex);
	rz_float_free(result);
	rz_il_op_pure_free(op);
	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_vm_runtime_rmode_compact_composition() {
	RzILOpFloat *op = rz_il_op_new_float_from_f32(1.0f);
	for (size_t i = 0; i < 8; i++) {
		RzILOpBitVector *rmode = i == 7
			? rz_il_op_new_add(
				  rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE),
				  rz_il_op_new_bitv_from_ut64(32, 0))
			: rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RNE);
		op = rz_il_op_new_fadd_dyn_rmode(
			rmode,
			op,
			rz_il_op_new_float_from_f32(0.0f));
	}
	mu_assert_notnull(op, "nested runtime-rmode expression");
	mu_assert_eq(op->code, RZ_IL_OP_FADD, "runtime-rmode constructor uses base opcode");
	mu_assert_streq(rz_il_op_pure_code_stringify(op->code), "fadd", "runtime-rmode opcode string");
	mu_assert_eq(op->op.fadd.rmode.kind, RZ_IL_OP_ARG_FLOAT_RMODE_DYNAMIC, "dynamic rmode tag");
	mu_assert_eq(op->op.fadd.rmode.value.dynamic_mode->code, RZ_IL_OP_ADD, "dynamic rmode expression");

	RzILOpPure *copy = rz_il_op_pure_dup(op);
	mu_assert_notnull(copy, "runtime-rmode expression copy");
	mu_assert_eq(copy->op.fadd.rmode.kind, RZ_IL_OP_ARG_FLOAT_RMODE_DYNAMIC, "copied dynamic rmode tag");
	mu_assert_ptrneq(copy->op.fadd.rmode.value.dynamic_mode, op->op.fadd.rmode.value.dynamic_mode, "dynamic rmode expression is deep-copied");

	RzStrBuf original;
	RzStrBuf copied;
	rz_strbuf_init(&original);
	rz_strbuf_init(&copied);
	rz_il_op_pure_stringify(op, &original, false);
	rz_il_op_pure_stringify(copy, &copied, false);
	mu_assert("nested runtime-rmode stringify stays below 64 KiB", rz_strbuf_length(&original) < 64 * 1024);
	mu_assert_streq(rz_strbuf_get(&copied), rz_strbuf_get(&original), "copied runtime-rmode expression output");
	mu_assert_strcontains(rz_strbuf_get(&original), "(+. (+ (bv 32", "dynamic rmode uses the canonical compact opcode");
	rz_strbuf_fini(&original);
	rz_strbuf_fini(&copied);

	PJ *pj = pj_new();
	rz_il_op_pure_json(copy, pj);
	char *json = pj_drain(pj);
	mu_assert_strcontains(json, "\"opcode\":\"+.\"", "dynamic rmode uses the canonical JSON opcode");
	mu_assert_strcontains(json, "\"rmode\":{\"opcode\":\"+\"", "dynamic rmode is a JSON child node");
	free(json);

	RzILStringifyCtx stringify_ctx = { .indent = 0, .indent_inc = 2 };
	RzStrBuf unicode;
	rz_strbuf_init(&unicode);
	mu_assert_true(rz_il_op_pure_stringify_unicode(&stringify_ctx, copy, &unicode), "runtime-rmode Unicode export");
	mu_assert("runtime-rmode Unicode output stays compact", rz_strbuf_length(&unicode) < 64 * 1024);
	mu_assert_strcontains(rz_strbuf_get(&unicode), "((0x0", "Unicode export includes the dynamic rmode expression");
	rz_strbuf_fini(&unicode);

	RzGraph *graph = rz_il_op_pure_graph(copy, "runtime-rmode");
	mu_assert_notnull(graph, "runtime-rmode graph export");
	char *dot = rz_graph_drawable_to_dot(graph, NULL, NULL);
	mu_assert_notnull(dot, "runtime-rmode graph rendering");
	mu_assert_strcontains(dot, "label=\"fadd\"", "graph keeps the canonical opcode node");
	mu_assert_strcontains(dot, "label=\"add\"", "graph includes the dynamic rmode expression");
	free(dot);
	rz_graph_free(graph);
	rz_il_op_pure_free(copy);
	rz_il_op_pure_free(op);
	mu_end;
}

static RzFloat *eval_float_op(RzILVM *vm, RzILOpFloat *op) {
	RzFloat *result = op ? rz_il_evaluate_float(vm, op) : NULL;
	rz_il_op_pure_free(op);
	return result;
}

#define CHECK_FLOAT_RESULT(op_expr, expected_hex, expected_exception, message) \
	do { \
		RzFloat *res = eval_float_op(vm, (op_expr)); \
		mu_assert_notnull(res, message); \
		mu_assert_streq_free(rz_float_as_hex_string(res, true), expected_hex, message); \
		mu_assert_eq(res->exception, expected_exception, message); \
		rz_float_free(res); \
	} while (0)

static bool test_rzil_vm_op_exp_log() {
	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);

	// exact results carry no exception
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp2(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(3.0)),
		"0x4020000000000000", 0, "fexp2 3.0 = 8.0");
	CHECK_FLOAT_RESULT(rz_il_op_new_flog2(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(8.0)),
		"0x4008000000000000", 0, "flog2 8.0 = 3.0");
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp10(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f32(2.0f)),
		"0x42c80000", 0, "fexp10 2.0f = 100.0f");
	CHECK_FLOAT_RESULT(rz_il_op_new_flog10(RZ_FLOAT_RMODE_RTZ, rz_il_op_new_float_from_f32(1000.0f)),
		"0x40400000", 0, "flog10 1000.0f = 3.0f");
	CHECK_FLOAT_RESULT(rz_il_op_new_flog(RZ_FLOAT_RMODE_RTN, rz_il_op_new_float_from_f64(1.0)),
		"0x0000000000000000", 0, "flog 1.0 = +0 even when rounding down");
	CHECK_FLOAT_RESULT(rz_il_op_new_fexpm1(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(-0.0)),
		"0x8000000000000000", 0, "fexpm1 -0 = -0");
	CHECK_FLOAT_RESULT(rz_il_op_new_flog2p1(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(1.0)),
		"0x3ff0000000000000", 0, "flog2p1 1.0 = 1.0");

	// e is irrational: e^1 is inexact and lies between ...769 and ...76a
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(1.0)),
		"0x4005bf0a8b145769", RZ_FLOAT_E_INEXACT, "fexp 1.0 rne");
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp(RZ_FLOAT_RMODE_RTZ, rz_il_op_new_float_from_f64(1.0)),
		"0x4005bf0a8b145769", RZ_FLOAT_E_INEXACT, "fexp 1.0 rtz");
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp_dyn_rmode(rz_il_op_new_bitv_from_ut64(32, RZ_FLOAT_RMODE_RTP), rz_il_op_new_float_from_f64(1.0)),
		"0x4005bf0a8b14576a", RZ_FLOAT_E_INEXACT, "fexp 1.0 with a run-time rtp");

	// special operands
	CHECK_FLOAT_RESULT(rz_il_op_new_flog(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(0.0)),
		"0xfff0000000000000", RZ_FLOAT_E_DIV_ZERO, "flog +0 = -inf with divide by zero");
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(F64_NINF)),
		"0x0000000000000000", 0, "fexp -inf = +0");
	RzFloat *log_res = eval_float_op(vm, rz_il_op_new_flog(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(-1.0)));
	mu_assert_notnull(log_res, "flog -1.0");
	mu_assert_true(rz_float_is_nan(log_res), "flog -1.0 is NaN");
	mu_assert_eq(log_res->exception, RZ_FLOAT_E_INVALID_OP, "flog -1.0 is invalid");
	rz_float_free(log_res);

	// the result keeps the format of the operand
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp2(RZ_FLOAT_RMODE_RNE,
				   rz_il_op_new_float(RZ_FLOAT_IEEE754_BIN_16, rz_il_op_new_bitv_from_ut64(16, 0x4000))),
		"0x4400", 0, "binary16 fexp2 2.0 = 4.0");
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp2(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f80(3.0L)),
		"0x40028000000000000000", 0, "binary80 fexp2 3.0 = 8.0");
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp2(RZ_FLOAT_RMODE_RNE,
				   rz_il_op_new_float(RZ_FLOAT_IEEE754_BIN_128,
					   rz_il_op_new_append(rz_il_op_new_bitv_from_ut64(64, 0x4000800000000000ULL),
						   rz_il_op_new_bitv_from_ut64(64, 0)))),
		"0x40020000000000000000000000000000", 0, "binary128 fexp2 3.0 = 8.0");

	// exceptions raised while computing the operand are kept
	CHECK_FLOAT_RESULT(rz_il_op_new_fexp2(RZ_FLOAT_RMODE_RNE,
				   rz_il_op_new_fconvert(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE,
					   rz_il_op_new_float_from_f64(3.0 + 0x1p-40))),
		"0x41000000", RZ_FLOAT_E_INEXACT, "fexp2 keeps the inexact operand exception");

	RzILOpBool *eop = rz_il_op_new_fexcept(RZ_FLOAT_E_INEXACT,
		rz_il_op_new_fexp(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(1.0)));
	RzILBool *e = rz_il_evaluate_bool(vm, eop);
	mu_assert_notnull(e, "fexcept of fexp");
	mu_assert_true(e->b, "fexp 1.0 raises inexact");
	mu_assert_eq(rz_pvector_len(vm->events), 1, "inexact exception event");
	rz_il_bool_free(e);
	rz_il_op_pure_free(eop);
	rz_il_vm_clear_events(vm);

	rz_il_vm_free(vm);
	mu_end;
}

#undef CHECK_FLOAT_RESULT

static bool float_results_agree(RzFloat *a, RzFloat *b) {
	return a && b && a->r == b->r && rz_bv_eq(a->s, b->s) && a->exception == b->exception;
}

/* Every handler must call its own rz_float_* function with the operands in
 * order and the rounding mode of the op: compare it with a direct call. */
static bool test_rzil_vm_float_math_dispatch() {
	const struct {
		RzILOpPureCode code;
		RzILOpFloat *(*ctor)(RzFloatRMode, RzILOpFloat *);
		RzFloat *(*fn)(RzFloat *, RzFloatRMode);
	} unops[] = {
		{ RZ_IL_OP_FRSQRT, rz_il_op_new_frsqrt, rz_float_rsqrt },
		{ RZ_IL_OP_FEXP, rz_il_op_new_fexp, rz_float_exp },
		{ RZ_IL_OP_FEXPM1, rz_il_op_new_fexpm1, rz_float_expm1 },
		{ RZ_IL_OP_FEXP2, rz_il_op_new_fexp2, rz_float_exp2 },
		{ RZ_IL_OP_FEXP2M1, rz_il_op_new_fexp2m1, rz_float_exp2m1 },
		{ RZ_IL_OP_FEXP10, rz_il_op_new_fexp10, rz_float_exp10 },
		{ RZ_IL_OP_FEXP10M1, rz_il_op_new_fexp10m1, rz_float_exp10m1 },
		{ RZ_IL_OP_FLOG, rz_il_op_new_flog, rz_float_log },
		{ RZ_IL_OP_FLOG2, rz_il_op_new_flog2, rz_float_log2 },
		{ RZ_IL_OP_FLOG10, rz_il_op_new_flog10, rz_float_log10 },
		{ RZ_IL_OP_FLOGP1, rz_il_op_new_flogp1, rz_float_logp1 },
		{ RZ_IL_OP_FLOG2P1, rz_il_op_new_flog2p1, rz_float_log2p1 },
		{ RZ_IL_OP_FLOG10P1, rz_il_op_new_flog10p1, rz_float_log10p1 },
		{ RZ_IL_OP_FSIN, rz_il_op_new_fsin, rz_float_sin },
		{ RZ_IL_OP_FCOS, rz_il_op_new_fcos, rz_float_cos },
		{ RZ_IL_OP_FTAN, rz_il_op_new_ftan, rz_float_tan },
		{ RZ_IL_OP_FSINPI, rz_il_op_new_fsinpi, rz_float_sinpi },
		{ RZ_IL_OP_FCOSPI, rz_il_op_new_fcospi, rz_float_cospi },
		{ RZ_IL_OP_FTANPI, rz_il_op_new_ftanpi, rz_float_tanpi },
		{ RZ_IL_OP_FASIN, rz_il_op_new_fasin, rz_float_asin },
		{ RZ_IL_OP_FACOS, rz_il_op_new_facos, rz_float_acos },
		{ RZ_IL_OP_FATAN, rz_il_op_new_fatan, rz_float_atan },
		{ RZ_IL_OP_FASINPI, rz_il_op_new_fasinpi, rz_float_asinpi },
		{ RZ_IL_OP_FACOSPI, rz_il_op_new_facospi, rz_float_acospi },
		{ RZ_IL_OP_FATANPI, rz_il_op_new_fatanpi, rz_float_atanpi },
		{ RZ_IL_OP_FSINH, rz_il_op_new_fsinh, rz_float_sinh },
		{ RZ_IL_OP_FCOSH, rz_il_op_new_fcosh, rz_float_cosh },
		{ RZ_IL_OP_FTANH, rz_il_op_new_ftanh, rz_float_tanh },
		{ RZ_IL_OP_FASINH, rz_il_op_new_fasinh, rz_float_asinh },
		{ RZ_IL_OP_FACOSH, rz_il_op_new_facosh, rz_float_acosh },
		{ RZ_IL_OP_FATANH, rz_il_op_new_fatanh, rz_float_atanh },
	};
	const struct {
		RzILOpPureCode code;
		RzILOpFloat *(*ctor)(RzFloatRMode, RzILOpFloat *, RzILOpFloat *);
		RzFloat *(*fn)(RzFloat *, RzFloat *, RzFloatRMode);
	} binops[] = {
		{ RZ_IL_OP_FHYPOT, rz_il_op_new_fhypot, rz_float_hypot },
		{ RZ_IL_OP_FPOW, rz_il_op_new_fpow, rz_float_pow },
		{ RZ_IL_OP_FATAN2, rz_il_op_new_fatan2, rz_float_atan2 },
		{ RZ_IL_OP_FATAN2PI, rz_il_op_new_fatan2pi, rz_float_atan2pi },
		{ RZ_IL_OP_FPOWR, rz_il_op_new_fpowr, rz_float_powr },
	};
	const struct {
		RzILOpPureCode code;
		RzILOpFloat *(*ctor)(RzFloatRMode, RzILOpFloat *, RzILOpBitVector *);
		RzFloat *(*fn)(RzFloat *, RzBitVector *, RzFloatRMode);
	} hybrids[] = {
		{ RZ_IL_OP_FROOTN, rz_il_op_new_frootn, rz_float_rootn },
		{ RZ_IL_OP_FPOWN, rz_il_op_new_fpown, rz_float_pown },
		{ RZ_IL_OP_FCOMPOUND, rz_il_op_new_fcompound, rz_float_compound },
	};
	// asymmetric operands, so that swapped operands give a different result
	const double xs[] = { 0.375, 2.5, -0.75 };
	const double ys[] = { 2.5, -0.5, 3.0 };
	const st64 ns[] = { 3, -2, 0 };
	const RzFloatRMode mode = RZ_FLOAT_RMODE_RTP;

	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(unops); i++) {
		const char *name = rz_il_op_pure_code_stringify(unops[i].code);
		for (size_t j = 0; j < RZ_ARRAY_SIZE(xs); j++) {
			RzILOpFloat *op = unops[i].ctor(mode, rz_il_op_new_float_from_f64(xs[j]));
			mu_assert_eq(op->code, unops[i].code, name);
			RzFloat *actual = eval_float_op(vm, op);
			RzFloat *x = rz_float_new_from_f64(xs[j]);
			RzFloat *expected = unops[i].fn(x, mode);
			mu_assert_true(float_results_agree(actual, expected), name);
			rz_float_free(x);
			rz_float_free(expected);
			rz_float_free(actual);
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(binops); i++) {
		const char *name = rz_il_op_pure_code_stringify(binops[i].code);
		for (size_t j = 0; j < RZ_ARRAY_SIZE(xs); j++) {
			RzILOpFloat *op = binops[i].ctor(mode, rz_il_op_new_float_from_f64(xs[j]), rz_il_op_new_float_from_f64(ys[j]));
			mu_assert_eq(op->code, binops[i].code, name);
			RzFloat *actual = eval_float_op(vm, op);
			RzFloat *x = rz_float_new_from_f64(xs[j]);
			RzFloat *y = rz_float_new_from_f64(ys[j]);
			RzFloat *expected = binops[i].fn(x, y, mode);
			mu_assert_true(float_results_agree(actual, expected), name);
			rz_float_free(x);
			rz_float_free(y);
			rz_float_free(expected);
			rz_float_free(actual);
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(hybrids); i++) {
		const char *name = rz_il_op_pure_code_stringify(hybrids[i].code);
		for (size_t j = 0; j < RZ_ARRAY_SIZE(xs); j++) {
			RzILOpFloat *op = hybrids[i].ctor(mode, rz_il_op_new_float_from_f64(xs[j]), rz_il_op_new_bitv_from_st64(32, ns[j]));
			mu_assert_eq(op->code, hybrids[i].code, name);
			RzFloat *actual = eval_float_op(vm, op);
			RzFloat *x = rz_float_new_from_f64(xs[j]);
			RzBitVector *n = rz_bv_new_from_st64(32, ns[j]);
			RzFloat *expected = hybrids[i].fn(x, n, mode);
			mu_assert_true(float_results_agree(actual, expected), name);
			rz_float_free(x);
			rz_bv_free(n);
			rz_float_free(expected);
			rz_float_free(actual);
		}
	}
	rz_il_vm_free(vm);
	mu_end;
}

static bool test_rzil_float_math_export() {
	RzILOpFloat *op = rz_il_op_new_fexp(RZ_FLOAT_RMODE_RNE, rz_il_op_new_float_from_f64(1.0));
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_il_op_pure_stringify(op, &sb, false);
	mu_assert_streq(rz_strbuf_get(&sb), "(fexp rne (float 1 (bv 64 0x3ff0000000000000) ))", "fexp string export");
	rz_strbuf_fini(&sb);
	PJ *pj = pj_new();
	rz_il_op_pure_json(op, pj);
	mu_assert_streq_free(pj_drain(pj),
		"{\"opcode\":\"fexp\",\"rmode\":\"rne\",\"f\":{\"opcode\":\"float\",\"format\":1,\"bv\":{\"opcode\":\"bitv\",\"bits\":\"0x3ff0000000000000\",\"len\":64}}}",
		"fexp JSON export");
	RzGraph *graph = rz_il_op_pure_graph(op, "fexp");
	mu_assert_notnull(graph, "fexp graph export");
	char *dot = rz_graph_drawable_to_dot(graph, NULL, NULL);
	mu_assert_strcontains(dot, "label=\"fexp\"", "graph names the fexp node");
	free(dot);
	rz_graph_free(graph);
	rz_il_op_pure_free(op);

	// atan2 takes the ordinate first
	op = rz_il_op_new_fatan2(RZ_FLOAT_RMODE_RTZ,
		rz_il_op_new_var("y", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_var("x", RZ_IL_VAR_KIND_GLOBAL));
	mu_assert_eq(op->op.fatan2.y->code, RZ_IL_OP_VAR, "first atan2 operand");
	mu_assert_streq(op->op.fatan2.y->op.var.v, "y", "the first atan2 operand is the ordinate");
	mu_assert_streq(op->op.fatan2.x->op.var.v, "x", "the second atan2 operand is the abscissa");
	mu_assert_ptreq(op->op.binop_float_alg.x, op->op.fatan2.y, "positional access sees the ordinate first");
	rz_strbuf_init(&sb);
	rz_il_op_pure_stringify(op, &sb, false);
	mu_assert_streq(rz_strbuf_get(&sb), "(fatan2 rtz (var y) (var x))", "fatan2 string export");
	rz_strbuf_fini(&sb);
	pj = pj_new();
	rz_il_op_pure_json(op, pj);
	mu_assert_streq_free(pj_drain(pj),
		"{\"opcode\":\"fatan2\",\"rmode\":\"rtz\",\"y\":{\"opcode\":\"var\",\"value\":\"y\"},\"x\":{\"opcode\":\"var\",\"value\":\"x\"}}",
		"fatan2 JSON export keys the operands y and x");
	RzILStringifyCtx stringify_ctx = { .indent = 0, .indent_inc = 2 };
	rz_strbuf_init(&sb);
	mu_assert_true(rz_il_op_pure_stringify_unicode(&stringify_ctx, op, &sb), "fatan2 Unicode export");
	mu_assert_streq(rz_strbuf_get(&sb), "(rtz y ∡ x)", "fatan2 Unicode export");
	rz_strbuf_fini(&sb);
	rz_il_op_pure_free(op);

	op = rz_il_op_new_flog2p1_dyn_rmode(rz_il_op_new_var("m", RZ_IL_VAR_KIND_GLOBAL), rz_il_op_new_var("f", RZ_IL_VAR_KIND_GLOBAL));
	rz_strbuf_init(&sb);
	rz_il_op_pure_stringify(op, &sb, false);
	mu_assert_streq(rz_strbuf_get(&sb), "(flog2p1 (var m) (var f))", "dynamic flog2p1 string export");
	rz_strbuf_fini(&sb);
	rz_strbuf_init(&sb);
	mu_assert_true(rz_il_op_pure_stringify_unicode(&stringify_ctx, op, &sb), "flog2p1 Unicode export");
	mu_assert_streq(rz_strbuf_get(&sb), "(m log₂1+ f)", "flog2p1 Unicode export");
	rz_strbuf_fini(&sb);
	rz_il_op_pure_free(op);

	op = rz_il_op_new_fpowr(RZ_FLOAT_RMODE_RNA, rz_il_op_new_var("x", RZ_IL_VAR_KIND_GLOBAL), rz_il_op_new_var("y", RZ_IL_VAR_KIND_GLOBAL));
	rz_strbuf_init(&sb);
	mu_assert_true(rz_il_op_pure_stringify_unicode(&stringify_ctx, op, &sb), "fpowr Unicode export");
	mu_assert_streq(rz_strbuf_get(&sb), "(rna x ˰ʳ y)", "fpowr Unicode export");
	rz_strbuf_fini(&sb);
	rz_il_op_pure_free(op);

	const RzILOpPureCode codes[] = {
		RZ_IL_OP_FEXP, RZ_IL_OP_FEXPM1, RZ_IL_OP_FEXP2, RZ_IL_OP_FEXP2M1, RZ_IL_OP_FEXP10, RZ_IL_OP_FEXP10M1,
		RZ_IL_OP_FLOG, RZ_IL_OP_FLOG2, RZ_IL_OP_FLOG10, RZ_IL_OP_FLOGP1, RZ_IL_OP_FLOG2P1, RZ_IL_OP_FLOG10P1,
		RZ_IL_OP_FSIN, RZ_IL_OP_FCOS, RZ_IL_OP_FTAN, RZ_IL_OP_FSINPI, RZ_IL_OP_FCOSPI, RZ_IL_OP_FTANPI,
		RZ_IL_OP_FASIN, RZ_IL_OP_FACOS, RZ_IL_OP_FATAN, RZ_IL_OP_FASINPI, RZ_IL_OP_FACOSPI, RZ_IL_OP_FATANPI,
		RZ_IL_OP_FSINH, RZ_IL_OP_FCOSH, RZ_IL_OP_FTANH, RZ_IL_OP_FASINH, RZ_IL_OP_FACOSH, RZ_IL_OP_FATANH,
		RZ_IL_OP_FATAN2, RZ_IL_OP_FATAN2PI, RZ_IL_OP_FPOWR
	};
	const char *names[] = {
		"fexp", "fexpm1", "fexp2", "fexp2m1", "fexp10", "fexp10m1",
		"flog", "flog2", "flog10", "flogp1", "flog2p1", "flog10p1",
		"fsin", "fcos", "ftan", "fsinpi", "fcospi", "ftanpi",
		"fasin", "facos", "fatan", "fasinpi", "facospi", "fatanpi",
		"fsinh", "fcosh", "ftanh", "fasinh", "facosh", "fatanh",
		"fatan2", "fatan2pi", "fpowr"
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(codes); i++) {
		mu_assert_streq(rz_il_op_pure_code_stringify(codes[i]), names[i], "opcode name");
	}
	mu_end;
}

/**
 * Every text export of \p op, one after the other: the string, the pretty
 * string, the Unicode string, the JSON and the graph.
 */
static char *pure_exports(RzILOpPure *op) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_il_op_pure_stringify(op, &sb, false);
	rz_strbuf_append(&sb, "\n");
	rz_il_op_pure_stringify(op, &sb, true);
	rz_strbuf_append(&sb, "\n");
	RzILStringifyCtx stringify_ctx = { .indent = 0, .indent_inc = 2 };
	if (!rz_il_op_pure_stringify_unicode(&stringify_ctx, op, &sb)) {
		rz_strbuf_append(&sb, "no Unicode export");
	}
	rz_strbuf_append(&sb, "\n");
	PJ *pj = pj_new();
	rz_il_op_pure_json(op, pj);
	char *json = pj_drain(pj);
	rz_strbuf_append(&sb, json ? json : "no JSON export");
	free(json);
	rz_strbuf_append(&sb, "\n");
	RzGraph *graph = rz_il_op_pure_graph(op, "op");
	char *graph_json = graph ? rz_graph_drawable_to_json_str(graph, false) : NULL;
	rz_strbuf_append(&sb, graph_json ? graph_json : "no graph export");
	free(graph_json);
	rz_graph_free(graph);
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * What pure_exports() gives for an operation with a rounding mode and the
 * float operand a. The rounding mode is rtz, or the variable m if \p dynamic.
 * \param name name of the operation in the string, JSON and graph exports
 * \param symbol symbol of the operation in the Unicode export
 */
static char *float_alg_unop_exports(const char *name, const char *symbol, bool dynamic) {
	if (dynamic) {
		return rz_str_newf(
			"(%s (var m) (var a))\n"
			"(%s\n"
			"  (var m)\n"
			"  (var a))\n"
			"(m %s a)\n"
			"{\"opcode\":\"%s\",\"rmode\":{\"opcode\":\"var\",\"value\":\"m\"},"
			"\"f\":{\"opcode\":\"var\",\"value\":\"a\"}}\n"
			"{\"nodes\":[{\"id\":0,\"title\":\"op\",\"out_nodes\":[1]},"
			"{\"id\":1,\"title\":\"%s\",\"out_nodes\":[2,3]},"
			"{\"id\":2,\"title\":\"var: m\",\"out_nodes\":[]},"
			"{\"id\":3,\"title\":\"var: a\",\"out_nodes\":[]}]}\n",
			name, name, symbol, name, name);
	}
	return rz_str_newf(
		"(%s rtz (var a))\n"
		"(%s rtz\n"
		"  (var a))\n"
		"(rtz %s a)\n"
		"{\"opcode\":\"%s\",\"rmode\":\"rtz\","
		"\"f\":{\"opcode\":\"var\",\"value\":\"a\"}}\n"
		"{\"nodes\":[{\"id\":0,\"title\":\"op\",\"out_nodes\":[1]},"
		"{\"id\":1,\"title\":\"%s rtz\",\"out_nodes\":[2]},"
		"{\"id\":2,\"title\":\"var: a\",\"out_nodes\":[]}]}\n",
		name, name, symbol, name, name);
}

/**
 * What pure_exports() gives for an operation with a rounding mode and the
 * float operands a and b, which the JSON export names \p key_a and \p key_b.
 * The rounding mode is rtz, or the variable m if \p dynamic.
 * \param name name of the operation in the string, JSON and graph exports
 * \param symbol symbol of the operation in the Unicode export
 */
static char *float_alg_binop_exports(const char *name, const char *symbol, const char *key_a,
	const char *key_b, bool dynamic) {
	if (dynamic) {
		return rz_str_newf(
			"(%s (var m) (var a) (var b))\n"
			"(%s\n"
			"  (var m)\n"
			"  (var a)\n"
			"  (var b))\n"
			"(m a %s b)\n"
			"{\"opcode\":\"%s\",\"rmode\":{\"opcode\":\"var\",\"value\":\"m\"},"
			"\"%s\":{\"opcode\":\"var\",\"value\":\"a\"},"
			"\"%s\":{\"opcode\":\"var\",\"value\":\"b\"}}\n"
			"{\"nodes\":[{\"id\":0,\"title\":\"op\",\"out_nodes\":[1]},"
			"{\"id\":1,\"title\":\"%s\",\"out_nodes\":[2,3,4]},"
			"{\"id\":2,\"title\":\"var: m\",\"out_nodes\":[]},"
			"{\"id\":3,\"title\":\"var: a\",\"out_nodes\":[]},"
			"{\"id\":4,\"title\":\"var: b\",\"out_nodes\":[]}]}\n",
			name, name, symbol, name, key_a, key_b, name);
	}
	// the pretty string has an empty line after a static rounding mode
	return rz_str_newf(
		"(%s rtz (var a) (var b))\n"
		"(%s rtz\n"
		"\n"
		"  (var a)\n"
		"  (var b))\n"
		"(rtz a %s b)\n"
		"{\"opcode\":\"%s\",\"rmode\":\"rtz\","
		"\"%s\":{\"opcode\":\"var\",\"value\":\"a\"},"
		"\"%s\":{\"opcode\":\"var\",\"value\":\"b\"}}\n"
		"{\"nodes\":[{\"id\":0,\"title\":\"op\",\"out_nodes\":[1]},"
		"{\"id\":1,\"title\":\"%s rtz\",\"out_nodes\":[2,3]},"
		"{\"id\":2,\"title\":\"var: a\",\"out_nodes\":[]},"
		"{\"id\":3,\"title\":\"var: b\",\"out_nodes\":[]}]}\n",
		name, name, symbol, name, key_a, key_b, name);
}

/* Every operation is exported under its own name and symbol, with a static
 * and with a dynamic rounding mode, by each exporter. */
static bool test_rzil_float_alg_exports() {
	const struct {
		const char *name;
		const char *symbol;
		RzILOpFloat *(*ctor)(RzFloatRMode, RzILOpFloat *);
		RzILOpFloat *(*ctor_dyn)(RzILOpBitVector *, RzILOpFloat *);
	} unops[] = {
		{ "fexp", "eˣ", rz_il_op_new_fexp, rz_il_op_new_fexp_dyn_rmode },
		{ "fexpm1", "eˣ−1", rz_il_op_new_fexpm1, rz_il_op_new_fexpm1_dyn_rmode },
		{ "fexp2", "2ˣ", rz_il_op_new_fexp2, rz_il_op_new_fexp2_dyn_rmode },
		{ "fexp2m1", "2ˣ−1", rz_il_op_new_fexp2m1, rz_il_op_new_fexp2m1_dyn_rmode },
		{ "fexp10", "10ˣ", rz_il_op_new_fexp10, rz_il_op_new_fexp10_dyn_rmode },
		{ "fexp10m1", "10ˣ−1", rz_il_op_new_fexp10m1, rz_il_op_new_fexp10m1_dyn_rmode },
		{ "flog", "ln", rz_il_op_new_flog, rz_il_op_new_flog_dyn_rmode },
		{ "flog2", "log₂", rz_il_op_new_flog2, rz_il_op_new_flog2_dyn_rmode },
		{ "flog10", "log₁₀", rz_il_op_new_flog10, rz_il_op_new_flog10_dyn_rmode },
		{ "flogp1", "ln1+", rz_il_op_new_flogp1, rz_il_op_new_flogp1_dyn_rmode },
		{ "flog2p1", "log₂1+", rz_il_op_new_flog2p1, rz_il_op_new_flog2p1_dyn_rmode },
		{ "flog10p1", "log₁₀1+", rz_il_op_new_flog10p1, rz_il_op_new_flog10p1_dyn_rmode },
		{ "fsin", "sin", rz_il_op_new_fsin, rz_il_op_new_fsin_dyn_rmode },
		{ "fcos", "cos", rz_il_op_new_fcos, rz_il_op_new_fcos_dyn_rmode },
		{ "ftan", "tan", rz_il_op_new_ftan, rz_il_op_new_ftan_dyn_rmode },
		{ "fsinpi", "sinπ", rz_il_op_new_fsinpi, rz_il_op_new_fsinpi_dyn_rmode },
		{ "fcospi", "cosπ", rz_il_op_new_fcospi, rz_il_op_new_fcospi_dyn_rmode },
		{ "ftanpi", "tanπ", rz_il_op_new_ftanpi, rz_il_op_new_ftanpi_dyn_rmode },
		{ "fasin", "sin⁻¹", rz_il_op_new_fasin, rz_il_op_new_fasin_dyn_rmode },
		{ "facos", "cos⁻¹", rz_il_op_new_facos, rz_il_op_new_facos_dyn_rmode },
		{ "fatan", "tan⁻¹", rz_il_op_new_fatan, rz_il_op_new_fatan_dyn_rmode },
		{ "fasinpi", "sin⁻¹/π", rz_il_op_new_fasinpi, rz_il_op_new_fasinpi_dyn_rmode },
		{ "facospi", "cos⁻¹/π", rz_il_op_new_facospi, rz_il_op_new_facospi_dyn_rmode },
		{ "fatanpi", "tan⁻¹/π", rz_il_op_new_fatanpi, rz_il_op_new_fatanpi_dyn_rmode },
		{ "fsinh", "sinh", rz_il_op_new_fsinh, rz_il_op_new_fsinh_dyn_rmode },
		{ "fcosh", "cosh", rz_il_op_new_fcosh, rz_il_op_new_fcosh_dyn_rmode },
		{ "ftanh", "tanh", rz_il_op_new_ftanh, rz_il_op_new_ftanh_dyn_rmode },
		{ "fasinh", "sinh⁻¹", rz_il_op_new_fasinh, rz_il_op_new_fasinh_dyn_rmode },
		{ "facosh", "cosh⁻¹", rz_il_op_new_facosh, rz_il_op_new_facosh_dyn_rmode },
		{ "fatanh", "tanh⁻¹", rz_il_op_new_fatanh, rz_il_op_new_fatanh_dyn_rmode },
	};
	// the first operand of fatan2 and fatan2pi is the ordinate y
	const struct {
		const char *name;
		const char *symbol;
		const char *key_a;
		const char *key_b;
		RzILOpFloat *(*ctor)(RzFloatRMode, RzILOpFloat *, RzILOpFloat *);
		RzILOpFloat *(*ctor_dyn)(RzILOpBitVector *, RzILOpFloat *, RzILOpFloat *);
	} binops[] = {
		{ "fatan2", "∡", "y", "x", rz_il_op_new_fatan2, rz_il_op_new_fatan2_dyn_rmode },
		{ "fatan2pi", "∡/π", "y", "x", rz_il_op_new_fatan2pi,
			rz_il_op_new_fatan2pi_dyn_rmode },
		{ "fpowr", "˰ʳ", "x", "y", rz_il_op_new_fpowr, rz_il_op_new_fpowr_dyn_rmode },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(unops); i++) {
		for (int dynamic = 0; dynamic < 2; dynamic++) {
			RzILOpFloat *a = rz_il_op_new_var("a", RZ_IL_VAR_KIND_GLOBAL);
			RzILOpFloat *op;
			if (dynamic) {
				RzILOpBitVector *m = rz_il_op_new_var("m", RZ_IL_VAR_KIND_GLOBAL);
				op = unops[i].ctor_dyn(m, a);
			} else {
				op = unops[i].ctor(RZ_FLOAT_RMODE_RTZ, a);
			}
			char *actual = pure_exports(op);
			char *expected = float_alg_unop_exports(unops[i].name, unops[i].symbol,
				dynamic);
			mu_assert_streq(actual, expected, unops[i].name);
			free(actual);
			free(expected);
			rz_il_op_pure_free(op);
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(binops); i++) {
		for (int dynamic = 0; dynamic < 2; dynamic++) {
			RzILOpFloat *a = rz_il_op_new_var("a", RZ_IL_VAR_KIND_GLOBAL);
			RzILOpFloat *b = rz_il_op_new_var("b", RZ_IL_VAR_KIND_GLOBAL);
			RzILOpFloat *op;
			if (dynamic) {
				RzILOpBitVector *m = rz_il_op_new_var("m", RZ_IL_VAR_KIND_GLOBAL);
				op = binops[i].ctor_dyn(m, a, b);
			} else {
				op = binops[i].ctor(RZ_FLOAT_RMODE_RTZ, a, b);
			}
			char *actual = pure_exports(op);
			char *expected = float_alg_binop_exports(binops[i].name, binops[i].symbol,
				binops[i].key_a, binops[i].key_b, dynamic);
			mu_assert_streq(actual, expected, binops[i].name);
			free(actual);
			free(expected);
			rz_il_op_pure_free(op);
		}
	}
	mu_end;
}

static bool test_rzil_fexcept_exports() {
	const struct {
		RzFloatException exception;
		const char *name;
	} exceptions[] = {
		{ RZ_FLOAT_E_INVALID_OP, "e_invalid_op" },
		{ RZ_FLOAT_E_DIV_ZERO, "e_div_zero" },
		{ RZ_FLOAT_E_OVERFLOW, "e_overflow" },
		{ RZ_FLOAT_E_UNDERFLOW, "e_underflow" },
		{ RZ_FLOAT_E_INEXACT, "e_inexact" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(exceptions); i++) {
		const char *name = exceptions[i].name;
		RzILOpBool *op = rz_il_op_new_fexcept(exceptions[i].exception,
			rz_il_op_new_var("a", RZ_IL_VAR_KIND_GLOBAL));
		char *actual = pure_exports(op);
		char *expected = rz_str_newf(
			"(fexcept %s (var a))\n"
			"(fexcept %s\n"
			"  (var a))\n"
			"(%s ᴇ a)\n"
			"{\"opcode\":\"fexcept\",\"exception\":\"%s\","
			"\"x\":{\"opcode\":\"var\",\"value\":\"a\"}}\n"
			"{\"nodes\":[{\"id\":0,\"title\":\"op\",\"out_nodes\":[1]},"
			"{\"id\":1,\"title\":\"fexcept %s\",\"out_nodes\":[2]},"
			"{\"id\":2,\"title\":\"var: a\",\"out_nodes\":[]}]}\n",
			name, name, name, name, name);
		mu_assert_streq(actual, expected, name);
		free(actual);
		free(expected);
		rz_il_op_pure_free(op);
	}
	mu_end;
}

#include <rz_il/rz_il_opbuilder_begin.h>

/* Every opbuilder alias the operations got builds the operation of its name,
 * with the rounding mode and the operands in the order of its arguments. */
static bool test_rzil_opbuilder_float_alg_aliases() {
	const struct {
		RzILOpFloat *op;
		const char *expected;
	} cases[] = {
		// one float operand
		{ FEXP(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fexp rtz (var a))" },
		{ FEXP_DYN_RMODE(VARG("m"), VARG("a")), "(fexp (var m) (var a))" },
		{ FEXPM1(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fexpm1 rtz (var a))" },
		{ FEXPM1_DYN_RMODE(VARG("m"), VARG("a")), "(fexpm1 (var m) (var a))" },
		{ FEXP2(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fexp2 rtz (var a))" },
		{ FEXP2_DYN_RMODE(VARG("m"), VARG("a")), "(fexp2 (var m) (var a))" },
		{ FEXP2M1(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fexp2m1 rtz (var a))" },
		{ FEXP2M1_DYN_RMODE(VARG("m"), VARG("a")), "(fexp2m1 (var m) (var a))" },
		{ FEXP10(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fexp10 rtz (var a))" },
		{ FEXP10_DYN_RMODE(VARG("m"), VARG("a")), "(fexp10 (var m) (var a))" },
		{ FEXP10M1(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fexp10m1 rtz (var a))" },
		{ FEXP10M1_DYN_RMODE(VARG("m"), VARG("a")), "(fexp10m1 (var m) (var a))" },
		{ FLOG(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(flog rtz (var a))" },
		{ FLOG_DYN_RMODE(VARG("m"), VARG("a")), "(flog (var m) (var a))" },
		{ FLOG2(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(flog2 rtz (var a))" },
		{ FLOG2_DYN_RMODE(VARG("m"), VARG("a")), "(flog2 (var m) (var a))" },
		{ FLOG10(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(flog10 rtz (var a))" },
		{ FLOG10_DYN_RMODE(VARG("m"), VARG("a")), "(flog10 (var m) (var a))" },
		{ FLOGP1(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(flogp1 rtz (var a))" },
		{ FLOGP1_DYN_RMODE(VARG("m"), VARG("a")), "(flogp1 (var m) (var a))" },
		{ FLOG2P1(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(flog2p1 rtz (var a))" },
		{ FLOG2P1_DYN_RMODE(VARG("m"), VARG("a")), "(flog2p1 (var m) (var a))" },
		{ FLOG10P1(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(flog10p1 rtz (var a))" },
		{ FLOG10P1_DYN_RMODE(VARG("m"), VARG("a")), "(flog10p1 (var m) (var a))" },
		{ FSIN(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fsin rtz (var a))" },
		{ FSIN_DYN_RMODE(VARG("m"), VARG("a")), "(fsin (var m) (var a))" },
		{ FCOS(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fcos rtz (var a))" },
		{ FCOS_DYN_RMODE(VARG("m"), VARG("a")), "(fcos (var m) (var a))" },
		{ FTAN(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(ftan rtz (var a))" },
		{ FTAN_DYN_RMODE(VARG("m"), VARG("a")), "(ftan (var m) (var a))" },
		{ FSINPI(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fsinpi rtz (var a))" },
		{ FSINPI_DYN_RMODE(VARG("m"), VARG("a")), "(fsinpi (var m) (var a))" },
		{ FCOSPI(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fcospi rtz (var a))" },
		{ FCOSPI_DYN_RMODE(VARG("m"), VARG("a")), "(fcospi (var m) (var a))" },
		{ FTANPI(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(ftanpi rtz (var a))" },
		{ FTANPI_DYN_RMODE(VARG("m"), VARG("a")), "(ftanpi (var m) (var a))" },
		{ FASIN(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fasin rtz (var a))" },
		{ FASIN_DYN_RMODE(VARG("m"), VARG("a")), "(fasin (var m) (var a))" },
		{ FACOS(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(facos rtz (var a))" },
		{ FACOS_DYN_RMODE(VARG("m"), VARG("a")), "(facos (var m) (var a))" },
		{ FATAN(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fatan rtz (var a))" },
		{ FATAN_DYN_RMODE(VARG("m"), VARG("a")), "(fatan (var m) (var a))" },
		{ FASINPI(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fasinpi rtz (var a))" },
		{ FASINPI_DYN_RMODE(VARG("m"), VARG("a")), "(fasinpi (var m) (var a))" },
		{ FACOSPI(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(facospi rtz (var a))" },
		{ FACOSPI_DYN_RMODE(VARG("m"), VARG("a")), "(facospi (var m) (var a))" },
		{ FATANPI(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fatanpi rtz (var a))" },
		{ FATANPI_DYN_RMODE(VARG("m"), VARG("a")), "(fatanpi (var m) (var a))" },
		{ FSINH(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fsinh rtz (var a))" },
		{ FSINH_DYN_RMODE(VARG("m"), VARG("a")), "(fsinh (var m) (var a))" },
		{ FCOSH(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fcosh rtz (var a))" },
		{ FCOSH_DYN_RMODE(VARG("m"), VARG("a")), "(fcosh (var m) (var a))" },
		{ FTANH(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(ftanh rtz (var a))" },
		{ FTANH_DYN_RMODE(VARG("m"), VARG("a")), "(ftanh (var m) (var a))" },
		{ FASINH(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fasinh rtz (var a))" },
		{ FASINH_DYN_RMODE(VARG("m"), VARG("a")), "(fasinh (var m) (var a))" },
		{ FACOSH(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(facosh rtz (var a))" },
		{ FACOSH_DYN_RMODE(VARG("m"), VARG("a")), "(facosh (var m) (var a))" },
		{ FATANH(RZ_FLOAT_RMODE_RTZ, VARG("a")), "(fatanh rtz (var a))" },
		{ FATANH_DYN_RMODE(VARG("m"), VARG("a")), "(fatanh (var m) (var a))" },
		// two operands, the string export calls fhypot hypot
		{ FHYPOT(RZ_FLOAT_RMODE_RTZ, VARG("a"), VARG("b")), "(hypot rtz (var a) (var b))" },
		{ FHYPOT_DYN_RMODE(VARG("m"), VARG("a"), VARG("b")),
			"(hypot (var m) (var a) (var b))" },
		{ FROOTN(RZ_FLOAT_RMODE_RTZ, VARG("a"), VARG("b")),
			"(frootn rtz (var a) (var b))" },
		{ FROOTN_DYN_RMODE(VARG("m"), VARG("a"), VARG("b")),
			"(frootn (var m) (var a) (var b))" },
		{ FPOWN(RZ_FLOAT_RMODE_RTZ, VARG("a"), VARG("b")), "(fpown rtz (var a) (var b))" },
		{ FPOWN_DYN_RMODE(VARG("m"), VARG("a"), VARG("b")),
			"(fpown (var m) (var a) (var b))" },
		{ FCOMPOUND(RZ_FLOAT_RMODE_RTZ, VARG("a"), VARG("b")),
			"(fcompound rtz (var a) (var b))" },
		{ FCOMPOUND_DYN_RMODE(VARG("m"), VARG("a"), VARG("b")),
			"(fcompound (var m) (var a) (var b))" },
		{ FATAN2(RZ_FLOAT_RMODE_RTZ, VARG("a"), VARG("b")),
			"(fatan2 rtz (var a) (var b))" },
		{ FATAN2_DYN_RMODE(VARG("m"), VARG("a"), VARG("b")),
			"(fatan2 (var m) (var a) (var b))" },
		{ FATAN2PI(RZ_FLOAT_RMODE_RTZ, VARG("a"), VARG("b")),
			"(fatan2pi rtz (var a) (var b))" },
		{ FATAN2PI_DYN_RMODE(VARG("m"), VARG("a"), VARG("b")),
			"(fatan2pi (var m) (var a) (var b))" },
		{ FPOWR(RZ_FLOAT_RMODE_RTZ, VARG("a"), VARG("b")), "(fpowr rtz (var a) (var b))" },
		{ FPOWR_DYN_RMODE(VARG("m"), VARG("a"), VARG("b")),
			"(fpowr (var m) (var a) (var b))" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		rz_il_op_pure_stringify(cases[i].op, &sb, false);
		mu_assert_streq(rz_strbuf_get(&sb), cases[i].expected, "opbuilder alias");
		rz_strbuf_fini(&sb);
		rz_il_op_pure_free(cases[i].op);
	}
	mu_end;
}

/* The handlers of the IEEE 754 recommended operations round as a dynamic
 * rounding mode says. Operands and results are vectors of test_float_trans.c. */
static bool test_rzil_vm_float_alg_dynamic_rmode() {
	const struct {
		const char *what;
		RzILOpFloat *op;
		const char *expected;
		ut32 exception; ///< RzFloatException flags
	} cases[] = {
		// one float operand
		{ "fexp rtp", FEXP_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTP), F64(1.0)),
			"0x4005bf0a8b14576a", RZ_FLOAT_E_INEXACT },
		{ "fexp rtn", FEXP_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTN), F64(8.0)),
			"0x40a749ea7d470c6d", RZ_FLOAT_E_INEXACT },
		{ "frsqrt rtn", FRSQRT_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTN), F64(8.0)),
			"0x3fd6a09e667f3bcc", RZ_FLOAT_E_INEXACT },
		{ "fsin rtp", FSIN_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTP), F64(-1.0)),
			"0xbfeaed548f090cee", RZ_FLOAT_E_INEXACT },
		// a value that is no rounding mode stands for rne
		{ "fexp invalid mode", FEXP_DYN_RMODE(U32(RZ_FLOAT_RMODE_UNK), F64(99.0)),
			"0x48dc614fe2531841", RZ_FLOAT_E_INEXACT },
		// two float operands
		{ "fhypot rna", FHYPOT_DYN_RMODE(U32(RZ_FLOAT_RMODE_RNA), F64(1.0), F64(1.0)),
			"0x3ff6a09e667f3bcd", RZ_FLOAT_E_INEXACT },
		{ "fatan2 rtz", FATAN2_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTZ), F64(1.0), F64(0x1p-1022)),
			"0x3ff921fb54442d18", RZ_FLOAT_E_INEXACT },
		{ "fatan2pi rtz",
			FATAN2PI_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTZ), F64(1.0), F64(0x1p-1022)),
			"0x3fdfffffffffffff", RZ_FLOAT_E_INEXACT },
		{ "fpowr rtz", FPOWR_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTZ), F64(94906267.0), F64(2.0)),
			"0x4340000007c84bec", RZ_FLOAT_E_INEXACT },
		// a float and an integer operand, 5559060566555523 is 3 to the power 33
		{ "frootn rtz",
			FROOTN_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTZ), F64(5559060566555523.0), S32(33)),
			"0x4008000000000000", 0 },
		{ "fpown rtn", FPOWN_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTN), F64(-1.5), S32(-5)),
			"0xbfc0db20a88f4696", RZ_FLOAT_E_INEXACT },
		{ "fcompound rtp", FCOMPOUND_DYN_RMODE(U32(RZ_FLOAT_RMODE_RTP), F64(0.5), S32(-64)),
			"0x3d97a0a91194ed94", RZ_FLOAT_E_INEXACT },
	};
	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		const char *what = cases[i].what;
		RzFloat *res = eval_float_op(vm, cases[i].op);
		mu_assert_notnull(res, what);
		mu_assert_streq_free(rz_float_as_hex_string(res, true), cases[i].expected, what);
		mu_assert_eq(res->exception, cases[i].exception, what);
		rz_float_free(res);
	}
	rz_il_vm_free(vm);
	mu_end;
}

/* The handlers give no value when the rounding mode or an operand has none:
 * the rounding mode is not 32 bits wide, or a variable does not exist. */
static bool test_rzil_vm_float_alg_no_value() {
	const struct {
		const char *what;
		RzILOpFloat *op;
	} cases[] = {
		{ "fexp, rounding mode of 8 bits",
			FEXP_DYN_RMODE(U8(RZ_FLOAT_RMODE_RNE), F64(1.0)) },
		{ "fexp, no rounding mode", FEXP_DYN_RMODE(VARG("none"), F64(1.0)) },
		{ "fexp, no operand", FEXP(RZ_FLOAT_RMODE_RNE, VARG("none")) },
		{ "fatan2, rounding mode of 8 bits",
			FATAN2_DYN_RMODE(U8(RZ_FLOAT_RMODE_RNE), F64(1.0), F64(2.0)) },
		{ "fatan2, no first operand", FATAN2(RZ_FLOAT_RMODE_RNE, VARG("none"), F64(2.0)) },
		{ "fatan2, no second operand", FATAN2(RZ_FLOAT_RMODE_RNE, F64(1.0), VARG("none")) },
		{ "fpown, rounding mode of 8 bits",
			FPOWN_DYN_RMODE(U8(RZ_FLOAT_RMODE_RNE), F64(2.0), S32(3)) },
		{ "fpown, no float operand", FPOWN(RZ_FLOAT_RMODE_RNE, VARG("none"), S32(3)) },
		{ "fpown, no integer operand", FPOWN(RZ_FLOAT_RMODE_RNE, F64(2.0), VARG("none")) },
	};
	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		mu_assert_null(eval_float_op(vm, cases[i].op), cases[i].what);
	}
	rz_il_vm_free(vm);
	mu_end;
}

/* The operations with an integer operand take binary80 operands, give the
 * same result whatever the binary80 rounding precision of the caller is, and
 * leave that precision as it was. Operands and results are vectors of
 * test_float_trans.c, the results take all 64 bits of the significand. */
static bool test_rzil_vm_float_alg_hybrid_binary80() {
	const struct {
		RzILOpFloat *(*ctor)(RzFloatRMode, RzILOpFloat *, RzILOpBitVector *);
		ut16 sign_exponent; ///< upper 16 bits of the float operand
		ut64 significand; ///< lower 64 bits of the float operand
		st32 n;
		const char *expected;
		ut32 exception; ///< RzFloatException flags
	} cases[] = {
		{ rz_il_op_new_frootn, 0x403e, 0xa8b8b452291fe821, 40,
			"0x4000c000000000000000", 0 },
		{ rz_il_op_new_fpown, 0x401f, 0x8000000080000000, 2,
			"0x403f8000000100000001", RZ_FLOAT_E_INEXACT },
		{ rz_il_op_new_fcompound, 0x401f, 0x8000000000000000, 2,
			"0x403f8000000100000001", RZ_FLOAT_E_INEXACT },
	};
	RzILVM *vm = rz_il_vm_new(0, 32, false, RZ_IL_EVENT_EXC_NONE);
	const RzFloatRPrecision original = rz_float_ext80_get_rounding_precision();
	const RzFloatRPrecision reduced = RZ_FLOAT_RPREC_32;
	mu_assert_true(rz_float_ext80_set_rounding_precision(reduced), "set reduced precision");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzILOpFloat *x = BV2F(RZ_FLOAT_IEEE754_BIN_80,
			APPEND(U16(cases[i].sign_exponent), U64(cases[i].significand)));
		RzILOpFloat *op = cases[i].ctor(RZ_FLOAT_RMODE_RNA, x, S32(cases[i].n));
		const char *name = rz_il_op_pure_code_stringify(op->code);
		RzFloat *res = eval_float_op(vm, op);
		mu_assert_notnull(res, name);
		mu_assert_streq_free(rz_float_as_hex_string(res, true), cases[i].expected, name);
		mu_assert_eq(res->exception, cases[i].exception, name);
		mu_assert_eq(rz_float_ext80_get_rounding_precision(), reduced, name);
		rz_float_free(res);
	}
	RzFloat *exp_res = eval_float_op(vm,
		rz_il_op_new_fexp(RZ_FLOAT_RMODE_RNA,
			BV2F(RZ_FLOAT_IEEE754_BIN_80, APPEND(U16(0x3ffc), U64(0xa6c09fa7233f4c01ULL)))));
	mu_assert_notnull(exp_res, "fexp binary80");
	mu_assert_streq_free(rz_float_as_hex_string(exp_res, true), "0x3fff96a320f36a7ee277", "fexp binary80 full precision");
	mu_assert_eq(exp_res->exception, RZ_FLOAT_E_INEXACT, "fexp binary80 exception");
	mu_assert_eq(rz_float_ext80_get_rounding_precision(), reduced, "fexp preserves binary80 precision");
	rz_float_free(exp_res);

	RzFloat *pow_res = eval_float_op(vm,
		rz_il_op_new_fpow(RZ_FLOAT_RMODE_RTZ,
			BV2F(RZ_FLOAT_IEEE754_BIN_80, APPEND(U16(0xbfff), U64(0x8000000000000000ULL))),
			BV2F(RZ_FLOAT_IEEE754_BIN_80, APPEND(U16(0xc001), U64(0x8000000000000000ULL)))));
	mu_assert_notnull(pow_res, "fpow binary80");
	mu_assert_streq_free(rz_float_as_hex_string(pow_res, true), "0x3fff8000000000000000", "fpow binary80 full precision");
	mu_assert_eq(pow_res->exception, 0, "fpow binary80 exception");
	mu_assert_eq(rz_float_ext80_get_rounding_precision(), reduced, "fpow preserves binary80 precision");
	rz_float_free(pow_res);

	mu_assert_true(rz_float_ext80_set_rounding_precision(original), "restore precision");
	rz_il_vm_free(vm);
	mu_end;
}

#include <rz_il/rz_il_opbuilder_end.h>

bool all_tests() {
	mu_run_test(test_rzil_vm_init);
	mu_run_test(test_rzil_vm_global_vars);
	mu_run_test(test_rzil_vm_labels);
	mu_run_test(test_rzil_vm_root_evaluation);
	mu_run_test(test_rzil_vm_step);
	mu_run_test(test_rzil_vm_op_let);
	mu_run_test(test_rzil_vm_op_cast);
	mu_run_test(test_rzil_vm_op_unsigned);
	mu_run_test(test_rzil_vm_op_signed);
	mu_run_test(test_rzil_vm_op_set);
	mu_run_test(test_rzil_vm_op_jmp);
	mu_run_test(test_rzil_vm_op_goto_addr);
	mu_run_test(test_rzil_vm_op_goto_hook);
	mu_run_test(test_rzil_vm_op_blk);
	mu_run_test(test_rzil_vm_op_repeat);
	mu_run_test(test_rzil_vm_op_load);
	mu_run_test(test_rzil_vm_op_store);
	mu_run_test(test_rzil_vm_op_loadw_le);
	mu_run_test(test_rzil_vm_op_storew_le);
	mu_run_test(test_rzil_vm_op_loadw_be);
	mu_run_test(test_rzil_vm_op_storew_be);
	mu_run_test(test_rzil_vm_op_append);
	mu_run_test(test_rzil_vm_op_shiftr);
	mu_run_test(test_rzil_vm_op_shiftl);
	mu_run_test(test_rzil_vm_op_compare);
	mu_run_test(test_rzil_vm_op_float);
	mu_run_test(test_rzil_vm_op_fcast);
	mu_run_test(test_rzil_vm_op_fexcept);
	mu_run_test(test_rzil_vm_binary80_full_precision);
	mu_run_test(test_rzil_vm_float_rmode_arguments);
	mu_run_test(test_rzil_vm_all_float_rmode_payloads);
	mu_run_test(test_rzil_vm_exp_log_rmode_payloads);
	mu_run_test(test_rzil_vm_trig_rmode_payloads);
	mu_run_test(test_rzil_vm_hyp_rmode_payloads);
	mu_run_test(test_rzil_vm_runtime_rmode_helpers);
	mu_run_test(test_rzil_opbuilder_float_rmode_aliases);
	mu_run_test(test_rzil_vm_runtime_rmode_avoids_let_capture);
	mu_run_test(test_rzil_vm_runtime_rmode_compact_composition);
	mu_run_test(test_rzil_vm_op_exp_log);
	mu_run_test(test_rzil_vm_float_math_dispatch);
	mu_run_test(test_rzil_float_math_export);
	mu_run_test(test_rzil_float_alg_exports);
	mu_run_test(test_rzil_fexcept_exports);
	mu_run_test(test_rzil_opbuilder_float_alg_aliases);
	mu_run_test(test_rzil_vm_float_alg_dynamic_rmode);
	mu_run_test(test_rzil_vm_float_alg_no_value);
	mu_run_test(test_rzil_vm_float_alg_hybrid_binary80);
	mu_run_test(test_rzil_vm_halt_on_exc);
	return tests_passed != tests_run;
}

mu_main(all_tests)
