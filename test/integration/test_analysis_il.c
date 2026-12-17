// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

/**
 * Test running an IL vm with Analysis connection independently of the global user-faced vm
 */
static bool test_analysis_il_vm_step() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "init core");
	RzCoreFile *cf = rz_core_file_open(core, "hex://a9754937", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open hex file");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set(core->config, "asm.arch", "6502");

	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "create reg");
	char *reg_profile = rz_analysis_get_reg_profile(core->analysis);
	mu_assert_notnull(reg_profile, "reg profile");
	bool succ = rz_reg_set_profile_string(reg, reg_profile);
	rz_mem_free(reg_profile);
	mu_assert_true(succ, "apply reg profile");

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, reg);
	mu_assert_notnull(vm, "create analysis vm");
	rz_analysis_il_vm_sync_to_reg(vm, reg); // initial sync to get any plugin-specified initialization

	// a9 75    lda #0x75
	RzReg *analysis_reg = rz_analysis_get_reg(core->analysis);
	RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, vm, reg, core->cons);
	mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "il step");
	mu_assert_eq(rz_reg_getv(reg, "a"), 0x75, "result in local reg");
	mu_assert_eq(rz_reg_get_value_by_role(reg, RZ_REG_NAME_PC), 2, "pc in local reg");
	mu_assert_eq(rz_reg_getv(analysis_reg, "a"), 0x0, "global reg untouched");
	mu_assert_eq(rz_reg_get_value_by_role(analysis_reg, RZ_REG_NAME_PC), 0, "global reg untouched");

	// 49 37    eor #0x37
	//     ==> 0x75 ^ 0x37 = 0x42
	sr = rz_analysis_il_vm_step(core->analysis, vm, reg, core->cons);
	mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "il step");
	mu_assert_eq(rz_reg_getv(reg, "a"), 0x42, "result in local reg");
	mu_assert_eq(rz_reg_get_value_by_role(reg, RZ_REG_NAME_PC), 4, "pc in local reg");
	mu_assert_eq(rz_reg_getv(analysis_reg, "a"), 0x0, "global reg untouched");
	mu_assert_eq(rz_reg_get_value_by_role(analysis_reg, RZ_REG_NAME_PC), 0, "global reg untouched");

	rz_reg_free(reg);
	rz_analysis_il_vm_free(vm);
	rz_core_free(core);
	mu_end;
}

static bool test_analysis_il() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "init core");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/emulateme.arm64", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open file");
	mu_assert("load file", rz_core_bin_load(core, NULL, 0));
	mu_assert("il vm setup", rz_analysis_il_vm_setup(core->analysis));
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_DEEP);

	RzStrBuf sb = { 0 };
	RzAnalysisOp op = { 0 };

	// extract and evaluate a single instruction
	rz_core_analysis_il_reinit(core);
	rz_analysis_op_init(&op);
	rz_analysis_op(core->analysis, &op, core->offset, core->block, core->blocksize, RZ_ANALYSIS_OP_MASK_IL);
	rz_il_op_effect_stringify(op.il_op, &sb, false);
	mu_assert_streq(rz_strbuf_get(&sb), "(seq "
					    "(storew 0 (- (var sp) (bv 64 0x20)) (var x29)) "
					    "(storew 0 (+ (- (var sp) (bv 64 0x20)) (bv 64 0x8)) (var x30)) "
					    "(set sp (- (var sp) (bv 64 0x20))))",
		"stringify il op");
	mu_assert("eval rzil", rz_core_il_step(core, 1));
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	RzILVal *v = rz_il_vm_get_var_value(il_vm->vm, RZ_IL_VAR_KIND_GLOBAL, "sp");
	mu_assert_notnull(v, "RzIL vm var value");
	mu_assert_eq(v->type, RZ_IL_TYPE_PURE_BITVECTOR, "var type");
	mu_assert_eq(rz_bv_to_ut64(v->data.bv), -0x20, "var value");

	// extract and evaluate a whole function
	RzAnalysisFunction *f = rz_analysis_get_function_byname(core->analysis, "sym.decrypt");
	mu_assert_notnull(v, "get function");
	rz_core_seek(core, f->addr, true);
	rz_config_set_b(core->config, "io.cache", true);
	rz_core_file_open_load(core, "malloc://0x1000", 0x40000, RZ_PERM_R, false);
	rz_core_file_open_load(core, "malloc://0x10", 0x50000, RZ_PERM_R, false);

	ut64 obj_seckrit = rz_num_get(core->num, "obj.seckrit");
	// New file mapping from 0x0-0xf
	rz_core_file_malloc_copy_chunk(core, 0x10, obj_seckrit);

	RzIOMap *map = rz_io_map_get(core->io, 0);
	rz_io_map_remap(core->io, map->id, obj_seckrit);

	RzReg *analysis_reg = rz_analysis_get_reg(core->analysis);
	rz_core_reg_assign_sync(core, analysis_reg, NULL, "sp", 0x41000);
	rz_core_reg_assign_sync(core, analysis_reg, NULL, "x0", 0x50000);
	rz_core_write_string_at(core, 0x50000, "AnyColourYouLike");

	rz_core_analysis_il_reinit(core);
	mu_assert("eval rzil", rz_core_il_step_until(core, 0x914));
	char buf[0x20];
	obj_seckrit = rz_num_get(core->num, "obj.seckrit");
	rz_io_read_at_mapped(core->io, obj_seckrit, (ut8 *)buf, RZ_ARRAY_SIZE(buf));
	mu_assert_streq(buf, "Hello from RzIL!", "eval rzil in function");

	RzIterator iter = (RzIterator){ 0 };
	mu_assert_true(rz_core_analysis_op_function_iter(core, f, RZ_ANALYSIS_OP_MASK_IL, &iter), "function rzil");
	ut64 count = 0;
	RzAnalysisOp *pop = NULL;
	rz_iterator_foreach(&iter, pop) {
		if (op.addr == 0x804) {
			rz_strbuf_fini(&sb);
			rz_il_op_effect_stringify(pop->il_op, &sb, false);
			mu_assert_streq(rz_strbuf_get(&sb), "(set sp (- (var sp) (bv 64 0x30)))",
				"stringify il op");
		} else if (op.addr == 0x888) {
			rz_strbuf_fini(&sb);
			rz_il_op_effect_stringify(pop->il_op, &sb, false);
			mu_assert_streq(rz_strbuf_get(&sb), "(set x0 (loadw 0 64 (+ (var sp) (bv 64 0x20))))",
				"stringify il op");
		}
		++count;
	}
	mu_assert_eq(count, 69, "il op count of function");
	rz_iterator_fini(&iter);

	// extract and evaluate a chunk of instructions
	count = 0;
	iter = (RzIterator){ 0 };
	mu_assert_true(rz_core_analysis_op_chunk_iter(core, 0x918, 0, 30, RZ_ANALYSIS_OP_MASK_IL, &iter), "chunk rzil");
	rz_iterator_foreach(&iter, pop) {
		if (op.addr == 0x918) {
			rz_strbuf_fini(&sb);
			rz_il_op_effect_stringify(pop->il_op, &sb, false);
			mu_assert_streq(rz_strbuf_get(&sb), "(seq (storew 0 (- (var sp) (bv 64 0x30)) (var x29)) (storew 0 (+ (- (var sp) (bv 64 0x30)) (bv 64 0x8)) (var x30)) (set sp (- (var sp) (bv 64 0x30))))",
				"stringify il op");
		} else if (op.addr == 0x954) {
			rz_strbuf_fini(&sb);
			rz_il_op_effect_stringify(pop->il_op, &sb, false);
			mu_assert_streq(rz_strbuf_get(&sb), "(set x0 (loadw 0 64 (+ (var sp) (bv 64 0x10))))",
				"stringify il op");
		}
		++count;
	}
	mu_assert_eq(count, 30, "il op count of function");
	rz_iterator_fini(&iter);

	rz_strbuf_fini(&sb);
	rz_analysis_op_fini(&op);
	rz_core_seek(core, 0x918, true);
	rz_core_analysis_il_reinit(core);
	mu_assert("eval rzil", rz_core_il_step(core, 3));

	rz_core_free(core);
	mu_end;
}

static bool stop_at_addr(RzAnalysisILVM *vm, void *user) {
	ut64 target = *(ut64 *)user;
	return rz_bv_to_ut64(vm->vm->pc) != target;
}

static bool vm_has_mem_write_event(RzILVM *vm) {
	void **it;
	rz_pvector_foreach (vm->events, it) {
		const RzILEvent *evt = *it;
		if (evt->type == RZ_IL_EVENT_MEM_WRITE) {
			return true;
		}
	}
	return false;
}

/**
 * Test running multiple isolated RzAnalysisILVM instances over a shared read-only
 * RzIO without enabling global io.cache, verifying memory isolation, default
 * read-only open writes, and rejected unmapped stores.
 */
static bool test_analysis_il_vm_isolated() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "init core");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/emulateme.arm64", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open file read-only");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load file");
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_DEEP);

	// Global io.cache stays disabled throughout
	mu_assert_false(rz_config_get_bool(core->config, "io.cache"), "io.cache disabled");

	RzAnalysisFunction *f = rz_analysis_get_function_byname(core->analysis, "sym.decrypt");
	mu_assert_notnull(f, "get sym.decrypt");

	// Map writable stack and key buffer (not relying on io.cache)
	rz_core_file_open_load(core, "malloc://0x1000", 0x40000, RZ_PERM_RW, false);
	rz_core_file_open_load(core, "malloc://0x10", 0x50000, RZ_PERM_RW, false);

	ut64 obj_seckrit = rz_num_get(core->num, "obj.seckrit");
	ut8 orig_seckrit[0x11] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, obj_seckrit, orig_seckrit, sizeof(orig_seckrit)), "read orig seckrit");

	// Create two coexisting isolated VMs over the same RzIO
	char *profile = rz_analysis_get_reg_profile(core->analysis);
	mu_assert_notnull(profile, "reg profile");
	RzReg *reg1 = rz_reg_new();
	RzReg *reg2 = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg1, profile), "apply profile reg1");
	mu_assert_true(rz_reg_set_profile_string(reg2, profile), "apply profile reg2");
	free(profile);

	rz_reg_set_value_by_role(reg1, RZ_REG_NAME_PC, f->addr);
	rz_reg_setv(reg1, "sp", 0x41000);
	rz_reg_setv(reg1, "x0", 0x50000);

	rz_reg_set_value_by_role(reg2, RZ_REG_NAME_PC, f->addr);
	rz_reg_setv(reg2, "sp", 0x41000);
	rz_reg_setv(reg2, "x0", 0x50000);

	RzAnalysisILVM *vm1 = rz_analysis_il_vm_new_isolated(core->analysis, reg1);
	RzAnalysisILVM *vm2 = rz_analysis_il_vm_new_isolated(core->analysis, reg2);
	mu_assert_notnull(vm1, "create isolated vm1");
	mu_assert_notnull(vm2, "create isolated vm2");

	// Write distinct decryption keys into each VM's isolated memory overlay
	RzILMem *mem1 = rz_il_vm_get_mem(vm1->vm, 0);
	RzILMem *mem2 = rz_il_vm_get_mem(vm2->vm, 0);
	mu_assert_notnull(mem1, "vm1 mem 0");
	mu_assert_notnull(mem2, "vm2 mem 0");
	mu_assert_eq(rz_buf_write_at(mem1->buf, 0x50000, (const ut8 *)"AnyColourYouLike", 16), 16, "write vm1 key");
	mu_assert_eq(rz_buf_write_at(mem2->buf, 0x50000, (const ut8 *)"WrongKey12345678", 16), 16, "write vm2 key");

	// Unmapped writes are rejected; mapped .data stays read-only on RzIO while accepting overlay writes
	const ut8 patch[4] = { 0xde, 0xad, 0xbe, 0xef };
	mu_assert_eq(rz_buf_write_at(mem1->buf, 0x90000, patch, sizeof(patch)), -1, "reject write to unmapped address");
	RzIOMap *data_map = rz_io_map_get(core->io, obj_seckrit);
	mu_assert_notnull(data_map, "data map");
	mu_assert_eq(data_map->perm & RZ_PERM_W, 0, "data map remains read-only in shared RzIO");

	// Execute both VMs through sym.decrypt -> 0x914
	ut64 stop_pc = 0x914;
	mu_assert_eq(rz_analysis_il_vm_step_while(core->analysis, vm1, reg1, core->cons, stop_at_addr, &stop_pc),
		RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "step vm1");
	mu_assert_eq(rz_analysis_il_vm_step_while(core->analysis, vm2, reg2, core->cons, stop_at_addr, &stop_pc),
		RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "step vm2");

	// Check vm1 decrypted the message, vm2 produced different output, and RzIO is untouched
	char out1[0x11] = { 0 };
	char out2[0x11] = { 0 };
	ut8 io_after[0x11] = { 0 };
	ut8 io_key[16] = { 0 };
	ut8 zero_key[16] = { 0 };
	mu_assert_eq(rz_buf_read_at(mem1->buf, obj_seckrit, (ut8 *)out1, 16), 16, "read vm1 seckrit");
	mu_assert_eq(rz_buf_read_at(mem2->buf, obj_seckrit, (ut8 *)out2, 16), 16, "read vm2 seckrit");
	mu_assert_streq(out1, "Hello from RzIL!", "vm1 decrypted in isolated cache");
	mu_assert("vm2 memory isolated from vm1", RZ_STR_NE(out2, "Hello from RzIL!"));

	mu_assert_true(rz_io_read_at_mapped(core->io, obj_seckrit, io_after, sizeof(io_after)), "read RzIO seckrit");
	mu_assert_memeq(io_after, orig_seckrit, sizeof(orig_seckrit), "RzIO seckrit untouched");
	mu_assert_true(rz_io_read_at_mapped(core->io, 0x50000, io_key, sizeof(io_key)), "read RzIO key");
	mu_assert_memeq(io_key, zero_key, sizeof(zero_key), "RzIO key buffer untouched");

	// Verify instruction fetch reads patched/self-modified code from the isolated VM overlay.
	// Note: seeing overlay-written instructions depends on the arch plugin decoding from the
	// passed `code` buffer (plugins such as Hexagon that read directly from RzIO bypass it).
	rz_core_file_open_load(core, "malloc://0x10", 0x60000, RZ_PERM_RWX, false);
	const ut8 mov_x0_1337[4] = { 0xe0, 0x66, 0x82, 0xd2 }; // movz x0, #0x1337
	mu_assert_eq(rz_buf_write_at(mem1->buf, 0x60000, mov_x0_1337, sizeof(mov_x0_1337)), 4, "patch code in vm1 overlay");
	rz_reg_set_value_by_role(reg1, RZ_REG_NAME_PC, 0x60000);
	rz_reg_setv(reg1, "x0", 0);
	mu_assert_eq(rz_analysis_il_vm_step(core->analysis, vm1, reg1, core->cons), RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "step patched code in vm1");
	mu_assert_eq(rz_reg_getv(reg1, "x0"), 0x1337, "vm1 executed instruction from isolated overlay");
	ut8 io_code[4] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, 0x60000, io_code, sizeof(io_code)), "read RzIO code page");
	mu_assert_memeq(io_code, zero_key, sizeof(io_code), "RzIO code page untouched");

	// Rejected stores to unmapped addresses (byte store and word store): step still returns
	// SUCCESS, no mem_write event is emitted, and the overlay remains unchanged.
	const ut8 strb_w1_x0[4] = { 0x01, 0x00, 0x00, 0x39 }; // strb w1, [x0]
	const ut8 str_x1_x0[4] = { 0x01, 0x00, 0x00, 0xf9 }; // str x1, [x0]
	mu_assert_eq(rz_buf_write_at(mem1->buf, 0x60004, strb_w1_x0, sizeof(strb_w1_x0)), 4, "write strb into vm1 overlay");
	mu_assert_eq(rz_buf_write_at(mem1->buf, 0x60008, str_x1_x0, sizeof(str_x1_x0)), 4, "write str into vm1 overlay");
	rz_reg_set_value_by_role(reg1, RZ_REG_NAME_PC, 0x60004);
	rz_reg_setv(reg1, "x0", 0x90000);
	rz_reg_setv(reg1, "x1", 0x1122334455667788ULL);
	mu_assert_eq(rz_analysis_il_vm_step(core->analysis, vm1, reg1, core->cons), RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "strb to unmapped returns SUCCESS");
	mu_assert_false(vm_has_mem_write_event(vm1->vm), "rejected strb emits no mem_write event");
	ut8 unmapped_byte = 0xaa;
	mu_assert_eq(rz_buf_read_at(mem1->buf, 0x90000, &unmapped_byte, 1), -1, "unmapped byte stays unmapped after strb");
	mu_assert_eq(rz_analysis_il_vm_step(core->analysis, vm1, reg1, core->cons), RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "str to unmapped returns SUCCESS");
	mu_assert_false(vm_has_mem_write_event(vm1->vm), "rejected str emits no mem_write event");
	// Straddling mapped->unmapped word store leaves the mapped prefix untouched
	rz_reg_set_value_by_role(reg1, RZ_REG_NAME_PC, 0x60008);
	rz_reg_setv(reg1, "x0", 0x6000c);
	mu_assert_eq(rz_analysis_il_vm_step(core->analysis, vm1, reg1, core->cons), RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "straddling str returns SUCCESS");
	mu_assert_false(vm_has_mem_write_event(vm1->vm), "rejected straddling str emits no mem_write event");
	ut8 tail_bytes[4] = { 0 };
	mu_assert_eq(rz_buf_read_at(mem1->buf, 0x6000c, tail_bytes, sizeof(tail_bytes)), 4, "read mapped prefix after straddling str");
	mu_assert_memeq(tail_bytes, zero_key, sizeof(tail_bytes), "mapped prefix untouched after rejected straddling str");

	// Directly verify rz_analysis_il_context_resolve_isolated() vs rz_analysis_il_context_resolve()
	RzAnalysisILContext *std_ctx = rz_analysis_il_context_resolve(core->analysis);
	mu_assert_notnull(std_ctx, "resolve standard IL context");
	mu_assert_true(rz_vector_len(&std_ctx->memory) >= 1, "standard context has IO memory");
	RzAnalysisILMem *std_io_mem = rz_vector_index_ptr(&std_ctx->memory, 0);
	mu_assert_notnull(std_io_mem->base_buf, "standard IO mem base_buf");
	mu_assert_eq(rz_buf_type(std_io_mem->base_buf), RZ_BUFFER_IO, "standard context uses RZ_BUFFER_IO");
	rz_analysis_il_context_free(std_ctx);

	RzAnalysisILContext *iso_ctx = rz_analysis_il_context_resolve_isolated(core->analysis);
	mu_assert_notnull(iso_ctx, "resolve isolated IL context");
	mu_assert_true(rz_vector_len(&iso_ctx->memory) >= 1, "isolated context has IO memory");
	RzAnalysisILMem *iso_io_mem = rz_vector_index_ptr(&iso_ctx->memory, 0);
	mu_assert_notnull(iso_io_mem->base_buf, "isolated IO mem base_buf");
	mu_assert_eq(rz_buf_type(iso_io_mem->base_buf), RZ_BUFFER_IO_CACHE, "isolated context uses RZ_BUFFER_IO_CACHE");
	mu_assert_eq(rz_buf_write_at(iso_io_mem->base_buf, 0x50000, patch, sizeof(patch)), (st64)sizeof(patch), "write to isolated context buf");
	ut8 ctx_check[4] = { 0 };
	mu_assert_eq(rz_buf_read_at(iso_io_mem->base_buf, 0x50000, ctx_check, sizeof(ctx_check)), (st64)sizeof(ctx_check), "read back isolated context buf");
	mu_assert_memeq(ctx_check, patch, sizeof(patch), "isolated context retains write");
	mu_assert_true(rz_io_read_at_mapped(core->io, 0x50000, ctx_check, sizeof(ctx_check)), "read RzIO after isolated context write");
	mu_assert_memeq(ctx_check, zero_key, sizeof(ctx_check), "RzIO untouched by isolated context write");
	rz_analysis_il_context_free(iso_ctx);

	rz_analysis_il_vm_free(vm2);
	rz_analysis_il_vm_free(vm1);
	rz_reg_free(reg2);
	rz_reg_free(reg1);
	rz_core_free(core);
	mu_end;
}

static bool high_addr_read_at(RzAnalysis *analysis, ut64 addr, ut8 *buf, int len) {
	static const ut8 mov_x0_1337[4] = { 0xe0, 0x66, 0x82, 0xd2 }; // movz x0, #0x1337
	if (addr == 0xffff000000001000ULL && len >= (int)sizeof(mov_x0_1337)) {
		memset(buf, 0, len);
		memcpy(buf, mov_x0_1337, sizeof(mov_x0_1337));
		return true;
	}
	return false;
}

/**
 * Standard RZ_BUFFER_IO VMs must keep fetching instructions via analysis->cb.read_at
 * so unbound a->iob callers and > ST64_MAX 64-bit addresses keep working.
 */
static bool test_analysis_il_vm_std_unbound_high_addr() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "create analysis");
	mu_assert_true(rz_analysis_use(analysis, "arm"), "use arm plugin");
	mu_assert_true(rz_analysis_set_bits(analysis, 64), "set 64 bits");
	rz_analysis_get_callbacks(analysis)->read_at = high_addr_read_at;
	memset(rz_analysis_get_io_bind(analysis), 0, sizeof(RzIOBind));

	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "create reg");
	char *profile = rz_analysis_get_reg_profile(analysis);
	mu_assert_notnull(profile, "reg profile");
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "apply profile");
	free(profile);

	const ut64 hi_pc = 0xffff000000001000ULL;
	rz_reg_set_value_by_role(reg, RZ_REG_NAME_PC, hi_pc);
	rz_reg_setv(reg, "x0", 0);

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(analysis, reg);
	mu_assert_notnull(vm, "create standard vm with unbound iob");
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create cons");
	mu_assert_eq(rz_analysis_il_vm_step(analysis, vm, reg, cons), RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "step at > ST64_MAX with unbound iob");
	mu_assert_eq(rz_reg_getv(reg, "x0"), 0x1337, "decoded instruction at > ST64_MAX");
	mu_assert_eq(rz_reg_get_value_by_role(reg, RZ_REG_NAME_PC), hi_pc + 4, "pc advanced at > ST64_MAX");

	rz_cons_free(cons);
	rz_analysis_il_vm_free(vm);
	rz_reg_free(reg);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_analysis_il_vm_snapshot_and_dirty() {
#define SNAP_STACK_BASE   0x40000
#define SNAP_STACK_TOP    0x41000
#define SNAP_KEY_ADDR     0x50000
#define SNAP_STOP_PC      0x914
#define SNAP_SECKRIT_SIZE 16
	rz_analysis_il_vm_snapshot_free(NULL);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "init core");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/emulateme.arm64", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open file read-only");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load file");
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_DEEP);

	RzAnalysisFunction *f = rz_analysis_get_function_byname(core->analysis, "sym.decrypt");
	mu_assert_notnull(f, "get sym.decrypt");

	rz_core_file_open_load(core, "malloc://0x1000", SNAP_STACK_BASE, RZ_PERM_RW, false);
	rz_core_file_open_load(core, "malloc://0x10", SNAP_KEY_ADDR, RZ_PERM_RW, false);

	ut64 obj_seckrit = rz_num_get(core->num, "obj.seckrit");
	ut8 orig_seckrit[SNAP_SECKRIT_SIZE] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, obj_seckrit, orig_seckrit, sizeof(orig_seckrit)), "read orig seckrit");

	char *profile = rz_analysis_get_reg_profile(core->analysis);
	mu_assert_notnull(profile, "reg profile");
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "apply profile");
	free(profile);

	rz_reg_set_value_by_role(reg, RZ_REG_NAME_PC, f->addr);
	rz_reg_setv(reg, "sp", SNAP_STACK_TOP);
	rz_reg_setv(reg, "x0", SNAP_KEY_ADDR);

	RzAnalysisILVM *vm = rz_analysis_il_vm_new_isolated(core->analysis, reg);
	mu_assert_notnull(vm, "create isolated vm");

	const char *good_key = "AnyColourYouLike";
	const char *alt_key = "WrongKey12345678";
	RzILMem *mem0 = rz_il_vm_get_mem(vm->vm, 0);
	mu_assert_notnull(mem0, "vm mem 0");
	mu_assert_eq(rz_buf_write_at(mem0->buf, SNAP_KEY_ADDR, (const ut8 *)good_key, SNAP_SECKRIT_SIZE), SNAP_SECKRIT_SIZE, "write good key");

	// Checkpoint before executing sym.decrypt
	RzAnalysisILVMSnapshot *snap_before = rz_analysis_il_vm_snapshot_new(vm);
	mu_assert_notnull(snap_before, "create isolated snapshot");

	RzPVector /*<RzBufIOCacheDirtyRegion *>*/ *dirty = rz_analysis_il_vm_get_dirty_mem(vm);
	mu_assert_notnull(dirty, "dirty regions before run");
	mu_assert_eq(rz_pvector_len(dirty), 1, "only key buffer dirty before run");
	RzBufIOCacheDirtyRegion *key_reg = rz_pvector_at(dirty, 0);
	mu_assert_eq(key_reg->addr, SNAP_KEY_ADDR, "dirty key addr");
	mu_assert_eq(key_reg->size, SNAP_SECKRIT_SIZE, "dirty key size");
	rz_pvector_free(dirty);

	// Run sym.decrypt and verify coalesced dirty memory contains decrypted secret
	ut64 stop_pc = SNAP_STOP_PC;
	mu_assert_eq(rz_analysis_il_vm_step_while(core->analysis, vm, reg, core->cons, stop_at_addr, &stop_pc),
		RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "step sym.decrypt");

	dirty = rz_analysis_il_vm_get_dirty_mem(vm);
	mu_assert_notnull(dirty, "dirty regions after run");
	mu_assert_true(rz_pvector_len(dirty) >= 3, "stack + seckrit + key dirty");
	bool found_seckrit = false;
	ut64 prev_end = 0;
	void **it;
	rz_pvector_foreach (dirty, it) {
		RzBufIOCacheDirtyRegion *r = *it;
		mu_assert_true(r->addr >= prev_end, "dirty regions sorted ascending");
		prev_end = r->addr + r->size;
		if (r->addr == obj_seckrit) {
			mu_assert_eq(r->size, SNAP_SECKRIT_SIZE, "coalesced seckrit dirty size");
			mu_assert_memeq(r->data, (const ut8 *)"Hello from RzIL!", SNAP_SECKRIT_SIZE, "dirty region contains decrypted string");
			found_seckrit = true;
		}
	}
	mu_assert_true(found_seckrit, "found obj.seckrit in dirty memory");
	rz_pvector_free(dirty);

	// Roll back to snap_before: both CPU regs/PC and isolated memory revert
	mu_assert_true(rz_analysis_il_vm_snapshot_restore(vm, snap_before), "restore isolated snapshot");
	mu_assert_true(rz_analysis_il_vm_sync_to_reg(vm, reg), "sync restored regs");
	mu_assert_eq(rz_reg_get_value_by_role(reg, RZ_REG_NAME_PC), f->addr, "pc rolled back");
	mu_assert_eq(rz_reg_getv(reg, "sp"), SNAP_STACK_TOP, "sp rolled back");
	mu_assert_eq(rz_reg_getv(reg, "x0"), SNAP_KEY_ADDR, "x0 rolled back");

	ut8 reverted_seckrit[SNAP_SECKRIT_SIZE] = { 0 };
	mu_assert_eq(rz_buf_read_at(mem0->buf, obj_seckrit, reverted_seckrit, sizeof(reverted_seckrit)), SNAP_SECKRIT_SIZE, "read reverted seckrit");
	mu_assert_memeq(reverted_seckrit, orig_seckrit, sizeof(orig_seckrit), "seckrit reverted to encrypted bytes");

	dirty = rz_analysis_il_vm_get_dirty_mem(vm);
	mu_assert_notnull(dirty, "dirty regions after rollback");
	mu_assert_eq(rz_pvector_len(dirty), 1, "only key buffer dirty after rollback");
	rz_pvector_free(dirty);

	// Re-run from restored checkpoint with alternate key
	mu_assert_eq(rz_buf_write_at(mem0->buf, SNAP_KEY_ADDR, (const ut8 *)alt_key, SNAP_SECKRIT_SIZE), SNAP_SECKRIT_SIZE, "write alt key");
	mu_assert_eq(rz_analysis_il_vm_step_while(core->analysis, vm, reg, core->cons, stop_at_addr, &stop_pc),
		RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "re-step with alt key");
	char alt_out[SNAP_SECKRIT_SIZE + 1] = { 0 };
	mu_assert_eq(rz_buf_read_at(mem0->buf, obj_seckrit, (ut8 *)alt_out, SNAP_SECKRIT_SIZE), SNAP_SECKRIT_SIZE, "read alt output");
	mu_assert("alt key produces different plaintext", RZ_STR_NE(alt_out, "Hello from RzIL!"));

	// Non-isolated VM: dirty mem is NULL, CPU-only snapshot works, cross-mode restore rejected
	RzAnalysisILVM *std_vm = rz_analysis_il_vm_new(core->analysis, reg);
	mu_assert_notnull(std_vm, "create non-isolated vm");
	mu_assert_null(rz_analysis_il_vm_get_dirty_mem(std_vm), "dirty mem NULL on non-isolated vm");
	RzAnalysisILVMSnapshot *std_snap = rz_analysis_il_vm_snapshot_new(std_vm);
	mu_assert_notnull(std_snap, "create non-isolated snapshot");
	mu_assert_false(rz_analysis_il_vm_snapshot_restore(std_vm, snap_before), "reject isolated snap on non-isolated vm");
	mu_assert_false(rz_analysis_il_vm_snapshot_restore(vm, std_snap), "reject non-isolated snap on isolated vm");
	rz_bv_set_from_ut64(std_vm->vm->pc, f->addr);
	mu_assert_true(rz_analysis_il_vm_snapshot_restore(std_vm, std_snap), "restore non-isolated snapshot");
	mu_assert_eq(rz_bv_to_ut64(std_vm->vm->pc), SNAP_STOP_PC, "non-isolated pc restored");

	// Cross-arch pc_len mismatch rejected cleanly
	RzCore *core_6502 = rz_core_new();
	mu_assert_notnull(core_6502, "init 6502 core");
	mu_assert_notnull(rz_core_file_open(core_6502, "hex://a975", RZ_PERM_RWX, 0), "open 6502 hex");
	rz_config_set_string(core_6502->config, "asm.arch", "6502");
	RzAnalysisILVM *vm_6502 = rz_analysis_il_vm_new_isolated(core_6502->analysis, NULL);
	mu_assert_notnull(vm_6502, "create 6502 isolated vm");
	mu_assert_false(rz_analysis_il_vm_snapshot_restore(vm_6502, snap_before), "reject pc_len mismatch restore");
	rz_analysis_il_vm_free(vm_6502);
	rz_core_free(core_6502);

	rz_analysis_il_vm_snapshot_free(std_snap);
	rz_analysis_il_vm_free(std_vm);
	rz_analysis_il_vm_snapshot_free(snap_before);
	rz_analysis_il_vm_free(vm);
	rz_reg_free(reg);
	rz_core_free(core);
#undef SNAP_STACK_BASE
#undef SNAP_STACK_TOP
#undef SNAP_KEY_ADDR
#undef SNAP_STOP_PC
#undef SNAP_SECKRIT_SIZE
	mu_end;
}

static bool test_core_il_run_snippet() {
#define SNIP_STACK_BASE   0x40000
#define SNIP_STACK_TOP    0x41000
#define SNIP_STACK_SP_2   0x40fd0
#define SNIP_STACK_ARG    0x40ff8
#define SNIP_KEY_ADDR     0x50000
#define SNIP_PATCH_ADDR   0x60000
#define SNIP_UNMAPPED_PC  0xdead0000
#define SNIP_CALL_START   0x984
#define SNIP_CALL_INSN    0x988
#define SNIP_CALL_AFTER   0x98c
#define SNIP_RET_ADDR     0x914
#define SNIP_SECKRIT_SIZE 16
#define SNIP_MAX_STEPS_3  3
	// Verify canonical stop_reason strings and NULL free safety
	mu_assert_streq(rz_core_il_snippet_stop_reason_str(RZ_CORE_IL_SNIPPET_STOP_UNTIL_ADDR), "until_addr", "until_addr str");
	mu_assert_streq(rz_core_il_snippet_stop_reason_str(RZ_CORE_IL_SNIPPET_STOP_MAX_STEPS), "max_steps", "max_steps str");
	mu_assert_streq(rz_core_il_snippet_stop_reason_str(RZ_CORE_IL_SNIPPET_STOP_RET), "ret", "ret str");
	mu_assert_streq(rz_core_il_snippet_stop_reason_str(RZ_CORE_IL_SNIPPET_STOP_CALL), "call", "call str");
	mu_assert_streq(rz_core_il_snippet_stop_reason_str(RZ_CORE_IL_SNIPPET_STOP_UNIMPLEMENTED), "unimplemented", "unimplemented str");
	mu_assert_streq(rz_core_il_snippet_stop_reason_str(RZ_CORE_IL_SNIPPET_STOP_FAULT), "fault", "fault str");
	mu_assert_streq(rz_core_il_snippet_stop_reason_str(RZ_CORE_IL_SNIPPET_STOP_INTERRUPTED), "interrupted", "interrupted str");
	rz_core_il_snippet_result_free(NULL);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "init core");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/emulateme.arm64", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open emulateme.arm64");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load binary");
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_DEEP);

	RzAnalysisFunction *f = rz_analysis_get_function_byname(core->analysis, "sym.decrypt");
	mu_assert_notnull(f, "get sym.decrypt");

	rz_core_file_open_load(core, "malloc://0x1000", SNIP_STACK_BASE, RZ_PERM_RW, false);
	rz_core_file_open_load(core, "malloc://0x10", SNIP_KEY_ADDR, RZ_PERM_RW, false);
	rz_core_file_open_load(core, "malloc://0x10", SNIP_PATCH_ADDR, RZ_PERM_RWX, false);

	const char *good_key = "AnyColourYouLike";
	mu_assert_true(rz_io_write_at(core->io, SNIP_KEY_ADDR, (const ut8 *)good_key, SNIP_SECKRIT_SIZE), "write key");
	ut8 ptr_buf[sizeof(ut64)] = { 0 };
	rz_write_le64(ptr_buf, SNIP_KEY_ADDR);
	mu_assert_true(rz_io_write_at(core->io, SNIP_STACK_ARG, ptr_buf, sizeof(ptr_buf)), "write stack arg");

	ut64 obj_seckrit = rz_num_get(core->num, "obj.seckrit");
	ut8 orig_seckrit[SNIP_SECKRIT_SIZE] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, obj_seckrit, orig_seckrit, sizeof(orig_seckrit)), "read orig seckrit");

	RzReg *core_reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(core_reg, "sp", SNIP_STACK_TOP);
	rz_reg_setv(core_reg, "x0", SNIP_KEY_ADDR);
	rz_core_seek(core, f->addr, true);

	// 1. Default opts (NULL): runs from core->offset until ret without mutating RzIO or core regs
	RzCoreILSnippetResult *res = rz_core_il_run_snippet(core, NULL);
	mu_assert_notnull(res, "run default snippet");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_RET, "stop on ret");
	mu_assert_eq(res->start_addr, f->addr, "start_addr");
	mu_assert_eq(res->end_addr, SNIP_RET_ADDR, "end_addr at ret");
	mu_assert_true(res->steps > 0, "steps > 0");
	mu_assert_true(rz_pvector_len(res->regs) > 0, "non-zero/changed regs collected");
	bool found_seckrit = false;
	void **it;
	rz_pvector_foreach (res->dirty_mem, it) {
		RzBufIOCacheDirtyRegion *r = *it;
		if (r->addr == obj_seckrit) {
			mu_assert_eq(r->size, SNIP_SECKRIT_SIZE, "seckrit dirty size");
			mu_assert_memeq(r->data, (const ut8 *)"Hello from RzIL!", SNIP_SECKRIT_SIZE, "decrypted string in dirty_mem");
			found_seckrit = true;
		}
	}
	mu_assert_true(found_seckrit, "found seckrit in dirty_mem");
	rz_core_il_snippet_result_free(res);

	// Main RzIO and RzReg must remain untouched
	ut8 io_after[SNIP_SECKRIT_SIZE] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, obj_seckrit, io_after, sizeof(io_after)), "read RzIO after snippet");
	mu_assert_memeq(io_after, orig_seckrit, sizeof(orig_seckrit), "RzIO untouched");
	mu_assert_eq(rz_reg_getv(core_reg, "sp"), SNIP_STACK_TOP, "core sp untouched");
	mu_assert_eq(rz_reg_getv(core_reg, "x0"), SNIP_KEY_ADDR, "core x0 untouched");

	// 2. Step across bl sym.decrypt -> until_addr records calls_hit with resolved name
	rz_reg_setv(core_reg, "sp", SNIP_STACK_SP_2);
	rz_reg_setv(core_reg, "x29", SNIP_STACK_TOP);
	RzCoreILSnippetOptions opts = {
		.start_addr = SNIP_CALL_START,
		.until_addr = SNIP_CALL_AFTER,
		.max_steps = 0,
		.stop_on_ret = false,
		.stop_on_call = false,
	};
	res = rz_core_il_run_snippet(core, &opts);
	mu_assert_notnull(res, "run across call");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_UNTIL_ADDR, "stop on until_addr");
	mu_assert_eq(res->end_addr, SNIP_CALL_AFTER, "end_addr after call");
	mu_assert_eq(rz_pvector_len(res->calls_hit), 1, "recorded 1 call");
	RzCoreILSnippetCall *call = rz_pvector_at(res->calls_hit, 0);
	mu_assert_eq(call->from, SNIP_CALL_INSN, "call from addr");
	mu_assert_eq(call->to, f->addr, "call to sym.decrypt");
	mu_assert_streq(call->name, "sym.decrypt", "resolved call name");
	rz_core_il_snippet_result_free(res);

	// 3. stop_on_call stops before executing bl sym.decrypt
	opts.stop_on_call = true;
	res = rz_core_il_run_snippet(core, &opts);
	mu_assert_notnull(res, "run stop_on_call");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_CALL, "stop on call");
	mu_assert_eq(res->end_addr, SNIP_CALL_INSN, "stopped at bl instruction");
	mu_assert_eq(rz_pvector_len(res->calls_hit), 1, "call recorded on stop_on_call");
	rz_core_il_snippet_result_free(res);

	// 4. max_steps cap
	opts.stop_on_call = false;
	opts.max_steps = SNIP_MAX_STEPS_3;
	res = rz_core_il_run_snippet(core, &opts);
	mu_assert_notnull(res, "run max_steps");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_MAX_STEPS, "stop on max_steps");
	mu_assert_eq(res->steps, SNIP_MAX_STEPS_3, "step count equals cap");
	rz_core_il_snippet_result_free(res);

	// 5. Existing isolated VM with rollback = true rolls back PC and dirty memory
	rz_reg_setv(core_reg, "sp", SNIP_STACK_TOP);
	rz_reg_setv(core_reg, "x0", SNIP_KEY_ADDR);
	RzAnalysisILVM *iso_vm = rz_analysis_il_vm_new_isolated(core->analysis, core_reg);
	mu_assert_notnull(iso_vm, "create isolated vm");
	rz_bv_set_from_ut64(iso_vm->vm->pc, f->addr);
	RzCoreILSnippetOptions vm_opts = {
		.start_addr = UT64_MAX,
		.until_addr = SNIP_RET_ADDR,
		.max_steps = 0,
		.stop_on_ret = false,
		.stop_on_call = false,
		.vm = iso_vm,
		.rollback = true,
	};
	res = rz_core_il_run_snippet(core, &vm_opts);
	mu_assert_notnull(res, "run on existing isolated vm with rollback");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_UNTIL_ADDR, "vm rollback until_addr");
	mu_assert_true(rz_pvector_len(res->dirty_mem) >= 1, "dirty_mem exported before rollback");
	rz_core_il_snippet_result_free(res);

	mu_assert_eq(rz_bv_to_ut64(iso_vm->vm->pc), f->addr, "iso_vm pc rolled back");
	RzPVector /*<RzBufIOCacheDirtyRegion *>*/ *after_rb = rz_analysis_il_vm_get_dirty_mem(iso_vm);
	mu_assert_notnull(after_rb, "dirty mem after rollback");
	mu_assert_eq(rz_pvector_len(after_rb), 0, "iso_vm dirty memory rolled back to empty");
	rz_pvector_free(after_rb);

	// 6. Unimplemented IL instruction + float global var + rollback=false + non-isolated VM
	rz_il_vm_create_global_var(iso_vm->vm, "test_flt", rz_il_sort_pure_float(RZ_FLOAT_IEEE754_BIN_32));
	rz_il_vm_set_global_var(iso_vm->vm, "test_flt", rz_il_value_new_float(rz_float_new_from_f32(1.5f)));
	const ut8 mrs_tpidr_el0[4] = { 0x40, 0xd0, 0x3b, 0xd5 };
	RzILMem *mem0 = rz_il_vm_get_mem(iso_vm->vm, 0);
	mu_assert_notnull(mem0, "iso_vm mem0");
	mu_assert_eq(rz_buf_write_at(mem0->buf, SNIP_PATCH_ADDR, mrs_tpidr_el0, sizeof(mrs_tpidr_el0)),
		(st64)sizeof(mrs_tpidr_el0), "patch unimplemented insn");
	vm_opts.start_addr = SNIP_PATCH_ADDR;
	vm_opts.until_addr = UT64_MAX;
	vm_opts.rollback = false;
	res = rz_core_il_run_snippet(core, &vm_opts);
	mu_assert_notnull(res, "run unimplemented insn");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_UNIMPLEMENTED, "stop on unimplemented");
	mu_assert_eq(res->steps, 0, "zero steps on unimplemented");
	rz_core_il_snippet_result_free(res);

	// Non-isolated VM uses RzIO fallback and returns empty dirty_mem
	RzAnalysisILVM *std_vm = rz_analysis_il_vm_new(core->analysis, core_reg);
	mu_assert_notnull(std_vm, "create non-isolated vm");
	RzCoreILSnippetOptions std_opts = {
		.start_addr = f->addr,
		.until_addr = UT64_MAX,
		.max_steps = SNIP_MAX_STEPS_3,
		.vm = std_vm,
		.rollback = false,
	};
	res = rz_core_il_run_snippet(core, &std_opts);
	mu_assert_notnull(res, "run on non-isolated vm");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_MAX_STEPS, "non-isolated max_steps");
	mu_assert_eq(rz_pvector_len(res->dirty_mem), 0, "non-isolated dirty_mem empty");
	rz_core_il_snippet_result_free(res);
	rz_analysis_il_vm_free(std_vm);

	// Custom rzil.step.max + start_addr = UT64_MAX with owns_vm
	rz_config_set_integer(core->config, "rzil.step.max", SNIP_MAX_STEPS_3);
	RzCoreILSnippetOptions max_cfg_opts = {
		.start_addr = UT64_MAX,
		.until_addr = UT64_MAX,
		.max_steps = 0,
		.stop_on_ret = true,
	};
	res = rz_core_il_run_snippet(core, &max_cfg_opts);
	mu_assert_notnull(res, "run with rzil.step.max");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_MAX_STEPS, "rzil.step.max applied");
	mu_assert_eq(res->steps, SNIP_MAX_STEPS_3, "rzil.step.max steps");
	rz_core_il_snippet_result_free(res);
	rz_config_set_integer(core->config, "rzil.step.max", 0);

	// 7. Flag-only call target and unresolved/unnamed call target
	// bl 0x60008; ret; ret
	const ut8 bl_and_ret[12] = { 0x02, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6, 0xc0, 0x03, 0x5f, 0xd6 };
	mu_assert_true(rz_io_write_at(core->io, SNIP_PATCH_ADDR, bl_and_ret, sizeof(bl_and_ret)), "write bl+ret");
	RzCoreILSnippetOptions call_opts = {
		.start_addr = SNIP_PATCH_ADDR,
		.until_addr = SNIP_PATCH_ADDR + 4,
		.stop_on_ret = false,
		.stop_on_call = false,
	};
	// Unnamed call target
	res = rz_core_il_run_snippet(core, &call_opts);
	mu_assert_notnull(res, "run unnamed call");
	mu_assert_eq(rz_pvector_len(res->calls_hit), 1, "1 unnamed call");
	call = rz_pvector_at(res->calls_hit, 0);
	mu_assert_null(call->name, "unnamed call has NULL name");
	rz_core_il_snippet_result_free(res);

	// Flagged (non-function) call target
	rz_flag_set(core->flags, "custom.target", SNIP_PATCH_ADDR + 8, 4);
	res = rz_core_il_run_snippet(core, &call_opts);
	mu_assert_notnull(res, "run flagged call");
	mu_assert_eq(rz_pvector_len(res->calls_hit), 1, "1 flagged call");
	call = rz_pvector_at(res->calls_hit, 0);
	mu_assert_streq(call->name, "custom.target", "flag name resolved");
	rz_core_il_snippet_result_free(res);

	// 8. Unmapped PC -> fault
	RzCoreILSnippetOptions fault_opts = {
		.start_addr = SNIP_UNMAPPED_PC,
		.until_addr = UT64_MAX,
	};
	res = rz_core_il_run_snippet(core, &fault_opts);
	mu_assert_notnull(res, "run unmapped pc");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_FAULT, "stop on unmapped fault");
	mu_assert_eq(res->steps, 0, "zero steps on unmapped fault");
	rz_core_il_snippet_result_free(res);

	// 8. Interrupted via core->intr
	rz_interrupt_set_breaked(core->intr, true);
	res = rz_core_il_run_snippet(core, NULL);
	rz_interrupt_set_breaked(core->intr, false);
	mu_assert_notnull(res, "run interrupted");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_INTERRUPTED, "stop on interrupted");
	mu_assert_eq(res->steps, 0, "zero steps on interrupted");
	rz_core_il_snippet_result_free(res);

	// Already-halted VM must immediately stop with fault and 0 steps
	iso_vm->vm->halt = true;
	vm_opts.start_addr = f->addr;
	vm_opts.until_addr = UT64_MAX;
	vm_opts.stop_on_ret = false;
	vm_opts.stop_on_call = false;
	vm_opts.rollback = false;
	res = rz_core_il_run_snippet(core, &vm_opts);
	mu_assert_notnull(res, "run already-halted vm");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_FAULT, "halted vm stops with fault");
	mu_assert_eq(res->steps, 0, "halted vm executes 0 steps");
	rz_core_il_snippet_result_free(res);
	iso_vm->vm->halt = false;

	// Caller-provided RzAnalysisILVM with NULL inner vm must return NULL cleanly
	RzAnalysisILVM empty_vm = { 0 };
	RzCoreILSnippetOptions bad_vm_opts = { .vm = &empty_vm };
	mu_assert_null(rz_core_il_run_snippet(core, &bad_vm_opts), "NULL inner vm returns NULL");

	// Unresolved UCALL (blr x8) with stop_on_call records to == UT64_MAX
	const ut8 blr_x8[4] = { 0x00, 0x01, 0x3f, 0xd6 };
	mu_assert_true(rz_io_write_at(core->io, SNIP_PATCH_ADDR, blr_x8, sizeof(blr_x8)), "write blr x8");
	RzCoreILSnippetOptions ucall_opts = {
		.start_addr = SNIP_PATCH_ADDR,
		.until_addr = UT64_MAX,
		.stop_on_ret = false,
		.stop_on_call = true,
	};
	res = rz_core_il_run_snippet(core, &ucall_opts);
	mu_assert_notnull(res, "run unresolved ucall");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_CALL, "stop on unresolved ucall");
	mu_assert_eq(res->steps, 0, "pre-exec stop executes 0 steps");
	mu_assert_eq(rz_pvector_len(res->calls_hit), 1, "1 unresolved call recorded");
	call = rz_pvector_at(res->calls_hit, 0);
	mu_assert_eq(call->from, SNIP_PATCH_ADDR, "ucall from addr");
	mu_assert_eq(call->to, UT64_MAX, "ucall target is UT64_MAX");
	mu_assert_null(call->name, "ucall name is NULL");
	rz_core_il_snippet_result_free(res);

	rz_analysis_il_vm_free(iso_vm);

	// 9. Runtime VM halt exception (div0 on ppc64) -> fault, plus unsupported arch -> NULL
	RzCore *ppc_core = rz_core_new();
	mu_assert_notnull(ppc_core, "init ppc core");
	mu_assert_notnull(rz_core_file_open(ppc_core, "hex://38600004388000007ca32392", RZ_PERM_RWX, 0), "open ppc hex");
	rz_core_bin_load(ppc_core, NULL, 0);
	rz_config_set_string(ppc_core->config, "asm.arch", "ppc");
	rz_config_set_integer(ppc_core->config, "asm.bits", 64);
	rz_config_set_bool(ppc_core->config, "cfg.bigendian", true);
	rz_config_set_string(ppc_core->config, "rzil.step.events.halt_on_exc", "div0");
	res = rz_core_il_run_snippet(ppc_core, NULL);
	mu_assert_notnull(res, "run ppc div0");
	mu_assert_eq(res->stop_reason, RZ_CORE_IL_SNIPPET_STOP_FAULT, "div0 halts as fault");
	mu_assert_eq(res->steps, 2, "two steps before div0 fault");
	rz_core_il_snippet_result_free(res);

	rz_config_set_string(ppc_core->config, "asm.arch", "null");
	mu_assert_null(rz_core_il_run_snippet(ppc_core, NULL), "unsupported arch returns NULL");

	rz_core_free(ppc_core);
	rz_core_free(core);
#undef SNIP_STACK_BASE
#undef SNIP_STACK_TOP
#undef SNIP_STACK_SP_2
#undef SNIP_STACK_ARG
#undef SNIP_KEY_ADDR
#undef SNIP_PATCH_ADDR
#undef SNIP_UNMAPPED_PC
#undef SNIP_CALL_START
#undef SNIP_CALL_INSN
#undef SNIP_CALL_AFTER
#undef SNIP_RET_ADDR
#undef SNIP_SECKRIT_SIZE
#undef SNIP_MAX_STEPS_3
	mu_end;
}

bool all_tests() {
	mu_run_test(test_analysis_il_vm_step);
	mu_run_test(test_analysis_il);
	mu_run_test(test_analysis_il_vm_isolated);
	mu_run_test(test_analysis_il_vm_std_unbound_high_addr);
	mu_run_test(test_analysis_il_vm_snapshot_and_dirty);
	mu_run_test(test_core_il_run_snippet);
	return tests_passed != tests_run;
}

mu_main(all_tests)
