// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>

#define STRUCT_INFER_MAX_ALIASES     32
#define STRUCT_INFER_MAX_BLOCK_INSNS 4096
#define STRUCT_INFER_MAX_BLOCK_BYTES (256U * 1024U)
#define STRUCT_INFER_STACK_BUF_SIZE  4096U
#define STRUCT_INFER_MAX_OFFSET      0x100000
#define STRUCT_INFER_MAX_FIELDS      512
#define STRUCT_INFER_MAX_CALL_DEPTH  3
#define STRUCT_INFER_MAX_CALLEES     16
#define STRUCT_INFER_MAX_WIDTH       8
#define STRUCT_INFER_BITS_PER_BYTE   8

typedef struct reg_ptr_alias_t {
	int type;
	int offset;
	int size;
	st64 delta;
	const char *name;
} RegPtrAlias;

typedef struct struct_infer_ctx_t {
	RzCore *core;
	RzReg *reg;
	RzPVector /*<RzCoreInferredField *>*/ *fields;
	HtUP *field_map;
	RzPVector /*<RzAnalysisFunction *>*/ *propagated_fcns;
	RzSetU *visited_fcns;
} StructInferCtx;

/**
 * \brief Free an RzCoreInferredField.
 */
RZ_API void rz_core_inferred_field_free(RZ_NULLABLE RzCoreInferredField *field) {
	if (!field) {
		return;
	}
	free(field->name);
	free(field->type_name);
	free(field);
}

/**
 * \brief Free an RzCoreInferredStruct.
 */
RZ_API void rz_core_inferred_struct_free(RZ_NULLABLE RzCoreInferredStruct *st) {
	if (!st) {
		return;
	}
	free(st->name);
	free(st->reg_name);
	rz_pvector_free(st->fields);
	rz_pvector_free(st->propagated_fcns);
	free(st);
}

static const char *width_to_type_name(ut32 width) {
	switch (width) {
	case 1:
		return "uint8_t";
	case 2:
		return "uint16_t";
	case 4:
		return "uint32_t";
	case 8:
		return "uint64_t";
	default:
		return "uint32_t";
	}
}

static bool reg_range_overlaps(int off_a, int sz_a, int off_b, int sz_b) {
	return off_a < (off_b + sz_b) && off_b < (off_a + sz_a);
}

static void alias_clear(RegPtrAlias *aliases, size_t *count, const RzRegItem *reg) {
	if (!reg) {
		return;
	}
	size_t out = 0;
	for (size_t i = 0; i < *count; i++) {
		if (aliases[i].type == reg->type &&
			reg_range_overlaps(aliases[i].offset, aliases[i].size, reg->offset, reg->size)) {
			continue;
		}
		if (out != i) {
			aliases[out] = aliases[i];
		}
		out++;
	}
	*count = out;
}

static void alias_set(RegPtrAlias *aliases, size_t *count, const RzRegItem *reg, st64 delta) {
	if (!reg || reg->size <= 0) {
		return;
	}
	alias_clear(aliases, count, reg);
	if (*count >= STRUCT_INFER_MAX_ALIASES) {
		return;
	}
	aliases[(*count)++] = (RegPtrAlias){
		.type = reg->type,
		.offset = reg->offset,
		.size = reg->size,
		.delta = delta,
		.name = reg->name,
	};
}

static bool alias_get(const RegPtrAlias *aliases, size_t count, const RzRegItem *reg, st64 *out_delta) {
	if (!reg) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		if (aliases[i].type == reg->type && aliases[i].offset == reg->offset) {
			*out_delta = aliases[i].delta;
			return true;
		}
	}
	return false;
}

static ut32 resolve_access_width(const StructInferCtx *ctx, const RzAnalysisOp *op, const RzAnalysisValue *mem, const RzAnalysisValue *peer) {
	if (mem && mem->memref > 0 && mem->memref <= STRUCT_INFER_MAX_WIDTH) {
		return (ut32)mem->memref;
	}
	if (peer && peer->type == RZ_ANALYSIS_VAL_REG && peer->reg && peer->reg->size > 0) {
		ut32 reg_bytes = (ut32)(peer->reg->size / STRUCT_INFER_BITS_PER_BYTE);
		if (reg_bytes > 0 && reg_bytes <= STRUCT_INFER_MAX_WIDTH) {
			return reg_bytes;
		}
	}
	if (op->refptr > 0 && op->refptr <= STRUCT_INFER_MAX_WIDTH) {
		return (ut32)op->refptr;
	}
	return (ut32)(rz_analysis_get_bits(ctx->core->analysis) / STRUCT_INFER_BITS_PER_BYTE);
}

static void alias_clear_by_name(const StructInferCtx *ctx, RegPtrAlias *aliases, size_t *count, RZ_NULLABLE const char *name) {
	if (RZ_STR_ISEMPTY(name) || rz_str_startswith(name, "stack")) {
		return;
	}
	const RzRegItem *item = rz_reg_get(ctx->reg, name, RZ_REG_TYPE_ANY);
	if (item) {
		alias_clear(aliases, count, item);
	}
}

static void alias_clear_volatile_on_call(const StructInferCtx *ctx, const RzAnalysisFunction *fcn, RegPtrAlias *aliases, size_t *count) {
	if (!*count) {
		return;
	}
	RzAnalysis *analysis = ctx->core->analysis;
	const char *cc = (fcn && RZ_STR_ISNOTEMPTY(fcn->cc)) ? fcn->cc : rz_analysis_cc_default(analysis);
	bool cleared_any_abi = false;
	if (RZ_STR_ISNOTEMPTY(cc)) {
		const char *ret_reg = rz_analysis_cc_ret(analysis, cc);
		if (RZ_STR_ISNOTEMPTY(ret_reg)) {
			alias_clear_by_name(ctx, aliases, count, ret_reg);
			cleared_any_abi = true;
		}
		int max_arg = rz_analysis_cc_max_arg(analysis, cc);
		if (max_arg > 16) {
			max_arg = 16;
		}
		for (int i = 0; i < max_arg; i++) {
			const char *arg_reg = rz_analysis_cc_arg(analysis, cc, i);
			if (RZ_STR_ISNOTEMPTY(arg_reg)) {
				alias_clear_by_name(ctx, aliases, count, arg_reg);
				cleared_any_abi = true;
			}
		}
	}

	const char *arch = rz_config_get(ctx->core->config, "asm.arch");
	const char *os = rz_config_get(ctx->core->config, "asm.os");
	const int bits = rz_analysis_get_bits(analysis);

	if (RZ_STR_EQ(arch, "x86")) {
		if (bits == 64) {
			static const char *const x64_vol[] = { "rax", "rcx", "rdx", "r8", "r9", "r10", "r11" };
			for (size_t i = 0; i < RZ_ARRAY_SIZE(x64_vol); i++) {
				alias_clear_by_name(ctx, aliases, count, x64_vol[i]);
			}
			const bool is_win64 = (cc && rz_str_casecmp(cc, "ms") == 0) ||
				(os && rz_str_casecmp(os, "windows") == 0);
			if (!is_win64) {
				alias_clear_by_name(ctx, aliases, count, "rdi");
				alias_clear_by_name(ctx, aliases, count, "rsi");
			}
		} else {
			static const char *const x32_vol[] = { "eax", "ecx", "edx" };
			for (size_t i = 0; i < RZ_ARRAY_SIZE(x32_vol); i++) {
				alias_clear_by_name(ctx, aliases, count, x32_vol[i]);
			}
		}
		return;
	}
	if (RZ_STR_EQ(arch, "arm")) {
		if (bits == 64) {
			static const char *const arm64_vol[] = {
				"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8",
				"x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x30"
			};
			for (size_t i = 0; i < RZ_ARRAY_SIZE(arm64_vol); i++) {
				alias_clear_by_name(ctx, aliases, count, arm64_vol[i]);
			}
		} else {
			static const char *const arm32_vol[] = { "r0", "r1", "r2", "r3", "r12", "lr" };
			for (size_t i = 0; i < RZ_ARRAY_SIZE(arm32_vol); i++) {
				alias_clear_by_name(ctx, aliases, count, arm32_vol[i]);
			}
		}
		return;
	}
	if (RZ_STR_EQ(arch, "riscv")) {
		static const char *const rv_vol[] = {
			"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
			"t0", "t1", "t2", "t3", "t4", "t5", "t6", "ra"
		};
		for (size_t i = 0; i < RZ_ARRAY_SIZE(rv_vol); i++) {
			alias_clear_by_name(ctx, aliases, count, rv_vol[i]);
		}
		return;
	}
	if (!cleared_any_abi) {
		*count = 0;
	}
}

static bool apply_signed_imm_delta(st64 base_delta, ut64 imm, bool is_sub, st64 *out_delta) {
	st64 next = 0;
	if (imm <= STRUCT_INFER_MAX_OFFSET) {
		st64 d = (st64)imm;
		if (is_sub) {
			if (ST64_SUB_OVFCHK(base_delta, d)) {
				return false;
			}
			next = base_delta - d;
		} else {
			if (ST64_ADD_OVFCHK(base_delta, d)) {
				return false;
			}
			next = base_delta + d;
		}
	} else {
		ut64 neg_mag = (ut64)0 - imm;
		if (neg_mag > STRUCT_INFER_MAX_OFFSET) {
			return false;
		}
		st64 mag = (st64)neg_mag;
		if (is_sub) {
			if (ST64_ADD_OVFCHK(base_delta, mag)) {
				return false;
			}
			next = base_delta + mag;
		} else {
			if (ST64_SUB_OVFCHK(base_delta, mag)) {
				return false;
			}
			next = base_delta - mag;
		}
	}
	if (next < -(st64)STRUCT_INFER_MAX_OFFSET || next > (st64)STRUCT_INFER_MAX_OFFSET) {
		return false;
	}
	*out_delta = next;
	return true;
}

static void record_field_access(StructInferCtx *ctx, ut64 offset, ut32 width, bool is_write) {
	if (offset > STRUCT_INFER_MAX_OFFSET || (width != 1 && width != 2 && width != 4 && width != 8)) {
		return;
	}
	RzCoreInferredField *existing = ctx->field_map ? ht_up_find(ctx->field_map, offset, NULL) : NULL;
	if (existing) {
		if (width > existing->size) {
			char *new_type = rz_str_dup(width_to_type_name(width));
			if (new_type) {
				existing->size = width;
				free(existing->type_name);
				existing->type_name = new_type;
			}
		}
		if (is_write) {
			existing->writes++;
		} else {
			existing->reads++;
		}
		return;
	}
	if (rz_pvector_len(ctx->fields) >= STRUCT_INFER_MAX_FIELDS) {
		return;
	}
	RzCoreInferredField *f = RZ_NEW0(RzCoreInferredField);
	if (!f) {
		return;
	}
	f->offset = offset;
	f->size = width;
	f->reads = is_write ? 0 : 1;
	f->writes = is_write ? 1 : 0;
	f->name = rz_str_newf("field_0x%" PFMT64x, offset);
	f->type_name = rz_str_dup(width_to_type_name(width));
	if (!f->name || !f->type_name || !rz_pvector_push(ctx->fields, f)) {
		rz_core_inferred_field_free(f);
		return;
	}
	if (ctx->field_map) {
		ht_up_update(ctx->field_map, offset, f);
	}
}

static void check_mem_operand(StructInferCtx *ctx, const RegPtrAlias *aliases, size_t alias_count, const RzAnalysisOp *op, const RzAnalysisValue *mem, const RzAnalysisValue *peer, bool is_write) {
	if (!mem || mem->type != RZ_ANALYSIS_VAL_MEM || !mem->reg || mem->regdelta) {
		return;
	}
	st64 alias_delta = 0;
	if (!alias_get(aliases, alias_count, mem->reg, &alias_delta)) {
		return;
	}
	if (ST64_ADD_OVFCHK(alias_delta, mem->delta)) {
		return;
	}
	st64 eff_off = alias_delta + mem->delta;
	if (eff_off < 0 || (ut64)eff_off > STRUCT_INFER_MAX_OFFSET) {
		return;
	}
	ut32 width = resolve_access_width(ctx, op, mem, peer);
	record_field_access(ctx, (ut64)eff_off, width, is_write);
}

static void scan_function_accesses(StructInferCtx *ctx, RzAnalysisFunction *fcn, const RzRegItem *base_reg, ut32 depth) {
	if (!fcn || !base_reg || rz_pvector_empty(fcn->bbs) || rz_interrupt_is_breaked(ctx->core->intr)) {
		return;
	}
	if (rz_set_u_contains(ctx->visited_fcns, fcn->addr) || rz_set_u_size(ctx->visited_fcns) >= STRUCT_INFER_MAX_CALLEES) {
		return;
	}
	rz_set_u_add(ctx->visited_fcns, fcn->addr);
	rz_pvector_push(ctx->propagated_fcns, fcn);

	void **bit;
	rz_pvector_foreach (fcn->bbs, bit) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		RzAnalysisBlock *bb = (RzAnalysisBlock *)*bit;
		if (!bb || !bb->size) {
			continue;
		}
		ut64 read_sz = RZ_MIN(bb->size, (ut64)STRUCT_INFER_MAX_BLOCK_BYTES);
		if (UT64_ADD_OVFCHK(bb->addr, read_sz)) {
			read_sz = UT64_MAX - bb->addr;
		}
		if (!read_sz) {
			continue;
		}

		ut8 stack_buf[STRUCT_INFER_STACK_BUF_SIZE];
		ut8 *heap_buf = NULL;
		ut8 *buf = stack_buf;
		if (read_sz <= sizeof(stack_buf)) {
			memset(stack_buf, 0, (size_t)read_sz);
		} else {
			heap_buf = calloc(1, (size_t)read_sz);
			if (!heap_buf) {
				continue;
			}
			buf = heap_buf;
		}

		int nr = rz_io_nread_at(ctx->core->io, bb->addr, buf, (size_t)read_sz);
		if (nr <= 0) {
			free(heap_buf);
			continue;
		}
		const size_t buf_len = RZ_MIN((size_t)nr, (size_t)read_sz);

		RegPtrAlias aliases[STRUCT_INFER_MAX_ALIASES];
		size_t alias_count = 0;
		alias_set(aliases, &alias_count, base_reg, 0);

		size_t off = 0;
		for (ut32 i = 0; i < STRUCT_INFER_MAX_BLOCK_INSNS && off < buf_len; i++) {
			if ((i & 0x3fU) == 0 && rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			ut64 addr = bb->addr + (ut64)off;
			RzAnalysisOp op = { 0 };
			rz_analysis_op_init(&op);
			int sz = rz_analysis_op(ctx->core->analysis, &op, addr, buf + off, (ut64)(buf_len - off),
				RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			if (sz < 1 || op.size < 1 || (size_t)op.size > buf_len - off) {
				rz_analysis_op_fini(&op);
				break;
			}
			const ut32 op_type = op.type & RZ_ANALYSIS_OP_TYPE_MASK;

			// Record direct memory reads/writes (skip LEA address computations)
			if (op_type != RZ_ANALYSIS_OP_TYPE_LEA) {
				check_mem_operand(ctx, aliases, alias_count, &op, op.dst, op.src[0], true);
				for (size_t s = 0; s < 3; s++) {
					check_mem_operand(ctx, aliases, alias_count, &op, op.src[s], op.dst, false);
				}
			}

			// Inter-procedural propagation across direct calls when base_reg still aliases offset 0,
			// followed by volatile register invalidation on any call instruction
			if (rz_analysis_op_is_call(&op)) {
				if (op_type == RZ_ANALYSIS_OP_TYPE_CALL && op.jump != UT64_MAX && depth < STRUCT_INFER_MAX_CALL_DEPTH) {
					st64 call_delta = 0;
					if (alias_get(aliases, alias_count, base_reg, &call_delta) && call_delta == 0) {
						RzAnalysisFunction *callee = rz_analysis_get_function_at(ctx->core->analysis, op.jump);
						if (callee) {
							scan_function_accesses(ctx, callee, base_reg, depth + 1);
						}
					}
				}
				alias_clear_volatile_on_call(ctx, fcn, aliases, &alias_count);
				const size_t step = (size_t)op.size;
				rz_analysis_op_fini(&op);
				off += step;
				continue;
			}

			// Update register alias tracking
			if (op.dst && op.dst->type == RZ_ANALYSIS_VAL_REG && op.dst->reg) {
				const RzAnalysisValue *src0 = op.src[0];
				const RzAnalysisValue *src1 = op.src[1];
				const bool is_three_op = src1 && src1->type != RZ_ANALYSIS_VAL_UNK;
				st64 src_delta = 0;
				if (op_type == RZ_ANALYSIS_OP_TYPE_MOV && src0 && src0->type == RZ_ANALYSIS_VAL_REG &&
					alias_get(aliases, alias_count, src0->reg, &src_delta)) {
					alias_set(aliases, &alias_count, op.dst->reg, src_delta);
				} else if (op_type == RZ_ANALYSIS_OP_TYPE_LEA && src0 && src0->type == RZ_ANALYSIS_VAL_MEM &&
					src0->reg && !src0->regdelta && alias_get(aliases, alias_count, src0->reg, &src_delta) &&
					!ST64_ADD_OVFCHK(src_delta, src0->delta)) {
					st64 next_delta = src_delta + src0->delta;
					if (next_delta >= -(st64)STRUCT_INFER_MAX_OFFSET && next_delta <= (st64)STRUCT_INFER_MAX_OFFSET) {
						alias_set(aliases, &alias_count, op.dst->reg, next_delta);
					} else {
						alias_clear(aliases, &alias_count, op.dst->reg);
					}
				} else if (op_type == RZ_ANALYSIS_OP_TYPE_ADD || op_type == RZ_ANALYSIS_OP_TYPE_SUB) {
					const RzAnalysisValue *lhs = is_three_op ? src0 : op.dst;
					const RzAnalysisValue *rhs = is_three_op ? src1 : src0;
					st64 next_delta = 0;
					if (lhs && lhs->type == RZ_ANALYSIS_VAL_REG && rhs && rhs->type == RZ_ANALYSIS_VAL_IMM &&
						alias_get(aliases, alias_count, lhs->reg, &src_delta) &&
						apply_signed_imm_delta(src_delta, rhs->imm, op_type == RZ_ANALYSIS_OP_TYPE_SUB, &next_delta)) {
						alias_set(aliases, &alias_count, op.dst->reg, next_delta);
					} else {
						alias_clear(aliases, &alias_count, op.dst->reg);
					}
				} else {
					alias_clear(aliases, &alias_count, op.dst->reg);
				}
			}

			const size_t step = (size_t)op.size;
			rz_analysis_op_fini(&op);
			off += step;
		}
		free(heap_buf);
	}
}

static int cmp_inferred_field(const void *a, const void *b, void *user) {
	const RzCoreInferredField *fa = (const RzCoreInferredField *)a;
	const RzCoreInferredField *fb = (const RzCoreInferredField *)b;
	if (fa->offset < fb->offset) {
		return -1;
	}
	if (fa->offset > fb->offset) {
		return 1;
	}
	return 0;
}

static RzType *make_member_type(const RzTypeDB *typedb, const char *type_name) {
	RzType *mtype = rz_type_identifier_of_base_type_str(typedb, type_name);
	if (mtype) {
		return mtype;
	}
	RzType *fallback = RZ_NEW0(RzType);
	if (!fallback) {
		return NULL;
	}
	fallback->kind = RZ_TYPE_KIND_IDENTIFIER;
	fallback->identifier.kind = RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED;
	fallback->identifier.name = rz_str_dup(type_name);
	if (!fallback->identifier.name) {
		free(fallback);
		return NULL;
	}
	return fallback;
}

static bool save_and_apply_struct_type(RzCore *core, RzCoreInferredStruct *st, const RzRegItem *base_reg) {
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	if (!typedb || rz_pvector_empty(st->fields)) {
		return false;
	}
	RzBaseType *btype = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	if (!btype) {
		return false;
	}
	btype->name = rz_str_dup(st->name);
	if (!btype->name) {
		rz_type_base_type_free(btype);
		return false;
	}
	btype->size = st->total_size * STRUCT_INFER_BITS_PER_BYTE;

	void **it;
	rz_pvector_foreach (st->fields, it) {
		const RzCoreInferredField *f = (const RzCoreInferredField *)*it;
		RzType *mtype = make_member_type(typedb, f->type_name);
		if (!mtype) {
			continue;
		}
		RzTypeStructMember member = {
			.name = rz_str_dup(f->name),
			.type = mtype,
			.offset = (size_t)f->offset,
			.size = 0,
		};
		if (!member.name || !rz_vector_push(&btype->struct_data.members, &member)) {
			free(member.name);
			rz_type_free(mtype);
		}
	}

	if (!rz_type_db_update_base_type(typedb, btype)) {
		return false;
	}
	st->saved = true;

	const RzBaseType *saved_bt = rz_type_db_get_struct(typedb, st->name);
	if (!saved_bt) {
		return true;
	}

	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_pvector_foreach (st->propagated_fcns, it) {
		RzAnalysisFunction *fcn = (RzAnalysisFunction *)*it;
		void **vit;
		rz_pvector_foreach (&fcn->vars, vit) {
			RzAnalysisVar *var = (RzAnalysisVar *)*vit;
			if (var->storage.type != RZ_ANALYSIS_VAR_STORAGE_REG || !var->storage.reg) {
				continue;
			}
			const RzRegItem *vreg = rz_reg_get(reg, var->storage.reg, RZ_REG_TYPE_ANY);
			if (!vreg || vreg->type != base_reg->type || vreg->offset != base_reg->offset) {
				continue;
			}
			RzType *id_type = rz_type_identifier_of_base_type(typedb, saved_bt, false);
			if (!id_type) {
				continue;
			}
			RzType *ptr_type = rz_type_pointer_of_type(typedb, id_type, false);
			if (!ptr_type) {
				rz_type_free(id_type);
				continue;
			}
			rz_analysis_var_set_type(var, ptr_type, false);
		}
	}
	return true;
}

/**
 * \brief Synthesize a struct layout from `[reg + off]` memory accesses in \p fcn and callees.
 *
 * Tracks register aliases (copies, `LEA`, and constant `ADD`/`SUB`) within each
 * basic block, collects field offsets and widths across \p fcn and direct callees
 * receiving the same pointer register, and optionally registers the struct in
 * `RzTypeDB` and propagates `struct <name> *` to matching register arguments.
 *
 * \param core The RzCore instance.
 * \param fcn Entry function to inspect.
 * \param reg_name Pointer register name (e.g. `rdi`, `rcx`, `x0`).
 * \param struct_name Optional struct name (defaults to `struct_<fcn_addr>`).
 * \param apply_types If true, save the struct in `RzTypeDB` and apply its pointer type to matching register vars.
 * \return Owned RzCoreInferredStruct, or NULL on error.
 */
RZ_API RZ_OWN RzCoreInferredStruct *rz_core_analysis_infer_struct(RZ_NONNULL RzCore *core, RZ_NONNULL RzAnalysisFunction *fcn, RZ_NONNULL const char *reg_name, RZ_NULLABLE const char *struct_name, bool apply_types) {
	rz_return_val_if_fail(core && core->analysis && fcn && RZ_STR_ISNOTEMPTY(reg_name), NULL);

	RzReg *reg = rz_analysis_get_reg(core->analysis);
	const RzRegItem *base_reg = reg ? rz_reg_get(reg, reg_name, RZ_REG_TYPE_ANY) : NULL;
	if (!base_reg) {
		RZ_LOG_ERROR("core: unknown register '%s'\n", reg_name);
		return NULL;
	}

	RzCoreInferredStruct *st = RZ_NEW0(RzCoreInferredStruct);
	if (!st) {
		return NULL;
	}
	st->name = RZ_STR_ISNOTEMPTY(struct_name)
		? rz_str_dup(struct_name)
		: rz_str_newf("struct_0x%" PFMT64x, fcn->addr);
	st->reg_name = rz_str_dup(reg_name);
	st->fields = rz_pvector_new((RzPVectorFree)rz_core_inferred_field_free);
	st->propagated_fcns = rz_pvector_new(NULL);
	RzSetU *visited = rz_set_u_new();
	HtUP *field_map = ht_up_new(NULL, NULL);
	if (!st->name || !st->reg_name || !st->fields || !st->propagated_fcns || !visited || !field_map) {
		ht_up_free(field_map);
		rz_set_u_free(visited);
		rz_core_inferred_struct_free(st);
		return NULL;
	}

	StructInferCtx ctx = {
		.core = core,
		.reg = reg,
		.fields = st->fields,
		.field_map = field_map,
		.propagated_fcns = st->propagated_fcns,
		.visited_fcns = visited,
	};
	rz_interrupt_break_push(core->intr, NULL, NULL);
	scan_function_accesses(&ctx, fcn, base_reg, 0);
	rz_interrupt_break_pop(core->intr);
	ht_up_free(field_map);
	rz_set_u_free(visited);

	rz_pvector_sort(st->fields, cmp_inferred_field, NULL);
	if (!rz_pvector_empty(st->fields)) {
		const RzCoreInferredField *last = rz_pvector_tail(st->fields);
		st->total_size = last->offset + last->size;
		if (apply_types) {
			save_and_apply_struct_type(core, st, base_reg);
		}
	}
	return st;
}

/**
 * \brief Infer and print a struct from `[reg + off]` accesses in standard C, table, or JSON mode.
 *
 * \param core The RzCore instance.
 * \param fcn Function to inspect.
 * \param reg_name Pointer register name.
 * \param struct_name Optional struct name.
 * \param apply_types If true, register the struct in `RzTypeDB` and propagate types.
 * \param state Output formatting state.
 * \return true on success, false on error.
 */
RZ_API bool rz_core_analysis_infer_struct_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzAnalysisFunction *fcn, RZ_NONNULL const char *reg_name, RZ_NULLABLE const char *struct_name, bool apply_types, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && fcn && RZ_STR_ISNOTEMPTY(reg_name) && state, false);

	RzCoreInferredStruct *st = rz_core_analysis_infer_struct(core, fcn, reg_name, struct_name, apply_types);
	if (!st) {
		return false;
	}

	void **it;
	switch (state->mode) {
	case RZ_OUTPUT_MODE_JSON: {
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_ks(pj, "name", st->name);
		pj_ks(pj, "reg", st->reg_name);
		pj_kn(pj, "size", st->total_size);
		pj_kb(pj, "saved", st->saved);
		pj_k(pj, "fields");
		pj_a(pj);
		rz_pvector_foreach (st->fields, it) {
			const RzCoreInferredField *f = (const RzCoreInferredField *)*it;
			pj_o(pj);
			pj_ks(pj, "name", f->name);
			pj_kn(pj, "offset", f->offset);
			pj_kn(pj, "size", f->size);
			pj_ks(pj, "type", f->type_name);
			pj_kn(pj, "reads", f->reads);
			pj_kn(pj, "writes", f->writes);
			pj_end(pj);
		}
		pj_end(pj);
		pj_end(pj);
		break;
	}
	case RZ_OUTPUT_MODE_TABLE:
		rz_cmd_state_output_set_columnsf(state, "Xsdssd", "offset", "name", "size", "type", "reads", "writes");
		rz_pvector_foreach (st->fields, it) {
			const RzCoreInferredField *f = (const RzCoreInferredField *)*it;
			rz_table_add_rowf(state->d.t, "Xsdssd",
				f->offset, f->name, (int)f->size, f->type_name,
				f->reads ? "r" : "-", (int)f->writes);
		}
		break;
	case RZ_OUTPUT_MODE_STANDARD:
		rz_cons_printf(core->cons, "struct %s { // size: 0x%" PFMT64x "\n", st->name, st->total_size);
		rz_pvector_foreach (st->fields, it) {
			const RzCoreInferredField *f = (const RzCoreInferredField *)*it;
			rz_cons_printf(core->cons, "\t%s %s; // +0x%" PFMT64x " (r:%u w:%u)\n",
				f->type_name, f->name, f->offset, f->reads, f->writes);
		}
		rz_cons_print(core->cons, "};\n");
		break;
	default:
		rz_warn_if_reached();
		break;
	}

	rz_core_inferred_struct_free(st);
	return true;
}
