// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>

#define STRUCT_INFER_MAX_ALIASES     32
#define STRUCT_INFER_MAX_BLOCK_INSNS 4096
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

static void record_field_access(StructInferCtx *ctx, ut64 offset, ut32 width, bool is_write) {
	if (offset > STRUCT_INFER_MAX_OFFSET || (width != 1 && width != 2 && width != 4 && width != 8)) {
		return;
	}
	void **it;
	rz_pvector_foreach (ctx->fields, it) {
		RzCoreInferredField *f = (RzCoreInferredField *)*it;
		if (f->offset == offset) {
			if (width > f->size) {
				f->size = width;
				free(f->type_name);
				f->type_name = rz_str_dup(width_to_type_name(width));
			}
			if (is_write) {
				f->writes++;
			} else {
				f->reads++;
			}
			return;
		}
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
	rz_pvector_push(ctx->fields, f);
}

static void check_mem_operand(StructInferCtx *ctx, const RegPtrAlias *aliases, size_t alias_count, const RzAnalysisOp *op, const RzAnalysisValue *mem, const RzAnalysisValue *peer, bool is_write) {
	if (!mem || mem->type != RZ_ANALYSIS_VAL_MEM || !mem->reg || mem->regdelta) {
		return;
	}
	st64 alias_delta = 0;
	if (!alias_get(aliases, alias_count, mem->reg, &alias_delta)) {
		return;
	}
	st64 eff_off = alias_delta + mem->delta;
	if (eff_off < 0) {
		return;
	}
	ut32 width = resolve_access_width(ctx, op, mem, peer);
	record_field_access(ctx, (ut64)eff_off, width, is_write);
}

static void scan_function_accesses(StructInferCtx *ctx, RzAnalysisFunction *fcn, const RzRegItem *base_reg, ut32 depth) {
	if (!fcn || !base_reg || rz_pvector_empty(fcn->bbs)) {
		return;
	}
	if (rz_set_u_contains(ctx->visited_fcns, fcn->addr) || rz_set_u_size(ctx->visited_fcns) >= STRUCT_INFER_MAX_CALLEES) {
		return;
	}
	rz_set_u_add(ctx->visited_fcns, fcn->addr);
	rz_pvector_push(ctx->propagated_fcns, fcn);

	void **bit;
	rz_pvector_foreach (fcn->bbs, bit) {
		RzAnalysisBlock *bb = (RzAnalysisBlock *)*bit;
		if (!bb || !bb->size) {
			continue;
		}
		RegPtrAlias aliases[STRUCT_INFER_MAX_ALIASES];
		size_t alias_count = 0;
		alias_set(aliases, &alias_count, base_reg, 0);

		ut64 addr = bb->addr;
		const ut64 end = bb->addr + bb->size;
		for (ut32 i = 0; i < STRUCT_INFER_MAX_BLOCK_INSNS && addr < end; i++) {
			RzAnalysisOp *op = rz_core_op_analysis(ctx->core, addr, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			if (!op || op->size < 1) {
				rz_analysis_op_free(op);
				break;
			}
			const ut32 op_type = op->type & RZ_ANALYSIS_OP_TYPE_MASK;

			// Record direct memory reads/writes (skip LEA address computations)
			if (op_type != RZ_ANALYSIS_OP_TYPE_LEA) {
				check_mem_operand(ctx, aliases, alias_count, op, op->dst, op->src[0], true);
				for (size_t s = 0; s < 3; s++) {
					check_mem_operand(ctx, aliases, alias_count, op, op->src[s], op->dst, false);
				}
			}

			// Inter-procedural propagation across direct calls when base_reg still aliases offset 0
			if (op_type == RZ_ANALYSIS_OP_TYPE_CALL && op->jump != UT64_MAX && depth < STRUCT_INFER_MAX_CALL_DEPTH) {
				st64 call_delta = 0;
				if (alias_get(aliases, alias_count, base_reg, &call_delta) && call_delta == 0) {
					RzAnalysisFunction *callee = rz_analysis_get_function_at(ctx->core->analysis, op->jump);
					if (callee) {
						scan_function_accesses(ctx, callee, base_reg, depth + 1);
					}
				}
			}

			// Update register alias tracking
			if (op->dst && op->dst->type == RZ_ANALYSIS_VAL_REG && op->dst->reg) {
				const RzAnalysisValue *src0 = op->src[0];
				st64 src_delta = 0;
				if (op_type == RZ_ANALYSIS_OP_TYPE_MOV && src0 && src0->type == RZ_ANALYSIS_VAL_REG &&
					alias_get(aliases, alias_count, src0->reg, &src_delta)) {
					alias_set(aliases, &alias_count, op->dst->reg, src_delta);
				} else if (op_type == RZ_ANALYSIS_OP_TYPE_LEA && src0 && src0->type == RZ_ANALYSIS_VAL_MEM &&
					src0->reg && !src0->regdelta && alias_get(aliases, alias_count, src0->reg, &src_delta)) {
					alias_set(aliases, &alias_count, op->dst->reg, src_delta + src0->delta);
				} else if ((op_type == RZ_ANALYSIS_OP_TYPE_ADD || op_type == RZ_ANALYSIS_OP_TYPE_SUB) &&
					src0 && src0->type == RZ_ANALYSIS_VAL_IMM && alias_get(aliases, alias_count, op->dst->reg, &src_delta)) {
					st64 next_delta = op_type == RZ_ANALYSIS_OP_TYPE_ADD
						? (src_delta + (st64)src0->imm)
						: (src_delta - (st64)src0->imm);
					alias_set(aliases, &alias_count, op->dst->reg, next_delta);
				} else {
					alias_clear(aliases, &alias_count, op->dst->reg);
				}
			}

			const ut64 step = (ut64)op->size;
			rz_analysis_op_free(op);
			if (UT64_ADD_OVFCHK(addr, step)) {
				break;
			}
			addr += step;
		}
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
		rz_vector_push(&btype->struct_data.members, &member);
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
	if (!st->name || !st->reg_name || !st->fields || !st->propagated_fcns || !visited) {
		rz_set_u_free(visited);
		rz_core_inferred_struct_free(st);
		return NULL;
	}

	StructInferCtx ctx = {
		.core = core,
		.reg = reg,
		.fields = st->fields,
		.propagated_fcns = st->propagated_fcns,
		.visited_fcns = visited,
	};
	scan_function_accesses(&ctx, fcn, base_reg, 0);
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
