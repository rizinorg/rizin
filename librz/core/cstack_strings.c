// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include <rz_util/rz_set.h>
#include <rz_util/rz_str_search.h>

#define STACK_STR_MAX_CELLS       4096
#define STACK_STR_MAX_REGS        32
#define STACK_STR_MAX_BLOCK_INSNS 4096
#define STACK_STR_MAX_BLOCK_BYTES (256U * 1024U)
#define STACK_STR_STACK_BUF_SIZE  4096U
#define STACK_STR_DEFAULT_MIN_LEN 4
#define STACK_STR_DEFAULT_MAX_LEN 256
#define STACK_STR_MAX_SCALAR      8
#define STACK_STR_MAX_WIDTH       16
#define STACK_STR_BITS_PER_BYTE   8

typedef struct stack_byte_cell_t {
	st64 off;
	ut64 addr;
	ut8 byte;
} StackByteCell;

typedef struct const_reg_entry_t {
	int type;
	int offset;
	int size; ///< register width in bits
	ut32 byte_len; ///< tracked constant width in bytes (1..16)
	ut8 bytes[STACK_STR_MAX_WIDTH];
} ConstRegEntry;

typedef struct block_stack_ctx_t {
	RzCore *core;
	RzAnalysisFunction *fcn;
	const RzRegItem *sp_reg;
	const RzRegItem *bp_reg;
	const RzRegItem *pc_reg;
	RzVector /*<StackByteCell>*/ bp_cells;
	RzVector /*<StackByteCell>*/ sp_cells;
	HtUP *bp_cell_idx;
	HtUP *sp_cell_idx;
	ConstRegEntry regs[STACK_STR_MAX_REGS];
	size_t reg_count;
	st64 sp_delta;
	bool big_endian;
	RzUtilStrScanOptions scan_opt;
	RzPVector /*<RzCoreStackString *>*/ *results;
	RzSetS *seen_results;
} BlockStackCtx;

/**
 * \brief Free an RzCoreStackString item.
 */
RZ_API void rz_core_stack_string_free(RZ_NULLABLE RzCoreStackString *ss) {
	if (!ss) {
		return;
	}
	free(ss->string);
	free(ss->fcn_name);
	free(ss);
}

static bool reg_overlaps(int off_a, int sz_a, int off_b, int sz_b) {
	return off_a < (off_b + sz_b) && off_b < (off_a + sz_a);
}

static ut64 mask_bits(ut64 val, int bits) {
	if (bits <= 0 || bits >= 64) {
		return val;
	}
	return val & ((1ULL << bits) - 1ULL);
}

static void encode_scalar(ut8 out[STACK_STR_MAX_SCALAR], ut64 val, ut32 width, bool big_endian) {
	switch (width) {
	case 1:
		out[0] = (ut8)val;
		break;
	case 2:
		if (big_endian) {
			rz_write_be16(out, (ut16)val);
		} else {
			rz_write_le16(out, (ut16)val);
		}
		break;
	case 4:
		if (big_endian) {
			rz_write_be32(out, (ut32)val);
		} else {
			rz_write_le32(out, (ut32)val);
		}
		break;
	case 8:
		if (big_endian) {
			rz_write_be64(out, val);
		} else {
			rz_write_le64(out, val);
		}
		break;
	default:
		break;
	}
}

static ut64 decode_scalar(const ut8 *buf, ut32 width, bool big_endian) {
	switch (width) {
	case 1:
		return buf[0];
	case 2:
		return big_endian ? rz_read_be16(buf) : rz_read_le16(buf);
	case 4:
		return big_endian ? rz_read_be32(buf) : rz_read_le32(buf);
	case 8:
		return big_endian ? rz_read_be64(buf) : rz_read_le64(buf);
	default:
		return 0;
	}
}

static bool is_valid_write_width(ut32 width) {
	return width == 1 || width == 2 || width == 4 || width == 8 || width == 16;
}

static void const_reg_clear(BlockStackCtx *ctx, const RzRegItem *reg) {
	if (!reg) {
		return;
	}
	size_t out = 0;
	for (size_t i = 0; i < ctx->reg_count; i++) {
		ConstRegEntry *e = &ctx->regs[i];
		if (e->type == reg->type && reg_overlaps(e->offset, e->size, reg->offset, reg->size)) {
			continue;
		}
		if (out != i) {
			ctx->regs[out] = *e;
		}
		out++;
	}
	ctx->reg_count = out;
}

static void const_reg_set_bytes(BlockStackCtx *ctx, const RzRegItem *reg, const ut8 *bytes, ut32 byte_len) {
	if (!reg || reg->size <= 0 || !bytes || !is_valid_write_width(byte_len)) {
		return;
	}
	const_reg_clear(ctx, reg);
	if (ctx->reg_count >= STACK_STR_MAX_REGS) {
		return;
	}
	ConstRegEntry entry = {
		.type = reg->type,
		.offset = reg->offset,
		.size = reg->size,
		.byte_len = byte_len,
	};
	memcpy(entry.bytes, bytes, byte_len);
	ctx->regs[ctx->reg_count++] = entry;
}

static void const_reg_set_scalar(BlockStackCtx *ctx, const RzRegItem *reg, ut64 val) {
	if (!reg || reg->size <= 0) {
		return;
	}
	ut32 byte_len = (ut32)(reg->size / STACK_STR_BITS_PER_BYTE);
	if (byte_len != 1 && byte_len != 2 && byte_len != 4 && byte_len != 8) {
		return;
	}
	ut8 encoded[STACK_STR_MAX_SCALAR] = { 0 };
	encode_scalar(encoded, mask_bits(val, reg->size), byte_len, ctx->big_endian);
	const_reg_set_bytes(ctx, reg, encoded, byte_len);
}

static bool const_reg_get_bytes(const BlockStackCtx *ctx, const RzRegItem *reg, ut8 out[STACK_STR_MAX_WIDTH], ut32 *out_len) {
	if (!reg || reg->size <= 0) {
		return false;
	}
	ut32 want_len = (ut32)(reg->size / STACK_STR_BITS_PER_BYTE);
	if (!is_valid_write_width(want_len)) {
		return false;
	}
	for (size_t i = 0; i < ctx->reg_count; i++) {
		const ConstRegEntry *e = &ctx->regs[i];
		if (e->type == reg->type && e->offset == reg->offset && e->size >= reg->size && e->byte_len >= want_len) {
			if (want_len <= STACK_STR_MAX_SCALAR && e->byte_len <= STACK_STR_MAX_SCALAR) {
				ut64 full = decode_scalar(e->bytes, e->byte_len, ctx->big_endian);
				encode_scalar(out, mask_bits(full, reg->size), want_len, ctx->big_endian);
			} else {
				memcpy(out, e->bytes, want_len);
			}
			*out_len = want_len;
			return true;
		}
	}
	return false;
}

static bool const_reg_get_scalar(const BlockStackCtx *ctx, const RzRegItem *reg, ut64 *out_val) {
	ut8 buf[STACK_STR_MAX_WIDTH] = { 0 };
	ut32 len = 0;
	if (!const_reg_get_bytes(ctx, reg, buf, &len) || len > STACK_STR_MAX_SCALAR) {
		return false;
	}
	*out_val = decode_scalar(buf, len, ctx->big_endian);
	return true;
}

static bool reg_matches_alias(const RzRegItem *a, const RzRegItem *b) {
	if (!a || !b) {
		return false;
	}
	return a->type == b->type && a->offset == b->offset;
}

static ut64 resolve_io_read_addr(const RzCore *core, ut64 addr) {
	if (!core || !core->io || addr == UT64_MAX) {
		return UT64_MAX;
	}
	if (rz_io_is_valid_offset(core->io, addr, 0)) {
		return addr;
	}
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	if (!obj) {
		return UT64_MAX;
	}
	if (core->io->va) {
		if (obj->baddr_shift) {
			ut64 rebased = rz_bin_object_addr_with_base(obj, addr);
			if (rz_io_is_valid_offset(core->io, rebased, 0)) {
				return rebased;
			}
		}
		return UT64_MAX;
	}
	ut64 paddr = rz_bin_object_v2p(obj, addr);
	if (paddr != UT64_MAX && rz_io_is_valid_offset(core->io, paddr, 0)) {
		return paddr;
	}
	return UT64_MAX;
}

static bool read_const_mem_operand(const BlockStackCtx *ctx, const RzAnalysisOp *op, const RzAnalysisValue *mem, ut32 width, ut8 out[STACK_STR_MAX_WIDTH]) {
	if (!mem || mem->type != RZ_ANALYSIS_VAL_MEM || mem->regdelta || !is_valid_write_width(width)) {
		return false;
	}
	ut64 addr = UT64_MAX;
	if (op->ptr != UT64_MAX) {
		addr = op->ptr;
	} else if (mem->reg && reg_matches_alias(mem->reg, ctx->pc_reg)) {
		if (op->size > 0 && !UT64_ADD_OVFCHK(op->addr, (ut64)op->size)) {
			addr = (op->addr + (ut64)op->size) + (ut64)mem->delta;
		}
	} else if (!mem->reg && mem->delta > 0) {
		addr = (ut64)mem->delta;
	}
	ut64 io_addr = resolve_io_read_addr(ctx->core, addr);
	if (io_addr == UT64_MAX) {
		return false;
	}
	return rz_io_nread_at(ctx->core->io, io_addr, out, (size_t)width) == (int)width;
}

static void record_stack_bytes(BlockStackCtx *ctx, bool is_bp, st64 base_off, const ut8 *bytes, ut32 width, ut64 insn_addr) {
	if (!bytes || !is_valid_write_width(width)) {
		return;
	}
	RzVector /*<StackByteCell>*/ *cells = is_bp ? &ctx->bp_cells : &ctx->sp_cells;
	HtUP *cell_idx = is_bp ? ctx->bp_cell_idx : ctx->sp_cell_idx;

	for (ut32 k = 0; k < width; k++) {
		if (ST64_ADD_OVFCHK(base_off, (st64)k)) {
			return;
		}
		st64 cell_off = base_off + (st64)k;
		bool found = false;
		void *slot = cell_idx ? ht_up_find(cell_idx, (ut64)cell_off, &found) : NULL;
		if (found && slot) {
			size_t idx = (size_t)slot - 1;
			if (idx < rz_vector_len(cells)) {
				StackByteCell *it = rz_vector_index_ptr(cells, idx);
				it->byte = bytes[k];
				if (insn_addr < it->addr) {
					it->addr = insn_addr;
				}
				continue;
			}
		}
		if (rz_vector_len(cells) >= STACK_STR_MAX_CELLS) {
			return;
		}
		StackByteCell cell = {
			.off = cell_off,
			.addr = insn_addr,
			.byte = bytes[k],
		};
		size_t new_idx = rz_vector_len(cells);
		if (!rz_vector_push(cells, &cell)) {
			return;
		}
		if (cell_idx) {
			ht_up_update(cell_idx, (ut64)cell_off, (void *)(new_idx + 1));
		}
	}
}

static void record_stack_scalar(BlockStackCtx *ctx, bool is_bp, st64 base_off, ut32 width, ut64 val, ut64 insn_addr) {
	if (width != 1 && width != 2 && width != 4 && width != 8) {
		return;
	}
	ut8 encoded[STACK_STR_MAX_SCALAR] = { 0 };
	encode_scalar(encoded, val, width, ctx->big_endian);
	record_stack_bytes(ctx, is_bp, base_off, encoded, width, insn_addr);
}

static bool read_stack_bytes(const BlockStackCtx *ctx, bool is_bp, st64 base_off, ut32 width, ut8 out[STACK_STR_MAX_WIDTH]) {
	if (!is_valid_write_width(width)) {
		return false;
	}
	const RzVector /*<StackByteCell>*/ *cells = is_bp ? &ctx->bp_cells : &ctx->sp_cells;
	HtUP *cell_idx = is_bp ? ctx->bp_cell_idx : ctx->sp_cell_idx;
	for (ut32 k = 0; k < width; k++) {
		if (ST64_ADD_OVFCHK(base_off, (st64)k)) {
			return false;
		}
		st64 cell_off = base_off + (st64)k;
		bool found = false;
		void *slot = cell_idx ? ht_up_find(cell_idx, (ut64)cell_off, &found) : NULL;
		if (!found || !slot) {
			return false;
		}
		size_t idx = (size_t)slot - 1;
		if (idx >= rz_vector_len(cells)) {
			return false;
		}
		const StackByteCell *it = rz_vector_index_ptr(cells, idx);
		out[k] = it->byte;
	}
	return true;
}

static int cmp_stack_cell(const void *a, const void *b) {
	const StackByteCell *ca = (const StackByteCell *)a;
	const StackByteCell *cb = (const StackByteCell *)b;
	if (ca->off < cb->off) {
		return -1;
	}
	if (ca->off > cb->off) {
		return 1;
	}
	return 0;
}

static bool seen_result_add(BlockStackCtx *ctx, ut64 fcn_addr, bool is_bp, st64 stack_off, const char *str) {
	if (!ctx->seen_results || !str) {
		return true;
	}
	char *key = rz_str_newf("%" PFMT64x ":%d:%" PFMT64d ":%s", fcn_addr, is_bp ? 1 : 0, stack_off, str);
	if (!key) {
		return true;
	}
	if (rz_set_s_contains(ctx->seen_results, key)) {
		free(key);
		return false;
	}
	rz_set_s_add(ctx->seen_results, key);
	free(key);
	return true;
}

static void flush_cell_vector(BlockStackCtx *ctx, const RzVector /*<StackByteCell>*/ *cells, bool is_bp) {
	const size_t n = rz_vector_len(cells);
	if (n < ctx->scan_opt.min_str_length) {
		return;
	}
	StackByteCell *arr = malloc(n * sizeof(StackByteCell));
	if (!arr) {
		return;
	}
	memcpy(arr, cells->a, n * sizeof(StackByteCell));
	qsort(arr, n, sizeof(StackByteCell), cmp_stack_cell);

	size_t i = 0;
	while (i < n) {
		size_t run_start = i;
		size_t run_end = i + 1;
		while (run_end < n && !ST64_ADD_OVFCHK(arr[run_end - 1].off, 1) &&
			arr[run_end].off == arr[run_end - 1].off + 1) {
			run_end++;
		}
		const size_t run_len = run_end - run_start;
		if (run_len >= ctx->scan_opt.min_str_length) {
			ut8 *raw = malloc(run_len);
			if (!raw) {
				free(arr);
				return;
			}
			for (size_t k = 0; k < run_len; k++) {
				raw[k] = arr[run_start + k].byte;
			}
			RzList /*<RzDetectedString *>*/ *detected = rz_list_newf((RzListFree)rz_detected_string_free);
			if (detected) {
				rz_scan_strings_raw(raw, detected, &ctx->scan_opt, 0, run_len, RZ_STRING_ENC_GUESS);
				RzListIter *dit;
				RzDetectedString *ds;
				rz_list_foreach (detected, dit, ds) {
					if (!ds->string || ds->addr >= run_len) {
						continue;
					}
					const size_t span_end = RZ_MIN(run_len, (size_t)(ds->addr + ds->size));
					ut64 earliest_addr = arr[run_start + ds->addr].addr;
					for (size_t k = (size_t)ds->addr + 1; k < span_end; k++) {
						if (arr[run_start + k].addr < earliest_addr) {
							earliest_addr = arr[run_start + k].addr;
						}
					}
					const st64 stack_off = arr[run_start + ds->addr].off;
					if (!seen_result_add(ctx, ctx->fcn->addr, is_bp, stack_off, ds->string)) {
						continue;
					}
					RzCoreStackString *ss = RZ_NEW0(RzCoreStackString);
					if (!ss) {
						break;
					}
					ss->addr = earliest_addr;
					ss->fcn_addr = ctx->fcn->addr;
					ss->fcn_name = ctx->fcn->name ? rz_str_dup(ctx->fcn->name) : NULL;
					ss->stack_off = stack_off;
					ss->size = ds->size;
					ss->length = ds->length;
					ss->encoding = ds->encoding;
					ss->string = rz_str_dup(ds->string);
					ss->is_bp = is_bp;
					if (!ss->string || !rz_pvector_push(ctx->results, ss)) {
						rz_core_stack_string_free(ss);
						break;
					}
				}
				rz_list_free(detected);
			}
			free(raw);
		}
		i = run_end;
	}
	free(arr);
}

static void flush_block_stacks(BlockStackCtx *ctx) {
	flush_cell_vector(ctx, &ctx->bp_cells, true);
	flush_cell_vector(ctx, &ctx->sp_cells, false);
}

static ut32 resolve_store_width(const BlockStackCtx *ctx, const RzAnalysisOp *op, const RzAnalysisValue *dst, const RzAnalysisValue *src) {
	if (dst && dst->memref > 0 && is_valid_write_width((ut32)dst->memref)) {
		return (ut32)dst->memref;
	}
	if (src && src->type == RZ_ANALYSIS_VAL_REG && src->reg && src->reg->size > 0) {
		ut32 reg_bytes = (ut32)(src->reg->size / STACK_STR_BITS_PER_BYTE);
		if (is_valid_write_width(reg_bytes)) {
			return reg_bytes;
		}
	}
	if (op->refptr > 0 && is_valid_write_width((ut32)op->refptr)) {
		return (ut32)op->refptr;
	}
	return (ut32)(rz_analysis_get_bits(ctx->core->analysis) / STACK_STR_BITS_PER_BYTE);
}

static void process_reg_op(BlockStackCtx *ctx, const RzAnalysisOp *op, ut32 op_type) {
	const RzAnalysisValue *dst = op->dst;
	const RzAnalysisValue *src0 = op->src[0];
	const RzAnalysisValue *src1 = op->src[1];
	if (!dst || dst->type != RZ_ANALYSIS_VAL_REG || !dst->reg) {
		return;
	}

	const bool is_three_op = src1 && src1->type != RZ_ANALYSIS_VAL_UNK;

	if (reg_matches_alias(dst->reg, ctx->sp_reg)) {
		ut64 sp_imm = 0;
		bool has_sp_imm = false;
		if (!is_three_op && src0 && src0->type == RZ_ANALYSIS_VAL_IMM) {
			sp_imm = src0->imm;
			has_sp_imm = true;
		} else if (is_three_op && src0 && src0->type == RZ_ANALYSIS_VAL_REG && src0->reg &&
			reg_matches_alias(src0->reg, ctx->sp_reg) && src1->type == RZ_ANALYSIS_VAL_IMM) {
			sp_imm = src1->imm;
			has_sp_imm = true;
		}
		if (has_sp_imm && sp_imm <= (ut64)ST64_MAX) {
			if (op_type == RZ_ANALYSIS_OP_TYPE_SUB && !ST64_SUB_OVFCHK(ctx->sp_delta, (st64)sp_imm)) {
				ctx->sp_delta -= (st64)sp_imm;
			} else if (op_type == RZ_ANALYSIS_OP_TYPE_ADD && !ST64_ADD_OVFCHK(ctx->sp_delta, (st64)sp_imm)) {
				ctx->sp_delta += (st64)sp_imm;
			}
		}
		const_reg_clear(ctx, dst->reg);
		return;
	}

	ut32 dst_bytes = (ut32)(dst->reg->size / STACK_STR_BITS_PER_BYTE);
	ut8 cur_bytes[STACK_STR_MAX_WIDTH] = { 0 };
	ut8 rhs_bytes[STACK_STR_MAX_WIDTH] = { 0 };
	ut32 cur_len = 0;
	ut32 rhs_len = 0;
	ut64 cur_val = 0;
	ut64 rhs_val = 0;
	const RzAnalysisValue *lhs = is_three_op ? src0 : dst;
	const RzAnalysisValue *rhs = is_three_op ? src1 : src0;

	switch (op_type) {
	case RZ_ANALYSIS_OP_TYPE_MOV:
		if (src0 && src0->type == RZ_ANALYSIS_VAL_IMM) {
			const_reg_set_scalar(ctx, dst->reg, src0->imm);
		} else if (src0 && src0->type == RZ_ANALYSIS_VAL_REG &&
			const_reg_get_bytes(ctx, src0->reg, rhs_bytes, &rhs_len)) {
			const_reg_set_bytes(ctx, dst->reg, rhs_bytes, RZ_MIN(dst_bytes, rhs_len));
		} else if (src0 && src0->type == RZ_ANALYSIS_VAL_MEM &&
			read_const_mem_operand(ctx, op, src0, dst_bytes, rhs_bytes)) {
			const_reg_set_bytes(ctx, dst->reg, rhs_bytes, dst_bytes);
		} else {
			const_reg_clear(ctx, dst->reg);
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_XOR:
		if (lhs && lhs->type == RZ_ANALYSIS_VAL_REG && lhs->reg &&
			rhs && rhs->type == RZ_ANALYSIS_VAL_REG && rhs->reg &&
			reg_matches_alias(lhs->reg, rhs->reg)) {
			memset(cur_bytes, 0, sizeof(cur_bytes));
			const_reg_set_bytes(ctx, dst->reg, cur_bytes, dst_bytes);
		} else if (lhs && lhs->type == RZ_ANALYSIS_VAL_REG &&
			const_reg_get_bytes(ctx, lhs->reg, cur_bytes, &cur_len)) {
			if (rhs && rhs->type == RZ_ANALYSIS_VAL_IMM && cur_len <= STACK_STR_MAX_SCALAR) {
				ut64 next = decode_scalar(cur_bytes, cur_len, ctx->big_endian) ^ rhs->imm;
				const_reg_set_scalar(ctx, dst->reg, next);
			} else if (rhs && rhs->type == RZ_ANALYSIS_VAL_REG &&
				const_reg_get_bytes(ctx, rhs->reg, rhs_bytes, &rhs_len) && rhs_len == cur_len) {
				for (ut32 k = 0; k < cur_len; k++) {
					cur_bytes[k] ^= rhs_bytes[k];
				}
				const_reg_set_bytes(ctx, dst->reg, cur_bytes, RZ_MIN(dst_bytes, cur_len));
			} else if (rhs && rhs->type == RZ_ANALYSIS_VAL_MEM &&
				read_const_mem_operand(ctx, op, rhs, cur_len, rhs_bytes)) {
				for (ut32 k = 0; k < cur_len; k++) {
					cur_bytes[k] ^= rhs_bytes[k];
				}
				const_reg_set_bytes(ctx, dst->reg, cur_bytes, RZ_MIN(dst_bytes, cur_len));
			} else {
				const_reg_clear(ctx, dst->reg);
			}
		} else {
			const_reg_clear(ctx, dst->reg);
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_SUB:
		if (lhs && lhs->type == RZ_ANALYSIS_VAL_REG && lhs->reg &&
			rhs && rhs->type == RZ_ANALYSIS_VAL_REG && rhs->reg &&
			reg_matches_alias(lhs->reg, rhs->reg)) {
			const_reg_set_scalar(ctx, dst->reg, 0);
		} else if (lhs && lhs->type == RZ_ANALYSIS_VAL_REG &&
			const_reg_get_scalar(ctx, lhs->reg, &cur_val)) {
			if (rhs && rhs->type == RZ_ANALYSIS_VAL_IMM) {
				const_reg_set_scalar(ctx, dst->reg, cur_val - rhs->imm);
			} else if (rhs && rhs->type == RZ_ANALYSIS_VAL_REG &&
				const_reg_get_scalar(ctx, rhs->reg, &rhs_val)) {
				const_reg_set_scalar(ctx, dst->reg, cur_val - rhs_val);
			} else {
				const_reg_clear(ctx, dst->reg);
			}
		} else {
			const_reg_clear(ctx, dst->reg);
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_ADD:
	case RZ_ANALYSIS_OP_TYPE_OR:
	case RZ_ANALYSIS_OP_TYPE_SHL:
		if (lhs && lhs->type == RZ_ANALYSIS_VAL_REG &&
			const_reg_get_scalar(ctx, lhs->reg, &cur_val)) {
			bool has_rhs = false;
			if (rhs && rhs->type == RZ_ANALYSIS_VAL_IMM) {
				rhs_val = rhs->imm;
				has_rhs = true;
			} else if (rhs && rhs->type == RZ_ANALYSIS_VAL_REG &&
				const_reg_get_scalar(ctx, rhs->reg, &rhs_val)) {
				has_rhs = true;
			}
			if (has_rhs) {
				ut64 next = cur_val;
				if (op_type == RZ_ANALYSIS_OP_TYPE_ADD) {
					next = cur_val + rhs_val;
				} else if (op_type == RZ_ANALYSIS_OP_TYPE_OR) {
					next = cur_val | rhs_val;
				} else {
					next = cur_val << (rhs_val & 63);
				}
				const_reg_set_scalar(ctx, dst->reg, next);
			} else {
				const_reg_clear(ctx, dst->reg);
			}
		} else {
			const_reg_clear(ctx, dst->reg);
		}
		break;
	default:
		const_reg_clear(ctx, dst->reg);
		break;
	}
}

static void process_stack_op(BlockStackCtx *ctx, const RzAnalysisOp *op) {
	const ut32 op_type = op->type & RZ_ANALYSIS_OP_TYPE_MASK;
	const ut32 word_size = (ut32)(rz_analysis_get_bits(ctx->core->analysis) / STACK_STR_BITS_PER_BYTE);

	if (rz_analysis_op_is_call(op) || op_type == RZ_ANALYSIS_OP_TYPE_SWI) {
		flush_block_stacks(ctx);
		ctx->reg_count = 0;
		return;
	}

	if (op_type == RZ_ANALYSIS_OP_TYPE_PUSH) {
		const ut32 width = (op->stackptr > 0 && op->stackptr <= STACK_STR_MAX_SCALAR) ? (ut32)op->stackptr : word_size;
		ctx->sp_delta -= (st64)width;
		if (op->val != UT64_MAX) {
			record_stack_scalar(ctx, false, ctx->sp_delta, width, op->val, op->addr);
		}
		return;
	}

	if (op_type == RZ_ANALYSIS_OP_TYPE_UPUSH) {
		const ut32 width = (op->stackptr > 0 && op->stackptr <= STACK_STR_MAX_SCALAR) ? (ut32)op->stackptr : word_size;
		ctx->sp_delta -= (st64)width;
		ut64 reg_val = 0;
		if (op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_REG && const_reg_get_scalar(ctx, op->src[0]->reg, &reg_val)) {
			record_stack_scalar(ctx, false, ctx->sp_delta, width, reg_val, op->addr);
		}
		return;
	}

	if (op_type == RZ_ANALYSIS_OP_TYPE_POP) {
		const ut32 width = (op->stackptr > 0 && op->stackptr <= STACK_STR_MAX_SCALAR) ? (ut32)op->stackptr : word_size;
		ut8 popped[STACK_STR_MAX_WIDTH] = { 0 };
		const bool has_const = read_stack_bytes(ctx, false, ctx->sp_delta, width, popped);
		ctx->sp_delta += (st64)width;
		if (op->dst && op->dst->type == RZ_ANALYSIS_VAL_REG && op->dst->reg) {
			if (has_const) {
				ut32 dst_bytes = (ut32)(op->dst->reg->size / STACK_STR_BITS_PER_BYTE);
				if (dst_bytes == width) {
					const_reg_set_bytes(ctx, op->dst->reg, popped, width);
				} else if (width <= STACK_STR_MAX_SCALAR) {
					const_reg_set_scalar(ctx, op->dst->reg, decode_scalar(popped, width, ctx->big_endian));
				} else {
					const_reg_clear(ctx, op->dst->reg);
				}
			} else {
				const_reg_clear(ctx, op->dst->reg);
			}
		}
		return;
	}

	if (op->dst && op->dst->type == RZ_ANALYSIS_VAL_MEM && op->dst->reg && !op->dst->regdelta) {
		const bool is_bp = reg_matches_alias(op->dst->reg, ctx->bp_reg);
		const bool is_sp = !is_bp && reg_matches_alias(op->dst->reg, ctx->sp_reg);
		if (is_bp || is_sp) {
			const ut32 width = resolve_store_width(ctx, op, op->dst, op->src[0]);
			const st64 eff_off = is_bp ? op->dst->delta : (ctx->sp_delta + op->dst->delta);

			if (op_type == RZ_ANALYSIS_OP_TYPE_MOV || op_type == RZ_ANALYSIS_OP_TYPE_STORE) {
				ut8 reg_bytes[STACK_STR_MAX_WIDTH] = { 0 };
				ut32 reg_len = 0;
				if (op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_IMM) {
					record_stack_scalar(ctx, is_bp, eff_off, width, op->src[0]->imm, op->addr);
				} else if (op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_REG &&
					const_reg_get_bytes(ctx, op->src[0]->reg, reg_bytes, &reg_len)) {
					const ut32 write_w = RZ_MIN(width, reg_len);
					record_stack_bytes(ctx, is_bp, eff_off, reg_bytes, write_w, op->addr);
				}
				return;
			}

			if ((op_type == RZ_ANALYSIS_OP_TYPE_XOR || op_type == RZ_ANALYSIS_OP_TYPE_ADD ||
				    op_type == RZ_ANALYSIS_OP_TYPE_SUB) &&
				width <= STACK_STR_MAX_SCALAR) {
				ut8 cur_buf[STACK_STR_MAX_WIDTH] = { 0 };
				ut64 rhs = 0;
				bool has_rhs = false;
				if (op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_IMM) {
					rhs = op->src[0]->imm;
					has_rhs = true;
				} else if (op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_REG &&
					const_reg_get_scalar(ctx, op->src[0]->reg, &rhs)) {
					has_rhs = true;
				}
				if (has_rhs && read_stack_bytes(ctx, is_bp, eff_off, width, cur_buf)) {
					ut64 cur_val = decode_scalar(cur_buf, width, ctx->big_endian);
					ut64 next = cur_val;
					if (op_type == RZ_ANALYSIS_OP_TYPE_XOR) {
						next = cur_val ^ rhs;
					} else if (op_type == RZ_ANALYSIS_OP_TYPE_ADD) {
						next = cur_val + rhs;
					} else {
						next = cur_val - rhs;
					}
					record_stack_scalar(ctx, is_bp, eff_off, width, next, op->addr);
				}
				return;
			}
		}
	}

	process_reg_op(ctx, op, op_type);
}

static void scan_block_stack_strings(BlockStackCtx *ctx, RzAnalysisBlock *bb) {
	if (!bb || !bb->size || rz_interrupt_is_breaked(ctx->core->intr)) {
		return;
	}
	rz_vector_clear(&ctx->bp_cells);
	rz_vector_clear(&ctx->sp_cells);
	if (ctx->bp_cell_idx) {
		ht_up_clear(ctx->bp_cell_idx);
	}
	if (ctx->sp_cell_idx) {
		ht_up_clear(ctx->sp_cell_idx);
	}
	ctx->reg_count = 0;
	ctx->sp_delta = 0;

	ut64 read_sz = RZ_MIN(bb->size, (ut64)STACK_STR_MAX_BLOCK_BYTES);
	if (UT64_ADD_OVFCHK(bb->addr, read_sz)) {
		read_sz = UT64_MAX - bb->addr;
	}
	if (!read_sz) {
		return;
	}

	ut8 stack_buf[STACK_STR_STACK_BUF_SIZE];
	ut8 *heap_buf = NULL;
	ut8 *buf = stack_buf;
	if (read_sz <= sizeof(stack_buf)) {
		memset(stack_buf, 0, (size_t)read_sz);
	} else {
		heap_buf = calloc(1, (size_t)read_sz);
		if (!heap_buf) {
			return;
		}
		buf = heap_buf;
	}

	int nr = rz_io_nread_at(ctx->core->io, bb->addr, buf, (size_t)read_sz);
	if (nr > 0) {
		const size_t buf_len = RZ_MIN((size_t)nr, (size_t)read_sz);
		size_t off = 0;
		for (ut32 i = 0; i < STACK_STR_MAX_BLOCK_INSNS && off < buf_len; i++) {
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
			process_stack_op(ctx, &op);
			const size_t step = (size_t)op.size;
			rz_analysis_op_fini(&op);
			off += step;
		}
		if (!rz_interrupt_is_breaked(ctx->core->intr)) {
			flush_block_stacks(ctx);
		}
	}
	free(heap_buf);
}

static void scan_function_stack_strings(BlockStackCtx *ctx, RzAnalysisFunction *fcn) {
	if (!fcn || rz_pvector_empty(fcn->bbs)) {
		return;
	}
	ctx->fcn = fcn;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		RzAnalysisBlock *bb = (RzAnalysisBlock *)*it;
		scan_block_stack_strings(ctx, bb);
	}
}

/**
 * \brief Recover stack-constructed strings from \p fcn or all analyzed functions.
 *
 * Scans each basic block for contiguous immediate, scalar/SIMD constant-register,
 * and in-place XOR/ADD/SUB stack-slot writes (SP/BP-relative stores and pushes)
 * and extracts valid strings using the configured string scanner options.
 *
 * \param core The RzCore instance.
 * \param fcn Optional function to scan; if NULL, scans all analyzed functions.
 * \return Owned RzPVector of RzCoreStackString pointers, or NULL on error.
 */
RZ_API RZ_OWN RzPVector /*<RzCoreStackString *>*/ *rz_core_analysis_stack_strings(RZ_NONNULL RzCore *core, RZ_NULLABLE RzAnalysisFunction *fcn) {
	rz_return_val_if_fail(core && core->analysis, NULL);

	RzPVector /*<RzCoreStackString *>*/ *results = rz_pvector_new((RzPVectorFree)rz_core_stack_string_free);
	if (!results) {
		return NULL;
	}

	RzReg *reg = rz_analysis_get_reg(core->analysis);
	const char *sp_name = reg ? rz_reg_get_name(reg, RZ_REG_NAME_SP) : NULL;
	const char *bp_name = reg ? rz_reg_get_name(reg, RZ_REG_NAME_BP) : NULL;
	const char *pc_name = reg ? rz_reg_get_name(reg, RZ_REG_NAME_PC) : NULL;
	const RzRegItem *sp_reg = sp_name ? rz_reg_get(reg, sp_name, RZ_REG_TYPE_ANY) : NULL;
	const RzRegItem *bp_reg = bp_name ? rz_reg_get(reg, bp_name, RZ_REG_TYPE_ANY) : NULL;
	const RzRegItem *pc_reg = pc_name ? rz_reg_get(reg, pc_name, RZ_REG_TYPE_ANY) : NULL;
	if (!sp_reg && !bp_reg) {
		return results;
	}

	RzBin *bin = rz_core_get_bin(core);
	BlockStackCtx ctx = { 0 };
	ctx.core = core;
	ctx.sp_reg = sp_reg;
	ctx.bp_reg = bp_reg;
	ctx.pc_reg = pc_reg;
	ctx.big_endian = rz_config_get_bool(core->config, "cfg.bigendian");
	ctx.results = results;
	ctx.scan_opt = (RzUtilStrScanOptions){
		.min_str_length = bin && bin->str_search_cfg.min_length > 0
			? bin->str_search_cfg.min_length
			: STACK_STR_DEFAULT_MIN_LEN,
		.max_str_length = bin && bin->str_search_cfg.max_length > 0
			? bin->str_search_cfg.max_length
			: STACK_STR_DEFAULT_MAX_LEN,
		.prefer_big_endian = ctx.big_endian,
		.check_ascii_freq = bin ? bin->str_search_cfg.check_ascii_freq : false,
		.user_unprintable = bin ? bin->str_search_cfg.user_unprintable : NULL,
		.max_matches = 0,
	};
	rz_vector_init(&ctx.bp_cells, sizeof(StackByteCell), NULL, NULL);
	rz_vector_init(&ctx.sp_cells, sizeof(StackByteCell), NULL, NULL);
	ctx.bp_cell_idx = ht_up_new(NULL, NULL);
	ctx.sp_cell_idx = ht_up_new(NULL, NULL);
	ctx.seen_results = rz_set_s_new(HT_STR_DUP);
	if (!ctx.bp_cell_idx || !ctx.sp_cell_idx || !ctx.seen_results) {
		ht_up_free(ctx.bp_cell_idx);
		ht_up_free(ctx.sp_cell_idx);
		rz_set_s_free(ctx.seen_results);
		rz_vector_fini(&ctx.bp_cells);
		rz_vector_fini(&ctx.sp_cells);
		rz_pvector_free(results);
		return NULL;
	}

	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (fcn) {
		scan_function_stack_strings(&ctx, fcn);
	} else {
		RzList /*<RzAnalysisFunction *>*/ *fcns = rz_analysis_function_list(core->analysis);
		RzListIter *it;
		RzAnalysisFunction *f;
		rz_list_foreach (fcns, it, f) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			scan_function_stack_strings(&ctx, f);
		}
	}
	rz_interrupt_break_pop(core->intr);

	rz_set_s_free(ctx.seen_results);
	ht_up_free(ctx.bp_cell_idx);
	ht_up_free(ctx.sp_cell_idx);
	rz_vector_fini(&ctx.bp_cells);
	rz_vector_fini(&ctx.sp_cells);
	return results;
}

/**
 * \brief Print recovered stack strings in table, JSON, quiet, or quietest format.
 *
 * \param core The RzCore instance.
 * \param fcn Optional function to inspect; if NULL, inspects all analyzed functions.
 * \param state Output state controlling formatting mode.
 * \return true on success, false on error.
 */
RZ_API bool rz_core_analysis_stack_strings_print(RZ_NONNULL RzCore *core, RZ_NULLABLE RzAnalysisFunction *fcn, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	RzPVector /*<RzCoreStackString *>*/ *items = rz_core_analysis_stack_strings(core, fcn);
	if (!items) {
		return false;
	}

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "XXssddss", "addr", "fcn_addr", "fcn", "base", "size", "length", "type", "string");

	void **it;
	rz_pvector_foreach (items, it) {
		const RzCoreStackString *ss = (const RzCoreStackString *)*it;
		const char *base_str = ss->is_bp ? "bp" : "sp";
		const char *enc_str = rz_str_enc_as_string(ss->encoding);
		const char *fcn_name = ss->fcn_name ? ss->fcn_name : "";

		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON: {
			PJ *pj = state->d.pj;
			pj_o(pj);
			pj_kn(pj, "addr", ss->addr);
			pj_kn(pj, "fcn_addr", ss->fcn_addr);
			pj_ks(pj, "fcn_name", fcn_name);
			pj_ks(pj, "base", base_str);
			pj_kN(pj, "stack_offset", ss->stack_off);
			pj_kn(pj, "size", ss->size);
			pj_kn(pj, "length", ss->length);
			pj_ks(pj, "type", enc_str);
			pj_ks(pj, "string", ss->string);
			pj_end(pj);
			break;
		}
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "XXssddss",
				ss->addr, ss->fcn_addr, fcn_name, base_str,
				(int)ss->size, (int)ss->length, enc_str, ss->string);
			break;
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "0x%" PFMT64x " %u %u %s\n",
				ss->addr, ss->size, ss->length, ss->string);
			break;
		case RZ_OUTPUT_MODE_QUIETEST:
			rz_cons_printf(core->cons, "%s\n", ss->string);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}

	rz_cmd_state_output_array_end(state);
	rz_pvector_free(items);
	return true;
}
