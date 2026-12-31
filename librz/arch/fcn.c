// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"
#include <rz_parse.h>

#define SDB_KEY_BB "bb.0x%" PFMT64x ".0x%" PFMT64x
// XXX must be configurable by the user
#define JMPTBL_LEA_SEARCH_SZ 64
#define BB_ALIGN             0x10
#define MAX_SCAN_SIZE        0x7ffffff

// 16 KB is the maximum size for a basic block
#define MAX_FLG_NAME_SIZE 64

#define DB             a->sdb_fcns
#define EXISTS(x, ...) snprintf(key, sizeof(key) - 1, x, ##__VA_ARGS__), sdb_exists(DB, key)
#define SETKEY(x, ...) snprintf(key, sizeof(key) - 1, x, ##__VA_ARGS__);

typedef struct fcn_tree_iter_t {
	int len;
	RBNode *cur;
	RBNode *path[RZ_RBTREE_MAX_HEIGHT];
} FcnTreeIter;

RZ_API const char *rz_analysis_fcntype_tostring(int type) {
	switch (type) {
	case RZ_ANALYSIS_FCN_TYPE_NULL: return "null";
	case RZ_ANALYSIS_FCN_TYPE_FCN: return "fcn";
	case RZ_ANALYSIS_FCN_TYPE_LOC: return "loc";
	case RZ_ANALYSIS_FCN_TYPE_SYM: return "sym";
	case RZ_ANALYSIS_FCN_TYPE_IMP: return "imp";
	case RZ_ANALYSIS_FCN_TYPE_INT: return "int"; // interrupt
	case RZ_ANALYSIS_FCN_TYPE_ROOT: return "root";
	}
	return "unk";
}

typedef struct {
	ut8 cache[1024];
	ut64 cache_addr;
} ReadAhead;

// TODO: move into io :?
static int read_ahead(ReadAhead *ra, RzAnalysis *analysis, ut64 addr, ut8 *buf, ssize_t len) {
	bool is_cached = false;
	if (len < 1) {
		return -1;
	}

	if (ra->cache_addr != UT64_MAX && addr >= ra->cache_addr && addr < ra->cache_addr + sizeof(ra->cache)) {
		ut64 addr_end = UT64_ADD_OVFCHK(addr, len) ? UT64_MAX : addr + len;
		ut64 cache_addr_end = UT64_ADD_OVFCHK(ra->cache_addr, sizeof(ra->cache)) ? UT64_MAX : ra->cache_addr + sizeof(ra->cache);
		is_cached = ((addr != UT64_MAX) && (addr >= ra->cache_addr) && (addr_end < cache_addr_end));
	}

	if (!is_cached) {
		if (len > sizeof(ra->cache)) {
			len = sizeof(ra->cache);
		}
		analysis->iob.read_at(analysis->iob.io, addr, ra->cache, sizeof(ra->cache));
		ra->cache_addr = addr;
	}
	ssize_t delta = addr - ra->cache_addr;
	if (delta >= 0) {
		size_t length = sizeof(ra->cache) - delta;
		memcpy(buf, ra->cache + delta, RZ_MIN(len, length));
		return len;
	}
	return -1;
}

RZ_API int rz_analysis_function_resize(RzAnalysisFunction *fcn, int newsize) {
	rz_return_val_if_fail(fcn, false);
	if (newsize < 1) {
		return false;
	}

	RzAnalysis *analysis = fcn->analysis;

	// XXX this is something we should probably do for all the archs
	bool is_arm = analysis->cur->arch && !strncmp(analysis->cur->arch, "arm", 3);
	if (is_arm) {
		return true;
	}

	ut64 eof = fcn->addr + newsize;

	// in this loop we remove basic blocks and since we modify the
	// pvector size we cannot loop normally.
	size_t count = rz_pvector_len(fcn->bbs);
	for (size_t i = 0; i < count;) {
		RzAnalysisBlock *bb = (RzAnalysisBlock *)rz_pvector_at(fcn->bbs, i);
		if (bb->addr >= eof) {
			rz_analysis_function_remove_block(fcn, bb);
			// the size of the pvector is changed, so we update count.
			count = rz_pvector_len(fcn->bbs);
			continue;
		}
		if (bb->addr + bb->size >= eof) {
			rz_analysis_block_set_size(bb, eof - bb->addr);
			rz_analysis_block_update_hash(bb);
		}
		if (bb->jump != UT64_MAX && bb->jump >= eof) {
			bb->jump = UT64_MAX;
		}
		if (bb->fail != UT64_MAX && bb->fail >= eof) {
			bb->fail = UT64_MAX;
		}
		i++;
	}

	return true;
}

// Create a new 0-sized basic block inside the function
static RzAnalysisBlock *fcn_append_basic_block(RzAnalysis *analysis, RzAnalysisFunction *fcn, ut64 addr) {
	RzAnalysisBlock *bb = rz_analysis_create_block(analysis, addr, 0);
	if (!bb) {
		return NULL;
	}
	rz_analysis_function_add_block(fcn, bb);
	return bb;
}

#define gotoBeach(x) \
	ret = x; \
	goto beach;

static bool isInvalidMemory(RzAnalysis *analysis, const ut8 *buf, int len) {
	if (analysis->opt.nonull > 0) {
		int i;
		const int count = RZ_MIN(len, analysis->opt.nonull);
		for (i = 0; i < count; i++) {
			if (buf[i]) {
				break;
			}
		}
		if (i == count) {
			return true;
		}
	}
	return !memcmp(buf, "\xff\xff\xff\xff", RZ_MIN(len, 4));
}

static bool isSymbolNextInstruction(RzAnalysis *analysis, RzAnalysisOp *op) {
	rz_return_val_if_fail(analysis && op && analysis->flb.get_at, false);

	RzFlagItem *fi = analysis->flb.get_at(analysis->flb.f, op->addr + op->size, false);
	return (fi && fi->name && (strstr(fi->name, "imp.") || strstr(fi->name, "sym.") || strstr(fi->name, "entry") || strstr(fi->name, "main")));
}

/**
 * \brief Check a bounds comparison without relying on basic-block discovery order.
 */
static bool x86_call_pop_jmptbl_bound_at(RzAnalysis *analysis, ut64 addr, ut64 dispatch,
	RzRegItem *index, ut64 shift, RzAnalysisJmpTableParams *params) {
	ut8 buf[32];
	if (!analysis->iob.read_at(analysis->iob.io, addr, buf, sizeof(buf))) {
		return false;
	}
	RzAnalysisOp cmp = { 0 }, branch = { 0 };
	int size = rz_analysis_op(analysis, &cmp, addr, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_VAL);
	bool valid = size > 0 && size < sizeof(buf) && cmp.type == RZ_ANALYSIS_OP_TYPE_CMP &&
		cmp.dst && !cmp.dst->memref && cmp.dst->reg == index &&
		cmp.val < analysis->opt.jmptbl_maxcount;
	if (valid) {
		valid = rz_analysis_op(analysis, &branch, addr + size, buf + size,
				sizeof(buf) - size, RZ_ANALYSIS_OP_MASK_BASIC) > 0 &&
			branch.type == RZ_ANALYSIS_OP_TYPE_CJMP &&
			(branch.jump == dispatch || branch.fail == dispatch);
	}
	bool taken = branch.jump == dispatch;
	bool exclusive = taken ? branch.cond == RZ_TYPE_COND_LT : branch.cond == RZ_TYPE_COND_GE;
	bool inclusive = taken ? branch.cond == RZ_TYPE_COND_LE : branch.cond == RZ_TYPE_COND_GT;
	ut64 count = cmp.val + (inclusive ? 1 : 0);
	valid = valid && (exclusive || inclusive) && count > shift;
	if (valid) {
		params->table_count = count - shift;
		params->case_shift = shift;
		params->default_case = taken ? branch.fail : branch.jump;
	}
	rz_analysis_op_fini(&cmp);
	rz_analysis_op_fini(&branch);
	return valid;
}

/**
 * \brief Find a bounds check on a known control-flow path to the dispatch.
 *
 * The default path may reach the indirect jump before the bounds-check block
 * has been analyzed, so pending tasks must also be considered.
 */
static bool x86_call_pop_jmptbl_bounds(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	ut64 dispatch, RzRegItem *index, ut64 shift, RzAnalysisJmpTableParams *params) {
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *pred = *it;
		if (pred->ninstr < 2 || (pred->jump != dispatch && pred->fail != dispatch)) {
			continue;
		}
		ut64 addr = rz_analysis_block_get_op_addr(pred, pred->ninstr - 2);
		if (x86_call_pop_jmptbl_bound_at(analysis, addr, dispatch, index, shift, params)) {
			return true;
		}
	}
	RzAnalysisTaskItem *task;
	rz_vector_foreach (params->tasks, task) {
		if (task->fcn == fcn && x86_call_pop_jmptbl_bound_at(analysis, task->start_address, dispatch, index, shift, params)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Recognize x86-32 tables whose signed entries are added to a saved PC.
 *
 * A call to the next instruction followed by pop supplies the table base.
 * Keep this recognition within one basic block and require a bounds check;
 * otherwise a register jump is not enough evidence for a switch.
 */
static bool x86_call_pop_jmptbl(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzAnalysisBlock *block, const RzAnalysisOp *jump, RzAnalysisJmpTableParams *params) {
	if (jump->type != RZ_ANALYSIS_OP_TYPE_RJMP || !jump->reg ||
		block->ninstr < 4) {
		return false;
	}
	ut8 buf[64];
	int first = block->ninstr - 4;
	ut64 start = rz_analysis_block_get_op_addr(block, first);
	ut64 size = jump->addr - start;
	if (!size || size > sizeof(buf) ||
		!analysis->iob.read_at(analysis->iob.io, start, buf, size)) {
		return false;
	}
	RzAnalysisOp ops[4] = { 0 };
	bool valid = false;
	ut64 offset = 0;
	for (int i = 0; i < 3; i++) {
		if (offset >= size) {
			goto out;
		}
		int len = rz_analysis_op(analysis, &ops[i], start + offset,
			buf + offset, size - offset, RZ_ANALYSIS_OP_MASK_VAL);
		if (len < 1) {
			goto out;
		}
		offset += len;
	}
	RzAnalysisOp *call = &ops[0];
	RzAnalysisOp *pop = &ops[1];
	RzAnalysisOp *add = &ops[2];
	if (offset != size || call->type != RZ_ANALYSIS_OP_TYPE_CALL ||
		call->size != 5 || call->jump != pop->addr || pop->type != RZ_ANALYSIS_OP_TYPE_POP ||
		!pop->dst || !pop->dst->reg || pop->dst->reg->size != 32 ||
		add->type != RZ_ANALYSIS_OP_TYPE_ADD ||
		!add->dst || add->dst->memref || add->dst->reg != pop->dst->reg ||
		!RZ_STR_EQ(jump->reg, pop->dst->reg->name) ||
		!add->src[0] || add->src[0]->type != RZ_ANALYSIS_VAL_MEM ||
		add->src[0]->reg || !add->src[0]->regdelta || add->src[0]->mul != 4) {
		goto out;
	}
	RzRegItem *index = add->src[0]->regdelta;
	ut64 shift = 0;
	ut64 dispatch = start;
	if (first > 0) {
		ut64 addr = rz_analysis_block_get_op_addr(block, first - 1);
		ut64 len = start - addr;
		RzAnalysisOp *adjust = &ops[3];
		if (len && len <= sizeof(buf) && analysis->iob.read_at(analysis->iob.io, addr, buf, len) &&
			rz_analysis_op(analysis, adjust, addr, buf, len, RZ_ANALYSIS_OP_MASK_VAL) == len &&
			adjust->type == RZ_ANALYSIS_OP_TYPE_SUB && adjust->dst && !adjust->dst->memref &&
			adjust->dst->reg == index && adjust->val != UT64_MAX) {
			shift = adjust->val;
			dispatch = addr;
		}
	}
	if (!x86_call_pop_jmptbl_bounds(analysis, fcn, dispatch, index, shift, params)) {
		goto out;
	}
	params->jmptbl_loc = (ut32)add->src[0]->delta;
	params->jmptbl_off = pop->addr;
	params->entry_size = 4;
	params->relative = true;
	valid = true;
out:
	for (size_t i = 0; i < RZ_ARRAY_SIZE(ops); i++) {
		rz_analysis_op_fini(&ops[i]);
	}
	return valid;
}

static bool is_delta_pointer_table(ReadAhead *ra, RzAnalysis *analysis, ut64 addr, ut64 lea_ptr, ut64 *jmptbl_addr, ut64 *casetbl_addr, RzAnalysisOp *jmp_aop) {
	int i;
	ut64 dst;
	st32 jmptbl[64] = { 0 };
	/* check if current instruction is followed by an ujmp */
	ut8 buf[JMPTBL_LEA_SEARCH_SZ];
	RzAnalysisOp *aop = jmp_aop;
	RzAnalysisOp omov_aop = { 0 };
	RzAnalysisOp mov_aop = { 0 };
	RzAnalysisOp add_aop = { 0 };
	RzRegItem *reg_src = NULL, *o_reg_dst = NULL;
	RzAnalysisValue cur_scr, cur_dst = { 0 };
	read_ahead(ra, analysis, addr, buf, sizeof(buf));
	bool isValid = false;
	for (i = 0; i + 8 < JMPTBL_LEA_SEARCH_SZ; i++) {
		ut64 at = addr + i;
		int left = JMPTBL_LEA_SEARCH_SZ - i;
		rz_analysis_op_init(aop);
		int len = rz_analysis_op(analysis, aop, at, buf + i, left, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_HINT | RZ_ANALYSIS_OP_MASK_VAL);
		if (len < 1) {
			len = 1;
		}
		if (aop->type == RZ_ANALYSIS_OP_TYPE_UJMP || aop->type == RZ_ANALYSIS_OP_TYPE_RJMP) {
			isValid = true;
			break;
		} else if (aop->type == RZ_ANALYSIS_OP_TYPE_JMP || aop->type == RZ_ANALYSIS_OP_TYPE_CJMP) {
			break;
		}
		if (aop->type == RZ_ANALYSIS_OP_TYPE_MOV) {
			omov_aop = mov_aop;
			mov_aop = *aop;
			o_reg_dst = cur_dst.reg;
			if (mov_aop.dst) {
				cur_dst = *mov_aop.dst;
			}
			if (mov_aop.src[0]) {
				cur_scr = *mov_aop.src[0];
				reg_src = cur_scr.regdelta;
			}
		}
		if (aop->type == RZ_ANALYSIS_OP_TYPE_ADD) {
			add_aop = *aop;
		}
		rz_analysis_op_fini(aop);
		i += len - 1;
	}
	if (!isValid) {
		return false;
	}

	// check if we have a msvc 19xx style jump table using rva table entries
	// lea reg1, [base_addr]
	// mov reg2, dword [reg1 + tbl_off*4 + tbl_loc_off]
	// add reg2, reg1
	// jmp reg2
	if (mov_aop.type && add_aop.type && mov_aop.addr < add_aop.addr && add_aop.addr < jmp_aop->addr && mov_aop.disp && mov_aop.disp != UT64_MAX) {
		// disp in this case should be tbl_loc_off
		*jmptbl_addr += mov_aop.disp;
		if (o_reg_dst && reg_src && o_reg_dst->offset == reg_src->offset && omov_aop.disp != UT64_MAX) {
			// Special case for indirection
			// lea reg1, [base_addr]
			// movzx reg2, byte [reg1 + tbl_off + casetbl_loc_off]
			// mov reg3, dword [reg1 + reg2*4 + tbl_loc_off]
			// add reg3, reg1
			// jmp reg3
			*casetbl_addr += omov_aop.disp;
		}
	}

	/* check if jump table contains valid deltas */
	read_ahead(ra, analysis, *jmptbl_addr, (ut8 *)&jmptbl, 64);
	for (i = 0; i < 3; i++) {
		dst = lea_ptr + (st32)rz_read_le32(jmptbl + i);
		if (!analysis->iob.is_valid_offset(analysis->iob.io, dst, 0)) {
			RZ_LOG_VERBOSE("Jump table target is not valid: 0x%" PFMT64x "\n", dst);
			return false;
		}
		if (!UT64_ADD_OVFCHK(jmp_aop->addr, analysis->opt.jmptbl_maxoffset) &&
			dst > jmp_aop->addr + analysis->opt.jmptbl_maxoffset) {
			RZ_LOG_VERBOSE("Jump table target is too far away: 0x%" PFMT64x "\n", dst);
			return false;
		}
		if (analysis->opt.jmpabove && !UT64_SUB_OVFCHK(jmp_aop->addr, analysis->opt.jmptbl_maxoffset) &&
			dst < jmp_aop->addr - analysis->opt.jmptbl_maxoffset) {
			RZ_LOG_VERBOSE("Jump table target is too far away: 0x%" PFMT64x "\n", dst);
			return false;
		}
	}
	return true;
}

static ut64 try_get_cmpval_from_parents(RzAnalysis *analysis, RzAnalysisFunction *fcn, RzAnalysisBlock *my_bb, const char *cmp_reg) {
	rz_return_val_if_fail(fcn && fcn->bbs && cmp_reg, UT64_MAX);

	RzAnalysisBlock *tmp_bb;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		tmp_bb = (RzAnalysisBlock *)*it;
		if (tmp_bb->jump != my_bb->addr && tmp_bb->fail != my_bb->addr) {
			continue;
		}
		if (tmp_bb->cmpreg != cmp_reg) {
			continue;
		}
		if (tmp_bb->cond &&
			(tmp_bb->cond->type == RZ_TYPE_COND_HI ||
				tmp_bb->cond->type == RZ_TYPE_COND_GT)) {
			return tmp_bb->cmpval + 1;
		}
		return tmp_bb->cmpval;
	}
	return UT64_MAX;
}

static bool regs_exist(RzAnalysisValue *src, RzAnalysisValue *dst) {
	rz_return_val_if_fail(src && dst, false);
	return src->reg && dst->reg && src->reg->name && dst->reg->name;
}

// 0 if not skipped; 1 if skipped; 2 if skipped before
static int skip_hp(RzAnalysis *analysis, RzAnalysisFunction *fcn, RzAnalysisOp *op, RzAnalysisBlock *bb, ut64 addr,
	char *tmp_buf, int oplen, int un_idx, int *idx) {
	// this step is required in order to prevent infinite recursion in some cases
	if ((addr + un_idx - oplen) == fcn->addr) {
		// use addr instead of op->addr to mark repeat
		if (!analysis->flb.exist_at(analysis->flb.f, "skip", 4, addr)) {
			snprintf(tmp_buf + 5, MAX_FLG_NAME_SIZE - 6, "%" PFMT64u, addr);
			analysis->flb.set(analysis->flb.f, tmp_buf, addr, oplen);
			fcn->addr += oplen;
			rz_analysis_block_relocate(bb, bb->addr + oplen, bb->size - oplen);
			*idx = un_idx;
			return 1;
		}
		return 2;
	}
	return 0;
}

static bool purity_checked(HtUP *ht, RzAnalysisFunction *fcn) {
	bool checked;
	ht_up_find(ht, fcn->addr, &checked);
	return checked;
}

/*
 * Checks whether a given function is pure and sets its 'is_pure' field.
 * This function marks fcn 'not pure' if fcn, or any function called by fcn, accesses data
 * from outside, even if it only READS it.
 * Probably worth changing it in the future, so that it marks fcn 'impure' only when it
 * (or any function called by fcn) MODIFIES external data.
 */
static void check_purity(HtUP *ht, RzAnalysisFunction *fcn) {
	RzListIter *iter;
	RzList *xrefs = rz_analysis_function_get_xrefs_from(fcn);
	RzAnalysisXRef *xref;
	ht_up_insert(ht, fcn->addr, NULL);
	fcn->is_pure = true;
	rz_list_foreach (xrefs, iter, xref) {
		if (xref->type == RZ_ANALYSIS_XREF_TYPE_CALL || xref->type == RZ_ANALYSIS_XREF_TYPE_CODE) {
			RzAnalysisFunction *called_fcn = rz_analysis_get_fcn_in(fcn->analysis, xref->to, 0);
			if (!called_fcn) {
				continue;
			}
			if (!purity_checked(ht, called_fcn)) {
				check_purity(ht, called_fcn);
			}
			if (!called_fcn->is_pure) {
				fcn->is_pure = false;
				break;
			}
		}
		if (xref->type == RZ_ANALYSIS_XREF_TYPE_DATA) {
			fcn->is_pure = false;
			break;
		}
	}
	rz_list_free(xrefs);
}

static void analysis_le_addr_pair_free(RZ_NULLABLE AnalysisLeAddrPair *pair) {
	if (!pair) {
		return;
	}
	free(pair->reg_name);
	free(pair);
}

RZ_DEPRECATE RZ_API bool rz_analysis_le_addr_pair_reset(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, false);
	rz_list_free(analysis->leaddrs);
	analysis->leaddrs = rz_list_newf((RzListFree)analysis_le_addr_pair_free);
	return analysis->leaddrs != NULL;
}

static bool analysis_le_addr_pair_add(RZ_NONNULL RzAnalysis *analysis, ut64 op_addr, ut64 le_addr, RZ_NULLABLE const char *reg_name) {
	rz_return_val_if_fail(analysis, false);

	AnalysisLeAddrPair *pair = RZ_NEW(AnalysisLeAddrPair);
	if (!pair) {
		return false;
	}
	pair->op_addr = op_addr;
	pair->le_addr = le_addr;
	pair->reg_name = rz_str_dup(reg_name);

	if (rz_list_append(analysis->leaddrs, pair)) {
		return true;
	}

	analysis_le_addr_pair_free(pair);
	return false;
}

static RzAnalysisBlock *bbget(RzAnalysis *analysis, ut64 addr, bool jumpmid) {
	RzList *intersecting = rz_analysis_get_blocks_in(analysis, addr);
	RzListIter *iter;
	RzAnalysisBlock *bb;

	RzAnalysisBlock *ret = NULL;
	rz_list_foreach (intersecting, iter, bb) {
		ut64 eaddr = bb->addr + bb->size;
		if (((bb->addr >= eaddr && addr == bb->addr) ||
			    rz_analysis_block_contains(bb, addr)) &&
			(!jumpmid || rz_analysis_block_op_starts_at(bb, addr))) {
			if (analysis->opt.delay) {
				ut8 *buf = malloc(bb->size);
				if (analysis->iob.read_at(analysis->iob.io, bb->addr, buf, bb->size)) {
					const int last_instr_idx = bb->ninstr - 1;
					bool in_delay_slot = false;
					RzAnalysisOp op = { 0 };
					for (int i = last_instr_idx; i >= 0; i--) {
						const ut64 off = rz_analysis_block_get_op_offset(bb, i);
						const ut64 at = bb->addr + off;
						if (addr <= at || off >= bb->size) {
							continue;
						}
						rz_analysis_op_init(&op);
						int size = rz_analysis_op(analysis, &op, at, buf + off, bb->size - off, RZ_ANALYSIS_OP_MASK_BASIC);
						if (size > 0 && op.delay) {
							if (op.delay >= last_instr_idx - i) {
								in_delay_slot = true;
							}
							rz_analysis_op_fini(&op);
							break;
						}
						rz_analysis_op_fini(&op);
					}
					if (in_delay_slot) {
						free(buf);
						continue;
					}
				}
				free(buf);
			}
			ret = bb;
			break;
		}
	}
	rz_list_free(intersecting);
	return ret;
}

static inline bool op_is_set_bp(RzAnalysisOp *op, const char *bp_reg, const char *sp_reg) {
	bool has_dst_reg = op->dst && op->dst->reg && op->dst->reg->name;
	bool has_src_reg = op->src[0] && op->src[0]->reg && op->src[0]->reg->name;
	if (bp_reg && sp_reg && has_dst_reg && has_src_reg && !op->dst->memref) {
		return !strcmp(bp_reg, op->dst->reg->name) && !strcmp(sp_reg, op->src[0]->reg->name);
	}
	return false;
}

static inline bool does_arch_destroys_dst(const char *arch) {
	if (!arch) {
		return false;
	}
	return rz_str_startswith(arch, "arm") ||
		rz_str_startswith(arch, "riscv") ||
		rz_str_startswith(arch, "ppc");
}

/**
 * \brief Gives the offset of the frame pointer set by an operation from the stack pointer
 * \param analysis The analysis, for the bits
 * \param op The operation
 * \param sp The stack pointer before \p op, relative to the one at the entry of the function, or RZ_STACK_ADDR_INVALID
 * \param bp_reg The frame pointer register name, or NULL
 * \param sp_reg The stack pointer register name, or NULL
 * \param arch_destroys_dst true when the architecture sets the frame pointer with three operands
 *        instructions, i.e. `add fp, sp, #imm` (see does_arch_destroys_dst())
 * \param is_m68k true for m68k, whose `link` pushes the old frame pointer before setting it
 * \param bp_off Where the offset of the frame pointer below the entry stack pointer is written
 * \return true when \p op sets the frame pointer to the stack pointer plus a constant and \p sp is known,
 *         otherwise \p bp_off is unchanged
 */
static bool op_get_bp_off(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisOp *op, RzStackAddr sp, RZ_NULLABLE const char *bp_reg, RZ_NULLABLE const char *sp_reg, bool arch_destroys_dst, bool is_m68k, RZ_NONNULL RZ_OUT st64 *bp_off) {
	rz_return_val_if_fail(analysis && op && bp_off, false);
	if (sp == RZ_STACK_ADDR_INVALID || sp == ST64_MIN || !op_is_set_bp(op, bp_reg, sp_reg)) {
		return false;
	}
	const st64 neg_sp = -sp;
	switch (op->type & RZ_ANALYSIS_OP_TYPE_MASK) {
	case RZ_ANALYSIS_OP_TYPE_ADD:
		// i.e. `add fp, sp, #imm`, not `add fp, sp, r3`
		if (!arch_destroys_dst || !op->src[1] || op->src[1]->reg || ST64_SUB_OVFCHK(neg_sp, op->src[1]->imm)) {
			return false;
		}
		*bp_off = neg_sp - op->src[1]->imm;
		return true;
	case RZ_ANALYSIS_OP_TYPE_SUB:
		if (!arch_destroys_dst || !op->src[1] || op->src[1]->reg || ST64_ADD_OVFCHK(neg_sp, op->src[1]->imm)) {
			return false;
		}
		*bp_off = neg_sp + op->src[1]->imm;
		return true;
	case RZ_ANALYSIS_OP_TYPE_PUSH:
		if (!is_m68k || ST64_ADD_OVFCHK(neg_sp, analysis->bits / 8)) {
			return false;
		}
		// i.e. m68k link: the frame pointer is set after its old value is pushed
		// and before the stack frame is reserved.
		*bp_off = neg_sp + analysis->bits / 8;
		return true;
	case RZ_ANALYSIS_OP_TYPE_CMOV:
	case RZ_ANALYSIS_OP_TYPE_MOV:
		// i.e. `mov ebp, esp`, not `mov ebp, [esp + off]`
		if (op->src[0]->memref) {
			return false;
		}
		*bp_off = neg_sp;
		return true;
	case RZ_ANALYSIS_OP_TYPE_LEA:
		// i.e. `lea ebp, [esp + off]`, not `lea ebp, [esp + eax]`
		if (op->src[0]->regdelta || ST64_SUB_OVFCHK(neg_sp, op->src[0]->delta)) {
			return false;
		}
		*bp_off = neg_sp - op->src[0]->delta;
		return true;
	default:
		return false;
	}
}

/**
 * \brief Adds a delta to a stack address
 * \param sp The stack address
 * \param delta The delta
 * \return The sum, or RZ_STACK_ADDR_INVALID when \p sp is RZ_STACK_ADDR_INVALID or the sum overflows
 */
static RzStackAddr stack_addr_add(RzStackAddr sp, st64 delta) {
	if (sp == RZ_STACK_ADDR_INVALID || ST64_ADD_OVFCHK(sp, delta)) {
		return RZ_STACK_ADDR_INVALID;
	}
	return sp + delta;
}

/**
 * \brief Gives the stack pointer before an operation of a block
 * \param block The block
 * \param sp_entry The stack pointer at the entry of \p block, which can differ from block->sp_entry
 *        (i.e. for a function which takes \p block over), or RZ_STACK_ADDR_INVALID
 * \param i The index of the operation in \p block
 * \return The stack pointer, relative to the same one as \p sp_entry, or RZ_STACK_ADDR_INVALID when it is unknown
 *
 * Same as rz_analysis_block_get_sp_at(), without searching the index of the operation.
 */
static RzStackAddr block_get_sp_at_index(RZ_NONNULL RzAnalysisBlock *block, RzStackAddr sp_entry, size_t i) {
	rz_return_val_if_fail(block, RZ_STACK_ADDR_INVALID);
	const st16 delta = i ? rz_analysis_block_get_op_sp_delta(block, i - 1) : 0;
	return delta == ST16_MAX ? RZ_STACK_ADDR_INVALID : stack_addr_add(sp_entry, delta);
}

/**
 * \brief Finds the frame pointer set by the operations of a block
 * \param analysis The analysis
 * \param block The block
 * \param fcn The function whose frame pointer is set
 * \param sp_entry The stack pointer at the entry of \p block, relative to the one of \p fcn,
 *        or RZ_STACK_ADDR_INVALID
 * \param bp_reg See op_get_bp_off()
 * \param sp_reg See op_get_bp_off()
 * \param arch_destroys_dst See op_get_bp_off()
 * \param is_m68k See op_get_bp_off()
 *
 * Used for the blocks a function takes over from another one: they are not analyzed
 * again, so the frame pointer they set would be lost otherwise.
 */
static void block_update_bp_off(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisBlock *block, RZ_NONNULL RzAnalysisFunction *fcn, RzStackAddr sp_entry, RZ_NULLABLE const char *bp_reg, RZ_NULLABLE const char *sp_reg, bool arch_destroys_dst, bool is_m68k) {
	rz_return_if_fail(analysis && block && fcn);
	if (sp_entry == RZ_STACK_ADDR_INVALID || !bp_reg || !sp_reg || !block->size || !block->ninstr) {
		return;
	}
	// zeroed: the read does not fill the unmapped bytes
	ut8 *buf = RZ_NEWS0(ut8, block->size);
	if (!buf) {
		return;
	}
	if (!analysis->iob.read_at(analysis->iob.io, block->addr, buf, block->size)) {
		free(buf);
		return;
	}
	for (size_t i = 0; i < block->ninstr; i++) {
		ut64 addr = rz_analysis_block_get_op_addr(block, i);
		if (addr == UT64_MAX || addr < block->addr) {
			continue;
		}
		ut64 idx = addr - block->addr;
		if (idx >= block->size) {
			continue;
		}
		RzStackAddr sp = block_get_sp_at_index(block, sp_entry, i);
		if (sp == RZ_STACK_ADDR_INVALID) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		rz_analysis_op_init(&op);
		if (rz_analysis_op(analysis, &op, addr, buf + idx, block->size - idx, RZ_ANALYSIS_OP_MASK_VAL) > 0) {
			op_get_bp_off(analysis, &op, sp, bp_reg, sp_reg, arch_destroys_dst, is_m68k, &fcn->bp_off);
		}
		rz_analysis_op_fini(&op);
	}
	free(buf);
}

/**
 * \brief Gives the name of a stack variable taken over by another function
 * \param other_fcn The function which had the variable
 * \param other_var The variable
 * \param our_fcn The function which takes it over
 * \param stack_off The offset of the variable in \p our_fcn
 * \return The name, or NULL on failure
 *
 * The name given by rizin (i.e. var_10h) is the one of the new offset; any other
 * name (i.e. from the user or from the types) is kept.
 */
static RZ_OWN char *takeover_var_name(RZ_NONNULL RzAnalysisFunction *other_fcn, RZ_NONNULL RzAnalysisVar *other_var, RZ_NONNULL RzAnalysisFunction *our_fcn, RzStackAddr stack_off) {
	rz_return_val_if_fail(other_fcn && other_var && our_fcn, NULL);
	if (other_var->storage.type != RZ_ANALYSIS_VAR_STORAGE_STACK || other_var->storage.stack_off == stack_off) {
		return rz_str_dup(other_var->name);
	}
	char *autoname = rz_analysis_stack_var_autoname(other_fcn, other_var->storage.stack_off);
	bool is_autoname = autoname && !strcmp(autoname, other_var->name);
	free(autoname);
	return is_autoname ? rz_analysis_stack_var_autoname(our_fcn, stack_off) : rz_str_dup(other_var->name);
}

typedef struct {
	RzAnalysisFunction *fcn;
	RzAnalysisBlock *start_block; ///< The block where fcn starts
	const RzStackAddr sp; ///< The stack pointer of fcn at start_block
	const st64 stack_diff; ///< Added to a stack pointer of the other functions to make it relative to the one of fcn
	const char *bp_reg;
	const char *sp_reg;
	const bool stack_known; ///< Whether stack_diff is known
	const bool arch_destroys_dst;
	const bool is_m68k;
} BlockTakeoverCtx;

/**
 * \brief Gives the stack pointer at the entry of a block, in the function which takes it over
 * \param ctx The takeover
 * \param block The block, not yet taken over
 * \return The stack pointer, relative to the one at the entry of the function of \p ctx,
 *         or RZ_STACK_ADDR_INVALID when it is unknown
 *
 * The block where the function starts has its stack pointer even when the other functions
 * do not know theirs there; the blocks after it are then unknown.
 */
static RzStackAddr takeover_block_sp_entry(RZ_NONNULL BlockTakeoverCtx *ctx, RZ_NONNULL RzAnalysisBlock *block) {
	rz_return_val_if_fail(ctx && block, RZ_STACK_ADDR_INVALID);
	if (block == ctx->start_block) {
		return ctx->sp;
	}
	return ctx->stack_known ? stack_addr_add(block->sp_entry, ctx->stack_diff) : RZ_STACK_ADDR_INVALID;
}

/**
 * \brief Gives the offset of a stack variable access in the function which takes it over
 * \param ctx The takeover
 * \param block The block of the access, not yet taken over
 * \param var The variable of the other function
 * \param acc The access
 * \param sp_entry The stack pointer at the entry of \p block, see takeover_block_sp_entry()
 * \param i The index in \p block of the operation of the access
 * \return The offset from the stack pointer at the entry of the function of \p ctx,
 *         or RZ_STACK_ADDR_INVALID when it is unknown or overflows
 *
 * The offset is computed again from the register and the displacement of the access, as
 * rz_analysis_extract_vars() does: the other function can have another frame pointer at
 * that address, or none at all (i.e. on its path to the block).
 */
static RzStackAddr takeover_stack_off(RZ_NONNULL BlockTakeoverCtx *ctx, RZ_NONNULL RzAnalysisBlock *block, RZ_NONNULL RzAnalysisVar *var, RZ_NONNULL RzAnalysisVarAccess *acc, RzStackAddr sp_entry, size_t i) {
	rz_return_val_if_fail(ctx && block && var && acc, RZ_STACK_ADDR_INVALID);
	if (acc->reg && ctx->bp_reg && !strcmp(acc->reg, ctx->bp_reg)) {
		if (ST64_SUB_OVFCHK(acc->reg_addend, ctx->fcn->bp_off)) {
			return RZ_STACK_ADDR_INVALID;
		}
		return acc->reg_addend - ctx->fcn->bp_off;
	}
	if (acc->reg && ctx->sp_reg && !strcmp(acc->reg, ctx->sp_reg)) {
		// an unknown stack pointer gives an unknown offset, as in rz_analysis_extract_vars()
		return stack_addr_add(block_get_sp_at_index(block, sp_entry, i), acc->reg_addend);
	}
	if (!ctx->stack_known) {
		return var->storage.stack_off;
	}
	return stack_addr_add(var->storage.stack_off, ctx->stack_diff);
}

/**
 * \brief Tells whether a variable can be at a stack offset
 * \param stack_off The offset from the stack pointer at the entry of the function
 * \return false for the return address (0) and for unknown offsets, as in rz_analysis_extract_vars()
 */
static bool stack_off_is_var(RzStackAddr stack_off) {
	return stack_off && stack_off != ST64_MIN && stack_off != RZ_STACK_ADDR_INVALID;
}

/**
 * \brief Tells whether a block is not taken over, because another function starts there
 * \param block The block
 * \return true when a function starts at \p block
 */
static bool block_starts_function(RZ_NONNULL RzAnalysisBlock *block) {
	RzListIter *it;
	RzAnalysisFunction *fcn;
	rz_list_foreach (block->fcns, it, fcn) {
		if (fcn->addr == block->addr) {
			return true;
		}
	}
	return false;
}

static bool fcn_takeover_block_bp_cb(RzAnalysisBlock *block, void *user) {
	BlockTakeoverCtx *ctx = user;
	if (block_starts_function(block)) {
		return false;
	}
	block_update_bp_off(ctx->fcn->analysis, block, ctx->fcn, takeover_block_sp_entry(ctx, block), ctx->bp_reg, ctx->sp_reg, ctx->arch_destroys_dst, ctx->is_m68k);
	return true;
}

static bool fcn_takeover_block_recursive_followthrough_cb(RzAnalysisBlock *block, void *user) {
	BlockTakeoverCtx *ctx = user;
	RzAnalysisFunction *our_fcn = ctx->fcn;
	if (block_starts_function(block)) {
		return false;
	}
	// computed before block->sp_entry is changed
	const RzStackAddr sp_entry = takeover_block_sp_entry(ctx, block);
	rz_analysis_block_ref(block);
	while (!rz_list_empty(block->fcns)) {
		RzAnalysisFunction *other_fcn = rz_list_first_val(block->fcns);
		// Steal vars from this block
		size_t i;
		for (i = 0; i < block->ninstr; i++) {
			const ut64 addr = rz_analysis_block_get_op_addr(block, i);
			RzPVector *vars_used = rz_analysis_function_get_vars_used_at(other_fcn, addr);
			if (!vars_used) {
				continue;
			}
			// vars_used will get modified if rz_analysis_var_remove_access_at gets called
			RzPVector *cloned_vars_used = rz_pvector_clone(vars_used);
			if (!cloned_vars_used) {
				continue;
			}
			void **it;
			rz_pvector_foreach (cloned_vars_used, it) {
				RzAnalysisVar *other_var = *it;
				if (other_fcn == our_fcn && !rz_pvector_contains(&other_fcn->vars, other_var)) {
					continue;
				}
				RzAnalysisVarAccess *acc = rz_analysis_var_get_access_at(other_var, addr);
				const bool has_acc = acc != NULL;
				const char *acc_reg = has_acc ? acc->reg : NULL;
				const int acc_type = has_acc ? acc->type : 0;
				const st64 acc_addend = has_acc ? acc->reg_addend : 0;
				RzAnalysisVarStorage stor = other_var->storage;
				if (has_acc && stor.type == RZ_ANALYSIS_VAR_STORAGE_STACK) {
					stor.stack_off = takeover_stack_off(ctx, block, other_var, acc, sp_entry, i);
				}
				// the access is dropped when there cannot be a variable at its offset in our_fcn
				bool keep = stor.type != RZ_ANALYSIS_VAR_STORAGE_STACK || stack_off_is_var(stor.stack_off);
				RzAnalysisVar *our_var = keep ? rz_analysis_function_get_var_at(our_fcn, &stor) : NULL;
				if (keep && !our_var) {
					char *name = takeover_var_name(other_fcn, other_var, our_fcn, stor.stack_off);
					our_var = name ? rz_analysis_function_set_var(our_fcn, &stor, other_var->type, 0, name) : NULL;
					free(name);
				}
				if (our_var && has_acc) {
					rz_analysis_var_set_access(our_var, acc_reg, addr, acc_type, acc_addend);
				}
				if (our_var != other_var && (other_fcn != our_fcn || rz_pvector_contains(&other_fcn->vars, other_var))) {
					rz_analysis_var_remove_access_at(other_var, addr);
					if (rz_vector_empty(&other_var->accesses)) {
						rz_analysis_function_delete_var(other_fcn, other_var);
					}
				}
			}
			rz_pvector_free(cloned_vars_used);
		}

		// TODO: remove block->ninstr from other_fcn considering delay slots
		rz_analysis_function_remove_block(other_fcn, block);
	}
	block->sp_entry = sp_entry;
	rz_analysis_function_add_block(our_fcn, block);
	// TODO: add block->ninstr from our_fcn considering delay slots
	rz_analysis_block_unref(block);
	return true;
}

// Remove block and all of its recursive successors from all its functions and add them only to fcn
static void fcn_takeover_block_recursive(RzAnalysisFunction *fcn, RzAnalysisBlock *start_block, RzStackAddr sp) {
	const char *arch = fcn->analysis->cur ? fcn->analysis->cur->arch : NULL;
	const bool stack_known = sp != RZ_STACK_ADDR_INVALID && start_block->sp_entry != RZ_STACK_ADDR_INVALID &&
		!ST64_SUB_OVFCHK(sp, start_block->sp_entry);
	BlockTakeoverCtx ctx = {
		.fcn = fcn,
		.start_block = start_block,
		.sp = sp,
		.stack_diff = stack_known ? sp - start_block->sp_entry : 0,
		.bp_reg = rz_reg_get_name(fcn->analysis->reg, RZ_REG_NAME_BP),
		.sp_reg = rz_reg_get_name(fcn->analysis->reg, RZ_REG_NAME_SP),
		.stack_known = stack_known,
		.arch_destroys_dst = does_arch_destroys_dst(arch),
		.is_m68k = arch && !strncmp(arch, "m68k", 4),
	};
	// the frame pointer is needed by the variables of all the blocks, so it is found first.
	if (ctx.bp_reg && ctx.sp_reg) {
		if (ctx.stack_known) {
			rz_analysis_block_recurse_followthrough(start_block, fcn_takeover_block_bp_cb, &ctx);
		} else {
			// only the stack of the first block is known, i.e. where the prologue sets the frame pointer.
			block_update_bp_off(fcn->analysis, start_block, fcn, sp, ctx.bp_reg, ctx.sp_reg, ctx.arch_destroys_dst, ctx.is_m68k);
		}
	}
	rz_analysis_block_recurse_followthrough(start_block, fcn_takeover_block_recursive_followthrough_cb, &ctx);
}

static const char *retpoline_reg(RzAnalysis *analysis, ut64 addr) {
	RzFlagItem *flag = analysis->cb.flag_get(analysis->flb.f, addr);
	if (flag) {
		const char *token = "x86_indirect_thunk_";
		const char *thunk = strstr(flag->name, token);
		if (thunk) {
			return thunk + strlen(token);
		}
	}
	// TODO: implement following code analysis check for stripped binaries:
	// 1) op(addr).type == CALL
	// 2) call_dest = op(addr).addr
	// 3) op(call_dest).type == STORE
	// 4) op(call_dest + op(call_dest).size).type == RET
	// [0x00000a65]> pid 6
	// 0x00000a65  sym.__x86_indirect_thunk_rax:
	// 0x00000a65  .------- e807000000  call 0xa71
	// 0x00000a6a  |              f390  pause
	// 0x00000a6c  |            0faee8  lfence
	// 0x00000a6f  |              ebf9  jmp 0xa6a
	// 0x00000a71  `---->     48890424  mov qword [rsp], rax
	// 0x00000a75                   c3  ret
	return NULL;
}

static void analyze_retpoline(RzAnalysis *analysis, RzAnalysisOp *op) {
	if (analysis->opt.retpoline && (op->type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_JMP) {
		const char *rr = retpoline_reg(analysis, op->jump);
		if (rr) {
			op->type = RZ_ANALYSIS_OP_TYPE_RJMP;
			op->reg = rr;
		}
	}
}

/**
 * \brief Record an additional data xref to the pointer loaded by a pointer-sized load.
 *
 * Loads of pointer-sized values from a computable address, such as ARM
 * PC-relative literal pools (`ldr r4, [pc, #imm]`) or MIPS GOT slots, usually
 * load a pointer to the data that the function actually accesses. Resolving
 * this single level of indirection makes the datarefs of a function contain
 * the final destination and not only the intermediate pointer, which is what
 * other tools (e.g. IDA) show for such instructions.
 *
 * For memory MOVs, record the reference from the pointer slot instead of the
 * instruction, so references to global pointers also lead to their pointees.
 *
 * The direct xref to the pointer location itself is kept, the pointer is only
 * followed when its value is a valid (readable and mapped) address, and no
 * recursion is performed. Like the ESIL analysis, values below 0x100 and
 * all-ones values are not taken as pointers, since NULL or unrelocated slots
 * hold them.
 */
static void analysis_fcn_follow_pointer_load(RzAnalysis *analysis, const RzAnalysisOp *op, ut64 from) {
	RzIOBind *iob = &analysis->iob;
	if (!iob->read_at) {
		return;
	}
	ut8 buf[8] = { 0 };
	if (!iob->read_at(iob->io, op->ptr, buf, op->refptr)) {
		return;
	}
	ut64 ref = rz_read_ble(buf, analysis->big_endian, op->refptr * 8);
	if (ref < 0x100 || ref == UT32_MAX || ref == UT64_MAX || ref == op->ptr) {
		return;
	}
	// rz_analysis_xrefs_set() itself discards targets that are not valid
	// (readable and mapped) addresses.
	rz_analysis_xrefs_set(analysis, from, ref, RZ_ANALYSIS_XREF_TYPE_DATA);
}

/**
 * \brief Exclude register moves, stores and partial reads when following pointers.
 */
static inline bool op_is_pointer_sized_mov_load(const RzAnalysisOp *op, int bits) {
	return (op->type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_MOV &&
		(op->direction & RZ_ANALYSIS_OP_DIR_READ) &&
		(op->refptr == 4 || op->refptr == 8) && op->refptr == bits / 8;
}

/**
 * \brief Exclude conditional moves and stores when tracking a known register value.
 */
static inline bool op_is_reg_mov_imm(const RzAnalysisOp *op) {
	return op->type == RZ_ANALYSIS_OP_TYPE_MOV && op->dst && !op->dst->memref &&
		op->dst->reg && op->dst->reg->name && op->val > 0 && op->val != UT64_MAX;
}

#define CFG_REPAIR_MAX_ROUNDS 8

static void cfg_repair_prune_unreachable_bbs(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!fcn || !fcn->bbs || rz_pvector_empty(fcn->bbs)) {
		return;
	}
	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	if (!fcn_bbs) {
		return;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb) {
			ht_up_insert(fcn_bbs, bb->addr, bb);
		}
	}
	RzAnalysisBlock *entry = ht_up_find(fcn_bbs, fcn->addr, NULL);
	if (!entry) {
		ht_up_free(fcn_bbs);
		return;
	}
	HtUP *visited = ht_up_new(NULL, NULL);
	if (!visited) {
		ht_up_free(fcn_bbs);
		return;
	}
	RzPVector queue;
	rz_pvector_init(&queue, NULL);
	ht_up_insert(visited, entry->addr, entry);
	rz_pvector_push(&queue, entry);

	/* Keep exception/SEH catch handler roots belonging to this function alive */
	if (analysis && analysis->opt.trycatch && analysis->binb.get_trycatch && analysis->binb.bin) {
		RzPVector *tcs = analysis->binb.get_trycatch(analysis->binb.bin);
		if (tcs) {
			void **tc_it;
			rz_pvector_foreach (tcs, tc_it) {
				RzBinTrycatch *tc = *tc_it;
				if (!tc || !tc->handler || ht_up_find(visited, tc->handler, NULL)) {
					continue;
				}
				RzAnalysisBlock *hb = ht_up_find(fcn_bbs, tc->handler, NULL);
				if (hb) {
					ht_up_insert(visited, hb->addr, hb);
					rz_pvector_push(&queue, hb);
				}
			}
		}
	}

	size_t head = 0;
	while (head < rz_pvector_len(&queue)) {
		RzAnalysisBlock *cur = rz_pvector_at(&queue, head++);
		ut64 nexts[2] = { cur->jump, cur->fail };
		for (int k = 0; k < 2; k++) {
			if (nexts[k] != UT64_MAX && !ht_up_find(visited, nexts[k], NULL)) {
				RzAnalysisBlock *nb = ht_up_find(fcn_bbs, nexts[k], NULL);
				if (nb) {
					ht_up_insert(visited, nb->addr, nb);
					rz_pvector_push(&queue, nb);
				}
			}
		}
		if (cur->switch_op && cur->switch_op->cases) {
			void **cit;
			rz_pvector_foreach (cur->switch_op->cases, cit) {
				RzAnalysisCaseOp *cop = *cit;
				if (cop && cop->jump != UT64_MAX && !ht_up_find(visited, cop->jump, NULL)) {
					RzAnalysisBlock *nb = ht_up_find(fcn_bbs, cop->jump, NULL);
					if (nb) {
						ht_up_insert(visited, nb->addr, nb);
						rz_pvector_push(&queue, nb);
					}
				}
			}
		}
	}

	RzPVector to_remove;
	rz_pvector_init(&to_remove, NULL);
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb && !ht_up_find(visited, bb->addr, NULL)) {
			rz_pvector_push(&to_remove, bb);
		}
	}
	rz_pvector_foreach (&to_remove, it) {
		RzAnalysisBlock *dead = *it;
		rz_analysis_function_remove_block(fcn, dead);
	}
	rz_pvector_fini(&to_remove);
	rz_pvector_fini(&queue);
	ht_up_free(visited);
	ht_up_free(fcn_bbs);
}

static bool cfg_repair_lift_op_at(RzAnalysis *analysis, ut64 addr, RzAnalysisOpMask mask, RzAnalysisOp *op_out) {
	ut8 buf[32] = { 0 };
	int nread = analysis->iob.nread_at
		? analysis->iob.nread_at(analysis->iob.io, addr, buf, sizeof(buf))
		: (analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, addr, buf, sizeof(buf)) ? (int)sizeof(buf) : 0);
	if (nread <= 0) {
		return false;
	}
	rz_analysis_op_init(op_out);
	int sz = rz_analysis_op(analysis, op_out, addr, buf, nread, mask);
	if (sz <= 0) {
		rz_analysis_op_fini(op_out);
		return false;
	}
	return true;
}

static bool cfg_repair_get_bb_term_op(RzAnalysis *analysis, RzAnalysisBlock *bb, RzAnalysisOp *op_out) {
	if (!bb || !bb->ninstr) {
		return false;
	}
	if (analysis->opt.delay && bb->ninstr >= 2) {
		ut64 prev_addr = rz_analysis_block_get_op_addr(bb, bb->ninstr - 2);
		if (prev_addr != UT64_MAX &&
			cfg_repair_lift_op_at(analysis, prev_addr, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL, op_out)) {
			ut32 pt = op_out->type & RZ_ANALYSIS_OP_TYPE_MASK;
			if (op_out->delay > 0 &&
				(pt == RZ_ANALYSIS_OP_TYPE_CJMP || pt == RZ_ANALYSIS_OP_TYPE_UJMP ||
					pt == RZ_ANALYSIS_OP_TYPE_JMP || pt == RZ_ANALYSIS_OP_TYPE_RET ||
					op_out->type == RZ_ANALYSIS_OP_TYPE_MJMP)) {
				return true;
			}
			rz_analysis_op_fini(op_out);
		}
	}
	ut64 last_addr = rz_analysis_block_get_op_addr(bb, bb->ninstr - 1);
	if (last_addr == UT64_MAX) {
		return false;
	}
	return cfg_repair_lift_op_at(analysis, last_addr, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL, op_out);
}

static ut64 cfg_repair_resolve_trampoline(HtUP /*<RzAnalysisBlock *>*/ *tramp_bbs, ut64 start) {
	ut64 cur = start;
	ut64 seen[64];
	for (size_t hops = 0; hops < RZ_ARRAY_SIZE(seen); hops++) {
		RzAnalysisBlock *tbb = ht_up_find(tramp_bbs, cur, NULL);
		if (!tbb) {
			return cur;
		}
		for (size_t k = 0; k < hops; k++) {
			if (seen[k] == cur) {
				return start;
			}
		}
		seen[hops] = cur;
		cur = tbb->jump;
	}
	return start;
}

/**
 * \brief Collapse chains of pure 1-instruction unconditional JMP trampoline blocks inside \p fcn.
 *
 * Bypasses intermediate intra-function jump-over-junk trampolines (e.g. SmokeLoader
 * jmp +N -> jmp -M -> real_bb) by redirecting predecessor edges directly to the final
 * non-trampoline target so unreachable trampolines can be pruned. Never bypasses the
 * function entry block, trycatch handlers, external tail-calls, delay-slot jumps,
 * indirect jumps, or trampoline cycles.
 */
static bool cfg_repair_fcn_trampoline_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!analysis || !fcn || !fcn->bbs || rz_pvector_len(fcn->bbs) < 2 || !analysis->iob.io) {
		return false;
	}
	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	HtUP *tramp_bbs = ht_up_new(NULL, NULL);
	HtUP *tc_handlers = NULL;
	if (!fcn_bbs || !tramp_bbs) {
		ht_up_free(fcn_bbs);
		ht_up_free(tramp_bbs);
		return false;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (bb) {
			ht_up_insert(fcn_bbs, bb->addr, bb);
		}
	}
	if (analysis->opt.trycatch && analysis->binb.get_trycatch && analysis->binb.bin) {
		RzPVector *tcs = analysis->binb.get_trycatch(analysis->binb.bin);
		if (tcs && !rz_pvector_empty(tcs)) {
			tc_handlers = ht_up_new(NULL, NULL);
			if (tc_handlers) {
				void **tc_it;
				rz_pvector_foreach (tcs, tc_it) {
					RzBinTrycatch *tc = *tc_it;
					if (tc && tc->handler) {
						ht_up_insert(tc_handlers, tc->handler, tc);
					}
				}
			}
		}
	}
	bool breaked = false;
	rz_pvector_foreach (fcn->bbs, it) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			breaked = true;
			break;
		}
		RzAnalysisBlock *bb = *it;
		if (!bb || bb->addr == fcn->addr || bb->ninstr != 1 || bb->switch_op ||
			bb->fail != UT64_MAX || bb->jump == UT64_MAX || bb->jump == bb->addr ||
			!ht_up_find(fcn_bbs, bb->jump, NULL) ||
			(tc_handlers && ht_up_find(tc_handlers, bb->addr, NULL))) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (cfg_repair_lift_op_at(analysis, bb->addr, RZ_ANALYSIS_OP_MASK_BASIC, &op)) {
			if (op.type == RZ_ANALYSIS_OP_TYPE_JMP && !op.delay) {
				ht_up_insert(tramp_bbs, bb->addr, bb);
			}
			rz_analysis_op_fini(&op);
		}
	}
	bool changed = false;
	if (!breaked && ht_up_size(tramp_bbs) > 0) {
		rz_pvector_foreach (fcn->bbs, it) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			RzAnalysisBlock *bb = *it;
			if (!bb || ht_up_find(tramp_bbs, bb->addr, NULL)) {
				continue;
			}
			if (bb->jump != UT64_MAX) {
				ut64 dest = cfg_repair_resolve_trampoline(tramp_bbs, bb->jump);
				if (dest != bb->jump) {
					bb->jump = dest;
					changed = true;
				}
			}
			if (bb->fail != UT64_MAX) {
				ut64 dest = cfg_repair_resolve_trampoline(tramp_bbs, bb->fail);
				if (dest != bb->fail) {
					bb->fail = dest;
					changed = true;
				}
			}
			if (bb->jump != UT64_MAX && bb->jump == bb->fail) {
				bb->fail = UT64_MAX;
				changed = true;
			}
			if (bb->switch_op && bb->switch_op->cases) {
				void **cit;
				rz_pvector_foreach (bb->switch_op->cases, cit) {
					RzAnalysisCaseOp *cop = *cit;
					if (cop && cop->jump != UT64_MAX) {
						ut64 dest = cfg_repair_resolve_trampoline(tramp_bbs, cop->jump);
						if (dest != cop->jump) {
							cop->jump = dest;
							changed = true;
						}
					}
				}
			}
		}
	}
	ht_up_free(tc_handlers);
	ht_up_free(tramp_bbs);
	ht_up_free(fcn_bbs);
	return changed;
}

/**
 * \brief Post-split single-block indirect jump and push+ret resolution pass.
 *
 * Runs only after run_analysis_tasks() has split all jump-target join points so
 * shared indirect-jump or return epilogues cannot be falsely rewritten using
 * a single predecessor's register or stack state.
 */
static bool cfg_repair_fcn_indirect_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks) {
	if (!analysis || !analysis->opt.deobf_cfg || !fcn || !fcn->bbs || !analysis->iob.io) {
		return false;
	}
	bool is_arm32 = analysis->cur && analysis->cur->arch &&
		RZ_STR_EQ(analysis->cur->arch, "arm") &&
		(analysis->bits == 16 || analysis->bits == 32);
	bool added = false;
	size_t n_bbs = rz_pvector_len(fcn->bbs);
	for (size_t i = 0; i < n_bbs; i++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, i);
		if (!bb || !bb->ninstr || bb->switch_op || bb->jump != UT64_MAX || bb->fail != UT64_MAX) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (!cfg_repair_get_bb_term_op(analysis, bb, &op)) {
			continue;
		}
		ut32 op_type = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
		bool is_candidate =
			(op_type == RZ_ANALYSIS_OP_TYPE_UJMP || op.type == RZ_ANALYSIS_OP_TYPE_MJMP ||
				(op_type == RZ_ANALYSIS_OP_TYPE_RET && op.cond == RZ_TYPE_COND_AL));
		if (is_candidate) {
			RzILAbsStepResult step = { 0 };
			if (rz_analysis_cfg_repair_eval_bb(analysis, bb, &op, &step) &&
				!step.unmodeled && step.has_jmp && step.jmp_is_const) {
				ut64 target = step.jmp_target;
				bool set_thumb_hint = false;
				if (is_arm32 && (target & 1ULL)) {
					target &= ~1ULL;
					set_thumb_hint = true;
				}
				if (target != op.addr && rz_analysis_cfg_repair_is_valid_target(analysis, target)) {
					if (set_thumb_hint) {
						rz_analysis_hint_set_bits(analysis, target, 16);
					}
					bb->jump = target;
					bb->fail = UT64_MAX;
					rz_analysis_hint_set_jump(analysis, op.addr, target);
					rz_analysis_xrefs_set(analysis, op.addr, target, RZ_ANALYSIS_XREF_TYPE_CODE);
					RzStackAddr next_sp = rz_analysis_block_get_sp_at_end(bb);
					if (next_sp == RZ_STACK_ADDR_INVALID) {
						next_sp = bb->sp_entry;
					}
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, target, next_sp);
					added = true;
				}
			}
		}
		rz_analysis_op_fini(&op);
	}
	return added;
}

static void cfg_repair_fold_cjmp_edge(RzAnalysis *analysis, RzAnalysisBlock *bb, const RzAnalysisOp *op,
	ut64 live_target, ut64 dead_target) {
	if (dead_target != UT64_MAX && dead_target != live_target) {
		rz_analysis_xrefs_deln(analysis, op->addr, dead_target, RZ_ANALYSIS_XREF_TYPE_CODE);
	}
	if (op->jump != UT64_MAX && op->jump != live_target && op->jump != dead_target) {
		rz_analysis_xrefs_deln(analysis, op->addr, op->jump, RZ_ANALYSIS_XREF_TYPE_CODE);
	}
	if (op->fail != UT64_MAX && op->fail != live_target && op->fail != dead_target) {
		rz_analysis_xrefs_deln(analysis, op->addr, op->fail, RZ_ANALYSIS_XREF_TYPE_CODE);
	}
	bb->jump = live_target;
	bb->fail = UT64_MAX;
	rz_analysis_hint_set_jump(analysis, op->addr, live_target);
	rz_analysis_hint_set_fail(analysis, op->addr, UT64_MAX);
	rz_analysis_xrefs_set(analysis, op->addr, live_target, RZ_ANALYSIS_XREF_TYPE_CODE);
}

/**
 * \brief Post-split opaque CJMP, complementary jcc/jncc, and trampoline folding pass over finalized basic blocks.
 *
 * Runs only after run_analysis_tasks() has split all jump-target join points,
 * guaranteeing that no evaluated basic block contains interior incoming edges.
 */
static void cfg_repair_fcn_opaque_pass(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!analysis || !analysis->opt.deobf_cfg || !fcn || !fcn->bbs || !analysis->iob.io) {
		return;
	}
	bool pruned = false;
	if (!rz_interrupt_is_breaked(analysis->intr) && cfg_repair_fcn_trampoline_pass(analysis, fcn)) {
		pruned = true;
	}
	HtUP *fcn_bbs = ht_up_new(NULL, NULL);
	void **it;
	if (fcn_bbs) {
		rz_pvector_foreach (fcn->bbs, it) {
			RzAnalysisBlock *bb = *it;
			if (bb) {
				ht_up_insert(fcn_bbs, bb->addr, bb);
			}
		}
	}
	rz_pvector_foreach (fcn->bbs, it) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzAnalysisBlock *bb = *it;
		if (!bb || !bb->ninstr || bb->switch_op ||
			bb->jump == UT64_MAX || bb->fail == UT64_MAX || bb->jump == bb->addr) {
			continue;
		}
		RzAnalysisOp op = { 0 };
		if (!cfg_repair_get_bb_term_op(analysis, bb, &op)) {
			continue;
		}
		bool folded = false;
		if ((op.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CJMP) {
			if (bb->jump == bb->fail && rz_analysis_cfg_repair_is_valid_target(analysis, bb->jump)) {
				cfg_repair_fold_cjmp_edge(analysis, bb, &op, bb->jump, UT64_MAX);
				folded = true;
			}
			RzILAbsStepResult step = { 0 };
			if (!folded && rz_analysis_cfg_repair_eval_bb(analysis, bb, &op, &step) &&
				!step.unmodeled && step.has_branch && step.branch_known) {
				ut64 live_target = UT64_MAX;
				ut64 dead_target = UT64_MAX;
				if (step.has_jmp) {
					if (step.jmp_is_const && step.jmp_target == op.jump) {
						live_target = bb->jump;
						dead_target = bb->fail;
					}
				} else {
					live_target = bb->fail;
					dead_target = bb->jump;
				}
				if (live_target != UT64_MAX && rz_analysis_cfg_repair_is_valid_target(analysis, live_target)) {
					cfg_repair_fold_cjmp_edge(analysis, bb, &op, live_target, dead_target);
					folded = true;
					pruned = true;
				}
			}
			/* Fold complementary consecutive branches (e.g. jz T; jnz T) via RzIL condition inversion */
			if (!folded && !op.delay && fcn_bbs) {
				RzAnalysisBlock *bb2 = ht_up_find(fcn_bbs, bb->fail, NULL);
				if (bb2 && bb2 != bb && bb2->addr != fcn->addr && bb2->ninstr == 1 &&
					!bb2->switch_op && bb2->jump == bb->jump && bb2->jump != bb2->addr) {
					RzAnalysisOp op2 = { 0 };
					if (cfg_repair_lift_op_at(analysis, bb2->addr, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL, &op2)) {
						if ((op2.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_CJMP &&
							!op2.delay &&
							(bb2->fail != UT64_MAX || bb2->jump == op2.jump) &&
							rz_analysis_cfg_repair_are_complementary_branches(op.il_op, op2.il_op) &&
							rz_analysis_cfg_repair_is_valid_target(analysis, bb->jump)) {
							cfg_repair_fold_cjmp_edge(analysis, bb, &op, bb->jump, bb->fail);
							pruned = true;
						}
						rz_analysis_op_fini(&op2);
					}
				}
			}
		}
		rz_analysis_op_fini(&op);
	}
	ht_up_free(fcn_bbs);
	if (pruned) {
		cfg_repair_prune_unreachable_bbs(analysis, fcn);
	}
}

static int cfg_repair_fcn_run(RzAnalysis *analysis, RzAnalysisFunction *fcn,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks, int ret) {
	if (!analysis || !analysis->opt.deobf_cfg || !fcn || !fcn->bbs || !analysis->iob.io) {
		return ret;
	}
	for (int round = 0; round < CFG_REPAIR_MAX_ROUNDS; round++) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		if (!cfg_repair_fcn_indirect_pass(analysis, fcn, tasks)) {
			break;
		}
		int r = rz_analysis_run_tasks(tasks);
		if (r == RZ_ANALYSIS_RET_END || (ret != RZ_ANALYSIS_RET_END && r != RZ_ANALYSIS_RET_ERROR)) {
			ret = r;
		}
	}
	cfg_repair_fcn_opaque_pass(analysis, fcn);
	return ret;
}

/**
 * \brief Only the immediately preceding register assignment can establish this target.
 */
static inline bool op_is_known_reg_jump(const RzAnalysisOp *op, bool last_is_reg_mov_lea,
	const char *last_reg_mov_lea_name) {
	return op->type == RZ_ANALYSIS_OP_TYPE_RJMP && last_is_reg_mov_lea &&
		op->reg && last_reg_mov_lea_name && RZ_STR_EQ(op->reg, last_reg_mov_lea_name);
}

static int analyze_function_locally(RzAnalysis *analysis, RzAnalysisFunction *fcn, ut64 address) {
	rz_return_val_if_fail(analysis && fcn, RZ_ANALYSIS_RET_ERROR);
	RzVector tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	RzAnalysisTaskItem item = { fcn, NULL, fcn->stack, address };
	rz_vector_push(&tasks, &item);
	int saved_stack = fcn->stack; // TODO: DO NOT use fcn->stack to keep track of stack during analysis
	int ret = rz_analysis_run_tasks(&tasks);
	ret = cfg_repair_fcn_run(analysis, fcn, &tasks, ret);
	rz_vector_fini(&tasks);
	fcn->stack = saved_stack;
	return ret;
}

static inline void set_bb_branches(RZ_OUT RzAnalysisBlock *bb, const ut64 jump, const ut64 fail) {
	bb->jump = jump;
	bb->fail = fail;
}

/**
 * \brief Peaks into the memory at the jump address.
 * If it finds a function prelude, at it it returns true.
 * False otherwise.
 */
static inline bool jumps_to_prelude(RzAnalysis *analysis, ut64 jmp_addr) {
	ut8 buf[64] = { 0 };
	(void)analysis->iob.read_at(analysis->iob.io, jmp_addr, (ut8 *)buf, sizeof(buf));
	return rz_analysis_is_prelude(analysis, buf, sizeof(buf));
}

static inline bool jump_leaves_mapped_mem(RzAnalysis *analysis, ut64 insn_addr, ut64 jump_target) {
	rz_return_val_if_fail(analysis, false);
	RzIOMap *map = analysis->iob.map_get(analysis->iob.io, insn_addr);
	if (!map) {
		// The instruction itself is not part of any mapped region (e.g. analysis
		// walked into a hole of a sparse address space such as a crash dump).
		// Treat the jump as leaving mapped memory so we stop following it.
		return true;
	}
	return (jump_target < map->itv.addr || jump_target >= map->itv.addr + map->itv.size);
}

static bool is_unknown_call_from_plt(RzAnalysis *analysis, ut64 op_address) {
	RzBinSection *s = analysis->binb.get_vsect_at(analysis->binb.bin, op_address);
	if (!s) {
		return false;
	}
	return RZ_STR_EQ(s->name, ".MIPS.stubs") ||
		RZ_STR_EQ(s->name, ".plt.got") ||
		RZ_STR_EQ(s->name, ".plt.sec") ||
		RZ_STR_EQ(s->name, ".plt");
}

typedef struct rz_analysis_trycatch_ctx_t {
	RzAnalysis *analysis;
	RzVector /*<RzAnalysisTaskItem>*/ *tasks;
	RzAnalysisFunction *fcn;
	RzStackAddr sp;
	ut64 addr;
	bool overlapped;
	RzAnalysisBlock *bb;
} RzAnalysisTrycatchCtx;

static bool add_trycatch_handlers(RZ_NONNULL RzAnalysisTrycatchCtx *ctx) {
	if (!ctx->analysis->binb.get_trycatch || !ctx->analysis->binb.bin) {
		return false;
	}

	RzPVector *tcs = ctx->analysis->binb.get_trycatch(ctx->analysis->binb.bin);
	if (!tcs) {
		return false;
	}

	bool found = false;
	void **it;
	RzBinTrycatch *tc;
	rz_pvector_foreach (tcs, it) {
		tc = *it;
		if (ctx->addr >= tc->from && ctx->addr < tc->to && tc->handler) {
			if (!ctx->overlapped && !found && ctx->bb) {
				ctx->bb->jump = tc->handler;
			}
			rz_analysis_task_item_new(ctx->analysis, ctx->tasks, ctx->fcn, NULL, tc->handler, ctx->sp);
			found = true;
		}
	}
	return found;
}

static inline bool is_x86_seh(RzAnalysis *analysis, bool is_x86, RzAnalysisOp *op, ut64 last_push_addr) {
	return analysis->opt.trycatch && is_x86 && op->dst && op->dst->seg &&
		RZ_STR_EQ(op->dst->seg->name, "fs") && op->dst->delta == 0 &&
		op->dst->memref && last_push_addr != UT64_MAX &&
		analysis->iob.is_valid_offset(analysis->iob.io, last_push_addr, 0);
}

/**
 * \brief Analyses the given task item \p item for branches.
 *
 * Analysis starts for all instructions from \p item->start_address. If a branch is
 * encountered a new task item is added to the list \p tasks.
 * If an end of a basic function block is encountered (e.g. an invalid instruction),
 * the cause for it is returned.
 *
 * \param item The task item with the parent function and start address to start analysing from.
 * \param tasks The task list to append the new task items to.
 * \param keep_entry_nop A NOP at a call destination belongs to the callee.
 * \return RzAnalysisBBEndCause Cause a basic block ended.
 */
static RzAnalysisBBEndCause run_basic_block_analysis(RzAnalysisTaskItem *item,
	RzVector /*<RzAnalysisTaskItem>*/ *tasks, bool keep_entry_nop) {
	rz_return_val_if_fail(item && tasks, RZ_ANALYSIS_RET_ERROR);
	RzAnalysis *analysis = item->fcn->analysis;
	RzAnalysisFunction *fcn = item->fcn;
	RzStackAddr sp = item->sp;
	ut64 addr = item->start_address;
	ut64 len = RZ_MIN(analysis->opt.bb_max_size, RZ_ANALYSIS_BLOCK_MAX_SIZE);
	ReadAhead read_ahead_cache = { 0 };
	const int continue_after_jump = analysis->opt.afterjmp;
	char *last_reg_mov_lea_name = NULL;
	char *movbasereg = NULL;
	RzAnalysisBlock *bb = item->block;
	RzAnalysisBlock *bbg = NULL;
	RzAnalysisBBEndCause ret = RZ_ANALYSIS_RET_END, skip_ret = 0;
	bool overlapped = false;
	RzAnalysisOp op = { 0 };
	int oplen, idx = 0;
	bool varset = false;
	struct {
		int cnt;
		int idx;
		int after;
		bool pending;
		int un_idx; // delay.un_idx
	} delay = {
		0
	};

	read_ahead_cache.cache_addr = UT64_MAX; // invalidate the cache
	char tmp_buf[MAX_FLG_NAME_SIZE + 5] = "skip";
	bool arch_destroys_dst = does_arch_destroys_dst(analysis->cur->arch);
	bool is_arm = false, is_x86 = false, is_amd64 = false, is_dalvik = false, is_hexagon = false, is_m68k = false;
	if (analysis->cur->arch) {
		is_arm = !strncmp(analysis->cur->arch, "arm", 3);
		is_x86 = !strncmp(analysis->cur->arch, "x86", 3);
		is_dalvik = !strncmp(analysis->cur->arch, "dalvik", 6);
		is_hexagon = !strncmp(analysis->cur->arch, "hexagon", 7);
		is_m68k = !strncmp(analysis->cur->arch, "m68k", 4);
	}
	is_amd64 = is_x86 ? fcn->cc && !strcmp(fcn->cc, "amd64") : false;
	bool is_hppa = analysis->cur->arch && !strcmp(analysis->cur->arch, "hppa");
	bool can_jmpmid = analysis->opt.jmpmid && (is_dalvik || is_x86);

	RzRegItem *variadic_reg = NULL;
	if (is_amd64) {
		variadic_reg = rz_reg_get(analysis->reg, "rax", RZ_REG_TYPE_GPR);
	}
	bool has_variadic_reg = !!variadic_reg;

	if (rz_interrupt_is_breaked(analysis->intr)) {
		rz_analysis_task_item_new(analysis, tasks, fcn, bb, addr, sp);
		return RZ_ANALYSIS_RET_END;
	}
	if (analysis->sleep) {
		rz_sys_usleep(analysis->sleep);
	}

	// check if address is readable
	if (!analysis->iob.is_valid_offset(analysis->iob.io, addr, 0)) {
		if (addr != UT64_MAX && !analysis->iob.io->va) {
			RZ_LOG_DEBUG("Invalid address 0x%" PFMT64x ". Try with io.va=true\n", addr);
		}
		return RZ_ANALYSIS_RET_ERROR; // MUST BE TOO DEEP
	}

	RzAnalysisFunction *fcn_at_addr = rz_analysis_get_function_at(analysis, addr);
	if (fcn_at_addr && fcn_at_addr != fcn) {
		return RZ_ANALYSIS_RET_ERROR; // MUST BE NOT FOUND
	}

	if (!bb) {
		RzAnalysisBlock *existing_bb = bbget(analysis, addr, can_jmpmid);
		if (existing_bb) {
			bool existing_in_fcn = rz_list_contains(existing_bb->fcns, fcn);
			existing_bb = rz_analysis_block_split(existing_bb, addr);
			if (!existing_in_fcn && existing_bb) {
				if (existing_bb->addr == fcn->addr) {
					// our function starts directly there, so we steal what is ours!
					fcn_takeover_block_recursive(fcn, existing_bb, sp);
				}
			}
			if (existing_bb) {
				rz_analysis_block_unref(existing_bb);
			}
			if (analysis->opt.recont) {
				return RZ_ANALYSIS_RET_END;
			}
			RZ_LOG_DEBUG("%s fails at 0x%" PFMT64x ".\n", __FUNCTION__, addr);
			return RZ_ANALYSIS_RET_ERROR; // MUST BE NOT DUP
		}

		item->block = bb = fcn_append_basic_block(analysis, fcn, addr);
		// we checked before whether there is a bb at addr, so the create should have succeeded
		rz_return_val_if_fail(bb, RZ_ANALYSIS_RET_ERROR);
	}
	// We are currently at the entrypoint of the basic block, so we may initialize
	// its entry sp value to our current tracked sp.
	bb->sp_entry = sp;

	if (!analysis->leaddrs && !rz_analysis_le_addr_pair_reset(analysis)) {
		RZ_LOG_ERROR("Cannot allocate list of pairs<reg, addr> values.\n");
		gotoBeach(RZ_ANALYSIS_RET_ERROR);
	}
	ut64 last_reg_mov_lea_val = UT64_MAX;
	bool last_is_reg_mov_lea = false;
	bool last_is_push = false;
	bool last_is_mov_lr_pc = false;
	bool last_is_add_lr_pc = false;
	ut64 last_push_addr = UT64_MAX;
	RzAnalysisSpTrack sp_track = { 0 };
	if (rz_analysis_has_valid_limits(analysis) && addr + idx < rz_itv_begin(analysis->limit)) {
		gotoBeach(RZ_ANALYSIS_RET_END);
	}
	RzAnalysisFunction *tmp_fcn = rz_analysis_get_fcn_in(analysis, addr, 0);
	if (tmp_fcn) {
		// Checks if var is already analyzed at given addr
		if (!rz_pvector_empty(&tmp_fcn->vars)) {
			varset = true;
		}
	}
	ut64 movdisp = UT64_MAX; // used by jmptbl when coded as "mov reg, [reg * scale + disp]"
	ut64 movscale = 0;
	ut8 buf[32]; // 32 bytes is enough to hold any instruction.
	int maxlen = len;
	if (is_dalvik) {
		bool skipAnalysis = false;
		if (!strncmp(fcn->name, "sym.", 4)) {
			if (!strncmp(fcn->name + 4, "imp.", 4)) {
				skipAnalysis = true;
			} else if (strstr(fcn->name, "field")) {
				skipAnalysis = true;
			}
		}
		if (skipAnalysis) {
			gotoBeach(RZ_ANALYSIS_RET_END);
		}
	}
	if ((maxlen - (idx)) > MAX_SCAN_SIZE) {
		// XXX idx is always 0 here, and maxlen comes from amalysis.bb.maxsize. This makes no sense.
		RZ_LOG_DEBUG("Skipping large memory region during basic block analysis.\n");
		maxlen = 0;
	}

	const char *bp_reg = rz_reg_get_name(analysis->reg, RZ_REG_NAME_BP);
	const char *sp_reg = rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP);

	while (true) {
		ut32 at_delta;
		ut64 at;
		if (!last_is_reg_mov_lea) {
			free(last_reg_mov_lea_name);
			last_reg_mov_lea_name = NULL;
		}
		if (rz_analysis_has_valid_limits(analysis) && rz_itv_end(analysis->limit) <= addr + idx) {
			break;
		}
	repeat:
		at_delta = idx;
		at = addr + at_delta;
		// x86 jump-table entries are data, unlike executable branch tables on ARM.
		if (is_x86 && rz_meta_get_in(analysis, at, RZ_META_TYPE_DATA)) {
			gotoBeach(RZ_ANALYSIS_RET_END);
		}
		if (rz_interrupt_is_breaked(analysis->intr)) {
			rz_analysis_task_item_new(analysis, tasks, fcn, bb, at, sp);
			break;
		}
		ut64 bytes_read = sizeof(buf);
		ret = read_ahead(&read_ahead_cache, analysis, at, buf, bytes_read);

		if (ret < 0) {
			RZ_LOG_ERROR("Failed to read ahead\n");
			break;
		}
		if (isInvalidMemory(analysis, buf, bytes_read)) {
			RZ_LOG_DEBUG("FFFF opcode at 0x%08" PFMT64x "\n", at);
			gotoBeach(RZ_ANALYSIS_RET_ERROR)
		}
		rz_analysis_op_fini(&op);
		rz_analysis_op_init(&op);
		if ((oplen = rz_analysis_op(analysis, &op, at, buf, bytes_read, RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_HINT)) < 1) {
			RZ_LOG_DEBUG("Invalid instruction at 0x%" PFMT64x " with %d bits\n", at, analysis->bits);
			// gotoBeach (RZ_ANALYSIS_RET_ERROR);
			// RET_END causes infinite loops somehow
			gotoBeach(RZ_ANALYSIS_RET_END);
		}

		if (analysis->opt.nopskip && fcn->addr == at) {
			RzFlagItem *fi = analysis->flb.get_at(analysis->flb.f, addr, false);
			if (!fi || strncmp(fi->name, "sym.", 4)) {
				if ((addr + delay.un_idx - oplen) == fcn->addr) {
					if (rz_analysis_block_relocate(bb, bb->addr + oplen, bb->size - oplen)) {
						fcn->addr += oplen;
						idx = delay.un_idx;
						goto repeat;
					}
				}
			}
			switch (op.type & RZ_ANALYSIS_OP_TYPE_MASK) {
			case RZ_ANALYSIS_OP_TYPE_NOP:
				if (keep_entry_nop) {
					break;
				}
				/* fall through */
			case RZ_ANALYSIS_OP_TYPE_TRAP:
			case RZ_ANALYSIS_OP_TYPE_ILL:
				if (rz_analysis_block_relocate(bb, at + op.size, bb->size)) {
					addr = at + op.size;
					fcn->addr = addr;
					goto repeat;
				}
			}
		}

		if (op.hint.new_bits) {
			rz_analysis_hint_set_bits(analysis, op.jump, op.hint.new_bits);
		}
		bool revisiting_branch = delay.pending && !delay.cnt;
		if (idx > 0 && !overlapped && !revisiting_branch) {
			bbg = bbget(analysis, at, can_jmpmid);
			if (bbg && bbg != bb) {
				bb->jump = at;
				if (can_jmpmid) {
					// This happens when we purposefully walked over another block and overlapped it
					// and now we hit an offset where the instructions match again.
					// So we need to split the overwalked block.
					RzAnalysisBlock *split = rz_analysis_block_split(bbg, at);
					rz_analysis_block_unref(split);
				}
				overlapped = true;
				RZ_LOG_DEBUG("Overlapped at 0x%08" PFMT64x "\n", at);
			}
		}
		if (!overlapped && !revisiting_branch) {
			ut64 newbbsize = bb->size + oplen;
			if (fcn->ninstr >= analysis->opt.fcn_max_size) {
				gotoBeach(RZ_ANALYSIS_RET_ERROR);
			}
			if (newbbsize >= len) {
				// Instruction offsets are stored in u16,
				// artificially introduce bb split to keep the offsets within limits.
				RzAnalysisBlock *next = fcn_append_basic_block(analysis, fcn, at);
				if (!next) {
					gotoBeach(RZ_ANALYSIS_RET_ERROR);
				}
				// If previous instruction was a jump there would already be a split.
				// So setting jump here shouldn't overwrite any real jumps.
				bb->jump = at;
				rz_analysis_block_unref(bb);
				item->block = bb = next;
				next->sp_entry = sp;
				newbbsize = bb->size + oplen;
			}
			bb->ninstr++;
			rz_analysis_block_set_op_offset(bb, bb->ninstr - 1, at - bb->addr);
			rz_analysis_block_set_size(bb, newbbsize);
			fcn->ninstr++;
		}
		if (!revisiting_branch && analysis->opt.trycatch && analysis->binb.get_trycatch) {
			RzPVector *tcs = analysis->binb.get_trycatch(analysis->binb.bin);
			if (tcs) {
				void **it;
				RzBinTrycatch *tc;
				rz_pvector_foreach (tcs, it) {
					tc = *it;
					if (tc->from != at) {
						continue;
					}
					if (tc->filter) {
						rz_analysis_xrefs_set(analysis, op.addr, tc->filter, RZ_ANALYSIS_XREF_TYPE_CALL);
					}
					rz_analysis_xrefs_set(analysis, op.addr, tc->handler, RZ_ANALYSIS_XREF_TYPE_CODE);
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, tc->handler, sp);
				}
			}
		}
		idx += oplen;
		delay.un_idx = idx;
		if (analysis->opt.delay && op.delay > 0 && !delay.pending) {
			// The transfer takes effect after its slots. Record the stack pointer on entry to the first slot.
			if (!overlapped) {
				rz_analysis_block_set_op_sp_delta(bb, bb->ninstr - 1, sp - bb->sp_entry);
			}
			RZ_LOG_DEBUG("Enter branch delay at 0x%08" PFMT64x ". bb->sz=%" PFMT64u "\n", at, bb->size);
			delay.idx = idx - oplen;
			delay.cnt = op.delay;
			delay.pending = true;
			continue;
		}

		if (delay.cnt > 0) {
			// if we had passed a branch delay instruction, keep
			// track of how many still to process.
			delay.cnt--;
			if (!delay.cnt) {
				RZ_LOG_DEBUG("Last branch delayed opcode at 0x%08" PFMT64x ". bb->sz=%" PFMT64u "\n", addr + idx - oplen, bb->size);
				delay.after = idx;
				idx = delay.idx;
				// At this point, we are still looking at the
				// last instruction in the branch delay group.
				// Next time, we will again be looking
				// at the original instruction that entered
				// the branch delay.
			}
		} else if (revisiting_branch) {
			RZ_LOG_DEBUG("Revisit branch delay jump at 0x%08" PFMT64x ". bb->sz=%" PFMT64u "\n", addr + idx - oplen, bb->size);
			// Next time, we go to the opcode after the delay count
			// Take care not to use this below, use delay.un_idx instead ...
			idx = delay.after;
			delay.pending = false;
		}
		// Note: if we got two branch delay instructions in a row due to an
		// compiler bug or junk or something it wont get treated as a delay
		if (analysis->opt.vars && !varset) {
			rz_analysis_extract_vars(analysis, fcn, &op, sp);
		}
		op_get_bp_off(analysis, &op, sp, bp_reg, sp_reg, arch_destroys_dst, is_m68k, &fcn->bp_off);
		if (is_x86 && analysis->bits != 16 && op.type == RZ_ANALYSIS_OP_TYPE_CALL &&
			op.size == 5 && op.jump == op.addr + op.size) {
			// A call to the next instruction saves the PC without a return.
			sp -= analysis->bits / 8;
		}
		sp = rz_analysis_op_apply_sp_effect_tracked(analysis, &op, sp, &sp_track);
		fcn->stack = -sp;
		if (-sp > fcn->maxstack) {
			fcn->maxstack = -sp;
		}
		if (!overlapped) {
			rz_analysis_block_set_op_sp_delta(bb, bb->ninstr - 1, sp - bb->sp_entry);
		}
		if (op.ptr && op.ptr != UT64_MAX && op.ptr != UT32_MAX) {
			// swapped parameters
			bool ptr_ref = rz_analysis_xrefs_set(analysis, op.addr, op.ptr, RZ_ANALYSIS_XREF_TYPE_DATA);
			// Follow one level of pointer indirection for pointer-sized
			// loads (e.g. ARM PC-relative literal pools or MIPS GOT slots),
			// so datarefs also contain the pointed-to data.
			if (ptr_ref && (op.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_LOAD &&
				(op.refptr == 4 || op.refptr == 8) &&
				(!op.ptrsize || op.ptrsize == op.refptr)) {
				analysis_fcn_follow_pointer_load(analysis, &op, op.addr);
			} else if (ptr_ref && op_is_pointer_sized_mov_load(&op, analysis->bits)) {
				// Preserve the pointer's location as the source of the data-to-data xref.
				analysis_fcn_follow_pointer_load(analysis, &op, op.ptr);
			}
		}
		analyze_retpoline(analysis, &op);

		if (op_is_known_reg_jump(&op, last_is_reg_mov_lea, last_reg_mov_lea_name)) {
			op.type = RZ_ANALYSIS_OP_TYPE_JMP;
			op.jump = last_reg_mov_lea_val;
		}

		analysis_resolve_hppa_pc_link(analysis, &op);
		if (is_hppa && op.type == RZ_ANALYSIS_OP_TYPE_RJMP && analysis->bits == 32 &&
			analysis->opt.jmptbl && op.size == sizeof(ut32)) {
			op.switch_op = rz_analysis_hppa_switch(analysis, op.addr, rz_read_ble32(buf, analysis->big_endian));
			if (op.switch_op) {
				op.type = RZ_ANALYSIS_OP_TYPE_SWITCH;
			}
		}

		switch (op.type & RZ_ANALYSIS_OP_TYPE_MASK) {
		case RZ_ANALYSIS_OP_TYPE_CMOV:
		case RZ_ANALYSIS_OP_TYPE_MOV:
			last_is_reg_mov_lea = false;
			if (is_arm) { // mov lr, pc
				const char *esil = rz_strbuf_get(&op.esil);
				if (!rz_str_cmp(esil, "pc,lr,=", -1)) {
					last_is_mov_lr_pc = true;
				}
			}
			if (op_is_reg_mov_imm(&op)) {
				free(last_reg_mov_lea_name);
				if ((last_reg_mov_lea_name = rz_str_dup(op.dst->reg->name))) {
					last_reg_mov_lea_val = op.val;
					last_is_reg_mov_lea = true;
				}
			}
			// skip mov reg, reg
			if (analysis->opt.jmptbl && op.scale && op.ireg) {
				movdisp = op.disp;
				movscale = op.scale;
				if (op.src[0] && op.src[0]->reg) {
					free(movbasereg);
					movbasereg = rz_str_dup(op.src[0]->reg->name);
				} else {
					RZ_FREE(movbasereg);
				}
			}
			if (analysis->opt.hpskip && regs_exist(op.src[0], op.dst) && !strcmp(op.src[0]->reg->name, op.dst->reg->name)) {
				skip_ret = skip_hp(analysis, fcn, &op, bb, addr, tmp_buf, oplen, delay.un_idx, &idx);
				if (skip_ret == 1) {
					goto repeat;
				}
				if (skip_ret == 2) {
					gotoBeach(RZ_ANALYSIS_RET_END);
				}
			}
			if (is_x86_seh(analysis, is_x86, &op, last_push_addr)) {
				rz_analysis_xrefs_set(analysis, op.addr, last_push_addr, RZ_ANALYSIS_XREF_TYPE_CODE);
				rz_analysis_task_item_new(analysis, tasks, fcn, NULL, last_push_addr, sp);
				last_push_addr = UT64_MAX;
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_LEA:
			last_is_reg_mov_lea = false;
			// if first byte in op.ptr is 0xff, then set leaddr assuming its a jumptable
			if (op.ptr != UT64_MAX) {
				const char *reg_name = op.reg;
				if (!reg_name && op.dst && op.dst->reg) {
					reg_name = op.dst->reg->name;
				}
				// XXX movdisp is dupped but seems to be trashed sometimes(?), better track leaddr separately
				if (!analysis_le_addr_pair_add(analysis, op.addr, op.ptr, reg_name)) {
					RZ_LOG_ERROR("Cannot allocate pair<reg, addr> structure\n");
					gotoBeach(RZ_ANALYSIS_RET_ERROR);
				}
			}
			if (op.dst && op.dst->reg && op.dst->reg->name && op.ptr > 0 && op.ptr != UT64_MAX) {
				free(last_reg_mov_lea_name);
				if ((last_reg_mov_lea_name = rz_str_dup(op.dst->reg->name))) {
					last_reg_mov_lea_val = op.ptr;
					last_is_reg_mov_lea = true;
				}
			}
			// skip lea reg,[reg]
			if (analysis->opt.hpskip && regs_exist(op.src[0], op.dst) && !strcmp(op.src[0]->reg->name, op.dst->reg->name)) {
				skip_ret = skip_hp(analysis, fcn, &op, bb, at, tmp_buf, oplen, delay.un_idx, &idx);
				if (skip_ret == 1) {
					goto repeat;
				}
				if (skip_ret == 2) {
					gotoBeach(RZ_ANALYSIS_RET_END);
				}
			}
			if (analysis->opt.jmptbl) {
				RzAnalysisOp jmp_aop = { 0 };
				ut64 jmptbl_addr = op.ptr;
				ut64 casetbl_addr = op.ptr;
				if (is_delta_pointer_table(&read_ahead_cache, analysis, op.addr, op.ptr, &jmptbl_addr, &casetbl_addr, &jmp_aop)) {
					// we require both checks here since rz_analysis_get_jmptbl_info uses
					// BB info of the final jmptbl jump, which is no present with
					// is_delta_pointer_table just scanning ahead
					// rz_analysis_get_delta_jmptbl_info doesn't work at times where the
					// lea comes after the cmp/default case cjmp, which can be
					// handled with rz_analysis_get_jmptbl_info
					RzAnalysisJmpTableParams params = {
						.jmp_address = jmp_aop.addr,
						.jmptbl_loc = jmptbl_addr,
						.casetbl_loc = casetbl_addr,
						.entry_size = 4,
						.jmptbl_off = op.ptr,
						.sp = sp,
						.tasks = tasks
					};
					if (rz_analysis_get_jmptbl_info(analysis, fcn, bb, jmp_aop.addr, &params) || rz_analysis_get_delta_jmptbl_info(analysis, fcn, jmp_aop.addr, op.addr, &params)) {
						ret = casetbl_addr == op.ptr
							? rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params)
							: rz_analysis_walkthrough_casetbl(analysis, fcn, bb, &params);
						if (ret) {
							analysis->lea_jmptbl_ip = jmp_aop.addr;
						}
					}
				}
				rz_analysis_op_fini(&jmp_aop);
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_LOAD:
			if (analysis->opt.loads) {
				if (analysis->iob.is_valid_offset(analysis->iob.io, op.ptr, 0)) {
					rz_meta_set(analysis, RZ_META_TYPE_DATA, op.ptr, 4, "");
				}
			}
			break;
			// Case of valid but unused "add [rax], al"
		case RZ_ANALYSIS_OP_TYPE_ADD:
			if (is_arm && analysis->bits == 32) {
				if (!memcmp(buf, "\x00\xe0\x8f\xe2", 4)) {
					// TODO: support different values, not just 0
					// add lr, pc, 0 //
					last_is_add_lr_pc = true;
				}
			}
			if (analysis->opt.ijmp) {
				if ((op.size + 4 <= bytes_read) && !memcmp(buf + op.size, "\x00\x00\x00\x00", 4)) {
					rz_analysis_block_set_size(bb, bb->size - oplen);
					op.type = RZ_ANALYSIS_OP_TYPE_RET;
					gotoBeach(RZ_ANALYSIS_RET_END);
				}
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_ILL:
			gotoBeach(RZ_ANALYSIS_RET_END);
		case RZ_ANALYSIS_OP_TYPE_TRAP:
			if (analysis->opt.aftertrap) {
				continue;
			}
			gotoBeach(RZ_ANALYSIS_RET_END);
		case RZ_ANALYSIS_OP_TYPE_NOP:
			// do nothing, because the nopskip goes before this switch
			break;
		case RZ_ANALYSIS_OP_TYPE_SWITCH:
			if (op.switch_op) {
				void **iter;
				rz_pvector_foreach (op.switch_op->cases, iter) {
					const RzAnalysisCaseOp *caseop = *iter;
					rz_analysis_xrefs_set(analysis, op.addr, caseop->jump, RZ_ANALYSIS_XREF_TYPE_CODE);
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, caseop->jump, sp);
				}
			}
			if (op.fail != UT64_MAX) {
				rz_analysis_xrefs_set(analysis, op.addr, op.fail, RZ_ANALYSIS_XREF_TYPE_CODE);
				rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.fail, sp);
			}
			if (!overlapped) {
				set_bb_branches(bb, UT64_MAX, op.fail);
				// Keep decoded cases alive for CFG traversal after the op is finalized.
				rz_analysis_switch_op_free(bb->switch_op);
				bb->switch_op = op.switch_op;
				op.switch_op = NULL;
			}
			gotoBeach(RZ_ANALYSIS_RET_BRANCH);
		case RZ_ANALYSIS_OP_TYPE_JMP:
			if (op.jump == UT64_MAX) {
				gotoBeach(RZ_ANALYSIS_RET_END);
			}
			{
				RzFlagItem *fi = analysis->flb.get_at(analysis->flb.f, op.jump, false);
				if (fi && strstr(fi->name, "imp.")) {
					gotoBeach(RZ_ANALYSIS_RET_END);
				}
			}
			if (rz_interrupt_is_breaked(analysis->intr)) {
				gotoBeach(RZ_ANALYSIS_RET_END);
			}
			if (analysis->opt.jmpref) {
				(void)rz_analysis_xrefs_set(analysis, op.addr, op.jump, RZ_ANALYSIS_XREF_TYPE_CODE);
			}
			if (!analysis->opt.jmpabove && (op.jump < fcn->addr)) {
				gotoBeach(RZ_ANALYSIS_RET_END);
			}
			if (rz_analysis_noreturn_at(analysis, op.jump)) {
				if (continue_after_jump && is_hexagon) {
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.jump, sp);
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.addr + op.size, sp);
					if (!overlapped) {
						set_bb_branches(bb, op.jump, op.addr + op.size);
					}
					gotoBeach(RZ_ANALYSIS_RET_BRANCH);
				}
				if (analysis->opt.trycatch) {
					RzAnalysisTrycatchCtx ctx = { analysis, tasks, fcn, sp, at, overlapped, bb };
					if (add_trycatch_handlers(&ctx)) {
						gotoBeach(RZ_ANALYSIS_RET_BRANCH);
					}
				}
				gotoBeach(RZ_ANALYSIS_RET_END);
			}
			{
				if (jump_leaves_mapped_mem(analysis, addr, op.jump)) {
					if (continue_after_jump && is_hexagon) {
						rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.jump, sp);
						rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.addr + op.size, sp);
						if (!overlapped) {
							set_bb_branches(bb, op.jump, op.addr + op.size);
						}
						gotoBeach(RZ_ANALYSIS_RET_BRANCH);
					}
					op.jump = UT64_MAX;
					gotoBeach(RZ_ANALYSIS_RET_END);
				}
			}
			if (!overlapped) {
				set_bb_branches(bb, op.jump, UT64_MAX);
			}
			if (jumps_to_prelude(analysis, op.jump) || op.type & RZ_ANALYSIS_OP_TYPE_TAIL) {
				// Most archs don't set this flag. So we update it here.
				op.type |= RZ_ANALYSIS_OP_TYPE_TAIL;
				rz_analysis_xrefs_set(analysis, op.addr, op.jump, RZ_ANALYSIS_XREF_TYPE_CALL);
				if (is_hexagon) {
					// After the jump should always follow a dealloc instruction.
					// It is not included in the block, if we do RET_END here.
					break;
				}
				gotoBeach(RZ_ANALYSIS_RET_END);
			}

			rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.jump, sp);
			if (continue_after_jump && (is_hexagon || (is_dalvik && op.cond == RZ_TYPE_COND_EXCEPTION))) {
				rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.addr + op.size, sp);
				gotoBeach(RZ_ANALYSIS_RET_BRANCH);
			}
			goto beach;
			break;
		case RZ_ANALYSIS_OP_TYPE_SUB:
			if (op.val != UT64_MAX && op.val > 0 && op.val < analysis->opt.jmptbl_maxcount) {
				// if register is not stack
				analysis->cmpval = op.val;
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_CMP: {
			ut64 val = is_x86 ? op.val : op.ptr;
			if (val) {
				if (val < analysis->opt.jmptbl_maxcount) {
					analysis->cmpval = val;
				}
				bb->cmpval = val;
				bb->cmpreg = op.reg;
				rz_analysis_cond_free(bb->cond);
				bb->cond = rz_analysis_cond_new_from_op(&op);
			}
		} break;
		case RZ_ANALYSIS_OP_TYPE_CJMP:
		case RZ_ANALYSIS_OP_TYPE_MCJMP:
		case RZ_ANALYSIS_OP_TYPE_RCJMP:
		case RZ_ANALYSIS_OP_TYPE_UCJMP:
			if (op.prefix & RZ_ANALYSIS_OP_PREFIX_HWLOOP_END) {
				if (op.jump != 0) {
					rz_analysis_xrefs_set(analysis, op.addr, op.jump, RZ_ANALYSIS_XREF_TYPE_CODE);
				}
				if (op.fail != 0) {
					rz_analysis_xrefs_set(analysis, op.addr, op.fail, RZ_ANALYSIS_XREF_TYPE_CODE);
				}
				if (continue_after_jump) {
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.addr + op.size, sp);
				}
				if (!overlapped) {
					// If it is an endloop01 instruction the jump to the inner loop is not added yet.
					set_bb_branches(bb, op.jump, op.addr + op.size);
				}
				gotoBeach(RZ_ANALYSIS_RET_BRANCH);
			}
			if (analysis->opt.cjmpref) {
				rz_analysis_xrefs_set(analysis, op.addr, op.jump, RZ_ANALYSIS_XREF_TYPE_CODE);
				if (is_hexagon) {
					rz_analysis_xrefs_set(analysis, op.addr, op.fail, RZ_ANALYSIS_XREF_TYPE_CODE);
				}
			}
			if (!overlapped) {
				set_bb_branches(bb, op.jump, op.fail);
			}
			if (bb->cond) {
				bb->cond->type = op.cond;
			}
			if (analysis->opt.jmptbl) {
				if (op.ptr != UT64_MAX) {
					if (analysis->cmpval != UT64_MAX && op.fail != UT64_MAX && (op.reg || op.ireg)) {
						RzAnalysisJmpTableParams params = {
							.jmp_address = op.addr,
							.case_shift = 0,
							.jmptbl_loc = op.ptr,
							.casetbl_loc = UT64_MAX,
							.entry_size = analysis->bits >> 3,
							.table_count = analysis->cmpval + 1,
							.jmptbl_off = op.ptr,
							.default_case = op.fail,
							.sp = sp,
							.tasks = tasks
						};
						if (op.ireg) {
							rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params);
						} else if (RZ_STR_EQ(analysis->arch_target->arch, "arm")) {
							rz_analysis_walkthrough_arm_jmptbl_style(analysis, fcn, bb, &params);
						}
						// check if op.jump and op.fail contain jump table location
						// clear jump address, because it's jump table location
						if (op.jump == op.ptr) {
							op.jump = UT64_MAX;
						} else if (op.fail == op.ptr) {
							op.fail = UT64_MAX;
						}
						analysis->cmpval = UT64_MAX;
					}
				}
			}
			rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.fail, sp);
			rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.jump, sp);
			if (continue_after_jump && is_hexagon) {
				if (op.type == RZ_ANALYSIS_OP_TYPE_RCJMP) {
					break;
				}
				rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.addr + op.size, sp);
				gotoBeach(RZ_ANALYSIS_RET_BRANCH);
			}
			if (!continue_after_jump) {
				if (op.jump < fcn->addr) {
					if (!overlapped) {
						bb->jump = op.jump;
						bb->fail = UT64_MAX;
					}
					gotoBeach(RZ_ANALYSIS_RET_END);
				}
			}

			// XXX breaks mips analysis too !op.delay
			// this will be all x86, arm (at least)
			// without which the analysis is really slow,
			// presumably because each opcode would get revisited
			// (and already covered by a bb) many times
			if (!is_dalvik) {
				goto beach;
			}
			// For some reason, branch delayed code (MIPS) needs to continue
			break;
		case RZ_ANALYSIS_OP_TYPE_UCALL:
		case RZ_ANALYSIS_OP_TYPE_RCALL:
		case RZ_ANALYSIS_OP_TYPE_ICALL:
		case RZ_ANALYSIS_OP_TYPE_IRCALL:
			last_push_addr = UT64_MAX;
			/* call [dst] */
			// XXX: this is TYPE_MCALL or indirect-call
			(void)rz_analysis_xrefs_set(analysis, op.addr, op.ptr, RZ_ANALYSIS_XREF_TYPE_CALL);

			if (is_unknown_call_from_plt(analysis, at) ||
				rz_analysis_noreturn_at(analysis, op.ptr)) {
				RzAnalysisFunction *f = rz_analysis_get_function_at(analysis, op.ptr);
				if (f) {
					f->is_noreturn = true;
				}
				if (analysis->opt.trycatch) {
					RzAnalysisTrycatchCtx ctx = { analysis, tasks, fcn, sp, at, overlapped, bb };
					if (add_trycatch_handlers(&ctx)) {
						gotoBeach(RZ_ANALYSIS_RET_BRANCH);
					}
				}
				gotoBeach(RZ_ANALYSIS_RET_END);
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_CCALL:
		case RZ_ANALYSIS_OP_TYPE_CALL:
			last_push_addr = UT64_MAX;
			if (analysis->opt.deobf_cfg && rz_analysis_cfg_repair_is_getpc_call(analysis, &op)) {
				break;
			}
			/* call dst */
			(void)rz_analysis_xrefs_set(analysis, op.addr, op.jump, RZ_ANALYSIS_XREF_TYPE_CALL);

			if (rz_analysis_noreturn_at(analysis, op.jump)) {
				RzAnalysisFunction *f = rz_analysis_get_function_at(analysis, op.jump);
				if (f) {
					f->is_noreturn = true;
				}
				if (analysis->opt.trycatch) {
					RzAnalysisTrycatchCtx ctx = { analysis, tasks, fcn, sp, at, overlapped, bb };
					if (add_trycatch_handlers(&ctx)) {
						gotoBeach(RZ_ANALYSIS_RET_BRANCH);
					}
				}
				gotoBeach(RZ_ANALYSIS_RET_END);
			}

			if (analysis->gnu_thumb1_case_uqi_addr && op.jump == analysis->gnu_thumb1_case_uqi_addr && analysis->opt.jmptbl) {
				RzAnalysisJmpTableParams params = {
					.jmp_address = op.addr,
					.entry_size = 1,
					.jmptbl_loc = op.addr + op.size,
					.jmptbl_off = op.addr + op.size,
					.sp = sp,
					.tasks = tasks
				};
				ret = rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, fcn, bb, &params);
				gotoBeach(RZ_ANALYSIS_RET_BRANCH);
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_UJMP:
		case RZ_ANALYSIS_OP_TYPE_RJMP:
			if (is_hexagon) {
				if (op.analysis_vals[0].plugin_specific == 31) {
					// jumpr Rs instruction which uses R31.
					// This is a return, but not typed as such.
					gotoBeach(RZ_ANALYSIS_RET_END);
				} else {
					// Ignore
					break;
				}
			} else if (is_arm && analysis->bits == 32 && last_is_mov_lr_pc) {
				break;
			} else if (is_arm && analysis->bits == 32 && last_is_add_lr_pc) {
				op.type = RZ_ANALYSIS_OP_TYPE_CALL;
				op.fail = op.addr + 4;
				break;
			}
			/* fall through */
		case RZ_ANALYSIS_OP_TYPE_MJMP:
		case RZ_ANALYSIS_OP_TYPE_IJMP:
		case RZ_ANALYSIS_OP_TYPE_IRJMP:
			// if the next instruction is a symbol
			if (analysis->opt.ijmp && isSymbolNextInstruction(analysis, &op)) {
				gotoBeach(RZ_ANALYSIS_RET_END);
			}
			// switch statement
			if (analysis->opt.jmptbl && analysis->lea_jmptbl_ip != op.addr) {
				RzAnalysisJmpTableParams params = {
					.jmp_address = op.addr,
					.entry_size = analysis->bits >> 3,
					.jmptbl_loc = op.ptr,
					.jmptbl_off = op.ptr,
					.sp = sp,
					.tasks = tasks
				};
				// op.ireg since rip relative addressing produces way too many false positives otherwise
				// op.ireg is 0 for rip relative, "rax", etc otherwise
				if (is_x86 && analysis->bits == 32 && x86_call_pop_jmptbl(analysis, fcn, bb, &op, &params)) {
					ret = rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params);
				} else if (op.ptr != UT64_MAX && op.ireg) { // direct jump
					if (rz_analysis_get_jmptbl_info(analysis, fcn, bb, op.addr, &params)) {
						bool case_table = false;
						RzAnalysisOp prev_op;
						analysis->iob.read_at(analysis->iob.io, op.addr - op.size, buf, sizeof(buf));
						rz_analysis_op_init(&prev_op);
						if (rz_analysis_op(analysis, &prev_op, op.addr - op.size, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_VAL) > 0) {
							bool prev_op_has_dst_name = prev_op.dst && prev_op.dst->reg && prev_op.dst->reg->name;
							bool op_has_src_name = op.src[0] && op.src[0]->reg && op.src[0]->reg->name;
							bool same_reg = (op.ireg && prev_op_has_dst_name && !strcmp(op.ireg, prev_op.dst->reg->name)) || (op_has_src_name && prev_op_has_dst_name && !strcmp(op.src[0]->reg->name, prev_op.dst->reg->name));
							if (prev_op.type == RZ_ANALYSIS_OP_TYPE_MOV && prev_op.disp && prev_op.disp != UT64_MAX && same_reg) {
								//	movzx reg, byte [reg + case_table]
								//	jmp dword [reg*4 + jump_table]
								params.casetbl_loc = prev_op.disp;
								if (rz_analysis_walkthrough_casetbl(analysis, fcn, bb, &params)) {
									ret = case_table = true;
								}
							}
						}
						rz_analysis_op_fini(&prev_op);
						if (!case_table) {
							ret = rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params);
						}
					}
				} else if (op.ptr != UT64_MAX && op.reg) { // direct jump
					if (rz_analysis_get_jmptbl_info(analysis, fcn, bb, op.addr, &params)) {
						ret = rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params);
					}
				} else if (movdisp != UT64_MAX) {
					ut64 lea_op_off = UT64_MAX;
					RzListIter *iter;
					AnalysisLeAddrPair *pair;
					params.jmptbl_off = 0;
					if (movbasereg) {
						// find nearest candidate leaddr before op.addr
						rz_list_foreach_prev(analysis->leaddrs, iter, pair) {
							if (pair->op_addr >= op.addr) {
								continue;
							}
							if ((lea_op_off == UT64_MAX || lea_op_off > op.addr - pair->op_addr) &&
								pair->reg_name && !strcmp(movbasereg, pair->reg_name)) {
								lea_op_off = op.addr - pair->op_addr;
								params.jmptbl_off = pair->le_addr;
							}
						}
					}
					if (!rz_analysis_get_jmptbl_info(analysis, fcn, bb, op.addr, &params)) {
						params.table_count = analysis->cmpval + 1;
						params.default_case = -1;
					}
					params.jmptbl_loc = params.jmptbl_off + movdisp;
					params.entry_size = movscale;
					ret = rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params);
					analysis->cmpval = UT64_MAX;
				} else if (is_arm) {
					params.jmptbl_loc = op.addr + op.size;
					params.jmptbl_off = op.addr + 4;
					params.default_case = UT64_MAX;
					if (op.ptrsize == 1) { // TBB
						ut64 pred_cmpval = try_get_cmpval_from_parents(analysis, fcn, bb, op.ireg);
						params.table_count = 0;
						if (pred_cmpval != UT64_MAX) {
							params.table_count += pred_cmpval;
						} else {
							params.table_count += analysis->cmpval;
						}
						params.entry_size = 1;
						ret = rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params);
						// skip inlined jumptable
						idx += params.table_count;
					} else if (op.ptrsize == 2) { // LDRH on thumb/arm
						ut64 pred_cmpval = try_get_cmpval_from_parents(analysis, fcn, bb, op.ireg);
						params.table_count = 1;
						if (pred_cmpval != UT64_MAX) {
							params.table_count += pred_cmpval;
						} else {
							params.table_count += analysis->cmpval;
						}
						params.entry_size = 2;
						ret = rz_analysis_walkthrough_jmptbl(analysis, fcn, bb, &params);
						// skip inlined jumptable
						idx += (params.table_count * 2);
					}
				}
			}
			if (analysis->lea_jmptbl_ip == op.addr) {
				analysis->lea_jmptbl_ip = UT64_MAX;
			}
			if (analysis->opt.ijmp) {
				if (continue_after_jump) {
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.fail, sp);
					rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.jump, sp);
					if (overlapped) {
						goto analyzeopfinish;
					}
				}
				if (rz_analysis_noreturn_at(analysis, op.jump) || op.eob) {
					goto analyzeopfinish;
				}
			} else {
			analyzeopfinish:
				if (op.type == RZ_ANALYSIS_OP_TYPE_RJMP) {
					gotoBeach(RZ_ANALYSIS_RET_NOP);
				} else {
					gotoBeach(RZ_ANALYSIS_RET_END);
				}
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_PUSH:
			last_is_push = true;
			last_push_addr = op.val;
			if (analysis->iob.is_valid_offset(analysis->iob.io, last_push_addr, 1)) {
				(void)rz_analysis_xrefs_set(analysis, op.addr, last_push_addr, RZ_ANALYSIS_XREF_TYPE_DATA);
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_UPUSH:
			if ((op.type & RZ_ANALYSIS_OP_TYPE_REG) && last_is_reg_mov_lea && op.src[0] && op.src[0]->reg && op.src[0]->reg->name && !strcmp(op.src[0]->reg->name, last_reg_mov_lea_name)) {
				last_is_push = true;
				last_push_addr = last_reg_mov_lea_val;
				if (analysis->iob.is_valid_offset(analysis->iob.io, last_push_addr, 1)) {
					(void)rz_analysis_xrefs_set(analysis, op.addr, last_push_addr, RZ_ANALYSIS_XREF_TYPE_DATA);
				}
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_RET:
			if (op.family == RZ_ANALYSIS_OP_FAMILY_PRIV) {
				fcn->type = RZ_ANALYSIS_FCN_TYPE_INT;
			}
			if (last_is_push && analysis->opt.pushret) {
				op.type = RZ_ANALYSIS_OP_TYPE_JMP;
				op.jump = last_push_addr;
				bb->jump = op.jump;
				rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.jump, sp);
				goto beach;
			}
			if (op.cond == RZ_TYPE_COND_AL) {
				RZ_LOG_DEBUG("RET 0x%08" PFMT64x ". overlap=%s %" PFMT64u " %" PFMT64u "\n",
					addr + delay.un_idx - oplen, rz_str_bool(overlapped),
					bb->size, rz_analysis_function_linear_size(fcn));
				gotoBeach(RZ_ANALYSIS_RET_END);
			}
			break;
		case RZ_ANALYSIS_OP_TYPE_CRET:
			if (continue_after_jump && is_hexagon) {
				rz_analysis_task_item_new(analysis, tasks, fcn, NULL, op.addr + op.size, sp);
				set_bb_branches(bb, op.addr + op.size, UT64_MAX);
				gotoBeach(RZ_ANALYSIS_RET_COND);
			}
		}
		if (op.type != RZ_ANALYSIS_OP_TYPE_MOV && op.type != RZ_ANALYSIS_OP_TYPE_CMOV && op.type != RZ_ANALYSIS_OP_TYPE_LEA) {
			last_is_reg_mov_lea = false;
		}
		if (op.type != RZ_ANALYSIS_OP_TYPE_PUSH && op.type != RZ_ANALYSIS_OP_TYPE_RPUSH) {
			last_is_push = false;
		}
		if (is_arm && op.type != RZ_ANALYSIS_OP_TYPE_MOV) {
			last_is_mov_lr_pc = false;
		}
		if (has_variadic_reg && !fcn->is_variadic) {
			variadic_reg = rz_reg_get(analysis->reg, "rax", RZ_REG_TYPE_GPR);
			bool dst_is_variadic = op.dst && op.dst->reg && variadic_reg && op.dst->reg->offset == variadic_reg->offset;
			bool op_is_cmp = (op.type == RZ_ANALYSIS_OP_TYPE_CMP) || op.type == RZ_ANALYSIS_OP_TYPE_ACMP;
			if (dst_is_variadic && !op_is_cmp) {
				has_variadic_reg = false;
			} else if (op_is_cmp) {
				if (op.src[0] && op.src[0]->reg && (op.dst->reg == op.src[0]->reg) && dst_is_variadic) {
					fcn->is_variadic = true;
				}
			}
		}
	}
beach:
	rz_analysis_op_fini(&op);
	RZ_FREE(last_reg_mov_lea_name);
	if (bb) {
		if (bb->size) {
			rz_analysis_block_update_hash(bb);
		} else {
			rz_analysis_function_remove_block(fcn, bb);
		}
		rz_analysis_block_unref(bb);
	}
	free(movbasereg);
	return ret;
}

/**
 * \brief Adds a new task item to the `tasks` parameter.
 *
 * Used to create a new item to the `tasks` parameter
 * that can be worked on later by the `rz_analysis_run_tasks` function.
 *
 * \param analysis Pointer to RzAnalysis instance.
 * \param tasks Pointer to RzVector to add a new RzAnalysisTaskItem to.
 * \param fcn Pointer to RzAnalysisFunction in which analysis will be performed on.
 * \param block Pointer to RzAnalysisBlock in which analysis will be performed on. If null, analysis will take care of block creation.
 * \param address Address where analysis will start from
 * \param sp Tracked stack pointer value at \p address
 */
RZ_API bool rz_analysis_task_item_new(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzVector /*<RzAnalysisTaskItem>*/ *tasks, RZ_NONNULL RzAnalysisFunction *fcn, RZ_NULLABLE RzAnalysisBlock *block, ut64 address, RzStackAddr sp) {
	rz_return_val_if_fail(analysis && tasks && fcn, false);
	RzAnalysisTaskItem item = { fcn, block, sp, address };
	RzAnalysisTaskItem *it;
	rz_vector_foreach (tasks, it) {
		if (item.start_address == it->start_address) {
			return true;
		}
	}
	return rz_vector_push(tasks, &item);
}

static int run_analysis_tasks(RzVector /*<RzAnalysisTaskItem>*/ *tasks, bool keep_entry_nop) {
	int ret = RZ_ANALYSIS_RET_ERROR;
	while (!rz_vector_empty(tasks)) {
		RzAnalysisTaskItem item;
		rz_vector_pop(tasks, &item);
		RzAnalysis *analysis = item.fcn->analysis;
		int r = run_basic_block_analysis(&item, tasks, keep_entry_nop);
		switch (r) {
		case RZ_ANALYSIS_RET_BRANCH:
		case RZ_ANALYSIS_RET_COND:
			continue;
		case RZ_ANALYSIS_RET_NOP:
		case RZ_ANALYSIS_RET_ERROR:
			if (ret != RZ_ANALYSIS_RET_END) {
				ret = r;
			}
			break;
		case RZ_ANALYSIS_RET_END:
		default:
			ret = r;
			break;
		}
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
	}
	return ret;
}

/**
 * \brief Resume control-flow and variable analysis until all pending blocks have been visited.
 *
 * \param tasks Pending blocks. Branches can add successor blocks during analysis.
 */
RZ_API int rz_analysis_run_tasks(RZ_NONNULL RzVector /*<RzAnalysisTaskItem>*/ *tasks) {
	rz_return_val_if_fail(tasks, RZ_ANALYSIS_RET_ERROR);
	return run_analysis_tasks(tasks, false);
}

RZ_API bool rz_analysis_check_fcn(RzAnalysis *analysis, ut8 *buf, ut16 bufsz, ut64 addr, ut64 low, ut64 high) {
	RzAnalysisOp op = { 0 };
	int i, oplen, opcnt = 0, pushcnt = 0, movcnt = 0, brcnt = 0;
	if (rz_analysis_is_prelude(analysis, buf, bufsz)) {
		return true;
	}
	for (i = 0; i < bufsz && opcnt < 10; i += oplen, opcnt++) {
		rz_analysis_op_init(&op);
		if ((oplen = rz_analysis_op(analysis, &op, addr + i, buf + i, bufsz - i, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_HINT)) < 1) {
			rz_analysis_op_fini(&op);
			return false;
		}
		switch (op.type) {
		case RZ_ANALYSIS_OP_TYPE_PUSH:
		case RZ_ANALYSIS_OP_TYPE_UPUSH:
		case RZ_ANALYSIS_OP_TYPE_RPUSH:
			pushcnt++;
			break;
		case RZ_ANALYSIS_OP_TYPE_MOV:
		case RZ_ANALYSIS_OP_TYPE_CMOV:
			movcnt++;
			break;
		case RZ_ANALYSIS_OP_TYPE_JMP:
		case RZ_ANALYSIS_OP_TYPE_CJMP:
		case RZ_ANALYSIS_OP_TYPE_CALL:
			if (op.jump < low || op.jump >= high) {
				rz_analysis_op_fini(&op);
				return false;
			}
			brcnt++;
			break;
		case RZ_ANALYSIS_OP_TYPE_UNK:
			rz_analysis_op_fini(&op);
			return false;
		default:
			break;
		}
		rz_analysis_op_fini(&op);
	}
	return (pushcnt + movcnt + brcnt > 5);
}

RZ_API void rz_analysis_trim_jmprefs(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	RzAnalysisXRef *xref;
	RzList *xrefs = rz_analysis_function_get_xrefs_from(fcn);
	RzListIter *iter;
	const bool is_x86 = analysis->cur->arch && !strcmp(analysis->cur->arch, "x86"); // HACK

	rz_list_foreach (xrefs, iter, xref) {
		if (xref->type == RZ_ANALYSIS_XREF_TYPE_CODE && rz_analysis_function_contains(fcn, xref->to) && (!is_x86 || !rz_analysis_function_contains(fcn, xref->from))) {
			rz_analysis_xrefs_deln(analysis, xref->from, xref->to, xref->type);
		}
	}
	rz_list_free(xrefs);
}

RZ_API void rz_analysis_del_jmprefs(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	RzAnalysisXRef *xref;
	RzList *xrefs = rz_analysis_function_get_xrefs_from(fcn);
	RzListIter *iter;

	rz_list_foreach (xrefs, iter, xref) {
		if (xref->type == RZ_ANALYSIS_XREF_TYPE_CODE) {
			rz_analysis_xrefs_deln(analysis, xref->from, xref->to, xref->type);
		}
	}
	rz_list_free(xrefs);
}

/* Does NOT invalidate read-ahead cache. */
RZ_API int rz_analysis_fcn(RzAnalysis *analysis, RzAnalysisFunction *fcn, ut64 addr, ut64 len, int reftype) {
	RzPVector *metas = rz_meta_get_all_in(analysis, addr, RZ_META_TYPE_ANY);
	void **it;
	rz_pvector_foreach (metas, it) {
		RzAnalysisMetaItem *meta = ((RzIntervalNode *)*it)->data;
		switch (meta->type) {
		case RZ_META_TYPE_DATA:
		case RZ_META_TYPE_STRING:
		case RZ_META_TYPE_FORMAT:
			rz_pvector_free(metas);
			return 0;
		default:
			break;
		}
	}
	rz_pvector_free(metas);
	if (analysis->opt.norevisit) {
		if (!analysis->visited) {
			analysis->visited = rz_set_u_new();
		}
		if (rz_set_u_contains(analysis->visited, addr)) {
			RZ_LOG_DEBUG("rz_analysis_fcn: analysis.norevisit at 0x%08" PFMT64x " %c\n", addr, reftype);
			return RZ_ANALYSIS_RET_END;
		}
		rz_set_u_add(analysis->visited, addr);
	} else {
		if (analysis->visited) {
			rz_set_u_free(analysis->visited);
			analysis->visited = NULL;
		}
	}
	/* defines fcn. or loc. prefix */
	fcn->type = (reftype == RZ_ANALYSIS_XREF_TYPE_CODE) ? RZ_ANALYSIS_FCN_TYPE_LOC : RZ_ANALYSIS_FCN_TYPE_FCN;
	if (fcn->addr == UT64_MAX) {
		fcn->addr = addr;
	}
	fcn->maxstack = 0;
	RzVector tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	rz_analysis_task_item_new(analysis, &tasks, fcn, NULL, addr, 0);
	int ret = run_analysis_tasks(&tasks, reftype == RZ_ANALYSIS_XREF_TYPE_CALL);
	ret = cfg_repair_fcn_run(analysis, fcn, &tasks, ret);
	rz_vector_fini(&tasks);
	return ret;
}

// XXX deprecate
RZ_API int rz_analysis_fcn_del_locs(RzAnalysis *analysis, ut64 addr) {
	RzListIter *iter, *iter2;
	RzAnalysisFunction *fcn, *f = rz_analysis_get_fcn_in(analysis, addr, RZ_ANALYSIS_FCN_TYPE_ROOT);
	if (!f) {
		return false;
	}
	rz_list_foreach_safe (analysis->fcns, iter, iter2, fcn) {
		if (fcn->type != RZ_ANALYSIS_FCN_TYPE_LOC) {
			continue;
		}
		if (rz_analysis_function_contains(fcn, addr)) {
			rz_analysis_function_delete(fcn);
		}
	}
	rz_analysis_fcn_del(analysis, addr);
	return true;
}

RZ_API int rz_analysis_fcn_del(RzAnalysis *a, ut64 addr) {
	RzAnalysisFunction *fcn;
	RzListIter *iter, *iter_tmp;
	rz_list_foreach_safe (a->fcns, iter, iter_tmp, fcn) {
		RZ_LOG_DEBUG("removing function at %" PFMT64x " %" PFMT64x "\n", fcn->addr, addr);
		if (fcn->addr == addr) {
			rz_analysis_function_delete(fcn);
		}
	}
	return true;
}

RZ_DEPRECATE RZ_API RzAnalysisFunction *rz_analysis_get_fcn_in(RzAnalysis *analysis, ut64 addr, int type) {
	RzList *list = rz_analysis_get_functions_in(analysis, addr);
	RzAnalysisFunction *ret = NULL;
	if (list && !rz_list_empty(list)) {
		if (type == RZ_ANALYSIS_FCN_TYPE_ROOT) {
			RzAnalysisFunction *fcn;
			RzListIter *iter;
			rz_list_foreach (list, iter, fcn) {
				if (fcn->addr == addr) {
					ret = fcn;
					break;
				}
			}
		} else {
			ret = rz_list_first_val(list);
		}
	}
	rz_list_free(list);
	return ret;
}

RZ_DEPRECATE RZ_API RzAnalysisFunction *rz_analysis_get_fcn_in_bounds(RzAnalysis *analysis, ut64 addr, int type) {
	RzAnalysisFunction *fcn, *ret = NULL;
	RzListIter *iter;
	if (type == RZ_ANALYSIS_FCN_TYPE_ROOT) {
		rz_list_foreach (analysis->fcns, iter, fcn) {
			if (addr == fcn->addr) {
				return fcn;
			}
		}
		return NULL;
	}
	rz_list_foreach (analysis->fcns, iter, fcn) {
		if (!type || (fcn && fcn->type & type)) {
			if (rz_analysis_function_contains(fcn, addr)) {
				return fcn;
			}
		}
	}
	return ret;
}

/**
 * \brief Returns function if exists given the \p name
 */
RZ_API RzAnalysisFunction *rz_analysis_get_function_byname(RzAnalysis *a, const char *name) {
	bool found = false;
	RzAnalysisFunction *f = ht_sp_find(a->ht_name_fun, name, &found);
	if (f && found) {
		return f;
	}
	return NULL;
}

/* rename RzAnalysisFunctionBB.add() */
RZ_API bool rz_analysis_fcn_add_bb(RzAnalysis *a, RzAnalysisFunction *fcn, ut64 addr, ut64 size, ut64 jump, ut64 fail) {
	if (size == 0) {
		RZ_LOG_ERROR("Empty basic block at 0x%08" PFMT64x " (not allowed).\n", addr);
		rz_warn_if_reached();
		return false;
	}
	if (size > a->opt.bb_max_size) {
		RZ_LOG_ERROR("Cannot allocate such big bb of %" PFMT64d " bytes at 0x%08" PFMT64x "\n", (st64)size, addr);
		rz_warn_if_reached();
		return false;
	}

	RzAnalysisBlock *block = rz_analysis_get_block_at(a, addr);
	if (block) {
		rz_analysis_delete_block(block);
		block = NULL;
	}

	block = rz_analysis_create_block(a, addr, size);
	if (!block) {
		return false;
	}

	rz_analysis_block_analyze_ops(block);
	rz_analysis_function_add_block(fcn, block);

	block->jump = jump;
	block->fail = fail;
	rz_analysis_block_unref(block);
	return true;
}

/**
 * \brief Returns the amount of loops located in the \p fcn function
 */
RZ_API ut32 rz_analysis_function_loops(RzAnalysisFunction *fcn) {
	RzAnalysisBlock *bb;
	ut32 loops = 0;

	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		if (bb->jump != UT64_MAX && bb->jump < bb->addr) {
			loops++;
		}
		if (bb->fail != UT64_MAX && bb->fail < bb->addr) {
			loops++;
		}
	}
	return loops;
}

/**
 * \brief Returns cyclomatic complexity of the function
 *
 * It calculated using this formula:
 *
 * CC = E - N + 2P
 * where
 * E is the number of edges of the graph.
 * N is the number of nodes of the graph.
 * P is the number of connected components (exit nodes).
 *
 */
RZ_API ut32 rz_analysis_function_complexity(RzAnalysisFunction *fcn) {
	RzAnalysis *analysis = fcn->analysis;
	ut32 E = 0, N = 0, P = 0;
	RzAnalysisBlock *bb;

	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		N++; // nodes
		if (!analysis && bb->jump == UT64_MAX && bb->fail != UT64_MAX) {
			RZ_LOG_DEBUG("invalid bb jump/fail pair at 0x%08" PFMT64x " (fcn 0x%08" PFMT64x "\n", bb->addr, fcn->addr);
		}
		if (bb->jump == UT64_MAX && bb->fail == UT64_MAX) {
			P++; // exit nodes
		} else {
			E++; // edges
			if (bb->fail != UT64_MAX) {
				E++;
			}
		}
		if (bb->switch_op && bb->switch_op->cases) {
			E += rz_pvector_len(bb->switch_op->cases);
		}
	}

	return E - N + (2 * P);
}

/**
 * \brief Gets the RzCallable's arg count for the given function
 *
 * Derives the RzCallable type for the given function,
 * saves it if it exists, and returns its arguments count.
 *
 * \param analysis RzAnalysis instance
 * \param f Function to update
 */
RZ_API int rz_analysis_function_get_arg_count(RzAnalysis *analysis, RzAnalysisFunction *f) {
	RzCallable *callable = rz_analysis_function_derive_type(analysis, f);
	if (!callable) {
		return -1;
	}
	int argc = rz_pvector_len(callable->args);
	// rz_type_func_save() does not take ownership when a callable with the
	// same name is already registered, so free the derived one in that case.
	if (!rz_type_func_save(analysis->typedb, callable)) {
		rz_type_callable_free(callable);
	}
	return argc;
}

static char *function_json(RzAnalysisFunction *function, bool location) {
	char *tmp = NULL;
	RzAnalysis *a = function->analysis;
	// The type `afs` prints: an import has it under its short name (`exit` for `sym.imp.exit`).
	// It is not saved, as a saved type would hide later changes to the arguments.
	RzCallable *callable = rz_analysis_function_derive_type(a, function);
	if (!callable) {
		return NULL;
	}
	PJ *pj = pj_new();
	if (!pj) {
		rz_type_callable_free(callable);
		return NULL;
	}
	char *ret_type_str = callable->ret ? rz_type_as_string(a->typedb, callable->ret) : NULL;
	int argc = rz_pvector_len(callable->args);

	pj_o(pj);
	pj_ks(pj, "name", function->name);
	// Known functions, like `exit`, are noreturn by their type, the analysis marks the address
	const bool no_return = callable->noret || rz_analysis_noreturn_at_addr(a, function->addr);
	pj_kb(pj, "noreturn", no_return);
	pj_ks(pj, "ret", ret_type_str ? ret_type_str : "void");
	if (function->cc) {
		pj_ks(pj, "cc", function->cc);
	}
	pj_k(pj, "args");
	pj_a(pj);
	for (int i = 0; i < argc; i++) {
		RzCallableArg *arg = rz_pvector_at(callable->args, i);
		if (!arg) {
			continue;
		}
		pj_o(pj);
		tmp = rz_type_as_string(a->typedb, arg->type);
		pj_ks(pj, "name", arg->name);
		pj_ks(pj, "type", tmp);
		free(tmp);
		tmp = rz_str_newf("A%d", i);
		const char *cc_arg = rz_reg_get_name(a->reg, rz_reg_get_name_idx(tmp));
		free(tmp);
		if (cc_arg) {
			pj_ks(pj, "cc", cc_arg);
		}
		RzAnalysisVar *var = location ? rz_analysis_fcn_sig_arg_var(function, arg->name, arg->type) : NULL;
		if (var) {
			rz_analysis_var_storage_dump_pj(pj, var, &var->storage);
		}
		pj_end(pj);
	}
	pj_end(pj);
	pj_end(pj);
	free(ret_type_str);
	rz_type_callable_free(callable);
	return pj_drain(pj);
}

/**
 * \brief Returns the type of the function as JSON
 *
 * The type is the one rz_analysis_function_get_signature() prints. Used by `afTj`.
 *
 * \return The JSON, or NULL if no type can be derived
 */
RZ_API RZ_OWN char *rz_analysis_function_get_json(RzAnalysisFunction *function) {
	return function_json(function, false);
}

/**
 * \brief Returns the type of the function as JSON, with the location of its arguments
 *
 * Like rz_analysis_function_get_json(), with the "storage" object of `afvlj` in every
 * argument that an argument variable of \p function (same name and type) describes.
 * Used by `afsj`.
 *
 * \return The JSON, or NULL if no type can be derived
 */
RZ_API RZ_OWN char *rz_analysis_function_get_json_with_location(RZ_NONNULL RzAnalysisFunction *function) {
	rz_return_val_if_fail(function, NULL);
	return function_json(function, true);
}

static char *function_signature(RzAnalysisFunction *function, bool location) {
	RzAnalysis *a = function->analysis;

	RzCallable *callable = rz_analysis_function_derive_type(a, function);
	if (!callable) {
		return NULL;
	}
	char *signature;
	if (location) {
		RzPVector shown;
		rz_pvector_init(&shown, NULL);
		signature = rz_analysis_fcn_callable_with_location(a, function, callable, &shown);
		rz_pvector_fini(&shown);
	} else {
		signature = rz_type_callable_as_string(a->typedb, callable);
	}
	rz_type_callable_free(callable);
	char *result = rz_str_newf("%s;", signature);
	free(signature);
	return result;
}

/**
 * \brief Returns type signature (prototype) of the function
 *
 * If the type is presented in the type database it uses it,
 * otherwise it tries to derive the type from the analysis data
 */
RZ_API RZ_OWN char *rz_analysis_function_get_signature(RZ_NONNULL RzAnalysisFunction *function) {
	rz_return_val_if_fail(function, NULL);
	return function_signature(function, false);
}

/**
 * \brief Returns type signature (prototype) of the function, with the location of its arguments
 *
 * Like rz_analysis_function_get_signature(), with each argument that an argument variable of
 * \p function (same name and type) describes followed by its location, as in
 * `int main(int argc @ rdi, char **argv @ rsi);`. The result is no C prototype anymore,
 * use rz_analysis_function_get_signature() for one.
 */
RZ_API RZ_OWN char *rz_analysis_function_get_signature_with_location(RZ_NONNULL RzAnalysisFunction *function) {
	rz_return_val_if_fail(function, NULL);
	return function_signature(function, true);
}

/**
 * \brief Sets the RzCallable type for the given function
 *
 * Overwrites all arguments, the return type, calling convention and noreturn property of \p f to
 * match the contents of \p callable. This is done according to the calling convention in
 * \p callable, or \p f if it is not defined in \p callable.
 *
 * \param a RzAnalysis instance
 * \param f Function to update
 * \param callable A function type to apply to \p f
 */
RZ_API void rz_analysis_function_set_type(RzAnalysis *a, RZ_NONNULL RzAnalysisFunction *f, RZ_NONNULL RzCallable *callable) {
	rz_return_if_fail(a && f && callable);
	// Set the cc first, it will be used further down.
	if (callable->cc) {
		f->cc = rz_str_constpool_get(&a->constpool, callable->cc);
	}
	// All args will be overwritten
	rz_analysis_function_delete_arg_vars(f);
	RzStackAddr stack_off = rz_type_db_pointer_size(a->typedb) / 8; // return val
	if (f->cc) {
		stack_off += rz_analysis_cc_shadow_store(a, f->cc);
	}
	size_t args_count = rz_pvector_len(callable->args);
	for (size_t index = 0; index < args_count; index++) {
		RzCallableArg *arg = rz_pvector_at(callable->args, index);
		if (!arg || !arg->type) {
			continue;
		}
		RzAnalysisVarStorage stor = { 0 };
		const char *loc = f->cc ? rz_analysis_cc_arg(a, f->cc, index) : "stack";
		if (!loc || rz_str_startswith(loc, "stack")) {
			stor.type = RZ_ANALYSIS_VAR_STORAGE_STACK;
			stor.stack_off = stack_off;
			stack_off += (rz_type_db_get_bitsize(a->typedb, arg->type) + 7) / 8;
		} else {
			stor.type = RZ_ANALYSIS_VAR_STORAGE_REG;
			stor.reg = rz_str_constpool_get(&a->constpool, loc);
		}
		rz_analysis_function_set_var(f, &stor, arg->type, 0, arg->name);
	}
	f->is_noreturn = callable->noret;
	rz_type_free(f->ret_type);
	f->ret_type = callable->ret ? rz_type_clone(callable->ret) : NULL;
}

/**
 * \brief Parses the function type and sets it for the given function
 *
 * Checks if the type is defined already for this function, if yes -
 * it removes the existing one and parses the one defined in the signature.
 * The function type should be valid C syntax supplied with name, like
 * int *func(char arg0, const int *arg1, float foo[]);
 *
 * \param a RzAnalysis instance
 * \param f Function to update
 * \param sig A function type ("signature" or "prototype")
 */
RZ_API bool rz_analysis_function_set_type_str(RzAnalysis *a, RZ_NONNULL RzAnalysisFunction *f, RZ_NONNULL const char *sig) {
	rz_return_val_if_fail(a && f && sig, false);
	char *error_msg = NULL;
	// At first we should check if the type is already presented in the types database
	// and remove it if exists
	if (f->name && rz_type_func_exist(a->typedb, f->name)) {
		rz_type_func_delete(a->typedb, f->name);
	}
	// Tree-sitter C splits dotted function names (e.g. "sym.strlen") and stores
	// only the trailing identifier in typedb->callables. Detach any pre-existing
	// callable under that suffix before parsing so it neither collides nor gets overwritten.
	const char *dot = f->name ? strrchr(f->name, '.') : NULL;
	const char *dot_suffix = (dot && dot[1]) ? dot + 1 : NULL;
	RzCallable *saved_callable = NULL;
	if (dot_suffix) {
		HtSPKv *kv = ht_sp_find_kv(a->typedb->callables, dot_suffix, NULL);
		if (kv && kv->value) {
			saved_callable = kv->value;
			kv->value = NULL;
			ht_sp_delete(a->typedb->callables, dot_suffix);
		}
	}
	// Then we create a new one by parsing the string
	RzType *result = rz_type_parse_string_declaration_single(a->typedb->parser, sig, &error_msg);
	if (!result) {
		if (error_msg) {
			RZ_LOG_ERROR("%s", error_msg);
			free(error_msg);
		}
		RZ_LOG_ERROR("Cannot parse callable type\n");
		goto err;
	}
	free(error_msg);
	// Parsed result should be RzCallable
	if (result->kind != RZ_TYPE_KIND_CALLABLE) {
		RZ_LOG_ERROR("Parsed function signature should be RzCallable\n");
		goto err;
	}
	if (!result->callable) {
		RZ_LOG_ERROR("Parsed function signature should not be NULL\n");
		goto err;
	}
	rz_analysis_function_set_type(a, f, result->callable);
	if (dot_suffix && RZ_STR_EQ(dot_suffix, result->callable->name)) {
		// Drop the truncated callable artifact created for the dotted name.
		rz_type_func_delete(a->typedb, dot_suffix);
	}
	if (saved_callable && !ht_sp_insert(a->typedb->callables, dot_suffix, saved_callable)) {
		rz_type_callable_free(saved_callable);
	}
	rz_type_free(result);
	return true;

err:
	if (dot_suffix) {
		rz_type_func_delete(a->typedb, dot_suffix);
	}
	if (saved_callable && !ht_sp_insert(a->typedb->callables, dot_suffix, saved_callable)) {
		rz_type_callable_free(saved_callable);
	}
	rz_type_free(result);
	return false;
}

/**
 * \brief Sets the calling convention for the given function
 *
 * Sets the calling convention (\p cc) for the function \p fcn. The calling convention
 * must exist in the analysis instance. If \p cc is NULL or empty, the calling convention
 * is cleared (set to NULL).
 *
 * \param analysis RzAnalysis instance
 * \param fcn Function to update
 * \param cc Calling convention name, or NULL to clear
 * \return true on success, false if the calling convention doesn't exist
 */
RZ_API bool rz_analysis_function_set_cc(RzAnalysis *analysis, RZ_NONNULL RzAnalysisFunction *fcn, RZ_NULLABLE const char *cc) {
	rz_return_val_if_fail(analysis && fcn, false);

	if (RZ_STR_ISEMPTY(cc)) {
		fcn->cc = NULL;
		return true;
	}
	if (!rz_analysis_cc_exist(analysis, cc)) {
		RZ_LOG_ERROR("analysis: calling convention '%s' does not exist\n", cc);
		return false;
	}
	fcn->cc = rz_str_constpool_get(&analysis->constpool, cc);
	return true;
}

RZ_API RzAnalysisFunction *rz_analysis_fcn_next(RzAnalysis *analysis, ut64 addr) {
	RzAnalysisFunction *fcni;
	RzListIter *iter;
	RzAnalysisFunction *closer = NULL;
	rz_list_foreach (analysis->fcns, iter, fcni) {
		// if (fcni->addr == addr)
		if (fcni->addr > addr && (!closer || fcni->addr < closer->addr)) {
			closer = fcni;
		}
	}
	return closer;
}

RZ_API ut32 rz_analysis_fcn_count(RzAnalysis *analysis, ut64 from, ut64 to) {
	ut32 n = 0;
	RzAnalysisFunction *fcni;
	RzListIter *iter;
	rz_list_foreach (analysis->fcns, iter, fcni) {
		if (fcni->addr >= from && fcni->addr < to) {
			n++;
		}
	}
	return n;
}

/* return the basic block in fcn found at the given address.
 * NULL is returned if such basic block doesn't exist. */
RZ_API RzAnalysisBlock *rz_analysis_fcn_bbget_in(const RzAnalysis *analysis, RzAnalysisFunction *fcn, ut64 addr) {
	rz_return_val_if_fail(analysis && fcn, NULL);
	if (addr == UT64_MAX) {
		return NULL;
	}
	bool can_jmpmid = false;
	if (analysis->cur->arch) {
		bool is_x86 = !strncmp(analysis->cur->arch, "x86", 3);
		bool is_dalvik = !strncmp(analysis->cur->arch, "dalvik", 6);
		can_jmpmid = analysis->opt.jmpmid && (is_dalvik || is_x86);
	}
	RzAnalysisBlock *bb;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		if (addr >= bb->addr && addr < (bb->addr + bb->size) && (!can_jmpmid || rz_analysis_block_op_starts_at(bb, addr))) {
			return bb;
		}
	}
	return NULL;
}

RZ_API RzAnalysisBlock *rz_analysis_fcn_bbget_at(RzAnalysis *analysis, RzAnalysisFunction *fcn, ut64 addr) {
	rz_return_val_if_fail(fcn && addr != UT64_MAX, NULL);
	RzAnalysisBlock *b = rz_analysis_get_block_at(analysis, addr);
	if (b) {
		return b;
	}
	RzAnalysisBlock *bb;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		if (addr == bb->addr) {
			return bb;
		}
	}
	return NULL;
}

// compute the cyclomatic cost
RZ_API ut32 rz_analysis_function_cost(RzAnalysisFunction *fcn) {
	RzAnalysisBlock *bb;
	RzAnalysisOp op = { 0 };
	ut32 totalCycles = 0;
	if (!fcn) {
		return 0;
	}
	RzAnalysis *analysis = fcn->analysis;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		ut64 at, end = bb->addr + bb->size;
		ut8 *buf = malloc(bb->size);
		if (!buf) {
			continue;
		}
		(void)analysis->iob.read_at(analysis->iob.io, bb->addr, (ut8 *)buf, bb->size);
		int idx = 0;
		for (at = bb->addr; at < end;) {
			rz_analysis_op_init(&op);
			(void)rz_analysis_op(analysis, &op, at, buf + idx, bb->size - idx, RZ_ANALYSIS_OP_MASK_BASIC);
			if (op.size < 1) {
				op.size = 1;
			}
			idx += op.size;
			at += op.size;
			totalCycles += op.cycles;
			rz_analysis_op_fini(&op);
		}
		free(buf);
	}
	return totalCycles;
}

RZ_API ut32 rz_analysis_function_count_edges(const RzAnalysisFunction *fcn, RZ_NULLABLE int *ebbs) {
	rz_return_val_if_fail(fcn, 0);
	RzAnalysisBlock *bb;
	ut32 edges = 0;
	if (ebbs) {
		*ebbs = 0;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		if (ebbs && bb->jump == UT64_MAX && bb->fail == UT64_MAX) {
			*ebbs = *ebbs + 1;
		} else {
			if (bb->jump != UT64_MAX) {
				edges++;
			}
			if (bb->fail != UT64_MAX) {
				edges++;
			}
		}
	}
	return edges;
}

/**
 * \brief Returns if the function pure - accesses any external resources or not
 */
RZ_API bool rz_analysis_function_purity(RzAnalysisFunction *fcn) {
	if (fcn->has_changed) {
		HtUP *ht = ht_up_new(NULL, NULL);
		if (ht) {
			check_purity(ht, fcn);
			ht_up_free(ht);
		}
	}
	return fcn->is_pure;
}

static bool can_affect_bp(RzAnalysis *analysis, RzAnalysisOp *op) {
	RzAnalysisValue *dst = op->dst;
	RzAnalysisValue *src = op->src[0];
	const char *opdreg = (dst && dst->reg) ? dst->reg->name : NULL;
	const char *opsreg = (src && src->reg) ? src->reg->name : NULL;
	const char *bp_name = rz_reg_get_name(analysis->reg, RZ_REG_NAME_BP);
	if (!bp_name) {
		return false;
	}
	bool is_bp_dst = opdreg && !dst->memref && !strcmp(opdreg, bp_name);
	bool is_bp_src = opsreg && !src->memref && !strcmp(opsreg, bp_name);
	if (op->type == RZ_ANALYSIS_OP_TYPE_XCHG) {
		return is_bp_src || is_bp_dst;
	}
	return is_bp_dst;
}

/*
 * This function checks whether any operation in a given function may change bp (excluding "mov bp, sp"
 * and "pop bp" at the end).
 */
static void __analysis_fcn_check_bp_use(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!fcn) {
		return;
	}
	RzAnalysisOp op = { 0 };
	RzAnalysisBlock *bb;
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		ut64 at, end = bb->addr + bb->size;
		ut8 *buf = malloc(bb->size);
		if (!buf) {
			continue;
		}
		(void)analysis->iob.read_at(analysis->iob.io, bb->addr, (ut8 *)buf, bb->size);
		int idx = 0;
		for (at = bb->addr; at < end;) {
			rz_analysis_op_init(&op);
			rz_analysis_op(analysis, &op, at, buf + idx, bb->size - idx, RZ_ANALYSIS_OP_MASK_VAL);
			if (op.size < 1) {
				op.size = 1;
			}
			switch (op.type) {
			case RZ_ANALYSIS_OP_TYPE_MOV:
			case RZ_ANALYSIS_OP_TYPE_LEA: {
				const char *sp = rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP);
				const char *srcreg = op.src[0] && op.src[0]->reg ? op.src[0]->reg->name : NULL;
				bool from_sp = srcreg && sp && !strcmp(srcreg, sp) &&
					(op.type == RZ_ANALYSIS_OP_TYPE_LEA || !op.src[0]->memref);
				if (can_affect_bp(analysis, &op) && !from_sp) {
					fcn->bp_frame = false;
					rz_analysis_op_fini(&op);
					free(buf);
					return;
				}
				break;
			}
			case RZ_ANALYSIS_OP_TYPE_ADD:
			case RZ_ANALYSIS_OP_TYPE_SUB:
				// Three-operand instructions can establish a frame at sp +/- immediate.
				if (does_arch_destroys_dst(analysis->cur->arch) &&
					op_is_set_bp(&op, rz_reg_get_name(analysis->reg, RZ_REG_NAME_BP),
						rz_reg_get_name(analysis->reg, RZ_REG_NAME_SP)) &&
					op.src[1] && !op.src[1]->reg) {
					break;
				}
				// fall through
			case RZ_ANALYSIS_OP_TYPE_LOAD:
			case RZ_ANALYSIS_OP_TYPE_AND:
			case RZ_ANALYSIS_OP_TYPE_CMOV:
			case RZ_ANALYSIS_OP_TYPE_NOT:
			case RZ_ANALYSIS_OP_TYPE_OR:
			case RZ_ANALYSIS_OP_TYPE_ROL:
			case RZ_ANALYSIS_OP_TYPE_ROR:
			case RZ_ANALYSIS_OP_TYPE_SAL:
			case RZ_ANALYSIS_OP_TYPE_SAR:
			case RZ_ANALYSIS_OP_TYPE_SHR:
			case RZ_ANALYSIS_OP_TYPE_XOR:
			case RZ_ANALYSIS_OP_TYPE_SHL:
			case RZ_ANALYSIS_OP_TYPE_XCHG:
				if (can_affect_bp(analysis, &op)) {
					fcn->bp_frame = false;
					rz_analysis_op_fini(&op);
					free(buf);
					return;
				}
				break;
			default:
				break;
			}
			idx += op.size;
			at += op.size;
			rz_analysis_op_fini(&op);
		}
		free(buf);
	}
}

/**
 *  \brief This function checks whether any operation in a given function may change BP
 *
 * Excludes frame setup and restoration. A repurposed frame pointer must not
 * turn ordinary memory accesses into stack variables.
 */
RZ_API void rz_analysis_function_check_bp_use(RzAnalysisFunction *fcn) {
	rz_return_if_fail(fcn);
	__analysis_fcn_check_bp_use(fcn->analysis, fcn);
	if (fcn->bp_frame) {
		return;
	}
	const char *bp = rz_reg_get_name(fcn->analysis->reg, RZ_REG_NAME_BP);
	if (!bp) {
		return;
	}
	for (size_t i = rz_pvector_len(&fcn->vars); i > 0; i--) {
		RzAnalysisVar *var = rz_pvector_at(&fcn->vars, i - 1);
		if (var->storage.type != RZ_ANALYSIS_VAR_STORAGE_STACK) {
			continue;
		}
		bool removed = false;
		for (size_t j = rz_vector_len(&var->accesses); j > 0; j--) {
			RzAnalysisVarAccess *access = rz_vector_index_ptr(&var->accesses, j - 1);
			if (RZ_STR_EQ(access->reg, bp)) {
				rz_analysis_var_remove_access_at(var, fcn->addr + access->offset);
				removed = true;
			}
		}
		if (removed && rz_vector_empty(&var->accesses)) {
			rz_analysis_function_delete_var(fcn, var);
		}
	}
}

typedef struct {
	RzAnalysisFunction *fcn;
	HtUP *visited;
} BlockRecurseCtx;

static bool mark_as_visited(RzAnalysisBlock *bb, void *user) {
	BlockRecurseCtx *ctx = user;
	ht_up_insert(ctx->visited, bb->addr, NULL);
	return true;
}

static bool analize_addr_cb(ut64 addr, void *user) {
	BlockRecurseCtx *ctx = user;
	RzAnalysis *analysis = ctx->fcn->analysis;
	RzAnalysisBlock *existing_bb = rz_analysis_get_block_at(analysis, addr);
	if (!existing_bb || !rz_pvector_contains(ctx->fcn->bbs, existing_bb)) {
		size_t old_len = rz_pvector_len(ctx->fcn->bbs);
		analyze_function_locally(ctx->fcn->analysis, ctx->fcn, addr);
		if (old_len != rz_pvector_len(ctx->fcn->bbs)) {
			rz_analysis_block_recurse(rz_analysis_get_block_at(analysis, addr), mark_as_visited, user);
		}
	}
	ht_up_insert(ctx->visited, addr, NULL);
	return true;
}

static bool analize_descendents(RzAnalysisBlock *bb, void *user) {
	return rz_analysis_block_successor_addrs_foreach(bb, analize_addr_cb, user);
}

static void update_vars_analysis(RzAnalysisFunction *fcn, RzAnalysisBlock *block, int align, ut64 from, ut64 to) {
	RzAnalysis *analysis = fcn->analysis;
	ut64 cur_addr;
	int opsz;
	from = align ? from - (from % align) : from;
	to = align ? RZ_ROUND(to, align) : to;
	if (UT64_SUB_OVFCHK(to, from)) {
		return;
	}
	ut64 len = to - from;
	ut8 *buf = malloc(len);
	if (!buf) {
		return;
	}
	if (analysis->iob.read_at(analysis->iob.io, from, buf, len) < len) {
		free(buf);
		return;
	}
	RzAnalysisOp op = { 0 };
	for (cur_addr = from; cur_addr < to; cur_addr += opsz, len -= opsz) {
		rz_analysis_op_init(&op);
		int ret = rz_analysis_op(analysis, &op, cur_addr, buf, len, RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_VAL);
		if (ret < 1 || op.size < 1) {
			rz_analysis_op_fini(&op);
			break;
		}
		opsz = op.size;
		rz_analysis_extract_vars(analysis, fcn, &op, rz_analysis_block_get_sp_at(block, cur_addr));
		rz_analysis_op_fini(&op);
	}
	free(buf);
}

// Clear function variable acesses inside in a block
static void clear_bb_vars(RzAnalysisFunction *fcn, RzAnalysisBlock *bb, ut64 from, ut64 to) {
	int i;
	if (rz_pvector_empty(&fcn->vars)) {
		return;
	}
	for (i = 0; i < bb->ninstr; i++) {
		const ut64 addr = rz_analysis_block_get_op_addr(bb, i);
		if (addr < from) {
			continue;
		}
		if (addr >= to || addr == UT64_MAX) {
			break;
		}
		RzPVector *vars = rz_analysis_function_get_vars_used_at(fcn, addr);
		if (vars) {
			RzPVector *vars_clone = rz_pvector_clone(vars);
			void **v;
			rz_pvector_foreach (vars_clone, v) {
				rz_analysis_var_remove_access_at((RzAnalysisVar *)*v, addr);
			}
			rz_pvector_clear(vars_clone);
		}
	}
}

static void update_analysis(RzAnalysis *analysis, RzList /*<RzAnalysisFunction *>*/ *fcns, HtUP *reachable) {
	RzListIter *it;
	RzAnalysisFunction *fcn;
	bool old_jmpmid = analysis->opt.jmpmid;
	analysis->opt.jmpmid = true;
	rz_list_foreach (fcns, it, fcn) {
		// Recurse through blocks of function, mark reachable,
		// analyze edges that don't have a block
		RzAnalysisBlock *bb = rz_analysis_get_block_at(analysis, fcn->addr);
		if (!bb) {
			analyze_function_locally(analysis, fcn, fcn->addr);
			bb = rz_analysis_get_block_at(analysis, fcn->addr);
			if (!bb) {
				continue;
			}
		}
		HtUP *ht = ht_up_new(NULL, NULL);
		ht_up_insert(ht, bb->addr, NULL);
		BlockRecurseCtx ctx = { fcn, ht };
		rz_analysis_block_recurse(bb, analize_descendents, &ctx);

		// in this loop we remove non-reachable basic blocks and since
		// we modify the pvector size we cannot loop normally.
		size_t count = rz_pvector_len(fcn->bbs);
		for (size_t i = 0; i < count;) {
			bb = (RzAnalysisBlock *)rz_pvector_at(fcn->bbs, i);
			if (ht_up_find_kv(ht, bb->addr, NULL)) {
				i++;
				continue;
			}
			HtUP *o_visited = ht_up_find(reachable, fcn->addr, NULL);
			if (!ht_up_find_kv(o_visited, bb->addr, NULL)) {
				// Avoid removing blocks that were already not reachable
				i++;
				continue;
			}
			fcn->ninstr -= bb->ninstr;
			rz_analysis_function_remove_block(fcn, bb);
			count = rz_pvector_len(fcn->bbs);
		}

		RzPVector *dup_bbs = rz_pvector_clone(fcn->bbs);
		rz_analysis_block_automerge(dup_bbs);
		rz_analysis_function_delete_unused_vars(fcn);
		rz_pvector_free(dup_bbs);
		ht_up_free(ht);
	}
	analysis->opt.jmpmid = old_jmpmid;
}

static void calc_reachable_and_remove_block(RzList /*<RzAnalysisFunction *>*/ *fcns, RzAnalysisFunction *fcn, RzAnalysisBlock *bb, HtUP *reachable) {
	clear_bb_vars(fcn, bb, bb->addr, bb->addr + bb->size);
	if (!rz_list_contains(fcns, fcn)) {
		rz_list_append(fcns, fcn);

		// Calculate reachable blocks from the start of function
		HtUP *ht = ht_up_new(NULL, NULL);
		BlockRecurseCtx ctx = { fcn, ht };
		rz_analysis_block_recurse(rz_analysis_get_block_at(fcn->analysis, fcn->addr), mark_as_visited, &ctx);
		ht_up_insert(reachable, fcn->addr, ht);
	}
	fcn->ninstr -= bb->ninstr;
	rz_analysis_function_remove_block(fcn, bb);
}

RZ_API void rz_analysis_update_analysis_range(RzAnalysis *analysis, ut64 addr, int size) {
	rz_return_if_fail(analysis);
	RzListIter *it, *it2, *tmp;
	RzAnalysisBlock *bb;
	RzAnalysisFunction *fcn;
	RzList *blocks = rz_analysis_get_blocks_intersect(analysis, addr, size);
	if (rz_list_empty(blocks)) {
		rz_list_free(blocks);
		return;
	}
	RzList *fcns = rz_list_new();
	HtUP *reachable = ht_up_new(NULL, (HtUPFreeValue)ht_up_free);
	const int align = rz_analysis_archinfo(analysis, RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN);
	const ut64 end_write = addr + size;

	rz_list_foreach (blocks, it, bb) {
		if (!rz_analysis_block_was_modified(bb)) {
			continue;
		}
		rz_list_foreach_safe (bb->fcns, it2, tmp, fcn) {
			if (align > 1) {
				if ((end_write < rz_analysis_block_get_op_addr(bb, bb->ninstr - 1)) && (!bb->switch_op || end_write < bb->switch_op->addr)) {
					// Special case when instructions are aligned and we don't
					// need to worry about a write messing with the jump instructions
					clear_bb_vars(fcn, bb, addr > bb->addr ? addr : bb->addr, end_write);
					update_vars_analysis(fcn, bb, align, addr > bb->addr ? addr : bb->addr, end_write);
					rz_analysis_function_delete_unused_vars(fcn);
					continue;
				}
			}
			calc_reachable_and_remove_block(fcns, fcn, bb, reachable);
		}
	}
	rz_list_free(blocks); // This will call rz_analysis_block_unref to actually remove blocks from RzAnalysis
	update_analysis(analysis, fcns, reachable);
	ht_up_free(reachable);
	rz_list_free(fcns);
}

RZ_API void rz_analysis_function_update_analysis(RzAnalysisFunction *fcn) {
	rz_return_if_fail(fcn);
	RzListIter *it, *tmp;
	RzAnalysisBlock *bb;
	RzAnalysisFunction *f;
	RzList *fcns = rz_list_new();
	HtUP *reachable = ht_up_new(NULL, (HtUPFreeValue)ht_up_free);

	// in this loop we modify the pvector size we cannot loop normally.
	size_t count = rz_pvector_len(fcn->bbs);
	for (size_t i = 0; i < count;) {
		bb = (RzAnalysisBlock *)rz_pvector_at(fcn->bbs, i);
		if (!rz_analysis_block_was_modified(bb)) {
			i++;
			continue;
		}
		rz_list_foreach_safe (bb->fcns, it, tmp, f) {
			calc_reachable_and_remove_block(fcns, f, bb, reachable);
		}
		count = rz_pvector_len(fcn->bbs);
	}
	update_analysis(fcn->analysis, fcns, reachable);
	ht_up_free(reachable);
	rz_list_free(fcns);
}

/**
 * \brief Returns vector of all function arguments
 *
 * \param a RzAnalysis instance
 * \param fcn Function
 */
RZ_API RZ_OWN RzPVector /*<RzAnalysisVar *>*/ *rz_analysis_function_args(RzAnalysis *a, RzAnalysisFunction *fcn) {
	if (!a || !fcn) {
		return NULL;
	}
	RzPVector *tmp = rz_pvector_new(NULL);
	if (!tmp) {
		return NULL;
	}
	RzAnalysisVar *var;
	void **it;
	int rarg_idx = 0;
	// Resort the pvector to order "reg_arg - stack_arg"
	rz_pvector_foreach (&fcn->vars, it) {
		var = *it;
		if (var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG) {
			rz_pvector_insert(tmp, rarg_idx++, var);
		} else {
			rz_pvector_push(tmp, var);
		}
	}

	RzPVector *args = rz_pvector_new(NULL);
	if (!args) {
		rz_pvector_free(tmp);
		return NULL;
	}
	rz_pvector_foreach (tmp, it) {
		var = *it;
		if (rz_analysis_var_is_arg(var)) {
			int argnum;
			if (var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG) {
				argnum = rz_analysis_var_get_argnum(var);
				if (argnum < 0) {
					RZ_LOG_INFO("%s : arg \"%s\" has wrong position: %d\n", fcn->name, var->name, argnum);
					continue;
				}
			} else {
				argnum = fcn->argnum;
			}
			// pvector api is a bit ugly here, essentially we make a (possibly sparse) array
			// where each var is assigned at its argnum
			if (argnum >= rz_pvector_len(args)) {
				if (!rz_pvector_reserve(args, argnum + 1)) {
					goto cleanup;
				}
				while (argnum >= rz_pvector_len(args)) {
					rz_pvector_push(args, NULL);
				}
			}
			rz_pvector_set(args, argnum, var);
			fcn->argnum++;
		}
	}
cleanup:
	rz_pvector_free(tmp);
	return args;
}

/**
 * \brief Returns vector of all function variables without arguments
 *
 * \param a RzAnalysis instance
 * \param fcn Function
 */
RZ_API RZ_OWN RzPVector /*<RzAnalysisVar *>*/ *rz_analysis_function_vars(RZ_NONNULL RzAnalysis *a, RZ_NONNULL RzAnalysisFunction *fcn) {
	rz_return_val_if_fail(a && fcn, NULL);
	RzAnalysisVar *var;
	void **it;
	RzPVector *vars = rz_pvector_new(NULL);
	if (!vars) {
		return NULL;
	}
	rz_pvector_foreach (&fcn->vars, it) {
		var = *it;
		if (!rz_analysis_var_is_arg(var)) {
			rz_pvector_push(vars, var);
		}
	}
	return vars;
}

/**
 * \brief Gets the argument given its index
 *
 * \param analysis RzAnalysis instance
 * \param f Function to update
 */
RZ_API RZ_BORROW RzAnalysisVar *rz_analysis_function_get_arg_idx(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisFunction *f, size_t index) {
	rz_return_val_if_fail(analysis && f, NULL);
	int argnum = rz_analysis_function_get_arg_count(analysis, f);
	if (argnum < 1) {
		return NULL;
	}
	if (index >= argnum) {
		RZ_LOG_VERBOSE("Function %s has less arguments (%d) than requested (%zu)\n",
			f->name, argnum, index);
	}
	RzPVector *args = rz_analysis_function_args(analysis, f);
	if (!args) {
		RZ_LOG_VERBOSE("Function %s has no arguments\n", f->name);
		return NULL;
	}
	if (rz_pvector_len(args) < index) {
		RZ_LOG_VERBOSE("Function %s has less arguments (%zu) than requested (%zu)\n",
			f->name, rz_pvector_len(args), index);
		return NULL;
	}
	return rz_pvector_at(args, index);
}

static int typecmp(const void *a, const void *b, void *user) {
	const RzType *t1 = a;
	const RzType *t2 = b;
	return !rz_types_equal(t1, t2);
}

/**
 * \brief Returns vector of all unique types used in a function
 *
 * Accounts for all types used in both arguments and variables, excluding return value type
 */
RZ_API RZ_OWN RzList /*<RzType *>*/ *rz_analysis_types_from_fcn(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	RzList *type_used = rz_list_new();
	void **it;
	rz_pvector_foreach (&fcn->vars, it) {
		RzAnalysisVar *var = *it;
		rz_list_append(type_used, var->type);
	}
	RzList *uniq = rz_list_uniq(type_used, typecmp, NULL);
	rz_list_free(type_used);
	return uniq;
}

/**
 * \brief Clones the RzCallable type for the given function
 *
 * Searches the types database for the given function and
 * returns a clone of the RzCallable type.
 *
 * \param analysis RzAnalysis instance
 * \param f Function to update
 */
RZ_API RZ_OWN RzCallable *rz_analysis_function_clone_type(RzAnalysis *analysis, const RzAnalysisFunction *f) {
	rz_return_val_if_fail(analysis && f, NULL);
	// Check first if there is a match with some pre-existing RzCallable type in the database
	char *shortname = rz_analysis_function_name_guess(analysis->typedb, f->name);
	if (!shortname) {
		shortname = rz_str_dup(f->name);
	}
	// At this point the `callable` pointer is *borrowed*
	RzCallable *callable = rz_type_func_get(analysis->typedb, shortname);
	free(shortname);
	if (callable) {
		// TODO: Decide what to do if there is a mismatch between type
		// stored in the RzTypeDB database and the actual type of the
		// RzAnalysisFunction
		return rz_type_callable_clone(callable);
	}
	return NULL;
}

/**
 * \brief Creates the RzCallable type for the given function
 *
 * Creates the RzCallable type for the given function
 * by searching in the types database and returning it.
 *
 * \param analysis RzAnalysis instance
 * \param f Function to update
 */
RZ_API RZ_OWN RzCallable *rz_analysis_function_create_type(RzAnalysis *analysis, RzAnalysisFunction *f) {
	// TODO: Figure out if we should use shortname or a fullname here
	RzCallable *callable = rz_type_func_new(analysis->typedb, f->name, NULL);
	if (!callable) {
		return NULL;
	}
	return callable;
}

/**
 * \brief Sets the RzCallable return type for the given function
 *
 * Checks if the given function's return type exists
 * and adds it to RzCallable by cloning it.
 *
 * \param analysis RzAnalysis instance
 * \param f Function to update
 * \param callable A function type
 */
RZ_API void rz_analysis_function_derive_return_type(RzAnalysisFunction *f, RzCallable **callable) {
	if (f->ret_type) {
		(*callable)->ret = rz_type_clone(f->ret_type);
	}
}

/**
 * \brief Sets the RzCallable args for the given function
 *
 * Gets the given function's arguments (names and types)
 * and if it has none it simply returns. Otherwise, it
 * creates RzCallableArgs and adds them to RzCallable.
 *
 * \param analysis RzAnalysis instance
 * \param f Function to update
 * \param callable A function type
 */
RZ_API bool rz_analysis_function_derive_args(RzAnalysis *analysis, RzAnalysisFunction *f, RzCallable **callable) {
	RzPVector *args = rz_analysis_function_args(analysis, f);
	if (!args || rz_pvector_empty(args)) {
		rz_pvector_free(args);
		return true;
	}
	void **it;
	rz_pvector_foreach (args, it) {
		RzAnalysisVar *var = *it;
		if (!var) {
			// TODO: maybe create a stub void arg here?
			continue;
		}
		RzType *cloned_type = rz_type_clone(var->type);
		if (!cloned_type) {
			rz_pvector_free(args);
			rz_type_callable_free(*callable);
			RZ_LOG_ERROR("Cannot parse function's argument type\n");
			return false;
		}
		RzCallableArg *arg = rz_type_callable_arg_new(analysis->typedb, var->name, cloned_type);
		if (!arg) {
			rz_pvector_free(args);
			rz_type_callable_free(*callable);
			RZ_LOG_ERROR("Cannot create callable argument\n");
			return false;
		}
		rz_type_callable_arg_add(*callable, arg);
	}
	rz_pvector_free(args);
	return true;
}

/**
 * \brief Derives the RzCallable type for the given function
 *
 * Checks if the type is defined already for this function, if yes -
 * it returns pointer to the one stored in the types database.
 * If not - it creates a new RzCallable instance based on the function name,
 * its arguments' names and types.
 *
 * \param analysis RzAnalysis instance
 * \param f Function to update
 */
RZ_API RZ_OWN RzCallable *rz_analysis_function_derive_type(RzAnalysis *analysis, RzAnalysisFunction *f) {
	RzCallable *callable = rz_analysis_function_clone_type(analysis, f);
	if (!callable) {
		// If there is no match - create a new one.
		callable = rz_analysis_function_create_type(analysis, f);
		if (!callable) {
			return NULL;
		}
		// Derive retvar and args from that function
		rz_analysis_function_derive_return_type(f, &callable);
		if (!rz_analysis_function_derive_args(analysis, f, &callable)) {
			return NULL;
		}
	}
	return callable;
}

/**
 * \brief Determines if the given function is a memory allocating function (malloc, calloc etc.).
 *
 * The current methods of detection (tested in order):
 * - Name matches regex ".*\.([mc]|(re))?alloc.*"
 *
 * \param fcn The function to test.
 *
 * \return true If the function \p fcn is considered a memory allocating.
 * \return false Otherwise.
 */
RZ_API bool rz_analysis_function_is_malloc(const RzAnalysisFunction *fcn) {
	rz_return_val_if_fail(fcn, false);
	// TODO We need more metrics here. Just the name is pretty naive.
	// E.g. we should compare it to signatures and other characterisitics.
	return rz_regex_contains(".*\\.([mc]|(re))?alloc.*", fcn->name, RZ_REGEX_ZERO_TERMINATED, RZ_REGEX_EXTENDED, RZ_REGEX_DEFAULT);
}
