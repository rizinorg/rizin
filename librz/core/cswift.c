// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util.h>
#include <rz_flag.h>
#include "core_private.h"

#define SWIFT_STR_MAX_LEN      4096U
#define SWIFT_STR_MAX_SCAN_BB  (1024U * 1024U)
#define SWIFT_SMALL_TAG_NIBBLE 0xEU
#define SWIFT_SMALL_MAX_LEN    15U

/**
 * \brief Frees an RzCoreSwiftString structure.
 * \param s Swift string entry (may be NULL)
 */
RZ_API void rz_core_swift_string_free(RZ_NULLABLE RzCoreSwiftString *s) {
	if (!s) {
		return;
	}
	free(s->value);
	free(s);
}

static bool validate_swift_utf8(const ut8 *bytes, size_t len) {
	if (!bytes || len == 0 || len > SWIFT_STR_MAX_LEN) {
		return false;
	}
	bool has_printable = false;
	size_t i = 0;
	while (i < len) {
		if (bytes[i] == 0) {
			return false;
		}
		if (bytes[i] < 0x80) {
			ut8 c = bytes[i];
			if (c >= 0x20 && c < 0x7f) {
				has_printable = true;
			} else if (c != '\t' && c != '\n' && c != '\r') {
				return false;
			}
			i++;
			continue;
		}
		RzCodePoint cp = 0;
		int consumed = rz_utf8_decode(bytes + i, (int)(len - i), &cp, false);
		if (consumed <= 0 || cp == 0) {
			return false;
		}
		has_printable = true;
		i += (size_t)consumed;
	}
	return has_printable;
}

/**
 * \brief Decodes a 64-bit Swift 5+ inline small string (up to 15 UTF-8 bytes) from its two 64-bit words.
 *
 * In the Swift 5+ 64-bit little-endian small-string representation:
 *   - Top nibble of word1 (`word1 >> 60`) is `0xE` (small + immortal + bridged)
 *   - Low nibble of top byte (`(word1 >> 56) & 0xF`) is the byte length `1..15`
 *   - Bytes `0..7` are stored little-endian in `word0`; bytes `8..14` in `word1`
 *   - Unused bytes `[len..14]` must be zero
 *
 * \param word0 Low 64-bit word (bytes 0..7)
 * \param word1 High 64-bit word (bytes 8..14 + discriminator byte)
 * \param out Output buffer of at least 16 bytes (receives NUL-terminated UTF-8 string)
 * \param len_out Receives decoded byte length
 * \return true if `(word0, word1)` encodes a valid Swift 5+ small inline string
 */
RZ_API bool rz_core_swift_decode_small_string(ut64 word0, ut64 word1, RZ_OUT char out[16], RZ_OUT size_t *len_out) {
	rz_return_val_if_fail(out && len_out, false);
	*len_out = 0;
	out[0] = '\0';

	ut8 disc = (ut8)(word1 >> 56);
	if ((disc >> 4) != SWIFT_SMALL_TAG_NIBBLE) {
		return false;
	}
	size_t slen = disc & 0x0fU;
	if (slen == 0 || slen > SWIFT_SMALL_MAX_LEN) {
		return false;
	}
	ut8 raw[16] = { 0 };
	rz_write_le64(raw, word0);
	rz_write_le64(raw + 8, word1);
	for (size_t i = slen; i < SWIFT_SMALL_MAX_LEN; i++) {
		if (raw[i] != 0) {
			return false;
		}
	}
	if (!validate_swift_utf8(raw, slen)) {
		return false;
	}
	memcpy(out, raw, slen);
	out[slen] = '\0';
	*len_out = slen;
	return true;
}

typedef struct {
	bool has_val;
	ut64 val;
	ut64 pc;
} SwiftRegImm;

static int reg_slot_from_name(const char *reg, bool is_arm) {
	if (RZ_STR_ISEMPTY(reg)) {
		return -1;
	}
	if (is_arm) {
		if ((reg[0] == 'x' || reg[0] == 'w') && IS_DIGIT(reg[1])) {
			char *end = NULL;
			long n = strtol(reg + 1, &end, 10);
			if (end && *end == '\0' && n >= 0 && n <= 28) {
				return (int)n;
			}
		}
		return -1;
	}
	static const struct {
		const char *n64;
		const char *n32;
	} x64[] = {
		{ "rax", "eax" },
		{ "rcx", "ecx" },
		{ "rdx", "edx" },
		{ "rbx", "ebx" },
		{ "rsi", "esi" },
		{ "rdi", "edi" },
		{ "r8", "r8d" },
		{ "r9", "r9d" },
		{ "r10", "r10d" },
		{ "r11", "r11d" },
		{ "r12", "r12d" },
		{ "r13", "r13d" },
		{ "r14", "r14d" },
		{ "r15", "r15d" },
	};
	for (int i = 0; i < (int)RZ_ARRAY_SIZE(x64); i++) {
		if (RZ_STR_EQ(reg, x64[i].n64) || RZ_STR_EQ(reg, x64[i].n32)) {
			return i;
		}
	}
	return -1;
}

static bool is_swift_builtin_string_init(RzCore *core, ut64 target) {
	if (!target || target == UT64_MAX) {
		return false;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, target);
	if (fcn && fcn->name && (strstr(fcn->name, "builtinStringLiteral") || strstr(fcn->name, "sSS21_builtinStringLiteral"))) {
		return true;
	}
	RzFlagItem *fi = core->flags ? rz_flag_get_i(core->flags, target) : NULL;
	if (fi && fi->name && (strstr(fi->name, "builtinStringLiteral") || strstr(fi->name, "sSS21_builtinStringLiteral"))) {
		return true;
	}
	return false;
}

static void push_swift_string(RzPVector /*<RzCoreSwiftString *>*/ *out, HtUP *seen, ut64 call_addr, ut64 str_addr, const char *val, size_t len, bool is_small) {
	if (!out || !val || !len) {
		return;
	}
	if (seen) {
		bool dup = false;
		ht_up_find(seen, call_addr, &dup);
		if (dup) {
			return;
		}
		ht_up_insert(seen, call_addr, (void *)1);
	}
	RzCoreSwiftString *s = RZ_NEW0(RzCoreSwiftString);
	if (!s) {
		return;
	}
	s->call_addr = call_addr;
	s->str_addr = str_addr;
	s->length = len;
	s->is_small = is_small;
	s->value = rz_str_ndup(val, len);
	if (!s->value || !rz_pvector_push(out, s)) {
		rz_core_swift_string_free(s);
	}
}

typedef struct {
	bool is_arm;
	int reg_idx;
	int src_reg_idx;
	bool has_imm;
	int imm_idx;
	ut64 imm;
	bool has_shift;
	bool shift_is_lsl;
	ut64 shift_val;
	int op_count;
	int depth;
	int ops_depth;
	int cur_idx;
	bool cur_op_is_reg;
	bool cur_op_is_imm;
	const char *cur_key;
	bool in_shift;
} SwiftOpInfo;

static void sw_new_struct(void *user, RzStructuredDataBlock block, RZ_UNUSED size_t n_elems) {
	SwiftOpInfo *p = user;
	p->depth++;
	if (p->ops_depth == 0 && block == RZ_STRUCTURED_DATA_BLOCK_ARRAY && p->cur_key && RZ_STR_EQ(p->cur_key, "operands")) {
		p->ops_depth = p->depth;
	} else if (p->ops_depth > 0 && p->depth == p->ops_depth + 1 && block == RZ_STRUCTURED_DATA_BLOCK_MAP) {
		p->cur_idx = p->op_count++;
		p->cur_op_is_reg = false;
		p->cur_op_is_imm = false;
	} else if (p->ops_depth > 0 && p->depth == p->ops_depth + 2 && p->cur_key && RZ_STR_EQ(p->cur_key, "shift")) {
		p->in_shift = true;
	}
	p->cur_key = NULL;
}

static void sw_end_struct(void *user) {
	SwiftOpInfo *p = user;
	if (p->in_shift && p->depth == p->ops_depth + 2) {
		p->in_shift = false;
	} else if (p->ops_depth > 0 && p->depth == p->ops_depth + 1) {
		p->cur_idx = -1;
		p->cur_op_is_reg = false;
		p->cur_op_is_imm = false;
	} else if (p->ops_depth > 0 && p->depth == p->ops_depth) {
		p->ops_depth = 0;
	}
	p->depth--;
	p->cur_key = NULL;
}

static void sw_key(void *user, const char *key) {
	((SwiftOpInfo *)user)->cur_key = key;
}

static void sw_val_str(void *user, const char *v) {
	SwiftOpInfo *p = user;
	if (!p->cur_key) {
		return;
	}
	if (p->in_shift && p->cur_idx == p->imm_idx && RZ_STR_EQ(p->cur_key, "type")) {
		p->shift_is_lsl = RZ_STR_EQ(v, "lsl");
	} else if (p->ops_depth > 0 && p->depth == p->ops_depth + 1) {
		if (RZ_STR_EQ(p->cur_key, "type")) {
			p->cur_op_is_reg = RZ_STR_EQ(v, "reg");
			p->cur_op_is_imm = RZ_STR_EQ(v, "imm");
		} else if (p->cur_op_is_reg && RZ_STR_EQ(p->cur_key, "value")) {
			if (p->cur_idx == 0) {
				p->reg_idx = reg_slot_from_name(v, p->is_arm);
			} else if (p->cur_idx == 1) {
				p->src_reg_idx = reg_slot_from_name(v, p->is_arm);
			}
		}
	}
}

static void sw_val_u64(void *user, ut64 n, RZ_UNUSED bool hex) {
	SwiftOpInfo *p = user;
	if (!p->cur_key) {
		return;
	}
	if (p->in_shift && p->cur_idx == p->imm_idx && RZ_STR_EQ(p->cur_key, "value")) {
		p->has_shift = true;
		p->shift_val = n;
	} else if (p->ops_depth > 0 && p->depth == p->ops_depth + 1 && p->cur_op_is_imm &&
		!p->has_imm && (p->cur_idx == 1 || p->cur_idx == 2) && RZ_STR_EQ(p->cur_key, "value")) {
		p->has_imm = true;
		p->imm_idx = p->cur_idx;
		p->imm = n;
	}
}

static void sw_val_s64(void *user, st64 n) {
	sw_val_u64(user, (ut64)n, false);
}

static void sw_val_double(RZ_UNUSED void *user, RZ_UNUSED double d) {
}

static void sw_val_bool(RZ_UNUSED void *user, RZ_UNUSED bool b) {
}

static void sw_val_null(RZ_UNUSED void *user) {
}

static void parse_swift_op(const RzStructuredData *opex, bool is_arm, SwiftOpInfo *out) {
	memset(out, 0, sizeof(*out));
	out->is_arm = is_arm;
	out->reg_idx = -1;
	out->src_reg_idx = -1;
	out->imm_idx = -1;
	out->cur_idx = -1;
	if (!opex) {
		return;
	}
	static const RzStructuredDataIterator iter = {
		.new_struct = sw_new_struct,
		.end_struct = sw_end_struct,
		.key = sw_key,
		.val_string = sw_val_str,
		.val_unsigned = sw_val_u64,
		.val_signed = sw_val_s64,
		.val_double = sw_val_double,
		.val_bool = sw_val_bool,
		.val_null = sw_val_null,
	};
	rz_structured_data_iterate(opex, &iter, out);
}

typedef enum {
	ARM64_MOV_WIDE_NONE = 0,
	ARM64_MOV_WIDE_OK,
	ARM64_MOV_WIDE_INVALID,
} Arm64MovWideStatus;

// Decode AArch64 Move Wide (immediate) directly so MOVZ/MOVK/MOVN remain distinct even when aliased to MOV.
static Arm64MovWideStatus decode_arm64_mov_wide(const ut8 *bytes, int sz, bool has_prev, ut64 prev, ut64 *out_imm) {
	if (sz != 4) {
		return ARM64_MOV_WIDE_NONE;
	}
	ut32 insn = rz_read_le32(bytes);
	if (((insn >> 23) & 0x3fU) != 0x25U) {
		return ARM64_MOV_WIDE_NONE;
	}
	bool sf = (insn >> 31) != 0;
	ut32 opc = (insn >> 29) & 0x3U;
	ut32 hw = (insn >> 21) & 0x3U;
	if (!sf && hw >= 2U) {
		return ARM64_MOV_WIDE_INVALID;
	}
	ut64 imm16 = (insn >> 5) & 0xffffU;
	ut32 shift = hw * 16U;
	if (opc == 2U) {
		// MOVZ: zero all other lanes
		*out_imm = imm16 << shift;
		return ARM64_MOV_WIDE_OK;
	}
	if (opc == 0U) {
		// MOVN: inverted shifted 16-bit immediate
		ut64 v = ~(imm16 << shift);
		*out_imm = sf ? v : (v & 0xffffffffULL);
		return ARM64_MOV_WIDE_OK;
	}
	if (opc == 3U) {
		// MOVK: insert 16-bit lane into an existing known value
		if (!has_prev) {
			return ARM64_MOV_WIDE_INVALID;
		}
		ut64 mask = ~(0xffffULL << shift);
		ut64 v = (prev & mask) | (imm16 << shift);
		*out_imm = sf ? v : (v & 0xffffffffULL);
		return ARM64_MOV_WIDE_OK;
	}
	return ARM64_MOV_WIDE_INVALID;
}

static void try_pair_swift_small_string(SwiftRegImm regs[32], int reg_idx, ut64 pc, RzPVector /*<RzCoreSwiftString *>*/ *out, HtUP *seen) {
	ut64 imm = regs[reg_idx].val;
	int best_r = -1;
	ut64 best_dist = UT64_MAX;
	char best_decoded[16] = { 0 };
	size_t best_len = 0;

	// Check if newly loaded 64-bit immediate is the high word (or low word) of a Swift small inline string
	for (int r = 0; r < 32; r++) {
		if (r == reg_idx || !regs[r].has_val || pc <= regs[r].pc) {
			continue;
		}
		// Require nearby load (within 64 bytes) to avoid unrelated pairs; prefer nearest load
		ut64 dist = pc - regs[r].pc;
		if (dist > 64 || dist >= best_dist) {
			continue;
		}
		char decoded[16];
		size_t dlen = 0;
		bool matched = false;
		if ((imm >> 60) == SWIFT_SMALL_TAG_NIBBLE &&
			rz_core_swift_decode_small_string(regs[r].val, imm, decoded, &dlen) && dlen >= 2) {
			matched = true;
		} else if ((regs[r].val >> 60) == SWIFT_SMALL_TAG_NIBBLE &&
			rz_core_swift_decode_small_string(imm, regs[r].val, decoded, &dlen) && dlen >= 2) {
			matched = true;
		}
		if (matched) {
			best_r = r;
			best_dist = dist;
			best_len = dlen;
			memcpy(best_decoded, decoded, dlen + 1);
		}
	}
	if (best_r >= 0) {
		push_swift_string(out, seen, pc, pc, best_decoded, best_len, true);
		regs[reg_idx].has_val = false;
		regs[best_r].has_val = false;
	}
}

static void scan_range_for_swift_strings(RzCore *core, ut64 start, ut64 size, bool is_arm,
	RzPVector /*<RzCoreSwiftString *>*/ *out, HtUP *seen) {
	if (!size || size > SWIFT_STR_MAX_SCAN_BB) {
		return;
	}
	ut8 *buf = malloc((size_t)size);
	if (!buf) {
		return;
	}
	int nr = rz_io_nread_at(core->io, start, buf, (int)size);
	SwiftRegImm regs[32] = { 0 };
	const int arg0 = is_arm ? 0 : 5; // x0 or rdi
	const int arg1 = is_arm ? 1 : 4; // x1 or rsi

	for (int off = 0; off < nr;) {
		ut64 pc = start + (ut64)off;
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(core->analysis, &aop, pc, buf + off, nr - off,
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_OPEX);
		if (sz <= 0) {
			rz_analysis_op_fini(&aop);
			off++;
			continue;
		}
		ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		SwiftOpInfo oi;
		parse_swift_op(aop.opex, is_arm, &oi);

		if (bt == RZ_ANALYSIS_OP_TYPE_CALL) {
			if (is_swift_builtin_string_init(core, aop.jump) &&
				regs[arg0].has_val && regs[arg1].has_val &&
				regs[arg1].val >= 1 && regs[arg1].val <= SWIFT_STR_MAX_LEN) {
				ut8 sbuf[SWIFT_STR_MAX_LEN + 1] = { 0 };
				size_t slen = (size_t)regs[arg1].val;
				if (rz_io_nread_at(core->io, regs[arg0].val, sbuf, (int)slen) == (int)slen &&
					validate_swift_utf8(sbuf, slen)) {
					push_swift_string(out, seen, pc, regs[arg0].val, (const char *)sbuf, slen, false);
				}
			}
			memset(regs, 0, sizeof(regs));
		} else if (bt == RZ_ANALYSIS_OP_TYPE_LEA && oi.reg_idx >= 0) {
			ut64 target = aop.ptr != UT64_MAX ? aop.ptr : (oi.has_imm ? oi.imm : 0);
			if (target && target != UT64_MAX) {
				regs[oi.reg_idx] = (SwiftRegImm){ .has_val = true, .val = target, .pc = pc };
			} else {
				regs[oi.reg_idx].has_val = false;
			}
		} else if (bt == RZ_ANALYSIS_OP_TYPE_ADD && is_arm && oi.reg_idx >= 0) {
			int src = oi.op_count == 3 ? oi.src_reg_idx : (oi.op_count == 2 ? oi.reg_idx : -1);
			bool has_add_imm = oi.has_imm && ((oi.op_count == 3 && oi.imm_idx == 2) || (oi.op_count == 2 && oi.imm_idx == 1));
			bool shift_ok = !oi.has_shift || (oi.shift_is_lsl && oi.shift_val < 64);
			if (src >= 0 && regs[src].has_val && has_add_imm && shift_ok) {
				ut64 addend = oi.has_shift ? (oi.imm << oi.shift_val) : oi.imm;
				regs[oi.reg_idx] = (SwiftRegImm){ .has_val = true, .val = regs[src].val + addend, .pc = pc };
			} else {
				regs[oi.reg_idx].has_val = false;
			}
		} else if (bt == RZ_ANALYSIS_OP_TYPE_MOV && oi.reg_idx >= 0) {
			bool loaded = false;
			ut64 imm = 0;
			if (is_arm) {
				Arm64MovWideStatus mw = decode_arm64_mov_wide(buf + off, sz,
					regs[oi.reg_idx].has_val, regs[oi.reg_idx].val, &imm);
				if (mw == ARM64_MOV_WIDE_OK) {
					loaded = true;
				} else if (mw == ARM64_MOV_WIDE_NONE && oi.op_count == 2 && oi.has_imm && oi.imm_idx == 1 &&
					(!oi.has_shift || (oi.shift_is_lsl && oi.shift_val < 64))) {
					imm = oi.has_shift ? (oi.imm << oi.shift_val) : oi.imm;
					loaded = true;
				}
			} else if (oi.op_count == 2 && oi.has_imm && oi.imm_idx == 1) {
				imm = oi.imm;
				loaded = true;
			}
			if (loaded) {
				regs[oi.reg_idx] = (SwiftRegImm){ .has_val = true, .val = imm, .pc = pc };
				try_pair_swift_small_string(regs, oi.reg_idx, pc, out, seen);
			} else {
				regs[oi.reg_idx].has_val = false;
			}
		} else if (oi.reg_idx >= 0 && bt != RZ_ANALYSIS_OP_TYPE_CMP && bt != RZ_ANALYSIS_OP_TYPE_CJMP &&
			bt != RZ_ANALYSIS_OP_TYPE_JMP && bt != RZ_ANALYSIS_OP_TYPE_RET && bt != RZ_ANALYSIS_OP_TYPE_STORE) {
			regs[oi.reg_idx].has_val = false;
		}

		rz_analysis_op_fini(&aop);
		off += sz;
	}
	free(buf);
}

/**
 * \brief Scans functions or executable code sections for Swift 5+ small inline strings and builtin string literals.
 * \param core RzCore instance
 * \return Owned RzPVector of RzCoreSwiftString entries
 */
RZ_API RZ_OWN RzPVector /*<RzCoreSwiftString *>*/ *rz_core_analysis_parse_swift_strings(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->analysis && core->io, NULL);
	RzPVector *strings = rz_pvector_new((RzPVectorFree)rz_core_swift_string_free);
	HtUP *seen = ht_up_new(NULL, NULL);
	if (!strings || !seen) {
		rz_pvector_free(strings);
		ht_up_free(seen);
		return NULL;
	}

	const char *arch = rz_config_get_string(core->config, "asm.arch");
	const ut64 bits = rz_config_get_i(core->config, "asm.bits");
	const bool is_arm = RZ_STR_EQ(arch, "arm");
	const bool is_x86 = RZ_STR_EQ(arch, "x86");
	if (bits != 64 || (!is_arm && !is_x86)) {
		ht_up_free(seen);
		return strings;
	}
	RzList *fcns = rz_analysis_function_list(core->analysis);
	if (fcns && !rz_list_empty(fcns)) {
		RzListIter *fit;
		RzAnalysisFunction *fcn;
		rz_list_foreach (fcns, fit, fcn) {
			if (!fcn || !fcn->bbs) {
				continue;
			}
			void **bit;
			rz_pvector_foreach (fcn->bbs, bit) {
				const RzAnalysisBlock *bb = *bit;
				if (bb && bb->size > 0) {
					scan_range_for_swift_strings(core, bb->addr, bb->size, is_arm, strings, seen);
				}
			}
		}
	} else {
		RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
		const RzPVector *secs = obj ? rz_bin_object_get_sections_all(obj) : NULL;
		if (secs) {
			void **sit;
			rz_pvector_foreach (secs, sit) {
				const RzBinSection *sec = *sit;
				if (sec && !sec->is_segment && (sec->perm & RZ_PERM_X) && sec->vsize > 0 &&
					sec->vsize <= SWIFT_STR_MAX_SCAN_BB) {
					scan_range_for_swift_strings(core, sec->vaddr, sec->vsize, is_arm, strings, seen);
				}
			}
		}
	}

	ht_up_free(seen);
	return strings;
}

/**
 * \brief Recovers and annotates Swift small inline strings and builtin string literals (`aalS`/`aalSj`).
 * \param core RzCore instance
 * \param state Optional command output state (standard or JSON)
 * \return true on success
 */
RZ_API bool rz_core_analysis_recover_swift_strings(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && core->analysis, false);
	RzPVector *strings = rz_core_analysis_parse_swift_strings(core);
	if (!strings) {
		return false;
	}

	if (core->flags) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_STRINGS);
	}
	size_t idx = 0;
	void **it;
	rz_pvector_foreach (strings, it) {
		const RzCoreSwiftString *s = *it;
		if (!s || RZ_STR_ISEMPTY(s->value)) {
			continue;
		}
		char *cmt = rz_str_newf(s->is_small ? "Swift small string: \"%s\"" : "Swift string: \"%s\"", s->value);
		if (cmt) {
			rz_core_meta_comment_add(core, cmt, s->call_addr);
			free(cmt);
		}
		if (!s->is_small && s->str_addr && core->flags) {
			char short_name[36];
			size_t oi = 0;
			for (const char *p = s->value; *p && oi + 1 < sizeof(short_name); p++) {
				char c = *p;
				short_name[oi++] = (IS_PRINTABLE(c) && (IS_DIGIT(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_')) ? c : '_';
			}
			short_name[oi] = '\0';
			char fname[80];
			rz_strf(fname, "str.swift.%" PFMTSZu ".%s", idx, short_name);
			rz_flag_set(core->flags, fname, s->str_addr, (ut32)s->length);
			rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF8,
				s->str_addr, s->length, s->value);
		}
		idx++;
	}
	if (core->flags) {
		rz_flag_space_pop(core->flags);
	}

	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_a(pj);
		rz_pvector_foreach (strings, it) {
			const RzCoreSwiftString *s = *it;
			pj_o(pj);
			pj_kn(pj, "call_addr", s->call_addr);
			pj_kn(pj, "str_addr", s->str_addr);
			pj_kn(pj, "length", s->length);
			pj_kb(pj, "is_small", s->is_small);
			pj_ks(pj, "value", s->value);
			pj_end(pj);
		}
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_pvector_foreach (strings, it) {
			const RzCoreSwiftString *s = *it;
			rz_cons_printf(core->cons, "0x%" PFMT64x " [%s] len=%" PFMTSZu " @ 0x%" PFMT64x " \"%s\"\n",
				s->call_addr, s->is_small ? "small" : "literal", s->length, s->str_addr, s->value);
		}
	}

	rz_pvector_free(strings);
	return true;
}
