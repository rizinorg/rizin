// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

#define IOKIT_MAX_NAME_LEN         128
#define IOKIT_MAX_CLASS_SIZE       0x100000
#define IOKIT_MAX_INIT_FUNCS       8192
#define IOKIT_MAX_WALK_BYTES       1024
#define IOKIT_MAX_CALL_DEPTH       4
#define IOKIT_MAX_VTABLE_SLOTS     1024
#define IOKIT_MAX_VTABLE_SCAN_SIZE (64 * 1024 * 1024)
#define IOKIT_MIN_VTABLE_WORDS     10
#define IOKIT_MAX_PROBE_SLOTS      11
#define IOKIT_MAX_GETMC_BYTES      128
#define IOKIT_STACK_SLOT_COUNT     64
#define IOKIT_SCAN_CHUNK_SIZE      (64 * 1024)

typedef struct iokit_class_info_t {
	char *name;
	char *super_name;
	ut64 gmetaclass_addr;
	ut64 super_gmetaclass_addr;
	ut64 class_size;
	ut64 metaclass_vtable;
	ut64 vtable_addr;
	ut64 get_metaclass_addr;
} IOKitClassInfo;

static void iokit_class_info_free(void *ptr) {
	if (!ptr) {
		return;
	}
	IOKitClassInfo *info = ptr;
	free(info->name);
	free(info->super_name);
	free(info);
}

typedef struct iokit_track_state_t {
	bool is_arm64;
	ut64 regs[32];
	bool reg_valid[32];
	ut64 reg_got_addr[32];
	ut64 stack_vals[IOKIT_STACK_SLOT_COUNT];
	bool stack_valid[IOKIT_STACK_SLOT_COUNT];
	ut64 stack_got_addr[IOKIT_STACK_SLOT_COUNT];
} IOKitTrackState;

static int reg_index_x86(const char *name) {
	if (!name) {
		return -1;
	}
	if (!strcmp(name, "rax") || !strcmp(name, "eax")) {
		return 0;
	}
	if (!strcmp(name, "rcx") || !strcmp(name, "ecx")) {
		return 1;
	}
	if (!strcmp(name, "rdx") || !strcmp(name, "edx")) {
		return 2;
	}
	if (!strcmp(name, "rbx") || !strcmp(name, "ebx")) {
		return 3;
	}
	if (!strcmp(name, "rsi") || !strcmp(name, "esi")) {
		return 6;
	}
	if (!strcmp(name, "rdi") || !strcmp(name, "edi")) {
		return 7;
	}
	if (!strcmp(name, "r8") || !strcmp(name, "r8d")) {
		return 8;
	}
	if (!strcmp(name, "r9") || !strcmp(name, "r9d")) {
		return 9;
	}
	return -1;
}

static int reg_index_arm64(const char *name) {
	if (!name || (name[0] != 'x' && name[0] != 'w')) {
		return -1;
	}
	if (!IS_DIGIT((ut8)name[1])) {
		return -1;
	}
	char *end = NULL;
	unsigned long idx = strtoul(name + 1, &end, 10);
	if (!end || *end != '\0' || idx >= 31) {
		return -1;
	}
	return (int)idx;
}

static int reg_index(bool is_arm64, const char *name) {
	return is_arm64 ? reg_index_arm64(name) : reg_index_x86(name);
}

static bool is_stack_base_reg(bool is_arm64, const char *name) {
	if (!name) {
		return false;
	}
	if (is_arm64) {
		return !strcmp(name, "sp") || !strcmp(name, "fp") || !strcmp(name, "x29");
	}
	return !strcmp(name, "rsp") || !strcmp(name, "rbp");
}

static int stack_slot_index(const char *base_reg, st64 disp) {
	// Map [-0x100 .. 0x100] in 8-byte steps into [0 .. IOKIT_STACK_SLOT_COUNT - 1]
	st64 base_off = (!strcmp(base_reg, "rbp") || !strcmp(base_reg, "fp") || !strcmp(base_reg, "x29")) ? 32 : 0;
	st64 slot = base_off + (disp / 8);
	if (slot < 0 || slot >= IOKIT_STACK_SLOT_COUNT) {
		return -1;
	}
	return (int)slot;
}

static bool addr_has_perm(RzAnalysis *analysis, ut64 addr, int perm) {
	RzBinSection *section = analysis->binb.get_vsect_at(analysis->binb.bin, addr);
	return section && (section->perm & (ut32)perm) == (ut32)perm;
}

typedef struct iokit_addr_range_t {
	ut64 from;
	ut64 to;
} IOKitAddrRange;

typedef struct iokit_section_ranges_t {
	IOKitAddrRange *read;
	size_t read_len;
	IOKitAddrRange *exec;
	size_t exec_len;
} IOKitSectionRanges;

typedef struct iokit_scan_chunk_t {
	ut8 *buf;
	size_t cap;
	ut64 base;
	size_t len;
} IOKitScanChunk;

static int iokit_range_cmp(const void *a, const void *b) {
	const IOKitAddrRange *ra = a;
	const IOKitAddrRange *rb = b;
	if (ra->from != rb->from) {
		return ra->from < rb->from ? -1 : 1;
	}
	if (ra->to != rb->to) {
		return ra->to < rb->to ? -1 : 1;
	}
	return 0;
}

static size_t iokit_ranges_sort_and_merge(IOKitAddrRange *arr, size_t len) {
	if (len <= 1) {
		return len;
	}
	qsort(arr, len, sizeof(*arr), iokit_range_cmp);
	size_t out = 0;
	for (size_t i = 1; i < len; i++) {
		if (arr[i].from <= arr[out].to) {
			if (arr[i].to > arr[out].to) {
				arr[out].to = arr[i].to;
			}
		} else {
			arr[++out] = arr[i];
		}
	}
	return out + 1;
}

static bool iokit_ranges_contains(const IOKitAddrRange *arr, size_t len, ut64 addr) {
	size_t lo = 0;
	size_t hi = len;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (addr < arr[mid].from) {
			hi = mid;
		} else if (addr >= arr[mid].to) {
			lo = mid + 1;
		} else {
			return true;
		}
	}
	return false;
}

static void iokit_section_ranges_fini(IOKitSectionRanges *ranges) {
	if (!ranges) {
		return;
	}
	RZ_FREE(ranges->read);
	RZ_FREE(ranges->exec);
	ranges->read_len = 0;
	ranges->exec_len = 0;
}

static bool iokit_section_ranges_init(IOKitSectionRanges *ranges, RzBinObject *obj, const RzPVector /*<RzBinSection *>*/ *sections) {
	memset(ranges, 0, sizeof(*ranges));
	if (!obj || !sections) {
		return false;
	}
	size_t n_read = 0;
	size_t n_exec = 0;
	void **siter;
	rz_pvector_foreach (sections, siter) {
		const RzBinSection *sec = *siter;
		if (!sec || sec->is_segment || !sec->vsize) {
			continue;
		}
		ut64 from = rz_bin_object_addr_with_base(obj, sec->vaddr);
		if (UT64_ADD_OVFCHK(from, sec->vsize)) {
			continue;
		}
		if (sec->perm & RZ_PERM_R) {
			n_read++;
		}
		if (sec->perm & RZ_PERM_X) {
			n_exec++;
		}
	}
	if (n_read) {
		ranges->read = RZ_NEWS(IOKitAddrRange, n_read);
		if (!ranges->read) {
			return false;
		}
	}
	if (n_exec) {
		ranges->exec = RZ_NEWS(IOKitAddrRange, n_exec);
		if (!ranges->exec) {
			iokit_section_ranges_fini(ranges);
			return false;
		}
	}
	rz_pvector_foreach (sections, siter) {
		const RzBinSection *sec = *siter;
		if (!sec || sec->is_segment || !sec->vsize) {
			continue;
		}
		ut64 from = rz_bin_object_addr_with_base(obj, sec->vaddr);
		if (UT64_ADD_OVFCHK(from, sec->vsize)) {
			continue;
		}
		ut64 to = from + sec->vsize;
		if (sec->perm & RZ_PERM_R) {
			ranges->read[ranges->read_len++] = (IOKitAddrRange){ .from = from, .to = to };
		}
		if (sec->perm & RZ_PERM_X) {
			ranges->exec[ranges->exec_len++] = (IOKitAddrRange){ .from = from, .to = to };
		}
	}
	ranges->read_len = iokit_ranges_sort_and_merge(ranges->read, ranges->read_len);
	ranges->exec_len = iokit_ranges_sort_and_merge(ranges->exec, ranges->exec_len);
	return true;
}

static bool iokit_addr_has_perm(const IOKitSectionRanges *ranges, RzAnalysis *analysis, ut64 addr, int perm) {
	if (!ranges) {
		return addr_has_perm(analysis, addr, perm);
	}
	if (perm == RZ_PERM_X) {
		return iokit_ranges_contains(ranges->exec, ranges->exec_len, addr);
	}
	if (perm == RZ_PERM_R) {
		return iokit_ranges_contains(ranges->read, ranges->read_len, addr);
	}
	return addr_has_perm(analysis, addr, perm);
}

static bool iokit_use_chunk_io(const RVTableContext *context) {
	if (!context || !context->analysis || !context->analysis->iob.io || !context->analysis->iob.nread_at) {
		return false;
	}
	if (context->word_size != 4 && context->word_size != 8) {
		return false;
	}
	RVTableContext def = { 0 };
	return rz_analysis_vtable_begin(context->analysis, &def) &&
		def.read_addr == context->read_addr;
}

static inline ut64 iokit_read_word_buf(const ut8 *buf, ut8 word_size, bool big_endian) {
	return word_size == 8 ? rz_read_ble64(buf, big_endian) : rz_read_ble32(buf, big_endian);
}

static bool iokit_chunk_read_word(RVTableContext *context, const IOKitScanChunk *chunk, ut64 addr, RZ_OUT ut64 *val) {
	const ut8 ws = context->word_size;
	if (chunk && chunk->buf && chunk->len >= ws &&
		addr >= chunk->base && addr - chunk->base <= chunk->len - ws) {
		*val = iokit_read_word_buf(chunk->buf + (size_t)(addr - chunk->base), ws, context->analysis->big_endian);
		return true;
	}
	return context->read_addr(context->analysis, addr, val);
}

static RZ_OWN char *read_iokit_cstring(RzAnalysis *analysis, const IOKitSectionRanges *ranges, ut64 addr) {
	if (!addr || !iokit_addr_has_perm(ranges, analysis, addr, RZ_PERM_R)) {
		return NULL;
	}
	char buf[IOKIT_MAX_NAME_LEN + 1];
	memset(buf, 0, sizeof(buf));
	if (!analysis->iob.read_at(analysis->iob.io, addr, (ut8 *)buf, IOKIT_MAX_NAME_LEN)) {
		return NULL;
	}
	size_t len = 0;
	while (len < IOKIT_MAX_NAME_LEN && buf[len] != '\0') {
		ut8 ch = (ut8)buf[len];
		if (len == 0) {
			if (!IS_ALPHA(ch) && ch != '_') {
				return NULL;
			}
		} else if (!IS_ALPHANUM(ch) && ch != '_' && ch != ':') {
			return NULL;
		}
		len++;
	}
	if (len < 2 || len >= IOKIT_MAX_NAME_LEN || buf[len] != '\0') {
		return NULL;
	}
	return rz_str_ndup(buf, len);
}

static const char *reloc_display_name(const RzBinReloc *r) {
	if (!r) {
		return NULL;
	}
	if (r->import && RZ_STR_ISNOTEMPTY(r->import->name)) {
		return r->import->name;
	}
	if (r->symbol) {
		if (RZ_STR_ISNOTEMPTY(r->symbol->dname)) {
			return r->symbol->dname;
		}
		if (RZ_STR_ISNOTEMPTY(r->symbol->name)) {
			return r->symbol->name;
		}
	}
	return NULL;
}

static bool is_osmetaclass_ctor_name(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return false;
	}
	return strstr(name, "OSMetaClass::OSMetaClass(") != NULL ||
		strstr(name, "ZN11OSMetaClassC2EPKcPKS_j") != NULL ||
		strstr(name, "ZN11OSMetaClassC1EPKcPKS_j") != NULL;
}

static RZ_OWN char *extract_class_from_gmetaclass_name(RzAnalysis *analysis, const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return NULL;
	}
	char *demangled = NULL;
	const char *work = name;
	if (!strstr(work, "::gMetaClass") && strstr(work, "gMetaClass")) {
		demangled = analysis->binb.demangle(analysis->binb.bin, "cxx", work);
		if (demangled) {
			work = demangled;
		}
	}
	const char *suffix = strstr(work, "::gMetaClass");
	char *res = NULL;
	if (suffix && suffix > work) {
		const char *start = work;
		if (rz_str_startswith(start, "reloc.target.")) {
			start += strlen("reloc.target.");
		} else if (rz_str_startswith(start, "reloc.")) {
			start += strlen("reloc.");
		} else if (rz_str_startswith(start, "sym.imp.")) {
			start += strlen("sym.imp.");
		} else if (rz_str_startswith(start, "imp.")) {
			start += strlen("imp.");
		}
		if (suffix > start) {
			res = rz_str_ndup(start, (size_t)(suffix - start));
		}
	}
	free(demangled);
	return res;
}

static RZ_OWN char *resolve_super_name_at(RzAnalysis *analysis, RzBinObject *obj, ut64 addr, ut64 got_addr) {
	if (obj->relocs) {
		if (got_addr) {
			RzBinReloc *r = rz_bin_reloc_storage_get_reloc_in(obj->relocs, got_addr, 8);
			char *s = extract_class_from_gmetaclass_name(analysis, reloc_display_name(r));
			if (s) {
				return s;
			}
		}
		if (addr) {
			RzBinReloc *r = rz_bin_reloc_storage_get_reloc_to(obj->relocs, addr);
			char *s = extract_class_from_gmetaclass_name(analysis, reloc_display_name(r));
			if (s) {
				return s;
			}
			r = rz_bin_reloc_storage_get_reloc_in(obj->relocs, addr, 8);
			s = extract_class_from_gmetaclass_name(analysis, reloc_display_name(r));
			if (s) {
				return s;
			}
		}
	}
	if (addr) {
		RzBinSymbol *sym = rz_bin_object_get_symbol_at(obj, addr, true);
		if (sym) {
			char *s = extract_class_from_gmetaclass_name(analysis, sym->dname ? sym->dname : sym->name);
			if (s) {
				return s;
			}
		}
	}
	return NULL;
}

static bool is_osmetaclass_ctor_call(RzBinObject *obj, RzSetU *ctor_targets, ut64 call_addr, ut64 op_size, ut64 target) {
	if (target && ctor_targets && rz_set_u_contains(ctor_targets, target)) {
		return true;
	}
	if (obj->relocs) {
		RzBinReloc *r = rz_bin_reloc_storage_get_reloc_in(obj->relocs, call_addr, op_size);
		if (is_osmetaclass_ctor_name(reloc_display_name(r))) {
			return true;
		}
		if (target) {
			r = rz_bin_reloc_storage_get_reloc_to(obj->relocs, target);
			if (is_osmetaclass_ctor_name(reloc_display_name(r))) {
				return true;
			}
		}
	}
	return false;
}

typedef enum {
	X86_OP_NONE = 0,
	X86_OP_REG,
	X86_OP_MEM,
	X86_OP_IMM,
} X86OpKind;

typedef struct {
	X86OpKind kind;
	char reg[16];
	char base[16];
	st64 disp;
	ut64 imm;
} X86OpexOperand;

typedef struct {
	X86OpexOperand ops[2];
	int count;
	int depth;
	int operands_depth;
	bool in_operands;
	int cur_op;
	char last_key[24];
} X86OpexCtx;

static void x86_opex_new(void *user, RzStructuredDataBlock block, size_t n_elems) {
	(void)n_elems;
	X86OpexCtx *c = user;
	c->depth++;
	if (block == RZ_STRUCTURED_DATA_BLOCK_ARRAY && !strcmp(c->last_key, "operands")) {
		c->in_operands = true;
		c->operands_depth = c->depth;
		c->cur_op = -1;
	} else if (c->in_operands && block == RZ_STRUCTURED_DATA_BLOCK_MAP && c->depth == c->operands_depth + 1) {
		c->cur_op = c->count < 2 ? c->count : -1;
		c->count++;
	}
	c->last_key[0] = '\0';
}

static void x86_opex_end(void *user) {
	X86OpexCtx *c = user;
	if (c->in_operands && c->cur_op >= 0 && c->depth == c->operands_depth + 1) {
		c->cur_op = -1;
	} else if (c->in_operands && c->depth == c->operands_depth) {
		c->in_operands = false;
	}
	if (c->depth > 0) {
		c->depth--;
	}
}

static void x86_opex_key(void *user, const char *key) {
	X86OpexCtx *c = user;
	rz_str_ncpy(c->last_key, key, sizeof(c->last_key));
}

static void x86_opex_str(void *user, const char *v) {
	X86OpexCtx *c = user;
	if (!c->in_operands || c->cur_op < 0 || c->cur_op >= 2) {
		return;
	}
	X86OpexOperand *op = &c->ops[c->cur_op];
	if (!strcmp(c->last_key, "type")) {
		if (!strcmp(v, "reg")) {
			op->kind = X86_OP_REG;
		} else if (!strcmp(v, "mem")) {
			op->kind = X86_OP_MEM;
		} else if (!strcmp(v, "imm")) {
			op->kind = X86_OP_IMM;
		}
	} else if (!strcmp(c->last_key, "value")) {
		rz_str_ncpy(op->reg, v, sizeof(op->reg));
	} else if (!strcmp(c->last_key, "base")) {
		rz_str_ncpy(op->base, v, sizeof(op->base));
	}
}

static void x86_opex_signed(void *user, st64 n) {
	X86OpexCtx *c = user;
	if (!c->in_operands || c->cur_op < 0 || c->cur_op >= 2) {
		return;
	}
	X86OpexOperand *op = &c->ops[c->cur_op];
	if (!strcmp(c->last_key, "disp")) {
		op->disp = n;
	} else if (!strcmp(c->last_key, "value")) {
		op->imm = (ut64)n;
	}
}

static void x86_opex_unsigned(void *user, ut64 n, bool hex) {
	(void)hex;
	X86OpexCtx *c = user;
	if (!c->in_operands || c->cur_op < 0 || c->cur_op >= 2) {
		return;
	}
	X86OpexOperand *op = &c->ops[c->cur_op];
	if (!strcmp(c->last_key, "disp")) {
		op->disp = (st64)n;
	} else if (!strcmp(c->last_key, "value")) {
		op->imm = n;
	}
}

static void x86_opex_bool(void *user, bool b) {
	(void)user;
	(void)b;
}

static void x86_opex_double(void *user, double d) {
	(void)user;
	(void)d;
}

static void x86_opex_null(void *user) {
	(void)user;
}

static void parse_x86_opex(const RzAnalysisOp *op, X86OpexCtx *ctx) {
	memset(ctx, 0, sizeof(*ctx));
	ctx->cur_op = -1;
	if (!op->opex) {
		return;
	}
	static const RzStructuredDataIterator it = {
		.new_struct = x86_opex_new,
		.end_struct = x86_opex_end,
		.key = x86_opex_key,
		.val_string = x86_opex_str,
		.val_signed = x86_opex_signed,
		.val_unsigned = x86_opex_unsigned,
		.val_bool = x86_opex_bool,
		.val_double = x86_opex_double,
		.val_null = x86_opex_null,
	};
	rz_structured_data_iterate(op->opex, &it, ctx);
}

static bool is_arm64_zero_reg(const char *name) {
	return name && (!strcmp(name, "xzr") || !strcmp(name, "wzr"));
}

static void track_invalidate_reg(IOKitTrackState *st, int r) {
	if (r >= 0 && r < 32) {
		st->regs[r] = 0;
		st->reg_valid[r] = false;
		st->reg_got_addr[r] = 0;
	}
}

static void track_invalidate_stack(IOKitTrackState *st, int slot) {
	if (slot >= 0 && slot < IOKIT_STACK_SLOT_COUNT) {
		st->stack_vals[slot] = 0;
		st->stack_valid[slot] = false;
		st->stack_got_addr[slot] = 0;
	}
}

static void track_invalidate_caller_saved(IOKitTrackState *st) {
	if (st->is_arm64) {
		// AAPCS64 caller-saved: x0-x18
		for (int r = 0; r <= 18; r++) {
			track_invalidate_reg(st, r);
		}
	} else {
		// System V AMD64 caller-saved tracked registers (rbx is callee-saved)
		static const int cs[] = { 0, 1, 2, 6, 7, 8, 9 };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(cs); i++) {
			track_invalidate_reg(st, cs[i]);
		}
	}
}

static bool op_writes_dst_reg(ut32 op_base) {
	switch (op_base) {
	case RZ_ANALYSIS_OP_TYPE_CMP:
	case RZ_ANALYSIS_OP_TYPE_ACMP:
	case RZ_ANALYSIS_OP_TYPE_PUSH:
	case RZ_ANALYSIS_OP_TYPE_STORE:
	case RZ_ANALYSIS_OP_TYPE_NOP:
	case RZ_ANALYSIS_OP_TYPE_RET:
	case RZ_ANALYSIS_OP_TYPE_CRET:
	case RZ_ANALYSIS_OP_TYPE_JMP:
	case RZ_ANALYSIS_OP_TYPE_CJMP:
	case RZ_ANALYSIS_OP_TYPE_UJMP:
	case RZ_ANALYSIS_OP_TYPE_RJMP:
	case RZ_ANALYSIS_OP_TYPE_IJMP:
	case RZ_ANALYSIS_OP_TYPE_MJMP:
	case RZ_ANALYSIS_OP_TYPE_UCJMP:
	case RZ_ANALYSIS_OP_TYPE_CALL:
	case RZ_ANALYSIS_OP_TYPE_UCALL:
	case RZ_ANALYSIS_OP_TYPE_RCALL:
	case RZ_ANALYSIS_OP_TYPE_ICALL:
	case RZ_ANALYSIS_OP_TYPE_CCALL:
	case RZ_ANALYSIS_OP_TYPE_UCCALL:
	case RZ_ANALYSIS_OP_TYPE_SWI:
	case RZ_ANALYSIS_OP_TYPE_TRAP:
		return false;
	default:
		return true;
	}
}

static void track_step_x86_opex(RVTableContext *context, IOKitTrackState *st, const RzAnalysisOp *op) {
	X86OpexCtx ctx;
	parse_x86_opex(op, &ctx);
	if (ctx.count < 1) {
		return;
	}
	const X86OpexOperand *d = &ctx.ops[0];
	const X86OpexOperand *s = &ctx.ops[1];
	const ut32 op_base = op->type & RZ_ANALYSIS_OP_TYPE_MASK;

	// Stack spill: mov [rbp-off], reg / imm
	if (ctx.count >= 2 && (op_base == RZ_ANALYSIS_OP_TYPE_MOV || op_base == RZ_ANALYSIS_OP_TYPE_STORE) &&
		d->kind == X86_OP_MEM && is_stack_base_reg(false, d->base)) {
		int slot = stack_slot_index(d->base, d->disp);
		if (slot >= 0) {
			if (s->kind == X86_OP_REG) {
				int sr = reg_index_x86(s->reg);
				if (sr >= 0) {
					st->stack_vals[slot] = st->regs[sr];
					st->stack_valid[slot] = st->reg_valid[sr];
					st->stack_got_addr[slot] = st->reg_got_addr[sr];
				} else {
					track_invalidate_stack(st, slot);
				}
			} else if (s->kind == X86_OP_IMM) {
				st->stack_vals[slot] = op->val != UT64_MAX ? op->val : s->imm;
				st->stack_valid[slot] = true;
				st->stack_got_addr[slot] = 0;
			} else {
				track_invalidate_stack(st, slot);
			}
		}
		return;
	}

	if (d->kind != X86_OP_REG) {
		return;
	}
	int dr = reg_index_x86(d->reg);
	if (dr < 0 || !op_writes_dst_reg(op_base)) {
		return;
	}
	if (ctx.count < 2) {
		track_invalidate_reg(st, dr);
		return;
	}

	if (op_base == RZ_ANALYSIS_OP_TYPE_LEA) {
		if ((ut64)op->ptr != UT64_MAX) {
			st->regs[dr] = op->ptr;
			st->reg_valid[dr] = true;
			st->reg_got_addr[dr] = 0;
		} else {
			track_invalidate_reg(st, dr);
		}
		return;
	}
	if (op_base == RZ_ANALYSIS_OP_TYPE_ADD) {
		if (s->kind == X86_OP_IMM && st->reg_valid[dr]) {
			ut64 addv = op->val != UT64_MAX ? op->val : s->imm;
			st->regs[dr] += addv;
			st->reg_got_addr[dr] = 0;
		} else {
			track_invalidate_reg(st, dr);
		}
		return;
	}
	if (op_base == RZ_ANALYSIS_OP_TYPE_XOR) {
		if (s->kind == X86_OP_REG && reg_index_x86(s->reg) == dr) {
			st->regs[dr] = 0;
			st->reg_valid[dr] = true;
			st->reg_got_addr[dr] = 0;
		} else {
			track_invalidate_reg(st, dr);
		}
		return;
	}
	if (op_base == RZ_ANALYSIS_OP_TYPE_MOV || op_base == RZ_ANALYSIS_OP_TYPE_LOAD) {
		if (s->kind == X86_OP_MEM && is_stack_base_reg(false, s->base)) {
			int slot = stack_slot_index(s->base, s->disp);
			if (slot >= 0) {
				st->regs[dr] = st->stack_vals[slot];
				st->reg_valid[dr] = st->stack_valid[slot];
				st->reg_got_addr[dr] = st->stack_got_addr[slot];
			} else {
				track_invalidate_reg(st, dr);
			}
			return;
		}
		if (s->kind == X86_OP_MEM && (ut64)op->ptr != UT64_MAX) {
			ut64 loaded = 0;
			if (context->read_addr(context->analysis, op->ptr, &loaded)) {
				st->regs[dr] = loaded;
				st->reg_valid[dr] = true;
				st->reg_got_addr[dr] = op->ptr;
			} else {
				track_invalidate_reg(st, dr);
			}
			return;
		}
		if (s->kind == X86_OP_REG) {
			int sr = reg_index_x86(s->reg);
			if (sr >= 0) {
				st->regs[dr] = st->regs[sr];
				st->reg_valid[dr] = st->reg_valid[sr];
				st->reg_got_addr[dr] = st->reg_got_addr[sr];
			} else {
				track_invalidate_reg(st, dr);
			}
			return;
		}
		if (s->kind == X86_OP_IMM) {
			st->regs[dr] = op->val != UT64_MAX ? op->val : s->imm;
			st->reg_valid[dr] = true;
			st->reg_got_addr[dr] = 0;
			return;
		}
	}
	track_invalidate_reg(st, dr);
}

static void track_step_op(RVTableContext *context, IOKitTrackState *st, const RzAnalysisOp *op) {
	if (!st->is_arm64 && op->opex) {
		track_step_x86_opex(context, st, op);
		return;
	}
	const ut32 op_base = op->type & RZ_ANALYSIS_OP_TYPE_MASK;
	const int dst_r = (op->dst && op->dst->type == RZ_ANALYSIS_VAL_REG && op->dst->reg)
		? reg_index(st->is_arm64, op->dst->reg->name)
		: -1;
	const RzAnalysisValue *s0 = op->src[0];
	const RzAnalysisValue *s1 = op->src[1];

	// Handle stack spill store: mov [rbp-off], reg / str/stur reg, [sp/fp + off]
	if (st->is_arm64 && (op_base == RZ_ANALYSIS_OP_TYPE_STORE || op_base == RZ_ANALYSIS_OP_TYPE_MOV)) {
		if (s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg &&
			s1 && s1->type == RZ_ANALYSIS_VAL_MEM && s1->reg && is_stack_base_reg(true, s1->reg->name)) {
			int slot = stack_slot_index(s1->reg->name, s1->delta);
			if (slot >= 0) {
				if (is_arm64_zero_reg(s0->reg->name)) {
					st->stack_vals[slot] = 0;
					st->stack_valid[slot] = true;
					st->stack_got_addr[slot] = 0;
				} else {
					int sr = reg_index(true, s0->reg->name);
					if (sr >= 0) {
						st->stack_vals[slot] = st->regs[sr];
						st->stack_valid[slot] = st->reg_valid[sr];
						st->stack_got_addr[slot] = st->reg_got_addr[sr];
					} else {
						track_invalidate_stack(st, slot);
					}
				}
			}
			return;
		}
		if (op->dst && op->dst->type == RZ_ANALYSIS_VAL_MEM && op->dst->reg && is_stack_base_reg(true, op->dst->reg->name) &&
			s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg) {
			int slot = stack_slot_index(op->dst->reg->name, op->dst->delta);
			if (slot >= 0) {
				if (is_arm64_zero_reg(s0->reg->name)) {
					st->stack_vals[slot] = 0;
					st->stack_valid[slot] = true;
					st->stack_got_addr[slot] = 0;
				} else {
					int sr = reg_index(true, s0->reg->name);
					if (sr >= 0) {
						st->stack_vals[slot] = st->regs[sr];
						st->stack_valid[slot] = st->reg_valid[sr];
						st->stack_got_addr[slot] = st->reg_got_addr[sr];
					} else {
						track_invalidate_stack(st, slot);
					}
				}
			}
			return;
		}
	} else if (!st->is_arm64 && (op_base == RZ_ANALYSIS_OP_TYPE_MOV || op_base == RZ_ANALYSIS_OP_TYPE_STORE)) {
		if (op->dst && op->dst->type == RZ_ANALYSIS_VAL_MEM && op->dst->reg && is_stack_base_reg(false, op->dst->reg->name)) {
			int slot = stack_slot_index(op->dst->reg->name, op->dst->delta);
			if (slot >= 0) {
				if (s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg) {
					int sr = reg_index(false, s0->reg->name);
					if (sr >= 0) {
						st->stack_vals[slot] = st->regs[sr];
						st->stack_valid[slot] = st->reg_valid[sr];
						st->stack_got_addr[slot] = st->reg_got_addr[sr];
					} else {
						track_invalidate_stack(st, slot);
					}
				} else {
					track_invalidate_stack(st, slot);
				}
			}
			return;
		}
	}

	if (dst_r < 0 || !op_writes_dst_reg(op_base) || (st->is_arm64 && op->family == RZ_ANALYSIS_OP_FAMILY_SECURITY)) {
		return;
	}

	if (op_base == RZ_ANALYSIS_OP_TYPE_LEA) {
		if ((ut64)op->ptr != UT64_MAX) {
			st->regs[dst_r] = op->ptr;
			st->reg_valid[dst_r] = true;
			st->reg_got_addr[dst_r] = 0;
		} else {
			track_invalidate_reg(st, dst_r);
		}
		return;
	}

	if (op_base == RZ_ANALYSIS_OP_TYPE_ADD) {
		int sr = (s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg) ? reg_index(st->is_arm64, s0->reg->name) : dst_r;
		bool imm_ok = !s1 || s1->type == RZ_ANALYSIS_VAL_IMM;
		if (sr >= 0 && st->reg_valid[sr] && op->val != UT64_MAX && imm_ok) {
			st->regs[dst_r] = st->regs[sr] + op->val;
			st->reg_valid[dst_r] = true;
			st->reg_got_addr[dst_r] = 0;
		} else {
			track_invalidate_reg(st, dst_r);
		}
		return;
	}

	if (op_base == RZ_ANALYSIS_OP_TYPE_XOR) {
		bool self_xor = false;
		if (!st->is_arm64) {
			self_xor = s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg &&
				reg_index(false, s0->reg->name) == dst_r;
		} else {
			self_xor = s0 && s1 && s0->type == RZ_ANALYSIS_VAL_REG && s1->type == RZ_ANALYSIS_VAL_REG &&
				s0->reg && s1->reg && !strcmp(s0->reg->name, s1->reg->name);
		}
		if (self_xor) {
			st->regs[dst_r] = 0;
			st->reg_valid[dst_r] = true;
			st->reg_got_addr[dst_r] = 0;
		} else {
			track_invalidate_reg(st, dst_r);
		}
		return;
	}

	// Register-to-register mov encoded as ARM64 orr xd, xzr, xm (reject orn, shifts, and non-zero ORR)
	if (op_base == RZ_ANALYSIS_OP_TYPE_OR) {
		if (st->is_arm64 && op->mnemonic &&
			(rz_str_startswith(op->mnemonic, "mov ") || rz_str_startswith(op->mnemonic, "orr ")) &&
			!strstr(op->mnemonic, "lsl") && !strstr(op->mnemonic, "lsr") &&
			!strstr(op->mnemonic, "asr") && !strstr(op->mnemonic, "ror")) {
			bool z0 = s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg && is_arm64_zero_reg(s0->reg->name);
			bool z1 = s1 && s1->type == RZ_ANALYSIS_VAL_REG && s1->reg && is_arm64_zero_reg(s1->reg->name);
			bool r0 = s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg && !z0;
			bool r1 = s1 && s1->type == RZ_ANALYSIS_VAL_REG && s1->reg && !z1;
			if ((z0 && z1) || (z0 && !s1 && rz_str_startswith(op->mnemonic, "mov "))) {
				st->regs[dst_r] = 0;
				st->reg_valid[dst_r] = true;
				st->reg_got_addr[dst_r] = 0;
				return;
			}
			const RzAnalysisValue *src = NULL;
			if (z0 && r1) {
				src = s1;
			} else if ((r0 && z1) || (r0 && !s1 && rz_str_startswith(op->mnemonic, "mov "))) {
				src = s0;
			}
			if (src) {
				int sr = reg_index(true, src->reg->name);
				if (sr >= 0) {
					st->regs[dst_r] = st->regs[sr];
					st->reg_valid[dst_r] = st->reg_valid[sr];
					st->reg_got_addr[dst_r] = st->reg_got_addr[sr];
					return;
				}
			}
		}
		track_invalidate_reg(st, dst_r);
		return;
	}

	if (op_base == RZ_ANALYSIS_OP_TYPE_LOAD || op_base == RZ_ANALYSIS_OP_TYPE_MOV) {
		// Stack reload
		if (s0 && s0->type == RZ_ANALYSIS_VAL_MEM && s0->reg && is_stack_base_reg(st->is_arm64, s0->reg->name)) {
			int slot = stack_slot_index(s0->reg->name, s0->delta);
			if (slot >= 0) {
				st->regs[dst_r] = st->stack_vals[slot];
				st->reg_valid[dst_r] = st->stack_valid[slot];
				st->reg_got_addr[dst_r] = st->stack_got_addr[slot];
			} else {
				track_invalidate_reg(st, dst_r);
			}
			return;
		}
		// PC-relative memory load (x86-64 mov reg, [rip + disp])
		if (!st->is_arm64 && s0 && s0->type == RZ_ANALYSIS_VAL_MEM && (ut64)op->ptr != UT64_MAX) {
			ut64 loaded = 0;
			if (context->read_addr(context->analysis, op->ptr, &loaded)) {
				st->regs[dst_r] = loaded;
				st->reg_valid[dst_r] = true;
				st->reg_got_addr[dst_r] = op->ptr;
			} else {
				track_invalidate_reg(st, dst_r);
			}
			return;
		}
		// ARM64 base + imm load (ldr x2, [x2, 0x28])
		if (st->is_arm64 && s0 && s0->type == RZ_ANALYSIS_VAL_MEM && s0->reg) {
			int br = reg_index(true, s0->reg->name);
			ut64 loaded = 0;
			if (br >= 0 && st->reg_valid[br]) {
				ut64 mem_addr = st->regs[br] + (ut64)s0->delta;
				if (context->read_addr(context->analysis, mem_addr, &loaded)) {
					st->regs[dst_r] = loaded;
					st->reg_valid[dst_r] = true;
					st->reg_got_addr[dst_r] = mem_addr;
					return;
				}
			}
			track_invalidate_reg(st, dst_r);
			return;
		}
		if (s0 && s0->type == RZ_ANALYSIS_VAL_REG && s0->reg) {
			if (st->is_arm64 && is_arm64_zero_reg(s0->reg->name)) {
				st->regs[dst_r] = 0;
				st->reg_valid[dst_r] = true;
				st->reg_got_addr[dst_r] = 0;
				return;
			}
			int sr = reg_index(st->is_arm64, s0->reg->name);
			if (sr >= 0) {
				st->regs[dst_r] = st->regs[sr];
				st->reg_valid[dst_r] = st->reg_valid[sr];
				st->reg_got_addr[dst_r] = st->reg_got_addr[sr];
				return;
			}
			track_invalidate_reg(st, dst_r);
			return;
		}
		// Immediate mov (mov ecx, 0x88 / mov w3, 0x88); skip partial-register movk
		if (s0 && s0->type == RZ_ANALYSIS_VAL_IMM &&
			(!st->is_arm64 || !op->mnemonic || !rz_str_startswith(op->mnemonic, "movk "))) {
			st->regs[dst_r] = op->val != UT64_MAX ? op->val : (ut64)s0->imm;
			st->reg_valid[dst_r] = true;
			st->reg_got_addr[dst_r] = 0;
			return;
		}
	}
	track_invalidate_reg(st, dst_r);
}

static bool extract_store_vtable_to_gmetaclass(const IOKitTrackState *st, const RzAnalysisOp *op, ut64 gmetaclass_addr, RZ_OUT ut64 *vtable_out) {
	const ut32 op_base = op->type & RZ_ANALYSIS_OP_TYPE_MASK;
	if (op_base != RZ_ANALYSIS_OP_TYPE_STORE && op_base != RZ_ANALYSIS_OP_TYPE_MOV) {
		return false;
	}
	int addr_r = -1;
	int val_r = -1;
	if (st->is_arm64) {
		// str x8, [x9]
		if (op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_REG && op->src[0]->reg &&
			op->src[1] && op->src[1]->type == RZ_ANALYSIS_VAL_MEM && op->src[1]->reg && op->src[1]->delta == 0) {
			val_r = reg_index(true, op->src[0]->reg->name);
			addr_r = reg_index(true, op->src[1]->reg->name);
		} else if (op->dst && op->dst->type == RZ_ANALYSIS_VAL_MEM && op->dst->reg && op->dst->delta == 0 &&
			op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_REG && op->src[0]->reg) {
			addr_r = reg_index(true, op->dst->reg->name);
			val_r = reg_index(true, op->src[0]->reg->name);
		}
	} else {
		// mov qword [rdx], rax
		if (op->opex) {
			X86OpexCtx ctx;
			parse_x86_opex(op, &ctx);
			if (ctx.count >= 2 && ctx.ops[0].kind == X86_OP_MEM && ctx.ops[0].disp == 0 && ctx.ops[1].kind == X86_OP_REG) {
				addr_r = reg_index_x86(ctx.ops[0].base);
				val_r = reg_index_x86(ctx.ops[1].reg);
			}
		} else if (op->dst && op->dst->type == RZ_ANALYSIS_VAL_MEM && op->dst->reg && op->dst->delta == 0 &&
			op->src[0] && op->src[0]->type == RZ_ANALYSIS_VAL_REG && op->src[0]->reg) {
			addr_r = reg_index(false, op->dst->reg->name);
			val_r = reg_index(false, op->src[0]->reg->name);
		}
	}
	if (addr_r < 0 || val_r < 0 || !st->reg_valid[addr_r] || !st->reg_valid[val_r]) {
		return false;
	}
	if (st->regs[addr_r] != gmetaclass_addr) {
		return false;
	}
	*vtable_out = st->regs[val_r];
	return true;
}

static void walk_init_func(RVTableContext *context, RzBinObject *obj, const IOKitSectionRanges *ranges,
	RzSetU *ctor_targets, bool allow_stripped, ut64 func_addr, ut64 incoming_arg0, bool has_arg0, int depth,
	RzList /*<IOKitClassInfo *>*/ *infos, HtUP *by_gmc, RzSetU *visited_funcs) {
	if (depth > IOKIT_MAX_CALL_DEPTH || !func_addr || !iokit_addr_has_perm(ranges, context->analysis, func_addr, RZ_PERM_X)) {
		return;
	}
	ut64 visit_key = func_addr ^ (incoming_arg0 << 1);
	if (rz_set_u_contains(visited_funcs, visit_key)) {
		return;
	}
	rz_set_u_add(visited_funcs, visit_key);

	const char *arch = context->analysis->cur ? context->analysis->cur->arch : NULL;
	bool is_arm64 = arch && !strcmp(arch, "arm") && context->analysis->bits == 64;
	bool is_x86_64 = arch && !strcmp(arch, "x86") && context->analysis->bits == 64;
	if (!is_arm64 && !is_x86_64) {
		return;
	}

	ut8 buf[IOKIT_MAX_WALK_BYTES] = { 0 };
	int nread = context->analysis->iob.nread_at(context->analysis->iob.io, func_addr, buf, sizeof(buf));
	if (nread <= 0) {
		return;
	}
	const ut64 buf_len = (ut64)nread;

	IOKitTrackState st = { 0 };
	st.is_arm64 = is_arm64;
	const int arg0_idx = is_arm64 ? 0 : 7; // x0 / rdi
	const int arg1_idx = is_arm64 ? 1 : 6; // x1 / rsi
	const int arg2_idx = is_arm64 ? 2 : 2; // x2 / rdx
	const int arg3_idx = is_arm64 ? 3 : 1; // x3 / rcx
	if (has_arg0) {
		st.regs[arg0_idx] = incoming_arg0;
		st.reg_valid[arg0_idx] = true;
	}

	IOKitClassInfo *pending_mc = NULL;
	ut64 off = 0;
	while (off < buf_len) {
		if (rz_interrupt_is_breaked(context->analysis->intr)) {
			break;
		}
		if (off > UT64_MAX - func_addr) {
			break;
		}
		ut64 cur = func_addr + off;
		RzAnalysisOp op = { 0 };
		rz_analysis_op_init(&op);
		int sz = rz_analysis_op(context->analysis, &op, cur, buf + off, buf_len - off,
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL |
				(is_arm64 ? RZ_ANALYSIS_OP_MASK_DISASM : RZ_ANALYSIS_OP_MASK_OPEX));
		if (sz <= 0) {
			rz_analysis_op_fini(&op);
			break;
		}
		const ut32 op_base = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (op_base == RZ_ANALYSIS_OP_TYPE_RET) {
			rz_analysis_op_fini(&op);
			break;
		}

		if (op_base == RZ_ANALYSIS_OP_TYPE_CALL) {
			ut64 target = op.jump;
			bool known_ctor = is_osmetaclass_ctor_call(obj, ctor_targets, cur, (ut64)sz, target);
			bool arg_ok = st.reg_valid[arg0_idx] && st.reg_valid[arg1_idx] && st.reg_valid[arg3_idx] &&
				st.regs[arg3_idx] >= 8 && st.regs[arg3_idx] <= IOKIT_MAX_CLASS_SIZE &&
				iokit_addr_has_perm(ranges, context->analysis, st.regs[arg0_idx], RZ_PERM_R) &&
				!iokit_addr_has_perm(ranges, context->analysis, st.regs[arg0_idx], RZ_PERM_X);
			// Stripped kernelcache heuristic when no OSMetaClass symbol/reloc is present
			bool stripped_match = !known_ctor && allow_stripped && arg_ok &&
				st.reg_valid[arg2_idx] && (st.regs[arg3_idx] % context->word_size) == 0 &&
				target && iokit_addr_has_perm(ranges, context->analysis, target, RZ_PERM_X) && target != func_addr &&
				(st.regs[arg2_idx] == 0 ||
					(iokit_addr_has_perm(ranges, context->analysis, st.regs[arg2_idx], RZ_PERM_R) &&
						!iokit_addr_has_perm(ranges, context->analysis, st.regs[arg2_idx], RZ_PERM_X)) ||
					st.reg_got_addr[arg2_idx] != 0);

			if ((known_ctor && arg_ok) || stripped_match) {
				char *cname = read_iokit_cstring(context->analysis, ranges, st.regs[arg1_idx]);
				if (cname) {
					ut64 gmc = st.regs[arg0_idx];
					IOKitClassInfo *existing = ht_up_find(by_gmc, gmc, NULL);
					if (!existing) {
						IOKitClassInfo *ci = RZ_NEW0(IOKitClassInfo);
						if (ci) {
							ci->name = cname;
							ci->gmetaclass_addr = gmc;
							ci->super_gmetaclass_addr = st.reg_valid[arg2_idx] ? st.regs[arg2_idx] : 0;
							ci->super_name = resolve_super_name_at(context->analysis, obj, ci->super_gmetaclass_addr,
								st.reg_valid[arg2_idx] ? st.reg_got_addr[arg2_idx] : 0);
							ci->class_size = st.regs[arg3_idx];
							if (!rz_list_append(infos, ci)) {
								iokit_class_info_free(ci);
							} else {
								ht_up_insert(by_gmc, gmc, ci);
								pending_mc = ci;
							}
						} else {
							free(cname);
						}
					} else {
						free(cname);
						pending_mc = existing;
					}
				}
			} else if (target && iokit_addr_has_perm(ranges, context->analysis, target, RZ_PERM_X) && target != func_addr) {
				walk_init_func(context, obj, ranges, ctor_targets, allow_stripped, target,
					st.reg_valid[arg0_idx] ? st.regs[arg0_idx] : 0,
					st.reg_valid[arg0_idx], depth + 1, infos, by_gmc, visited_funcs);
			}
			track_invalidate_caller_saved(&st);
			rz_analysis_op_fini(&op);
			off += (ut64)sz;
			continue;
		}

		if (op_base == RZ_ANALYSIS_OP_TYPE_UCALL || op_base == RZ_ANALYSIS_OP_TYPE_ICALL ||
			op_base == RZ_ANALYSIS_OP_TYPE_RCALL || op_base == RZ_ANALYSIS_OP_TYPE_CCALL ||
			op_base == RZ_ANALYSIS_OP_TYPE_UCCALL) {
			track_invalidate_caller_saved(&st);
			rz_analysis_op_fini(&op);
			off += (ut64)sz;
			continue;
		}

		if (pending_mc && !pending_mc->metaclass_vtable) {
			ut64 mcvt = 0;
			if (extract_store_vtable_to_gmetaclass(&st, &op, pending_mc->gmetaclass_addr, &mcvt) &&
				iokit_addr_has_perm(ranges, context->analysis, mcvt, RZ_PERM_R)) {
				pending_mc->metaclass_vtable = mcvt;
			}
		}

		track_step_op(context, &st, &op);
		rz_analysis_op_fini(&op);
		off += (ut64)sz;
	}
}

static bool probe_get_metaclass_return(RVTableContext *context, const IOKitSectionRanges *ranges, ut64 fn_addr, RZ_OUT ut64 *ret_addr) {
	if (!fn_addr || !iokit_addr_has_perm(ranges, context->analysis, fn_addr, RZ_PERM_X)) {
		return false;
	}
	const char *arch = context->analysis->cur ? context->analysis->cur->arch : NULL;
	bool is_arm64 = arch && !strcmp(arch, "arm") && context->analysis->bits == 64;
	bool is_x86_64 = arch && !strcmp(arch, "x86") && context->analysis->bits == 64;
	if (!is_arm64 && !is_x86_64) {
		return false;
	}
	ut8 buf[IOKIT_MAX_GETMC_BYTES] = { 0 };
	int nread = context->analysis->iob.nread_at(context->analysis->iob.io, fn_addr, buf, sizeof(buf));
	if (nread <= 0) {
		return false;
	}
	const ut64 buf_len = (ut64)nread;
	IOKitTrackState st = { 0 };
	st.is_arm64 = is_arm64;
	const int ret_idx = 0; // rax / x0
	ut64 off = 0;
	while (off < buf_len) {
		if (off > UT64_MAX - fn_addr) {
			return false;
		}
		RzAnalysisOp op = { 0 };
		rz_analysis_op_init(&op);
		int sz = rz_analysis_op(context->analysis, &op, fn_addr + off, buf + off, buf_len - off,
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL |
				(is_arm64 ? RZ_ANALYSIS_OP_MASK_DISASM : RZ_ANALYSIS_OP_MASK_OPEX));
		if (sz <= 0) {
			rz_analysis_op_fini(&op);
			return false;
		}
		const ut32 op_base = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (op_base == RZ_ANALYSIS_OP_TYPE_RET) {
			rz_analysis_op_fini(&op);
			if (st.reg_valid[ret_idx]) {
				*ret_addr = st.regs[ret_idx];
				return true;
			}
			return false;
		}
		if (op_base == RZ_ANALYSIS_OP_TYPE_CALL || op_base == RZ_ANALYSIS_OP_TYPE_UCALL ||
			op_base == RZ_ANALYSIS_OP_TYPE_ICALL || op_base == RZ_ANALYSIS_OP_TYPE_RCALL) {
			rz_analysis_op_fini(&op);
			return false;
		}
		track_step_op(context, &st, &op);
		rz_analysis_op_fini(&op);
		off += (ut64)sz;
	}
	return false;
}

static bool vtable_slot_is_valid(RVTableContext *context, RzBinObject *obj, const IOKitSectionRanges *ranges, ut64 slot_addr, ut64 target) {
	if (target && iokit_addr_has_perm(ranges, context->analysis, target, RZ_PERM_X)) {
		return true;
	}
	if (obj->relocs) {
		if (rz_bin_reloc_storage_get_reloc_in(obj->relocs, slot_addr, context->word_size)) {
			return true;
		}
		if (target && rz_bin_reloc_storage_get_reloc_to(obj->relocs, target)) {
			return true;
		}
	}
	return false;
}

static ut64 count_iokit_vtable_slots(RVTableContext *context, RzBinObject *obj, const IOKitSectionRanges *ranges,
	const IOKitScanChunk *chunk, ut64 vt_addr, ut64 max_slots, ut64 limit) {
	const ut64 ws = context->word_size;
	if (!ws || limit < vt_addr) {
		return 0;
	}
	ut64 count = 0;
	while (count < max_slots) {
		ut64 off = count * ws;
		if (off > limit - vt_addr || limit - vt_addr - off < ws) {
			break;
		}
		ut64 slot_addr = vt_addr + off;
		ut64 target = 0;
		if (!iokit_chunk_read_word(context, chunk, slot_addr, &target)) {
			break;
		}
		if (!vtable_slot_is_valid(context, obj, ranges, slot_addr, target)) {
			break;
		}
		count++;
	}
	return count;
}

static bool iokit_section_can_contain_vtables(const RzBinSection *sec) {
	if (!sec || sec->is_segment || !(sec->perm & RZ_PERM_R) || (sec->perm & RZ_PERM_X) || !sec->size) {
		return false;
	}
	if (RZ_STR_ISEMPTY(sec->name)) {
		return false;
	}
	return rz_str_endswith(sec->name, "__const") ||
		rz_str_endswith(sec->name, "__constdata") ||
		rz_str_endswith(sec->name, "__data");
}

static void match_vtables_via_get_metaclass(RVTableContext *context, RzBinObject *obj,
	const IOKitSectionRanges *ranges, IOKitScanChunk *chunk, HtUP *by_gmc, size_t unmatched) {
	const RzPVector *sections = context->analysis->binb.get_sections(obj);
	if (!sections || !unmatched) {
		return;
	}
	const ut64 ws = context->word_size;
	if (!ws) {
		return;
	}
	const ut64 min_bytes = IOKIT_MIN_VTABLE_WORDS * ws;
	const ut64 lookahead = (2 + IOKIT_MAX_PROBE_SLOTS) * ws;
	void **siter;
	rz_pvector_foreach (sections, siter) {
		if (rz_interrupt_is_breaked(context->analysis->intr) || !unmatched) {
			return;
		}
		RzBinSection *sec = *siter;
		if (!iokit_section_can_contain_vtables(sec)) {
			continue;
		}
		ut64 scan_size = RZ_MIN(sec->vsize, sec->size);
		if (scan_size > IOKIT_MAX_VTABLE_SCAN_SIZE) {
			scan_size = IOKIT_MAX_VTABLE_SCAN_SIZE;
		}
		if (scan_size < min_bytes) {
			continue;
		}
		ut64 start = rz_bin_object_addr_with_base(obj, sec->vaddr);
		if (scan_size > UT64_MAX - start) {
			continue;
		}
		ut64 end = start + scan_size;
		ut64 cur = start;
		ut64 next_refill = start;
		if (chunk) {
			chunk->base = start;
			chunk->len = 0;
		}
		while (end - cur >= min_bytes) {
			if (chunk && chunk->buf && cur >= next_refill) {
				if (rz_interrupt_is_breaked(context->analysis->intr)) {
					return;
				}
				size_t to_read = (size_t)RZ_MIN((ut64)chunk->cap, end - cur);
				int nr = context->analysis->iob.nread_at(context->analysis->iob.io, cur, chunk->buf, to_read);
				if (nr > 0) {
					chunk->base = cur;
					chunk->len = (size_t)nr;
					if ((size_t)nr == to_read && (ut64)nr < end - cur && (ut64)nr > lookahead) {
						next_refill = cur + ((ut64)nr - lookahead);
					} else {
						next_refill = cur + (ut64)nr;
					}
				} else {
					chunk->base = cur;
					chunk->len = 0;
					next_refill = (ws <= end - cur) ? cur + ws : end;
				}
			} else if ((!chunk || !chunk->buf) && rz_interrupt_is_breaked(context->analysis->intr)) {
				return;
			}
			ut64 step = ws;
			ut64 w0 = 0, w1 = 0;
			if (iokit_chunk_read_word(context, chunk, cur, &w0) &&
				iokit_chunk_read_word(context, chunk, cur + ws, &w1) &&
				w0 == 0 && w1 == 0) {
				ut64 vt_addr = cur + 2 * ws;
				// Require contiguous valid slots starting at slot 0 so leading zero padding cannot shift vt_addr
				ut64 valid_prefix = count_iokit_vtable_slots(context, obj, ranges, chunk, vt_addr, IOKIT_MAX_PROBE_SLOTS, end);
				// Probe slot 7 (standard OSObject::getMetaClass) first, then slots 2..10
				static const ut64 probe_slots[] = { 7, 2, 3, 4, 5, 6, 8, 9, 10 };
				bool matched = false;
				for (size_t pi = 0; pi < RZ_ARRAY_SIZE(probe_slots); pi++) {
					if (probe_slots[pi] >= valid_prefix) {
						continue;
					}
					ut64 saddr = vt_addr + probe_slots[pi] * ws;
					ut64 fn = 0;
					if (!iokit_chunk_read_word(context, chunk, saddr, &fn) ||
						!iokit_addr_has_perm(ranges, context->analysis, fn, RZ_PERM_X)) {
						continue;
					}
					ut64 ret_val = 0;
					if (!probe_get_metaclass_return(context, ranges, fn, &ret_val)) {
						continue;
					}
					IOKitClassInfo *ci = ht_up_find(by_gmc, ret_val, NULL);
					if (ci && !ci->vtable_addr) {
						ci->vtable_addr = vt_addr;
						ci->get_metaclass_addr = fn;
						matched = true;
						unmatched--;
						break;
					}
				}
				if (matched) {
					if (!unmatched) {
						return;
					}
					ut64 nslots = count_iokit_vtable_slots(context, obj, ranges, chunk, vt_addr, IOKIT_MAX_VTABLE_SLOTS, end);
					if (nslots > 2) {
						step = (nslots + 2) * ws;
					}
				}
			}
			if (step > end - cur) {
				break;
			}
			cur += step;
		}
	}
}

static void add_iokit_method(RzAnalysis *analysis, RzBinObject *obj, const IOKitSectionRanges *ranges,
	const char *class_name, ut64 fn_addr, st64 vtoff, RzAnalysisMethodType mtype, const char *fallback) {
	if (!fn_addr || !iokit_addr_has_perm(ranges, analysis, fn_addr, RZ_PERM_X)) {
		return;
	}
	if (rz_analysis_class_method_exists_by_addr(analysis, class_name, fn_addr)) {
		return;
	}
	char *mname = NULL;
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, fn_addr);
	if (fcn && RZ_STR_ISNOTEMPTY(fcn->name)) {
		mname = rz_str_dup(fcn->name);
	} else {
		RzBinSymbol *sym = rz_bin_object_get_symbol_at(obj, fn_addr, true);
		if (sym && RZ_STR_ISNOTEMPTY(sym->dname)) {
			mname = rz_str_dup(sym->dname);
		} else if (sym && RZ_STR_ISNOTEMPTY(sym->name)) {
			char *dem = analysis->binb.demangle(analysis->binb.bin, "cxx", sym->name);
			mname = dem ? dem : rz_str_dup(sym->name);
		}
	}
	if (!mname) {
		mname = rz_str_dup(fallback);
	}
	if (!mname) {
		return;
	}
	char *real_name = rz_str_dup(mname);
	if (!real_name) {
		free(mname);
		return;
	}
	real_name = rz_str_replace(real_name, ",", "#_#", 1);
	if (!real_name) {
		free(mname);
		return;
	}
	RzAnalysisMethod m = {
		.name = mname,
		.real_name = real_name,
		.addr = fn_addr,
		.vtable_offset = vtoff,
		.method_type = mtype,
	};
	rz_analysis_class_method_set(analysis, class_name, &m);
	rz_analysis_class_method_fini(&m);
}

static void register_iokit_vtable(RVTableContext *context, RzBinObject *obj, const IOKitSectionRanges *ranges,
	const char *class_name, ut64 vt_addr, ut64 get_mc_addr) {
	if (!vt_addr) {
		return;
	}
	ut64 nslots = count_iokit_vtable_slots(context, obj, ranges, NULL, vt_addr, IOKIT_MAX_VTABLE_SLOTS, UT64_MAX);
	if (!nslots) {
		return;
	}
	RzAnalysisVTable vt = {
		.id = NULL,
		.offset = 0,
		.addr = vt_addr,
		.size = nslots * context->word_size,
	};
	rz_analysis_class_vtable_set(context->analysis, class_name, &vt);
	rz_analysis_class_vtable_fini(&vt);

	for (ut64 i = 0; i < nslots; i++) {
		ut64 target = 0;
		if (!context->read_addr(context->analysis, vt_addr + i * context->word_size, &target)) {
			break;
		}
		if (!iokit_addr_has_perm(ranges, context->analysis, target, RZ_PERM_X)) {
			continue;
		}
		RzAnalysisMethodType mtype = (i == 0 || i == 1) ? RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR : RZ_ANALYSIS_CLASS_METHOD_VIRTUAL;
		char *fb = NULL;
		if (target == get_mc_addr && get_mc_addr) {
			fb = rz_str_dup("getMetaClass");
		} else if (i == 0) {
			fb = rz_str_newf("~%s", class_name);
		} else if (i == 1) {
			fb = rz_str_newf("~%s_deleting", class_name);
		} else {
			fb = rz_str_newf("vmethod_0x%" PFMT64x, i * context->word_size);
		}
		add_iokit_method(context->analysis, obj, ranges, class_name, target, (st64)(i * context->word_size), mtype, fb ? fb : "vmethod");
		free(fb);
	}
}

/**
 * \brief Recover Darwin/XNU IOKit C++ classes, superclasses, and vtables from
 *        `OSMetaClass::OSMetaClass` registrations in `__mod_init_func` and
 *        `getMetaClass()` vtable probing (supports x86-64, ARM64, and ARM64e,
 *        including stripped kexts and kernelcaches compiled with `-fno-rtti`).
 * \return true if at least one IOKit class was recovered.
 */
RZ_API bool rz_analysis_rtti_iokit(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, false);
	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	if (!obj || !obj->info) {
		return false;
	}
	bool is_macho = obj->info->rclass && strstr(obj->info->rclass, "mach");
	bool is_kc = (obj->info->bclass && strstr(obj->info->bclass, "kernelcache")) ||
		(obj->info->type && strstr(obj->info->type, "Kernel cache"));
	bool is_kext = obj->info->type && strstr(obj->info->type, "Kernel extension");
	if (!is_macho && !is_kc) {
		return false;
	}

	const RzPVector *sections = analysis->binb.get_sections(obj);
	if (!sections) {
		return false;
	}
	bool has_mod_init = false;
	bool is_kernel_img = is_kc || is_kext;
	void **siter;
	rz_pvector_foreach (sections, siter) {
		RzBinSection *sec = *siter;
		if (!sec || !sec->name) {
			continue;
		}
		if (!sec->is_segment && strstr(sec->name, "__mod_init_func")) {
			has_mod_init = true;
		}
		if (!is_kernel_img && RZ_STR_ISEMPTY(obj->info->intrp) &&
			(strstr(sec->name, "__PRELINK_") || strstr(sec->name, "__PLK_") ||
				strstr(sec->name, "__KLD") || strstr(sec->name, "__HIB"))) {
			is_kernel_img = true;
		}
	}
	if (!has_mod_init) {
		return false;
	}

	RVTableContext context;
	if (!rz_analysis_vtable_begin(analysis, &context) || !context.word_size) {
		return false;
	}

	RzSetU *ctor_targets = rz_set_u_new();
	RzList *infos = rz_list_newf(iokit_class_info_free);
	HtUP *by_gmc = ht_up_new(NULL, NULL);
	RzSetU *visited = rz_set_u_new();
	if (!ctor_targets || !infos || !by_gmc || !visited) {
		rz_set_u_free(ctor_targets);
		rz_list_free(infos);
		ht_up_free(by_gmc);
		rz_set_u_free(visited);
		return false;
	}

	// Collect known OSMetaClass::OSMetaClass constructor symbol/reloc targets
	bool has_known_ctor = false;
	const RzPVector *symbols = rz_bin_object_get_symbols(obj);
	if (symbols) {
		void **it;
		rz_pvector_foreach (symbols, it) {
			RzBinSymbol *sym = *it;
			if (!sym) {
				continue;
			}
			if (is_osmetaclass_ctor_name(sym->dname) || is_osmetaclass_ctor_name(sym->name)) {
				has_known_ctor = true;
				ut64 va = rz_bin_object_addr_with_base(obj, sym->vaddr);
				if (va) {
					rz_set_u_add(ctor_targets, va);
				}
			}
		}
	}
	if (obj->relocs) {
		for (size_t i = 0; i < obj->relocs->relocs_count; i++) {
			RzBinReloc *r = obj->relocs->relocs[i];
			if (is_osmetaclass_ctor_name(reloc_display_name(r))) {
				has_known_ctor = true;
				if (r->target_vaddr && r->target_vaddr != UT64_MAX) {
					rz_set_u_add(ctor_targets, r->target_vaddr);
				}
			}
		}
	}

	bool allow_stripped = !has_known_ctor && is_kernel_img;
	if (!has_known_ctor && !allow_stripped) {
		rz_set_u_free(ctor_targets);
		rz_list_free(infos);
		ht_up_free(by_gmc);
		rz_set_u_free(visited);
		return false;
	}

	IOKitSectionRanges ranges = { 0 };
	const IOKitSectionRanges *ranges_ptr = iokit_section_ranges_init(&ranges, obj, sections) ? &ranges : NULL;
	IOKitScanChunk chunk = { 0 };
	if (iokit_use_chunk_io(&context)) {
		chunk.buf = RZ_NEWS0(ut8, IOKIT_SCAN_CHUNK_SIZE);
		if (chunk.buf) {
			chunk.cap = IOKIT_SCAN_CHUNK_SIZE;
		}
	}

	rz_interrupt_break_push(analysis->intr, NULL, NULL);

	// Walk all __mod_init_func entry pointers
	rz_pvector_foreach (sections, siter) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzBinSection *sec = *siter;
		if (!sec || sec->is_segment || !sec->size || !sec->name || !strstr(sec->name, "__mod_init_func")) {
			continue;
		}
		ut64 start = rz_bin_object_addr_with_base(obj, sec->vaddr);
		ut64 init_size = RZ_MIN(sec->vsize, sec->size);
		ut64 nptrs = init_size / context.word_size;
		if (nptrs > IOKIT_MAX_INIT_FUNCS) {
			nptrs = IOKIT_MAX_INIT_FUNCS;
		}
		ut64 total_bytes = nptrs * context.word_size;
		chunk.base = start;
		chunk.len = 0;
		ut64 next_refill = start;
		for (ut64 i = 0; i < nptrs; i++) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			ut64 off = i * context.word_size;
			if (off > UT64_MAX - start) {
				break;
			}
			ut64 slot_addr = start + off;
			if (chunk.buf && slot_addr >= next_refill) {
				ut64 rem = RZ_MIN(total_bytes - off, UT64_MAX - slot_addr);
				size_t to_read = (size_t)RZ_MIN((ut64)chunk.cap, rem);
				int nr = to_read ? analysis->iob.nread_at(analysis->iob.io, slot_addr, chunk.buf, to_read) : 0;
				if (nr > 0) {
					chunk.base = slot_addr;
					chunk.len = (size_t)nr;
					next_refill = slot_addr + (ut64)nr;
				} else {
					chunk.base = slot_addr;
					chunk.len = 0;
					next_refill = (context.word_size <= UT64_MAX - slot_addr) ? slot_addr + context.word_size : UT64_MAX;
				}
			}
			ut64 init_fn = 0;
			if (!iokit_chunk_read_word(&context, &chunk, slot_addr, &init_fn) || !init_fn) {
				continue;
			}
			walk_init_func(&context, obj, ranges_ptr, ctor_targets, allow_stripped, init_fn, 0, false, 0, infos, by_gmc, visited);
		}
	}

	if (rz_list_empty(infos)) {
		rz_interrupt_break_pop(analysis->intr);
		free(chunk.buf);
		iokit_section_ranges_fini(&ranges);
		rz_set_u_free(ctor_targets);
		rz_list_free(infos);
		ht_up_free(by_gmc);
		rz_set_u_free(visited);
		return false;
	}

	// Match primary class vtables via getMetaClass() return value (works stripped!)
	match_vtables_via_get_metaclass(&context, obj, ranges_ptr, &chunk, by_gmc, rz_list_length(infos));
	rz_interrupt_break_pop(analysis->intr);
	free(chunk.buf);

	// Register all recovered classes, superclasses, vtables, and MetaClass entries
	RzListIter *it;
	IOKitClassInfo *ci;
	rz_list_foreach (infos, it, ci) {
		rz_analysis_class_create(analysis, ci->name);
		if (!ci->super_name && ci->super_gmetaclass_addr) {
			IOKitClassInfo *sup = ht_up_find(by_gmc, ci->super_gmetaclass_addr, NULL);
			if (sup) {
				ci->super_name = rz_str_dup(sup->name);
			}
		}
		if (ci->super_name && strcmp(ci->super_name, ci->name) != 0) {
			if (!rz_analysis_class_exists(analysis, ci->super_name)) {
				rz_analysis_class_create(analysis, ci->super_name);
			}
			RzAnalysisBaseClass base = {
				.id = NULL,
				.offset = 0,
				.class_name = rz_str_dup(ci->super_name),
			};
			rz_analysis_class_base_set(analysis, ci->name, &base);
			rz_analysis_class_base_fini(&base);
		}
		register_iokit_vtable(&context, obj, ranges_ptr, ci->name, ci->vtable_addr, ci->get_metaclass_addr);

		if (ci->metaclass_vtable) {
			char *mc_name = rz_str_newf("%s::MetaClass", ci->name);
			if (mc_name) {
				rz_analysis_class_create(analysis, mc_name);
				if (!rz_analysis_class_exists(analysis, "OSMetaClass")) {
					rz_analysis_class_create(analysis, "OSMetaClass");
				}
				RzAnalysisBaseClass mc_base = {
					.id = NULL,
					.offset = 0,
					.class_name = rz_str_dup("OSMetaClass"),
				};
				rz_analysis_class_base_set(analysis, mc_name, &mc_base);
				rz_analysis_class_base_fini(&mc_base);
				register_iokit_vtable(&context, obj, ranges_ptr, mc_name, ci->metaclass_vtable, 0);
				free(mc_name);
			}
		}
	}

	iokit_section_ranges_fini(&ranges);
	rz_set_u_free(ctor_targets);
	rz_list_free(infos);
	ht_up_free(by_gmc);
	rz_set_u_free(visited);
	return true;
}
