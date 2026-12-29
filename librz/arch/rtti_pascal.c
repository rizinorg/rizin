// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

// FreePascal TVmt fixed header slots (in pointer-sized words from VMT start).
// See FPC rtl/inc/objpash.inc (TVmt) and compiler/ncgvmt.pas.
typedef enum {
	FPC_VMT_INSTANCE_SIZE = 0,
	FPC_VMT_INSTANCE_SIZE2 = 1,
	FPC_VMT_PARENT = 2,
	FPC_VMT_CLASS_NAME = 3,
	FPC_VMT_DYNAMIC_TABLE = 4,
	FPC_VMT_METHOD_TABLE = 5,
	FPC_VMT_FIELD_TABLE = 6,
	FPC_VMT_TYPE_INFO = 7,
	FPC_VMT_INIT_TABLE = 8,
	FPC_VMT_AUTO_TABLE = 9,
	FPC_VMT_INTF_TABLE = 10,
	FPC_VMT_MSG_STR_PTR = 11,
	FPC_VMT_METHOD_START = 12,
} FpcVmtField;

// FreePascal TInterfaceEntryType (rtl/inc/objpash.inc).
typedef enum {
	FPC_INTF_STANDARD = 0,
	FPC_INTF_FIELD_VALUE = 1,
	FPC_INTF_VIRTUAL_METHOD_RESULT = 2,
	FPC_INTF_STATIC_METHOD_RESULT = 3,
	FPC_INTF_FIELD_VALUE_CLASS = 4,
	FPC_INTF_VIRTUAL_METHOD_CLASS = 5,
	FPC_INTF_STATIC_METHOD_CLASS = 6,
} FpcIntfEntryType;

#define FPC_MAX_INSTANCE_SIZE 0x100000
#define FPC_MAX_VMETHODS      2048
#define FPC_MAX_PUB_METHODS   1024
#define FPC_MAX_INTERFACES    256
#define FPC_MAX_INTF_SLOTS    256
#define FPC_MAX_NAME_LEN      128
#define FPC_SCAN_CHUNK_SIZE   (64 * 1024)

static const char *const fpc_tobject_slots[] = {
	"Destroy",
	"NewInstance",
	"FreeInstance",
	"SafeCallException",
	"DefaultHandler",
	"AfterConstruction",
	"BeforeDestruction",
	"DefaultHandlerStr",
	"Dispatch",
	"DispatchStr",
	"Equals",
	"GetHashCode",
	"ToString",
};

typedef struct fpc_vmt_info_t {
	ut64 addr;
	ut64 instance_size;
	ut64 parent_raw;
	ut64 method_table_addr;
	ut64 intf_table_addr;
	ut64 vmethod_count;
	char *name;
} FpcVmtInfo;

static void fpc_vmt_info_free(void *ptr) {
	if (!ptr) {
		return;
	}
	FpcVmtInfo *info = ptr;
	free(info->name);
	free(info);
}

typedef struct fpc_addr_range_t {
	ut64 from;
	ut64 to;
} FpcAddrRange;

typedef struct fpc_section_ranges_t {
	FpcAddrRange *read;
	size_t read_len;
	FpcAddrRange *exec;
	size_t exec_len;
} FpcSectionRanges;

typedef struct fpc_scan_chunk_t {
	ut8 *buf;
	size_t cap;
	ut64 base;
	size_t len;
} FpcScanChunk;

static int fpc_range_cmp(const void *a, const void *b) {
	const FpcAddrRange *ra = a;
	const FpcAddrRange *rb = b;
	if (ra->from != rb->from) {
		return ra->from < rb->from ? -1 : 1;
	}
	if (ra->to != rb->to) {
		return ra->to < rb->to ? -1 : 1;
	}
	return 0;
}

static size_t fpc_ranges_sort_and_merge(FpcAddrRange *arr, size_t len) {
	if (len <= 1) {
		return len;
	}
	qsort(arr, len, sizeof(*arr), fpc_range_cmp);
	size_t out = 0;
	for (size_t i = 1; i < len; i++) {
		// Merge only strictly overlapping ranges so adjacent distinct sections keep separate bounds
		if (arr[i].from < arr[out].to) {
			if (arr[i].to > arr[out].to) {
				arr[out].to = arr[i].to;
			}
		} else {
			arr[++out] = arr[i];
		}
	}
	return out + 1;
}

static bool fpc_ranges_contains(const FpcAddrRange *arr, size_t len, ut64 addr) {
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

static bool fpc_ranges_contains_range(const FpcAddrRange *arr, size_t len, ut64 addr, ut64 size) {
	size_t lo = 0;
	size_t hi = len;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (addr < arr[mid].from) {
			hi = mid;
		} else if (addr >= arr[mid].to) {
			lo = mid + 1;
		} else {
			return size <= arr[mid].to - addr;
		}
	}
	return false;
}

static void fpc_section_ranges_fini(FpcSectionRanges *ranges) {
	if (!ranges) {
		return;
	}
	RZ_FREE(ranges->read);
	RZ_FREE(ranges->exec);
	ranges->read_len = 0;
	ranges->exec_len = 0;
}

static bool fpc_section_ranges_init(FpcSectionRanges *ranges, RzBinObject *obj, const RzPVector /*<RzBinSection *>*/ *sections) {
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
		ranges->read = RZ_NEWS(FpcAddrRange, n_read);
		if (!ranges->read) {
			return false;
		}
	}
	if (n_exec) {
		ranges->exec = RZ_NEWS(FpcAddrRange, n_exec);
		if (!ranges->exec) {
			fpc_section_ranges_fini(ranges);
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
			ranges->read[ranges->read_len++] = (FpcAddrRange){ .from = from, .to = to };
		}
		if (sec->perm & RZ_PERM_X) {
			ranges->exec[ranges->exec_len++] = (FpcAddrRange){ .from = from, .to = to };
		}
	}
	ranges->read_len = fpc_ranges_sort_and_merge(ranges->read, ranges->read_len);
	ranges->exec_len = fpc_ranges_sort_and_merge(ranges->exec, ranges->exec_len);
	return true;
}

static bool addr_has_perm(RzAnalysis *analysis, ut64 addr, int perm) {
	RzBinSection *section = analysis->binb.get_vsect_at(analysis->binb.bin, addr);
	return section && (section->perm & perm) == perm;
}

static bool fpc_addr_has_perm(const FpcSectionRanges *ranges, RzAnalysis *analysis, ut64 addr, int perm) {
	if (!ranges) {
		return addr_has_perm(analysis, addr, perm);
	}
	if (perm == RZ_PERM_X) {
		return fpc_ranges_contains(ranges->exec, ranges->exec_len, addr);
	}
	if (perm == RZ_PERM_R) {
		return fpc_ranges_contains(ranges->read, ranges->read_len, addr);
	}
	return addr_has_perm(analysis, addr, perm);
}

static bool range_is_readable(RzAnalysis *analysis, const FpcSectionRanges *ranges, ut64 addr, ut64 count, ut64 element_size) {
	if (!count || !element_size || count > UT64_MAX / element_size) {
		return false;
	}
	ut64 size = count * element_size;
	if (UT64_ADD_OVFCHK(addr, size)) {
		return false;
	}
	if (ranges) {
		return fpc_ranges_contains_range(ranges->read, ranges->read_len, addr, size);
	}
	RzBinSection *section = analysis->binb.get_vsect_at(analysis->binb.bin, addr);
	if (!section || !(section->perm & RZ_PERM_R)) {
		return false;
	}
	ut64 start = rz_bin_object_addr_with_base(rz_bin_cur_object(analysis->binb.bin), section->vaddr);
	if (start > addr) {
		return false;
	}
	ut64 offset = addr - start;
	return offset <= section->vsize && size <= section->vsize - offset;
}

static bool fpc_use_chunk_io(const RVTableContext *context) {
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

static inline ut64 fpc_read_word_buf(const ut8 *buf, ut8 word_size, bool big_endian) {
	return word_size == 8 ? rz_read_ble64(buf, big_endian) : rz_read_ble32(buf, big_endian);
}

static bool fpc_chunk_read_word(RVTableContext *context, const FpcScanChunk *chunk, ut64 addr, RZ_OUT ut64 *value) {
	const ut8 ws = context->word_size;
	if (chunk && chunk->buf && chunk->len >= ws &&
		addr >= chunk->base && addr - chunk->base <= chunk->len - ws) {
		*value = fpc_read_word_buf(chunk->buf + (size_t)(addr - chunk->base), ws, context->analysis->big_endian);
		return true;
	}
	return context->read_addr(context->analysis, addr, value);
}

static bool read_word_chunked(RVTableContext *context, const FpcScanChunk *chunk, ut64 base, ut64 index, RZ_OUT ut64 *value) {
	if (index > UT64_MAX / context->word_size) {
		return false;
	}
	ut64 offset = index * context->word_size;
	if (UT64_ADD_OVFCHK(base, offset)) {
		return false;
	}
	return fpc_chunk_read_word(context, chunk, base + offset, value);
}

static bool read_word(RVTableContext *context, ut64 base, ut64 index, RZ_OUT ut64 *value) {
	return read_word_chunked(context, NULL, base, index, value);
}

static bool read_u32(RzAnalysis *analysis, ut64 addr, RZ_OUT ut32 *value) {
	ut8 bytes[4];
	if (!analysis->iob.read_at(analysis->iob.io, addr, bytes, sizeof(bytes))) {
		return false;
	}
	*value = rz_read_ble32(bytes, analysis->big_endian);
	return true;
}

static bool is_valid_ident_char(ut8 ch, bool first) {
	if (IS_ALPHA(ch) || ch == '_') {
		return true;
	}
	return !first && (IS_DIGIT(ch) || ch == '.' || ch == '$');
}

static RZ_OWN char *read_short_string(RzAnalysis *analysis, const FpcSectionRanges *ranges, ut64 addr, bool strict_ident) {
	if (!addr || !range_is_readable(analysis, ranges, addr, 2, 1)) {
		return NULL;
	}
	ut8 len = 0;
	if (!analysis->iob.read_at(analysis->iob.io, addr, &len, 1) || !len || len > FPC_MAX_NAME_LEN) {
		return NULL;
	}
	if (!range_is_readable(analysis, ranges, addr + 1, len, 1)) {
		return NULL;
	}
	char *name = RZ_NEWS(char, (size_t)len + 1);
	if (!name) {
		return NULL;
	}
	if (!analysis->iob.read_at(analysis->iob.io, addr + 1, (ut8 *)name, len)) {
		free(name);
		return NULL;
	}
	for (size_t i = 0; i < len; i++) {
		ut8 ch = (ut8)name[i];
		if (strict_ident) {
			if (!is_valid_ident_char(ch, i == 0)) {
				free(name);
				return NULL;
			}
		} else if (ch < 0x20 || ch >= 0x7f) {
			free(name);
			return NULL;
		}
	}
	name[len] = '\0';
	return name;
}

static RZ_OWN char *read_guid_name(RzAnalysis *analysis, const FpcSectionRanges *ranges, ut64 guid_addr) {
	if (!guid_addr || !range_is_readable(analysis, ranges, guid_addr, 16, 1)) {
		return NULL;
	}
	ut8 b[16];
	if (!analysis->iob.read_at(analysis->iob.io, guid_addr, b, sizeof(b))) {
		return NULL;
	}
	ut32 d1 = rz_read_ble32(b, analysis->big_endian);
	ut16 d2 = rz_read_ble16(b + 4, analysis->big_endian);
	ut16 d3 = rz_read_ble16(b + 6, analysis->big_endian);
	char guid[40];
	snprintf(guid, sizeof(guid), "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
	if (!rz_str_casecmp(guid, "00000000-0000-0000-c000-000000000046")) {
		return rz_str_dup("IUnknown");
	}
	if (!rz_str_casecmp(guid, "00020400-0000-0000-c000-000000000046")) {
		return rz_str_dup("IDispatch");
	}
	return rz_str_newf("Interface_%08x_%04x_%04x", d1, d2, d3);
}

static RZ_OWN char *format_intf_short_string(RZ_OWN char *s) {
	if (!s) {
		return NULL;
	}
	if (!rz_str_casecmp(s, "{00000000-0000-0000-C000-000000000046}")) {
		free(s);
		return rz_str_dup("IUnknown");
	}
	if (!rz_str_casecmp(s, "{00020400-0000-0000-C000-000000000046}")) {
		free(s);
		return rz_str_dup("IDispatch");
	}
	for (char *p = s; *p; p++) {
		if (!IS_ALPHANUM((ut8)*p) && *p != '_' && *p != '.') {
			*p = '_';
		}
	}
	return s;
}

static RZ_OWN char *resolve_intf_name(RVTableContext *context, const FpcSectionRanges *ranges, ut64 iid_ref, ut64 iid_str_ref, ut64 entry_addr) {
	if (iid_str_ref && range_is_readable(context->analysis, ranges, iid_str_ref, 1, context->word_size)) {
		// FPC 3.2+ indirect PPShortString
		ut64 str_ptr = 0;
		if (context->read_addr(context->analysis, iid_str_ref, &str_ptr) && str_ptr) {
			char *s = format_intf_short_string(read_short_string(context->analysis, ranges, str_ptr, false));
			if (s) {
				return s;
			}
		}
		// FPC 3.0 direct PShortString
		char *direct = format_intf_short_string(read_short_string(context->analysis, ranges, iid_str_ref, false));
		if (direct) {
			return direct;
		}
	}
	if (iid_ref && range_is_readable(context->analysis, ranges, iid_ref, 1, context->word_size)) {
		// FPC 3.2+ indirect PPGuid
		ut64 guid_ptr = 0;
		if (context->read_addr(context->analysis, iid_ref, &guid_ptr) && guid_ptr &&
			range_is_readable(context->analysis, ranges, guid_ptr, 16, 1)) {
			char *gname = read_guid_name(context->analysis, ranges, guid_ptr);
			if (gname) {
				return gname;
			}
		}
		// FPC 3.0 direct PGuid
		char *direct = read_guid_name(context->analysis, ranges, iid_ref);
		if (direct) {
			return direct;
		}
	}
	return rz_str_newf("Interface_0x%" PFMT64x, entry_addr);
}

static ut64 count_vmethods(RVTableContext *context, const FpcSectionRanges *ranges, const FpcScanChunk *chunk, ut64 vmethod_start) {
	ut64 count = 0;
	while (count < FPC_MAX_VMETHODS) {
		if (!range_is_readable(context->analysis, ranges, vmethod_start, count + 1, context->word_size)) {
			break;
		}
		ut64 target = 0;
		if (!read_word_chunked(context, chunk, vmethod_start, count, &target) || !target) {
			break;
		}
		if (!fpc_addr_has_perm(ranges, context->analysis, target, RZ_PERM_X)) {
			break;
		}
		count++;
	}
	return count;
}

static bool optional_ptr_valid(RzAnalysis *analysis, const FpcSectionRanges *ranges, ut64 ptr) {
	return !ptr || fpc_addr_has_perm(ranges, analysis, ptr, RZ_PERM_R);
}

static RZ_OWN FpcVmtInfo *fpc_vmt_parse(RVTableContext *context, const FpcSectionRanges *ranges, const FpcScanChunk *chunk, ut64 addr) {
	if (!range_is_readable(context->analysis, ranges, addr, FPC_VMT_METHOD_START + 1, context->word_size)) {
		return NULL;
	}
	ut64 inst_sz = 0;
	ut64 neg_sz = 0;
	if (!read_word_chunked(context, chunk, addr, FPC_VMT_INSTANCE_SIZE, &inst_sz) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_INSTANCE_SIZE2, &neg_sz)) {
		return NULL;
	}
	if (inst_sz < context->word_size || inst_sz > FPC_MAX_INSTANCE_SIZE) {
		return NULL;
	}
	ut64 word_mask = context->word_size == 4 ? 0xffffffffULL : UT64_MAX;
	if (((inst_sz + neg_sz) & word_mask) != 0) {
		return NULL;
	}

	ut64 parent_raw = 0;
	ut64 name_ptr = 0;
	ut64 dyn_tbl = 0;
	ut64 method_tbl = 0;
	ut64 field_tbl = 0;
	ut64 type_info = 0;
	ut64 init_tbl = 0;
	ut64 auto_tbl = 0;
	ut64 intf_tbl = 0;
	ut64 msg_str = 0;
	if (!read_word_chunked(context, chunk, addr, FPC_VMT_PARENT, &parent_raw) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_CLASS_NAME, &name_ptr) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_DYNAMIC_TABLE, &dyn_tbl) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_METHOD_TABLE, &method_tbl) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_FIELD_TABLE, &field_tbl) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_TYPE_INFO, &type_info) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_INIT_TABLE, &init_tbl) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_AUTO_TABLE, &auto_tbl) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_INTF_TABLE, &intf_tbl) ||
		!read_word_chunked(context, chunk, addr, FPC_VMT_MSG_STR_PTR, &msg_str)) {
		return NULL;
	}

	if (!optional_ptr_valid(context->analysis, ranges, parent_raw) ||
		!optional_ptr_valid(context->analysis, ranges, dyn_tbl) ||
		!optional_ptr_valid(context->analysis, ranges, method_tbl) ||
		!optional_ptr_valid(context->analysis, ranges, field_tbl) ||
		!optional_ptr_valid(context->analysis, ranges, type_info) ||
		!optional_ptr_valid(context->analysis, ranges, init_tbl) ||
		!optional_ptr_valid(context->analysis, ranges, auto_tbl) ||
		!optional_ptr_valid(context->analysis, ranges, intf_tbl) ||
		!optional_ptr_valid(context->analysis, ranges, msg_str)) {
		return NULL;
	}

	char *name = read_short_string(context->analysis, ranges, name_ptr, true);
	if (!name) {
		return NULL;
	}

	ut64 vmethod_start = addr + FPC_VMT_METHOD_START * context->word_size;
	ut64 vmethod_count = count_vmethods(context, ranges, chunk, vmethod_start);
	if (!vmethod_count) {
		free(name);
		return NULL;
	}

	FpcVmtInfo *info = RZ_NEW0(FpcVmtInfo);
	if (!info) {
		free(name);
		return NULL;
	}
	info->addr = addr;
	info->instance_size = inst_sz;
	info->parent_raw = parent_raw;
	info->method_table_addr = method_tbl;
	info->intf_table_addr = intf_tbl;
	info->vmethod_count = vmethod_count;
	info->name = name;
	return info;
}

static RZ_OWN char *resolve_method_name(RzAnalysis *analysis, ut64 addr, const char *fallback) {
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, addr);
	if (fcn && RZ_STR_ISNOTEMPTY(fcn->name)) {
		return rz_str_dup(fcn->name);
	}
	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	if (obj) {
		RzBinSymbol *sym = rz_bin_object_get_symbol_at(obj, addr, true);
		if (sym && RZ_STR_ISNOTEMPTY(sym->dname)) {
			return rz_str_dup(sym->dname);
		}
		if (sym && RZ_STR_ISNOTEMPTY(sym->name)) {
			char *dem = analysis->binb.demangle(analysis->binb.bin, "pascal", sym->name);
			if (dem) {
				return dem;
			}
			return rz_str_dup(sym->name);
		}
	}
	return rz_str_dup(fallback);
}

static void add_class_method(RzAnalysis *analysis, const char *class_name, const char *mname, ut64 addr, st64 vtable_offset, RzAnalysisMethodType mtype) {
	if (!addr || RZ_STR_ISEMPTY(mname)) {
		return;
	}
	if (rz_analysis_class_method_exists_by_addr(analysis, class_name, addr)) {
		return;
	}
	char *real_name = rz_str_dup(mname);
	char *name = rz_str_dup(mname);
	if (!real_name || !name) {
		free(real_name);
		free(name);
		return;
	}
	real_name = rz_str_replace(real_name, ",", "#_#", 1);
	if (!real_name) {
		free(name);
		return;
	}
	RzAnalysisMethod method = {
		.name = name,
		.real_name = real_name,
		.addr = addr,
		.vtable_offset = vtable_offset,
		.method_type = mtype,
	};
	rz_analysis_class_method_set(analysis, class_name, &method);
	rz_analysis_class_method_fini(&method);
}

static void apply_published_methods(RVTableContext *context, const FpcSectionRanges *ranges, const FpcVmtInfo *info) {
	if (!info->method_table_addr || !range_is_readable(context->analysis, ranges, info->method_table_addr, 4, 1)) {
		return;
	}
	ut32 count = 0;
	if (!read_u32(context->analysis, info->method_table_addr, &count) || !count || count > FPC_MAX_PUB_METHODS) {
		return;
	}
	// TMethodNameTable: ut32 count + count * {PShortString name; CodePointer addr}
	ut64 entry_size = 2 * context->word_size;
	ut64 entries_base = info->method_table_addr + 4;
	if (!range_is_readable(context->analysis, ranges, entries_base, count, entry_size)) {
		return;
	}
	for (ut32 i = 0; i < count; i++) {
		ut64 entry_addr = entries_base + (ut64)i * entry_size;
		ut64 name_ptr = 0;
		ut64 code_addr = 0;
		if (!context->read_addr(context->analysis, entry_addr, &name_ptr) ||
			!context->read_addr(context->analysis, entry_addr + context->word_size, &code_addr)) {
			break;
		}
		if (!code_addr || !fpc_addr_has_perm(ranges, context->analysis, code_addr, RZ_PERM_X)) {
			continue;
		}
		char *mname = read_short_string(context->analysis, ranges, name_ptr, true);
		if (!mname) {
			continue;
		}
		add_class_method(context->analysis, info->name, mname, code_addr, -1, RZ_ANALYSIS_CLASS_METHOD_DEFAULT);
		free(mname);
	}
}

static void apply_interface_table(RVTableContext *context, const FpcSectionRanges *ranges, const FpcVmtInfo *info) {
	if (!info->intf_table_addr || !range_is_readable(context->analysis, ranges, info->intf_table_addr, 1, context->word_size)) {
		return;
	}
	ut64 entry_count = 0;
	if (!context->read_addr(context->analysis, info->intf_table_addr, &entry_count) ||
		!entry_count || entry_count > FPC_MAX_INTERFACES) {
		return;
	}
	// TInterfaceEntry: 5 pointer-sized words {IIDRef, VTable, IOffset/IGetter, IIDStrRef, IType}
	ut64 entry_size = 5 * context->word_size;
	ut64 entries_base = info->intf_table_addr + context->word_size;
	if (!range_is_readable(context->analysis, ranges, entries_base, entry_count, entry_size)) {
		return;
	}

	// Collect etStandard vtable addresses so adjacent thunk tables without a null separator stay split
	RzSetU *intf_vtables = rz_set_u_new();
	if (!intf_vtables) {
		return;
	}
	for (ut64 i = 0; i < entry_count; i++) {
		ut64 eaddr = entries_base + i * entry_size;
		ut64 vtbl = 0;
		ut32 itype = 0;
		if (read_word(context, eaddr, 1, &vtbl) && vtbl &&
			read_u32(context->analysis, eaddr + 4 * context->word_size, &itype) &&
			itype == FPC_INTF_STANDARD) {
			rz_set_u_add(intf_vtables, vtbl);
		}
	}

	static const char *const com_slots[] = { "QueryInterface", "_AddRef", "_Release" };

	for (ut64 i = 0; i < entry_count; i++) {
		ut64 eaddr = entries_base + i * entry_size;
		ut64 iid_ref = 0;
		ut64 intf_vtable = 0;
		ut64 ioffset_or_getter = 0;
		ut64 iid_str_ref = 0;
		ut32 itype = 0;
		if (!read_word(context, eaddr, 0, &iid_ref) ||
			!read_word(context, eaddr, 1, &intf_vtable) ||
			!read_word(context, eaddr, 2, &ioffset_or_getter) ||
			!read_word(context, eaddr, 3, &iid_str_ref) ||
			!read_u32(context->analysis, eaddr + 4 * context->word_size, &itype)) {
			break;
		}
		if (itype > FPC_INTF_STATIC_METHOD_CLASS) {
			continue;
		}

		char *iface_name = resolve_intf_name(context, ranges, iid_ref, iid_str_ref, eaddr);
		if (!iface_name) {
			continue;
		}

		ut64 base_offset = 0;
		if ((itype == FPC_INTF_STANDARD || itype == FPC_INTF_FIELD_VALUE || itype == FPC_INTF_FIELD_VALUE_CLASS) &&
			ioffset_or_getter < FPC_MAX_INSTANCE_SIZE) {
			base_offset = ioffset_or_getter;
		}
		if (strcmp(iface_name, info->name) != 0) {
			if (!rz_analysis_class_exists(context->analysis, iface_name)) {
				rz_analysis_class_create(context->analysis, iface_name);
			}
			RzAnalysisBaseClass base = {
				.id = NULL,
				.offset = base_offset,
				.class_name = rz_str_dup(iface_name),
			};
			rz_analysis_class_base_set(context->analysis, info->name, &base);
			rz_analysis_class_base_fini(&base);
		}

		if (itype == FPC_INTF_STANDARD && intf_vtable &&
			fpc_addr_has_perm(ranges, context->analysis, intf_vtable, RZ_PERM_R) &&
			!fpc_addr_has_perm(ranges, context->analysis, intf_vtable, RZ_PERM_X)) {
			ut64 slot_count = 0;
			while (slot_count < FPC_MAX_INTF_SLOTS) {
				if (!range_is_readable(context->analysis, ranges, intf_vtable, slot_count + 1, context->word_size)) {
					break;
				}
				ut64 slot_addr = intf_vtable + slot_count * context->word_size;
				if (slot_addr == info->intf_table_addr ||
					(slot_count > 0 && rz_set_u_contains(intf_vtables, slot_addr))) {
					break;
				}
				ut64 fn_addr = 0;
				if (!context->read_addr(context->analysis, slot_addr, &fn_addr) ||
					!fn_addr || !fpc_addr_has_perm(ranges, context->analysis, fn_addr, RZ_PERM_X)) {
					break;
				}
				slot_count++;
			}
			if (slot_count > 0) {
				RzAnalysisVTable vt = {
					.id = NULL,
					.offset = base_offset,
					.addr = intf_vtable,
					.size = slot_count * context->word_size,
				};
				rz_analysis_class_vtable_set(context->analysis, info->name, &vt);
				rz_analysis_class_vtable_fini(&vt);

				for (ut64 s = 0; s < slot_count; s++) {
					ut64 fn_addr = 0;
					if (!read_word(context, intf_vtable, s, &fn_addr)) {
						break;
					}
					char *fallback = (iid_ref && s < RZ_ARRAY_SIZE(com_slots))
						? rz_str_newf("%s_%s", iface_name, com_slots[s])
						: rz_str_newf("%s_slot_0x%" PFMT64x, iface_name, s * context->word_size);
					char *mname = resolve_method_name(context->analysis, fn_addr, fallback ? fallback : "intf_method");
					add_class_method(context->analysis, info->name, mname, fn_addr, (st64)(s * context->word_size), RZ_ANALYSIS_CLASS_METHOD_VIRTUAL);
					free(mname);
					free(fallback);
				}
			}
		} else if (itype == FPC_INTF_STATIC_METHOD_RESULT || itype == FPC_INTF_STATIC_METHOD_CLASS) {
			if (ioffset_or_getter && fpc_addr_has_perm(ranges, context->analysis, ioffset_or_getter, RZ_PERM_X)) {
				char *fallback = rz_str_newf("%s_delegate_getter", iface_name);
				char *mname = resolve_method_name(context->analysis, ioffset_or_getter, fallback ? fallback : "delegate_getter");
				add_class_method(context->analysis, info->name, mname, ioffset_or_getter, -1, RZ_ANALYSIS_CLASS_METHOD_DEFAULT);
				free(mname);
				free(fallback);
			}
		} else if (itype == FPC_INTF_VIRTUAL_METHOD_RESULT || itype == FPC_INTF_VIRTUAL_METHOD_CLASS) {
			ut64 vmt_hdr_size = FPC_VMT_METHOD_START * context->word_size;
			ut64 vmt_end_off = (FPC_VMT_METHOD_START + info->vmethod_count) * context->word_size;
			ut64 fn_addr = 0;
			if (ioffset_or_getter >= vmt_hdr_size &&
				ioffset_or_getter < vmt_end_off &&
				(ioffset_or_getter % context->word_size) == 0 &&
				!UT64_ADD_OVFCHK(info->addr, ioffset_or_getter) &&
				context->read_addr(context->analysis, info->addr + ioffset_or_getter, &fn_addr) &&
				fpc_addr_has_perm(ranges, context->analysis, fn_addr, RZ_PERM_X)) {
				st64 vtable_offset = (st64)(ioffset_or_getter - vmt_hdr_size);
				char *fallback = rz_str_newf("%s_delegate_getter", iface_name);
				char *mname = resolve_method_name(context->analysis, fn_addr, fallback ? fallback : "delegate_getter");
				// Register on the interface class as well so the virtual getter is visible even when already in the primary VMT
				add_class_method(context->analysis, iface_name, mname, fn_addr, vtable_offset, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL);
				add_class_method(context->analysis, info->name, mname, fn_addr, vtable_offset, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL);
				free(mname);
				free(fallback);
			}
		}
		free(iface_name);
	}
	rz_set_u_free(intf_vtables);
}

static FpcVmtInfo *resolve_parent(RVTableContext *context, HtUP *by_addr, const FpcVmtInfo *info) {
	if (!info->parent_raw) {
		return NULL;
	}
	// FPC 2.x direct PVmt
	FpcVmtInfo *parent = ht_up_find(by_addr, info->parent_raw, NULL);
	if (parent) {
		return parent;
	}
	// FPC 3.x indirect PPVmt (pointer to pointer to parent TVmt)
	ut64 deref = 0;
	if (context->read_addr(context->analysis, info->parent_raw, &deref) && deref) {
		return ht_up_find(by_addr, deref, NULL);
	}
	return NULL;
}

/**
 * \brief Recover FreePascal classes, inheritance, virtual/published methods,
 *        and interface tables (including interface delegation) from TVmt structures.
 */
RZ_API void rz_analysis_rtti_pascal(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_if_fail(analysis);
	RVTableContext context;
	if (!rz_analysis_vtable_begin(analysis, &context)) {
		return;
	}
	if (context.word_size != 4 && context.word_size != 8) {
		return;
	}
	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	if (!obj) {
		return;
	}
	const RzPVector *sections = analysis->binb.get_sections(obj);
	if (!sections) {
		return;
	}

	RzList *infos = rz_list_newf(fpc_vmt_info_free);
	HtUP *by_addr = ht_up_new(NULL, NULL);
	if (!infos || !by_addr) {
		rz_list_free(infos);
		ht_up_free(by_addr);
		return;
	}

	const ut8 ws = context.word_size;
	const bool be = analysis->big_endian;
	const ut64 word_mask = ws == 4 ? 0xffffffffULL : UT64_MAX;
	const ut64 min_vmt_bytes = (FPC_VMT_METHOD_START + 1) * ws;
	FpcSectionRanges ranges = { 0 };
	const FpcSectionRanges *ranges_ptr = fpc_section_ranges_init(&ranges, obj, sections) ? &ranges : NULL;
	FpcScanChunk chunk = { 0 };
	if (fpc_use_chunk_io(&context)) {
		chunk.buf = RZ_NEWS0(ut8, FPC_SCAN_CHUNK_SIZE);
		if (chunk.buf) {
			chunk.cap = FPC_SCAN_CHUNK_SIZE;
		}
	}

	rz_interrupt_break_push(analysis->intr, NULL, NULL);
	void **siter;
	rz_pvector_foreach (sections, siter) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzBinSection *section = *siter;
		if (!section || section->is_segment || !(section->perm & RZ_PERM_R) || (section->perm & RZ_PERM_X)) {
			continue;
		}
		ut64 scan_size = RZ_MIN(section->size, section->vsize);
		if (scan_size < min_vmt_bytes) {
			continue;
		}
		if (scan_size > ST32_MAX) {
			scan_size = ST32_MAX;
		}
		ut64 start = rz_bin_object_addr_with_base(obj, section->vaddr);
		if (UT64_ADD_OVFCHK(start, scan_size)) {
			continue;
		}
		ut64 end = start + scan_size;
		ut64 max_off = scan_size - min_vmt_bytes;
		ut64 next_refill = start;
		chunk.base = start;
		chunk.len = 0;
		for (ut64 off = 0; off <= max_off; off += ws) {
			ut64 cur = start + off;
			if (chunk.buf && cur >= next_refill) {
				if (rz_interrupt_is_breaked(analysis->intr)) {
					break;
				}
				size_t to_read = (size_t)RZ_MIN((ut64)chunk.cap, end - cur);
				int nr = analysis->iob.nread_at(analysis->iob.io, cur, chunk.buf, to_read);
				if (nr > 0) {
					chunk.base = cur;
					chunk.len = (size_t)nr;
					if ((size_t)nr == to_read && (ut64)nr < end - cur && (ut64)nr > min_vmt_bytes) {
						next_refill = cur + ((ut64)nr - min_vmt_bytes);
					} else {
						next_refill = cur + (ut64)nr;
					}
				} else {
					chunk.base = cur;
					chunk.len = 0;
					if (!analysis->iob.is_valid_offset(analysis->iob.io, cur, 0)) {
						break;
					}
					next_refill = (ws <= end - cur) ? cur + ws : end;
				}
			} else if (!chunk.buf) {
				if (rz_interrupt_is_breaked(analysis->intr)) {
					break;
				}
				if (!analysis->iob.is_valid_offset(analysis->iob.io, cur, 0)) {
					break;
				}
			}
			if (chunk.buf && chunk.len >= min_vmt_bytes &&
				cur >= chunk.base && cur - chunk.base <= chunk.len - min_vmt_bytes) {
				const ut8 *p = chunk.buf + (size_t)(cur - chunk.base);
				ut64 inst_sz = fpc_read_word_buf(p, ws, be);
				if (inst_sz < ws || inst_sz > FPC_MAX_INSTANCE_SIZE) {
					continue;
				}
				ut64 neg_sz = fpc_read_word_buf(p + ws, ws, be);
				if (((inst_sz + neg_sz) & word_mask) != 0) {
					continue;
				}
				ut64 name_ptr = fpc_read_word_buf(p + FPC_VMT_CLASS_NAME * ws, ws, be);
				if (!name_ptr || !fpc_addr_has_perm(ranges_ptr, analysis, name_ptr, RZ_PERM_R)) {
					continue;
				}
				ut64 first_vmethod = fpc_read_word_buf(p + FPC_VMT_METHOD_START * ws, ws, be);
				if (!first_vmethod || !fpc_addr_has_perm(ranges_ptr, analysis, first_vmethod, RZ_PERM_X)) {
					continue;
				}
			}
			if (ht_up_find(by_addr, cur, NULL)) {
				continue;
			}
			FpcVmtInfo *info = fpc_vmt_parse(&context, ranges_ptr, &chunk, cur);
			if (!info) {
				continue;
			}
			if (!rz_list_append(infos, info)) {
				fpc_vmt_info_free(info);
				continue;
			}
			if (!ht_up_insert(by_addr, cur, info)) {
				rz_list_delete_val(infos, info);
				continue;
			}
			// Advance past this TVmt header + virtual slots
			ut64 skip = (FPC_VMT_METHOD_START + info->vmethod_count - 1) * ws;
			if (skip > max_off - off) {
				break;
			}
			off += skip;
		}
	}
	rz_interrupt_break_pop(analysis->intr);
	free(chunk.buf);

	RzListIter *it;
	FpcVmtInfo *info;
	rz_list_foreach (infos, it, info) {
		rz_analysis_class_create(analysis, info->name);
	}

	rz_list_foreach (infos, it, info) {
		FpcVmtInfo *parent = resolve_parent(&context, by_addr, info);
		if (parent && strcmp(parent->name, info->name) != 0) {
			RzAnalysisBaseClass base = {
				.id = NULL,
				.offset = 0,
				.class_name = rz_str_dup(parent->name),
			};
			rz_analysis_class_base_set(analysis, info->name, &base);
			rz_analysis_class_base_fini(&base);
		}

		ut64 vtable_addr = info->addr + FPC_VMT_METHOD_START * context.word_size;
		RzAnalysisVTable vt = {
			.id = NULL,
			.offset = 0,
			.addr = vtable_addr,
			.size = info->vmethod_count * context.word_size,
		};
		rz_analysis_class_vtable_set(analysis, info->name, &vt);
		rz_analysis_class_vtable_fini(&vt);

		for (ut64 slot = 0; slot < info->vmethod_count; slot++) {
			ut64 fn_addr = 0;
			if (!read_word(&context, vtable_addr, slot, &fn_addr) || !fn_addr) {
				break;
			}
			char *fallback = slot < RZ_ARRAY_SIZE(fpc_tobject_slots)
				? rz_str_dup(fpc_tobject_slots[slot])
				: rz_str_newf("vmethod_0x%" PFMT64x, slot * context.word_size);
			char *mname = resolve_method_name(analysis, fn_addr, fallback ? fallback : "vmethod");
			RzAnalysisMethodType mtype = slot == 0 ? RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR : RZ_ANALYSIS_CLASS_METHOD_VIRTUAL;
			add_class_method(analysis, info->name, mname, fn_addr, (st64)(slot * context.word_size), mtype);
			free(mname);
			free(fallback);
		}

		apply_published_methods(&context, ranges_ptr, info);
		apply_interface_table(&context, ranges_ptr, info);
	}

	fpc_section_ranges_fini(&ranges);
	ht_up_free(by_addr);
	rz_list_free(infos);
}
