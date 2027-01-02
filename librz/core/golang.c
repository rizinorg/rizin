// SPDX-FileCopyrightText: 2022-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "core_private.h"

#define GO_MAX_STRING_SIZE             0x4000
#define GO_MAX_TABLE_SIZE              0x10000
#define GO_PCLNTAB_HDR_PREFIX_SIZE     8
#define GO_PCLNTAB_HDR_MIN_SIZE        16
#define GO_PCLNTAB_MAX_NFUNC           0x100000
#define GO_PCLNTAB_FULL_BUF_MAX        (1024 * 1024)
#define GO_PCLNTAB_WIN_CAP             (256 * 1024)
#define GO_PCLNTAB_NAME_MAX            256
#define GO_PCLNTAB_FLAG_MAX            280
#define GO_MODULEDATA_SCAN_CHUNK       0x10000
#define GO_MODULEDATA_PREFIX_WORDS     24
#define GO_MODULEDATA_WORD_FUNCNAMETAB 1
#define GO_MODULEDATA_WORD_FTAB        16
#define GO_MODULEDATA_WORD_FTAB_LEN    17
#define GO_MODULEDATA_WORD_TEXT        22

#define GO_1_2  (12)
#define GO_1_16 (116)
#define GO_1_18 (118)
#define GO_1_20 (120)

#define IS_GOPCLNTAB_1_2_LE(x)  (x[0] == 0xfb && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_2_BE(x)  (x[3] == 0xfb && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)
#define IS_GOPCLNTAB_1_16_LE(x) (x[0] == 0xfa && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_16_BE(x) (x[3] == 0xfa && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)
#define IS_GOPCLNTAB_1_18_LE(x) (x[0] == 0xf0 && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_18_BE(x) (x[3] == 0xf0 && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)
#define IS_GOPCLNTAB_1_20_LE(x) (x[0] == 0xf1 && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff)
#define IS_GOPCLNTAB_1_20_BE(x) (x[3] == 0xf1 && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff)

typedef struct go_pcln_window_t {
	ut8 *buf;
	ut64 base;
	ut64 size;
	ut32 cap;
} GoPclnWindow;

typedef struct go_pc_line_table_t {
	RzIO *io;
	GoPclnWindow full_win;
	GoPclnWindow ftab_win;
	GoPclnWindow fdata_win;
	GoPclnWindow name_win;
	ut64 file_vaddr;
	ut64 vaddr;
	ut64 size;
	ut16 version;
	bool big_endian;
	ut64 file_text_start;
	ut64 text_start;
	ut64 text_size;
	st64 baddr_shift;
	// quantum is the min instruction size for the program counter.
	// i386: 1, amd64: 1, wasm: 1, s390x: 2, arm: 4, arm64: 4, mips: 4, mips: 4, ppc: 4, riscv: 4
	ut32 quantum;
	ut32 ptrsize;
	ut32 nfunctab;
	ut32 nfiletab;
	ut64 functabsize;
	// data offsets
	ut64 funcnametab;
	ut64 cutab;
	ut64 filetab;
	ut64 pctab;
	ut64 funcdata;
	ut64 functab;
} GoPcLnTab;

typedef struct go_string_recover_t {
	RzCore *core;
	ut64 pc;
	ut8 *bytes;
	ut32 size;
	ut32 op_size;
	ut32 n_recovered;
	char *raw_buf;
	char *flag_buf;
	size_t buf_cap;
} GoStrRecover;

typedef struct go_string_info_t {
	ut64 addr;
	ut64 size;
	ut64 xref;
} GoStrInfo;

typedef struct go_asm_pattern_t {
	const ut8 *pattern;
	const ut8 *mask;
	ut32 size;
	bool xrefs;
} GoAsmPattern;

typedef bool (*GoDecodeCb)(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size);

typedef struct go_signature_t {
	const GoAsmPattern *pasm;
	GoDecodeCb decode;
} GoSignature;

typedef struct go_signature_table_t {
	const GoSignature *sigs;
	size_t n_sigs;
} GoSignatureTable;

#define GO_SIG_TABLE_ENTRY(s) { (s), RZ_ARRAY_SIZE(s) }

typedef ut32 (*GoStrRecoverCb)(GoStrRecover *ctx);

static ut32 go_func_tab_field_size(const GoPcLnTab *pclntab) {
	if (pclntab->version >= GO_1_18) {
		return sizeof(ut32);
	}
	return pclntab->ptrsize;
}

static void pclntab_fini(GoPcLnTab *pclntab) {
	RZ_FREE(pclntab->full_win.buf);
	RZ_FREE(pclntab->ftab_win.buf);
	RZ_FREE(pclntab->fdata_win.buf);
	RZ_FREE(pclntab->name_win.buf);
}

static bool pclntab_window_fill(const GoPcLnTab *pclntab, GoPclnWindow *win, ut64 addr, size_t min_len) {
	if (UT64_ADD_OVFCHK(pclntab->vaddr, pclntab->size)) {
		return false;
	}
	ut64 end = pclntab->vaddr + pclntab->size;
	if (addr < pclntab->vaddr || addr >= end || min_len > GO_PCLNTAB_WIN_CAP) {
		return false;
	}
	if (win->buf && addr >= win->base) {
		ut64 rel = addr - win->base;
		if (rel <= win->size && min_len <= win->size - rel) {
			return true;
		}
	}
	if (!win->buf) {
		win->cap = GO_PCLNTAB_WIN_CAP;
		win->buf = malloc(win->cap);
		if (!win->buf) {
			win->cap = 0;
			return false;
		}
	}
	ut64 avail = end - addr;
	ut32 to_read = (ut32)RZ_MIN((ut64)win->cap, avail);
	if (to_read < min_len) {
		return false;
	}
	int nread = rz_io_nread_at(pclntab->io, addr, win->buf, (int)to_read);
	if (nread < (int)min_len) {
		win->size = 0;
		return false;
	}
	win->base = addr;
	win->size = (ut64)nread;
	return true;
}

static bool pclntab_read_win(const GoPcLnTab *pclntab, RZ_NULLABLE GoPclnWindow *win, ut64 addr, ut8 *out, size_t len) {
	if (pclntab->full_win.buf && addr >= pclntab->full_win.base) {
		ut64 rel = addr - pclntab->full_win.base;
		if (rel <= pclntab->full_win.size && len <= pclntab->full_win.size - rel) {
			memcpy(out, pclntab->full_win.buf + rel, len);
			return true;
		}
	}
	if (win && pclntab_window_fill(pclntab, win, addr, len)) {
		memcpy(out, win->buf + (addr - win->base), len);
		return true;
	}
	if (len > INT_MAX) {
		return false;
	}
	return rz_io_nread_at(pclntab->io, addr, out, (int)len) == (int)len;
}

static bool pclntab_read_at(const GoPcLnTab *pclntab, ut64 addr, ut8 *out, size_t len) {
	return pclntab_read_win(pclntab, NULL, addr, out, len);
}

static void pclntab_read_cstr(GoPcLnTab *pclntab, ut64 addr, char *out, size_t out_size) {
	if (!out_size) {
		return;
	}
	memset(out, 0, out_size);
	const GoPclnWindow *src_win = NULL;
	if (pclntab->full_win.buf && addr >= pclntab->full_win.base &&
		addr - pclntab->full_win.base < pclntab->full_win.size) {
		src_win = &pclntab->full_win;
	} else if (pclntab_window_fill(pclntab, &pclntab->name_win, addr, 1)) {
		src_win = &pclntab->name_win;
	}
	if (src_win) {
		ut64 rel = addr - src_win->base;
		size_t avail = (size_t)RZ_MIN((ut64)(out_size - 1), src_win->size - rel);
		const ut8 *src = src_win->buf + rel;
		if (src_win == &pclntab->full_win || avail == out_size - 1 ||
			src_win->base + src_win->size >= pclntab->vaddr + pclntab->size ||
			memchr(src, 0, avail)) {
			memcpy(out, src, avail);
			return;
		}
		// Name crossed the tail of the sliding window: refill starting at addr.
		pclntab->name_win.size = 0;
		if (pclntab_window_fill(pclntab, &pclntab->name_win, addr, 1)) {
			avail = (size_t)RZ_MIN((ut64)(out_size - 1), pclntab->name_win.size);
			memcpy(out, pclntab->name_win.buf, avail);
			return;
		}
	}
	(void)rz_io_nread_at(pclntab->io, addr, (ut8 *)out, out_size - 1);
}

static ut64 go_uintptr_width(const GoPcLnTab *pclntab, const ut8 *bytes, ut32 width) {
	if (width == sizeof(ut32)) {
		return rz_read_ble32(bytes, pclntab->big_endian);
	}
	return rz_read_ble64(bytes, pclntab->big_endian);
}

static ut64 go_uintptr(const GoPcLnTab *pclntab, const ut8 *bytes) {
	return go_uintptr_width(pclntab, bytes, pclntab->ptrsize);
}

static ut64 go_offset(const GoPcLnTab *pclntab, ut32 n_word) {
	ut32 ptrsize = pclntab->ptrsize;
	if (ptrsize != sizeof(ut32) && ptrsize != sizeof(ut64)) {
		return UT64_MAX;
	}
	ut8 bytes[sizeof(ut64)] = { 0 };
	ut64 byte_off = (ut64)GO_PCLNTAB_HDR_PREFIX_SIZE + ((ut64)n_word * ptrsize);
	if (UT64_ADD_OVFCHK(pclntab->vaddr, byte_off)) {
		return UT64_MAX;
	}
	ut64 location = pclntab->vaddr + byte_off;
	if (!pclntab_read_at(pclntab, location, bytes, ptrsize)) {
		return UT64_MAX;
	}
	return go_uintptr_width(pclntab, bytes, ptrsize);
}

static ut64 go_data(const GoPcLnTab *pclntab, ut32 n_word) {
	ut64 offset = go_offset(pclntab, n_word);
	if (offset == UT64_MAX || UT64_ADD_OVFCHK(pclntab->vaddr, offset)) {
		return UT64_MAX;
	}
	return pclntab->vaddr + offset;
}

static const char *pclntab_version_str(const GoPcLnTab *pclntab) {
	switch (pclntab->version) {
	case GO_1_2:
		return "go 1.2";
	case GO_1_16:
		return "go 1.16-1.17";
	case GO_1_18:
		return "go 1.18-1.19";
	case GO_1_20:
		return "go 1.20+";
	default:
		return "go unknown";
	}
}

#define is_addr_outside(x) ((x) <= begin || (x) >= end)
static bool is_pclntab_valid(const GoPcLnTab *pclntab) {
	if (pclntab->size <= GO_PCLNTAB_HDR_PREFIX_SIZE ||
		UT64_ADD_OVFCHK(pclntab->vaddr, pclntab->size)) {
		return false;
	}
	if (!pclntab->nfunctab || pclntab->nfunctab > GO_PCLNTAB_MAX_NFUNC) {
		return false;
	}
	ut64 begin = pclntab->vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE;
	ut64 end = pclntab->vaddr + pclntab->size;

	if (pclntab->version > GO_1_2) {
		if (is_addr_outside(pclntab->funcnametab)) {
			return false;
		} else if (is_addr_outside(pclntab->cutab)) {
			return false;
		} else if (is_addr_outside(pclntab->pctab)) {
			return false;
		} else if (is_addr_outside(pclntab->funcdata)) {
			return false;
		}
	}

	if (pclntab->version >= GO_1_18 && !pclntab->text_start) {
		return false;
	}

	if (is_addr_outside(pclntab->filetab)) {
		return false;
	} else if (is_addr_outside(pclntab->functab)) {
		return false;
	} else if (pclntab->functabsize > (end - pclntab->functab)) {
		return false;
	}

	return true;
}
#undef is_addr_outside

/**
 * \brief Checks whether a Go runtime or stdlib symbol is known to never return.
 *
 * \param name Unfiltered Go symbol name from pclntab
 * \return true if the symbol terminates execution without returning to its caller
 */
static bool rz_golang_is_noreturn_symbol(const char *name) {
	if (name[0] != 'r' && name[0] != 'o' && name[0] != 's') {
		return false;
	}
	if (strstr(name, ".func") || strstr(name, ".deferwrap")) {
		return false;
	}
	if (!strncmp(name, "runtime.panic", 13)) {
		return strncmp(name + 13, "Check", 5) != 0;
	}
	if (!strncmp(name, "runtime.goPanic", 15)) {
		return true;
	}
	const char *noreturn_syms[] = {
		"runtime.gopanic",
		"runtime.throw",
		"runtime.fatalthrow",
		"runtime.fatal",
		"runtime.fatalpanic",
		"runtime.exit",
		"os.Exit",
		"syscall.Exit",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(noreturn_syms); i++) {
		size_t len = strlen(noreturn_syms[i]);
		if (!strncmp(name, noreturn_syms[i], len) &&
			(name[len] == '\0' || !strcmp(name + len, ".abi0") || !strcmp(name + len, ".abiinternal"))) {
			return true;
		}
	}
	return false;
}

static void add_new_func_symbol(RzCore *core, const char *name, ut64 io_vaddr, ut64 file_vaddr) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o || !bf->o->symbols) {
		return;
	}
	ut64 paddr = rz_io_v2p(core->io, io_vaddr);
	RzBinSymbol *symbol = rz_bin_symbol_new(name, paddr, file_vaddr);
	if (!symbol) {
		RZ_LOG_ERROR("Failed allocate new go symbol\n");
		return;
	}

	symbol->bind = RZ_BIN_BIND_GLOBAL_STR;
	symbol->type = RZ_BIN_TYPE_FUNC_STR;
	if (!rz_pvector_push(bf->o->symbols, symbol)) {
		RZ_LOG_ERROR("Failed append new go symbol to symbols list\n");
		rz_bin_symbol_free(symbol);
		return;
	}

	if (RZ_STR_EQ(name, "main.main")) {
		rz_flag_set(core->flags, "main", io_vaddr, 1);
	}
	if (rz_golang_is_noreturn_symbol(name)) {
		rz_analysis_noreturn_add(core->analysis, NULL, io_vaddr);
	}
}

static char *detect_go_package_from_name(const char *string) {
	/**
	 * Ignore names that starts with:
	 * - `main.` because is related to the main package.
	 * - `type..` because is just the definition of a function linked to a defined go `typedef`
	 */
	if (rz_str_startswith(string, "main.") ||
		rz_str_startswith(string, "type:") ||
		rz_str_startswith(string, "type..")) {
		return NULL;
	}

	// remove `vendor/` because is useless.
	if (rz_str_startswith(string, "vendor/")) {
		string += strlen("vendor/");
	}

	size_t length = strlen(string);
	const char *end = NULL;

	for (size_t i = 0; i < length; i++) {
		if (string[i] == '.' && !end) {
			end = string + i;
		} else if (string[i] == '.' && end) {
			break;
		} else if (string[i] == '/') {
			end = NULL;
		} else if (string[i] == '(') {
			if (!end) {
				end = string + i;
			}
			break;
		} else if (string[i] == ':') {
			if (!end) {
				end = string + i;
			}
			break;
		} else if (string[i] == '{') {
			if (!end) {
				end = string + i;
			}
			break;
		}
	}

	if (!end) {
		// a end was not found, so we fail.
		return NULL;
	}

	size_t new_len = end - string;
	char *libname = rz_str_ndup(string, new_len);
	if (!libname) {
		RZ_LOG_ERROR("Failed to duplicate libname\n");
		return NULL;
	}

	return libname;
}

static int compare_string(const char *s1, const char *s2, void *user) {
	return strcmp(s1, s2);
}

static void add_new_library_from_name(RzCore *core, const char *name, RZ_NULLABLE RzSetS *seen_libs) {
	char *libname = detect_go_package_from_name(name);
	if (!libname) {
		return;
	}

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o) {
		free(libname);
		return;
	}

	if (!bf->o->libs) {
		bf->o->libs = rz_pvector_new(free);
		if (!bf->o->libs) {
			free(libname);
			return;
		}
	}

	if (seen_libs) {
		if (rz_set_s_contains(seen_libs, libname)) {
			free(libname);
			return;
		}
	} else if (rz_pvector_find(bf->o->libs, libname, (RzPVectorComparator)compare_string, NULL)) {
		free(libname);
		return;
	}

	if (!rz_pvector_push(bf->o->libs, libname)) {
		RZ_LOG_ERROR("Failed append new go libname to libs list\n");
		free(libname);
		return;
	}
	if (seen_libs) {
		rz_set_s_add(seen_libs, libname);
	}
}

static RZ_OWN RzSetS *init_seen_libs_set(RzCore *core) {
	RzSetS *seen = rz_set_s_new(HT_STR_DUP);
	if (!seen) {
		return NULL;
	}
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (bf && bf->o && bf->o->libs) {
		void **it;
		rz_pvector_foreach (bf->o->libs, it) {
			if (*it) {
				rz_set_s_add(seen, (const char *)*it);
			}
		}
	}
	return seen;
}

static ut32 core_recover_golang_functab_entries(RzCore *core, GoPcLnTab *pclntab,
	ut64 entry_base, ut64 funcdata_base, ut64 name_base) {
	ut8 tmp8[sizeof(ut64)] = { 0 };
	char name[GO_PCLNTAB_NAME_MAX];
	char flag[GO_PCLNTAB_FLAG_MAX];
	ut32 num_syms = 0;
	ut32 field_size = go_func_tab_field_size(pclntab);
	if (field_size != sizeof(ut32) && field_size != sizeof(ut64)) {
		return 0;
	}
	ut64 entry_stride = (ut64)field_size * 2;
	RzSetS *seen_libs = init_seen_libs_set(core);

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	for (ut32 i = 0; i < pclntab->nfunctab; ++i) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ut64 ptr = (ut64)i * entry_stride;
		if (UT64_ADD_OVFCHK(pclntab->functab, ptr)) {
			break;
		}
		ut64 offset = pclntab->functab + ptr;

		// reads the value of the function pointer
		if (!pclntab_read_win(pclntab, &pclntab->ftab_win, offset, tmp8, field_size)) {
			RZ_LOG_ERROR("Failed to read go function address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut64 file_func_ptr = entry_base + go_uintptr_width(pclntab, tmp8, field_size);
		ut64 io_func_ptr = file_func_ptr + pclntab->baddr_shift;

		// reads the value of the function data offset
		if (!pclntab_read_win(pclntab, &pclntab->ftab_win, offset + field_size, tmp8, field_size)) {
			RZ_LOG_ERROR("Failed to read go function data address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut64 func_off = go_uintptr_width(pclntab, tmp8, field_size);

		if (UT64_ADD_OVFCHK(funcdata_base, func_off) ||
			UT64_ADD_OVFCHK(funcdata_base + func_off, field_size)) {
			RZ_LOG_ERROR("Invalid go function data offset at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut64 name_ptr = funcdata_base + func_off + field_size;
		// reads the location of the function name within funcnametab
		if (!pclntab_read_win(pclntab, &pclntab->fdata_win, name_ptr, tmp8, sizeof(ut32))) {
			RZ_LOG_ERROR("Failed to read go function name address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		ut32 name_rel = rz_read_ble32(tmp8, pclntab->big_endian);
		if (UT64_ADD_OVFCHK(name_base, name_rel)) {
			continue;
		}
		ut64 name_off = name_base + name_rel;

		// ignore failures, we can always create a new name.
		pclntab_read_cstr(pclntab, name_off, name, sizeof(name));
		RZ_LOG_INFO("Recovered symbol at 0x%08" PFMT64x " with name '%s'\n", io_func_ptr, name);

		add_new_library_from_name(core, name, seen_libs);
		if (rz_str_utf8_ansi_cols(name) > 0) {
			// always add it before filtering the name.
			add_new_func_symbol(core, name, io_func_ptr, file_func_ptr);
			rz_name_filter(name, 0, true);
		} else {
			rz_strf(name, "fcn.pclntab.unknown.%08" PFMT64x, io_func_ptr);
			add_new_func_symbol(core, name, io_func_ptr, file_func_ptr);
		}

		rz_strf(flag, "sym.go.%s", name);
		rz_flag_set(core->flags, flag, io_func_ptr, 1);
		num_syms++;
	}
	rz_flag_space_pop(core->flags);
	rz_set_s_free(seen_libs);
	return num_syms;
}

static bool pclntab_addr_in_text(const GoPcLnTab *pclntab, ut64 addr) {
	if (!addr || addr == UT64_MAX) {
		return false;
	}
	if (pclntab->quantum && (addr % pclntab->quantum) != 0) {
		return false;
	}
	if (!pclntab->file_text_start) {
		return true;
	}
	if (pclntab->text_size && !UT64_ADD_OVFCHK(pclntab->file_text_start, pclntab->text_size)) {
		return addr >= pclntab->file_text_start &&
			addr < pclntab->file_text_start + pclntab->text_size;
	}
	return addr == pclntab->file_text_start;
}

static ut64 pclntab_word_or_reloc(RZ_NULLABLE const RzBinObject *o, ut64 file_slot_addr,
	ut64 raw_val, ut32 ptrsize) {
	if (raw_val || !o || !o->relocs) {
		return raw_val;
	}
	RzBinReloc *rel = rz_bin_reloc_storage_get_reloc_in(o->relocs, file_slot_addr, ptrsize);
	if (rel && rel->addend > 0) {
		return (ut64)rel->addend;
	}
	return 0;
}

static bool pclntab_read_moduledata_text(const RzCore *core, RZ_NULLABLE const RzBinObject *o,
	const GoPcLnTab *pclntab, ut64 mod_file_addr, ut64 *text_out) {
	ut32 ps = pclntab->ptrsize;
	ut8 raw[GO_MODULEDATA_PREFIX_WORDS * sizeof(ut64)] = { 0 };
	ut32 need = GO_MODULEDATA_PREFIX_WORDS * ps;
	ut64 mod_io_addr = mod_file_addr + pclntab->baddr_shift;
	if (rz_io_nread_at(core->io, mod_io_addr, raw, (int)need) < (int)need) {
		return false;
	}
	ut64 w0 = pclntab_word_or_reloc(o, mod_file_addr, go_uintptr(pclntab, raw), ps);
	st64 ptr_shift = 0;
	if (w0 == pclntab->file_vaddr) {
		ptr_shift = 0;
	} else if (pclntab->baddr_shift && w0 == pclntab->vaddr) {
		ptr_shift = pclntab->baddr_shift;
	} else {
		return false;
	}
	ut64 exp_funcname = pclntab->file_vaddr + (pclntab->funcnametab - pclntab->vaddr) + ptr_shift;
	ut64 exp_ftab = pclntab->file_vaddr + (pclntab->functab - pclntab->vaddr) + ptr_shift;
	ut64 w_funcname = pclntab_word_or_reloc(o, mod_file_addr + (ut64)GO_MODULEDATA_WORD_FUNCNAMETAB * ps,
		go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_FUNCNAMETAB * ps), ps);
	ut64 w_ftab = pclntab_word_or_reloc(o, mod_file_addr + (ut64)GO_MODULEDATA_WORD_FTAB * ps,
		go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_FTAB * ps), ps);
	ut64 w_ftab_len = go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_FTAB_LEN * ps);
	if (w_funcname != exp_funcname || w_ftab != exp_ftab || w_ftab_len != (ut64)pclntab->nfunctab + 1) {
		return false;
	}
	ut64 w_text = pclntab_word_or_reloc(o, mod_file_addr + (ut64)GO_MODULEDATA_WORD_TEXT * ps,
		go_uintptr(pclntab, raw + (size_t)GO_MODULEDATA_WORD_TEXT * ps), ps);
	ut64 file_text = w_text - ptr_shift;
	if (!pclntab_addr_in_text(pclntab, file_text)) {
		return false;
	}
	*text_out = file_text;
	return true;
}

static bool pclntab_section_is_moduledata_candidate(const RzBinSection *sec, ut32 min_size, bool module_only) {
	if (!sec || sec->is_segment || !sec->name || sec->vsize < min_size) {
		return false;
	}
	bool is_module = strstr(sec->name, "go.module") != NULL || strstr(sec->name, "go_module") != NULL;
	if (module_only) {
		return is_module;
	}
	if (is_module) {
		return false;
	}
	return strstr(sec->name, "data") != NULL &&
		RZ_STR_NE(sec->name, ".idata") && RZ_STR_NE(sec->name, ".edata") &&
		RZ_STR_NE(sec->name, ".pdata") && RZ_STR_NE(sec->name, ".xdata");
}

static bool pclntab_find_moduledata_text(const RzCore *core, RZ_NULLABLE RzBinObject *o,
	const GoPcLnTab *pclntab, ut64 *text_out) {
	if (!o) {
		return false;
	}
	const RzPVector /*<RzBinSymbol *>*/ *syms = rz_bin_object_get_symbols(o);
	if (syms) {
		void **it;
		rz_pvector_foreach (syms, it) {
			const RzBinSymbol *sym = *it;
			if (sym && sym->name && RZ_STR_EQ(sym->name, "runtime.firstmoduledata") &&
				pclntab_read_moduledata_text(core, o, pclntab, sym->vaddr, text_out)) {
				return true;
			}
		}
	}

	const RzPVector /*<RzBinSection *>*/ *sections = rz_bin_object_get_sections_all(o);
	if (!sections) {
		return false;
	}
	ut32 ps = pclntab->ptrsize;
	ut32 need = GO_MODULEDATA_PREFIX_WORDS * ps;
	ut8 *chunk = malloc(GO_MODULEDATA_SCAN_CHUNK + ps);
	if (!chunk) {
		return false;
	}

	bool found = false;
	for (int pass = 0; pass < 2 && !found && !rz_interrupt_is_breaked(core->intr); pass++) {
		bool module_only = (pass == 0);
		void **it;
		rz_pvector_foreach (sections, it) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			const RzBinSection *sec = *it;
			if (!pclntab_section_is_moduledata_candidate(sec, need, module_only)) {
				continue;
			}
			for (ut64 base = 0; base < sec->vsize; base += GO_MODULEDATA_SCAN_CHUNK) {
				if (rz_interrupt_is_breaked(core->intr)) {
					break;
				}
				ut64 rem = sec->vsize - base;
				ut32 read_len = (ut32)RZ_MIN(rem, (ut64)GO_MODULEDATA_SCAN_CHUNK + ps);
				int got = rz_io_nread_at(core->io, sec->vaddr + pclntab->baddr_shift + base, chunk, (int)read_len);
				if (got < (int)ps) {
					break;
				}
				ut32 limit = (ut32)RZ_MIN((ut64)GO_MODULEDATA_SCAN_CHUNK, (ut64)got - ps + 1);
				for (ut32 rel = 0; rel < limit; rel += ps) {
					ut64 word = go_uintptr(pclntab, chunk + rel);
					if (word != pclntab->file_vaddr && word != pclntab->vaddr) {
						continue;
					}
					if (pclntab_read_moduledata_text(core, o, pclntab, sec->vaddr + base + rel, text_out)) {
						found = true;
						break;
					}
				}
				if (found || (ut32)got < read_len) {
					break;
				}
			}
			if (found) {
				break;
			}
		}
	}
	free(chunk);
	return found;
}

static ut64 pclntab_resolve_text_start(const RzCore *core, const GoPcLnTab *pclntab) {
	RzBinObject *o = rz_bin_cur_object(core->bin);
	// Tier 1: pcHeader.textStart (word 2, Go 1.18-1.25), checking reloc addend if zeroed on PIE.
	ut64 hdr_text_start = go_offset(pclntab, 2);
	if (hdr_text_start == 0 && o) {
		ut64 word2_file = pclntab->file_vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE + 2 * (ut64)pclntab->ptrsize;
		hdr_text_start = pclntab_word_or_reloc(o, word2_file, 0, pclntab->ptrsize);
	}
	if (pclntab_addr_in_text(pclntab, hdr_text_start)) {
		return hdr_text_start;
	}
	if (pclntab->baddr_shift && hdr_text_start &&
		pclntab_addr_in_text(pclntab, hdr_text_start - pclntab->baddr_shift)) {
		return hdr_text_start - pclntab->baddr_shift;
	}

	// Tier 2 (Go 1.26+ where pcHeader word 2 is 0): explicit runtime.text symbol.
	const RzPVector /*<RzBinSymbol *>*/ *syms = o ? rz_bin_object_get_symbols(o) : NULL;
	if (syms) {
		void **it;
		rz_pvector_foreach (syms, it) {
			const RzBinSymbol *sym = *it;
			if (sym && sym->name && RZ_STR_EQ(sym->name, "runtime.text") &&
				pclntab_addr_in_text(pclntab, sym->vaddr)) {
				return sym->vaddr;
			}
		}
	}

	// Tier 3 (stripped Go 1.26+ CGO/PIE): moduledata.text.
	ut64 mod_text = 0;
	if (pclntab_find_moduledata_text(core, o, pclntab, &mod_text)) {
		return mod_text;
	}

	// Tier 4: .text / __text section start.
	return pclntab->file_text_start;
}

static ut32 core_recover_golang_functions_go_1_18_plus(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);

	ut64 nfunc = go_offset(pclntab, 0);
	ut64 nfile = go_offset(pclntab, 1);
	if (nfunc == UT64_MAX || nfunc > GO_PCLNTAB_MAX_NFUNC || nfile == UT64_MAX) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}
	pclntab->nfunctab = (ut32)nfunc;
	pclntab->nfiletab = (ut32)nfile;
	pclntab->funcnametab = go_data(pclntab, 3);
	pclntab->cutab = go_data(pclntab, 4);
	pclntab->filetab = go_data(pclntab, 5);
	pclntab->pctab = go_data(pclntab, 6);
	pclntab->funcdata = go_data(pclntab, 7);
	pclntab->functab = go_data(pclntab, 7);
	pclntab->functabsize = ((nfunc * 2) + 1) * go_func_tab_field_size(pclntab);
	pclntab->file_text_start = pclntab_resolve_text_start(core, pclntab);
	pclntab->text_start = pclntab->file_text_start + pclntab->baddr_shift;

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	return core_recover_golang_functab_entries(core, pclntab, pclntab->file_text_start, pclntab->functab, pclntab->funcnametab);
}

static ut32 core_recover_golang_functions_go_1_16(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);

	ut64 nfunc = go_offset(pclntab, 0);
	ut64 nfile = go_offset(pclntab, 1);
	if (nfunc == UT64_MAX || nfunc > GO_PCLNTAB_MAX_NFUNC || nfile == UT64_MAX) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}
	pclntab->nfunctab = (ut32)nfunc;
	pclntab->nfiletab = (ut32)nfile;
	pclntab->funcnametab = go_data(pclntab, 2);
	pclntab->cutab = go_data(pclntab, 3);
	pclntab->filetab = go_data(pclntab, 4);
	pclntab->pctab = go_data(pclntab, 5);
	pclntab->funcdata = go_data(pclntab, 6);
	pclntab->functab = go_data(pclntab, 6);
	pclntab->functabsize = ((nfunc * 2) + 1) * go_func_tab_field_size(pclntab);

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	return core_recover_golang_functab_entries(core, pclntab, 0, pclntab->functab, pclntab->funcnametab);
}

// Valid for golang 1.2 -> 1.15
static ut32 core_recover_golang_functions_go_1_2(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);
	ut8 tmp8[sizeof(ut64)] = { 0 };
	ut32 ptrsize = pclntab->ptrsize;
	if (ptrsize != sizeof(ut32) && ptrsize != sizeof(ut64)) {
		return 0;
	}

	if (!pclntab_read_at(pclntab, pclntab->vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE, tmp8, ptrsize)) {
		return 0;
	}

	ut64 nfunc = go_uintptr_width(pclntab, tmp8, ptrsize);
	if (!nfunc || nfunc > GO_PCLNTAB_MAX_NFUNC) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}
	pclntab->nfunctab = (ut32)nfunc;
	pclntab->functab = pclntab->vaddr + GO_PCLNTAB_HDR_PREFIX_SIZE + pclntab->ptrsize;
	pclntab->functabsize = ((nfunc * 2) + 1) * go_func_tab_field_size(pclntab);

	if (UT64_ADD_OVFCHK(pclntab->functab, pclntab->functabsize) ||
		!pclntab_read_at(pclntab, pclntab->functab + pclntab->functabsize, tmp8, sizeof(ut32))) {
		RZ_LOG_ERROR("Failed to read go functab at 0x%08" PFMT64x "\n", pclntab->functab);
		return 0;
	}

	ut32 filetab_rel = rz_read_ble32(tmp8, pclntab->big_endian);
	if (UT64_ADD_OVFCHK(pclntab->vaddr, filetab_rel)) {
		return 0;
	}
	pclntab->filetab = pclntab->vaddr + filetab_rel;
	if (!pclntab_read_at(pclntab, pclntab->filetab, tmp8, sizeof(ut32))) {
		RZ_LOG_ERROR("Failed to read go filetab at 0x%08" PFMT64x "\n", pclntab->filetab);
		return 0;
	}
	pclntab->nfiletab = rz_read_ble32(tmp8, pclntab->big_endian);

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	return core_recover_golang_functab_entries(core, pclntab, 0, pclntab->vaddr, pclntab->vaddr);
}

#define GO_ABI_PROLOGUE_WINDOW 24
#define GO_ABI_MAX_SAMPLES     512

/**
 * \brief Checks if a Go symbol is compiler boilerplate (ABI wrappers, closures, inittasks).
 */
static bool rz_golang_is_compiler_wrapper_symbol(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return true;
	}
	if (!strncmp(name, "sym.go.", 7)) {
		name += 7;
	}
	return strstr(name, ".abi0") ||
		strstr(name, ".abiinternal") ||
		strstr(name, ".deferwrap") ||
		strstr(name, "..inittask") ||
		!strncmp(name, "type:", 5) ||
		!strncmp(name, "go:", 3);
}

/**
 * \brief Sample a function's prologue to vote on register ABI (R14 holds g) vs stack ABI (g from TLS).
 */
static void rz_golang_vote_abi_prologue(RzIO *io, ut64 func_addr, ut32 *reg_votes, ut32 *stack_votes) {
	ut8 code[GO_ABI_PROLOGUE_WINDOW + 8] = { 0 };
	if (0 > rz_io_nread_at(io, func_addr, code, sizeof(code))) {
		return;
	}
	for (ut32 k = 0; k <= GO_ABI_PROLOGUE_WINDOW; k++) {
		// 49 3B 66 10 / 4D 3B 66 10 (CMPQ SP|R12, 16(R14)) -> Register ABI (R14 holds g)
		if ((code[k] == 0x49 || code[k] == 0x4d) && code[k + 1] == 0x3b && code[k + 2] == 0x66 && code[k + 3] == 0x10) {
			(*reg_votes)++;
			return;
		}
		// 64|65 48|4C 8B /r with SIB 0x25 (MOVQ FS|GS:[disp32], reg) -> Stack ABI (g loaded from TLS)
		if ((code[k] == 0x64 || code[k] == 0x65) && (code[k + 1] == 0x48 || code[k + 1] == 0x4c) && code[k + 2] == 0x8b &&
			(code[k + 3] & 0xc7) == 0x04 && code[k + 4] == 0x25) {
			(*stack_votes)++;
			return;
		}
	}
}

/**
 * \brief Sample an ARM64 function's prologue to vote on register ABI (x16 stack check) vs stack ABI (x1..x15 stack check).
 */
static void rz_golang_vote_abi_prologue_arm64(RzIO *io, ut64 func_addr, ut32 *reg_votes, ut32 *stack_votes) {
	ut8 code[GO_ABI_PROLOGUE_WINDOW] = { 0 };
	if (0 > rz_io_nread_at(io, func_addr, code, sizeof(code))) {
		return;
	}
	for (ut32 k = 0; k + 4 <= sizeof(code); k += 4) {
		// AArch64 instructions are always little-endian regardless of data endianness.
		ut32 insn = rz_read_le32(code + k);
		// LDR Xt, [X28, #0x10] (stackguard0 load from g):
		// Go 1.18+ ABIInternal uses scratch X16 (0xf9400b90) to preserve arg regs X0..X15;
		// Go <= 1.17 ABI0 uses X1..X15 (typically X1, 0xf9400b81).
		if ((insn & 0xffffffe0U) == 0xf9400b80U) {
			ut32 rt = insn & 0x1fU;
			if (rt == 16) {
				(*reg_votes)++;
				return;
			}
			if (rt >= 1 && rt <= 15) {
				(*stack_votes)++;
				return;
			}
		}
	}
}

typedef struct {
	RzCore *core;
	bool is_arm64;
	ut32 samples_count;
	ut32 reg_votes;
	ut32 stack_votes;
} GolangVoteCtx;

static bool rz_golang_sample_flag_for_abi(RzFlagItem *fi, void *user) {
	GolangVoteCtx *ctx = (GolangVoteCtx *)user;
	if (rz_golang_is_compiler_wrapper_symbol(fi->name)) {
		return true;
	}
	if (ctx->samples_count >= GO_ABI_MAX_SAMPLES) {
		return false;
	}
	ctx->samples_count++;
	if (ctx->is_arm64) {
		rz_golang_vote_abi_prologue_arm64(ctx->core->io, fi->offset, &ctx->reg_votes, &ctx->stack_votes);
	} else {
		rz_golang_vote_abi_prologue(ctx->core->io, fi->offset, &ctx->reg_votes, &ctx->stack_votes);
	}
	return true;
}

/**
 * \brief Check if any flag at \p addr carries a Go `.abi0` suffix.
 *
 * pclntab flags (`sym.go.*`) omit the `.abi0` suffix present on sibling
 * ELF/Mach-O symbol flags at the same address, so all flags at \p addr are checked.
 */
RZ_IPI bool rz_core_analysis_is_golang_abi0_addr(RZ_NONNULL RzCore *core, ut64 addr) {
	const RzList /*<RzFlagItem *>*/ *list = rz_flag_get_list(core->flags, addr);
	RzListIter *it;
	RzFlagItem *item;
	rz_list_foreach (list, it, item) {
		if (rz_str_endswith(item->name, ".abi0")) {
			return true;
		}
	}
	return false;
}

typedef struct {
	RzCore *core;
	const char *cc;
	const char *abi0_cc;
} GolangAnalyseCtx;

static bool analyse_golang_symgo_function(RzFlagItem *fi, void *user) {
	GolangAnalyseCtx *ctx = (GolangAnalyseCtx *)user;
	RzCore *core = ctx->core;

	rz_core_analysis_fcn(core, fi->offset, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	const char *target_cc = (ctx->abi0_cc && rz_core_analysis_is_golang_abi0_addr(core, fi->offset))
		? ctx->abi0_cc
		: ctx->cc;
	if (target_cc) {
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, fi->offset);
		if (fcn) {
			fcn->cc = target_cc;
		}
	}
	return true;
}

static const char *golang_detect_cc(RzCore *core, const RzSpace *symbols) {
	const char *asm_arch = rz_config_get(core->config, "asm.arch");
	ut32 asm_bits = rz_config_get_i(core->config, "asm.bits");

	if (RZ_STR_ISEMPTY(asm_arch) || asm_bits != 64) {
		return "golang";
	}
	bool is_arm64 = !strcmp(asm_arch, "arm");
	if (!is_arm64 && strcmp(asm_arch, "x86")) {
		return "golang";
	}

	// Run statistical prologue vote across sampled functions to determine active ABI
	GolangVoteCtx vote_ctx = {
		.core = core,
		.is_arm64 = is_arm64,
		.samples_count = 0,
		.reg_votes = 0,
		.stack_votes = 0
	};
	rz_flag_foreach_space_glob(core->flags, "sym.go.*", symbols, rz_golang_sample_flag_for_abi, &vote_ctx);

	ut32 total_votes = vote_ctx.reg_votes + vote_ctx.stack_votes;
	if (total_votes >= 8 && vote_ctx.stack_votes * 10 >= total_votes * 9) {
		RZ_LOG_INFO("Golang ABI prologue vote: Stack ABI (votes: %u reg, %u stack)\n",
			vote_ctx.reg_votes, vote_ctx.stack_votes);
		return "golang_abi0";
	}

	if (total_votes >= 8 && vote_ctx.reg_votes * 10 >= total_votes * 9) {
		RZ_LOG_INFO("Golang ABI prologue vote: Register ABI (votes: %u reg, %u stack)\n",
			vote_ctx.reg_votes, vote_ctx.stack_votes);
	}
	return "golang";
}

/**
 * \brief Analyse Golang symbols matching "sym.go.*"
 * \param core RzCore Pointer
 */
static void analyse_golang_symbols(RzCore *core) {
	const RzSpace *symbols = rz_flag_space_get(core->flags, RZ_FLAGS_FS_SYMBOLS);
	if (!symbols) {
		return;
	}

	const char *detected_cc = golang_detect_cc(core, symbols);
	if (detected_cc && !rz_analysis_cc_exist(core->analysis, detected_cc)) {
		detected_cc = NULL;
	}
	if (detected_cc) {
		rz_config_set(core->config, "analysis.cc", detected_cc);
	}
	if (!rz_config_get_b(core->config, "analysis.golang.fcns")) {
		return;
	}
	rz_core_notify_begin(core, "Analyze all flags starting with sym.go. (aF @@f:sym.go.*)");
	RzStrConstPool *cpool = rz_analysis_get_const_pool(core->analysis);
	const char *abi0_cc = (detected_cc && strcmp(detected_cc, "golang_abi0") &&
				      rz_analysis_cc_exist(core->analysis, "golang_abi0"))
		? rz_str_constpool_get(cpool, "golang_abi0")
		: NULL;
	GolangAnalyseCtx actx = {
		.core = core,
		.cc = (detected_cc && cpool) ? rz_str_constpool_get(cpool, detected_cc) : NULL,
		.abi0_cc = abi0_cc
	};

	bool prev_hasnext = rz_config_get_b(core->config, "analysis.hasnext");
	rz_config_set_b(core->config, "analysis.hasnext", false);
	rz_flag_foreach_space_glob(core->flags, "sym.go.*", symbols, analyse_golang_symgo_function, &actx);
	rz_config_set_b(core->config, "analysis.hasnext", prev_hasnext);
	rz_core_notify_done(core, "Analyze all flags starting with sym.go. (aF @@f:sym.go.*)");
}

/**
 * \brief Loads Golang base runtime types (string, slice, eface, iface, hmap) into type database.
 *
 * \param core RzCore Pointer
 * \param ptrsize Pointer width in bytes from pclntab (4 or 8)
 */
static void rz_golang_load_types(RzCore *core, ut32 ptrsize) {
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	if (!typedb) {
		return;
	}
	char *types_dir = rz_path_system(core->sys_path, RZ_SDB_TYPES);
	if (!types_dir) {
		return;
	}
	int bits = ptrsize * 8;
	char tmp[64];
	char *dbpath = rz_file_path_join(types_dir, rz_strf(tmp, "types-golang-%d.sdb", bits));
	if (rz_type_db_load_sdb(typedb, dbpath)) {
		RZ_LOG_DEBUG("golang: loaded type database \"%s\"\n", dbpath);
	}
	free(dbpath);
	free(types_dir);
}

/**
 * \brief Sorts the recovered libraries.
 *
 * \param core RzCore Pointer
 * \return Number of recovered libraries
 */
static ut32 sort_recovered_library(RzCore *core) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o || !bf->o->libs) {
		return 0;
	}
	rz_pvector_sort(bf->o->libs, (RzPVectorComparator)compare_string, NULL);
	return rz_pvector_len(bf->o->libs);
}

static bool pclntab_offsets_valid(const GoPcLnTab *pclntab, ut32 hdr_size, ut32 base_word, ut64 nfunc, ut64 ftab_field_sz) {
	ut64 offs[5];
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(offs); i++) {
		offs[i] = go_offset(pclntab, base_word + i);
		if (offs[i] < (i == 0 ? hdr_size : offs[i - 1]) || offs[i] >= pclntab->size) {
			return false;
		}
	}
	return ((nfunc * 2) + 1) * ftab_field_sz <= pclntab->size - offs[4];
}

static bool pclntab_verify_1_18_ftab_bounds(const GoPcLnTab *pclntab, ut64 pcln_off, ut64 nfunc) {
	if (!pclntab->text_size || UT64_ADD_OVFCHK(pclntab->vaddr, pcln_off)) {
		return false;
	}
	ut64 ftab = pclntab->vaddr + pcln_off;
	ut8 raw[sizeof(ut32)] = { 0 };
	if (!pclntab_read_at(pclntab, ftab, raw, sizeof(raw))) {
		return false;
	}
	ut32 first_pc = rz_read_ble32(raw, pclntab->big_endian);
	if (first_pc >= pclntab->text_size || (pclntab->quantum && (first_pc % pclntab->quantum) != 0)) {
		return false;
	}
	ut64 end_off = nfunc * 2 * sizeof(ut32);
	if (UT64_ADD_OVFCHK(ftab, end_off) || !pclntab_read_at(pclntab, ftab + end_off, raw, sizeof(raw))) {
		return false;
	}
	ut32 end_pc = rz_read_ble32(raw, pclntab->big_endian);
	return end_pc > first_pc && end_pc <= pclntab->text_size;
}

/**
 * \brief Infer Go 1.16/1.18+ pclntab version when the 4-byte magic is randomized.
 *
 * Obfuscators such as garble (>= v0.9.0) randomize the pclntab magic while
 * keeping the pcHeader fields and monotonic subtable offsets intact.
 */
static bool pclntab_infer_obfuscated_version(RzCore *core, GoPcLnTab *pclntab) {
	pclntab->big_endian = rz_config_get_bool(core->config, "cfg.bigendian");
	ut64 nfunc = go_offset(pclntab, 0);
	if (nfunc == 0 || nfunc > GO_PCLNTAB_MAX_NFUNC) {
		return false;
	}

	ut32 hdr_118 = GO_PCLNTAB_HDR_PREFIX_SIZE + 8 * pclntab->ptrsize;
	if (pclntab->size >= hdr_118 && pclntab_offsets_valid(pclntab, hdr_118, 3, nfunc, sizeof(ut32))) {
		ut64 text_start = go_offset(pclntab, 2);
		bool text_ok = text_start == 0
			? pclntab_verify_1_18_ftab_bounds(pclntab, go_offset(pclntab, 7), nfunc)
			: pclntab_addr_in_text(pclntab, text_start);
		if (text_ok) {
			pclntab->version = GO_1_20;
			return true;
		}
	}

	ut32 hdr_116 = GO_PCLNTAB_HDR_PREFIX_SIZE + 7 * pclntab->ptrsize;
	if (pclntab->size >= hdr_116 && pclntab_offsets_valid(pclntab, hdr_116, 2, nfunc, pclntab->ptrsize)) {
		pclntab->version = GO_1_16;
		return true;
	}

	return false;
}

/**
 * \brief      reads pclntab table in go binaries and recovers functions.
 * Follows the code https://github.com/golang/go/blob/master/src/debug/gosym/pclntab.go#L188
 * \param      core  The RzCore to use
 *
 * \return  Returns true when 1 or more symbols have been recovered.
 */
RZ_API bool rz_core_analysis_recover_golang_functions(RzCore *core) {
	rz_return_val_if_fail(core && core->bin && core->io, false);

	RzBinObject *o = rz_bin_cur_object(core->bin);
	const RzPVector /*<RzBinSection *>*/ *sections = o ? rz_bin_object_get_sections_all(o) : NULL;
	RzPVector /*<RzBinSymbol *>*/ *symbols_vec = o ? (RzPVector *)rz_bin_object_get_symbols(o) : NULL;
	void **iter;
	RzBinSection *section;
	ut32 num_syms = 0;
	GoPcLnTab pclntab = { 0 };
	ut8 header[GO_PCLNTAB_HDR_PREFIX_SIZE] = { 0 };

	pclntab.baddr_shift = o ? o->baddr_shift : 0;

	rz_pvector_foreach (sections, iter) {
		section = *iter;
		if (!section || !section->name) {
			continue;
		}
		// on ELF files the pclntab sections is named .gopclntab, but on macho is __gopclntab
		if (section->vsize >= GO_PCLNTAB_HDR_MIN_SIZE && strstr(section->name, "gopclntab")) {
			pclntab.file_vaddr = section->vaddr;
			pclntab.size = section->vsize;
		} else if (!pclntab.file_text_start &&
			(RZ_STR_EQ(section->name, ".text") || strstr(section->name, "__text"))) {
			pclntab.file_text_start = section->vaddr;
			pclntab.text_size = section->vsize;
		}
	}

	if (!pclntab.file_vaddr) {
		RzBinSymbol *symbol;
		rz_pvector_foreach (symbols_vec, iter) {
			symbol = *iter;
			// on PE files the pclntab sections is inside .rdata, so rizin creates a symbol for it
			if (symbol && symbol->name && symbol->size >= GO_PCLNTAB_HDR_MIN_SIZE && RZ_STR_EQ(symbol->name, "gopclntab")) {
				pclntab.file_vaddr = symbol->vaddr;
				pclntab.size = symbol->size;
				break;
			}
		}
	}

	if (!pclntab.file_vaddr) {
		rz_core_notify_done(core, "Could not find go pclntab section");
		return false;
	}
	pclntab.vaddr = pclntab.file_vaddr + pclntab.baddr_shift;
	pclntab.text_start = pclntab.file_text_start ? (pclntab.file_text_start + pclntab.baddr_shift) : 0;

	if (rz_io_nread_at(core->io, pclntab.vaddr, header, sizeof(header)) != (int)sizeof(header)) {
		RZ_LOG_ERROR("Failed to read gopclntab at address %" PFMT64x "\n", pclntab.vaddr);
		return false;
	} else if (header[4] != 0 || header[5] != 0 ||
		(header[6] != 1 && header[6] != 2 && header[6] != 4) || // pc quantum
		(header[7] != 4 && header[7] != 8)) { // pointer size
		rz_core_notify_error(core, "Invalid go pclntab (invalid pc quantum or pointer size).");
		return false;
	}

	pclntab.io = core->io;
	pclntab.quantum = header[6];
	pclntab.ptrsize = header[7];

	if (pclntab.size <= GO_PCLNTAB_FULL_BUF_MAX) {
		ut8 *buf = malloc((size_t)pclntab.size);
		if (buf) {
			int nread = rz_io_nread_at(core->io, pclntab.vaddr, buf, (int)pclntab.size);
			if (nread >= (int)GO_PCLNTAB_HDR_MIN_SIZE) {
				pclntab.full_win.buf = buf;
				pclntab.full_win.base = pclntab.vaddr;
				pclntab.full_win.size = (ut64)nread;
				pclntab.full_win.cap = (ut32)pclntab.size;
			} else {
				free(buf);
			}
		}
	}

	if (IS_GOPCLNTAB_1_20_BE(header) || IS_GOPCLNTAB_1_20_LE(header)) {
		pclntab.version = GO_1_20;
		pclntab.big_endian = IS_GOPCLNTAB_1_20_BE(header);
		num_syms = core_recover_golang_functions_go_1_18_plus(core, &pclntab);
	} else if (IS_GOPCLNTAB_1_18_BE(header) || IS_GOPCLNTAB_1_18_LE(header)) {
		pclntab.version = GO_1_18;
		pclntab.big_endian = IS_GOPCLNTAB_1_18_BE(header);
		num_syms = core_recover_golang_functions_go_1_18_plus(core, &pclntab);
	} else if (IS_GOPCLNTAB_1_16_BE(header) || IS_GOPCLNTAB_1_16_LE(header)) {
		pclntab.version = GO_1_16;
		pclntab.big_endian = IS_GOPCLNTAB_1_16_BE(header);
		num_syms = core_recover_golang_functions_go_1_16(core, &pclntab);
	} else if (IS_GOPCLNTAB_1_2_BE(header) || IS_GOPCLNTAB_1_2_LE(header)) {
		pclntab.version = GO_1_2;
		pclntab.big_endian = IS_GOPCLNTAB_1_2_BE(header);
		num_syms = core_recover_golang_functions_go_1_2(core, &pclntab);
	} else if (pclntab_infer_obfuscated_version(core, &pclntab)) {
		num_syms = (pclntab.version >= GO_1_18)
			? core_recover_golang_functions_go_1_18_plus(core, &pclntab)
			: core_recover_golang_functions_go_1_16(core, &pclntab);
	} else {
		ut32 magic = rz_read_be32(header);
		pclntab_fini(&pclntab);
		rz_core_notify_error(core, "Invalid go pclntab (unknown version: 0x%x). Please open an issue.", magic);
		return false;
	}
	pclntab_fini(&pclntab);

	if (num_syms) {
		ut32 num_libs = sort_recovered_library(core);
		rz_core_notify_done(core, "Recovered %u symbols and saved them at sym.go.*", num_syms);
		rz_core_notify_done(core, "Recovered %u go packages", num_libs);
		analyse_golang_symbols(core);
		rz_golang_load_types(core, pclntab.ptrsize);
		return true;
	}

	rz_core_notify_error(core, "Could not recover any symbol from the go pclntab.");
	return false;
}

static bool add_new_bin_string(RzCore *core, const char *string, ut64 vaddr, ut32 size) {
	RzBinString *bstr;
	RzBin *bin = core->bin;
	RzBinFile *bf = rz_bin_cur(bin);
	if (!bf || !bf->o || !bf->o->strings) {
		return false;
	}

	bstr = rz_bin_object_get_string_at(bf->o, vaddr, true);
	if (bstr && bstr->vaddr == vaddr && bstr->size == size) {
		return true;
	}

	char *dup_str = rz_str_ndup(string, size);
	if (!dup_str) {
		RZ_LOG_ERROR("Failed allocate new go string buffer\n");
		return false;
	}

	ut64 paddr = rz_io_v2p(core->io, vaddr);

	bstr = RZ_NEW0(RzBinString);
	if (!bstr) {
		RZ_LOG_ERROR("Failed allocate new go string\n");
		free(dup_str);
		return false;
	}
	bstr->paddr = paddr;
	bstr->vaddr = vaddr;
	bstr->length = bstr->size = size;
	bstr->string = dup_str;
	bstr->type = RZ_STRING_ENC_UTF8;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		RZ_LOG_ERROR("Failed append new go string to strings database\n");
		rz_bin_string_free(bstr);
		return false;
	}
	return true;
}

static bool recover_string_at(GoStrRecover *ctx, ut64 str_addr, ut64 str_size) {
	// check that the values are acceptable.
	if (str_size < 2 || str_size > GO_MAX_STRING_SIZE || str_addr < 1 || str_addr == UT64_MAX) {
		return false;
	}

	RzBinObject *obj = rz_bin_cur_object(ctx->core->bin);
	if (!obj || !rz_bin_get_section_at(obj, str_addr, true)) {
		// skip any possible string from invalid sections.
		return false;
	}

	// skip possible pointers that matches to symbols flags, because these are already handled.
	RzFlagItem *fi = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_SYMBOLS, NULL);
	if (fi && !strncmp(fi->name, "sym.", 4)) {
		return false;
	}

	const size_t n_prefix = strlen("str.");
	size_t req_cap = (size_t)str_size + n_prefix + 1;
	if (req_cap > ctx->buf_cap) {
		size_t new_cap = RZ_MAX(req_cap, 256);
		char *new_raw = realloc(ctx->raw_buf, new_cap);
		if (!new_raw) {
			return false;
		}
		ctx->raw_buf = new_raw;
		char *new_flag = realloc(ctx->flag_buf, new_cap);
		if (!new_flag) {
			return false;
		}
		ctx->flag_buf = new_flag;
		ctx->buf_cap = new_cap;
	}

	char *raw = ctx->raw_buf;
	int nread = rz_io_nread_at(ctx->core->io, str_addr, (ut8 *)raw, str_size);
	if (nread < 0) {
		RZ_LOG_ERROR("Failed to read string value at address %" PFMT64x "\n", str_addr);
		return false;
	}
	if (!ctx->core->io->ff && (ut64)nread != str_size) {
		return false;
	}
	raw[str_size] = 0;
	if (rz_str_utf8_ansi_cols(raw) != str_size) {
		return false;
	}

	char *flag = ctx->flag_buf;
	memcpy(flag, "str.", n_prefix);
	memcpy(flag + n_prefix, raw, str_size);
	flag[str_size + n_prefix] = 0;

	// apply any filter to the new flag name
	rz_name_filter(flag + n_prefix, str_size, true);

	// verify is a valid flag.
	if (rz_str_utf8_ansi_cols(flag) < 5) {
		return false;
	}

	// add new string to string list
	if (!add_new_bin_string(ctx->core, raw, str_addr, str_size)) {
		return false;
	}

	// remove any flag already set at this address
	rz_flag_unset_all_off(ctx->core->flags, str_addr);

	// add string to string flag space.
	rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	rz_flag_set(ctx->core->flags, flag, str_addr, str_size);
	rz_flag_space_pop(ctx->core->flags);
	ctx->n_recovered++;

	return true;
}

static inline bool go_asm_pattern_match(const GoAsmPattern *pasm, const ut8 *bytes) {
	const ut8 *pat = pasm->pattern;
	const ut8 *msk = pasm->mask;
	switch (pasm->size) {
	case 3:
		return ((rz_read_le16(bytes) & rz_read_le16(msk)) == rz_read_le16(pat)) &&
			((bytes[2] & msk[2]) == pat[2]);
	case 4:
		return (rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat);
	case 5:
		return ((rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat)) &&
			((bytes[4] & msk[4]) == pat[4]);
	case 6:
		return ((rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat)) &&
			((rz_read_le16(bytes + 4) & rz_read_le16(msk + 4)) == rz_read_le16(pat + 4));
	case 7:
		return ((rz_read_le32(bytes) & rz_read_le32(msk)) == rz_read_le32(pat)) &&
			((rz_read_le16(bytes + 4) & rz_read_le16(msk + 4)) == rz_read_le16(pat + 4)) &&
			((bytes[6] & msk[6]) == pat[6]);
	case 8:
		return (rz_read_le64(bytes) & rz_read_le64(msk)) == rz_read_le64(pat);
	default:
		for (ut32 j = 0; j < pasm->size; ++j) {
			if ((bytes[j] & msk[j]) != pat[j]) {
				return false;
			}
		}
		return true;
	}
}

static bool go_is_sign_match(GoStrRecover *ctx, GoStrInfo *info, const GoSignature *sigs, const size_t n_sigs) {
	ut32 nlen = 0;

	// First verify all pattern masks match before executing any expensive decode callbacks
	for (size_t i = 0; i < n_sigs; ++i) {
		const GoSignature *sig = &sigs[i];
		const ut32 psize = sig->pasm->size;
		if (nlen >= ctx->size || psize > ctx->size - nlen) {
			return false;
		}
		if (!go_asm_pattern_match(sig->pasm, ctx->bytes + nlen)) {
			return false;
		}
		nlen += psize;
	}

	// Now decode info once pattern match is confirmed across the whole signature
	memset(info, 0, sizeof(GoStrInfo));
	nlen = 0;
	for (size_t i = 0; i < n_sigs; ++i) {
		const GoSignature *sig = &sigs[i];
		const ut8 *bytes = ctx->bytes + nlen;
		ut32 size = ctx->size - nlen;

		// decode info
		if (sig->decode && !sig->decode(ctx->core, info, ctx->pc + nlen, bytes, size)) {
			return false;
		}

		// sets from where the xrefs starts.
		if (sig->pasm->xrefs) {
			info->xref = ctx->pc + nlen;
		}

		nlen += sig->pasm->size;
	}

	return true;
}

static ut32 decode_one_opcode_size(GoStrRecover *ctx) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(ctx->core->analysis, &aop, ctx->pc, ctx->bytes, ctx->size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return 0;
	}
	int size = aop.size;
	rz_analysis_op_fini(&aop);
	return size > 0 ? size : 0;
}

static ut32 golang_recover_string_with_table(GoStrRecover *ctx, const GoSignatureTable *table, size_t n_table, ut32 fixed_op_size) {
	ut32 oplen = fixed_op_size ? fixed_op_size : (ctx->op_size ? ctx->op_size : decode_one_opcode_size(ctx));
	GoStrInfo info = { 0 };
	for (size_t i = 0; i < n_table; ++i) {
		if (go_is_sign_match(ctx, &info, table[i].sigs, table[i].n_sigs)) {
			if (recover_string_at(ctx, info.addr, info.size)) {
				rz_analysis_xrefs_set(ctx->core->analysis, info.xref, info.addr, RZ_ANALYSIS_XREF_TYPE_STRING);
			}
			break;
		}
	}
	return oplen;
}

#define go_asm_pattern_name(arch, bits, mnemonic) go_##arch##_##bits##_##mnemonic
#define go_asm_pattern_define(arch, bits, mnemonic, pattern, mask, set_xref) \
	static const GoAsmPattern go_asm_pattern_name(arch, bits, mnemonic) = { (const ut8 *)pattern, (const ut8 *)mask, (sizeof(pattern) - 1), set_xref }

static bool decode_from_table(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	if (!info->addr || info->addr == UT64_MAX) {
		return false;
	}
	ut8 tmp[16];
	int nread = rz_io_nread_at(core->io, info->addr, tmp, sizeof(tmp));
	if (nread < 0 || (!core->io->ff && (size_t)nread != sizeof(tmp))) {
		return false;
	}
	ut32 bits = rz_asm_get_bits(core->rasm);
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);
	ut32 offset = bits / 8;
	info->addr = rz_read_ble(tmp, big_endian, bits);
	info->size = rz_read_ble(tmp + offset, big_endian, bits);
	return true;
}

static bool decode_val_set_size(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->size = aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

static bool decode_val_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr = aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

static bool decode_val_add_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr += aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

static bool decode_ptr_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	ut64 ptr = aop.ptr;
	rz_analysis_op_fini(&aop);
	if (!ptr || ptr == UT64_MAX) {
		return false;
	}
	info->addr = ptr;
	return true;
}

static bool decode_disp_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	ut64 disp = aop.disp;
	rz_analysis_op_fini(&aop);
	if (!disp || disp == UT64_MAX) {
		return false;
	}
	info->addr = disp;
	return true;
}
// 0x004881da      48c7401003000000       mov   qword [rax + 0x10], 3
// 0x004881e2      488d0d8d8c0100         lea   rcx, [0x004a0e76]
go_asm_pattern_define(x86, 64, lea, "\x48\x00\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00\x00", true);
go_asm_pattern_define(x86, 64, mov_imm0, "\xb9\x00\x00\x00\x00", "\xff\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_imm1, "\x48\xc7\x00\x00\x00\x00\x00\x00", "\xff\xff\x00\x00\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_imm2, "\x41\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_imm3, "\xbb\x00\x00\x00\x00", "\xff\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_imm4, "\xbf\x00\x00\x00\x00", "\xff\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_reg0, "\x48\x00\x00\x00", "\xff\x00\x00\x00", false);
go_asm_pattern_define(x86, 64, mov_reg1, "\x48\x00\x00\x00\x00", "\xff\x00\x00\x00\x00", false);

static const GoSignature go_x64_lea_mov0_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 64, mov_reg0), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov1_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 64, mov_reg1), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov0_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm0), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov1_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm2), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov2_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm3), &decode_val_set_size },
};

static const GoSignature go_x64_lea_mov3_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm4), &decode_val_set_size },
};

static const GoSignature go_x64_mov0_lea_signature[] = {
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm0), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_mov1_lea_signature[] = {
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm1), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_mov2_lea_signature[] = {
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm3), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_mov3_lea_signature[] = {
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 64, mov_imm4), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
};

static const GoSignature go_x64_table0_signature[] = {
	// lea   reg, [table_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, reg
	{ &go_asm_pattern_name(x86, 64, mov_reg0), &decode_from_table },
};

static const GoSignature go_x64_table1_signature[] = {
	// lea   reg, [table_offset]
	{ &go_asm_pattern_name(x86, 64, lea), &decode_ptr_set_addr },
	// mov   reg, reg
	{ &go_asm_pattern_name(x86, 64, mov_reg1), &decode_from_table },
};

static const GoSignatureTable go_x64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov0_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov1_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov0_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov1_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov2_signature),
	GO_SIG_TABLE_ENTRY(go_x64_lea_mov3_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov0_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov1_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov2_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_mov3_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x64_table0_signature),
	GO_SIG_TABLE_ENTRY(go_x64_table1_signature),
};

static ut32 golang_recover_string_x64(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_x64_signatures, RZ_ARRAY_SIZE(go_x64_signatures), 0);
}

go_asm_pattern_define(x86, 32, lea, "\x8d\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00", true);
go_asm_pattern_define(x86, 32, mov_imm0, "\xc7\x00\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 32, mov_imm1, "\xc7\x00\x00\x00\x00\x00\x00\x00", "\xff\x00\x00\x00\x00\x00\x00\x00", false);
go_asm_pattern_define(x86, 32, mov_reg0, "\x89\x00\x00", "\xff\x00\x00", false);
go_asm_pattern_define(x86, 32, mov_reg1, "\x89\x00\x00\x00", "\xff\x00\x00\x00", false);

static const GoSignature go_x86_lea_mov0_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 32, mov_reg0), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x86_lea_mov1_mov_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   [esp/rsp + 0x..], reg
	{ &go_asm_pattern_name(x86, 32, mov_reg1), NULL },
	// mov   [esp/rsp + 0x..], string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x86_lea_mov0_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm0), &decode_val_set_size },
};

static const GoSignature go_x86_lea_mov1_signature[] = {
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm1), &decode_val_set_size },
};

static const GoSignature go_x86_mov_lea_signature[] = {
	// mov   reg, string_size
	{ &go_asm_pattern_name(x86, 32, mov_imm0), &decode_val_set_size },
	// lea   reg, [string_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
};

static const GoSignature go_x86_table_signature[] = {
	// lea   reg, [table_offset]
	{ &go_asm_pattern_name(x86, 32, lea), &decode_disp_set_addr },
	// mov   reg, reg
	{ &go_asm_pattern_name(x86, 32, mov_reg0), &decode_from_table },
};

static const GoSignatureTable go_x86_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov0_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov1_mov_signature),
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov0_signature),
	GO_SIG_TABLE_ENTRY(go_x86_lea_mov1_signature),
	GO_SIG_TABLE_ENTRY(go_x86_mov_lea_signature),
	GO_SIG_TABLE_ENTRY(go_x86_table_signature),
};

static ut32 golang_recover_string_x86(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_x86_signatures, RZ_ARRAY_SIZE(go_x86_signatures), 0);
}

go_asm_pattern_define(arm, 64, adrp, "\x00\x00\x00\x80", "\x00\x00\x00\x8f", true);
go_asm_pattern_define(arm, 64, add, "\x00\x00\x00\x01", "\x00\x00\x00\x6f", false);
go_asm_pattern_define(arm, 64, orr, "\x00\x00\x00\x22", "\x00\x00\x80\x6f", false);
go_asm_pattern_define(arm, 64, movz, "\x00\x00\x80\x42", "\x00\x00\x80\x6f", false);
go_asm_pattern_define(arm, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);

static const GoSignature go_arm64_adrp_add_str_orr_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// orr    reg1, 0, string_size
	{ &go_asm_pattern_name(arm, 64, orr), &decode_val_set_size },
};

static const GoSignature go_arm64_adrp_add_str_movz_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// movz   reg1, string_size
	{ &go_asm_pattern_name(arm, 64, movz), &decode_val_set_size },
};

static const GoSignature go_arm64_orr_str_adrp_add_signature[] = {
	// orr    reg1, 0, string_size
	{ &go_asm_pattern_name(arm, 64, orr), &decode_val_set_size },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
};

static const GoSignature go_arm64_movz_str_adrp_add_signature[] = {
	// movz   reg1, string_size
	{ &go_asm_pattern_name(arm, 64, movz), &decode_val_set_size },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), NULL },
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
};

static const GoSignature go_arm64_adrp_add_orr_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// orr    reg1, 0, string_size
	{ &go_asm_pattern_name(arm, 64, orr), &decode_val_set_size },
};

static const GoSignature go_arm64_adrp_add_movz_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// movz   reg1, string_size
	{ &go_asm_pattern_name(arm, 64, movz), &decode_val_set_size },
};

static const GoSignature go_arm64_table_signature[] = {
	// adrp   reg0, base_str
	{ &go_asm_pattern_name(arm, 64, adrp), &decode_ptr_set_addr },
	// add    reg0, reg0, offset_str
	{ &go_asm_pattern_name(arm, 64, add), &decode_val_add_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 64, any), &decode_from_table },
};

static const GoSignatureTable go_arm64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_str_orr_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_str_movz_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_orr_str_adrp_add_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_movz_str_adrp_add_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_orr_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_adrp_add_movz_signature),
	GO_SIG_TABLE_ENTRY(go_arm64_table_signature),
};

static ut32 golang_recover_string_arm64(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_arm64_signatures, RZ_ARRAY_SIZE(go_arm64_signatures), 4);
}

static bool decode_ldr_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	ut8 tmp[4];
	ut64 addr = 0;
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);

	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	addr = aop.ptr;
	rz_analysis_op_fini(&aop);
	if (!addr || addr == UT64_MAX) {
		return false;
	}

	int nread = rz_io_nread_at(core->io, addr, tmp, sizeof(tmp));
	if (nread < 0 || (!core->io->ff && (size_t)nread != sizeof(tmp))) {
		return false;
	}
	info->addr = rz_read_ble32(tmp, big_endian);
	return true;
}

go_asm_pattern_define(arm, 32, ldr, "\x00\x00\x9f\xe5", "\x00\x00\x9f\xe5", true);
go_asm_pattern_define(arm, 32, mov, "\x00\x00\xa0\xe3", "\x00\x00\xa0\xe3", false);
go_asm_pattern_define(arm, 32, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);

static const GoSignature go_arm32_ldr_str_mov_signature[] = {
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 32, any), NULL },
	// mov    reg1, string_size
	{ &go_asm_pattern_name(arm, 32, mov), &decode_val_set_size },
};

static const GoSignature go_arm32_mov_str_ldr_signature[] = {
	// mov    reg1, string_size
	{ &go_asm_pattern_name(arm, 32, mov), &decode_val_set_size },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 32, any), NULL },
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
};

static const GoSignature go_arm32_ldr_mov_signature[] = {
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
	// mov    reg1, string_size
	{ &go_asm_pattern_name(arm, 32, mov), &decode_val_set_size },
};

static const GoSignature go_arm32_table_signature[] = {
	// ldr    reg0, string_offset
	{ &go_asm_pattern_name(arm, 32, ldr), &decode_ldr_set_addr },
	// str    reg, [sp, ..]
	{ &go_asm_pattern_name(arm, 32, any), &decode_from_table },
};

static const GoSignatureTable go_arm32_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_arm32_ldr_str_mov_signature),
	GO_SIG_TABLE_ENTRY(go_arm32_mov_str_ldr_signature),
	GO_SIG_TABLE_ENTRY(go_arm32_ldr_mov_signature),
	GO_SIG_TABLE_ENTRY(go_arm32_table_signature),
};

static ut32 golang_recover_string_arm32(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_arm32_signatures, RZ_ARRAY_SIZE(go_arm32_signatures), 4);
}

static bool decode_lui_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr = aop.val;
	info->addr <<= 16;
	rz_analysis_op_fini(&aop);
	return true;
}

go_asm_pattern_define(mips, 32, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);
go_asm_pattern_define(mipsbe, 32, addiu, "\x24\x00\x00\x00", "\xff\x00\x00\x00", false);
go_asm_pattern_define(mipsle, 32, addiu, "\x00\x00\x00\x24", "\x00\x00\x00\xff", false);
go_asm_pattern_define(mipsbe, 32, lui, "\x3c\x00\x00\x00", "\xff\x00\x00\x00", true);
go_asm_pattern_define(mipsle, 32, lui, "\x00\x00\x00\x3c", "\x00\x00\x00\xff", true);

// ---- LE ----
static const GoSignature go_mipsle32_lui_addiu_sw_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsle32_addiu_sw_lui_addiu_signature[] = {
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_set_size },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
};

static const GoSignature go_mipsle32_lui_addiu_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsle32_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), &decode_from_table },
};

static const GoSignatureTable go_mipsle32_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsle32_lui_addiu_sw_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle32_addiu_sw_lui_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle32_lui_addiu_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle32_table_signature),
};

// ---- BE ----
static const GoSignature go_mipsbe32_lui_addiu_sw_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsbe32_addiu_sw_lui_addiu_signature[] = {
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_set_size },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
};

static const GoSignature go_mipsbe32_lui_addiu_addiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
	// addiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_set_size },
};

static const GoSignature go_mipsbe32_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, lui), &decode_lui_set_addr },
	// addiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 32, addiu), &decode_val_add_addr },
	// sw    v0, 0x08(at)
	{ &go_asm_pattern_name(mips, 32, any), &decode_from_table },
};

static const GoSignatureTable go_mipsbe32_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsbe32_lui_addiu_sw_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe32_addiu_sw_lui_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe32_lui_addiu_addiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe32_table_signature),
};

static ut32 golang_recover_string_mips32(GoStrRecover *ctx) {
	if (rz_asm_is_big_endian_set(ctx->core->rasm)) {
		return golang_recover_string_with_table(ctx, go_mipsbe32_signatures, RZ_ARRAY_SIZE(go_mipsbe32_signatures), 4);
	}
	return golang_recover_string_with_table(ctx, go_mipsle32_signatures, RZ_ARRAY_SIZE(go_mipsle32_signatures), 4);
}

go_asm_pattern_define(mips, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);
go_asm_pattern_define(mipsbe, 64, daddu, "\x00\x00\x00\x2d", "\x00\x00\x00\xff", false);
go_asm_pattern_define(mipsle, 64, daddu, "\x2d\x00\x00\x00", "\xff\x00\x00\x00", false);
go_asm_pattern_define(mipsbe, 64, daddiu, "\x64\x00\x00\x00", "\xfc\x00\x00\x00", false);
go_asm_pattern_define(mipsle, 64, daddiu, "\x00\x00\x00\x64", "\x00\x00\x00\xfc", false);
go_asm_pattern_define(mipsbe, 64, move, "\x64\x00\x00\x00", "\xff\xe0\x00\x00", false);
go_asm_pattern_define(mipsle, 64, move, "\x00\x00\x00\x64", "\x00\x00\xe0\xff", false);
go_asm_pattern_define(mipsbe, 64, lui, "\x3c\x00\x00\x00", "\xff\x00\x00\x00", true);
go_asm_pattern_define(mipsle, 64, lui, "\x00\x00\x00\x3c", "\x00\x00\x00\xff", true);

// ---- LE ----
static const GoSignature go_mipsle64_lui_daddu_daddiu_sd_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsle64_daddiu_sd_lui_daddu_daddiu_signature[] = {
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 64, move), &decode_val_set_size },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
};

static const GoSignature go_mipsle64_lui_daddu_daddiu_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsle, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsle64_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsle, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsle, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsle, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), &decode_from_table },
};

static const GoSignatureTable go_mipsle64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsle64_lui_daddu_daddiu_sd_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle64_daddiu_sd_lui_daddu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle64_lui_daddu_daddiu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsle64_table_signature),
};

// ---- BE ----
static const GoSignature go_mipsbe64_lui_daddu_daddiu_sd_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsbe64_daddiu_sd_lui_daddu_daddiu_signature[] = {
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 64, move), &decode_val_set_size },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), NULL },
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
};

static const GoSignature go_mipsbe64_lui_daddu_daddiu_daddiu_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
	// daddiu v0, zero, string_size
	{ &go_asm_pattern_name(mipsbe, 64, move), &decode_val_set_size },
};

static const GoSignature go_mipsbe64_table_signature[] = {
	// lui   v0, high_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, lui), &decode_lui_set_addr },
	// daddu v0, v0, gp
	{ &go_asm_pattern_name(mipsbe, 64, daddu), NULL },
	// daddiu v0, v0, low_string_offset
	{ &go_asm_pattern_name(mipsbe, 64, daddiu), &decode_val_add_addr },
	// sd    v0, 8(at)
	{ &go_asm_pattern_name(mips, 64, any), &decode_from_table },
};

static const GoSignatureTable go_mipsbe64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_mipsbe64_lui_daddu_daddiu_sd_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe64_daddiu_sd_lui_daddu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe64_lui_daddu_daddiu_daddiu_signature),
	GO_SIG_TABLE_ENTRY(go_mipsbe64_table_signature),
};

static ut32 golang_recover_string_mips64(GoStrRecover *ctx) {
	if (rz_asm_is_big_endian_set(ctx->core->rasm)) {
		return golang_recover_string_with_table(ctx, go_mipsbe64_signatures, RZ_ARRAY_SIZE(go_mipsbe64_signatures), 4);
	}
	return golang_recover_string_with_table(ctx, go_mipsle64_signatures, RZ_ARRAY_SIZE(go_mipsle64_signatures), 4);
}

go_asm_pattern_define(ppc, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);
go_asm_pattern_define(ppcle, 64, lis, "\x00\x00\x00\x3c", "\x00\x00\x00\xfc", true);
go_asm_pattern_define(ppcbe, 64, lis, "\x3c\x00\x00\x00", "\xfc\x00\x00\x00", true);
go_asm_pattern_define(ppcle, 64, addi, "\x00\x00\x00\x38", "\x00\x00\x00\xfc", false);
go_asm_pattern_define(ppcbe, 64, addi, "\x38\x00\x00\x00", "\xfc\x00\x00\x00", false);
go_asm_pattern_define(ppcle, 64, li, "\x00\x00\x00\x38", "\x00\x00\x1f\xfc", false);
go_asm_pattern_define(ppcbe, 64, li, "\x38\x00\x00\x00", "\xfc\x1f\x00\x00", false);

// ---- LE ----
static const GoSignature go_ppcle64_lis_addi_std_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcle, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcle64_li_std_lis_addi_signature[] = {
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcle, 64, li), &decode_val_set_size },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_ppcle64_lis_addi_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcle, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcle64_table_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcle, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcle, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), &decode_from_table },
};

static const GoSignatureTable go_ppcle64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_ppcle64_lis_addi_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcle64_lis_addi_std_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcle64_li_std_lis_addi_signature),
	GO_SIG_TABLE_ENTRY(go_ppcle64_table_signature),
};

// ---- BE ----
static const GoSignature go_ppcbe64_lis_addi_std_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcbe, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcbe64_li_std_lis_addi_signature[] = {
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcbe, 64, li), &decode_val_set_size },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), NULL },
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_ppcbe64_lis_addi_li_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
	// li    r3, string_size
	{ &go_asm_pattern_name(ppcbe, 64, li), &decode_val_set_size },
};

static const GoSignature go_ppcbe64_table_signature[] = {
	// lis   r3, high_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, lis), &decode_val_set_addr },
	// addi  r3, r3, low_string_offset
	{ &go_asm_pattern_name(ppcbe, 64, addi), &decode_val_add_addr },
	// std   r3, 0x20(r1)
	{ &go_asm_pattern_name(ppc, 64, any), &decode_from_table },
};

static const GoSignatureTable go_ppcbe64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_ppcbe64_lis_addi_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcbe64_lis_addi_std_li_signature),
	GO_SIG_TABLE_ENTRY(go_ppcbe64_li_std_lis_addi_signature),
	GO_SIG_TABLE_ENTRY(go_ppcbe64_table_signature),
};

static ut32 golang_recover_string_ppc64(GoStrRecover *ctx) {
	if (rz_asm_is_big_endian_set(ctx->core->rasm)) {
		return golang_recover_string_with_table(ctx, go_ppcbe64_signatures, RZ_ARRAY_SIZE(go_ppcbe64_signatures), 4);
	}
	return golang_recover_string_with_table(ctx, go_ppcle64_signatures, RZ_ARRAY_SIZE(go_ppcle64_signatures), 4);
}

static bool decode_auipc_set_addr(RzCore *core, GoStrInfo *info, ut64 pc, const ut8 *buffer, const ut32 size) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	if (rz_analysis_op(core->analysis, &aop, pc, buffer, size, RZ_ANALYSIS_OP_MASK_BASIC) < 1) {
		rz_analysis_op_fini(&aop);
		return false;
	}
	info->addr = pc + aop.val;
	rz_analysis_op_fini(&aop);
	return true;
}

go_asm_pattern_define(riscv, 64, auipc, "\x17\x00\x00\x00", "\x7f\x00\x00\x00", true);
go_asm_pattern_define(riscv, 64, addi, "\x13\x00\x00\x00", "\x7f\x00\x00\x00", false);
go_asm_pattern_define(riscv, 64, addiw, "\x1b\x00\x00\x00", "\x7f\x70\x00\x00", false);
go_asm_pattern_define(riscv, 64, li, "\x13\x00\x00\x00", "\x7f\x80\x0F\x00", false);
go_asm_pattern_define(riscv, 64, any, "\x00\x00\x00\x00", "\x00\x00\x00\x00", false);

static const GoSignature go_riscv64_auipc_add_sd_addiw_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// addiw gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, addiw), &decode_val_set_size },
};

static const GoSignature go_riscv64_auipc_add_sd_li_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// li    gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, li), &decode_val_set_size },
};

static const GoSignature go_riscv64_li_sd_auipc_add_signature[] = {
	// li    gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, li), &decode_val_set_size },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_riscv64_addiw_sd_auipc_add_signature[] = {
	// addiw gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, addiw), &decode_val_set_size },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), NULL },
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
};

static const GoSignature go_riscv64_auipc_add_addiw_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// addiw gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, addiw), &decode_val_set_size },
};

static const GoSignature go_riscv64_auipc_add_li_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// li    gp, zero, string_size
	{ &go_asm_pattern_name(riscv, 64, li), &decode_val_set_size },
};

static const GoSignature go_riscv64_table_signature[] = {
	// auipc gp, high_string_offset
	{ &go_asm_pattern_name(riscv, 64, auipc), &decode_auipc_set_addr },
	// addi  gp, gp, low_string_offset
	{ &go_asm_pattern_name(riscv, 64, addi), &decode_val_add_addr },
	// sd    gp, 8(sp)
	{ &go_asm_pattern_name(riscv, 64, any), &decode_from_table },
};

static const GoSignatureTable go_riscv64_signatures[] = {
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_sd_addiw_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_sd_li_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_li_sd_auipc_add_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_addiw_sd_auipc_add_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_addiw_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_auipc_add_li_signature),
	GO_SIG_TABLE_ENTRY(go_riscv64_table_signature),
};

static ut32 golang_recover_string_riscv64(GoStrRecover *ctx) {
	return golang_recover_string_with_table(ctx, go_riscv64_signatures, RZ_ARRAY_SIZE(go_riscv64_signatures), 4);
}

// Sometimes the data-structures has strings, but these are stored in tables where
// the first offset is always the pointer to the squashed strings and the next word
// is the size of the string
static void core_recover_golang_strings_from_data_pointers(RzCore *core, GoStrRecover *ctx) {
	rz_core_notify_begin(core, "Recovering go strings from bin maps");

	ut32 bits = rz_asm_get_bits(core->rasm);
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);
	const ut32 word_size = bits / 8;
	void **iter;
	RzBinMap *map;
	ut8 *buffer = NULL;
	ut64 string_addr, string_size;
	RzBinObject *object = rz_bin_cur_object(core->bin);
	RzPVector *map_vec = object ? rz_bin_object_get_maps(object) : NULL;
	if (!map_vec) {
		RZ_LOG_ERROR("Failed to get the RzBinMap list\n");
		goto end;
	}

	buffer = malloc(GO_MAX_TABLE_SIZE);
	if (!buffer) {
		RZ_LOG_ERROR("Failed to allocate table buffer\n");
		goto end;
	}

	rz_pvector_foreach (map_vec, iter) {
		map = *iter;
		if (!rz_bin_map_is_data(map) || map->psize < (word_size * 2)) {
			continue;
		}

		ut64 current = map->vaddr;
		ut64 end = map->vaddr + map->psize;

		do {
			size_t length = RZ_MIN((end - current), GO_MAX_TABLE_SIZE);
			if (length < (word_size * 2)) {
				break;
			}

			if (rz_io_nread_at(core->io, current, buffer, length) < 0) {
				RZ_LOG_ERROR("Failed to read map at address %" PFMT64x "\n", current);
				break;
			}

			length -= word_size;
			for (size_t i = 0; i < length; i += word_size) {
				string_addr = rz_read_ble(buffer + i, big_endian, bits);
				string_size = rz_read_ble(buffer + i + word_size, big_endian, bits);
				if (!string_addr || !string_size) {
					continue;
				} else if (word_size == sizeof(ut32) && string_addr == UT32_MAX) {
					continue;
				} else if (word_size == sizeof(ut64) && string_addr == UT64_MAX) {
					continue;
				}
				if (recover_string_at(ctx, string_addr, string_size)) {
					rz_analysis_xrefs_set(core->analysis, current + i, string_addr, RZ_ANALYSIS_XREF_TYPE_STRING);
				}
			}
			current += length;
		} while (current < end);
	}

end:
	free(buffer);
	rz_core_notify_done(core, "Recovering go strings from bin maps");
}

/**
 * \brief Scans basic blocks of a single function to recover Golang string references.
 *
 * \param ctx         String recovery context
 * \param func        Function to scan
 * \param recover_cb  Architecture-specific instruction matcher callback
 * \param min_op_size Minimum instruction size fallback
 * \param bb_buf      Reusable basic block byte buffer
 * \param bb_buf_cap  Capacity of \p bb_buf
 * \return false on allocation failure, true otherwise
 */
static bool resolve_golang_strings_in_fcn(GoStrRecover *ctx, RzAnalysisFunction *func, GoStrRecoverCb recover_cb,
	ut32 min_op_size, ut8 **bb_buf, ut32 *bb_buf_cap) {
	RzCore *core = ctx->core;
	void **vit;
	rz_pvector_foreach (func->bbs, vit) {
		RzAnalysisBlock *block = (RzAnalysisBlock *)*vit;
		if (block->size == 0) {
			continue;
		}
		if (block->size > *bb_buf_cap) {
			ut8 *new_buf = realloc(*bb_buf, block->size);
			if (!new_buf) {
				RZ_LOG_ERROR("Failed to allocate basic block bytes buffer\n");
				return false;
			}
			*bb_buf = new_buf;
			*bb_buf_cap = block->size;
		}
		int nread = rz_io_nread_at(core->io, block->addr, *bb_buf, block->size);
		if (nread < 0) {
			RZ_LOG_ERROR("Failed to read function basic block at address %" PFMT64x "\n", block->addr);
			continue;
		}
		if (!core->io->ff && (ut64)nread != block->size) {
			continue;
		}

		if (block->ninstr > 0 && block->size <= UT16_MAX &&
			block->ninstr - 1 <= block->op_pos_size) {
			ctx->op_size = 1;
			for (int idx = 0; idx < block->ninstr; idx++) {
				ut16 i = rz_analysis_block_get_op_offset(block, idx);
				if (i >= block->size) {
					break;
				}
				ctx->pc = block->addr + i;
				ctx->bytes = *bb_buf + i;
				ctx->size = block->size - i;
				recover_cb(ctx);
			}
		} else {
			ctx->op_size = 0;
			for (ut32 i = 0; i < block->size;) {
				ctx->pc = block->addr + i;
				ctx->bytes = *bb_buf + i;
				ctx->size = block->size - i;

				ut32 nlen = recover_cb(ctx);
				i += RZ_MAX(nlen, min_op_size);
			}
		}
	}
	return true;
}

static void resolve_golang_strings(RzCore *core, RzAnalysisFunction *single_fcn) {
	RzList /*<RzAnalysisFunction *>*/ *fcns = single_fcn ? NULL : rz_analysis_function_list(core->analysis);
	if (!single_fcn && !fcns) {
		return;
	}

	const char *asm_arch = rz_config_get(core->config, "asm.arch");
	ut32 asm_bits = rz_config_get_i(core->config, "asm.bits");
	GoStrRecoverCb recover_cb = NULL;
	ut8 *bb_buf = NULL;
	ut32 bb_buf_cap = 0;
	ut32 min_op_size = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE);
	GoStrRecover ctx = { 0 };
	ctx.core = core;

	if (!single_fcn) {
		core_recover_golang_strings_from_data_pointers(core, &ctx);
		rz_core_notify_begin(core, "Analyze all instructions to recover all strings used in sym.go.*");
	}
	if (RZ_STR_ISNOTEMPTY(asm_arch)) {
		if (!strcmp(asm_arch, "x86")) {
			switch (asm_bits) {
			case 32:
				recover_cb = &golang_recover_string_x86;
				break;
			case 64:
				recover_cb = &golang_recover_string_x64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "arm")) {
			switch (asm_bits) {
			case 32:
				recover_cb = &golang_recover_string_arm32;
				break;
			case 64:
				recover_cb = &golang_recover_string_arm64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "mips")) {
			switch (asm_bits) {
			case 32:
				recover_cb = &golang_recover_string_mips32;
				break;
			case 64:
				recover_cb = &golang_recover_string_mips64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "riscv")) {
			switch (asm_bits) {
			case 64:
				recover_cb = &golang_recover_string_riscv64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "ppc")) {
			switch (asm_bits) {
			case 64:
				recover_cb = &golang_recover_string_ppc64;
				break;
			default:
				if (!single_fcn) {
					RZ_LOG_WARN("golang: string recovery for %s bits %d is not implemented.\n", asm_arch, asm_bits);
				}
				break;
			}
		} else if (!strcmp(asm_arch, "sysz")) {
			// sysz uses strings that are all null terminated
			// also they are already handled by rizin.
			// example: 'larl  %r0, str.XXXX' with the correct length.
			if (!single_fcn) {
				rz_core_notify_done(core, "Analyze all instructions to recover all strings used in sym.go.*");
			}
			goto end;
		}
	}

	if (!recover_cb) {
		if (!single_fcn) {
			rz_core_notify_error(core, "Cannot resolve go strings because arch '%s:%u' is not supported.",
				asm_arch ? asm_arch : "", asm_bits);
		}
		goto end;
	}

	if (single_fcn) {
		resolve_golang_strings_in_fcn(&ctx, single_fcn, recover_cb, min_op_size, &bb_buf, &bb_buf_cap);
	} else {
		RzListIter *lit;
		RzAnalysisFunction *func;
		rz_list_foreach (fcns, lit, func) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			if (!resolve_golang_strings_in_fcn(&ctx, func, recover_cb, min_op_size, &bb_buf, &bb_buf_cap)) {
				goto end;
			}
		}
		rz_core_notify_done(core, "Analyze all instructions to recover all strings used in sym.go.*");
		rz_core_notify_done(core, "Recovered %d strings from the sym.go.* functions.", ctx.n_recovered);
	}

end:
	free(bb_buf);
	free(ctx.raw_buf);
	free(ctx.flag_buf);
}

/**
 * \brief Checks whether a function corresponds to a recovered Golang function.
 *
 * \param core RzCore pointer
 * \param fcn  Function to inspect
 * \return true if \p fcn has a `sym.go.*` name, a `golang*` calling convention,
 *         or a `sym.go.*` flag at its entry address
 */
RZ_IPI bool rz_core_analysis_is_golang_fcn(RZ_NONNULL RzCore *core, RZ_NONNULL RzAnalysisFunction *fcn) {
	rz_return_val_if_fail(core && fcn, false);
	if (fcn->name && !strncmp(fcn->name, "sym.go.", 7)) {
		return true;
	}
	if (fcn->cc && !strncmp(fcn->cc, "golang", 6)) {
		return true;
	}
	if (core->flags) {
		const RzList /*<RzFlagItem *>*/ *flags = rz_flag_get_list(core->flags, fcn->addr);
		RzListIter *it;
		RzFlagItem *item;
		rz_list_foreach (flags, it, item) {
			if (item->name && !strncmp(item->name, "sym.go.", 7)) {
				return true;
			}
		}
	}
	return false;
}

/**
 * \brief      Attempts to recover golang strings referenced in a single function
 *
 * \param      core  The RzCore struct to use
 * \param      fcn   The function to scan for golang string references
 */
RZ_API void rz_core_analysis_resolve_golang_fcn_strings(RzCore *core, RzAnalysisFunction *fcn) {
	rz_return_if_fail(core && core->analysis && core->io && fcn);
	resolve_golang_strings(core, fcn);
}

/**
 * \brief      Attempts to recover all golang string
 *
 * \param      core  The RzCore struct to use
 */
RZ_API void rz_core_analysis_resolve_golang_strings(RzCore *core) {
	rz_return_if_fail(core && core->analysis && core->io);
	resolve_golang_strings(core, NULL);
}
