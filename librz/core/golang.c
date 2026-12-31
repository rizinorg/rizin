// SPDX-FileCopyrightText: 2022-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "core_private.h"

#define GO_MAX_STRING_SIZE 0x4000
#define GO_MAX_TABLE_SIZE  0x10000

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

typedef struct go_pc_line_table_t {
	RzIO *io;
	ut64 vaddr;
	ut32 size;
	ut16 version;
	bool big_endian;
	ut64 text_start;
	// quantum is the min instruction size for the program counter.
	// i386: 1, amd64: 1, wasm: 1, s390x: 2, arm: 4, arm64: 4, mips: 4, mips: 4, ppc: 4, riscv: 4
	ut32 quantum;
	ut32 ptrsize;
	ut32 nfunctab;
	ut32 nfiletab;
	ut32 functabsize;
	// data offsets
	ut64 funcnametab;
	ut64 cutab;
	ut64 filetab;
	ut64 pctab;
	ut64 funcdata;
	ut64 functab;
} GoPcLnTab;

#define GO_BB_MAX_STACK_SLOTS     64
#define GO_BB_MAX_RECOVERED_XREFS 64
#define GO_BB_MAX_REGS            32
#define GO_BASE_ABS               (-2)

typedef enum {
	GO_BB_TRACK_NONE = 0,
	GO_BB_TRACK_X86_32,
	GO_BB_TRACK_X86_64,
	GO_BB_TRACK_ARM32,
	GO_BB_TRACK_ARM64,
	GO_BB_TRACK_RISCV64,
	GO_BB_TRACK_PPC64,
} GoBbTrackMode;

typedef enum {
	GO_VAL_NONE = 0,
	GO_VAL_PTR,
	GO_VAL_IMM,
	GO_VAL_ADRP,
	GO_VAL_LUI,
	GO_VAL_MOVW,
} GoValKind;

typedef struct go_tracked_val_t {
	GoValKind kind;
	ut64 val; ///< pointer address, ADRP page base, or string length
	ut64 xref_pc; ///< instruction address for string xref
} GoTrackedVal;

typedef struct go_stack_slot_t {
	int base_reg; ///< canonical base register id, or GO_BASE_ABS
	st64 disp;
	GoTrackedVal val;
} GoStackSlot;

typedef struct go_recovered_xref_t {
	ut64 xref_pc;
	ut64 addr;
	ut64 size;
	bool from_table;
} GoRecoveredXref;

typedef struct go_bb_str_state_t {
	GoTrackedVal regs[GO_BB_MAX_REGS];
	GoStackSlot slots[GO_BB_MAX_STACK_SLOTS];
	size_t n_slots;
	GoRecoveredXref recovered[GO_BB_MAX_RECOVERED_XREFS];
	size_t n_recovered;
} GoBbStrState;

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
	GoBbTrackMode track_mode;
	GoBbStrState *bb_state;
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

ut32 go_func_tab_field_size(GoPcLnTab *pclntab) {
	if (pclntab->version >= GO_1_18) {
		return 4;
	}
	return pclntab->ptrsize;
}

ut64 go_uintptr(GoPcLnTab *pclntab, ut8 *bytes) {
	if (pclntab->ptrsize == 4) {
		return rz_read_ble32(bytes, pclntab->big_endian);
	}
	return rz_read_ble64(bytes, pclntab->big_endian);
}

ut64 go_offset(GoPcLnTab *pclntab, ut32 n_word) {
	ut8 bytes[8];
	ut64 location = pclntab->vaddr + 8 + (n_word * pclntab->ptrsize);
	if (0 > rz_io_nread_at(pclntab->io, location, bytes, sizeof(bytes))) {
		return UT64_MAX;
	}
	return go_uintptr(pclntab, bytes);
}

ut64 go_data(GoPcLnTab *pclntab, ut32 n_word) {
	ut64 offset = go_offset(pclntab, n_word);
	if (offset == UT64_MAX) {
		return UT64_MAX;
	}
	return pclntab->vaddr + offset;
}

static const char *pclntab_version_str(GoPcLnTab *pclntab) {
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
static bool is_pclntab_valid(GoPcLnTab *pclntab) {
	ut64 begin = pclntab->vaddr + 8;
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
	} else if (pclntab->functabsize >= (pclntab->size - 8)) {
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

static void add_new_func_symbol(RzCore *core, const char *name, ut64 vaddr) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o || !bf->o->symbols) {
		return;
	}
	ut64 paddr = rz_io_v2p(core->io, vaddr);
	RzBinSymbol *symbol = rz_bin_symbol_new(name, paddr, vaddr);
	if (!symbol) {
		RZ_LOG_ERROR("Failed allocate new go symbol\n");
		return;
	}

	symbol->bind = RZ_BIN_BIND_GLOBAL_STR;
	symbol->type = RZ_BIN_TYPE_FUNC_STR;
	if (!rz_pvector_push(bf->o->symbols, symbol)) {
		RZ_LOG_ERROR("Failed append new go symbol to symbols list\n");
		rz_bin_symbol_free(symbol);
	}

	if (!strcmp(name, "main.main")) {
		rz_flag_set(core->flags, "main", vaddr, 1);
	}
	if (rz_golang_is_noreturn_symbol(name)) {
		rz_analysis_noreturn_add(core->analysis, NULL, vaddr);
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

static void add_new_library_from_name(RzCore *core, const char *name) {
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
	}

	if (rz_pvector_find(bf->o->libs, libname, (RzPVectorComparator)compare_string, NULL)) {
		free(libname);
		return;
	}

	if (!rz_pvector_push(bf->o->libs, libname)) {
		RZ_LOG_ERROR("Failed append new go libname to libs list\n");
		free(libname);
	}
}

static ut32 core_recover_golang_functions_go_1_18_plus(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);
	ut8 tmp8[8];
	char name[256];
	char *flag = NULL;
	ut32 num_syms = 0;
	ut64 func_ptr = 0, func_off = 0, name_ptr = 0, name_off = 0;

	pclntab->nfunctab = (ut32)go_offset(pclntab, 0);
	pclntab->nfiletab = (ut32)go_offset(pclntab, 1);
	pclntab->funcnametab = go_data(pclntab, 3);
	pclntab->cutab = go_data(pclntab, 4);
	pclntab->filetab = go_data(pclntab, 5);
	pclntab->pctab = go_data(pclntab, 6);
	pclntab->funcdata = go_data(pclntab, 7);
	pclntab->functab = go_data(pclntab, 7);
	pclntab->functabsize = ((pclntab->nfunctab * 2) + 1) * go_func_tab_field_size(pclntab);
	pclntab->ptrsize = 4; // GO 1.18+ uses ut32 words.

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	for (ut32 i = 0, ptr = 0; i < pclntab->nfunctab; ++i, ptr += (pclntab->ptrsize * 2)) {
		ut64 offset = pclntab->functab + ptr;

		// reads the value of the function pointer
		if (0 > rz_io_nread_at(pclntab->io, offset, tmp8, sizeof(tmp8))) {
			RZ_LOG_ERROR("Failed to read go function address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		func_ptr = pclntab->text_start + go_uintptr(pclntab, tmp8);

		// reads the value of the function data offset
		if (0 > rz_io_nread_at(pclntab->io, offset + pclntab->ptrsize, tmp8, sizeof(tmp8))) {
			RZ_LOG_ERROR("Failed to read go function data address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		func_off = go_uintptr(pclntab, tmp8);

		name_ptr = pclntab->functab + func_off + pclntab->ptrsize;
		// reads the location of the function name within funcnametab
		if (0 > rz_io_nread_at(pclntab->io, name_ptr, tmp8, sizeof(ut32))) {
			RZ_LOG_ERROR("Failed to read go function name address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		name_off = pclntab->funcnametab + rz_read_ble32(tmp8, pclntab->big_endian);

		// ignore failures, we can always create a new name.
		memset(name, 0, sizeof(name));
		(void)rz_io_nread_at(pclntab->io, name_off, (ut8 *)name, sizeof(name));
		name[sizeof(name) - 1] = 0;
		RZ_LOG_INFO("Recovered symbol at 0x%08" PFMT64x " with name '%s'\n", func_ptr, name);

		add_new_library_from_name(core, name);
		if (rz_str_utf8_ansi_cols(name) > 0) {
			// always add it before filtering the name.
			add_new_func_symbol(core, name, func_ptr);
			rz_name_filter(name, 0, true);
		} else {
			rz_strf(name, "fcn.pclntab.unknown.%08" PFMT64x, func_ptr);
			add_new_func_symbol(core, name, func_ptr);
		}

		flag = rz_str_newf("sym.go.%s", name);
		rz_flag_set(core->flags, flag, func_ptr, 1);
		free(flag);

		num_syms++;
	}
	rz_flag_space_pop(core->flags);

	return num_syms;
}

static ut32 core_recover_golang_functions_go_1_16(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);
	ut8 tmp8[8];
	char name[256];
	char *flag = NULL;
	ut32 num_syms = 0;
	ut64 func_ptr = 0, func_off = 0, name_ptr = 0, name_off = 0;

	pclntab->nfunctab = (ut32)go_offset(pclntab, 0);
	pclntab->nfiletab = (ut32)go_offset(pclntab, 1);
	pclntab->funcnametab = go_data(pclntab, 2);
	pclntab->cutab = go_data(pclntab, 3);
	pclntab->filetab = go_data(pclntab, 4);
	pclntab->pctab = go_data(pclntab, 5);
	pclntab->funcdata = go_data(pclntab, 6);
	pclntab->functab = go_data(pclntab, 6);
	pclntab->functabsize = ((pclntab->nfunctab * 2) + 1) * go_func_tab_field_size(pclntab);

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	for (ut32 i = 0, ptr = 0; i < pclntab->nfunctab; ++i, ptr += (pclntab->ptrsize * 2)) {
		ut64 offset = pclntab->functab + ptr;

		// reads the value of the function pointer
		if (0 > rz_io_nread_at(pclntab->io, offset, tmp8, sizeof(tmp8))) {
			RZ_LOG_ERROR("Failed to read go function address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		func_ptr = go_uintptr(pclntab, tmp8);

		// reads the value of the function data offset
		if (0 > rz_io_nread_at(pclntab->io, offset + pclntab->ptrsize, tmp8, sizeof(tmp8))) {
			RZ_LOG_ERROR("Failed to read go function data address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		func_off = go_uintptr(pclntab, tmp8);

		name_ptr = pclntab->functab + func_off + pclntab->ptrsize;
		// reads the location of the function name within funcnametab
		if (0 > rz_io_nread_at(pclntab->io, name_ptr, tmp8, sizeof(ut32))) {
			RZ_LOG_ERROR("Failed to read go function name address at 0x%08" PFMT64x "\n", offset);
			break;
		}

		name_off = pclntab->funcnametab + rz_read_ble32(tmp8, pclntab->big_endian);

		// ignore failures, we can always create a new name.
		memset(name, 0, sizeof(name));
		(void)rz_io_nread_at(pclntab->io, name_off, (ut8 *)name, sizeof(name));
		name[sizeof(name) - 1] = 0;
		RZ_LOG_INFO("Recovered symbol at 0x%08" PFMT64x " with name '%s'\n", func_ptr, name);

		add_new_library_from_name(core, name);
		if (rz_str_utf8_ansi_cols(name) > 0) {
			// always add it before filtering the name.
			add_new_func_symbol(core, name, func_ptr);
			rz_name_filter(name, 0, true);
		} else {
			rz_strf(name, "fcn.pclntab.unknown.%08" PFMT64x, func_ptr);
			add_new_func_symbol(core, name, func_ptr);
		}

		flag = rz_str_newf("sym.go.%s", name);
		rz_flag_set(core->flags, flag, func_ptr, 1);
		free(flag);

		num_syms++;
	}
	rz_flag_space_pop(core->flags);

	return num_syms;
}

// Valid for golang 1.2 -> 1.15
static ut32 core_recover_golang_functions_go_1_2(RzCore *core, GoPcLnTab *pclntab) {
	const char *go_ver = pclntab_version_str(pclntab);
	rz_core_notify_done(core, "Found %s pclntab data.", go_ver);
	ut8 tmp8[8];
	char name[256];
	char *flag = NULL;
	ut32 num_syms = 0;
	ut64 func_ptr = 0, func_off = 0, name_ptr = 0, name_off = 0;

	if (0 > rz_io_nread_at(pclntab->io, pclntab->vaddr + 8, tmp8, sizeof(tmp8))) {
		return 0;
	}

	pclntab->nfunctab = (ut32)go_uintptr(pclntab, tmp8);
	pclntab->functab = pclntab->vaddr + 8 + pclntab->ptrsize;
	pclntab->functabsize = ((pclntab->nfunctab * 2) + 1) * go_func_tab_field_size(pclntab);

	if (0 > rz_io_nread_at(pclntab->io, pclntab->functab + pclntab->functabsize, tmp8, sizeof(ut32))) {
		RZ_LOG_ERROR("Failed to read go functab at 0x%08" PFMT64x "\n", pclntab->functab);
		return 0;
	}

	pclntab->filetab = pclntab->vaddr + rz_read_ble32(tmp8, pclntab->big_endian);
	if (0 > rz_io_nread_at(pclntab->io, pclntab->filetab, tmp8, sizeof(ut32))) {
		RZ_LOG_ERROR("Failed to read go filetab at 0x%08" PFMT64x "\n", pclntab->filetab);
		return 0;
	}
	pclntab->nfiletab = rz_read_ble32(tmp8, pclntab->big_endian);

	if (!is_pclntab_valid(pclntab)) {
		rz_core_notify_error(core, "Invalid %s pclntab (invalid table).", go_ver);
		return 0;
	}

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	for (ut32 i = 0, ptr = 0; i < pclntab->nfunctab; ++i, ptr += (pclntab->ptrsize * 2)) {
		ut64 offset = pclntab->functab + ptr;

		// reads the value of the function pointer
		if (0 > rz_io_nread_at(pclntab->io, offset, tmp8, sizeof(tmp8))) {
			RZ_LOG_ERROR("Failed to read go function address at 0x%08" PFMT64x "\n", offset);
			break;
		}
		func_ptr = go_uintptr(pclntab, tmp8);

		// reads the value of the function data offset
		if (0 > rz_io_nread_at(pclntab->io, offset + pclntab->ptrsize, tmp8, sizeof(tmp8))) {
			RZ_LOG_ERROR("Failed to read go function address data at 0x%08" PFMT64x "\n", offset);
			break;
		}
		func_off = go_uintptr(pclntab, tmp8);

		name_ptr = pclntab->vaddr + func_off + pclntab->ptrsize;
		// reads the location of the function name within funcnametab
		if (0 > rz_io_nread_at(pclntab->io, name_ptr, tmp8, sizeof(ut32))) {
			RZ_LOG_ERROR("Failed to read go function name address at 0x%08" PFMT64x "\n", offset);
			break;
		}

		name_off = pclntab->vaddr + rz_read_ble32(tmp8, pclntab->big_endian);

		// ignore failures, we can always create a new name.
		memset(name, 0, sizeof(name));
		(void)rz_io_nread_at(pclntab->io, name_off, (ut8 *)name, sizeof(name));
		name[sizeof(name) - 1] = 0;
		RZ_LOG_INFO("Recovered symbol at 0x%08" PFMT64x " with name '%s'\n", func_ptr, name);

		add_new_library_from_name(core, name);
		if (rz_str_utf8_ansi_cols(name) > 0) {
			// always add it before filtering the name.
			add_new_func_symbol(core, name, func_ptr);
			rz_name_filter(name, 0, true);
		} else {
			rz_strf(name, "fcn.pclntab.unknown.%08" PFMT64x, func_ptr);
			add_new_func_symbol(core, name, func_ptr);
		}

		flag = rz_str_newf("sym.go.%s", name);
		rz_flag_set(core->flags, flag, func_ptr, 1);
		free(flag);

		num_syms++;
	}
	rz_flag_space_pop(core->flags);

	return num_syms;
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

static bool pclntab_offsets_valid(GoPcLnTab *pclntab, ut32 hdr_size, ut32 base_word, ut64 nfunc, ut64 ftab_field_sz) {
	ut64 offs[5];
	for (ut32 i = 0; i < 5; i++) {
		offs[i] = go_offset(pclntab, base_word + i);
		if (offs[i] < (i == 0 ? hdr_size : offs[i - 1]) || offs[i] >= pclntab->size) {
			return false;
		}
	}
	return ((nfunc * 2) + 1) * ftab_field_sz <= (ut64)pclntab->size - offs[4];
}

/**
 * \brief Infer Go 1.16/1.18+ pclntab version when the 4-byte magic is randomized.
 *
 * Obfuscators such as garble (>= v0.9.0) randomize the pclntab magic while
 * keeping the pcHeader fields and monotonic subtable offsets intact.
 */
static bool pclntab_infer_obfuscated_version(RzCore *core, GoPcLnTab *pclntab) {
	pclntab->big_endian = rz_config_get_b(core->config, "cfg.bigendian");
	ut64 nfunc = go_offset(pclntab, 0);
	if (nfunc == 0 || nfunc > 0x100000) {
		return false;
	}

	ut32 hdr_118 = 8 + 8 * pclntab->ptrsize;
	if (pclntab->size >= hdr_118) {
		ut64 text_start = go_offset(pclntab, 2);
		bool text_ok = text_start != 0 && (!pclntab->text_start || text_start == pclntab->text_start);
		if (text_ok && pclntab_offsets_valid(pclntab, hdr_118, 3, nfunc, 4)) {
			pclntab->text_start = text_start;
			pclntab->version = GO_1_20;
			return true;
		}
	}

	ut32 hdr_116 = 8 + 7 * pclntab->ptrsize;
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
	const RzPVector *sections = o ? rz_bin_object_get_sections_all(o) : NULL;
	RzPVector *symbols_vec = o ? (RzPVector *)rz_bin_object_get_symbols(o) : NULL;
	void **iter;
	RzBinSection *section;
	ut32 num_syms = 0;
	GoPcLnTab pclntab = { 0 };
	ut8 header[8] = { 0 };

	rz_pvector_foreach (sections, iter) {
		section = *iter;
		// on ELF files the pclntab sections is named .gopclntab, but on macho is __gopclntab
		if (section->vsize >= 16 && strstr(section->name, "gopclntab")) {
			pclntab.vaddr = section->vaddr;
			pclntab.size = section->vsize;
		} else if (!pclntab.text_start &&
			(!strcmp(section->name, ".text") || strstr(section->name, "__text"))) {
			pclntab.text_start = section->vaddr;
		}
	}

	if (!pclntab.vaddr) {
		RzBinSymbol *symbol;
		rz_pvector_foreach (symbols_vec, iter) {
			symbol = *iter;
			// on PE files the pclntab sections is inside .rdata, so rizin creates a symbol for it
			if (symbol->size >= 16 && !strcmp(symbol->name, "gopclntab")) {
				pclntab.vaddr = symbol->vaddr;
				pclntab.size = symbol->size;
				break;
			}
		}
	}

	if (!pclntab.vaddr) {
		rz_core_notify_done(core, "Could not find go pclntab section");
		return false;
	} else if (0 > rz_io_nread_at(core->io, pclntab.vaddr, header, sizeof(header))) {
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
		rz_core_notify_error(core, "Invalid go pclntab (unknown version: 0x%x). Please open an issue.", magic);
		return false;
	}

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

static void go_bb_mark_recovered(GoBbStrState *st, ut64 xref_pc, ut64 addr, ut64 size, bool from_table) {
	for (size_t i = 0; i < st->n_recovered; i++) {
		if (st->recovered[i].xref_pc == xref_pc &&
			st->recovered[i].addr == addr &&
			st->recovered[i].size == size) {
			if (from_table) {
				st->recovered[i].from_table = true;
			}
			return;
		}
	}
	if (st->n_recovered < GO_BB_MAX_RECOVERED_XREFS) {
		st->recovered[st->n_recovered++] = (GoRecoveredXref){
			.xref_pc = xref_pc,
			.addr = addr,
			.size = size,
			.from_table = from_table,
		};
	}
}

static bool go_bb_has_recovered(const GoBbStrState *st, ut64 xref_pc, ut64 addr, ut64 size) {
	for (size_t i = 0; i < st->n_recovered; i++) {
		if (st->recovered[i].xref_pc == xref_pc) {
			return true;
		}
		// Collapse ADRP/AUIPC/LIS (+4) ADD/ADDI pairs where the table placed the
		// xref on the page-load instruction and the tracker placed it on the ADD.
		if (st->recovered[i].from_table &&
			st->recovered[i].addr == addr && st->recovered[i].size == size &&
			st->recovered[i].xref_pc <= UT64_MAX - 4 &&
			st->recovered[i].xref_pc + 4 == xref_pc) {
			return true;
		}
	}
	return false;
}

static ut32 golang_recover_string_with_table(GoStrRecover *ctx, const GoSignatureTable *table, size_t n_table, ut32 fixed_op_size) {
	ut32 oplen = fixed_op_size ? fixed_op_size : (ctx->op_size ? ctx->op_size : decode_one_opcode_size(ctx));
	GoStrInfo info = { 0 };
	for (size_t i = 0; i < n_table; ++i) {
		if (go_is_sign_match(ctx, &info, table[i].sigs, table[i].n_sigs)) {
			if (recover_string_at(ctx, info.addr, info.size)) {
				rz_analysis_xrefs_set(ctx->core->analysis, info.xref, info.addr, RZ_ANALYSIS_XREF_TYPE_STRING);
				if (ctx->bb_state) {
					go_bb_mark_recovered(ctx->bb_state, info.xref, info.addr, info.size, true);
				}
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

enum {
	GO_X86_RAX = 0,
	GO_X86_RBX,
	GO_X86_RCX,
	GO_X86_RDX,
	GO_X86_RSI,
	GO_X86_RDI,
	GO_X86_RBP,
	GO_X86_RSP,
	GO_X86_R8,
	GO_X86_R9,
	GO_X86_R10,
	GO_X86_R11,
	GO_X86_R12,
	GO_X86_R13,
	GO_X86_R14,
	GO_X86_R15,
};

// Go ABIInternal integer argument register order on amd64.
static const int go_x64_abi_arg_regs[] = {
	GO_X86_RAX,
	GO_X86_RBX,
	GO_X86_RCX,
	GO_X86_RDI,
	GO_X86_RSI,
	GO_X86_R8,
	GO_X86_R9,
	GO_X86_R10,
	GO_X86_R11,
};

// Go ABIInternal integer argument register order on arm64 (x0..x15).
static const int go_arm64_abi_arg_regs[] = {
	0, 1, 2, 3, 4, 5, 6, 7,
	8, 9, 10, 11, 12, 13, 14, 15
};

// Go ABIInternal integer argument register order on riscv64 (a0..a7, s0..s7).
static const int go_riscv64_abi_arg_regs[] = {
	10, 11, 12, 13, 14, 15, 16, 17,
	8, 9, 18, 19, 20, 21, 22, 23
};

// Go ABIInternal integer argument register order on ppc64/ppc64le (r3..r10, r14..r17).
static const int go_ppc64_abi_arg_regs[] = {
	3, 4, 5, 6, 7, 8, 9, 10,
	14, 15, 16, 17
};

typedef struct go_x86_reg_map_t {
	const char *name;
	ut8 id;
	ut8 bits;
} GoX86RegMap;

static const GoX86RegMap go_x86_reg_map[] = {
	{ "rax", GO_X86_RAX, 64 },
	{ "rbx", GO_X86_RBX, 64 },
	{ "rcx", GO_X86_RCX, 64 },
	{ "rdx", GO_X86_RDX, 64 },
	{ "rsi", GO_X86_RSI, 64 },
	{ "rdi", GO_X86_RDI, 64 },
	{ "rbp", GO_X86_RBP, 64 },
	{ "rsp", GO_X86_RSP, 64 },
	{ "r8", GO_X86_R8, 64 },
	{ "r9", GO_X86_R9, 64 },
	{ "r10", GO_X86_R10, 64 },
	{ "r11", GO_X86_R11, 64 },
	{ "r12", GO_X86_R12, 64 },
	{ "r13", GO_X86_R13, 64 },
	{ "r14", GO_X86_R14, 64 },
	{ "r15", GO_X86_R15, 64 },
	{ "eax", GO_X86_RAX, 32 },
	{ "ebx", GO_X86_RBX, 32 },
	{ "ecx", GO_X86_RCX, 32 },
	{ "edx", GO_X86_RDX, 32 },
	{ "esi", GO_X86_RSI, 32 },
	{ "edi", GO_X86_RDI, 32 },
	{ "ebp", GO_X86_RBP, 32 },
	{ "esp", GO_X86_RSP, 32 },
	{ "r8d", GO_X86_R8, 32 },
	{ "r9d", GO_X86_R9, 32 },
	{ "r10d", GO_X86_R10, 32 },
	{ "r11d", GO_X86_R11, 32 },
	{ "r12d", GO_X86_R12, 32 },
	{ "r13d", GO_X86_R13, 32 },
	{ "r14d", GO_X86_R14, 32 },
	{ "r15d", GO_X86_R15, 32 },
	{ "ax", GO_X86_RAX, 16 },
	{ "bx", GO_X86_RBX, 16 },
	{ "cx", GO_X86_RCX, 16 },
	{ "dx", GO_X86_RDX, 16 },
	{ "si", GO_X86_RSI, 16 },
	{ "di", GO_X86_RDI, 16 },
	{ "bp", GO_X86_RBP, 16 },
	{ "sp", GO_X86_RSP, 16 },
	{ "r8w", GO_X86_R8, 16 },
	{ "r9w", GO_X86_R9, 16 },
	{ "r10w", GO_X86_R10, 16 },
	{ "r11w", GO_X86_R11, 16 },
	{ "r12w", GO_X86_R12, 16 },
	{ "r13w", GO_X86_R13, 16 },
	{ "r14w", GO_X86_R14, 16 },
	{ "r15w", GO_X86_R15, 16 },
	{ "al", GO_X86_RAX, 8 },
	{ "ah", GO_X86_RAX, 8 },
	{ "bl", GO_X86_RBX, 8 },
	{ "bh", GO_X86_RBX, 8 },
	{ "cl", GO_X86_RCX, 8 },
	{ "ch", GO_X86_RCX, 8 },
	{ "dl", GO_X86_RDX, 8 },
	{ "dh", GO_X86_RDX, 8 },
	{ "sil", GO_X86_RSI, 8 },
	{ "dil", GO_X86_RDI, 8 },
	{ "bpl", GO_X86_RBP, 8 },
	{ "spl", GO_X86_RSP, 8 },
	{ "r8b", GO_X86_R8, 8 },
	{ "r9b", GO_X86_R9, 8 },
	{ "r10b", GO_X86_R10, 8 },
	{ "r11b", GO_X86_R11, 8 },
	{ "r12b", GO_X86_R12, 8 },
	{ "r13b", GO_X86_R13, 8 },
	{ "r14b", GO_X86_R14, 8 },
	{ "r15b", GO_X86_R15, 8 },
};

static int go_x86_reg_id(const char *name, ut32 *out_bits) {
	if (RZ_STR_ISEMPTY(name)) {
		return -1;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(go_x86_reg_map); i++) {
		if (name[0] == go_x86_reg_map[i].name[0] && !strcmp(name, go_x86_reg_map[i].name)) {
			if (out_bits) {
				*out_bits = go_x86_reg_map[i].bits;
			}
			return go_x86_reg_map[i].id;
		}
	}
	return -1;
}

static void go_bb_clear_all(GoBbStrState *st) {
	memset(st->regs, 0, sizeof(st->regs));
	st->n_slots = 0;
}

static void go_bb_invalidate_base_slots(GoBbStrState *st, int base_reg) {
	size_t i = 0;
	while (i < st->n_slots) {
		if (st->slots[i].base_reg == base_reg) {
			st->slots[i] = st->slots[--st->n_slots];
		} else {
			i++;
		}
	}
}

static void go_bb_invalidate_slot_range(GoBbStrState *st, int base_reg, st64 disp, ut32 width, ut32 ptrsize) {
	if (disp > ST64_MAX - (st64)width) {
		go_bb_invalidate_base_slots(st, base_reg);
		return;
	}
	st64 store_end = disp + (st64)width;
	size_t i = 0;
	while (i < st->n_slots) {
		if (st->slots[i].base_reg == base_reg) {
			st64 sdisp = st->slots[i].disp;
			bool overlaps = (sdisp > ST64_MAX - (st64)ptrsize) ||
				(sdisp < store_end && disp < sdisp + (st64)ptrsize);
			if (overlaps) {
				st->slots[i] = st->slots[--st->n_slots];
				continue;
			}
		}
		i++;
	}
}

static void go_bb_clear_reg(GoBbStrState *st, int reg_id) {
	if (reg_id >= 0 && reg_id < GO_BB_MAX_REGS) {
		st->regs[reg_id].kind = GO_VAL_NONE;
		go_bb_invalidate_base_slots(st, reg_id);
	}
}

static bool go_bb_try_recover(GoStrRecover *ctx, GoBbStrState *st, ut64 addr, ut64 size, ut64 xref_pc) {
	if (size < 2 || size > GO_MAX_STRING_SIZE || addr < 1 || addr == UT64_MAX) {
		return false;
	}
	if (go_bb_has_recovered(st, xref_pc, addr, size)) {
		return false;
	}
	if (!recover_string_at(ctx, addr, size)) {
		return false;
	}
	rz_analysis_xrefs_set(ctx->core->analysis, xref_pc, addr, RZ_ANALYSIS_XREF_TYPE_STRING);
	go_bb_mark_recovered(st, xref_pc, addr, size, false);
	return true;
}

static ssize_t go_bb_find_slot(const GoBbStrState *st, int base_reg, st64 disp) {
	for (size_t i = 0; i < st->n_slots; i++) {
		if (st->slots[i].base_reg == base_reg && st->slots[i].disp == disp) {
			return (ssize_t)i;
		}
	}
	return -1;
}

static void go_bb_remove_slot(GoBbStrState *st, size_t idx) {
	if (idx < st->n_slots) {
		st->slots[idx] = st->slots[--st->n_slots];
	}
}

static void go_bb_store_slot(GoStrRecover *ctx, GoBbStrState *st, int base_reg, st64 disp, GoTrackedVal val, ut32 ptrsize) {
	ssize_t idx = go_bb_find_slot(st, base_reg, disp);
	if (val.kind != GO_VAL_PTR && val.kind != GO_VAL_IMM) {
		if (idx >= 0) {
			go_bb_remove_slot(st, (size_t)idx);
		}
		return;
	}
	if (idx >= 0) {
		st->slots[idx].val = val;
	} else {
		if (st->n_slots >= GO_BB_MAX_STACK_SLOTS) {
			memmove(&st->slots[0], &st->slots[1], (GO_BB_MAX_STACK_SLOTS - 1) * sizeof(st->slots[0]));
			st->n_slots = GO_BB_MAX_STACK_SLOTS - 1;
		}
		idx = (ssize_t)st->n_slots;
		st->slots[st->n_slots++] = (GoStackSlot){
			.base_reg = base_reg,
			.disp = disp,
			.val = val,
		};
	}

	if (val.kind == GO_VAL_PTR) {
		if (disp <= ST64_MAX - (st64)ptrsize) {
			ssize_t len_idx = go_bb_find_slot(st, base_reg, disp + (st64)ptrsize);
			if (len_idx >= 0 && st->slots[len_idx].val.kind == GO_VAL_IMM) {
				if (go_bb_try_recover(ctx, st, val.val, st->slots[len_idx].val.val, val.xref_pc)) {
					size_t hi = (size_t)RZ_MAX(idx, len_idx);
					size_t lo = (size_t)RZ_MIN(idx, len_idx);
					go_bb_remove_slot(st, hi);
					go_bb_remove_slot(st, lo);
				}
			}
		}
	} else if (val.kind == GO_VAL_IMM) {
		if (disp >= ST64_MIN + (st64)ptrsize) {
			ssize_t ptr_idx = go_bb_find_slot(st, base_reg, disp - (st64)ptrsize);
			if (ptr_idx >= 0 && st->slots[ptr_idx].val.kind == GO_VAL_PTR) {
				GoTrackedVal pval = st->slots[ptr_idx].val;
				if (go_bb_try_recover(ctx, st, pval.val, val.val, pval.xref_pc)) {
					size_t hi = (size_t)RZ_MAX(idx, ptr_idx);
					size_t lo = (size_t)RZ_MIN(idx, ptr_idx);
					go_bb_remove_slot(st, hi);
					go_bb_remove_slot(st, lo);
				}
			}
		}
	}
}

static void go_bb_check_abi_pairs(GoStrRecover *ctx, GoBbStrState *st, const int *abi_regs, size_t n_abi_regs) {
	for (size_t i = 0; i + 1 < n_abi_regs; i++) {
		const GoTrackedVal *ptr_v = &st->regs[abi_regs[i]];
		const GoTrackedVal *len_v = &st->regs[abi_regs[i + 1]];
		if (ptr_v->kind == GO_VAL_PTR && len_v->kind == GO_VAL_IMM) {
			go_bb_try_recover(ctx, st, ptr_v->val, len_v->val, ptr_v->xref_pc);
		}
	}
}

static bool go_x86_mem_slot_base(const RzAnalysisOp *aop, const RzAnalysisValue *mem, ut32 bits, int *out_base, st64 *out_disp) {
	if (!mem || mem->type != RZ_ANALYSIS_VAL_MEM || mem->regdelta) {
		return false;
	}
	if (mem->seg && mem->seg->name &&
		!RZ_STR_EQ(mem->seg->name, "ds") && !RZ_STR_EQ(mem->seg->name, "ss")) {
		return false;
	}
	if (mem->reg && mem->reg->name) {
		if (RZ_STR_EQ(mem->reg->name, "rip")) {
			if ((ut64)aop->ptr == UT64_MAX) {
				return false;
			}
			*out_base = GO_BASE_ABS;
			*out_disp = (st64)aop->ptr;
			return true;
		}
		ut32 base_bits = 0;
		int bid = go_x86_reg_id(mem->reg->name, &base_bits);
		if (bid < 0 || base_bits != bits) {
			return false;
		}
		*out_base = bid;
		*out_disp = mem->delta;
		return true;
	}
	*out_base = GO_BASE_ABS;
	*out_disp = mem->delta;
	return true;
}

static void go_bb_step_x86(GoStrRecover *ctx, RzAnalysisFunction *func, GoBbStrState *st,
	const RzAnalysisOp *aop, ut64 pc, ut32 bits, bool check_reg_abi) {
	const ut32 ptrsize = bits / 8;
	const ut32 base_type = aop->type & RZ_ANALYSIS_OP_TYPE_MASK;

	switch (base_type) {
	case RZ_ANALYSIS_OP_TYPE_CALL:
	case RZ_ANALYSIS_OP_TYPE_UCALL:
		if (check_reg_abi) {
			go_bb_check_abi_pairs(ctx, st, go_x64_abi_arg_regs, RZ_ARRAY_SIZE(go_x64_abi_arg_regs));
		}
		go_bb_clear_all(st);
		return;
	case RZ_ANALYSIS_OP_TYPE_JMP:
	case RZ_ANALYSIS_OP_TYPE_UJMP:
		if (check_reg_abi &&
			(base_type == RZ_ANALYSIS_OP_TYPE_UJMP || aop->jump == UT64_MAX ||
				!rz_analysis_function_contains(func, aop->jump))) {
			go_bb_check_abi_pairs(ctx, st, go_x64_abi_arg_regs, RZ_ARRAY_SIZE(go_x64_abi_arg_regs));
		}
		go_bb_clear_all(st);
		return;
	case RZ_ANALYSIS_OP_TYPE_NOP:
	case RZ_ANALYSIS_OP_TYPE_CMP:
	case RZ_ANALYSIS_OP_TYPE_ACMP:
	case RZ_ANALYSIS_OP_TYPE_CJMP:
	case RZ_ANALYSIS_OP_TYPE_RET:
	case RZ_ANALYSIS_OP_TYPE_CRET:
	case RZ_ANALYSIS_OP_TYPE_TRAP:
		return;
	case RZ_ANALYSIS_OP_TYPE_PUSH:
	case RZ_ANALYSIS_OP_TYPE_UPUSH:
		go_bb_clear_reg(st, GO_X86_RSP);
		return;
	case RZ_ANALYSIS_OP_TYPE_LEA:
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
			ut32 dst_bits = 0;
			int dst_id = go_x86_reg_id(aop->dst->reg->name, &dst_bits);
			if (dst_id >= 0) {
				go_bb_invalidate_base_slots(st, dst_id);
				bool is_pc_or_abs = aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_MEM &&
					!aop->src[0]->regdelta &&
					(!aop->src[0]->reg || RZ_STR_EQ(aop->src[0]->reg->name, "rip"));
				if (dst_bits == bits && is_pc_or_abs && (ut64)aop->ptr > 0 && (ut64)aop->ptr != UT64_MAX) {
					st->regs[dst_id] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = (ut64)aop->ptr,
						.xref_pc = pc,
					};
				} else {
					st->regs[dst_id].kind = GO_VAL_NONE;
				}
			}
		}
		return;
	case RZ_ANALYSIS_OP_TYPE_MOV:
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
			ut32 dst_bits = 0;
			int dst_id = go_x86_reg_id(aop->dst->reg->name, &dst_bits);
			if (dst_id < 0) {
				return;
			}
			go_bb_invalidate_base_slots(st, dst_id);
			if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_IMM) {
				bool full_or_zext = (dst_bits == bits) || (bits == 64 && dst_bits == 32);
				ut64 imm = (ut64)aop->src[0]->imm;
				if (full_or_zext && imm >= 2 && imm <= GO_MAX_STRING_SIZE) {
					st->regs[dst_id] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm,
						.xref_pc = pc,
					};
				} else {
					st->regs[dst_id].kind = GO_VAL_NONE;
				}
			} else if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_REG && aop->src[0]->reg) {
				ut32 src_bits = 0;
				int src_id = go_x86_reg_id(aop->src[0]->reg->name, &src_bits);
				if (src_id >= 0 && dst_bits == src_bits &&
					(dst_bits == bits || (bits == 64 && dst_bits == 32 && st->regs[src_id].kind == GO_VAL_IMM))) {
					st->regs[dst_id] = st->regs[src_id];
				} else {
					st->regs[dst_id].kind = GO_VAL_NONE;
				}
			} else {
				st->regs[dst_id].kind = GO_VAL_NONE;
			}
			return;
		}
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_MEM) {
			if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_MEM) {
				go_bb_clear_reg(st, GO_X86_RSI);
				go_bb_clear_reg(st, GO_X86_RDI);
				go_bb_clear_reg(st, GO_X86_RCX);
				return;
			}
			int base_id = -1;
			st64 disp = 0;
			if (!go_x86_mem_slot_base(aop, aop->dst, bits, &base_id, &disp)) {
				return;
			}
			if (aop->dst->memref != (int)ptrsize) {
				ut32 width = aop->dst->memref > 0 ? (ut32)aop->dst->memref : ptrsize;
				go_bb_invalidate_slot_range(st, base_id, disp, width, ptrsize);
				return;
			}
			GoTrackedVal sval = { 0 };
			if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_IMM) {
				ut64 imm = (ut64)aop->src[0]->imm;
				if (imm >= 2 && imm <= GO_MAX_STRING_SIZE) {
					sval = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm,
						.xref_pc = pc,
					};
				}
			} else if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_REG && aop->src[0]->reg) {
				ut32 src_bits = 0;
				int src_id = go_x86_reg_id(aop->src[0]->reg->name, &src_bits);
				if (src_id >= 0 && src_bits == bits) {
					sval = st->regs[src_id];
				}
			}
			go_bb_store_slot(ctx, st, base_id, disp, sval, ptrsize);
		}
		return;
	case RZ_ANALYSIS_OP_TYPE_XCHG:
		if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
			go_bb_clear_reg(st, go_x86_reg_id(aop->dst->reg->name, NULL));
		}
		if (aop->src[0] && aop->src[0]->type == RZ_ANALYSIS_VAL_REG && aop->src[0]->reg) {
			go_bb_clear_reg(st, go_x86_reg_id(aop->src[0]->reg->name, NULL));
		}
		return;
	default:
		break;
	}

	if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_REG && aop->dst->reg) {
		go_bb_clear_reg(st, go_x86_reg_id(aop->dst->reg->name, NULL));
	} else if (aop->dst && aop->dst->type == RZ_ANALYSIS_VAL_MEM) {
		int base_id = -1;
		st64 disp = 0;
		if (go_x86_mem_slot_base(aop, aop->dst, bits, &base_id, &disp)) {
			ut32 width = aop->dst->memref > 0 ? (ut32)aop->dst->memref : ptrsize;
			go_bb_invalidate_slot_range(st, base_id, disp, width, ptrsize);
		}
	} else if (aop->access) {
		RzListIter *it;
		RzAnalysisValue *val;
		rz_list_foreach (aop->access, it, val) {
			if (val->type == RZ_ANALYSIS_VAL_REG && val->reg) {
				go_bb_clear_reg(st, go_x86_reg_id(val->reg->name, NULL));
			}
		}
	}
	if (base_type == RZ_ANALYSIS_OP_TYPE_MUL || base_type == RZ_ANALYSIS_OP_TYPE_DIV ||
		base_type == RZ_ANALYSIS_OP_TYPE_CAST) {
		go_bb_clear_reg(st, GO_X86_RAX);
		go_bb_clear_reg(st, GO_X86_RDX);
	}
	if (aop->stackop != RZ_ANALYSIS_STACK_NULL) {
		go_bb_clear_reg(st, GO_X86_RSP);
		if (aop->stackop == RZ_ANALYSIS_STACK_RESET) {
			go_bb_clear_reg(st, GO_X86_RBP);
		}
	}
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for x86/x86-64.
 *
 * Recovers disp32/disp8 stack-allocated string literals in either store order
 * and separated Go ABIInternal register-pair arguments across intervening instructions.
 */
static void go_bb_track_x86(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, ut32 min_op_size, GoBbStrState *st, ut32 bits) {
	// All tracked x86 string pointers originate from LEA (opcode 0x8d).
	if (!memchr(bb_bytes, 0x8d, bb_size)) {
		return;
	}
	RzCore *core = ctx->core;
	bool check_reg_abi = (bits == 64) && !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));
	ut32 fallback_step = RZ_MAX(min_op_size, 1);

	if (block->ninstr > 0 && block->size <= UT16_MAX &&
		block->ninstr - 1 <= block->op_pos_size) {
		for (int idx = 0; idx < block->ninstr; idx++) {
			if ((idx & 0x3ff) == 0 && rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ut32 off = rz_analysis_block_get_op_offset(block, idx);
			if (off >= bb_size || UT64_ADD_OVFCHK(block->addr, off)) {
				break;
			}
			ut32 avail = RZ_MIN(bb_size - off, 16);
			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			int oplen = rz_analysis_op(core->analysis, &aop, block->addr + off,
				bb_bytes + off, (int)avail, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			if (oplen > 0) {
				go_bb_step_x86(ctx, func, st, &aop, block->addr + off, bits, check_reg_abi);
			}
			rz_analysis_op_fini(&aop);
		}
	} else {
		ut32 ops = 0;
		for (ut32 off = 0; off < bb_size;) {
			if ((ops++ & 0x3ff) == 0 && rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			if (UT64_ADD_OVFCHK(block->addr, off)) {
				break;
			}
			ut32 avail = RZ_MIN(bb_size - off, 16);
			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			int oplen = rz_analysis_op(core->analysis, &aop, block->addr + off,
				bb_bytes + off, (int)avail, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			if (oplen > 0) {
				go_bb_step_x86(ctx, func, st, &aop, block->addr + off, bits, check_reg_abi);
			}
			ut32 step = oplen > 0 ? (ut32)oplen : fallback_step;
			rz_analysis_op_fini(&aop);
			if (step > bb_size - off) {
				break;
			}
			off += step;
		}
	}
}

static inline ut64 go_sign_ext(ut64 val, ut32 bits) {
	ut64 sign_bit = 1ULL << (bits - 1);
	ut64 mask = (1ULL << bits) - 1;
	val &= mask;
	return (val & sign_bit) ? (val | ~mask) : val;
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for AArch64.
 *
 * Tracks ADRP+ADD (including xd != xn and separated instructions), MOVZ/ORR immediates,
 * register copies, STR/STUR/STP stack-slot literals, and Go ABIInternal (x0..x15) pairs.
 */
static void go_bb_track_arm64(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	if (bb_size < 4) {
		return;
	}
	bool has_adr = false;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		ut32 insn = rz_read_le32(bb_bytes + off);
		if ((insn & 0x1f000000U) == 0x10000000U) {
			has_adr = true;
			break;
		}
	}
	if (!has_adr) {
		return;
	}

	RzCore *core = ctx->core;
	bool check_reg_abi = !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));

	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		if ((off & 0xfffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut32 insn = rz_read_le32(bb_bytes + off);

		// ADRP Xd, label
		if ((insn & 0x9f000000U) == 0x90000000U) {
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				ut64 imm21 = (((ut64)((insn >> 5) & 0x7ffffU)) << 2) | ((insn >> 29) & 0x3U);
				ut64 page = (pc & ~0xfffULL) + (go_sign_ext(imm21, 21) << 12);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_ADRP,
					.val = page,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// ADR Xd, label
		if ((insn & 0x9f000000U) == 0x10000000U) {
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				ut64 imm21 = (((ut64)((insn >> 5) & 0x7ffffU)) << 2) | ((insn >> 29) & 0x3U);
				ut64 target = pc + go_sign_ext(imm21, 21);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = target,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// ADD (immediate) 64-bit: add xd|sp, xn|sp, #imm12{, lsl #12}
		if ((insn & 0xff800000U) == 0x91000000U) {
			int rd = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			ut64 imm12 = (insn >> 10) & 0xfffU;
			ut32 sh = (insn >> 22) & 0x1U;
			ut64 addend = imm12 << (sh ? 12 : 0);
			GoTrackedVal base = (rn < 31) ? st->regs[rn] : (GoTrackedVal){ 0 };
			go_bb_invalidate_base_slots(st, rd);
			if (rd < 31) {
				if (base.kind == GO_VAL_ADRP) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = base.val + addend,
						.xref_pc = (rd == rn) ? base.xref_pc : pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// SUB (immediate) 64-bit: sub xd|sp, xn|sp, #imm12{, lsl #12}
		if ((insn & 0xff800000U) == 0xd1000000U) {
			int rd = (int)(insn & 0x1fU);
			go_bb_clear_reg(st, rd);
			continue;
		}
		// MOVZ Xd/Wd, #imm16{, lsl #hw*16}
		if ((insn & 0x7f800000U) == 0x52800000U) {
			ut32 sf = (insn >> 31) & 1U;
			ut32 hw = (insn >> 21) & 3U;
			ut64 imm16 = (insn >> 5) & 0xffffU;
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				go_bb_invalidate_base_slots(st, rd);
				if ((sf || hw < 2) && hw == 0 && imm16 >= 2 && imm16 <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm16,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// ORR (immediate): mov/orr rd, xzr/wzr, #bitmask_imm
		if ((insn & 0x7f800000U) == 0x32000000U) {
			int rd = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			go_bb_invalidate_base_slots(st, rd);
			if (rd < 31) {
				st->regs[rd].kind = GO_VAL_NONE;
				if (rn == 31) {
					RzAnalysisOp aop = { 0 };
					rz_analysis_op_init(&aop);
					if (rz_analysis_op(core->analysis, &aop, pc, bb_bytes + off, 4, RZ_ANALYSIS_OP_MASK_BASIC) > 0 &&
						aop.val >= 2 && aop.val <= GO_MAX_STRING_SIZE) {
						st->regs[rd] = (GoTrackedVal){
							.kind = GO_VAL_IMM,
							.val = aop.val,
							.xref_pc = pc,
						};
					}
					rz_analysis_op_fini(&aop);
				}
			}
			continue;
		}
		// ORR (shifted register) with shift=0, N=0, imm6=0, Rn=xzr -> MOV Xd/Wd, Xm/Wm
		if ((insn & 0x7fe0ffe0U) == 0x2a0003e0U) {
			ut32 sf = (insn >> 31) & 1U;
			int rd = (int)(insn & 0x1fU);
			int rm = (int)((insn >> 16) & 0x1fU);
			if (rd < 31) {
				GoTrackedVal src = (rm < 31) ? st->regs[rm] : (GoTrackedVal){ 0 };
				go_bb_invalidate_base_slots(st, rd);
				if (sf || src.kind == GO_VAL_IMM) {
					st->regs[rd] = src;
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// STR Xt, [Xn|SP, #uimm12*8] (64-bit unsigned offset)
		if ((insn & 0xffc00000U) == 0xf9000000U) {
			int rt = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			st64 disp = (st64)(((insn >> 10) & 0xfffU) * 8);
			GoTrackedVal sval = (rt < 31) ? st->regs[rt] : (GoTrackedVal){ 0 };
			go_bb_store_slot(ctx, st, rn, disp, sval, 8);
			continue;
		}
		// STUR Xt, [Xn|SP, #simm9] (64-bit unscaled signed offset)
		if ((insn & 0xffe00c00U) == 0xf8000000U) {
			int rt = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			st64 disp = (st64)go_sign_ext((insn >> 12) & 0x1ffU, 9);
			GoTrackedVal sval = (rt < 31) ? st->regs[rt] : (GoTrackedVal){ 0 };
			go_bb_store_slot(ctx, st, rn, disp, sval, 8);
			continue;
		}
		// STP Xt1, Xt2, [Xn|SP, #simm7*8] (64-bit signed offset, no writeback)
		if ((insn & 0xffc00000U) == 0xa9000000U) {
			int rt1 = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			int rt2 = (int)((insn >> 10) & 0x1fU);
			st64 disp = (st64)go_sign_ext((insn >> 15) & 0x7fU, 7) * 8;
			GoTrackedVal v1 = (rt1 < 31) ? st->regs[rt1] : (GoTrackedVal){ 0 };
			GoTrackedVal v2 = (rt2 < 31) ? st->regs[rt2] : (GoTrackedVal){ 0 };
			go_bb_store_slot(ctx, st, rn, disp, v1, 8);
			if (disp <= ST64_MAX - 8) {
				go_bb_store_slot(ctx, st, rn, disp + 8, v2, 8);
			}
			continue;
		}
		// BL / BLR / BLRAA* / BLRAB* / BR / BRAA* / BRAB* / B (tail call)
		if ((insn & 0xfc000000U) == 0x94000000U || // BL
			(insn & 0xfffffc1fU) == 0xd63f0000U || // BLR
			(insn & 0xfefff800U) == 0xd63f0800U || // BLRAA / BLRAB / BLRAAZ / BLRABZ
			(insn & 0xfffffc1fU) == 0xd61f0000U || // BR
			(insn & 0xfefff800U) == 0xd61f0800U) { // BRAA / BRAB / BRAAZ / BRABZ
			if (check_reg_abi) {
				go_bb_check_abi_pairs(ctx, st, go_arm64_abi_arg_regs, RZ_ARRAY_SIZE(go_arm64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		if ((insn & 0xfc000000U) == 0x14000000U) { // B imm26
			ut64 target = pc + (go_sign_ext(insn & 0x03ffffffU, 26) << 2);
			if (check_reg_abi && !rz_analysis_function_contains(func, target)) {
				go_bb_check_abi_pairs(ctx, st, go_arm64_abi_arg_regs, RZ_ARRAY_SIZE(go_arm64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// Branches, exceptions, system (op0 == 101x)
		if ((insn & 0x1c000000U) == 0x14000000U) {
			if ((insn & 0xfff00000U) == 0xd5300000U) { // MRS Xt, sysreg
				int rt = (int)(insn & 0x1fU);
				if (rt < 31) {
					go_bb_clear_reg(st, rt);
				}
			} else if ((insn & 0xffe0001fU) == 0xd4000001U) { // SVC
				go_bb_clear_all(st);
			}
			// B.cond, CBZ/CBNZ, TBZ/TBNZ, NOP/HINT, RET, MSR, barriers do not modify GPRs.
			continue;
		}
		// Loads and stores (op0 == x1x0)
		if ((insn & 0x0a000000U) == 0x08000000U) {
			bool is_vec = (insn & 0x04000000U) != 0;
			int rt = (int)(insn & 0x1fU);
			int rn = (int)((insn >> 5) & 0x1fU);
			if ((insn & 0x3a000000U) == 0x28000000U) {
				// Load/Store Register Pair (LDP/STP/LDNP/STNP/LDPSW)
				bool is_load = (insn & 0x00400000U) != 0;
				bool has_wb = (insn & 0x00800000U) != 0;
				int rt2 = (int)((insn >> 10) & 0x1fU);
				if (is_load && !is_vec) {
					if (rt < 31) {
						go_bb_clear_reg(st, rt);
					}
					if (rt2 < 31) {
						go_bb_clear_reg(st, rt2);
					}
				} else if (!is_load) {
					go_bb_invalidate_base_slots(st, rn);
				}
				if (has_wb) {
					go_bb_clear_reg(st, rn);
				}
			} else if ((insn & 0x3f000000U) == 0x08000000U) {
				// Load/Store Exclusive (STXR/LDXR/LDXP/STXP) & Compare-and-Swap (CAS/CASP)
				bool is_cas = (insn & 0x3fa00000U) == 0x08a00000U;
				bool is_casp = (insn & 0xbfa00000U) == 0x08200000U;
				if (is_cas || is_casp) {
					int rs = (int)((insn >> 16) & 0x1fU);
					if (rs < 31) {
						go_bb_clear_reg(st, rs);
					}
					if (is_casp && rs + 1 < 31) {
						go_bb_clear_reg(st, rs + 1);
					}
					go_bb_invalidate_base_slots(st, rn);
				} else {
					bool is_load = (insn & 0x00400000U) != 0;
					if (is_load) {
						if (rt < 31) {
							go_bb_clear_reg(st, rt);
						}
						if (insn & 0x00200000U) {
							int rt2 = (int)((insn >> 10) & 0x1fU);
							if (rt2 < 31) {
								go_bb_clear_reg(st, rt2);
							}
						}
					} else {
						int rs = (int)((insn >> 16) & 0x1fU);
						if (rs < 31) {
							go_bb_clear_reg(st, rs);
						}
						go_bb_invalidate_base_slots(st, rn);
					}
				}
			} else if ((insn & 0x3b000000U) == 0x18000000U) {
				// Load Register (literal)
				if (!is_vec && rt < 31) {
					go_bb_clear_reg(st, rt);
				}
			} else if (!is_vec && (insn & 0x3b200c00U) == 0x38200000U) {
				// LSE atomic memory operations (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP)
				if (rt < 31) {
					go_bb_clear_reg(st, rt);
				}
				go_bb_invalidate_base_slots(st, rn);
			} else {
				// Single-register Load/Store
				ut32 opc = (insn >> 22) & 0x3U;
				bool is_store = !is_vec ? (opc == 0) : (opc == 0 || ((insn >> 30) == 0 && opc == 2));
				bool has_wb = ((insn & 0x3b200400U) == 0x38000400U);
				if (!is_store && !is_vec && rt < 31) {
					go_bb_clear_reg(st, rt);
				} else if (is_store) {
					go_bb_invalidate_base_slots(st, rn);
				}
				if (has_wb) {
					go_bb_clear_reg(st, rn);
				}
			}
			continue;
		}
		// Data Processing SIMD/FP (op0 == x111): only clear GPR on FP/SIMD-to-GPR moves/converts
		if ((insn & 0x0e000000U) == 0x0e000000U) {
			if ((insn & 0x5f20fc00U) == 0x1e200000U || (insn & 0xbf20ec00U) == 0x0e002c00U) {
				int rd = (int)(insn & 0x1fU);
				if (rd < 31) {
					go_bb_clear_reg(st, rd);
				}
			}
			continue;
		}
		// Remaining integer data processing instructions write Rd = insn & 0x1f (31 == XZR for flag-setting ops)
		{
			int rd = (int)(insn & 0x1fU);
			if (rd < 31) {
				go_bb_clear_reg(st, rd);
			}
		}
	}
}

static inline ut32 go_arm32_mod_imm(ut32 insn) {
	ut32 imm8 = insn & 0xffU;
	ut32 rot = ((insn >> 8) & 0xfU) * 2U;
	return rot ? ((imm8 >> rot) | (imm8 << (32U - rot))) : imm8;
}

/**
 * \brief Per-basic-block stack-slot Go string tracker for ARM32 (non-Thumb).
 *
 * Tracks PC-relative literal pool loads, ADR (ADD/SUB pc), MOVW+MOVT pairs,
 * MOV/MOVW immediates, register copies, and STR stack/struct slots in either order.
 */
static void go_bb_track_arm32(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	RzCore *core = ctx->core;
	if (bb_size < 4 || rz_asm_get_bits(core->rasm) != 32) {
		return;
	}
	if (func->bits && func->bits != 32) {
		return;
	}
	int hbits = rz_analysis_hint_bits_at(core->analysis, block->addr, NULL);
	if (hbits && hbits != 32) {
		return;
	}
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);

	bool has_ptr_src = false;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		if ((insn & 0xff7f0000U) == 0xe51f0000U || // LDR Rt, [PC, #+/-imm12]
			(insn & 0xffff0000U) == 0xe28f0000U || // ADD Rd, PC, #imm
			(insn & 0xffff0000U) == 0xe24f0000U || // SUB Rd, PC, #imm
			(insn & 0xfff00000U) == 0xe3400000U) { // MOVT Rd, #imm16
			has_ptr_src = true;
			break;
		}
	}
	if (!has_ptr_src) {
		return;
	}

	RzBinObject *obj = rz_bin_cur_object(core->bin);

	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		if ((off & 0xfffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		ut32 cond = insn >> 28;

		// Unconditional instruction space (0xf): BLX imm clears state; barriers/NEON leave GPRs intact.
		if (cond == 0xfU) {
			if ((insn & 0xfe000000U) == 0xfa000000U) {
				go_bb_clear_all(st);
			}
			continue;
		}

		// Branch / Branch with Link / SVC
		if ((insn & 0x0f000000U) == 0x0b000000U || // BL
			(insn & 0x0f000000U) == 0x0f000000U || // SVC
			(insn & 0x0fffffd0U) == 0x012fff10U) { // BX / BLX Rm
			go_bb_clear_all(st);
			continue;
		}
		if ((insn & 0x0f000000U) == 0x0a000000U) { // B
			if (cond == 0xeU) {
				go_bb_clear_all(st);
			}
			continue;
		}

		// Unconditional tracked instructions (cond == AL)
		if (cond == 0xeU) {
			// LDR Rt, [PC, #+/-imm12] (literal pool load)
			if ((insn & 0xff7f0000U) == 0xe51f0000U) {
				int rt = (int)((insn >> 12) & 0xfU);
				if (rt == 15) {
					go_bb_clear_all(st);
					continue;
				}
				go_bb_invalidate_base_slots(st, rt);
				st->regs[rt].kind = GO_VAL_NONE;
				if (!UT64_ADD_OVFCHK(pc, 8)) {
					ut64 pc8 = (pc + 8) & ~3ULL;
					ut32 imm12 = insn & 0xfffU;
					bool u = (insn & 0x00800000U) != 0;
					ut64 pool_addr = UT64_MAX;
					if (u && !UT64_ADD_OVFCHK(pc8, imm12)) {
						pool_addr = pc8 + imm12;
					} else if (!u && pc8 >= imm12) {
						pool_addr = pc8 - imm12;
					}
					if (pool_addr != UT64_MAX) {
						ut8 tmp[4] = { 0 };
						int nread = rz_io_nread_at(core->io, pool_addr, tmp, sizeof(tmp));
						if (nread == (int)sizeof(tmp)) {
							ut32 val = rz_read_ble32(tmp, big_endian);
							bool in_sec = obj && val > 0 && rz_bin_get_section_at(obj, val, true);
							if (val >= 2 && val <= GO_MAX_STRING_SIZE && !in_sec) {
								st->regs[rt] = (GoTrackedVal){
									.kind = GO_VAL_IMM,
									.val = val,
									.xref_pc = pc,
								};
							} else if (in_sec) {
								st->regs[rt] = (GoTrackedVal){
									.kind = GO_VAL_PTR,
									.val = val,
									.xref_pc = pc,
								};
							}
						}
					}
				}
				continue;
			}
			// ADD/SUB Rd, PC, #mod_imm (ADR)
			if ((insn & 0xffff0000U) == 0xe28f0000U || (insn & 0xffff0000U) == 0xe24f0000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd == 15) {
					go_bb_clear_all(st);
					continue;
				}
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd].kind = GO_VAL_NONE;
				if (!UT64_ADD_OVFCHK(pc, 8)) {
					ut64 pc8 = (pc + 8) & ~3ULL;
					ut32 imm = go_arm32_mod_imm(insn);
					bool is_add = (insn & 0x00800000U) != 0;
					ut64 target = is_add
						? (ut64)(ut32)(pc8 + imm)
						: (ut64)(ut32)(pc8 - imm);
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = target,
						.xref_pc = pc,
					};
				}
				continue;
			}
			// MOV/MOVS Rd, #mod_imm
			if ((insn & 0xffef0000U) == 0xe3a00000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd == 15) {
					go_bb_clear_all(st);
					continue;
				}
				ut32 imm = go_arm32_mod_imm(insn);
				go_bb_invalidate_base_slots(st, rd);
				if (imm >= 2 && imm <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = imm,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
				continue;
			}
			// MOVW Rd, #imm16
			if ((insn & 0xfff00000U) == 0xe3000000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd < 15) {
					ut32 imm16 = ((insn >> 4) & 0xf000U) | (insn & 0xfffU);
					go_bb_invalidate_base_slots(st, rd);
					st->regs[rd] = (GoTrackedVal){
						.kind = (imm16 >= 2 && imm16 <= GO_MAX_STRING_SIZE) ? GO_VAL_IMM : GO_VAL_MOVW,
						.val = imm16,
						.xref_pc = pc,
					};
				}
				continue;
			}
			// MOVT Rd, #imm16
			if ((insn & 0xfff00000U) == 0xe3400000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				if (rd < 15) {
					ut32 imm16 = ((insn >> 4) & 0xf000U) | (insn & 0xfffU);
					GoTrackedVal prev = st->regs[rd];
					go_bb_invalidate_base_slots(st, rd);
					if (prev.kind == GO_VAL_IMM || prev.kind == GO_VAL_MOVW) {
						ut64 addr = ((ut64)imm16 << 16) | (prev.val & 0xffffU);
						st->regs[rd] = (GoTrackedVal){
							.kind = GO_VAL_PTR,
							.val = addr,
							.xref_pc = prev.xref_pc,
						};
					} else {
						st->regs[rd].kind = GO_VAL_NONE;
					}
				}
				continue;
			}
			// MOV/MOVS Rd, Rm (unshifted register copy)
			if ((insn & 0xffef0ff0U) == 0xe1a00000U) {
				int rd = (int)((insn >> 12) & 0xfU);
				int rm = (int)(insn & 0xfU);
				if (rd == 15) {
					go_bb_clear_all(st);
					continue;
				}
				if (rd != rm) {
					GoTrackedVal src = (rm < 15) ? st->regs[rm] : (GoTrackedVal){ 0 };
					go_bb_invalidate_base_slots(st, rd);
					st->regs[rd] = src;
				}
				continue;
			}
			// STR Rt, [Rn, #+/-imm12] (word store, immediate offset, no writeback)
			if ((insn & 0xff700000U) == 0xe5000000U) {
				int rt = (int)((insn >> 12) & 0xfU);
				int rn = (int)((insn >> 16) & 0xfU);
				bool u = (insn & 0x00800000U) != 0;
				st64 disp = u ? (st64)(insn & 0xfffU) : -(st64)(insn & 0xfffU);
				if (rn < 15) {
					GoTrackedVal sval = (rt < 15) ? st->regs[rt] : (GoTrackedVal){ 0 };
					go_bb_store_slot(ctx, st, rn, disp, sval, 4);
				}
				continue;
			}
			// NOP / hints
			if (insn == 0xe320f000U) {
				continue;
			}
		}

		// Conservative invalidation for all remaining ARM32 instructions (including conditional ops)
		if ((insn & 0x0e000000U) == 0x08000000U) {
			// LDM / STM
			int rn = (int)((insn >> 16) & 0xfU);
			bool is_load = (insn & 0x00100000U) != 0;
			bool wb = (insn & 0x00200000U) != 0;
			if (is_load) {
				ut32 reglist = insn & 0xffffU;
				if (reglist & (1U << 15)) {
					go_bb_clear_all(st);
					continue;
				}
				for (int r = 0; r < 15; r++) {
					if (reglist & (1U << r)) {
						go_bb_clear_reg(st, r);
					}
				}
			} else if (rn < 15) {
				go_bb_invalidate_base_slots(st, rn);
			}
			if (wb && rn < 15) {
				go_bb_clear_reg(st, rn);
			}
			continue;
		}
		// Media instructions (bits 27..25 == 011, bit 4 == 1): UXTB/SXTB/REV/UBFX/BFI/SDIV/UDIV
		if ((insn & 0x0e000010U) == 0x06000010U) {
			ut32 op1 = (insn >> 20) & 0x1fU;
			int rlo = (int)((insn >> 12) & 0xfU);
			if (rlo < 15) {
				go_bb_clear_reg(st, rlo);
			}
			if (op1 >= 0x10U && op1 <= 0x18U) {
				int rhi = (int)((insn >> 16) & 0xfU);
				if (rhi < 15) {
					go_bb_clear_reg(st, rhi);
				}
			}
			continue;
		}
		if ((insn & 0x0c000000U) == 0x04000000U) {
			// Single-register Load/Store (LDR/STR/LDRB/STRB, incl. writeback & reg-offset)
			int rn = (int)((insn >> 16) & 0xfU);
			int rt = (int)((insn >> 12) & 0xfU);
			bool is_load = (insn & 0x00100000U) != 0;
			bool is_reg_off = (insn & 0x02000000U) != 0;
			bool is_byte = (insn & 0x00400000U) != 0;
			bool wb = (insn & 0x01200000U) != 0x01000000U;
			if (is_load) {
				if (rt == 15) {
					go_bb_clear_all(st);
					continue;
				}
				go_bb_clear_reg(st, rt);
			} else if (rn < 15) {
				if (!is_reg_off && !wb) {
					bool u = (insn & 0x00800000U) != 0;
					st64 disp = u ? (st64)(insn & 0xfffU) : -(st64)(insn & 0xfffU);
					go_bb_invalidate_slot_range(st, rn, disp, is_byte ? 1 : 4, 4);
				} else {
					go_bb_invalidate_base_slots(st, rn);
				}
			}
			if (wb && rn < 15) {
				go_bb_clear_reg(st, rn);
			}
			continue;
		}
		if ((insn & 0x0c000000U) == 0x0c000000U) {
			// Coprocessor / VFP / NEON
			if ((insn & 0x0f100010U) == 0x0e100010U) { // MRC / VMRS
				int rt = (int)((insn >> 12) & 0xfU);
				if (rt < 15) {
					go_bb_clear_reg(st, rt);
				}
			} else if ((insn & 0x0ff00000U) == 0x0c500000U) { // MRRC
				int rt = (int)((insn >> 12) & 0xfU);
				int rt2 = (int)((insn >> 16) & 0xfU);
				if (rt < 15) {
					go_bb_clear_reg(st, rt);
				}
				if (rt2 < 15) {
					go_bb_clear_reg(st, rt2);
				}
			} else if ((insn & 0x0e000000U) == 0x0c000000U && (insn & 0x00200000U)) {
				// VLDM / VSTM with writeback
				int rn = (int)((insn >> 16) & 0xfU);
				if (rn < 15) {
					go_bb_clear_reg(st, rn);
				}
			}
			continue;
		}
		// Extra loads/stores & multiplies (bits 27..25 == 000, bits 7,4 == 1,1)
		if ((insn & 0x0e000090U) == 0x00000090U) {
			ut32 op2 = (insn >> 5) & 3U;
			if (op2 == 0) {
				// Multiply / atomic exclusive (RDHi=19..16, RDLo=15..12)
				int rhi = (int)((insn >> 16) & 0xfU);
				int rlo = (int)((insn >> 12) & 0xfU);
				if (rhi < 15) {
					go_bb_clear_reg(st, rhi);
				}
				if (rlo < 15) {
					go_bb_clear_reg(st, rlo);
				}
			} else {
				// LDRH/STRH/LDRD/STRD/LDRSB/LDRSH
				int rn = (int)((insn >> 16) & 0xfU);
				int rt = (int)((insn >> 12) & 0xfU);
				bool is_load = (insn & 0x00100000U) != 0;
				bool wb = (insn & 0x01200000U) != 0x01000000U;
				if (is_load) {
					if (rt < 15) {
						go_bb_clear_reg(st, rt);
					}
				} else if (op2 == 2) { // LDRD
					if (rt < 15) {
						go_bb_clear_reg(st, rt);
					}
					if (rt + 1 < 15) {
						go_bb_clear_reg(st, rt + 1);
					}
				} else if (rn < 15) { // STRH / STRD
					go_bb_invalidate_base_slots(st, rn);
				}
				if (wb && rn < 15) {
					go_bb_clear_reg(st, rn);
				}
			}
			continue;
		}
		// CMP / CMN / TST / TEQ do not modify GPRs
		if ((insn & 0x0d900000U) == 0x01100000U) {
			continue;
		}
		// Remaining data-processing instructions write Rd (bits 15..12)
		{
			int rd = (int)((insn >> 12) & 0xfU);
			if (rd == 15) {
				go_bb_clear_all(st);
			} else {
				go_bb_clear_reg(st, rd);
			}
		}
	}
}

static inline ut64 go_rvc_cj_imm(ut16 hw) {
	ut64 imm = (((ut64)((hw >> 12) & 1U)) << 11) |
		(((ut64)((hw >> 8) & 1U)) << 10) |
		(((ut64)((hw >> 9) & 3U)) << 8) |
		(((ut64)((hw >> 6) & 1U)) << 7) |
		(((ut64)((hw >> 7) & 1U)) << 6) |
		(((ut64)((hw >> 2) & 1U)) << 5) |
		(((ut64)((hw >> 11) & 1U)) << 4) |
		(((ut64)((hw >> 3) & 7U)) << 1);
	return go_sign_ext(imm, 12);
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for RISC-V 64.
 *
 * Tracks AUIPC+ADDI (including rd != rs1), LUI+ADDI/ADDIW, LI/ADDI/ADDIW immediates,
 * register copies, SD/C.SDSP/C.SD stack-slot literals, compressed RVC instructions,
 * and Go ABIInternal (a0..a7, s0..s7) register pairs across calls and tail-calls.
 */
static void go_bb_track_riscv64(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	if (bb_size < 2) {
		return;
	}
	bool has_ptr_src = false;
	for (ut32 off = 0; off + 2 <= bb_size;) {
		ut16 hw = rz_read_le16(bb_bytes + off);
		if ((hw & 3U) != 3U) {
			ut32 rd = (hw >> 7) & 0x1fU;
			if ((hw & 3U) == 1U && ((hw >> 13) & 7U) == 3U && rd != 0 && rd != 2) {
				has_ptr_src = true; // C.LUI
				break;
			}
			off += 2;
		} else {
			if (off > bb_size - 4) {
				break;
			}
			ut32 insn = rz_read_le32(bb_bytes + off);
			ut32 op = insn & 0x7fU;
			if (op == 0x17U || op == 0x37U) { // AUIPC / LUI
				has_ptr_src = true;
				break;
			}
			off += 4;
		}
	}
	if (!has_ptr_src) {
		return;
	}

	RzCore *core = ctx->core;
	bool check_reg_abi = !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));

	ut32 ops = 0;
	for (ut32 off = 0; off + 2 <= bb_size;) {
		if ((ops++ & 0x3ffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut16 hw = rz_read_le16(bb_bytes + off);

		// 16-bit compressed RVC instruction
		if ((hw & 3U) != 3U) {
			off += 2;
			if (hw == 0U) {
				go_bb_clear_all(st);
				continue;
			}
			ut32 q = hw & 3U;
			ut32 f3 = (hw >> 13) & 7U;
			if (q == 0U) {
				if (f3 == 7U) { // C.SD rs2', uimm(rs1')
					int rs1 = 8 + (int)((hw >> 7) & 7U);
					int rs2 = 8 + (int)((hw >> 2) & 7U);
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 5) & 3U)) << 6);
					go_bb_store_slot(ctx, st, rs1, (st64)uimm, st->regs[rs2], 8);
				} else if (f3 == 6U) { // C.SW
					int rs1 = 8 + (int)((hw >> 7) & 7U);
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) |
						(((ut64)((hw >> 6) & 1U)) << 2) |
						(((ut64)((hw >> 5) & 1U)) << 6);
					go_bb_invalidate_slot_range(st, rs1, (st64)uimm, 4, 8);
				} else if (f3 == 5U) { // C.FSD
					int rs1 = 8 + (int)((hw >> 7) & 7U);
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 5) & 3U)) << 6);
					go_bb_invalidate_slot_range(st, rs1, (st64)uimm, 8, 8);
				} else if (f3 == 0U || f3 == 2U || f3 == 3U) { // C.ADDI4SPN / C.LW / C.LD
					int rd = 8 + (int)((hw >> 2) & 7U);
					go_bb_clear_reg(st, rd);
				}
			} else if (q == 1U) {
				int rd = (int)((hw >> 7) & 0x1fU);
				if (f3 == 0U) { // C.NOP / C.ADDI
					if (rd != 0) {
						st64 simm = (st64)go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6);
						GoTrackedVal prev = st->regs[rd];
						go_bb_invalidate_base_slots(st, rd);
						if (prev.kind == GO_VAL_ADRP) {
							st->regs[rd] = (GoTrackedVal){
								.kind = GO_VAL_PTR,
								.val = prev.val + (ut64)simm,
								.xref_pc = prev.xref_pc,
							};
						} else if (prev.kind == GO_VAL_LUI) {
							ut64 comb = prev.val + (ut64)simm;
							if (comb >= 2 && comb <= GO_MAX_STRING_SIZE) {
								st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_IMM, .val = comb, .xref_pc = pc };
							} else if (comb > GO_MAX_STRING_SIZE) {
								st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_PTR, .val = comb, .xref_pc = prev.xref_pc };
							} else {
								st->regs[rd].kind = GO_VAL_NONE;
							}
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 1U) { // C.ADDIW
					if (rd != 0) {
						st64 simm = (st64)go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6);
						GoTrackedVal prev = st->regs[rd];
						go_bb_invalidate_base_slots(st, rd);
						if (prev.kind == GO_VAL_LUI) {
							ut64 comb = go_sign_ext(prev.val + (ut64)simm, 32);
							if (comb >= 2 && comb <= GO_MAX_STRING_SIZE) {
								st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_IMM, .val = comb, .xref_pc = pc };
							} else {
								st->regs[rd].kind = GO_VAL_NONE;
							}
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 2U) { // C.LI
					if (rd != 0) {
						st64 simm = (st64)go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6);
						go_bb_invalidate_base_slots(st, rd);
						if (simm >= 2 && simm <= GO_MAX_STRING_SIZE) {
							st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_IMM, .val = (ut64)simm, .xref_pc = pc };
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 3U) { // C.ADDI16SP / C.LUI
					if (rd == 2) {
						go_bb_clear_reg(st, 2);
					} else if (rd != 0) {
						ut64 imm = go_sign_ext((((ut64)((hw >> 12) & 1U)) << 5) | ((hw >> 2) & 0x1fU), 6) << 12;
						go_bb_invalidate_base_slots(st, rd);
						if (imm != 0) {
							st->regs[rd] = (GoTrackedVal){ .kind = GO_VAL_LUI, .val = imm, .xref_pc = pc };
						} else {
							st->regs[rd].kind = GO_VAL_NONE;
						}
					}
				} else if (f3 == 4U) { // C.SRLI / C.SRAI / C.ANDI / C.SUB / C.XOR / C.OR / C.AND / C.SUBW / C.ADDW
					int rdp = 8 + (int)((hw >> 7) & 7U);
					go_bb_clear_reg(st, rdp);
				} else if (f3 == 5U) { // C.J
					ut64 target = pc + go_rvc_cj_imm(hw);
					if (check_reg_abi && !rz_analysis_function_contains(func, target)) {
						go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
					}
					go_bb_clear_all(st);
				}
			} else if (q == 2U) {
				int rd = (int)((hw >> 7) & 0x1fU);
				int rs2 = (int)((hw >> 2) & 0x1fU);
				if (f3 == 7U) { // C.SDSP
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 7) & 7U)) << 6);
					GoTrackedVal sval = (rs2 != 0) ? st->regs[rs2] : (GoTrackedVal){ 0 };
					go_bb_store_slot(ctx, st, 2, (st64)uimm, sval, 8);
				} else if (f3 == 6U) { // C.SWSP
					ut64 uimm = (((ut64)((hw >> 9) & 0xfU)) << 2) | (((ut64)((hw >> 7) & 3U)) << 6);
					go_bb_invalidate_slot_range(st, 2, (st64)uimm, 4, 8);
				} else if (f3 == 5U) { // C.FSDSP
					ut64 uimm = (((ut64)((hw >> 10) & 7U)) << 3) | (((ut64)((hw >> 7) & 7U)) << 6);
					go_bb_invalidate_slot_range(st, 2, (st64)uimm, 8, 8);
				} else if (f3 == 0U || f3 == 2U || f3 == 3U) { // C.SLLI / C.LWSP / C.LDSP
					if (rd != 0) {
						go_bb_clear_reg(st, rd);
					}
				} else if (f3 == 4U) {
					bool bit12 = (hw & (1U << 12)) != 0;
					if (!bit12 && rs2 == 0 && rd != 0) { // C.JR
						if (rd != 1) {
							if (check_reg_abi) {
								go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
							}
							go_bb_clear_all(st);
						}
					} else if (!bit12 && rs2 != 0 && rd != 0) { // C.MV
						GoTrackedVal src = st->regs[rs2];
						go_bb_invalidate_base_slots(st, rd);
						st->regs[rd] = src;
					} else if (bit12 && rs2 == 0 && rd != 0) { // C.JALR
						if (check_reg_abi) {
							go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
						}
						go_bb_clear_all(st);
					} else if (bit12 && rs2 != 0 && rd != 0) { // C.ADD
						go_bb_clear_reg(st, rd);
					}
				}
			}
			continue;
		}

		// 32-bit standard RV64 instruction
		if (off > bb_size - 4) {
			break;
		}
		ut32 insn = rz_read_le32(bb_bytes + off);
		off += 4;

		ut32 op = insn & 0x7fU;
		int rd = (int)((insn >> 7) & 0x1fU);
		ut32 f3 = (insn >> 12) & 7U;
		int rs1 = (int)((insn >> 15) & 0x1fU);
		int rs2 = (int)((insn >> 20) & 0x1fU);

		// AUIPC rd, imm20
		if (op == 0x17U) {
			if (rd != 0) {
				ut64 base = pc + go_sign_ext(insn & 0xfffff000U, 32);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_ADRP,
					.val = base,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// LUI rd, imm20
		if (op == 0x37U) {
			if (rd != 0) {
				ut64 upper = go_sign_ext(insn & 0xfffff000U, 32);
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_LUI,
					.val = upper,
					.xref_pc = pc,
				};
			}
			continue;
		}
		// ADDI / ADDIW rd, rs1, simm12
		if ((op == 0x13U || op == 0x1bU) && f3 == 0U) {
			if (rd == 0) {
				continue;
			}
			st64 simm = (st64)go_sign_ext(insn >> 20, 12);
			GoTrackedVal src = (rs1 != 0) ? st->regs[rs1] : (GoTrackedVal){ 0 };
			go_bb_invalidate_base_slots(st, rd);
			if (rs1 == 0) {
				if (simm >= 2 && simm <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = (ut64)simm,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			} else if (op == 0x13U && simm == 0) {
				st->regs[rd] = src;
			} else if (op == 0x13U && src.kind == GO_VAL_ADRP) {
				st->regs[rd] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = src.val + (ut64)simm,
					.xref_pc = (rd == rs1) ? src.xref_pc : pc,
				};
			} else if (src.kind == GO_VAL_LUI) {
				ut64 comb = src.val + (ut64)simm;
				if (op == 0x1bU) {
					comb = go_sign_ext(comb, 32);
				}
				if (comb >= 2 && comb <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = comb,
						.xref_pc = pc,
					};
				} else if (op == 0x13U && comb > GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_PTR,
						.val = comb,
						.xref_pc = (rd == rs1) ? src.xref_pc : pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			} else {
				st->regs[rd].kind = GO_VAL_NONE;
			}
			continue;
		}
		// ORI rd, zero, imm12
		if (op == 0x13U && f3 == 6U && rs1 == 0) {
			if (rd != 0) {
				st64 simm = (st64)go_sign_ext(insn >> 20, 12);
				go_bb_invalidate_base_slots(st, rd);
				if (simm >= 2 && simm <= GO_MAX_STRING_SIZE) {
					st->regs[rd] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = (ut64)simm,
						.xref_pc = pc,
					};
				} else {
					st->regs[rd].kind = GO_VAL_NONE;
				}
			}
			continue;
		}
		// OR rd, rs, zero (register copy)
		if (op == 0x33U && f3 == 6U && (insn >> 25) == 0U && (rs1 == 0 || rs2 == 0)) {
			if (rd != 0) {
				int src_reg = (rs1 != 0) ? rs1 : rs2;
				GoTrackedVal src = (src_reg != 0) ? st->regs[src_reg] : (GoTrackedVal){ 0 };
				go_bb_invalidate_base_slots(st, rd);
				st->regs[rd] = src;
			}
			continue;
		}
		// Stores (SB/SH/SW/SD and FSW/FSD)
		if (op == 0x23U || op == 0x27U) {
			st64 disp = (st64)go_sign_ext(((ut64)((insn >> 25) & 0x7fU) << 5) | ((insn >> 7) & 0x1fU), 12);
			int base = (rs1 != 0) ? rs1 : GO_BASE_ABS;
			if (op == 0x23U && f3 == 3U) { // SD
				GoTrackedVal sval = (rs2 != 0) ? st->regs[rs2] : (GoTrackedVal){ 0 };
				go_bb_store_slot(ctx, st, base, disp, sval, 8);
			} else {
				ut32 width = (f3 == 0U) ? 1U : ((f3 == 1U) ? 2U : ((f3 == 2U) ? 4U : 8U));
				go_bb_invalidate_slot_range(st, base, disp, width, 8);
			}
			continue;
		}
		// JAL rd, imm21
		if (op == 0x6fU) {
			ut64 imm21 = (((ut64)((insn >> 31) & 1U)) << 20) |
				(((ut64)((insn >> 12) & 0xffU)) << 12) |
				(((ut64)((insn >> 20) & 1U)) << 11) |
				(((ut64)((insn >> 21) & 0x3ffU)) << 1);
			ut64 target = pc + go_sign_ext(imm21, 21);
			if (check_reg_abi && (rd != 0 || !rz_analysis_function_contains(func, target))) {
				go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// JALR rd, rs1, imm12
		if (op == 0x67U && f3 == 0U) {
			if (rd == 0 && rs1 == 1 && (insn >> 20) == 0U) { // ret
				continue;
			}
			if (check_reg_abi) {
				go_bb_check_abi_pairs(ctx, st, go_riscv64_abi_arg_regs, RZ_ARRAY_SIZE(go_riscv64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// Conditional branches, FENCE, FP loads/FMAs do not write integer GPRs
		if (op == 0x63U || op == 0x0fU || op == 0x07U ||
			op == 0x43U || op == 0x47U || op == 0x4bU || op == 0x4fU) {
			continue;
		}
		// SYSTEM (ECALL / EBREAK / CSR*)
		if (op == 0x73U) {
			if (insn == 0x00000073U) { // ECALL
				go_bb_clear_all(st);
			} else if (f3 != 0U && rd != 0) { // CSR read/write
				go_bb_clear_reg(st, rd);
			}
			continue;
		}
		// OP-FP: only FCMP (0x50..0x53), FCVT.int (0x60..0x63), FMV.X/FCLASS (0x70..0x73) write integer rd
		if (op == 0x53U) {
			ut32 top5 = insn >> 27;
			if ((top5 == 0x14U || top5 == 0x18U || top5 == 0x1cU) && rd != 0) {
				go_bb_clear_reg(st, rd);
			}
			continue;
		}
		// All remaining integer ops (LOAD, OP-IMM, OP-IMM-32, OP, OP-32, AMO) write rd
		if (rd != 0) {
			go_bb_clear_reg(st, rd);
		}
	}
}

/**
 * \brief Per-basic-block register-pair and stack-slot Go string tracker for PPC64 (LE & BE).
 *
 * Tracks LIS+ADDI / LIS+ORI (including rt != ra), LI immediates, MR register copies,
 * STD stack/struct slots in either order, and Go ABIInternal (r3..r10, r14..r17) pairs.
 */
static void go_bb_track_ppc64(GoStrRecover *ctx, RzAnalysisFunction *func, RzAnalysisBlock *block,
	const ut8 *bb_bytes, ut32 bb_size, GoBbStrState *st) {
	if (bb_size < 4) {
		return;
	}
	RzCore *core = ctx->core;
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);
	bool has_lis = false;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		ut32 op = (insn >> 26) & 0x3fU;
		if (op == 15U && ((insn >> 16) & 0x1fU) == 0U) { // LIS rt, si
			has_lis = true;
			break;
		}
	}
	if (!has_lis) {
		return;
	}

	bool check_reg_abi = !(func->cc && RZ_STR_EQ(func->cc, "golang_abi0"));

	ut32 ops = 0;
	for (ut32 off = 0; off <= bb_size - 4; off += 4) {
		if ((ops++ & 0x3ffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (UT64_ADD_OVFCHK(block->addr, off)) {
			break;
		}
		ut64 pc = block->addr + off;
		ut32 insn = rz_read_ble32(bb_bytes + off, big_endian);
		ut32 op = (insn >> 26) & 0x3fU;
		int rt = (int)((insn >> 21) & 0x1fU); // also RS for stores/logical
		int ra = (int)((insn >> 16) & 0x1fU);
		int rb = (int)((insn >> 11) & 0x1fU);
		ut32 imm16 = insn & 0xffffU;
		st64 simm16 = (st64)go_sign_ext(imm16, 16);

		// Power10 prefixed 8-byte instruction (primary opcode 1): skip suffix & clear state safely
		if (op == 1U) {
			go_bb_clear_all(st);
			if (bb_size - off >= 8) {
				off += 4;
			}
			continue;
		}
		// ADDIS rt, ra, si (LIS when ra == 0)
		if (op == 15U) {
			go_bb_invalidate_base_slots(st, rt);
			if (ra == 0) {
				ut64 base = ((ut64)simm16) << 16;
				st->regs[rt] = (GoTrackedVal){
					.kind = GO_VAL_ADRP,
					.val = base,
					.xref_pc = pc,
				};
			} else {
				st->regs[rt].kind = GO_VAL_NONE;
			}
			continue;
		}
		// ADDI rt, ra, si (LI when ra == 0)
		if (op == 14U) {
			GoTrackedVal src = (ra != 0) ? st->regs[ra] : (GoTrackedVal){ 0 };
			go_bb_invalidate_base_slots(st, rt);
			if (ra == 0) {
				if (simm16 >= 2 && simm16 <= GO_MAX_STRING_SIZE) {
					st->regs[rt] = (GoTrackedVal){
						.kind = GO_VAL_IMM,
						.val = (ut64)simm16,
						.xref_pc = pc,
					};
				} else {
					st->regs[rt].kind = GO_VAL_NONE;
				}
			} else if (src.kind == GO_VAL_ADRP) {
				st->regs[rt] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = src.val + (ut64)simm16,
					.xref_pc = (rt == ra) ? src.xref_pc : pc,
				};
			} else {
				st->regs[rt].kind = GO_VAL_NONE;
			}
			continue;
		}
		// ORI ra, rs, ui (NOP when ra == 0 && rs == 0 && imm16 == 0)
		if (op == 24U) {
			if (ra == 0 && rt == 0 && imm16 == 0U) {
				continue;
			}
			GoTrackedVal src = st->regs[rt];
			go_bb_invalidate_base_slots(st, ra);
			if (src.kind == GO_VAL_ADRP && (src.val & 0xffffULL) == 0ULL) {
				st->regs[ra] = (GoTrackedVal){
					.kind = GO_VAL_PTR,
					.val = src.val | (ut64)imm16,
					.xref_pc = (ra == rt) ? src.xref_pc : pc,
				};
			} else {
				st->regs[ra].kind = GO_VAL_NONE;
			}
			continue;
		}
		// STD / STDU rs, ds(ra)
		if (op == 62U) {
			ut32 ds_op = insn & 3U;
			st64 disp = (st64)go_sign_ext(insn & 0xfffcU, 16);
			if (ds_op == 0U) { // STD
				int base = (ra != 0) ? ra : GO_BASE_ABS;
				go_bb_store_slot(ctx, st, base, disp, st->regs[rt], 8);
			} else if (ds_op == 1U) { // STDU (updates ra)
				go_bb_clear_reg(st, ra);
			} else if (ra != 0) {
				go_bb_invalidate_base_slots(st, ra);
			}
			continue;
		}
		// B / BL / BA / BLA
		if (op == 18U) {
			bool aa = (insn & 2U) != 0;
			bool lk = (insn & 1U) != 0;
			ut64 li26 = go_sign_ext(insn & 0x03fffffcU, 26);
			ut64 target = aa ? li26 : (pc + li26);
			if (check_reg_abi && (lk || !rz_analysis_function_contains(func, target))) {
				go_bb_check_abi_pairs(ctx, st, go_ppc64_abi_arg_regs, RZ_ARRAY_SIZE(go_ppc64_abi_arg_regs));
			}
			go_bb_clear_all(st);
			continue;
		}
		// BC / BCL
		if (op == 16U) {
			if (insn & 1U) { // BCL
				if (check_reg_abi) {
					go_bb_check_abi_pairs(ctx, st, go_ppc64_abi_arg_regs, RZ_ARRAY_SIZE(go_ppc64_abi_arg_regs));
				}
				go_bb_clear_all(st);
			}
			continue;
		}
		// XL-form: BCLR / BCLRL / BCCTR / BCCTRL / CR ops / ISYNC
		if (op == 19U) {
			ut32 xo = (insn >> 1) & 0x3ffU;
			bool lk = (insn & 1U) != 0;
			if ((xo == 16U && lk) || xo == 528U) { // BLRL / BCLRL / BCTR / BCTRL
				if (check_reg_abi) {
					go_bb_check_abi_pairs(ctx, st, go_ppc64_abi_arg_regs, RZ_ARRAY_SIZE(go_ppc64_abi_arg_regs));
				}
				go_bb_clear_all(st);
			}
			continue;
		}
		// SC / SCV
		if (op == 17U) {
			go_bb_clear_all(st);
			continue;
		}
		// Compares and traps do not write GPRs
		if (op == 2U || op == 3U || op == 10U || op == 11U) {
			continue;
		}
		// Other non-update stores: STW(36), STB(38), STH(44), STFS(52), STFD(54)
		if (op == 36U || op == 38U || op == 44U || op == 52U || op == 54U) {
			if (ra != 0) {
				ut32 width = (op == 38U) ? 1U : ((op == 44U) ? 2U : ((op == 54U) ? 8U : 4U));
				go_bb_invalidate_slot_range(st, ra, simm16, width, 8);
			}
			continue;
		}
		// Store-with-update: STWU(37), STBU(39), STHU(45), STFSU(53), STFDU(55)
		if (op == 37U || op == 39U || op == 45U || op == 53U || op == 55U) {
			if (ra != 0) {
				go_bb_clear_reg(st, ra);
			}
			continue;
		}
		// STMW(47)
		if (op == 47U) {
			if (ra != 0) {
				go_bb_invalidate_base_slots(st, ra);
			}
			continue;
		}
		// Extended opcodes (primary opcode 31)
		if (op == 31U) {
			ut32 xo = (insn >> 1) & 0x3ffU;
			// OR ra, rs, rb (MR ra, rs when rs == rb)
			if (xo == 444U) {
				if (rt == rb) {
					if (ra != rt) {
						GoTrackedVal src = st->regs[rt];
						go_bb_invalidate_base_slots(st, ra);
						st->regs[ra] = src;
					}
				} else {
					go_bb_clear_reg(st, ra);
				}
				continue;
			}
			// Non-GPR-modifying ops: CMP(0), TW(4), CMPL(32), TD(68), MTCRF(144), MTSPR(467), SYNC(598), EIEIO(854), DCBF(86), DCBTST(246), DCBT(278), ICBI(982)
			if (xo == 0U || xo == 4U || xo == 32U || xo == 68U ||
				xo == 144U || xo == 467U || xo == 598U || xo == 854U ||
				xo == 86U || xo == 246U || xo == 278U || xo == 982U) {
				continue;
			}
			// Indexed stores (STDX 149, STWX 151, STBX 215, STHX 407, STDCX. 214, STWCX. 150) and DCBZ (1014)
			if (xo == 149U || xo == 150U || xo == 151U || xo == 214U || xo == 215U || xo == 407U || xo == 1014U) {
				if (ra != 0) {
					go_bb_invalidate_base_slots(st, ra);
				}
				go_bb_invalidate_base_slots(st, rb);
				continue;
			}
			// Indexed store-with-update (STDUX 181, STWUX 183, STBUX 247, STHUX 439)
			if (xo == 181U || xo == 183U || xo == 247U || xo == 439U) {
				if (ra != 0) {
					go_bb_clear_reg(st, ra);
				}
				go_bb_invalidate_base_slots(st, rb);
				continue;
			}
			// Common RA-destination logical/shift/sign-extend/count ops
			if (xo == 24U || xo == 27U || xo == 28U || xo == 60U || xo == 124U ||
				xo == 284U || xo == 316U || xo == 412U || xo == 476U || xo == 508U ||
				xo == 536U || xo == 539U || xo == 792U || xo == 794U || xo == 824U ||
				xo == 826U || xo == 827U || xo == 922U || xo == 954U || xo == 986U ||
				xo == 26U || xo == 58U) {
				go_bb_clear_reg(st, ra);
				continue;
			}
			// Common RT-destination arith/load/MFSPR/ISEL ops (note XO-form ADD/SUBF/MUL/DIV/NEG use bits 1..9 or 1..10)
			if (xo == 21U || xo == 23U || xo == 87U || xo == 279U || xo == 343U || xo == 341U ||
				xo == 339U || xo == 19U || (xo & 0x1fU) == 15U || // LDX/LWZX/LBZX/LHZX/LHAX/LWAX/MFSPR/MFCR/ISEL
				(xo & 0x1ffU) == 8U || (xo & 0x1ffU) == 10U || (xo & 0x1ffU) == 40U ||
				(xo & 0x1ffU) == 104U || (xo & 0x1ffU) == 136U || (xo & 0x1ffU) == 138U ||
				(xo & 0x1ffU) == 200U || (xo & 0x1ffU) == 202U || (xo & 0x1ffU) == 232U ||
				(xo & 0x1ffU) == 233U || (xo & 0x1ffU) == 234U || (xo & 0x1ffU) == 235U ||
				(xo & 0x1ffU) == 266U || (xo & 0x1ffU) == 457U || (xo & 0x1ffU) == 459U ||
				(xo & 0x1ffU) == 489U || (xo & 0x1ffU) == 491U) {
				go_bb_clear_reg(st, rt);
				continue;
			}
			// Conservative fallback for any other primary opcode 31 instruction
			go_bb_clear_reg(st, rt);
			go_bb_clear_reg(st, ra);
			continue;
		}
		// Rotate & logical-immediate instructions write RA
		if (op == 20U || op == 21U || op == 23U || op == 25U ||
			op == 26U || op == 27U || op == 28U || op == 29U || op == 30U) {
			go_bb_clear_reg(st, ra);
			continue;
		}
		// Load-with-update writes both RT and RA
		if (op == 33U || op == 35U || op == 41U || op == 43U || (op == 58U && (insn & 3U) == 1U)) {
			go_bb_clear_reg(st, rt);
			if (ra != 0) {
				go_bb_clear_reg(st, ra);
			}
			continue;
		}
		// LMW writes RT..31
		if (op == 46U) {
			for (int r = rt; r < 32; r++) {
				go_bb_clear_reg(st, r);
			}
			continue;
		}
		// FP/VSX load-with-update writes RA
		if (op == 49U || op == 51U) {
			if (ra != 0) {
				go_bb_clear_reg(st, ra);
			}
			continue;
		}
		// Pure FP/VSX ops do not touch GPRs
		if (op == 48U || op == 50U || op == 56U || op == 57U || op == 59U || op == 60U || op == 61U || op == 63U) {
			continue;
		}
		// Remaining integer loads and arithmetic-immediate ops (7, 8, 12, 13, 32, 34, 40, 42, 58) write RT
		go_bb_clear_reg(st, rt);
	}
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
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		RzAnalysisBlock *block = (RzAnalysisBlock *)*vit;
		if (block->size == 0 || block->size > INT_MAX) {
			continue;
		}
		if (block->size > *bb_buf_cap) {
			ut8 *new_buf = realloc(*bb_buf, block->size);
			if (!new_buf) {
				RZ_LOG_ERROR("Failed to allocate basic block bytes buffer\n");
				return false;
			}
			*bb_buf = new_buf;
			*bb_buf_cap = (ut32)block->size;
		}
		int nread = rz_io_nread_at(core->io, block->addr, *bb_buf, (int)block->size);
		if (nread < 0) {
			RZ_LOG_ERROR("Failed to read function basic block at address %" PFMT64x "\n", block->addr);
			continue;
		}
		if (!core->io->ff && (ut64)nread != block->size) {
			continue;
		}
		ut32 bb_len = (ut32)RZ_MIN((ut64)nread, block->size);
		if (bb_len == 0) {
			continue;
		}

		GoBbStrState bb_state = { 0 };
		if (ctx->track_mode != GO_BB_TRACK_NONE) {
			ctx->bb_state = &bb_state;
		}

		if (block->ninstr > 0 && block->size <= UT16_MAX &&
			block->ninstr - 1 <= block->op_pos_size) {
			ctx->op_size = 1;
			for (int idx = 0; idx < block->ninstr; idx++) {
				ut16 i = rz_analysis_block_get_op_offset(block, idx);
				if (i >= bb_len || UT64_ADD_OVFCHK(block->addr, i)) {
					break;
				}
				ctx->pc = block->addr + i;
				ctx->bytes = *bb_buf + i;
				ctx->size = bb_len - i;
				recover_cb(ctx);
			}
		} else {
			ctx->op_size = 0;
			ut32 fallback_step = RZ_MAX(min_op_size, 1);
			for (ut32 i = 0; i < bb_len;) {
				if (UT64_ADD_OVFCHK(block->addr, i)) {
					break;
				}
				ctx->pc = block->addr + i;
				ctx->bytes = *bb_buf + i;
				ctx->size = bb_len - i;

				ut32 nlen = recover_cb(ctx);
				ut32 step = RZ_MAX(nlen, fallback_step);
				if (step > bb_len - i) {
					break;
				}
				i += step;
			}
		}

		if (ctx->track_mode == GO_BB_TRACK_X86_64) {
			go_bb_track_x86(ctx, func, block, *bb_buf, bb_len, min_op_size, &bb_state, 64);
		} else if (ctx->track_mode == GO_BB_TRACK_X86_32) {
			go_bb_track_x86(ctx, func, block, *bb_buf, bb_len, min_op_size, &bb_state, 32);
		} else if (ctx->track_mode == GO_BB_TRACK_ARM32) {
			go_bb_track_arm32(ctx, func, block, *bb_buf, bb_len, &bb_state);
		} else if (ctx->track_mode == GO_BB_TRACK_ARM64) {
			go_bb_track_arm64(ctx, func, block, *bb_buf, bb_len, &bb_state);
		} else if (ctx->track_mode == GO_BB_TRACK_RISCV64) {
			go_bb_track_riscv64(ctx, func, block, *bb_buf, bb_len, &bb_state);
		} else if (ctx->track_mode == GO_BB_TRACK_PPC64) {
			go_bb_track_ppc64(ctx, func, block, *bb_buf, bb_len, &bb_state);
		}
		ctx->bb_state = NULL;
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
				ctx.track_mode = GO_BB_TRACK_X86_32;
				break;
			case 64:
				recover_cb = &golang_recover_string_x64;
				ctx.track_mode = GO_BB_TRACK_X86_64;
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
				ctx.track_mode = GO_BB_TRACK_ARM32;
				break;
			case 64:
				recover_cb = &golang_recover_string_arm64;
				ctx.track_mode = GO_BB_TRACK_ARM64;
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
				ctx.track_mode = GO_BB_TRACK_RISCV64;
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
				ctx.track_mode = GO_BB_TRACK_PPC64;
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
