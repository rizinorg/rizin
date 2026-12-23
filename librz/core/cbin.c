// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_config.h>
#include <rz_demangler.h>
#include <rz_util.h>
#include <rz_list.h>
#include <rz_util/rz_time.h>
#include <rz_basefind.h>
#include <rz_vector.h>
#include <rz_util/rz_iterator.h>

#include "../bin/dwarf/dwarf_private.h"
#include "../bin/format/luac/luac_common.h"
#include "core_private.h"

#define is_invalid_address_va(va, vaddr, paddr)  (((va) && (vaddr) == UT64_MAX) || (!(va) && (paddr) == UT64_MAX))
#define is_invalid_address_va2(va, vaddr, paddr) (((va) != VA_FALSE && (vaddr) == UT64_MAX) || ((va) == VA_FALSE && (paddr) == UT64_MAX))
#define is_in_range(at, from, sz)                ((at) >= (from) && (at) < ((from) + (sz)))

#define VA_FALSE    0
#define VA_TRUE     1
#define VA_NOREBASE 2

#define LOAD_BSS_MALLOC 0

// dup from cmd_info
#define PAIR_WIDTH "9"

#define bprintf \
	if (binfile && binfile->rbin && binfile->rbin->verbose) \
	eprintf

RZ_API bool rz_core_bin_apply_omf_debug(const RzCore *core, const RzBinFile *binfile);

static RZ_NULLABLE RZ_BORROW const RzPVector /*<RzBinString *>*/ *core_bin_strings(RzCore *r, RzBinFile *file);

static void table_add_row_bool(RzTable *t, const char *key, bool val) {
	const char *b = rz_str_bool(val);
	rz_table_add_rowf(t, "ss", key, b);
}

#define STR(x) (x) ? (x) : ""

static ut64 rva(RzBinObject *o, ut64 paddr, ut64 vaddr, int va) {
	if (va == VA_TRUE) {
		return rz_bin_object_get_vaddr(o, paddr, vaddr);
	}
	if (va == VA_NOREBASE) {
		return vaddr;
	}
	return paddr;
}

RZ_API void rz_core_bin_options_init(RzCore *core, RZ_OUT RzBinOptions *opts, int fd, ut64 baseaddr, ut64 loadaddr) {
	rz_return_if_fail(core && opts);

	bool patch_relocs = rz_config_get_b(core->config, "bin.relocs");

	rz_bin_options_init(opts, fd, baseaddr, loadaddr, patch_relocs);

	opts->obj_opts.elf_load_sections = rz_config_get_bool(core->config, "elf.load.sections");
	opts->obj_opts.elf_checks_sections = rz_config_get_bool(core->config, "elf.checks.sections");
	opts->obj_opts.elf_checks_segments = rz_config_get_bool(core->config, "elf.checks.segments");
	opts->obj_opts.big_endian = rz_config_get_b(core->config, "cfg.bigendian");
}

RZ_API int rz_core_bin_set_by_fd(RzCore *core, ut64 bin_fd) {
	if (rz_bin_file_set_cur_by_fd(core->bin, bin_fd)) {
		rz_core_bin_set_cur(core, rz_bin_cur(core->bin));
		return true;
	}
	return false;
}

static Sdb *get_sdb_db(RzCore *core) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		return NULL;
	}
	Sdb *db = sdb_ns(bf->sdb, "info", 0);
	if (!db) {
		return NULL;
	}
	return db;
}

/**
 * \brief Imports binary metadata from the sdb and sets the RzCore flag and RzTypeDB database
 *
 * \param core A non null Pointer to the RzCore instance
 */
RZ_API void rz_core_bin_set_export_info(RZ_NONNULL RzCore *core) {
	char *flagname = NULL;
	Sdb *db;
	db = get_sdb_db(core);
	if (!db) {
		return;
	}
	rz_flag_space_push(core->flags, "format");
	void **iter;
	RzPVector *items = sdb_get_items(db, false);
	rz_pvector_foreach (items, iter) {
		SdbKv *kv = *iter;
		const char *k = sdbkv_key(kv);
		const char *v = sdbkv_value(kv);
		char *dup = rz_str_dup(k);
		if ((flagname = strstr(dup, ".offset"))) {
			*flagname = 0;
			flagname = dup;
			ut64 nv = rz_num_math(core->num, v);
			rz_flag_set(core->flags, flagname, nv, 0);
		}
		if (strstr(dup, ".cparse")) {
			char *code = rz_str_newf("%s;", v);
			char *error_msg = NULL;
			RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
			int result = rz_type_parse_string_stateless(typedb->parser, code, &error_msg);
			if (result && error_msg) {
				rz_str_trim_tail(error_msg);
				RZ_LOG_ERROR("core: %s\n", error_msg);
				free(error_msg);
			}
			free(code);
		}
		free(dup);
	}
	rz_pvector_foreach (items, iter) {
		SdbKv *kv = *iter;
		const char *k = sdbkv_key(kv);
		const char *v = sdbkv_value(kv);
		char *dup = rz_str_dup(k);
		if ((flagname = strstr(dup, ".format"))) {
			*flagname = 0;
			flagname = dup;
			RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
			rz_type_db_format_set(typedb, flagname, v);
		}
		free(dup);
	}
	rz_pvector_foreach (items, iter) {
		SdbKv *kv = *iter;
		const char *k = sdbkv_key(kv);
		const char *v = sdbkv_value(kv);
		char *dup = rz_str_dup(k);
		if ((flagname = strstr(dup, ".size"))) {
			*flagname = 0;
			flagname = dup;
			RzFlagItem *fi = rz_flag_get(core->flags, flagname);
			if (fi) {
				fi->size = rz_num_math(core->num, v);
			} else {
				RZ_LOG_ERROR("core: cannot find flag named '%s'\n", flagname);
			}
		}
		free(dup);
	}
	rz_pvector_free(items);
	rz_flag_space_pop(core->flags);
}

RZ_API bool rz_core_bin_load_structs(RZ_NONNULL RzCore *core, RZ_NONNULL const char *file) {
	rz_return_val_if_fail(core && file && core->io, false);
	if (strchr(file, '\"')) { // TODO: escape "?
		RZ_LOG_ERROR("core: invalid char found in filename\n");
		return false;
	}
	RzBinOptions opt = { 0 };
	RzBinFile *bf = rz_bin_open(core->bin, file, &opt);
	if (!bf) {
		RZ_LOG_ERROR("core: cannot open bin '%s'\n", file);
		return false;
	}
	rz_core_bin_set_export_info(core);
	rz_bin_file_delete(core->bin, bf);
	return true;
}

RZ_API int rz_core_bin_set_by_name(RzCore *core, const char *name) {
	if (rz_bin_file_set_cur_by_name(core->bin, name)) {
		rz_core_bin_set_cur(core, rz_bin_cur(core->bin));
		return true;
	}
	return false;
}

RZ_API bool rz_core_bin_apply_info(RzCore *r, RzBinFile *binfile, ut32 mask) {
	rz_return_val_if_fail(r && binfile && mask, false);
	RzBinObject *binobj = binfile->o;
	RzBinInfo *info = binobj ? binobj->info : NULL;
	if (!info) {
		return false;
	}

	bool va = info->has_va;

	if (mask & RZ_CORE_BIN_ACC_STRINGS) {
		rz_core_bin_apply_strings(r, binfile);
	}
	if (mask & RZ_CORE_BIN_ACC_INFO) {
		rz_core_bin_apply_config(r, binfile);
	}
	if (mask & RZ_CORE_BIN_ACC_MAIN) {
		rz_core_bin_apply_main(r, binfile, va);
	}
	if (mask & RZ_CORE_BIN_ACC_DWARF) {
		rz_core_bin_apply_dwarf(r, binfile);
		rz_core_bin_apply_stabs(r, binfile);
	}
	if (mask & RZ_CORE_BIN_ACC_LUAC_DEBUG) {
		rz_core_bin_apply_luac_debug(r, binfile);
	}
	if (mask & RZ_CORE_BIN_ACC_OMF_DEBUG) {
		rz_core_bin_apply_omf_debug(r, binfile);
	}
	if (mask & RZ_CORE_BIN_ACC_ENTRIES) {
		rz_core_bin_apply_entry(r, binfile, va);
	}
	if (mask & RZ_CORE_BIN_ACC_MAPS) {
		rz_core_bin_apply_maps(r, binfile, va);
	}
	if (mask & RZ_CORE_BIN_ACC_SECTIONS) {
		rz_core_bin_apply_sections(r, binfile, va);
	}
	if (mask & RZ_CORE_BIN_ACC_RELOCS && rz_config_get_b(r->config, "bin.relocs")) {
		rz_core_bin_apply_relocs(r, binfile, va);
	}
	if (mask & RZ_CORE_BIN_ACC_IMPORTS) {
		rz_core_bin_apply_imports(r, binfile, va);
	}
	if (mask & RZ_CORE_BIN_ACC_SYMBOLS) {
		rz_core_bin_apply_symbols(r, binfile, va);
	}
	if (mask & RZ_CORE_BIN_ACC_CLASSES) {
		rz_core_bin_apply_classes(r, binfile);
	}
	if (mask & RZ_CORE_BIN_ACC_RESOURCES) {
		rz_core_bin_apply_resources(r, binfile);
	}

	return true;
}

RZ_API bool rz_core_bin_apply_all_info(RzCore *r, RzBinFile *binfile) {
	rz_return_val_if_fail(r && binfile, false);
	RzBinObject *binobj = binfile->o;
	RzBinInfo *info = binobj ? binobj->info : NULL;
	if (!info) {
		return false;
	}
	const char *arch = info->arch;
	ut16 bits = info->bits;
	ut64 baseaddr = rz_bin_get_baddr(r->bin);
	rz_config_set_i(r->config, "bin.baddr", baseaddr);
	sdb_num_add(r->sdb, "orig_baddr", baseaddr);
	r->dbg->bp->baddr = baseaddr;
	rz_config_set(r->config, "asm.arch", arch);
	rz_config_set_i(r->config, "asm.bits", bits);
	if (info->cpu) {
		rz_config_set(r->config, "asm.cpu", info->cpu);
	}
	rz_config_set(r->config, "analysis.arch", arch);
	if (RZ_STR_ISNOTEMPTY(info->cpu)) {
		rz_config_set(r->config, "analysis.cpu", info->cpu);
	} else {
		rz_config_set(r->config, "analysis.cpu", arch);
	}
	rz_asm_use(r->rasm, arch);

	rz_core_bin_apply_info(r, binfile, RZ_CORE_BIN_ACC_ALL);

	rz_core_bin_set_cur(r, binfile);
	return true;
}

static bool add_footer(RzCons *cons, RzCmdStateOutput *main_state, RzCmdStateOutput *state) {
	if (state->mode == RZ_OUTPUT_MODE_TABLE) {
		char *s = rz_table_tostring(state->d.t);
		if (!s) {
			return false;
		}
		rz_cons_printf(cons, "%s\n", s);
		free(s);
	} else if (state->mode == RZ_OUTPUT_MODE_JSON || state->mode == RZ_OUTPUT_MODE_LONG_JSON) {
		const char *state_json = pj_string(state->d.pj);
		pj_raw(main_state->d.pj, state_json);
	}
	rz_cmd_state_output_free(state);
	return true;
}

static RzCmdStateOutput *add_header(RzCmdStateOutput *main_state, RzOutputMode default_mode, const char *header, RzCore *core) {
	RzCmdStateOutput *state = RZ_NEW(RzCmdStateOutput);
	rz_cmd_state_output_init(state, main_state->mode == RZ_OUTPUT_MODE_STANDARD ? default_mode : main_state->mode, core);
	if (state->mode == RZ_OUTPUT_MODE_TABLE || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_cons_printf(core->cons, "[%c%s]\n", toupper(header[0]), header + 1);
	} else if (state->mode == RZ_OUTPUT_MODE_JSON || state->mode == RZ_OUTPUT_MODE_LONG_JSON) {
		pj_k(main_state->d.pj, header);
	}
	return state;
}

/**
 * \brief Print (to RzCons or inside RzCmdStateOutput) the binary information specified in \p mask
 *
 * This function can be used to print information from the current binary file.
 * What type of information to print depends on the value of \p mask, which can
 * be a mix of RZ_CORE_BIN_ACC_ defines. When \p filter is NULL, all
 * informations are printed. When \p filter is not NULL some information (e.g.
 * symbols, sections, imports, etc.) are filtered by name and/or address.
 *
 * The argument \p state is used to specify the output mode you want the info.
 *
 * \param core RzCore instance
 * \param bf RzBinFile to consider
 * \param mask Mask of info you want to print, see RZ_CORE_BIN_ACC_ defines
 * \param filter When specified it filter some of the info by name and/or address
 * \param state RzCmdStateOutput instance specifying the output mode
 * \param hashes List of strings with name of hashes that RZ_CORE_BIN_ACC_SECTIONS/SEGMENTS should print
 * \return true if everything that was requested was printed well, false otherwise
 */
RZ_API bool rz_core_bin_print(RzCore *core, RZ_NONNULL RzBinFile *bf, ut32 mask, RzCoreBinFilter *filter, RzCmdStateOutput *state, RzList /*<char *>*/ *hashes) {
	rz_return_val_if_fail(core && state, false);

#define wrap_mode(header, default_mode, method) \
	do { \
		RzCmdStateOutput *st = add_header(state, default_mode, header, core); \
		res &= (method); \
		add_footer(core->cons, state, st); \
	} while (0)

	bool res = true;
	if (mask & RZ_CORE_BIN_ACC_INFO) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("info", RZ_OUTPUT_MODE_TABLE, rz_core_bin_info_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_IMPORTS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET | RZ_OUTPUT_MODE_QUIETEST)) {
			wrap_mode("imports", RZ_OUTPUT_MODE_TABLE, rz_core_bin_imports_print(core, bf, st, filter));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_ENTRIES) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("entries", RZ_OUTPUT_MODE_TABLE, rz_core_bin_entries_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_EXPORTS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET | RZ_OUTPUT_MODE_QUIETEST)) {
			wrap_mode("exports", RZ_OUTPUT_MODE_TABLE, rz_core_bin_exports_print(core, bf, st, filter));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_CLASSES) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET | RZ_OUTPUT_MODE_QUIETEST)) {
			wrap_mode("classes", RZ_OUTPUT_MODE_TABLE, rz_core_bin_classes_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_SYMBOLS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET | RZ_OUTPUT_MODE_QUIETEST)) {
			wrap_mode("symbols", RZ_OUTPUT_MODE_TABLE, rz_core_bin_symbols_print(core, bf, st, filter));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_SECTIONS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("sections", RZ_OUTPUT_MODE_TABLE, rz_core_bin_sections_print(core, bf, st, filter, hashes));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_SEGMENTS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("segments", RZ_OUTPUT_MODE_TABLE, rz_core_bin_segments_print(core, bf, st, filter, hashes));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_MEM) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("memory", RZ_OUTPUT_MODE_TABLE, rz_core_bin_memory_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_STRINGS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET | RZ_OUTPUT_MODE_QUIETEST)) {
			wrap_mode("strings", RZ_OUTPUT_MODE_TABLE, rz_core_bin_strings_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_MAIN) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("main", RZ_OUTPUT_MODE_TABLE, rz_core_bin_main_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_DWARF) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_JSON)) {
			wrap_mode("dwarf", RZ_OUTPUT_MODE_STANDARD, rz_core_bin_dwarf_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_RELOCS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("relocs", RZ_OUTPUT_MODE_TABLE, rz_core_bin_relocs_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_RESOURCES) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON)) {
			wrap_mode("resources", RZ_OUTPUT_MODE_STANDARD, rz_core_bin_resources_print(core, bf, st, hashes));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_FIELDS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("fields", RZ_OUTPUT_MODE_TABLE, rz_core_bin_fields_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_LIBS) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("libs", RZ_OUTPUT_MODE_TABLE, rz_core_bin_libs_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_SIZE) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_JSON)) {
			wrap_mode("size", RZ_OUTPUT_MODE_STANDARD, rz_core_bin_size_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_PDB) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_JSON)) {
			RzCmdStateOutput *st = add_header(state, RZ_OUTPUT_MODE_STANDARD, "pdb", core);
			RzPdb *pdb = rz_core_pdb_load_info(core, core->bin->file);
			if (!pdb) {
				rz_cmd_state_output_free(st);
				return false;
			}
			RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
			rz_core_pdb_info_print(core, typedb, pdb, st);
			rz_bin_pdb_free(pdb);
			add_footer(core->cons, state, st);
		}
	}
	if (mask & RZ_CORE_BIN_ACC_VERSIONINFO) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_JSON)) {
			wrap_mode("versioninfo", RZ_OUTPUT_MODE_STANDARD, rz_core_bin_versions_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_SIGNATURE) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_JSON)) {
			wrap_mode("signatures", RZ_OUTPUT_MODE_STANDARD, rz_core_bin_signatures_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_INITFINI) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("initfini", RZ_OUTPUT_MODE_TABLE, rz_core_bin_initfini_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_TRYCATCH) {
		if (state->mode & (RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON)) {
			wrap_mode("trycatch", RZ_OUTPUT_MODE_TABLE, rz_core_bin_trycatch_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_FUNCTION_RANGES) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET)) {
			wrap_mode("function_ranges", RZ_OUTPUT_MODE_TABLE, rz_core_bin_function_ranges_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_SECTIONS_MAPPING) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE)) {
			wrap_mode("sections mapping", RZ_OUTPUT_MODE_TABLE, rz_core_bin_sections_mapping_print(core, bf, st));
		}
	}
	if (mask & RZ_CORE_BIN_ACC_BASEFIND) {
		if (state->mode & (RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_TABLE)) {
			wrap_mode("basefind", RZ_OUTPUT_MODE_TABLE, rz_core_bin_basefind_print(core, 32, st));
		}
	}

#undef wrap_mode

	return res;
}

/**
 * \brief Check whether a sanitized flag suffix contains any meaningful character.
 * \param s NUL-terminated string after `rz_name_filter()`.
 * \return true if \p s contains at least one character other than `_`, `.`, or `:`, false otherwise.
 */
static bool has_meaningful_flag_chars(RZ_NONNULL const char *s) {
	for (; *s; s++) {
		if (*s != '_' && *s != '.' && *s != ':') {
			return true;
		}
	}
	return false;
}

/**
 * \brief Create or reuse a unique `str.*` flag for a string at \p addr.
 *
 * Filters \p string with `rz_name_filter()`, falling back to `str.%08<addr>` when
 * the sanitized suffix has no meaningful characters (only `_`, `.`, `:`, or empty).
 * Applies `core->bin->prefix` when set, filters the full flag name, and registers
 * the flag via `rz_flag_set_next()` inside `RZ_FLAGS_FS_STRINGS`.
 *
 * \param core Core instance owning the flag database and optional binary prefix.
 * \param string NUL-terminated string text used to derive the flag name.
 * \param addr Address of the string.
 * \param size Size in bytes of the string.
 * \return Borrowed flag item on success, or NULL on allocation failure.
 */
RZ_IPI RZ_BORROW RzFlagItem *rz_core_bin_set_string_flag(RZ_NONNULL RzCore *core, RZ_NONNULL const char *string, ut64 addr, ut32 size) {
	rz_return_val_if_fail(core && string, NULL);
	char *f_name = rz_str_dup(string);
	if (!f_name) {
		return NULL;
	}
	rz_name_filter(f_name, size <= INT_MAX ? (int)size : 0, true);
	bool has_prefix = core->bin && RZ_STR_ISNOTEMPTY(core->bin->prefix);
	char *str;
	if (has_meaningful_flag_chars(f_name)) {
		str = has_prefix
			? rz_str_newf("%s.str.%s", core->bin->prefix, f_name)
			: rz_str_newf("str.%s", f_name);
	} else {
		str = has_prefix
			? rz_str_newf("%s.str.%08" PFMT64x, core->bin->prefix, addr)
			: rz_str_newf("str.%08" PFMT64x, addr);
	}
	free(f_name);
	if (!str) {
		return NULL;
	}
	rz_name_filter(str, 0, true);
	const RzSpace *cur = rz_flag_space_cur(core->flags);
	bool pushed = !cur || strcmp(cur->name, RZ_FLAGS_FS_STRINGS) != 0;
	if (pushed) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_STRINGS);
	}
	RzFlagItem *fi = rz_flag_set_next(core->flags, str, addr, size);
	if (pushed) {
		rz_flag_space_pop(core->flags);
	}
	free(str);
	return fi;
}

/**
 * \brief Register string metadata and unique `str.*` flags for strings in \p binfile.
 *
 * Sectionless `RZ_BIN_TYPE_CORE` plugins without a dedicated `strings` callback skip
 * automatic flagging when `str.search.mode` is `auto` (use `str.search.mode=raw` or `iz`).
 *
 * \param r Core instance owning the analysis database and flag space.
 * \param binfile Loaded binary file whose filtered strings are applied.
 * \return true on success (or break interruption), false if object or string list is missing.
 */
RZ_API bool rz_core_bin_apply_strings(RzCore *r, RzBinFile *binfile) {
	rz_return_val_if_fail(r && binfile, false);
	RzBinObject *o = binfile->o;
	if (!o) {
		return false;
	}
	RzBinPlugin *plugin = rz_bin_file_cur_plugin(binfile);
	if (r->bin->str_search_cfg.mode == RZ_BIN_STRING_SEARCH_MODE_AUTO &&
		rz_pvector_empty(o->sections) &&
		plugin && !plugin->strings &&
		plugin->file_type && plugin->file_type(binfile) == RZ_BIN_TYPE_CORE) {
		return true;
	}
	const RzPVector /*<RzBinString *>*/ *l = core_bin_strings(r, binfile);
	if (!l) {
		return false;
	}
	int va = (binfile->o && binfile->o->info && binfile->o->info->has_va) ? VA_TRUE : VA_FALSE;
	rz_flag_space_push(r->flags, RZ_FLAGS_FS_STRINGS);
	rz_interrupt_break_push(r->intr, NULL, NULL);
	void **iter;
	RzBinString *string;
	rz_pvector_foreach (l, iter) {
		string = *iter;
		if (is_invalid_address_va(va, string->vaddr, string->paddr)) {
			continue;
		}
		ut64 vaddr = rva(o, string->paddr, string->vaddr, va);
		if (!rz_bin_string_filter(r->bin, string->string, vaddr)) {
			continue;
		}
		if (rz_interrupt_is_breaked(r->intr)) {
			break;
		}
		rz_meta_set_with_subtype(r->analysis, RZ_META_TYPE_STRING, string->type,
			vaddr, string->size, string->string);
		(void)rz_core_bin_set_string_flag(r, string->string, vaddr, string->size);
	}
	rz_flag_space_pop(r->flags);
	rz_interrupt_break_pop(r->intr);
	return true;
}

static void sdb_concat_by_path(Sdb *s, const char *path) {
	Sdb *db = sdb_new(0, path, 0);
	sdb_merge(s, db);
	sdb_close(db);
	sdb_free(db);
}

RZ_API bool rz_core_bin_apply_config(RzCore *r, RzBinFile *binfile) {
	rz_return_val_if_fail(r && binfile, false);
	RzBinObject *obj = binfile->o;
	if (!obj) {
		return false;
	}
	RzBinInfo *info = obj->info;
	if (!info) {
		return false;
	}
	rz_config_set(r->config, "file.type", rz_str_get(info->rclass));
	rz_config_set(r->config, "bin.lang", rz_str_get(info->lang));
	if (info->rclass && !strcmp(info->rclass, "pe")) {
		rz_config_set(r->config, "analysis.cpp.abi", "msvc");
	} else {
		rz_config_set(r->config, "analysis.cpp.abi", "itanium");
	}
	if (RZ_STR_ISNOTEMPTY(info->os)) {
		rz_config_set(r->config, "asm.os", info->os);
	}
	if (RZ_STR_ISNOTEMPTY(info->arch)) {
		// update the arch & bits only if really set.
		rz_config_set(r->config, "asm.arch", info->arch);
		rz_config_set_i(r->config, "asm.bits", info->bits);
	}
	if (RZ_STR_ISNOTEMPTY(info->cpu)) {
		// update the CPU only if really set.
		rz_config_set(r->config, "asm.cpu", info->cpu);
	}
	if (RZ_STR_ISNOTEMPTY(info->features)) {
		// update the CPU features only if really set.
		rz_config_set(r->config, "asm.features", info->features);
	}
	if (RZ_STR_ISNOTEMPTY(info->arch)) {
		// update the endianness only if the arch value is set.
		ut32 endianness = info->big_endian ? RZ_SYS_ENDIAN_BIG : RZ_SYS_ENDIAN_LITTLE;
		if (rz_asm_support_endianness(r->rasm, endianness)) {
			// change only if the current arch supports it.
			rz_config_set_b(r->config, "cfg.bigendian", info->big_endian);
		}
	}
	rz_config_set_b(r->config, "asm.debuginfo", (RZ_BIN_DBG_STRIPPED & info->dbg_info) ? false : true);

	rz_core_analysis_type_init(r);
	rz_core_analysis_cc_init(r);
	if (info->default_cc && rz_analysis_cc_exist(r->analysis, info->default_cc)) {
		rz_config_set(r->config, "analysis.cc", info->default_cc);
	}

	char *types_dir = rz_path_system(r->sys_path, RZ_SDB_TYPES);
	if (!types_dir) {
		return false;
	}
	char *spath = rz_file_path_join(types_dir, "spec.sdb");
	free(types_dir);
	if (spath && rz_file_exists(spath)) {
		Sdb *sdb_fmts = rz_analysis_get_sdb_formats(r->analysis);
		sdb_concat_by_path(sdb_fmts, spath);
	}
	free(spath);
	return true;
}

RZ_API bool rz_core_bin_apply_main(RzCore *r, RzBinFile *binfile, bool va) {
	rz_return_val_if_fail(r && binfile, false);
	RzBinObject *o = binfile->o;
	if (!o) {
		return false;
	}
	const RzBinAddr *binmain = rz_bin_object_get_special_symbol(o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	if (!binmain) {
		return false;
	}
	ut64 addr = va ? rz_bin_object_addr_with_base(o, binmain->vaddr) : binmain->paddr;
	rz_flag_space_push(r->flags, RZ_FLAGS_FS_SYMBOLS);
	rz_flag_set(r->flags, "main", addr, r->blocksize);
	rz_flag_space_pop(r->flags);
	return true;
}

static inline RzBinDWARF *load_dwarf(RzCore *core, RzBinFile *binfile) {
	RzBinDWARF *dw = rz_bin_dwarf_from_file(binfile);

	const char *dwo_path = rz_config_get(core->config, "bin.dbginfo.dwo_path");
	if (RZ_STR_ISNOTEMPTY(dwo_path)) {
		RzBinDWARF *dwo = rz_bin_dwarf_from_path(dwo_path, dw);
		if (dwo) {
			return dwo;
		}
	}

	if (rz_bin_file_rclass_is(binfile, "mach0")) {
		RzBinDWARF *dsym_dw = rz_bin_dwarf_load_dsym(binfile);
		if (dsym_dw) {
			dsym_dw->parent = dw;
			return dsym_dw;
		}
	}

	const char *debug_file_directory = rz_config_get(
		core->config, "bin.dbginfo.debug_file_directory");
	if (RZ_STR_ISNOTEMPTY(debug_file_directory)) {
		RzList *debug_file_directorys =
			rz_str_split_duplist(debug_file_directory, ";", true);
		if (debug_file_directorys) {
			RzBinDWARF *sep_dw =
				rz_bin_dwarf_search_debug_file_directory(binfile, debug_file_directorys);
			rz_list_free(debug_file_directorys);
			if (sep_dw) {
				sep_dw->parent = dw;
				return sep_dw;
			}
		}
	}

	if (rz_config_get_b(core->config, "bin.dbginfo.debuginfod")) {
		char *debuginfod_urls = (char *)rz_config_get(core->config, "bin.dbginfo.debuginfod_urls");
		if (RZ_STR_ISNOTEMPTY(debuginfod_urls)) {
			debuginfod_urls = rz_str_dup(debuginfod_urls);
		} else {
			debuginfod_urls = rz_sys_getenv("DEBUGINFOD_URLS");
		}
		RzList *urls = RZ_STR_ISNOTEMPTY(debuginfod_urls) ? rz_str_split_duplist(debuginfod_urls, " ", true) : NULL;
		free(debuginfod_urls);
		if (urls) {
			RzBinDWARF *sep_dw = rz_bin_dwarf_from_debuginfod(binfile, urls);
			rz_list_free(urls);
			if (sep_dw) {
				sep_dw->parent = dw;
				return sep_dw;
			}
		}
	}
	return dw;
}

RZ_API bool rz_core_bin_apply_dwarf(RzCore *core, RzBinFile *binfile) {
	rz_return_val_if_fail(core && binfile, false);
	if (!rz_config_get_i(core->config, "bin.dbginfo") || !binfile->o) {
		return false;
	}

	RzBinDWARF *dw = load_dwarf(core, binfile);
	if (!dw) {
		return false;
	}

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzAnalysisDebugInfo *debug_info = rz_analysis_get_debug_info(core->analysis);
	rz_type_db_purge(typedb);
	char *types_dir = rz_path_system(core->sys_path, RZ_SDB_TYPES);
	if (!types_dir) {
		return false;
	}
	rz_type_db_reload(typedb, types_dir);
	free(types_dir);

	rz_analysis_debug_info_free(debug_info);
	debug_info = rz_analysis_debug_info_new();
	debug_info->dw = dw;
	rz_analysis_set_debug_info(core->analysis, debug_info);
	if (dw->info) {
		rz_analysis_dwarf_process_info(core->analysis, dw);
	}

	if ((rz_bin_dwarf_line(dw))) {
		// move all produced rows line info out (TODO: bin loading should do that)
		if (!binfile->o->lines) {
			binfile->o->lines = RZ_NEW0(RzBinSourceLineInfo);
			if (!binfile->o->lines) {
				return false;
			}
			rz_str_constpool_init(&binfile->o->lines->filename_pool);
		}
		rz_bin_source_line_info_merge(binfile->o->lines, (rz_bin_dwarf_line(dw))->lines);
	}
	return true;
}

/**
 * \brief Parse STABS debug information and apply its source line info
 *
 * STABS is the legacy debug format that predates DWARF and can still be found in
 * old binaries (and in objects produced by GCC <= 12 with -gstabs). Only the
 * source line information is consumed here; it is merged into the binary's line
 * info so that commands such as \p ix and source-aware disassembly work the same
 * way they do for DWARF.
 * Look up the virtual address of a named symbol in the binary's symbol table.
 * STABS global symbols carry no address of their own, so it is recovered here.
 */
static ut64 stabs_global_vaddr(RzBinFile *binfile, const char *name) {
	if (!binfile->o || !binfile->o->symbols) {
		return UT64_MAX;
	}
	void **it;
	rz_pvector_foreach (binfile->o->symbols, it) {
		RzBinSymbol *sym = *it;
		if (RZ_STR_EQ(sym->name, name)) {
			return sym->vaddr;
		}
	}
	return UT64_MAX;
}

/// Turn a single recovered STABS variable into an analysis global variable.
/// Returns true if a global variable was created.
static bool stabs_apply_global(RzCore *core, RzBinFile *binfile, const RzBinStabsSymbol *sym) {
	if (!sym->type) {
		return false;
	}
	ut64 addr;
	if (sym->kind == RZ_BIN_STABS_SYMBOL_STATIC) {
		addr = sym->value;
	} else if (sym->kind == RZ_BIN_STABS_SYMBOL_GLOBAL) {
		// a STABS global carries no address of its own, recover it from the symbol table
		addr = stabs_global_vaddr(binfile, sym->name);
		if (addr == UT64_MAX) {
			return false;
		}
	} else {
		return false;
	}
	return rz_analysis_var_global_create(core->analysis, sym->name, rz_type_clone(sym->type), addr);
}

/// Merge the source line information recovered from STABS into the bin object.
static bool stabs_apply_line_info(RzBinFile *binfile, RzBinStabs *stabs) {
	RzBinSourceLineInfo *li = rz_bin_stabs_source_line_info(stabs);
	if (!li) {
		return false;
	}
	bool applied = false;
	if (li->samples_count) {
		if (!binfile->o->lines) {
			binfile->o->lines = RZ_NEW0(RzBinSourceLineInfo);
			if (binfile->o->lines) {
				rz_str_constpool_init(&binfile->o->lines->filename_pool);
			}
		}
		if (binfile->o->lines) {
			rz_bin_source_line_info_merge(binfile->o->lines, li);
			applied = true;
		}
	}
	rz_bin_source_line_info_free(li);
	return applied;
}

/// Recover types, function signatures and global variables from STABS. The types
/// and the function prototypes are registered into the type database by the
/// extractor; only the global and static variables are applied here.
static bool stabs_apply_debug_info(RzCore *core, RzBinFile *binfile, RzBinStabs *stabs) {
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	if (!typedb) {
		return false;
	}
	RzBinStabsDebugInfo *di = rz_bin_stabs_debug_info(stabs, typedb);
	if (!di) {
		return false;
	}
	bool applied = false;
	void **it;
	rz_pvector_foreach (&di->symbols, it) {
		if (stabs_apply_global(core, binfile, *it)) {
			applied = true;
		}
	}
	rz_bin_stabs_debug_info_free(di);
	return applied;
}

/**
 * \brief Recover STABS debug information from a binary into the analysis
 *
 * Applies the source line information, registers the recovered types and
 * function prototypes into the type database and creates analysis global
 * variables for the recovered globals and statics.
 *
 * \param core The current core, whose analysis receives the recovered information
 * \param binfile The binary file to read the STABS sections from
 * \return true if any information was applied, false otherwise
 */
RZ_API bool rz_core_bin_apply_stabs(RzCore *core, RzBinFile *binfile) {
	rz_return_val_if_fail(core && core->analysis && binfile, false);
	if (!rz_config_get_bool(core->config, "bin.dbginfo") || !binfile->o) {
		return false;
	}
	RzBinStabs *stabs = rz_bin_stabs_parse(binfile);
	if (!stabs) {
		return false;
	}
	bool applied = stabs_apply_line_info(binfile, stabs);
	if (stabs_apply_debug_info(core, binfile, stabs)) {
		applied = true;
	}
	rz_bin_stabs_free(stabs);
	return applied;
}

static inline bool is_initfini(RzBinAddr *entry) {
	switch (entry->type) {
	case RZ_BIN_ENTRY_TYPE_INIT:
	case RZ_BIN_ENTRY_TYPE_FINI:
	case RZ_BIN_ENTRY_TYPE_PREINIT:
		return true;
	default:
		return false;
	}
}

RZ_API bool rz_core_bin_apply_entry(RzCore *core, RzBinFile *binfile, bool va) {
	rz_return_val_if_fail(core && binfile, false);
	RzBinObject *o = binfile->o;
	if (!o) {
		return false;
	}
	RzPVector *entries = o->entries;
	void **iter;
	RzBinAddr *entry = NULL;
	int i = 0, init_i = 0, fini_i = 0, preinit_i = 0;
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	rz_pvector_foreach (entries, iter) {
		entry = *iter;
		ut64 paddr = entry->paddr;
		ut64 hpaddr = UT64_MAX;
		ut64 hvaddr = UT64_MAX;
		if (entry->hpaddr) {
			hpaddr = entry->hpaddr;
			if (entry->hvaddr) {
				hvaddr = rva(o, hpaddr, entry->hvaddr, va);
			}
		}
		if (is_invalid_address_va(va, entry->vaddr, paddr)) {
			continue;
		}
		ut64 at = rva(o, paddr, entry->vaddr, va);
		const char *type = rz_bin_entry_type_string(entry->type);
		if (!type) {
			type = "unknown";
		}
		char str[RZ_FLAG_NAME_SIZE];
		if (entry->type == RZ_BIN_ENTRY_TYPE_INIT) {
			snprintf(str, RZ_FLAG_NAME_SIZE, "entry.init%i", init_i++);
		} else if (entry->type == RZ_BIN_ENTRY_TYPE_FINI) {
			snprintf(str, RZ_FLAG_NAME_SIZE, "entry.fini%i", fini_i++);
		} else if (entry->type == RZ_BIN_ENTRY_TYPE_PREINIT) {
			snprintf(str, RZ_FLAG_NAME_SIZE, "entry.preinit%i", preinit_i++);
		} else {
			snprintf(str, RZ_FLAG_NAME_SIZE, "entry%i", i++);
		}
		rz_flag_set(core->flags, str, at, 1);
		if (is_initfini(entry) && hvaddr != UT64_MAX) {
			rz_meta_set(core->analysis, RZ_META_TYPE_DATA, hvaddr, entry->bits / 8, NULL);
		}
	}
	rz_flag_space_pop(core->flags);
	if (entry) {
		ut64 at = rva(o, entry->paddr, entry->vaddr, va);
		rz_core_seek(core, at, false);
	}
	return true;
}

static RzIODesc *find_reusable_file(RzIO *io, RzCoreFile *cf, const char *uri, int perm) {
	rz_return_val_if_fail(io && uri, NULL);

	if (!cf) {
		// valid case, but then we can't reuse anything
		return NULL;
	}
	void **it;
	rz_pvector_foreach (&cf->extra_files, it) {
		RzIODesc *desc = *it;
		if (desc->perm == perm && !strcmp(desc->uri, uri)) {
			return desc;
		}
	}
	return NULL;
}

/// Create null-map for excessive vsize over psize
static bool io_create_mem_map(RzIO *io, RZ_NULLABLE RzCoreFile *cf, RzBinMap *map, ut64 at) {
	rz_return_val_if_fail(io && map && map->vsize > map->psize, false);
	bool reused = false;
	ut64 gap = map->vsize - map->psize;
	char *uri = rz_str_newf("null://%" PFMT64u, gap);
	RzIOMap *iomap = NULL;
	RzIODesc *desc = find_reusable_file(io, cf, uri, map->perm);
	if (desc) {
		iomap = rz_io_map_add_batch(io, desc->fd, desc->perm, 0LL, at, gap);
		reused = true;
	} else {
		desc = rz_io_open_at(io, uri, map->perm, 0664, at, &iomap);
	}
	free(uri);
	if (!desc) {
		return false;
	}
	// check if the mapping failed
	if (!iomap) {
		if (!reused) {
			rz_io_desc_close(desc);
		}
		return false;
	}
	if (cf) {
		if (!reused) {
			rz_pvector_push(&cf->extra_files, desc);
		}
		rz_pvector_push(&cf->maps, iomap);
	}
	// update the io map's name to refer to the bin map
	if (map->name) {
		free(iomap->name);
		iomap->name = rz_str_newf("mmap.%s", map->name);
	}
	if (!iomap->user) {
		iomap->user = rz_core_io_map_info_new(cf, map->perm);
	}
	return true;
}

static void add_map(RzCore *core, RZ_NULLABLE RzCoreFile *cf, RzBinFile *bf, RzBinMap *map, ut64 addr, int fd) {
	RzIODesc *io_desc = rz_io_desc_get(core->io, fd);
	if (!io_desc || UT64_ADD_OVFCHK(map->psize, map->paddr) ||
		UT64_ADD_OVFCHK(map->vsize, addr) || !map->vsize) {
		return;
	}

	ut64 size = map->vsize;
	// if there is some part of the map that needs to be zeroed by the loader
	// we add a null map that takes care of it
	if (map->vsize > map->psize) {
		if (!io_create_mem_map(core->io, cf, map, addr + map->psize)) {
			return;
		}
		size = map->psize;
	}

	// It's a valid case to have vsize > 0 and psize == 0, which just creates a map of zeroes.
	if (!size) {
		return;
	}

	const char *prefix = "fmap";

	// open and use a different fd for virtual files
	if (map->vfile_name) {
		char *uri = rz_str_newf("vfile://%" PFMT32u "/%s", bf->id, map->vfile_name);
		if (!uri) {
			return;
		}
		ut32 perm = io_desc->perm;
		RzIODesc *desc = find_reusable_file(core->io, cf, uri, perm);
		if (!desc) {
			desc = rz_io_open_nomap(core->io, uri, perm, 0664);
			if (!desc) {
				free(uri);
				return;
			} else if (cf && !rz_pvector_push(&cf->extra_files, desc)) {
				free(uri);
				return;
			}
		}
		free(uri);
		fd = desc->fd;
		prefix = "vmap";
	}

	// then we map the part of the section that comes from the physical (or virtual) file
	char *map_name = map->name ? rz_str_newf("%s.%s", prefix, map->name) : rz_str_newf("%s.%d", prefix, fd);
	if (!map_name) {
		return;
	}

	int perm = map->perm;
	// workaround to force exec bit in text section
	if (map->name && strstr(map->name, "text")) {
		perm |= RZ_PERM_X;
	}

	if (size) {
		RzIOMap *iomap = rz_io_map_add_batch(core->io, fd, perm, map->paddr, addr, size);
		if (!iomap) {
			free(map_name);
			return;
		}
		iomap->user = rz_core_io_map_info_new(cf, perm);
		free(iomap->name);
		iomap->name = map_name;
		if (cf) {
			rz_pvector_push(&cf->maps, iomap);
		}
	} else {
		free(map_name);
	}
	return;
}

RZ_API bool rz_core_bin_apply_maps(RzCore *core, RzBinFile *binfile, bool va) {
	rz_return_val_if_fail(core && binfile, false);
	RzIODesc *desc = rz_io_desc_get(core->io, binfile->fd);
	if (desc && rz_io_desc_is_dbg(desc)) {
		// In debug mode, mapping comes from the process, not the file
		return true;
	}
	RzBinObject *o = binfile->o;
	if (!o || rz_pvector_empty(o->maps)) {
		return false;
	}
	RzPVector *maps = o->maps;
	RzCoreFile *cf = rz_core_file_find_by_fd(core, binfile->fd);

	void **it;
	RzBinMap *map;
	rz_pvector_foreach (maps, it) {
		map = *it;
		int va_map = va ? VA_TRUE : VA_FALSE;
		if (va && !(map->perm & RZ_PERM_R)) {
			va_map = VA_NOREBASE;
		}
		ut64 addr = rva(o, map->paddr, map->vaddr, va_map);
		add_map(core, cf, binfile, map, addr, binfile->fd);
	}
	return true;
}

/**
 * \brief Write a section-specific permission string like srwx.
 * \param dst must be at least 5 bytes large
 */
static void section_perms_str(char *dst, int perms) {
	dst[0] = (perms & RZ_PERM_SHAR) ? 's' : '-';
	dst[1] = (perms & RZ_PERM_R) ? 'r' : '-';
	dst[2] = (perms & RZ_PERM_W) ? 'w' : '-';
	dst[3] = (perms & RZ_PERM_X) ? 'x' : '-';
	dst[4] = '\0';
}

RZ_API bool rz_core_bin_apply_sections(RzCore *core, RzBinFile *binfile, bool va) {
	rz_return_val_if_fail(core && binfile, false);
	RzBinObject *o = binfile->o;
	if (!o) {
		return false;
	}
	RzPVector *sections = o->sections;

	// make sure both flag spaces exist.
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SEGMENTS);
	rz_flag_space_set(core->flags, RZ_FLAGS_FS_SECTIONS);

	bool segments_only = true;
	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (sections, iter) {
		section = *iter;
		if (!section->is_segment) {
			segments_only = false;
			break;
		}
	}

	int section_index = 0;
	rz_pvector_foreach (sections, iter) {
		section = *iter;
		int va_sect = va ? VA_TRUE : VA_FALSE;
		if (va && !(section->perm & RZ_PERM_R)) {
			va_sect = VA_NOREBASE;
		}
		if (is_invalid_address_va2(va_sect, section->vaddr, section->paddr)) {
			continue;
		}
		ut64 addr = rva(o, section->paddr, section->vaddr, va_sect);

		rz_name_filter(section->name, strlen(section->name) + 1, false);

		char perms[5];
		section_perms_str(perms, section->perm);
		if (section->layout.type != RZ_META_TYPE_NONE) {
			for (size_t i = 0, off = 0; i < section->layout.count && off < RZ_BIN_MAX_HANDLED_LAYOUT_SIZE; ++i, off = section->layout.element_size * i) {
				rz_meta_set(core->analysis, section->layout.type, section->vaddr + off, section->layout.element_size, "");
			}
		}
		const char *type;
		if (section->is_segment) {
			type = "segment";
			rz_flag_space_set(core->flags, RZ_FLAGS_FS_SEGMENTS);
		} else {
			type = "section";
			rz_flag_space_set(core->flags, RZ_FLAGS_FS_SECTIONS);
		}
		char *str;
		if (core->bin->prefix) {
			str = rz_str_newf("%s.%s.%s", core->bin->prefix, type, section->name);
		} else {
			str = rz_str_newf("%s.%s", type, section->name);
		}
		ut64 size = core->io->va ? section->vsize : section->size;
		rz_flag_set(core->flags, str, addr, size);
		RZ_FREE(str);

		if (!section->is_segment || segments_only) {
			char *pfx = core->bin->prefix;
			str = rz_str_newf("[%02d] %s %s size %" PFMT64d " named %s%s%s",
				section_index++, perms, type, size,
				pfx ? pfx : "", pfx ? "." : "", section->name);
			rz_meta_set(core->analysis, RZ_META_TYPE_COMMENT, addr, 1, str);
			RZ_FREE(str);
		}
	}
	rz_flag_space_pop(core->flags);

	return true;
}

/*
 * Decide whether a meta item should be created for the given reloc addr
 * and figure out what size it should have.
 * \return whether to put a meta item for the given reloc addr
 */
static bool meta_for_reloc(RzCore *r, RzBinObject *binobj, RzBinReloc *reloc, bool is_target, ut64 addr, RZ_OUT ut64 *size) {
	rz_return_val_if_fail(binobj, false);
	RzBinInfo *info = binobj ? binobj->info : NULL;

	int cdsz;
	if (is_target) {
		// target meta uses the bit size, these are the manually created ones
		cdsz = info ? (info->bits / 8) : 0;
	} else {
		// source meta uses the actual size of the reloc
		cdsz = rz_bin_reloc_size(reloc) / 8;
	}
	if (cdsz <= 0) {
		return false;
	}

	// only set meta if it's not in an executable section
	RzIOMap *map = rz_io_map_get(r->io, addr);
	if (!map || map->perm & RZ_PERM_X) {
		return false;
	}

	*size = cdsz;
	return true;
}

static bool is_section_symbol(RzBinSymbol *s) {
	/* workaround for some bin plugs (e.g. ELF) */
	if (!s || *s->name) {
		return false;
	}
	return (s->type && !strcmp(s->type, RZ_BIN_TYPE_SECTION_STR));
}

static bool is_special_symbol(RzBinSymbol *s) {
	return s->type && !strcmp(s->type, RZ_BIN_TYPE_SPECIAL_SYM_STR);
}

static bool is_file_symbol(RzBinSymbol *s) {
	/* workaround for some bin plugs (e.g. ELF) */
	return (s && s->type && !strcmp(s->type, RZ_BIN_TYPE_FILE_STR));
}

static bool is_section_reloc(RzBinReloc *r) {
	return is_section_symbol(r->symbol);
}

static bool is_file_reloc(RzBinReloc *r) {
	return is_file_symbol(r->symbol);
}

static ut8 bin_reloc_size(RzBinReloc *reloc) {
#define CASE(T) \
	case RZ_BIN_RELOC_##T: return (T) / 8
	switch (reloc->type) {
		CASE(8);
		CASE(16);
		CASE(24);
		CASE(32);
		CASE(64);
	}
	return 0;
#undef CASE
}

static char *resolveModuleOrdinal(Sdb *sdb, const char *module, int ordinal) {
	Sdb *db = sdb;
	char tmpbuf[16];
	char *foo = sdb_get(db, rz_strf(tmpbuf, "%d", ordinal));
	return (foo && *foo) ? foo : NULL;
}

// name can be optionally used to explicitly set the used base name (for example for demangling), otherwise the import name will be used.
static char *construct_reloc_name(RZ_NONNULL RzBinReloc *reloc, RZ_NULLABLE const char *name, bool demangle) {
	RzStrBuf *buf = rz_strbuf_new("");

	// (optional) libname_
	if (reloc->import && reloc->import->libname) {
		rz_strbuf_appendf(buf, "%s_", reloc->import->libname);
	} else if (reloc->symbol && reloc->symbol->libname) {
		rz_strbuf_appendf(buf, "%s_", reloc->symbol->libname);
	}

	// actual name
	if (name) {
		rz_strbuf_append(buf, name);
	} else if (demangle && reloc->import && RZ_STR_ISNOTEMPTY(reloc->import->dname)) {
		rz_strbuf_append(buf, reloc->import->dname);
	} else if (reloc->import && RZ_STR_ISNOTEMPTY(reloc->import->name)) {
		rz_strbuf_append(buf, reloc->import->name);
	} else if (demangle && reloc->symbol && RZ_STR_ISNOTEMPTY(reloc->symbol->dname)) {
		rz_strbuf_appendf(buf, "%s", reloc->symbol->dname);
	} else if (reloc->symbol && RZ_STR_ISNOTEMPTY(reloc->symbol->name)) {
		rz_strbuf_appendf(buf, "%s", reloc->symbol->name);
	} else if (reloc->is_ifunc) {
		// addend is the function pointer for the resolving ifunc
		rz_strbuf_appendf(buf, "ifunc_%" PFMT64x, reloc->addend);
	} else {
		rz_strbuf_set(buf, "");
	}

	return rz_strbuf_drain(buf);
}

static void reloc_set_flag(RzCore *core, RzBinReloc *reloc, const char *prefix, ut64 flag_addr) {
	bool demangle = rz_config_get_b(core->config, "bin.demangle");
	char *reloc_name = construct_reloc_name(reloc, NULL, demangle);
	if (RZ_STR_ISEMPTY(reloc_name)) {
		free(reloc_name);
		return;
	}
	char *flag_prefix = NULL;
	char *flag_name = NULL;
	if (core->bin->prefix) {
		flag_prefix = rz_str_newf("%s.%s", core->bin->prefix, prefix);
	} else {
		flag_prefix = strdup(prefix);
	}
	flag_name = rz_str_newf("%s.%s", flag_prefix, reloc_name);
	rz_name_filter(flag_name, 0, true);
	RzFlagItem *existing = rz_flag_get(core->flags, flag_name);
	if (existing && existing->offset == flag_addr) {
		// Mostly important for target flags.
		// We don't want hundreds of reloc.target.<fcnname>.<xyz> flags at the same location
		goto beach;
	}
	RzFlagItem *fi = rz_flag_set_next(core->flags, flag_name, flag_addr, bin_reloc_size(reloc));
	if (fi) {
		RzBinFile *binfile = rz_bin_cur(core->bin);
		RzBinPlugin *plugin = rz_bin_file_cur_plugin(binfile);
		if (plugin && binfile && plugin->file_type &&
			(plugin->file_type(binfile) != RZ_BIN_TYPE_REL || strcmp(prefix, "reloc.target"))) {
			char *suffix = "";
			if (strcmp(flag_name, fi->name)) { // there is a suffix
				suffix = strrchr(fi->name, '.');
			}
			char *prefixed_reloc_name = rz_str_newf("%s.%s%s", flag_prefix, reloc_name, suffix);
			rz_flag_item_set_realname(core->flags, fi, prefixed_reloc_name);
			free(prefixed_reloc_name);
		} else {
			rz_flag_item_set_realname(core->flags, fi, reloc_name);
		}
	}

beach:
	free(reloc_name);
	free(flag_prefix);
	free(flag_name);
}

static void set_bin_relocs(RzCore *r, RzBinObject *o, RzBinReloc *reloc, bool va, Sdb **db, char **sdb_module) {
	bool is_pe = true;

	if (is_pe && reloc->import && reloc->import->name && reloc->import->libname && rz_str_startswith(reloc->import->name, "Ordinal_")) {
		char *module = reloc->import->libname;
		rz_str_case(module, false);

		// strip trailing ".dll"
		size_t module_len = strlen(module);
		if (module_len > 4 && !strcmp(module + module_len - 4, ".dll")) {
			module[module_len - 4] = '\0';
		}

		const char *import = reloc->import->name + strlen("Ordinal_");
		if (import) {
			char *filename = NULL;
			int ordinal = atoi(import);
			if (!*sdb_module || strcmp(module, *sdb_module)) {
				sdb_free(*db);
				*db = NULL;
				free(*sdb_module);
				*sdb_module = rz_str_dup(module);
				/* always lowercase */
				filename = rz_str_newf("%s.sdb", module);
				rz_str_case(filename, false);
				if (rz_file_exists(filename)) {
					*db = sdb_new(NULL, filename, 0);
				} else {
					free(filename);
					char *formats_dir = rz_path_system(r->sys_path, RZ_SDB_FORMAT);
					if (!formats_dir) {
						return;
					}
					filename = rz_str_newf(RZ_JOIN_3_PATHS("%s", "dll", "%s.sdb"), formats_dir, module);
					free(formats_dir);
					if (rz_file_exists(filename)) {
						*db = sdb_new(NULL, filename, 0);
					}
				}
			}
			if (*db) {
				// ordinal-1 because we enumerate starting at 0
				char *symname = resolveModuleOrdinal(*db, module, ordinal - 1); // uses sdb_get
				if (symname) {
					free(reloc->import->name);
					if (r->bin->prefix) {
						reloc->import->name = rz_str_newf("%s.%s", r->bin->prefix, symname);
						RZ_FREE(symname);
					} else {
						reloc->import->name = symname;
					}
				}
			}
			free(filename);
		}
		rz_analysis_hint_set_size(r->analysis, reloc->vaddr, 4);
		rz_meta_set(r->analysis, RZ_META_TYPE_DATA, reloc->vaddr, 4, NULL);
	}

	ut64 addr = rva(o, reloc->paddr, reloc->vaddr, va);
	reloc_set_flag(r, reloc, "reloc", addr);
	if (rz_bin_reloc_has_target(reloc)) {
		reloc_set_flag(r, reloc, "reloc.target", reloc->target_vaddr);
	}
}

RZ_API bool rz_core_bin_apply_relocs(RzCore *core, RzBinFile *binfile, bool va_bool) {
	rz_return_val_if_fail(core && binfile, false);
	RzBinObject *o = binfile->o;
	if (!o) {
		return false;
	}

	int va = VA_TRUE; // XXX relocs always vaddr?
	RzBinRelocStorage *relocs = rz_bin_object_patch_relocs(binfile, o);
	if (!relocs) {
		relocs = o->relocs;
		if (!relocs) {
			return false;
		}
	}

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_RELOCS);

	Sdb *db = NULL;
	char *sdb_module = NULL;
	for (size_t i = 0; i < relocs->relocs_count; i++) {
		RzBinReloc *reloc = relocs->relocs[i];
		if (is_invalid_address_va(va, reloc->vaddr, reloc->paddr)) {
			continue;
		}
		ut64 addr = rva(o, reloc->paddr, reloc->vaddr, va);
		if ((is_section_reloc(reloc) || is_file_reloc(reloc))) {
			/*
			 * Skip section reloc because they will have their own flag.
			 * Skip also file reloc because not useful for now.
			 */
			continue;
		}
		set_bin_relocs(core, o, reloc, va, &db, &sdb_module);
		ut64 meta_sz;
		if (meta_for_reloc(core, o, reloc, false, addr, &meta_sz)) {
			rz_meta_set(core->analysis, RZ_META_TYPE_DATA, addr, meta_sz, NULL);
		}
		if (va && rz_bin_reloc_has_target(reloc) && meta_for_reloc(core, o, reloc, true, reloc->target_vaddr, &meta_sz)) {
			rz_meta_set(core->analysis, RZ_META_TYPE_DATA, reloc->target_vaddr, meta_sz, NULL);
		}
	}
	RZ_FREE(sdb_module);
	sdb_free(db);
	rz_flag_space_pop(core->flags);

	return relocs != NULL;
}

RZ_API bool rz_core_bin_apply_imports(RzCore *core, RzBinFile *binfile, bool va) {
	rz_return_val_if_fail(core && binfile, false);
	RzBinObject *o = binfile->o;
	RzBinInfo *info = o ? o->info : NULL;
	if (!info) {
		return false;
	}
	int cdsz = info->bits / 8;
	if (cdsz <= 0) {
		return false;
	}
	void **iter;
	RzBinImport *import;
	RzPVector *imports = o->imports;
	rz_pvector_foreach (imports, iter) {
		import = *iter;
		if (!import->libname || !strstr(import->libname, ".dll")) {
			continue;
		}
		RzBinSymbol *sym = rz_bin_object_get_symbol_of_import(o, import);
		if (!sym) {
			continue;
		}
		if (is_invalid_address_va(va, sym->vaddr, sym->paddr)) {
			continue;
		}
		ut64 addr = rva(o, sym->paddr, sym->vaddr, va ? VA_TRUE : VA_FALSE);
		rz_meta_set(core->analysis, RZ_META_TYPE_DATA, addr, cdsz, NULL);
	}
	return true;
}

static const char *get_prefix_for_sym(const RzBinSymbol *sym) {
	if (!sym) {
		return "sym";
	}
	// workaround for ELF
	if (sym->type) {
		if (!strcmp(sym->type, RZ_BIN_TYPE_NOTYPE_STR)) {
			return sym->is_imported ? "loc.imp" : "loc";
		}
		if (!strcmp(sym->type, RZ_BIN_TYPE_OBJECT_STR)) {
			return sym->is_imported ? "obj.imp" : "obj";
		}
	}
	return sym->is_imported ? "sym.imp" : "sym";
}

static char *construct_symbol_flagname(const RzBinSymbol *sym, const char *name) {
	const char *prefix = get_prefix_for_sym(sym);
	const char *lib = sym->libname ? sym->libname : "";
	const char *separator = sym->libname ? "_" : "";

	if (!name) {
		return NULL;
	}

	char *flagname = rz_str_newf("%s.%s%s%s", prefix, lib, separator, name);
	if (!flagname) {
		return NULL;
	}
	rz_name_filter(flagname, -1, true);
	return flagname;
}

/**
 * \brief      Initialize a RzBinSymNames from a RzBinSymbol
 *
 * \param[in]  names     The structure to initialize
 * \param[in]  symbol    The symbol to use to initialize the RzBinSymNames
 * \param[in]  demangle  When true, returns the demangled name instead of the original symbol.
 */
RZ_API void rz_core_sym_name_init(RZ_NONNULL RZ_OUT RzBinSymNames *names, RZ_NONNULL RzBinSymbol *symbol, bool demangle) {
	rz_return_if_fail(names && symbol && symbol->name);
	memset(names, 0, sizeof(RzBinSymNames));

	const char *name = demangle && symbol->dname ? symbol->dname : symbol->name;
	names->name = rz_str_newf("%s%s", symbol->is_imported ? "imp." : "", name);
	names->libname = rz_str_dup(symbol->libname);
	names->nameflag = construct_symbol_flagname(symbol, symbol->name);
	if (RZ_STR_ISNOTEMPTY(symbol->classname)) {
		names->classname = rz_str_dup(symbol->classname);
		names->classflag = rz_str_newf("sym.%s.%s", names->classname, names->name);
		rz_name_filter(names->classflag, -1, true);
		names->methname = rz_str_newf("%s::%s", names->classname, name);
		names->methflag = rz_str_newf("sym.%s.%s", names->classname, name);
		rz_name_filter(names->methflag, -1, true);
	}
	names->demname = symbol->dname ? rz_str_newf("%s%s", symbol->is_imported ? "imp." : "", symbol->dname) : NULL;
	names->demflag = construct_symbol_flagname(symbol, symbol->dname);

	RzStrEscOptions opt = {
		.show_asciidot = false,
		.esc_bslash = true,
		.esc_double_quotes = false,
		.dot_nl = false,
		.keep_printable = true,
	};
	names->symbolname = rz_str_escape_utf8(demangle && names->demname ? names->demname : names->name, &opt);
}

/**
 * \brief      Frees and reinitializes all the members of RzBinSymNames
 *
 * \param      names  The RzBinSymNames to be finalized.
 */
RZ_API void rz_core_sym_name_fini(RZ_NULLABLE RzBinSymNames *names) {
	if (!names) {
		return;
	}
	RZ_FREE(names->name);
	RZ_FREE(names->symbolname);
	RZ_FREE(names->libname);
	RZ_FREE(names->nameflag);
	RZ_FREE(names->demname);
	RZ_FREE(names->demflag);
	RZ_FREE(names->classname);
	RZ_FREE(names->classflag);
	RZ_FREE(names->methname);
	RZ_FREE(names->methflag);
}

// ARM/AArch64 ELF mapping symbols mark the instruction set of a region of
// bytes within a section. They are named "$<kind>" optionally followed by
// ".<anything>" (e.g. "$t", "$t.0", "$d.realdata"), have type STT_NOTYPE and
// binding STB_LOCAL. See the ARM ELF ABI (aaelf32/aaelf64, "Mapping symbols"):
// $a = Arm code, $t = Thumb code, $x = AArch64 code, $d = data. Returns the
// kind character ('a', 't', 'x', 'd', ...) or 0 if name is not a mapping symbol.
static char arm_mapping_symbol_kind(const char *name) {
	if (name && name[0] == '$' && name[1] && (name[2] == '\0' || name[2] == '.')) {
		return name[1];
	}
	return 0;
}

static void handle_arm_special_symbol(RzCore *core, RzBinObject *o, RzBinSymbol *symbol, int va) {
	ut64 addr = rva(o, symbol->paddr, symbol->vaddr, va);
	switch (arm_mapping_symbol_kind(symbol->name)) {
	case 'a': // start of a region of ARM code
		rz_analysis_hint_set_bits(core->analysis, addr, 32);
		break;
	case 'x': // start of a region of AArch64 code
		rz_analysis_hint_set_bits(core->analysis, addr, 64);
		break;
	case 't': // start of a region of Thumb code
		rz_analysis_hint_set_bits(core->analysis, addr, 16);
		break;
	case 'd': // start of a region of data
		// TODO: we could add data meta type at addr, but sometimes $d
		// is in the middle of the code and it would make the code less
		// readable.
		break;
	default:
		if (core->bin->verbose) {
			RZ_LOG_WARN("Special symbol %s not handled\n", symbol->name);
		}
		break;
	}
}

static void handle_arm_hint(RzCore *core, RzBinObject *o, ut64 paddr, ut64 vaddr, int bits, int va) {
	RzBinInfo *info = o->info;
	if (!info) {
		return;
	}
	if (info->bits > 32) { // we look at 16 or 32 bit only
		return;
	}

	int force_bits = 0;
	ut64 addr = rva(o, paddr, vaddr, va);
	if (paddr & 1 || bits == 16) {
		force_bits = 16;
	} else if (info->bits == 16 && bits == 32) {
		force_bits = 32;
	} else if (!(paddr & 1) && bits == 32) {
		force_bits = 32;
	}
	if (force_bits) {
		rz_analysis_hint_set_bits(core->analysis, addr, force_bits);
	}
}

static void handle_arm_symbol(RzCore *core, RzBinObject *o, RzBinSymbol *symbol, int va) {
	handle_arm_hint(core, o, symbol->paddr, symbol->vaddr, symbol->bits, va);
}

static void handle_arm_entry(RzCore *core, RzBinObject *o, RzBinAddr *entry, int va) {
	handle_arm_hint(core, o, entry->paddr, entry->vaddr, entry->bits, va);
}

static void select_flag_space(RzCore *core, RzBinSymbol *symbol) {
	if (symbol->is_imported) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_IMPORTS);
	} else if (symbol->type && !strcmp(symbol->type, RZ_BIN_TYPE_SECTION_STR)) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS_SECTIONS);
	} else {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
	}
}

// True if the binary carries ARM/AArch64 mapping symbols ($a/$t/$d/$x).
static bool has_arm_mapping_symbols(RzPVector /*<RzBinSymbol *>*/ *symbols) {
	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *symbol = *it;
		if (symbol->name && is_special_symbol(symbol)) {
			return true;
		}
	}
	return false;
}

RZ_API bool rz_core_bin_apply_symbols(RzCore *core, RzBinFile *binfile, bool va) {
	rz_return_val_if_fail(core && binfile, false);
	RzBinObject *o = binfile->o;
	if (!o || !o->info) {
		return false;
	}
	RzBinInfo *info = o->info;
	bool demangle = rz_config_get_b(core->config, "bin.demangle");
	bool is_arm = info && info->arch && !strncmp(info->arch, "arm", 3);

	RzSpaces *meta_spaces = rz_analysis_get_meta_spaces(core->analysis);
	rz_spaces_push(meta_spaces, "bin");
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	RzPVector *symbols = obj ? (RzPVector *)rz_bin_object_get_symbols(obj) : NULL;
	void **iter;
	void **it;
	RzBinSymbol *symbol;

	// Mapping symbols authoritatively describe the instruction set of each code
	// region, so when present the address-parity heuristic in handle_arm_symbol()
	// must be disabled: such binaries place Thumb functions at even addresses,
	// where the heuristic would wrongly force ARM mode (see issue #4357).
	bool arm_mapping_symbols = is_arm && has_arm_mapping_symbols(symbols);

	rz_pvector_foreach (symbols, it) {
		symbol = *it;
		if (!symbol->name) {
			continue;
		}
		if (is_invalid_address_va(va, symbol->vaddr, symbol->paddr)) {
			continue;
		}
		ut64 addr = rva(o, symbol->paddr, symbol->vaddr, va);
		RzBinSymNames sn = { 0 };
		rz_core_sym_name_init(&sn, symbol, demangle);

		if (is_section_symbol(symbol) || is_file_symbol(symbol)) {
			/*
			 * Skip section symbols because they will have their own flag.
			 * Skip also file symbols because not useful for now.
			 */
		} else if (is_special_symbol(symbol)) {
			// ARM/AArch64 mapping symbols ($a/$t/$d/$x) are applied in a
			// dedicated pass after regular symbols (see below) so they take
			// precedence over the address-based ARM/Thumb heuristic that is
			// applied to FUNC symbols by handle_arm_symbol().
		} else {
			// TODO: provide separate API in RzBinPlugin to let plugins handle analysis hints/metadata
			// Address-parity heuristic only when no mapping symbols (see above).
			if (is_arm && !arm_mapping_symbols) {
				handle_arm_symbol(core, o, symbol, va);
			}
			select_flag_space(core, symbol);
			/* If that's a Classed symbol (method or so) */
			if (sn.classname) {
				RzFlagItem *fi = rz_flag_get(core->flags, sn.methflag);
				if (core->bin->prefix) {
					char *prname = rz_str_newf("%s.%s", core->bin->prefix, sn.methflag);
					rz_name_filter(sn.methflag, -1, true);
					free(sn.methflag);
					sn.methflag = prname;
				}
				if (fi) {
					rz_flag_item_set_realname(core->flags, fi, sn.methname);
					if (fi->offset == addr) {
						rz_flag_unset(core->flags, fi);
					}
				} else {
					fi = rz_flag_set(core->flags, sn.methflag, addr, symbol->size);
					char *comment = (fi && fi->comment) ? rz_str_dup(fi->comment) : NULL;
					if (comment) {
						rz_flag_item_set_comment(fi, comment);
						RZ_FREE(comment);
					}
				}
			} else {
				const char *n = sn.demname ? sn.demname : symbol->name;
				const char *fn = sn.demflag ? sn.demflag : sn.nameflag;
				char *fnp = (core->bin->prefix) ? rz_str_newf("%s.%s", core->bin->prefix, fn) : rz_str_dup(fn ? fn : "");

				RzFlagItem *fi = rz_flag_get(core->flags, fnp);
				if (fi) {
					RZ_FREE(fnp);
					if (fi->offset == addr) {
						// we have a duplicate flag which points
						// at the same address and same name.
						rz_core_sym_name_fini(&sn);
						continue;
					}
					if (core->bin->prefix) {
						fnp = rz_str_newf("%s.%s_0x%" PFMT64x, core->bin->prefix, fn, symbol->vaddr);
					} else {
						fnp = rz_str_newf("%s_0x%" PFMT64x, fn, symbol->vaddr);
					}
				}

				fi = rz_flag_set(core->flags, fnp, addr, symbol->size);
				if (fi) {
					rz_flag_item_set_realname(core->flags, fi, n);
					fi->demangled = (bool)(size_t)sn.demname;
				} else if (fn) {
					RZ_LOG_WARN("core: cannot set flag with name '%s'\n", fnp);
				}
				free(fnp);
			}
			if (sn.demname) {
				ut64 size = symbol->size ? symbol->size : 1;
				rz_meta_set(core->analysis, RZ_META_TYPE_COMMENT, addr, size, sn.demname);
			}
			rz_flag_space_pop(core->flags);
		}
		rz_core_sym_name_fini(&sn);
	}

	// handle thumb and arm for entry point since they are not present in symbols
	if (is_arm) {
		RzBinAddr *entry;
		rz_pvector_foreach (o->entries, iter) {
			entry = *iter;
			handle_arm_entry(core, o, entry, va);
		}
	}

	// Apply ARM/AArch64 mapping symbols ($a/$t/$d/$x) last. Per the ARM ELF
	// ABI they are the authoritative markers of the instruction set for a
	// region of bytes, so they must override the even/odd-address heuristic
	// used above for FUNC symbols and entry points (e.g. a Thumb `main` at the
	// even address tagged with `$t`, see issue #4665).
	if (is_arm) {
		rz_pvector_foreach (symbols, it) {
			symbol = *it;
			if (!symbol->name) {
				continue;
			}
			if (is_invalid_address_va(va, symbol->vaddr, symbol->paddr)) {
				continue;
			}
			if (is_special_symbol(symbol)) {
				handle_arm_special_symbol(core, o, symbol, va);
			}
		}
	}

	rz_spaces_pop(meta_spaces);
	rz_flag_space_pop(core->flags);
	return true;
}

RZ_API bool rz_core_bin_apply_classes(RzCore *core, RzBinFile *binfile) {
	rz_return_val_if_fail(core && binfile, false);
	RzBinObject *o = binfile->o;
	RzPVector *cs = o ? o->classes : NULL;
	if (!cs) {
		return false;
	}
	if (!rz_config_get_b(core->config, "bin.classes")) {
		return false;
	}

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_CLASSES);

	void **iter;
	RzBinClass *c;
	rz_pvector_foreach (cs, iter) {
		c = *iter;
		if (!c || !c->name || !c->name[0]) {
			continue;
		}

		// set class flag
		char *classname = rz_str_newf("class.%s", c->name);
		if (!classname) {
			break;
		}
		rz_name_filter(classname, 0, true);
		rz_flag_set(core->flags, classname, c->addr, 1);
		free(classname);

		// set method flags
		RzBinSymbol *sym;
		RzListIter *iter2;
		rz_list_foreach (c->methods, iter2, sym) {
			char *fn = rz_core_bin_method_build_flag_name(c, sym);
			if (fn) {
				rz_flag_set(core->flags, fn, sym->vaddr, 1);
				free(fn);
			}
		}
	}
	rz_flag_space_pop(core->flags);
	return true;
}

RZ_API bool rz_core_bin_apply_resources(RzCore *core, RzBinFile *binfile) {
	rz_return_val_if_fail(core && binfile, false);
	RzBinObject *o = binfile->o;
	RzBinInfo *info = o ? o->info : NULL;
	if (!info || !info->rclass) {
		return false;
	}
	if (strncmp("pe", info->rclass, 2)) {
		// only pe will be applied for now
		return true;
	}
	Sdb *sdb = NULL;
	int index = 0;
	const char *pe_path = "bin/cur/info/pe_resource";
	if (!(sdb = sdb_ns_path(core->sdb, pe_path, 0))) {
		return false;
	}
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_RESOURCES);
	while (true) {
		char key[64];
		char *timestr = sdb_get(sdb, rz_strf(key, "resource.%d.timestr", index));
		if (!timestr) {
			break;
		}
		ut64 vaddr = sdb_num_get(sdb, rz_strf(key, "resource.%d.vaddr", index));
		int size = (int)sdb_num_get(sdb, rz_strf(key, "resource.%d.size", index));
		rz_flag_set(core->flags, rz_strf(key, "resource.%d", index), vaddr, size);
		free(timestr);
		index++;
	}
	rz_flag_space_pop(core->flags);
	return true;
}

/**
 * \brief Create a hashtable of digests
 *
 * Digest names are supplied as a list of `char *` strings.
 * Returns the hashtable with keys of digest names and values of
 * strings containing requested digests.
 * */
RZ_API RZ_OWN HtSS *rz_core_bin_create_digests(RzCore *core, ut64 paddr, ut64 size, RzList /*<char *>*/ *digests) {
	rz_return_val_if_fail(size && digests, NULL);
	HtSS *r = ht_ss_new(HT_STR_DUP, HT_STR_OWN);
	if (!r) {
		return NULL;
	}
	RzListIter *it;
	char *digest;
	rz_list_foreach (digests, it, digest) {
		ut8 *data = malloc(size);
		if (!data) {
			ht_ss_free(r);
			return NULL;
		}
		rz_io_pread_at(core->io, paddr, data, size);
		char *chkstr = rz_hash_cfg_calculate_small_block_string(core->hash, digest, data, size, NULL, false);
		if (!chkstr) {
			continue;
		}
		ht_ss_insert(r, digest, chkstr);
		free(data);
	}

	return r;
}

/**
 * \brief Set \p binfile as current binfile
 * \param core The RzCore instance
 * \param binfile RzBinFile, it will find by current fd if NULL
 * \return Success?
 */
RZ_API bool rz_core_bin_set_cur(RZ_NONNULL RzCore *core, RZ_NULLABLE RzBinFile *binfile) {
	rz_return_val_if_fail(core && core->bin, false);
	if (!binfile) {
		// Find first available binfile
		ut32 fd = rz_core_file_cur_fd(core);
		binfile = fd != (ut32)-1
			? rz_bin_file_find_by_fd(core->bin, fd)
			: NULL;
		if (!binfile) {
			return false;
		}
	}
	rz_bin_file_set_obj(binfile, binfile->o);
	rz_bin_set_cur_binfile(core->bin, binfile);
	return true;
}

/**
 * Strings for the given file, respecting settings like bin.strings
 */
static RZ_NULLABLE RZ_BORROW const RzPVector /*<RzBinString *>*/ *core_bin_strings(RzCore *r, RzBinFile *file) {
	rz_return_val_if_fail(r && file, false);
	RzBinPlugin *plugin = rz_bin_file_cur_plugin(file);
	if (!plugin || !rz_config_get_i(r->config, "bin.strings")) {
		return NULL;
	}
	if (plugin->name && !strcmp(plugin->name, "any")) {
		return NULL;
	}

	if (!r->bin) {
		return NULL;
	}
	RzBinObject *o = rz_bin_cur_object(r->bin);
	return o ? rz_bin_object_get_strings(o) : NULL;
}

/**
 * \brief Get TimeDateStamp string from bf->sdb with key "info.image_file_header.TimeDateStamp_string"
 */
RZ_API RZ_BORROW const char *rz_core_bin_get_compile_time(RZ_NONNULL RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->sdb, NULL);
	Sdb *binFileSdb = bf->sdb;
	Sdb *info_ns = sdb_ns(binFileSdb, "info", false);
	const char *timeDateStamp_string = sdb_const_get(info_ns,
		"image_file_header.TimeDateStamp_string");
	return timeDateStamp_string;
}

static bool is_executable(RzBinObject *obj) {
	void **it;
	RzBinSection *sec;
	rz_return_val_if_fail(obj, false);
	if (obj->info && obj->info->arch) {
		return true;
	}
	rz_pvector_foreach (obj->sections, it) {
		sec = *it;
		if (sec->perm & RZ_PERM_X) {
			return true;
		}
	}
	return false;
}

static bool bin_dwarf(RzCore *core, RzBinFile *binfile, RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && binfile, false);
	if (!rz_config_get_i(core->config, "bin.dbginfo") || !binfile->o) {
		return false;
	}
	RzAnalysisDebugInfo *debug_info = NULL;
	if (core->analysis) {
		debug_info = rz_analysis_get_debug_info(core->analysis);
	}
	RzBinDWARF *dw = debug_info && debug_info->dw
		? debug_info->dw
		: load_dwarf(core, binfile);
	if (!dw) {
		return false;
	}
	if (state->mode == RZ_OUTPUT_MODE_STANDARD) {
		RzStrBuf sb = { 0 };
		rz_strbuf_init(&sb);
		rz_bin_dwarf_dump(dw, &sb);
		rz_cons_strcat(core->cons, rz_strbuf_get(&sb));
		rz_strbuf_fini(&sb);
	}
	RzBinDwarfLine *line = rz_bin_dwarf_line(dw);
	if (line && line->lines) {
		rz_core_bin_print_source_line_info(core, line->lines, state);
	}
	if (dw != debug_info->dw) {
		rz_bin_dwarf_free(dw);
	}
	return true;
}

RZ_API void rz_core_bin_print_source_line_sample(RzCore *core, const RzBinSourceLineSample *s, RzCmdStateOutput *state) {
	rz_return_if_fail(core && s && state);
	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		bool chopPath = !rz_config_get_i(core->config, "dir.dwarf.abspath");
		char *file = s->file ? rz_str_escape_utf8_for_json(s->file, -1) : NULL;
		if (chopPath && file) {
			const char *slash = rz_str_lchr(file, '/');
			if (slash) {
				memmove(file, slash + 1, strlen(slash));
			}
		}
		pj_o(state->d.pj);
		if (file) {
			pj_ks(state->d.pj, "file", file);
		}
		pj_kn(state->d.pj, "line", (ut64)s->line);
		if (s->column) {
			pj_kn(state->d.pj, "column", (ut64)s->column);
		}
		pj_kn(state->d.pj, "addr", s->address);
		pj_end(state->d.pj);
		free(file);
	} else {
		rz_cons_printf(core->cons, "0x%08" PFMT64x "\t", s->address);
		if (s->file) {
			char *file = str_escape_utf8_copy(s->file);
			rz_cons_print(core->cons, file);
			free(file);
		} else {
			rz_cons_print(core->cons, "-");
		}
		rz_cons_printf(core->cons, "\t%" PFMT32u "\t", s->line);
		rz_cons_printf(core->cons, "%" PFMT32u "\n", s->column);
	}
}

RZ_API void rz_core_bin_print_source_line_info(RzCore *core, const RzBinSourceLineInfo *li, RzCmdStateOutput *state) {
	rz_return_if_fail(core && li && state);
	rz_cmd_state_output_array_start(state);
	rz_interrupt_break_push(core->intr, NULL, NULL);
	for (size_t i = 0; i < li->samples_count; i++) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		rz_core_bin_print_source_line_sample(core, &li->samples[i], state);
	}
	rz_interrupt_break_pop(core->intr);
	rz_cmd_state_output_array_end(state);
}

static const char *bin_reloc_type_name(RzBinReloc *reloc) {
	if (RZ_STR_ISNOTEMPTY(reloc->print_name)) {
		return reloc->print_name;
	}
#define CASE(T) \
	case RZ_BIN_RELOC_##T: return reloc->additive ? "ADD_" #T : "SET_" #T
	switch (reloc->type) {
		CASE(8);
		CASE(16);
		CASE(24);
		CASE(32);
		CASE(64);
	}
	return "UNKNOWN";
#undef CASE
}

static bool entries_initfini_print(RzCore *core, RzBinFile *bf, RzCmdStateOutput *state, bool initfini) {
	RzBinObject *o = bf->o;
	const RzPVector *entries = rz_bin_object_get_entries(o);
	void **iter;
	RzBinAddr *entry = NULL;
	ut64 baddr = rz_bin_get_baddr(core->bin);
	ut64 laddr = rz_bin_get_laddr(core->bin);
	int va = (core->io->va || core->bin->is_debugger) ? VA_TRUE : VA_FALSE;

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "XXXXs", "vaddr", "paddr", "hvaddr", "haddr", "type");

	rz_pvector_foreach (entries, iter) {
		entry = *iter;
		ut64 paddr = entry->paddr;
		ut64 hpaddr = UT64_MAX;
		ut64 hvaddr = UT64_MAX;
		if (initfini && entry->type == RZ_BIN_ENTRY_TYPE_PROGRAM) {
			continue;
		}
		if (entry->hpaddr) {
			hpaddr = entry->hpaddr;
			if (entry->hvaddr) {
				hvaddr = rva(o, hpaddr, entry->hvaddr, va);
			}
		}
		ut64 at = rva(o, paddr, entry->vaddr, va);
		const char *type = rz_bin_entry_type_string(entry->type);
		if (!type) {
			type = "unknown";
		}
		switch (state->mode) {
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "0x%08" PFMT64x "\n", at);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);
			pj_kn(state->d.pj, "vaddr", at);
			pj_kn(state->d.pj, "paddr", paddr);
			pj_kn(state->d.pj, "baddr", baddr);
			pj_kn(state->d.pj, "laddr", laddr);
			if (hvaddr != UT64_MAX) {
				pj_kn(state->d.pj, "hvaddr", hvaddr);
			}
			pj_kn(state->d.pj, "haddr", hpaddr);
			pj_ks(state->d.pj, "type", type);
			pj_end(state->d.pj);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "XXXXs", at, paddr, hvaddr, hpaddr, type);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}

	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_initfini_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	return entries_initfini_print(core, bf, state, true);
}

RZ_API bool rz_core_bin_entries_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	return entries_initfini_print(core, bf, state, false);
}

RZ_API bool rz_core_sym_is_export(RZ_NONNULL RzBinSymbol *s) {
	rz_return_val_if_fail(s, false);
	/* workaround for some RzBinPlugins */
	if (s->is_imported) {
		return false;
	}
	return (s->bind && !strcmp(s->bind, RZ_BIN_BIND_GLOBAL_STR));
}

static bool is_in_symbol_range(ut64 sym_addr, ut64 sym_size, ut64 addr) {
	if (addr == sym_addr && sym_size == 0) {
		return true;
	}
	if (sym_size == 0) {
		return false;
	}
	return RZ_BETWEEN(sym_addr, addr, sym_addr + sym_size - 1);
}

static bool symbols_print(RzCore *core, RzBinFile *bf, RzCmdStateOutput *state, RzCoreBinFilter *filter, bool only_export) {
	RzBinObject *o = bf->o;
	const RzPVector *symbols = rz_bin_object_get_symbols(o);
	int va = (core->io->va || core->bin->is_debugger) ? VA_TRUE : VA_FALSE;
	RzBinSymbol *symbol;
	void **iter;
	bool demangle = rz_config_get_b(core->config, "bin.demangle");

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "dXXssnss", "nth", "paddr", "vaddr", "bind", "type", "size", "lib", "name");

	rz_pvector_foreach (symbols, iter) {
		symbol = *iter;
		if (!symbol->name) {
			continue;
		}
		if (only_export && !rz_core_sym_is_export(symbol)) {
			continue;
		}
		ut64 addr = rva(o, symbol->paddr, symbol->vaddr, va);

		if (filter && filter->offset != UT64_MAX) {
			if (!is_in_symbol_range(symbol->paddr, symbol->size, filter->offset) &&
				!is_in_symbol_range(addr, symbol->size, filter->offset)) {
				continue;
			}
		}
		if (filter && filter->name && strcmp(symbol->name, filter->name)) {
			continue;
		}

		RzBinSymNames sn = { 0 };
		rz_core_sym_name_init(&sn, symbol, demangle);
		ut64 size = symbol->size;

		char addr_value[20];
		if (addr == UT64_MAX) {
			rz_strf(addr_value, "----------");
		} else {
			rz_strf(addr_value, "0x%08" PFMT64x, addr);
		}

		switch (state->mode) {
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "%s %" PFMT64u " %s%s%s\n",
				addr_value, size,
				rz_str_get(symbol->libname),
				sn.libname ? " " : "",
				sn.symbolname);
			break;
		case RZ_OUTPUT_MODE_QUIETEST:
			rz_cons_printf(core->cons, "%s\n", sn.symbolname);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);
			pj_ks(state->d.pj, "name", sn.symbolname);
			if (sn.demname) {
				pj_ks(state->d.pj, "demname", sn.demname);
			}
			pj_ks(state->d.pj, "flagname", sn.nameflag);
			pj_ks(state->d.pj, "realname", symbol->name);
			pj_ki(state->d.pj, "ordinal", symbol->ordinal);
			pj_ks(state->d.pj, "bind", symbol->bind);
			pj_kn(state->d.pj, "size", size);
			pj_ks(state->d.pj, "type", symbol->type);
			if (addr != UT64_MAX) {
				pj_kn(state->d.pj, "vaddr", addr);
			}
			if (symbol->paddr != UT64_MAX) {
				pj_kn(state->d.pj, "paddr", symbol->paddr);
			}
			pj_kb(state->d.pj, "is_imported", symbol->is_imported);
			pj_ks(state->d.pj, "lib", rz_str_get(symbol->libname));
			pj_end(state->d.pj);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "dXXssnss",
				symbol->ordinal,
				symbol->paddr,
				addr,
				symbol->bind ? symbol->bind : "NONE",
				symbol->type ? symbol->type : "NONE",
				size,
				rz_str_get(symbol->libname),
				rz_str_get_null(sn.symbolname));
			break;
		default:
			rz_warn_if_reached();
			break;
		}
		rz_core_sym_name_fini(&sn);
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_symbols_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RzCoreBinFilter *filter) {
	rz_return_val_if_fail(core && state, false);

	return symbols_print(core, bf, state, filter, false);
}

RZ_API bool rz_core_bin_cur_symbol_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	RzCoreBinFilter filter = { 0 };
	filter.offset = core->offset;
	return symbols_print(core, bf, state, &filter, false);
}

RZ_API bool rz_core_bin_exports_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RzCoreBinFilter *filter) {
	rz_return_val_if_fail(core && state, false);

	return symbols_print(core, bf, state, filter, true);
}

RZ_API bool rz_core_bin_cur_export_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	RzCoreBinFilter filter = { 0 };
	filter.offset = core->offset;
	return symbols_print(core, bf, state, &filter, true);
}

static char *dup_import_name(RzBinImport *import, bool demangle) {
	if (demangle && import->dname) {
		return rz_str_dup(import->dname);
	} else if (import->name) {
		return rz_str_dup(import->name);
	}
	return NULL;
}

RZ_API bool rz_core_bin_imports_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RzCoreBinFilter *filter) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	int va = (core->io->va || core->bin->is_debugger) ? VA_TRUE : VA_FALSE;
	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	RzBinObject *o = bf->o;
	RzBinImport *import;
	void **iter;
	bool demangle = rz_config_get_b(core->config, "bin.demangle");

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "nXssss", "nth", "vaddr", "bind", "type", "lib", "name");

	rz_pvector_foreach (imports, iter) {
		import = *iter;
		if (!import->name) {
			continue;
		}

		char *symname = dup_import_name(import, demangle);
		RzBinSymbol *sym = rz_bin_object_get_symbol_of_import(o, import);
		ut64 addr = sym ? rva(o, sym->paddr, sym->vaddr, va) : UT64_MAX;

		if (filter && filter->offset != UT64_MAX) {
			if (!is_in_symbol_range(addr, 1, filter->offset)) {
				goto next;
			}
		}
		if (filter && filter->name && strcmp(import->name, filter->name)) {
			goto next;
		}

		if (core->bin->prefix) {
			char *prname = rz_str_newf("%s.%s", core->bin->prefix, symname);
			free(symname);
			symname = prname;
		}
		switch (state->mode) {
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "%s%s%s\n", import->libname ? import->libname : "", import->libname ? " " : "", symname);
			break;
		case RZ_OUTPUT_MODE_QUIETEST:
			rz_cons_println(core->cons, symname);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);
			pj_ki(state->d.pj, "ordinal", import->ordinal);
			if (import->bind) {
				pj_ks(state->d.pj, "bind", import->bind);
			}
			if (import->type) {
				pj_ks(state->d.pj, "type", import->type);
			}
			if (import->classname && import->classname[0]) {
				pj_ks(state->d.pj, "classname", import->classname);
				pj_ks(state->d.pj, "descriptor", import->descriptor);
			}
			pj_ks(state->d.pj, "name", symname);
			if (import->dname) {
				pj_ks(state->d.pj, "dname", import->dname);
			}
			if (import->libname) {
				pj_ks(state->d.pj, "libname", import->libname);
			}
			if (addr != UT64_MAX) {
				pj_kn(state->d.pj, "plt", addr);
			}
			pj_end(state->d.pj);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "nXssss",
				(ut64)import->ordinal,
				addr,
				import->bind ? import->bind : "NONE",
				import->type ? import->type : "NONE",
				import->libname ? import->libname : "",
				symname);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	next:
		RZ_FREE(symname);
	}

	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_libs_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	const RzPVector *libs = rz_bin_object_get_libs(bf->o);
	void **iter;
	char *lib;

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "s", "library");
	rz_pvector_foreach (libs, iter) {
		lib = *iter;
		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON:
			pj_s(state->d.pj, lib);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "s", lib);
			break;
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "%s\n", lib);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_main_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	int va = (core->io->va || core->bin->is_debugger) ? VA_TRUE : VA_FALSE;
	const RzBinAddr *binmain = rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	if (!binmain) {
		return false;
	}

	ut64 addr = va ? rz_bin_object_addr_with_base(bf->o, binmain->vaddr) : binmain->paddr;
	rz_cmd_state_output_set_columnsf(state, "XX", "vaddr", "paddr");

	switch (state->mode) {
	case RZ_OUTPUT_MODE_QUIET:
		rz_cons_printf(core->cons, "%" PFMT64d, addr);
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_o(state->d.pj);
		pj_kn(state->d.pj, "vaddr", addr);
		pj_kn(state->d.pj, "paddr", binmain->paddr);
		pj_end(state->d.pj);
		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_add_rowf(state->d.t, "XX", addr, binmain->paddr);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
	return true;
}

typedef struct {
	const char *suffix;
	bool needs_symbol;
} RzRelocBaseFmt;

static const RzRelocBaseFmt reloc_base_fmt[] = {
	[RZ_RELOC_BASE_SYMBOL] = { "", true },
	[RZ_RELOC_BASE_GOT_SYMBOL] = { "@got", true },
	[RZ_RELOC_BASE_GOT] = { "GOT", false },
	[RZ_RELOC_BASE_BASE] = { "BASE", false },
	[RZ_RELOC_BASE_PLT_SYMBOL] = { "@plt", true },
	[RZ_RELOC_BASE_SYMBOL_SIZE] = { "Z", true },
};

static void append_reloc_base_name(RzStrBuf *buf, const RzBinReloc *reloc, char *relname) {
	RzRelocBase base = reloc->reloc_base;

	if (base < 0 || base >= RZ_ARRAY_SIZE(reloc_base_fmt)) {
		base = RZ_RELOC_BASE_SYMBOL;
	}

	const RzRelocBaseFmt *fmt = &reloc_base_fmt[base];

	if (fmt->needs_symbol) {
		if (base == RZ_RELOC_BASE_SYMBOL_SIZE) {
			rz_strbuf_appendf(buf, "sizeof(%s)", relname);
		} else {
			rz_strbuf_append(buf, relname);
			if (fmt->suffix) {
				rz_strbuf_append(buf, fmt->suffix);
			}
		}
	} else {
		if (fmt->suffix) {
			rz_strbuf_append(buf, fmt->suffix);
		}
	}
}

RZ_API bool rz_core_bin_relocs_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	RzBinObject *o = bf->o;

	int va = VA_TRUE; // XXX relocs always vaddr?
	char *relname = NULL;
	bool demangle = rz_config_get_b(core->config, "bin.demangle");

	RzBinRelocStorage *relocs = rz_bin_object_patch_relocs(bf, o);
	if (!relocs) {
		RZ_LOG_WARN("Could not get relocations for current bin file.\n");
		return false;
	}
	bool have_targets = rz_bin_reloc_storage_targets_available(relocs);
	if (have_targets) {
		rz_cmd_state_output_set_columnsf(state, "XXXss", "vaddr", "paddr", "target", "type", "name");
	} else {
		rz_cmd_state_output_set_columnsf(state, "XXss", "vaddr", "paddr", "type", "name");
	}

	rz_cmd_state_output_array_start(state);
	for (size_t i = 0; i < relocs->relocs_count; i++) {
		RzBinReloc *reloc = relocs->relocs[i];
		ut64 addr = rva(o, reloc->paddr, reloc->vaddr, va);
		relname = construct_reloc_name(reloc, NULL, demangle);

		switch (state->mode) {
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "0x%08" PFMT64x "  %s\n", addr, relname);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);

			// check if name is available
			if (reloc->import && RZ_STR_ISNOTEMPTY(reloc->import->name)) {
				pj_ks(state->d.pj, "name", reloc->import->name);
			} else if (reloc->symbol && RZ_STR_ISNOTEMPTY(reloc->symbol->name)) {
				pj_ks(state->d.pj, "name", reloc->symbol->name);
			}
			if (reloc->import && RZ_STR_ISNOTEMPTY(reloc->import->dname)) {
				pj_ks(state->d.pj, "demangled", reloc->import->dname);
			} else if (reloc->symbol && RZ_STR_ISNOTEMPTY(reloc->symbol->dname)) {
				pj_ks(state->d.pj, "demangled", reloc->symbol->dname);
			}
			pj_ks(state->d.pj, "type", bin_reloc_type_name(reloc));
			pj_kn(state->d.pj, "vaddr", reloc->vaddr);
			pj_kn(state->d.pj, "paddr", reloc->paddr);
			if (rz_bin_reloc_has_target(reloc)) {
				pj_kn(state->d.pj, "target_vaddr", reloc->target_vaddr);
			}
			if (reloc->symbol) {
				pj_kn(state->d.pj, "sym_va", reloc->symbol->vaddr);
			}
			pj_kb(state->d.pj, "is_ifunc", reloc->is_ifunc);
			pj_end(state->d.pj);

			break;
		case RZ_OUTPUT_MODE_TABLE: {
			RzStrBuf *buf = rz_strbuf_new(NULL);
			append_reloc_base_name(buf, reloc, relname);
			if (reloc->addend) {
				if ((reloc->import || reloc->symbol) && !rz_strbuf_is_empty(buf) && reloc->addend > 0) {
					rz_strbuf_append(buf, " +");
				}
				if (reloc->addend < 0) {
					rz_strbuf_appendf(buf, " - 0x%08" PFMT64x, -reloc->addend);
				} else {
					rz_strbuf_appendf(buf, " 0x%08" PFMT64x, reloc->addend);
				}
			}
			if (reloc->is_ifunc) {
				rz_strbuf_append(buf, " (ifunc)");
			}
			char *res = rz_strbuf_drain(buf);
			if (have_targets) {
				rz_table_add_rowf(state->d.t, "XXXss", addr, reloc->paddr, reloc->target_vaddr,
					bin_reloc_type_name(reloc), res);
			} else {
				rz_table_add_rowf(state->d.t, "XXss", addr, reloc->paddr,
					bin_reloc_type_name(reloc), res);
			}
			free(res);
			break;
		}
		default:
			rz_warn_if_reached();
			break;
		}
		free(relname);
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

static ut64 get_section_addr(RzCore *core, RzBinObject *o, RzBinSection *section) {
	int va = (core->io->va || core->bin->is_debugger) ? VA_TRUE : VA_FALSE;
	if (va && !(section->perm & RZ_PERM_R)) {
		va = VA_NOREBASE;
	}
	return rva(o, section->paddr, section->vaddr, va);
}

static bool map_as_pj_cb(void *user, const char *k, const char *v) {
	rz_return_val_if_fail(user && k && v, false);
	PJ *pj = user;
	pj_ks(pj, k, v);
	return true;
}

static void sections_print_json(RzCore *core, PJ *pj, RzBinObject *o, RzBinSection *section, RzList /*<char *>*/ *hashes) {
	ut64 addr = get_section_addr(core, o, section);
	char perms[5];
	section_perms_str(perms, section->perm);

	pj_o(pj);
	pj_ks(pj, "name", section->name);
	pj_kn(pj, "size", section->size);
	pj_kn(pj, "vsize", section->vsize);
	pj_ks(pj, "perm", perms);
	if (!section->is_segment) {
		char *section_type = rz_bin_section_type_to_string(core->bin, section->type);
		if (section_type) {
			pj_ks(pj, "type", section_type);
		}
		free(section_type);
	}
	if (!section->is_segment) {
		RzList *flags = rz_bin_section_flag_to_list(core->bin, section->flags);
		if (!rz_list_empty(flags)) {
			RzListIter *it;
			char *pos;
			pj_ka(pj, "flags");
			rz_list_foreach (flags, it, pos) {
				pj_s(pj, pos);
			}
			pj_end(pj);
		}
		rz_list_free(flags);
	}
	pj_kn(pj, "paddr", section->paddr);
	pj_kn(pj, "vaddr", addr);
	if (section->align > 1) {
		pj_kn(pj, "align", section->align);
	}
	if (hashes && section->size > 0) {
		HtSS *digests = rz_core_bin_create_digests(core, section->paddr, section->size, hashes);
		if (!digests) {
			pj_end(pj);
			return;
		}
		ht_ss_foreach(digests, map_as_pj_cb, pj);
		ht_ss_free(digests);
	}
	pj_end(pj);
}

static bool sections_print_table(RzCore *core, RzTable *t, RzBinObject *o, RzBinSection *section, RzList /*<char *>*/ *hashes) {
	ut64 addr = get_section_addr(core, o, section);
	char perms[5];
	section_perms_str(perms, section->perm);

	char *section_type = NULL;
	if (!section->is_segment) {
		section_type = rz_bin_section_type_to_string(core->bin, section->type);
	}
	char *section_flags_str = NULL;
	if (!section->is_segment) {
		RzList *section_flags = rz_bin_section_flag_to_list(core->bin, section->flags);
		if (section_flags) {
			section_flags_str = rz_str_list_join(section_flags, ",");
			rz_list_free(section_flags);
		}
	}

	char *section_name = section->name;
	if (core->bin->prefix) {
		section_name = rz_str_newf("%s.%s", core->bin->prefix, section_name);
	}

	rz_table_add_rowf(t, "XxXxxss", section->paddr, section->size, addr, section->vsize, section->align, perms, section_name);
	if (!section->is_segment) {
		rz_table_add_row_columnsf(t, "ss", section_type, section_flags_str);
	}
	bool result = false;
	if (hashes && section->size > 0) {
		HtSS *digests = rz_core_bin_create_digests(core, section->paddr, section->size, hashes);
		if (!digests) {
			goto cleanup;
		}
		RzListIter *it;
		char *hash;
		bool found = false;
		rz_list_foreach (hashes, it, hash) {
			char *digest = ht_ss_find(digests, hash, &found);
			if (found && t) {
				rz_table_add_row_columnsf(t, "s", digest);
			}
		}
		ht_ss_free(digests);
	}
	result = true;
cleanup:
	if (section_name != section->name) {
		free(section_name);
	}
	free(section_type);
	free(section_flags_str);
	return result;
}

static void sections_headers_setup(RzCore *core, RzCmdStateOutput *state, RzList /*<char *>*/ *hashes) {
	RzListIter *iter;
	char *hashname;

	rz_cmd_state_output_set_columnsf(state, "XxXxxssss", "paddr", "size", "vaddr", "vsize", "align", "perm", "name", "type", "flags");

	rz_list_foreach (hashes, iter, hashname) {
		const RzHashPlugin *msg_plugin = rz_hash_plugin_by_name(core->hash, hashname);
		if (msg_plugin) {
			rz_cmd_state_output_set_columnsf(state, "s", msg_plugin->name);
		}
	}
}

RZ_API bool rz_core_bin_sections_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RzCoreBinFilter *filter, RzList /*<char *>*/ *hashes) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	RzBinObject *o = bf->o;
	RzPVector *sections = rz_bin_object_get_sections(o);
	if (!sections) {
		return false;
	}

	RzBinSection *section;
	void **iter;
	RzOutputMode mode = state->mode;
	bool res = true;

	if (state->mode == RZ_OUTPUT_MODE_QUIET) {
		state->mode = RZ_OUTPUT_MODE_TABLE;
		state->d.t = rz_table_new();
		if (!state->d.t) {
			res = false;
			goto err;
		}
	}

	rz_cmd_state_output_array_start(state);
	sections_headers_setup(core, state, hashes);

	rz_pvector_foreach (sections, iter) {
		section = *iter;
		if (filter && filter->offset != UT64_MAX) {
			if (!is_in_symbol_range(section->vaddr, section->vsize, filter->offset) &&
				!is_in_symbol_range(section->paddr, section->size, filter->offset)) {
				continue;
			}
		}
		if (filter && filter->name && section->name && strcmp(section->name, filter->name)) {
			continue;
		}
		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON:
			sections_print_json(core, state->d.pj, o, section, hashes);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			res &= sections_print_table(core, state->d.t, o, section, hashes);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}

	rz_cmd_state_output_array_end(state);

err:
	if (mode == RZ_OUTPUT_MODE_QUIET) {
		if (state->d.t) {
			rz_table_query(state->d.t, "vaddr/cols/vsize/perm/name");
			char *s = rz_table_tostring(state->d.t);
			if (s) {
				rz_cons_printf(core->cons, "%s", s);
				free(s);
			}
		}

		state->mode = mode;
		rz_table_free(state->d.t);
	}
	rz_pvector_free(sections);
	return res;
}

RZ_API bool rz_core_bin_cur_section_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RzList /*<char *>*/ *hashes) {
	rz_return_val_if_fail(core && state, false);

	RzCoreBinFilter filter = { 0 };
	filter.offset = core->offset;
	return rz_core_bin_sections_print(core, bf, state, &filter, hashes);
}

RZ_API bool rz_core_bin_cur_segment_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RzList /*<char *>*/ *hashes) {
	rz_return_val_if_fail(core && bf && state, false);

	RzCoreBinFilter filter = { 0 };
	filter.offset = core->offset;
	return rz_core_bin_segments_print(core, bf, state, &filter, hashes);
}

static bool core_basefind_progess_status(const RzBaseFindThreadInfo *th_info, void *user) {
	RzCore *core = (RzCore *)user;
	rz_cons_flush(core->cons);
	rz_cons_printf(core->cons, "basefind: thread %u: 0x%08" PFMT64x " / 0x%08" PFMT64x " %u%%\n",
		th_info->thread_idx, th_info->current_address,
		th_info->end_address, th_info->percentage);
	rz_cons_flush(core->cons);
	if ((th_info->thread_idx + 1) >= th_info->n_threads) {
		rz_cons_gotoxy(core->cons, 1, rz_cons_get_cur_line() - th_info->n_threads);
	}
	return !rz_interrupt_is_breaked(core->intr);
}

static bool core_basefind_check_ctrl_c(const RzBaseFindThreadInfo *th_info, void *user) {
	RzCore *core = (RzCore *)user;
	return !rz_interrupt_is_breaked(core->intr);
}

RZ_API bool rz_core_bin_basefind_print(RzCore *core, ut32 pointer_size, RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);
	RzListIter *it = NULL;
	RzBaseFindScore *pair = NULL;
	RzBaseFindOpt options;
	bool progress = rz_config_get_b(core->config, "basefind.progress");
	int begin_line = rz_cons_get_cur_line();

	options.pointer_size = pointer_size;
	options.start_address = rz_config_get_i(core->config, "basefind.search.start");
	options.end_address = rz_config_get_i(core->config, "basefind.search.end");
	options.alignment = rz_config_get_i(core->config, "basefind.alignment");
	options.max_threads = rz_config_get_i(core->config, "basefind.max.threads");
	options.min_score = rz_config_get_i(core->config, "basefind.min.score");
	options.min_string_len = rz_config_get_i(core->config, "basefind.min.string");
	options.callback = progress ? core_basefind_progess_status : core_basefind_check_ctrl_c;
	options.user = core;

	RzList *scores = rz_basefind(core, &options);

	if (progress) {
		// ensure the last printed line is actually the last expected line
		// this depends on the number of the threads requested and available
		// this requires to be called before checking the results
		int n_cores = (int)rz_th_max_threads(options.max_threads);
		rz_cons_gotoxy(core->cons, 1, begin_line + n_cores);
	}

	if (!scores) {
		return false;
	}

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "nX", "score", "candidate");

	rz_list_foreach (scores, it, pair) {
		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);
			pj_kn(state->d.pj, "score", pair->score);
			pj_kn(state->d.pj, "candidate", pair->candidate);
			pj_end(state->d.pj);
			break;
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "%u 0x%" PFMT64x "\n", pair->score, pair->candidate);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "nX", pair->score, pair->candidate);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}

	rz_cmd_state_output_array_end(state);
	rz_list_free(scores);
	return true;
}

RZ_API bool rz_core_bin_segments_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RzCoreBinFilter *filter, RzList /*<char *>*/ *hashes) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	RzBinObject *o = bf->o;
	RzPVector *segments = rz_bin_object_get_segments(o);
	if (!segments) {
		return false;
	}

	RzBinSection *segment;
	RzListIter *iter;
	char *hashname;

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "XxXxxss", "paddr", "size", "vaddr", "vsize", "align", "perm", "name");

	rz_list_foreach (hashes, iter, hashname) {
		const RzHashPlugin *msg_plugin = rz_hash_plugin_by_name(core->hash, hashname);
		if (msg_plugin) {
			rz_cmd_state_output_set_columnsf(state, "s", msg_plugin->name);
		}
	}

	void **it;
	rz_pvector_foreach (segments, it) {
		segment = *it;
		if (filter && filter->offset != UT64_MAX) {
			if (!is_in_symbol_range(segment->vaddr, segment->vsize, filter->offset) &&
				!is_in_symbol_range(segment->paddr, segment->size, filter->offset)) {
				continue;
			}
		}
		if (filter && filter->name && segment->name && strcmp(segment->name, filter->name)) {
			continue;
		}
		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON:
			sections_print_json(core, state->d.pj, o, segment, hashes);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			sections_print_table(core, state->d.t, o, segment, hashes);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}

	rz_cmd_state_output_array_end(state);
	rz_pvector_free(segments);
	return true;
}

/**
 * \brief Collect cross-references and flags for strings_print
 *
 * \param core Pointer to RzCore
 * \param paddr Physical address
 * \param xref_address_str Output parameter for cross-reference address string
 * \param flag_name_str Output parameter for flag name string
 */
static void collect_string_xrefs_and_flags(RzCore *core, ut64 paddr, char **xref_address_str, char **flag_name_str) {
	// search xrefs to string
	RzList *xrefs = rz_analysis_xrefs_get_to(core->analysis, paddr);
	RzAnalysisXRef *xref;
	RzListIter *xrefIter;
	RzStrBuf *xref_addresses = rz_strbuf_new("");
	rz_list_foreach (xrefs, xrefIter, xref) {
		if (rz_strbuf_length(xref_addresses) > 0) {
			rz_strbuf_append(xref_addresses, ",");
		}
		RzFlagItem *f = rz_flag_get_at(core->flags, xref->from, false);
		if (f) {
			const char *name = core->flags->realnames && f->realname ? f->realname : f->name;
			if (f->offset != xref->from) {
				rz_strbuf_appendf(xref_addresses, "%s + %d\n", name, (int)(xref->from - f->offset));
			} else {
				rz_strbuf_append(xref_addresses, name);
			}
		} else {
			char addr_str[32];
			rz_strf(addr_str, "0x%08" PFMT64x, xref->from);
			rz_strbuf_append(xref_addresses, addr_str);
		}
	}
	rz_list_free(xrefs);
	*xref_address_str = rz_strbuf_drain(xref_addresses);
	*flag_name_str = rz_flag_get_liststr(core->flags, paddr);
}

static bool strings_print(RzCore *core, RzCmdStateOutput *state, const RzPVector /*<RzBinString *>*/ *vec, bool print_xref) {
	bool b64str = rz_config_get_b(core->config, "bin.b64str");
	bool show_blocks = rz_config_get_b(core->config, "bin.show.blocks");
	int va = (core->io->va || core->bin->is_debugger) ? VA_TRUE : VA_FALSE;
	RzBinObject *obj = rz_bin_cur_object(core->bin);

	void **iter;
	RzBinString *string;
	RzBinSection *section;

	rz_cmd_state_output_array_start(state);
	if (print_xref) {
		rz_cmd_state_output_set_columnsf(state, "XXsnnssss", "paddr", "vaddr", "flag", "len", "size", "section", "type", "xref-from", "string");
	} else {
		rz_cmd_state_output_set_columnsf(state, "XXnnsss", "paddr", "vaddr", "len", "size", "section", "type", "string");
	}

	RzBinString b64 = { 0 };
	rz_pvector_foreach (vec, iter) {
		string = *iter;
		const char *section_name, *type_string;
		char quiet_val[20];
		ut64 paddr, vaddr;
		paddr = string->paddr;

		char *xref_address_str = NULL;
		char *flag_name_str = NULL;
		if (print_xref) {
			collect_string_xrefs_and_flags(core, paddr, &xref_address_str, &flag_name_str);
		}

		vaddr = obj ? rva(obj, paddr, string->vaddr, va) : paddr;
		if (!rz_bin_string_filter(core->bin, string->string, vaddr)) {
			continue;
		}

		section = obj ? rz_bin_get_section_at(obj, paddr, 0) : NULL;
		section_name = section ? section->name : "";
		type_string = rz_str_enc_as_string(string->type);
		if (b64str) {
			ut8 *s = rz_base64_decode_dyn(string->string, -1);
			if (s && *s && IS_PRINTABLE(*s)) {
				// TODO: add more checks
				free(b64.string);
				memcpy(&b64, string, sizeof(b64));
				b64.string = (char *)s;
				b64.size = strlen(b64.string);
				string = &b64;
			}
		}

		char *escaped_string = NULL;
		// For JSON, pj_ks does the escaping
		if (state->mode != RZ_OUTPUT_MODE_JSON && state->mode != RZ_OUTPUT_MODE_LONG_JSON) {
			RzStrEscOptions opt = { 0 };
			opt.show_asciidot = false;
			opt.esc_bslash = true;
			opt.esc_double_quotes = false;
			opt.keep_printable = true;
			escaped_string = rz_str_escape_utf8(string->string, &opt);
		}

		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON: {
			int *block_list;
			pj_o(state->d.pj);
			pj_kn(state->d.pj, "vaddr", vaddr);
			pj_kn(state->d.pj, "paddr", paddr);
			pj_kn(state->d.pj, "size", string->size);
			pj_kn(state->d.pj, "length", string->length);
			pj_ks(state->d.pj, "section", section_name);
			pj_ks(state->d.pj, "type", type_string);
			// data itself may be encoded so use pj_ks
			if (print_xref) {
				pj_ks(state->d.pj, "flag", flag_name_str);
				pj_ks(state->d.pj, "xref-from", xref_address_str);
			}
			pj_ks(state->d.pj, "string", string->string);

			switch (string->type) {
			case RZ_STRING_ENC_UTF8:
			case RZ_STRING_ENC_MUTF8:
			case RZ_STRING_ENC_UTF16LE:
			case RZ_STRING_ENC_UTF32LE:
				block_list = rz_utf_block_list((const ut8 *)string->string, -1, NULL);
				if (block_list) {
					if (block_list[0] == 0 && block_list[1] == -1) {
						/* Don't include block list if
						   just Basic Latin (0x00 - 0x7F) */
						RZ_FREE(block_list);
						break;
					}
					int *block_ptr = block_list;
					pj_k(state->d.pj, "blocks");
					pj_a(state->d.pj);
					for (; *block_ptr != -1; block_ptr++) {
						const char *utfName = rz_utf_block_name(*block_ptr);
						pj_s(state->d.pj, utfName ? utfName : "");
					}
					pj_end(state->d.pj);
					RZ_FREE(block_list);
				}
				break;
			default:
				break;
			}
			pj_end(state->d.pj);
			break;
		}
		case RZ_OUTPUT_MODE_TABLE: {
			int *block_list;
			char *str = escaped_string;
			char *no_dbl_bslash_str = NULL;
			if (!core->print->esc_bslash) {
				char *ptr;
				for (ptr = str; *ptr; ptr++) {
					if (*ptr != '\\') {
						continue;
					}
					if (*(ptr + 1) == '\\') {
						if (!no_dbl_bslash_str) {
							no_dbl_bslash_str = rz_str_dup(str);
							if (!no_dbl_bslash_str) {
								break;
							}
							ptr = no_dbl_bslash_str + (ptr - str);
						}
						memmove(ptr + 1, ptr + 2, strlen(ptr + 2) + 1);
					}
				}
				if (no_dbl_bslash_str) {
					str = no_dbl_bslash_str;
				}
			}

			char *bufstr = NULL;
			if (show_blocks) {
				RzStrBuf *buf = rz_strbuf_new(str);
				switch (string->type) {
				case RZ_STRING_ENC_UTF8:
				case RZ_STRING_ENC_MUTF8:
				case RZ_STRING_ENC_UTF16LE:
				case RZ_STRING_ENC_UTF32LE:
					block_list = rz_utf_block_list((const ut8 *)string->string, -1, NULL);
					if (block_list) {
						if (block_list[0] == 0 && block_list[1] == -1) {
							/* Don't show block list if
							   just Basic Latin (0x00 - 0x7F) */
							free(block_list);
							break;
						}
						int *block_ptr = block_list;
						rz_strbuf_append(buf, " blocks=");
						for (; *block_ptr != -1; block_ptr++) {
							if (block_ptr != block_list) {
								rz_strbuf_append(buf, ",");
							}
							const char *name = rz_utf_block_name(*block_ptr);
							rz_strbuf_appendf(buf, "%s", name ? name : "");
						}
						free(block_list);
					}
					break;
				default:
					break;
				}
				bufstr = rz_strbuf_drain(buf);
			} else {
				bufstr = rz_str_dup(str);
			}
			if (print_xref) {
				rz_table_add_rowf(state->d.t, "XXsddssss", paddr, vaddr, flag_name_str,
					(int)string->length, (int)string->size, section_name,
					type_string, xref_address_str, bufstr);
			} else {
				rz_table_add_rowf(state->d.t, "XXddsss", paddr, vaddr,
					(int)string->length, (int)string->size, section_name,
					type_string, bufstr);
			}
			free(bufstr);
			free(no_dbl_bslash_str);
			break;
		}
		case RZ_OUTPUT_MODE_QUIET:
			if (vaddr == UT64_MAX) {
				rz_strf(quiet_val, "----------");
			} else {
				rz_strf(quiet_val, "0x%" PFMT64x, vaddr);
			}
			rz_cons_printf(core->cons, "%s %d %d %s\n", quiet_val,
				string->size, string->length, escaped_string);
			break;
		case RZ_OUTPUT_MODE_QUIETEST:
			rz_cons_printf(core->cons, "%s\n", escaped_string);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
		free(escaped_string);
		free(flag_name_str);
		free(xref_address_str);
	}
	RZ_FREE(b64.string);
	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_strings_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && state, false);

	const RzPVector *vec = rz_bin_object_get_strings(bf->o);
	return strings_print(core, state, vec, false);
}

/***
 * \brief Generates a RzPVector struct containing RzBinString from a given RzBinFile
 * \param core The RzCore instance
 * \param bf The RzBinFile to use for searching for strings
 * \return On success returns RzPVector pointer, otherwise NULL
 */
RZ_API RZ_OWN RzPVector /*<RzBinString *>*/ *rz_core_bin_whole_strings(RZ_NONNULL RzCore *core, RZ_NULLABLE RzBinFile *bf) {
	rz_return_val_if_fail(core, NULL);

	bool new_bf = false;
	if (bf && strstr(bf->file, "malloc://")) {
		// sync bf->buf to search string on it
		ut8 *tmp = RZ_NEWS(ut8, bf->size);
		if (!tmp) {
			return NULL;
		}
		rz_io_read_at_mapped(core->io, 0, tmp, bf->size);
		rz_buf_write_at(bf->buf, 0, tmp, bf->size);
		free(tmp);
	}
	if (!core->file) {
		RZ_LOG_ERROR("Core file not open\n");
		return NULL;
	}
	if (!bf) {
		// TODO: manually creating an RzBinFile like this is a hack and abuse of RzBin API
		// If we don't want to use an RzBinFile for searching strings, the raw strings search
		// should be refactored out of bin.
		bf = RZ_NEW0(RzBinFile);
		if (!bf) {
			return NULL;
		}
		RzIODesc *desc = rz_io_desc_get(core->io, core->file->fd);
		if (!desc) {
			free(bf);
			return NULL;
		}
		bf->file = rz_str_dup(desc->name);
		bf->size = (int)rz_io_desc_size(desc);
		if (bf->size == UT64_MAX) {
			free(bf);
			return NULL;
		}
		bf->buf = rz_buf_new_with_io_fd(&core->bin->iob, core->file->fd);
		bf->o = NULL;
		bf->rbin = core->bin;
		new_bf = true;
	}

	RzBinStringSearchOpt opt = core->bin->str_search_cfg;
	// enforce raw binary search
	opt.mode = RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY;

	RzPVector *l = rz_bin_file_strings(bf, &opt);
	if (new_bf) {
		rz_buf_free(bf->buf);
		free(bf->file);
		free(bf);
	}
	return l;
}

RZ_API bool rz_core_bin_whole_strings_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	RzPVector *l = rz_core_bin_whole_strings(core, bf);
	if (!l) {
		return false;
	}
	bool res = strings_print(core, state, l, false);
	rz_pvector_free(l);
	return res;
}

RZ_API bool rz_core_bin_xrefs_strings_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	RzPVector *whole_strings = rz_core_bin_whole_strings(core, bf);

	if (!whole_strings) {
		return false;
	}

	RzPVector *xrefs_strings = rz_pvector_new(NULL);

	if (!xrefs_strings) {
		rz_pvector_free(whole_strings);
		return false;
	}

	void **iter;
	rz_pvector_foreach (whole_strings, iter) {
		RzBinString *string = *iter;
		RzList *list = rz_analysis_xrefs_get_to(core->analysis, string->paddr);
		const RzAnalysisXRef *xref;
		const RzListIter *iterator;
		rz_list_foreach (list, iterator, xref) {
			switch (xref->type) {
			case RZ_ANALYSIS_XREF_TYPE_CODE:
			case RZ_ANALYSIS_XREF_TYPE_DATA:
				if (!rz_pvector_contains(xrefs_strings, string)) {
					rz_pvector_push_front(xrefs_strings, string);
				}
			default:
				break;
			}
		}
		rz_list_free(list);
	}
	bool res = strings_print(core, state, xrefs_strings, true);
	rz_pvector_free(whole_strings);
	rz_pvector_free(xrefs_strings);
	return res;
}

static const char *get_filename(RzBinInfo *info, RzIODesc *desc) {
	if (info && info->file) {
		return info->file;
	}
	if (desc) {
		if (desc->name) {
			return desc->name;
		} else if (desc->uri) {
			return desc->uri;
		}
	}
	return "";
}

RZ_API bool rz_core_file_info_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *binfile, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && core->file && state, false);

	bool io_cache = rz_config_get_i(core->config, "io.cache");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	RzBinInfo *info = obj ? (RzBinInfo *)rz_bin_object_get_info(obj) : NULL;
	int fd = rz_io_fd_get_current(core->io);
	RzIODesc *desc = rz_io_desc_get(core->io, fd);
	RzBinPlugin *plugin = rz_bin_file_cur_plugin(binfile);

	const char *filename = get_filename(info, desc);
	char *escaped = NULL;
	RzStrEscOptions opt = { 0 };
	opt.show_asciidot = false;
	opt.esc_bslash = false;
	opt.keep_printable = true;
	escaped = rz_str_escape_utf8(filename, &opt);

	rz_cmd_state_output_set_columnsf(state, "ss", "field", "value");

	switch (state->mode) {
	case RZ_OUTPUT_MODE_QUIET:
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_o(state->d.pj);
		const char *file_tag = "file";
		if (strlen(filename) == strlen(escaped)) {
			pj_ks(state->d.pj, file_tag, filename);
		} else {
			pj_kr(state->d.pj, file_tag, (const ut8 *)filename, strlen(filename));
		}
		free(escaped);
		if (desc) {
			ut64 fsz = rz_io_desc_size(desc);
			pj_ki(state->d.pj, "fd", desc->fd);
			if (fsz != UT64_MAX) {
				char humansz[8];
				pj_kn(state->d.pj, "size", fsz);
				rz_num_units(humansz, sizeof(humansz), fsz);
				pj_ks(state->d.pj, "humansz", humansz);
			}
			pj_kb(state->d.pj, "iorw", io_cache || desc->perm & RZ_PERM_W);
			pj_ks(state->d.pj, "mode", rz_str_rwx_i(desc->perm & RZ_PERM_RWX));
			if (desc->referer && *desc->referer) {
				pj_ks(state->d.pj, "referer", desc->referer);
			}
		}
		pj_ki(state->d.pj, "block", core->blocksize);
		if (binfile) {
			if (binfile->curxtr) {
				pj_ks(state->d.pj, "packet", binfile->curxtr->name);
			}
			if (plugin) {
				pj_ks(state->d.pj, "format", plugin->name);
			}
		}
		pj_end(state->d.pj);
		break;
	case RZ_OUTPUT_MODE_TABLE: {
		rz_table_show_header(state->d.t, false);
		if (desc) {
			rz_table_add_rowf(state->d.t, "sd", "fd", desc->fd);
		}

		rz_table_add_rowf(state->d.t, "ss", "file", escaped);
		free(escaped);
		if (desc) {
			ut64 fsz = rz_io_desc_size(desc);
			if (fsz != UT64_MAX) {
				char humansz[8];
				rz_table_add_rowf(state->d.t, "sx", "size", fsz);
				rz_num_units(humansz, sizeof(humansz), fsz);
				rz_table_add_rowf(state->d.t, "ss", "humansz", humansz);
			}
			rz_table_add_rowf(state->d.t, "ss", "mode", rz_str_rwx_i(desc->perm & RZ_PERM_RWX));
		}
		if (plugin) {
			rz_table_add_rowf(state->d.t, "ss", "format", plugin->name);
		}
		if (desc) {
			table_add_row_bool(state->d.t, "iorw", io_cache || desc->perm & RZ_PERM_W);
		}
		rz_table_add_rowf(state->d.t, "sx", "block", core->blocksize);
		if (binfile && binfile->curxtr) {
			rz_table_add_rowf(state->d.t, "ss", "packet", binfile->curxtr->name);
		}
		if (desc && desc->referer && *desc->referer) {
			rz_table_add_rowf(state->d.t, "ss", "referer", desc->referer);
		}
		if (info) {
			rz_table_add_rowf(state->d.t, "ss", "type", info->type);
		}
		break;
	}
	default:
		rz_warn_if_reached();
		break;
	}
	return true;
}

static const char *str2na(const char *s) {
	return RZ_STR_ISEMPTY(s) ? "N/A" : s;
}

static bool core_bin_info_is_number(const char *value) {
	if (RZ_STR_ISEMPTY(value)) {
		return false;
	}
	for (size_t i = 0; value[i]; ++i) {
		if (!IS_DIGIT(value[i])) {
			return false;
		}
	}
	return true;
}

static const char *core_bin_info_color_selector(const char *value, const char *column, const size_t column_n, const RzTableColumnType type, void *user) {
	if (!column || !value) {
		return NULL;
	}
	const RzCore *core = (const RzCore *)user;
	const RzConsContext *ctx = core->cons->context;

	if (RZ_STR_EQ(value, "N/A")) {
		return ctx->pal.invalid;
	} else if (value[0] == '0' && value[1] == 'x') {
		return ctx->pal.offset;
	} else if (core_bin_info_is_number(value)) {
		return ctx->pal.num;
	} else if (rz_str_is_true(value)) {
		return ctx->pal.graph_true;
	} else if (rz_str_is_false(value)) {
		return ctx->pal.graph_false;
	} else if (RZ_STR_EQ(value, "BE")) {
		return ctx->pal.ai_seq;
	} else if (RZ_STR_EQ(value, "LE")) {
		return ctx->pal.ai_write;
	}

	return column_n ? ctx->pal.diff_match : ctx->pal.label;
}

static bool map_as_table_row_cb(void *user, const char *k, const char *v) {
	rz_return_val_if_fail(user && k && v, false);
	RzTable *t = user;
	rz_table_add_rowf(t, "ss", k, v);
	return true;
}

/**
 * \brief Print general binary info for \p bf using \p state.
 * \param core The RzCore instance.
 * \param bf The binary file to inspect.
 * \param state The command output state.
 * \return true on success, false if \p bf, its loaded object, or binary info is missing.
 */
RZ_API bool rz_core_bin_info_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	RzBinObject *o = rz_bin_cur_object(core->bin);
	RzBinInfo *info = o ? (RzBinInfo *)rz_bin_object_get_info(o) : NULL;
	RzBinPlugin *plugin = rz_bin_file_cur_plugin(bf);
	ut64 laddr = rz_bin_get_laddr(core->bin);
	if (!bf || !bf->o || !info) {
		return false;
	}
	RzBinObject *obj = bf->o;
	const char *compiled = NULL;
	bool havecode;
	int bits;

	rz_cmd_state_output_set_columnsf(state, "ss", "field", "value");
	if (core->cons->context->color_mode != COLOR_MODE_DISABLED) {
		rz_cmd_state_output_set_color_selector(state, core_bin_info_color_selector, core);
	}

	havecode = is_executable(obj) || rz_pvector_len(obj->entries) > 0;
	compiled = rz_core_bin_get_compile_time(bf);
	bits = (plugin && !strcmp(plugin->name, "any")) ? rz_config_get_i(core->config, "asm.bits") : info->bits;
	const char *endian = info->big_endian ? "BE" : "LE";

	char *tmp_buf;
	PJ *pj = state->d.pj;
	RzTable *t = state->d.t;
	int i, j, u, v, uv;

	switch (state->mode) {
	case RZ_OUTPUT_MODE_QUIET:
		rz_cons_printf(core->cons, "arch %s\n", info->arch);
		rz_cons_printf(core->cons, "cpu %s\n", str2na(info->cpu));
		rz_cons_printf(core->cons, "features %s\n", str2na(info->features));
		rz_cons_printf(core->cons, "bits %d\n", bits);
		rz_cons_printf(core->cons, "os %s\n", info->os);
		rz_cons_printf(core->cons, "endian %s\n", info->big_endian ? "big" : "little");
		v = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE);
		if (v != -1) {
			rz_cons_printf(core->cons, "minopsz %d\n", v);
		}
		v = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE);
		if (v != -1) {
			rz_cons_printf(core->cons, "maxopsz %d\n", v);
		}
		v = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN);
		if (v != -1) {
			rz_cons_printf(core->cons, "pcalign %d\n", v);
		}
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_o(pj);
		if (RZ_STR_ISNOTEMPTY(info->arch)) {
			pj_ks(pj, "arch", info->arch);
		}
		if (RZ_STR_ISNOTEMPTY(info->cpu)) {
			pj_ks(pj, "cpu", info->cpu);
		}
		if (RZ_STR_ISNOTEMPTY(info->features)) {
			pj_ks(pj, "features", info->features);
		}
		pj_kn(pj, "baddr", rz_bin_get_baddr(core->bin));
		pj_kn(pj, "binsz", rz_bin_get_size(core->bin));
		if (RZ_STR_ISNOTEMPTY(info->rclass)) {
			pj_ks(pj, "bintype", info->rclass);
		}
		pj_ki(pj, "bits", bits);
		if (RZ_STR_ISNOTEMPTY(info->bclass)) {
			pj_ks(pj, "class", info->bclass);
		}
		if (info->actual_checksum) {
			/* computed checksum */
			pj_ks(pj, "cmp.csum", info->actual_checksum);
		}
		if (compiled) {
			pj_ks(pj, "compiled", compiled);
		}
		if (info->compiler) {
			pj_ks(pj, "compiler", info->compiler);
		}
		if (info->debug_file_name) {
			pj_ks(pj, "dbg_file", info->debug_file_name);
		}
		pj_ks(pj, "endian", endian);
		if (info->rclass && !strcmp(info->rclass, "mdmp")) {
			tmp_buf = sdb_get(bf->sdb, "mdmp.flags");
			if (tmp_buf) {
				pj_ks(pj, "flags", tmp_buf);
				free(tmp_buf);
			}
		}
		if (info->claimed_checksum) {
			/* checksum specified in header */
			pj_ks(pj, "hdr.csum", info->claimed_checksum);
		}
		if (info->guid) {
			pj_ks(pj, "guid", info->guid);
		}
		if (info->intrp) {
			pj_ks(pj, "intrp", info->intrp);
		}
		pj_kn(pj, "laddr", laddr);
		if (RZ_STR_ISNOTEMPTY(info->lang)) {
			pj_ks(pj, "lang", info->lang);
		}
		if (RZ_STR_ISNOTEMPTY(info->machine)) {
			pj_ks(pj, "machine", info->machine);
		}
		u = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE);
		if (u != -1) {
			pj_ki(pj, "maxopsz", u);
		}
		v = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE);
		if (v != -1) {
			pj_ki(pj, "minopsz", v);
		}
		if (RZ_STR_ISNOTEMPTY(info->os)) {
			pj_ks(pj, "os", info->os);
		}
		if (info->rclass && !strcmp(info->rclass, "pe")) {
			pj_kb(pj, "overlay", info->pe_overlay);
			if (info->pe_overlay) {
				pj_kn(pj, "overlay_offset", sdb_num_get(obj->kv, "pe_overlay.offset"));
				pj_kn(pj, "overlay_size", sdb_num_get(obj->kv, "pe_overlay.size"));
			}
		}
		if (info->default_cc) {
			pj_ks(pj, "cc", info->default_cc);
		}
		uv = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN);
		if (uv != -1) {
			pj_ki(pj, "pcalign", uv);
		}

		tmp_buf = sdb_get(obj->kv, "elf.relro");
		if (tmp_buf) {
			pj_ks(pj, "relro", tmp_buf);
			free(tmp_buf);
		}
		if (info->rpath) {
			pj_ks(pj, "rpath", info->rpath);
		}
		if (info->rclass && !strcmp(info->rclass, "mdmp")) {
			v = sdb_num_get(bf->sdb, "mdmp.streams");
			if (v != -1) {
				pj_ki(pj, "streams", v);
			}
		}
		if (RZ_STR_ISNOTEMPTY(info->subsystem)) {
			pj_ks(pj, "subsys", info->subsystem);
		}
		pj_kb(pj, "stripped", RZ_BIN_DBG_STRIPPED & info->dbg_info);
		pj_kb(pj, "havecode", havecode);
		pj_kb(pj, "va", info->has_va);
		pj_kb(pj, "static", rz_bin_is_static(core->bin));
		pj_kb(pj, "linenum", RZ_BIN_DBG_LINENUMS & info->dbg_info);
		pj_kb(pj, "lsyms", RZ_BIN_DBG_SYMS & info->dbg_info);
		pj_kb(pj, "canary", info->has_canary);
		pj_kb(pj, "pie", info->has_pie);
		pj_kb(pj, "relrocs", RZ_BIN_DBG_RELOCS & info->dbg_info);
		pj_kb(pj, "nx", info->has_nx);
		if (info->is_encrypted) {
			pj_kb(pj, "encrypted", true);
		}
		if (info->is_signed) {
			pj_kb(pj, "signed", true);
		}
		if (info->has_objc_arc) {
			pj_kb(pj, "objc_arc", true);
		}
		if (info->has_ptr_auth) {
			pj_kb(pj, "ptr_auth", true);
		}
		if (info->has_fortify_source) {
			pj_kb(pj, "fortify_source", true);
		}
		if (info->has_retguard) {
			pj_kb(pj, "retguard", true);
		}
		if (info->has_nobtcfi) {
			pj_kb(pj, "nobtcfi", true);
		}
		if (info->sanitizers) {
			pj_ka(pj, "sanitizers");
			if (info->sanitizers & RZ_BIN_SANITIZER_UBSAN) {
				pj_s(pj, "ubsan");
			}
			if (info->sanitizers & RZ_BIN_SANITIZER_ASAN) {
				pj_s(pj, "asan");
			}
			if (info->sanitizers & RZ_BIN_SANITIZER_TSAN) {
				pj_s(pj, "tsan");
			}
			if (info->sanitizers & RZ_BIN_SANITIZER_MSAN) {
				pj_s(pj, "msan");
			}
			if (!(info->sanitizers & ~RZ_BIN_SANITIZER_GENERIC)) {
				pj_s(pj, "generic");
			}
			pj_end(pj);
		}
		for (i = 0; info->sum[i].type; i++) {
			RzBinHash *h = &info->sum[i];
			pj_ko(pj, h->type);
			char *buf = malloc(2 * h->len + 1);
			if (!buf) {
				pj_end(pj);
				break;
			}
			for (j = 0; j < h->len; j++) {
				snprintf(buf + 2 * j, 3, "%02x", h->buf[j]);
			}
			pj_ks(pj, "hex", buf);
			free(buf);
			pj_end(pj);
		}
		if (info->extra_dict) {
			ht_ss_foreach(info->extra_dict, map_as_pj_cb, pj);
		}
		pj_end(pj);

		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_show_header(t, false);

		rz_table_add_rowf(t, "ss", "arch", str2na(info->arch));
		rz_table_add_rowf(t, "ss", "cpu", str2na(info->cpu));
		rz_table_add_rowf(t, "ss", "features", str2na(info->features));
		rz_table_add_rowf(t, "sX", "baddr", rz_bin_get_baddr(core->bin));
		rz_table_add_rowf(t, "sX", "binsz", rz_bin_get_size(core->bin));
		rz_table_add_rowf(t, "ss", "bintype", str2na(info->rclass));
		rz_table_add_rowf(t, "sd", "bits", bits);
		rz_table_add_rowf(t, "ss", "class", str2na(info->bclass));
		if (info->actual_checksum) {
			/* computed checksum */
			rz_table_add_rowf(t, "ss", "cmp.csum", info->actual_checksum);
		}
		if (compiled) {
			rz_table_add_rowf(t, "ss", "compiled", compiled);
		}
		rz_table_add_rowf(t, "ss", "compiler", str2na(info->compiler));
		rz_table_add_rowf(t, "ss", "dbg_file", str2na(info->debug_file_name));
		rz_table_add_rowf(t, "ss", "endian", str2na(endian));
		if (info->rclass && !strcmp(info->rclass, "mdmp")) {
			tmp_buf = sdb_get(bf->sdb, "mdmp.flags");
			if (tmp_buf) {
				rz_table_add_rowf(t, "ss", "flags", tmp_buf);
				free(tmp_buf);
			}
		}
		/* checksum specified in header */
		rz_table_add_rowf(t, "ss", "hdr.csum", str2na(info->claimed_checksum));
		rz_table_add_rowf(t, "ss", "guid", str2na(info->guid));
		rz_table_add_rowf(t, "ss", "intrp", str2na(info->intrp));
		rz_table_add_rowf(t, "sX", "laddr", laddr);
		rz_table_add_rowf(t, "ss", "lang", str2na(info->lang));
		rz_table_add_rowf(t, "ss", "machine", str2na(info->machine));
		u = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE);
		if (u != -1) {
			rz_table_add_rowf(t, "sd", "maxopsz", u);
		}
		v = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE);
		if (v != -1) {
			rz_table_add_rowf(t, "sd", "minopsz", v);
		}
		rz_table_add_rowf(t, "ss", "os", str2na(info->os));
		if (info->rclass && !strcmp(info->rclass, "pe")) {
			table_add_row_bool(t, "overlay", info->pe_overlay);
			if (info->pe_overlay) {
				rz_table_add_rowf(t, "sX", "overlay_offset", sdb_num_get(obj->kv, "pe_overlay.offset"));
				rz_table_add_rowf(t, "sX", "overlay_size", sdb_num_get(obj->kv, "pe_overlay.size"));
			}
		}
		rz_table_add_rowf(t, "ss", "cc", str2na(info->default_cc));
		uv = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN);
		if (uv != -1) {
			rz_table_add_rowf(t, "sd", "pcalign", uv);
		}

		tmp_buf = sdb_get(obj->kv, "elf.relro");
		if (tmp_buf) {
			rz_table_add_rowf(t, "ss", "relro", tmp_buf);
			free(tmp_buf);
		}
		rz_table_add_rowf(t, "ss", "rpath", str2na(info->rpath));
		if (info->rclass && !strcmp(info->rclass, "mdmp")) {
			v = sdb_num_get(bf->sdb, "mdmp.streams");
			if (v != -1) {
				rz_table_add_rowf(t, "sd", "streams", v);
			}
		}
		rz_table_add_rowf(t, "ss", "subsys", info->subsystem);
		table_add_row_bool(t, "stripped", RZ_BIN_DBG_STRIPPED & info->dbg_info);
		table_add_row_bool(t, "havecode", havecode);
		table_add_row_bool(t, "va", info->has_va);
		table_add_row_bool(t, "static", rz_bin_is_static(core->bin));
		table_add_row_bool(t, "linenum", RZ_BIN_DBG_LINENUMS & info->dbg_info);
		table_add_row_bool(t, "lsyms", RZ_BIN_DBG_SYMS & info->dbg_info);
		table_add_row_bool(t, "canary", info->has_canary);
		table_add_row_bool(t, "pie", info->has_pie);
		table_add_row_bool(t, "relrocs", RZ_BIN_DBG_RELOCS & info->dbg_info);
		table_add_row_bool(t, "nx", info->has_nx);
		if (info->is_encrypted) {
			table_add_row_bool(t, "encrypted", true);
		}
		if (info->is_signed) {
			table_add_row_bool(t, "signed", true);
		}
		if (info->has_nobtcfi) {
			table_add_row_bool(t, "nobtcfi", true);
		}
		if (info->has_objc_arc) {
			table_add_row_bool(t, "objc_arc", true);
		}
		if (info->has_ptr_auth) {
			table_add_row_bool(t, "ptr_auth", true);
		}
		if (info->has_fortify_source) {
			table_add_row_bool(t, "fortify_source", true);
		}
		if (info->has_retguard) {
			table_add_row_bool(t, "retguard", true);
		}
		if (info->sanitizers) {
			RzStrBuf sb;
			rz_strbuf_init(&sb);
			if (info->sanitizers & RZ_BIN_SANITIZER_UBSAN) {
				rz_strbuf_append(&sb, "ubsan");
			}
			if (info->sanitizers & RZ_BIN_SANITIZER_ASAN) {
				if (rz_strbuf_length(&sb) > 0) {
					rz_strbuf_append(&sb, ",");
				}
				rz_strbuf_append(&sb, "asan");
			}
			if (info->sanitizers & RZ_BIN_SANITIZER_TSAN) {
				if (rz_strbuf_length(&sb) > 0) {
					rz_strbuf_append(&sb, ",");
				}
				rz_strbuf_append(&sb, "tsan");
			}
			if (info->sanitizers & RZ_BIN_SANITIZER_MSAN) {
				if (rz_strbuf_length(&sb) > 0) {
					rz_strbuf_append(&sb, ",");
				}
				rz_strbuf_append(&sb, "msan");
			}
			if (rz_strbuf_length(&sb) < 1) {
				rz_strbuf_append(&sb, "generic");
			}
			rz_table_add_rowf(t, "ss", "sanitizers", rz_strbuf_get(&sb));
			rz_strbuf_fini(&sb);
		}
		for (i = 0; info->sum[i].type; i++) {
			RzBinHash *h = &info->sum[i];
			char *buf = rz_hex_bin2strdup(h->buf, h->len);
			rz_table_add_rowf(t, "ss", h->type, buf);
			free(buf);
		}
		if (info->extra_dict) {
			ht_ss_foreach(info->extra_dict, map_as_table_row_cb, t);
		}
		break;
	default:
		rz_warn_if_reached();
		break;
	}

	return true;
}

static void flags_to_json(PJ *pj, int flags) {
	int i;
	char tmpbuf[16];

	pj_ka(pj, "flags");
	for (i = 0; i < 64; i++) {
		ut64 flag = flags & (1ULL << i);
		if (flag) {
			const char *flag_string = rz_bin_get_meth_flag_string(flag, false);
			if (flag_string) {
				pj_s(pj, flag_string);
			} else {
				pj_s(pj, rz_strf(tmpbuf, "0x%08" PFMT64x, flag));
			}
		}
	}
	pj_end(pj);
}

static char *get_rp(const char *rtype) {
	char *rp = NULL;
	switch (rtype[0]) {
	case 'v':
		rp = rz_str_dup("void");
		break;
	case 'c':
		rp = rz_str_dup("char");
		break;
	case 'i':
		rp = rz_str_dup("int");
		break;
	case 's':
		rp = rz_str_dup("short");
		break;
	case 'l':
		rp = rz_str_dup("long");
		break;
	case 'q':
		rp = rz_str_dup("long long");
		break;
	case 'C':
		rp = rz_str_dup("unsigned char");
		break;
	case 'I':
		rp = rz_str_dup("unsigned int");
		break;
	case 'S':
		rp = rz_str_dup("unsigned short");
		break;
	case 'L':
		rp = rz_str_dup("unsigned long");
		break;
	case 'Q':
		rp = rz_str_dup("unsigned long long");
		break;
	case 'f':
		rp = rz_str_dup("float");
		break;
	case 'd':
		rp = rz_str_dup("double");
		break;
	case 'D':
		rp = rz_str_dup("long double");
		break;
	case 'B':
		rp = rz_str_dup("bool");
		break;
	case '#':
		rp = rz_str_dup("CLASS");
		break;
	default:
		rp = rz_str_dup("unknown");
		break;
	}
	return rp;
}

// https://nshipster.com/type-encodings/
static char *objc_type_toc(const char *objc_type) {
	if (!objc_type) {
		return rz_str_dup("void*");
	}
	if (*objc_type == '^' && objc_type[1] == '{') {
		char *a = rz_str_dup(objc_type + 2);
		char *b = strchr(a, '>');
		if (b) {
			*b = 0;
		}
		a[strlen(a) - 1] = 0;
		return a;
	}
	if (*objc_type == '<') {
		char *a = rz_str_dup(objc_type + 1);
		char *b = strchr(a, '>');
		if (b) {
			*b = 0;
		}
		return a;
	}
	if (!strcmp(objc_type, "f")) {
		return rz_str_dup("float");
	}
	if (!strcmp(objc_type, "d")) {
		return rz_str_dup("double");
	}
	if (!strcmp(objc_type, "i")) {
		return rz_str_dup("int");
	}
	if (!strcmp(objc_type, "s")) {
		return rz_str_dup("short");
	}
	if (!strcmp(objc_type, "l")) {
		return rz_str_dup("long");
	}
	if (!strcmp(objc_type, "L")) {
		return rz_str_dup("unsigned long");
	}
	if (!strcmp(objc_type, "*")) {
		return rz_str_dup("char*");
	}
	if (!strcmp(objc_type, "c")) {
		return rz_str_dup("bool");
	}
	if (!strcmp(objc_type, "v")) {
		return rz_str_dup("void");
	}
	if (!strcmp(objc_type, "#")) {
		return rz_str_dup("class");
	}
	if (!strcmp(objc_type, "B")) {
		return rz_str_dup("cxxbool");
	}
	if (!strcmp(objc_type, "Q")) {
		return rz_str_dup("uint64_t");
	}
	if (!strcmp(objc_type, "q")) {
		return rz_str_dup("long long");
	}
	if (!strcmp(objc_type, "C")) {
		return rz_str_dup("uint8_t");
	}
	if (strlen(objc_type) == 1) {
		RZ_LOG_ERROR("core: unknown objc type '%s'\n", objc_type);
	}
	if (rz_str_startswith(objc_type, "@\"")) {
		char *s = rz_str_newf("struct %s", objc_type + 2);
		s[strlen(s) - 1] = '*';
		return s;
	}
	return rz_str_dup(objc_type);
}

static char *objc_name_toc(const char *objc_name) {
	const char *n = rz_str_lchr(objc_name, ')');
	char *s = rz_str_dup(n ? n + 1 : objc_name);
	char *p = strchr(s, '(');
	if (p) {
		*p = 0;
	}
	return s;
}

static void classdump_c(RzCons *cons, RzBinClass *c) {
	rz_cons_printf(cons, "typedef struct class_%s {\n", c->name);
	RzListIter *iter2;
	RzBinClassField *f;
	rz_list_foreach (c->fields, iter2, f) {
		if (f->type && f->name) {
			char *n = objc_name_toc(f->name);
			char *t = objc_type_toc(f->type);
			rz_cons_printf(cons, "    %s %s;\n", t, n);
			free(t);
			free(n);
		}
	}
	rz_cons_printf(cons, "} %s;\n", c->name);
}

static void classdump_objc(RzCons *cons, RzBinClass *c) {
	if (c->super) {
		rz_cons_printf(cons, "@interface %s : %s\n{\n", c->name, c->super);
	} else {
		rz_cons_printf(cons, "@interface %s\n{\n", c->name);
	}
	RzListIter *iter2, *iter3;
	RzBinClassField *f;
	RzBinSymbol *sym;
	rz_list_foreach (c->fields, iter2, f) {
		if (f->name && strstr("ivar", f->name)) {
			rz_cons_printf(cons, "  %s %s\n", f->type, f->name);
		}
	}
	rz_cons_printf(cons, "}\n");
	rz_list_foreach (c->methods, iter3, sym) {
		if (sym->rtype && sym->rtype[0] != '@') {
			char *rp = get_rp(sym->rtype);
			rz_cons_printf(cons, "%s (%s) %s\n",
				strncmp(sym->type, RZ_BIN_TYPE_METH_STR, 4) ? "+" : "-",
				rp, sym->dname ? sym->dname : sym->name);
			free(rp);
		} else if (sym->type) {
			rz_cons_printf(cons, "%s (id) %s\n",
				strncmp(sym->type, RZ_BIN_TYPE_METH_STR, 4) ? "+" : "-",
				sym->dname ? sym->dname : sym->name);
		}
	}
	rz_cons_printf(cons, "@end\n");
}

static inline bool is_known_namespace(const char *string) {
	if (!strcmp(string, "std")) {
		return true;
	}
	return false;
}

#define CXX_BIN_VISIBILITY_FLAGS (RZ_BIN_METH_PUBLIC | RZ_BIN_METH_PRIVATE | RZ_BIN_METH_PROTECTED)
static void classdump_cpp(RzCons *cons, RzBinClass *c) {
	RzListIter *iter;
	RzBinClassField *f;
	RzBinSymbol *sym;
	ut64 used = UT64_MAX;
	bool has_methods = false;
	bool is_namespace = false;

	const char *visibility = "class";
	if (c->visibility_str) {
		visibility = c->visibility_str;
		is_namespace = !!strstr(visibility, "namespace");
	} else if (is_known_namespace(c->name)) {
		visibility = "namespace";
		is_namespace = true;
	}

	if (c->super) {
		rz_cons_printf(cons, "%s %s : public %s {\n", visibility, c->name, c->super);
	} else {
		rz_cons_printf(cons, "%s %s {\n", visibility, c->name);
	}
	RzBinSymbol *last = NULL;
	if (rz_list_length(c->methods) > 0) {
		has_methods = true;
		rz_list_foreach (c->methods, iter, sym) {
			if (last && !strcmp(last->name, sym->name) &&
				last->method_flags == sym->method_flags) {
				// some methods might be dup but with different addresses.
				// to make this output more coherent, we skip them unless
				// they are very different from the flag side.
				continue;
			}
			last = sym;
			const char *type = sym->type ? sym->type : "void";
			const char *name = sym->dname ? sym->dname : sym->name;

			if (!is_namespace && used != (sym->method_flags & CXX_BIN_VISIBILITY_FLAGS)) {
				used = sym->method_flags & CXX_BIN_VISIBILITY_FLAGS;
				if (used & RZ_BIN_METH_PRIVATE) {
					rz_cons_print(cons, "  private:\n");
				} else if (used & RZ_BIN_METH_PROTECTED) {
					rz_cons_print(cons, "  protected:\n");
				} else {
					rz_cons_print(cons, "  public:\n");
				}
			}
			rz_cons_print(cons, "    ");
			if (sym->method_flags & RZ_BIN_METH_STATIC) {
				rz_cons_print(cons, "static ");
			}

			if (name[0] == '~' || strstr(name, c->name) == name) {
				rz_cons_print(cons, name);
			} else {
				rz_cons_printf(cons, "%s %s", type, name);
			}
			if (sym->method_flags & RZ_BIN_METH_CONST) {
				rz_cons_print(cons, " const");
			}
			if (sym->method_flags & RZ_BIN_METH_VIRTUAL) {
				rz_cons_print(cons, " = 0;\n");
			} else {
				rz_cons_print(cons, ";\n");
			}
		}
	}

	if (rz_list_length(c->fields) > 0) {
		if (has_methods) {
			rz_cons_newline(cons);
		}
		used = UT64_MAX;
		rz_list_foreach (c->fields, iter, f) {
			if (!is_namespace && used != (f->visibility & CXX_BIN_VISIBILITY_FLAGS)) {
				used = f->visibility & CXX_BIN_VISIBILITY_FLAGS;
				if (used & RZ_BIN_METH_PRIVATE) {
					rz_cons_print(cons, "    private:\n");
				} else if (used & RZ_BIN_METH_PUBLIC) {
					rz_cons_print(cons, "    public:\n");
				} else if (used & RZ_BIN_METH_PROTECTED) {
					rz_cons_print(cons, "    protected:\n");
				}
			}
			rz_cons_print(cons, "    ");
			if (f->visibility & RZ_BIN_METH_STATIC) {
				rz_cons_print(cons, "static ");
			}
			if (f->visibility & RZ_BIN_METH_CONST) {
				rz_cons_print(cons, "const ");
			}
			const char *ftype = f->type ? f->type : "unknown_t";
			rz_cons_printf(cons, "%s %s;\n", ftype, f->name);
		}
	}
	rz_cons_printf(cons, "}\n");
}
#undef CXX_BIN_VISIBILITY_FLAGS

static inline char *demangle_type(const char *any) {
	if (!any) {
		return rz_str_dup("unknown");
	}
	switch (any[0]) {
	case 'L': return rz_demangler_java(any, RZ_DEMANGLER_FLAG_ENABLE_ALL);
	case 'B': return rz_str_dup("byte");
	case 'C': return rz_str_dup("char");
	case 'D': return rz_str_dup("double");
	case 'F': return rz_str_dup("float");
	case 'I': return rz_str_dup("int");
	case 'J': return rz_str_dup("long");
	case 'S': return rz_str_dup("short");
	case 'V': return rz_str_dup("void");
	case 'Z': return rz_str_dup("boolean");
	default: return rz_str_dup("unknown");
	}
}

static inline const char *resolve_java_visibility(const char *v) {
	return v ? v : "public";
}

static void classdump_java(RzCons *cons, RzBinClass *c) {
	RzBinClassField *f;
	RzListIter *iter2, *iter3;
	RzBinSymbol *sym;
	bool simplify = false;
	char *package = NULL, *classname = NULL;
	char *tmp = (char *)rz_str_rchr(c->name, NULL, '.');
	if (tmp) {
		package = rz_str_dup(c->name);
		classname = rz_str_dup(tmp + 1);
		classname[strlen(classname) - 1] = 0;
		simplify = true;
	} else {
		package = rz_str_dup("defpackage");
		classname = rz_str_dup(c->name);
	}

	rz_cons_printf(cons, "package %s;\n\n", package);

	const char *visibility = resolve_java_visibility(c->visibility_str);
	rz_cons_printf(cons, "%s class %s {\n", visibility, classname);
	rz_list_foreach (c->fields, iter2, f) {
		visibility = resolve_java_visibility(f->visibility_str);
		char *ftype = demangle_type(f->type);
		if (!ftype) {
			ftype = rz_str_dup(f->type);
		} else if (simplify && ftype && package && classname) {
			// hide the current package in the demangled value.
			ftype = rz_str_replace(ftype, package, classname, 1);
		}
		rz_cons_printf(cons, "  %s %s %s;\n", visibility, ftype, f->name);
		free(ftype);
	}
	if (!rz_list_empty(c->fields)) {
		rz_cons_newline(cons);
	}

	rz_list_foreach (c->methods, iter3, sym) {
		const char *mn = sym->dname ? sym->dname : sym->name;
		visibility = resolve_java_visibility(sym->visibility_str);
		char *dem = rz_demangler_java(mn, RZ_DEMANGLER_FLAG_ENABLE_ALL);
		if (!dem) {
			dem = rz_str_dup(mn);
		} else if (simplify && dem && package && classname) {
			// hide the current package in the demangled value.
			dem = rz_str_replace(dem, package, classname, 1);
		}
		// rename all <init> to class name
		dem = rz_str_replace(dem, "<init>", classname, 1);
		rz_cons_printf(cons, "  %s %s;\n", visibility, dem);
		free(dem);
	}
	free(package);
	free(classname);
	rz_cons_printf(cons, "}\n\n");
}

RZ_API bool rz_core_bin_class_as_source_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, const char *class_name) {
	rz_return_val_if_fail(core && bf, false);

	RzBinClass *c;
	void **iter;

	const RzPVector *cs = rz_bin_object_get_classes(bf->o);
	if (!cs) {
		return false;
	}

	bool found = false;
	rz_pvector_foreach (cs, iter) {
		c = *iter;
		if (class_name && (!c->name || !strstr(c->name, class_name))) {
			continue;
		}
		found = true;
		switch (bf->o->lang & (~RZ_BIN_LANGUAGE_BLOCKS)) {
		case RZ_BIN_LANGUAGE_KOTLIN:
		case RZ_BIN_LANGUAGE_GROOVY:
		case RZ_BIN_LANGUAGE_DART:
		case RZ_BIN_LANGUAGE_JAVA:
			classdump_java(core->cons, c);
			break;
		case RZ_BIN_LANGUAGE_SWIFT:
		case RZ_BIN_LANGUAGE_OBJC:
			classdump_objc(core->cons, c);
			break;
		case RZ_BIN_LANGUAGE_CXX:
			classdump_cpp(core->cons, c);
			break;
		case RZ_BIN_LANGUAGE_C:
			classdump_c(core->cons, c);
			break;
		default:
			return false;
		}
	}
	return found;
}

RZ_API bool rz_core_bin_class_fields_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, const char *class_name) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	RzListIter *iter2;
	void **iter;
	RzBinClass *c;
	RzBinClassField *f;
	int m = 0;

	const RzPVector *cs = rz_bin_object_get_classes(bf->o);
	if (!cs) {
		return false;
	}

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "Xissss", "address", "index", "class", "flags", "name", "type", NULL);

	rz_pvector_foreach (cs, iter) {
		c = *iter;
		if (class_name && (!c->name || strcmp(c->name, class_name))) {
			continue;
		}

		switch (state->mode) {
		case RZ_OUTPUT_MODE_QUIET:
			rz_list_foreach (c->fields, iter2, f) {
				char *mflags = rz_core_bin_method_flags_str(f->flags, RZ_OUTPUT_MODE_STANDARD);
				rz_cons_printf(core->cons, "0x%08" PFMT64x " field  %d %s %s %s\n", f->vaddr, m, c->name, mflags, f->name);
				free(mflags);
				m++;
			}
			break;
		case RZ_OUTPUT_MODE_QUIETEST:
			rz_list_foreach (c->fields, iter2, f) {
				rz_cons_printf(core->cons, "%s\n", f->name);
			}
			break;
		case RZ_OUTPUT_MODE_JSON:
			rz_list_foreach (c->fields, iter2, f) {
				pj_o(state->d.pj);
				if (f->type) {
					pj_ks(state->d.pj, "type", f->type);
				}
				pj_ks(state->d.pj, "name", f->name);
				pj_ks(state->d.pj, "class", c->name);
				if (f->flags) {
					flags_to_json(state->d.pj, f->flags);
				}
				pj_kn(state->d.pj, "addr", f->vaddr);
				pj_end(state->d.pj);
			}
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_list_foreach (c->fields, iter2, f) {
				char *mflags = rz_core_bin_method_flags_str(f->flags, RZ_OUTPUT_MODE_STANDARD);
				rz_table_add_rowf(state->d.t, "Xissss", f->vaddr, m, c->name, mflags, f->name, f->type);
				free(mflags);
				m++;
			}
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_class_methods_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, const char *class_name) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	RzListIter *iter2;
	void **iter;
	RzBinClass *c;
	RzBinSymbol *sym;
	int m = 0;

	const RzPVector *cs = rz_bin_object_get_classes(bf->o);
	if (!cs) {
		return false;
	}

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "Xisss", "address", "index", "class", "flags", "name", NULL);

	rz_pvector_foreach (cs, iter) {
		c = *iter;
		if (class_name && (!c->name || strcmp(c->name, class_name))) {
			continue;
		}

		rz_list_foreach (c->methods, iter2, sym) {
			const char *name = sym->dname ? sym->dname : sym->name;
			char *mflags = rz_core_bin_method_flags_str(sym->method_flags, RZ_OUTPUT_MODE_STANDARD);

			switch (state->mode) {
			case RZ_OUTPUT_MODE_QUIET:
				rz_cons_printf(core->cons, "0x%08" PFMT64x " method %d %s %s %s\n", sym->vaddr, m, c->name, mflags, name);
				break;
			case RZ_OUTPUT_MODE_QUIETEST:
				rz_cons_printf(core->cons, "%s\n", name);
				break;
			case RZ_OUTPUT_MODE_JSON:
				pj_o(state->d.pj);
				pj_ks(state->d.pj, "name", name);
				pj_ks(state->d.pj, "class", c->name);
				if (sym->method_flags) {
					flags_to_json(state->d.pj, sym->method_flags);
				}
				pj_kn(state->d.pj, "addr", sym->vaddr);
				pj_end(state->d.pj);
				break;
			case RZ_OUTPUT_MODE_TABLE:
				rz_table_add_rowf(state->d.t, "Xisss", sym->vaddr, m, c->name, mflags, name);
				break;
			default:
				rz_warn_if_reached();
				break;
			}

			free(mflags);
			m++;
		}
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API RzCmdStatus rz_core_bin_class_apply_print(RZ_NONNULL RzCore *core, RZ_NONNULL const char *classname, ut64 addr) {
	rz_return_val_if_fail(core && classname, RZ_CMD_STATUS_ERROR);

	RzBinObject *o = rz_bin_cur_object(core->bin);
	const RzPVector *classes = rz_bin_object_get_classes(o);
	if (!classes) {
		return RZ_CMD_STATUS_ERROR;
	}

	RzBinClass *klass = NULL;
	void **iter;
	rz_pvector_foreach (classes, iter) {
		RzBinClass *c = *iter;
		if (c && c->name && !strcmp(c->name, classname)) {
			klass = c;
			break;
		}
	}

	if (!klass) {
		RZ_LOG_ERROR("Class \"%s\" not found\n", classname);
		return RZ_CMD_STATUS_ERROR;
	}

	RzListIter *it;
	RzBinSymbol *sym;
	ut64 min_vaddr = UT64_MAX;
	rz_list_foreach (klass->methods, it, sym) {
		if (sym->vaddr && sym->vaddr < min_vaddr) {
			min_vaddr = sym->vaddr;
		}
	}
	if (min_vaddr == UT64_MAX) {
		min_vaddr = klass->addr;
	}

	rz_flag_space_push(core->flags, RZ_FLAGS_FS_CLASSES);
	rz_list_foreach (klass->methods, it, sym) {
		char *fn = rz_core_bin_method_build_flag_name(klass, sym);
		if (fn) {
			rz_flag_set(core->flags, fn, addr + (sym->vaddr - min_vaddr), sym->size);
			free(fn);
		}
	}
	rz_flag_space_pop(core->flags);
	return RZ_CMD_STATUS_OK;
}

RZ_API bool rz_core_bin_classes_to_struct(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf) {
	rz_return_val_if_fail(core && bf && bf->o, false);
	const RzPVector *classes = rz_bin_object_get_classes(bf->o);
	if (!classes) {
		return false;
	}
	void **iter;
	RzBinClass *c;
	rz_pvector_foreach (classes, iter) {
		c = *iter;
		if (!c || !c->name || !c->name[0]) {
			continue;
		}
		RzListIter *it;
		RzBinClassField *f;
		bool has_fields = false;
		RzStrBuf *sb = rz_strbuf_new(NULL);
		if (!sb) {
			return false;
		}
		rz_strbuf_appendf(sb, "struct %s {", c->name);
		rz_list_foreach (c->fields, it, f) {
			if (!f->name) {
				continue;
			}
			char *type = objc_type_toc(f->type);
			char *name = objc_name_toc(f->name);
			rz_strbuf_appendf(sb, " %s %s;", type, name);
			free(type);
			free(name);
			has_fields = true;
		}
		if (has_fields) {
			rz_strbuf_append(sb, " }");
			rz_types_define(core, rz_strbuf_get(sb));
		}
		rz_strbuf_free(sb);
	}
	return true;
}

RZ_API bool rz_core_bin_classes_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	void **iter;
	RzListIter *iter2, *iter3;
	RzBinSymbol *sym;
	RzBinClass *c;
	RzBinClassField *f;

	const RzPVector *cs = rz_bin_object_get_classes(bf->o);
	if (!cs) {
		return false;
	}

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "XXXss", "address", "min", "max", "name", "super", NULL);

	rz_pvector_foreach (cs, iter) {
		c = *iter;
		ut64 at_min = UT64_MAX;
		ut64 at_max = 0LL;

		rz_list_foreach (c->methods, iter2, sym) {
			if (sym->vaddr) {
				if (sym->vaddr < at_min) {
					at_min = sym->vaddr;
				}
				if (sym->vaddr + sym->size > at_max) {
					at_max = sym->vaddr + sym->size;
				}
			}
		}
		if (at_min == UT64_MAX) {
			at_min = c->addr;
			at_max = c->addr; // XXX + size?
		}

		switch (state->mode) {
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "0x%08" PFMT64x " [0x%08" PFMT64x " - 0x%08" PFMT64x "] %s%s%s\n",
				c->addr, at_min, at_max, c->name, c->super ? " " : "",
				c->super ? c->super : "");
			break;
		case RZ_OUTPUT_MODE_QUIETEST:
			rz_cons_printf(core->cons, "%s\n", c->name);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);
			pj_ks(state->d.pj, "classname", c->name);
			pj_kn(state->d.pj, "addr", c->addr);
			if (c->super) {
				pj_ks(state->d.pj, "visibility", c->visibility_str ? c->visibility_str : "");
				pj_ks(state->d.pj, "super", c->super);
			}
			pj_ka(state->d.pj, "methods");
			rz_list_foreach (c->methods, iter2, sym) {
				pj_o(state->d.pj);
				pj_ks(state->d.pj, "name", sym->name);
				if (sym->method_flags) {
					flags_to_json(state->d.pj, sym->method_flags);
				}
				pj_kn(state->d.pj, "addr", sym->vaddr);
				pj_end(state->d.pj);
			}
			pj_end(state->d.pj);
			pj_ka(state->d.pj, "fields");
			rz_list_foreach (c->fields, iter3, f) {
				pj_o(state->d.pj);
				pj_ks(state->d.pj, "name", f->name);
				if (f->type) {
					pj_ks(state->d.pj, "type", f->type);
				}
				if (f->flags) {
					flags_to_json(state->d.pj, f->flags);
				}
				pj_kn(state->d.pj, "addr", f->vaddr);
				pj_end(state->d.pj);
			}
			pj_end(state->d.pj);
			pj_end(state->d.pj);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "XXXss", c->addr, at_min, at_max, c->name, c->super);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

/**
 * \brief Prints the code signature of \p bf
 *
 * A file whose format has no code signature, or that has none, gives no line
 * and a null "signature" in JSON.
 *
 * \return false on failure
 */
RZ_API bool rz_core_bin_signatures_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && state, false);

	RzBinPlugin *plg = rz_bin_file_cur_plugin(bf);
	char *signature = plg && plg->signature ? plg->signature(bf, state->mode == RZ_OUTPUT_MODE_JSON) : NULL;
	if (!signature) {
		if (state->mode == RZ_OUTPUT_MODE_JSON) {
			pj_o(state->d.pj);
			pj_knull(state->d.pj, "signature");
			pj_end(state->d.pj);
		}
		return true;
	}

	switch (state->mode) {
	case RZ_OUTPUT_MODE_JSON:
		pj_o(state->d.pj);
		pj_k(state->d.pj, "signature");
		pj_raw(state->d.pj, signature);
		pj_end(state->d.pj);
		break;
	case RZ_OUTPUT_MODE_STANDARD:
		rz_cons_println(core->cons, signature);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
	free(signature);
	return true;
}

RZ_API bool rz_core_bin_fields_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	const RzPVector *fields = rz_bin_object_get_fields(bf->o);
	void **iter;
	RzBinField *field;
	bool haveComment;

	rz_cmd_state_output_set_columnsf(state, "XsXs", "paddr", "name", "vaddr", "comment");
	rz_cmd_state_output_array_start(state);
	rz_pvector_foreach (fields, iter) {
		field = *iter;
		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON: {
			pj_o(state->d.pj);
			pj_ks(state->d.pj, "name", field->name);
			pj_kn(state->d.pj, "vaddr", field->vaddr);
			pj_kn(state->d.pj, "paddr", field->paddr);
			if (field->comment && *field->comment) {
				pj_ks(state->d.pj, "comment", field->comment);
			}
			if (field->format && *field->format) {
				pj_ks(state->d.pj, "format", field->format);
			}
			int mode = RZ_PRINT_JSON;
			char *realfmt = field->format_named ? rz_str_prepend(field->format, ".") : rz_str_dup(field->format);
			char *format = rz_core_print_format(core, realfmt, mode, field->vaddr);
			free(realfmt);
			if (RZ_STR_ISNOTEMPTY(format)) {
				rz_str_trim_tail(format);
				pj_k(state->d.pj, "pf");
				pj_j(state->d.pj, format);
			}
			free(format);
			pj_end(state->d.pj);
			break;
		}
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "XsXs", field->paddr, field->name, field->vaddr, field->comment);
			break;
		case RZ_OUTPUT_MODE_QUIET:
			haveComment = RZ_STR_ISNOTEMPTY(field->comment);
			rz_cons_printf(core->cons, "0x%08" PFMT64x " 0x%08" PFMT64x " %s%s%s\n",
				field->vaddr, field->paddr, field->name,
				haveComment ? "; " : "",
				haveComment ? field->comment : "");
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

static void bin_pe_versioninfo(RzCore *r, PJ *pj, RzOutputMode mode) {
	Sdb *sdb = NULL;
	int num_version = 0;
	int num_stringtable = 0;
	int num_string = 0;
	char tmpbuf[512] = { 0 };
	const char *format_version = "bin/cur/info/vs_version_info/VS_VERSIONINFO%d";
	const char *format_stringtable = "%s/string_file_info/stringtable%d";
	const char *format_string = "%s/string%d";
	if (mode != RZ_OUTPUT_MODE_JSON) {
		rz_cons_printf(r->cons, "=== VS_VERSIONINFO ===\n\n");
	} else {
		pj_o(pj);
	}
	do {
		char *path_version = rz_strf(tmpbuf, format_version, num_version);
		if (!sdb_ns_path(r->sdb, path_version, 0)) {
			break;
		}
		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_ko(pj, "VS_FIXEDFILEINFO");
		} else {
			rz_cons_printf(r->cons, "# VS_FIXEDFILEINFO\n\n");
		}
		char *path_fixedfileinfo = rz_str_newf("%s/fixed_file_info", path_version);
		if (!(sdb = sdb_ns_path(r->sdb, path_fixedfileinfo, 0))) {
			if (mode == RZ_OUTPUT_MODE_JSON) {
				pj_end(pj);
			}
			free(path_fixedfileinfo);
			break;
		}
		free(path_fixedfileinfo);
		ut32 file_version_ms = sdb_num_get(sdb, "FileVersionMS");
		ut32 file_version_ls = sdb_num_get(sdb, "FileVersionLS");
		char *file_version = rz_str_newf("%u.%u.%u.%u", file_version_ms >> 16, file_version_ms & 0xFFFF,
			file_version_ls >> 16, file_version_ls & 0xFFFF);
		ut32 product_version_ms = sdb_num_get(sdb, "ProductVersionMS");
		ut32 product_version_ls = sdb_num_get(sdb, "ProductVersionLS");
		char *product_version = rz_str_newf("%u.%u.%u.%u", product_version_ms >> 16, product_version_ms & 0xFFFF,
			product_version_ls >> 16, product_version_ls & 0xFFFF);
		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_kn(pj, "Signature", sdb_num_get(sdb, "Signature"));
			pj_kn(pj, "StrucVersion", sdb_num_get(sdb, "StrucVersion"));
			pj_ks(pj, "FileVersion", file_version);
			pj_ks(pj, "ProductVersion", product_version);
			pj_kn(pj, "FileFlagsMask", sdb_num_get(sdb, "FileFlagsMask"));
			pj_kn(pj, "FileFlags", sdb_num_get(sdb, "FileFlags"));
			pj_kn(pj, "FileOS", sdb_num_get(sdb, "FileOS"));
			pj_kn(pj, "FileType", sdb_num_get(sdb, "FileType"));
			pj_kn(pj, "FileSubType", sdb_num_get(sdb, "FileSubType"));
			pj_end(pj);
		} else {
			rz_cons_printf(r->cons, "  Signature: 0x%" PFMT64x "\n", sdb_num_get(sdb, "Signature"));
			rz_cons_printf(r->cons, "  StrucVersion: 0x%" PFMT64x "\n", sdb_num_get(sdb, "StrucVersion"));
			rz_cons_printf(r->cons, "  FileVersion: %s\n", file_version);
			rz_cons_printf(r->cons, "  ProductVersion: %s\n", product_version);
			rz_cons_printf(r->cons, "  FileFlagsMask: 0x%" PFMT64x "\n", sdb_num_get(sdb, "FileFlagsMask"));
			rz_cons_printf(r->cons, "  FileFlags: 0x%" PFMT64x "\n", sdb_num_get(sdb, "FileFlags"));
			rz_cons_printf(r->cons, "  FileOS: 0x%" PFMT64x "\n", sdb_num_get(sdb, "FileOS"));
			rz_cons_printf(r->cons, "  FileType: 0x%" PFMT64x "\n", sdb_num_get(sdb, "FileType"));
			rz_cons_printf(r->cons, "  FileSubType: 0x%" PFMT64x "\n", sdb_num_get(sdb, "FileSubType"));
			rz_cons_newline(r->cons);
		}
		free(file_version);
		free(product_version);
#if 0
		rz_cons_printf r->cons, ("  FileDate: %d.%d.%d.%d\n",
			sdb_num_get (sdb, "FileDateMS", 0) >> 16,
			sdb_num_get (sdb, "FileDateMS", 0) & 0xFFFF,
			sdb_num_get (sdb, "FileDateLS", 0) >> 16,
			sdb_num_get (sdb, "FileDateLS", 0) & 0xFFFF);
#endif
		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_ko(pj, "StringTable");
		} else {
			rz_cons_printf(r->cons, "# StringTable\n\n");
		}
		for (num_stringtable = 0; sdb; num_stringtable++) {
			char *path_stringtable = rz_str_newf(format_stringtable, path_version, num_stringtable);
			sdb = sdb_ns_path(r->sdb, path_stringtable, 0);
			for (num_string = 0; sdb; num_string++) {
				char *path_string = rz_str_newf(format_string, path_stringtable, num_string);
				sdb = sdb_ns_path(r->sdb, path_string, 0);
				if (sdb) {
					int lenkey = 0;
					int lenval = 0;
					ut8 *key_utf16 = sdb_decode(sdb_const_get(sdb, "key"), &lenkey);
					ut8 *val_utf16 = sdb_decode(sdb_const_get(sdb, "value"), &lenval);
					ut8 *key_utf8 = rz_str_utf16_to_utf8(key_utf16, lenkey, false);
					ut8 *val_utf8 = rz_str_utf16_to_utf8(val_utf16, lenval, false);
					if (!key_utf8 || !val_utf8 || !key_utf16 || !val_utf16) {
						RZ_LOG_WARN("core: cannot decode utf16 to utf8\n");
					} else if (mode == RZ_OUTPUT_MODE_JSON) {
						pj_ks(pj, (char *)key_utf8, (char *)val_utf8);
					} else {
						rz_cons_printf(r->cons, "  %s: %s\n", (char *)key_utf8, (char *)val_utf8);
					}
					free(key_utf8);
					free(val_utf8);
					free(key_utf16);
					free(val_utf16);
				}
				free(path_string);
			}
			free(path_stringtable);
		}
		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_end(pj);
		}
		num_version++;
	} while (sdb);
	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_end(pj);
	}
}

static void bin_elf_versioninfo_versym(RzCore *r, PJ *pj, RzOutputMode mode) {
	Sdb *sdb = sdb_ns_path(r->sdb, "bin/cur/info/versioninfo/versym", 0);
	if (!sdb) {
		return;
	}

	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_ka(pj, "versym"); // "versym": [
	}

	const ut64 addr = sdb_num_get(sdb, "addr");
	const ut64 offset = sdb_num_get(sdb, "offset");
	const ut64 num_entries = sdb_num_get(sdb, "num_entries");

	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_o(pj); // {
		pj_kn(pj, "address", addr);
		pj_kn(pj, "offset", offset);
		pj_ka(pj, "entries"); // "entries": [
	} else {
		rz_cons_printf(r->cons, "Version symbols has %" PFMT64u " entries:\n", num_entries);
		rz_cons_printf(r->cons, " Addr: 0x%08" PFMT64x "  Offset: 0x%08" PFMT64x "\n",
			(ut64)addr, (ut64)offset);
	}

	char tmpbuf[32];
	for (size_t i = 0; i < num_entries; i++) {
		const char *const key = rz_strf(tmpbuf, "entry%zu", i);
		const char *const value = sdb_const_get(sdb, key);

		if (!value) {
			continue;
		}

		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_o(pj);
			pj_kn(pj, "idx", (ut64)i);
			pj_ks(pj, "value", value);
			pj_end(pj);
		} else {
			rz_cons_printf(r->cons, "  0x%08" PFMT64x ": ", (ut64)i);
			rz_cons_printf(r->cons, "%s\n", value);
		}
	}

	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_end(pj); // ] entries
		pj_end(pj); // }
		pj_end(pj); // ] versym
	} else {
		rz_cons_printf(r->cons, "\n\n");
	}
}

static void bin_elf_versioninfo_verneed(RzCore *r, PJ *pj, RzOutputMode mode) {
	char tmpbuf[512] = { 0 };

	Sdb *sdb = sdb_ns_path(r->sdb, "bin/cur/info/versioninfo/verneed", 0);
	if (!sdb) {
		return;
	}

	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_ka(pj, "verneed"); // "verneed": 1[
	}

	const ut64 address = sdb_num_get(sdb, "addr");
	const ut64 offset = sdb_num_get(sdb, "offset");

	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_o(pj); // 1{
		pj_kn(pj, "address", address);
		pj_kn(pj, "offset", offset);
		pj_ka(pj, "entries"); // "entries": 2[
	} else {
		rz_cons_printf(r->cons, "Version need has %d entries:\n",
			(int)sdb_num_get(sdb, "num_entries"));

		rz_cons_printf(r->cons, " Addr: 0x%08" PFMT64x, address);

		rz_cons_printf(r->cons, "  Offset: 0x%08" PFMT64x "\n", offset);
	}

	for (size_t num_version = 0;; num_version++) {
		const char *filename = NULL;
		int num_vernaux = 0;

		char *path_version = rz_strf(tmpbuf, "bin/cur/info/versioninfo/verneed/version%zu", num_version);
		sdb = sdb_ns_path(r->sdb, path_version, 0);

		if (!sdb) {
			break;
		}

		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_o(pj); // 2{
			pj_kn(pj, "idx", sdb_num_get(sdb, "idx"));
			pj_ki(pj, "vn_version", (int)sdb_num_get(sdb, "vn_version"));
		} else {
			rz_cons_printf(r->cons, "  0x%08" PFMT64x ": Version: %d",
				sdb_num_get(sdb, "idx"), (int)sdb_num_get(sdb, "vn_version"));
		}

		if ((filename = sdb_const_get(sdb, "file_name"))) {
			if (mode == RZ_OUTPUT_MODE_JSON) {
				pj_ks(pj, "file_name", filename);
			} else {
				rz_cons_printf(r->cons, "  File: %s", filename);
			}
		}

		const int cnt = (int)sdb_num_get(sdb, "cnt");

		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_ki(pj, "cnt", cnt);
		} else {
			rz_cons_printf(r->cons, "  Cnt: %d\n", cnt);
		}

		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_ka(pj, "vernaux"); // "vernaux": 3[
		}

		do {
			char *path_vernaux = rz_str_newf("%s/vernaux%d", path_version, num_vernaux++);

			sdb = sdb_ns_path(r->sdb, path_vernaux, 0);
			if (!sdb) {
				free(path_vernaux);
				break;
			}
			free(path_vernaux);

			const ut64 idx = sdb_num_get(sdb, "idx");
			const char *const name = sdb_const_get(sdb, "name");
			const char *const flags = sdb_const_get(sdb, "flags");
			const int version = (int)sdb_num_get(sdb, "version");

			if (mode == RZ_OUTPUT_MODE_JSON) {
				pj_o(pj);
				pj_kn(pj, "idx", idx);
				pj_ks(pj, "name", name);
				pj_ks(pj, "flags", flags);
				pj_ki(pj, "version", version);
				pj_end(pj);
			} else {
				rz_cons_printf(r->cons, "  0x%08" PFMT64x ":   Name: %s", idx, name);
				rz_cons_printf(r->cons, "  Flags: %s Version: %d\n", flags, version);
			}
		} while (sdb);

		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_end(pj); // 3] vernaux
			pj_end(pj); // 2}
		}
	}

	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_end(pj); // 2] entries
		pj_end(pj); // 1}
		pj_end(pj); // 1] verneed
	}
}

static void bin_elf_versioninfo(RzCore *r, PJ *pj, RzOutputMode mode) {
	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_o(pj);
	}
	bin_elf_versioninfo_versym(r, pj, mode);
	bin_elf_versioninfo_verneed(r, pj, mode);
	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_end(pj);
	}
}

static void bin_mach0_versioninfo(RzCore *r, PJ *pj, RzOutputMode mode) {
	/* TODO */
	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_o(pj);
		pj_end(pj);
	}
}

static int bin_versioninfo(RzCore *r, PJ *pj, RzOutputMode mode) {
	RzBinObject *obj = rz_bin_cur_object(r->bin);
	const RzBinInfo *info = obj ? rz_bin_object_get_info(obj) : NULL;
	if (!info || !info->rclass) {
		return false;
	}
	if (!strncmp("pe", info->rclass, 2)) {
		bin_pe_versioninfo(r, pj, mode);
	} else if (!strncmp("elf", info->rclass, 3)) {
		bin_elf_versioninfo(r, pj, mode);
	} else if (!strncmp("mach0", info->rclass, 5)) {
		bin_mach0_versioninfo(r, pj, mode);
	} else {
		if (mode == RZ_OUTPUT_MODE_JSON) {
			pj_o(pj);
			pj_end(pj);
		} else {
			rz_cons_println(r->cons, "Unknown format");
		}
		return false;
	}
	return true;
}

/**
 * \brief Sets the current architecture and bits to the given values.
 * If there is a RzBinFile with \p filename, and/or an object for \p arch and \p bits,
 * it will load it and set it as main object file.
 *
 * \param r The current RzCore isntance to update.
 * \param filename (Optional) The filename of the RzBinFile to load.
 * \param arch The architecture name.
 * \param bits The architecture bits.
 *
 * \return True if loading the binary file was successful. False otherwise.
 */
RZ_API bool rz_core_bin_set_arch_bits(RZ_NONNULL RzCore *r, RZ_NULLABLE const char *filename, RZ_NULLABLE const char *arch, ut16 bits) {
	rz_return_val_if_fail(r, false);
	RzBinFile *curfile, *binfile = NULL;
	/* Check if the arch name is a valid name */
	if (!rz_asm_is_valid(r->rasm, arch)) {
		return false;
	}
	/* Find a file with the requested name/arch/bits */
	binfile = rz_bin_file_find_by_arch_bits(r->bin, arch, bits, NULL, filename);
	if (!binfile) {
		return false;
	}
	if (!rz_bin_use_arch(r->bin, arch, bits, NULL, filename)) {
		return false;
	}
	curfile = rz_bin_cur(r->bin);
	// set env if the binfile changed or we are dealing with xtr
	if (curfile != binfile || binfile->curxtr) {
		rz_core_bin_set_cur(r, binfile);
		return rz_core_bin_apply_all_info(r, binfile);
	}
	return true;
}

RZ_API int rz_core_bin_update_arch_bits(RzCore *r) {
	RzBinFile *binfile = NULL;
	const char *name = NULL, *arch = NULL;
	ut16 bits = 0;
	if (!r) {
		return 0;
	}
	if (r->rasm) {
		bits = rz_asm_get_bits(r->rasm);
		arch = rz_asm_get_arch(r->rasm);
	}
	binfile = rz_bin_cur(r->bin);
	name = binfile ? binfile->file : NULL;
	if (binfile && binfile->curxtr) {
		rz_analysis_hint_clear(r->analysis);
	}
	return rz_core_bin_set_arch_bits(r, name, arch, bits);
}

RZ_API bool rz_core_bin_raise(RzCore *core, ut32 bfid) {
	if (!rz_bin_select_bfid(core->bin, bfid)) {
		return false;
	}
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (bf) {
		rz_io_use_fd(core->io, bf->fd);
	}
	return bf && rz_core_bin_apply_all_info(core, bf) && rz_core_block_read(core) > 0;
}

/**
 * \brief Close an opened binary file
 *
 * \param core Reference to RzCore instance
 * \param bf Reference to RzBinFile to delete
 * \return true if the file was closed, false otherwise
 */
RZ_API bool rz_core_binfiles_delete(RzCore *core, RzBinFile *bf) {
	rz_bin_file_delete(core->bin, bf);
	bf = rz_bin_file_at(core->bin, core->offset);
	if (bf) {
		rz_io_use_fd(core->io, bf->fd);
	}
	return bf && rz_core_bin_apply_all_info(core, bf) && rz_core_block_read(core) > 0;
}

static void core_bin_file_print(RzCore *core, RzBinFile *bf, RzCmdStateOutput *state) {
	rz_return_if_fail(core && bf && bf->o);

	const char *name = bf ? bf->file : NULL;
	RzBinObject *o = rz_bin_cur_object(core->bin);
	(void)rz_bin_object_get_info(o); // XXX is this necssary for proper iniitialization
	ut32 bin_sz = bf ? bf->size : 0;
	RzBinObject *obj = bf->o;
	RzBinInfo *info = obj->info;
	ut8 bits = info ? info->bits : 0;
	const char *asmarch = rz_config_get(core->config, "asm.arch");
	const char *arch = info ? info->arch ? info->arch : asmarch : "unknown";

	switch (state->mode) {
	case RZ_OUTPUT_MODE_QUIET:
		rz_cons_printf(core->cons, "%d\n", bf->id);
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_o(state->d.pj);
		pj_ks(state->d.pj, "name", name ? name : "");
		pj_ki(state->d.pj, "iofd", bf->fd);
		pj_ki(state->d.pj, "bfid", bf->id);
		pj_ki(state->d.pj, "size", bin_sz);
		pj_ko(state->d.pj, "obj");
		pj_ks(state->d.pj, "arch", arch);
		pj_ki(state->d.pj, "bits", bits);
		pj_kn(state->d.pj, "binoffset", obj->boffset);
		pj_kn(state->d.pj, "objsize", obj->obj_size);
		pj_end(state->d.pj);
		pj_end(state->d.pj);
		break;
	case RZ_OUTPUT_MODE_STANDARD:
		rz_cons_printf(core->cons, "%d %d %s-%d ba:0x%08" PFMT64x " sz:%" PFMT64d " %s\n",
			bf->id, bf->fd, arch, bits, bf->o->opts.baseaddr, bf->o->size, name);
		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_add_rowf(state->d.t, "ddsXxs", bf->id, bf->fd,
			arch, bf->o->opts.baseaddr, bf->o->size, name);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
}

/**
 * \brief Print all the opened binary files according to \p state
 *
 * \param core Reference to RzCore instance
 * \param state Reference to RzCmdStateOutput containing all the data to print
 *              data in the right format
 * \return true if everything was alright, false otherwise
 */
RZ_API bool rz_core_binfiles_print(RzCore *core, RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	RzListIter *iter;
	RzBinFile *binfile = NULL;
	const RzList *binfiles = core->bin ? core->bin->binfiles : NULL;
	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "ddsXxs", "id", "fd", "arch", "baddr", "size", "name");
	rz_list_foreach (binfiles, iter, binfile) {
		core_bin_file_print(core, binfile, state);
	}
	rz_cmd_state_output_array_end(state);
	return true;
}

static void resolve_method_flags(RzStrBuf *buf, ut64 flags) {
	for (int i = 0; flags; flags >>= 1, i++) {
		if (!(flags & 1)) {
			continue;
		}
		const char *flag_string = rz_bin_get_meth_flag_string(1ULL << i, false);
		if (flag_string) {
			rz_strbuf_appendf(buf, ".%s", flag_string);
		}
	}
}

/**
 * \brief Returns the flag name of a class
 *
 **/
RZ_API RZ_OWN char *rz_core_bin_class_build_flag_name(RZ_NONNULL RzBinClass *cls) {
	rz_return_val_if_fail(cls, NULL);
	char *ret = NULL;
	if (!cls->name) {
		return NULL;
	}

	if (cls->visibility_str) {
		char *copy = rz_str_dup(cls->visibility_str);
		rz_str_replace_ch(copy, ' ', '.', 1);
		ret = rz_str_newf("class.%s.%s", copy, cls->name);
		free(copy);
	} else {
		ret = rz_str_newf("class.public.%s", cls->name);
	}
	rz_name_filter(ret, -1, true);
	return ret;
}

/**
 * \brief Returns the flag name of a super class
 *
 **/
RZ_API RZ_OWN char *rz_core_bin_super_build_flag_name(RZ_NONNULL RzBinClass *cls) {
	rz_return_val_if_fail(cls, NULL);
	char *ret = NULL;
	if (!cls->name || !cls->super) {
		return NULL;
	}

	if (cls->visibility_str) {
		char *copy = rz_str_dup(cls->visibility_str);
		rz_str_replace_ch(copy, ' ', '.', 1);
		ret = rz_str_newf("super.%s.%s.%s", copy, cls->name, cls->super);
		free(copy);
	} else {
		ret = rz_str_newf("super.public.%s.%s", cls->name, cls->super);
	}
	rz_name_filter(ret, -1, true);
	return ret;
}

/**
 * \brief Returns the flag name of a class method
 *
 **/
RZ_API RZ_OWN char *rz_core_bin_method_build_flag_name(RZ_NONNULL RzBinClass *cls, RZ_NONNULL RzBinSymbol *meth) {
	rz_return_val_if_fail(cls && meth, NULL);
	if (!cls->name || !meth->name) {
		return NULL;
	}

	RzStrBuf buf;
	rz_strbuf_initf(&buf, "method");

	if (meth->visibility_str) {
		char *copy = rz_str_dup(meth->visibility_str);
		rz_str_replace_ch(copy, ' ', '.', 1);
		rz_strbuf_appendf(&buf, ".%s", copy);
		free(copy);
	} else {
		resolve_method_flags(&buf, meth->method_flags);
	}
	const char *mn = meth->dname ? meth->dname : meth->name;
	rz_strbuf_appendf(&buf, ".%s.%s", cls->name, mn);
	char *ret = rz_strbuf_drain_nofree(&buf);
	rz_name_filter(ret, -1, true);
	return ret;
}

/**
 * \brief Returns the flag name of a class field
 *
 **/
RZ_API RZ_OWN char *rz_core_bin_field_build_flag_name(RZ_NONNULL RzBinClass *cls, RZ_NONNULL RzBinClassField *field) {
	rz_return_val_if_fail(cls && field, NULL);
	if (!cls->name || !field->name) {
		return NULL;
	}

	RzStrBuf buf;
	rz_strbuf_initf(&buf, "field");

	if (field->visibility_str) {
		char *copy = rz_str_dup(field->visibility_str);
		rz_str_replace_ch(copy, ' ', '.', 1);
		rz_strbuf_appendf(&buf, ".%s", copy);
		free(copy);
	} else {
		resolve_method_flags(&buf, field->flags);
	}
	rz_strbuf_appendf(&buf, ".%s.%s", cls->name, field->name);
	char *ret = rz_strbuf_drain_nofree(&buf);
	rz_name_filter(ret, -1, true);
	return ret;
}

/**
 * \brief Generates a string representation of flags
 *
 * \param flags Bitmasked Binary Method flags.
 * \param mode Type to print output
 *
 * \return identified flag in string format
 */
RZ_API char *rz_core_bin_method_flags_str(ut64 flags, RzOutputMode mode) {
	int i;
	char tmpbuf[16];

	RzStrBuf *buf = rz_strbuf_new("");
	if (mode == RZ_OUTPUT_MODE_JSON) {
		if (!flags) {
			rz_strbuf_append(buf, "[]");
			goto out;
		}
		PJ *pj = pj_new();
		pj_a(pj);
		for (i = 0; i < 64; i++) {
			ut64 flag = flags & (1ULL << i);
			if (flag) {
				const char *flag_string = rz_bin_get_meth_flag_string(flag, false);
				if (flag_string) {
					pj_s(pj, flag_string);
				} else {
					pj_s(pj, rz_strf(tmpbuf, "0x%08" PFMT64x, flag));
				}
			}
		}
		pj_end(pj);
		rz_strbuf_append(buf, pj_string(pj));
		pj_free(pj);
	} else {
		int pad_len = 4; // TODO: move to a config variable
		int len = 0;
		if (!flags) {
			goto padding;
		}
		for (i = 0; i < 64; i++) {
			ut64 flag = flags & (1ULL << i);
			if (flag) {
				const char *flag_string = rz_bin_get_meth_flag_string(flag, true);
				if (flag_string) {
					rz_strbuf_append(buf, flag_string);
				} else {
					rz_strbuf_append(buf, "?");
				}
				len++;
			}
		}
	padding:
		for (; len < pad_len; len++) {
			rz_strbuf_append(buf, " ");
		}
	}
out:
	return rz_strbuf_drain(buf);
}

RZ_IPI RzCmdStatus rz_core_bin_plugin_print(const RzBinPlugin *bp, RzCmdStateOutput *state, RZ_NONNULL RZ_BORROW RzCons *cons) {
	rz_return_val_if_fail(bp && state && cons, RZ_CMD_STATUS_ERROR);

	rz_cmd_state_output_set_columnsf(state, "sssss", "name", "license", "author", "description", "version");

	switch (state->mode) {
	case RZ_OUTPUT_MODE_QUIET:
		rz_cons_printf(cons, "%s\n", bp->name);
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_o(state->d.pj);
		pj_ks(state->d.pj, "name", bp->name);
		pj_ks(state->d.pj, "description", bp->desc);
		if (bp->license) {
			pj_ks(state->d.pj, "license", bp->license);
		}
		if (bp->version) {
			pj_ks(state->d.pj, "version", bp->version);
		}
		if (bp->author) {
			pj_ks(state->d.pj, "author", bp->author);
		}
		pj_end(state->d.pj);
		break;
	case RZ_OUTPUT_MODE_STANDARD:
		rz_cons_printf(cons, "%-12s %-9s %-15s %-38s %s\n", bp->name,
			bp->license ? bp->license : "???",
			bp->author ? bp->author : "",
			bp->desc,
			bp->version ? bp->version : "");
		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_add_rowf(state->d.t, "sssss", bp->name,
			bp->license ? bp->license : "",
			bp->author ? bp->author : "",
			bp->desc,
			bp->version ? bp->version : "");
		break;
	default:
		rz_warn_if_reached();
		return RZ_CMD_STATUS_NONEXISTINGCMD;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_core_binxtr_plugin_print(const RzBinXtrPlugin *bx, RzCmdStateOutput *state, RZ_NONNULL RZ_BORROW RzCons *cons) {
	rz_return_val_if_fail(bx && state && cons, RZ_CMD_STATUS_ERROR);

	const char *name = NULL;

	rz_cmd_state_output_set_columnsf(state, "ssss", "name", "license", "author", "description");
	switch (state->mode) {
	case RZ_OUTPUT_MODE_QUIET:
		rz_cons_println(cons, bx->name);
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_o(state->d.pj);
		pj_ks(state->d.pj, "name", bx->name);
		pj_ks(state->d.pj, "description", bx->desc);
		pj_ks(state->d.pj, "license", bx->license ? bx->license : "???");
		pj_end(state->d.pj);
		break;
	case RZ_OUTPUT_MODE_STANDARD:
		name = strncmp(bx->name, "xtr.", 4) ? bx->name : bx->name + 3;
		rz_cons_printf(cons, "%-12s %-9s %-15s %s\n", name,
			bx->license ? bx->license : "???",
			"",
			bx->desc);
		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_add_rowf(state->d.t, "ssss", bx->name,
			bx->license,
			"",
			bx->desc);
		break;
	default:
		rz_warn_if_reached();
		return RZ_CMD_STATUS_NONEXISTINGCMD;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_API RzCmdStatus rz_core_bin_plugins_print(RzBin *bin, RzCmdStateOutput *state, RZ_NONNULL RZ_BORROW RzCons *cons) {
	rz_return_val_if_fail(bin && state && cons, RZ_CMD_STATUS_ERROR);

	RzCmdStatus status = RZ_CMD_STATUS_OK;
	rz_cmd_state_output_array_start(state);

	RzIterator iter = { 0 };
	if (!ht_sp_as_iter(bin->plugins, &iter)) {
		rz_iterator_fini(&iter);
		rz_cmd_state_output_array_end(state);
		return RZ_CMD_STATUS_ERROR;
	}
	RzList *plugin_list = rz_list_new_from_iterator(&iter);
	if (!plugin_list) {
		rz_iterator_fini(&iter);
		rz_cmd_state_output_array_end(state);
		return RZ_CMD_STATUS_ERROR;
	}
	rz_list_sort(plugin_list, (RzListComparator)rz_bin_plugin_cmp, NULL);
	RzListIter *it;
	RzBinPlugin *bp;
	RzBinXtrPlugin *bx;

	rz_list_foreach (plugin_list, it, bp) {
		status = rz_core_bin_plugin_print(bp, state, cons);
		if (status != RZ_CMD_STATUS_OK) {
			rz_iterator_fini(&iter);
			rz_list_free(plugin_list);
			rz_cmd_state_output_array_end(state);
			return status;
		}
	}
	rz_list_free(plugin_list);
	rz_iterator_fini(&iter);

	iter = (RzIterator){ 0 };
	if (!ht_sp_as_iter(bin->binxtrs, &iter)) {
		rz_iterator_fini(&iter);
		rz_cmd_state_output_array_end(state);
		return RZ_CMD_STATUS_ERROR;
	}
	plugin_list = rz_list_new_from_iterator(&iter);
	if (!plugin_list) {
		rz_iterator_fini(&iter);
		rz_cmd_state_output_array_end(state);
		return RZ_CMD_STATUS_ERROR;
	}
	rz_list_sort(plugin_list, (RzListComparator)rz_bin_xtr_plugin_cmp, NULL);
	rz_list_foreach (plugin_list, it, bx) {
		status = rz_core_binxtr_plugin_print(bx, state, cons);
		if (status != RZ_CMD_STATUS_OK) {
			rz_iterator_fini(&iter);
			rz_list_free(plugin_list);
			rz_cmd_state_output_array_end(state);
			return status;
		}
	}
	rz_list_free(plugin_list);
	rz_iterator_fini(&iter);
	rz_cmd_state_output_array_end(state);
	return status;
}

RZ_API bool rz_core_bin_dwarf_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	return bin_dwarf(core, bf, state);
}

RZ_API RZ_OWN char *rz_core_bin_pdb_get_filename(RZ_NONNULL RzCore *core) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	RzBinInfo *info = obj ? (RzBinInfo *)rz_bin_object_get_info(obj) : NULL;
	/* Autodetect local file */
	if (!info || !info->debug_file_name) {
		return NULL;
	}
	// Check raw path for debug filename
	bool file_found = rz_file_exists(info->debug_file_name);
	if (file_found) {
		return rz_str_dup(info->debug_file_name);
	}
	// Check debug filename basename in current directory
	const char *basename = rz_file_dos_basename(info->debug_file_name);
	file_found = rz_file_exists(basename);
	if (file_found) {
		return rz_str_dup(basename);
	}
	// Check if debug file is in file directory
	char *dir = rz_file_dirname(core->bin->cur->file);
	char *filename = rz_str_newf("%s/%s", dir, basename);
	free(dir);
	file_found = rz_file_exists(filename);
	if (file_found) {
		return filename;
	}
	free(filename);

	// Last chance: Check if file is in downstream symbol store
	const char *symstore_path = rz_config_get_string(core->config, "pdb.symstore");
	return rz_str_newf("%s" RZ_SYS_DIR "%s" RZ_SYS_DIR "%s" RZ_SYS_DIR "%s",
		symstore_path, basename, info->guid, basename);
}

static void bin_memory_print_rec(RzCons *cons, RzCmdStateOutput *state, RzBinMem *mirror, const RzPVector /*<RzBinMem *>*/ *mems, int perms) {
	void **it;
	RzBinMem *mem;

	rz_pvector_foreach (mems, it) {
		mem = *it;
		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);
			pj_ks(state->d.pj, "name", mem->name);
			pj_ki(state->d.pj, "size", mem->size);
			pj_kn(state->d.pj, "address", mem->addr);
			pj_ks(state->d.pj, "flags", rz_str_rwx_i(mem->perms & perms));
			if (mirror) {
				pj_ks(state->d.pj, "mirror", mirror->name);
			}
			pj_end(state->d.pj);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "sxXss", mem->name, mem->size,
				mem->addr, rz_str_rwx_i(mem->perms & perms),
				mirror ? mirror->name : "");
			break;
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(cons, "0x%08" PFMT64x "\n", mem->addr);
			break;
		default:
			rz_warn_if_reached();
			break;
		}

		if (mem->mirrors) {
			bin_memory_print_rec(cons, state, mem, mem->mirrors, mem->perms & perms);
		}
	}
}

RZ_API bool rz_core_bin_memory_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "sxXss", "name", "size", "address", "flags", "mirror");

	const RzPVector *mems = rz_bin_object_get_mem(bf->o);
	bin_memory_print_rec(core->cons, state, NULL, mems, 7);
	rz_cmd_state_output_array_end(state);
	return true;
}

static void bin_resources_print_standard(RzCore *core, RzList /*<char *>*/ *hashes, RzBinResource *resource) {
	char humansz[8];
	rz_num_units(humansz, sizeof(humansz), resource->size);
	rz_cons_printf(core->cons, "Resource %zd\n", resource->index);
	rz_cons_printf(core->cons, "  name: %s\n", resource->name);
	rz_cons_printf(core->cons, "  timestamp: %s\n", resource->time);
	rz_cons_printf(core->cons, "  vaddr: 0x%08" PFMT64x "\n", resource->vaddr);
	rz_cons_printf(core->cons, "  paddr: 0x%08" PFMT64x "\n", resource->paddr);
	rz_cons_printf(core->cons, "  size: %s\n", humansz);
	rz_cons_printf(core->cons, "  type: %s\n", resource->type);
	rz_cons_printf(core->cons, "  language: %s\n", resource->language);
	if (hashes && resource->size > 0) {
		HtSS *digests = rz_core_bin_create_digests(core, resource->paddr, resource->size, hashes);
		if (!digests) {
			return;
		}
		RzListIter *it = NULL;
		char *hash = NULL;
		bool found = false;
		rz_list_foreach (hashes, it, hash) {
			char *digest = ht_ss_find(digests, hash, &found);
			if (found) {
				rz_cons_printf(core->cons, "  %s: %s\n", hash, digest);
			}
		}
		ht_ss_free(digests);
	}
}

static void bin_resources_print_table(RzCore *core, RzCmdStateOutput *state, RzList /*<char *>*/ *hashes, RzBinResource *resource) {
	rz_table_add_rowf(state->d.t, "dssXXxss", resource->index, resource->name,
		resource->type, resource->vaddr, resource->paddr, resource->size, resource->language, resource->time);
	if (hashes && resource->size > 0) {
		HtSS *digests = rz_core_bin_create_digests(core, resource->paddr, resource->size, hashes);
		if (!digests) {
			return;
		}
		RzListIter *it;
		char *hash;
		bool found = false;
		rz_list_foreach (hashes, it, hash) {
			char *digest = ht_ss_find(digests, hash, &found);
			if (found && state->d.t) {
				rz_table_add_row_columnsf(state->d.t, "s", digest);
			}
		}
		ht_ss_free(digests);
	}
}

static void bin_resources_print_json(RzCore *core, RzCmdStateOutput *state, RzList /*<char *>*/ *hashes, RzBinResource *resource) {
	pj_o(state->d.pj);
	pj_ks(state->d.pj, "name", resource->name);
	pj_ki(state->d.pj, "index", resource->index);
	pj_ks(state->d.pj, "type", resource->type);
	pj_kn(state->d.pj, "vaddr", resource->vaddr);
	pj_kn(state->d.pj, "paddr", resource->paddr);
	pj_ki(state->d.pj, "size", resource->size);
	pj_ks(state->d.pj, "lang", resource->language);
	pj_ks(state->d.pj, "timestamp", resource->time);
	if (hashes && resource->size > 0) {
		HtSS *digests = rz_core_bin_create_digests(core, resource->paddr, resource->size, hashes);
		if (!digests) {
			goto end;
		}
		RzListIter *it;
		char *hash;
		bool found = false;
		rz_list_foreach (hashes, it, hash) {
			char *digest = ht_ss_find(digests, hash, &found);
			if (found && state->d.pj) {
				pj_ks(state->d.pj, hash, digest);
			}
		}
		ht_ss_free(digests);
	}
end:
	pj_end(state->d.pj);
}

RZ_API bool rz_core_bin_resources_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state, RZ_NULLABLE RzList /*<char *>*/ *hashes) {
	rz_return_val_if_fail(core && state && bf, false);
	RzBinResource *resource = NULL;
	RzListIter *it = NULL;
	char *hashname = NULL;

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "dssXXxss", "index", "name", "type", "vaddr", "paddr", "size", "lang", "timestamp");

	rz_list_foreach (hashes, it, hashname) {
		const RzHashPlugin *msg_plugin = rz_hash_plugin_by_name(core->hash, hashname);
		if (msg_plugin) {
			rz_cmd_state_output_set_columnsf(state, "s", msg_plugin->name);
		}
	}

	const RzPVector *resources = rz_bin_object_get_resources(bf->o);
	void **vec_it = NULL;
	rz_pvector_foreach (resources, vec_it) {
		resource = *vec_it;
		switch (state->mode) {
		case RZ_OUTPUT_MODE_STANDARD:
			bin_resources_print_standard(core, hashes, resource);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			bin_resources_print_table(core, state, hashes, resource);
			break;
		case RZ_OUTPUT_MODE_JSON:
			bin_resources_print_json(core, state, hashes, resource);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}

	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_versions_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	// TODO: add rz_bin_object_get_versions and switch to table + json output
	switch (state->mode) {
	case RZ_OUTPUT_MODE_STANDARD:
		bin_versioninfo(core, NULL, RZ_OUTPUT_MODE_STANDARD);
		break;
	case RZ_OUTPUT_MODE_JSON:
		bin_versioninfo(core, state->d.pj, RZ_OUTPUT_MODE_JSON);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
	return true;
}

RZ_API bool rz_core_bin_trycatch_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	rz_cmd_state_output_set_columnsf(state, "XXXXX", "source", "from", "to", "handler", "filter");
	rz_cmd_state_output_array_start(state);

	void **iter;
	RzBinTrycatch *tc;
	RzPVector *trycatch = rz_bin_file_get_trycatch(bf);

	rz_pvector_foreach (trycatch, iter) {
		tc = *iter;
		switch (state->mode) {
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "XXXXX", tc->source, tc->from, tc->to, tc->handler, tc->filter);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(state->d.pj);
			pj_kn(state->d.pj, "source", tc->source);
			pj_kn(state->d.pj, "from", tc->from);
			pj_kn(state->d.pj, "to", tc->to);
			pj_kn(state->d.pj, "handler", tc->handler);
			pj_kn(state->d.pj, "filter", tc->filter);
			pj_end(state->d.pj);
			break;
		default:
			rz_warn_if_reached();
			break;
		}
	}

	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_sections_mapping_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && bf->o && state, false);
	rz_warn_if_fail(state->mode == RZ_OUTPUT_MODE_TABLE);

	RzVector *maps = rz_bin_object_sections_mapping_list(bf->o);
	if (!maps) {
		return false;
	}

	rz_cmd_state_output_set_columnsf(state, "ss", "Segment", "Sections");
	rz_cmd_state_output_array_start(state);

	RzBinSectionMap *map;
	rz_vector_foreach (maps, map) {
		RzStrBuf *sb = rz_strbuf_new(NULL);
		const char *space = "";
		void **it;

		rz_table_add_rowf(state->d.t, "s", map->segment->name);

		rz_pvector_foreach (&map->sections, it) {
			RzBinSection *sect = *(RzBinSection **)it;
			rz_strbuf_appendf(sb, "%s%s", space, sect->name);
			space = " ";
		}
		rz_table_add_row_columnsf(state->d.t, "s", rz_strbuf_get(sb));
		rz_strbuf_free(sb);
	}
	rz_vector_free(maps);

	rz_cmd_state_output_array_end(state);
	return true;
}

static ut64 resolve_function_range_addr(RzBinObject *o, const RzInterval *fr, bool range_is_vaddr, bool want_va) {
	if (fr->addr == UT64_MAX) {
		return UT64_MAX;
	}
	if (range_is_vaddr == want_va) {
		return fr->addr;
	}
	if (want_va) {
		ut64 vaddr = rz_bin_object_p2v(o, fr->addr);
		return vaddr != UT64_MAX ? rz_bin_object_addr_with_base(o, vaddr) : UT64_MAX;
	}
	return rz_bin_object_v2p(o, fr->addr);
}

/**
 * \brief Print binary function address ranges (e.g. PE32+ .pdata, ELF .eh_frame).
 *
 * \param core RzCore instance
 * \param bf Binary file
 * \param state Command output state (TABLE, JSON, or QUIET)
 * \return true on success, false on invalid arguments
 */
RZ_API bool rz_core_bin_function_ranges_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bf && state, false);
	RzBinObject *o = bf->o;
	if (!o) {
		return false;
	}

	rz_cmd_state_output_set_columnsf(state, "XXn", "start", "end", "size");
	rz_cmd_state_output_array_start(state);

	RzBin *bin = rz_core_get_bin(core);
	bool want_va = (core->io->va || (bin && bin->is_debugger)) && (!o->info || o->info->has_va);
	bool range_is_vaddr = false;
	const RzVector /*<RzInterval>*/ *franges = rz_bin_file_get_function_ranges(bf, &range_is_vaddr);
	if (franges) {
		const RzInterval *fr;
		rz_vector_foreach (franges, fr) {
			ut64 start = resolve_function_range_addr(o, fr, range_is_vaddr, want_va);
			if (start == UT64_MAX) {
				continue;
			}
			ut64 size = fr->size;
			ut64 end = (size && !UT64_ADD_OVFCHK(start, size)) ? (start + size) : UT64_MAX;
			switch (state->mode) {
			case RZ_OUTPUT_MODE_QUIET:
				rz_cons_printf(core->cons, "0x%08" PFMT64x " %" PFMT64u "\n", start, size);
				break;
			case RZ_OUTPUT_MODE_TABLE:
				rz_table_add_rowf(state->d.t, "XXn", start, end, size);
				break;
			case RZ_OUTPUT_MODE_JSON:
				pj_o(state->d.pj);
				pj_kn(state->d.pj, "start", start);
				if (end != UT64_MAX) {
					pj_kn(state->d.pj, "end", end);
				}
				pj_kn(state->d.pj, "size", size);
				pj_end(state->d.pj);
				break;
			default:
				rz_warn_if_reached();
				break;
			}
		}
	}

	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_size_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && state, false);

	ut64 size = rz_bin_get_size(core->bin);
	switch (state->mode) {
	case RZ_OUTPUT_MODE_JSON:
		pj_n(state->d.pj, size);
		break;
	case RZ_OUTPUT_MODE_STANDARD:
		rz_cons_printf(core->cons, "%" PFMT64u "\n", size);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
	return true;
}

struct arch_ctx {
	ut64 offset;
	ut64 size;
	const char *arch;
	int bits;
	bool big_endian;
	const char *machine;
};

static void print_arch(RzCons *cons, RzBin *bin, RzCmdStateOutput *state, struct arch_ctx *ctx, const char *flag, RzBinInfo *info) {
	char str_fmt[30];
	const char *fmt = "Xnsisb";

	switch (state->mode) {
	case RZ_OUTPUT_MODE_QUIET:
		rz_cons_printf(cons, "%s\n", ctx->arch);
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_o(state->d.pj);
		pj_ks(state->d.pj, "arch", ctx->arch);
		pj_ki(state->d.pj, "bits", ctx->bits);
		pj_kb(state->d.pj, "big_endian", ctx->big_endian);
		pj_kn(state->d.pj, "offset", ctx->offset);
		pj_kn(state->d.pj, "size", ctx->size);
		if (info) {
			pj_ks(state->d.pj, "cpu", rz_str_get(info->cpu));
			pj_ks(state->d.pj, "features", rz_str_get(info->features));
		}
		if (ctx->machine) {
			pj_ks(state->d.pj, "machine", ctx->machine);
		}
		pj_end(state->d.pj);
		break;
	case RZ_OUTPUT_MODE_TABLE:
		if (flag && strcmp(flag, "unknown_flag")) {
			rz_strf(str_fmt, "%s %s", ctx->arch, flag);
		} else {
			rz_strf(str_fmt, "%s", ctx->arch);
		}
		rz_table_add_rowf(state->d.t, fmt, ctx->offset, ctx->size, str_fmt, ctx->bits, ctx->machine, ctx->big_endian);
		break;
	default:
		rz_warn_if_reached();
		break;
	}
}

RZ_API bool rz_core_bin_archs_print(RZ_NONNULL RzCore *core, RZ_NONNULL RzBin *bin, RZ_NONNULL RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && bin && state, false);

	RzBinFile *binfile = rz_bin_cur(bin);
	if (!binfile) {
		return false;
	}

	const char *fmt = "Xnsisb";
	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, fmt, "offset", "size", "arch", "bits", "machine", "big_endian", NULL);

	if (binfile->curxtr) {
		RzListIter *iter_xtr;
		RzBinXtrData *xtr_data;
		rz_list_foreach (binfile->xtr_data, iter_xtr, xtr_data) {
			if (!xtr_data || !xtr_data->metadata ||
				!xtr_data->metadata->arch) {
				continue;
			}
			struct arch_ctx ctx = { 0 };
			ctx.offset = xtr_data->offset;
			ctx.size = xtr_data->size;
			ctx.arch = xtr_data->metadata->arch;
			ctx.bits = xtr_data->metadata->bits;
			ctx.big_endian = xtr_data->metadata->big_endian;
			ctx.machine = xtr_data->metadata->machine;

			print_arch(core->cons, bin, state, &ctx, NULL, NULL);
		}
	} else {
		RzBinObject *obj = binfile->o;
		RzBinInfo *info = obj->info;
		struct arch_ctx ctx = { 0 };
		ctx.offset = obj->boffset;
		ctx.size = obj->obj_size;
		ctx.arch = (info && info->arch) ? info->arch : "unk_0";
		ctx.bits = info ? info->bits : 0;
		ctx.big_endian = info ? info->big_endian : false;
		ctx.machine = info ? info->machine : "unknown_machine";

		const char *h_flag = info ? info->head_flag : NULL;
		print_arch(core->cons, bin, state, &ctx, h_flag, info);
	}

	rz_cmd_state_output_array_end(state);
	return true;
}

RZ_API bool rz_core_bin_pdb_load(RZ_NONNULL RzCore *core, RZ_NONNULL const char *filename) {
	rz_cons_push(core->cons);
	RzPdb *pdb = rz_core_pdb_load_info(core, filename);
	if (!pdb) {
		return false;
	}
	rz_bin_pdb_free(pdb);
	const char *buf = rz_cons_get_buffer(core->cons);
	rz_cons_pop(core->cons);
	if (!buf) {
		return false;
	}
	char *s = rz_str_dup(buf);
	if (!s) {
		return false;
	}

	RzCmdStatus status = rz_core_cmd_rzshell(core, s, 0);
	free(s);
	return status == RZ_CMD_STATUS_OK;
}
