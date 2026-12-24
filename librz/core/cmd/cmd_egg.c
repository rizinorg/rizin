// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_egg.h>
#include "../core_private.h"

static const char *RzEggConfigOptions[] = {
	"egg.shellcode",
	"egg.encoder",
	"egg.padding",
	"key",
	"cmd",
	"suid",
	NULL
};

static void egg_option(RzCons *cons, RzEgg *egg, const char *key, const char *input) {
	if (!*input) {
		return;
	}
	if (input[1] != ' ') {
		char *a = rz_egg_option_get(egg, key);
		if (a) {
			rz_cons_println(cons, a);
			free(a);
		}
	} else {
		rz_egg_option_set(egg, key, input + 2);
	}
}

static void showBuffer(RzCons *cons, RzBuffer *b) {
	int i;
	if (b && rz_buf_size(b) > 0) {
		rz_buf_seek(b, 0, RZ_BUF_SET);
		for (i = 0; i < rz_buf_size(b); i++) {
			ut8 tmp;
			if (!rz_buf_read8(b, &tmp)) {
				return;
			}
			rz_cons_printf(cons, "%02x", tmp);
		}
		rz_cons_newline(cons);
	}
}

static bool egg_compile(RzCons *cons, RzEgg *egg) {
	rz_egg_compile(egg);
	if (!rz_egg_assemble(egg)) {
		RZ_LOG_ERROR("core: rz_egg_assemble: invalid assembly\n");
		return false;
	}
	char *p = rz_egg_option_get(egg, "egg.padding");
	if (p && *p) {
		rz_egg_padding(egg, p);
		free(p);
	}
	p = rz_egg_option_get(egg, "egg.encoder");
	if (p && *p) {
		rz_egg_encode(egg, p);
		free(p);
	}
	RzBuffer *b;
	if ((b = rz_egg_get_bin(egg))) {
		showBuffer(cons, b);
		return true;
	}
	return false;
}

static bool rz_core_egg_compile(RzCons *cons, RzEgg *egg) {
	int ret = false;
	char *p = rz_egg_option_get(egg, "egg.shellcode");
	if (p && *p) {
		if (!rz_egg_shellcode(egg, p)) {
			RZ_LOG_ERROR("core: Unknown shellcode '%s'\n", p);
			free(p);
			return false;
		}
		free(p);
	} else {
		RZ_LOG_ERROR("core: Setup a shellcode before (gi command)\n");
		free(p);
		return false;
	}
	ret = egg_compile(cons, egg);
	rz_egg_option_set(egg, "egg.shellcode", "");
	rz_egg_option_set(egg, "egg.padding", "");
	rz_egg_option_set(egg, "egg.encoder", "");
	rz_egg_option_set(egg, "key", "");

	rz_egg_reset(egg);
	return ret;
}

static RzEgg *rz_core_egg_setup(RzCore *core) {
	RzEgg *egg = core->egg;
	const char *arch = rz_config_get(core->config, "asm.arch");
	const char *os = rz_config_get(core->config, "asm.os");
	int bits = rz_config_get_i(core->config, "asm.bits");

	if (!rz_egg_setup(egg, arch, bits, 0, os)) {
		RZ_LOG_ERROR("Cannot setup shellcode compiler for chosen configuration\n");
		return NULL;
	}
	return egg;
}

static RzCmdStatus rz_core_egg_compile_file(RzCore *core, const char *file) {
	rz_return_val_if_fail(file, false);
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	if (!rz_egg_load_file(egg, file)) {
		RZ_LOG_ERROR("Cannot load file \"%s\"\n", file);
		return RZ_CMD_STATUS_ERROR;
	}
	if (!egg_compile(core->cons, egg)) {
		RZ_LOG_ERROR("Cannot compile file \"%s\"\n", file);
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_compile_handler(RzCore *core, int argc, const char **argv) {
	if (argc > 1) {
		return rz_core_egg_compile_file(core, argv[1]);
	} else {
		RzEgg *egg = rz_core_egg_setup(core);
		if (!egg) {
			return RZ_CMD_STATUS_ERROR;
		}
		if (!rz_core_egg_compile(core->cons, egg)) {
			RZ_LOG_ERROR("Cannot compile the shellcode\n");
			return RZ_CMD_STATUS_ERROR;
		}
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_config_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	if (argc < 2) {
		// List all available config options and their values
		size_t i;
		for (i = 0; RzEggConfigOptions[i]; i++) {
			const char *p = RzEggConfigOptions[i];
			if (rz_egg_option_get(egg, p)) {
				rz_cons_printf(core->cons, "%s : %s\n", p, rz_egg_option_get(egg, p));
			} else {
				rz_cons_printf(core->cons, "%s : %s\n", p, "");
			}
		}
		return RZ_CMD_STATUS_OK;
	}
	int i;
	for (i = 1; i < argc; i++) {
		// Set the config option
		RzList *l = rz_str_split_duplist_n(argv[i], "=", 1, false);
		if (!l) {
			return RZ_CMD_STATUS_ERROR;
		}
		size_t llen = rz_list_length(l);
		if (!llen) {
			return RZ_CMD_STATUS_ERROR;
		}
		char *key = rz_list_get_n(l, 0);
		if (RZ_STR_ISEMPTY(key)) {
			RZ_LOG_ERROR("No config option name specified\n");
			rz_list_free(l);
			return RZ_CMD_STATUS_ERROR;
		}
		// If there is value specified - set it, if not - just show the value
		if (llen == 1) {
			// No value
			char *o = rz_egg_option_get(egg, key);
			if (!o) {
				RZ_LOG_ERROR("No such config option exists\n");
				rz_list_free(l);
				return RZ_CMD_STATUS_ERROR;
			}
			rz_cons_print(core->cons, o);
			free(o);
		} else if (llen == 2) {
			char *value = rz_list_get_n(l, 1);
			if (RZ_STR_ISEMPTY(value)) {
				RZ_LOG_ERROR("No config option value  specified\n");
				rz_list_free(l);
				return RZ_CMD_STATUS_ERROR;
			}
			rz_egg_option_set(egg, key, value);
		}
		rz_list_free(l);
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_list_plugins_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	RzIterator iter = (RzIterator){ 0 };
	if (!ht_sp_as_iter(egg->plugins, &iter)) {
		return RZ_CMD_STATUS_ERROR;
	}
	RzEggPlugin **val;
	rz_iterator_foreach(&iter, val) {
		RzEggPlugin *p = *val;
		rz_cons_printf(core->cons, "%s  %6s : %s\n",
			(p->type == RZ_EGG_PLUGIN_SHELLCODE) ? "shc" : "enc", p->name, p->desc);
	}
	rz_iterator_fini(&iter);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_syscall_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	RzBuffer *buf = NULL;
	if (argc > 2) {
		// With syscall parameters specified
		buf = rz_core_syscall(core, argv[1], argv[2]);
	} else {
		// Without any parameters
		buf = rz_core_syscall(core, argv[1], "");
	}
	if (buf) {
		showBuffer(core->cons, buf);
	}
	egg->lang.nsyscalls = 0;
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_type_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_egg_option_set(egg, "egg.shellcode", argv[1]);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_padding_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_egg_option_set(egg, "egg.padding", argv[1]);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_encoder_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_egg_option_set(egg, "key", argv[2]);
	rz_egg_option_set(egg, "egg.encoder", argv[1]);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_reset_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	egg_option(core->cons, egg, "egg.padding", "");
	egg_option(core->cons, egg, "egg.shellcode", "");
	egg_option(core->cons, egg, "egg.encoder", "");
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_egg_show_config_handler(RzCore *core, int argc, const char **argv) {
	RzEgg *egg = rz_core_egg_setup(core);
	if (!egg) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_cons_printf(core->cons, "Configuration options\n");
	int i;
	for (i = 0; RzEggConfigOptions[i]; i++) {
		const char *p = RzEggConfigOptions[i];
		if (rz_egg_option_get(egg, p)) {
			rz_cons_printf(core->cons, "%s : %s\n", p, rz_egg_option_get(egg, p));
		} else {
			rz_cons_printf(core->cons, "%s : %s\n", p, "");
		}
	}
	rz_cons_printf(core->cons, "\nTarget options\n");
	rz_cons_printf(core->cons, "arch : %s\n", rz_core_get_cpu(core));
	rz_cons_printf(core->cons, "os   : %s\n", rz_core_get_os(core));
	rz_cons_printf(core->cons, "bits : %u\n", rz_core_get_bits(core));
	return RZ_CMD_STATUS_OK;
}

#define RZ_EGG_EXPORT_MAX_SIZE (64ULL * 1024 * 1024)

static bool parse_bool_opt(const char *val) {
	return RZ_STR_NE(val, "0") && rz_str_casecmp(val, "false") != 0;
}

static bool parse_export_ranges(RzCore *core, const char *spec, RzVector /*<RzEggExportChunk>*/ *chunks) {
	RzList /*<char *>*/ *parts = rz_str_split_duplist(spec, ",", true);
	if (!parts || rz_list_empty(parts)) {
		rz_list_free(parts);
		return false;
	}
	RzListIter *it;
	char *item;
	rz_list_foreach (parts, it, item) {
		char *colon = strchr(item, ':');
		if (!colon || colon == item || !colon[1]) {
			RZ_LOG_ERROR("core: invalid range '%s' (expected addr:size)\n", item);
			rz_list_free(parts);
			return false;
		}
		*colon = '\0';
		if (!rz_num_is_valid_input(core->num, item) || !rz_num_is_valid_input(core->num, colon + 1)) {
			RZ_LOG_ERROR("core: invalid numeric expression in range '%s:%s'\n", item, colon + 1);
			rz_list_free(parts);
			return false;
		}
		ut64 addr = rz_num_math_ut64(core->num, item);
		ut64 size = rz_num_math_ut64(core->num, colon + 1);
		if (size == 0 || size > RZ_EGG_EXPORT_MAX_SIZE || UT64_ADD_OVFCHK(addr, size)) {
			RZ_LOG_ERROR("core: invalid range size %" PFMT64u " at 0x%" PFMT64x "\n", size, addr);
			rz_list_free(parts);
			return false;
		}
		ut8 *buf = RZ_NEWS0(ut8, (size_t)size);
		if (!buf) {
			rz_list_free(parts);
			return false;
		}
		int nread = rz_io_nread_at(core->io, addr, buf, (size_t)size);
		if (nread != (int)size) {
			RZ_LOG_ERROR("core: failed to read %" PFMT64u " mapped bytes at 0x%" PFMT64x "\n", size, addr);
			free(buf);
			rz_list_free(parts);
			return false;
		}
		RzEggExportChunk ch = {
			.addr = addr,
			.bytes = buf,
			.size = (size_t)size,
		};
		if (!rz_vector_push(chunks, &ch)) {
			free(buf);
			rz_list_free(parts);
			return false;
		}
	}
	rz_list_free(parts);
	return !rz_vector_empty(chunks);
}

static bool parse_export_regs(RzCore *core, const char *spec, RzVector /*<RzEggExportReg>*/ *regs, RzPVector /*<char *>*/ *reg_names) {
	RzList /*<char *>*/ *parts = rz_str_split_duplist(spec, ",", true);
	if (!parts) {
		return false;
	}
	RzListIter *it;
	char *item;
	rz_list_foreach (parts, it, item) {
		char *eq = strchr(item, '=');
		if (!eq || eq == item || !eq[1]) {
			RZ_LOG_ERROR("core: invalid register assignment '%s' (expected reg=val)\n", item);
			rz_list_free(parts);
			return false;
		}
		*eq = '\0';
		char *name = rz_str_trim_dup(item);
		if (RZ_STR_ISEMPTY(name)) {
			free(name);
			rz_list_free(parts);
			return false;
		}
		if (!rz_pvector_push(reg_names, name)) {
			free(name);
			rz_list_free(parts);
			return false;
		}
		if (!rz_num_is_valid_input(core->num, eq + 1)) {
			RZ_LOG_ERROR("core: invalid value '%s' for register '%s'\n", eq + 1, name);
			rz_list_free(parts);
			return false;
		}
		RzEggExportReg reg = {
			.name = name,
			.value = rz_num_math_ut64(core->num, eq + 1),
		};
		if (!rz_vector_push(regs, &reg)) {
			rz_list_free(parts);
			return false;
		}
	}
	rz_list_free(parts);
	return true;
}

static void free_export_chunks(RzVector /*<RzEggExportChunk>*/ *chunks) {
	RzEggExportChunk *ch;
	rz_vector_foreach (chunks, ch) {
		free((void *)ch->bytes);
	}
	rz_vector_fini(chunks);
}

RZ_IPI RzCmdStatus rz_egg_export_runnable_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	RzEggExportConfig cfg = {
		.arch = rz_config_get_string(core->config, "asm.arch"),
		.bits = (int)rz_config_get_integer(core->config, "asm.bits"),
		.big_endian = rz_config_get_bool(core->config, "cfg.bigendian"),
		.out_dir = argv[1],
		.signature = argv[3],
		.compile = true,
	};
	bool arch_override = false;
	bool bits_override = false;

	RzVector /*<RzEggExportChunk>*/ chunks;
	rz_vector_init(&chunks, sizeof(RzEggExportChunk), NULL, NULL);
	RzVector /*<RzEggExportReg>*/ regs;
	rz_vector_init(&regs, sizeof(RzEggExportReg), NULL, NULL);
	RzPVector /*<char *>*/ *reg_names = rz_pvector_new(free);
	if (!reg_names) {
		rz_vector_fini(&chunks);
		rz_vector_fini(&regs);
		return RZ_CMD_STATUS_ERROR;
	}

	if (!parse_export_ranges(core, argv[2], &chunks)) {
		free_export_chunks(&chunks);
		rz_vector_fini(&regs);
		rz_pvector_free(reg_names);
		return RZ_CMD_STATUS_ERROR;
	}

	for (int i = 4; i < argc; i++) {
		const char *arg = argv[i];
		const char *eq = strchr(arg, '=');
		if (!eq || eq == arg) {
			RZ_LOG_ERROR("core: invalid option '%s' (expected key=value)\n", arg);
			free_export_chunks(&chunks);
			rz_vector_fini(&regs);
			rz_pvector_free(reg_names);
			return RZ_CMD_STATUS_ERROR;
		}
		size_t klen = (size_t)(eq - arg);
		const char *val = eq + 1;
		if (rz_str_startswith(arg, "regs=")) {
			if (!parse_export_regs(core, val, &regs, reg_names)) {
				free_export_chunks(&chunks);
				rz_vector_fini(&regs);
				rz_pvector_free(reg_names);
				return RZ_CMD_STATUS_ERROR;
			}
		} else if (rz_str_startswith(arg, "regfile=")) {
			cfg.reg_file = val;
		} else if (rz_str_startswith(arg, "cc=")) {
			cfg.cc = val;
		} else if (rz_str_startswith(arg, "ar=")) {
			cfg.ar = val;
		} else if (rz_str_startswith(arg, "cflags=")) {
			cfg.cflags = val;
		} else if (rz_str_startswith(arg, "compile=")) {
			cfg.compile = parse_bool_opt(val);
		} else if (rz_str_startswith(arg, "arch=")) {
			cfg.arch = val;
			arch_override = true;
		} else if (rz_str_startswith(arg, "bits=")) {
			if (!rz_num_is_valid_input(core->num, val)) {
				RZ_LOG_ERROR("core: invalid bits value '%s'\n", val);
				free_export_chunks(&chunks);
				rz_vector_fini(&regs);
				rz_pvector_free(reg_names);
				return RZ_CMD_STATUS_ERROR;
			}
			cfg.bits = (int)rz_num_math_ut64(core->num, val);
			bits_override = true;
		} else if (rz_str_startswith(arg, "bigendian=")) {
			cfg.big_endian = parse_bool_opt(val);
		} else if (rz_str_startswith(arg, "entry=")) {
			if (!rz_num_is_valid_input(core->num, val)) {
				RZ_LOG_ERROR("core: invalid entry address '%s'\n", val);
				free_export_chunks(&chunks);
				rz_vector_fini(&regs);
				rz_pvector_free(reg_names);
				return RZ_CMD_STATUS_ERROR;
			}
			cfg.has_entry = true;
			cfg.entry_addr = rz_num_math_ut64(core->num, val);
		} else if (rz_str_startswith(arg, "preserve_offsets=")) {
			cfg.preserve_offsets = parse_bool_opt(val);
		} else if (rz_str_startswith(arg, "writable=")) {
			cfg.writable = parse_bool_opt(val);
		} else if (rz_str_startswith(arg, "abi=")) {
			cfg.abi = val;
		} else {
			RZ_LOG_ERROR("core: unknown gx option '%.*s'\n", (int)klen, arg);
			free_export_chunks(&chunks);
			rz_vector_fini(&regs);
			rz_pvector_free(reg_names);
			return RZ_CMD_STATUS_ERROR;
		}
	}

	cfg.chunks = (const RzEggExportChunk *)chunks.a;
	cfg.n_chunks = rz_vector_len(&chunks);
	if ((!arch_override || !bits_override) && cfg.n_chunks > 0) {
		int first_bits = 0;
		const char *first_arch = NULL;
		rz_core_arch_bits_at(core, cfg.chunks[0].addr, &first_bits, &first_arch);
		if (!arch_override && RZ_STR_ISNOTEMPTY(first_arch)) {
			cfg.arch = first_arch;
		}
		if (!bits_override && first_bits > 0) {
			cfg.bits = first_bits;
		}
		if (!bits_override) {
			for (size_t ci = 1; ci < cfg.n_chunks; ci++) {
				int ch_bits = 0;
				rz_core_arch_bits_at(core, cfg.chunks[ci].addr, &ch_bits, NULL);
				if (ch_bits > 0 && ch_bits != cfg.bits) {
					RZ_LOG_ERROR("core: gx chunks span mixed bit widths (%d vs %d); pass bits= to override\n",
						cfg.bits, ch_bits);
					free_export_chunks(&chunks);
					rz_vector_fini(&regs);
					rz_pvector_free(reg_names);
					return RZ_CMD_STATUS_ERROR;
				}
			}
		}
	}
	cfg.regs = (const RzEggExportReg *)regs.a;
	cfg.n_regs = rz_vector_len(&regs);
	ut64 entry_addr = cfg.has_entry ? cfg.entry_addr : cfg.chunks[0].addr;

	RzEggExportResult *res = rz_egg_export_runnable(&cfg);
	free_export_chunks(&chunks);
	rz_vector_fini(&regs);
	rz_pvector_free(reg_names);
	if (!res) {
		return RZ_CMD_STATUS_ERROR;
	}

	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_ks(pj, "symbol", res->symbol);
		pj_ks(pj, "arch", res->arch ? res->arch : cfg.arch);
		pj_ki(pj, "bits", res->bits ? res->bits : cfg.bits);
		pj_kb(pj, "big_endian", cfg.big_endian);
		pj_kn(pj, "entry", entry_addr);
		pj_kn(pj, "bytes", (ut64)res->total_bytes);
		pj_ks(pj, "asm", res->asm_path);
		pj_ks(pj, "header", res->header_path);
		pj_ks(pj, "main", res->main_path);
		if (res->object_path) {
			pj_ks(pj, "object", res->object_path);
		}
		if (res->library_path) {
			pj_ks(pj, "library", res->library_path);
		}
		if (res->binary_path) {
			pj_ks(pj, "binary", res->binary_path);
		}
		pj_end(pj);
	} else {
		rz_cons_printf(core->cons, "symbol: %s (%" PFMTSZu " bytes)\n", res->symbol, res->total_bytes);
		rz_cons_printf(core->cons, "asm: %s\n", res->asm_path);
		rz_cons_printf(core->cons, "header: %s\n", res->header_path);
		rz_cons_printf(core->cons, "main: %s\n", res->main_path);
		if (res->object_path) {
			rz_cons_printf(core->cons, "object: %s\n", res->object_path);
		}
		if (res->library_path) {
			rz_cons_printf(core->cons, "library: %s\n", res->library_path);
		}
		if (res->binary_path) {
			rz_cons_printf(core->cons, "binary: %s\n", res->binary_path);
		}
	}

	rz_egg_export_result_free(res);
	return RZ_CMD_STATUS_OK;
}
