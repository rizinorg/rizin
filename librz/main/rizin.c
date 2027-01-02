// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#define UNCOLORIZE_NONTTY 0

#include <rz_core.h>
#include <rz_demangler.h>
#include <rz_project.h>
#include <rz_flirt.h>
#include <rz_socket.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#if __WINDOWS__
#include <io.h>
#include <rz_windows.h>
#else
#include <signal.h>
#include <unistd.h>
#endif

enum {
	RZ_MAIN_LONG_CMD_CATALOG = RZ_GETOPT_LONG_BASE,
};

static bool is_valid_gdb_file(RzCoreFile *fh) {
	RzIODesc *d = fh && fh->core ? rz_io_desc_get(fh->core->io, fh->fd) : NULL;
	return d && strncmp(d->name, "gdb://", 6);
}

static bool is_valid_dmp_file(RzCoreFile *fh) {
	RzIODesc *d = fh && fh->core ? rz_io_desc_get(fh->core->io, fh->fd) : NULL;
	return d && strncmp(d->name, "dmp://", 6);
}

static char *download_gdb_remote_file(RzIODesc *iod, const char *remote_path) {
	if (!iod || RZ_STR_ISEMPTY(remote_path)) {
		return NULL;
	}
	char *local_path = NULL;
	int fd = rz_file_mkstemp("gdbexe", &local_path);
	if (fd == -1 || !local_path) {
		free(local_path);
		return NULL;
	}
	close(fd);
	if (!rz_io_desc_download_file(iod, remote_path, local_path)) {
		rz_file_rm(local_path);
		RZ_FREE(local_path);
	}
	return local_path;
}

static char *get_file_in_cur_dir(const char *filepath) {
	filepath = rz_file_basename(filepath);
	if (rz_file_exists(filepath) && !rz_file_is_directory(filepath)) {
		return rz_file_abspath(filepath);
	}
	return NULL;
}

static int rz_main_version_verify(int show) {
	int i, ret;
	typedef const char *(*vc)();
	const char *base = RZ_VERSION;
	struct vcs_t {
		const char *name;
		vc callback;
	} vcs[] = {
		{ "rz_lib", rz_lib_version },
		{ "rz_egg", rz_egg_version },
		{ "rz_arch", rz_arch_version },
		{ "rz_bin", rz_bin_version },
		{ "rz_cons", rz_cons_version },
		{ "rz_flag", rz_flag_version },
		{ "rz_core", rz_core_version },
		{ "rz_crypto", rz_crypto_version },
		{ "rz_debug", rz_debug_version },
		{ "rz_main", rz_main_version },
		{ "rz_hash", rz_hash_version },
		{ "rz_io", rz_io_version },
#if !USE_LIB_MAGIC
		{ "rz_magic", rz_magic_version },
#endif
		{ "rz_reg", rz_reg_version },
		{ "rz_sign", rz_sign_version },
		{ "rz_search", rz_search_version },
		{ "rz_syscall", rz_syscall_version },
		{ "rz_util", rz_util_version },
		{ "rz_diff", rz_diff_version },
		{ "rz_demangler", rz_demangler_version },
		/* ... */
		{ NULL, NULL }
	};

	if (show) {
		printf("%s  rizin\n", base);
	}
	for (i = ret = 0; vcs[i].name; i++) {
		struct vcs_t *v = &vcs[i];
		const char *name = v->callback();
		if (!ret && strcmp(base, name)) {
			ret = 1;
		}
		if (show) {
			printf("%s  %s\n", name, v->name);
		}
	}
	if (ret) {
		if (show) {
			eprintf("WARNING: rizin library versions mismatch!\n");
		} else {
			eprintf("WARNING: rizin library versions mismatch! See rizin -V\n");
		}
	}
	return ret;
}

static int main_help(RZ_BORROW RZ_NONNULL RzCore *core, int line) {
	rz_return_val_if_fail(core, 1);
	if (line < 2) {
		printf("%s%s", Color_CYAN, "Usage: ");
		printf(Color_RESET "rizin [-ACdfLMnNqStuvwzX] [-P patch] [-p prj] [-a arch] [-b bits] [-i file]\n"
				   "             [-s addr] [-B baddr] [-m maddr] [-c cmd] [-e k=v] file|pid|-|--|=\n");
	}
	if (line != 1) {
		const char *options[] = {
			// clang-format off
			"--",          "",          "Run rizin without opening any file",
			"=",           "",          "Same as 'rizin malloc://512'",
			"- ",          "",          "Read file from stdin",
			"-=",          "",          "Perform R=! command to run all commands remotely",
			"-0",          "",          "Print \\x00 after init and every command",
			"-1",          "",          "Redirect stderr to stdout",
			"-2",          "",          "Close stderr file descriptor (silent warning messages)",
			"-a",          "arch",      "Set asm.arch",
			"-A",          "",          "Run 'aaa' command to analyze all referenced code",
			"-b",          "bits",      "Set asm.bits",
			"-B",          "baddr",     "Set base address for PIE binaries",
			"-c",          "'cmd..'",   "Execute rizin command",
			"-C",          "",          "File is host:port (alias for -cR+http://%%s/cmd/)",
			"--cmd-catalog", "[json]",  "Print command tree catalog and exit",
			"-d",          "",          "Debug the executable 'file' or running process 'pid'",
			"-D",          "backend",   "Enable debug mode (e cfg.debug=true)",
			"-e",          "k=v",       "Evaluate config var",
			"-E",          "endian",    "Endianness -E big or -E little",
			"-f",          "",          "Block size = file size",
			"-F",          "binplug",   "Force to use that rbin plugin",
			"-h, -hh",     "",          "Show help message, -hh for long",
			"-H",          "[var]",     "Display variable",
			"-i",          "file",      "Run script file",
			"-I",          "file",      "Run script file before the file is opened",
			"-k",          "OS/kern",   "Set asm.os (linux, macos, w32, netbsd, ...)",
			"-l",          "lib",       "Load plugin file",
			"-L",          "",          "List supported IO plugins",
			"-m",          "addr",      "Map file at given address (loadaddr)",
			"-M",          "",          "Do not demangle symbol names",
			"-n, -nn",     "",          "Load as raw, no RzBin info (-nn only load bin structures)",
			"-N",          "",          "Do not load user settings and scripts",
			"-NN",         "",          "Do not load any script or plugin",
			"-q",          "",          "Quiet mode (no prompt) and quit after -i and -c",
			"-qq",         "",          "Quiet mode (no prompt) and force quit",
			"-p",          "p.rzdb",    "Load project file",
			"-r",          "rz-run",    "Specify rz-run profile to load (same as -e dbg.profile=X)",
			"-R",          "rule",      "Specify custom rz-run directive",
			"-s",          "addr",      "Initial seek",
			"-T",          "",          "Do not compute file hashes",
			"-u",          "",          "Set bin.filter=false to get raw sym/sec/cls names",
			"-v, -V",      "",          "Show rizin version (-V show lib versions)",
			"-w",          "",          "Open file in write mode",
			"-x",          "",          "Open without exec-flag (asm.emu will not work), See io.exec",
			"-X",          "",          "Same as -e bin.usextr=false (useful for dyldcache)",
			"-z, -zz",     "",          "Do not load strings or load them even in raw",
			// clang-format on
		};
		rz_print_colored_help(options, RZ_ARRAY_SIZE(options), false);
	}
	if (line == 2) {
		char *datahome = rz_path_home_prefix(RZ_DATADIR);
		char *incdir = rz_path_incdir(core->sys_path);
		char *libdir = rz_path_libdir(core->sys_path);
		char *home_rc = rz_path_home_rc();
		char *home_config_rc = rz_path_home_config_rc();
		char *home_config_rcdir = rz_path_home_config_rcdir();
		char *system_rc = rz_path_system_rc(core->sys_path);
		char *binrc_dir = rz_path_home_prefix(RZ_BINRC);
		char *binrc = rz_file_path_join(binrc_dir, "bin-<format>");
		char *system_magic = rz_path_system(core->sys_path, RZ_SDB_MAGIC);
		char *home_plugins = rz_path_home_prefix(RZ_PLUGINS);
		char *system_plugins = rz_path_system(core->sys_path, RZ_PLUGINS);
		char *extra_plugins = rz_path_extra(RZ_PLUGINS);
		char *system_sigdb = rz_path_system(core->sys_path, RZ_SIGDB);
		char *extra_sigdb = rz_path_extra(RZ_SIGDB);
		const char *dirPrefix = rz_path_prefix(core->sys_path);
		char *extra_prefix = rz_path_extra(NULL);
		// clang-format off
		printf(
			"Scripts:\n"
			" system       %s\n"
			" user         %s %s (and %s)\n"
			" file         ${filename}.rz\n"
			"Plugins:\n"
			" binrc            %s (elf, elf64, mach0, ..)\n"
			" RZ_USER_PLUGINS  %s\n"
			" RZ_LIB_PLUGINS   %s\n"
			" RZ_EXTRA_PLUGINS %s\n"
			"Environment:\n"
			" ANSICON             ansicon's W & H of the buffer and w & h of the window in the form of: \"WxH (wxh)\"\n"
			" DEBUGINFOD_URLS     e bin.dbginfo.debuginfod_urls - use alternative debuginfod server\n"
			" COLUMNS             terminal columns to use\n"
			" RZ_ABORTLEVEL       target log level/severity when to abort (0:DEBUG, 1:VERBOSE, 2:INFO, 3:WARN, 4:ERROR, 5:FATAL)\n"
			" RZ_COLOR            enables/disables colors support (0: none, 1: ansi, 2: 256, 3: truecolor)\n"
			" RZ_CURL             whether to use curl (for SSL support)\n"
			" RZ_DEBUG            if defined, show error messages and crash signal\n"
			" RZ_DEBUG_ASSERT     set a breakpoint when hitting an assert\n"
			" RZ_DEBUG_TOOL       debug tool to use when showing error messages and crash signal\n"
			" RZ_DYLDCACHE_FILTER dyld cache filter (MacOS dynamic libraries location(s) at runtime)\n"
			" RZ_HTTP_AUTHFILE    HTTP Authentification user file\n"
			" RZ_LOGCOLORS        should the log output use colors\n"
			" RZ_LOGFILE          logging output filename/path\n"
			" RZ_LOGLEVEL         target log level/severity (0:DEBUG, 1:VERBOSE, 2:INFO, 3:WARN, 4:ERROR, 5:FATAL)\n"
			" RZ_LOGSHOWSOURCES   should the log output contain src info (filename:lineno)\n"
			" RZ_PIPE_IN          rzpipe cmd input (file descriptor)\n"
			" RZ_PIPE_OUT         rzpipe cmd output (file descriptor)\n"
			" RZ_MAGICPATH        %s\n"
			" RZ_NOPLUGINS        do not load rizin shared plugins\n"
			" RZ_RCFILE           %s (user preferences, batch script)\n"
			" RZ_DATAHOME         %s\n"
			" RZ_VERSION          contains the current version of rizin\n"
			" SFLIBPATH           SFLib syscall library path\n"
			"Paths:\n"
			" RZ_PREFIX       %s\n"
			" RZ_EXTRA_PREFIX %s\n"
			" RZ_INCDIR       %s\n"
			" RZ_LIBDIR       %s\n"
			" RZ_SIGDB        %s\n"
			" RZ_EXTRA_SIGDB  %s\n"
			" RZ_LIBEXT       " RZ_LIB_EXT "\n",
			system_rc,
			home_rc, home_config_rc, home_config_rcdir,
			binrc,
			home_plugins,
			system_plugins,
			rz_str_get(extra_plugins),
			system_magic,
			home_rc,
			datahome,
			dirPrefix,
			rz_str_get(extra_prefix),
			incdir,
			libdir,
			system_sigdb,
			rz_str_get(extra_sigdb));
		// clang-format on
		free(datahome);
		free(incdir);
		free(libdir);
		free(home_rc);
		free(home_config_rc);
		free(home_config_rcdir);
		free(system_rc);
		free(binrc_dir);
		free(binrc);
		free(system_magic);
		free(home_plugins);
		free(system_plugins);
		free(extra_plugins);
		free(system_sigdb);
		free(extra_sigdb);
		free(extra_prefix);
	}
	return 0;
}

static int main_print_var(RZ_BORROW RZ_NONNULL RzCore *core, const char *var_name) {
	rz_return_val_if_fail(core, 1);
	int i = 0;
	const char *prefix = rz_path_prefix(core->sys_path);
	char *extra_prefix = rz_path_extra(NULL);
	char *incdir = rz_path_incdir(core->sys_path);
	char *libdir = rz_path_libdir(core->sys_path);
	char *confighome = rz_path_home_config();
	char *datahome = rz_path_home_prefix(RZ_DATADIR);
	char *cachehome = rz_path_home_cache();
	char *homeplugins = rz_path_home_prefix(RZ_PLUGINS);
	char *sigdbdir = rz_path_system(core->sys_path, RZ_SIGDB);
	char *extrasigdbdir = rz_path_extra(RZ_SIGDB);
	char *plugins = rz_path_system(core->sys_path, RZ_PLUGINS);
	char *extraplugins = rz_path_extra(RZ_PLUGINS);
	char *magicpath = rz_path_system(core->sys_path, RZ_SDB_MAGIC);
	const char *is_portable = RZ_IS_PORTABLE ? "1" : "0";
	struct rizin_var_t {
		const char *name;
		const char *value;
	} rz_vars[] = {
		{ "RZ_VERSION", RZ_VERSION },
		{ "RZ_PREFIX", prefix },
		{ "RZ_EXTRA_PREFIX", rz_str_get(extra_prefix) },
		{ "RZ_MAGICPATH", magicpath },
		{ "RZ_INCDIR", incdir },
		{ "RZ_LIBDIR", libdir },
		{ "RZ_SIGDB", sigdbdir },
		{ "RZ_EXTRA_SIGDB", rz_str_get(extrasigdbdir) },
		{ "RZ_LIBEXT", RZ_LIB_EXT },
		{ "RZ_CONFIGHOME", confighome },
		{ "RZ_DATAHOME", datahome },
		{ "RZ_CACHEHOME", cachehome },
		{ "RZ_LIB_PLUGINS", plugins },
		{ "RZ_EXTRA_PLUGINS", rz_str_get(extraplugins) },
		{ "RZ_USER_PLUGINS", homeplugins },
		{ "RZ_IS_PORTABLE", is_portable },
		{ NULL, NULL }
	};
	int delta = 0;
	if (var_name && strncmp(var_name, "RZ_", 3)) {
		delta = 3;
	}
	if (var_name) {
		while (rz_vars[i].name) {
			if (!strcmp(rz_vars[i].name + delta, var_name)) {
				printf("%s\n", rz_vars[i].value);
				break;
			}
			i++;
		}
	} else {
		while (rz_vars[i].name) {
			printf("%s=%s\n", rz_vars[i].name, rz_vars[i].value);
			i++;
		}
	}
	free(incdir);
	free(libdir);
	free(confighome);
	free(datahome);
	free(cachehome);
	free(homeplugins);
	free(sigdbdir);
	free(extrasigdbdir);
	free(extraplugins);
	free(plugins);
	free(magicpath);
	free(extra_prefix);
	return 0;
}

// `q` returns RZ_CMD_STATUS_EXIT, which is not a failure
static inline bool cmd_status_is_error(RzCmdStatus status) {
	return status != RZ_CMD_STATUS_OK && status != RZ_CMD_STATUS_EXIT;
}

/**
 * \brief Run the scripts and then the commands given on the command line.
 *
 * \param core RzCore instance
 * \param cmds Commands given with -c, can be NULL
 * \param files Scripts given with -i or -I, can be NULL
 * \param quiet Whether the batch mode (-q) is enabled
 * \param do_analysis Whether an analysis was requested with -A
 * \param had_error Set to true when a script or a command fails
 * \return true if Rizin should quit right after running the commands, false otherwise.
 */
static bool run_commands(RzCore *core, RzList /*<char *>*/ *cmds, RzList /*<char *>*/ *files, bool quiet, int do_analysis, RZ_NONNULL RZ_OUT bool *had_error) {
	RzListIter *iter;
	const char *cmdn;
	const char *file;
	int ret;
	/* -i */
	rz_list_foreach (files, iter, file) {
		if (!rz_file_exists(file)) {
			RZ_LOG_ERROR("Script '%s' not found.\n", file);
			*had_error = true;
			goto beach;
		}
		ret = rz_core_run_script(core, file);
		if (ret == -2) {
			RZ_LOG_ERROR("[c] Cannot open '%s'\n", file);
		}
		if (ret <= 0) {
			*had_error = true;
		}
		if (ret < 0 || (ret == 0 && quiet)) {
			rz_cons_flush(core->cons);
			// -q quits after the scripts, a failed one must not make it read stdin
			return true;
		}
	}
	/* -c */
	rz_list_foreach (cmds, iter, cmdn) {
		RzCmdStatus status = rz_core_cmd_lines_rzshell(core, cmdn);
		// A line ending with `q` returns RZ_CMD_STATUS_EXIT even if a command failed before
		if (cmd_status_is_error(status == RZ_CMD_STATUS_EXIT ? core->last_cmd_status : status)) {
			*had_error = true;
		}
		rz_cons_flush(core->cons);
	}
beach:
	if (quiet) {
		if (do_analysis) {
			return true;
		}
		if (cmds && !rz_list_empty(cmds)) {
			return true;
		}
		if (!rz_list_empty(files)) {
			return true;
		}
	}
	return false;
}

static bool mustSaveHistory(RzCore *r) {
	RzConfig *c = r->config;
	if (!rz_config_get_i(c, "scr.histsave")) {
		return false;
	}
	if (!rz_cons_is_interactive(r->cons)) {
		return false;
	}
	return true;
}

// Try to set the correct scr.color for the current terminal.
static void set_color_default(RzCore *r) {
	// Honor native RZ_COLOR before terminal auto-detection, while still
	// allowing later CLI -e scr.color=..., -0, and rizinrc overrides.
	char *rz_color = rz_sys_getenv("RZ_COLOR");
	if (rz_is_valid_input_num_value(NULL, rz_color)) {
		rz_config_set_i(r->config, "scr.color", rz_num_math_ut64(NULL, rz_color));
		free(rz_color);
		return;
	}
	free(rz_color);
#ifdef __WINDOWS__
	char *alacritty = rz_sys_getenv("ALACRITTY_LOG");
	if (alacritty) {
		// Despite the setting of env vars to the contrary, Alacritty on
		// Windows may not actually support >16 colors out-of-the-box
		// (https://github.com/jwilm/alacritty/issues/1662).
		// TODO: Windows 10 version check.
		rz_config_set_i(r->config, "scr.color", COLOR_MODE_16);
		free(alacritty);
		return;
	}
#endif
	char *tmp = rz_sys_getenv("COLORTERM");
	if (tmp) {
		if ((rz_str_endswith(tmp, "truecolor") || rz_str_endswith(tmp, "24bit"))) {
			rz_config_set_i(r->config, "scr.color", COLOR_MODE_16M);
		}
	} else {
		tmp = rz_sys_getenv("TERM");
		if (!tmp) {
			return;
		}
		if (rz_str_endswith(tmp, "truecolor") || rz_str_endswith(tmp, "24bit")) {
			rz_config_set_i(r->config, "scr.color", COLOR_MODE_16M);
		} else if (rz_str_endswith(tmp, "256color")) {
			rz_config_set_i(r->config, "scr.color", COLOR_MODE_256);
		} else if (!strcmp(tmp, "dumb")) {
			// Dumb terminals don't get color by default.
			rz_config_set_i(r->config, "scr.color", COLOR_MODE_DISABLED);
		}
	}
	free(tmp);
}

/**
 * \brief Loads the file as a raw binary (`any` format) without applying its information.
 *
 * Used by `-n` and `-nn`: no format is parsed and nothing is applied to the core (maps, flags,
 * `asm.*`), but the file has a current RzBinFile, which commands such as `B` need.
 *
 * \param core    The RzCore with the opened file.
 * \param iod     The RzIODesc of the opened file.
 * \param mapaddr The address where the file is mapped.
 */
static void load_raw_bin_file(RZ_NONNULL RzCore *core, RZ_NONNULL RzIODesc *iod, ut64 mapaddr) {
	RzBinOptions opt;
	rz_core_bin_options_init(core, &opt, iod->fd, mapaddr, 0);
	opt.pluginname = "any";
	RzBinFile *bf = rz_bin_open_io(core->bin, &opt);
	if (!bf) {
		RZ_LOG_WARN("rizin: cannot load '%s' as a raw binary.\n", iod->name);
		return;
	}
	rz_core_bin_set_cur(core, bf);
}

static bool has_file_arg(int argc, const char **argv, RzGetopt *opt) {
	return (argc >= 2 && argv[opt->ind] && strcmp(argv[opt->ind], "--")) || ((!strcmp(argv[opt->ind - 1], "--") && argv[opt->ind]));
}

static int run_batch_worker(const char *argv0);

RZ_API int rz_main_rizin(int argc, const char **argv) {
	if (argc == 2 && RZ_STR_EQ(argv[1], "--batch-worker")) {
		return run_batch_worker(argv[0]);
	}
	RzCore *r;
	bool forcequit = false;
	bool cmd_had_error = false;
	bool haveRarunProfile = false;
	RzListIter *iter;
	int do_analysis = 0;
	char *cmdn, *tmp;
	RzCoreFile *fh = NULL;
	RzIODesc *iod = NULL;
	const char *prj = NULL;
	int debug = 0;
	int zflag = 0;
	bool do_connect = false;
	bool fullfile = false;
	bool zerosep = false;
	int help = 0;
	enum { LOAD_BIN_ALL,
		LOAD_BIN_NOTHING,
		LOAD_BIN_STRUCTURES_ONLY } load_bin = LOAD_BIN_ALL;
	bool run_rc = true;
	int ret, c, perms = RZ_PERM_RX;
	ut64 baddr = UT64_MAX;
	ut64 seek = UT64_MAX;
	bool do_list_io_plugins = false;
	bool do_print_cmd_tree_json = false;
	char *file = NULL;
	char *pfile = NULL;
	char *gdb_downloaded_exe = NULL;
	const char *asmarch = NULL;
	const char *asmos = NULL;
	const char *forcebin = NULL;
	const char *asmbits = NULL;
	char *customRarunProfile = NULL;
	ut64 mapaddr = 0LL;
	bool quiet = false;
	int is_gdb = false;
	ut32 endianness = RZ_SYS_ENDIAN_NONE;
	const char *s_seek = NULL;
	bool compute_hashes = true;
	RzList *cmds = rz_list_new();
	RzList *evals = rz_list_new();
	RzList *files = rz_list_new();
	RzList *prefiles = rz_list_new();
	RzCmdStateOutput state = { 0 };

	setlocale(LC_CTYPE, "");

#define LISTS_FREE() \
	{ \
		rz_list_free(cmds); \
		cmds = NULL; \
		rz_list_free(evals); \
		evals = NULL; \
		rz_list_free(files); \
		files = NULL; \
		rz_list_free(prefiles); \
		prefiles = NULL; \
	}

	bool stderr2stdout = false;
	bool noStderr = false;

#ifdef __UNIX
	sigset_t sigBlockMask;
	sigemptyset(&sigBlockMask);
	sigaddset(&sigBlockMask, SIGWINCH);
	rz_signal_sigmask(SIG_BLOCK, &sigBlockMask, NULL);
#endif

	rz_sys_env_init();
	// Create rz-run profile with startup environ
	char **env = rz_sys_get_environ();
	char *envprofile = rz_run_get_environ_profile(env);

	r = rz_core_new();
	if (!r) {
		RZ_LOG_ERROR("Cannot initialize RzCore\n");
		LISTS_FREE();
		free(envprofile);
		return 1;
	}
	r->rz_main_rizin = rz_main_rizin;
	r->rz_main_rz_diff = rz_main_rz_diff;
	r->rz_main_rz_find = rz_main_rz_find;
	r->rz_main_rz_bin = rz_main_rz_bin;
	r->rz_main_rz_gg = rz_main_rz_gg;
	r->rz_main_rz_asm = rz_main_rz_asm;
	r->rz_main_rz_ax = rz_main_rz_ax;

	r->io->envprofile = envprofile;

	rz_core_task_sync_begin(&r->tasks);
	// HACK TO PERMIT '#!/usr/bin/rz - -i' hashbangs
	if (argc > 2 && !strcmp(argv[1], "-") && !strcmp(argv[2], "-i")) {
		argv[1] = argv[0];
		argc--;
		argv++;
	}

	// -H option without argument
	if (argc == 2 && !strcmp(argv[1], "-H")) {
		main_print_var(r, NULL);
		LISTS_FREE();
		rz_core_task_sync_end(&r->tasks);
		rz_core_free(r);
		return 0;
	}

	set_color_default(r);
	bool load_l = true;
	char *debugbackend = rz_str_dup("native");

	RzPVector cmd_catalog_values;
	rz_pvector_init(&cmd_catalog_values, NULL);
	rz_pvector_push(&cmd_catalog_values, "json");
	RzGetoptLong cmd_catalog = {
		"cmd-catalog", RZ_MAIN_LONG_CMD_CATALOG, &cmd_catalog_values, "json"
	};
	RzVector rizin_longopts;
	rz_vector_init(&rizin_longopts, sizeof(RzGetoptLong), NULL, NULL);
	rz_vector_push(&rizin_longopts, &cmd_catalog);

	RzGetopt opt;
	rz_getopt_init_long(&opt, argc, argv, "=012AMCwxfF:H:hm:E:e:nk:NdqQs:p:b:B:a:Lui:I:l:R:r:c:D:vVSTzuXt", &rizin_longopts);
	while (argc >= 2 && (c = rz_getopt_next(&opt)) != -1) {
		switch (c) {
		case '-':
			RZ_LOG_ERROR("%c: invalid combinations of argument flags - %s\n", opt.opt, opt.argv[2]);
			ret = 1;
			goto beach;
			break;
		case RZ_MAIN_LONG_CMD_CATALOG:
			do_print_cmd_tree_json = true;
			break;
		case '?':
			if (opt.opt == '-') {
				ret = 1;
				goto beach;
			}
			help++;
			break;
		case '=':
			RZ_FREE(r->cmdremote);
			r->cmdremote = rz_str_dup("");
			break;
		case '1':
			stderr2stdout = true;
			break;
		case '2':
			noStderr = true;
			break;
		case '0':
			zerosep = true;
			/* implicit -q */
			rz_config_set(r->config, "scr.interactive", "false");
			rz_config_set(r->config, "scr.prompt", "false");
			rz_config_set_i(r->config, "scr.color", COLOR_MODE_DISABLED);
			quiet = true;
			break;
		case 'u':
			rz_config_set(r->config, "bin.filter", "false");
			break;
		case 'a':
			asmarch = opt.arg;
			break;
		case 'z':
			zflag++;
			break;
		case 'A':
			do_analysis += do_analysis ? 1 : 2;
			break;
		case 'b':
			asmbits = opt.arg;
			break;
		case 'B':
			baddr = rz_num_math(r->num, opt.arg);
			break;
		case 'X':
			rz_config_set(r->config, "bin.usextr", "false");
			break;
		case 'c':
			rz_list_append(cmds, (void *)opt.arg);
			break;
		case 'C':
			do_connect = true;
			break;
#if DEBUGGER
		case 'd': debug = 1; break;
#else
		case 'd':
			RZ_LOG_ERROR("Sorry. No debugger backend available.\n");
			ret = 1;
			goto beach;
#endif
		case 'D': {
			debug = 2;
			free(debugbackend);
			debugbackend = rz_str_dup(opt.arg);
			RzCmdStateOutput state = { 0 };
			rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIET, r);
			if (!strcmp(opt.arg, "?")) {
				rz_core_debug_plugins_print(r, &state);
				rz_cmd_state_output_print(&state, r->cons);
				rz_cmd_state_output_fini(&state);
				rz_cons_flush(r->cons);
				ret = 0;
				goto beach;
			}
			break;
		}
		case 'e':
			if (!strcmp(opt.arg, "q")) {
				rz_core_cmd0(r, "eq");
			} else if (rz_str_startswith(opt.arg, "asm.arch")) {
				RZ_LOG_ERROR("use -a argument for setting the arch name\n");
				ret = 1;
				goto beach;
			} else if (rz_str_startswith(opt.arg, "asm.bits")) {
				RZ_LOG_ERROR("use -b argument for setting the arch bits\n");
				ret = 1;
				goto beach;
			} else if (rz_str_startswith(opt.arg, "asm.os")) {
				RZ_LOG_ERROR("use -k argument for setting the OS/kern\n");
				ret = 1;
				goto beach;
			} else if (rz_str_startswith(opt.arg, "cfg.bigendian")) {
				RZ_LOG_ERROR("use -E argument for setting the endianness\n");
				ret = 1;
				goto beach;
			} else {
				rz_config_eval(r->config, (void *)opt.arg);
				rz_list_append(evals, (void *)opt.arg);
			}
			break;
		case 'E':
			if (RZ_STR_EQ(opt.arg, "big")) {
				endianness = RZ_SYS_ENDIAN_BIG;
			} else if (RZ_STR_EQ(opt.arg, "little")) {
				endianness = RZ_SYS_ENDIAN_LITTLE;
			} else {
				RZ_LOG_ERROR("Invalid endianness value '%s'\n", opt.arg);
				ret = 1;
				goto beach;
			}
			break;
		case 'f':
			fullfile = true;
			break;
		case 'F':
			forcebin = opt.arg;
			break;
		case 'h':
			help++;
			break;
		case 'H':
			main_print_var(r, opt.arg);
			ret = 0;
			goto beach;
		case 'i':
			if (RZ_STR_ISEMPTY(opt.arg)) {
				RZ_LOG_ERROR("Cannot open empty script path\n");
				ret = 1;
				goto beach;
			}
			rz_list_append(files, (void *)opt.arg);
			break;
		case 'I':
			if (RZ_STR_ISEMPTY(opt.arg)) {
				RZ_LOG_ERROR("Cannot open empty script path\n");
				ret = 1;
				goto beach;
			}
			rz_list_append(prefiles, (void *)opt.arg);
			break;
		case 'k':
			asmos = opt.arg;
			break;
		case 'l':
			rz_lib_open(r->lib, opt.arg);
			break;
		case 'L':
			do_list_io_plugins = true;
			break;
		case 'm':
			mapaddr = rz_num_math(r->num, opt.arg);
			s_seek = opt.arg;
			rz_config_set_i(r->config, "file.offset", mapaddr);
			break;
		case 'M':
			rz_config_set(r->config, "bin.demangle", "false");
			break;
		case 'n':
			if (load_bin == LOAD_BIN_ALL) { // "-n"
				load_bin = LOAD_BIN_NOTHING;
			} else if (load_bin == LOAD_BIN_NOTHING) { // second n => "-nn"
				load_bin = LOAD_BIN_STRUCTURES_ONLY;
			}
			rz_config_set(r->config, "file.info", "false");
			break;
		case 'N':
			if (run_rc) {
				run_rc = false;
			} else {
				load_l = false;
			}
			break;
		case 'p':
			prj = *opt.arg ? opt.arg : NULL;
			break;
		case 'q':
			rz_config_set(r->config, "scr.interactive", "false");
			rz_config_set(r->config, "scr.prompt", "false");
			rz_config_set(r->config, "cfg.fortunes", "false");
			if (quiet) {
				forcequit = true;
			}
			quiet = true;
			break;
		case 'r':
			if (RZ_STR_ISEMPTY(opt.arg)) {
				RZ_LOG_ERROR("Cannot open empty rz-run profile path\n");
				ret = 1;
				goto beach;
			}
			haveRarunProfile = true;
			rz_config_set(r->config, "dbg.profile", opt.arg);
			break;
		case 'R':
			customRarunProfile = rz_str_appendf(customRarunProfile, "%s\n", opt.arg);
			break;
		case 's':
			s_seek = opt.arg;
			break;
		case 'T':
			compute_hashes = false;
			break;
		case 'v':
			if (quiet) {
				printf("%s\n", RZ_VERSION);
				LISTS_FREE();
				RZ_FREE(debugbackend);
				free(customRarunProfile);
				ret = 0;
				goto beach;
			} else {
				rz_main_version_verify(0);
				LISTS_FREE();
				RZ_FREE(debugbackend);
				free(customRarunProfile);
				ret = rz_main_version_print(r->sys_path, "rizin");
				goto beach;
			}
		case 'V':
			ret = rz_main_version_verify(1);
			goto beach;
		case 'w':
			perms |= RZ_PERM_W;
			break;
		case 'x':
			perms &= ~RZ_PERM_X;
			rz_config_set(r->config, "io.exec", "false");
			break;
		default:
			help++;
		}
	}
	if (stderr2stdout && -1 == dup2(1, 2)) {
		RZ_LOG_ERROR("stderr2stdout: Failed to dup2 stderr\n");
		LISTS_FREE();
		RZ_FREE(debugbackend);
		ret = 1;
		goto beach;
	}
	if (noStderr) {
		if (-1 == close(2)) {
			RZ_LOG_ERROR("Failed to close stderr\n");
			LISTS_FREE();
			RZ_FREE(debugbackend);
			ret = 1;
			goto beach;
		}
		const char nul[] = RZ_SYS_DEVNULL;
		int new_stderr = open(nul, O_RDWR);
		if (-1 == new_stderr) {
			RZ_LOG_ERROR("Failed to open %s\n", nul);
			LISTS_FREE();
			RZ_FREE(debugbackend);
			ret = 1;
			goto beach;
		}
		if (2 != new_stderr) {
			if (-1 == dup2(new_stderr, 2)) {
				RZ_LOG_ERROR("Failed to dup2 stderr\n");
				LISTS_FREE();
				RZ_FREE(debugbackend);
				ret = 1;
				goto beach;
			}
			if (-1 == close(new_stderr)) {
				RZ_LOG_ERROR("Failed to close %s\n", nul);
				LISTS_FREE();
				RZ_FREE(debugbackend);
				ret = 1;
				goto beach;
			}
		}
	}
	{
		const char *dbg_profile = rz_config_get(r->config, "dbg.profile");
		if (dbg_profile && *dbg_profile) {
			char *msg = rz_file_slurp(dbg_profile, NULL);
			if (msg) {
				char *program = strstr(msg, "program=");
				if (program) {
					program += 8;
					char *p = 0;
					p = strstr(program, "\r\n");
					if (!p) {
						p = strchr(program, '\n');
					}
					if (p) {
						*p = 0;
						pfile = rz_str_dup(program);
					}
				}
				free(msg);
			} else {
				eprintf("Cannot read dbg.profile '%s'\n", dbg_profile);
				pfile = NULL; // rz_str_dup ("");
			}
		} else {
			pfile = rz_str_dup(argv[opt.ind]);
		}
	}

	if (pfile && !*pfile) {
		RZ_LOG_ERROR("Cannot open empty path\n");
		ret = 1;
		goto beach;
	}

	if (do_list_io_plugins) {
		if (rz_config_get_i(r->config, "cfg.plugins")) {
			rz_core_loadlibs(r, RZ_CORE_LOADLIBS_ALL);
		}
		run_commands(r, NULL, prefiles, false, do_analysis, &cmd_had_error);
		run_commands(r, cmds, files, quiet, do_analysis, &cmd_had_error);
		rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, r);
		rz_core_io_plugins_print(r->io, &state, r->cons);
		rz_cmd_state_output_print(&state, r->cons);
		rz_cmd_state_output_fini(&state);
		rz_cons_flush(r->cons);
		LISTS_FREE();
		RZ_FREE(pfile);
		RZ_FREE(debugbackend);
		ret = 0;
		goto beach;
	}

	if (help > 0) {
		LISTS_FREE();
		RZ_FREE(pfile);
		RZ_FREE(debugbackend);
		ret = main_help(r, help > 1 ? 2 : 0);
		goto beach;
	}
	if (customRarunProfile) {
		char *tfn = rz_file_temp(".rz-run");
		if (!rz_file_dump(tfn, (const ut8 *)customRarunProfile, strlen(customRarunProfile), 0)) {
			eprintf("Cannot create %s\n", tfn);
		} else {
			haveRarunProfile = true;
			rz_config_set(r->config, "dbg.profile", tfn);
		}
		free(tfn);
	}
	if (debug == 1) {
		if (opt.ind >= argc && !haveRarunProfile) {
			RZ_LOG_ERROR("Missing argument for -d\n");
			LISTS_FREE();
			RZ_FREE(debugbackend);
			ret = 1;
			goto beach;
		}
		const char *src = haveRarunProfile ? pfile : argv[opt.ind];
		if (src && *src) {
			char *uri = rz_str_dup(src);
			if (uri) {
				char *p = strstr(uri, "://");
				if (p) {
					*p = 0;
					// TODO: this must be specified by the io plugin, not hardcoded here
					if (!strcmp(uri, "winedbg")) {
						debugbackend = rz_str_dup("io");
					} else {
						debugbackend = uri;
						uri = NULL;
					}
					debug = 2;
				}
				free(uri);
			}
		}
	}

	tmp = NULL;
	if (!load_l || rz_sys_getenv_as_bool("RZ_NOPLUGINS", false)) {
		rz_config_set_i(r->config, "cfg.plugins", 0);
		free(tmp);
	}
	if (rz_config_get_i(r->config, "cfg.plugins")) {
		rz_core_loadlibs(r, RZ_CORE_LOADLIBS_ALL);
	}
	run_commands(r, NULL, prefiles, false, do_analysis, &cmd_had_error);
	rz_list_free(prefiles);
	prefiles = NULL;

	rz_bin_force_plugin(r->bin, forcebin);

	if (prj) {
		rz_core_project_load_for_cli(r, prj, !pfile);
	}

	if (do_connect) {
		const char *uri = argv[opt.ind];
		if (opt.ind >= argc) {
			RZ_LOG_ERROR("Missing URI for -C\n");
			LISTS_FREE();
			RZ_FREE(debugbackend);
			ret = 1;
			goto beach;
		}
		if (strstr(uri, "://")) {
			rz_core_rtr_add(r, uri);
		} else {
			argv[opt.ind] = rz_str_newf("http://%s/cmd/", argv[opt.ind]);
			rz_core_rtr_add(r, argv[opt.ind]);
		}
		rz_core_rtr_enable(r, "0");
		argv[opt.ind] = "-";
	}

	switch (zflag) {
	case 1:
		rz_config_set(r->config, "bin.strings", "false");
		break;
	default:
		break;
	}
	if (zflag > 3) {
		eprintf("Sleeping now...\n");
		rz_sys_sleep(zflag);
	}

	if (run_rc) {
		rz_core_parse_rizinrc(r);
	} else {
		rz_config_set(r->config, "scr.utf8", "false");
	}

	if (do_print_cmd_tree_json) {
		PJ *pj = pj_new();
		if (!pj || !rz_cmd_get_tree_json(r->rcmd, pj)) {
			pj_free(pj);
			RZ_LOG_ERROR("Cannot build command tree JSON\n");
			LISTS_FREE();
			RZ_FREE(pfile);
			RZ_FREE(debugbackend);
			ret = 1;
			goto beach;
		}
		rz_cons_printf(r->cons, "%s\n", pj_string(pj));
		pj_free(pj);
		rz_cons_flush(r->cons);
		LISTS_FREE();
		RZ_FREE(pfile);
		RZ_FREE(debugbackend);
		ret = 0;
		goto beach;
	}

	if (pfile && rz_file_is_directory(pfile)) {
		if (debug) {
			RZ_LOG_ERROR("Error: Cannot debug directories, yet.\n");
			LISTS_FREE();
			RZ_FREE(pfile);
			RZ_FREE(debugbackend);
			ret = 1;
			goto beach;
		}
		if (rz_sys_chdir(argv[opt.ind])) {
			RZ_LOG_ERROR("[d] Cannot open directory\n");
			LISTS_FREE();
			RZ_FREE(pfile);
			RZ_FREE(debugbackend);
			ret = 1;
			goto beach;
		}
	} else if (argv[opt.ind] && !strcmp(argv[opt.ind], "-")) {
		int sz;
#if __WINDOWS__
		int result = _setmode(_fileno(stdin), _O_BINARY);
		if (result == -1) {
			RZ_LOG_ERROR("Cannot set stdin to binary mode\n");
			ret = 1;
			goto beach;
		}
#endif
		/* stdin/batch mode */
		char *buf = rz_stdin_slurp(&sz);
		eprintf("^D\n");
#if __WINDOWS__
		const char *con_dev = "CON";
#else
		const char *con_dev = "/dev/tty";
#endif
		ut64 scr_color = rz_config_get_i(r->config, "scr.color");
		const char *scr_interactive = rz_config_get(r->config, "scr.interactive");
		rz_cons_free(r->cons);
		rz_xfreopen(con_dev, "r", stdin);
		r->cons = rz_cons_new();

		/* TODO:
		 * There should be a more streamlined way of doing this
		 * (PremadeS)
		 */
		if (r->print) {
			r->print->cons = r->cons;
		}

		rz_config_set_i(r->config, "scr.color", scr_color);
		rz_config_set(r->config, "scr.interactive", scr_interactive);
		if (buf && sz > 0) {
			char *path = rz_str_newf("malloc://%d", sz);
			fh = rz_core_file_open(r, path, perms, mapaddr);
			if (!fh) {
				rz_cons_flush(r->cons);
				free(buf);
				RZ_LOG_ERROR("[=] Cannot open '%s'\n", path);
				LISTS_FREE();
				free(path);
				ret = 1;
				goto beach;
			}
			rz_io_map_new(r->io, fh->fd, 7, 0LL, mapaddr,
				rz_io_fd_size(r->io, fh->fd));
			rz_io_write_at(r->io, mapaddr, (const ut8 *)buf, sz);
			rz_core_block_read(r);
			free(buf);
			free(path);
			if (asmarch) {
				rz_config_set(r->config, "asm.arch", asmarch);
			}
			if (asmbits) {
				rz_config_set(r->config, "asm.bits", asmbits);
			}
			if (asmos) {
				rz_config_set(r->config, "asm.os", asmos);
			}
			if (endianness != RZ_SYS_ENDIAN_NONE) {
				rz_config_set_b(r->config, "cfg.bigendian", endianness == RZ_SYS_ENDIAN_BIG);
			}
			// TODO: load rbin thing
		} else {
			RZ_LOG_ERROR("Cannot slurp from stdin\n");
			free(buf);
			ret = 1;
			goto beach;
		}
	} else if (has_file_arg(argc, argv, &opt)) {
		if (debug) {
			if (asmbits) {
				rz_config_set(r->config, "asm.bits", asmbits);
			}
			rz_config_set(r->config, "cfg.debug", "true");
			rz_config_set(r->config, "search.in", "dbg.map");
			perms = RZ_PERM_RWX;
			if (opt.ind >= argc) {
				RZ_LOG_ERROR("No program given to -d\n");
				LISTS_FREE();
				RZ_FREE(debugbackend);
				ret = 1;
				goto beach;
			}
			if (debug == 2) {
				// autodetect backend with -D
				if (strcmp(debugbackend, "dmp")) {
					rz_config_set(r->config, "dbg.backend", debugbackend);
				}
				if (strcmp(debugbackend, "native")) {
					if (!haveRarunProfile) {
						pfile = rz_str_dup(argv[opt.ind++]);
					}
					// If plugin is winkd we should keep RWX permission to be able to write to the fd
					if (strcmp(debugbackend, "winkd")) {
						perms = RZ_PERM_RX; // XXX. should work with rw too
					}
					if (!strstr(pfile, "://")) {
						opt.ind--; // take filename
					}
					fh = rz_core_file_open(r, pfile, perms, mapaddr);
					iod = (r->io && fh) ? rz_io_desc_get(r->io, fh->fd) : NULL;
					if (!strcmp(debugbackend, "gdb") || !strcmp(debugbackend, "dmp")) {
						const char *filepath = rz_config_get(r->config, "dbg.exe.path");
						ut64 addr = baddr;
						if (addr == UINT64_MAX) {
							addr = rz_config_get_i(r->config, "bin.baddr");
						}
						if (RZ_STR_ISNOTEMPTY(filepath) && rz_file_exists(filepath) && !rz_file_is_directory(filepath)) {
							char *newpath = rz_file_abspath(filepath);
							if (newpath) {
								if (iod) {
									free(iod->name);
									iod->name = newpath;
								}
								if (addr == UINT64_MAX) {
									addr = rz_debug_get_baddr(r->dbg, newpath);
								}
								rz_core_bin_load(r, NULL, addr);
							}
						} else if (is_valid_gdb_file(fh) || is_valid_dmp_file(fh)) {
							filepath = iod->name;
							bool is_gdb_remote = rz_str_startswith(pfile, "gdb://");
							bool is_localhost_gdb_remote = rz_str_startswith(pfile, "gdb://localhost:");
							bool local_file_exists = RZ_STR_ISNOTEMPTY(filepath) && rz_file_exists(filepath) && !rz_file_is_directory(filepath);
							bool should_download = is_gdb_remote && RZ_STR_ISNOTEMPTY(filepath) && (!is_localhost_gdb_remote || !local_file_exists);
							if (should_download) {
								char *downloaded = NULL;
								if (addr == UINT64_MAX) {
									addr = rz_debug_get_baddr(r->dbg, filepath);
								}
								if (rz_cons_yesno(r->cons, 'n', "Download remote executable '%s' to a temporary file? (y/N) ", filepath)) {
									downloaded = download_gdb_remote_file(iod, filepath);
									if (!downloaded) {
										RZ_LOG_ERROR("Failed to download remote executable '%s'.\n", filepath);
									}
								}
								if (downloaded) {
									gdb_downloaded_exe = downloaded;
									free(iod->name);
									iod->name = rz_str_dup(downloaded);
									rz_core_bin_load(r, NULL, addr);
								}
							} else if (local_file_exists) {
								if (addr == UINT64_MAX) {
									addr = rz_debug_get_baddr(r->dbg, filepath);
								}
								rz_core_bin_load(r, filepath, addr);
							} else if (!is_gdb_remote && (filepath = get_file_in_cur_dir(filepath))) {
								// Present in local directory
								if (iod) {
									free(iod->name);
									iod->name = (char *)filepath;
								}
								if (addr == UINT64_MAX) {
									addr = rz_debug_get_baddr(r->dbg, filepath);
								}
								rz_core_bin_load(r, NULL, addr);
							}
						}
					}
				}
			} else {
				const char *f = (haveRarunProfile && pfile) ? pfile : argv[opt.ind];
				char *f_copy = rz_str_dup(f);

				if (f_copy && *f_copy) {
					char *uri = rz_str_dup(f_copy);
					if (uri) {
						char *p = strstr(uri, "://");
						if (p) {
							*p = 0;
							if (!strcmp(uri, "winedbg")) {
								debugbackend = rz_str_dup("io");
							} else {
								debugbackend = uri;
								uri = NULL;
							}
							debug = 2;
						}
						free(uri);
					}
				}
				is_gdb = (!memcmp(f, "gdb://", RZ_MIN(f ? strlen(f) : 0, 6)));
				if (!is_gdb) {
					RZ_FREE(pfile);
					pfile = rz_str_dup("dbg://");
				}
#if __UNIX__
				/* implicit ./ to make unix behave like windows */
				if (f_copy) {
					char *path, *escaped_path;
					if (strchr(f_copy, '/')) {
						path = rz_str_dup(f_copy);
					} else {
						if (rz_file_exists(f_copy)) {
							path = rz_str_prepend(rz_str_dup(f_copy), "./");
						} else {
							path = rz_file_path(f_copy);
						}
					}
					escaped_path = rz_str_arg_escape(path);
					pfile = rz_str_append(pfile, escaped_path);
					file = pfile;
					RZ_FREE(escaped_path);
					RZ_FREE(path);
				}
#else
				if (f_copy) {
					char *escaped_path = rz_str_arg_escape(f_copy);
					pfile = rz_str_append(pfile, escaped_path);
					free(escaped_path);
					file = pfile; // rz_str_append (file, escaped_path);
				}
#endif
				RZ_FREE(f_copy);
				opt.ind++;
				while (opt.ind < argc) {
					char *escaped_arg = rz_str_arg_escape(argv[opt.ind]);
					file = rz_str_append(file, " ");
					file = rz_str_append(file, escaped_arg);
					free(escaped_arg);
					opt.ind++;
				}
				pfile = file;
			}
		}
		if (asmarch) {
			rz_config_set(r->config, "asm.arch", asmarch);
		}
		if (asmbits) {
			rz_config_set(r->config, "asm.bits", asmbits);
		}
		if (asmos) {
			rz_config_set(r->config, "asm.os", asmos);
		}
		if (endianness != RZ_SYS_ENDIAN_NONE) {
			rz_config_set_b(r->config, "cfg.bigendian", endianness == RZ_SYS_ENDIAN_BIG);
		}
		if (!debug || debug == 2) {
			const char *dbg_profile = rz_config_get(r->config, "dbg.profile");
			if (opt.ind == argc && dbg_profile && *dbg_profile) {
				if (RZ_STR_ISEMPTY(pfile)) {
					RZ_LOG_ERROR("Missing file to open\n");
					ret = 1;
					RZ_FREE(debugbackend);
					goto beach;
				}
				fh = rz_core_file_open(r, pfile, perms, mapaddr);
				if (fh) {
					rz_core_bin_load(r, pfile, baddr);
				}
			}
			if (opt.ind < argc) {
				while (opt.ind < argc) {
					RZ_FREE(pfile);
					pfile = rz_str_dup(argv[opt.ind++]);
					fh = rz_core_file_open(r, pfile, perms, mapaddr);
					if (!fh && perms & RZ_PERM_W) {
						perms |= RZ_PERM_CREAT;
						fh = rz_core_file_open(r, pfile, perms, mapaddr);
					}
					if (perms & RZ_PERM_CREAT) {
						if (fh) {
							rz_config_set_i(r->config, "io.va", false);
						} else {
							eprintf("rz_io_create: Permission denied.\n");
						}
					}
					if (fh) {
						iod = r->io ? rz_io_desc_get(r->io, fh->fd) : NULL;
						if (iod && perms & RZ_PERM_X) {
							iod->perm |= RZ_PERM_X;
						}
						if (load_bin == LOAD_BIN_ALL) {
							const char *filepath = NULL;
							if (debug) {
								// XXX: incorrect for PIE binaries
								filepath = file ? strstr(file, "://") : NULL;
								filepath = filepath ? filepath + 3 : pfile;
							}
							if (r->file && iod && (iod->fd == r->file->fd) && iod->name) {
								filepath = iod->name;
							}
							/* Load rbin info from rz dbg:// or rz /bin/ls */
							/* the baddr should be set manually here */
							(void)rz_core_bin_load(r, filepath, baddr);
							// check if bin info is loaded and complain if -B was used
							RzBinFile *bi = rz_bin_cur(r->bin);
							bool haveBinInfo = bi && bi->o && bi->o->info && bi->o->info->type;
							if (!haveBinInfo && baddr != UT64_MAX) {
								eprintf("Warning: Don't use -B on unknown files. Consider using -m.\n");
							}
						} else {
							rz_io_map_new(r->io, iod->fd, perms, 0LL, mapaddr, rz_io_desc_size(iod));
							if (load_bin == LOAD_BIN_STRUCTURES_ONLY) {
								rz_core_bin_load_structs(r, iod->name);
							}
							load_raw_bin_file(r, iod, mapaddr);
						}
					}
				}
			} else {
				if (fh) {
					iod = r->io ? rz_io_desc_get(r->io, fh->fd) : NULL;
					if (iod) {
						perms = iod->perm;
						rz_io_map_new(r->io, iod->fd, perms, 0LL, 0LL, rz_io_desc_size(iod));
					}
				}
			}
			if (mapaddr) {
				if (rz_config_get_i(r->config, "file.info")) {
					int fd = rz_io_fd_get_current(r->io);
					RzIODesc *desc = rz_io_desc_get(r->io, fd);
					if (desc) {
						RzBinOptions opt;
						opt.sz = 1024 * 1024 * 1;
						rz_core_bin_options_init(r, &opt, desc->fd, mapaddr, 0);
						RzBinFile *bf = rz_bin_open_io(r->bin, &opt);
						rz_core_bin_apply_all_info(r, bf);
					}
				}
			}
		} else {
			RzCoreFile *f = rz_core_file_open(r, pfile, perms, mapaddr);
			if (f) {
				fh = f;
			}
			if (fh) {
				rz_debug_use(r->dbg, is_gdb ? "gdb" : debugbackend);
			}
			/* load symbols when doing rz -d ls */
			// NOTE: the baddr is redefined to support PIE/ASLR
			baddr = rz_debug_get_baddr(r->dbg, pfile);

			if (baddr != UT64_MAX && baddr != 0 && r->dbg->verbose) {
				eprintf("bin.baddr 0x%08" PFMT64x "\n", baddr);
			}
			if (load_bin == LOAD_BIN_ALL) {
				if (baddr && baddr != UT64_MAX && r->dbg->verbose) {
					eprintf("Using 0x%" PFMT64x "\n", baddr);
				}
				if (rz_core_bin_load(r, pfile, baddr)) {
					RzBinObject *obj = rz_bin_cur_object(r->bin);
					if (obj && obj->info) {
						if (r->dbg->verbose) {
							eprintf("asm.bits %d\n", obj->info->bits);
						}
#if __linux__ && __GNU_LIBRARY__ && __GLIBC__ && __GLIBC_MINOR__ && __x86_64__
						ut64 bitness = rz_config_get_i(r->config, "asm.bits");
						if (bitness == 32) {
							eprintf("glibc.fc_offset = 0x00148\n");
							rz_config_set_i(r->config, "dbg.glibc.fc_offset", 0x00148);
						}
#endif
					}
				}
			}
			rz_core_debug_map_update_flags(r);
			// Set Thumb Mode if necessary
			RzRegItem *thumb_reg = rz_reg_get(r->dbg->reg, "thumb", RZ_REG_TYPE_ANY);
			if (thumb_reg && rz_reg_get_value(r->dbg->reg, thumb_reg)) {
				rz_config_set_i(r->config, "asm.bits", 16);
			}
			rz_cons_reset(r->cons);
		}
		if (!pfile) {
			pfile = file;
		}
		if (!fh && !prj) {
			if (pfile && *pfile) {
				rz_cons_flush(r->cons);
				if (perms & RZ_PERM_W) {
					RZ_LOG_ERROR("[w] Cannot open '%s' for writing.\n", pfile);
				} else {
					RZ_LOG_ERROR("[r] Cannot open '%s'\n", pfile);
				}
			} else {
				RZ_LOG_ERROR("Missing file to open\n");
			}
			ret = 1;
			goto beach;
		}
		if (!r->file) { // no given file
			ret = 1;
			goto beach;
		}
		// initalize io subsystem
		char *res = rz_io_system(r->io, NULL);
		if (res) {
			rz_cons_println(r->cons, res);
			free(res);
		}

		iod = r->io && fh ? rz_io_desc_get(r->io, fh->fd) : NULL;
		if (mapaddr) {
			rz_core_seek(r, mapaddr, true);
		}
		if (asmarch) {
			rz_config_set(r->config, "asm.arch", asmarch);
		}
		if (asmbits) {
			rz_config_set(r->config, "asm.bits", asmbits);
		}
		if (asmos) {
			rz_config_set(r->config, "asm.os", asmos);
		}
		if (endianness != RZ_SYS_ENDIAN_NONE) {
			rz_config_set_b(r->config, "cfg.bigendian", endianness == RZ_SYS_ENDIAN_BIG);
		}
		rz_list_foreach (evals, iter, cmdn) {
			rz_config_eval(r->config, cmdn);
			rz_cons_flush(r->cons);
		}
		debug = r->file && iod && (r->file->fd == iod->fd) && iod->plugin &&
			(iod->plugin->isdbg || (debug == 2 && !strcmp(iod->plugin->name, "dmp")));
		if (debug) {
			rz_core_setup_debugger(r, debugbackend, baddr == UT64_MAX);
		}
		RZ_FREE(debugbackend);
		RzBinObject *o = rz_bin_cur_object(r->bin);
		if (!debug && o && !o->regstate) {
			const RzFlagItem *entry0 = rz_flag_get(r->flags, "entry0");
			if (entry0) {
				rz_core_seek(r, entry0->offset, true);
			} else {
				rz_core_seek(r, rz_bin_get_first_entrypoint(o), true);
			}
		}
		if (o && o->info && compute_hashes) {
			// TODO: recall with limit=0 ?
			ut64 limit = rz_config_get_i(r->config, "bin.hashlimit");
			RzBinFile *bf = r->bin->cur;
			if (bf) {
				RzPVector *old_hashes = rz_bin_file_set_hashes(r->bin, rz_bin_file_compute_hashes(r->bin, bf, limit));
				rz_pvector_free(old_hashes);
			}
		}
		if (s_seek) {
			seek = rz_num_math(r->num, s_seek);
			if (seek != UT64_MAX) {
				rz_core_seek(r, seek, true);
			}
		}

		if (fullfile) {
			rz_core_block_size(r, rz_io_desc_size(iod));
		}

		rz_core_seek(r, r->offset, true); // read current block

		/* check if file.path has changed */
		if (iod && !strstr(iod->uri, "://")) {
			const char *npath;
			char *path = rz_str_dup(rz_config_get(r->config, "file.path"));
			iod = r->io ? rz_io_desc_get(r->io, fh->fd) : NULL;
			npath = rz_config_get(r->config, "file.path");
			if (!quiet && path && *path && npath && strcmp(path, npath)) {
				eprintf("WARNING: file.path change: %s => %s\n", path, npath);
			}
			free(path);
		}

		rz_list_foreach (evals, iter, cmdn) {
			rz_config_eval(r->config, cmdn);
			rz_cons_flush(r->cons);
		}

		// no flagspace selected by default the beginning
		rz_flag_space_set(r->flags, NULL);
		/* load <file>.rz */
		{
			char *f = rz_str_newf("%s.rz", pfile);
			char *uri_splitter = strstr(f, "://");
			char *path = uri_splitter ? uri_splitter + 3 : f;
			(void)rz_str_path_unescape(path);
			if (rz_file_exists(path)) {
				// TODO: should 'q' unset the interactive bit?
				bool isInteractive = rz_cons_is_interactive(r->cons);
				if (isInteractive && rz_cons_yesno(r->cons, 'n', "Do you want to run the '%s' script? (y/N) ", path)) {
					rz_core_cmd_file(r, path);
				}
			}
			free(f);
		}
	} else {
		rz_core_block_read(r);

		if (asmarch) {
			rz_config_set(r->config, "asm.arch", asmarch);
		}
		if (asmbits) {
			rz_config_set(r->config, "asm.bits", asmbits);
		}
		if (asmos) {
			rz_config_set(r->config, "asm.os", asmos);
		}
		if (endianness != RZ_SYS_ENDIAN_NONE) {
			rz_config_set_b(r->config, "cfg.bigendian", endianness == RZ_SYS_ENDIAN_BIG);
		}
		rz_list_foreach (evals, iter, cmdn) {
			rz_config_eval(r->config, cmdn);
			rz_cons_flush(r->cons);
		}
	}
	{
		char *global_rc = rz_path_system_rc(r->sys_path);
		if (rz_file_exists(global_rc)) {
			(void)rz_core_run_script(r, global_rc);
		}
		free(global_rc);
	}

	if (do_analysis > 0) {
		switch (do_analysis) {
		case 1: rz_core_perform_auto_analysis(r, RZ_CORE_ANALYSIS_SIMPLE); break;
		case 2: rz_core_perform_auto_analysis(r, RZ_CORE_ANALYSIS_DEEP); break;
		case 3: rz_core_perform_auto_analysis(r, RZ_CORE_ANALYSIS_EXPERIMENTAL); break;
		default: break;
		}
		rz_cons_flush(r->cons);
	}
#if UNCOLORIZE_NONTTY
#if __UNIX__
	if (!rz_cons_isatty()) {
		rz_config_set_i(r->config, "scr.color", COLOR_MODE_DISABLED);
	}
#endif
#endif
	if (fullfile) {
		rz_core_block_size(r, rz_io_desc_size(iod));
	}
	if (perms & RZ_PERM_W) {
		RzPVector *maps = rz_io_maps(r->io);
		void **it;
		rz_pvector_foreach (maps, it) {
			RzIOMap *map = *it;
			map->perm |= RZ_PERM_W;
		}
	}
	ret = run_commands(r, cmds, files, quiet, do_analysis, &cmd_had_error);
	rz_list_free(cmds);
	rz_list_free(evals);
	rz_list_free(files);
	cmds = evals = files = NULL;
	if (forcequit) {
		ret = 1;
	}
	if (ret) {
		// Opt-in, since batch mode always exited with 0
		ret = cmd_had_error && rz_config_get_b(r->config, "cfg.exit.errorcode") ? 1 : 0;
		goto beach;
	}
	if (rz_config_get_i(r->config, "scr.prompt")) {
		if (run_rc && rz_config_get_i(r->config, "cfg.fortunes")) {
			rz_core_fortune_print_random(r);
			rz_cons_flush(r->cons);
		}
	}
	if (quiet) {
		rz_config_set(r->config, "scr.wheel", "false");
		rz_config_set(r->config, "scr.interactive", "false");
		rz_config_set(r->config, "scr.prompt", "false");
	}
	r->num->value = 0;
	if (zerosep) {
		rz_cons_zero(r->cons);
	}
	if (seek != UT64_MAX) {
		rz_core_seek(r, seek, true);
	}

	// no flagspace selected by default the beginning
	rz_flag_space_set(r->flags, NULL);
	for (;;) {
		rz_core_prompt_loop(r);
		ret = r->num->value;
		debug = rz_config_get_i(r->config, "cfg.debug");
		if (ret != -1 && rz_cons_is_interactive(r->cons)) {
			char *question;
			bool no_question_debug = ret & 1;
			bool no_question_save = (ret & 2) >> 1;
			bool y_kill_debug = (ret & 4) >> 2;
			bool y_save_project = (ret & 8) >> 3;

			if (rz_core_task_running_tasks_count(&r->tasks) > 0) {
				if (rz_cons_yesno(r->cons, 'y', "There are running background tasks. Do you want to kill them? (Y/n)")) {
					rz_core_task_break_all(&r->tasks);
					rz_core_task_join(&r->tasks, r->tasks.main_task, -1);
				} else {
					continue;
				}
			}

			prj = rz_config_get(r->config, "prj.file");
			bool compress = rz_config_get_b(r->config, "prj.compress");
			RzProjectErr prj_err = RZ_PROJECT_ERR_SUCCESS;
			if (no_question_save) {
				if (prj && *prj && y_save_project) {
					prj_err = rz_project_save_file(r, prj, compress);
				}
			} else {
				question = rz_str_newf("Do you want to save the '%s' project? (Y/n)", prj);
				if (prj && *prj && rz_cons_yesno(r->cons, 'y', "%s", question)) {
					prj_err = rz_project_save_file(r, prj, compress);
				}
				free(question);
			}
			if (prj_err != RZ_PROJECT_ERR_SUCCESS) {
				RZ_LOG_ERROR("Failed to save project: %s\n", rz_project_err_message(prj_err));
				continue;
			}

			if (rz_config_get_i(r->config, "scr.confirmquit")) {
				if (!rz_cons_yesno(r->cons, 'n', "Do you want to quit? (Y/n)")) {
					continue;
				}
			}

			if (debug) {
				if (no_question_debug) {
					if (rz_config_get_i(r->config, "dbg.exitkills") && y_kill_debug) {
						rz_debug_kill(r->dbg, r->dbg->pid, r->dbg->tid, 9); // KILL
					}
				} else if (rz_config_get_i(r->config, "dbg.exitkills") &&
					rz_debug_can_kill(r->dbg) &&
					rz_cons_yesno(r->cons, 'y', "Do you want to kill the process? (Y/n)")) {
					rz_debug_kill(r->dbg, r->dbg->pid, r->dbg->tid, 9); // KILL
				}
			}
		} else {
			// rz_core_project_save (r, prj);
			if (debug && rz_config_get_i(r->config, "dbg.exitkills")) {
				rz_debug_kill(r->dbg, 0, false, 9); // KILL
			}
		}
		break;
	}

	if (mustSaveHistory(r)) {
		char *history = rz_path_home_history();
		rz_line_hist_save(r->cons->line, history);
		free(history);
	}

	/* capture return value */
	ret = r->num->value;
beach:
	if (!rz_debug_is_dead(r->dbg)) {
		if (!rz_cons_is_interactive(r->cons) && rz_config_get_i(r->config, "dbg.exitkills") &&
			rz_debug_can_kill(r->dbg)) {
			rz_debug_kill(r->dbg, r->dbg->pid, r->dbg->tid, 9); // KILL
		}
		// Always detach properly if still attached, even if we already killed the process,
		// otherwise there will be a zombie on macOS!
		rz_debug_detach(r->dbg, r->dbg->pid);
	}

	rz_core_task_sync_end(&r->tasks);

	// not really needed, cause rz_core_fini will close the file
	// and this fh may be come stale during the command
	// execution.
	// rz_core_file_close (r, fh);
	if (gdb_downloaded_exe) {
		rz_file_rm(gdb_downloaded_exe);
		free(gdb_downloaded_exe);
	}
	rz_cons_set_raw(r->cons, 0);
	rz_core_free(r);
	LISTS_FREE();
	free(debugbackend);
	rz_vector_fini(&rizin_longopts);
	rz_pvector_fini(&cmd_catalog_values);
	RZ_FREE(pfile);
	return ret;
}

#define RZ_BATCH_MAX_ARGC 4096

typedef enum {
	BATCH_LINE_OK = 0,
	BATCH_LINE_EOF,
	BATCH_LINE_ERR,
} BatchLineStatus;

static void reset_batch_process_state(void) {
#if __UNIX__
	rz_sys_signal(SIGCHLD, SIG_DFL);
#endif
	rz_log_set_level(RZ_DEFAULT_LOGLVL);
#if RZ_BUILD_DEBUG
	rz_log_set_abortlevel(RZ_DEFAULT_LOGLVL_ABORT);
#endif
	rz_log_set_show_sources(false);
	rz_log_set_colors(false);
	rz_log_set_file(NULL);
}

static int batch_close(int fd) {
#if __WINDOWS__
	return _close(fd);
#else
	return close(fd);
#endif
}

#define RZ_BATCH_MIN_SAVED_FD    3
#define RZ_BATCH_COPY_CHUNK_SIZE 16384
#define RZ_BATCH_ITEM_PREFIX     "ITEM "
#define RZ_BATCH_ARG_PREFIX      "ARG "
#define RZ_BATCH_MAX_ARG_LEN     (16UL * 1024 * 1024)

static int batch_dup(int fd) {
#if __WINDOWS__
	return _dup(fd);
#elif defined(F_DUPFD_CLOEXEC)
	return fcntl(fd, F_DUPFD_CLOEXEC, RZ_BATCH_MIN_SAVED_FD);
#else
	return fcntl(fd, F_DUPFD, RZ_BATCH_MIN_SAVED_FD);
#endif
}

static int batch_dup2(int oldfd, int newfd) {
#if __WINDOWS__
	return _dup2(oldfd, newfd);
#else
	int rc;
	do {
		rc = dup2(oldfd, newfd);
	} while (rc < 0 && errno == EINTR);
	return rc;
#endif
}

static void batch_set_cloexec(int fd) {
#if __WINDOWS__
	intptr_t h = _get_osfhandle(fd);
	if (h != -1) {
		SetHandleInformation((HANDLE)h, HANDLE_FLAG_INHERIT, 0);
	}
#else
	int flags = fcntl(fd, F_GETFD);
	if (flags >= 0) {
		(void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
	}
#endif
}

static void free_batch_args(char **owned_args, const char **item_argv, unsigned long count) {
	if (owned_args) {
		for (unsigned long i = 0; i < count; i++) {
			free(owned_args[i]);
		}
		free(owned_args);
	}
	free(item_argv);
}

static bool batch_parse_ulong(const char *s, unsigned long max_val, unsigned long *out) {
	if (!IS_DIGIT(*s)) {
		return false;
	}
	char *end = NULL;
	errno = 0;
	unsigned long val = strtoul(s, &end, 10);
	if (errno == ERANGE || *end != '\0' || val > max_val) {
		return false;
	}
	*out = val;
	return true;
}

static bool batch_read_exact(FILE *fp, char *dst, size_t n) {
	size_t got = 0;
	while (got < n) {
		errno = 0;
		size_t r = fread(dst + got, 1, n - got, fp);
		if (r == 0) {
#if !__WINDOWS__
			if (ferror(fp) && errno == EINTR) {
				clearerr(fp);
				continue;
			}
#endif
			return false;
		}
		got += r;
	}
	return true;
}

static BatchLineStatus batch_read_line(FILE *fp, char *buf, size_t cap) {
	size_t len = 0;
	while (len + 1 < cap) {
		errno = 0;
		int ch = fgetc(fp);
		if (ch == EOF) {
#if !__WINDOWS__
			if (ferror(fp) && errno == EINTR) {
				clearerr(fp);
				continue;
			}
#endif
			if (len == 0 && !ferror(fp)) {
				return BATCH_LINE_EOF;
			}
			return BATCH_LINE_ERR;
		}
		if (ch == '\n') {
			if (len > 0 && buf[len - 1] == '\r') {
				len--;
			}
			buf[len] = '\0';
			return BATCH_LINE_OK;
		}
		buf[len++] = (char)ch;
	}
	return BATCH_LINE_ERR;
}

static bool batch_reset_fd(int fd) {
#if __WINDOWS__
	return _lseeki64(fd, 0, SEEK_SET) == 0 && _chsize_s(fd, 0) == 0;
#else
	if (lseek(fd, 0, SEEK_SET) != 0) {
		return false;
	}
	int rc;
	do {
		rc = ftruncate(fd, 0);
	} while (rc < 0 && errno == EINTR);
	return rc == 0;
#endif
}

static st64 batch_fd_size(int fd) {
#if __WINDOWS__
	return (st64)_lseeki64(fd, 0, SEEK_END);
#else
	return (st64)lseek(fd, 0, SEEK_END);
#endif
}

static bool batch_copy_fd_to_fp(int fd, size_t len, FILE *dst) {
	if (!len) {
		return true;
	}
#if __WINDOWS__
	if (_lseeki64(fd, 0, SEEK_SET) != 0) {
		return false;
	}
#else
	if (lseek(fd, 0, SEEK_SET) != 0) {
		return false;
	}
#endif
	ut8 chunk[RZ_BATCH_COPY_CHUNK_SIZE];
	size_t remaining = len;
	while (remaining > 0) {
		size_t want = RZ_MIN(remaining, sizeof(chunk));
#if __WINDOWS__
		int r = _read(fd, chunk, (unsigned int)want);
#else
		ssize_t r;
		do {
			r = read(fd, chunk, want);
		} while (r < 0 && errno == EINTR);
#endif
		if (r <= 0) {
			return false;
		}
		if (fwrite(chunk, 1, (size_t)r, dst) != (size_t)r) {
			return false;
		}
		remaining -= (size_t)r;
	}
	return true;
}

/**
 * \brief Persistent stdin/stdout worker loop for rz-test.
 *
 * Reads length-prefixed ITEM requests on stdin, runs each invocation in a fresh
 * RzCore via rz_main_rizin() with stdout/stderr captured into seekable temp
 * files, and writes a single length-prefixed RESULT packet on the control
 * stdout channel.
 */
static int run_batch_worker(const char *argv0) {
	int ctrl_in_fd = batch_dup(0);
	int ctrl_fd = batch_dup(1);
	int orig_err_fd = batch_dup(2);
	int devnull_fd = -1;
	int out_fd = -1;
	int err_fd = -1;
	FILE *ctrl_in = NULL;
	FILE *ctrl_fp = NULL;
	char *out_path = NULL;
	char *err_path = NULL;
	char *orig_cwd = NULL;
	int ret = 1;

	if (ctrl_in_fd < 0 || ctrl_fd < 0 || orig_err_fd < 0) {
		goto cleanup;
	}
	batch_set_cloexec(ctrl_in_fd);
	batch_set_cloexec(ctrl_fd);
	batch_set_cloexec(orig_err_fd);
#if __WINDOWS__
	(void)_setmode(ctrl_in_fd, _O_BINARY);
	(void)_setmode(ctrl_fd, _O_BINARY);
	ctrl_in = _fdopen(ctrl_in_fd, "rb");
	ctrl_fp = _fdopen(ctrl_fd, "wb");
	devnull_fd = _open("NUL", _O_RDONLY | _O_NOINHERIT);
#else
	ctrl_in = fdopen(ctrl_in_fd, "rb");
	ctrl_fp = fdopen(ctrl_fd, "wb");
	do {
		devnull_fd = open("/dev/null", O_RDONLY);
	} while (devnull_fd < 0 && errno == EINTR);
#endif
	if (ctrl_in) {
		ctrl_in_fd = -1;
	}
	if (ctrl_fp) {
		ctrl_fd = -1;
	}
	if (!ctrl_in || !ctrl_fp || devnull_fd < 0) {
		goto cleanup;
	}
	batch_set_cloexec(devnull_fd);

	out_fd = rz_file_mkstemp("rz-worker-out", &out_path);
	err_fd = rz_file_mkstemp("rz-worker-err", &err_path);
#if !__WINDOWS__
	// Unlink immediately on POSIX so OS reclaims temp files even on SIGKILL.
	if (out_path) {
		rz_file_rm(out_path);
		RZ_FREE(out_path);
	}
	if (err_path) {
		rz_file_rm(err_path);
		RZ_FREE(err_path);
	}
#endif
	if (out_fd < 0 || err_fd < 0) {
		goto cleanup;
	}
	batch_set_cloexec(out_fd);
	batch_set_cloexec(err_fd);

	orig_cwd = rz_sys_getdir();
	ret = 0;
	char hdr[128];

	for (;;) {
		BatchLineStatus line_st = batch_read_line(ctrl_in, hdr, sizeof(hdr));
		if (line_st == BATCH_LINE_EOF) {
			break;
		}
		if (line_st != BATCH_LINE_OK) {
			ret = 1;
			break;
		}
		if (!rz_str_startswith(hdr, RZ_BATCH_ITEM_PREFIX)) {
			ret = 1;
			break;
		}
		unsigned long arg_count = 0;
		if (!batch_parse_ulong(hdr + (sizeof(RZ_BATCH_ITEM_PREFIX) - 1), RZ_BATCH_MAX_ARGC, &arg_count) || arg_count == 0) {
			ret = 1;
			break;
		}

		char **owned_args = RZ_NEWS0(char *, arg_count);
		// Allocate arg_count + 2 slots so item_argv[arg_count + 1] is NULL per C argv convention.
		const char **item_argv = RZ_NEWS0(const char *, arg_count + 2);
		if (!owned_args || !item_argv) {
			free_batch_args(owned_args, item_argv, 0);
			ret = 1;
			break;
		}
		item_argv[0] = argv0 ? argv0 : "rizin";
		bool parse_ok = true;
		bool nested_worker = false;
		const unsigned long max_arg_len = RZ_MIN(RZ_BATCH_MAX_ARG_LEN, (unsigned long)INT_MAX - 1);
		for (unsigned long i = 0; i < arg_count; i++) {
			if (batch_read_line(ctrl_in, hdr, sizeof(hdr)) != BATCH_LINE_OK || !rz_str_startswith(hdr, RZ_BATCH_ARG_PREFIX)) {
				parse_ok = false;
				break;
			}
			unsigned long arg_len = 0;
			if (!batch_parse_ulong(hdr + (sizeof(RZ_BATCH_ARG_PREFIX) - 1), max_arg_len, &arg_len)) {
				parse_ok = false;
				break;
			}
			owned_args[i] = malloc(arg_len + 1);
			if (!owned_args[i] || !batch_read_exact(ctrl_in, owned_args[i], arg_len)) {
				parse_ok = false;
				break;
			}
			owned_args[i][arg_len] = '\0';
			char trail = '\0';
			if (!batch_read_exact(ctrl_in, &trail, 1) || trail != '\n') {
				parse_ok = false;
				break;
			}
			item_argv[i + 1] = owned_args[i];
			if (RZ_STR_EQ(owned_args[i], "--batch-worker")) {
				nested_worker = true;
			}
		}

		if (!parse_ok || nested_worker) {
			free_batch_args(owned_args, item_argv, arg_count);
			ret = 1;
			break;
		}

		reset_batch_process_state();
		fflush(stdout);
		fflush(stderr);
		if (!batch_reset_fd(out_fd) || !batch_reset_fd(err_fd) ||
			batch_dup2(devnull_fd, 0) < 0 || batch_dup2(out_fd, 1) < 0 || batch_dup2(err_fd, 2) < 0) {
			free_batch_args(owned_args, item_argv, arg_count);
			ret = 1;
			break;
		}
		clearerr(stdin);
		clearerr(stdout);
		clearerr(stderr);

		int item_rc = rz_main_rizin((int)(arg_count + 1), item_argv);

		fflush(stdout);
		fflush(stderr);
		free_batch_args(owned_args, item_argv, arg_count);

		reset_batch_process_state();
		st64 out_sz = batch_fd_size(out_fd);
		st64 err_sz = batch_fd_size(err_fd);
		if (out_sz < 0 || err_sz < 0 ||
			out_sz > (st64)INT_MAX - 1 || err_sz > (st64)INT_MAX - 1 ||
			fprintf(ctrl_fp, "RESULT %d %" PFMT64d " %" PFMT64d "\n", item_rc, out_sz, err_sz) < 0 ||
			!batch_copy_fd_to_fp(out_fd, (size_t)out_sz, ctrl_fp) ||
			!batch_copy_fd_to_fp(err_fd, (size_t)err_sz, ctrl_fp) ||
			fflush(ctrl_fp) != 0) {
			ret = 1;
			break;
		}
		if (orig_cwd && !rz_sys_chdir(orig_cwd)) {
			ret = 1;
			break;
		}
	}

cleanup:
	fflush(stdout);
	fflush(stderr);
	{
#if __WINDOWS__
		int restore_in_fd = ctrl_in ? _fileno(ctrl_in) : ctrl_in_fd;
		int restore_out_fd = ctrl_fp ? _fileno(ctrl_fp) : ctrl_fd;
#else
		int restore_in_fd = ctrl_in ? fileno(ctrl_in) : ctrl_in_fd;
		int restore_out_fd = ctrl_fp ? fileno(ctrl_fp) : ctrl_fd;
#endif
		if (restore_in_fd >= 0) {
			(void)batch_dup2(restore_in_fd, 0);
			clearerr(stdin);
		}
		if (restore_out_fd >= 0) {
			(void)batch_dup2(restore_out_fd, 1);
			clearerr(stdout);
		}
	}
	if (orig_err_fd >= 0) {
		(void)batch_dup2(orig_err_fd, 2);
		clearerr(stderr);
		batch_close(orig_err_fd);
	}
	free(orig_cwd);
	if (devnull_fd >= 0) {
		batch_close(devnull_fd);
	}
	if (out_fd >= 0) {
		batch_close(out_fd);
	}
	if (err_fd >= 0) {
		batch_close(err_fd);
	}
#if __WINDOWS__
	if (out_path) {
		rz_file_rm(out_path);
		free(out_path);
	}
	if (err_path) {
		rz_file_rm(err_path);
		free(err_path);
	}
#endif
	if (ctrl_in) {
		fclose(ctrl_in);
	} else if (ctrl_in_fd >= 0) {
		batch_close(ctrl_in_fd);
	}
	if (ctrl_fp) {
		fclose(ctrl_fp);
	} else if (ctrl_fd >= 0) {
		batch_close(ctrl_fd);
	}
	return ret;
}
