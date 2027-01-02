// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2007-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2018 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include <rz_util.h>
#include <rz_th.h>
#include <stdarg.h>

typedef struct log_observer_entry_s {
	RzLogObserver cb;
	void *user;
} log_observer_entry_t;

typedef struct log_config_s {
	RzList /*<RzLogCallback *>*/ *callbacks;
	RzList /*<log_observer_entry_t *>*/ *observers;
	RzLogLevel level;
#if RZ_BUILD_DEBUG
	RzLogLevel abortlevel;
#endif
	bool show_sources;
	FILE *file;
	const char **tags;
	RzThreadLock *lock;
} log_config_t;

///< Log level to tag string lookup array
static const char *level_tags_no_colors[] = {
	[RZ_LOGLVL_VERBOSE] = "VERBOSE",
	[RZ_LOGLVL_DEBUG] = "DEBUG",
	[RZ_LOGLVL_INFO] = "INFO",
	[RZ_LOGLVL_WARN] = "WARNING",
	[RZ_LOGLVL_ERROR] = "ERROR",
	[RZ_LOGLVL_FATAL] = "FATAL",
};

static const char *level_tags_colors[] = {
	[RZ_LOGLVL_VERBOSE] = Color_GREEN "VERBOSE" Color_RESET,
	[RZ_LOGLVL_DEBUG] = Color_BLUE "DEBUG" Color_RESET,
	[RZ_LOGLVL_INFO] = Color_CYAN "INFO" Color_RESET,
	[RZ_LOGLVL_WARN] = Color_YELLOW "WARNING" Color_RESET,
	[RZ_LOGLVL_ERROR] = Color_RED "ERROR" Color_RESET,
	[RZ_LOGLVL_FATAL] = Color_MAGENTA "FATAL" Color_RESET,
};

static log_config_t logcfg = { 0 };

static void log_init() {
	if (logcfg.lock) {
		return;
	}
	logcfg.callbacks = NULL;
	logcfg.observers = NULL;
	logcfg.level = RZ_DEFAULT_LOGLVL;
#if RZ_BUILD_DEBUG
	logcfg.abortlevel = RZ_DEFAULT_LOGLVL_ABORT;
#endif
	logcfg.show_sources = false;
	logcfg.file = NULL;
	logcfg.tags = level_tags_no_colors;
	logcfg.lock = rz_th_lock_new(false);
}

/**
 * \brief      Sets the log level
 *
 * \param[in]  level  The log level to set.
 */
RZ_API void rz_log_set_level(RzLogLevel level) {
	log_init();
	rz_th_lock_enter(logcfg.lock);
	logcfg.level = level;
	rz_th_lock_leave(logcfg.lock);
}

/**
 * \brief      Gets the log level
 *
 * \param[in]  level  The current log level.
 */
RZ_API RzLogLevel rz_log_get_level() {
	log_init();
	rz_th_lock_enter(logcfg.lock);
	RzLogLevel level = logcfg.level;
	rz_th_lock_leave(logcfg.lock);
	return level;
}

/**
 * \brief      Sets the log level when to abort execution
 *
 * \param[in]  level  The abort log level to set.
 */
RZ_API void rz_log_set_abortlevel(RzLogLevel level) {
	log_init();
#if RZ_BUILD_DEBUG
	rz_th_lock_enter(logcfg.lock);
	logcfg.abortlevel = level;
	rz_th_lock_leave(logcfg.lock);
#else
	(void)level;
#endif
}

/**
 * \brief      When not empty, enable logging to a file.
 * This method allows to enable or disable logging to a file.
 * To enable logging, just pass a filename to write to and to
 * disable the logging is enough to pass an empty or NULL filename.
 *
 * \param[in]  filename  The file name to log to.
 */
RZ_API bool rz_log_set_file(RZ_NULLABLE const char *filename) {
	log_init();
	rz_th_lock_enter(logcfg.lock);
	bool ret = true;
	if (logcfg.file) {
		// if already open, then close the file handler.
		fclose(logcfg.file);
		logcfg.file = NULL;
	}

	if (RZ_STR_ISEMPTY(filename)) {
		// allow to have no filename
		goto end;
	}

	FILE *file = rz_sys_fopen(filename, "a+");
	if (!file) {
		file = rz_sys_fopen(filename, "w+");
	}
	if (file) {
		logcfg.file = file;
	} else {
		// failed to open the file.
		ret = false;
	}

end:
	rz_th_lock_leave(logcfg.lock);
	return ret;
}

/**
 * \brief      When true, shows the function name and the source lines in the logs.
 *
 * \param[in]  show_sources  The boolean value to set show_sources to.
 */
RZ_API void rz_log_set_show_sources(bool show_sources) {
	log_init();
	rz_th_lock_enter(logcfg.lock);
	logcfg.show_sources = show_sources;
	rz_th_lock_leave(logcfg.lock);
}

/**
 * \brief      Enables colored logs.
 *
 * \param[in]  show_colors  Sets the pointer to colored or not colored tags.
 */
RZ_API void rz_log_set_colors(bool show_colors) {
	log_init();
	rz_th_lock_enter(logcfg.lock);
	logcfg.tags = show_colors ? level_tags_colors : level_tags_no_colors;
	rz_th_lock_leave(logcfg.lock);
}

/**
 * \brief      Adds a logging callback.
 *
 * \param[in]  show_colors  RzLogCallback style function to be called.
 */
RZ_API void rz_log_add_callback(RZ_NULLABLE RzLogCallback cbfunc) {
	if (!cbfunc) {
		return;
	}
	log_init();
	rz_th_lock_enter(logcfg.lock);
	if (!logcfg.callbacks) {
		logcfg.callbacks = rz_list_new();
	}
	if (!rz_list_contains(logcfg.callbacks, cbfunc)) {
		rz_list_append(logcfg.callbacks, cbfunc);
	}
	rz_th_lock_leave(logcfg.lock);
}

/**
 * \brief        Removes a logging callback
 *
 * \param cbfunc RzLogCallback style function to be called
 */
RZ_API void rz_log_del_callback(RZ_NULLABLE RzLogCallback cbfunc) {
	if (!cbfunc) {
		return;
	}
	log_init();
	rz_th_lock_enter(logcfg.lock);
	if (logcfg.callbacks) {
		rz_list_delete_val(logcfg.callbacks, cbfunc);
	}
	rz_th_lock_leave(logcfg.lock);
}

/**
 * \brief Add a non-consuming log observer without suppressing default stderr output.
 *
 * Observers receive messages at or above RZ_LOGLVL_WARN even when the
 * configured log level suppresses normal output (such as RZ_LOGLVL_NONE),
 * while messages below RZ_LOGLVL_WARN follow the configured log level.
 *
 * Observers are snapshotted under the internal log lock and invoked after
 * releasing it, so observers may safely acquire their own locks or call
 * rz_log_*_observer() without deadlocking.
 *
 * \param observer Callback invoked with log level, unprefixed message, and \p user
 * \param user Opaque user pointer passed to \p observer
 */
RZ_API void rz_log_add_observer(RZ_NULLABLE RzLogObserver observer, RZ_NULLABLE void *user) {
	if (!observer) {
		return;
	}
	log_init();
	rz_th_lock_enter(logcfg.lock);
	if (!logcfg.observers) {
		logcfg.observers = rz_list_newf(free);
	}
	if (logcfg.observers) {
		RzListIter *it;
		log_observer_entry_t *entry;
		bool exists = false;
		rz_list_foreach (logcfg.observers, it, entry) {
			if (entry->cb == observer && entry->user == user) {
				exists = true;
				break;
			}
		}
		if (!exists) {
			log_observer_entry_t *obs = RZ_NEW0(log_observer_entry_t);
			if (obs) {
				obs->cb = observer;
				obs->user = user;
				if (!rz_list_append(logcfg.observers, obs)) {
					free(obs);
				}
			}
		}
		if (rz_list_empty(logcfg.observers)) {
			RZ_FREE_CUSTOM(logcfg.observers, rz_list_free);
		}
	}
	rz_th_lock_leave(logcfg.lock);
}

/**
 * \brief Remove a log observer previously registered with rz_log_add_observer().
 *
 * \param observer Callback to remove
 * \param user Matching user pointer registered with \p observer
 */
RZ_API void rz_log_del_observer(RZ_NULLABLE RzLogObserver observer, RZ_NULLABLE void *user) {
	if (!observer) {
		return;
	}
	log_init();
	rz_th_lock_enter(logcfg.lock);
	RzListIter *it, *tmp;
	log_observer_entry_t *entry;
	rz_list_foreach_safe (logcfg.observers, it, tmp, entry) {
		if (entry->cb == observer && entry->user == user) {
			rz_list_delete(logcfg.observers, it);
			break;
		}
	}
	if (logcfg.observers && rz_list_empty(logcfg.observers)) {
		RZ_FREE_CUSTOM(logcfg.observers, rz_list_free);
	}
	rz_th_lock_leave(logcfg.lock);
}

#if RZ_BUILD_DEBUG
#define is_log_quiet(x) ((x) < logcfg.level && (x) < logcfg.abortlevel)
#else
#define is_log_quiet(x) ((x) < logcfg.level)
#endif /* RZ_BUILD_DEBUG */

RZ_API void rz_vlog(const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, RZ_OWN RZ_NULLABLE const char **out,
	const char *fmtstr, va_list args) {
	log_init();

	rz_th_lock_enter(logcfg.lock);
	bool quiet = is_log_quiet(level);
	if (quiet && (out || level < RZ_LOGLVL_WARN || !logcfg.observers)) {
		// Don't print if output level is lower than current level
		// Don't ignore fatal/trap errors
		rz_th_lock_leave(logcfg.lock);
		return;
	}
	if (!tag) {
		tag = RZ_BETWEEN(0, level, (RZ_LOGLVL_SIZE - 1)) ? logcfg.tags[level] : "";
	}
	bool show_sources = logcfg.show_sources;
	rz_th_lock_leave(logcfg.lock);

	// copy args only if we print the log
	va_list args_copy;
	va_copy(args_copy, args);

	// Build output string with src info, and formatted output
	RzStrBuf sb;
	rz_strbuf_init(&sb);

	rz_strbuf_append(&sb, tag);
	if (*tag) {
		rz_strbuf_append(&sb, ": ");
	}
	if (show_sources) {
		rz_strbuf_appendf(&sb, "%s in %s:%i: ", funcname, filename, lineno);
	}
	size_t msg_offset = rz_strbuf_length(&sb);
	rz_strbuf_vappendf(&sb, fmtstr, args);

	char *output_buf = rz_strbuf_drain_nofree(&sb);
	if (!output_buf) {
		va_end(args_copy);
		return;
	}

	// critical section
	rz_th_lock_enter(logcfg.lock);
	if (!quiet) {
		if (out) {
			*out = strdup(output_buf);
		} else if (rz_list_length(logcfg.callbacks) > 0) {
			// Print the log using the callbacks
			RzListIter *it;
			RzLogCallback cb;
			rz_list_foreach (logcfg.callbacks, it, cb) {
				cb(output_buf, funcname, filename, lineno, level, NULL, fmtstr, args_copy);
			}
		} else {
			// Print the log using stderr
			fputs(output_buf, stderr);
		}
	}
	va_end(args_copy);

	log_observer_entry_t stack_observers[8];
	log_observer_entry_t *obs_snapshot = stack_observers;
	size_t obs_count = 0;
	if (!out && logcfg.observers) {
		size_t n = rz_list_length(logcfg.observers);
		if (n > RZ_ARRAY_SIZE(stack_observers)) {
			obs_snapshot = RZ_NEWS(log_observer_entry_t, n);
		}
		if (obs_snapshot) {
			RzListIter *it;
			log_observer_entry_t *obs;
			rz_list_foreach (logcfg.observers, it, obs) {
				obs_snapshot[obs_count++] = *obs;
			}
		}
	}

	// Log to file if enabled
	if (!quiet && logcfg.file) {
		fputs(output_buf, logcfg.file);
		fflush(logcfg.file);
	}

#if RZ_BUILD_DEBUG
	bool should_abort = level >= logcfg.abortlevel && level != RZ_LOGLVL_NONE;
#endif
	rz_th_lock_leave(logcfg.lock);

	for (size_t i = 0; i < obs_count; i++) {
		obs_snapshot[i].cb(level, output_buf + msg_offset, obs_snapshot[i].user);
	}
	if (obs_snapshot != stack_observers) {
		free(obs_snapshot);
	}

#if RZ_BUILD_DEBUG
	if (should_abort) {
		// this will abort the execution
		// rz_sys_breakpoint is going to be called so we must flush buffers.
		fflush(stdout);
		fflush(stderr);
		rz_sys_breakpoint();
	}
#endif
	free(output_buf);
}

/**
 * \brief Internal logging function used by preprocessor macros
 * \param funcname Contains the function name of the calling function
 * \param filename Contains the filename that funcname is defined in
 * \param lineno The line number that this log call is being made from in filename
 * \param lvl Logging level for output
 * \param tag A string placed at the beginning of the log message. If NULL, the log level is printed.
 * \param fmtstr A printf like string

  This function is used by the RZ_LOG_* preprocessor macros for logging
*/
RZ_API void rz_log(const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	va_list args;

	va_start(args, fmtstr);
	rz_vlog(funcname, filename, lineno, level, tag, NULL, fmtstr, args);
	va_end(args);
}

/**
 * \brief Logging function for simple strings.
 *
 * \param funcname Contains the function name of the calling function
 * \param filename Contains the filename that \p funcname is defined in
 * \param lineno The line number that this log call is being made from in filename
 * \param lvl Logging level for output
 * \param tag A string placed at the beginning of the log message. If NULL, the log level is printed.
 * \param msg The log message.
 */
RZ_API void rz_log_str(const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *msg) {
	rz_log(funcname, filename, lineno, level, tag, "%s", msg);
}
