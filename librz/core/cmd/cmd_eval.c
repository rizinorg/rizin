// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stddef.h>
#include <stdbool.h>
#include <rz_core.h>
#include <rz_util/rz_set.h>
#include <rz_util/rz_str.h>
#include "../core_private.h"

static bool load_theme(RzCore *core, const char *path) {
	if (!rz_file_exists(path)) {
		return false;
	}
	bool res = rz_core_cmd_file(core, path);
	if (res) {
		rz_cons_pal_update_event(core->cons);
	}
	return res;
}

RZ_API bool rz_core_theme_load(RzCore *core, const char *name) {
	bool failed = false;
	if (RZ_STR_ISEMPTY(name)) {
		return false;
	}
	if (!rz_str_cmp(name, "default", strlen(name))) {
		char *tmp = rz_str_dup(name);
		free(core->curtheme);
		core->curtheme = tmp;
		rz_cons_pal_init(core->cons->context);
		return true;
	}

	char *tmp = NULL;
	char *home_themes = rz_path_home_prefix(RZ_THEMES);
	char *system_themes = rz_path_system(core->sys_path, RZ_THEMES);
	char *extra_themes = rz_path_extra(RZ_THEMES);
	char *home_file = rz_file_path_join(home_themes, name);
	char *system_file = rz_file_path_join(system_themes, name);
	char *extra_file = extra_themes ? rz_file_path_join(extra_themes, name) : NULL;
	free(system_themes);
	free(home_themes);
	free(extra_themes);

	if (load_theme(core, home_file)) {
		goto success;
	}

	if (load_theme(core, system_file)) {
		goto success;
	}

	if (load_theme(core, extra_file)) {
		goto success;
	}

	if (load_theme(core, name)) {
		goto success;
	}

	RZ_LOG_ERROR("core: cannot open colorscheme profile (%s)\n", name);
	failed = true;
	goto fail;

success:
	tmp = rz_str_dup(name);
	free(core->curtheme);
	core->curtheme = tmp;
fail:
	free(home_file);
	free(system_file);
	free(extra_file);
	return !failed;
}

static void list_themes_in_path(RzSetS *themes, const char *path) {
	RzListIter *iter;
	const char *fn;
	RzList *files = rz_sys_dir(path);
	rz_list_foreach (files, iter, fn) {
		if (*fn && *fn != '.') {
			rz_set_s_add(themes, fn);
		}
	}
	rz_list_free(files);
}

RZ_API char *rz_core_theme_get(RzCore *core) {
	return core->curtheme;
}

static int compare_strings(const char *s1, const char *s2, RZ_UNUSED void *user) {
	return strcmp(s1, s2);
}

/**
 * \brief Returns themes for autocompletion.
 *
 * \param core The RzCore struct to use
 * \return Pointer to a NULL terminated array of theme names or NULL in case of failure.
 */
RZ_IPI RZ_OWN char **rz_core_autocomplete_rotate_theme(RzCore *core) {
	RzPVector *themes = rz_core_get_themes(core);
	if (!themes) {
		return NULL;
	}
	size_t count = rz_pvector_len(themes);
	char **theme_name = RZ_NEWS0(char *, count + 1);
	if (!theme_name) {
		rz_pvector_free(themes);
		return NULL;
	}

	size_t i = 0;
	void **iter;
	rz_pvector_foreach (themes, iter) {
		theme_name[i++] = rz_str_dup(*iter);
	}
	rz_pvector_free(themes);
	return theme_name;
}

/**
 * \brief Get names of available rizin themes.
 *
 * \param core The RzCore struct to use
 * \return On success, an RzPVector pointer, otherwise NULL.
 */
RZ_API RZ_OWN RzPVector /*<char *>*/ *rz_core_get_themes(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, NULL);

	RzSetS *themes = rz_set_s_new(HT_STR_DUP);
	if (!themes) {
		return NULL;
	}

	char *path = rz_path_home_prefix(RZ_THEMES);
	if (path) {
		list_themes_in_path(themes, path);
		RZ_FREE(path);
	}

	path = rz_path_system(core->sys_path, RZ_THEMES);
	if (path) {
		list_themes_in_path(themes, path);
		RZ_FREE(path);
	}

	path = rz_path_extra(RZ_THEMES);
	if (path) {
		list_themes_in_path(themes, path);
		RZ_FREE(path);
	}

	RzPVector *vec = rz_set_s_to_vector(themes);
	if (!vec) {
		rz_set_s_free(themes);
		return NULL;
	}
	rz_pvector_push(vec, rz_str_dup("default"));
	rz_pvector_sort(vec, (RzPVectorComparator)compare_strings, NULL);
	rz_set_s_free(themes);
	return vec;
}

RZ_API void rz_core_theme_nextpal(RzCore *core, RzConsPalSeekMode mode) {
	rz_return_if_fail(core && core->curtheme);

	void **iter;
	size_t idx;
	RzPVector *files = rz_core_get_themes(core);
	const char *new_theme = NULL;
	rz_pvector_enumerate (files, iter, idx) {
		const char *fn = *iter;
		if (strcmp(fn, core->curtheme)) {
			continue;
		}
		switch (mode) {
		case RZ_CONS_PAL_SEEK_PREVIOUS:
			if (idx > 0) {
				new_theme = rz_pvector_at(files, idx - 1);
			}
			break;
		case RZ_CONS_PAL_SEEK_NEXT:
			if (idx < rz_pvector_len(files) - 1) {
				new_theme = rz_pvector_at(files, idx + 1);
			}
			break;
		default:
			rz_warn_if_reached();
			break;
		}
		break;
	}
	if (new_theme) {
		rz_core_theme_load(core, new_theme);
	}
	rz_pvector_free(files);
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_list_help_handler(RzCore *core, int argc, const char **argv) {
	RzCmdDesc *cd = rz_cmd_get_desc(core->rcmd, "ecl");
	if (!cd || !cd->help || !cd->help->details) {
		return RZ_CMD_STATUS_ERROR;
	}

	const RzCmdDescDetail *details = cd->help->details;
	const RzCmdDescDetailEntry *entry = details[0].entries;

	size_t max_len = 0;
	const RzCmdDescDetailEntry *tmp_entry = entry;
	while (tmp_entry && tmp_entry->text) {
		size_t len = strlen(tmp_entry->text);
		if (len > max_len) {
			max_len = len;
		}
		tmp_entry++;
	}

	int pal_len = rz_cons_pal_len();
	for (int i = 0; i < pal_len; i++) {
		const char *color_name = rz_cons_pal_get_name(core->cons, i);
		if (!color_name) {
			continue;
		}

		const char *description = NULL;
		const RzCmdDescDetailEntry *desc_entry = details[0].entries;
		while (desc_entry && desc_entry->text) {
			if (!strcmp(desc_entry->text, color_name)) {
				description = desc_entry->comment;
				break;
			}
			desc_entry++;
		}

		if (!description) {
			continue;
		}

		RzColor rcolor = rz_cons_pal_get_i(core->cons, i);

		char color_str[128];
		rz_cons_rgb_str_mode(core->cons->context->color_mode, color_str, sizeof(color_str), &rcolor);

		char *pad = rz_str_pad(' ', max_len + 2 - strlen(color_name));

		rz_cons_printf(core->cons, " %s##" Color_RESET " %s%s%s\n",
			color_str,
			color_name,
			pad,
			description);

		free(pad);
	}

	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_list_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	if (argc == 3) {
		const char *color_var = argv[2];
		if (rz_str_startswith(argv[2], "$")) {
			color_var = rz_cmd_alias_get(core->rcmd, color_var, 0);
		}
		if (!rz_cons_pal_set(core->cons, argv[1], color_var)) {
			return RZ_CMD_STATUS_ERROR;
		}
		rz_cons_pal_update_event(core->cons);
		return RZ_CMD_STATUS_OK;
	} else if (argc == 2) {
		char color[32];
		RzColor rcolor = rz_cons_pal_get(core->cons, argv[1]);
		rz_cons_rgb_str(core->cons, color, sizeof(color), &rcolor);
		eprintf("(%s)(%sCOLOR" Color_RESET ")\n", argv[1], color);
		return RZ_CMD_STATUS_OK;
	}

	switch (state->mode) {
	case RZ_OUTPUT_MODE_JSON:
		rz_cons_pal_list_as_json(core->cons, state->d.pj);
		break;
	case RZ_OUTPUT_MODE_STANDARD:
		rz_cons_pal_list_visual(core->cons);
		break;
	default:
		return RZ_CMD_STATUS_ERROR;
	};
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_display_palette_css_handler(RzCore *core, int argc, const char **argv) {
	rz_cons_pal_list_as_css(core->cons, argv[1]);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_set_default_palette_handler(RzCore *core, int argc, const char **argv) {
	rz_cons_pal_init(core->cons->context);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_set_random_palette_handler(RzCore *core, int argc, const char **argv) {
	rz_cons_pal_random(core->cons);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_set_colorful_palette_handler(RzCore *core, int argc, const char **argv) {
	rz_cons_pal_show(core->cons);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_load_previous_theme_handler(RzCore *core, int argc, const char **argv) {
	rz_core_theme_nextpal(core, RZ_CONS_PAL_SEEK_PREVIOUS);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_load_next_theme_handler(RzCore *core, int argc, const char **argv) {
	rz_core_theme_nextpal(core, RZ_CONS_PAL_SEEK_NEXT);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_highlight_list_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	RzCmdStateOutput state = { 0 };
	rz_cmd_state_output_init(&state, mode, core);
	rz_core_meta_print_list_all(core, RZ_META_TYPE_HIGHLIGHT, &state);
	rz_cmd_state_output_print(&state, core->cons);
	rz_cmd_state_output_fini(&state);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_load_theme_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	PJ *pj = state->d.pj;
	if (argc == 2) {
		return bool2status(rz_core_theme_load(core, argv[1]));
	}
	RzPVector *themes = rz_core_get_themes(core);
	if (!themes) {
		return RZ_CMD_STATUS_ERROR;
	}
	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		pj_a(pj);
	}
	void **iter;
	rz_pvector_foreach (themes, iter) {
		const char *th = *iter;
		switch (state->mode) {
		case RZ_OUTPUT_MODE_JSON: {
			pj_s(pj, th);
			break;
		}
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_printf(core->cons, "%s\n", th);
			break;
		default:
			if (core->curtheme && !strcmp(core->curtheme, th)) {
				rz_cons_printf(core->cons, "> %s\n", th);
			} else {
				rz_cons_printf(core->cons, "  %s\n", th);
			}
		}
	}
	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		pj_end(pj);
	}
	rz_pvector_free(themes);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_list_current_theme_handler(RzCore *core, int argc, const char **argv) {
	rz_cons_println(core->cons, rz_core_theme_get(core));
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_list_reload_current_handler(RzCore *core, int argc, const char **argv) {
	rz_core_theme_load(core, rz_core_theme_get(core));
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief Returns the path of the theme file \p name, searching the same
 * directories as rz_core_theme_load(), or NULL if it is not found.
 */
static RZ_OWN char *theme_file_path(RzCore *core, const char *name) {
	char *dirs[] = {
		rz_path_home_prefix(RZ_THEMES),
		rz_path_system(core->sys_path, RZ_THEMES),
		rz_path_extra(RZ_THEMES),
	};
	char *found = NULL;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(dirs); i++) {
		if (!found && dirs[i]) {
			char *path = rz_file_path_join(dirs[i], name);
			if (path && rz_file_exists(path)) {
				found = path;
			} else {
				free(path);
			}
		}
		free(dirs[i]);
	}
	return found;
}

/**
 * \brief Reads the value of the SPDX header \p key (e.g. "SPDX-License-Identifier")
 * from the leading comment block of a theme file.
 */
static RZ_OWN char *theme_header_value(const char *content, const char *key) {
	const char *line = content;
	size_t key_len = strlen(key);
	while (line && *line == '#') {
		const char *p = line + 1;
		while (*p == ' ') {
			p++;
		}
		if (!strncmp(p, key, key_len) && p[key_len] == ':') {
			const char *end = strchr(p, '\n');
			char *value = end ? rz_str_ndup(p + key_len + 1, end - (p + key_len + 1))
					  : rz_str_dup(p + key_len + 1);
			if (value) {
				rz_str_trim(value);
			}
			return value;
		}
		line = strchr(line, '\n');
		if (line) {
			line++;
		}
	}
	return NULL;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_theme_info_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	const char *name = argc > 1 ? argv[1] : rz_core_theme_get(core);
	if (RZ_STR_ISEMPTY(name)) {
		name = "default";
	}
	char *author = NULL;
	char *license = NULL;
	if (strcmp(name, "default")) {
		char *path = theme_file_path(core, name);
		if (!path) {
			RZ_LOG_ERROR("core: cannot find theme '%s'\n", name);
			return RZ_CMD_STATUS_ERROR;
		}
		char *content = rz_file_slurp(path, NULL);
		free(path);
		if (!content) {
			RZ_LOG_ERROR("core: cannot read theme '%s'\n", name);
			return RZ_CMD_STATUS_ERROR;
		}
		author = theme_header_value(content, "SPDX-FileCopyrightText");
		license = theme_header_value(content, "SPDX-License-Identifier");
		free(content);
	}

	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_ks(pj, "name", name);
		pj_ks(pj, "author", author ? author : "");
		pj_ks(pj, "license", license ? license : "");
		pj_end(pj);
	} else {
		rz_cons_printf(core->cons, "name: %s\n", name);
		if (!strcmp(name, "default")) {
			rz_cons_printf(core->cons, "built-in theme\n");
		} else {
			rz_cons_printf(core->cons, "author: %s\n", author ? author : "unknown");
			rz_cons_printf(core->cons, "license: %s\n", license ? license : "unknown");
		}
	}
	free(author);
	free(license);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_highlight_current_instruction_handler(RzCore *core, int argc, const char **argv) {
	char *dup = rz_str_newf("bgonly %s", argv[1]);
	char *color_code = rz_cons_pal_parse(core->cons, dup, NULL);
	RZ_FREE(dup);
	if (!color_code) {
		RZ_LOG_ERROR("core: Unknown color %s\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	rz_meta_set_string(core->analysis, RZ_META_TYPE_HIGHLIGHT, core->offset, "");
	const char *str = rz_meta_get_string(core->analysis, RZ_META_TYPE_HIGHLIGHT, core->offset);
	dup = rz_str_newf("%s \"%s\"", str ? str : "", color_code ? color_code : core->cons->context->pal.wordhl);
	rz_meta_set_string(core->analysis, RZ_META_TYPE_HIGHLIGHT, core->offset, dup);
	RZ_FREE(color_code);
	RZ_FREE(dup);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_highlight_instruction_word_handler(RzCore *core, int argc, const char **argv) {
	char *color_code = NULL, *dup = NULL;
	if (argc == 3) {
		dup = rz_str_newf("bgonly %s", argv[2]);
		color_code = rz_cons_pal_parse(core->cons, dup, NULL);
		RZ_FREE(dup);
		if (!color_code) {
			RZ_LOG_ERROR("core: Unknown color %s\n", argv[2]);
			return RZ_CMD_STATUS_ERROR;
		}
	}
	rz_meta_set_string(core->analysis, RZ_META_TYPE_HIGHLIGHT, core->offset, "");
	const char *str = rz_meta_get_string(core->analysis, RZ_META_TYPE_HIGHLIGHT, core->offset);
	dup = rz_str_newf("%s \"%s%s\"", str, argv[1], color_code ? color_code : core->cons->context->pal.wordhl);
	rz_meta_set_string(core->analysis, RZ_META_TYPE_HIGHLIGHT, core->offset, dup);
	RZ_FREE(dup);
	RZ_FREE(color_code);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_highlight_list_current_handler(RzCore *core, int argc, const char **argv) {
	RzCmdStateOutput state = { 0 };
	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, core);
	rz_core_meta_print_list_in_function(core, RZ_META_TYPE_COMMENT, core->offset, &state);
	rz_cmd_state_output_print(&state, core->cons);
	rz_cmd_state_output_fini(&state);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_highlight_remove_all_handler(RzCore *core, int argc, const char **argv) {
	rz_meta_del(core->analysis, RZ_META_TYPE_HIGHLIGHT, 0, UT64_MAX);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_cmd_eval_color_highlight_remove_current_handler(RzCore *core, int argc, const char **argv) {
	rz_meta_del(core->analysis, RZ_META_TYPE_HIGHLIGHT, core->offset, 1);
	return RZ_CMD_STATUS_OK;
}

static void print_all_plugin_configs(RzCore *core) {
	// Incomplete plugin config key.
	RzConfig **cfg;
	RzCmdStateOutput state = { 0 };
	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIET, core);
	RzIterator it = (RzIterator){ 0 };
	if (ht_sp_as_iter(core->plugin_configs, &it)) {
		rz_iterator_foreach(&it, cfg) {
			rz_core_config_print_all(*cfg, "", &state, core->cons);
		}
	}
	rz_iterator_fini(&it);
	rz_cmd_state_output_print(&state, core->cons);
	rz_cmd_state_output_fini(&state);
}

static RZ_BORROW RzConfig *eval_get_config_obj_by_key(const RzCore *core, const char *config_str, bool *invalid_plugin) {
	rz_return_val_if_fail(core && config_str, NULL);
	if (invalid_plugin) {
		*invalid_plugin = false;
	}
	RzConfig *cfg = NULL;
	if (!rz_str_startswith(config_str, "plugins")) {
		return core->config;
	}

	// Plugin config. Check for name.
	const char *first_dot = strchr(config_str, '.');
	if (!first_dot) {
		return NULL;
	}
	const char *second_dot = strchr(first_dot + 1, '.');
	bool cfg_found = false;
	if (!second_dot) {
		if (RZ_STR_ISEMPTY(first_dot + 1)) {
			return NULL;
		}
		cfg = ht_sp_find(core->plugin_configs, first_dot + 1, &cfg_found);
	} else {
		char *config_name = rz_sub_str_ptr(config_str, first_dot + 1, second_dot - 1);
		cfg = ht_sp_find(core->plugin_configs, config_name, &cfg_found);
		free(config_name);
	}
	if (!cfg_found) {
		RZ_LOG_DEBUG("Did not find plugin config with name '%s'\n", config_str);
		if (invalid_plugin) {
			*invalid_plugin = true;
		}
		return NULL;
	}
	return cfg;
}

static RZ_BORROW RzConfig *eval_get_config_obj_by_key_or_error(RzCore *core, const char *config_str, RzCmdStatus *status) {
	bool invalid_plugin = false;
	RzConfig *cfg = eval_get_config_obj_by_key(core, config_str, &invalid_plugin);
	if (!cfg) {
		if (invalid_plugin) {
			RZ_LOG_ERROR("core: Invalid config key '%s'\n", config_str);
			*status = RZ_CMD_STATUS_ERROR;
		} else {
			print_all_plugin_configs(core);
			*status = RZ_CMD_STATUS_OK;
		}
	}
	return cfg;
}

RZ_IPI RzCmdStatus rz_eval_getset_handler(RzCore *core, int argc, const char **argv) {
	RzCmdStatus ret = RZ_CMD_STATUS_OK;
	int i;
	for (i = 1; i < argc; i++) {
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
			RZ_LOG_ERROR("core: No string specified before `=`. Make sure to use the format <key>=<value> without spaces.\n");
			rz_list_free(l);
			continue;
		}

		RzCmdStatus status;
		RzConfig *cfg = eval_get_config_obj_by_key_or_error(core, key, &status);
		if (!cfg) {
			rz_list_free(l);
			return status;
		}
		if (llen == 1 && rz_str_endswith(key, ".")) {
			// no value was set, only key with ".". List possible sub-keys.
			RzCmdStateOutput state = { 0 };
			rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIET, core);
			rz_core_config_print_all(cfg, key, &state, core->cons);
			rz_cmd_state_output_print(&state, core->cons);
			rz_cmd_state_output_fini(&state);
		} else if (llen == 1) {
			// no value was set, show the value of the key
			char *v = rz_config_get_as_string(cfg, key);
			if (!v) {
				RZ_LOG_ERROR("core: Invalid config key '%s'\n", key);
				rz_list_free(l);
				return RZ_CMD_STATUS_ERROR;
			}
			rz_cons_printf(core->cons, "%s\n", v);
			free(v);
		} else if (llen == 2) {
			char *value = rz_list_get_n(l, 1);
			// the setters list the accepted values for `?` instead of setting it
			if (!rz_config_set_any(cfg, key, value) && strcmp(value, "?")) {
				ret = RZ_CMD_STATUS_ERROR;
			}
		}
		rz_list_free(l);
	}
	return ret;
}

RZ_IPI RzCmdStatus rz_eval_list_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	const char *arg = argc > 1 ? argv[1] : "";
	RzCmdStatus status;
	RzConfig *cfg = eval_get_config_obj_by_key_or_error(core, arg, &status);
	if (!cfg) {
		return status;
	}
	rz_core_config_print_all(cfg, arg, state, core->cons);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_eval_reset_handler(RzCore *core, int argc, const char **argv) {
	const char *key = argc > 1 ? argv[1] : NULL;
	if (key) {
		return rz_config_reset(core->config, key) ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
	} else {
		rz_config_free(core->config);
		return rz_core_config_init(core) ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
	}
}

RZ_IPI RzCmdStatus rz_eval_bool_invert_handler(RzCore *core, int argc, const char **argv) {
	RzCmdStatus status;
	RzConfig *cfg = eval_get_config_obj_by_key_or_error(core, argv[1], &status);
	if (!cfg) {
		return status;
	}
	if (!rz_config_toggle(cfg, argv[1])) {
		RZ_LOG_ERROR("core: Cannot toggle config key '%s'\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_eval_editor_handler(RzCore *core, int argc, const char **argv) {
	RzCmdStatus status;
	RzConfig *cfg = eval_get_config_obj_by_key_or_error(core, argv[1], &status);
	if (!cfg) {
		return status;
	}
	char *val = rz_config_get_as_string(cfg, argv[1]);
	if (!val) {
		RZ_LOG_ERROR("core: Invalid config key '%s'\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	char *p = rz_core_editor(core, NULL, val);
	if (!p) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_str_replace_char(p, '\n', ';');
	rz_config_set_any(cfg, argv[1], p);
	free(val);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_eval_readonly_handler(RzCore *core, int argc, const char **argv) {
	RzCmdStatus status;
	RzConfig *cfg = eval_get_config_obj_by_key_or_error(core, argv[1], &status);
	if (!cfg) {
		return status;
	}

	if (!rz_config_set_readonly(cfg, argv[1], true)) {
		RZ_LOG_ERROR("core: Cannot make eval '%s' readonly.\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_eval_spaces_handler(RzCore *core, int argc, const char **argv) {
	const char *arg = argc > 1 ? argv[1] : NULL;
	RzList *list = rz_core_config_in_space(core, arg);
	if (!list) {
		return RZ_CMD_STATUS_ERROR;
	}
	RzListIter *iter;
	char *name;
	rz_list_foreach (list, iter, name) {
		rz_cons_println(core->cons, name);
	}
	rz_list_free(list);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_eval_type_handler(RzCore *core, int argc, const char **argv) {
	RzCmdStatus status;
	RzConfig *cfg = eval_get_config_obj_by_key_or_error(core, argv[1], &status);
	if (!cfg) {
		return status;
	}
	RzConfigNode *node = rz_config_node_get(cfg, argv[1]);
	if (!node) {
		RZ_LOG_ERROR("core: Cannot find eval '%s'.\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}

	const char *type = rz_config_node_type(node);
	if (!type) {
		RZ_LOG_ERROR("core: Cannot find type of eval '%s'.\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	rz_cons_println(core->cons, type);
	return RZ_CMD_STATUS_OK;
}
