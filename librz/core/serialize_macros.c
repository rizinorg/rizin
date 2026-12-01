// SPDX-FileCopyrightText: 2026 The Rizin Project
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_pj.h>
#include <rz_util/rz_serialize.h>

/*
 * SDB Format:
 *
 * /macros
 *   <name>={"args":["arg",...],"code":"<body>"}
 *
 * <name> is the macro name ([A-Za-z0-9_.-]+). "args" is the formal parameter
 * list, in order, and may be empty. "code" is the macro body as stored by
 * RzCmd, including the leading ';' that the shell parser captures.
 *
 * Loading merges into the current command state. A macro that already exists
 * (for example one defined in ~/.rizinrc or later in the same session) is
 * updated. Macros that are not in the project are left in place.
 */

typedef struct {
	Sdb *db;
	bool failed;
} MacroSaveCtx;

typedef struct {
	RzCmd *cmd;
	RzSerializeResultInfo *res;
} MacroLoadCtx;

static bool macro_save_cb(RZ_UNUSED RzCmd *cmd, const RzCmdMacro *macro, void *user) {
	MacroSaveCtx *ctx = user;
	if (ctx->failed || !macro->name || !macro->code) {
		ctx->failed = true;
		return false;
	}
	if (macro->nargs && !macro->args) {
		ctx->failed = true;
		return false;
	}

	PJ *j = pj_new();
	if (!j) {
		ctx->failed = true;
		return false;
	}
	pj_o(j);
	pj_ka(j, "args");
	for (size_t i = 0; i < macro->nargs; i++) {
		if (!macro->args[i]) {
			ctx->failed = true;
			pj_free(j);
			return false;
		}
		pj_s(j, macro->args[i]);
	}
	pj_end(j);
	pj_ks(j, "code", macro->code);
	pj_end(j);
	if (!sdb_set(ctx->db, macro->name, pj_string(j))) {
		ctx->failed = true;
		pj_free(j);
		return false;
	}
	pj_free(j);
	return true;
}

/**
 * \brief Serialize command macros into an sdb namespace
 *
 * \param db sdb namespace to write, typically /core/macros
 * \param cmd command instance that owns the macros
 */
RZ_API void rz_serialize_macros_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzCmd *cmd) {
	rz_return_if_fail(db && cmd);
	MacroSaveCtx ctx = {
		.db = db,
		.failed = false,
	};
	rz_cmd_macro_foreach(cmd, macro_save_cb, &ctx);
	if (ctx.failed) {
		RZ_LOG_ERROR("core: failed to serialize a command macro\n");
	}
}

static bool macro_load_cb(void *user, const SdbKv *kv) {
	MacroLoadCtx *ctx = user;
	const char *name = sdbkv_key(kv);
	char *json_str = NULL;
	RzJson *json = NULL;
	const RzJson *args_json = NULL;
	const RzJson *code_json = NULL;
	const char **argv = NULL;
	const char **args = NULL;
	size_t nargs = 0;
	bool ok = false;
	const char *noargs[] = { NULL };

	if (!name || !*name) {
		RZ_SERIALIZE_ERR(ctx->res, "macro entry has an empty name");
		return false;
	}
	json_str = sdbkv_dup_value(kv);
	if (!json_str) {
		RZ_SERIALIZE_ERR(ctx->res, "failed to read macro \"%s\"", name);
		return false;
	}
	json = rz_json_parse(json_str);
	if (!json || json->type != RZ_JSON_OBJECT) {
		RZ_SERIALIZE_ERR(ctx->res, "failed to parse macro \"%s\"", name);
		goto beach;
	}

	args_json = rz_json_get(json, "args");
	code_json = rz_json_get(json, "code");
	if (!args_json || args_json->type != RZ_JSON_ARRAY ||
		!code_json || code_json->type != RZ_JSON_STRING || !code_json->str_value) {
		RZ_SERIALIZE_ERR(ctx->res, "macro \"%s\" is missing args or code", name);
		goto beach;
	}

	nargs = args_json->children.count;
	args = noargs;
	if (nargs) {
		argv = RZ_NEWS0(const char *, nargs + 1);
		if (!argv) {
			RZ_SERIALIZE_ERR(ctx->res, "failed to allocate arguments for macro \"%s\"", name);
			goto beach;
		}
		size_t i = 0;
		for (const RzJson *child = args_json->children.first; child; child = child->next, i++) {
			if (child->type != RZ_JSON_STRING || !child->str_value) {
				RZ_SERIALIZE_ERR(ctx->res, "macro \"%s\" has a non-string argument", name);
				goto beach;
			}
			argv[i] = child->str_value;
		}
		if (i != nargs) {
			RZ_SERIALIZE_ERR(ctx->res, "macro \"%s\" argument list is truncated", name);
			goto beach;
		}
		args = argv;
	}

	if (rz_cmd_macro_get(ctx->cmd, name)) {
		ok = rz_cmd_macro_update(ctx->cmd, name, args, code_json->str_value);
	} else {
		ok = rz_cmd_macro_add(ctx->cmd, name, args, code_json->str_value);
	}
	if (!ok) {
		RZ_SERIALIZE_ERR(ctx->res, "failed to restore macro \"%s\"", name);
	}

beach:
	free(argv);
	rz_json_free(json);
	free(json_str);
	return ok;
}

/**
 * \brief Deserialize command macros from an sdb namespace
 *
 * Existing macros of the same name are updated. Other macros already defined
 * on \p cmd are kept.
 *
 * \param db sdb namespace to read, typically /core/macros
 * \param cmd command instance to restore into
 * \param res optional list that receives parse errors
 * \return true if every entry was restored
 */
RZ_API bool rz_serialize_macros_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzCmd *cmd, RZ_NULLABLE RzSerializeResultInfo *res) {
	rz_return_val_if_fail(db && cmd, false);
	MacroLoadCtx ctx = {
		.cmd = cmd,
		.res = res,
	};
	return sdb_foreach(db, macro_load_cb, &ctx);
}
