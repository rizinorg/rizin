// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_serialize.h>
#include <rz_list.h>
#include <rz_vector.h>
#include <rz_type.h>
#include <sdb.h>

/**
 * Parse a type or take it from the cache if it has been parsed before already.
 * This cache is really only relevant because types are stored in the sdb as their C expression,
 * making them extremely slow to load. If they will be e.g. json in the future, this cache can be removed.
 *
 * The cache owns its stored RzType values and always returns an independent RzType to the caller.
 */
static RzType *parse_type_string_cached(RzTypeParser *parser, HtSP *cache, const char *str, char **error_msg) {
	rz_return_val_if_fail(str, NULL);
	RzType *r = ht_sp_find(cache, str, NULL);
	if (r) {
		*error_msg = NULL;
		return rz_type_clone(r);
	}
	r = rz_type_parse_string_single(parser, str, error_msg);
	if (r && (!error_msg || !*error_msg)) {
		RzType *cached = rz_type_clone(r);
		if (cached && !ht_sp_insert(cache, str, cached)) {
			rz_type_free(cached);
		}
	}
	return r;
}

typedef struct {
	RzTypeDB *typedb;
	Sdb *sdb;
	HtSP *type_str_cache;
	RzStrBuf key_sb;
	RzStrBuf type_sb;
} CallableLoadCtx;

static RzCallable *get_callable_type(CallableLoadCtx *ctx, const char *name) {
	rz_return_val_if_fail(ctx && ctx->typedb && ctx->sdb && RZ_STR_ISNOTEMPTY(name), NULL);
	RzTypeDB *typedb = ctx->typedb;
	Sdb *sdb = ctx->sdb;

	RzCallable *callable = rz_type_func_new(typedb, name, NULL);
	if (!callable) {
		return NULL;
	}

	size_t arguments = sdb_num_get(sdb, rz_strbuf_setf(&ctx->key_sb, "func.%s.args", name));
	if (arguments > 0 && !rz_pvector_reserve(callable->args, arguments)) {
		goto error;
	}

	for (size_t i = 0; i < arguments; i++) {
		const char *values = sdb_const_get(sdb, rz_strbuf_setf(&ctx->key_sb, "func.%s.arg.%" PFMTSZu, name, i));
		if (!values) {
			goto error;
		}
		char arg_name[32];
		const char *argument_name;
		const char *argument_type;
		const char *comma = strchr(values, SDB_RS);
		if (comma) {
			if (!rz_strbuf_setbin(&ctx->type_sb, (const ut8 *)values, (size_t)(comma - values))) {
				goto error;
			}
			argument_type = rz_strbuf_get(&ctx->type_sb);
			argument_name = comma + 1;
		} else {
			argument_type = values;
			// Autoname unnamed arguments
			argument_name = rz_strf(arg_name, "arg%" PFMTSZu, i);
		}
		char *error_msg = NULL;
		RzType *ttype = parse_type_string_cached(typedb->parser, ctx->type_str_cache, argument_type, &error_msg);
		if (!ttype || error_msg) {
			eprintf("error parsing \"%s\" func arg type \"%s\": %s\n", name, argument_type, error_msg);
			rz_type_free(ttype);
			free(error_msg);
			goto error;
		}
		RzCallableArg *arg = rz_type_callable_arg_new(typedb, argument_name, ttype);
		if (!arg) {
			goto error;
		}

		void *element = rz_pvector_push(callable->args, arg); // returns null if no space available
		if (!element) {
			rz_type_callable_arg_free(arg);
			goto error;
		}
	}

	const char *rettype = sdb_const_get(sdb, rz_strbuf_setf(&ctx->key_sb, "func.%s.ret", name));
	if (!rettype) {
		// best we can do for a broken database
		rettype = "void";
	}

	char *error_msg = NULL;
	RzType *ttype = parse_type_string_cached(typedb->parser, ctx->type_str_cache, rettype, &error_msg);
	if (!ttype || error_msg) {
		eprintf("error parsing \"%s\" func return type \"%s\": %s \n", name, rettype, error_msg);
		rz_type_free(ttype);
		free(error_msg);
		goto error;
	}
	callable->ret = ttype;

	// Optional "noreturn" attribute
	callable->noret = sdb_bool_get(sdb, rz_strbuf_setf(&ctx->key_sb, "func.%s.noreturn", name));

	return callable;

error:
	rz_type_callable_free(callable);
	return NULL;
}

static bool load_callable_cb(void *user, const SdbKv *kv) {
	if (sdbkv_value_len(kv) != 4 || strcmp(sdbkv_value(kv), "func")) {
		return true;
	}
	CallableLoadCtx *ctx = user;
	// eprintf("loading function: \"%s\"\n", sdbkv_key(kv));
	RzCallable *callable = get_callable_type(ctx, sdbkv_key(kv));
	if (callable) {
		ht_sp_update(ctx->typedb->callables, callable->name, callable);
		RZ_LOG_DEBUG("inserting the \"%s\" callable type\n", callable->name);
	}
	return true;
}

static bool sdb_load_callables(RzTypeDB *typedb, Sdb *sdb) {
	rz_return_val_if_fail(typedb && sdb, false);
	rz_type_db_load_pending(typedb);
	HtSP *type_str_cache = ht_sp_new(HT_STR_DUP, NULL, (HtSPFreeValue)rz_type_free); // cache from a known C type extr to its RzType representation for skipping the parser if possible
	if (!type_str_cache) {
		return false;
	}
	CallableLoadCtx ctx = {
		.typedb = typedb,
		.sdb = sdb,
		.type_str_cache = type_str_cache,
	};
	rz_strbuf_init(&ctx.key_sb);
	rz_strbuf_init(&ctx.type_sb);
	sdb_foreach(sdb, load_callable_cb, &ctx);
	rz_strbuf_fini(&ctx.key_sb);
	rz_strbuf_fini(&ctx.type_sb);
	ht_sp_free(type_str_cache);
	return true;
}

static bool sdb_load_by_path(RZ_NONNULL RzTypeDB *typedb, RZ_NONNULL const char *path) {
	rz_return_val_if_fail(typedb && path, false);
	if (RZ_STR_ISEMPTY(path)) {
		return false;
	}
	Sdb *db = sdb_new(0, path, 0);
	bool result = sdb_load_callables(typedb, db);
	sdb_close(db);
	sdb_free(db);
	return result;
}

static bool sdb_load_from_string(RZ_NONNULL RzTypeDB *typedb, RZ_NONNULL const char *string) {
	rz_return_val_if_fail(typedb && string, false);
	if (RZ_STR_ISEMPTY(string)) {
		return false;
	}
	Sdb *db = sdb_new0();
	sdb_query_lines(db, string);
	bool result = sdb_load_callables(typedb, db);
	sdb_close(db);
	sdb_free(db);
	return result;
}

struct typedb_sdb {
	const RzTypeDB *typedb;
	Sdb *sdb;
	RzStrBuf key_sb;
	RzStrBuf val_sb;
};

static void append_sanitized_sdb_key(RzStrBuf *sb, const char *s) {
	if (!s || !*s) {
		return;
	}
	const char *p = s;
	while (*p) {
		char c = *p;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			    (c >= '0' && c <= '9') || c == '_' || c == ':')) {
			if (p > s) {
				rz_strbuf_append_n(sb, s, (size_t)(p - s));
			}
			rz_strbuf_append_n(sb, "_", 1);
			s = p + 1;
		}
		p++;
	}
	if (p > s) {
		rz_strbuf_append_n(sb, s, (size_t)(p - s));
	}
}

static void save_callable(struct typedb_sdb *s, const RzCallable *callable) {
	rz_return_if_fail(s && s->typedb && s->sdb && callable && callable->name);
	const RzTypeDB *typedb = s->typedb;
	Sdb *sdb = s->sdb;
	/*
		C:
		type name (type param1, type param2, type paramN);
		Sdb:
		name=func
		func.name.args=N
		func.name.arg.0=type,param1
		func.name.arg.1=type,param2
		func.name.arg.N=type,paramN
		func.name.ret=type
	*/
	const char *cname = callable->name;
	// name=func
	sdb_set(sdb, cname, "func");

	// func.name.args=N
	sdb_num_set(sdb, rz_strbuf_setf(&s->key_sb, "func.%s.args", cname), rz_pvector_len(callable->args));

	size_t i = 0;
	void **it;
	rz_pvector_foreach (callable->args, it) {
		RzCallableArg *arg = *it;
		// func.name.arg.N=type,paramN
		char *arg_type = rz_type_as_string(typedb, arg->type);
		rz_strbuf_setf(&s->val_sb, "%s,", rz_str_get(arg_type));
		append_sanitized_sdb_key(&s->val_sb, arg->name);
		sdb_set(sdb,
			rz_strbuf_setf(&s->key_sb, "func.%s.arg.%" PFMTSZu, cname, i),
			rz_strbuf_get(&s->val_sb));
		free(arg_type);
		i++;
	}

	// func.name.ret=type
	if (callable->ret) {
		char *ret_type = rz_type_as_string(typedb, callable->ret);
		sdb_set_owned(sdb, rz_strbuf_setf(&s->key_sb, "func.%s.ret", cname), ret_type);
	}

	// Optional "noreturn" attribute
	if (callable->noret) {
		sdb_bool_set(sdb, rz_strbuf_setf(&s->key_sb, "func.%s.noreturn", cname), true);
	}
}

static bool export_callable_cb(void *user, RZ_UNUSED const char *k, const void *v) {
	struct typedb_sdb *s = user;
	RzCallable *callable = (RzCallable *)v;
	save_callable(s, callable);
	return true;
}

static bool callable_export_sdb(RZ_NONNULL Sdb *db, RZ_NONNULL const RzTypeDB *typedb) {
	rz_type_db_load_pending(typedb);
	struct typedb_sdb tdb = {
		.typedb = typedb,
		.sdb = db,
	};
	rz_strbuf_init(&tdb.key_sb);
	rz_strbuf_init(&tdb.val_sb);
	ht_sp_foreach(typedb->callables, export_callable_cb, &tdb);
	rz_strbuf_fini(&tdb.key_sb);
	rz_strbuf_fini(&tdb.val_sb);
	return true;
}

/**
 * \brief Loads the callable types from compiled SDB specified by path
 *
 * \param typedb RzTypeDB instance
 * \param path A path to the compiled SDB containing serialized types
 */
RZ_API bool rz_type_db_load_callables_sdb(RzTypeDB *typedb, RZ_NONNULL const char *path) {
	rz_return_val_if_fail(typedb && path, false);
	if (!rz_file_exists(path)) {
		return false;
	}
	return sdb_load_by_path(typedb, path);
}

/**
 * \brief Loads the callable types from SDB KV string
 *
 * \param typedb RzTypeDB instance
 * \param str A string in Key-Value format as for non-compiled SDB
 */
RZ_API bool rz_type_db_load_callables_sdb_str(RzTypeDB *typedb, RZ_NONNULL const char *str) {
	rz_return_val_if_fail(typedb && str, false);
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	return sdb_load_from_string(typedb, str);
}

/**
 * \brief Saves the callable types into SDB
 *
 * \param db A SDB database object
 * \param typedb RzTypeDB instance
 */
RZ_API void rz_serialize_callables_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzTypeDB *typedb) {
	rz_return_if_fail(db && typedb);
	callable_export_sdb(db, typedb);
}

/**
 * \brief Loads the callable types from SDB
 *
 * \param db A SDB database object
 * \param typedb RzTypeDB instance
 * \param res A structure where the result is stored
 */
RZ_API bool rz_serialize_callables_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzTypeDB *typedb, RZ_NULLABLE RzSerializeResultInfo *res) {
	rz_return_val_if_fail(db && typedb, false);
	return sdb_load_callables(typedb, db);
}
