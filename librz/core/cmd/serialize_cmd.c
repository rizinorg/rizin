// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_list.h"
#include "rz_util/rz_json.h"
#include "rz_util/rz_pj.h"
#include <rz_util/rz_assert.h>
#include <rz_types.h>
#include <rz_util.h>
#include <rz_cmd.h>

/*
 * SDB Format:
 *   /cmd
        /macros
 *          <macro name>={
                "code":<str>,
                "args": [<str>, ...]
        }
 */

 /**
 * \brief Save macros to a database.
 *
 * Serializes all macros from the given command \p cmd into the namespace
 * "macros" within the database \p db. 
 *
 * \param db Database to save into.
 * \param cmd Command containing the macro.
 */

 RZ_API void rz_serialize_cmd_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzCmd *cmd) {
	rz_return_if_fail(db && cmd);

    RzList *macros = rz_cmd_macro_list(cmd);

    if (!macros) {
        return;
    }

    if (rz_list_empty(macros)) {
        rz_list_free(macros);
        return;
    }
    
    Sdb *macros_db = sdb_ns(db, "macros", true);

    if (!macros_db) {
		rz_list_free(macros);
        return;
	}

    RzListIter *iter;
    RzCmdMacro *mc;
	
    rz_list_foreach(macros, iter, mc) {
        PJ *j = pj_new();

        if (!j) {
            rz_list_free(macros);
            return;
        }

        pj_o(j);
        pj_ks(j, "code", mc->code);

        pj_ka(j, "args");

        for (size_t i = 0; i < mc->nargs; i++) {
            pj_s(j, mc->args[i]);
        }

        pj_end(j);
        pj_end(j);

        sdb_set(macros_db, mc->name, pj_string(j));
        pj_free(j);
    }

    rz_list_free(macros);
}


static bool callback(void *user, const SdbKv *kv) {
    RzCmd *cmd = user;

    const char *macro_key = sdbkv_key(kv);
    const char *macro_data = sdbkv_value(kv);
    
    if (!macro_key || !macro_data) {
		return false;
	}

    RzJson *json = rz_json_parse((char *)macro_data);
    bool res = true;

    if (!json || json->type != RZ_JSON_OBJECT) {
        rz_json_free(json);
		return false;
	}

    const RzJson *code = rz_json_get(json, "code");
    const RzJson *args = rz_json_get(json, "args");

    if (!code || code->type != RZ_JSON_STRING) {
        res = false;
        goto clean;
    }  

    if (!args || args->type != RZ_JSON_ARRAY) {
        res = false;
        goto clean;
    }

    size_t nargs = args->children.count;
    const char **macro_args = calloc(nargs + 1, sizeof(char *));

    if (!macro_args) {
        res = false;
        goto clean;
    }

    size_t i = 0;

    for (RzJson *arg = args->children.first; arg; arg = arg->next) {
        if (arg->type != RZ_JSON_STRING) {
            res = false;
            free(macro_args);
            goto clean;
        }

        macro_args[i++] = arg->str_value;
    }


    if (i == nargs) {
        res = rz_cmd_macro_add(cmd, macro_key, macro_args, code->str_value);
    } else {
        res = false;
    }
    
    free(macro_args);

    clean:
        rz_json_free(json);
	    return res;
}

static bool load_macros(RZ_NONNULL Sdb *macros_db, RZ_NONNULL RzCmd *cmd) {
    return sdb_foreach(macros_db, callback, cmd);
}

/**
 * \brief Loads macros from a database.
 *
 * Reconstructs command macros from the "cmd" namespace.
 *
 * \param db Database to load from.
 * \param cmd Command instance to add.
 * \param res Result info.
 * \return True if loading succeeds, false otherwise.
 */

RZ_API bool rz_serialize_cmd_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzCmd *cmd, RZ_NULLABLE RzSerializeResultInfo *res) {
	rz_return_val_if_fail(db && cmd, false);

    Sdb *macros_db = sdb_ns(db, "macros", false);

    if (!macros_db) {
		return true;
	}

    if (!load_macros(macros_db, cmd)) {
		RZ_SERIALIZE_ERR(res, "failed to parse a macro json");
		return false;
	}

    return true;
}  
