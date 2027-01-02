// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../core_private.h"

HEAPTYPE(ut64);

#define SYNC_READ(type, failed) \
	do { \
		failed = false; \
		if (sync_cb && !sync_cb(core, type, false)) { \
			RZ_LOG_ERROR("Failed to read registers.\n"); \
			failed = true; \
		} \
	} while (0)
#define SYNC_READ_LIST(ritems, failed) \
	do { \
		failed = false; \
		if (rz_list_length(ritems) == 1) { \
			SYNC_READ(((RzRegItem *)rz_list_head(ritems))->type, failed); \
		} else if (rz_list_length(ritems) > 1) { \
			SYNC_READ(RZ_REG_TYPE_ANY, failed); \
		} \
	} while (0)
#define SYNC_WRITE(type, failed) \
	do { \
		failed = false; \
		if (sync_cb && !sync_cb(core, type, true)) { \
			RZ_LOG_ERROR("Failed to write registers.\n"); \
			failed = true; \
		} \
		rz_core_reg_update_flags(core); \
	} while (0)

/**
 * \brief Select registers by name, role, type, or size.
 *
 * Empty register classes may have no list after profile replacement.
 * \return A list of borrowed items, or NULL for an invalid filter or allocation failure.
 */
static RzList /*<RzRegItem *>*/ *filter_reg_items(RzReg *reg, RZ_NULLABLE const char *filter) {
	rz_return_val_if_fail(reg, NULL);
	if (RZ_STR_ISEMPTY(filter)) {
		// Select general-purpose registers and omit covered subregisters.
		const RzList *items = reg->regset[RZ_REG_TYPE_GPR].regs;
		return items ? rz_reg_filter_items_covered(items) : rz_list_new();
	}
	// all
	if (!strcmp(filter, "all")) {
		return rz_list_clone(reg->allregs);
	}
	// bit size
	char *end = NULL;
	unsigned long bits = strtoul(filter, &end, 0);
	if (!*end) {
		RzList *ret = rz_list_new();
		if (!ret) {
			return NULL;
		}
		RzListIter *iter;
		RzRegItem *ri;
		rz_list_foreach (reg->regset[RZ_REG_TYPE_GPR].regs, iter, ri) {
			if (ri->size == bits) {
				rz_list_push(ret, ri);
			}
		}
		return ret;
	}
	// type
	int type = rz_reg_type_by_name(filter);
	if (type >= 0) {
		const RzList *items = reg->regset[type].regs;
		return items ? rz_list_clone(items) : rz_list_new();
	}
	// role
	int role = rz_reg_role_by_name(filter);
	if (role >= 0) {
		const char *itemname = rz_reg_get_name(reg, role);
		if (!itemname) {
			return NULL;
		}
		filter = itemname; // fallthrough to the below query with the resolved reg name
	}
	// single register name
	RzRegItem *ri = rz_reg_get(reg, filter, RZ_REG_TYPE_ANY);
	if (!ri) {
		return NULL;
	}
	return rz_list_new_from_array((const void **)&ri, 1);
}

/// Format the value of a register as a nice hex string
static void format_reg_value(RzReg *reg, RzRegItem *item, char *out, size_t out_size) {
	RzBitVector *bv = rz_reg_get_bv(reg, item);
	if (!bv) {
		RZ_LOG_ERROR("core: Failed to read register\n");
		snprintf(out, out_size, "ERROR");
		return;
	}
	char *num = rz_bv_as_hex_string(bv, true);
	if (!num) {
		RZ_LOG_ERROR("core: Failed to convert bitvector register value to string\n");
		snprintf(out, out_size, "ERROR");
		goto fail;
	}
	snprintf(out, out_size, "%s", num);

fail:
	free(num);
	rz_bv_free(bv);
}

/// Check whether the given item's value has changed in the last step
static bool reg_has_changed(RzReg *reg, RzRegItem *item) {
	ut64 value = rz_reg_get_value(reg, item);
	rz_reg_arena_swap(reg, false);
	ut64 old = rz_reg_get_value(reg, item);
	rz_reg_arena_swap(reg, false);
	return old != value;
}

static void print_reg_not_found(const char *arg) {
	RZ_LOG_ERROR("No such register or register type: \"%s\"\n", rz_str_get(arg));
}

/**
 * Register assignment like reg=0x42
 *
 * \param core The RzCore instance
 * \param reg The RzReg instance
 * \param sync_cb Callback for synchronizing register state in command
 * \param name Register name
 * \param val Value
 * \return success
 */
RZ_API bool rz_core_reg_assign_sync(RZ_NONNULL RzCore *core, RZ_NONNULL RzReg *reg, RzCmdRegSync sync_cb, RZ_NONNULL const char *name, ut64 val) {
	rz_return_val_if_fail(core && reg && name, false);
	RzRegItem *ri = rz_reg_get(reg, name, RZ_REG_TYPE_ANY);
	if (!ri) {
		return false;
	}
	bool failed;
	SYNC_READ(ri->type, failed);
	if (failed) {
		return false;
	}
	rz_reg_set_value(reg, ri, val);
	SYNC_WRITE(ri->type, failed);
	return true;
}

/**
 * \brief (Sub)handler for register assignments like reg=0x42
 * \param arg the full argument string, like "reg = 0x42"
 * \param eq_pos index of the '=' in arg
 */
static RzCmdStatus assign_reg(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, RZ_NONNULL const char *arg, size_t eq_pos) {
	char *str = rz_str_dup(arg);
	if (RZ_STR_ISEMPTY(arg) || eq_pos == 0 || RZ_STR_ISEMPTY(str)) {
		free(str);
		return RZ_CMD_STATUS_ERROR;
	}
	str[eq_pos] = '\0';
	char *val = str + eq_pos + 1;
	rz_str_trim(str);
	rz_str_trim(val);
	ut64 nval = rz_num_math(core->num, val);
	bool ok = rz_core_reg_assign_sync(core, reg, sync_cb, str, nval);
	free(str);
	return bool2status(ok);
}

static const char *get_reg_color(RzCore *core, RzReg *reg, RzRegItem *item) {
	if (!rz_config_get_i(core->config, "scr.color")) {
		return NULL;
	}
	if (reg_has_changed(reg, item)) {
		return (core->cons && core->cons->context->pal.creg)
			? core->cons->context->pal.creg
			: Color_BWHITE;
	}
	return NULL;
}

static const char *get_reg_role_name(RzReg *reg, RzRegItem *item) {
	for (int i = 0; i < RZ_REG_NAME_LAST; i++) {
		const char *t = rz_reg_get_name(reg, i);
		if (t && !strcmp(t, item->name)) {
			return rz_reg_get_role(i);
		}
	}
	return NULL;
}

/**
 * Filter a list of RzRegItem and sync read
 *
 * \param core The RzCore instance
 * \param reg The RzReg instance
 * \param sync_cb Callback for synchronizing register state in command
 * \param filter Filter registers
 * \return An owned list of borrowed register items, possibly empty.
 * Returns NULL for an invalid filter, allocation failure, or synchronization failure.
 */
RZ_API RZ_OWN RzList /*<RzRegItem *>*/ *rz_core_reg_filter_items_sync(RZ_NONNULL RzCore *core, RZ_NONNULL RzReg *reg, RzCmdRegSync sync_cb, RZ_NULLABLE const char *filter) {
	rz_return_val_if_fail(core && reg, NULL);
	RzList *ritems = filter_reg_items(reg, filter);
	if (!ritems) {
		return NULL;
	}

	bool failed;
	SYNC_READ_LIST(ritems, failed);
	if (failed) {
		rz_list_free(ritems);
		return NULL;
	}
	return ritems;
}

static RzCmdStatus show_regs_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, const char *filter, RzCmdStateOutput *state) {
	RzList *ritems = rz_core_reg_filter_items_sync(core, reg, sync_cb, filter);
	if (!ritems) {
		print_reg_not_found(filter);
		return RZ_CMD_STATUS_ERROR;
	}

	if (state->mode == RZ_OUTPUT_MODE_TABLE) {
		rz_table_set_columnsf(state->d.t, "ssXxs", "role", "name", "value", "size", "type");
	} else if (state->mode == RZ_OUTPUT_MODE_JSON) {
		pj_o(state->d.pj);
	}

	RzListIter *iter;
	RzRegItem *item;
	char buf[256] = { 0 };
	rz_list_foreach (ritems, iter, item) {
		switch (state->mode) {
		case RZ_OUTPUT_MODE_STANDARD: {
			format_reg_value(reg, item, buf, sizeof(buf));
			const char *color = get_reg_color(core, reg, item);
			if (color) {
				rz_cons_print(core->cons, color);
			}
			rz_cons_printf(core->cons, "%s = %s", item->name, buf);
			if (color) {
				rz_cons_print(core->cons, Color_RESET);
			}
			rz_cons_print(core->cons, "\n");
			break;
		}
		case RZ_OUTPUT_MODE_QUIET:
			format_reg_value(reg, item, buf, sizeof(buf));
			rz_cons_printf(core->cons, "%s\n", buf);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "ssXxs",
				rz_str_get(get_reg_role_name(reg, item)),
				item->name, rz_reg_get_value(reg, item), (ut64)item->size, rz_reg_get_type(item->type));
			break;
		case RZ_OUTPUT_MODE_JSON:
			if (item->size <= 64) {
				pj_kn(state->d.pj, item->name, rz_reg_get_value(reg, item));
			} else {
				format_reg_value(reg, item, buf, sizeof(buf));
				pj_ks(state->d.pj, item->name, buf);
			}
			break;
		default:
			break;
		}
	}
	rz_list_free(ritems);

	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		pj_end(state->d.pj);
	}
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief Joins the arguments of a register assignment that were split around the '='
 *
 * "reg = value", "reg =value" and "reg= value" are received as separate arguments,
 * while "reg=value" is just one. All of them are merged into the "reg=value" form.
 *
 * \param argc number of arguments
 * \param argv the arguments (the first one is the command name and is skipped)
 * \return a list of newly allocated strings, one for each register filter or assignment
 */
static RZ_OWN RzList /*<char *>*/ *regs_join_assignments(int argc, const char **argv) {
	RzList *args = rz_list_newf(free);
	if (!args) {
		return NULL;
	}
	for (int i = 1; i < argc; i++) {
		char *arg = rz_str_dup(argv[i]);
		while (arg && i + 1 < argc && (*argv[i + 1] == '=' || (*arg && arg[strlen(arg) - 1] == '='))) {
			char *joined = rz_str_newf("%s%s", arg, argv[i + 1]);
			free(arg);
			arg = joined;
			i++;
		}
		if (!arg || !rz_list_append(args, arg)) {
			free(arg);
			rz_list_free(args);
			return NULL;
		}
	}
	return args;
}

RZ_IPI RzCmdStatus rz_regs_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv, RzCmdStateOutput *state) {
	bool did_assign = false;
	RzCmdStatus st = RZ_CMD_STATUS_OK;

	RzList *args = regs_join_assignments(argc, argv);
	if (!args) {
		return RZ_CMD_STATUS_ERROR;
	}

	RzListIter *it;
	const char *arg;
	rz_list_foreach (args, it, arg) {
		const char *eq = rz_str_strchr(arg, "=");
		if (!eq) {
			continue;
		}
		did_assign = true;
		st = assign_reg(core, reg, sync_cb, arg, eq - arg);
		if (st != RZ_CMD_STATUS_OK) {
			rz_list_free(args);
			return st;
		}
	}

	if (did_assign) {
		rz_list_free(args);
		return RZ_CMD_STATUS_OK;
	}

	if (rz_list_empty(args)) {
		rz_list_free(args);
		return show_regs_handler(core, reg, sync_cb, NULL, state);
	}

	rz_list_foreach (args, it, arg) {
		st = show_regs_handler(core, reg, sync_cb, arg, state);
		if (st != RZ_CMD_STATUS_OK) {
			break;
		}
	}
	rz_list_free(args);
	return st;
}

RZ_IPI RzCmdStatus rz_regs_columns_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	const char *filter = argc > 1 ? argv[1] : NULL;
	RzList *ritems = rz_core_reg_filter_items_sync(core, reg, sync_cb, filter);
	if (!ritems) {
		print_reg_not_found(filter);
		return RZ_CMD_STATUS_ERROR;
	}

	int cols = 4; // how many registers in a row
	int colwidth = 24;
	RzListIter *iter;
	RzRegItem *item;
	char whites[32], content[300];
	char strvalue[256] = { 0 };
	size_t idx = 0;
	rz_list_foreach (ritems, iter, item) {
		const char *color = get_reg_color(core, reg, item);
		if (color) {
			rz_cons_print(core->cons, color);
		}
		format_reg_value(reg, item, strvalue, sizeof(strvalue));
		int len = snprintf(content, sizeof(content), "%7s %s", item->name, strvalue);
		if (len < 0) {
			break;
		}
		rz_cons_print(core->cons, content);
		if (color) {
			rz_cons_print(core->cons, Color_RESET);
		}
		if ((idx + 1) % cols) {
			int rem = colwidth - strlen(content);
			rem = RZ_MIN(sizeof(whites) - 1, RZ_MAX(0, rem));
			memset(whites, ' ', rem);
			whites[rem] = 0;
			rz_cons_print(core->cons, whites);
		} else {
			rz_cons_print(core->cons, "\n");
		}
		idx++;
	}
	if (idx % cols) {
		// only print newline if not already done in the loop above
		rz_cons_print(core->cons, "\n");
	}
	rz_list_free(ritems);
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus references_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, RzList /*<RzRegItem *>*/ *ritems, RzOutputMode mode) {
	bool failed;
	SYNC_READ_LIST(ritems, failed);
	if (failed) {
		return RZ_CMD_STATUS_ERROR;
	}

	int use_colors = rz_config_get_i(core->config, "scr.color");

	int had_colors = use_colors;
	if (use_colors && mode == RZ_OUTPUT_MODE_JSON) {
		use_colors = 0;
		// for rz_core_analysis_hasrefs() below
		rz_config_set_i(core->config, "scr.color", 0);
	}

	RzTable *t = rz_core_table(core);
	rz_table_set_columnsf(t, "ssss", "role", "reg", "value", "refstr");
	RzListIter *iter;
	RzRegItem *r;
	rz_list_foreach (ritems, iter, r) {
		ut64 value = rz_reg_get_value(reg, r);
		const char *color = mode == RZ_OUTPUT_MODE_JSON ? NULL : get_reg_color(core, reg, r);
		char *namestr = rz_str_newf("%s%s%s", rz_str_get(color), r->name, color ? Color_RESET : "");
		char *valuestr = rz_str_newf("%s0x%" PFMT64x "%s", rz_str_get(color), value, color ? Color_RESET : "");
		char *rrstr = rz_core_analysis_hasrefs(core, value, RZ_OUTPUT_MODE_STANDARD);
		rz_table_add_rowf(t, "ssss", rz_str_get(get_reg_role_name(reg, r)), namestr, valuestr, rz_str_get(rrstr));
		free(namestr);
		free(valuestr);
		free(rrstr);
	}

	if (mode == RZ_OUTPUT_MODE_JSON && had_colors) {
		rz_config_set_i(core->config, "scr.color", had_colors);
	}

	char *s = (mode == RZ_OUTPUT_MODE_JSON) ? rz_table_tojson(t) : rz_table_tostring(t);
	rz_cons_print(core->cons, s);
	if (mode == RZ_OUTPUT_MODE_JSON) {
		rz_cons_print(core->cons, "\n");
	}
	free(s);
	rz_table_free(t);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_regs_references_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv, RzOutputMode mode) {
	const char *filter = argc > 1 ? argv[1] : NULL;
	RzList *ritems = filter_reg_items(reg, filter);
	if (!ritems) {
		print_reg_not_found(filter);
		return RZ_CMD_STATUS_ERROR;
	}
	RzCmdStatus r = references_handler(core, reg, sync_cb, ritems, mode);
	rz_list_free(ritems);
	return r;
}

static int valgroup_regcmp(const void *a, const void *b, void *user) {
	const ut64 *A = (const ut64 *)a;
	const ut64 *B = (const ut64 *)b;
	if (*A > *B) {
		return 1;
	}
	if (*A == *B) {
		return 0;
	}
	return -1;
}

static bool valgroup_regcb(void *u, const ut64 k, const void *v) {
	RzList *sorted = (RzList *)u;
	ut64 *n = ut64_new(k);
	rz_list_add_sorted(sorted, n, valgroup_regcmp, NULL);
	return true;
}

RZ_IPI void rz_regs_show_valgroup(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, const RzList /*<RzRegItem *>*/ *list) {
	int use_colors = rz_config_get_i(core->config, "scr.color");

	RzListIter *iter;
	RzRegItem *r;
	HtUP *db = ht_up_new(NULL, NULL);
	rz_list_foreach (list, iter, r) {
		if (!rz_asm_is_bits(core->rasm, r->size)) {
			continue;
		}
		ut64 value = rz_reg_get_value(reg, r);
		RzList *list = ht_up_find(db, value, NULL);
		if (!list) {
			list = rz_list_newf(NULL);
			ht_up_update(db, value, list);
		}
		rz_list_append(list, r->name);
	}

	RzList *sorted = rz_list_newf(free);
	ht_up_foreach(db, valgroup_regcb, sorted);
	ut64 *addr;
	rz_list_foreach (sorted, iter, addr) {
		rz_cons_printf(core->cons, "0x%08" PFMT64x " ", *addr);
		RzList *list = ht_up_find(db, *addr, NULL);
		if (list) {
			RzListIter *iter;
			const char *r;
			if (use_colors) {
				rz_cons_strcat(core->cons, Color_YELLOW);
			}
			rz_list_foreach (list, iter, r) {
				rz_cons_printf(core->cons, " %s", r);
			}
			if (use_colors) {
				rz_cons_strcat(core->cons, Color_RESET);
			}
			char *rrstr = rz_core_analysis_hasrefs(core, *addr, RZ_OUTPUT_MODE_STANDARD);
			if (rrstr && *rrstr && strchr(rrstr, 'R')) {
				rz_cons_printf(core->cons, "    ;%s%s", rrstr, use_colors ? Color_RESET : "");
			}
			rz_cons_newline(core->cons);
		}
	}
	rz_list_free(sorted);
	ht_up_free(db);
}

RZ_IPI RzCmdStatus rz_regs_valgroup_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	const char *filter = argc > 1 ? argv[1] : NULL;
	RzList *list = filter_reg_items(reg, filter);
	if (!list) {
		print_reg_not_found(filter);
		return RZ_CMD_STATUS_ERROR;
	}
	rz_regs_show_valgroup(core, reg, sync_cb, list);
	rz_list_free(list);
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief List the saved arenas for each register type.
 *
 * Identify JSON entries by type and stack index; allocation addresses in the
 * text output are not useful identifiers for consumers.
 */
RZ_IPI RzCmdStatus rz_reg_arenas_handler(RzCore *core, RzReg *reg, int argc, const char **argv, RzCmdStateOutput *state) {
	int i, j;
	RzRegArena *a;
	RzListIter *iter;
	rz_cmd_state_output_array_start(state);
	for (i = 0; i < RZ_REG_TYPE_LAST; i++) {
		RzRegSet *rs = &reg->regset[i];
		j = 0;
		rz_list_foreach (rs->pool, iter, a) {
			if (state->mode == RZ_OUTPUT_MODE_JSON) {
				PJ *pj = state->d.pj;
				pj_o(pj);
				pj_kn(pj, "type", i);
				pj_ks(pj, "type_str", rz_reg_get_type(i));
				pj_kn(pj, "index", j);
				pj_kn(pj, "size", a->size);
				pj_kb(pj, "current", a == rs->arena);
				pj_end(pj);
			} else {
				rz_cons_printf(core->cons, "%s %p %d %d %s %d\n",
					(a == rs->arena) ? "*" : ".", a,
					i, j, rz_reg_get_type(i), a->size);
			}
			j++;
		}
	}
	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_arenas_push_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	bool failed;
	SYNC_READ(RZ_REG_TYPE_ANY, failed);
	if (failed) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_reg_arena_push(reg);
	SYNC_WRITE(RZ_REG_TYPE_ANY, failed);
	return failed ? RZ_CMD_STATUS_ERROR : RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_arenas_pop_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	rz_reg_arena_pop(reg);
	bool failed;
	SYNC_WRITE(RZ_REG_TYPE_ANY, failed);
	return failed ? RZ_CMD_STATUS_ERROR : RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_arenas_swap_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	bool failed;
	SYNC_READ(RZ_REG_TYPE_ANY, failed);
	if (failed) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_reg_arena_swap(reg, false);
	SYNC_WRITE(RZ_REG_TYPE_ANY, failed);
	return failed ? RZ_CMD_STATUS_ERROR : RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_arenas_zero_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	int t = RZ_REG_TYPE_ANY;
	if (argc > 1) {
		t = rz_reg_type_by_name(argv[1]);
		if (t < 0) {
			RZ_LOG_ERROR("No such register type: \"%s\"\n", argv[2]);
			return RZ_CMD_STATUS_ERROR;
		}
	}
	rz_reg_arena_zero(reg, t);
	bool failed;
	SYNC_WRITE(t, failed);
	return failed ? RZ_CMD_STATUS_ERROR : RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_arenas_hexdump_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	int t = RZ_REG_TYPE_GPR;
	if (argc > 1) {
		t = rz_reg_type_by_name(argv[1]);
		if (t < 0) {
			RZ_LOG_ERROR("No such register type: \"%s\"\n", argv[2]);
			return RZ_CMD_STATUS_ERROR;
		}
	}
	bool failed;
	SYNC_READ(t, failed);
	if (failed) {
		return RZ_CMD_STATUS_ERROR;
	}
	int len = 0;
	ut8 *buf = rz_reg_get_bytes(reg, t, &len);
	if (buf) {
		rz_core_print_hexdump(core, 0LL, buf, len, 32, 4, 1);
		free(buf);
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_arenas_stack_size_handler(RzCore *core, RzReg *reg, int argc, const char **argv) {
	rz_cons_printf(core->cons, "%d\n", (int)rz_list_length(reg->regset[0].pool));
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_arenas_write_hex_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	rz_return_val_if_fail(argc > 1, RZ_CMD_STATUS_WRONG_ARGS);
	RzRegisterType type = RZ_REG_TYPE_GPR;
	if (argc > 2) {
		type = rz_reg_type_by_name(argv[2]);
		if (type < 0 || type >= RZ_REG_TYPE_LAST) {
			RZ_LOG_ERROR("No such register type: \"%s\"\n", argv[2]);
			return RZ_CMD_STATUS_ERROR;
		}
	}
	bool failed;
	SYNC_READ(type, failed);
	if (failed) {
		return RZ_CMD_STATUS_ERROR;
	}
	const char *hex = argv[1];
	size_t maxsz = (strlen(hex) + 1) / 2;
	if (!maxsz) {
		return RZ_CMD_STATUS_ERROR;
	}
	ut8 *buf = malloc(maxsz);
	if (!buf) {
		return RZ_CMD_STATUS_ERROR;
	}
	int sz = rz_hex_str2bin(hex, buf);
	if (sz <= 0) {
		RZ_LOG_ERROR("Invalid hex string given.\n");
		free(buf);
		return RZ_CMD_STATUS_ERROR;
	}
	RzRegArena *a = reg->regset[type].arena;
	if (!a || !a->bytes) {
		free(buf);
		// nothing to write, this is fine
		return RZ_CMD_STATUS_OK;
	}
	memcpy(a->bytes, buf, RZ_MIN(sz, a->size));
	free(buf);
	SYNC_WRITE(type, failed);
	return failed ? RZ_CMD_STATUS_ERROR : RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_regs_args_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv, RzOutputMode mode) {
	RzList *ritems = rz_list_new();
	if (!ritems) {
		return RZ_CMD_STATUS_ERROR;
	}
	for (int i = RZ_REG_NAME_A0; i <= RZ_REG_NAME_A9; i++) {
		RzRegItem *item = rz_reg_get_by_role(reg, i);
		if (!item) {
			break;
		}
		rz_list_push(ritems, item);
	}
	RzCmdStatus r = RZ_CMD_STATUS_OK;
	if (rz_list_empty(ritems)) {
		RZ_LOG_ERROR("core: No argument roles defined.\n");
	} else {
		r = references_handler(core, reg, sync_cb, ritems, mode);
	}
	rz_list_free(ritems);
	return r;
}

/**
 * \brief List the register types supported by Rizin.
 */
RZ_IPI RzCmdStatus rz_reg_types_handler(RzCore *core, RzReg *reg, int argc, const char **argv, RzCmdStateOutput *state) {
	rz_cmd_state_output_array_start(state);
	for (int i = 0; i < RZ_REG_TYPE_LAST; i++) {
		if (state->mode == RZ_OUTPUT_MODE_JSON) {
			pj_s(state->d.pj, rz_reg_get_type(i));
		} else {
			rz_cons_println(core->cons, rz_reg_get_type(i));
		}
	}
	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief List register roles, including those without a matching register.
 *
 * Use the same JSON fields as arpj/drpj so consumers can share role handling.
 * Omit the reg field when the profile does not resolve a role to a register.
 */
RZ_IPI RzCmdStatus rz_reg_roles_handler(RzCore *core, RzReg *reg, int argc, const char **argv, RzCmdStateOutput *state) {
	rz_cmd_state_output_array_start(state);
	for (int i = 0; i < RZ_REG_NAME_LAST; i++) {
		RzRegItem *ri = rz_reg_get_by_role(reg, i);
		if (state->mode == RZ_OUTPUT_MODE_JSON) {
			PJ *pj = state->d.pj;
			pj_o(pj);
			pj_kn(pj, "role", i);
			pj_ks(pj, "role_str", rz_reg_get_role(i));
			if (ri && ri->name) {
				pj_ks(pj, "reg", ri->name);
			}
			pj_end(pj);
		} else {
			rz_cons_print(core->cons, rz_reg_get_role(i));
			if (ri && ri->name) {
				rz_cons_printf(core->cons, " -> %s", ri->name);
			}
			rz_cons_print(core->cons, "\n");
		}
	}
	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_flags_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv, bool unset) {
	const char *filter = argc > 1 && *argv[1] ? argv[1] : NULL;
	RzList *ritems;
	if (filter) {
		ritems = filter_reg_items(reg, filter);
		if (!ritems) {
			print_reg_not_found(filter);
			return RZ_CMD_STATUS_ERROR;
		}
	} else {
		ritems = rz_core_reg_flags_candidates(core, reg);
		if (!ritems) {
			return RZ_CMD_STATUS_ERROR;
		}
	}
	if (!unset) {
		rz_cons_print(core->cons, "fss+ " RZ_FLAGS_FS_REGISTERS "\n");
		bool failed;
		SYNC_READ_LIST(ritems, failed);
		if (failed) {
			rz_list_free(ritems);
			return RZ_CMD_STATUS_ERROR;
		}
	}
	RzListIter *iter;
	RzRegItem *item;
	rz_list_foreach (ritems, iter, item) {
		if (!unset) {
			ut64 v = rz_reg_get_value(reg, item);
			rz_cons_printf(core->cons, "f+ %s @ 0x%" PFMT64x "\n", item->name, v);
		} else {
			rz_cons_printf(core->cons, "f- %s\n", item->name);
		}
	}
	if (!unset) {
		rz_cons_print(core->cons, "fss-\n");
	}
	rz_list_free(ritems);
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief Show the register profile: its text, or its roles and registers as JSON.
 *
 * The comment after a register definition describes that register and is not
 * one of the full-line comments of `arpc`/`drpc`, so JSON gives it with the register.
 */
RZ_IPI RzCmdStatus rz_reg_profile_handler(RzCore *core, RzReg *reg, int argc, const char **argv, RzCmdStateOutput *state) {
	switch (state->mode) {
	case RZ_OUTPUT_MODE_STANDARD:
		if (reg->reg_profile_str) {
			rz_cons_println(core->cons, reg->reg_profile_str);
		} else {
			RZ_LOG_ERROR("core: No register profile defined.\n");
		}
		break;
	case RZ_OUTPUT_MODE_JSON: {
		RzListIter *iter;
		RzRegItem *r;
		int i;
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_k(pj, "alias_info");
		pj_a(pj);
		for (i = 0; i < RZ_REG_NAME_LAST; i++) {
			RzRegItem *ri = rz_reg_get_by_role(reg, i);
			if (ri && ri->name) {
				pj_o(pj);
				pj_kn(pj, "role", i);
				pj_ks(pj, "role_str", rz_reg_get_role(i));
				pj_ks(pj, "reg", ri->name);
				pj_end(pj);
			}
		}
		pj_end(pj);
		pj_k(pj, "reg_info");
		pj_a(pj);
		for (i = 0; i < RZ_REG_TYPE_LAST; i++) {
			rz_list_foreach (reg->regset[i].regs, iter, r) {
				pj_o(pj);
				pj_kn(pj, "type", r->type);
				pj_ks(pj, "type_str", rz_reg_get_type(r->type));
				pj_ks(pj, "name", r->name);
				pj_kn(pj, "size", r->size);
				pj_kn(pj, "offset", r->offset);
				if (r->comment) {
					pj_ks(pj, "comment", r->comment);
				}
				pj_end(pj);
			}
		}
		pj_end(pj);
		pj_end(pj);
		break;
	}
	default:
		break;
	}
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief Show the full-line comments from the loaded register profile.
 *
 * Use an empty comments string in JSON so consumers do not need a separate
 * case for profiles without notes.
 */
RZ_IPI RzCmdStatus rz_reg_profile_comments_handler(RzCore *core, RzReg *reg, int argc, const char **argv, RzCmdStateOutput *state) {
	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		pj_o(state->d.pj);
		pj_ks(state->d.pj, "comments", rz_str_get(reg->reg_profile_cmt));
		pj_end(state->d.pj);
	} else if (reg->reg_profile_cmt) {
		rz_cons_println(core->cons, reg->reg_profile_cmt);
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_profile_open_handler(RzCore *core, RzReg *reg, int argc, const char **argv) {
	rz_return_val_if_fail(argc > 1, RZ_CMD_STATUS_WRONG_ARGS);
	rz_reg_set_profile(reg, argv[1]);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_profile_gdb_handler(RzCore *core, RzReg *reg, int argc, const char **argv) {
	rz_return_val_if_fail(argc > 1, RZ_CMD_STATUS_WRONG_ARGS);
	char *rz_profile = rz_reg_parse_gdb_profile(argv[1]);
	if (!rz_profile) {
		RZ_LOG_ERROR("Cannot parse gdb profile.\n");
		core->num->value = 1;
		return RZ_CMD_STATUS_ERROR;
	}
	rz_cons_println(core->cons, rz_profile);
	core->num->value = 0;
	free(rz_profile);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_cond_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	bool failed;
	SYNC_READ(RZ_REG_TYPE_ANY, failed);
	if (failed) {
		return RZ_CMD_STATUS_ERROR;
	}
	RzRegFlags *rf = rz_reg_cond_retrieve(reg, NULL);
	if (!rf) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_cons_printf(core->cons, "| s:%d z:%d c:%d o:%d p:%d\n",
		rf->s, rf->z, rf->c, rf->o, rf->p);
	for (int i = 0; i < RZ_REG_COND_LAST; i++) {
		rz_cons_printf(core->cons, "%d %s\n",
			rz_reg_cond_bits(reg, i, rf),
			rz_reg_cond_to_string(i));
	}
	free(rf);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_reg_cc_handler(RzCore *core, RzReg *reg, int argc, const char **argv) {
	char *s = rz_reg_profile_to_cc(reg);
	if (s) {
		rz_cons_printf(core->cons, "%s\n", s);
		free(s);
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_regs_diff_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	bool failed;
	SYNC_READ(RZ_REG_TYPE_ANY, failed);
	if (failed) {
		return RZ_CMD_STATUS_ERROR;
	}
	rz_core_reg_print_diff(reg, reg->allregs, core->cons);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_regs_prev_handler(RzCore *core, RzReg *reg, int argc, const char **argv, RzCmdStateOutput *state) {
	const char *filter = argc > 1 ? argv[1] : NULL;
	rz_reg_arena_swap(reg, false);
	RzCmdStatus r = show_regs_handler(core, reg, NULL, filter, state); // sync_cb = NULL on purpose to not overwrite
	rz_reg_arena_swap(reg, false);
	return r;
}

/**
 * Some register profiles assign the FPU type to control/status words, instruction/data
 * pointers and padding, because these share the arena with the FPU state.
 * They do not hold floating point values.
 */
static bool is_fpu_control_reg(const char *name) {
	static const char *const names[] = {
		// x86 FXSAVE/FSAVE state
		"cwd", "swd", "ftw", "twd", "fop", "frip", "frdp", "fip", "fcs", "foo", "fos",
		"mxcsr", "mxcr_mask", "x64", "x86",
		// Windows x86 FLOATING_SAVE_AREA
		"ctw", "stw", "tag", "ero", "ers", "dao", "das", "spare",
		// MIPS
		"fcsr", "fir", "restart"
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		if (!strcmp(name, names[i])) {
			return true;
		}
	}
	return false;
}

static bool is_scalar_fpu_reg(const RzRegItem *item) {
	if (!item || item->type != RZ_REG_TYPE_FPU || is_fpu_control_reg(item->name)) {
		return false;
	}
	// 128-bit entries in FPU profiles (e.g. ARM32 NEON q0..q15) alias pairs of 64-bit
	// VFP registers rather than IEEE-754 binary128 scalars; exclude them from default listing
	// so d0..d31 are not hidden as covered subregisters.
	return item->size == 16 || item->size == 32 || item->size == 64 || item->size == 80;
}

static char *format_fpu_reg_value(RzReg *reg, RzRegItem *item) {
	RzBitVector *bv = rz_reg_get_bv(reg, item);
	if (!bv) {
		return NULL;
	}
	RzFloat *fnum = rz_float_new_from_bv(bv);
	rz_bv_free(bv);
	if (!fnum) {
		return NULL;
	}
	char *numeric = rz_float_as_dec_string(fnum);
	rz_float_free(fnum);
	return numeric;
}

RZ_IPI RzCmdStatus rz_regs_fpu_handler(RzCore *core, RzReg *reg, RzCmdRegSync sync_cb, int argc, const char **argv) {
	bool failed;
	if (argc <= 1) {
		SYNC_READ(RZ_REG_TYPE_FPU, failed);
		if (failed) {
			return RZ_CMD_STATUS_ERROR;
		}
		const RzList *fpu_regs = rz_reg_get_list(reg, RZ_REG_TYPE_FPU);
		if (!fpu_regs) {
			return RZ_CMD_STATUS_OK;
		}
		RzList *candidates = rz_list_new();
		if (!candidates) {
			return RZ_CMD_STATUS_ERROR;
		}
		RzListIter *iter;
		RzRegItem *item;
		rz_list_foreach (fpu_regs, iter, item) {
			if (is_scalar_fpu_reg(item)) {
				rz_list_push(candidates, item);
			}
		}
		RzList *ritems = rz_reg_filter_items_covered(candidates);
		rz_list_free(candidates);
		if (!ritems) {
			return RZ_CMD_STATUS_ERROR;
		}
		rz_list_foreach (ritems, iter, item) {
			char *numeric = format_fpu_reg_value(reg, item);
			if (!numeric) {
				continue;
			}
			const char *color = get_reg_color(core, reg, item);
			if (color) {
				rz_cons_print(core->cons, color);
			}
			rz_cons_printf(core->cons, "%s = %s", item->name, numeric);
			if (color) {
				rz_cons_print(core->cons, Color_RESET);
			}
			rz_cons_print(core->cons, "\n");
			free(numeric);
		}
		rz_list_free(ritems);
		return RZ_CMD_STATUS_OK;
	}
	char *name = rz_str_trim_dup(argv[1]);
	char *eq = strchr(name, '=');
	if (eq) {
		*eq++ = 0;
	}
	char *p = strchr(name, ' ');
	if (p) {
		*p++ = 0;
	}
	RzCmdStatus ret = RZ_CMD_STATUS_ERROR;
	SYNC_READ(RZ_REG_TYPE_GPR, failed);
	if (failed) {
		goto error;
	}
	SYNC_READ(RZ_REG_TYPE_FPU, failed);
	if (failed) {
		goto error;
	}
	RzRegItem *item = rz_reg_get(reg, name, -1);
	if (item) {
		if (eq) {
			long double val = 0.0f;
#if __windows__
			double dval = 0.0f;
			sscanf(eq, "%lf", (double *)&dval);
			val = dval;
#else
			sscanf(eq, "%Lf", &val);
#endif
			RzFloat *fnum = NULL;
			switch (item->size) {
			case 16: {
				RzFloat *tmp = rz_float_new_from_f32((float)val);
				if (tmp) {
					fnum = rz_float_convert(tmp, RZ_FLOAT_IEEE754_BIN_16, RZ_FLOAT_RMODE_RNE);
					rz_float_free(tmp);
				}
				break;
			}
			case 32:
				fnum = rz_float_new_from_f32(val);
				break;
			case 64:
				fnum = rz_float_new_from_f64(val);
				break;
			case 80:
				fnum = rz_float_new_from_f80(val);
				break;
			case 128:
				fnum = rz_float_new_from_f128(val);
				break;
			default:
				goto error;
			}
			if (!fnum) {
				goto error;
			}

			bool set_result = rz_reg_set_bv(reg, item, fnum->s);
			rz_float_free(fnum);
			if (!set_result) {
				goto error;
			}

			SYNC_WRITE(RZ_REG_TYPE_GPR, failed);
			if (failed) {
				goto error;
			}
			SYNC_WRITE(RZ_REG_TYPE_FPU, failed);
			if (failed) {
				goto error;
			}
			ret = RZ_CMD_STATUS_OK;
		} else {
			char *numeric = format_fpu_reg_value(reg, item);
			if (!numeric) {
				goto error;
			}
			rz_cons_printf(core->cons, "%s\n", numeric);
			free(numeric);
			ret = RZ_CMD_STATUS_OK;
		}
	} else {
		/* note, that negative type forces sync to print the regs from the backend */
		RZ_LOG_ERROR("core: cannot find multimedia register '%s'\n", name);
	}

error:
	free(name);
	return ret;
}
