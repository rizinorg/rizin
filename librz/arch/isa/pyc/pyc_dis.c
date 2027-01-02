// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 x0urc3
// SPDX-License-Identifier: LGPL-3.0-only

#include "pyc_dis.h"

static const char *cmp_op[] = { "<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exception match", "BAD" };

#define PYC_MAX_FORMAT_DEPTH 32

static const char *parse_arg(pyc_opcode_object *op, ut32 oparg, RzList /*<pyc_object *>*/ *names, RzList /*<pyc_object *>*/ *consts, RzList /*<pyc_object *>*/ *varnames, RzList /*<pyc_object *>*/ *freevars, RzList /*<pyc_object *>*/ *cellvars, RzList /*<pyc_arg_fmt *>*/ *opcode_arg_fmt);
static char *generic_array_obj_to_string(RzList /*<pyc_object *>*/ *l, ut32 depth);

static bool pyc_object_is_string_data(const pyc_object *obj) {
	if (!obj || !obj->data) {
		return false;
	}
	switch (obj->type) {
	case TYPE_NONE:
	case TYPE_FALSE:
	case TYPE_TRUE:
	case TYPE_INT:
	case TYPE_INT64:
	case TYPE_LONG:
	case TYPE_STRINGREF:
	case TYPE_FLOAT:
	case TYPE_BINARY_FLOAT:
	case TYPE_COMPLEX:
	case TYPE_BINARY_COMPLEX:
	case TYPE_STRING:
	case TYPE_UNICODE:
	case TYPE_INTERNED:
	case TYPE_ASCII:
	case TYPE_ASCII_INTERNED:
	case TYPE_SHORT_ASCII:
	case TYPE_SHORT_ASCII_INTERNED:
		return true;
	default:
		return false;
	}
}

static char *pyc_code_obj_to_string(const pyc_code_object *cobj) {
	if (!cobj) {
		return NULL;
	}
	const char *name = pyc_object_is_string_data(cobj->name) ? (const char *)cobj->name->data : "";
	const char *filename = pyc_object_is_string_data(cobj->filename) ? (const char *)cobj->filename->data : "";
	return rz_str_newf("CodeObject(%s) from %s", name, filename);
}

static char *pyc_obj_to_string(const pyc_object *obj, bool quote_strings, ut32 depth) {
	if (!obj || depth > PYC_MAX_FORMAT_DEPTH) {
		return NULL;
	}
	switch (obj->type) {
	case TYPE_CODE_v0:
	case TYPE_CODE_v1:
		return pyc_code_obj_to_string(obj->data);
	case TYPE_TUPLE:
	case TYPE_SET:
	case TYPE_FROZENSET:
	case TYPE_LIST:
	case TYPE_SMALL_TUPLE:
	case TYPE_DICT:
	case TYPE_SLICE:
		return generic_array_obj_to_string(obj->data, depth + 1);
	case TYPE_REF:
		return pyc_obj_to_string(obj->data, quote_strings, depth + 1);
	case TYPE_STRING:
	case TYPE_INTERNED:
	case TYPE_STRINGREF:
		if (!obj->data) {
			return NULL;
		}
		return quote_strings ? rz_str_newf("'%s'", (const char *)obj->data) : rz_str_dup(obj->data);
	default:
		return pyc_object_is_string_data(obj) ? rz_str_dup(obj->data) : NULL;
	}
}

int rz_pyc_disasm(RzAsmOp *opstruct, const ut8 *code, int len, RzList /*<pyc_code_object *>*/ *cobjs, ut64 pc, pyc_opcodes *ops) {
	pyc_code_object *cobj = NULL, *t = NULL;
	ut32 i = 0, oparg;
	st64 start_offset, end_offset;
	RzListIter *iter = NULL;

	if (!code || len < 1) {
		return 0;
	}

	rz_list_foreach (cobjs, iter, t) {
		start_offset = t->start_offset;
		end_offset = t->end_offset;
		if (start_offset <= pc && pc < end_offset) { // pc in [start_offset, end_offset)
			cobj = t;
			break;
		}
	}

	if (cobj) {

		/* TODO: adding line number and offset and exception table*/
		RzList /*<pyc_object *>*/ *varnames = cobj->varnames && (cobj->varnames->type == TYPE_TUPLE || cobj->varnames->type == TYPE_SMALL_TUPLE) ? cobj->varnames->data : NULL;
		RzList /*<pyc_object *>*/ *consts = cobj->consts && (cobj->consts->type == TYPE_TUPLE || cobj->consts->type == TYPE_SMALL_TUPLE) ? cobj->consts->data : NULL;
		RzList /*<pyc_object *>*/ *names = cobj->names && (cobj->names->type == TYPE_TUPLE || cobj->names->type == TYPE_SMALL_TUPLE) ? cobj->names->data : NULL;
		RzList /*<pyc_object *>*/ *freevars = cobj->freevars && (cobj->freevars->type == TYPE_TUPLE || cobj->freevars->type == TYPE_SMALL_TUPLE) ? cobj->freevars->data : NULL;
		RzList /*<pyc_object *>*/ *cellvars = cobj->cellvars && (cobj->cellvars->type == TYPE_TUPLE || cobj->cellvars->type == TYPE_SMALL_TUPLE) ? cobj->cellvars->data : NULL;

		ut8 op = code[i];
		i++;
		char *name = ops->opcodes[op].op_name;
		if (!name) {
			return 0;
		}
		rz_strbuf_set(&opstruct->buf_asm, name);
		if (op >= ops->have_argument) {
			if (ops->bits == 16) {
				if (len < 3) {
					return 0;
				}
				oparg = code[i] + code[i + 1] * 256;
				i += 2;
			} else {
				if (len < 2) {
					return 0;
				}
				oparg = code[i];
				i += 1;
			}
			const char *arg = parse_arg(&ops->opcodes[op], oparg, names, consts, varnames, freevars, cellvars, ops->opcode_arg_fmt);
			if (arg != NULL) {
				rz_strbuf_setf(&opstruct->buf_asm, "%-22s%s", name, arg);
				free((char *)arg);
			}
		} else if (ops->bits == 8) {
			if (len < 2) {
				return 0;
			}
			i += 1;
		}

		return i;
	}
	return 0;
}

static const char *parse_arg(pyc_opcode_object *op, ut32 oparg, RzList /*<pyc_object *>*/ *names, RzList /*<pyc_object *>*/ *consts, RzList /*<pyc_object *>*/ *varnames, RzList /*<pyc_object *>*/ *freevars, RzList /*<pyc_object *>*/ *cellvars, RzList /*<pyc_arg_fmt *>*/ *opcode_arg_fmt) {
	pyc_object *t = NULL;
	const char *arg = NULL;
	pyc_arg_fmt *fmt;
	RzListIter *i = NULL;

	// version-specific formatter for certain opcodes
	rz_list_foreach (opcode_arg_fmt, i, fmt)
		if (!strcmp(fmt->op_name, op->op_name)) {
			return fmt->formatter(oparg);
		}

	if (op->type & HASCONST) {
		if (!consts) {
			return NULL;
		}
		t = (pyc_object *)rz_list_get_n(consts, oparg);
		if (t == NULL) {
			return NULL;
		}
		arg = pyc_obj_to_string(t, true, 0);
	}
	if (op->type & HASNAME) {
		if (!names) {
			return NULL;
		}
		t = (pyc_object *)rz_list_get_n(names, oparg);
		if (!pyc_object_is_string_data(t)) {
			return NULL;
		}
		arg = rz_str_dup(t->data);
	}
	if ((op->type & HASJREL) || (op->type & HASJABS)) {
		arg = rz_str_newf("%u", oparg);
	}
	if (op->type & HASLOCAL) {
		if (!varnames) {
			return NULL;
		}
		t = (pyc_object *)rz_list_get_n(varnames, oparg);
		if (!pyc_object_is_string_data(t)) {
			return NULL;
		}
		arg = rz_str_dup(t->data);
	}
	if (op->type & HASCOMPARE) {
		if (oparg < RZ_ARRAY_SIZE(cmp_op)) {
			arg = rz_str_dup(cmp_op[oparg]);
		} else {
			arg = rz_str_newf("%u", oparg);
		}
	}
	if (op->type & HASFREE) {
		if (!cellvars || !freevars) {
			arg = rz_str_newf("%u", oparg);
			return arg;
		}

		if (oparg < rz_list_length(cellvars)) {
			t = (pyc_object *)rz_list_get_n(cellvars, oparg);
		} else if ((oparg - rz_list_length(cellvars)) < rz_list_length(freevars)) {
			t = (pyc_object *)rz_list_get_n(freevars, oparg - rz_list_length(cellvars));
		} else {
			arg = rz_str_newf("%u", oparg);
			return arg;
		}
		if (!pyc_object_is_string_data(t)) {
			return NULL;
		}

		arg = rz_str_dup(t->data);
	}
	if (op->type & HASNARGS) {
		arg = rz_str_newf("%u", oparg);
	}
	if (op->type & HASVARGS) {
		arg = rz_str_newf("%u", oparg);
	}

	return arg;
}

static char *generic_array_obj_to_string(RzList /*<pyc_object *>*/ *l, ut32 depth) {
	if (!l) {
		return rz_str_dup("()");
	}
	if (depth > PYC_MAX_FORMAT_DEPTH) {
		return rz_str_dup("(...)");
	}
	RzListIter *iter = NULL;
	pyc_object *e = NULL;

	RzStrBuf *rbuf = rz_strbuf_new(NULL);
	if (!rbuf) {
		return NULL;
	}

	rz_list_foreach (l, iter, e) {
		char *elem = pyc_obj_to_string(e, false, depth + 1);
		if (elem) {
			rz_strbuf_append(rbuf, elem);
			free(elem);
		}
		rz_strbuf_append(rbuf, ",");
	}

	char *buf = rz_strbuf_get(rbuf);

	/* remove last , */
	size_t slen = strlen(buf);
	if (slen > 0) {
		buf[slen - 1] = '\0';
	}
	char *r = rz_str_newf("(%s)", buf);

	rz_strbuf_free(rbuf);
	return r;
}
