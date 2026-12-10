// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "dotnet.h"

#define DOTNET_MAX_SIG_DEPTH        32u
#define DOTNET_MAX_SIG_NODES        512u
#define DOTNET_MAX_SIG_GENERIC_ARGS 64u
#define DOTNET_MAX_SIG_ARRAY_DIMS   32u
#define DOTNET_MAX_SIG_PARAMS       256u
#define DOTNET_METHOD_SIG_MIN_LEN   2u
#define DOTNET_FIELD_SIG_MIN_LEN    2u
#define DOTNET_TYPESPEC_SIG_MIN_LEN 1u

static bool dotnet_decode_type(const RzBinDotnetObj *clr, RzBuffer *blob, ut64 *off, ut64 end, RzStrBuf *sb, ut32 depth, ut32 *budget);
static bool dotnet_decode_method_sig_body(const RzBinDotnetObj *clr, RzBuffer *blob, ut64 *off, ut64 end,
	const char *method_name, RzStrBuf *sb, ut32 depth, ut32 *budget);

static bool dotnet_skip_custom_mods(RzBuffer *blob, ut64 *off, ut64 end) {
	while (*off < end) {
		ut8 b = 0;
		if (!rz_buf_read8_at(blob, *off, &b)) {
			return false;
		}
		if (b != DOTNET_ELEMENT_TYPE_CMOD_REQD && b != DOTNET_ELEMENT_TYPE_CMOD_OPT) {
			return true;
		}
		(*off)++;
		ut32 dummy = 0;
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &dummy) || *off > end) {
			return false;
		}
	}
	return true;
}

static bool dotnet_decode_type(const RzBinDotnetObj *clr, RzBuffer *blob, ut64 *off, ut64 end, RzStrBuf *sb, ut32 depth, ut32 *budget) {
	if (depth >= DOTNET_MAX_SIG_DEPTH || !budget || *budget == 0 || *off >= end) {
		return false;
	}
	(*budget)--;
	if (!dotnet_skip_custom_mods(blob, off, end) || *off >= end) {
		return false;
	}

	ut8 etype = 0;
	if (!rz_buf_read8_offset(blob, off, &etype)) {
		return false;
	}

	static const char *const prim_types[] = {
		[DOTNET_ELEMENT_TYPE_VOID] = "void",
		[DOTNET_ELEMENT_TYPE_BOOLEAN] = "bool",
		[DOTNET_ELEMENT_TYPE_CHAR] = "char",
		[DOTNET_ELEMENT_TYPE_I1] = "int8",
		[DOTNET_ELEMENT_TYPE_U1] = "uint8",
		[DOTNET_ELEMENT_TYPE_I2] = "int16",
		[DOTNET_ELEMENT_TYPE_U2] = "uint16",
		[DOTNET_ELEMENT_TYPE_I4] = "int32",
		[DOTNET_ELEMENT_TYPE_U4] = "uint32",
		[DOTNET_ELEMENT_TYPE_I8] = "int64",
		[DOTNET_ELEMENT_TYPE_U8] = "uint64",
		[DOTNET_ELEMENT_TYPE_R4] = "float32",
		[DOTNET_ELEMENT_TYPE_R8] = "float64",
		[DOTNET_ELEMENT_TYPE_STRING] = "string",
		[DOTNET_ELEMENT_TYPE_TYPEDBYREF] = "typedref",
		[DOTNET_ELEMENT_TYPE_I] = "nint",
		[DOTNET_ELEMENT_TYPE_U] = "nuint",
		[DOTNET_ELEMENT_TYPE_OBJECT] = "object",
	};
	if (etype < RZ_ARRAY_SIZE(prim_types) && prim_types[etype]) {
		rz_strbuf_append(sb, prim_types[etype]);
		return true;
	}

	switch (etype) {
	case DOTNET_ELEMENT_TYPE_PTR:
		if (!dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget)) {
			return false;
		}
		rz_strbuf_append(sb, "*");
		return true;
	case DOTNET_ELEMENT_TYPE_BYREF:
		rz_strbuf_append(sb, "ref ");
		return dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget);
	case DOTNET_ELEMENT_TYPE_SZARRAY:
		if (!dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget)) {
			return false;
		}
		rz_strbuf_append(sb, "[]");
		return true;
	case DOTNET_ELEMENT_TYPE_VALUETYPE:
	case DOTNET_ELEMENT_TYPE_CLASS: {
		ut32 coded = 0;
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &coded) || *off > end) {
			return false;
		}
		char *tname = rz_bin_dotnet_get_typedef_or_ref_name_depth(clr, coded, depth + 1, budget);
		if (RZ_STR_ISNOTEMPTY(tname)) {
			rz_strbuf_append(sb, tname);
		} else {
			rz_strbuf_appendf(sb, "type_0x%x", coded);
		}
		free(tname);
		return true;
	}
	case DOTNET_ELEMENT_TYPE_FNPTR:
		rz_strbuf_append(sb, "fnptr(");
		if (!dotnet_decode_method_sig_body(clr, blob, off, end, NULL, sb, depth + 1, budget)) {
			return false;
		}
		rz_strbuf_append(sb, ")");
		return true;
	case DOTNET_ELEMENT_TYPE_VAR:
	case DOTNET_ELEMENT_TYPE_MVAR: {
		ut32 num = 0;
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &num) || *off > end) {
			return false;
		}
		rz_strbuf_appendf(sb, "%s%u", etype == DOTNET_ELEMENT_TYPE_MVAR ? "!!" : "!", num);
		return true;
	}
	case DOTNET_ELEMENT_TYPE_GENERICINST: {
		if (!dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget)) {
			return false;
		}
		ut32 arg_count = 0;
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &arg_count) || *off > end || arg_count > DOTNET_MAX_SIG_GENERIC_ARGS) {
			return false;
		}
		rz_strbuf_append(sb, "<");
		for (ut32 i = 0; i < arg_count; i++) {
			if (i > 0) {
				rz_strbuf_append(sb, ", ");
			}
			if (!dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget)) {
				return false;
			}
		}
		rz_strbuf_append(sb, ">");
		return true;
	}
	case DOTNET_ELEMENT_TYPE_ARRAY: {
		if (!dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget)) {
			return false;
		}
		ut32 rank = 0;
		ut32 num_sizes = 0;
		ut32 num_lo = 0;
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &rank) || *off > end || rank > DOTNET_MAX_SIG_ARRAY_DIMS) {
			return false;
		}
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &num_sizes) || *off > end || num_sizes > DOTNET_MAX_SIG_ARRAY_DIMS) {
			return false;
		}
		for (ut32 i = 0; i < num_sizes; i++) {
			ut32 sz = 0;
			if (!rz_bin_dotnet_read_compressed_u32(blob, off, &sz) || *off > end) {
				return false;
			}
		}
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &num_lo) || *off > end || num_lo > DOTNET_MAX_SIG_ARRAY_DIMS) {
			return false;
		}
		for (ut32 i = 0; i < num_lo; i++) {
			ut32 lo = 0;
			if (!rz_bin_dotnet_read_compressed_u32(blob, off, &lo) || *off > end) {
				return false;
			}
		}
		rz_strbuf_append(sb, "[");
		for (ut32 i = 1; i < rank; i++) {
			rz_strbuf_append(sb, ",");
		}
		rz_strbuf_append(sb, "]");
		return true;
	}
	case DOTNET_ELEMENT_TYPE_PINNED:
		return dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget);
	default:
		return false;
	}
}

static bool dotnet_decode_method_sig_body(const RzBinDotnetObj *clr, RzBuffer *blob, ut64 *off, ut64 end,
	const char *method_name, RzStrBuf *sb, ut32 depth, ut32 *budget) {
	if (depth >= DOTNET_MAX_SIG_DEPTH || !budget || *budget == 0 || *off >= end) {
		return false;
	}
	ut8 cc = 0;
	if (!rz_buf_read8_offset(blob, off, &cc)) {
		return false;
	}
	if ((cc & DOTNET_SIG_CALL_CONV_MASK) == DOTNET_SIG_FIELD) {
		return false;
	}
	if (cc & DOTNET_SIG_GENERIC) {
		ut32 gen_count = 0;
		if (!rz_bin_dotnet_read_compressed_u32(blob, off, &gen_count) || *off >= end) {
			return false;
		}
	}
	ut32 param_count = 0;
	if (!rz_bin_dotnet_read_compressed_u32(blob, off, &param_count) || *off >= end || param_count > DOTNET_MAX_SIG_PARAMS) {
		return false;
	}
	if (!dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget)) {
		return false;
	}
	if (RZ_STR_ISNOTEMPTY(method_name)) {
		rz_strbuf_appendf(sb, " %s", method_name);
	}
	rz_strbuf_append(sb, "(");
	for (ut32 i = 0; i < param_count; i++) {
		bool had_sentinel = false;
		if (*off < end) {
			ut8 peek = 0;
			if (rz_buf_read8_at(blob, *off, &peek) && peek == DOTNET_ELEMENT_TYPE_SENTINEL) {
				(*off)++;
				if (i > 0) {
					rz_strbuf_append(sb, ", ");
				}
				rz_strbuf_append(sb, "...");
				had_sentinel = true;
			}
		}
		if (i > 0 || had_sentinel) {
			rz_strbuf_append(sb, ", ");
		}
		if (!dotnet_decode_type(clr, blob, off, end, sb, depth + 1, budget)) {
			return false;
		}
	}
	rz_strbuf_append(sb, ")");
	return true;
}

/**
 * \brief Decode a `MethodDef` or `MemberRef` signature blob into `<ret> <method_name>(<params>)`.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_method_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx, RZ_NULLABLE const char *method_name) {
	rz_return_val_if_fail(clr, NULL);
	ut64 off = 0;
	ut32 len = 0;
	if (!rz_bin_dotnet_get_blob(clr, blob_idx, &off, &len) || len < DOTNET_METHOD_SIG_MIN_LEN) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	ut32 budget = DOTNET_MAX_SIG_NODES;
	if (!dotnet_decode_method_sig_body(clr, clr->blob_buf, &off, off + len, method_name, &sb, 0, &budget)) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Decode a `Field` signature blob (calling convention `0x06`) into a type string.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_field_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx) {
	rz_return_val_if_fail(clr, NULL);
	ut64 off = 0;
	ut32 len = 0;
	if (!rz_bin_dotnet_get_blob(clr, blob_idx, &off, &len) || len < DOTNET_FIELD_SIG_MIN_LEN) {
		return NULL;
	}
	ut64 end = off + len;
	ut8 cc = 0;
	if (!rz_buf_read8_offset(clr->blob_buf, &off, &cc) || (cc & DOTNET_SIG_CALL_CONV_MASK) != DOTNET_SIG_FIELD) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	ut32 budget = DOTNET_MAX_SIG_NODES;
	if (!dotnet_decode_type(clr, clr->blob_buf, &off, end, &sb, 0, &budget)) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Decode a `TypeSpec` signature blob with recursion \p depth and node \p budget guards.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_typespec_sig_depth(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx, ut32 depth, RZ_NULLABLE ut32 *budget) {
	rz_return_val_if_fail(clr, NULL);
	ut32 local_budget = DOTNET_MAX_SIG_NODES;
	ut32 *active_budget = budget ? budget : &local_budget;
	if (depth >= DOTNET_MAX_SIG_DEPTH || *active_budget == 0) {
		return NULL;
	}
	ut64 off = 0;
	ut32 len = 0;
	if (!rz_bin_dotnet_get_blob(clr, blob_idx, &off, &len) || len < DOTNET_TYPESPEC_SIG_MIN_LEN) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	if (!dotnet_decode_type(clr, clr->blob_buf, &off, off + len, &sb, depth, active_budget)) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Decode a `TypeSpec` signature blob into a type string.
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_typespec_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx) {
	return rz_bin_dotnet_decode_typespec_sig_depth(clr, blob_idx, 0, NULL);
}
