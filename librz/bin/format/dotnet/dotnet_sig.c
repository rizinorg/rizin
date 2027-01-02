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

static bool dotnet_decode_type(RZ_NONNULL const RzBinDotnetObj *clr, RZ_NONNULL RzBuffer *blob, RZ_NONNULL RZ_INOUT ut64 *off, ut64 end,
	RZ_NONNULL RZ_INOUT RzStrBuf *sb, ut32 depth, RZ_NULLABLE RZ_INOUT ut32 *budget);
static bool dotnet_decode_method_sig_body(RZ_NONNULL const RzBinDotnetObj *clr, RZ_NONNULL RzBuffer *blob, RZ_NONNULL RZ_INOUT ut64 *off, ut64 end,
	RZ_NULLABLE const char *method_name, RZ_NONNULL RZ_INOUT RzStrBuf *sb, ut32 depth, RZ_NULLABLE RZ_INOUT ut32 *budget);

/**
 * \brief Skips the custom modifiers (ECMA-335 II.23.2.7) in front of a type
 *
 * \param blob The `#Blob` heap
 * \param off Offset of the modifiers, moved past them
 * \param end End of the signature
 * \return false when a modifier is truncated
 */
static bool dotnet_skip_custom_mods(RZ_NONNULL RzBuffer *blob, RZ_NONNULL RZ_INOUT ut64 *off, ut64 end) {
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

/**
 * \brief Decodes one type of a signature and appends its name
 *
 * \param clr The CLR object
 * \param blob The `#Blob` heap
 * \param off Offset of the type, moved past it
 * \param end End of the signature
 * \param sb The name is appended here
 * \param depth Current recursion depth
 * \param budget Signature nodes that can still be decoded
 * \return false when the type is invalid or too complex
 */
static bool dotnet_decode_type(RZ_NONNULL const RzBinDotnetObj *clr, RZ_NONNULL RzBuffer *blob, RZ_NONNULL RZ_INOUT ut64 *off, ut64 end,
	RZ_NONNULL RZ_INOUT RzStrBuf *sb, ut32 depth, RZ_NULLABLE RZ_INOUT ut32 *budget) {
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

/**
 * \brief Decodes a method signature as `<return> <name>(<parameters>)`
 *
 * \param clr The CLR object
 * \param blob The `#Blob` heap
 * \param off Offset of the signature, moved past it
 * \param end End of the signature
 * \param method_name Name to put before the parameters; can be NULL
 * \param sb The text is appended here
 * \param depth Current recursion depth
 * \param budget Signature nodes that can still be decoded
 * \return false when the signature is invalid
 */
static bool dotnet_decode_method_sig_body(RZ_NONNULL const RzBinDotnetObj *clr, RZ_NONNULL RzBuffer *blob, RZ_NONNULL RZ_INOUT ut64 *off, ut64 end,
	RZ_NULLABLE const char *method_name, RZ_NONNULL RZ_INOUT RzStrBuf *sb, ut32 depth, RZ_NULLABLE RZ_INOUT ut32 *budget) {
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
 * \brief Returns a buffer over the copy of the `#Blob` heap, without copying it
 */
static RZ_OWN RzBuffer *dotnet_blob_buffer(RZ_NONNULL const RzBinDotnetObj *clr) {
	if (!clr->blob_heap.data) {
		return NULL;
	}
	return rz_buf_new_with_pointers(clr->blob_heap.data, clr->blob_heap.size, false);
}

/**
 * \brief Decode a `MethodDef` or `MemberRef` signature blob into `<ret> <method_name>(<params>)`.
 *
 * \param clr The CLR object
 * \param blob_idx Offset of the signature in the `#Blob` heap
 * \param method_name Name to put before the parameters; can be NULL
 * \return The text, or NULL when the signature cannot be decoded
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_method_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx, RZ_NULLABLE const char *method_name) {
	rz_return_val_if_fail(clr, NULL);
	ut64 off = 0;
	ut32 len = 0;
	if (!rz_bin_dotnet_get_blob(clr, blob_idx, &off, &len) || len < DOTNET_METHOD_SIG_MIN_LEN) {
		return NULL;
	}
	RzBuffer *blob = dotnet_blob_buffer(clr);
	if (!blob) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	ut32 budget = DOTNET_MAX_SIG_NODES;
	bool ok = dotnet_decode_method_sig_body(clr, blob, &off, off + len, method_name, &sb, 0, &budget);
	rz_buf_free(blob);
	if (!ok) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Decode a `Field` signature blob (calling convention `0x06`) into a type string.
 *
 * \param clr The CLR object
 * \param blob_idx Offset of the signature in the `#Blob` heap
 * \return The type, or NULL when the signature cannot be decoded
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_field_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx) {
	rz_return_val_if_fail(clr, NULL);
	ut64 off = 0;
	ut32 len = 0;
	if (!rz_bin_dotnet_get_blob(clr, blob_idx, &off, &len) || len < DOTNET_FIELD_SIG_MIN_LEN) {
		return NULL;
	}
	RzBuffer *blob = dotnet_blob_buffer(clr);
	if (!blob) {
		return NULL;
	}
	ut64 end = off + len;
	ut8 cc = 0;
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	ut32 budget = DOTNET_MAX_SIG_NODES;
	bool ok = rz_buf_read8_offset(blob, &off, &cc) &&
		(cc & DOTNET_SIG_CALL_CONV_MASK) == DOTNET_SIG_FIELD &&
		dotnet_decode_type(clr, blob, &off, end, &sb, 0, &budget);
	rz_buf_free(blob);
	if (!ok) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Decode a `TypeSpec` signature blob with recursion \p depth and node \p budget guards.
 *
 * \param clr The CLR object
 * \param blob_idx Offset of the signature in the `#Blob` heap
 * \param depth Current recursion depth
 * \param budget Signature nodes that can still be decoded; NULL to start a new count
 * \return The type, or NULL when the signature cannot be decoded
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_typespec_sig_depth(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx, ut32 depth, RZ_NULLABLE RZ_INOUT ut32 *budget) {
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
	RzBuffer *blob = dotnet_blob_buffer(clr);
	if (!blob) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	bool ok = dotnet_decode_type(clr, blob, &off, off + len, &sb, depth, active_budget);
	rz_buf_free(blob);
	if (!ok) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Decode a `TypeSpec` signature blob into a type string.
 *
 * \param clr The CLR object
 * \param blob_idx Offset of the signature in the `#Blob` heap
 * \return The type, or NULL when the signature cannot be decoded
 */
RZ_IPI RZ_OWN char *rz_bin_dotnet_decode_typespec_sig(RZ_NONNULL const RzBinDotnetObj *clr, ut32 blob_idx) {
	return rz_bin_dotnet_decode_typespec_sig_depth(clr, blob_idx, 0, NULL);
}
