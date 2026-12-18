// SPDX-FileCopyrightText: 2026 Ashish Kumar <15678ashishk@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file highlight.c
 * \brief Tree-Sitter syntax highlighting for the interactive prompt.
 */

#include <rz_cons.h>
#include <rz_util.h>
#include <tree_sitter/api.h>

const TSLanguage *tree_sitter_rzcmd(void);

typedef struct {
	const char *capture_name;
	size_t pal_offset;
} RzHlCapMap;

#define PAL_OFF(field) offsetof(RzConsPrintablePalette, field)

static const RzHlCapMap hl_cap_map[] = {
	{ "function", PAL_OFF(fname) },
	{ "function.builtin", PAL_OFF(call) },
	{ "function.macro", PAL_OFF(fname) },
	{ "keyword", PAL_OFF(help) },
	{ "keyword.modifier", PAL_OFF(reg) },
	{ "keyword.repeat", PAL_OFF(flow) },
	{ "string", PAL_OFF(btext) },
	{ "string.special", PAL_OFF(btext) },
	{ "number", PAL_OFF(num) },
	{ "operator", PAL_OFF(math) },
};

#define HL_CAP_MAP_SIZE (sizeof(hl_cap_map) / sizeof(hl_cap_map[0]))

typedef struct rz_line_highlight_ctx_t {
	TSParser *parser;
	TSQuery *query;
	TSQueryCursor *cursor;
	uint32_t capture_count;
	ptrdiff_t *capture_off; ///< Palette field offset per capture (-1 = uncoloured).
	const RzConsPrintablePalette *pal; ///< Read live; never cached (reallocated on theme change).
} RzLineHighlightCtx;

/* Embedded to avoid file I/O; keep in sync with rizin-shell-parser/queries/highlights.scm. */
static const char rzcmd_highlights_scm[] =
	"(arged_stmt command: (cmd_identifier) @function)\n"
	"(help_stmt command: (cmd_identifier) @function)\n"
	"(arged_stmt command: (system_identifier) @function.builtin)\n"
	"(help_stmt) @keyword\n"
	"(double_quoted_arg) @string\n"
	"(single_quoted_arg) @string\n"
	"(cmd_substitution_arg \"$(\" @operator)\n"
	"(cmd_substitution_arg \")\" @operator)\n"
	"(cmd_substitution_arg \"`\" @operator)\n"
	"(pipe_stmt \"|\" @operator)\n"
	"(html_enable_stmt \"|H\" @operator)\n"
	"(html_disable_stmt \"|\" @operator)\n"
	"(fdn_redirect_operator \">\" @operator)\n"
	"(fdn_append_operator \">>\" @operator)\n"
	"(html_redirect_operator) @operator\n"
	"(html_append_operator) @operator\n"
	"(file_descriptor) @number\n"
	"(grep_stmt \"~\" @operator)\n"
	"(grep_specifier_identifier) @string.special\n"
	"(tmp_seek_op \"@ \" @keyword.modifier)\n"
	"(tmp_blksz_op \"@!\" @keyword.modifier)\n"
	"(tmp_fromto_op \"@(\" @keyword.modifier)\n"
	"(tmp_fromto_op \")\" @keyword.modifier)\n"
	"(tmp_arch_op \"@a:\" @keyword.modifier)\n"
	"(tmp_bits_op \"@b:\" @keyword.modifier)\n"
	"(tmp_nthi_op \"@B:\" @keyword.modifier)\n"
	"(tmp_eval_op \"@e:\" @keyword.modifier)\n"
	"(tmp_fs_op \"@F:\" @keyword.modifier)\n"
	"(tmp_reli_op \"@i:\" @keyword.modifier)\n"
	"(tmp_kuery_op \"@k:\" @keyword.modifier)\n"
	"(tmp_fd_op \"@o:\" @keyword.modifier)\n"
	"(tmp_reg_op \"@r:\" @keyword.modifier)\n"
	"(tmp_file_op \"@f:\" @keyword.modifier)\n"
	"(tmp_string_op \"@s:\" @keyword.modifier)\n"
	"(tmp_value_op \"@v:\" @keyword.modifier)\n"
	"(tmp_hex_op \"@x:\" @keyword.modifier)\n"
	"(iter_file_lines_stmt \"@@.\" @keyword.repeat)\n"
	"(iter_offsets_stmt \"@@=\" @keyword.repeat)\n"
	"(iter_offsetssizes_stmt \"@@@=\" @keyword.repeat)\n"
	"(iter_hit_stmt \"@@\" @keyword.repeat)\n"
	"(iter_interpret_stmt \"@@c:\" @keyword.repeat)\n"
	"(iter_interpret_offsetssizes_stmt \"@@@c:\" @keyword.repeat)\n"
	"(iter_comment_stmt \"@@C\" @keyword.repeat)\n"
	"(iter_dbta_stmt) @keyword.repeat\n"
	"(iter_dbtb_stmt) @keyword.repeat\n"
	"(iter_dbts_stmt) @keyword.repeat\n"
	"(iter_threads_stmt \"@@t\" @keyword.repeat)\n"
	"(iter_bbs_stmt \"@@b\" @keyword.repeat)\n"
	"(iter_instrs_stmt \"@@i\" @keyword.repeat)\n"
	"(iter_import_stmt \"@@ii\" @keyword.repeat)\n"
	"(iter_sections_stmt \"@@iS\" @keyword.repeat)\n"
	"(iter_segments_stmt \"@@iSS\" @keyword.repeat)\n"
	"(iter_symbol_stmt \"@@is\" @keyword.repeat)\n"
	"(iter_string_stmt \"@@iz\" @keyword.repeat)\n"
	"(iter_flags_stmt \"@@f\" @keyword.repeat)\n"
	"(iter_function_stmt \"@@F\" @keyword.repeat)\n"
	"(iter_iomap_stmt \"@@om\" @keyword.repeat)\n"
	"(iter_dbgmap_stmt \"@@dm\" @keyword.repeat)\n"
	"(iter_register_stmt \"@@r\" @keyword.repeat)\n"
	"(iter_step_stmt \"@@s:\" @keyword.repeat)\n"
	"(repeat_stmt arg: (number) @number)\n"
	"(macro_stmt command: _ @keyword)\n"
	"(macro_name) @function.macro\n";

static void hl_ctx_resolve_offsets(RzLineHighlightCtx *ctx) {
	for (uint32_t ci = 0; ci < ctx->capture_count; ci++) {
		uint32_t name_len = 0;
		const char *name = ts_query_capture_name_for_id(ctx->query, ci, &name_len);
		ctx->capture_off[ci] = -1;
		for (size_t mi = 0; mi < HL_CAP_MAP_SIZE; mi++) {
			if (name_len == strlen(hl_cap_map[mi].capture_name) &&
				!memcmp(name, hl_cap_map[mi].capture_name, name_len)) {
				ctx->capture_off[ci] = (ptrdiff_t)hl_cap_map[mi].pal_offset;
				break;
			}
		}
	}
}

static const char *hl_capture_color(const RzLineHighlightCtx *ctx, uint32_t ci) {
	if (!ctx->pal || ci >= ctx->capture_count || ctx->capture_off[ci] < 0) {
		return NULL;
	}
	const char *const *field = (const char *const *)((const char *)ctx->pal + ctx->capture_off[ci]);
	const char *color = *field;
	return (color && *color) ? color : NULL;
}

/**
 * \brief Allocate a highlight context reading live colours from \p pal (may be NULL).
 */
RZ_API RZ_OWN RzLineHighlightCtx *rz_line_highlight_ctx_new(RZ_NULLABLE const RzConsPrintablePalette *pal) {
	RzLineHighlightCtx *ctx = RZ_NEW0(RzLineHighlightCtx);
	if (!ctx) {
		return NULL;
	}
	ctx->pal = pal;

	const TSLanguage *lang = tree_sitter_rzcmd();
	ctx->parser = ts_parser_new();
	if (!ctx->parser) {
		goto fail;
	}
	if (!ts_parser_set_language(ctx->parser, lang)) {
		RZ_LOG_ERROR("highlight: failed to set rzcmd language on parser\n");
		goto fail;
	}

	uint32_t err_offset = 0;
	TSQueryError err_type = TSQueryErrorNone;
	ctx->query = ts_query_new(lang, rzcmd_highlights_scm,
		(uint32_t)strlen(rzcmd_highlights_scm), &err_offset, &err_type);
	if (!ctx->query) {
		RZ_LOG_ERROR("highlight: failed to compile highlight query at offset %u (err %d)\n",
			err_offset, (int)err_type);
		goto fail;
	}

	ctx->cursor = ts_query_cursor_new();
	if (!ctx->cursor) {
		goto fail;
	}

	ctx->capture_count = ts_query_capture_count(ctx->query);
	ctx->capture_off = RZ_NEWS0(ptrdiff_t, ctx->capture_count + 1);
	if (!ctx->capture_off) {
		goto fail;
	}
	hl_ctx_resolve_offsets(ctx);
	return ctx;

fail:
	rz_line_highlight_ctx_free(ctx);
	return NULL;
}

RZ_API void rz_line_highlight_ctx_free(RZ_NULLABLE RzLineHighlightCtx *ctx) {
	if (!ctx) {
		return;
	}
	free(ctx->capture_off);
	if (ctx->cursor) {
		ts_query_cursor_delete(ctx->cursor);
	}
	if (ctx->query) {
		ts_query_delete(ctx->query);
	}
	if (ctx->parser) {
		ts_parser_delete(ctx->parser);
	}
	free(ctx);
}

/**
 * \brief Return an ANSI-coloured copy of \p buf, or NULL on empty/invalid input.
 */
RZ_API char *rz_line_highlight_rzshell(const RzLineBuffer *buf, void *user) {
	rz_return_val_if_fail(buf && user, NULL);

	RzLineHighlightCtx *ctx = (RzLineHighlightCtx *)user;
	const char *input = buf->data;
	uint32_t input_len = (uint32_t)buf->length;
	if (!input_len) {
		return NULL;
	}

	TSTree *tree = ts_parser_parse_string(ctx->parser, NULL, input, input_len);
	if (!tree) {
		return NULL;
	}
	TSNode root = ts_tree_root_node(tree);
	if (ts_node_has_error(root)) {
		ts_tree_delete(tree);
		return NULL;
	}

	RzStrBuf *sb = rz_strbuf_new(NULL);
	if (!sb) {
		ts_tree_delete(tree);
		return NULL;
	}

	ts_query_cursor_exec(ctx->cursor, ctx->query, root);

	/* Skip overlapping captures (first capture wins); emit gaps uncoloured. */
	uint32_t cursor_pos = 0;
	TSQueryMatch match;
	uint32_t capture_index;
	while (ts_query_cursor_next_capture(ctx->cursor, &match, &capture_index)) {
		const TSQueryCapture *cap = &match.captures[capture_index];
		uint32_t start = ts_node_start_byte(cap->node);
		uint32_t end = ts_node_end_byte(cap->node);

		if (start >= input_len) {
			break;
		}
		if (end > input_len) {
			end = input_len;
		}
		if (end <= start || start < cursor_pos) {
			continue;
		}
		if (start > cursor_pos) {
			rz_strbuf_append_n(sb, input + cursor_pos, start - cursor_pos);
		}

		const char *color = hl_capture_color(ctx, cap->index);
		if (color) {
			rz_strbuf_append(sb, color);
		}
		rz_strbuf_append_n(sb, input + start, end - start);
		if (color) {
			rz_strbuf_append(sb, Color_RESET);
		}
		cursor_pos = end;
	}

	if (cursor_pos < input_len) {
		rz_strbuf_append_n(sb, input + cursor_pos, input_len - cursor_pos);
	}

	ts_tree_delete(tree);
	return rz_strbuf_drain(sb);
}