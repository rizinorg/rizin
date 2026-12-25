// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

static RzLineNSCompletionResult *nocompletion_run(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	return rz_line_ns_completion_result_new(0, 0, NULL);
}

bool test_line_nocompletion(void) {
	RzCons *cons = rz_cons_new();
	RzLine *line = rz_line_new(cons);
	line->ns_completion.run = nocompletion_run;
	strcpy(line->buffer.data, "pd");
	line->buffer.length = strlen("pd");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_streq(line->buffer.data, "pd", "pd is still there");
	mu_assert_eq(line->buffer.length, 2, "length is still 2");
	mu_assert_eq(line->buffer.index, 2, "the user position is still the same");

	rz_cons_free(cons);
	rz_line_free(line);
	mu_end;
}

static RzLineNSCompletionResult *onecompletion_run(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 2, NULL);
	rz_line_ns_completion_result_add(res, "pdf");
	return res;
}

bool test_line_onecompletion(void) {
	RzCons *cons = rz_cons_new();
	RzLine *line = rz_line_new(cons);
	line->ns_completion.run = onecompletion_run;

	strcpy(line->buffer.data, "pd");
	line->buffer.length = strlen("pd");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.length, 4, "length is updated (space included)");
	mu_assert_eq(line->buffer.index, 4, "index after the space");
	mu_assert_streq(line->buffer.data, "pdf ", "pdf has been autocompleted and a space added");

	strcpy(line->buffer.data, "pd fcn");
	line->buffer.length = strlen("pd fcn");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.index, 3, "should leave everythin else intact");
	mu_assert_eq(line->buffer.length, 7, "length is updated");
	mu_assert_streq(line->buffer.data, "pdf fcn", "pdf has been autocompleted and fcn kept intact");

	rz_cons_free(cons);
	rz_line_free(line);
	mu_end;
}

static RzLineNSCompletionResult *multicompletion_run(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 2, NULL);
	rz_line_ns_completion_result_add(res, "pdf");
	rz_line_ns_completion_result_add(res, "pdF");
	rz_line_ns_completion_result_add(res, "pdb");
	rz_line_ns_completion_result_add(res, "pdx");
	return res;
}

static RzLineNSCompletionResult *multicompletion_run2(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 1, NULL);
	rz_line_ns_completion_result_add(res, "pdf");
	rz_line_ns_completion_result_add(res, "pdF");
	rz_line_ns_completion_result_add(res, "pdb");
	rz_line_ns_completion_result_add(res, "pdx");
	return res;
}

bool test_line_multicompletion(void) {
	RzCons *cons = rz_cons_new();
	// Make test reproducible everywhere
	cons->force_columns = 80;
	cons->force_rows = 23;
	RzLine *line = cons->line;
	line->cons = cons;
	line->ns_completion.run = multicompletion_run;

	strcpy(line->buffer.data, "pd");
	line->buffer.length = strlen("pd");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.length, 2, "length is the same");
	mu_assert_eq(line->buffer.index, 2, "index is the same");
	mu_assert_streq(line->buffer.data, "pd", "pd is the same");

	const char *exp_buf = "> pd\n"
			      "pdf       pdF       pdb       pdx       \n";
	const char *buf = rz_cons_get_buffer(cons);
	mu_assert_notnull(buf, "buf is not null");
	mu_assert_streq(buf, exp_buf, "options are shown correctly");
	rz_cons_reset(cons);

	line->ns_completion.run = multicompletion_run2;
	strcpy(line->buffer.data, "p");
	line->buffer.length = strlen("p");
	line->buffer.index = 1;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.length, 2, "length was updated for 'pd'");
	mu_assert_eq(line->buffer.index, 2, "index is at the end of 'pd'");
	mu_assert_streq(line->buffer.data, "pd", "pd was written because max common prefx");

	exp_buf = "> pd\n"
		  "pdf       pdF       pdb       pdx       \n";
	buf = rz_cons_get_buffer(cons);
	mu_assert_notnull(buf, "buf is not null");
	mu_assert_streq(buf, exp_buf, "options are shown correctly");

	rz_cons_free(cons);
	mu_end;
}

bool test_line_kill_word(void) {
	RzCons *cons = rz_cons_new();
	// Make test reproducible everywhere
	cons->force_columns = 80;
	cons->force_rows = 23;
	RzLine *line = cons->line;
	line->cons = cons;
	line->ns_completion.run = multicompletion_run;

	// write the string, then do ^b two times to move the index to 10, then ^d to delete the word under the cursor
	const char instr[] = "pd 10@ hello\x1b\x62\x1b\x62\x1b\x64\n";
	rz_cons_readpush(cons, instr, sizeof(instr));
	rz_line_readline(line);

	mu_assert_eq(line->buffer.index, 3, "index is after 'pd '");
	mu_assert_streq(line->buffer.data, "pd @ hello", "10 was deleted");

	rz_cons_free(cons);
	mu_end;
}

bool test_line_undo(void) {
	RzCons *cons = rz_cons_new();
	// Make test reproducible everywhere
	cons->force_columns = 80;
	cons->force_rows = 23;
	RzLine *line = cons->line;
	line->cons = cons;

	// write 20 chars and undo once
	char input_concat[] = "01234567890123456789\x1f\n";
	rz_cons_readpush(cons, input_concat, sizeof(input_concat));
	rz_line_readline(line);
	mu_assert_eq(line->buffer.length, 0, "concatenated string should get cleared");
	mu_assert_eq(line->buffer.index, 0, "index is 0");

	// write a string, delete, then undo('\x1f') twice
	char input_undo[] = "0123\x17\x1f\x1f\n";
	rz_cons_readpush(cons, input_undo, sizeof(input_undo));
	rz_line_readline(line);
	mu_assert_eq(line->buffer.index, 0, "index is at 0");
	mu_assert_eq(line->buffer.length, 0, "legth is 0");

	// write a string, undo('\x1f') and redo('\x1b\x3f')
	char input_redo[] = "pDF\x1f\x1b\x3f\n";
	rz_cons_readpush(cons, input_redo, sizeof(input_redo));
	rz_line_readline(line);
	mu_assert_streq(line->buffer.data, "pDF", "redo not working");

	// run completion (example of replacing and continuous operation).
	line->ns_completion.run = onecompletion_run;
	// now "pd" has been confirmed to be completed to "pdf ". undo will turn it to previous state replacing the texts.
	const char input_undo_group[] = "pd\t\x1f\n";
	rz_cons_readpush(cons, input_undo_group, sizeof(input_undo_group));
	rz_line_readline(line);
	mu_assert_streq(line->buffer.data, "pd", "undo group operations not working");

	rz_cons_free(cons);
	mu_end;
}

bool test_line_misc(void) {
	RzCons *cons = rz_cons_new();
	RzLine *line = rz_line_new(cons);
	mu_assert_notnull(line, "Line object should be created");
	rz_line_set_prompt(line, "test> ");
	char *prompt = rz_line_get_prompt(line);
	mu_assert_notnull(prompt, "Prompt should not be null");
	mu_assert_streq_free(prompt, "test> ", "Line prompt check");

	rz_line_clipboard_push(line, "item1");
	mu_assert_eq(rz_list_length(line->kill_ring), 1, "Kill ring size");

	rz_cons_free(cons);
	rz_line_free(line);
	mu_end;
}

bool test_line_ns_completion(void) {
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 5, ".");
	mu_assert_notnull(res, "Completion result new");

	rz_line_ns_completion_result_add(res, "test1");
	rz_line_ns_completion_result_add(res, "test2");
	rz_line_ns_completion_result_add(res, "test1"); // Should be ignored

	mu_assert_eq(rz_pvector_len(&res->options), 2, "Two unique options");
	mu_assert_streq(rz_pvector_at(&res->options, 0), "test1", "Option 0 check");
	mu_assert_streq(rz_pvector_at(&res->options, 1), "test2", "Option 1 check");

	rz_line_ns_completion_result_propose(res, "hello", "he", 2);
	mu_assert_eq(rz_pvector_len(&res->options), 3, "Three options after propose");
	char *opt2 = rz_pvector_at(&res->options, 2);
	mu_assert_notnull(opt2, "Option 2 should not be null");
	mu_assert_streq(opt2, "hello", "Option 2 check");

	rz_line_ns_completion_result_free(res);
	mu_end;
}

/**
 * Run one highlight test: input → visible length must equal input length.
 * Returns the heap-allocated coloured string so the caller can inspect it.
 */
static char *hl_run(RzLineHighlightCtx *ctx, const char *input) {
	if (!ctx) {
		return NULL;
	}
	RzLineBuffer buf = { 0 };
	strncpy(buf.data, input, sizeof(buf.data) - 1);
	buf.length = (int)strlen(input);
	buf.index = buf.length;
	return rz_line_highlight_rzshell(&buf, ctx);
}

bool test_highlight_query_compiles(void) { /* ctx creation succeeds iff the TSQuery compiles without error */
	RzLineHighlightCtx *ctx = rz_line_highlight_ctx_new(NULL);
	mu_assert_notnull(ctx, "highlight ctx must compile successfully");
	rz_line_highlight_ctx_free(ctx);
	mu_end;
}

bool test_highlight_empty_input(void) {
	RzLineHighlightCtx *ctx = rz_line_highlight_ctx_new(NULL);
	mu_assert_notnull(ctx, "ctx");
	RzLineBuffer buf = { .data = "", .index = 0, .length = 0 };
	char *out = rz_line_highlight_rzshell(&buf, ctx);
	mu_assert_null(out, "empty buffer returns NULL");
	rz_line_highlight_ctx_free(ctx);
	mu_end;
}

bool test_highlight_visible_length(void) {
	/* Without a palette no colour escapes are injected, so output == input */
	RzLineHighlightCtx *ctx = rz_line_highlight_ctx_new(NULL);
	mu_assert_notnull(ctx, "ctx");

	static const char *cases[] = {
		"pdf",
		"pd 10",
		"pd 10 | grep mov",
		"!ls -la",
		"?",
		"pd?",
		"echo \"hello world\"",
		"pd @@f",
		"pd @ 0x1234",
		"# a comment",
		"pd 10 > /tmp/out",
		"pd 10 ~mov",
		"3 pd 10",
		NULL,
	};

	for (int i = 0; cases[i]; i++) {
		char *out = hl_run(ctx, cases[i]);
		mu_assert_notnull(out, cases[i]);
		mu_assert_eq((int)rz_str_ansi_len(out), (int)strlen(cases[i]),
			"visible length must equal input length");
		free(out);
	}

	rz_line_highlight_ctx_free(ctx);
	mu_end;
}

bool test_highlight_no_palette_passthrough(void) {
	/* With NULL palette the output must equal the input verbatim */
	RzLineHighlightCtx *ctx = rz_line_highlight_ctx_new(NULL);
	mu_assert_notnull(ctx, "ctx");

	const char *cmd = "pdf @ main";
	char *out = hl_run(ctx, cmd);
	mu_assert_notnull(out, "output not NULL");
	mu_assert_streq(out, cmd, "no-palette output equals input");
	free(out);

	rz_line_highlight_ctx_free(ctx);
	mu_end;
}

bool test_highlight_colour_injection(void) {
	/* With a palette, ANSI escapes must be injected and visible length preserved */
	RzConsPrintablePalette pal = { 0 };
	pal.fname = "\x1b[33m"; /* yellow — commands */
	pal.call = "\x1b[32m"; /* green  — system exec */
	pal.help = "\x1b[36m"; /* cyan   — help keyword */
	pal.btext = "\x1b[37m"; /* white  — strings */
	pal.math = "\x1b[35m"; /* magenta — operators */
	pal.flow = "\x1b[34m"; /* blue   — iterators */
	pal.reg = "\x1b[94m"; /* br.blue — modifiers */
	pal.reset = "\x1b[0m";

	RzLineHighlightCtx *ctx = rz_line_highlight_ctx_new(&pal);
	mu_assert_notnull(ctx, "ctx with palette");

	/* "pdf" → @function → pal.fname → must contain ESC byte */
	char *out = hl_run(ctx, "pdf");
	mu_assert_notnull(out, "coloured output not NULL");
	bool has_esc = false;
	for (const char *p = out; *p; p++) {
		if ((unsigned char)*p == 0x1b) {
			has_esc = true;
			break;
		}
	}
	mu_assert("colour escape injected for command name", has_esc);
	mu_assert_eq((int)rz_str_ansi_len(out), 3, "visible length is still 3");
	free(out);

	/* Visible length preserved for all token types */
	static const char *cases[] = { "!ls", "?", "pd 10 | head", "pd @@f", NULL };
	for (int i = 0; cases[i]; i++) {
		out = hl_run(ctx, cases[i]);
		mu_assert_notnull(out, cases[i]);
		mu_assert_eq((int)rz_str_ansi_len(out), (int)strlen(cases[i]),
			"vis len == input len with palette");
		free(out);
	}

	rz_line_highlight_ctx_free(ctx);
	mu_end;
}

bool test_highlight_toggle(void) {
	/* rz_line_set_highlight registers and clears the callback */
	RzCons *cons = rz_cons_new();
	RzLine *line = cons->line;

	mu_assert_null(line->highlight, "highlight is NULL by default");
	mu_assert_null(line->highlight_user, "highlight_user is NULL by default");

	RzLineHighlightCtx *ctx = rz_line_highlight_ctx_new(NULL);
	mu_assert_notnull(ctx, "ctx");

	rz_line_set_highlight(line, rz_line_highlight_rzshell, ctx);
	mu_assert_notnull(line->highlight, "highlight callback registered");
	mu_assert_eq(line->highlight_user, ctx, "user pointer stored");

	rz_line_set_highlight(line, NULL, NULL);
	mu_assert_null(line->highlight, "highlight cleared");
	mu_assert_null(line->highlight_user, "user pointer cleared");

	rz_line_highlight_ctx_free(ctx);
	rz_cons_free(cons);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_line_nocompletion);
	mu_run_test(test_line_onecompletion);
	mu_run_test(test_line_multicompletion);
	mu_run_test(test_line_kill_word);
	mu_run_test(test_line_undo);
	mu_run_test(test_line_misc);
	mu_run_test(test_line_ns_completion);
	mu_run_test(test_highlight_query_compiles);
	mu_run_test(test_highlight_empty_input);
	mu_run_test(test_highlight_visible_length);
	mu_run_test(test_highlight_no_palette_passthrough);
	mu_run_test(test_highlight_colour_injection);
	mu_run_test(test_highlight_toggle);
	return tests_passed != tests_run;
}

mu_main(all_tests)
