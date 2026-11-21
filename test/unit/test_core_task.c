// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static void *my_function(RzCore *core, void *user) {
	size_t val = (size_t)user;
	int i;
	for (i = 0; i < 5; i++) {
		rz_cons_printf(core->cons, "%u, %d\n", (unsigned int)val, i);
		rz_core_task_yield(&core->tasks);
	}
	return rz_cons_get_buffer_dup(core->cons);
}

static bool test_core_task(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	rz_cons_push(core->cons);

	RzCoreTask *a = rz_core_cmd_task_new(core, "echo hello; echo world; echo from; echo a; echo task", NULL, NULL);
	rz_core_task_enqueue(&core->tasks, a);

	RzCoreTask *b = rz_core_function_task_new(core, my_function, (void *)(size_t)1337);
	rz_core_task_enqueue(&core->tasks, b);

	rz_cons_printf(core->cons, "Hello\n");
	rz_cons_printf(core->cons, "this\n");
	rz_cons_printf(core->cons, "is\n");
	rz_cons_printf(core->cons, "the\n");
	rz_cons_printf(core->cons, "main\n");
	rz_cons_printf(core->cons, "task!\n");

	rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), a->id);
	rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), b->id);

	void *fcn_result = rz_core_function_task_get_result(a);
	mu_assert_null(fcn_result, "fcn result");
	const char *cmd_result = rz_core_cmd_task_get_result(a);
	mu_assert_streq(cmd_result, "hello\nworld\nfrom\na\ntask\n", "cmd result");

	fcn_result = rz_core_function_task_get_result(b);
	mu_assert_streq((const char *)fcn_result, "1337, 0\n1337, 1\n1337, 2\n1337, 3\n1337, 4\n", "fcn result");
	free(fcn_result);
	cmd_result = rz_core_cmd_task_get_result(b);
	mu_assert_null(cmd_result, "cmd result");

	rz_core_task_del(&core->tasks, a->id);
	rz_core_task_del(&core->tasks, b->id);

	mu_assert_streq(rz_cons_get_buffer(core->cons), "Hello\nthis\nis\nthe\nmain\ntask!\n", "main buffer");

	rz_cons_pop(core->cons);

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

static void finished_cb(const char *res, void *user) {
	*(char **)user = strdup(res);
}

static bool test_core_task_finished_cb(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	char *res_indir = NULL; // finished_cb puts the result in here too
	RzCoreTask *a = rz_core_cmd_task_new(core, "echo amor; echo vincit; echo omnia", finished_cb, &res_indir);
	rz_core_task_enqueue(&core->tasks, a);

	RzCoreTaskJoinErr join_err = rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), a->id);
	mu_assert_eq(join_err, RZ_CORE_TASK_JOIN_ERR_SUCCESS, "task joined");

	const char *cmd_result = rz_core_cmd_task_get_result(a);
	mu_assert_streq(cmd_result, "amor\nvincit\nomnia\n", "cmd result");
	mu_assert_streq(res_indir, "amor\nvincit\nomnia\n", "cmd result");
	free(res_indir);

	rz_core_task_del(&core->tasks, a->id);

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

typedef struct {
	RzCore *core;
	RzCoreTaskContextSwitch orig_cb;
	void *orig_user;
	size_t yield_count;
	size_t break_on_yield;
	bool rearm;
} AnalysisInterruptCtx;

static void noop_oneshot(void *user) {
	(void)user;
}

static void interrupt_on_yield_cb(RzCoreTask *next, void *user) {
	AnalysisInterruptCtx *ctx = user;
	if (ctx->orig_cb) {
		ctx->orig_cb(next, ctx->orig_user);
	}
	ctx->yield_count++;
	if (ctx->break_on_yield && ctx->yield_count == ctx->break_on_yield) {
		rz_interrupt_raise(ctx->core->intr);
	} else if (ctx->rearm) {
		rz_core_task_enqueue_oneshot(&ctx->core->tasks, noop_oneshot, NULL);
	}
}

static bool test_core_analysis_timeout_and_interrupt(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_config_set_b(core->config, "scr.prompt", false);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_b(core->config, "analysis.autoname", true);
	rz_config_set_b(core->config, "analysis.vars", true);
	rz_config_set_b(core->config, "analysis.apply.signature", true);
	rz_config_set_b(core->config, "analysis.resolve.pointers", true);

	RzCoreFile *fh = rz_core_file_open(core, "malloc://16", RZ_PERM_RX, 0);
	mu_assert_notnull(fh, "rz_core_file_open failed");
	rz_core_task_sync_begin(&core->tasks);

	// Verify analysis.timeout clamping and deadline cleanup at finish:
	const ut64 timeouts[] = { 0, 10, UT64_MAX };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(timeouts); i++) {
		rz_config_set_i(core->config, "analysis.timeout", timeouts[i]);
		rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_SIMPLE);
		mu_assert_eq(core->intr->timeout, 0, "auto analysis should disarm timeout at finish");
	}
	rz_config_set_i(core->config, "analysis.timeout", 0);

	AnalysisInterruptCtx ctx = {
		.core = core,
		.orig_cb = core->tasks.ctx_switch,
		.orig_user = core->tasks.ctx_switch_user,
		.yield_count = 0,
		.break_on_yield = 0,
		.rearm = true,
	};
	core->tasks.ctx_switch = interrupt_on_yield_cb;
	core->tasks.ctx_switch_user = &ctx;

	// Full experimental pass without interruption records total yield checkpoints
	rz_core_task_enqueue_oneshot(&core->tasks, noop_oneshot, NULL);
	rz_interrupt_break_push(core->intr, NULL, NULL);
	mu_assert_true(rz_core_analysis_everything(core, true, NULL), "uninterrupted analysis should succeed");
	rz_interrupt_break_pop(core->intr);
	ctx.rearm = false;
	rz_core_task_yield(&core->tasks);
	size_t total_yields = ctx.yield_count > 0 ? ctx.yield_count - 1 : 0;
	mu_assert_true(total_yields > 0, "analysis should yield between passes");

	// Interrupting at each yield checkpoint must abort analysis early
	for (size_t target = 1; target <= total_yields; target++) {
		ctx.yield_count = 0;
		ctx.break_on_yield = target;
		ctx.rearm = true;
		rz_core_task_enqueue_oneshot(&core->tasks, noop_oneshot, NULL);
		rz_interrupt_break_push(core->intr, NULL, NULL);
		mu_assert_false(rz_core_analysis_everything(core, true, NULL), "interrupted analysis should return false");
		rz_interrupt_break_pop(core->intr);
		ctx.rearm = false;
		rz_core_task_yield(&core->tasks);
	}

	core->tasks.ctx_switch = ctx.orig_cb;
	core->tasks.ctx_switch_user = ctx.orig_user;

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

// This test is best served with helgrind
static int all_tests(void) {
	mu_run_test(test_core_task);
	mu_run_test(test_core_task_finished_cb);
	mu_run_test(test_core_analysis_timeout_and_interrupt);
	return tests_passed != tests_run;
}

mu_main(all_tests)
