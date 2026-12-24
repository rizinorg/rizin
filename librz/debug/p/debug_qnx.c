// SPDX-FileCopyrightText: 2009-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2016 defragger <rlaemmert@gmail.com>
// SPDX-FileCopyrightText: 2009-2016 madprogrammer
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_debug.h>
#include <libqnxr.h>

typedef struct {
	libqnxr_t desc;
} RzIOQnx;

typedef struct rz_debug_qnx_ctx_t {
	libqnxr_t *desc;
	ut8 *reg_buf;
	int buf_size;
} RzDebugQnxCtx;

static bool debug_qnx_init(RzDebug *dbg, void **user) {
	RzDebugQnxCtx *ctx = RZ_NEW0(RzDebugQnxCtx);
	if (!ctx) {
		return false;
	}
	*user = ctx;
	return true;
}

static void debug_qnx_fini(RzDebug *dbg, void *user) {
	RzDebugQnxCtx *ctx = user;
	if (!ctx) {
		return;
	}
	free(ctx->reg_buf);
	free(ctx);
}

static void pidlist_cb(void *ctx, pid_t pid, char *name) {
	RzList *list = ctx;
	RzDebugProcess *proc = rz_debug_process_new(name, pid, -1, RZ_DBG_PROC_STOP);
	if (proc && !rz_list_append(list, proc)) {
		rz_debug_process_free(proc);
	}
}

static int debug_qnx_select(RzDebug *dbg, int pid, int tid) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	if (!ctx || !ctx->desc) {
		return -1;
	}
	return qnxr_select(ctx->desc, pid, tid);
}

static RzList /*<RzDebugProcess *>*/ *debug_qnx_pids(RzDebug *dbg, int pid) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	RzList *list = rz_list_newf((RzListFree)rz_debug_process_free);
	if (!list) {
		return NULL;
	}

	/* TODO */
	if (pid) {
		RzDebugProcess *proc = rz_debug_process_new("(current)", pid, -1, RZ_DBG_PROC_STOP);
		if (proc && !rz_list_append(list, proc)) {
			rz_debug_process_free(proc);
		}
	} else if (ctx && ctx->desc) {
		qnxr_pidlist(ctx->desc, list, &pidlist_cb);
	}

	return list;
}

static int debug_qnx_reg_read(RzDebug *dbg, int type, ut8 *buf, int size) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	int copy_size;
	int buflen = 0;
	if (!ctx || !ctx->desc) {
		return -1;
	}
	int len = qnxr_read_registers(ctx->desc);
	if (len <= 0) {
		return -1;
	}
	// read the len of the current area
	free(rz_reg_get_bytes(dbg->reg, type, &buflen));
	if (size < len) {
		eprintf("debug_qnx_reg_read: small buffer %d vs %d\n",
			(int)size, (int)len);
	}
	copy_size = RZ_MIN(len, size);
	buflen = RZ_MAX(len, buflen);
	if (ctx->reg_buf) {
		if (ctx->buf_size < copy_size) {
			ut8 *new_buf = realloc(ctx->reg_buf, copy_size);
			if (!new_buf) {
				return -1;
			}
			ctx->reg_buf = new_buf;
			buflen = copy_size;
			ctx->buf_size = len;
		}
	} else {
		ctx->reg_buf = calloc(buflen, 1);
		if (!ctx->reg_buf) {
			return -1;
		}
		ctx->buf_size = buflen;
	}
	memset((void *)(volatile void *)buf, 0, size);
	memcpy((void *)(volatile void *)buf, ctx->desc->recv.data, copy_size);
	memset((void *)(volatile void *)ctx->reg_buf, 0, buflen);
	memcpy((void *)(volatile void *)ctx->reg_buf, ctx->desc->recv.data, copy_size);

	return len;
}

static RzList /*<RzDebugMap *>*/ *debug_qnx_map_get(RzDebug *dbg) {
	return NULL;
}

static int debug_qnx_reg_write(RzDebug *dbg, int type, const ut8 *buf, int size) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	int buflen = 0;
	if (!ctx || !ctx->desc) {
		return -1;
	}
	RzReg *rreg = rz_analysis_get_reg(dbg->analysis);
	int bits = rz_analysis_get_bits(dbg->analysis);
	RzRegItem *reg = rz_reg_get_by_role(rreg, RZ_REG_NAME_PC);
	if (!ctx->reg_buf) {
		// we cannot write registers before we once read them
		return -1;
	}
	if (reg && bits != reg->size) {
		bits = reg->size;
	}
	free(rz_reg_get_bytes(dbg->reg, type, &buflen));
	// some implementations of the gdb protocol are acting weird.
	// so winedbg is not able to write registers through the <G> packet
	// and also it does not return the whole gdb register profile after
	// calling <g>
	// so this workaround resizes the small register profile buffer
	// to the whole set and fills the rest with 0
	if (ctx->buf_size < buflen) {
		ut8 *new_buf = realloc(ctx->reg_buf, buflen * sizeof(ut8));
		if (!new_buf) {
			return -1;
		}
		ctx->reg_buf = new_buf;
		memset(new_buf + ctx->buf_size, 0, buflen - ctx->buf_size);
	}

	RzRegItem *current = NULL;
	for (;;) {
		current = rz_reg_next_diff(dbg->reg, type, ctx->reg_buf, buflen, current, bits);
		if (!current) {
			break;
		}
		ut64 val = rz_reg_get_value(dbg->reg, current);
		int bytes = bits / 8;
		qnxr_write_reg(ctx->desc, current->name, (char *)&val, bytes);
	}
	return true;
}

static int debug_qnx_continue(RzDebug *dbg, int pid, int tid, int sig) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	if (!ctx || !ctx->desc) {
		return false;
	}
	qnxr_continue(ctx->desc, -1);
	return true;
}

static bool debug_qnx_step(RzDebug *dbg) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	if (!ctx || !ctx->desc) {
		return false;
	}
	qnxr_step(ctx->desc, -1);
	return true;
}

static RzDebugReasonType debug_qnx_wait(RzDebug *dbg, int pid) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	if (!ctx || !ctx->desc) {
		return RZ_DEBUG_REASON_NONE;
	}
	ptid_t ptid = qnxr_wait(ctx->desc, pid);
	if (!ptid_equal(ptid, null_ptid)) {
		dbg->reason.signum = ctx->desc->signal;
		if (ctx->desc->notify_type == RZ_DEBUG_REASON_DEAD) {
			rz_debug_process_remove(dbg, pid);
		}
		return ctx->desc->notify_type;
	}
	return RZ_DEBUG_REASON_NONE;
}

static int debug_qnx_stop(RzDebug *dbg) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	if (!ctx || !ctx->desc) {
		return false;
	}
	qnxr_stop(ctx->desc);
	return true;
}

static void qnx_register_process(RzDebug *dbg, int pid) {
	if (pid <= 0 || rz_debug_process_find(dbg, pid)) {
		return;
	}
	RzDebugProcess *proc = rz_debug_process_new(NULL, pid, -1, RZ_DBG_PROC_STOP);
	if (!proc) {
		return;
	}
	if (!rz_list_append(dbg->processes, proc)) {
		rz_debug_process_free(proc);
		return;
	}
	RzDebugThread *th = rz_debug_thread_new(pid, pid, RZ_DBG_THREAD_STOP, 0);
	if (th && !rz_debug_thread_add(dbg, proc, th)) {
		rz_debug_thread_free(th);
	}
}

static int debug_qnx_attach(RzDebug *dbg, int pid) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	RzIODesc *d = dbg->iob.io->desc;
	dbg->swstep = false;

	if (!ctx) {
		return -1;
	}

	if (d && d->plugin && d->plugin->name && d->data) {
		if (!strcmp("qnx", d->plugin->name)) {
			RzIOQnx *g = d->data;
			int arch = rz_sys_arch_id(dbg->arch);
			int bits = rz_analysis_get_bits(dbg->analysis);
			ctx->desc = &g->desc;
			switch (arch) {
			case RZ_SYS_ARCH_X86:
				if (bits == 16 || bits == 32) {
					qnxr_set_architecture(&g->desc, X86_32);
				} else {
					eprintf("Not supported register %s %d profile\n", dbg->arch, bits);
					return -1;
				}
				break;
			case RZ_SYS_ARCH_ARM:
				if (bits == 16 || bits == 32) {
					qnxr_set_architecture(&g->desc, ARM_32);
				} else {
					eprintf("Not supported register %s %d profile\n", dbg->arch, bits);
					return -1;
				}
				break;
			}
			if (pid) {
				qnxr_attach(ctx->desc, pid);
				qnx_register_process(dbg, pid);
			}
		} else {
			eprintf("%s: error: underlying IO descriptor isn't a QNX one\n", __func__);
			return -1;
		}
	}

	dbg->pid = 0;
	return true;
}

static int debug_qnx_detach(RzDebug *dbg, int pid) {
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	if (!ctx) {
		return false;
	}
	if (ctx->desc) {
		qnxr_disconnect(ctx->desc);
	}
	RZ_FREE(ctx->reg_buf);
	ctx->buf_size = 0;
	rz_debug_process_remove(dbg, pid);
	return true;
}

static const char *debug_qnx_reg_profile(RzDebug *dbg) {
	int arch = rz_sys_arch_id(dbg->arch);
	int bits = rz_analysis_get_bits(dbg->analysis);
	switch (arch) {
	case RZ_SYS_ARCH_X86:
		return rz_str_dup(
			"=PC	eip\n"
			"=SP	esp\n"
			"=BP	ebp\n"
			"=A0	eax\n"
			"=A1	ebx\n"
			"=A2	ecx\n"
			"=A3	edi\n"
			"gpr	eax	.32	0	0\n"
			"gpr	ecx	.32	4	0\n"
			"gpr	edx	.32	8	0\n"
			"gpr	ebx	.32	12	0\n"
			"gpr	esp	.32	16	0\n"
			"gpr	ebp	.32	20	0\n"
			"gpr	esi	.32	24	0\n"
			"gpr	edi	.32	28	0\n"
			"gpr	eip	.32	32	0\n"
			"gpr	eflags	.32	36	0\n"
			"seg	cs	.32	40	0\n"
			"seg	ss	.32	44	0\n"
#if 0
			"seg	ds	.32	48	0\n"
			"seg	es	.32	52	0\n"
			"seg	fs	.32	56	0\n"
			"seg	gs	.32	60	0\n"
#endif
		);
	case RZ_SYS_ARCH_ARM:
		if (bits == 32) {
			return rz_str_dup(
				"=PC	r15\n"
				"=SP	r14\n" // XXX
				"=A0	r0\n"
				"=A1	r1\n"
				"=A2	r2\n"
				"=A3	r3\n"
				"gpr	r0	.32	0	0\n"
				"gpr	r1	.32	4	0\n"
				"gpr	r2	.32	8	0\n"
				"gpr	r3	.32	12	0\n"
				"gpr	r4	.32	16	0\n"
				"gpr	r5	.32	20	0\n"
				"gpr	r6	.32	24	0\n"
				"gpr	r7	.32	28	0\n"
				"gpr	r8	.32	32	0\n"
				"gpr	r9	.32	36	0\n"
				"gpr	r10	.32	40	0\n"
				"gpr	r11	.32	44	0\n"
				"gpr	r12	.32	48	0\n"
				"gpr	sp	.32	52	0\n" // r13
				"gpr	lr	.32	56	0\n" // r14
				"gpr	pc	.32	60	0\n" // r15
				"gpr	r13	.32	52	0\n"
				"gpr	r14	.32	56	0\n"
				"gpr	r15	.32	60	0\n"
				"gpr	cpsr	.96	64	0\n"
				"mmx	d0	.64	68	0\n" // neon
				"mmx	d1	.64	76	0\n" // neon
				"mmx	d2	.64	84	0\n" // neon
				"mmx	d3	.64	92	0\n" // neon
				"mmx	d4	.64	100	0\n" // neon
				"mmx	d5	.64	108	0\n" // neon
				"mmx	d6	.64	116	0\n" // neon
				"mmx	d7	.64	124	0\n" // neon
				"mmx	d8	.64	132	0\n" // neon
				"mmx	d9	.64	140	0\n" // neon
				"mmx	d10	.64	148	0\n" // neon
				"mmx	d11	.64	156	0\n" // neon
				"mmx	d12	.64	164	0\n" // neon
				"mmx	d13	.64	172	0\n" // neon
				"mmx	d14	.64	180	0\n" // neon
				"mmx	d15	.64	188	0\n" // neon
				"mmx	d16	.64	196	0\n" // neon
				"mmx	d17	.64	204	0\n" // neon
				"mmx	d18	.64	212	0\n" // neon
				"mmx	d19	.64	220	0\n" // neon
				"mmx	d20	.64	228	0\n" // neon
				"mmx	d21	.64	236	0\n" // neon
				"mmx	d22	.64	244	0\n" // neon
				"mmx	d23	.64	252	0\n" // neon
				"mmx	d24	.64	260	0\n" // neon
				"mmx	d25	.64	268	0\n" // neon
				"mmx	d26	.64	276	0\n" // neon
				"mmx	d27	.64	284	0\n" // neon
				"mmx	d28	.64	292	0\n" // neon
				"mmx	d29	.64	300	0\n" // neon
				"mmx	d30	.64	308	0\n" // neon
				"mmx	d31	.64	316	0\n" // neon
				"mmx	fpscr	.32	324	0\n" // neon
			);
		}
	}
	return NULL;
}

static int debug_qnx_breakpoint(RzBreakpoint *bp, RzBreakpointItem *b, bool set) {
	if (!b || !bp || !bp->user) {
		return false;
	}
	RzDebug *dbg = bp->user;
	RzDebugQnxCtx *ctx = dbg->plugin_data;
	if (!ctx || !ctx->desc) {
		return false;
	}
	int ret = set
		? b->hw
			? qnxr_set_hwbp(ctx->desc, b->addr, "")
			: qnxr_set_bp(ctx->desc, b->addr, "")
		: b->hw
		? qnxr_remove_hwbp(ctx->desc, b->addr)
		: qnxr_remove_bp(ctx->desc, b->addr);
	return !ret;
}

RzDebugPlugin rz_debug_plugin_qnx = {
	.name = "qnx",
	.license = "LGPL3",
	.arch = "x86,arm",
	.bits = RZ_SYS_BITS_32,
	.init = debug_qnx_init,
	.fini = debug_qnx_fini,
	.step = debug_qnx_step,
	.cont = debug_qnx_continue,
	.attach = &debug_qnx_attach,
	.detach = &debug_qnx_detach,
	.pids = &debug_qnx_pids,
	.select = &debug_qnx_select,
	.stop = &debug_qnx_stop,
	.canstep = 1,
	.wait = &debug_qnx_wait,
	.map_get = debug_qnx_map_get,
	.breakpoint = debug_qnx_breakpoint,
	.reg_read = &debug_qnx_reg_read,
	.reg_write = &debug_qnx_reg_write,
	.reg_profile = (void *)debug_qnx_reg_profile,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_DBG,
	.data = &rz_debug_plugin_qnx,
	.version = RZ_VERSION
};
#endif