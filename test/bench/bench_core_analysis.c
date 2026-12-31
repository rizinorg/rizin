// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bench_utils.h"
#include <rz_core.h>

/**
 * \file bench_core_analysis.c
 * \brief Benchmarks for instruction decoding and function type propagation.
 *
 * One iteration drains the iterator over a run of identical instructions. The
 * same run is measured at doubling lengths: work that is linear in the number
 * of instructions doubles in time from one row to the next, while quadratic
 * work quadruples.
 */

typedef struct {
	const char *arch;
	const char *cpu;
	int bits;
	const char *insn; ///< one instruction, as hex, repeated to fill the buffer
} BenchTarget;

/*
 * Each instruction carries a branch target, so masking has something to hide:
 * the default mask for x86, and the ARM plugin's own analysis_mask for ARM.
 */
static const BenchTarget targets[] = {
	{ "x86", NULL, 64, "e800000000" }, // call rel32
	{ "arm", NULL, 32, "000000eb" }, // bl
	{ "tms320", "c55x", 32, "20" }, // nop
};

static void bench_analysis_bytes(RzTable *t_out, const BenchTarget *target, ut64 n_ops, ut64 iterations) {
	RzCore *core = rz_core_new();
	if (!core) {
		return;
	}
	rz_config_set(core->config, "asm.arch", target->arch);
	rz_config_set_i(core->config, "asm.bits", target->bits);
	if (target->cpu) {
		rz_config_set(core->config, "asm.cpu", target->cpu);
	}
	ut8 insn[16];
	int insn_len = rz_hex_str2bin(target->insn, insn);
	ut64 len = (ut64)insn_len * n_ops;
	ut8 *buf = insn_len > 0 ? malloc(len) : NULL;
	if (!buf) {
		rz_core_free(core);
		return;
	}
	for (ut64 i = 0; i < n_ops; i++) {
		memcpy(buf + i * insn_len, insn, insn_len);
	}

	char title[96];
	rz_strf(title, "rz_core_analysis_bytes: %s%s%s, %" PFMT64u " ops", target->arch,
		target->cpu ? "/" : "", target->cpu ? target->cpu : "", n_ops);
	RZ_BENCH_RUN(title, t_out, iterations, {
		RzIterator it = (RzIterator){ 0 };
		if (!rz_core_analysis_bytes(core, 0, buf, len, n_ops, &it)) {
			continue;
		}
		RzCoreDecodedBytes *db;
		rz_iterator_foreach(&it, db) {
		}
		rz_iterator_fini(&it);
	});

	free(buf);
	rz_core_free(core);
}

/** \brief Measure repeated width hints in a straight-line ARM64 instruction range. */
static bool bench_width_hint(RzTable *table) {
	RzCore *core = rz_core_new();
	if (!core) {
		return false;
	}
	rz_config_set(core->config, "asm.arch", "arm");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_analysis_hint_set_bits(core->analysis, 0x1000, 64);
	RZ_BENCH_RUN("rz_core_seek_arch_bits: 256 ARM64 instructions", table, 5, {
		for (ut64 addr = 0x1000; addr < 0x1400; addr += 4) {
			rz_core_seek_arch_bits(core, addr);
		}
	});
	bool ok = rz_analysis_get_bits(core->analysis) == 64;
	rz_core_free(core);
	return ok;
}

/** \brief Isolate per-function type matching overhead with a short x86-64 function. */
static bool bench_type_match(RzTable *table) {
	RzCore *core = rz_core_new();
	if (!core) {
		return false;
	}
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	const ut64 base = 0x1000;
	const ut8 code[] = { 0x48, 0x8d, 0x47, 0x01, 0xc3 }; // lea rax, [rdi + 1]; ret
	if (!rz_io_open_at(core->io, "malloc://128", RZ_PERM_RWX, 0644, base, NULL) ||
		!rz_io_write_at(core->io, base, code, sizeof(code)) ||
		!rz_core_analysis_fcn(core, base, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1)) {
		rz_core_free(core);
		return false;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, base);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
	if (!fcn || !rz_analysis_get_esil(core->analysis)) {
		rz_core_free(core);
		return false;
	}
	RZ_BENCH_RUN("rz_core_analysis_type_match: x86-64 leaf", table, 128, {
		rz_core_analysis_type_match(core, fcn, NULL);
	});
	rz_core_free(core);
	return true;
}

int main() {
	RzTable *t = rz_table_new();
	RZ_BENCH_TABLE_INIT(t);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		for (ut64 n_ops = 250; n_ops <= 2000; n_ops *= 2) {
			bench_analysis_bytes(t, &targets[i], n_ops, 5);
		}
	}

	if (!bench_width_hint(t) || !bench_type_match(t)) {
		rz_table_free(t);
		return 1;
	}
	RZ_BENCH_TABLE_PRINT_AND_FREE(t);
	return 0;
}
