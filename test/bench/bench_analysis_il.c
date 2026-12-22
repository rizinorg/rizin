// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bench_utils.h"
#include <rz_analysis.h>
#include <rz_core.h>

/**
 * \file bench_analysis_il.c
 * \brief Benchmark for RzIL lifting via rz_analysis_op(..., RZ_ANALYSIS_OP_MASK_IL).
 *
 * Calls rz_analysis_op() directly with only RZ_ANALYSIS_OP_MASK_IL set, so
 * the measured time reflects IL op-tree allocation/construction/teardown
 * only.
 */

typedef struct {
	const char *arch;
	const char *cpu;
	int bits;
	const char *routine; ///< one or more instructions, as hex, repeated to fill the buffer
	bool needs_core; ///< some lifters (e.g. hexagon) dereference RzAnalysis as if embedded in a real RzCore
} BenchTarget;

static const BenchTarget targets[] = {
	// push rbp; mov rbp, rsp; mov eax, [rbp-4]; add eax, 1; cmp eax, 9; jle +3 (skip store); mov [rbp-4], eax; pop rbp; ret
	{ "x86", NULL, 64, "554889e58b45fc83c00183f8097e038945fc5dc3", false },
	// sym._c_strlen @ 0x118..0x160 from test/bins/tms320/emulateme_nostd.ccsv5.c67x.ticoff2.rel.coff
	{ "tms320", "c67x", 32, "5800900124028c005a100c02f80400020020000090070090a632108000600000e20384025acf1703a203980092000020a632102000200000a800800138651002a203940062030c0000800000", false },
	// entry0 @ 0x200b4..0x200d0 from test/bins/elf/hexagon/rzil/test_jmp
	{ "hexagon", NULL, 32, "08c0005820400078c6cb007804c0005400c00078c6cb007804c00054", true },
	// sym.decrypt @ 0x804..0x818 from test/bins/elf/emulateme.arm64
	{ "arm", NULL, 64, "ffc300d1e00700f9ffbf0039ff1300f91d000014", false },
	// sym.popcount @ 0x11348..0x1135e from test/bins/elf/riscv/emulateme_cf.rv32imc
	{ "riscv", "rv32i2p1_m2p0_c2p0_zmmul1p0", 32, "aa8701c901451387f7fff98f0505e5ff828001458280", false },
};

static void bench_analysis_il(RzTable *t_out, const BenchTarget *target, ut64 n_repeats, ut64 iterations) {
	ut8 routine[128];
	int routine_len = rz_hex_str2bin(target->routine, routine);
	ut64 len = (ut64)routine_len * n_repeats;
	ut8 *buf = routine_len > 0 ? malloc(len) : NULL;
	if (!buf) {
		return;
	}
	for (ut64 i = 0; i < n_repeats; i++) {
		memcpy(buf + i * routine_len, routine, routine_len);
	}

	RzCore *core = NULL;
	RzAnalysis *analysis = NULL;
	if (target->needs_core) {
		core = rz_core_new();
		if (!core) {
			RZ_LOG_ERROR("bench_analysis_il: rz_core_new failed for %s\n", target->arch);
			free(buf);
			return;
		}
		char uri[32];
		rz_strf(uri, "malloc://%" PFMT64u, len);
		if (!rz_core_file_open(core, uri, RZ_PERM_RWX, 0)) {
			RZ_LOG_ERROR("bench_analysis_il: rz_core_file_open(%s) failed for %s\n", uri, target->arch);
			rz_core_free(core);
			free(buf);
			return;
		}
		rz_core_bin_load(core, NULL, 0);
		if (!rz_io_write_at(core->io, 0, buf, len)) {
			RZ_LOG_ERROR("bench_analysis_il: rz_io_write_at failed for %s\n", target->arch);
			rz_core_free(core);
			free(buf);
			return;
		}
		rz_config_set(core->config, "asm.arch", target->arch);
		rz_config_set_i(core->config, "asm.bits", target->bits);
		if (target->cpu) {
			rz_config_set(core->config, "asm.cpu", target->cpu);
		}
		rz_config_set_i(core->config, "cfg.bigendian", 0);
		analysis = core->analysis;
	} else {
		analysis = rz_analysis_new(NULL);
		if (!analysis) {
			free(buf);
			return;
		}
		rz_analysis_use(analysis, target->arch);
		if (target->cpu) {
			rz_analysis_set_cpu(analysis, target->cpu);
		}
		rz_analysis_set_bits(analysis, target->bits);
		rz_analysis_set_big_endian(analysis, false);
	}

	char title[96];
	rz_strf(title, "rz_analysis_op(MASK_IL): %s%s%s, %" PFMT64u " routine repeats", target->arch,
		target->cpu ? "/" : "", target->cpu ? target->cpu : "", n_repeats);
	RZ_BENCH_RUN(title, t_out, iterations, {
		ut64 addr = 0;
		while (addr < len) {
			RzAnalysisOp op;
			int size = rz_analysis_op(analysis, &op, addr, buf + addr, len - addr, RZ_ANALYSIS_OP_MASK_IL);
			rz_analysis_op_fini(&op);
			addr += size > 0 ? (ut64)size : 1;
		}
	});

	free(buf);
	if (core) {
		rz_core_free(core);
	} else {
		rz_analysis_free(analysis);
	}
}

int main() {
	RzTable *t = rz_table_new();
	RZ_BENCH_TABLE_INIT(t);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		bench_analysis_il(t, &targets[i], 2000, 50);
	}

	RZ_BENCH_TABLE_PRINT_AND_FREE(t);
	return 0;
}
