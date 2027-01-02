// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bench_utils.h"
#include <rz_core.h>

/**
 * \file bench_core_analysis.c
 * \brief Benchmarks for decoding, instruction width hints and type propagation.
 *
 * Each decoding iteration drains the iterator over identical instructions.
 * The run length doubles from one row to the next, so linear work doubles
 * in time while quadratic work quadruples.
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

/** \brief Compare identical address lookups with and without a ranged width hint. */
static bool bench_width_hint(RZ_NONNULL RZ_BORROW RzTable *table, bool hinted) {
	RzCore *core = rz_core_new();
	if (!core) {
		return false;
	}
	if (!rz_core_arch_configure(core, "arm", 64, NULL, NULL, NULL)) {
		rz_core_free(core);
		return false;
	}
	if (hinted) {
		rz_analysis_hint_set_bits(core->analysis, 0x1000, 64);
	}
	int bits = 0;
	rz_core_arch_bits_at(core, 0x13fc, &bits, NULL);
	if (bits != (hinted ? 64 : 0)) {
		rz_core_free(core);
		return false;
	}
	const char *label = hinted ? "rz_core_seek_arch_bits: 256 lookups, ARM64 hint"
				   : "rz_core_seek_arch_bits: 256 lookups, no hint";
	RZ_BENCH_RUN(label, table, 5, {
		for (ut64 addr = 0x1000; addr < 0x1400; addr += 4) {
			rz_core_seek_arch_bits(core, addr);
		}
	});
	bool ok = rz_analysis_get_bits(core->analysis) == 64;
	rz_core_free(core);
	return ok;
}

/** \brief Vary only the ESIL stack size while matching the same x86-64 leaf function. */
static bool bench_type_match(RZ_NONNULL RZ_BORROW RzTable *table, ut32 stack_kib) {
	RzCore *core = rz_core_new();
	if (!core) {
		return false;
	}
	if (!rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL)) {
		rz_core_free(core);
		return false;
	}
	rz_config_set_b(core->config, "cfg.bigendian", false);
	const ut64 base = 0x1000;
	const ut8 code[] = { 0xb8, 42, 0, 0, 0, 0xc3 }; // mov eax, 42; ret
	if (!rz_io_open_at(core->io, "malloc://128", RZ_PERM_RWX, 0644, base, NULL) ||
		!rz_io_write_at(core->io, base, code, sizeof(code)) ||
		!rz_core_analysis_fcn(core, base, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1)) {
		rz_core_free(core);
		return false;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, base);
	rz_core_analysis_esil_init_mem(core, NULL, 0x100000, stack_kib * 1024);
	RzAnalysisEsil *esil = rz_analysis_get_esil(core->analysis);
	if (!fcn || !esil || esil->config->stack_size != stack_kib * 1024) {
		rz_core_free(core);
		return false;
	}
	char label[96];
	rz_strf(label, "rz_core_analysis_type_match: x86-64, %u KiB stack", stack_kib);
	RZ_BENCH_RUN(label, table, 128, {
		rz_core_analysis_type_match(core, fcn, NULL);
	});
	bool ok = rz_core_reg_getv_by_role_or_name(core, "rax") == 42;
	rz_core_free(core);
	return ok;
}

int main() {
	RzTable *t = rz_table_new();
	RZ_BENCH_TABLE_INIT(t);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		for (ut64 n_ops = 250; n_ops <= 2000; n_ops *= 2) {
			bench_analysis_bytes(t, &targets[i], n_ops, 5);
		}
	}

	if (!bench_width_hint(t, false) || !bench_width_hint(t, true) ||
		!bench_type_match(t, 4) || !bench_type_match(t, 960)) {
		eprintf("Failed to set up or verify a core analysis benchmark.\n");
		rz_table_free(t);
		return 1;
	}
	RZ_BENCH_TABLE_PRINT_AND_FREE(t);
	return 0;
}
