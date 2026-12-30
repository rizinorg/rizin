// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"
#include <tms320/c55x_plus/c55plus_arch.h>
#include <tms320/c55x/c55x_analysis.h>
#include <tms320/c54x/c54x.h>
#include <tms320/c2x/c2x.h>
#include <tms320/c5x/c5x.h>
#include <tms320/c6x/c6x.h>
#include <tms320/c28x/c28x.h>

typedef struct tms_cs_context_t {
	ut64 c6x_prev_end; ///< address just past the last c6x instruction disassembled
	bool c6x_prev_par; ///< parallel bit of that instruction (for "||" continuation)
	ut8 c6x_prev_masks; ///< units the SPMASKs of its execute packet name (for the "^" mark)
	ut64 c6x_prev_addr; ///< address of that instruction
	ut8 c6x_prev_bytes[C6X_WORD_SIZE]; ///< the bytes handed for it, up to a word
	ut8 c6x_prev_len; ///< how many of them there are
	C28xIndex *c28x_index; ///< built on the first C28x instruction
	C28xConfig c28x; ///< the settings of the C28x (plugins.tms320.c28x.*)
} TmsContext;

typedef struct {
	RzAnalysis *analysis; ///< of the RzCore the RzAsm belongs to, NULL in rz-asm
	const TmsContext *ctx; ///< holds the bytes handed for the previous instruction
} C6xAsmImage;

// A compact C6000 slot needs the header at the end of its fetch packet, which
// callers decoding a block or a basic block often stop short of, and the second
// slot of a big-endian word needs the half word before it. RzAsm has no IO of
// its own. Callers hand a buffer over slot by slot, so the bytes given for the
// slot before come first: they hold that half word, also where they are not
// the image's, as in rz-asm or pad. Inside RzCore the analysis binding reads
// the image for the rest.
static bool c6x_read_image(void *user, ut64 addr, ut8 *buf, size_t len) {
	const C6xAsmImage *img = user;
	const TmsContext *ctx = img->ctx;
	ut64 off = addr - ctx->c6x_prev_addr;
	if (off < ctx->c6x_prev_len && len <= ctx->c6x_prev_len - off) {
		memcpy(buf, ctx->c6x_prev_bytes + off, len);
		return true;
	}
	RzAnalysis *analysis = img->analysis;
	return analysis && analysis->iob.read_at && analysis->iob.read_at(analysis->iob.io, addr, buf, len);
}

static int tms320_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	TmsContext *ctx = (TmsContext *)a->plugin_data;
	// The native shared engine handles the whole TMS320C6000 VLIW family
	// (c62x/c64x/c64x+/c67x/c674x/c66x).
	const C6xArchDesc *c6x = c6x_desc_from_cpu(a->cpu);
	if (c6x) {
		C6xInsn insn;
		C6xAsmImage img = { rz_asm_to_rz_analysis(a), ctx };
		bool ok = c6x_decode(c6x, buf, len, a->pc, a->big_endian, c6x_read_image, &img, &insn);
		ctx->c6x_prev_addr = a->pc;
		ctx->c6x_prev_len = len > 0 ? RZ_MIN(len, C6X_WORD_SIZE) : 0;
		memcpy(ctx->c6x_prev_bytes, buf, ctx->c6x_prev_len);
		if (ok) {
			if (a->pc != ctx->c6x_prev_end && !insn.is_header) {
				// Not right after the instruction disassembled before, so the
				// look-back has nothing on its execute packet. Where there is
				// an image, that tells whether the instruction continues one
				// and which units the SPMASKs before it there name.
				bool cont = false;
				ut8 units = 0;
				if (c6x_continues_packet(c6x_read_image, &img, a->pc, a->big_endian, &cont) && cont &&
					c6x_packet_masks(c6x, c6x_read_image, &img, a->pc, a->big_endian, &units)) {
					ctx->c6x_prev_end = a->pc;
					ctx->c6x_prev_par = true;
					ctx->c6x_prev_masks = units;
				}
			}
			c6x_mark_parallel(&insn, a->pc, &ctx->c6x_prev_end, &ctx->c6x_prev_par, &ctx->c6x_prev_masks);
			char *s = c6x_format(c6x, &insn, a->pc);
			if (s) {
				rz_asm_op_set_asm(op, s);
				free(s);
				return op->size = insn.size;
			}
		}
		rz_asm_op_set_asm(op, "invalid");
		// an unrecognised word still occupies a full instruction slot
		return op->size = C6X_WORD_SIZE;
	}
	// The C28x has its own native engine (16-bit word-addressed, one or two
	// words per instruction).
	if (a->cpu && !rz_str_casecmp(a->cpu, "c28x")) {
		if (!ctx->c28x_index) {
			ctx->c28x_index = c28x_index_new();
		}
		C28xInsn insn;
		if (ctx->c28x_index && c28x_decode(ctx->c28x_index, buf, len, a->pc, &insn)) {
			char *s = c28x_format(&insn, a->pc);
			if (s) {
				rz_asm_op_set_asm(op, s);
				free(s);
				return op->size = insn.size;
			}
		}
		rz_asm_op_set_asm(op, "invalid");
		return op->size = 2;
	}
	// C55x / C55x+ / C54x are decoded by the shared decode-IR engine; any other
	// cpu is unknown.
	const C55ArchDesc *desc = NULL;
	if (a->cpu && !rz_str_casecmp(a->cpu, "c55x+")) {
		desc = &c55plus_arch_desc;
	} else if (a->cpu && !rz_str_casecmp(a->cpu, "c55x")) {
		desc = &c55x_arch_desc;
	} else if (a->cpu && !rz_str_casecmp(a->cpu, "c54x")) {
		desc = &c54x_arch_desc;
	} else if (a->cpu && !rz_str_casecmp(a->cpu, "c2x")) {
		desc = &c2x_arch_desc;
	} else if (a->cpu && !rz_str_casecmp(a->cpu, "c5x")) {
		desc = &c5x_arch_desc;
	} else {
		rz_asm_op_set_asm(op, "unknown asm.cpu");
		return op->size = -1;
	}
	if (desc) {
		C55Insn insn;
		bool ok;
		if (desc == &c5x_arch_desc) {
			// The C5x has its own decode front-end (real C5x encoding).
			ok = c5x_decode(buf, len, &insn) > 0;
		} else {
			ok = c55_decode(desc, buf, len, &insn);
		}
		if (ok) {
			char *s = c55_format(desc, &insn);
			if (s) {
				rz_asm_op_set_asm(op, s);
				free(s);
				return op->size = insn.size;
			}
		}
	}
	rz_asm_op_set_asm(op, "invalid");
	return op->size = 1;
}

static bool tms320_init(void **user) {
	TmsContext *ctx = RZ_NEW0(TmsContext);
	if (!ctx) {
		return false;
	}
	ctx->c28x.rptc_bits = C28X_RPTC_BITS_DEFAULT;
	*user = ctx;
	return true;
}

/**
 * \brief The settings of the C28x in the data of the tms320 asm plugin, which the
 * analysis plugin follows when it lifts.
 *
 * \param plugin_data The data of the tms320 asm plugin
 * \return The settings, or NULL without data
 */
RZ_IPI RZ_BORROW const C28xConfig *c28x_asm_config(RZ_NULLABLE const void *plugin_data) {
	const TmsContext *ctx = plugin_data;
	return ctx ? &ctx->c28x : NULL;
}

static bool c28x_config_rptc_bits_get(void *user, void *data) {
	const TmsContext *ctx = user;
	ut64 *value = data;
	if (!ctx || !value) {
		return false;
	}
	*value = ctx->c28x.rptc_bits;
	return true;
}

static bool c28x_config_rptc_bits_set(void *user, const void *data) {
	TmsContext *ctx = user;
	const ut64 *value = data;
	if (!ctx || !value || (*value != 8 && *value != 16)) {
		return false;
	}
	ctx->c28x.rptc_bits = (ut32)*value;
	return true;
}

static RZ_OWN RzConfig *tms320_get_config(void *plugin_data) {
	rz_return_val_if_fail(plugin_data, NULL);
	RzConfig *cfg = rz_config_new(NULL);
	if (!cfg) {
		return NULL;
	}
	rz_config_add_integer_bind(cfg, "plugins.tms320.c28x.rptc.bits",
		"Bits of the count which the C28x RPT keeps, 8 or 16 (SPRU430F does not give the width of RPTC).",
		c28x_config_rptc_bits_get,
		c28x_config_rptc_bits_set,
		NULL, plugin_data);
	return cfg;
}

static bool tms320_fini(void *user) {
	rz_return_val_if_fail(user, false);
	TmsContext *ctx = (TmsContext *)user;
	c28x_index_free(ctx->c28x_index);
	free(ctx);
	return true;
}

static char *tms320_mnemonics(const RzAsm *a, int id, bool json) {
	// Only the native C6000 and C28x engines can enumerate their instruction
	// sets; the C5000/C54x decode-IR front-ends expose no such listing.
	RzPVector *mnems = NULL;
	if (c6x_desc_from_cpu(a->cpu)) {
		mnems = c6x_mnemonics();
	} else if (a->cpu && !rz_str_casecmp(a->cpu, "c28x")) {
		mnems = c28x_mnemonics();
	} else {
		return NULL;
	}
	if (!mnems) {
		return NULL;
	}
	char *ret = NULL;
	if (id >= 0) {
		// The id space is C6xInsnId, the same value RzAnalysisOp::id reports, so
		// a mnemonic looked up by id matches the instruction that produced it.
		const char *m = c6x_ins_name((C6xInsnId)id);
		ret = m ? (json ? rz_str_newf("[\"%s\"]\n", m) : rz_str_dup(m)) : NULL;
	} else {
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		if (json) {
			rz_strbuf_append(&sb, "[");
		}
		void **it;
		bool first = true;
		rz_pvector_foreach (mnems, it) {
			const char *m = *it;
			if (json) {
				rz_strbuf_appendf(&sb, "%s\"%s\"", first ? "" : ",", m);
			} else {
				rz_strbuf_appendf(&sb, "%s\n", m);
			}
			first = false;
		}
		if (json) {
			rz_strbuf_append(&sb, "]\n");
		}
		ret = rz_strbuf_drain_nofree(&sb);
	}
	rz_pvector_free(mnems);
	return ret;
}

static char **tms320_cpu_descriptions() {
	static char *cpu_desc[] = {
		"c54x", "Texas Instruments TMS320C54x DSP family",
		"c2x", "Texas Instruments TMS320C2x legacy fixed-point DSP family",
		"c5x", "Texas Instruments TMS320C5x fixed-point DSP family (C2x-compatible superset)",
		"c28x", "Texas Instruments TMS320C28x fixed-point DSP family (C2000)",
		"c55x", "Texas Instruments TMS320C55x DSP family",
		"c55x+", "Texas Instruments TMS320C55x+ DSP family",
		"c62x", "Texas Instruments TMS320C62x fixed-point VLIW DSP family",
		"c64x", "Texas Instruments TMS320C64x/C64x+ fixed-point VLIW DSP family",
		"c67x", "Texas Instruments TMS320C67x/C67x+ floating-point VLIW DSP family",
		"c674x", "Texas Instruments TMS320C674x unified fixed/floating-point DSP family",
		"c66x", "Texas Instruments TMS320C66x VLIW DSP family",
		NULL
	};
	return cpu_desc;
}

RzAsmPlugin rz_asm_plugin_tms320 = {
	.name = "tms320",
	.arch = "tms320",
	.cpus = "c54x,c55x,c55x+,c2x,c5x,c28x,c62x,c64x,c67x,c674x,c66x",
	.desc = "Texas Instruments TMS320 DSP family (c54x,c55x,c55x+,c2x,c5x,c28x,c6x) disassembler",
	.license = "LGPL3",
	.bits = 16 | 32,
	.endian = RZ_SYS_ENDIAN_LITTLE | RZ_SYS_ENDIAN_BIG,
	.init = tms320_init,
	.fini = tms320_fini,
	.get_config = tms320_get_config,
	.disassemble = &tms320_disassemble,
	.mnemonics = tms320_mnemonics,
	.get_cpu_desc = tms320_cpu_descriptions,
};
