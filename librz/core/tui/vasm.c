// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>

#define RZ_VISUAL_ASM_BUFSIZE 1024

typedef struct {
	RzCore *core;
	char blockbuf[RZ_VISUAL_ASM_BUFSIZE];
	char codebuf[RZ_VISUAL_ASM_BUFSIZE];
	int oplen;
	ut8 buf[128];
	RzAssemblerOutput *acode;
	int blocklen;
	ut64 off;
} RzCoreVisualAsm;

static int readline_callback(void *_a, const char *str) {
	RzCoreVisualAsm *a = _a;
	RzCore *core = a->core;
	rz_cons_clear00(core->cons);
	rz_cons_printf(core->cons, "Write some %s-%" PFMT64d " assembly...\n\n",
		rz_config_get(a->core->config, "asm.arch"),
		rz_config_get_i(a->core->config, "asm.bits"));
	if (*str == '?') {
		rz_cons_printf(core->cons, "0> ?\n\n"
					   "Visual assembler help:\n\n"
					   "  assemble input while typing using asm.arch, asm.bits and cfg.bigendian\n"
					   "  press enter to quit (prompt if there are bytes to be written)\n"
					   "  this assembler supports various directives like .hex ...\n");
	} else {
		rz_assembler_output_free(a->acode);
		rz_asm_set_pc(a->core->rasm, a->off);
		a->acode = rz_asm_assemble_source(a->core->rasm, str);
		if (a->acode) {
			char *hex = rz_hex_bin2strdup(a->acode->bytes, (int)a->acode->size);
			rz_cons_printf(core->cons, "[VA:%" PFMTSZu "]> %s\n", a->acode->size, str);
			if (a->acode->size) {
				rz_cons_printf(core->cons, "* %s\n\n", hex);
			} else {
				rz_cons_print(core->cons, "\n\n");
			}
			int xlen = RZ_MIN(strlen(hex), RZ_VISUAL_ASM_BUFSIZE - 2);
			strcpy(a->codebuf, a->blockbuf);
			memcpy(a->codebuf, hex, xlen);
			if (xlen >= strlen(a->blockbuf)) {
				a->codebuf[xlen] = '\0';
			}
			free(hex);
		} else {
			rz_cons_printf(core->cons, "[VA:0]> %s\n* ?\n\n", str);
		}
		{
			int rows = 0;
			int cols = rz_cons_get_size(core->cons, &rows);
			core->print->cur_enabled = 1;
			core->print->ocur = 0;
			core->print->cur = (a->acode && a->acode->size) ? a->acode->size - 1 : 0;
			char *cmd = rz_str_newf("pd %d @x:%s @ 0x%" PFMT64x, rows - 11, a->codebuf, a->off);
			char *res = rz_core_cmd_str(a->core, cmd);
			char *msg = rz_str_ansi_crop(res, 0, 0, cols - 2, rows - 5);
			rz_cons_printf(core->cons, "%s\n", msg);
			free(msg);
			free(res);
			free(cmd);
		}
	}
	rz_cons_flush(core->cons);
	return 1;
}

RZ_IPI void rz_core_visual_asm(RzCore *core, ut64 off) {
	RzCoreVisualAsm cva = {
		.core = core,
		.off = off
	};
	rz_io_read_at_mapped(core->io, off, cva.buf, sizeof(cva.buf));
	cva.blocklen = rz_hex_bin2str(cva.buf, sizeof(cva.buf), cva.blockbuf);

	rz_line_readline_cb(core->cons->line, readline_callback, &cva);

	if (cva.acode && cva.acode->size > 0) {
		if (rz_cons_yesno(core->cons, 'y', "Save changes? (Y/n)")) {
			if (!rz_io_write_at(core->io, off, cva.acode->bytes, cva.acode->size)) {
				RZ_LOG_ERROR("core: Cannot write in here, check map permissions or reopen the file with oo+\n");
				rz_cons_any_key(core->cons, NULL);
			}
		}
	}
	rz_assembler_output_free(cva.acode);
}
