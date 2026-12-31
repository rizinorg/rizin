// SPDX-FileCopyrightText: 2012 Karl Hobley <turbodog10@yahoo.co.uk>
// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: MIT

/* this code has been modified to be integrated into r2 */
/* pancake // nopcode.org */

/* dcpu16asm.c - Assembler for the DCPU-16 CPU
   version 4.1, 5 April 2012

   Copyright (C) 2012 Karl Hobley

   Permission is hereby granted, free of charge, to any person
   obtaining a copy of this software and associated documentation
   files (the "Software"), to deal in the Software without
   restriction, including without limitation the rights to use, copy,
   modify, merge, publish, distribute, sublicense, and/or sell copies
   of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be
   included in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
   OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
   NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
   BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
   ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
   CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

   Karl Hobley <turbodog10@yahoo.co.uk>
*/

#include <stdlib.h>
#include <string.h>
#include <rz_endian.h>
#include <rz_util/rz_str.h>
#include "dcpu16.h"

static int register_id(const char *name) {
	static const char regs[] = "abcxyzij";
	if (!*name || name[1]) {
		return -1;
	}
	const char *p = strchr(regs, *name);
	return p ? (int)(p - regs) : -1;
}

/** \brief Accept both [offset + register] and the disassembler's [register + offset]. */
static int encode_operand(char *arg, RZ_OUT ut16 *extra) {
	static const char *const special[] = { "pop", "peek", "push", "sp", "pc", "o" };
	bool memory = *arg == '[';
	if (memory) {
		size_t len = strlen(arg);
		if (len < 3 || arg[len - 1] != ']') {
			return -1;
		}
		arg[len - 1] = 0;
		arg++;
	} else {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(special); i++) {
			if (!strcmp(arg, special[i])) {
				return DCPU16_POP + i;
			}
		}
	}
	int reg = register_id(arg);
	if (reg >= 0) {
		return memory ? DCPU16_INDIRECT + reg : reg;
	}
	char *plus = memory ? strchr(arg, '+') : NULL;
	if (plus) {
		*plus++ = 0;
		reg = register_id(arg);
		if (reg >= 0) {
			arg = plus;
		} else {
			reg = register_id(plus);
		}
		if (reg < 0) {
			return -1;
		}
	}
	if (*arg < '0' || *arg > '9') {
		return -1;
	}
	char *end;
	unsigned long value = strtoul(arg, &end, rz_str_startswith(arg, "0x") ? 16 : 10);
	if (end == arg || *end || value > UT16_MAX) {
		return -1;
	}
	*extra = value;
	if (memory) {
		return reg >= 0 ? DCPU16_INDEXED + reg : DCPU16_MEMORY;
	}
	return value < DCPU16_SHORT ? DCPU16_SHORT + value : DCPU16_LITERAL;
}

/**
 * \brief Encode one instruction into a buffer of at least DCPU16_MAX_SIZE bytes.
 * The two forms share the source field and the same order of extension words.
 */
RZ_IPI int dcpu16_assemble(RZ_OUT RZ_NONNULL ut8 *out, RZ_NONNULL const char *text) {
	char line[256];
	size_t len = strcspn(text, ";\r\n");
	if (len >= sizeof(line)) {
		return -1;
	}
	memcpy(line, text, len);
	line[len] = 0;
	rz_str_remove_char(line, ' ');
	rz_str_remove_char(line, '\t');
	rz_str_case(line, false);
	// All v1.1 mnemonics have three letters.
	Dcpu16Opcode opcode = DCPU16_SET;
	while (opcode <= DCPU16_JSR && strncmp(line, dcpu16_mnemonic(opcode), 3)) {
		opcode++;
	}
	if (opcode > DCPU16_JSR) {
		return -1;
	}
	ut16 word_a = 0, word_b = 0;
	int a = 0;
	char *source = line + 3;
	if (opcode != DCPU16_JSR) {
		char *comma = strchr(source, ',');
		if (!comma) {
			return -1;
		}
		*comma = 0;
		a = encode_operand(source, &word_a);
		source = comma + 1;
	}
	int b = encode_operand(source, &word_b);
	if (a < 0 || b < 0) {
		return -1;
	}
	rz_write_le16(out, opcode | (a << 4) | (b << 10));
	int size = DCPU16_WORD_BYTES;
	if (dcpu16_needs_word(a)) {
		rz_write_le16(out + size, word_a);
		size += DCPU16_WORD_BYTES;
	}
	if (dcpu16_needs_word(b)) {
		rz_write_le16(out + size, word_b);
		size += DCPU16_WORD_BYTES;
	}
	return size;
}
