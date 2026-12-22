// SPDX-FileCopyrightText: 2026 sevenv1 <134447205+sevenv1@users.noreply.github.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

#define SYMTAB_OFF     60
#define STRTAB_OFF     (SYMTAB_OFF + 18)
#define NAME_OFF       4
#define COFF_FILE_SIZE (STRTAB_OFF + NAME_OFF + sizeof(".debug_info"))

/**
 * A x86-64 object with one section and its section symbol.
 * Both names are in the string table.
 */
static bool test_coff_long_section_name(void) {
	ut8 data[COFF_FILE_SIZE] = { 0 };
	rz_write_le16(data, 0x8664); // machine
	rz_write_le16(data + 2, 1); // number of sections
	rz_write_le32(data + 8, SYMTAB_OFF);
	rz_write_le32(data + 12, 1); // number of symbols

	// section header
	memcpy(data + 20, "/4", 2);
	rz_write_le32(data + 20 + 36, 0x40000040); // initialized data, readable

	// section symbol
	ut8 *sym = data + SYMTAB_OFF;
	rz_write_le32(sym + 4, NAME_OFF);
	rz_write_le16(sym + 12, 1); // section number
	sym[16] = 3; // static

	rz_write_le32(data + STRTAB_OFF, COFF_FILE_SIZE - STRTAB_OFF);
	memcpy(data + STRTAB_OFF + NAME_OFF, ".debug_info", sizeof(".debug_info"));

	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "coff_long_section_name";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "coff file loaded");
	mu_assert_notnull(bf->o, "coff object loaded");
	mu_assert_streq(bf->o->plugin->name, "coff", "coff plugin");

	RzPVector *sections = rz_bin_object_get_sections(bf->o);
	mu_assert_notnull(sections, "sections");
	mu_assert_eq(rz_pvector_len(sections), 1, "section count");
	RzBinSection *section = rz_pvector_at(sections, 0);
	mu_assert_streq(section->name, ".debug_info", "section name");
	rz_pvector_free(sections);

	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	mu_assert_eq(rz_pvector_len(symbols), 1, "symbol count");
	RzBinSymbol *symbol = rz_pvector_at(symbols, 0);
	mu_assert_streq(symbol->name, ".debug_info", "section symbol name");
	mu_assert_streq(symbol->type, RZ_BIN_TYPE_SECTION_STR, "section symbol type");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_coff_long_section_name);
	return tests_passed != tests_run;
}

mu_main(all_tests)
