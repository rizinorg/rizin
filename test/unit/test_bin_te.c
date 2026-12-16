// SPDX-FileCopyrightText: 2026 ulinkcode <yulinke2025@outlook.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static bool test_te_structure_with_directories(void) {
	// 40-byte TE_image_file_header + 40-byte TE_image_section_header
	const ut8 data[80] = {
		// Signature = "VZ" (0x5a56)
		0x56, 0x5a,
		// Machine = 0x8664 (AMD64)
		0x64, 0x86,
		// NumberOfSections = 1
		0x01,
		// Subsystem = 0x0b (EFI Boot Service Driver)
		0x0b,
		// StrippedSize = 0x01c0
		0xc0, 0x01,
		// AddressOfEntryPoint = 0x00001000
		0x00, 0x10, 0x00, 0x00,
		// BaseOfCode = 0x00001000
		0x00, 0x10, 0x00, 0x00,
		// ImageBase = 0x0000000010000000
		0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
		// DataDirectory[0] (BASERELOC): VirtualAddress = 0x2000, Size = 64
		0x00, 0x20, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
		// DataDirectory[1] (DEBUG): VirtualAddress = 0x3000, Size = 28
		0x00, 0x30, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00,
		// Section 0: ".text"
		'.', 't', 'e', 'x', 't', 0x00, 0x00, 0x00,
		0x00, 0x02, 0x00, 0x00, // VirtualSize
		0x00, 0x10, 0x00, 0x00, // VirtualAddress
		0x00, 0x02, 0x00, 0x00, // SizeOfRawData
		0x00, 0x02, 0x00, 0x00, // PointerToRawData
		0x00, 0x00, 0x00, 0x00, // PointerToRelocations
		0x00, 0x00, 0x00, 0x00, // PointerToLineNumbers
		0x00, 0x00, // NumberOfRelocations
		0x00, 0x00, // NumberOfLinenumbers
		0x20, 0x00, 0x00, 0x60, // Characteristics
	};

	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "te";
	opt.filename = "test_te_with_dirs";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "te file loaded");
	mu_assert_notnull(bf->o, "te object loaded");
	mu_assert_streq(bf->o->plugin->name, "te", "te plugin");
	mu_assert_notnull(bf->o->plugin->bin_structure, "te bin_structure callback");

	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "te bin_structure result");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml output");

	const char *expected =
		"te:\n"
		"  Signature: 0x5a56\n"
		"  Machine: 0x8664\n"
		"  NumberOfSections: 1\n"
		"  Subsystem: 0xb\n"
		"  StrippedSize: 0x1c0\n"
		"  AddressOfEntryPoint: 0x1000\n"
		"  BaseOfCode: 0x1000\n"
		"  ImageBase: 0x10000000\n"
		"  IMAGE_DIRECTORY_ENTRY_BASERELOC:\n"
		"    VirtualAddress: 0x2000\n"
		"    Size: 64\n"
		"  IMAGE_DIRECTORY_ENTRY_DEBUG:\n"
		"    VirtualAddress: 0x3000\n"
		"    Size: 28\n";
	mu_assert_streq(yaml, expected, "te structure yaml matches expected");

	free(yaml);
	rz_structured_data_free(sd);
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_te_structure_empty_directories(void) {
	const ut8 data[40] = {
		0x56, 0x5a, // Signature = "VZ"
		0x4c, 0x01, // Machine = 0x014c (I386)
		0x00, // NumberOfSections = 0
		0x0a, // Subsystem = 0x0a (EFI Application)
		0x80, 0x00, // StrippedSize = 0x80
		0x00, 0x04, 0x00, 0x00, // AddressOfEntryPoint = 0x400
		0x00, 0x02, 0x00, 0x00, // BaseOfCode = 0x200
		0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // ImageBase = 0x400000
		// DataDirectory[0..1] all zeroes
	};

	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "te";
	opt.filename = "test_te_empty_dirs";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "te file loaded");
	mu_assert_notnull(bf->o, "te object loaded");

	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "te bin_structure result");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml output");

	const char *expected =
		"te:\n"
		"  Signature: 0x5a56\n"
		"  Machine: 0x14c\n"
		"  NumberOfSections: 0\n"
		"  Subsystem: 0xa\n"
		"  StrippedSize: 0x80\n"
		"  AddressOfEntryPoint: 0x400\n"
		"  BaseOfCode: 0x200\n"
		"  ImageBase: 0x400000\n";
	mu_assert_streq(yaml, expected, "te structure yaml without directories matches expected");

	free(yaml);
	rz_structured_data_free(sd);
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_te_structure_with_directories);
	mu_run_test(test_te_structure_empty_directories);
	return tests_passed != tests_run;
}

mu_main(all_tests)
