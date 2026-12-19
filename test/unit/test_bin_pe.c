// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../../librz/bin/format/pe/pe.h"
#include "minunit.h"

/*
 * Helpers to craft a minimal PE32 DLL in memory: a DOS header, the NT headers
 * and no section, so every RVA maps 1:1 to a file offset. The on-disk layout of
 * the headers is identical to the in-memory structs, which lets us use
 * offsetof() instead of hard-coded offsets.
 */
#define PE32_LFANEW    sizeof(Pe32_image_dos_header)
#define PE32_HDRS_END  (PE32_LFANEW + sizeof(Pe32_image_nt_headers))
#define PE32_NT(field) (PE32_LFANEW + offsetof(Pe32_image_nt_headers, field))

#define PE32_IMAGE_BASE        0x400000
#define PE32_SECTION_ALIGNMENT 0x1000
#define PE32_FILE_ALIGNMENT    0x200
#define PE32_MAGIC             0x10b

static void pe32_init(ut8 *buf, size_t size) {
	// The structs must match the on-disk layout (no padding).
	RZ_STATIC_ASSERT(sizeof(Pe32_image_dos_header) == 0x40);
	RZ_STATIC_ASSERT(sizeof(Pe32_image_nt_headers) == 4 + 20 + 0xe0);
	memset(buf, 0, size);
	rz_write_le16(buf + offsetof(Pe32_image_dos_header, e_magic), 0x5a4d); // "MZ"
	rz_write_le32(buf + offsetof(Pe32_image_dos_header, e_lfanew), PE32_LFANEW);
	rz_write_le32(buf + PE32_NT(Signature), 0x4550); // "PE\0\0"
	rz_write_le16(buf + PE32_NT(file_header.Machine), PE_IMAGE_FILE_MACHINE_I386);
	rz_write_le16(buf + PE32_NT(file_header.SizeOfOptionalHeader), sizeof(Pe32_image_optional_header));
	rz_write_le16(buf + PE32_NT(file_header.Characteristics),
		PE_IMAGE_FILE_EXECUTABLE_IMAGE | PE_IMAGE_FILE_32BIT_MACHINE | PE_IMAGE_FILE_DLL);
	rz_write_le16(buf + PE32_NT(optional_header.Magic), PE32_MAGIC);
	rz_write_le32(buf + PE32_NT(optional_header.ImageBase), PE32_IMAGE_BASE);
	rz_write_le32(buf + PE32_NT(optional_header.SectionAlignment), PE32_SECTION_ALIGNMENT);
	rz_write_le32(buf + PE32_NT(optional_header.FileAlignment), PE32_FILE_ALIGNMENT);
	rz_write_le32(buf + PE32_NT(optional_header.SizeOfImage), PE32_SECTION_ALIGNMENT);
	rz_write_le32(buf + PE32_NT(optional_header.SizeOfHeaders), PE32_HDRS_END);
	rz_write_le32(buf + PE32_NT(optional_header.NumberOfRvaAndSizes), PE_IMAGE_DIRECTORY_ENTRIES);
}

static void pe32_set_data_dir(ut8 *buf, size_t idx, ut32 rva, ut32 size) {
	const size_t off = PE32_NT(optional_header.DataDirectory) + idx * sizeof(Pe32_image_data_directory);
	rz_write_le32(buf + off + offsetof(Pe32_image_data_directory, VirtualAddress), rva);
	rz_write_le32(buf + off + offsetof(Pe32_image_data_directory, Size), size);
}

static RzBinFile *pe32_open(RzBin *bin, RzBuffer *buf) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "pe";
	opt.filename = "pe32_crafted";
	return rz_bin_open_buf(bin, buf, &opt);
}

/**
 * Load \p data as a PE32 and check whether the export directory was accepted.
 */
static bool pe32_check_export_directory(const ut8 *data, size_t size, bool expect_dir) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, size);
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinFile *bf = pe32_open(bin, buf);
	mu_assert_notnull(bf, "pe file loaded");
	mu_assert_notnull(bf->o, "pe object loaded");
	mu_assert_streq(bf->o->plugin->name, "pe", "pe plugin");
	RzBinPEObj *pe = bf->o->bin_obj;
	mu_assert_notnull(pe, "pe bin_obj");
	if (expect_dir) {
		mu_assert_notnull(pe->export_directory, "complete export directory is parsed");
	} else {
		mu_assert_null(pe->export_directory, "truncated export directory is rejected");
	}
	rz_bin_free(bin);
	rz_buf_free(buf);
	return true;
}

/**
 * The export directory must only be parsed when all of its bytes can be read.
 * See https://github.com/rizinorg/rizin/issues/7485
 */
static bool test_pe32_export_directory_short_read(void) {
	const size_t dir_size = sizeof(Pe32_image_export_directory);
	ut8 data[PE32_HDRS_END + sizeof(Pe32_image_export_directory)];

	// Control: the whole directory fits in the file.
	pe32_init(data, sizeof(data));
	pe32_set_data_dir(data, PE_IMAGE_DIRECTORY_ENTRY_EXPORT, PE32_HDRS_END, dir_size);
	if (!pe32_check_export_directory(data, sizeof(data), true)) {
		return false;
	}

	// The directory starts 8 bytes before EOF: only a partial read is possible.
	const size_t truncated_size = PE32_HDRS_END + 8;
	pe32_init(data, truncated_size);
	pe32_set_data_dir(data, PE_IMAGE_DIRECTORY_ENTRY_EXPORT, PE32_HDRS_END, dir_size);
	if (!pe32_check_export_directory(data, truncated_size, false)) {
		return false;
	}

	// The directory starts past EOF: nothing can be read at all.
	pe32_init(data, truncated_size);
	pe32_set_data_dir(data, PE_IMAGE_DIRECTORY_ENTRY_EXPORT, PE32_SECTION_ALIGNMENT, dir_size);
	if (!pe32_check_export_directory(data, truncated_size, false)) {
		return false;
	}
	mu_end;
}

/**
 * An export directory claiming an excessive NumberOfNames must be rejected
 * instead of triggering a multi-GB allocation.
 */
static bool test_pe32_export_directory_excessive_names(void) {
	const size_t dir_size = sizeof(Pe32_image_export_directory);
	ut8 data[PE32_HDRS_END + sizeof(Pe32_image_export_directory)];

	pe32_init(data, sizeof(data));
	pe32_set_data_dir(data, PE_IMAGE_DIRECTORY_ENTRY_EXPORT, PE32_HDRS_END, dir_size);
	rz_write_le32(data + PE32_HDRS_END + offsetof(Pe32_image_export_directory, NumberOfFunctions), 1);
	rz_write_le32(data + PE32_HDRS_END + offsetof(Pe32_image_export_directory, NumberOfNames), UT32_MAX);

	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinFile *bf = pe32_open(bin, buf);
	mu_assert_notnull(bf, "pe file loaded");
	mu_assert_notnull(bf->o, "pe object loaded");
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	mu_assert_eq(rz_pvector_len(symbols), 0, "excessive NumberOfNames produces no exports");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

#define PE32_DLL_NAME "delayed.dll"
#define PE32_STR_SIZE 0x10

/**
 * Walking the delay import descriptors must reject a truncated descriptor
 * instead of parsing fields from bytes past EOF.
 */
static bool test_pe32_delay_import_directory_short_read(void) {
	const size_t desc_size = sizeof(Pe32_image_delay_import_directory);
	const size_t name_off = PE32_HDRS_END;
	const size_t desc_off = name_off + PE32_STR_SIZE;
	ut8 data[PE32_HDRS_END + PE32_STR_SIZE + sizeof(Pe32_image_delay_import_directory)];
	RZ_STATIC_ASSERT(sizeof(PE32_DLL_NAME) <= PE32_STR_SIZE);

	// Control: one complete descriptor ending right at EOF.
	pe32_init(data, sizeof(data));
	memcpy(data + name_off, PE32_DLL_NAME, sizeof(PE32_DLL_NAME));
	rz_write_le32(data + desc_off + offsetof(Pe32_image_delay_import_directory, Attributes), 1); // RVA based
	rz_write_le32(data + desc_off + offsetof(Pe32_image_delay_import_directory, Name), name_off);
	rz_write_le32(data + desc_off + offsetof(Pe32_image_delay_import_directory, DelayImportNameTable), name_off);
	pe32_set_data_dir(data, PE_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, desc_off, desc_size);

	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinFile *bf = pe32_open(bin, buf);
	mu_assert_notnull(bf, "pe file loaded");
	mu_assert_notnull(bf->o, "pe object loaded");
	const RzPVector *libs = rz_bin_object_get_libs(bf->o);
	mu_assert_notnull(libs, "libs");
	mu_assert_eq(rz_pvector_len(libs), 1, "complete descriptor is parsed");
	mu_assert_streq(rz_pvector_at(libs, 0), PE32_DLL_NAME, "delay imported library");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Truncated: Attributes, Name and DelayImportNameTable fit before EOF,
	// leaving the remaining 12 bytes of the 32-byte descriptor past EOF.
	const size_t truncated_size = desc_off + 20;
	buf = rz_buf_new_with_bytes(data, truncated_size);
	mu_assert_notnull(buf, "truncated buffer");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	bf = pe32_open(bin, buf);
	mu_assert_notnull(bf, "pe file loaded");
	mu_assert_notnull(bf->o, "pe object loaded");
	libs = rz_bin_object_get_libs(bf->o);
	mu_assert_notnull(libs, "libs");
	mu_assert_eq(rz_pvector_len(libs), 0, "truncated delay import descriptor is rejected");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_pe32_export_directory_short_read);
	mu_run_test(test_pe32_export_directory_excessive_names);
	mu_run_test(test_pe32_delay_import_directory_short_read);
	return tests_passed != tests_run;
}

mu_main(all_tests)
