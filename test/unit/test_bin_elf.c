// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_endian.h>
#include <rz_util.h>
#include "minunit.h"

#define ELF64_BASE_ADDR 0x1000ULL
#define OFF_PHDRS       0x40
#define OFF_DYN         0xc0
#define OFF_STRTAB      0x180
#define OFF_HASH        0x1a0
#define OFF_SYMTAB      0x1c0
#define OFF_JMPREL      0x240
#define OFF_GOT         0x2c0
#define IMG_SIZE        0x340

static void write_phdr64(ut8 *p, ut32 type, ut32 flags, ut64 off, ut64 vaddr, ut64 sz) {
	rz_write_le32(p + 0x00, type);
	rz_write_le32(p + 0x04, flags);
	rz_write_le64(p + 0x08, off);
	rz_write_le64(p + 0x10, vaddr);
	rz_write_le64(p + 0x18, vaddr);
	rz_write_le64(p + 0x20, sz);
	rz_write_le64(p + 0x28, sz);
	rz_write_le64(p + 0x30, 8);
}

static void write_dyn64(ut8 *p, ut64 tag, ut64 val) {
	rz_write_le64(p + 0x00, tag);
	rz_write_le64(p + 0x08, val);
}

static void write_sym64(ut8 *p, ut32 name, ut8 info, ut16 shndx, ut64 value, ut64 size) {
	rz_write_le32(p + 0x00, name);
	p[0x04] = info;
	p[0x05] = 0;
	rz_write_le16(p + 0x06, shndx);
	rz_write_le64(p + 0x08, value);
	rz_write_le64(p + 0x10, size);
}

static void write_rela64(ut8 *p, ut64 offset, ut32 sym, ut32 type) {
	rz_write_le64(p + 0x00, offset);
	rz_write_le64(p + 0x08, ((ut64)sym << 32) | type);
	rz_write_le64(p + 0x10, 0);
}

static void init_elf64_base(ut8 *img, size_t nsyms, size_t nrelas, const char *strtab, size_t strsz) {
	memset(img, 0, IMG_SIZE);
	img[0] = 0x7f;
	img[1] = 'E';
	img[2] = 'L';
	img[3] = 'F';
	img[4] = 2; // ELFCLASS64
	img[5] = 1; // ELFDATA2LSB
	img[6] = 1; // EV_CURRENT
	rz_write_le16(img + 0x10, 3); // ET_DYN
	rz_write_le16(img + 0x12, 62); // EM_X86_64
	rz_write_le32(img + 0x14, 1); // EV_CURRENT
	rz_write_le64(img + 0x20, OFF_PHDRS); // e_phoff
	rz_write_le16(img + 0x34, 64); // e_ehsize
	rz_write_le16(img + 0x36, 56); // e_phentsize
	rz_write_le16(img + 0x38, 2); // e_phnum

	// PT_LOAD (1) covering entire buffer, PT_DYNAMIC (2) covering .dynamic
	write_phdr64(img + OFF_PHDRS, 1, 5, 0, ELF64_BASE_ADDR, IMG_SIZE);
	write_phdr64(img + OFF_PHDRS + 56, 2, 6, OFF_DYN, ELF64_BASE_ADDR + OFF_DYN, 10 * 16);

	ut8 *d = img + OFF_DYN;
	write_dyn64(d + 0 * 16, 4, ELF64_BASE_ADDR + OFF_HASH); // DT_HASH
	write_dyn64(d + 1 * 16, 5, ELF64_BASE_ADDR + OFF_STRTAB); // DT_STRTAB
	write_dyn64(d + 2 * 16, 6, ELF64_BASE_ADDR + OFF_SYMTAB); // DT_SYMTAB
	write_dyn64(d + 3 * 16, 10, strsz); // DT_STRSZ
	write_dyn64(d + 4 * 16, 11, 24); // DT_SYMENT
	write_dyn64(d + 5 * 16, 20, 7); // DT_PLTREL = DT_RELA
	write_dyn64(d + 6 * 16, 23, ELF64_BASE_ADDR + OFF_JMPREL); // DT_JMPREL
	write_dyn64(d + 7 * 16, 2, nrelas * 24); // DT_PLTRELSZ
	write_dyn64(d + 8 * 16, 9, 24); // DT_RELAENT
	write_dyn64(d + 9 * 16, 0, 0); // DT_NULL

	memcpy(img + OFF_STRTAB, strtab, strsz);
	rz_write_le32(img + OFF_HASH + 0, 1); // nbucket
	rz_write_le32(img + OFF_HASH + 4, (ut32)nsyms); // nchain
}

static RzBin *open_elf64_buf(const ut8 *img, RzBuffer **out_buf, RzBinFile **out_bf) {
	*out_buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	if (!*out_buf) {
		return NULL;
	}
	RzBin *bin = rz_bin_new();
	if (!bin) {
		rz_buf_free(*out_buf);
		*out_buf = NULL;
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "elf64";
	opt.filename = "synthetic_elf64";
	*out_bf = rz_bin_open_buf(bin, *out_buf, &opt);
	return bin;
}

static bool test_elf64_interposed_plt_filters(void) {
	static const char strtab[] = "\0foo\0bar\0";
	ut8 img[IMG_SIZE];
	init_elf64_base(img, 4, 4, strtab, sizeof(strtab));

	// sym[1]: defined "foo" with valid GOT entry -> emits imp entry at 0x1306 - 6 = 0x1300.
	// sym[2]: defined "" (empty name) -> skipped.
	// sym[3]: defined "bar" with zero GOT entry (UT64_MAX stub) -> skipped.
	write_sym64(img + OFF_SYMTAB + 1 * 24, 1, 0x12, 1, ELF64_BASE_ADDR + 0x200, 16);
	write_sym64(img + OFF_SYMTAB + 2 * 24, 0, 0x12, 1, ELF64_BASE_ADDR + 0x210, 16);
	write_sym64(img + OFF_SYMTAB + 3 * 24, 5, 0x12, 1, ELF64_BASE_ADDR + 0x220, 16);

	rz_write_le64(img + OFF_GOT + 0, ELF64_BASE_ADDR + 0x306);
	rz_write_le64(img + OFF_GOT + 8, ELF64_BASE_ADDR + 0x316);
	rz_write_le64(img + OFF_GOT + 16, 0);

	write_rela64(img + OFF_JMPREL + 0 * 24, ELF64_BASE_ADDR + OFF_GOT + 0, 1, 7); // R_X86_64_JUMP_SLOT
	write_rela64(img + OFF_JMPREL + 1 * 24, ELF64_BASE_ADDR + OFF_GOT + 8, 2, 7); // empty name
	write_rela64(img + OFF_JMPREL + 2 * 24, ELF64_BASE_ADDR + OFF_GOT + 16, 3, 7); // stub == UT64_MAX
	write_rela64(img + OFF_JMPREL + 3 * 24, ELF64_BASE_ADDR + OFF_GOT + 0, 1, 6); // R_X86_64_GLOB_DAT

	RzBuffer *buf = NULL;
	RzBinFile *bf = NULL;
	RzBin *bin = open_elf64_buf(img, &buf, &bf);
	mu_assert_notnull(bin, "bin");
	mu_assert_notnull(bf, "bf");
	mu_assert_notnull(bf->o, "bf->o");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "symbols");

	size_t imported = 0;
	ut64 foo_imp_vaddr = UT64_MAX;
	void **it;
	rz_pvector_foreach (syms, it) {
		RzBinSymbol *sym = *it;
		if (!sym->is_imported) {
			continue;
		}
		imported++;
		mu_assert_streq(sym->name, "foo", "only foo gets interposed PLT symbol");
		mu_assert_eq(sym->size, 16, "stub size");
		foo_imp_vaddr = sym->vaddr;
	}
	mu_assert_eq(imported, 1, "expected exactly one interposed PLT symbol");
	mu_assert_eq(foo_imp_vaddr, ELF64_BASE_ADDR + 0x300, "interposed PLT stub vaddr");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_elf64_interposed_plt_no_defined_dynsyms(void) {
	static const char strtab[] = "\0";
	ut8 img[IMG_SIZE];
	init_elf64_base(img, 1, 1, strtab, sizeof(strtab));

	// Dangling JUMP_SLOT referencing out-of-range ordinal when no defined dynsyms exist.
	write_rela64(img + OFF_JMPREL, ELF64_BASE_ADDR + OFF_GOT, 99, 7);

	RzBuffer *buf = NULL;
	RzBinFile *bf = NULL;
	RzBin *bin = open_elf64_buf(img, &buf, &bf);
	mu_assert_notnull(bin, "bin");
	mu_assert_notnull(bf, "bf");
	mu_assert_notnull(bf->o, "bf->o");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	if (syms) {
		void **it;
		rz_pvector_foreach (syms, it) {
			RzBinSymbol *sym = *it;
			mu_assert_false(sym->is_imported, "no interposed symbol expected");
		}
	}

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_elf64_interposed_plt_filters);
	mu_run_test(test_elf64_interposed_plt_no_defined_dynsyms);
	return tests_passed != tests_run;
}

mu_main(all_tests)
