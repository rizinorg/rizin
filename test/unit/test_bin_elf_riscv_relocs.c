// SPDX-FileCopyrightText: 2027 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_endian.h>
#include <rz_util.h>
#include "minunit.h"

#define ELF_CLASS32    1
#define ELF_CLASS64    2
#define ELF_DATA2LSB   1
#define ELF_EV_CURRENT 1
#define ELF_ET_REL     1
#define ELF_EM_RISCV   243

#define ELF_SHT_PROGBITS 1
#define ELF_SHT_SYMTAB   2
#define ELF_SHT_STRTAB   3
#define ELF_SHT_RELA     4

#define ELF_SHF_WRITE     0x1
#define ELF_SHF_ALLOC     0x2
#define ELF_SHF_EXECINSTR 0x4
#define ELF_SHF_INFO_LINK 0x40

#define R_RISCV_PCREL_HI20   23
#define R_RISCV_PCREL_LO12_I 24
#define R_RISCV_PCREL_LO12_S 25

#define ELF32_EHDR_SIZE 52
#define ELF32_SHDR_SIZE 40
#define ELF32_SYM_SIZE  16
#define ELF32_RELA_SIZE 12

#define ELF64_EHDR_SIZE 64
#define ELF64_SHDR_SIZE 64
#define ELF64_SYM_SIZE  24
#define ELF64_RELA_SIZE 24

#define TEXT_SIZE  28
#define DATA_SIZE  20
#define VAR_OFFSET 0x10
#define NUM_SYMS   5
#define NUM_RELOCS 6
#define NUM_SECS   6

#define SYM_L0  1
#define SYM_L1  2
#define SYM_L2  3
#define SYM_VAR 4

#define SEC_STRTAB 1
#define SEC_TEXT   2
#define SEC_DATA   3
#define SEC_SYMTAB 4
#define SEC_RELA   5

// Minimal sequence matching #7544:
//   .L0 (0x00): auipc a0, %pcrel_hi(var)
//       (0x04): addi  a0, a0, %pcrel_lo(.L0)  -> 0x2c
//   .L1 (0x08): auipc a1, %pcrel_hi(var)
//       (0x0c): nop
//       (0x10): lw    a1, %pcrel_lo(.L1)(a1)  -> 0x24
//   .L2 (0x14): auipc a2, %pcrel_hi(var)
//       (0x18): sw    a0, %pcrel_lo(.L2)(a2)  -> 0x18
static const ut32 test_text_insns[TEXT_SIZE / 4] = {
	0x00000517, // auipc a0, 0
	0x00050513, // addi  a0, a0, 0
	0x00000597, // auipc a1, 0
	0x00000013, // nop
	0x0005a583, // lw    a1, 0(a1)
	0x00000617, // auipc a2, 0
	0x00a62023, // sw    a0, 0(a2)
};

static const ut64 reloc_offsets[NUM_RELOCS] = {
	0x00, 0x04, // .L0 HI20, LO12_I
	0x08, 0x10, // .L1 HI20, LO12_I (with nop between)
	0x18, 0x14, // .L2 LO12_S placed before its HI20
};

static const ut32 reloc_syms[NUM_RELOCS] = {
	SYM_VAR,
	SYM_L0,
	SYM_VAR,
	SYM_L1,
	SYM_L2,
	SYM_VAR,
};

static const ut32 reloc_types[NUM_RELOCS] = {
	R_RISCV_PCREL_HI20,
	R_RISCV_PCREL_LO12_I,
	R_RISCV_PCREL_HI20,
	R_RISCV_PCREL_LO12_I,
	R_RISCV_PCREL_LO12_S,
	R_RISCV_PCREL_HI20,
};

static ut32 decode_i_imm(ut32 insn) {
	return (insn >> 20) & 0xfff;
}

static ut32 decode_s_imm(ut32 insn) {
	return (((insn >> 25) & 0x7f) << 5) | ((insn >> 7) & 0x1f);
}

static void write_text_and_data(ut8 *buf, ut32 text_off, ut32 data_off) {
	for (size_t i = 0; i < TEXT_SIZE / 4; i++) {
		rz_write_le32(buf + text_off + i * 4, test_text_insns[i]);
	}
	rz_write_le32(buf + data_off + VAR_OFFSET, 1);
}

static void write_elf32_shdr(ut8 *buf, ut32 type, ut32 flags, ut32 offset, ut32 size, ut32 link, ut32 info, ut32 entsize) {
	rz_write_le32(buf + 4, type);
	rz_write_le32(buf + 8, flags);
	rz_write_le32(buf + 16, offset);
	rz_write_le32(buf + 20, size);
	rz_write_le32(buf + 24, link);
	rz_write_le32(buf + 28, info);
	rz_write_le32(buf + 36, entsize);
}

static void write_elf64_shdr(ut8 *buf, ut32 type, ut64 flags, ut64 offset, ut64 size, ut32 link, ut32 info, ut64 entsize) {
	rz_write_le32(buf + 4, type);
	rz_write_le64(buf + 8, flags);
	rz_write_le64(buf + 24, offset);
	rz_write_le64(buf + 32, size);
	rz_write_le32(buf + 40, link);
	rz_write_le32(buf + 44, info);
	rz_write_le64(buf + 56, entsize);
}

static void write_elf32_sym(ut8 *buf, ut32 value, ut16 shndx) {
	rz_write_le32(buf + 4, value);
	rz_write_le16(buf + 14, shndx);
}

static void write_elf64_sym(ut8 *buf, ut16 shndx, ut64 value) {
	rz_write_le16(buf + 6, shndx);
	rz_write_le64(buf + 8, value);
}

static RzBuffer *build_riscv_elf32(ut32 *out_text_off) {
	const ut32 text_off = ELF32_EHDR_SIZE;
	const ut32 data_off = text_off + TEXT_SIZE;
	const ut32 strtab_off = data_off + DATA_SIZE;
	const ut32 strtab_size = 4;
	const ut32 symtab_off = strtab_off + strtab_size;
	const ut32 symtab_size = NUM_SYMS * ELF32_SYM_SIZE;
	const ut32 rela_off = symtab_off + symtab_size;
	const ut32 rela_size = NUM_RELOCS * ELF32_RELA_SIZE;
	const ut32 shoff = rela_off + rela_size;
	const ut32 total = shoff + NUM_SECS * ELF32_SHDR_SIZE;

	ut8 *raw = calloc(1, total);
	if (!raw) {
		return NULL;
	}
	raw[0] = 0x7f;
	raw[1] = 'E';
	raw[2] = 'L';
	raw[3] = 'F';
	raw[4] = ELF_CLASS32;
	raw[5] = ELF_DATA2LSB;
	raw[6] = ELF_EV_CURRENT;
	rz_write_le16(raw + 16, ELF_ET_REL);
	rz_write_le16(raw + 18, ELF_EM_RISCV);
	rz_write_le32(raw + 20, ELF_EV_CURRENT);
	rz_write_le32(raw + 32, shoff);
	rz_write_le16(raw + 40, ELF32_EHDR_SIZE);
	rz_write_le16(raw + 46, ELF32_SHDR_SIZE);
	rz_write_le16(raw + 48, NUM_SECS);
	rz_write_le16(raw + 50, SEC_STRTAB);

	write_text_and_data(raw, text_off, data_off);

	write_elf32_sym(raw + symtab_off + SYM_L0 * ELF32_SYM_SIZE, 0x00, SEC_TEXT);
	write_elf32_sym(raw + symtab_off + SYM_L1 * ELF32_SYM_SIZE, 0x08, SEC_TEXT);
	write_elf32_sym(raw + symtab_off + SYM_L2 * ELF32_SYM_SIZE, 0x14, SEC_TEXT);
	write_elf32_sym(raw + symtab_off + SYM_VAR * ELF32_SYM_SIZE, VAR_OFFSET, SEC_DATA);

	for (size_t i = 0; i < NUM_RELOCS; i++) {
		ut8 *r = raw + rela_off + i * ELF32_RELA_SIZE;
		rz_write_le32(r + 0, (ut32)reloc_offsets[i]);
		rz_write_le32(r + 4, (reloc_syms[i] << 8) | reloc_types[i]);
		rz_write_le32(r + 8, 0);
	}

	write_elf32_shdr(raw + shoff + SEC_STRTAB * ELF32_SHDR_SIZE, ELF_SHT_STRTAB, 0, strtab_off, strtab_size, 0, 0, 0);
	write_elf32_shdr(raw + shoff + SEC_TEXT * ELF32_SHDR_SIZE, ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_EXECINSTR, text_off, TEXT_SIZE, 0, 0, 0);
	write_elf32_shdr(raw + shoff + SEC_DATA * ELF32_SHDR_SIZE, ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_WRITE, data_off, DATA_SIZE, 0, 0, 0);
	write_elf32_shdr(raw + shoff + SEC_SYMTAB * ELF32_SHDR_SIZE, ELF_SHT_SYMTAB, 0, symtab_off, symtab_size, SEC_STRTAB, NUM_SYMS, ELF32_SYM_SIZE);
	write_elf32_shdr(raw + shoff + SEC_RELA * ELF32_SHDR_SIZE, ELF_SHT_RELA, ELF_SHF_INFO_LINK, rela_off, rela_size, SEC_SYMTAB, SEC_TEXT, ELF32_RELA_SIZE);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, total);
	free(raw);
	*out_text_off = text_off;
	return buf;
}

static RzBuffer *build_riscv_elf64(ut32 *out_text_off) {
	const ut32 text_off = ELF64_EHDR_SIZE;
	const ut32 data_off = text_off + TEXT_SIZE;
	const ut32 strtab_off = data_off + DATA_SIZE;
	const ut32 strtab_size = 4;
	const ut32 symtab_off = strtab_off + strtab_size;
	const ut32 symtab_size = NUM_SYMS * ELF64_SYM_SIZE;
	const ut32 rela_off = symtab_off + symtab_size;
	const ut32 rela_size = NUM_RELOCS * ELF64_RELA_SIZE;
	const ut32 shoff = rela_off + rela_size;
	const ut32 total = shoff + NUM_SECS * ELF64_SHDR_SIZE;

	ut8 *raw = calloc(1, total);
	if (!raw) {
		return NULL;
	}
	raw[0] = 0x7f;
	raw[1] = 'E';
	raw[2] = 'L';
	raw[3] = 'F';
	raw[4] = ELF_CLASS64;
	raw[5] = ELF_DATA2LSB;
	raw[6] = ELF_EV_CURRENT;
	rz_write_le16(raw + 16, ELF_ET_REL);
	rz_write_le16(raw + 18, ELF_EM_RISCV);
	rz_write_le32(raw + 20, ELF_EV_CURRENT);
	rz_write_le64(raw + 40, shoff);
	rz_write_le16(raw + 52, ELF64_EHDR_SIZE);
	rz_write_le16(raw + 58, ELF64_SHDR_SIZE);
	rz_write_le16(raw + 60, NUM_SECS);
	rz_write_le16(raw + 62, SEC_STRTAB);

	write_text_and_data(raw, text_off, data_off);

	write_elf64_sym(raw + symtab_off + SYM_L0 * ELF64_SYM_SIZE, SEC_TEXT, 0x00);
	write_elf64_sym(raw + symtab_off + SYM_L1 * ELF64_SYM_SIZE, SEC_TEXT, 0x08);
	write_elf64_sym(raw + symtab_off + SYM_L2 * ELF64_SYM_SIZE, SEC_TEXT, 0x14);
	write_elf64_sym(raw + symtab_off + SYM_VAR * ELF64_SYM_SIZE, SEC_DATA, VAR_OFFSET);

	for (size_t i = 0; i < NUM_RELOCS; i++) {
		ut8 *r = raw + rela_off + i * ELF64_RELA_SIZE;
		rz_write_le64(r + 0, reloc_offsets[i]);
		rz_write_le64(r + 8, ((ut64)reloc_syms[i] << 32) | reloc_types[i]);
		rz_write_le64(r + 16, 0);
	}

	write_elf64_shdr(raw + shoff + SEC_STRTAB * ELF64_SHDR_SIZE, ELF_SHT_STRTAB, 0, strtab_off, strtab_size, 0, 0, 0);
	write_elf64_shdr(raw + shoff + SEC_TEXT * ELF64_SHDR_SIZE, ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_EXECINSTR, text_off, TEXT_SIZE, 0, 0, 0);
	write_elf64_shdr(raw + shoff + SEC_DATA * ELF64_SHDR_SIZE, ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_WRITE, data_off, DATA_SIZE, 0, 0, 0);
	write_elf64_shdr(raw + shoff + SEC_SYMTAB * ELF64_SHDR_SIZE, ELF_SHT_SYMTAB, 0, symtab_off, symtab_size, SEC_STRTAB, NUM_SYMS, ELF64_SYM_SIZE);
	write_elf64_shdr(raw + shoff + SEC_RELA * ELF64_SHDR_SIZE, ELF_SHT_RELA, ELF_SHF_INFO_LINK, rela_off, rela_size, SEC_SYMTAB, SEC_TEXT, ELF64_RELA_SIZE);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, total);
	free(raw);
	*out_text_off = text_off;
	return buf;
}

static bool check_pcrel_lo12_patched(RzBuffer *buf, ut32 text_off, const char *plugin_name) {
	mu_assert_notnull(buf, "elf buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.pluginname = plugin_name;
	opt.filename = plugin_name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open elf");
	mu_assert_notnull(bf->o, "elf object");
	rz_bin_object_patch_relocs(bf, bf->o);

	RzBinVirtualFile *patched = rz_bin_object_get_virtual_file(bf->o, "patched");
	mu_assert_notnull(patched, "patched vfile");
	mu_assert_notnull(patched->buf, "patched buf");

	ut32 addi_insn = 0, lw_insn = 0, sw_insn = 0;
	mu_assert_true(rz_buf_read_le32_at(patched->buf, text_off + 0x04, &addi_insn), "read addi");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, text_off + 0x10, &lw_insn), "read lw");
	mu_assert_true(rz_buf_read_le32_at(patched->buf, text_off + 0x18, &sw_insn), "read sw");

	mu_assert_eq(decode_i_imm(addi_insn), 0x2c, "L0 addi PCREL_LO12_I");
	mu_assert_eq(decode_i_imm(lw_insn), 0x24, "L1 lw PCREL_LO12_I");
	mu_assert_eq(decode_s_imm(sw_insn), 0x18, "L2 sw PCREL_LO12_S (before HI20)");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_riscv32_pcrel_lo12(void) {
	ut32 text_off = 0;
	RzBuffer *buf = build_riscv_elf32(&text_off);
	return check_pcrel_lo12_patched(buf, text_off, "elf");
}

static bool test_riscv64_pcrel_lo12(void) {
	ut32 text_off = 0;
	RzBuffer *buf = build_riscv_elf64(&text_off);
	return check_pcrel_lo12_patched(buf, text_off, "elf64");
}

static bool all_tests(void) {
	mu_run_test(test_riscv32_pcrel_lo12);
	mu_run_test(test_riscv64_pcrel_lo12);
	return tests_passed != tests_run;
}

mu_main(all_tests)
