// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "elf.h"

#define ROUND_UP_4(x) ((x) + (4 - 1)) / 4 * 4

#define FP_LAYOUT 0x80

#define X86          0
#define X86_64       1
#define ARM          2
#define AARCH64      3
#define SPARC        4
#define SPARC_V8PLUS 5
#define SPARC_V9     6
#define ARM_FP       (FP_LAYOUT | ARM)
#define AARCH64_FP   (FP_LAYOUT | AARCH64)
#define SPARC32_FP   (FP_LAYOUT | SPARC)
#define SPARC32P_FP  (FP_LAYOUT | SPARC_V8PLUS)
#define SPARC64_FP   (FP_LAYOUT | SPARC_V9)
// OpenBSD regs have their own note types in coredumps.
// They are only for registers and store no other information.
#define OPENBSD_SPARC_V9    7
#define OPENBSD_SPARC_V9_FP (FP_LAYOUT | OPENBSD_SPARC_V9)
// MIPS related constants.
// The size of the pr status depends on the ABI
#define MIPS_32     8
#define MIPS_64     9
#define MIPS_FP32   (FP_LAYOUT | MIPS_32)
#define MIPS_FP64   (FP_LAYOUT | MIPS_64)
#define ALPHA       10
#define HPPA32      11
#define HPPA64      12
#define RISCV_32    13
#define RISCV_64    14
#define RISCV_32_FP (FP_LAYOUT | RISCV_32)
#define RISCV_64_FP (FP_LAYOUT | RISCV_64)
#define PPC64       15
#define M68K        16
#define M68K_FP     (FP_LAYOUT | M68K)
#define S390X       17
#define LOONGARCH32 18
#define LOONGARCH64 19
#define ARM_VFP     (FP_LAYOUT | 20)
// Floating point register layout.
#define ARCH_LEN (FP_LAYOUT | 0x1f)

// See elf.c::elfcore_grok_solaris_note_impl() of binutil's bfd
// https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=bfd/elf.c;h=6ef603010918f14eda69f0d0dc1637b4d51e8157;hb=HEAD#l11777
// OR
// linux/arch/sparc/include/asm/elf_64.h or elf_32.h
// Shared by OpenBSD and Linux
// Layout is:
// G0 --> G7
// O0 --> O7
// L0 --> L7
// I0 --> I7
// PSR, PC, nPC, Y, WIM, TBR
#define SPARC32_REGS_SIZE (4 * 38)
// Layout is:
// G0 --> G7
// O0 --> O7
// L0 --> L7
// I0 --> I7
// TSTATE, TPC, TNPC, Y
#define SPARC64_REGS_SIZE            (8 * 36)
#define SPARC32_PR_STATUS_REG_OFFSET 0x48
#define SPARC64_PR_STATUS_REG_OFFSET 0x70
// OpenBSD has an extra note type for the registers and
// hence an extra buffer (not shared with PRSTATUS)
#define SPARC64_OPENBSD_REG_OFFSET 0x0

// linux/arch/alpha/kernel/process.c: dump_elf_thread() dest[0..30]=r0..r30, dest[31]=pc, dest[32]=unique; ELF_NGREG=33; sp=r30 at byte 240
#define ALPHA_REGS_SIZE               (33 * 8)
#define ALPHA_PR_STATUS_REG_OFFSET    0x70
#define ALPHA_PR_STATUS_REG_OFFSET_SP 240

// linux/arch/parisc/include/uapi/asm/ptrace.h: user_regs_struct (80 unsigned longs * 4 = 320 bytes)
// arch/parisc/include/asm/ptrace.h: sp = gr[30]
#define HPPA32_REGS_SIZE               320
#define HPPA32_PR_STATUS_REG_OFFSET    0x48
#define HPPA32_PR_STATUS_REG_OFFSET_SP 120

// linux/arch/parisc/include/uapi/asm/ptrace.h: user_regs_struct (80 unsigned longs * 8 = 640 bytes)
#define HPPA64_REGS_SIZE               640
#define HPPA64_PR_STATUS_REG_OFFSET    0x70
#define HPPA64_PR_STATUS_REG_OFFSET_SP 240

// linux/arch/powerpc/include/uapi/asm/ptrace.h: pt_regs 48*8 = 384;
// linux/arch/powerpc/include/asm/ptrace.h: sp = r1 at byte 8
#define PPC64_REGS_SIZE               384
#define PPC64_PR_STATUS_REG_OFFSET    0x70
#define PPC64_PR_STATUS_REG_OFFSET_SP 8

// linux/arch/riscv/include/uapi/asm/ptrace.h: user_regs_struct { pc, ra, sp, ... } 32*4 = 128 bytes; sp at byte 8
#define RISCV32_REGS_SIZE               128
#define RISCV32_PR_STATUS_REG_OFFSET    0x48
#define RISCV32_PR_STATUS_REG_OFFSET_SP 8

// linux/arch/riscv/include/uapi/asm/ptrace.h: user_regs_struct { pc, ra, sp, ... } 32*8 = 256 bytes; sp at byte 16
#define RISCV64_REGS_SIZE               256
#define RISCV64_PR_STATUS_REG_OFFSET    0x70
#define RISCV64_PR_STATUS_REG_OFFSET_SP 16

// linux/arch/s390/include/uapi/asm/ptrace.h: s390_regs { psw(16) + gprs[16](128) + acrs[16](64) + orig_gpr2(8) } = 216 bytes
// linux/arch/s390/include/asm/ptrace.h: sp = r15 at byte 136
#define S390X_REGS_SIZE               216
#define S390X_PR_STATUS_REG_OFFSET    0x70
#define S390X_PR_STATUS_REG_OFFSET_SP 136

// linux/arch/loongarch/include/uapi/asm/ptrace.h: user_pt_regs { regs[32](128) + orig_a0(4) + csr_era(4) + csr_badv(4) + reserved[10](40) } = 180 bytes; sp = regs[3] at byte 12
#define LOONGARCH32_REGS_SIZE               180
#define LOONGARCH32_PR_STATUS_REG_OFFSET    0x48
#define LOONGARCH32_PR_STATUS_REG_OFFSET_SP 12

// linux/arch/loongarch/include/uapi/asm/ptrace.h: user_pt_regs { regs[32](256) + orig_a0(8) + csr_era(8) + csr_badv(8) + reserved[10](80) } = 360 bytes; sp = regs[3] at byte 24
#define LOONGARCH64_REGS_SIZE               360
#define LOONGARCH64_PR_STATUS_REG_OFFSET    0x70
#define LOONGARCH64_PR_STATUS_REG_OFFSET_SP 24

// Linux/m68k NT_PRSTATUS uses elf_gregset_t[20] at byte 0x46. The order is
// d1-d7, a0-a6, d0, usp, orig_d0, sr, pc, format/vector.
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/m68k/include/asm/elf.h
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/m68k/include/asm/user.h
#define M68K_REGS_SIZE               (20 * 4)
#define M68K_PR_STATUS_REG_OFFSET    0x46
#define M68K_PR_STATUS_REG_OFFSET_SP (15 * 4)

// The ones for Linux coredumps.
// linux/arch/sparc/include/asm/elf_64.h or elf_32.h
//
// ```
// typedef struct {
// 	union {
// 		unsigned int	pr_regs[32]; // unsigned long in elf_32.h
// 		unsigned long	pr_dregs[16];
// 	} pr_fr;
// 	unsigned int __unused;
// 	unsigned int	pr_fsr; // unsigned long in elf_32.h
// 	unsigned char	pr_qcnt;
// 	unsigned char	pr_q_entrysize;
// 	unsigned char	pr_en;
// 	unsigned int	pr_q[64];
// } compat_elf_fpregset_t;
// ```
#define SPARC32_FPREGS_SIZE ((4 * 32) + 4 + 4 + 1 + 1 + 1) /* Ignore q regs. They are invalid for Sparc32. */
// linux/arch/sparc/include/asm/elf_64.h: elf_fpregset_t { pr_regs[32], pr_fsr, pr_gsr, pr_fprs } (35 * 8 = 280 bytes)
#define SPARC64_FPREGS_SIZE ((8 * 32) + 8 + 8 + 8)
// See:
// https://github.com/torvalds/linux/blob/b320789d6883cc00ac78ce83bccbfe7ed58afcf0/fs/binfmt_elf_fdpic.c#L1378
#define SPARC32_FPREG_OFFSET 0x0
#define SPARC64_FPREG_OFFSET 0x0

// linux/arch/arm/include/asm/user.h: user_fp (116 bytes) and user_vfp { fpregs[32], fpscr } (260 bytes)
#define ARM_FPREGS_SIZE    116
#define ARM_FPREG_OFFSET   0x0
#define ARM_VFP_REGS_SIZE  ((8 * 32) + 4)
#define ARM_VFP_REG_OFFSET 0x0

// linux/arch/arm64/include/uapi/asm/ptrace.h: user_fpsimd_state { vregs[32], fpsr, fpcr, __reserved[2] } (528 bytes)
#define AARCH64_FPREGS_SIZE  ((16 * 32) + 4 + 4 + 8)
#define AARCH64_FPREG_OFFSET 0x0

// From openbsd/sys/arch/sparc64/include/reg.h
//
// These are 64 + 2 + 1 = 67 4byte words.
//
// ```
// struct fpreg {
// 	u_int	fr_regs[64];		/* our view is 64 32-bit registers */
// 	int64_t	fr_fsr;			/* %fsr */
// 	int	fr_gsr;			/* graphics state reg */
// };
// ```
#define SPARC64_OPENBSD_FPREGS_SIZE  ((4 * 64) + 8 + 4)
#define SPARC64_OPENBSD_FPREG_OFFSET 0x0

// Linux x86/x86_64 NT_FPREGSET layouts.
// For both, the FP state begins at the start of the note description.
#define X86_FPREGS_SIZE     108
#define X86_64_FPREGS_SIZE  512
#define X86_FPREG_OFFSET    0x0
#define X86_64_FPREG_OFFSET 0x0

// linux/arch/m68k/include/asm/user.h: user_m68kfp_struct has 8 96-bit
// fpregs plus fpcr/fpsr/fpiar.
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/m68k/include/asm/user.h
#define M68K_FPREGS_SIZE  ((8 * 3 * 4) + (3 * 4))
#define M68K_FPREG_OFFSET 0x0

// o6 is the stack pointer. So g0-g7,o0-5 come before it.
// Same for OpenBSD and Linux.
#define SPARC32_PR_STATUS_REG_OFFSET_SP (4 * 14)
#define SPARC64_PR_STATUS_REG_OFFSET_SP (8 * 14)

// MIPS number of registers.
#define MIPS_N_GPR_REGS          45
#define MIPS_N_FP_REGS           33
#define MIPS32_REGS_SIZE         (4 * MIPS_N_GPR_REGS) // int32
#define MIPS64_REGS_SIZE         (8 * MIPS_N_GPR_REGS) // int64
#define MIPS_FP32_REGS_SIZE      (4 * MIPS_N_FP_REGS) // float32
#define MIPS_FP64_REGS_SIZE      (8 * MIPS_N_FP_REGS) // float64
#define MIPS_GPR32_STATUS_OFFSET (96)
#define MIPS_GPR64_STATUS_OFFSET (112)

// RISCV number of registers.
#define RISCV_32_REGS_SIZE     (4 * 32)
#define RISCV_64_REGS_SIZE     (8 * 32)
#define RISCV_32_REG_OFFSET    (72)
#define RISCV_64_REG_OFFSET    (112)
#define RISCV_FP32_REGS_SIZE   (4 * 32) // F
#define RISCV_FP64_REGS_SIZE   (8 * 32) // D
#define RISCV_32_REG_OFFSET_SP (8)
#define RISCV_64_REG_OFFSET_SP (16)

static RzBinElfPrStatusLayout prstatus_layouts[ARCH_LEN] = {
	[X86] = { 160, 0x48, 32, 0x3c },
	[X86_64] = { 216, 0x70, 64, 0x98 },
	[ARM] = { 72, 0x48, 32, 0x34 },
	[AARCH64] = { 272, 0x70, 64, 0xf8 },

	[SPARC] = { SPARC32_REGS_SIZE, SPARC32_PR_STATUS_REG_OFFSET, 32, SPARC32_PR_STATUS_REG_OFFSET_SP },
	[SPARC_V8PLUS] = { SPARC32_REGS_SIZE, SPARC32_PR_STATUS_REG_OFFSET, 32, SPARC32_PR_STATUS_REG_OFFSET_SP },
	[SPARC_V9] = { SPARC64_REGS_SIZE, SPARC64_PR_STATUS_REG_OFFSET, 64, SPARC64_PR_STATUS_REG_OFFSET_SP },
	[OPENBSD_SPARC_V9] = { SPARC64_REGS_SIZE, SPARC64_OPENBSD_REG_OFFSET, 64, SPARC64_PR_STATUS_REG_OFFSET_SP },

	[MIPS_32] = { MIPS32_REGS_SIZE, MIPS_GPR32_STATUS_OFFSET, 0, 0 },
	[MIPS_64] = { MIPS64_REGS_SIZE, MIPS_GPR64_STATUS_OFFSET, 0, 0 },

	[ALPHA] = { ALPHA_REGS_SIZE, ALPHA_PR_STATUS_REG_OFFSET, 64, ALPHA_PR_STATUS_REG_OFFSET_SP },

	[HPPA32] = { HPPA32_REGS_SIZE, HPPA32_PR_STATUS_REG_OFFSET, 32, HPPA32_PR_STATUS_REG_OFFSET_SP },
	[HPPA64] = { HPPA64_REGS_SIZE, HPPA64_PR_STATUS_REG_OFFSET, 64, HPPA64_PR_STATUS_REG_OFFSET_SP },

	[PPC64] = { PPC64_REGS_SIZE, PPC64_PR_STATUS_REG_OFFSET, 64, PPC64_PR_STATUS_REG_OFFSET_SP },

	[M68K] = { M68K_REGS_SIZE, M68K_PR_STATUS_REG_OFFSET, 32, M68K_PR_STATUS_REG_OFFSET_SP },

	[S390X] = { S390X_REGS_SIZE, S390X_PR_STATUS_REG_OFFSET, 64, S390X_PR_STATUS_REG_OFFSET_SP },
	[LOONGARCH32] = { LOONGARCH32_REGS_SIZE, LOONGARCH32_PR_STATUS_REG_OFFSET, 32, LOONGARCH32_PR_STATUS_REG_OFFSET_SP },
	[LOONGARCH64] = { LOONGARCH64_REGS_SIZE, LOONGARCH64_PR_STATUS_REG_OFFSET, 64, LOONGARCH64_PR_STATUS_REG_OFFSET_SP },

	[ARM_FP] = { ARM_FPREGS_SIZE, ARM_FPREG_OFFSET, 0, 0 },
	[ARM_VFP] = { ARM_VFP_REGS_SIZE, ARM_VFP_REG_OFFSET, 0, 0 },
	[AARCH64_FP] = { AARCH64_FPREGS_SIZE, AARCH64_FPREG_OFFSET, 0, 0 },

	[SPARC32_FP] = { SPARC32_FPREGS_SIZE, SPARC32_FPREG_OFFSET, 0, 0 },
	[SPARC32P_FP] = { SPARC32_FPREGS_SIZE, SPARC32_FPREG_OFFSET, 0, 0 },
	[SPARC64_FP] = { SPARC64_FPREGS_SIZE, SPARC64_FPREG_OFFSET, 0, 0 },

	[OPENBSD_SPARC_V9_FP] = { SPARC64_OPENBSD_FPREGS_SIZE, SPARC64_OPENBSD_FPREG_OFFSET, 0, 0 },

	[MIPS_FP32] = { MIPS_FP32_REGS_SIZE, 4, 0, 0 },
	[MIPS_FP64] = { MIPS_FP64_REGS_SIZE, 8, 0, 0 },

	[RISCV_32] = { RISCV_32_REGS_SIZE, RISCV_32_REG_OFFSET, 32, RISCV_32_REG_OFFSET_SP },
	[RISCV_64] = { RISCV_64_REGS_SIZE, RISCV_64_REG_OFFSET, 64, RISCV_64_REG_OFFSET_SP },

	[X86 | FP_LAYOUT] = { X86_FPREGS_SIZE, X86_FPREG_OFFSET, 0, 0 },
	[X86_64 |
		FP_LAYOUT] = { X86_64_FPREGS_SIZE, X86_64_FPREG_OFFSET, 0, 0 },
	[M68K_FP] = { M68K_FPREGS_SIZE, M68K_FPREG_OFFSET, 0, 0 },
};

static bool parse_register_note(ELFOBJ *bin, RzVector /*<RzBinElfNote>*/ *notes, Elf_(Nhdr) * note_segment_header, ut64 offset, size_t n_type) {
	RzBinElfPrStatusLayout *layout = NULL;
	if (n_type == NT_PRSTATUS) {
		layout = Elf_(rz_bin_elf_get_prstatus_layout)(bin);
		if (!layout) {
			RZ_LOG_WARN("Fetching registers from core file not supported for this architecture.\n");
			return false;
		}
	} else {
		layout = Elf_(rz_bin_elf_get_regset_layout)(bin, n_type);
		if (!layout) {
			RZ_LOG_WARN("Fetching FP registers from core file not supported for this architecture.\n");
			return false;
		}
	}

	bool is_gpr_note = (n_type == NT_PRSTATUS || n_type == NT_OPENBSD_REGS);
	if (note_segment_header->n_descsz <= layout->regdelta) {
		return true;
	}
	if (!is_gpr_note && layout->regdelta + layout->regsize > note_segment_header->n_descsz) {
		return true;
	}

	RzBinElfNote *note = rz_vector_push(notes, NULL);
	if (!note) {
		return false;
	}

	note->type = n_type;

	note->prstatus.regstate_size = layout->regsize;
	note->prstatus.regstate = RZ_NEWS0(ut8, layout->regsize);
	if (!note->prstatus.regstate) {
		return false;
	}

	size_t avail = note_segment_header->n_descsz - layout->regdelta;
	size_t read_size = RZ_MIN(layout->regsize, avail);
	if (rz_buf_read_at(bin->b, offset + layout->regdelta, note->prstatus.regstate, read_size) != (st64)read_size) {
		RZ_LOG_WARN("Failed to read register state from CORE file\n");
		return false;
	}

	return true;
}

static bool get_note_file_aux(ELFOBJ *bin, RzBinElfNoteFile *file, ut64 *offset) {
	return Elf_(rz_bin_elf_read_addr)(bin, offset, &file->start_vaddr) &&
		Elf_(rz_bin_elf_read_addr)(bin, offset, &file->end_vaddr) &&
		Elf_(rz_bin_elf_read_off)(bin, offset, &file->file_off);
}

static bool get_note_file(ELFOBJ *bin, RzBinElfNoteFile *file, ut64 *offset) {
	ut64 tmp = *offset;
	if (!get_note_file_aux(bin, file, offset)) {
		RZ_LOG_WARN("Failed to read NT_FILE at 0x%" PFMT64x ".\n", tmp);
	}

	return true;
}

static bool set_note_file(ELFOBJ *bin, RzBinElfNoteFile *file, ut64 *offset, char *name) {
	if (!get_note_file(bin, file, offset)) {
		return false;
	}

	file->file = name;
	return true;
}

static bool parse_note_file(ELFOBJ *bin, RzVector /*<RzBinElfNote>*/ *notes, Elf_(Nhdr) * note_segment_header, ut64 offset) {
	Elf_(Addr) n_maps;
	if (!Elf_(rz_bin_elf_read_addr)(bin, &offset, &n_maps)) {
		return false;
	}

	offset += sizeof(Elf_(Addr)); // skip page size always 1

	Elf_(Addr) strings_offset; // offset after the addr-array
	if (!Elf_(rz_bin_elf_mul_addr)(&strings_offset, n_maps, sizeof(Elf_(Addr)) * 3)) {
		return false;
	}

	ut64 entry_offset = offset;
	for (Elf_(Addr) i = 0; i < n_maps; i++) {
		if (strings_offset >= note_segment_header->n_descsz) {
			return false;
		}

		char *name = rz_buf_get_nstring(bin->b, offset + strings_offset, note_segment_header->n_descsz, false);
		if (!name) {
			return false;
		}

		RzBinElfNote *note = rz_vector_push(notes, NULL);
		if (!note) {
			free(name);
			return false;
		}

		note->type = NT_FILE;

		if (!set_note_file(bin, &note->file, &entry_offset, name)) {
			return false;
		}

		strings_offset += strlen(name) + 1;
	}

	return true;
}

/**
 * \brief Psrse note and return true if the parsing should continue. False if there was an error.
 */
static bool set_note(ELFOBJ *bin, RzVector /*<RzBinElfNote>*/ *notes, Elf_(Nhdr) * note_segment_header, ut64 offset) {
	switch (note_segment_header->n_type) {
	default:
		RZ_LOG_INFO("n_type %u not handled.\n", note_segment_header->n_type);
		break;
	case NT_PRSTATUS:
	case NT_FPREGSET:
	case NT_ARM_VFP:
	case NT_OPENBSD_REGS:
	case NT_OPENBSD_FPREGS:
	case NT_OPENBSD_XFPREGS:
		if (!parse_register_note(bin, notes, note_segment_header, offset, note_segment_header->n_type)) {
			RZ_LOG_INFO("Failed to parse n_type %u.\n", note_segment_header->n_type);
			// The parsing should continue if FP registers are not parsed for the current architecture.
			return Elf_(rz_bin_elf_get_regset_layout)(bin, note_segment_header->n_type) == NULL;
		}
		break;
	case NT_FILE:
		if (!parse_note_file(bin, notes, note_segment_header, offset)) {
			RZ_LOG_WARN("Failed to parse NT_FILE.\n");
			return false;
		}
		break;
	}

	return true;
}

static bool read_note_segment_header(ELFOBJ *bin, ut64 *offset, Elf_(Nhdr) * note_segment_header) {
	if (!Elf_(rz_bin_elf_read_word)(bin, offset, &note_segment_header->n_namesz)) {
		return false;
	}

	if (!Elf_(rz_bin_elf_read_word)(bin, offset, &note_segment_header->n_descsz)) {
		return false;
	}

	if (!Elf_(rz_bin_elf_read_word)(bin, offset, &note_segment_header->n_type)) {
		return false;
	}

	return true;
}

static bool set_note_segment(ELFOBJ *bin, RzVector /*<RzBinElfNote>*/ *notes, RzBinElfSegment *segment) {
	ut64 offset = segment->data.p_offset;

	while (offset < segment->data.p_offset + segment->data.p_filesz) {
		Elf_(Nhdr) note_segment_header;

		if (!read_note_segment_header(bin, &offset, &note_segment_header)) {
			return false;
		}

		offset += ROUND_UP_4(note_segment_header.n_namesz); // skip name

		if (!set_note(bin, notes, &note_segment_header, offset)) {
			return false;
		}

		offset += ROUND_UP_4(note_segment_header.n_descsz); // skip note description
	}

	return true;
}

static void note_prstatus_free(RzBinElfNotePrStatus *ptr) {
	free(ptr->regstate);
}

static void note_file_free(RzBinElfNoteFile *ptr) {
	free(ptr->file);
}

static void note_free(void *e, RZ_UNUSED void *user) {
	RzBinElfNote *ptr = e;

	switch (ptr->type) {
	case NT_FILE:
		note_file_free(&ptr->file);
		break;
	case NT_PRSTATUS:
	case NT_FPREGSET:
	case NT_ARM_VFP:
	case NT_OPENBSD_REGS:
	case NT_OPENBSD_FPREGS:
	case NT_OPENBSD_XFPREGS:
		note_prstatus_free(&ptr->prstatus);
		break;
	}
}

static void note_segment_free(void *e, RZ_UNUSED void *user) {
	RzVector *ptr = e;
	rz_vector_fini(ptr);
}

static const size_t elf_get_prstatus_layout_mips(const ELFOBJ *bin, bool is_fp) {
	size_t fp = is_fp ? FP_LAYOUT : 0;
	if (bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64) {
		return fp | MIPS_64;
	}
	return fp | MIPS_32;
}

RZ_BORROW RzBinElfPrStatusLayout *Elf_(rz_bin_elf_get_prstatus_layout)(RZ_NONNULL ELFOBJ *bin) {
	rz_return_val_if_fail(bin, NULL);

	switch (bin->ehdr.e_machine) {
	case EM_AARCH64:
		return prstatus_layouts + AARCH64;
	case EM_ARM:
		return prstatus_layouts + ARM;
	case EM_386:
		return prstatus_layouts + X86;
	case EM_X86_64:
		return prstatus_layouts + X86_64;
	case EM_SPARC:
		return prstatus_layouts + SPARC;
	case EM_SPARC32PLUS:
		return prstatus_layouts + SPARC_V8PLUS;
	case EM_SPARCV9:
		return prstatus_layouts + SPARC_V9;
	case EM_RISCV:
		return prstatus_layouts + ((bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64) ? RISCV_64 : RISCV_32);
	case EM_MIPS:
		/* fall-thru */
	case EM_MIPS_RS3_LE:
		/* fall-thru */
	case EM_MIPS_X:
		return prstatus_layouts + elf_get_prstatus_layout_mips(bin, false);
	case EM_ALPHA:
		return prstatus_layouts + ALPHA;
	case EM_PARISC:
		if (bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64) {
			return prstatus_layouts + HPPA64;
		}
		if (bin->ehdr.e_ident[EI_CLASS] == ELFCLASS32) {
			return prstatus_layouts + HPPA32;
		}
		return NULL;
	case EM_PPC64:
		return prstatus_layouts + PPC64;
	case EM_68K:
		if (bin->ehdr.e_ident[EI_CLASS] == ELFCLASS32) {
			return prstatus_layouts + M68K;
		}
		return NULL;
	case EM_S390:
		if (bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64) {
			return prstatus_layouts + S390X;
		}
		return NULL;
	case EM_LOONGARCH:
		if (bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64) {
			return prstatus_layouts + LOONGARCH64;
		}
		if (bin->ehdr.e_ident[EI_CLASS] == ELFCLASS32) {
			return prstatus_layouts + LOONGARCH32;
		}
		return NULL;
	}

	return NULL;
}

/**
 * \brief Returns the register layout for an ELF note type storing register values.
 * Commonly this is PR_STATUS. But on some OS (OpenBSD) there is a specific
 * note type just for register values.
 * For these ones the layout is returned.
 * For PRSTATUS use Elf_(rz_bin_elf_get_prstatus_layout)().
 *
 * \param bin The ELF object.
 * \param The note type.
 *
 * \return The register layout or NULL in case of failure.
 */
RZ_BORROW RzBinElfPrStatusLayout *Elf_(rz_bin_elf_get_regset_layout)(RZ_NONNULL ELFOBJ *bin, Elf_(Word) n_type) {
	rz_return_val_if_fail(bin, NULL);

	size_t off = 0;
	switch (bin->ehdr.e_machine) {
	default:
		return NULL;
	case EM_ARM:
		if (n_type == NT_FPREGSET) {
			off = ARM_FP;
		} else if (n_type == NT_ARM_VFP) {
			off = ARM_VFP;
		} else {
			return NULL;
		}
		break;
	case EM_AARCH64:
		if (n_type == NT_FPREGSET) {
			off = AARCH64_FP;
		} else {
			return NULL;
		}
		break;
	case EM_386:
		if (n_type == NT_FPREGSET) {
			off = FP_LAYOUT | X86;
		} else {
			rz_warn_if_reached();
			return NULL;
		}
		break;
	case EM_X86_64:
		if (n_type == NT_FPREGSET) {
			off = FP_LAYOUT | X86_64;
		} else {
			rz_warn_if_reached();
			return NULL;
		}
		break;
	case EM_68K:
		if (n_type == NT_FPREGSET && bin->ehdr.e_ident[EI_CLASS] == ELFCLASS32) {
			off = M68K_FP;
		} else {
			rz_warn_if_reached();
			return NULL;
		}
		break;
	case EM_MIPS:
		/* fall-thru */
	case EM_MIPS_RS3_LE:
		/* fall-thru */
	case EM_MIPS_X:
		if (n_type == NT_FPREGSET) {
			off = elf_get_prstatus_layout_mips(bin, true);
		} else {
			rz_warn_if_reached();
			return NULL;
		}
		break;
	case EM_SPARC:
		if (n_type == NT_FPREGSET) {
			off = FP_LAYOUT | SPARC;
		} else {
			rz_warn_if_reached();
			return NULL;
		}
		break;
	case EM_SPARC32PLUS:
		if (n_type == NT_FPREGSET) {
			off = FP_LAYOUT | SPARC_V8PLUS;
		} else {
			rz_warn_if_reached();
			return NULL;
		}
		break;
	case EM_SPARCV9:
		if (n_type == NT_FPREGSET) {
			off = FP_LAYOUT | SPARC_V9;
		} else if (n_type == NT_OPENBSD_REGS) {
			off = OPENBSD_SPARC_V9;
		} else {
			off = FP_LAYOUT | OPENBSD_SPARC_V9;
		}
		break;
	}

	return prstatus_layouts + off;
}

RZ_OWN RzVector /*<RzVector<RzBinElfNote>>*/ *Elf_(rz_bin_elf_notes_new)(RZ_NONNULL ELFOBJ *bin) {
	rz_return_val_if_fail(bin, false);

	RzVector *result = rz_vector_new(sizeof(RzVector), note_segment_free, NULL);
	if (!result) {
		return NULL;
	}

	RzBinElfSegment *segment;
	rz_bin_elf_foreach_segments(bin, segment) {
		if (!segment->is_valid || segment->data.p_type != PT_NOTE) {
			continue;
		}

		RzVector *notes = rz_vector_push(result, NULL);
		if (!notes) {
			rz_vector_free(result);
			return NULL;
		}

		rz_vector_init(notes, sizeof(RzBinElfNote), note_free, NULL);

		if (!set_note_segment(bin, notes, segment)) {
			rz_vector_fini(notes);
			rz_vector_free(result);
			return NULL;
		}
	}

	if (!rz_vector_len(result)) {
		rz_vector_free(result);
		return NULL;
	}

	return result;
}

static bool push_elf_regval_u64(RzPVector /*<RzBinRegValue *>*/ *out, const char *name, ut32 bits, ut64 val) {
	RzBitVector *bv = rz_bv_new_from_ut64(bits, val);
	if (!bv) {
		return false;
	}
	RzBinRegValue *rv = rz_bin_reg_value_new(name, bv);
	if (!rv) {
		return false;
	}
	if (!rz_pvector_push(out, rv)) {
		rz_bin_reg_value_free(rv);
		return false;
	}
	return true;
}

static void extract_aarch64_fpregs(ELFOBJ *bin, const RzBinElfNotePrStatus *note, RzPVector /*<RzBinRegValue *>*/ *out) {
	if (note->regstate_size < AARCH64_FPREGS_SIZE) {
		return;
	}
	const ut8 *buf = note->regstate;
	char name[16];
	for (ut32 i = 0; i < 32; i++) {
		size_t lo_off = (size_t)i * 16 + (bin->big_endian ? 8 : 0);
		ut64 dval = rz_read_ble64(buf + lo_off, bin->big_endian);
		rz_strf(name, "d%u", i);
		push_elf_regval_u64(out, name, 64, dval);
		if (i == 31) {
			push_elf_regval_u64(out, "dsp", 64, dval);
		}
	}
	push_elf_regval_u64(out, "fpsr", 32, rz_read_ble32(buf + 512, bin->big_endian));
	push_elf_regval_u64(out, "fpcr", 32, rz_read_ble32(buf + 516, bin->big_endian));
}

static void extract_arm_vfp_regs(ELFOBJ *bin, const RzBinElfNotePrStatus *note, RzPVector /*<RzBinRegValue *>*/ *out) {
	if (note->regstate_size < ARM_VFP_REGS_SIZE) {
		return;
	}
	const ut8 *buf = note->regstate;
	char name[16];
	for (ut32 i = 0; i < 32; i++) {
		ut64 dval = rz_read_ble64(buf + (size_t)i * 8, bin->big_endian);
		rz_strf(name, "d%u", i);
		push_elf_regval_u64(out, name, 64, dval);
	}
	push_elf_regval_u64(out, "fpscr", 32, rz_read_ble32(buf + 256, bin->big_endian));
}

static void extract_sparc32_fpregs(ELFOBJ *bin, const RzBinElfNotePrStatus *note, RzPVector /*<RzBinRegValue *>*/ *out) {
	if (note->regstate_size < 136) {
		return;
	}
	const ut8 *buf = note->regstate;
	char name[16];
	for (ut32 i = 0; i < 32; i++) {
		ut32 fval = rz_read_ble32(buf + (size_t)i * 4, bin->big_endian);
		rz_strf(name, "f%u", i);
		push_elf_regval_u64(out, name, 32, fval);
	}
	push_elf_regval_u64(out, "fsr", 32, rz_read_ble32(buf + 132, bin->big_endian));
}

static void extract_sparc64_fpregs(ELFOBJ *bin, Elf_(Word) n_type, const RzBinElfNotePrStatus *note, RzPVector /*<RzBinRegValue *>*/ *out) {
	size_t min_sz = (n_type == NT_OPENBSD_FPREGS) ? SPARC64_OPENBSD_FPREGS_SIZE : SPARC64_FPREGS_SIZE;
	if (note->regstate_size < min_sz) {
		return;
	}
	const ut8 *buf = note->regstate;
	char name[16];
	for (ut32 i = 0; i < 32; i++) {
		ut32 fval = rz_read_ble32(buf + (size_t)i * 4, bin->big_endian);
		rz_strf(name, "f%u", i);
		push_elf_regval_u64(out, name, 32, fval);
	}
	for (ut32 i = 0; i < 16; i++) {
		ut64 dval = rz_read_ble64(buf + 128 + (size_t)i * 8, bin->big_endian);
		rz_strf(name, "f%u", 32 + i * 2);
		push_elf_regval_u64(out, name, 64, dval);
	}
	push_elf_regval_u64(out, "fsr", 64, rz_read_ble64(buf + 256, bin->big_endian));
	if (n_type == NT_OPENBSD_FPREGS) {
		push_elf_regval_u64(out, "gsr", 64, rz_read_ble32(buf + 264, bin->big_endian));
	} else {
		push_elf_regval_u64(out, "gsr", 64, rz_read_ble64(buf + 264, bin->big_endian));
		push_elf_regval_u64(out, "fprs", 3, rz_read_ble64(buf + 272, bin->big_endian) & 0x7);
	}
}

/**
 * \brief Extract architecture- and OS-specific floating-point register values from ELF core notes.
 * \param bin Parsed ELF object.
 * \return Owned vector of RzBinRegValue entries, or NULL when no supported FP notes exist.
 */
RZ_OWN RzPVector /*<RzBinRegValue *>*/ *Elf_(rz_bin_elf_regvalues_new)(RZ_NONNULL ELFOBJ *bin) {
	rz_return_val_if_fail(bin, NULL);
	if (!Elf_(rz_bin_elf_has_notes)(bin)) {
		return NULL;
	}
	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_bin_reg_value_free);
	if (!out) {
		return NULL;
	}

	RzVector *notes;
	rz_bin_elf_foreach_notes_segment(bin, notes) {
		RzBinElfNote *tmp;
		rz_vector_foreach (notes, tmp) {
			switch (bin->ehdr.e_machine) {
			case EM_AARCH64:
				if (tmp->type == NT_FPREGSET) {
					extract_aarch64_fpregs(bin, &tmp->prstatus, out);
				}
				break;
			case EM_ARM:
				if (tmp->type == NT_ARM_VFP) {
					extract_arm_vfp_regs(bin, &tmp->prstatus, out);
				}
				break;
			case EM_SPARC:
			case EM_SPARC32PLUS:
				if (tmp->type == NT_FPREGSET) {
					extract_sparc32_fpregs(bin, &tmp->prstatus, out);
				}
				break;
			case EM_SPARCV9:
				if (tmp->type == NT_FPREGSET || tmp->type == NT_OPENBSD_FPREGS) {
					extract_sparc64_fpregs(bin, tmp->type, &tmp->prstatus, out);
				}
				break;
			default:
				break;
			}
		}
		if (!rz_pvector_empty(out)) {
			break;
		}
	}

	if (rz_pvector_empty(out)) {
		rz_pvector_free(out);
		return NULL;
	}
	return out;
}

bool Elf_(rz_bin_elf_has_notes)(RZ_NONNULL ELFOBJ *bin) {
	rz_return_val_if_fail(bin, false);
	return bin->notes;
}
