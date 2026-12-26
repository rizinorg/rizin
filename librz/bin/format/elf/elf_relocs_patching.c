// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "elf.h"
#include "elf/glibc_elf.h"
#include "rz_types.h"
#include "rz_types_base.h"
#include "rz_util/rz_assert.h"
#include "rz_util/rz_buf.h"
#include "rz_util/rz_log.h"

typedef struct reloc_formular_symbols_t {
	ut64 A; // Appendend
	ut64 B; // Base address
	ut64 G; // Offset into GOT for symbol entry.
	ut64 GOT; // Address of entry zero in GOT.
	ut64 L; // Offset into POT for symbol entry.
	ut64 P; // Place address of the field being relocated. The address of the bytes to patch.
	ut64 S; // Value of symbol.
	ut64 Z; // Size of symbol.
	ut64 TLS; // Thread-pointer-relative offset to a thread-local symbol.
	ut64 T; // Base address of the static thread-local tmeplate that contains a thread-local symbol.
	ut64 MB; // Base address of all strings consumed by compiler message base optimization (Hexagon specific).
	ut64 GP; // Value of GP register (Hexagon specific).
	/**
	 * \brief Sparc64: Secondary addend, extracted from the r_info field by
	 * applying the ELF_SPARC64_R_TYPE_DATA macro (alias for ELF64_R_TYPE_DATA).
	 */
	ut64 O;
} RelocFormularSymbols;

typedef struct {
	ut32 cmpMask; // Opcode bits of instruction.
	ut32 relocMask; // Relocation bitmask for patching.
} HexagonRelocMask;

/**
 * \brief Maps instructions of the R_HEX_6_X relocation typ
 * to its bitmask patched during relocation.
 */
static const HexagonRelocMask hex_rel6_x_masks[] = {
	{ 0x38000000, 0x0000201f }, { 0x39000000, 0x0000201f },
	{ 0x3e000000, 0x00001f80 }, { 0x3f000000, 0x00001f80 },
	{ 0x40000000, 0x000020f8 }, { 0x41000000, 0x000007e0 },
	{ 0x42000000, 0x000020f8 }, { 0x43000000, 0x000007e0 },
	{ 0x44000000, 0x000020f8 }, { 0x45000000, 0x000007e0 },
	{ 0x46000000, 0x000020f8 }, { 0x47000000, 0x000007e0 },
	{ 0x6a000000, 0x00001f80 }, { 0x7c000000, 0x001f2000 },
	{ 0x9a000000, 0x00000f60 }, { 0x9b000000, 0x00000f60 },
	{ 0x9c000000, 0x00000f60 }, { 0x9d000000, 0x00000f60 },
	{ 0x9f000000, 0x001f0100 }, { 0xab000000, 0x0000003f },
	{ 0xad000000, 0x0000003f }, { 0xaf000000, 0x00030078 },
	{ 0xd7000000, 0x006020e0 }, { 0xd8000000, 0x006020e0 },
	{ 0xdb000000, 0x006020e0 }, { 0xdf000000, 0x006020e0 }
};

/**
 * \brief Returns the bitmask for reloc patching of a Hexagon instruction
 * of type R_HEX_6_X.
 *
 * \param insn The instruction bits.
 * \return ut32 The bitmask for patching.
 */
static ut32 hexagon_get_bitmask_r6(ut32 insn) {
	if ((insn & 0xc000) == 0) { // Duplex instruction
		return 0x03f00000;
	}

	for (int i = 0; i < sizeof(hex_rel6_x_masks) / sizeof(HexagonRelocMask); ++i) {
		if ((0xff000000 & insn) == hex_rel6_x_masks[i].cmpMask) {
			return hex_rel6_x_masks[i].relocMask;
		}
	}
	RZ_LOG_ERROR("Unrecognized instruction for 6_X relocation: 0x%x\n", insn);
	return 0;
}

/**
 * \brief Returns the bitmask for reloc patching of a Hexagon instruction
 * of type R_HEX_8_X.
 *
 * \param insn The instruction bits.
 * \return ut32 The bitmask for patching.
 */
static ut32 hexagon_get_bitmask_r8(ut32 insn) {
	if ((0xff000000 & insn) == 0xde000000) {
		return 0x00e020e8;
	}
	if ((0xff000000 & insn) == 0x3c000000) {
		return 0x0000207f;
	}
	return 0x00001fe0;
}

/**
 * \brief Returns the bitmask for reloc patching of a Hexagon instruction
 * of type R_HEX_11_X.
 *
 * \param insn The instruction bits.
 * \return ut32 The bitmask for patching.
 */
static ut32 hexagon_get_bitmask_r11(ut32 insn) {
	if ((0xff000000 & insn) == 0xa1000000) {
		return 0x060020ff;
	}
	return 0x06003fe0;
}

/**
 * \brief Returns the bitmask for reloc patching of a Hexagon instruction
 * of type R_HEX_16_X.
 *
 * \param insn The instruction bits.
 * \return ut32 The bitmask for patching.
 */
static ut32 hexagon_get_bitmask_r16(ut32 insn) {
	if ((0xff000000 & insn) == 0x48000000) {
		return 0x061f20ff;
	}
	if ((0xff000000 & insn) == 0x49000000) {
		return 0x061f3fe0;
	}
	if ((0xff000000 & insn) == 0x78000000) {
		return 0x00df3fe0;
	}
	if ((0xff000000 & insn) == 0xb0000000) {
		return 0x0fe03fe0;
	}
	if ((insn & 0xc000) == 0) { // Duplex instruction
		return 0x03f00000;
	}

	for (int i = 0; i < sizeof(hex_rel6_x_masks) / sizeof(HexagonRelocMask); ++i) {
		if ((0xff000000 & insn) == hex_rel6_x_masks[i].cmpMask) {
			return hex_rel6_x_masks[i].relocMask;
		}
	}

	RZ_LOG_ERROR("Unrecognized instruction for 16_X relocation: 0x%x\n", insn);
	return 0;
}

/**
 * \brief Patches a given value into an opcode at \p addr in \p buf_patched.
 * The bits from \p val are spread into the resulting value according to \p mask.
 *
 * Often immediated bits in opcodes are not sequential.
 * If a relocation value is patched into the opcode,
 * its bits must be aligned with bit locations in the opcode.
 * The parameter \p mask indicates where the immediate bits are located.
 *
 * \param buf_patched Pointer to buffer.
 * \param big_endian If set reads and writes the buffer in big endian.
 * \param addr Address the opcode is located.
 * \param mask The bitmask (patchable bits) of the opcode bits to set.
 * \param val The value patched into the opcode.
 */
static void patch_val_over_mask_32(RZ_INOUT RzBuffer *buf_patched, bool big_endian, const ut32 addr, const ut32 mask, const ut32 val) {
	rz_return_if_fail(buf_patched);
	ut8 buf[4] = { 0 };

	rz_buf_read_at(buf_patched, addr, buf, 4);
	ut32 opcode = (rz_read_ble32(buf, big_endian) & ~mask) | rz_bits_spread(mask, val);

	rz_write_ble32(buf, opcode, big_endian);
	rz_buf_write_at(buf_patched, addr, buf, 4);
}

/**
 * \brief Does the same as patch_val_over_mask_32 but for 64bit values.
 */
static void patch_val_over_mask_64(RZ_INOUT RzBuffer *buf_patched, bool big_endian, const ut64 addr, const ut64 mask, const ut64 val) {
	rz_return_if_fail(buf_patched);
	ut8 buf[8] = { 0 };

	rz_buf_read_at(buf_patched, addr, buf, 8);
	ut64 opcode = rz_read_ble64(buf, big_endian) | rz_bits_spread(mask, val);

	rz_write_ble64(buf, opcode, big_endian);
	rz_buf_write_at(buf_patched, addr, buf, 8);
}

/**
 * \brief Does the same as patch_val_over_mask_32 but for 16bit values.
 */
static void patch_val_over_mask_16(RZ_INOUT RzBuffer *buf_patched, bool big_endian, const ut64 addr, const ut16 mask, const ut16 val) {
	rz_return_if_fail(buf_patched);
	ut8 buf[2] = { 0 };

	rz_buf_read_at(buf_patched, addr, buf, 2);
	ut16 opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(mask, val);

	rz_write_ble16(buf, opcode, big_endian);
	rz_buf_write_at(buf_patched, addr, buf, 2);
}

#define UNHANDL(NAME) \
	RZ_LOG_WARN("Unhandled " NAME " reloc\n"); \
	return

#define UNHANDL_DEF(NAME, NUM) \
	RZ_LOG_WARN(NAME ": Unhandled patching case for relocation %d.\n", NUM)

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols (e.g. TLS, G) are not yet implemented and are set to 0.
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel_type The relocation type.
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_hexagon(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && fs);
	ut8 buf[8] = { 0 };
	ut64 val = 0;
	ut64 bitmask = R_HEX_BITMASK_WORD32; // Mask of value and opcode bits.

	switch (rel_type) {
	default:
		// For more implementetations check out the LLVM src:
		// https://github.com/llvm/llvm-project/blob/abc17a67519747be36f1fd03e227c5103da4c677/lld/ELF/Arch/Hexagon.cpp
		UNHANDL_DEF("Hexagon", rel_type);
		return;
	case R_HEX_NONE:
		return;
	case R_HEX_GLOB_DAT:
	case R_HEX_JMP_SLOT:
		val = (fs->S + fs->A);
		break;
	case R_HEX_RELATIVE:
		val = (fs->B + fs->A);
		break;
	case R_HEX_B22_PCREL:
		bitmask = R_HEX_BITMASK_WORD32_B22;
		val = (fs->S + fs->A - fs->P) >> 2;
		break;
	case R_HEX_B15_PCREL:
		bitmask = R_HEX_BITMASK_WORD32_B15;
		val = (fs->S + fs->A - fs->P) >> 2;
		break;
	case R_HEX_B7_PCREL:
		bitmask = R_HEX_BITMASK_WORD32_B7;
		val = (fs->S + fs->A - fs->P) >> 2;
		break;
	case R_HEX_LO16:
		bitmask = R_HEX_BITMASK_WORD32_LO;
		val = (fs->S + fs->A);
		break;
	case R_HEX_HI16:
		bitmask = R_HEX_BITMASK_WORD32_HL;
		val = (fs->S + fs->A) >> 16;
		break;
	case R_HEX_32:
		val = (fs->S + fs->A);
		break;
	case R_HEX_16:
		bitmask = R_HEX_BITMASK_WORD16;
		val = (fs->S + fs->A);
		break;
	case R_HEX_8:
		bitmask = R_HEX_BITMASK_WORD8;
		val = (fs->S + fs->A);
		break;
	case R_HEX_HL16:
		bitmask = R_HEX_BITMASK_WORD32_HL;
		val = (fs->S + fs->A);
		break;
	case R_HEX_B13_PCREL:
		bitmask = R_HEX_BITMASK_WORD32_B13;
		val = (fs->S + fs->A - fs->P) >> 2;
		break;
	case R_HEX_B9_PCREL:
		bitmask = R_HEX_BITMASK_WORD32_B9;
		val = (fs->S + fs->A - fs->P) >> 2;
		break;
	case R_HEX_B32_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_X26;
		val = (fs->S + fs->A - fs->P) >> 6;
		break;
	case R_HEX_32_6_X:
		bitmask = R_HEX_BITMASK_WORD32_X26;
		val = (fs->S + fs->A) >> 6;
		break;
	case R_HEX_B22_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_B22;
		val = (fs->S + fs->A - fs->P) & 0x3f;
		break;
	case R_HEX_B15_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_B15;
		val = (fs->S + fs->A - fs->P) & 0x3f;
		break;
	case R_HEX_B13_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_B13;
		val = (fs->S + fs->A - fs->P) & 0x3f;
		break;
	case R_HEX_B9_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_B9;
		val = (fs->S + fs->A - fs->P) & 0x3f;
		break;
	case R_HEX_B7_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_B7;
		val = (fs->S + fs->A - fs->P) & 0x3f;
		break;
	case R_HEX_12_X:
		bitmask = R_HEX_BITMASK_WORD32_R6;
		val = (fs->S + fs->A);
		break;
	case R_HEX_32_PCREL:
		val = (fs->S + fs->A - fs->P);
		break;
	case R_HEX_GOTREL_LO16:
		bitmask = R_HEX_BITMASK_WORD32_LO;
		val = (fs->S + fs->A - fs->GOT);
		break;
	case R_HEX_GOTREL_HI16:
		bitmask = R_HEX_BITMASK_WORD32_HL;
		val = (fs->S + fs->A - fs->GOT) >> 16;
		break;
	case R_HEX_GOTREL_32:
		val = (fs->S + fs->A - fs->GOT);
		break;
	case R_HEX_GOTREL_32_6_X:
		bitmask = R_HEX_BITMASK_WORD32_X26;
		val = (fs->S + fs->A - fs->GOT) >> 6;
		break;
	case R_HEX_PLT_B22_PCREL:
	case R_HEX_LD_PLT_B22_PCREL:
	case R_HEX_GD_PLT_B22_PCREL:
		bitmask = R_HEX_BITMASK_WORD32_B22;
		val = (fs->L + fs->A - fs->P) >> 2;
		break;
	case R_HEX_GD_PLT_B22_PCREL_X:
	case R_HEX_LD_PLT_B22_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_B22;
		val = (fs->S + fs->A - fs->P) & 0x3f;
		break;
	case R_HEX_GD_PLT_B32_PCREL_X:
	case R_HEX_LD_PLT_B32_PCREL_X:
		bitmask = R_HEX_BITMASK_WORD32_X26;
		val = (fs->S + fs->A - fs->P) >> 6;
		break;
	case R_HEX_16_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r16(rz_read_le32(buf));
		val = (fs->S + fs->A) & 0x3f;
		break;
	case R_HEX_11_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r11(rz_read_le32(buf));
		val = (fs->S + fs->A) & 0x3f;
		break;
	case R_HEX_10_X:
		bitmask = 0x00203fe0;
		val = (fs->S + fs->A) & 0x3f;
		break;
	case R_HEX_9_X:
		bitmask = 0x00003fe0;
		val = (fs->S + fs->A) & 0x3f;
		break;
	case R_HEX_8_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r8(rz_read_le32(buf));
		val = (fs->S + fs->A);
		break;
	case R_HEX_6_PCREL_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r6(rz_read_le32(buf));
		val = (fs->S + fs->A - fs->P);
		break;
	case R_HEX_6_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r6(rz_read_le32(buf));
		val = (fs->S + fs->A);
		break;
	case R_HEX_GOTREL_16_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r16(rz_read_le32(buf));
		val = (fs->S + fs->A - fs->GOT);
		break;
	case R_HEX_GOTREL_11_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r11(rz_read_le32(buf));
		val = (fs->S + fs->A - fs->GOT);
		break;
	case R_HEX_DTPREL_32_6_X:
		bitmask = R_HEX_BITMASK_WORD32_X26;
		val = (fs->S + fs->A - fs->T) >> 6;
		break;
	case R_HEX_DTPREL_16_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r16(rz_read_le32(buf));
		val = (fs->S + fs->A - fs->T);
		break;
	case R_HEX_DTPREL_11_X:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		bitmask = hexagon_get_bitmask_r11(rz_read_le32(buf));
		val = (fs->S + fs->A - fs->T);
		break;
	}
	// Patch two opcodes at once.
	if (rel_type == R_HEX_HL16) {
		patch_val_over_mask_32(buf_patched, false, patch_addr, bitmask, val & 0xffffffff);
		patch_val_over_mask_32(buf_patched, false, patch_addr + 4, bitmask, val >> 32);
	} else {
		patch_val_over_mask_32(buf_patched, false, patch_addr, bitmask, val);
	}
}

static void patch_reloc_sparc(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, bool big_endian, const RelocFormularSymbols *fs) {
	ut64 val = 0;
	ut64 bitmask = 0;

	switch (rel_type) {
	default:
		UNHANDL_DEF("Sparc", rel_type);
		return;
	case R_SPARC_GOTDATA_OP:
		// bitmask = R_SPARC_BITMASK_WORD32;
		// I can't find details how this one is patched.
		// The docs all refer to "the explanation following this table."
		// But there is no explanation in all the docs I could find.
		// There is a related LLVM issue about those though:
		// https://github.com/llvm/llvm-project/issues/100320
		//
		// But in https://docs.oracle.com/cd/E53394_01/html/E54833/gpvxz.html
		// it looks like this relocation simply signals the
		// linker to check for an optimization.
		// So return her silently.
		return;
	case R_SPARC_JMP_SLOT:
		// PLT entry patched by the runtime linker are of these reloc types.
		// The values written there depend on %g1.
		// %g1 seems to be used to store the relative offset from the PC
		// to a section base address is made in.
		// So for JMP_SLOT it would hold the offset to the PLT at patch time.
		// At least this is how it is done for the GOT patching in here
		// https://docs.oracle.com/cd/E53394_01/html/E54833/gpvxz.html
	case R_SPARC_COPY:
		// Copies data from a shared library to the
		// dynamic executable's pre-allocated space for this data.
		UNHANDL_DEF("Sparc", rel_type);
	case R_SPARC_NONE:
		return;
	case R_SPARC_8:
		bitmask = R_SPARC_BITMASK_BYTE8;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_16:
		bitmask = R_SPARC_BITMASK_HALF16;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_32:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_DISP8:
		bitmask = R_SPARC_BITMASK_BYTE8;
		val = (fs->S + fs->A - fs->P);
		break;
	case R_SPARC_DISP16:
		bitmask = R_SPARC_BITMASK_HALF16;
		val = (fs->S + fs->A - fs->P);
		break;
	case R_SPARC_DISP32:
		bitmask = R_SPARC_BITMASK_DISP32;
		val = (fs->S + fs->A - fs->P);
		break;
	case R_SPARC_WDISP30:
		bitmask = R_SPARC_BITMASK_DISP30;
		val = ((fs->S + fs->A - fs->P) >> 2);
		break;
	case R_SPARC_WDISP22:
		bitmask = R_SPARC_BITMASK_DISP22;
		val = ((fs->S + fs->A - fs->P) >> 2);
		break;
	case R_SPARC_HI22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->S + fs->A) >> 10);
		break;
	case R_SPARC_22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_13:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_LO10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = ((fs->S + fs->A) & 0x3ff);
		break;
	case R_SPARC_GOT10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = (fs->G & 0x3ff);
		break;
	case R_SPARC_GOT13:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = (fs->G);
		break;
	case R_SPARC_GOT22:
		bitmask = R_SPARC_BITMASK_SIMM22;
		val = (fs->G >> 10);
		break;
	case R_SPARC_PC10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = ((fs->S + fs->A - fs->P) & 0x3ff);
		break;
	case R_SPARC_PC22:
		bitmask = R_SPARC_BITMASK_DISP22;
		val = ((fs->S + fs->A - fs->P) >> 10);
		break;
	case R_SPARC_WPLT30:
		bitmask = R_SPARC_BITMASK_DISP30;
		val = ((fs->L + fs->A - fs->P) >> 2);
		break;
	case R_SPARC_GLOB_DAT:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_RELATIVE:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->B + fs->A);
		break;
	case R_SPARC_UA32:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_PLT32:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->L + fs->A);
		break;
	case R_SPARC_HIPLT22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->L + fs->A) >> 10);
		break;
	case R_SPARC_LOPLT10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = ((fs->L + fs->A) & 0x3ff);
		break;
	case R_SPARC_PCPLT32:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->L + fs->A - fs->P);
		break;
	case R_SPARC_PCPLT22:
		bitmask = R_SPARC_BITMASK_DISP22;
		val = ((fs->L + fs->A - fs->P) >> 10);
		break;
	case R_SPARC_PCPLT10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = ((fs->L + fs->A - fs->P) & 0x3ff);
		break;
	case R_SPARC_10:
		bitmask = R_SPARC_BITMASK_SIMM10;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_11:
		bitmask = R_SPARC_BITMASK_SIMM11;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_64:
		bitmask = R_SPARC_BITMASK_XWORD64;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_OLO10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = (((fs->S + fs->A) & 0x3ff) + fs->O);
		break;
	case R_SPARC_HH22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->S + fs->A) >> 42);
		break;
	case R_SPARC_HM10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = (((fs->S + fs->A) >> 32) & 0x3ff);
		break;
	case R_SPARC_LM22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->S + fs->A) >> 10);
		break;
	case R_SPARC_PC_HH22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->S + fs->A - fs->P) >> 42);
		break;
	case R_SPARC_PC_HM10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = (((fs->S + fs->A - fs->P) >> 32) & 0x3ff);
		break;
	case R_SPARC_PC_LM22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->S + fs->A - fs->P) >> 10);
		break;
	case R_SPARC_WDISP16:
		bitmask = R_SPARC_BITMASK_D2_DISP14;
		val = ((fs->S + fs->A - fs->P) >> 2);
		break;
	case R_SPARC_WDISP19:
		bitmask = R_SPARC_BITMASK_DISP19;
		val = ((fs->S + fs->A - fs->P) >> 2);
		break;
	case R_SPARC_7:
		bitmask = R_SPARC_BITMASK_IMM7;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_5:
		bitmask = R_SPARC_BITMASK_IMM5;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_6:
		bitmask = R_SPARC_BITMASK_IMM6;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_DISP64:
		bitmask = R_SPARC_BITMASK_XWORD64;
		val = (fs->S + fs->A - fs->P);
		break;
	case R_SPARC_PLT64:
		bitmask = R_SPARC_BITMASK_XWORD64;
		val = (fs->L + fs->A);
		break;
	case R_SPARC_HIX22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = (((fs->S + fs->A) ^ 0xffffffffffffffff) >> 10);
		break;
	case R_SPARC_LOX10:
		bitmask = R_SPARC_BITMASK_SIMM13;
		val = (((fs->S + fs->A) & 0x3ff) | 0x1c00);
		break;
	case R_SPARC_H44:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->S + fs->A) >> 22);
		break;
	case R_SPARC_M44:
		bitmask = R_SPARC_BITMASK_IMM10;
		val = (((fs->S + fs->A) >> 12) & 0x3ff);
		break;
	case R_SPARC_L44:
		bitmask = R_SPARC_BITMASK_IMM13;
		val = ((fs->S + fs->A) & 0xfff);
		break;
	case R_SPARC_REGISTER:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_UA64:
		bitmask = R_SPARC_BITMASK_XWORD64;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_UA16:
		bitmask = R_SPARC_BITMASK_HALF16;
		val = (fs->S + fs->A);
		break;
	case R_SPARC_H34:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->S + fs->A) >> 12);
		break;
	case R_SPARC_SIZE64:
		bitmask = R_SPARC_BITMASK_XWORD64;
		val = (fs->Z + fs->A);
		break;
	case R_SPARC_GOTDATA_HIX22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = (((fs->S + fs->A - fs->GOT) >> 10) ^ ((fs->S + fs->A - fs->GOT) >> 31));
		break;
	case R_SPARC_GOTDATA_LOX10:
		bitmask = R_SPARC_BITMASK_IMM13;
		val = (((fs->S + fs->A - fs->GOT) & 0x3ff) | (((fs->S + fs->A - fs->GOT) >> 31) & 0x1c00));
		break;
	case R_SPARC_GOTDATA_OP_HIX22:
		bitmask = R_SPARC_BITMASK_IMM22;
		val = ((fs->G >> 10) ^ (fs->G >> 31));
		break;
	case R_SPARC_GOTDATA_OP_LOX10:
		bitmask = R_SPARC_BITMASK_IMM13;
		val = ((fs->G & 0x3ff) | ((fs->G >> 31) & 0x1c00));
		break;
	case R_SPARC_SIZE32:
		bitmask = R_SPARC_BITMASK_WORD32;
		val = (fs->Z + fs->A);
		break;
	case R_SPARC_WDISP10:
		bitmask = R_SPARC_BITMASK_D2_DISP8;
		val = ((fs->S + fs->A - fs->P) >> 2);
		break;
	}
	if (bitmask == R_SPARC_BITMASK_XWORD64) {
		patch_val_over_mask_64(buf_patched, big_endian, patch_addr, bitmask, val);
	} else {
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, bitmask, val);
	}
}

/**
 * \brief Patches \p val over \p mask of a microMIPS or MIPS16 instruction, whose halfwords are in order.
 */
static void patch_mips_halfwords(RZ_INOUT RzBuffer *buf_patched, bool big_endian, ut64 addr, ut32 mask, ut32 val) {
	ut8 buf[4] = { 0 };
	rz_buf_read_at(buf_patched, addr, buf, 4);
	ut32 insn = ((ut32)rz_read_ble16(buf, big_endian) << 16) | rz_read_ble16(buf + 2, big_endian);
	insn = (insn & ~mask) | (val & mask);
	rz_write_ble16(buf, insn >> 16, big_endian);
	rz_write_ble16(buf + 2, insn & 0xffff, big_endian);
	rz_buf_write_at(buf_patched, addr, buf, 4);
}

/**
 * \brief Places a 16-bit immediate where an extended MIPS16 instruction holds it.
 */
static ut32 mips16_extended_imm_bits(ut32 imm) {
	return rz_bits_extract(imm, 11, 5) << 16 | rz_bits_extract(imm, 5, 6) << 21 | rz_bits_extract(imm, 0, 5);
}

/**
 * \brief Places a 26-bit target where a MIPS16 JAL holds it.
 */
static ut32 mips16_jal_target_bits(ut32 target) {
	return rz_bits_extract(target, 21, 5) << 16 | rz_bits_extract(target, 16, 5) << 21 | rz_bits_extract(target, 0, 16);
}

/// What patching a MIPS relocation needs besides the formula symbols.
typedef struct {
	bool is_64; ///< the file is ELFCLASS64: composed relocations and doubleword GOT entries
	bool has_gp; ///< gp is known (the GOT and gp of a relocatable object, see elf_mips_got.c)
	ut64 gp; ///< gp
	ut64 gp0; ///< gp the object was assembled for, added to the gp-relative relocations against local symbols
	ut64 got_entry; ///< address of the GOT entry of the relocation, or UT64_MAX
	ut64 section; ///< start of the section of the symbol (R_MIPS_SCN_DISP), or UT64_MAX
	bool local; ///< the symbol is local (set only for the gp-relative, GOT_OFST and TLS relocations, which need it)
	bool gp_disp; ///< the symbol is _gp_disp, whose HI16 and LO16 give the distance to gp
	bool is_rel; ///< the file is an object, whose TLS module and offsets are the ones that rizin defines
	ut64 tls_offset; ///< offset of S + A in the TLS block of its module, or UT64_MAX
} MipsRelocContext;

/// How the value of a MIPS relocation is placed.
typedef enum {
	MIPS_FIELD_NONE, ///< nothing to patch
	MIPS_FIELD_WORD, ///< the bits of mask of a 32-bit word
	MIPS_FIELD_HALF, ///< a 16-bit halfword
	MIPS_FIELD_DWORD, ///< a 64-bit doubleword
	MIPS_FIELD_HALFWORDS, ///< the bits of mask of a microMIPS or MIPS16 instruction of two halfwords
	MIPS_FIELD_MIPS16_IMM, ///< the 16-bit immediate of an extended MIPS16 instruction
	MIPS_FIELD_SHORT, ///< the bits of mask of a 16-bit microMIPS instruction
} MipsFieldKind;

/// The value of a MIPS relocation and where it goes.
typedef struct {
	MipsFieldKind kind;
	ut32 mask; ///< bits of MIPS_FIELD_WORD, MIPS_FIELD_HALFWORDS and MIPS_FIELD_SHORT
	ut64 value; ///< the value, shifted into place by the field
	ut8 signed_bits; ///< width of the signed value that must fit, or 0 when it is truncated
	ut8 unsigned_bits; ///< width of the unsigned value that must fit, or 0
} MipsField;

/**
 * \brief Sets \p field to the bits of \p mask of a 32-bit word.
 *
 * \param field The field.
 * \param mask The bits of the word that the value replaces.
 * \param value The value, shifted into place.
 */
static void mips_field_word(RZ_OUT MipsField *field, ut32 mask, ut64 value) {
	field->kind = MIPS_FIELD_WORD;
	field->mask = mask;
	field->value = value;
}

/**
 * \brief Sets \p field to the 16-bit immediate of a MIPS (\p type of the base
 * ISA), microMIPS or MIPS16 instruction, which must hold \p value as a signed
 * value of \p signed_bits when nonzero.
 *
 * \param field The field.
 * \param type The type of the relocation, which tells the instruction encoding.
 * \param value The value of the immediate.
 * \param signed_bits Width of the signed value that must fit, or 0 when it is truncated.
 */
static void mips_field_imm16(RZ_OUT MipsField *field, ut32 type, ut64 value, ut8 signed_bits) {
	field->value = value;
	field->signed_bits = signed_bits;
	if ((type >= R_MICROMIPS_26_S1 && type <= R_MICROMIPS_PC23_S2)) {
		field->kind = MIPS_FIELD_HALFWORDS;
		field->mask = 0xffff;
	} else if (type >= R_MIPS16_26 && type <= R_MIPS16_PC16_S1) {
		field->kind = MIPS_FIELD_MIPS16_IMM;
	} else {
		field->kind = MIPS_FIELD_WORD;
		field->mask = 0xffff;
	}
}

/**
 * \brief Sets \p field to the value of a GOT relocation from G - gp.
 *
 * \param field The field.
 * \param type The type of the GOT relocation.
 * \param ctx The MIPS values of the relocation.
 * \return false when the relocation has no GOT entry or gp is unknown.
 */
static bool mips_field_got(RZ_OUT MipsField *field, ut32 type, const MipsRelocContext *ctx) {
	if (!ctx->has_gp || ctx->got_entry == UT64_MAX) {
		return false;
	}
	ut64 offset = ctx->got_entry - ctx->gp;
	switch (type) {
	case R_MIPS_GOT_HI16:
	case R_MIPS_CALL_HI16:
	case R_MICROMIPS_GOT_HI16:
	case R_MICROMIPS_CALL_HI16:
		mips_field_imm16(field, type, (offset + 0x8000) >> 16, 0);
		return true;
	case R_MIPS_GOT_LO16:
	case R_MIPS_CALL_LO16:
	case R_MICROMIPS_GOT_LO16:
	case R_MICROMIPS_CALL_LO16:
		mips_field_imm16(field, type, offset, 0);
		return true;
	default:
		mips_field_imm16(field, type, offset, 16);
		return true;
	}
}

/**
 * \brief Calculates the value of a MIPS relocation of \p type and where it goes.
 *
 * The formulas are those of GNU ld (mips_elf_calculate_relocation): see
 * elf_mips_got.c for the GOT and gp of an object.
 *
 * \param type The type of a single relocation (one of a composed n64 one).
 * \param rel The relocation.
 * \param ctx The MIPS values of the relocation.
 * \param fs The formula symbols, whose S and A are the ones of this operation.
 * \param field Set to the value and where it goes.
 * \return MIPS_FIELD_NONE in \p field->kind and true when there is nothing to
 * patch, false when the type is not handled.
 */
static bool mips_reloc_field(ut32 type, const RzBinElfReloc *rel, const MipsRelocContext *ctx, const RelocFormularSymbols *fs, RZ_OUT MipsField *field) {
	memset(field, 0, sizeof(*field));
	ut64 S = fs->S;
	ut64 A = fs->A;
	ut64 P = fs->P;
	// gp-relative relocations of local symbols are relative to the gp the
	// object was assembled for.
	ut64 gp0 = ctx->local ? ctx->gp0 : 0;
	switch (type) {
	case R_MIPS_NONE:
	case R_MIPS_JALR:
	case R_MICROMIPS_JALR:
		// R_MIPS_JALR only allows turning the call into a direct branch.
	case R_MIPS_PJUMP:
	case R_MIPS_INSERT_A:
	case R_MIPS_INSERT_B:
	case R_MIPS_DELETE:
		// obsolete, GNU ld ignores them
	case R_MIPS_GNU_VTINHERIT:
	case R_MIPS_GNU_VTENTRY:
		// C++ vtable garbage collection hints
	case R_MIPS_COPY:
		// the dynamic linker copies the data of the symbol in the executable
		return true;
	case R_MIPS_16:
		field->kind = MIPS_FIELD_HALF;
		field->value = S + A;
		return true;
	case R_MIPS_32:
		mips_field_word(field, UT32_MAX, S + A);
		return true;
	case R_MIPS_REL32:
		// Without a symbol, the word is rebased with the image.
		mips_field_word(field, UT32_MAX, (rel->sym ? S : fs->B) + A);
		return true;
	case R_MIPS_RELATIVE:
		field->kind = ctx->is_64 ? MIPS_FIELD_DWORD : MIPS_FIELD_WORD;
		field->mask = UT32_MAX;
		field->value = fs->B + A;
		return true;
	case R_MIPS_64:
		field->kind = MIPS_FIELD_DWORD;
		field->value = S + A;
		return true;
	case R_MIPS_SUB:
	case R_MICROMIPS_SUB:
		field->kind = MIPS_FIELD_DWORD;
		field->value = S - A;
		return true;
	case R_MIPS_GLOB_DAT:
	case R_MIPS_JUMP_SLOT:
		// A GOT entry holds the address of its symbol.
		field->kind = ctx->is_64 ? MIPS_FIELD_DWORD : MIPS_FIELD_WORD;
		field->mask = UT32_MAX;
		field->value = S;
		return true;
	case R_MIPS_26:
		// The upper bits of the target come from the address of the delay slot.
		mips_field_word(field, 0x3ffffff, (S + A) >> 2);
		return true;
	case R_MIPS_HI16:
	case R_MICROMIPS_HI16:
	case R_MIPS16_HI16:
		if (ctx->gp_disp) {
			// gp - t9: t9 holds the address of the function, which starts with
			// the LUI, plus 1 in microMIPS, while MIPS16 adds to the PC of the
			// ADDIUPC that follows the LI.
			ut64 bias = type == R_MICROMIPS_HI16 ? 1 : type == R_MIPS16_HI16 ? 4
											 : 0;
			if (!ctx->has_gp) {
				return true;
			}
			mips_field_imm16(field, type, (A + ctx->gp - P - bias + 0x8000) >> 16, 0);
			return true;
		}
		// Rounded, as the LO16 half is added as a signed immediate.
		mips_field_imm16(field, type, (S + A + 0x8000) >> 16, 0);
		return true;
	case R_MIPS_LO16:
	case R_MICROMIPS_LO16:
	case R_MICROMIPS_HI0_LO16:
	case R_MIPS16_LO16:
		if (ctx->gp_disp) {
			// the lower half of the distance, from the LUI at 4 or 2 bytes before
			ut64 bias = type == R_MIPS16_LO16 ? 0 : type == R_MIPS_LO16 ? 4
										    : 3;
			if (!ctx->has_gp) {
				return true;
			}
			mips_field_imm16(field, type, A + ctx->gp - P + bias, 0);
			return true;
		}
		mips_field_imm16(field, type, S + A, 0);
		return true;
	case R_MIPS_HIGHER:
	case R_MICROMIPS_HIGHER:
		mips_field_imm16(field, type, (S + A + 0x80008000ULL) >> 32, 0);
		return true;
	case R_MIPS_HIGHEST:
	case R_MICROMIPS_HIGHEST:
		mips_field_imm16(field, type, (S + A + 0x800080008000ULL) >> 48, 0);
		return true;
	case R_MIPS_SHIFT5:
		// the sa field of a shift
		mips_field_word(field, 0x7c0, (S + A) << 6);
		return true;
	case R_MIPS_SHIFT6:
		// the sa field of a doubleword shift, whose bit 5 is in bit 2
		mips_field_word(field, 0x7c4, (((S + A) & 0x1f) << 6) | (((S + A) & 0x20) >> 3));
		return true;
	case R_MIPS_SCN_DISP:
	case R_MICROMIPS_SCN_DISP:
		// the offset of the symbol in its section
		if (ctx->section == UT64_MAX) {
			return true;
		}
		mips_field_word(field, UT32_MAX, S + A - ctx->section);
		return true;
	case R_MIPS_PC16:
	case R_MIPS_GNU_REL16_S2:
		mips_field_word(field, 0xffff, (S + A - P) >> 2);
		return true;
	case R_MIPS_PC32:
		mips_field_word(field, UT32_MAX, S + A - P);
		return true;
	case R_MIPS_PC21_S2:
		mips_field_word(field, 0x1fffff, (S + A - P) >> 2);
		return true;
	case R_MIPS_PC26_S2:
		mips_field_word(field, 0x3ffffff, (S + A - P) >> 2);
		return true;
	case R_MIPS_PC18_S3:
		// LDPC loads from the doubleword-aligned PC.
		mips_field_word(field, 0x3ffff, (S + A - (P & ~7ULL)) >> 3);
		return true;
	case R_MIPS_PC19_S2:
		mips_field_word(field, 0x7ffff, (S + A - P) >> 2);
		return true;
	case R_MIPS_PCHI16:
		mips_field_word(field, 0xffff, (S + A - P + 0x8000) >> 16);
		return true;
	case R_MIPS_PCLO16:
		mips_field_word(field, 0xffff, S + A - P);
		return true;
	case R_MICROMIPS_26_S1:
		field->kind = MIPS_FIELD_HALFWORDS;
		field->mask = 0x3ffffff;
		field->value = (S + A) >> 1;
		return true;
	case R_MICROMIPS_PC16_S1:
		field->kind = MIPS_FIELD_HALFWORDS;
		field->mask = 0xffff;
		field->value = (S + A - P) >> 1;
		return true;
	case R_MICROMIPS_PC23_S2:
		// ADDIUPC adds to the word-aligned PC.
		field->kind = MIPS_FIELD_HALFWORDS;
		field->mask = 0x7fffff;
		field->value = (S + A - (P & ~3ULL)) >> 2;
		return true;
	case R_MICROMIPS_PC7_S1:
	case R_MICROMIPS_PC10_S1:
		field->kind = MIPS_FIELD_SHORT;
		field->mask = type == R_MICROMIPS_PC7_S1 ? 0x7f : 0x3ff;
		field->value = (S + A - P) >> 1;
		return true;
	case R_MIPS16_26:
		field->kind = MIPS_FIELD_HALFWORDS;
		field->mask = 0x3ffffff;
		field->value = mips16_jal_target_bits((S + A) >> 2);
		return true;
	case R_MIPS16_PC16_S1:
		field->kind = MIPS_FIELD_MIPS16_IMM;
		field->value = (S + A - P) >> 1;
		return true;
	case R_MIPS_GPREL16:
	case R_MIPS_LITERAL:
	case R_MICROMIPS_GPREL16:
	case R_MICROMIPS_LITERAL:
	case R_MIPS16_GPREL:
		// The literals of LITERAL are in .lit4 and .lit8, reached from gp too.
		if (!ctx->has_gp) {
			return true;
		}
		mips_field_imm16(field, type, S + A + gp0 - ctx->gp, 16);
		return true;
	case R_MICROMIPS_GPREL7_S2:
		// LWGP: an unsigned word offset of 7 bits from gp
		if (!ctx->has_gp) {
			return true;
		}
		field->kind = MIPS_FIELD_SHORT;
		field->mask = 0x7f;
		field->value = (S + A + gp0 - ctx->gp) >> 2;
		field->unsigned_bits = 7;
		return true;
	case R_MIPS_GPREL32:
		if (!ctx->has_gp) {
			return true;
		}
		mips_field_word(field, UT32_MAX, S + A + gp0 - ctx->gp);
		field->signed_bits = 32;
		return true;
	case R_MIPS_GOT_OFST:
	case R_MICROMIPS_GOT_OFST:
		// the offset from the page of a local symbol, the addend for a global one
		mips_field_imm16(field, type, ctx->local ? S + A : A, 0);
		return true;
	case R_MIPS_GOT16:
	case R_MIPS_CALL16:
	case R_MIPS_GOT_DISP:
	case R_MIPS_GOT_PAGE:
	case R_MIPS_GOT_HI16:
	case R_MIPS_GOT_LO16:
	case R_MIPS_CALL_HI16:
	case R_MIPS_CALL_LO16:
	case R_MICROMIPS_GOT16:
	case R_MICROMIPS_CALL16:
	case R_MICROMIPS_GOT_DISP:
	case R_MICROMIPS_GOT_PAGE:
	case R_MICROMIPS_GOT_HI16:
	case R_MICROMIPS_GOT_LO16:
	case R_MICROMIPS_CALL_HI16:
	case R_MICROMIPS_CALL_LO16:
	case R_MIPS16_GOT16:
	case R_MIPS16_CALL16:
	case R_MIPS_TLS_GD:
	case R_MIPS_TLS_LDM:
	case R_MIPS_TLS_GOTTPREL:
	case R_MICROMIPS_TLS_GD:
	case R_MICROMIPS_TLS_LDM:
	case R_MICROMIPS_TLS_GOTTPREL:
	case R_MIPS16_TLS_GD:
	case R_MIPS16_TLS_LDM:
	case R_MIPS16_TLS_GOTTPREL:
		// Without its entry, the field keeps the offset of the object.
		mips_field_got(field, type, ctx);
		return true;
	case R_MIPS_TLS_DTPREL_HI16:
	case R_MICROMIPS_TLS_DTPREL_HI16:
	case R_MIPS16_TLS_DTPREL_HI16:
		if (ctx->tls_offset != UT64_MAX) {
			mips_field_imm16(field, type, (ctx->tls_offset - MIPS_TLS_DTP_OFFSET + 0x8000) >> 16, 0);
		}
		return true;
	case R_MIPS_TLS_DTPREL_LO16:
	case R_MICROMIPS_TLS_DTPREL_LO16:
	case R_MIPS16_TLS_DTPREL_LO16:
		if (ctx->tls_offset != UT64_MAX) {
			mips_field_imm16(field, type, ctx->tls_offset - MIPS_TLS_DTP_OFFSET, 0);
		}
		return true;
	case R_MIPS_TLS_TPREL_HI16:
	case R_MICROMIPS_TLS_TPREL_HI16:
	case R_MIPS16_TLS_TPREL_HI16:
		if (ctx->tls_offset != UT64_MAX) {
			mips_field_imm16(field, type, (ctx->tls_offset - MIPS_TLS_TP_OFFSET + 0x8000) >> 16, 0);
		}
		return true;
	case R_MIPS_TLS_TPREL_LO16:
	case R_MICROMIPS_TLS_TPREL_LO16:
	case R_MIPS16_TLS_TPREL_LO16:
		if (ctx->tls_offset != UT64_MAX) {
			mips_field_imm16(field, type, ctx->tls_offset - MIPS_TLS_TP_OFFSET, 0);
		}
		return true;
	case R_MIPS_TLS_DTPREL32:
	case R_MIPS_TLS_DTPREL64:
		// i.e. the debug information of a TLS variable, or a GOT entry of a shared object
		if (ctx->tls_offset != UT64_MAX) {
			field->kind = type == R_MIPS_TLS_DTPREL64 ? MIPS_FIELD_DWORD : MIPS_FIELD_WORD;
			field->mask = UT32_MAX;
			field->value = ctx->tls_offset - MIPS_TLS_DTP_OFFSET;
		}
		return true;
	case R_MIPS_TLS_TPREL32:
	case R_MIPS_TLS_TPREL64:
		// The TLS block of a shared object is placed by the dynamic linker.
		if (ctx->is_rel && ctx->tls_offset != UT64_MAX) {
			field->kind = type == R_MIPS_TLS_TPREL64 ? MIPS_FIELD_DWORD : MIPS_FIELD_WORD;
			field->mask = UT32_MAX;
			field->value = ctx->tls_offset - MIPS_TLS_TP_OFFSET;
		}
		return true;
	case R_MIPS_TLS_DTPMOD32:
	case R_MIPS_TLS_DTPMOD64:
		// The module of a shared object is chosen by the dynamic linker.
		if (ctx->is_rel) {
			field->kind = type == R_MIPS_TLS_DTPMOD64 ? MIPS_FIELD_DWORD : MIPS_FIELD_WORD;
			field->mask = UT32_MAX;
			field->value = 1;
		}
		return true;
	default:
		// R_MIPS_REL16, R_MIPS_ADD_IMMEDIATE, R_MIPS_RELGOT and R_MIPS_EH,
		// which GNU ld does not resolve either
		return false;
	}
}

/**
 * \brief Whether the value of \p field fits it.
 *
 * \param field The field.
 */
static bool mips_field_fits(const MipsField *field) {
	if (field->signed_bits && field->signed_bits < 64) {
		st64 value = (st64)field->value;
		st64 limit = (st64)1 << (field->signed_bits - 1);
		if (value < -limit || value >= limit) {
			return false;
		}
	}
	if (field->unsigned_bits && field->value >> field->unsigned_bits) {
		return false;
	}
	return true;
}

/**
 * \brief Writes the value of \p field at \p patch_addr.
 *
 * \param buf_patched Buffer from which the instruction is read and the patched one is written to.
 * \param patch_addr The address of the field.
 * \param big_endian The endianness - true if BE, false if LE
 * \param field The field.
 */
static void mips_field_write(RZ_INOUT RzBuffer *buf_patched, ut64 patch_addr, bool big_endian, const MipsField *field) {
	ut8 buf[8] = { 0 };
	switch (field->kind) {
	case MIPS_FIELD_NONE:
		return;
	case MIPS_FIELD_WORD:
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, field->mask, field->value);
		return;
	case MIPS_FIELD_HALF:
		rz_write_ble16(buf, field->value, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		return;
	case MIPS_FIELD_DWORD:
		rz_write_ble64(buf, field->value, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		return;
	case MIPS_FIELD_HALFWORDS:
		patch_mips_halfwords(buf_patched, big_endian, patch_addr, field->mask, field->value);
		return;
	case MIPS_FIELD_MIPS16_IMM:
		patch_mips_halfwords(buf_patched, big_endian, patch_addr, 0x7ff001f, mips16_extended_imm_bits(field->value));
		return;
	case MIPS_FIELD_SHORT: {
		rz_buf_read_at(buf_patched, patch_addr, buf, 2);
		ut16 insn = rz_read_ble16(buf, big_endian);
		insn = (insn & ~field->mask) | (field->value & field->mask);
		rz_write_ble16(buf, insn, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		return;
	}
	}
}

/**
 * \brief Patches the field of a MIPS relocation.
 *
 * A relocation of n64 composes up to three operations: each one after the first
 * takes the value of the previous one as its addend and the special symbol of
 * the relocation as its symbol, and only the last one is written, as in
 * `%hi(%neg(%gp_rel(f)))` (GPREL16, SUB, HI16). A field whose value does not
 * fit is left as it is.
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel The relocation.
 * \param big_endian The endianness - true if BE, false if LE
 * \param ctx The MIPS values of the relocation: gp, its GOT entry, ...
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_mips(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const RzBinElfReloc *rel, bool big_endian, const MipsRelocContext *ctx, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && rel && ctx && fs);
	ut32 types[3] = { rel->type, R_MIPS_NONE, R_MIPS_NONE };
	ut64 ssym = RSS_UNDEF;
	if (ctx->is_64) {
		types[0] = ELF64_MIPS_R_TYPE(rel->type);
		types[1] = ELF64_MIPS_R_TYPE2(rel->type);
		types[2] = ELF64_MIPS_R_TYPE3(rel->type);
		ssym = ELF64_MIPS_R_SSYM(rel->type);
	}
	size_t count = types[2] != R_MIPS_NONE ? 3 : types[1] != R_MIPS_NONE ? 2
									     : 1;

	RelocFormularSymbols op_fs = *fs;
	MipsRelocContext op_ctx = *ctx;
	MipsField field;
	for (size_t i = 0; i < count; i++) {
		if (!mips_reloc_field(types[i], rel, &op_ctx, &op_fs, &field)) {
			UNHANDL_DEF("MIPS", types[i]);
			return;
		}
		if (i + 1 == count) {
			break;
		}
		// The next operation adds the special symbol to this value.
		op_fs.A = field.value;
		switch (ssym) {
		case RSS_GP:
			op_fs.S = ctx->gp;
			break;
		case RSS_GP0:
			op_fs.S = ctx->gp0;
			break;
		case RSS_LOC:
			op_fs.S = fs->P;
			break;
		default:
			op_fs.S = 0;
			break;
		}
		op_ctx.local = false;
		op_ctx.gp_disp = false;
	}
	if (field.kind != MIPS_FIELD_NONE && mips_field_fits(&field)) {
		mips_field_write(buf_patched, patch_addr, big_endian, &field);
	}
}

// For arm group relocations related to ALU instructions
static ut32 convert_alu_group_mask(ut32 X, int n) {
	ut32 residual = X;
	ut32 encoded_g_n = 0;

	for (int current_n = 0; current_n <= n; current_n++) {
		if (residual == 0) {
			encoded_g_n = 0;
		} else {
			int msb = 31;
			while (msb > 0 && !(residual & (1U << msb))) {
				msb--;
			}

			int shift = msb - 7;
			if (shift < 0)
				shift = 0;
			if (shift % 2 != 0)
				shift++; // the rotation is even, so round up to keep the msb

			ut32 g_n = residual & (0xFF << shift);

			ut32 imm8 = g_n >> shift;
			ut32 rot = (shift == 0) ? 0 : (32 - shift) / 2;
			encoded_g_n = imm8 | (rot << 8);

			if (current_n == n) {
				return encoded_g_n;
			}

			residual &= ~g_n;
		}
	}

	return encoded_g_n;
}

// For arm group relocations not related to ALU instructions
static ut32 convert_ldr_group_mask(ut32 X, int n) {
	ut32 residual = X;

	for (int current_n = 0; current_n <= n; current_n++) {
		if (current_n == n) {
			return residual;
		}

		int msb = 31;
		while (msb > 0 && !(residual & (1U << msb))) {
			msb--;
		}

		int shift = msb - 7;
		if (shift < 0)
			shift = 0;
		if (shift % 2 != 0)
			shift++; // the rotation is even, so round up to keep the msb

		ut32 g_n = residual & (0xFF << shift);
		residual &= ~g_n;
	}

	return 0;
}

/** A C6000 fetch packet, which PC-relative branches are measured from. */
#define C6000_FETCH_PACKET_SIZE 32

/**
 * \brief How a C6000 relocation's field sits inside its container.
 *
 * SPRAB89 Table 13-6 gives each relocation a field as [CS, O, FS]: the size of
 * the addressable container at r_offset, the offset of the field within it, and
 * the field's size. The relocated value is scaled down by \p scale before it is
 * deposited, which is how the branch and base-relative forms encode a target
 * that is known to be aligned.
 */
typedef struct {
	ut8 container; ///< CS, in bits: 8, 16 or 32
	ut8 offset; ///< O, the field's least-significant bit within the container
	ut8 size; ///< FS, the field's width in bits
	ut8 scale; ///< right shift applied to the result before it is deposited
	bool high; ///< deposit the upper half of the result rather than the low one
} C6000RelocField;

/**
 * \brief The field layout of \p type, or NULL when it has none to patch.
 *
 * Only the static relocations are described. The GOT, DSBT and thread-local
 * forms need a dynamic loader's view of the image rather than the file's, and
 * R_C6000_COPY moves bytes at load time rather than editing a field.
 */
static const C6000RelocField *c6000_reloc_field(ut32 type) {
	// clang-format off
	static const C6000RelocField abs32     = { 32, 0, 32, 0, false };
	static const C6000RelocField abs16     = { 16, 0, 16, 0, false };
	static const C6000RelocField abs8      = { 8, 0, 8, 0, false };
	static const C6000RelocField pcr_s21   = { 32, 7, 21, 2, false };
	static const C6000RelocField pcr_s12   = { 32, 16, 12, 2, false };
	static const C6000RelocField pcr_s10   = { 32, 13, 10, 2, false };
	static const C6000RelocField pcr_s7    = { 32, 16, 7, 2, false };
	static const C6000RelocField f16_lo    = { 32, 7, 16, 0, false };
	static const C6000RelocField f16_hi    = { 32, 7, 16, 0, true };
	static const C6000RelocField u15_b     = { 32, 8, 15, 0, false };
	static const C6000RelocField u15_h     = { 32, 8, 15, 1, false };
	static const C6000RelocField u15_w     = { 32, 8, 15, 2, false };
	static const C6000RelocField l16_h     = { 32, 7, 16, 1, false };
	static const C6000RelocField l16_w     = { 32, 7, 16, 2, false };
	static const C6000RelocField prel31    = { 32, 0, 31, 1, false };
	// clang-format on
	switch (type) {
	case R_C6000_ABS32:
	case R_C6000_JUMP_SLOT:
	case R_C6000_EHTYPE: return &abs32;
	case R_C6000_ABS16: return &abs16;
	case R_C6000_ABS8: return &abs8;
	case R_C6000_PCR_S21: return &pcr_s21;
	case R_C6000_PCR_S12: return &pcr_s12;
	case R_C6000_PCR_S10: return &pcr_s10;
	case R_C6000_PCR_S7: return &pcr_s7;
	case R_C6000_ABS_S16:
	case R_C6000_ABS_L16:
	case R_C6000_SBR_S16:
	case R_C6000_SBR_L16_B:
	case R_C6000_PCR_L16: return &f16_lo;
	case R_C6000_ABS_H16:
	case R_C6000_SBR_H16_B:
	case R_C6000_SBR_H16_H:
	case R_C6000_SBR_H16_W:
	case R_C6000_PCR_H16: return &f16_hi;
	case R_C6000_SBR_U15_B: return &u15_b;
	case R_C6000_SBR_U15_H: return &u15_h;
	case R_C6000_SBR_U15_W: return &u15_w;
	case R_C6000_SBR_L16_H: return &l16_h;
	case R_C6000_SBR_L16_W: return &l16_w;
	case R_C6000_PREL31: return &prel31;
	default: return NULL;
	}
}

/**
 * \brief Patch one TMS320C6000 relocation.
 *
 * The value comes from SPRAB89 Table 13-5 -- S+A for the absolute forms, S+A-P
 * for the PC-relative branches, S+A-B against the static base for the
 * base-relative ones -- and is deposited into the field Table 13-6 gives for
 * the type, leaving the rest of the instruction word alone.
 *
 * \param buf_patched Image being patched.
 * \param patch_addr Address of the container to edit.
 * \param rel The relocation.
 * \param big_endian Byte order of the image.
 * \param fs Values the relocation formula is computed from.
 */
static void patch_reloc_c6000(RZ_INOUT RzBuffer *buf_patched, ut64 patch_addr,
	const RzBinElfReloc *rel, bool big_endian, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && rel && fs);
	const C6000RelocField *f = c6000_reloc_field(rel->type);
	if (!f) {
		return;
	}
	ut64 val = 0;
	switch (rel->type) {
	case R_C6000_PCR_S21:
	case R_C6000_PCR_S12:
	case R_C6000_PCR_S10:
	case R_C6000_PCR_S7:
		// branches are relative to the fetch packet the branch sits in, not to
		// the instruction, so the place is rounded down to the packet
		val = fs->S + fs->A - (fs->P & ~(ut64)(C6000_FETCH_PACKET_SIZE - 1));
		break;
	case R_C6000_PREL31: val = fs->S + fs->A - fs->P; break;
	case R_C6000_PCR_H16:
	case R_C6000_PCR_L16: val = fs->S + fs->A - fs->P; break;
	case R_C6000_SBR_U15_B:
	case R_C6000_SBR_U15_H:
	case R_C6000_SBR_U15_W:
	case R_C6000_SBR_S16:
	case R_C6000_SBR_L16_B:
	case R_C6000_SBR_L16_H:
	case R_C6000_SBR_L16_W:
	case R_C6000_SBR_H16_B:
	case R_C6000_SBR_H16_H:
	case R_C6000_SBR_H16_W:
	case R_C6000_EHTYPE: val = fs->S + fs->A - fs->B; break;
	default: val = fs->S + fs->A; break;
	}
	val >>= f->scale;
	if (f->high) {
		val >>= 16; // the H16 forms carry the upper half of the same result
	}

	ut8 buf[4] = { 0 };
	ut32 nbytes = f->container / 8;
	if (rz_buf_read_at(buf_patched, patch_addr, buf, nbytes) != (int)nbytes) {
		return;
	}
	ut32 mask = f->size >= 32 ? UT32_MAX : (((ut32)1 << f->size) - 1);
	ut32 field = ((ut32)val & mask) << f->offset;
	if (nbytes == 4) {
		ut32 word = rz_read_ble32(buf, big_endian);
		word = (word & ~(mask << f->offset)) | field;
		rz_write_ble32(buf, word, big_endian);
	} else if (nbytes == 2) {
		ut16 word = rz_read_ble16(buf, big_endian);
		word = (word & ~(mask << f->offset)) | field;
		rz_write_ble16(buf, word, big_endian);
	} else {
		buf[0] = (buf[0] & ~(mask << f->offset)) | field;
	}
	rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
}

/**
 * \brief Field layout of a C28x relocation.
 *
 * A container is one or two 16-bit words, and \p offset counts bits in the
 * first. SPRAC71C Table 11-6 covers only some types and omits the DP scaling,
 * so the layouts were measured: reference an external symbol, link it at a
 * known address with lnk2000, and diff against the relocatable object.
 */
typedef struct {
	ut8 container; ///< bits of the first word this occupies: 16 or 32
	ut8 offset; ///< least-significant bit of the field within that word
	ut8 size; ///< field width in bits
	ut8 scale; ///< right shift applied to the result before it is deposited
	bool split22; ///< 22-bit form: high six bits here, low sixteen in the next word
} C28xRelocField;

/**
 * \brief The field layout of \p type, or NULL when it has none to patch.
 *
 * NEGWORD, NEGBYTE and ABS13_SE16 compute something the generic S+A machinery
 * does not express, and are left alone rather than patched wrongly.
 */
static const C28xRelocField *c28x_reloc_field(ut32 type) {
	// clang-format off
	static const C28xRelocField abs32   = { 32, 0, 32, 0, false };
	static const C28xRelocField abs16   = { 16, 0, 16, 0, false };
	static const C28xRelocField abs8    = { 16, 0,  8, 0, false };
	static const C28xRelocField abslo6  = { 16, 0,  6, 0, false };
	static const C28xRelocField abslo7  = { 16, 0,  7, 0, false };
	static const C28xRelocField abs22   = { 16, 0,  6, 16, true };
	// DP holds a page: an address is (DP << 6) | 6bit, so DP is addr >> 6
	static const C28xRelocField dp_hi16 = { 16, 0, 16, 6, false };
	static const C28xRelocField pcrel16 = { 16, 0, 16, 0, false };
	static const C28xRelocField pcrel8  = { 16, 0,  8, 0, false };
	// clang-format on
	switch (type) {
	case R_C28X_ABS32: return &abs32;
	case R_C28X_ABS16: return &abs16;
	case R_C28X_ABS8: return &abs8;
	case R_C28X_ABSLO6: return &abslo6;
	case R_C28X_ABSLO7: return &abslo7;
	case R_C28X_ABS22:
	case R_C28X_ABS22_BR: return &abs22;
	case R_C28X_DP_HI16: return &dp_hi16;
	case R_C28X_PCREL16: return &pcrel16;
	case R_C28X_PCREL8: return &pcrel8;
	default: return NULL;
	}
}

/**
 * \brief Patch one TMS320C28x relocation.
 *
 * The value is S+A, or S+A-P for the PC-relative types, shifted right by the
 * field's scale and deposited into the field c28x_reloc_field() gives. The
 * 22-bit form also writes the low sixteen bits of the value to the next word.
 *
 * \param buf_patched Image being patched.
 * \param patch_addr Address of the container to edit.
 * \param rel The relocation.
 * \param big_endian Byte order of the image.
 * \param fs Values the relocation formula is computed from.
 */
static void patch_reloc_c28x(RZ_INOUT RzBuffer *buf_patched, ut64 patch_addr,
	const RzBinElfReloc *rel, bool big_endian, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && rel && fs);
	const C28xRelocField *f = c28x_reloc_field(rel->type);
	if (!f) {
		return;
	}
	ut64 result;
	switch (rel->type) {
	case R_C28X_PCREL16:
	case R_C28X_PCREL8:
		result = fs->S + fs->A - fs->P;
		break;
	default:
		result = fs->S + fs->A;
		break;
	}
	ut64 val = result >> f->scale;

	ut8 buf[4] = { 0 };
	ut32 nbytes = f->container / 8;
	if (rz_buf_read_at(buf_patched, patch_addr, buf, nbytes) != (int)nbytes) {
		return;
	}
	ut32 mask = f->size >= 32 ? UT32_MAX : (((ut32)1 << f->size) - 1);
	if (nbytes == 4) {
		ut32 word = rz_read_ble32(buf, big_endian);
		word = (word & ~mask) | ((ut32)val & mask);
		rz_write_ble32(buf, word, big_endian);
	} else {
		ut16 word = rz_read_ble16(buf, big_endian);
		word = (word & ~(ut16)(mask << f->offset)) |
			(ut16)(((ut32)val & mask) << f->offset);
		rz_write_ble16(buf, word, big_endian);
	}
	rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);

	if (f->split22) {
		// the low sixteen bits of the same result live in the following word
		ut8 lo[2] = { 0 };
		rz_write_ble16(lo, (ut16)(result & 0xffff), big_endian);
		rz_buf_write_at(buf_patched, patch_addr + 2, lo, sizeof(lo));
	}
}

/**
 * \brief Whether \p rel is against a defined Arm function.
 *
 * Only then is the state of the target known, as an import may be either.
 */
static bool arm_reloc_targets_arm_func(ELFOBJ *bin, const RzBinElfReloc *rel) {
	if (rel->thumb || Elf_(rz_bin_elf_get_import)(bin, rel->sym)) {
		return false;
	}
	RzBinElfSymbol *symbol = Elf_(rz_bin_elf_get_symbol)(bin, rel->sym);
	return symbol && RZ_STR_EQ(symbol->type, RZ_BIN_TYPE_FUNC_STR);
}

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols are not yet implemented
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel The relocation elf structure.
 * \param big_endian The endianness - true if BE, false if LE
 * \param arm_func Whether the target is a defined Arm function, see arm_reloc_targets_arm_func()
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_arm(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const RzBinElfReloc *rel, bool big_endian, bool arm_func, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && rel && fs);
	ut16 keephw1 = 0, keephw2 = 0;
	ut32 keep = 0;
	ut32 nbytes = 4;
	ut8 buf[4] = { 0 };
	ut64 val = 0;
	ut16 offset = 0;
	ut32 u_bit = 0;
	ut64 abs_val = 0;
	bool T = rel->thumb;

	switch (rel->type) {
	case R_ARM_NONE:
	case R_ARM_V4BX:
		return;
	case R_ARM_THM_JUMP24:
		/* fall-thru */
	case R_ARM_THM_CALL:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);
		if (rel->type == R_ARM_THM_CALL && T) {
			keephw2 |= 0x1000; // BL, as a BLX would switch to Arm
		} else if (rel->type == R_ARM_THM_CALL && arm_func) {
			keephw2 &= ~0x1000; // BLX, as a BL would stay in Thumb
		}
		if (keephw2 & 0x1000) {
			val = ((fs->S + fs->A) | T) - fs->P;
		} else {
			// BLX branches from the word-aligned PC.
			val = fs->S + fs->A - (fs->P & ~3ULL);
		}

		ut32 s = (val >> 24) & 1;
		ut32 i1 = (val >> 23) & 1;
		ut32 i2 = (val >> 22) & 1;

		ut32 j1 = (i1 == s);
		ut32 j2 = (i2 == s);

		rz_write_ble16(&buf[0],
			(keephw1 & 0xF800) |
				(s << 10) |
				((val >> 12) & 0x03FF),
			big_endian);

		rz_write_ble16(&buf[2],
			(keephw2 & 0xD000) |
				(j1 << 13) |
				(j2 << 11) |
				((val >> 1) & 0x07FF),
			big_endian);

		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_ABS32:
	case R_ARM_TARGET1:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = (fs->S + fs->A) | T;
		rz_write_ble32(buf, val, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_REL32:
		val = ((fs->S + fs->A) | T) - fs->P;
		rz_write_ble32(buf, val, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_PC24:
	/* fall through */
	case R_ARM_PLT32:
	/* fall through */
	case R_ARM_CALL:
	/* fall through */
	case R_ARM_JUMP24:
		val = ((fs->S + fs->A) | T) - fs->P;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		if (rel->type == R_ARM_CALL && arm_func) {
			keep = 0xEB000000; // BL, as a BLX would switch to Thumb
		} else if ((keep >> 28) == 0xF || (rel->type == R_ARM_CALL && T)) {
			// BLX, which switches to Thumb, takes bit 1 of the offset as H.
			keep = 0xFA000000 | rz_bits_extract(val, 1, 1) << 24;
		} else {
			keep &= 0xFF000000;
		}
		rz_write_ble32(buf, keep | rz_bits_extract(val, 2, 24), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_MOVW_PREL_NC:
		val = ((fs->S + fs->A) | T) - fs->P;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0x000F0FFF, val);
		break;

	case R_ARM_THM_MOVW_PREL_NC:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);

		val = ((fs->S + fs->A) | T) - fs->P;

		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);

		keephw1 = (keephw1 & 0xFBF0) |
			((val >> 12) & 0x000F) | // imm4
			(((val >> 11) & 0x1) << 10); // i

		keephw2 = (keephw2 & 0x8F00) |
			(((val >> 8) & 0x7) << 12) | // imm3
			(val & 0x00FF); // imm8

		rz_write_ble16(&buf[0], keephw1, big_endian);
		rz_write_ble16(&buf[2], keephw2, big_endian);

		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_THM_JUMP19:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);

		val = ((fs->S + fs->A) | T) - fs->P;

		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);

		keephw1 = (keephw1 & 0xFB80) |
			((val >> 10) & 0x0400) | // S
			((val >> 12) & 0x003F); // imm6

		keephw2 = (keephw2 & 0xD000) |
			(((val >> 18) & 1) << 13) | // J1
			(((val >> 19) & 1) << 11) | // J2
			((val >> 1) & 0x07FF); // imm11

		rz_write_ble16(&buf[0], keephw1, big_endian);
		rz_write_ble16(&buf[2], keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_THM_ALU_PREL_11_0:
		val = ((fs->S + fs->A) | T) - (fs->P & 0xFFFFFFFC);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);
		abs_val = val;
		ut32 add_sub_hw1;
		if (abs_val >> 63) {
			abs_val = ~abs_val + 1;
			add_sub_hw1 = 0xf2af; // SUB form
		} else {
			add_sub_hw1 = 0xf20f; // ADD form
		}

		ut32 Rd = keephw2 & 0x0F00;

		ut32 i = (abs_val >> 11) & 1;
		ut32 imm3 = (abs_val >> 8) & 0x7;
		ut32 imm8 = abs_val & 0xFF;

		keephw1 = add_sub_hw1 | (i << 10);
		keephw2 = (imm3 << 12) | Rd | imm8;

		ut8 out[4];
		rz_write_ble16(out, keephw1, big_endian);
		rz_write_ble16(out + 2, keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, out, 4);
		break;

	case R_ARM_ABS16:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A;
		rz_write_ble16(buf, (val & 0xFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_ABS12:
		val = fs->S + fs->A;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0xFFF, val);
		break;

	case R_ARM_THM_ABS5:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = ((fs->S + fs->A) & 0x7C) >> 2;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw1 = (keephw1 & 0xF83F) |
			(val << 6);
		rz_write_ble16(buf, keephw1, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_ABS8:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A;
		rz_write_ble8(buf, (val & 0xFF));
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_SBREL32:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = ((fs->S + fs->A) | T) - fs->B;
		rz_write_ble32(buf, val, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_THM_PC8:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A - (fs->P & 0xFFFFFFFC);
		val = (val & 0x3FC) >> 2;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw1 = (keephw1 & 0xFF00) | val;
		rz_write_ble16(buf, keephw1, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_GOTOFF32:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = ((fs->S + fs->A) | T) - fs->GOT;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_BASE_PREL:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->B + fs->A - fs->P;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_GOT_BREL:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->G + fs->A;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_BASE_ABS:
		val = fs->B + fs->A;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_PREL31:
		val = ((fs->S + fs->A) | T) - fs->P;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0x7FFFFFFF, val);
		break;

	case R_ARM_MOVW_ABS_NC:
		// val = imm4:imm12
		val = ((fs->S + fs->A) | T) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0x000F0FFF, val);
		break;

	case R_ARM_MOVT_ABS:
		// val = imm4:imm12
		val = (fs->S + fs->A) >> 16;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0x000F0FFF, val);
		break;

	case R_ARM_MOVT_PREL:
		// val = imm4:imm12
		val = (fs->S + fs->A - fs->P) >> 16;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0x000F0FFF, val);
		break;

	case R_ARM_THM_MOVW_ABS_NC:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		// val = imm4:i:imm3:imm8
		val = ((fs->S + fs->A) | T) & 0xFFFF;
		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);

		keephw1 = (keephw1 & 0xFBF0) |
			((val >> 1) & 0x0400) | // i
			((val >> 12) & 0x000F); // imm4

		keephw2 = (keephw2 & 0x8F00) |
			((val << 4) & 0x7000) | // imm3
			(val & 0x00FF); // imm8

		rz_write_ble16(&buf[0], keephw1, big_endian);
		rz_write_ble16(&buf[2], keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_THM_MOVT_ABS:
	case R_ARM_THM_MOVT_PREL:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);

		if (rel->type == R_ARM_THM_MOVT_PREL) {
			val = (fs->S + fs->A - fs->P) >> 16;
		} else {
			val = (fs->S + fs->A) >> 16;
		}

		keephw1 = (keephw1 & 0xFBF0) |
			(((val >> 11) & 1) << 10) |
			((val >> 12) & 0x000F);

		keephw2 = (keephw2 & 0x8F00) |
			(((val >> 8) & 0x7) << 12) |
			(val & 0x00FF);

		rz_write_ble16(&buf[0], keephw1, big_endian);
		rz_write_ble16(&buf[2], keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_THM_JUMP6:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		// val = i:imm5
		val = ((fs->S + fs->A - fs->P) & 0x7E) >> 1;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw1 = (keephw1 & 0xFD07) |
			((val << 4) & 0x0200) | // i
			((val << 3) & 0x00F8); // imm5
		rz_write_ble16(buf, keephw1, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_THM_PC12:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);

		val = fs->S + fs->A - (fs->P & 0xFFFFFFFC);

		u_bit = 0x80;

		if (val >> 63) {
			u_bit = 0;
			val = ~val + 1;
		}
		keephw1 = (keephw1 & 0xFF7F) | u_bit;
		keephw2 = (keephw2 & 0xF000) | (val & 0x0FFF);

		rz_write_ble16(&buf[0], keephw1, big_endian);
		rz_write_ble16(&buf[2], keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_ABS32_NOI:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_ARM_REL32_NOI:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A - fs->P;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_MOVW_BREL:
		/* fall through */
	case R_ARM_MOVW_BREL_NC:
		// val = imm4:imm12
		val = (((fs->S + fs->A) | T) - fs->B) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0x000F0FFF, val);
		break;

	case R_ARM_MOVT_BREL:
		val = (fs->S + fs->A - fs->B) >> 16;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0x000F0FFF, val);
		break;

	case R_ARM_THM_MOVW_BREL:
		/* fall through */
	case R_ARM_THM_MOVW_BREL_NC:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		// val = imm4:i:imm3:imm8
		val = (((fs->S + fs->A) | T) - fs->B) & 0xFFFF;
		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);

		keephw1 = (keephw1 & 0xFBF0) |
			((val >> 1) & 0x0400) | // i
			((val >> 12) & 0x000F); // imm4

		keephw2 = (keephw2 & 0x8F00) |
			((val << 4) & 0x7000) | // imm3
			(val & 0x00FF); // imm8

		rz_write_ble16(&buf[0], keephw1, big_endian);
		rz_write_ble16(&buf[2], keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_THM_MOVT_BREL:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		// val = imm4:i:imm3:imm8
		val = (fs->S + fs->A - fs->B) >> 16;
		keephw1 = rz_read_ble16(&buf[0], big_endian);
		keephw2 = rz_read_ble16(&buf[2], big_endian);

		keephw1 = (keephw1 & 0xFBF0) |
			((val >> 1) & 0x0400) | // i
			((val >> 12) & 0x000F); // imm4

		keephw2 = (keephw2 & 0x8F00) |
			((val << 4) & 0x7000) | // imm3
			(val & 0x00FF); // imm8

		rz_write_ble16(&buf[0], keephw1, big_endian);
		rz_write_ble16(&buf[2], keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_GOT_PREL:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->G + fs->GOT + fs->A - fs->P;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_ARM_GOT_ABS:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->G + fs->GOT + fs->A;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_THM_GOT_BREL12:
		/* fall through */
	case R_ARM_TLS_IE12GP:
		/* fall through */
	case R_ARM_GOT_BREL12:
		// val = imm12
		val = (fs->G + fs->A) & 0xFFF; // G(S) + A - GOT_ORG
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0xFFF, val);
		break;

	case R_ARM_GOTOFF12:
		// val = imm12
		val = (fs->S + fs->A - fs->GOT) & 0xFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, 0xFFF, val);
		break;

	case R_ARM_THM_JUMP11:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		// val = imm11
		val = ((fs->S + fs->A - fs->P) & 0xFFE) >> 1;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw1 = (keephw1 & 0xF800) | val;
		rz_write_ble16(buf, keephw1, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_THM_JUMP8:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		// val - imm8
		val = ((fs->S + fs->A - fs->P) & 0x1FE) >> 1;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw1 = (keephw1 & 0xFF00) | val;
		rz_write_ble16(buf, keephw1, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_TLS_GD32:
		/* fall through */
	case R_ARM_TLS_LDM32:
		/* fall through */
	case R_ARM_TLS_IE32:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->G + fs->GOT + fs->A - fs->P;
		rz_write_ble32(buf, (val & 0xFFFFFFFF), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;

	case R_ARM_ALU_PC_G0:
		/* fall through */
	case R_ARM_ALU_PC_G0_NC:
		/* fall through */
	case R_ARM_ALU_SB_G0_NC:
		/* fall through */
	case R_ARM_ALU_SB_G0:
		if (rel->type == R_ARM_ALU_SB_G0 || rel->type == R_ARM_ALU_SB_G0_NC) {
			val = ((fs->S + fs->A) | T) - fs->B;
		} else {
			val = ((fs->S + fs->A) | T) - fs->P;
		}
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0x00400000;
			abs_val = ~abs_val + 1;
		}
		offset = convert_alu_group_mask(abs_val, 0);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF0FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_ALU_PC_G1:
		/* fall through */
	case R_ARM_ALU_PC_G1_NC:
		/* fall through */
	case R_ARM_ALU_SB_G1_NC:
		/* fall through */
	case R_ARM_ALU_SB_G1:
		if (rel->type == R_ARM_ALU_SB_G1 || rel->type == R_ARM_ALU_SB_G1_NC) {
			val = ((fs->S + fs->A) | T) - fs->B;
		} else {
			val = ((fs->S + fs->A) | T) - fs->P;
		}
		u_bit = 0x00800000;
		abs_val = val;
		if (abs_val >> 63) {
			u_bit = 0x00400000;
			abs_val = ~abs_val + 1;
		}
		offset = convert_alu_group_mask(abs_val, 1);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF0FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_ALU_PC_G2:
		/* fall through */
	case R_ARM_ALU_SB_G2:
		if (rel->type == R_ARM_ALU_SB_G2) {
			val = ((fs->S + fs->A) | T) - fs->B;
		} else {
			val = ((fs->S + fs->A) | T) - fs->P;
		}
		abs_val = val;
		u_bit = 0x00800000;
		if (abs_val >> 63) {
			u_bit = 0x00400000;
			abs_val = ~abs_val + 1;
		}
		offset = convert_alu_group_mask(abs_val, 2);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF0FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDR_PC_G0:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 0);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDR_SB_G0:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 0);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDR_PC_G1:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 1);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDR_SB_G1:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 1);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDR_PC_G2:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 2);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDR_SB_G2:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 2);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF000) | u_bit | offset), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDRS_PC_G0:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 0);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF0F0) | u_bit | ((offset & 0xF0) << 4) | (offset & 0x0F)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDRS_SB_G0:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 0);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF0F0) | u_bit | ((offset & 0xF0) << 4) | (offset & 0x0F)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDRS_PC_G1:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 1);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF0F0) | u_bit | ((offset & 0xF0) << 4) | (offset & 0x0F)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDRS_SB_G1:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 1);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF0F0) | u_bit | ((offset & 0xF0) << 4) | (offset & 0x0F)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDRS_PC_G2:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 2);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF0F0) | u_bit | ((offset & 0xF0) << 4) | (offset & 0x0F)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDRS_SB_G2:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 2);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FF0F0) | u_bit | ((offset & 0xF0) << 4) | (offset & 0x0F)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDC_PC_G0:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 0);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FFF00) | u_bit | (offset >> 2)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDC_SB_G0:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 0);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FFF00) | u_bit | (offset >> 2)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDC_PC_G1:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 1);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FFF00) | u_bit | (offset >> 2)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDC_SB_G1:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 1);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FFF00) | u_bit | (offset >> 2)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDC_PC_G2:
		val = fs->S + fs->A - fs->P;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 2);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FFF00) | u_bit | (offset >> 2)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_LDC_SB_G2:
		val = fs->S + fs->A - fs->B;
		abs_val = val;
		u_bit = 0x00800000;
		if (val >> 63) {
			u_bit = 0;
			abs_val = ~abs_val + 1;
		}
		offset = convert_ldr_group_mask(abs_val, 2);
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian);
		rz_write_ble32(buf, ((keep & 0xFF7FFF00) | u_bit | (offset >> 2)), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_THM_ALU_ABS_G0_NC:
		val = (fs->S + fs->A) | T;
		rz_buf_read_at(buf_patched, patch_addr, buf, 2);
		keep = rz_read_ble16(buf, big_endian);

		keep = (keep & 0xFF00) | (val & 0xFF);
		rz_write_ble16(buf, (ut16)keep, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;

	case R_ARM_THM_ALU_ABS_G1_NC:
		val = fs->S + fs->A;
		rz_buf_read_at(buf_patched, patch_addr, buf, 2);
		keep = rz_read_ble16(buf, big_endian);

		keep = (keep & 0xFF00) | ((val >> 8) & 0xFF);
		rz_write_ble16(buf, (ut16)keep, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;

	case R_ARM_THM_ALU_ABS_G2_NC:
		val = fs->S + fs->A;
		rz_buf_read_at(buf_patched, patch_addr, buf, 2);
		keep = rz_read_ble16(buf, big_endian);

		keep = (keep & 0xFF00) | ((val >> 16) & 0xFF);
		rz_write_ble16(buf, (ut16)keep, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;

	case R_ARM_THM_ALU_ABS_G3:
		val = fs->S + fs->A;
		rz_buf_read_at(buf_patched, patch_addr, buf, 2);
		keep = rz_read_ble16(buf, big_endian);

		keep = (keep & 0xFF00) | ((val >> 24) & 0xFF);
		rz_write_ble16(buf, (ut16)keep, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;

	/*
		The following relocations are for Branch Future instructions in Armv8.1-M Mainline.
		Check the docs: https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst#56114armv81-m-mainline-branch-future-relocations
	 */
	case R_ARM_THM_BF16:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = (fs->S + fs->A - fs->P) & 0x0001FFFE;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw2 = rz_read_ble16(buf + 2, big_endian);
		// insn[10:1] = (val >> 2) & 0x3FF
		// insn[11] = (val >> 1) & 0x1
		// insn[20:16] = val >> 12
		keephw1 = (keephw1 & 0xF800) | ((val >> 2) & 0x3FF) | (((val >> 1) & 0x1) << 11);
		keephw2 = (keephw2 & 0xFFE0) | ((val >> 12) & 0x1F);

		rz_write_ble16(buf, keephw1, big_endian);
		rz_write_ble16(buf + 2, keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_THM_BF12:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A - fs->P;
		val = val & 0x00001FFE;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw2 = rz_read_ble16(buf + 2, big_endian);
		// insn[10:1] = (val >> 2) & 0x3FF
		// insn[11] = (val >> 1) & 0x1
		// insn[16] = val >> 12
		keephw1 = (keephw1 & 0xF800) | ((val >> 2) & 0x3FF) | (((val >> 1) & 0x1) << 11);
		keephw2 = (keephw2 & 0xFFFE) | ((val >> 12) & 0x1);

		rz_write_ble16(buf, keephw1, big_endian);
		rz_write_ble16(buf + 2, keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_ARM_THM_BF18:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A - fs->P;
		val = val & 0x0007FFFE;
		keephw1 = rz_read_ble16(buf, big_endian);
		keephw2 = rz_read_ble16(buf + 2, big_endian);
		// insn[10:1] = (val >> 2) & 0x3FF
		// insn[11] = (val >> 1) & 0x1
		// insn[22:16] = val >> 12
		keephw1 = (keephw1 & 0xF800) | ((val >> 2) & 0x3FF) | (((val >> 1) & 0x1) << 11);
		keephw2 = (keephw2 & 0xFF80) | ((val >> 12) & 0x7F);

		rz_write_ble16(buf, keephw1, big_endian);
		rz_write_ble16(buf + 2, keephw2, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	default:
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		val = fs->S + fs->A;
		rz_write_ble32(buf, val, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	}
}

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols are not yet implemented
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel The relocation elf structure.
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_arm64(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const RzBinElfReloc *rel, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && rel && fs);

// Take the PAGE component of an address or offset.
#define PG(x)         ((x) & ~0xFFFULL)
#define PG_OFFSET(x)  ((x) & 0xFFFULL)
#define ADR_IMM_MASK1 (((1U << 2) - 1) << 29)
#define ADR_IMM_MASK2 (((1U << 19) - 1) << 5)
#define ADR_IMM_MASK3 (((1U << 19) - 1) << 2)
#define ADR_IMM_MASK  (ADR_IMM_MASK1 | ADR_IMM_MASK2)

	ut32 keep = 0;
	ut8 buf[8] = { 0 };
	ut64 val = 0;
	bool big_endian = false;

#define MOVW_IMM_MASK (0xFFFFU << 5) // bits [20:5]
#define MOVW_HW_MASK  (0x3U << 21) // bits [22:21]
#define MOVW_OPC_MASK (0x3U << 29) // bits [30:29]

// Branch instruction masks
#define BRANCH_IMM26_MASK 0x3FFFFFFU // bits [25:0]
#define BRANCH_IMM19_MASK (0x7FFFFU << 5) // bits [23:5]
#define BRANCH_IMM14_MASK (0x3FFFU << 5) // bits [18:5]

// LD/ST instruction masks
#define LDST_IMM12_MASK (0xFFFU << 10) // bits [21:10]

// ADD instruction mask
#define ADD_IMM12_MASK (0xFFFU << 10) // bits [21:10]

	switch (rel->type) {
	case R_AARCH64_NONE:
		return;

	case R_AARCH64_ABS16:
	case R_AARCH64_P32_ABS16:
		// S + A
		val = fs->S + fs->A;
		rz_write_le16(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;

	case R_AARCH64_ABS32:
	case R_AARCH64_P32_ABS32:
		// S + A
		val = fs->S + fs->A;
		rz_write_le32(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_ABS64:
		// S + A
		val = fs->S + fs->A;
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;

	case R_AARCH64_PREL16:
	case R_AARCH64_P32_PREL16:
		// S + A - P
		val = fs->S + fs->A - fs->P;
		rz_write_le16(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;

	case R_AARCH64_PREL32:
	case R_AARCH64_P32_PREL32:
		// S + A - P
		val = fs->S + fs->A - fs->P;
		rz_write_le32(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_PREL64:
		// S + A - P
		val = fs->S + fs->A - fs->P;
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;

	case R_AARCH64_PLT32:
	case R_AARCH64_P32_PLT32:
		// S + A - P
		val = fs->S + fs->A - fs->P;
		rz_write_le32(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_UABS_G0:
	case R_AARCH64_P32_MOVW_UABS_G0:
	case R_AARCH64_MOVW_UABS_G0_NC:
	case R_AARCH64_P32_MOVW_UABS_G0_NC:
		// Set MOV[KZ] immediate to bits [15:0] of (S + A)
		val = (fs->S + fs->A) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_UABS_G1:
	case R_AARCH64_P32_MOVW_UABS_G1:
	case R_AARCH64_MOVW_UABS_G1_NC:
		// Set MOV[KZ] immediate to bits [31:16] of (S + A)
		val = ((fs->S + fs->A) >> 16) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_UABS_G2:
	case R_AARCH64_MOVW_UABS_G2_NC:
		// Set MOV[KZ] immediate to bits [47:32] of (S + A)
		val = ((fs->S + fs->A) >> 32) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_UABS_G3:
		// Set MOV[KZ] immediate to bits [63:48] of (S + A)
		val = ((fs->S + fs->A) >> 48) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_SABS_G0:
	case R_AARCH64_P32_MOVW_SABS_G0:
		// Set MOV[NZ] immediate using bits [15:0] of (S + A)
		// If X >= 0: MOVZ (opc=10), if X < 0: MOVN (opc=00) with NOT(bits)
		val = fs->S + fs->A;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			// MOVZ: opc = 10
			rz_write_ble32(buf, keep | (0x2U << 29) | (((val & 0xFFFF) << 5)), big_endian);
		} else {
			// MOVN: opc = 00, immediate = NOT(bits)
			rz_write_ble32(buf, keep | (0x0U << 29) | ((((~val) & 0xFFFF) << 5)), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_SABS_G1:
		// Set MOV[NZ] immediate using bits [31:16] of (S + A)
		val = fs->S + fs->A;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | ((((val >> 16) & 0xFFFF) << 5)), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | (((((~val) >> 16) & 0xFFFF) << 5)), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_SABS_G2:
		// Set MOV[NZ] immediate using bits [47:32] of (S + A)
		val = fs->S + fs->A;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | ((((val >> 32) & 0xFFFF) << 5)), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | (((((~val) >> 32) & 0xFFFF) << 5)), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_LD_PREL_LO19:
	case R_AARCH64_P32_LD_PREL_LO19:
		// Set load-literal immediate to bits [20:2] of (S + A - P)
		// LDR literal: imm19 at bits [23:5]
		val = ((st64)(fs->S + fs->A - fs->P)) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, BRANCH_IMM19_MASK, val & 0x7FFFF);
		break;

	case R_AARCH64_ADR_PREL_LO21:
	case R_AARCH64_P32_ADR_PREL_LO21:
		// Set ADR immediate to bits [20:0] of (S + A - P)
		// ADR: immlo=bits[30:29] (2 bits), immhi=bits[23:5] (19 bits)
		val = fs->S + fs->A - fs->P;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~ADR_IMM_MASK;
		// immlo = bits[1:0], immhi = bits[20:2]
		rz_write_ble32(buf, keep | ((val & 0x3) << 29) | (((val >> 2) & 0x7FFFF) << 5), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_ADR_PREL_PG_HI21:
	case R_AARCH64_P32_ADR_PREL_PG_HI21:
	/* fall-thru */
	case R_AARCH64_ADR_PREL_PG_HI21_NC:
	/* fall-thru */
	case R_AARCH64_ADR_GOT_PAGE:
	case R_AARCH64_P32_ADR_GOT_PAGE:
		// Set ADRP immediate to bits [32:12] of Page(S+A)-Page(P) or Page(G)-Page(P)
		// ADRP: immlo=bits[30:29] (2 bits), immhi=bits[23:5] (19 bits)
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~ADR_IMM_MASK;
		if (rel->type == R_AARCH64_ADR_GOT_PAGE || rel->type == R_AARCH64_P32_ADR_GOT_PAGE) {
			val = ((st64)(PG(fs->G) - PG(fs->P))) >> 12;
		} else {
			val = ((st64)(PG(fs->S + fs->A) - PG(fs->P))) >> 12;
		}
		// immlo = bits[1:0], immhi = bits[20:2]
		rz_write_ble32(buf, keep | ((val & 0x3) << 29) | (((val >> 2) & 0x7FFFF) << 5), big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_ADD_ABS_LO12_NC:
	case R_AARCH64_P32_ADD_ABS_LO12_NC:
		// Set ADD immediate to bits [11:0] of (S + A)
		// ADD immediate: imm12 at bits [21:10]
		val = PG_OFFSET(fs->S + fs->A);
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, ADD_IMM12_MASK, val & 0xFFF);
		break;

	case R_AARCH64_LDST8_ABS_LO12_NC:
	case R_AARCH64_P32_LDST8_ABS_LO12_NC:
		// Set LD/ST immediate to bits [11:0] of (S + A)
		// LD/ST: imm12 at bits [21:10]
		val = PG_OFFSET(fs->S + fs->A);
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, (val & 0xFFF) << 10);
		break;

	case R_AARCH64_LDST16_ABS_LO12_NC:
	case R_AARCH64_P32_LDST16_ABS_LO12_NC:
		// Set LD/ST immediate to bits [11:1] of (S + A)
		val = PG_OFFSET(fs->S + fs->A) >> 1;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, (val & 0xFFF) << 10);
		break;

	case R_AARCH64_LDST32_ABS_LO12_NC:
	case R_AARCH64_P32_LDST32_ABS_LO12_NC:
		// Set LD/ST immediate to bits [11:2] of (S + A)
		val = PG_OFFSET(fs->S + fs->A) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, (val & 0xFFF) << 10);
		break;

	case R_AARCH64_LDST64_ABS_LO12_NC:
	case R_AARCH64_P32_LDST64_ABS_LO12_NC:
	/* fall-thru */
	case R_AARCH64_LD64_GOT_LO12_NC:
		// Set LD/ST immediate to bits [11:3] of (S + A) or G
		if (rel->type == R_AARCH64_LD64_GOT_LO12_NC) {
			val = PG_OFFSET(fs->G) >> 3;
		} else {
			val = PG_OFFSET(fs->S + fs->A) >> 3;
		}
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, (val & 0xFFF) << 10);
		break;

	case R_AARCH64_LDST128_ABS_LO12_NC:
	case R_AARCH64_P32_LDST128_ABS_LO12_NC:
		// Set LD/ST immediate to bits [11:4] of (S + A)
		val = PG_OFFSET(fs->S + fs->A) >> 4;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, (val & 0xFFF) << 10);
		break;

	case R_AARCH64_TSTBR14:
	case R_AARCH64_P32_TSTBR14:
		// Set TBZ/TBNZ immediate to bits [15:2] of (S + A - P)
		// TBZ/TBNZ: imm14 at bits [18:5]
		val = ((st64)(fs->S + fs->A - fs->P)) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, BRANCH_IMM14_MASK, val & 0x3FFF);
		break;

	case R_AARCH64_CONDBR19:
	case R_AARCH64_P32_CONDBR19:
		// Set conditional branch immediate to bits [20:2] of (S + A - P)
		// B.cond: imm19 at bits [23:5]
		val = ((st64)(fs->S + fs->A - fs->P)) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, BRANCH_IMM19_MASK, val & 0x7FFFF);
		break;

	case R_AARCH64_JUMP26:
	case R_AARCH64_P32_JUMP26:
	/* fall-thru */
	case R_AARCH64_CALL26:
	case R_AARCH64_P32_CALL26:
		// Set B/BL immediate to bits [27:2] of (S + A - P)
		// B/BL: imm26 at bits [25:0]
		val = ((st64)(fs->S + fs->A - fs->P)) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, BRANCH_IMM26_MASK, val & 0x3FFFFFF);
		break;

	case R_AARCH64_MOVW_PREL_G0:
	case R_AARCH64_P32_MOVW_PREL_G0:
		// Set MOV[NZ] immediate to bits [15:0] of (S + A - P)
		val = fs->S + fs->A - fs->P;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | ((val & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | (((~val) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_PREL_G0_NC:
	case R_AARCH64_P32_MOVW_PREL_G0_NC:
		// Set MOVK immediate to bits [15:0] of (S + A - P)
		val = (fs->S + fs->A - fs->P) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_PREL_G1:
	case R_AARCH64_P32_MOVW_PREL_G1:
		// Set MOV[NZ] immediate to bits [31:16] of (S + A - P)
		val = fs->S + fs->A - fs->P;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | (((val >> 16) & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | ((((~val) >> 16) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_PREL_G1_NC:
		// Set MOVK immediate to bits [31:16] of (S + A - P)
		val = ((fs->S + fs->A - fs->P) >> 16) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_PREL_G2:
		// Set MOV[NZ] immediate to bits [47:32] of (S + A - P)
		val = fs->S + fs->A - fs->P;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | (((val >> 32) & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | ((((~val) >> 32) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_PREL_G2_NC:
		// Set MOVK immediate to bits [47:32] of (S + A - P)
		val = ((fs->S + fs->A - fs->P) >> 32) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_PREL_G3:
		// Set MOV[NZ] immediate to bits [63:48] of (S + A - P)
		val = fs->S + fs->A - fs->P;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | (((val >> 48) & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | ((((~val) >> 48) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_GOTOFF_G0:
		// Set MOV[NZ] immediate to bits [15:0] of (G(GDAT(S+A)) - GOT)
		val = fs->G - fs->GOT;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | ((val & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | (((~val) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_GOTOFF_G0_NC:
		// Set MOVK immediate to bits [15:0] of (G(GDAT(S+A)) - GOT)
		val = (fs->G - fs->GOT) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_GOTOFF_G1:
		// Set MOV[NZ] immediate to bits [31:16] of (G(GDAT(S+A)) - GOT)
		val = fs->G - fs->GOT;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | (((val >> 16) & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | ((((~val) >> 16) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_GOTOFF_G1_NC:
		// Set MOVK immediate to bits [31:16] of (G(GDAT(S+A)) - GOT)
		val = ((fs->G - fs->GOT) >> 16) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_GOTOFF_G2:
		// Set MOV[NZ] immediate to bits [47:32] of (G(GDAT(S+A)) - GOT)
		val = fs->G - fs->GOT;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | (((val >> 32) & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | ((((~val) >> 32) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_MOVW_GOTOFF_G2_NC:
		// Set MOVK immediate to bits [47:32] of (G(GDAT(S+A)) - GOT)
		val = ((fs->G - fs->GOT) >> 32) & 0xFFFF;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, MOVW_IMM_MASK, val);
		break;

	case R_AARCH64_MOVW_GOTOFF_G3:
		// Set MOV[NZ] immediate to bits [63:48] of (G(GDAT(S+A)) - GOT)
		val = fs->G - fs->GOT;
		rz_buf_read_at(buf_patched, patch_addr, buf, 4);
		keep = rz_read_ble32(buf, big_endian) & ~(MOVW_IMM_MASK | MOVW_OPC_MASK);
		if ((st64)val >= 0) {
			rz_write_ble32(buf, keep | (0x2U << 29) | (((val >> 48) & 0xFFFF) << 5), big_endian);
		} else {
			rz_write_ble32(buf, keep | (0x0U << 29) | ((((~val) >> 48) & 0xFFFF) << 5), big_endian);
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_GOTREL64:
		// Set data to 64-bit offset (S + A - GOT)
		val = fs->S + fs->A - fs->GOT;
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;

	case R_AARCH64_GOTREL32:
		// Set data to 32-bit offset (S + A - GOT)
		val = fs->S + fs->A - fs->GOT;
		rz_write_le32(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_GOT_LD_PREL19:
	case R_AARCH64_P32_GOT_LD_PREL19:
		// Set load-literal immediate to bits [20:2] of (G(GDAT(S+A)) - P)
		// LDR literal: imm19 at bits [23:5]
		val = ((st64)(fs->G - fs->P)) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, BRANCH_IMM19_MASK, val & 0x7FFFF);
		break;

	case R_AARCH64_LD64_GOTOFF_LO15:
		// Set LD/ST immediate to bits [14:3] of (G(GDAT(S+A)) - GOT)
		val = (fs->G - fs->GOT) >> 3;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, val & 0xFFF);
		break;

	case R_AARCH64_P32_LD32_GOT_LO12_NC:
		// Set LD/ST immediate to bits [11:2] of G(GDAT(S+A))
		val = PG_OFFSET(fs->G) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, val & 0xFFF);
		break;

	case R_AARCH64_LD64_GOTPAGE_LO15:
		// Set LD/ST immediate to bits [14:3] of (G(GDAT(S+A)) - Page(GOT))
		val = (fs->G - PG(fs->GOT)) >> 3;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, val & 0xFFF);
		break;

	case R_AARCH64_P32_LD32_GOTPAGE_LO14:
		// Set LD/ST immediate to bits [13:2] of (G(GDAT(S+A)) - Page(GOT))
		val = (fs->G - PG(fs->GOT)) >> 2;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, LDST_IMM12_MASK, val & 0xFFF);
		break;

	case R_AARCH64_COPY:
	case R_AARCH64_P32_COPY:
		// Copy relocation - handled by dynamic linker
		// No patching needed at static link time
		break;

	case R_AARCH64_GLOB_DAT:
	case R_AARCH64_P32_GLOB_DAT:
	/* fall-thru */
	case R_AARCH64_JUMP_SLOT:
	case R_AARCH64_P32_JUMP_SLOT:
		// S + A - set GOT/PLT entry
		val = fs->S + fs->A;
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;

	case R_AARCH64_RELATIVE:
		val = fs->B + fs->A;
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;

	case R_AARCH64_P32_RELATIVE:
		val = fs->B + fs->A;
		rz_write_le32(buf, (ut32)val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_TLS_TPREL:
		// TPREL(S+A) - thread pointer relative offset
		val = fs->TLS;
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;

	case R_AARCH64_P32_TLS_TPREL:
		rz_write_le32(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;

	case R_AARCH64_TLSDESC:
	case R_AARCH64_P32_TLSDESC:
	case R_AARCH64_TLS_IMPDEF1:
	case R_AARCH64_P32_TLS_IMPDEF1:
	case R_AARCH64_TLS_IMPDEF2:
	case R_AARCH64_P32_TLS_IMPDEF2:
		// Handled by dynamic linker
		// No static patching needed
		break;

	case R_AARCH64_IRELATIVE:
		// Indirect(Delta(S) + A) - resolver function address
		val = fs->B + fs->A;
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;

	case R_AARCH64_P32_IRELATIVE:
		val = fs->B + fs->A;
		rz_write_le32(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;
	default:
		UNHANDL_DEF("AARCH 64", rel->type);
		return;
	}

#undef PG
#undef PG_OFFSET
#undef ADR_IMM_MASK1
#undef ADR_IMM_MASK2
#undef ADR_IMM_MASK3
}

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols are not yet implemented
 * https://refspecs.linuxfoundation.org/ELF/ppc64/PPC-elf64abi.html#RELOC-TYPE
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel_type The relocation type.
 * \param big_endian The endianness - true if BE, false if LE
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_ppc64(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, bool big_endian, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && fs);
	ut8 buf[8] = { 0 };
	ut64 val = 0;
	ut32 low = 0, word = 0;
	switch (rel_type) {
	case R_PPC64_NONE:
		return;
	case R_PPC64_ADDR24:
		low = 24;
		val = (fs->S + fs->A) >> 2;
		break;
	case R_PPC64_ADDR16_HI:
		word = 2;
		val = (fs->S + fs->A) >> 16;
		break;
	case R_PPC64_ADDR16_HA:
		word = 2;
		val = (fs->S + fs->A + 0x8000) >> 16;
		break;
	case R_PPC64_REL16_HA:
		word = 2;
		val = (fs->S + fs->A - fs->P + 0x8000) >> 16;
		break;
	case R_PPC64_ADDR16_LO:
		word = 2;
		val = (fs->S + fs->A) & 0xffff;
		break;
	case R_PPC64_RELATIVE:
		// R_PPC64_RELATIVE          22       doubleword64  B + A
		word = 8;
		val = (fs->B + fs->A);
		break;
	case R_PPC64_ADDR64:
		// R_PPC64_ADDR64            38       doubleword64  S + A
		word = 8;
		val = (fs->S + fs->A);
		break;
	case R_PPC64_REL16_LO:
		word = 2;
		val = (fs->S + fs->A - fs->P) & 0xffff;
		break;
	case R_PPC64_REL14:
		low = 14;
		val = (st64)(fs->S + fs->A - fs->P) >> 2;
		break;
	case R_PPC64_REL24:
		low = 24;
		val = (st64)(fs->S + fs->A - fs->P) >> 2;
		break;
	case R_PPC64_REL32:
		word = 4;
		val = fs->S + fs->A - fs->P;
		break;
	default:
		UNHANDL_DEF("PowerPC 64", rel_type);
		return;
	}
	if (low) {
		switch (low) {
		case 14:
			val &= (1 << 14) - 1;
			rz_buf_read_at(buf_patched, patch_addr, buf, 2);
			rz_write_ble32(buf, (rz_read_ble32(buf, big_endian) & ~(RZ_BIT_MASK32(16, 2))) | val << 2, big_endian);
			rz_buf_write_at(buf_patched, patch_addr, buf, 2);
			break;
		case 24:
			val &= (1 << 24) - 1;
			rz_buf_read_at(buf_patched, patch_addr, buf, 4);
			rz_write_ble32(buf, (rz_read_ble32(buf, big_endian) & ~(RZ_BIT_MASK32(26, 2))) | val << 2, big_endian);
			rz_buf_write_at(buf_patched, patch_addr, buf, 4);
			break;
		default:
			RZ_LOG_WARN("PowerPC 64: Unhandled patching case for relocation %d with low %u bits.\n", rel_type, low);
			return;
		}
	} else if (word) {
		switch (word) {
		case 2:
			rz_write_ble16(buf, val, big_endian);
			rz_buf_write_at(buf_patched, patch_addr, buf, 2);
			break;
		case 4:
			rz_write_ble32(buf, val, big_endian);
			rz_buf_write_at(buf_patched, patch_addr, buf, 4);
			break;
		case 8:
			rz_write_ble64(buf, val, big_endian);
			rz_buf_write_at(buf_patched, patch_addr, buf, 8);
			break;
		default:
			RZ_LOG_WARN("PowerPC 64: Unhandled patching case for relocation %d with word size %u.\n", rel_type, word);
			return;
		}
	} else {
		UNHANDL_DEF("PowerPC 64", rel_type);
	}
}

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols are not yet implemented
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel The relocation.
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_x86_32(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr,
	const RzBinElfReloc *rel, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && rel && fs);
	int type = rel->type;
	ut64 val;
	int width = 4;
	switch (type) {
	case R_386_NONE:
	case R_386_COPY:
	case R_386_IRELATIVE:
		// COPY and IFUNC resolution require the runtime loader.
		return;
	case R_386_8:
	case R_386_PC8:
		width = 1;
		break;
	case R_386_16:
	case R_386_PC16:
		width = 2;
		break;
	}
	// REL addends were already read from the field into the relocation.
	ut64 addend = fs->A;
	ut8 buf[4];
	switch (type) {
	case R_386_32:
	case R_386_16:
	case R_386_8:
		val = fs->S + addend;
		break;
	case R_386_PC32:
	case R_386_PC16:
	case R_386_PC8:
		val = fs->S + addend - fs->P;
		break;
	case R_386_GOT32:
	case R_386_GOT32X:
		if (fs->G == UT64_MAX) {
			return;
		}
		val = fs->G + addend;
		break;
	case R_386_PLT32:
		val = fs->L + addend - fs->P;
		break;
	case R_386_GLOB_DAT:
	case R_386_JMP_SLOT:
		val = fs->S;
		break;
	case R_386_RELATIVE:
		val = fs->B + addend;
		break;
	case R_386_GOTOFF:
		val = fs->S + addend - fs->GOT;
		break;
	case R_386_GOTPC:
		val = fs->GOT + addend - fs->P;
		break;
	default:
		UNHANDL_DEF("x86_32", type);
		return;
	}
	rz_write_ble(buf, val, false, width * 8);
	rz_buf_write_at(buf_patched, patch_addr, buf, width);
}

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols are not yet implemented
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel_type The relocation type.
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_x86_64(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && fs);
	ut8 buf[8] = { 0 };
	ut64 val = 0;
	int word = 0;
	switch (rel_type) {
	case R_X86_64_NONE:
		/* fall-thru */
	case R_X86_64_COPY:
	case R_X86_64_IRELATIVE:
		// COPY and IFUNC resolution require the runtime loader.
		return;
	case R_X86_64_8:
		word = 1;
		val = fs->S + fs->A;
		break;
	case R_X86_64_16:
		word = 2;
		val = fs->S + fs->A;
		break;
	case R_X86_64_32:
		/* fall-thru */
	case R_X86_64_32S:
		word = 4;
		val = fs->S + fs->A;
		break;
	case R_X86_64_64:
		word = 8;
		val = fs->S + fs->A;
		break;
	case R_X86_64_GLOB_DAT:
		/* fall-thru */
	case R_X86_64_JUMP_SLOT:
		word = 8;
		val = fs->S;
		break;
	case R_X86_64_PC8:
		word = 1;
		val = fs->S + fs->A - fs->P;
		break;
	case R_X86_64_PC16:
		word = 2;
		val = fs->S + fs->A - fs->P;
		break;
	case R_X86_64_PC32:
		word = 4;
		val = fs->S + fs->A - fs->P;
		break;
	case R_X86_64_PC64:
		word = 8;
		val = fs->S + fs->A - fs->P;
		break;
	case R_X86_64_PLT32:
		word = 4;
		val = fs->L + fs->A - fs->P;
		break;
	case R_X86_64_RELATIVE64:
		/* fall-thru */
	case R_X86_64_RELATIVE:
		word = 8;
		val = fs->B + fs->A;
		break;
	case R_X86_64_GOT32:
		if (fs->G == UT64_MAX) {
			return;
		}
		word = 4;
		val = fs->G + fs->A;
		break;
	case R_X86_64_GOTPCREL64:
		if (fs->G == UT64_MAX) {
			return;
		}
		word = 8;
		val = fs->G + fs->GOT + fs->A - fs->P;
		break;
	case R_X86_64_GOTPCREL:
		/* fall thru */
	case R_X86_64_GOTPCRELX:
		/* fall thru */
	case R_X86_64_REX_GOTPCRELX:
		/* fall thru */
	case R_X86_64_CODE_4_GOTPCRELX:
		/* fall thru */
	case R_X86_64_CODE_5_GOTPCRELX:
		/* fall thru */
	case R_X86_64_CODE_6_GOTPCRELX:
		if (fs->G == UT64_MAX) {
			return;
		}
		word = 4;
		val = fs->G + fs->GOT + fs->A - fs->P;
		break;
	case R_X86_64_GOTOFF64:
		word = 8;
		val = fs->S + fs->A - fs->GOT;
		break;
	case R_X86_64_GOTPC32:
		word = 4;
		val = fs->GOT + fs->A - fs->P;
		break;
	case R_X86_64_GOT64:
		if (fs->G == UT64_MAX) {
			return;
		}
		word = 8;
		val = fs->G + fs->A;
		break;
	case R_X86_64_GOTPC64:
		word = 8;
		val = fs->GOT - fs->P + fs->A;
		break;
	case R_X86_64_PLTOFF64:
		word = 8;
		val = fs->L - fs->GOT + fs->A;
		break;
	default:
		UNHANDL_DEF("x86_64", rel_type);
		return;
	}
	switch (word) {
	default:
		break;
	case 1:
		buf[0] = val;
		rz_buf_write_at(buf_patched, patch_addr, buf, 1);
		break;
	case 2:
		rz_write_le16(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;
	case 4:
		rz_write_le32(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;
	case 8:
		rz_write_le64(buf, val);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		break;
	}
}

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols are not yet implemented
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel_type The relocation type.
 * \param big_endian The endianness - true if BE, false if LE
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_rx(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, bool big_endian, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && fs);
	ut8 buf[4] = { 0 };
	ut64 val = 0;
	// no dynamic for rx-elf program, handle rx elf object reloc type (emulate linkage map)
	// and no GOT/PLT for existed for rx-elf, leave no imports info for extern symbol
	switch (rel_type) {
	// simply use rizin default symbol resolution to map OBJECT variable symbol to vaddr
	case R_RX_NONE:
		return;
	case R_RX_DIR32:
		val = fs->S + fs->A;
		rz_buf_write_ble32_at(buf_patched, patch_addr, val, big_endian);
		break;
	case R_RX_DIR24S_PCREL:
		val = fs->S + fs->A - fs->P + 1;
		if (big_endian) {
			buf[2] = val;
			buf[1] = val >> 8;
			buf[0] = val >> 16;
		} else {
			buf[0] = val;
			buf[1] = val >> 8;
			buf[2] = val >> 16;
		}
		// write 3 Bytes
		rz_buf_write_at(buf_patched, patch_addr, buf, 3);
		break;
	default:
		UNHANDL_DEF("Renesas RX", rel_type);
		return;
	}
}

/**
 * \brief Patches the opcode at a given address depending on the relocation type.
 *
 * NOTE: Some relocation symbols are not yet implemented
 *
 * \param buf_patched Buffer from which the opcode is read and the patched opcode is written to.
 * \param patch_addr The address of the opcode being patched.
 * \param rel_type The relocation type.
 * \param big_endian The endianness - true if BE, false if LE
 * \param fs Formular values to calculate the new relocation value.
 */
static void patch_reloc_alpha(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, bool big_endian, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && fs);
	ut8 buf[4] = { 0 };
	ut64 val = 0;

	switch (rel_type) {
	case R_ALPHA_NONE:
		return;
	case R_ALPHA_REFLONG:
		val = fs->S + fs->A;
		rz_buf_write_ble32_at(buf_patched, patch_addr, val, big_endian);
		break;
	case R_ALPHA_REFQUAD:
		val = fs->S + fs->A;
		rz_buf_write_ble64_at(buf_patched, patch_addr, val, big_endian);
		break;
	case R_ALPHA_SREL16:
		val = fs->S + fs->A - fs->P + 1;
		if (big_endian) {
			buf[1] = val;
			buf[0] = val >> 8;
		} else {
			buf[0] = val;
			buf[1] = val >> 8;
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 2);
		break;
	case R_ALPHA_SREL32:
		val = fs->S + fs->A - fs->P + 1;
		if (big_endian) {
			buf[3] = val;
			buf[2] = val >> 8;
			buf[1] = val >> 16;
			buf[0] = val >> 24;
		} else {
			buf[0] = val;
			buf[1] = val >> 8;
			buf[2] = val >> 16;
			buf[3] = val >> 24;
		}
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		break;
	default:
		UNHANDL_DEF("Alpha", rel_type);
		return;
	}
}

/// Apply PA-RISC data and linkage relocations whose targets are known in this file.
static void patch_reloc_parisc(ELFOBJ *bin, ut64 patch_addr, const int rel_type, RelocFormularSymbols *fs) {
	RzBuffer *buf_patched = bin->buf_patched;
	bool big_endian = bin->big_endian;
	ut8 buf[8] = { 0 };

	switch (rel_type) {
	default:
		UNHANDL_DEF("PARISC", rel_type);
		return;
	case R_PARISC_COPY:
	case R_PARISC_NONE:
	// these depend on the TLS layout at runtime
	case R_PARISC_TPREL32:
	case R_PARISC_TLS_DTPMOD32:
	case R_PARISC_TLS_DTPOFF32:
		return;
	case R_PARISC_DIR32: // S + A
	case R_PARISC_PLABEL32: // the function itself rather than a descriptor of it
		rz_write_ble32(buf, fs->S + fs->A, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 4);
		return;
	case R_PARISC_FPTR64:
		// An imported function's descriptor is supplied by the dynamic linker.
		if (Elf_(rz_bin_elf_parisc64_entry_word)(bin, fs->S + fs->A) != UT64_MAX) {
			rz_buf_write_ble64_at(buf_patched, patch_addr, fs->S + fs->A, big_endian);
		}
		return;
	case R_PARISC_EPLT:
		if (sizeof(Elf_(Addr)) == 8) {
			patch_addr = Elf_(rz_bin_elf_parisc64_entry_word)(bin, fs->P);
			if (patch_addr == UT64_MAX) {
				return;
			}
		}
		// fallthrough
	case R_PARISC_IPLT: // code address of the linker slot, leaving its gp intact
		if (sizeof(Elf_(Addr)) == 4) {
			rz_write_ble32(buf, fs->S + fs->A, big_endian);
			rz_buf_write_at(buf_patched, patch_addr, buf, 4);
			return;
		}
		// fallthrough
	case R_PARISC_DIR64: // S + A
		rz_write_ble64(buf, fs->S + fs->A, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, 8);
		return;
	}
}

static void patch_reloc_avr(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, bool big_endian, const RelocFormularSymbols *fs) {
	rz_return_if_fail(buf_patched && fs);

	ut8 buf[4] = { 0 };
	st64 offset = 0;
	ut16 opcode = 0;
	ut32 nbytes = 2;

	ut64 val = fs->S + fs->A;

	switch (rel_type) {
	case R_AVR_NONE:
		return;
	case R_AVR_32:
		rz_buf_write_ble32_at(buf_patched, patch_addr, val, big_endian);
		break;
	case R_AVR_7_PCREL:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val - fs->P - 2) / 2;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0x3F8, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_13_PCREL:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val - fs->P - 2) / 2;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xFFF, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_16:
		rz_buf_write_ble16_at(buf_patched, patch_addr, val, big_endian);
		break;
	case R_AVR_16_PM:
		rz_buf_write_ble16_at(buf_patched, patch_addr, val / 2, big_endian);
		break;
	case R_AVR_LO8_LDI:
	/* fall through */
	case R_AVR_LDI:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = val & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HI8_LDI:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val >> 8) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HH8_LDI:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val >> 16) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_LO8_LDI_NEG:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (-val) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HI8_LDI_NEG:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = ((-val) >> 8) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HH8_LDI_NEG:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = ((-val) >> 16) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_LO8_LDI_PM:
		/* fall through */
	case R_AVR_LO8_LDI_GS:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = val & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset / 2);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HI8_LDI_PM:
		/* fall through */
	case R_AVR_HI8_LDI_GS:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val >> 8) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset / 2);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HH8_LDI_PM:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val >> 16) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset / 2);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_LO8_LDI_PM_NEG:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (-val) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset / 2);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HI8_LDI_PM_NEG:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = ((-val) >> 8) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset / 2);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_HH8_LDI_PM_NEG:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = ((-val) >> 16) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset / 2);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_CALL:
		nbytes = 4;
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		val = val / 2;
		break;
	case R_AVR_6:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0x2C07, val);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_6_ADIW:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xCF, val);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_MS8_LDI:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val >> 24) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_MS8_LDI_NEG:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = ((-val) >> 24) & 0xFF;
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF0F, offset);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_8:
		/* fall through */
	case R_AVR_8_LO8:
		offset = val & 0xFF;
		rz_buf_write_ble32_at(buf_patched, patch_addr, offset, big_endian);
		break;
	case R_AVR_8_HI8:
		offset = (val >> 8) & 0xFF;
		rz_buf_write_ble32_at(buf_patched, patch_addr, offset, big_endian);
		break;
	case R_AVR_8_HLO8:
		offset = (val >> 16) & 0xFF;
		rz_buf_write_ble32_at(buf_patched, patch_addr, offset, big_endian);
		break;
	case R_AVR_DIFF8:
		/* fall through */
	case R_AVR_DIFF16:
		/* fall through */
	case R_AVR_DIFF32:
		/* Value already written by assembler */
		break;
	case R_AVR_LDS_STS_16:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		offset = (val - 0x40) & 0x7F;
		offset = (val & 0x0f) | ((val & 0x30) << 5) | ((val & 0x40) << 2);
		opcode = rz_read_ble16(buf, big_endian) | offset;
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_PORT6:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0x60F, val);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_PORT5:
		rz_buf_read_at(buf_patched, patch_addr, buf, nbytes);
		opcode = rz_read_ble16(buf, big_endian) | rz_bits_spread(0xF8, val);
		rz_write_ble16(buf, opcode, big_endian);
		rz_buf_write_at(buf_patched, patch_addr, buf, nbytes);
		break;
	case R_AVR_32_PCREL:
		rz_buf_write_ble32_at(buf_patched, patch_addr, val - fs->P, big_endian);
		break;
	default:
		UNHANDL_DEF("AVR", rel_type);
		break;
	}
}
// U-Type: 32-bit instructions that store a 20-bit immediate in their upper 20 bit
static const ut32 RISCV_U_TYPE_IMM_MASK = ((1ULL << 20) - 1) << 12;
// I-Type: 32-bit instructions that store a 12-bit immediate in their upper 12 bit
static const ut32 RISCV_I_TYPE_IMM_MASK = ((1ULL << 12) - 1) << 20;
// S-Type: 32-bit instructions that store a 12-bit immediate scattered over 2 places but still in relative order
static const ut32 RISCV_S_TYPE_IMM_MASK = ((0x7F << 25) | (0x1F << 7));
// B-TYPE: 32-bit instructions that store an 11-bit immediate scattered all over and out of order
static const ut32 RISCV_B_TYPE_IMM_MASKS[] = {
	1ULL << 31, // bit 31: imm[12]
	0x3fULL << 25, // bits 30-25: imm[10:5]
	0xfULL << 8, // bits 11-8: imm[4:1]
	1ULL << 7 // bit 7: imm[11]
};
// J-TYPE: 32-bit instructions (JAL) that store a 20-bit immediate scattered all over and out of order
static const ut32 RISCV_J_TYPE_IMM_MASKS[] = {
	1ULL << 31, // bit 31: imm[20]
	0x3ffULL << 21, // bits 30-21: imm[10:1]
	1ULL << 20, // bit 20: imm[11]
	0xffULL << 12 // bits 19-12: imm[19:12]
};
// CB-Type: 16-bit instructions that store an 8-bit immediate scattered all over and out of order
// the immediate is effectively 9 bit with bit 0 implied and always zero
static const ut16 RISCV_CB_TYPE_IMM_MASKS[] = {
	(1 << 12), // bit 12: imm[8]
	(3 << 10), // bits 11-10: imm[4:3]
	(3 << 5), // bits 6-5: imm[7:6]
	(3 << 3), // bits 4-3: imm[2:1]
	(1 << 2) // bit 2: imm[5]
};
// CJ-Type: 16-bit instructions that store an 11-bit immediate scattered all over and out of order
// the immediate is effectively 12 bit with bit 0 implied and always zero
static const ut16 RISCV_CJ_TYPE_IMM_MASKS[] = {
	(1 << 12), // bit 12: imm[11]
	(1 << 11), // bit 11: imm[4]
	(3 << 9), // bits 10:9: imm[9:8]
	(1 << 8), // bit 8: imm[10]
	(1 << 7), // bit 7: imm[6]
	(1 << 6), // bit 6: imm[7]
	(7 << 3), // bits 5:3: imm[3:1]
	(1 << 2) // bit 2: imm[5]
};
// CI-type: 16-bit instructions that store a 6-bit immediate with the 6th bit scattered from the rest but still in relative order
static const ut16 RISCV_CI_TYPE_IMM_MASK = (1 << 12) | (0x1f << 2);

#define RISCV_HI20(i) ((i) + 0x800) >> 12
#define RISCV_LO12(i) ((i) & 0xfff)
#define RISCV_CHECK_NARROWING_32(i, w) \
	if (w == 32) { \
		i = ((ut32)i); \
	}

#define RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, type) \
	if (!success) { \
		RZ_LOG_ERROR("Failed to successfully patch a %s reloc at %" PFMT64x " (S: %" PFMT64x ", A: %" PFMT64x ", B: %" PFMT64x ", P: %" PFMT64x ")", type, patch_addr, S, A, B, P); \
		return; \
	}

static void patch_reloc_riscv(RZ_INOUT RzBuffer *buf_patched, const ut64 patch_addr, const int rel_type, bool big_endian, const RelocFormularSymbols *fs, const int bits) {
	rz_return_if_fail(buf_patched && fs);

	ut64 val = 0;
	// narrow address values for 32-bit binaries
	ut64 S = (bits == 32) ? ((ut32)fs->S) : fs->S;
	ut64 A = (bits == 32) ? ((ut32)fs->A) : fs->A;
	ut64 B = (bits == 32) ? ((ut32)fs->B) : fs->B;
	ut64 P = (bits == 32) ? ((ut32)fs->P) : fs->P;

	switch (rel_type) {
	case R_RISCV_NONE:
		return;

	case R_RISCV_32: {
		val = S + A;
		bool success = rz_buf_write_ble32_at(buf_patched, patch_addr, val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_32");
		break;
	}
	case R_RISCV_64: {
		val = S + A;
		bool success = rz_buf_write_ble64_at(buf_patched, patch_addr, val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_64");
		break;
	}
	case R_RISCV_RELATIVE:
		val = A + B;
		switch (bits) {
		case 32: {
			bool success = rz_buf_write_ble32_at(buf_patched, patch_addr, val, big_endian);
			RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_RELATIVE 32");
			break;
		}
		case 64: {
			bool success = rz_buf_write_ble64_at(buf_patched, patch_addr, val, big_endian);
			RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_RELATIVE 64");
			break;
		}
		default:
			RZ_LOG_WARN("Unsupported number of bits for R_RISCV_RELATIVE: %d, only 32 bits and 64 bits are supported", bits);
			return;
		}
		break;

	case R_RISCV_BRANCH: {
		val = S + A - P;
		ut64 imm12 = ((val >> 12) & 0x1); // inst[31] = imm[12]
		ut64 imm10_5 = ((val >> 5) & 0x3f); // inst[30:25] = imm[10:5]
		ut64 imm4_1 = ((val >> 1) & 0xf); // inst[11:8] = imm[4:1]
		ut64 imm11 = ((val >> 11) & 0x1); // inst[7] = imm[11]
		ut64 imms[4] = { imm12, imm10_5, imm4_1, imm11 };
		for (int i = 0; i < sizeof(RISCV_B_TYPE_IMM_MASKS) / sizeof(RISCV_B_TYPE_IMM_MASKS[0]); i++) {
			patch_val_over_mask_32(buf_patched, big_endian, patch_addr, RISCV_B_TYPE_IMM_MASKS[i], imms[i]);
		}
		break;
	}

	case R_RISCV_JAL: {
		val = S + A - P;
		RISCV_CHECK_NARROWING_32(val, bits);
		ut64 imm20 = ((val >> 20) & 0x1); // inst[31] = imm[20]
		ut64 imm10_1 = ((val >> 1) & 0x3ff); // inst[30:21] = imm[10:1]
		ut64 imm11 = ((val >> 11) & 0x1); // inst[20] = imm[11]
		ut64 imm19_12 = ((val >> 12) & 0xff); // inst[19:12] = imm[19:12]
		ut64 imms[4] = { imm20, imm10_1, imm11, imm19_12 };
		for (int i = 0; i < sizeof(RISCV_J_TYPE_IMM_MASKS) / sizeof(RISCV_J_TYPE_IMM_MASKS[0]); i++) {
			patch_val_over_mask_32(buf_patched, big_endian, patch_addr, RISCV_J_TYPE_IMM_MASKS[i], imms[i]);
		}
		break;
	}

	// both handled by the same formula
	// TODO: CALL_PLT is more complex if the symbol is outside the same object file
	case R_RISCV_CALL:
	case R_RISCV_CALL_PLT: {
		ut64 result = S + A - P;

		ut32 hi20 = RISCV_HI20(result);
		ut32 lo12 = RISCV_LO12(result);

		// the AUIPC part of the call sequence takes the upper 20 bits of the address
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, RISCV_U_TYPE_IMM_MASK, hi20);
		// the JALR part of the call sequence takes the lower 12 bits of the address;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr + 4, RISCV_I_TYPE_IMM_MASK, lo12);
		break;
	}

	case R_RISCV_JUMP_SLOT:
		switch (bits) {
		case 32: {
			bool success = rz_buf_write_ble32_at(buf_patched, patch_addr, S, big_endian);
			RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_JUMP_SLOT 32");
			break;
		}
		case 64: {
			bool success = rz_buf_write_ble64_at(buf_patched, patch_addr, S, big_endian);
			RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_JUMP_SLOT 64");
			break;
		}
		default:
			RZ_LOG_WARN("Unsupported number of bits for R_RISCV_JUMP_SLOT: %d, only 32 bits and 64 bits are supported", bits);
			break;
		}
		break;

	case R_RISCV_32_PCREL: {
		val = S + A - P;
		bool success = rz_buf_write_ble32_at(buf_patched, patch_addr, val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_32_PCREL");
		break;
	}

	case R_RISCV_GOT_HI20: {
		val = fs->G + fs->GOT + A - P;
		ut32 hi20 = RISCV_HI20(val);
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, RISCV_U_TYPE_IMM_MASK, hi20);
		break;
	}
	case R_RISCV_PCREL_HI20: {
		val = S + A - P;
		ut32 hi20 = RISCV_HI20(val);
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, RISCV_U_TYPE_IMM_MASK, hi20);
		break;
	}

	case R_RISCV_PCREL_LO12_I:
	case R_RISCV_PCREL_LO12_S:
		// Needs the paired HI20 relocation; see Elf_(rz_bin_elf_patch_riscv_pcrel_lo12)().
		break;

	case R_RISCV_HI20: {
		val = S + A;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, RISCV_U_TYPE_IMM_MASK, RISCV_HI20(val));
		break;
	}

	case R_RISCV_LO12_I:
	case R_RISCV_LO12_S: {
		val = S + A;
		patch_val_over_mask_32(buf_patched, big_endian, patch_addr, (rel_type == R_RISCV_LO12_I) ? RISCV_I_TYPE_IMM_MASK : RISCV_S_TYPE_IMM_MASK, RISCV_LO12(val));
		break;
	}

	case R_RISCV_RVC_BRANCH: {
		val = S + A - P;
		uint16_t imms[] = {
			((val >> 8) & 0x1), // imm[8]
			((val >> 3) & 0x3), // imm[4:3]
			((val >> 6) & 0x3), // imm[7:6]
			((val >> 1) & 0x3), // imm[2:1]
			((val >> 5) & 0x1) // imm[5]
		};
		for (int i = 0; i < sizeof(RISCV_CB_TYPE_IMM_MASKS) / sizeof(RISCV_CB_TYPE_IMM_MASKS[0]); i++) {
			patch_val_over_mask_16(buf_patched, big_endian, patch_addr, RISCV_CB_TYPE_IMM_MASKS[i], imms[i]);
		}
		break;
	}

	case R_RISCV_RVC_JUMP: {
		val = S + A - P;
		uint16_t imms[] = {
			((val >> 11) & 0x1), // imm[11]
			((val >> 4) & 0x1), // imm[4]
			((val >> 8) & 0x3), // imm[9:8]
			((val >> 10) & 0x1), // imm[10]
			((val >> 6) & 0x1), // imm[6]
			((val >> 7) & 0x1), // imm[7]
			((val >> 1) & 0x7), // imm[3:1]
			((val >> 5) & 0x1), // imm[5]
		};
		for (int i = 0; i < sizeof(RISCV_CJ_TYPE_IMM_MASKS) / sizeof(RISCV_CJ_TYPE_IMM_MASKS[0]); i++) {
			patch_val_over_mask_16(buf_patched, big_endian, patch_addr, RISCV_CJ_TYPE_IMM_MASKS[i], imms[i]);
		}
		break;
	}

	case R_RISCV_RVC_LUI:
		val = S + A;
		patch_val_over_mask_16(buf_patched, big_endian, patch_addr, RISCV_CI_TYPE_IMM_MASK, val >> 12);
		break;

	case R_RISCV_ADD8: {
		ut8 old_val = 0;
		rz_buf_read_ble8_at(buf_patched, patch_addr, &old_val, big_endian);
		ut64 result = ((ut64)old_val) + S + A;
		ut64 addr = patch_addr;
		bool success = rz_buf_write_ble8_offset(buf_patched, &addr, (ut8)result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_ADD8");
		break;
	}

	case R_RISCV_ADD16: {
		ut16 old_val = 0;
		bool success = rz_buf_read_ble16_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_ADD16 [r]");
		ut64 result = ((ut64)old_val) + S + A;
		success = rz_buf_write_ble16_at(buf_patched, patch_addr, (ut16)result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_ADD16 [w]");
		break;
	}

	case R_RISCV_ADD32: {
		ut32 old_val = 0;
		bool success = rz_buf_read_ble32_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_ADD32 [r]");
		ut64 result = ((ut64)old_val) + S + A;
		success = rz_buf_write_ble32_at(buf_patched, patch_addr, (ut32)result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_ADD32 [w]");
		break;
	}

	case R_RISCV_ADD64: {
		ut64 old_val = 0;
		bool success = rz_buf_read_ble64_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_ADD64 [r]");
		ut64 result = old_val + S + A;
		success = rz_buf_write_ble64_at(buf_patched, patch_addr, result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_ADD64 [w]");
		break;
	}

	case R_RISCV_SUB8: {
		ut8 old_val = 0;
		bool success = rz_buf_read_ble8_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB8 [r]");
		ut64 result = ((ut64)old_val) - S - A;
		ut64 addr = patch_addr;
		success = rz_buf_write_ble8_offset(buf_patched, &addr, (ut8)result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB8 [w]");
		break;
	}

	case R_RISCV_SUB16: {
		ut16 old_val = 0;
		bool success = rz_buf_read_ble16_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB16 [r]");
		ut64 result = ((ut64)old_val) - S - A;
		success = rz_buf_write_ble16_at(buf_patched, patch_addr, (ut16)result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB16 [w]");
		break;
	}

	case R_RISCV_SUB32: {
		ut32 old_val = 0;
		bool success = rz_buf_read_ble32_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB32 [r]");
		ut64 result = ((ut64)old_val) - S - A;
		success = rz_buf_write_ble32_at(buf_patched, patch_addr, (ut32)result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB32 [w]");
		break;
	}

	case R_RISCV_SUB64: {
		ut64 old_val = 0;
		bool success = rz_buf_read_ble64_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB64 [r]");
		ut64 result = ((ut64)old_val) - S - A;
		success = rz_buf_write_ble64_at(buf_patched, patch_addr, result, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SUB64 [w]");
		break;
	}

	case R_RISCV_SET8: {
		val = S + A;
		ut64 addr = patch_addr;
		bool success = rz_buf_write_ble8_offset(buf_patched, &addr, (ut8)val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SET8");
		break;
	}
	case R_RISCV_SET16: {
		val = S + A;
		bool success = rz_buf_write_ble16_at(buf_patched, patch_addr, (ut16)val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SET16");
		break;
	}
	case R_RISCV_SET32: {
		val = S + A;
		bool success = rz_buf_write_ble32_at(buf_patched, patch_addr, (ut32)val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, "R_RISCV_SET32");
		break;
	}

	case R_RISCV_SET6:
	case R_RISCV_SUB6: {
		ut8 old_val = 0;
		bool success = rz_buf_read_ble8_at(buf_patched, patch_addr, &old_val, big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, rel_type == R_RISCV_SET6 ? "R_RISCV_SET6 [r]" : "R_RISCV_SUB6 [r]");
		val = S + A;
		ut8 result = (rel_type == R_RISCV_SET6) ? val : ((old_val & 0x3F) - val);
		success = rz_buf_write_ble8_at(buf_patched, patch_addr, (old_val & 0xC0) | (result & 0x3F), big_endian);
		RISCV_CHECK_SUCCESS_RET_IF_FAIL(success, rel_type == R_RISCV_SET6 ? "R_RISCV_SET6 [w]" : "R_RISCV_SUB6 [w]");
		break;
	}

	/*************************************************** UNIMPLEMENTED ***************************************************/
	case R_RISCV_TLS_DTPMOD32:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_DTPMOD32 UNIMPLEMENTED");
		break;

	case R_RISCV_TLS_DTPMOD64:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_DTPMOD64 UNIMPLEMENTED");
		break;

	case R_RISCV_TLS_TPREL32:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_TPREL32 UNIMPLEMENTED");
		break;

	case R_RISCV_TLS_TPREL64:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_TPREL64 UNIMPLEMENTED");
		break;

	case R_RISCV_TLS_GD_HI20:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_GD_HI20 UNIMPLEMENTED");
		break;

	case R_RISCV_TLS_GOT_HI20:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_GOT_HI20 UNIMPLEMENTED");
		break;

	case R_RISCV_TLS_DTPREL32:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_DTPREL32 UNIMPLEMENTED");
		break;

	case R_RISCV_TLS_DTPREL64:
		UNHANDL_DEF("RISCV", rel_type);
		RZ_LOG_WARN("RISCV Relocations: TLS_DTPREL64 UNIMPLEMENTED");
		break;

	default:
		UNHANDL_DEF("RISC-V", rel_type);
		return;
	}
}

#undef RISCV_CHECK_SUCCESS_RET_IF_FAIL

#undef UNHANDL
#undef UNHANDL_DEF

#define ARCH_MISSING(NAME) \
	RZ_LOG_WARN("Relocation patching for " NAME " is not implemented.\n"); \
	return

/**
 * \brief Patch module-relative TLS offsets when the defining module is available.
 *
 * A module ID or thread-pointer offset depends on the loader's TLS layout.
 * Leave these fields and imported TLS symbols intact: synthetic import
 * addresses are not valid TLS values.
 */
static bool patch_x86_tls_reloc(ELFOBJ *bin, const RzBinElfReloc *rel, ut64 patch_addr) {
	bool is_64 = bin->ehdr.e_machine == EM_X86_64;
	if (is_64) {
		switch (rel->type) {
		case R_X86_64_DTPMOD64:
		case R_X86_64_TPOFF64:
			return true;
		case R_X86_64_DTPOFF64:
			break;
		default:
			return false;
		}
	} else if (bin->ehdr.e_machine == EM_386) {
		switch (rel->type) {
		case R_386_TLS_DTPMOD32:
		case R_386_TLS_TPOFF:
			return true;
		case R_386_TLS_DTPOFF32:
			break;
		default:
			return false;
		}
	} else {
		return false;
	}
	// In ET_REL, TLS sections have not yet been laid out into a module.
	if (bin->ehdr.e_type != ET_DYN) {
		return true;
	}
	RzBinElfSymbol *symbol = Elf_(rz_bin_elf_get_symbol)(bin, rel->sym);
	if (!symbol || !RZ_STR_EQ(symbol->type, RZ_BIN_TYPE_TLS_STR) || symbol->vaddr == UT64_MAX) {
		return true;
	}
	ut8 buf[8];
	if (is_64) {
		rz_write_le64(buf, symbol->vaddr + rel->addend);
	} else {
		rz_write_le32(buf, symbol->vaddr);
	}
	rz_buf_write_at(bin->buf_patched, patch_addr, buf, is_64 ? 8 : 4);
	return true;
}

/**
 * \brief The start of the allocated section that holds \p vaddr, or UT64_MAX.
 *
 * \param bin The ELF object.
 * \param vaddr The address.
 */
static ut64 mips_section_start(RZ_NONNULL ELFOBJ *bin, ut64 vaddr) {
	RzBinElfSection *section;
	rz_bin_elf_foreach_sections(bin, section) {
		if (section->is_valid && section->rva != UT64_MAX && (section->flags & SHF_ALLOC) &&
			vaddr >= section->rva && vaddr - section->rva < RZ_MAX(section->size, 1)) {
			return section->rva;
		}
	}
	return UT64_MAX;
}

/**
 * \brief Gathers the MIPS values that patching \p rel needs.
 *
 * \param bin The ELF object.
 * \param rel The relocation.
 * \param ctx Set to the values.
 * \param fs The formula symbols: S becomes gp for __gnu_local_gp.
 */
static void mips_reloc_context(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL const RzBinElfReloc *rel, RZ_NONNULL RZ_OUT MipsRelocContext *ctx, RZ_NONNULL RZ_INOUT RelocFormularSymbols *fs) {
	const RzBinElfMipsGot *got = bin->mips_got;
	memset(ctx, 0, sizeof(*ctx));
	ctx->is_64 = bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64;
	ctx->is_rel = bin->ehdr.e_type == ET_REL;
	ctx->has_gp = got;
	ctx->gp = got ? got->gp : 0;
	ctx->gp0 = got ? got->gp0 : 0;
	ctx->got_entry = Elf_(rz_bin_elf_mips_got_entry)(bin, rel);
	ctx->section = UT64_MAX;
	ctx->tls_offset = UT64_MAX;
	ctx->gp_disp = got && rel->sym && rel->sym == got->gp_disp;
	if (got && rel->sym && rel->sym == got->gnu_local_gp) {
		// the gp of non-PIC code that uses abicalls
		fs->S = got->gp;
	}

	// The symbol, its section and its TLS offset take a walk over the symbols
	// or the sections: only for the types that use them.
	ut32 type = ctx->is_64 ? ELF64_MIPS_R_TYPE((ut32)rel->type) : (ut32)rel->type;
	bool is_tls = (type >= R_MIPS_TLS_DTPMOD32 && type <= R_MIPS_TLS_TPREL_LO16) ||
		(type >= R_MIPS16_TLS_GD && type <= R_MIPS16_TLS_TPREL_LO16) ||
		(type >= R_MICROMIPS_TLS_GD && type <= R_MICROMIPS_TLS_TPREL_LO16);
	switch (type) {
	case R_MIPS_SCN_DISP:
	case R_MICROMIPS_SCN_DISP:
		ctx->section = mips_section_start(bin, fs->S);
		return;
	case R_MIPS_GPREL16:
	case R_MIPS_LITERAL:
	case R_MIPS_GPREL32:
	case R_MIPS_GOT_OFST:
	case R_MICROMIPS_GPREL16:
	case R_MICROMIPS_LITERAL:
	case R_MICROMIPS_GPREL7_S2:
	case R_MICROMIPS_GOT_OFST:
	case R_MIPS16_GPREL:
		break;
	default:
		if (!is_tls) {
			return;
		}
		break;
	}
	RzBinElfSymbol *symbol = rel->sym ? Elf_(rz_bin_elf_get_symbol)(bin, rel->sym) : NULL;
	ctx->local = symbol && RZ_STR_EQ(symbol->bind, RZ_BIN_BIND_LOCAL_STR);
	if (!is_tls || !symbol || symbol->vaddr == UT64_MAX) {
		return;
	}
	if (ctx->is_rel) {
		ctx->tls_offset = Elf_(rz_bin_elf_mips_tls_offset)(bin, fs->S + fs->A);
	} else if (RZ_STR_EQ(symbol->type, RZ_BIN_TYPE_TLS_STR)) {
		// The value of a TLS symbol of a linked file is its offset in the TLS segment.
		ctx->tls_offset = fs->S + fs->A;
	}
}

/**
 * \brief Patch RISC-V PCREL_LO12 relocations from their paired HI20 relocation.
 * \param bin ELF object whose main relocation pass has already run.
 * \param GOT Base address of the GOT section.
 *
 * Per the RISC-V psABI, a PCREL_LO12 symbol points to the paired `auipc`
 * carrying the HI20 relocation, not the target itself. Running this in a
 * second pass ensures every HI20 already has its `target_vaddr` set, and also
 * handles objects where the LO12 appears before its HI20.
 */
void Elf_(rz_bin_elf_patch_riscv_pcrel_lo12)(RZ_NONNULL ELFOBJ *bin, ut64 GOT) {
	rz_return_if_fail(bin);
	if (bin->ehdr.e_machine != EM_RISCV) {
		return;
	}
	HtUP *hi_relocs = ht_up_new(NULL, NULL);
	if (!hi_relocs) {
		return;
	}
	RzBinElfReloc *rel;
	rz_bin_elf_foreach_relocs(bin, rel) {
		if (rel->type == R_RISCV_PCREL_HI20 || rel->type == R_RISCV_GOT_HI20) {
			ht_up_insert(hi_relocs, rel->vaddr, rel);
		}
	}
	rz_bin_elf_foreach_relocs(bin, rel) {
		if (rel->type != R_RISCV_PCREL_LO12_I && rel->type != R_RISCV_PCREL_LO12_S) {
			continue;
		}
		// rel->target_vaddr holds the paired auipc address.
		RzBinElfReloc *hi = ht_up_find(hi_relocs, rel->target_vaddr, NULL);
		if (!hi) {
			RZ_LOG_WARN("RISCV Relocations: no HI20 pairs with LO12 at 0x%" PFMT64x "\n",
				rel->vaddr);
			continue;
		}
		ut64 target = hi->target_vaddr;
		if (hi->type == R_RISCV_GOT_HI20) {
			ut64 got_off = Elf_(rz_bin_get_reloc_sym_offset_in_got)(bin, hi->sym);
			if (got_off == UT64_MAX) {
				RZ_LOG_WARN("RISCV Relocations: missing GOT entry for HI20 at 0x%" PFMT64x "\n",
					hi->vaddr);
				continue;
			}
			target = got_off + GOT;
		}
		ut64 patch_addr = rel->paddr != UT64_MAX ? rel->paddr : Elf_(rz_bin_elf_v2p)(bin, rel->vaddr);
		if (patch_addr == UT64_MAX) {
			RZ_LOG_WARN("RISCV Relocations: invalid patch address for LO12 at 0x%" PFMT64x "\n",
				rel->vaddr);
			continue;
		}
		ut32 lo12 = RISCV_LO12(target + hi->addend - hi->vaddr);
		ut32 mask = rel->type == R_RISCV_PCREL_LO12_I
			? RISCV_I_TYPE_IMM_MASK
			: RISCV_S_TYPE_IMM_MASK;
		patch_val_over_mask_32(bin->buf_patched, bin->big_endian, patch_addr, mask, lo12);
	}
	ht_up_free(hi_relocs);
}

void Elf_(rz_bin_elf_patch_relocation)(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL RzBinElfReloc *rel, ut64 S, ut64 Z, ut64 B, ut64 L, ut64 GOT) {
	rz_return_if_fail(bin && rel);
	ut16 e_machine = bin->ehdr.e_machine;
	RelocFormularSymbols formular_sym = {
		.A = rel->addend,
		.B = B,
		.GOT = GOT,
		.L = L,
		.S = S,
		.Z = Z,
		.P = rel->vaddr,
		.MB = 0,
		.G = Elf_(rz_bin_get_reloc_sym_offset_in_got)(bin, rel->sym),
		.GP = 0,
		.T = 0,
		.TLS = 0,
		.O = rel->sparc_secondary_addend,
	};
	ut64 patch_addr = rel->paddr != UT64_MAX ? rel->paddr : Elf_(rz_bin_elf_v2p)(bin, rel->vaddr);
	bool big_endian = bin->big_endian;
	if (patch_x86_tls_reloc(bin, rel, patch_addr)) {
		return;
	}
	switch (e_machine) {
	case EM_QDSP6:
		patch_reloc_hexagon(bin->buf_patched, patch_addr, rel->type, &formular_sym);
		break;
	case EM_ARM:
		patch_reloc_arm(bin->buf_patched, patch_addr, rel, big_endian, arm_reloc_targets_arm_func(bin, rel), &formular_sym);
		break;
	case EM_AARCH64:
		patch_reloc_arm64(bin->buf_patched, patch_addr, rel, &formular_sym);
		break;
	case EM_PPC64:
		patch_reloc_ppc64(bin->buf_patched, patch_addr, rel->type, big_endian, &formular_sym);
		break;
	case EM_MIPS_X:
		/* fall-thru */
	case EM_MIPS_RS3_LE:
		/* fall-thru */
	case EM_MIPS: {
		if (Elf_(rz_bin_elf_mips_got_is_entry)(bin, rel)) {
			// An entry of the GOT of an object, which is not in the file.
			Elf_(rz_bin_elf_mips_got_set)(bin, rel->vaddr, S + rel->addend);
			break;
		}
		MipsRelocContext mips_ctx;
		mips_reloc_context(bin, rel, &mips_ctx, &formular_sym);
		patch_reloc_mips(bin->buf_patched, patch_addr, rel, big_endian, &mips_ctx, &formular_sym);
		break;
	}
	case EM_386:
		patch_reloc_x86_32(bin->buf_patched, patch_addr, rel, &formular_sym);
		break;
	case EM_X86_64:
		patch_reloc_x86_64(bin->buf_patched, patch_addr, rel->type, &formular_sym);
		break;
	case EM_RX:
		patch_reloc_rx(bin->buf_patched, patch_addr, rel->type, big_endian, &formular_sym);
		break;
	case EM_ALPHA:
		patch_reloc_alpha(bin->buf_patched, patch_addr, rel->type, big_endian, &formular_sym);
		break;
	case EM_SPARC:
	case EM_SPARC32PLUS:
	case EM_SPARCV9:
		patch_reloc_sparc(bin->buf_patched, patch_addr, rel->type, big_endian, &formular_sym);
		break;
	case EM_PARISC:
		patch_reloc_parisc(bin, patch_addr, rel->type, &formular_sym);
		break;
	case EM_AVR:
		patch_reloc_avr(bin->buf_patched, patch_addr, rel->type, big_endian, &formular_sym);
		break;
	case EM_RISCV:
		patch_reloc_riscv(bin->buf_patched, patch_addr, rel->type, big_endian, &formular_sym, bin->bits);
		break;

	case EM_M32: ARCH_MISSING("EM_M32");
	case EM_68K: ARCH_MISSING("EM_68K");
	case EM_88K: ARCH_MISSING("EM_88K");
	case EM_IAMCU: ARCH_MISSING("EM_IAMCU");
	case EM_860: ARCH_MISSING("EM_860");
	case EM_S370: ARCH_MISSING("EM_S370");
	case EM_VPP500: ARCH_MISSING("EM_VPP500");
	case EM_960: ARCH_MISSING("EM_960");
	case EM_PPC: ARCH_MISSING("EM_PPC");
	case EM_S390: ARCH_MISSING("EM_S390");
	case EM_SPU: ARCH_MISSING("EM_SPU");
	case EM_V800: ARCH_MISSING("EM_V800");
	case EM_FR20: ARCH_MISSING("EM_FR20");
	case EM_RH32: ARCH_MISSING("EM_RH32");
	case EM_RCE: ARCH_MISSING("EM_RCE");
	case EM_FAKE_ALPHA: ARCH_MISSING("EM_FAKE_ALPHA");
	case EM_SH: ARCH_MISSING("EM_SH");
	case EM_TRICORE: ARCH_MISSING("EM_TRICORE");
	case EM_ARC: ARCH_MISSING("EM_ARC");
	case EM_H8_300: ARCH_MISSING("EM_H8_300");
	case EM_H8_300H: ARCH_MISSING("EM_H8_300H");
	case EM_H8S: ARCH_MISSING("EM_H8S");
	case EM_H8_500: ARCH_MISSING("EM_H8_500");
	case EM_IA_64: ARCH_MISSING("EM_IA_64");
	case EM_COLDFIRE: ARCH_MISSING("EM_COLDFIRE");
	case EM_68HC12: ARCH_MISSING("EM_68HC12");
	case EM_MMA: ARCH_MISSING("EM_MMA");
	case EM_PCP: ARCH_MISSING("EM_PCP");
	case EM_NCPU: ARCH_MISSING("EM_NCPU");
	case EM_NDR1: ARCH_MISSING("EM_NDR1");
	case EM_STARCORE: ARCH_MISSING("EM_STARCORE");
	case EM_ME16: ARCH_MISSING("EM_ME16");
	case EM_ST100: ARCH_MISSING("EM_ST100");
	case EM_TINYJ: ARCH_MISSING("EM_TINYJ");
	case EM_PDSP: ARCH_MISSING("EM_PDSP");
	case EM_PDP10: ARCH_MISSING("EM_PDP10");
	case EM_PDP11: ARCH_MISSING("EM_PDP11");
	case EM_FX66: ARCH_MISSING("EM_FX66");
	case EM_ST9PLUS: ARCH_MISSING("EM_ST9PLUS");
	case EM_ST7: ARCH_MISSING("EM_ST7");
	case EM_68HC16: ARCH_MISSING("EM_68HC16");
	case EM_68HC11: ARCH_MISSING("EM_68HC11");
	case EM_68HC08: ARCH_MISSING("EM_68HC08");
	case EM_68HC05: ARCH_MISSING("EM_68HC05");
	case EM_SVX: ARCH_MISSING("EM_SVX");
	case EM_ST19: ARCH_MISSING("EM_ST19");
	case EM_VAX: ARCH_MISSING("EM_VAX");
	case EM_CRIS: ARCH_MISSING("EM_CRIS");
	case EM_JAVELIN: ARCH_MISSING("EM_JAVELIN");
	case EM_FIREPATH: ARCH_MISSING("EM_FIREPATH");
	case EM_ZSP: ARCH_MISSING("EM_ZSP");
	case EM_MMIX: ARCH_MISSING("EM_MMIX");
	case EM_HUANY: ARCH_MISSING("EM_HUANY");
	case EM_PRISM: ARCH_MISSING("EM_PRISM");
	case EM_FR30: ARCH_MISSING("EM_FR30");
	case EM_D10V: ARCH_MISSING("EM_D10V");
	case EM_D30V: ARCH_MISSING("EM_D30V");
	case EM_V850: ARCH_MISSING("EM_V850");
	case EM_M32R: ARCH_MISSING("EM_M32R");
	case EM_MN10300: ARCH_MISSING("EM_MN10300");
	case EM_MN10200: ARCH_MISSING("EM_MN10200");
	case EM_PJ: ARCH_MISSING("EM_PJ");
	case EM_OR1K: ARCH_MISSING("EM_OR1K");
	case EM_ARC_COMPACT: ARCH_MISSING("EM_ARC_COMPACT");
	case EM_XTENSA: ARCH_MISSING("EM_XTENSA");
	case EM_VIDEOCORE: ARCH_MISSING("EM_VIDEOCORE");
	case EM_TMM_GPP: ARCH_MISSING("EM_TMM_GPP");
	case EM_NS32K: ARCH_MISSING("EM_NS32K");
	case EM_TPC: ARCH_MISSING("EM_TPC");
	case EM_SNP1K: ARCH_MISSING("EM_SNP1K");
	case EM_ST200: ARCH_MISSING("EM_ST200");
	case EM_IP2K: ARCH_MISSING("EM_IP2K");
	case EM_MAX: ARCH_MISSING("EM_MAX");
	case EM_CR: ARCH_MISSING("EM_CR");
	case EM_F2MC16: ARCH_MISSING("EM_F2MC16");
	case EM_MSP430: ARCH_MISSING("EM_MSP430");
	case EM_BLACKFIN: ARCH_MISSING("EM_BLACKFIN");
	case EM_SE_C33: ARCH_MISSING("EM_SE_C33");
	case EM_SEP: ARCH_MISSING("EM_SEP");
	case EM_ARCA: ARCH_MISSING("EM_ARCA");
	case EM_UNICORE: ARCH_MISSING("EM_UNICORE");
	case EM_EXCESS: ARCH_MISSING("EM_EXCESS");
	case EM_DXP: ARCH_MISSING("EM_DXP");
	case EM_ALTERA_NIOS2: ARCH_MISSING("EM_ALTERA_NIOS2");
	case EM_CRX: ARCH_MISSING("EM_CRX");
	case EM_XGATE: ARCH_MISSING("EM_XGATE");
	case EM_C166: ARCH_MISSING("EM_C166");
	case EM_M16C: ARCH_MISSING("EM_M16C");
	case EM_DSPIC30F: ARCH_MISSING("EM_DSPIC30F");
	case EM_CE: ARCH_MISSING("EM_CE");
	case EM_M32C: ARCH_MISSING("EM_M32C");
	case EM_TSK3000: ARCH_MISSING("EM_TSK3000");
	case EM_RS08: ARCH_MISSING("EM_RS08");
	case EM_SHARC: ARCH_MISSING("EM_SHARC");
	case EM_ECOG2: ARCH_MISSING("EM_ECOG2");
	case EM_SCORE7: ARCH_MISSING("EM_SCORE7");
	case EM_DSP24: ARCH_MISSING("EM_DSP24");
	case EM_VIDEOCORE3: ARCH_MISSING("EM_VIDEOCORE3");
	case EM_LATTICEMICO32: ARCH_MISSING("EM_LATTICEMICO32");
	case EM_SE_C17: ARCH_MISSING("EM_SE_C17");
	case EM_TI_C6000:
		patch_reloc_c6000(bin->buf_patched, patch_addr, rel, big_endian, &formular_sym);
		break;
	case EM_TI_C2000:
		patch_reloc_c28x(bin->buf_patched, patch_addr, rel, big_endian, &formular_sym);
		break;
	case EM_TI_C5500: ARCH_MISSING("EM_TI_C5500");
	case EM_TI_ARP32: ARCH_MISSING("EM_TI_ARP32");
	case EM_TI_PRU: ARCH_MISSING("EM_TI_PRU");
	case EM_MMDSP_PLUS: ARCH_MISSING("EM_MMDSP_PLUS");
	case EM_CYPRESS_M8C: ARCH_MISSING("EM_CYPRESS_M8C");
	case EM_R32C: ARCH_MISSING("EM_R32C");
	case EM_TRIMEDIA: ARCH_MISSING("EM_TRIMEDIA");
	case EM_8051: ARCH_MISSING("EM_8051");
	case EM_STXP7X: ARCH_MISSING("EM_STXP7X");
	case EM_NDS32: ARCH_MISSING("EM_NDS32");
	case EM_ECOG1X: ARCH_MISSING("EM_ECOG1X");
	case EM_MAXQ30: ARCH_MISSING("EM_MAXQ30");
	case EM_XIMO16: ARCH_MISSING("EM_XIMO16");
	case EM_MANIK: ARCH_MISSING("EM_MANIK");
	case EM_CRAYNV2: ARCH_MISSING("EM_CRAYNV2");
	case EM_METAG: ARCH_MISSING("EM_METAG");
	case EM_MCST_ELBRUS: ARCH_MISSING("EM_MCST_ELBRUS");
	case EM_ECOG16: ARCH_MISSING("EM_ECOG16");
	case EM_CR16: ARCH_MISSING("EM_CR16");
	case EM_ETPU: ARCH_MISSING("EM_ETPU");
	case EM_SLE9X: ARCH_MISSING("EM_SLE9X");
	case EM_L10M: ARCH_MISSING("EM_L10M");
	case EM_K10M: ARCH_MISSING("EM_K10M");
	case EM_AVR32: ARCH_MISSING("EM_AVR32");
	case EM_STM8: ARCH_MISSING("EM_STM8");
	case EM_TILE64: ARCH_MISSING("EM_TILE64");
	case EM_TILEPRO: ARCH_MISSING("EM_TILEPRO");
	case EM_MICROBLAZE: ARCH_MISSING("EM_MICROBLAZE");
	case EM_CUDA: ARCH_MISSING("EM_CUDA");
	case EM_TILEGX: ARCH_MISSING("EM_TILEGX");
	case EM_CLOUDSHIELD: ARCH_MISSING("EM_CLOUDSHIELD");
	case EM_COREA_1ST: ARCH_MISSING("EM_COREA_1ST");
	case EM_COREA_2ND: ARCH_MISSING("EM_COREA_2ND");
	case EM_ARCV2: ARCH_MISSING("EM_ARCV2");
	case EM_OPEN8: ARCH_MISSING("EM_OPEN8");
	case EM_RL78: ARCH_MISSING("EM_RL78");
	case EM_VIDEOCORE5: ARCH_MISSING("EM_VIDEOCORE5");
	case EM_78KOR: ARCH_MISSING("EM_78KOR");
	case EM_56800EX: ARCH_MISSING("EM_56800EX");
	case EM_BA1: ARCH_MISSING("EM_BA1");
	case EM_BA2: ARCH_MISSING("EM_BA2");
	case EM_XCORE: ARCH_MISSING("EM_XCORE");
	case EM_MCHP_PIC: ARCH_MISSING("EM_MCHP_PIC");
	case EM_KM32: ARCH_MISSING("EM_KM32");
	case EM_KMX32: ARCH_MISSING("EM_KMX32");
	case EM_EMX16: ARCH_MISSING("EM_EMX16");
	case EM_EMX8: ARCH_MISSING("EM_EMX8");
	case EM_KVARC: ARCH_MISSING("EM_KVARC");
	case EM_CDP: ARCH_MISSING("EM_CDP");
	case EM_COGE: ARCH_MISSING("EM_COGE");
	case EM_COOL: ARCH_MISSING("EM_COOL");
	case EM_NORC: ARCH_MISSING("EM_NORC");
	case EM_CSR_KALIMBA: ARCH_MISSING("EM_CSR_KALIMBA");
	case EM_Z80: ARCH_MISSING("EM_Z80");
	case EM_VISIUM: ARCH_MISSING("EM_VISIUM");
	case EM_FT32: ARCH_MISSING("EM_FT32");
	case EM_MOXIE: ARCH_MISSING("EM_MOXIE");
	case EM_AMDGPU: ARCH_MISSING("EM_AMDGPU");
	case EM_LANAI_OLD: ARCH_MISSING("EM_LANAI_OLD");
	case EM_CEVA: ARCH_MISSING("EM_CEVA");
	case EM_CEVA_X2: ARCH_MISSING("EM_CEVA_X2");
	case EM_BPF: ARCH_MISSING("EM_BPF");
	case EM_GRAPHCORE_IPU: ARCH_MISSING("EM_GRAPHCORE_IPU");
	case EM_IMG1: ARCH_MISSING("EM_IMG1");
	case EM_NFP: ARCH_MISSING("EM_NFP");
	case EM_VE: ARCH_MISSING("EM_VE");
	case EM_CSKY: ARCH_MISSING("EM_CSKY");
	case EM_ARC_COMPACT3_64: ARCH_MISSING("EM_ARC_COMPACT3_64");
	case EM_MCS6502: ARCH_MISSING("EM_MCS6502");
	case EM_ARC_COMPACT3: ARCH_MISSING("EM_ARC_COMPACT3");
	case EM_KVX: ARCH_MISSING("EM_KVX");
	case EM_65816: ARCH_MISSING("EM_65816");
	case EM_LOONGARCH: ARCH_MISSING("EM_LOONGARCH");
	case EM_KF32: ARCH_MISSING("EM_KF32");
	case EM_U16_U8CORE: ARCH_MISSING("EM_U16_U8CORE");
	case EM_TACHYUM: ARCH_MISSING("EM_TACHYUM");
	case EM_56800EF: ARCH_MISSING("EM_56800EF");
	case EM_AVR_OLD: ARCH_MISSING("EM_AVR_OLD");
	case EM_MSP430_OLD: ARCH_MISSING("EM_MSP430_OLD");
	case EM_MT: ARCH_MISSING("EM_MT");
	case EM_CYGNUS_FR30: ARCH_MISSING("EM_CYGNUS_FR30");
	case EM_WEBASSEMBLY: ARCH_MISSING("EM_WEBASSEMBLY");
	case EM_S12Z: ARCH_MISSING("EM_S12Z");
	case EM_DLX: ARCH_MISSING("EM_DLX");
	case EM_CYGNUS_FRV: ARCH_MISSING("EM_CYGNUS_FRV");
	case EM_XC16X: ARCH_MISSING("EM_XC16X");
	case EM_CYGNUS_D10V: ARCH_MISSING("EM_CYGNUS_D10V");
	case EM_CYGNUS_D30V: ARCH_MISSING("EM_CYGNUS_D30V");
	case EM_IP2K_OLD: ARCH_MISSING("EM_IP2K_OLD");
	case EM_CYGNUS_POWERPC: ARCH_MISSING("EM_CYGNUS_POWERPC");
	case EM_CYGNUS_M32R: ARCH_MISSING("EM_CYGNUS_M32R");
	case EM_CYGNUS_V850: ARCH_MISSING("EM_CYGNUS_V850");
	case EM_S390_OLD: ARCH_MISSING("EM_S390_OLD");
	case EM_XTENSA_OLD: ARCH_MISSING("EM_XTENSA_OLD");
	case EM_XSTORMY16: ARCH_MISSING("EM_XSTORMY16");
	case EM_CYGNUS_MN10300: ARCH_MISSING("EM_CYGNUS_MN10300");
	case EM_CYGNUS_MN10200: ARCH_MISSING("EM_CYGNUS_MN10200");
	case EM_M32C_OLD: ARCH_MISSING("EM_M32C_OLD");
	case EM_IQ2000: ARCH_MISSING("EM_IQ2000");
	case EM_NIOS32: ARCH_MISSING("EM_NIOS32");
	case EM_CYGNUS_MEP: ARCH_MISSING("EM_CYGNUS_MEP");
	case EM_MOXIE_OLD: ARCH_MISSING("EM_MOXIE_OLD");
	case EM_MICROBLAZE_OLD: ARCH_MISSING("EM_MICROBLAZE_OLD");
	case EM_ADAPTEVA_EPIPHANY: ARCH_MISSING("EM_ADAPTEVA_EPIPHANY");
	case EM_V810: ARCH_MISSING("EM_V810");
	default:
		RZ_LOG_INFO("Relocation patching for machine %d is not implemented.\n", (int)e_machine);
		return;
	}
}
#undef ARCH_MISSING
