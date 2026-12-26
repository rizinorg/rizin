// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file elf_mips_got.c
 * \brief The GOT, gp and TLS block that rizin defines for a MIPS relocatable object.
 *
 * Position independent MIPS code reaches its data and the functions it calls
 * through gp: `lw t9, %call16(foo)(gp)` loads the address of foo from its
 * entry of the GOT (Global Offset Table), at a signed 16-bit offset from gp,
 * and `lw v0, %gp_rel(var)(gp)` reads a small variable near gp. Thread-local
 * variables are reached by their offsets from the thread pointer or in their
 * TLS block. In an object (ET_REL) these fields are relocations, as only the
 * linker lays out the GOT and the TLS block, chooses gp and assigns the
 * entries: the object has none of them.
 *
 * To analyze an object as it runs once linked, rizin defines them as GNU ld
 * would for a program made only of this object:
 *
 * - The GOT is a new map (vfile "mips-got", map "mips.got"), placed after the
 *   targets of the relocations (see Elf_(rz_bin_elf_get_targets_map_base)),
 *   aligned to 16 bytes. Its entries have the size of an address of the ELF
 *   class (4 bytes for o32 and n32, 8 bytes for n64), in this order:
 *     1. two reserved entries, 0: GOT[0] is for the lazy resolver and GOT[1]
 *        for the module pointer of GNU ld;
 *     2. the local entries, in the order of their first relocation:
 *        - a page entry for each 64 KiB page reached by a GOT16 or GOT_PAGE
 *          against a local symbol: (S + A + 0x8000) & ~0xffff, its high part,
 *          to which the paired LO16 or GOT_OFST adds the low 16 bits;
 *        - an entry for each local symbol and addend reached by another GOT
 *          relocation (i.e. GOT_DISP): S + A;
 *     3. the global entries: one for each global symbol reached by a GOT
 *        relocation, which holds S. As for GNU ld and LLD, the addend of such
 *        a relocation is not part of the entry. Each entry has a
 *        R_MIPS_GLOB_DAT relocation, appended after the ones of the file,
 *        which sets it when the relocations are patched (an import gets its
 *        reloc target) and names it with a reloc flag (i.e. reloc.foo);
 *     4. the TLS entries, which a static executable has as constants:
 *        - two for each symbol of a TLS_GD: the module of the object (1) and
 *          the DTP-relative offset of the symbol (see below);
 *        - two for the object when it has a TLS_LDM: its module (1) and 0;
 *        - one for each symbol of a TLS_GOTTPREL: its TP-relative offset.
 *        As for the other entries, a local symbol has one for each addend,
 *        and the entry of an undefined symbol, whose offset is not known, is 0.
 * - gp is 0x7ff0 bytes after the lowest address that it must reach: the start
 *   of the GOT or of the first gp-relative section (SHF_MIPS_GPREL, i.e.
 *   .sdata, .sbss, .lit4 and .lit8), as GNU ld places _gp 0x7ff0 bytes after
 *   the start of the small data. A 16-bit offset from gp then reaches 64 KiB
 *   from 16 bytes before that address. gp is exported as the symbol _gp, from
 *   which rizin sets analysis.gp.
 * - The TLS block of the object holds its TLS sections (SHF_TLS: .tdata and
 *   .tbss) in the order of the section headers, each one aligned as it
 *   requires, as the block of module 1, the executable. As the MIPS psABI
 *   defines, the thread pointer is 0x7000 bytes after the start of the block
 *   (TP-relative offset: offset in the block - 0x7000) and the DTP-relative
 *   offsets are the offsets in the block - 0x8000.
 *
 * The relocations are then resolved as GNU ld does (bfd/elfxx-mips.c,
 * mips_elf_calculate_relocation), with G the address of the entry of the
 * relocation and gp0 the gp the object was assembled for (ri_gp_value of
 * .reginfo or of the ODK_REGINFO option, 0 for the objects of gas and LLVM):
 *   GOT16, CALL16, GOT_DISP, GOT_PAGE:  G - gp
 *   GOT_HI16, CALL_HI16:                (G - gp + 0x8000) >> 16
 *   GOT_LO16, CALL_LO16:                G - gp
 *   GOT_OFST:                           S + A, the low half (local), or A (global)
 *   GPREL16, LITERAL, GPREL7_S2:        S + A - gp, plus gp0 for a local symbol
 *   GPREL32:                            S + A + gp0 - gp
 *   HI16, LO16 against _gp_disp:        gp - P, the distance from the instruction
 *                                       to gp, with which a function computes gp
 *                                       from its address in t9 (.cpload)
 *   __gnu_local_gp:                     gp
 *   TLS_GD, TLS_LDM, TLS_GOTTPREL:      G - gp
 *   TLS_DTPREL_HI16, TLS_DTPREL_LO16:   the halves of the DTP-relative offset of S + A
 *   TLS_TPREL_HI16, TLS_TPREL_LO16:     the halves of the TP-relative offset of S + A
 *   TLS_DTPREL32, TLS_DTPREL64:         the DTP-relative offset of S + A
 *   TLS_TPREL32, TLS_TPREL64:           the TP-relative offset of S + A
 *   TLS_DTPMOD32, TLS_DTPMOD64:         1
 * and their microMIPS and MIPS16 forms. A field whose value does not fit is
 * left as it is, as for an object larger than gp can reach.
 */

#include "elf.h"
#include <rz_util/ht_su.h>

/// Bytes between gp and the lowest address that it reaches, as GNU ld places _gp.
#define MIPS_GP_BIAS 0x7ff0

/// Reserved entries at the start of the GOT: lazy resolver and module pointer.
#define MIPS_GOT_RESERVED 2

/// Module of the TLS block of the object, the one of an executable.
#define MIPS_TLS_MODULE 1

/// What a relocation needs in the GOT.
typedef enum {
	MIPS_GOT_NONE, ///< no entry
	MIPS_GOT_PAGE, ///< the page of a local symbol and addend
	MIPS_GOT_SYMBOL, ///< the address of a symbol, plus the addend for a local one
	MIPS_GOT_TLS_GD, ///< module and DTP-relative offset of a symbol (TLS_GD)
	MIPS_GOT_TLS_LDM, ///< module of the object and 0 (TLS_LDM)
	MIPS_GOT_TLS_IE, ///< TP-relative offset of a symbol (TLS_GOTTPREL)
} MipsGotKind;

/// The group of an entry, in the order of the GOT.
typedef enum {
	MIPS_GOT_GROUP_LOCAL,
	MIPS_GOT_GROUP_GLOBAL,
	MIPS_GOT_GROUP_TLS,
} MipsGotGroup;

/// An entry of the GOT, while it is laid out.
typedef struct {
	MipsGotKind kind;
	MipsGotGroup group;
	ut64 sym; ///< symbol of a global entry
	ut64 values[2]; ///< values of the slots of an entry that is not global
	ut8 slots; ///< number of slots of the entry: 2 for TLS_GD and TLS_LDM, else 1
	ut64 offset; ///< offset from the start of the GOT
} MipsGotEntry;

/**
 * \brief The type of the first operation of \p reloc: the one that decides its entry.
 *
 * The relocations of n64 can compose up to three operations in one r_info.
 *
 * \param bin The ELF object.
 * \param reloc The relocation.
 * \return The type of the first operation.
 */
static ut32 mips_primary_type(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL const RzBinElfReloc *reloc) {
	return bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64 ? ELF64_MIPS_R_TYPE((ut32)reloc->type) : (ut32)reloc->type;
}

/**
 * \brief What \p type needs in the GOT, against a local symbol when \p local is true.
 *
 * A GOT16 or GOT_PAGE against a local symbol takes the page of the address,
 * which its LO16 or GOT_OFST completes, against a global symbol its address.
 *
 * \param type The type of the relocation (the first operation of a n64 one).
 * \param local Whether the symbol of the relocation is local.
 * \return What the relocation needs in the GOT.
 */
static MipsGotKind mips_got_kind(ut32 type, bool local) {
	switch (type) {
	case R_MIPS_GOT16:
	case R_MICROMIPS_GOT16:
	case R_MIPS16_GOT16:
	case R_MIPS_GOT_PAGE:
	case R_MICROMIPS_GOT_PAGE:
		return local ? MIPS_GOT_PAGE : MIPS_GOT_SYMBOL;
	case R_MIPS_CALL16:
	case R_MICROMIPS_CALL16:
	case R_MIPS16_CALL16:
	case R_MIPS_GOT_DISP:
	case R_MICROMIPS_GOT_DISP:
	case R_MIPS_GOT_HI16:
	case R_MIPS_GOT_LO16:
	case R_MIPS_CALL_HI16:
	case R_MIPS_CALL_LO16:
	case R_MICROMIPS_GOT_HI16:
	case R_MICROMIPS_GOT_LO16:
	case R_MICROMIPS_CALL_HI16:
	case R_MICROMIPS_CALL_LO16:
		return MIPS_GOT_SYMBOL;
	case R_MIPS_TLS_GD:
	case R_MICROMIPS_TLS_GD:
	case R_MIPS16_TLS_GD:
		return MIPS_GOT_TLS_GD;
	case R_MIPS_TLS_LDM:
	case R_MICROMIPS_TLS_LDM:
	case R_MIPS16_TLS_LDM:
		return MIPS_GOT_TLS_LDM;
	case R_MIPS_TLS_GOTTPREL:
	case R_MICROMIPS_TLS_GOTTPREL:
	case R_MIPS16_TLS_GOTTPREL:
		return MIPS_GOT_TLS_IE;
	default:
		return MIPS_GOT_NONE;
	}
}

/**
 * \brief Reads the gp the object was assembled for: ri_gp_value of .reginfo
 * (o32) or of the ODK_REGINFO option of .MIPS.options (n32, n64).
 *
 * \param bin The ELF object.
 * \return The value, or 0 when the object has none.
 */
static ut64 mips_read_gp0(RZ_NONNULL ELFOBJ *bin) {
	bool is_64 = bin->ehdr.e_ident[EI_CLASS] == ELFCLASS64;
	RzBinElfSection *section;
	rz_bin_elf_foreach_sections(bin, section) {
		if (!section->is_valid || UT64_ADD_OVFCHK(section->offset, section->size)) {
			continue;
		}
		if (section->type == SHT_MIPS_REGINFO && section->size >= 24) {
			// Elf32_RegInfo: ri_gprmask, ri_cprmask[4], ri_gp_value
			ut32 gp0 = 0;
			return rz_buf_read_ble32_at(bin->b, section->offset + 20, &gp0, bin->big_endian) ? gp0 : 0;
		}
		if (section->type != SHT_MIPS_OPTIONS) {
			continue;
		}
		// Elf_Options: kind (1 byte), size of the option with this header (1 byte),
		// section (2 bytes), info (4 bytes), followed by the data of the option.
		for (ut64 offset = 0; offset + 8 <= section->size;) {
			ut8 kind = 0, size = 0;
			if (!rz_buf_read8_at(bin->b, section->offset + offset, &kind) ||
				!rz_buf_read8_at(bin->b, section->offset + offset + 1, &size) || size < 8 ||
				offset + size > section->size) {
				// the option must be inside the section
				break;
			}
			if (kind == ODK_REGINFO) {
				ut64 at = section->offset + offset + 8;
				if (is_64 && size >= 8 + 32) {
					// Elf64_RegInfo: ri_gprmask, ri_pad, ri_cprmask[4], ri_gp_value
					ut64 gp0 = 0;
					return rz_buf_read_ble64_at(bin->b, at + 24, &gp0, bin->big_endian) ? gp0 : 0;
				} else if (!is_64 && size >= 8 + 24) {
					ut32 gp0 = 0;
					return rz_buf_read_ble32_at(bin->b, at + 20, &gp0, bin->big_endian) ? gp0 : 0;
				}
				return 0;
			}
			offset += size;
		}
	}
	return 0;
}

/**
 * \brief The ordinal of the import named \p name (i.e. _gp_disp), or UT64_MAX.
 *
 * \param bin The ELF object.
 * \param name The name of the import.
 */
static ut64 mips_import_ordinal(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL const char *name) {
	RzBinElfSymbol *import;
	rz_bin_elf_foreach_imports(bin, import) {
		if (import->name && !strcmp(import->name, name)) {
			return import->ordinal;
		}
	}
	return UT64_MAX;
}

/**
 * \brief The lowest address that gp must reach: the start of the GOT at
 * \p got or of the first gp-relative section.
 *
 * \param bin The ELF object.
 * \param got The address of the GOT.
 */
static ut64 mips_gp_base(RZ_NONNULL ELFOBJ *bin, ut64 got) {
	ut64 low = got;
	RzBinElfSection *section;
	rz_bin_elf_foreach_sections(bin, section) {
		if (section->is_valid && section->rva != UT64_MAX && (section->flags & SHF_ALLOC) && (section->flags & SHF_MIPS_GPREL)) {
			low = RZ_MIN(low, section->rva);
		}
	}
	return low;
}

/**
 * \brief Writes \p value in the entry of the GOT at \p offset.
 *
 * \param bin The ELF object, for its endianness.
 * \param got The GOT.
 * \param offset The offset of the entry from the start of the GOT.
 * \param value The value of the entry.
 */
static void mips_got_write(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL RzBinElfMipsGot *got, ut64 offset, ut64 value) {
	ut8 buf[8];
	rz_write_ble(buf, value, bin->big_endian, got->entry_size * 8);
	rz_buf_write_at(got->buf, offset, buf, got->entry_size);
}

/**
 * \brief Finds the entry \p entry describes, adding it when it is new.
 *
 * \param entries The entries laid out so far.
 * \param keys The index in \p entries of each entry, by \p key.
 * \param key What tells the entry apart: its kind and contents.
 * \param entry The entry.
 * \return The index of the entry in \p entries, or SIZE_MAX on allocation failure.
 */
static size_t mips_got_add(RZ_NONNULL RzVector /*<MipsGotEntry>*/ *entries, RZ_NONNULL HtSU *keys, RZ_NONNULL const char *key, RZ_NONNULL MipsGotEntry *entry) {
	bool found = false;
	ut64 index = ht_su_find(keys, key, &found);
	if (found) {
		return (size_t)index;
	}
	if (!rz_vector_push(entries, entry) || !ht_su_insert(keys, key, rz_vector_len(entries) - 1)) {
		return SIZE_MAX;
	}
	return rz_vector_len(entries) - 1;
}

/**
 * \brief Describes the entry of the GOT that \p reloc needs.
 *
 * \param bin The ELF object.
 * \param reloc The relocation.
 * \param key Set to what tells the entry apart from the others.
 * \param key_size The size of \p key.
 * \param entry Set to the entry.
 * \return false when \p reloc needs no entry, or one that cannot be computed.
 */
static bool mips_got_describe(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL const RzBinElfReloc *reloc, RZ_NONNULL RZ_OUT char *key, size_t key_size, RZ_NONNULL RZ_OUT MipsGotEntry *entry) {
	if (mips_got_kind(mips_primary_type(bin, reloc), true) == MIPS_GOT_NONE) {
		// before looking for the symbol, which takes a walk over the symbols
		return false;
	}
	RzBinElfSymbol *symbol = reloc->sym ? Elf_(rz_bin_elf_get_symbol)(bin, reloc->sym) : NULL;
	bool local = symbol && RZ_STR_EQ(symbol->bind, RZ_BIN_BIND_LOCAL_STR);
	bool defined = symbol && symbol->vaddr != UT64_MAX;
	ut64 address = defined ? symbol->vaddr + reloc->addend : UT64_MAX;
	memset(entry, 0, sizeof(*entry));
	entry->kind = mips_got_kind(mips_primary_type(bin, reloc), local);
	entry->slots = 1;
	switch (entry->kind) {
	case MIPS_GOT_NONE:
		return false;
	case MIPS_GOT_PAGE:
		if (!defined) {
			return false;
		}
		entry->values[0] = (address + 0x8000) & ~(ut64)0xffff;
		snprintf(key, key_size, "page.%" PFMT64x, entry->values[0]);
		return true;
	case MIPS_GOT_SYMBOL:
		if (!local) {
			// set by its R_MIPS_GLOB_DAT
			entry->group = MIPS_GOT_GROUP_GLOBAL;
			entry->sym = reloc->sym;
			snprintf(key, key_size, "global.%" PFMT64x, reloc->sym);
			return true;
		}
		if (!defined) {
			return false;
		}
		entry->values[0] = address;
		snprintf(key, key_size, "local.%" PFMT64x, address);
		return true;
	case MIPS_GOT_TLS_GD:
	case MIPS_GOT_TLS_IE: {
		// The offset of an undefined symbol is not known: its entry stays 0.
		ut64 offset = defined ? Elf_(rz_bin_elf_mips_tls_offset)(bin, address) : UT64_MAX;
		entry->group = MIPS_GOT_GROUP_TLS;
		if (entry->kind == MIPS_GOT_TLS_GD) {
			entry->slots = 2;
			entry->values[0] = MIPS_TLS_MODULE;
			entry->values[1] = offset != UT64_MAX ? offset - MIPS_TLS_DTP_OFFSET : 0;
		} else {
			entry->values[0] = offset != UT64_MAX ? offset - MIPS_TLS_TP_OFFSET : 0;
		}
		snprintf(key, key_size, "%s.%" PFMT64x ".%" PFMT64x, entry->kind == MIPS_GOT_TLS_GD ? "gd" : "ie",
			reloc->sym, local ? (ut64)reloc->addend : 0);
		return true;
	}
	case MIPS_GOT_TLS_LDM:
		entry->group = MIPS_GOT_GROUP_TLS;
		entry->slots = 2;
		entry->values[0] = MIPS_TLS_MODULE;
		snprintf(key, key_size, "ldm");
		return true;
	}
	return false;
}

/**
 * \brief Defines the GOT and gp of a MIPS relocatable object, as described at the top of this file.
 *
 * Needs the relocations, the symbols and the imports. The global entries get
 * their R_MIPS_GLOB_DAT relocations, appended to the ones of \p bin.
 *
 * \param bin The ELF object.
 * \return The GOT, or NULL when \p bin is not a MIPS object, needs no GOT, or on failure.
 */
RZ_OWN RzBinElfMipsGot *Elf_(rz_bin_elf_mips_got_new)(RZ_NONNULL ELFOBJ *bin) {
	rz_return_val_if_fail(bin, NULL);
	ut16 machine = bin->ehdr.e_machine;
	if ((machine != EM_MIPS && machine != EM_MIPS_RS3_LE && machine != EM_MIPS_X) ||
		bin->ehdr.e_type != ET_REL || !Elf_(rz_bin_elf_has_relocs)(bin)) {
		return NULL;
	}
	// The page entries depend on the addends, which REL relocations hold in their fields.
	Elf_(rz_bin_elf_relocs_read_addends)(bin);

	RzBinElfMipsGot *got = RZ_NEW0(RzBinElfMipsGot);
	RzVector *entries = rz_vector_new(sizeof(MipsGotEntry), NULL, NULL);
	HtSU *keys = ht_su_new(HT_STR_DUP);
	HtUU *entry_of = ht_uu_new();
	if (!got || !entries || !keys || !entry_of) {
		goto fail;
	}
	got->entry_size = sizeof(Elf_(Addr));
	got->gp0 = mips_read_gp0(bin);
	got->gp_disp = mips_import_ordinal(bin, "_gp_disp");
	got->gnu_local_gp = mips_import_ordinal(bin, "__gnu_local_gp");
	got->entry_of = entry_of;

	// the entry of each relocation, by its index
	size_t count = rz_vector_len(bin->relocs);
	size_t *index_of = RZ_NEWS(size_t, count);
	if (!index_of) {
		goto fail;
	}
	// An object without GOT relocations still gets the reserved entries and gp.
	size_t globals = 0;
	for (size_t i = 0; i < count; i++) {
		index_of[i] = SIZE_MAX;
		char key[128];
		MipsGotEntry entry;
		if (!mips_got_describe(bin, rz_vector_index_ptr(bin->relocs, i), key, sizeof(key), &entry)) {
			continue;
		}
		size_t before = rz_vector_len(entries);
		size_t index = mips_got_add(entries, keys, key, &entry);
		if (index == SIZE_MAX) {
			free(index_of);
			goto fail;
		}
		globals += entry.group == MIPS_GOT_GROUP_GLOBAL && rz_vector_len(entries) > before;
		index_of[i] = index;
	}

	// After the reserved entries: the local ones, the global ones, the TLS ones.
	ut64 offset = MIPS_GOT_RESERVED * got->entry_size;
	MipsGotEntry *entry;
	for (MipsGotGroup group = MIPS_GOT_GROUP_LOCAL; group <= MIPS_GOT_GROUP_TLS; group++) {
		rz_vector_foreach (entries, entry) {
			if (entry->group == group) {
				entry->offset = offset;
				offset += entry->slots * got->entry_size;
			}
		}
	}
	got->size = offset;

	// The GOT follows the targets of the relocations, including the ones of its global entries.
	ut64 target_size = bin->bits ? bin->bits / 8 : 8;
	if (UT64_ADD_OVFCHK(count, globals) || UT64_MUL_OVFCHK(count + globals, target_size) ||
		UT64_ADD_OVFCHK(bin->reloc_targets_map_base, (count + globals) * target_size)) {
		free(index_of);
		goto fail;
	}
	got->vaddr = bin->reloc_targets_map_base + (count + globals) * target_size;
	if (UT64_ADD_OVFCHK(got->vaddr, rz_num_align_delta(got->vaddr, 16) + MIPS_GP_BIAS + got->size)) {
		free(index_of);
		goto fail;
	}
	got->vaddr += rz_num_align_delta(got->vaddr, 16);
	got->gp = mips_gp_base(bin, got->vaddr) + MIPS_GP_BIAS;
	// at most one entry per relocation read from the file: the size grows with the file
	got->buf = rz_buf_new_empty(got->size);
	if (!got->buf) {
		free(index_of);
		goto fail;
	}

	for (size_t i = 0; i < count; i++) {
		if (index_of[i] != SIZE_MAX) {
			MipsGotEntry *e = rz_vector_index_ptr(entries, index_of[i]);
			if (!ht_uu_insert(entry_of, i, e->offset)) {
				free(index_of);
				goto fail;
			}
		}
	}
	free(index_of);

	got->first_reloc = rz_vector_len(bin->relocs);
	rz_vector_foreach (entries, entry) {
		if (entry->group != MIPS_GOT_GROUP_GLOBAL) {
			for (ut8 slot = 0; slot < entry->slots; slot++) {
				mips_got_write(bin, got, entry->offset + slot * got->entry_size, entry->values[slot]);
			}
			continue;
		}
		RzBinElfReloc reloc = {
			.sym = entry->sym,
			.type = R_MIPS_GLOB_DAT,
			.mode = DT_RELA, // no field holds its addend
			.offset = got->vaddr + entry->offset,
			.paddr = UT64_MAX, // the GOT is not in the file
			.vaddr = got->vaddr + entry->offset,
		};
		if (!rz_vector_push(bin->relocs, &reloc)) {
			goto fail;
		}
	}
	rz_vector_free(entries);
	ht_su_free(keys);
	return got;

fail:
	if (got) {
		// the appended relocations would point into no GOT
		while (got->first_reloc && rz_vector_len(bin->relocs) > got->first_reloc) {
			rz_vector_pop(bin->relocs, NULL);
		}
		rz_buf_free(got->buf);
		free(got);
	}
	rz_vector_free(entries);
	ht_su_free(keys);
	ht_uu_free(entry_of);
	return NULL;
}

/**
 * \brief The offset of \p vaddr in the TLS block of the object, as described
 * at the top of this file.
 *
 * \param bin The ELF object.
 * \param vaddr An address in a TLS section of the object (i.e. of a TLS symbol plus its addend).
 * \return The offset, or UT64_MAX when \p vaddr is not in a TLS section.
 */
ut64 Elf_(rz_bin_elf_mips_tls_offset)(RZ_NONNULL ELFOBJ *bin, ut64 vaddr) {
	rz_return_val_if_fail(bin, UT64_MAX);
	ut64 offset = 0;
	RzBinElfSection *section;
	rz_bin_elf_foreach_sections(bin, section) {
		if (!section->is_valid || section->rva == UT64_MAX || !(section->flags & SHF_TLS)) {
			continue;
		}
		if (section->align > 1) {
			offset += rz_num_align_delta(offset, section->align);
		}
		if (vaddr >= section->rva && vaddr - section->rva < RZ_MAX(section->size, 1)) {
			return offset + vaddr - section->rva;
		}
		offset += section->size;
	}
	return UT64_MAX;
}

/**
 * \brief Frees the GOT of a MIPS relocatable object.
 *
 * \param got The GOT.
 */
void Elf_(rz_bin_elf_mips_got_free)(RZ_NULLABLE RZ_OWN RzBinElfMipsGot *got) {
	if (!got) {
		return;
	}
	rz_buf_free(got->buf);
	ht_uu_free(got->entry_of);
	free(got);
}

/**
 * \brief The index of \p reloc in \p bin->relocs.
 *
 * The addresses are compared as integers: subtracting the pointers would be undefined
 * when \p reloc is not in the vector.
 *
 * \param bin The ELF object.
 * \param reloc A relocation.
 * \param index Set to the index of \p reloc.
 * \return false when \p reloc is not an element of \p bin->relocs.
 */
static bool mips_reloc_index(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL const RzBinElfReloc *reloc, RZ_NONNULL RZ_OUT size_t *index) {
	const RzBinElfReloc *head = bin->relocs ? rz_vector_head(bin->relocs) : NULL;
	if (!head) {
		return false;
	}
	uintptr_t at = (uintptr_t)reloc;
	uintptr_t start = (uintptr_t)head;
	if (at < start || (at - start) % sizeof(RzBinElfReloc)) {
		return false;
	}
	size_t i = (at - start) / sizeof(RzBinElfReloc);
	if (i >= rz_vector_len(bin->relocs)) {
		return false;
	}
	*index = i;
	return true;
}

/**
 * \brief The address of the GOT entry that \p reloc reaches (i.e. its CALL16), or UT64_MAX.
 *
 * \param bin The ELF object.
 * \param reloc A relocation of \p bin->relocs.
 * \return The address of the entry.
 */
ut64 Elf_(rz_bin_elf_mips_got_entry)(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL const RzBinElfReloc *reloc) {
	rz_return_val_if_fail(bin && reloc, UT64_MAX);
	if (!bin->mips_got) {
		return UT64_MAX;
	}
	size_t index = 0;
	if (!mips_reloc_index(bin, reloc, &index)) {
		return UT64_MAX;
	}
	bool found = false;
	ut64 offset = ht_uu_find(bin->mips_got->entry_of, index, &found);
	return found ? bin->mips_got->vaddr + offset : UT64_MAX;
}

/**
 * \brief Whether \p reloc is the R_MIPS_GLOB_DAT of a global entry of the GOT of the object.
 *
 * \param bin The ELF object.
 * \param reloc A relocation of \p bin->relocs.
 * \return true when \p reloc sets an entry of the GOT of rizin.
 */
bool Elf_(rz_bin_elf_mips_got_is_entry)(RZ_NONNULL ELFOBJ *bin, RZ_NONNULL const RzBinElfReloc *reloc) {
	rz_return_val_if_fail(bin && reloc, false);
	if (!bin->mips_got) {
		return false;
	}
	size_t index = 0;
	return mips_reloc_index(bin, reloc, &index) && index >= bin->mips_got->first_reloc;
}

/**
 * \brief Sets the entry of the GOT at \p vaddr to \p value (i.e. when its R_MIPS_GLOB_DAT is patched).
 *
 * Nothing is written when \p bin has no GOT of rizin or \p vaddr is not one of its entries.
 *
 * \param bin The ELF object.
 * \param vaddr The address of the entry.
 * \param value The value of the entry.
 */
void Elf_(rz_bin_elf_mips_got_set)(RZ_NONNULL ELFOBJ *bin, ut64 vaddr, ut64 value) {
	rz_return_if_fail(bin);
	RzBinElfMipsGot *got = bin->mips_got;
	if (!got || got->size < got->entry_size || vaddr < got->vaddr || vaddr - got->vaddr > got->size - got->entry_size) {
		return;
	}
	mips_got_write(bin, got, vaddr - got->vaddr, value);
}
