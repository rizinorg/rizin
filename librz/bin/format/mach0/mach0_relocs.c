// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021-2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "mach0.h"
#include <rz_util/ht_uu.h>

#include "mach0_utils.inc"

#define RELOCATION_INFO_SIZE 8 // sizeof(struct relocation_info)

static bool read_relocation_info(RzBuffer *buf, ut64 *offset, struct relocation_info *dst, bool big_endian) {
	ut32 address = 0;
	ut32 field = 0;
	if (!rz_buf_read_ble32_offset(buf, offset, &address, big_endian) ||
		!rz_buf_read_ble32_offset(buf, offset, &field, big_endian)) {
		return false;
	}
	dst->r_address = (st32)address;
	if (big_endian) {
		dst->r_type = field & rz_num_bitmask(4);
		field >>= 4;
		dst->r_extern = field & rz_num_bitmask(1);
		field >>= 1;
		dst->r_length = field & rz_num_bitmask(2);
		field >>= 2;
		dst->r_pcrel = field & rz_num_bitmask(1);
		field >>= 1;
		dst->r_symbolnum = field & rz_num_bitmask(24);
	} else {
		dst->r_symbolnum = field & rz_num_bitmask(24);
		field >>= 24;
		dst->r_pcrel = field & rz_num_bitmask(1);
		field >>= 1;
		dst->r_length = field & rz_num_bitmask(2);
		field >>= 2;
		dst->r_extern = field & rz_num_bitmask(1);
		field >>= 1;
		dst->r_type = field & rz_num_bitmask(4);
	}
	return true;
}

static int reloc_comparator(struct reloc_t *a, struct reloc_t *b, void *user) {
	// the difference of two ut64 does not fit in an int
	return a->addr < b->addr ? -1 : (a->addr > b->addr ? 1 : 0);
}

/**
 * \brief Inserts \p reloc into \p relocs, freeing it when a reloc with the same key already exists
 */
static void insert_reloc(RzSkipList *relocs, struct reloc_t *reloc) {
	RzSkipListNode *node = rz_skiplist_insert(relocs, reloc);
	if (!node || node->data != reloc) {
		free(reloc);
	}
}

static void parse_relocation_info(struct MACH0_(obj_t) * bin, RzBuffer *buf, RzSkipList *relocs, ut32 offset, ut32 num) {
	if (!num || !offset || (st32)num < 0) {
		return;
	}

	ut64 total_size = (ut64)num * RELOCATION_INFO_SIZE;
	if ((ut64)offset + total_size > bin->size) {
		return;
	}

	ut64 cursor = offset;
	for (size_t i = 0; i < num; i++) {
		struct relocation_info a_info;
		if (!read_relocation_info(buf, &cursor, &a_info, bin->big_endian)) {
			return;
		}
		ut32 sym_num = a_info.r_symbolnum;
		if (sym_num >= bin->nsymtab) {
			continue;
		}

		ut32 stridx = bin->symtab[sym_num].n_strx;
		char *sym_name = MACH0_(get_name)(bin, stridx, false);
		if (!sym_name) {
			continue;
		}

		struct reloc_t *reloc = RZ_NEW0(struct reloc_t);
		if (!reloc) {
			free(sym_name);
			return;
		}

		reloc->addr = MACH0_(paddr_to_vaddr)(bin, a_info.r_address);
		reloc->offset = a_info.r_address;
		reloc->ord = sym_num;
		reloc->type = a_info.r_type; // enum RelocationInfoType
		reloc->external = a_info.r_extern;
		reloc->pc_relative = a_info.r_pcrel;
		reloc->chained = false;
		reloc->size = 1 << a_info.r_length; // macho/reloc.h says: 0=byte, 1=word, 2=long, 3=quad
		rz_str_ncpy(reloc->name, sym_name, sizeof(reloc->name) - 1);
		insert_reloc(relocs, reloc);
		free(sym_name);
	}
}

static inline bool is_valid_ordinal_table_size(ut64 size) {
	return size > 0 && size <= UT16_MAX;
}

static int parse_import_ptr(struct MACH0_(obj_t) * bin, struct reloc_t *reloc, int idx) {
	int i;
	size_t wordsize;
	ut32 stype;
	if (!bin || !bin->sects || !bin->symtab || !bin->indirectsyms || idx < 0 || idx >= bin->nsymtab) {
		return 0;
	}
	wordsize = get_word_size(bin);
	if ((bin->symtab[idx].n_desc & REFERENCE_TYPE) == REFERENCE_FLAG_UNDEFINED_LAZY) {
		stype = S_LAZY_SYMBOL_POINTERS;
	} else {
		stype = S_NON_LAZY_SYMBOL_POINTERS;
	}

	reloc->offset = 0;
	reloc->addr = 0;
	reloc->addend = 0;
#define CASE(T) \
	case ((T) / 8): reloc->type = RZ_BIN_RELOC_##T; break
	switch (wordsize) {
		CASE(8);
		CASE(16);
		CASE(32);
		CASE(64);
	default: return false;
	}
#undef CASE

	for (i = 0; i < bin->nsects; i++) {
		if ((bin->sects[i].flags & SECTION_TYPE) == stype) {
			st64 sym = -1;
			for (ut32 j = 0; j < bin->nindirectsyms; j++) {
				ut64 indidx = (ut64)bin->sects[i].reserved1 + j;
				if (indidx >= bin->nindirectsyms) {
					break;
				}
				if ((ut32)idx == bin->indirectsyms[indidx]) {
					sym = (st64)j;
					break;
				}
			}
			reloc->offset = sym == -1 ? 0 : bin->sects[i].offset + (ut64)sym * wordsize;
			reloc->addr = sym == -1 ? 0 : bin->sects[i].addr + (ut64)sym * wordsize;
			return true;
		}
	}
	return false;
}

typedef struct {
	struct MACH0_(obj_t) * obj;
	RzSkipList *dst;
} FixupsAsRelocsCtx;

static void fixups_as_relocs_cb(struct mach0_chained_fixup_t *fixup, void *user) {
	FixupsAsRelocsCtx *ctx = user;
	struct reloc_t *reloc = RZ_NEW0(struct reloc_t);
	if (!reloc) {
		return;
	}
	reloc->offset = fixup->paddr;
	reloc->addr = ctx->obj->baddr + fixup->paddr;
	reloc->addend = fixup->addend;
	reloc->type = fixup->size == 4 ? RZ_BIN_RELOC_32 : RZ_BIN_RELOC_64;
	reloc->ord = fixup->is_bind ? fixup->bind_ordinal : -1;
	reloc->external = fixup->is_bind;
	reloc->chained = true;
	reloc->size = fixup->size;

	if (fixup->is_bind) {
		struct MACH0_(chained_import_t) import;
		if (MACH0_(get_chained_import)(ctx->obj, fixup->bind_ordinal, &import)) {
			char *name = MACH0_(chained_import_read_symbol_name)(ctx->obj, &import);
			if (name) {
				strncpy(reloc->name, name, sizeof(reloc->name) - 1);
				free(name);
			}
		}
	}

	insert_reloc(ctx->dst, reloc);
}

static void parse_relocs_from_chained_fixups(RzSkipList *dst, struct MACH0_(obj_t) * bin) {
	FixupsAsRelocsCtx ctx = {
		.obj = bin,
		.dst = dst
	};
	// clang-format off
	MACH0_(chained_fixups_foreach)(bin, fixups_as_relocs_cb, &ctx);
	// clang-format on
}

/**
 * \brief Checks that the \p count binds of BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB fit in the segment
 * \param bin Mach-O object
 * \param seg_off Offset within the segment of the first bind
 * \param seg_size Size of the segment (vmsize)
 * \param count Number of binds, from the file
 * \param step Distance between two binds, never 0
 * \return true when all the binds are within the segment and the bound region is not bigger than the binary
 *
 * The bound pointers are stored in the binary, so the region they span cannot be bigger than the binary
 * itself: this bounds the number of binds of a fuzzed file even when its segments have a huge vmsize.
 */
static bool ulebs_times_bind_fits(const struct MACH0_(obj_t) * bin, ut64 seg_off, ut64 seg_size, ut64 count, ut64 step) {
	const ut64 bind_space = RZ_MIN(seg_size, bin->size);
	if (!count) {
		return true;
	}
	if (seg_off >= bind_space) {
		return false;
	}
	const ut64 fit = (bind_space - seg_off - 1) / step + 1;
	return count <= fit && !UT64_MUL_OVFCHK(count, step) && !UT64_ADD_OVFCHK(seg_off, count * step);
}

/**
 * \brief Executes the bind opcodes of LC_DYLD_INFO and calls the callbacks for each of them
 * \param bin Mach-O object
 * \param buf Buffer containing the Mach-O binary
 * \param threaded_table_size_cb Called for BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB
 * \param do_bind_cb Called for each bind, can be NULL
 * \param threaded_apply_cb Called for BIND_SUBOPCODE_THREADED_APPLY
 * \param user User data passed to the callbacks
 */
RZ_IPI void MACH0_(bind_opcodes_foreach)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL BindOpcodesThreadedTableSizeCb threaded_table_size_cb,
	RZ_NULLABLE BindOpcodesBindCb do_bind_cb,
	RZ_NONNULL BindOpcodesThreadedApplyCb threaded_apply_cb,
	RZ_NULLABLE void *user) {
	rz_return_if_fail(bin && buf && threaded_table_size_cb && threaded_apply_cb);
	if (!bin->dyld_info) {
		return;
	}
	ut8 *opcodes, rel_type = 0;
	size_t bind_size, lazy_size, weak_size;
	size_t wordsize = get_word_size(bin);

#define CASE(T) \
	case ((T) / 8): rel_type = RZ_BIN_RELOC_##T; break
	switch (wordsize) {
		CASE(8);
		CASE(16);
		CASE(32);
		CASE(64);
	default: return;
	}
#undef CASE
	bind_size = bin->dyld_info->bind_size;
	lazy_size = bin->dyld_info->lazy_bind_size;
	weak_size = bin->dyld_info->weak_bind_size;

	if (!bind_size && !lazy_size) {
		return;
	}

	if ((bind_size + lazy_size) < 1) {
		return;
	}
	// the offsets and sizes are ut32: add them on 64 bits so that they cannot wrap
	if ((ut64)bin->dyld_info->bind_off + bind_size > bin->size) {
		return;
	}
	if ((ut64)bin->dyld_info->lazy_bind_off + lazy_size > bin->size) {
		return;
	}
	if ((ut64)bin->dyld_info->bind_off + bind_size + lazy_size > bin->size) {
		return;
	}
	if ((ut64)bin->dyld_info->weak_bind_off + weak_size > bin->size) {
		return;
	}
	ut64 amount = bind_size + lazy_size + weak_size;
	if (amount == 0 || amount > UT32_MAX) {
		return;
	}
	if (!bin->segs || bin->nsegs <= 0) {
		return;
	}
	opcodes = calloc(1, amount + 1);
	if (!opcodes) {
		return;
	}

	ut64 bind_off = bin->dyld_info->bind_off;
	ut64 lazy_off = bin->dyld_info->lazy_bind_off;
	ut64 weak_off = bin->dyld_info->weak_bind_off;
	if (!rz_buf_read_offset(buf, &bind_off, opcodes, bind_size) ||
		!rz_buf_read_offset(buf, &lazy_off, opcodes + bind_size, lazy_size) ||
		!rz_buf_read_offset(buf, &weak_off, opcodes + bind_size + lazy_size, weak_size)) {
		RZ_LOG_ERROR("mach0: read (dyld_info bind) at 0x%08" PFMT64x "\n", (ut64)(size_t)bin->dyld_info->bind_off);
		RZ_FREE(opcodes);
		return;
	}

	bool is_threaded = false;
	size_t partition_sizes[] = { bind_size, lazy_size, weak_size };
	size_t pidx;
	size_t opcodes_offset = 0;
	for (pidx = 0; pidx < RZ_ARRAY_SIZE(partition_sizes); pidx++) {
		size_t partition_size = partition_sizes[pidx];

		ut8 type = 0;
		int lib_ord = 0, seg_idx = -1, sym_ord = -1;
		char *sym_name = NULL;
		size_t j;
		st64 addend = 0;
		ut64 seg_off = 0;
		ut64 count = 0, step = 0;
		ut64 seg_size = bin->segs[0].vmsize;

		ut8 *p = opcodes + opcodes_offset;
		ut8 *end = p + partition_size;
		bool done = false;
		while (!done && p < end) {
			ut8 imm = *p & BIND_IMMEDIATE_MASK;
			ut8 op = *p & BIND_OPCODE_MASK;
			p++;
			switch (op) {
			case BIND_OPCODE_DONE: {
				bool in_lazy_binds = pidx == 1;
				if (!in_lazy_binds) {
					done = true;
				}
				break;
			}
			case BIND_OPCODE_THREADED: {
				switch (imm) {
				case BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB: {
					is_threaded = true;
					if (!threaded_table_size_cb) {
						continue;
					}
					ut64 table_size = read_uleb128(&p, end);
					if (!is_valid_ordinal_table_size(table_size)) {
						RZ_LOG_ERROR("mach0: BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB size is wrong\n");
						break;
					}
					threaded_table_size_cb(table_size, user);
					sym_ord = 0;
					break;
				}
				case BIND_SUBOPCODE_THREADED_APPLY:
					// a BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB must come first
					if (threaded_apply_cb && seg_idx >= 0) {
						threaded_apply_cb(seg_idx, seg_off, user);
					}
					break;
				default:
					RZ_LOG_ERROR("mach0: unexpected BIND_OPCODE_THREADED sub-opcode: 0x%x\n", imm);
				}
				break;
			}
			case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
				lib_ord = imm;
				break;
			case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
				lib_ord = read_uleb128(&p, end);
				break;
			case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
				lib_ord = imm ? (st8)(BIND_OPCODE_MASK | imm) : 0;
				break;
			case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM: {
				sym_name = (char *)p;
				while (*p++ && p < end) {
					/* empty loop */
				}
				if (p == end) {
					// string not zero-terminated
					sym_name = NULL;
					break;
				}
				if (is_threaded) {
					break;
				}
				sym_ord = -1;
				if (bin->symtab && bin->dysymtab.nundefsym < UT16_MAX) {
					for (j = 0; j < bin->dysymtab.nundefsym; j++) {
						size_t stridx = 0;
						bool found = false;
						int iundefsym = bin->dysymtab.iundefsym;
						if (iundefsym >= 0 && iundefsym < bin->nsymtab) {
							int sidx = iundefsym + j;
							if (sidx < 0 || sidx >= bin->nsymtab) {
								continue;
							}
							stridx = bin->symtab[sidx].n_strx;
							if (stridx >= bin->symstrlen) {
								continue;
							}
							found = true;
						}
						if (found && !strcmp((const char *)bin->symstr + stridx, sym_name)) {
							sym_ord = j;
							break;
						}
					}
				}
				break;
			}
			case BIND_OPCODE_SET_TYPE_IMM:
				type = imm;
				break;
			case BIND_OPCODE_SET_ADDEND_SLEB:
				addend = rz_sleb128((const ut8 **)&p, end);
				break;
			case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
				seg_idx = imm;
				if (seg_idx >= bin->nsegs) {
					RZ_LOG_ERROR("mach0: BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB"
						     " has unexistent segment %d\n",
						seg_idx);
					goto beach;
				}
				seg_off = read_uleb128(&p, end);
				seg_size = bin->segs[seg_idx].vmsize;
				break;
			case BIND_OPCODE_ADD_ADDR_ULEB:
				seg_off += read_uleb128(&p, end);
				break;
#define DO_BIND() \
	do { \
		ut64 final_addend = addend; \
		ut64 vaddr = 0; \
		ut64 paddr = 0; \
		if (!is_threaded && seg_idx < 0) { \
			break; \
		} \
		if (seg_idx >= 0) { \
			vaddr = bin->segs[seg_idx].vmaddr + seg_off; \
			paddr = bin->segs[seg_idx].fileoff + seg_off; \
			if (type == BIND_TYPE_TEXT_PCREL32) { \
				final_addend = addend - (bin->baddr + vaddr); \
			} \
		} \
		do_bind_cb(paddr, vaddr, final_addend, rel_type, lib_ord, sym_ord, sym_name, user); \
	} while (0)
			case BIND_OPCODE_DO_BIND:
				if (!is_threaded && seg_off >= seg_size) {
					RZ_LOG_ERROR("mach0: malformed DO bind opcode 0x%" PFMT64x "\n", seg_off);
					goto beach;
				}
				DO_BIND();
				if (is_threaded) {
					sym_ord++;
				} else {
					seg_off += wordsize;
				}
				break;
			// the offset increments come from the file: make sure they cannot wrap around
			// and move seg_off back inside the segment, which would loop (almost) forever
			case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
				if (seg_off >= seg_size) {
					RZ_LOG_ERROR("mach0: malformed ADDR ULEB bind opcode\n");
					goto beach;
				}
				DO_BIND();
				step = read_uleb128(&p, end);
				if (UT64_ADD_OVFCHK(step, wordsize) || UT64_ADD_OVFCHK(seg_off, step + wordsize)) {
					RZ_LOG_ERROR("mach0: malformed ADDR ULEB bind opcode\n");
					goto beach;
				}
				seg_off += step + wordsize;
				break;
			case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
				if (seg_off >= seg_size) {
					RZ_LOG_ERROR("mach0: malformed IMM SCALED bind opcode\n");
					goto beach;
				}
				DO_BIND();
				step = (ut64)imm * (ut64)wordsize + wordsize;
				if (UT64_ADD_OVFCHK(seg_off, step)) {
					RZ_LOG_ERROR("mach0: malformed IMM SCALED bind opcode\n");
					goto beach;
				}
				seg_off += step;
				break;
			case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
				count = read_uleb128(&p, end);
				step = read_uleb128(&p, end);
				if (UT64_ADD_OVFCHK(step, wordsize)) {
					RZ_LOG_ERROR("mach0: malformed ULEB TIMES bind opcode\n");
					goto beach;
				}
				step += wordsize;
				if (!ulebs_times_bind_fits(bin, seg_off, seg_size, count, step)) {
					// fuzzed files use counts and segment sizes of billions: reject them
					// before looping, instead of creating billions of binds
					RZ_LOG_ERROR("mach0: malformed ULEB TIMES bind opcode\n");
					goto beach;
				}
				if (!is_threaded && seg_idx < 0) {
					// nothing is bound without a segment: skip the iterations
					seg_off += count * step;
					break;
				}
				for (ut64 k = 0; k < count; k++) {
					if (seg_off >= seg_size) {
						RZ_LOG_ERROR("mach0: malformed ULEB TIMES bind opcode\n");
						goto beach;
					}
					DO_BIND();
					if (UT64_ADD_OVFCHK(seg_off, step)) {
						RZ_LOG_ERROR("mach0: malformed ULEB TIMES bind opcode\n");
						goto beach;
					}
					seg_off += step;
				}
				break;
#undef DO_BIND
			default:
				RZ_LOG_ERROR("mach0: unknown bind opcode 0x%02x in dyld_info\n", *p);
				goto beach;
			}
		}

		opcodes_offset += partition_size;
	}

beach:
	RZ_FREE(opcodes);
}

typedef struct {
	struct MACH0_(obj_t) * bin;
	RzSkipList *dst;
} BindCommandsRelocsCtx;

static void threaded_table_size(ut64 table_size, void *user) {}

static void do_bind(ut64 paddr, ut64 vaddr, st64 addend, ut8 rel_type, int lib_ord, int sym_ord, const char *sym_name, void *user) {
	if (sym_ord < 0 && !sym_name) {
		return;
	}
	BindCommandsRelocsCtx *ctx = user;
	struct reloc_t *reloc = RZ_NEW0(struct reloc_t);
	if (!reloc) {
		return;
	}
	reloc->addr = vaddr;
	reloc->offset = paddr;
	(void)lib_ord; // available, but currently unused info
	reloc->ord = sym_ord;
	reloc->type = rel_type;
	if (sym_name) {
		rz_str_ncpy(reloc->name, sym_name, sizeof(reloc->name));
	}
	insert_reloc(ctx->dst, reloc);
}

static void threaded_apply(int seg_idx, ut64 seg_off, void *user) {
	// This is handled in mach0_chained_fixups.c
	// We only consider classic non-threaded binds here
}

static void parse_relocs_from_bind_opcodes(RzSkipList *dst, struct MACH0_(obj_t) * bin, RzBuffer *buf) {
	BindCommandsRelocsCtx ctx = {
		.bin = bin,
		.dst = dst
	};
	// clang-format off
	MACH0_(bind_opcodes_foreach)(bin, buf, threaded_table_size, do_bind, threaded_apply, &ctx);
	// clang-format on
}

static void parse_relocs_from_indirect_syms(RzSkipList *dst, struct MACH0_(obj_t) * bin) {
	if (!bin->symtab || !bin->symstr || !bin->sects || !bin->indirectsyms) {
		return;
	}
	int amount = bin->dysymtab.nundefsym;
	if (amount < 0) {
		amount = 0;
	}
	for (int j = 0; j < amount; j++) {
		struct reloc_t *reloc = RZ_NEW0(struct reloc_t);
		if (!reloc || !parse_import_ptr(bin, reloc, bin->dysymtab.iundefsym + j)) {
			free(reloc);
			break;
		}
		reloc->ord = j;
		insert_reloc(dst, reloc);
	}
}

static void parse_relocs_from_extrels(RzSkipList *dst, struct MACH0_(obj_t) * bin, RzBuffer *buf) {
	if (!bin->symtab || !bin->dysymtab.extreloff || !bin->dysymtab.nextrel) {
		return;
	}
	parse_relocation_info(bin, buf, dst, bin->dysymtab.extreloff, bin->dysymtab.nextrel);
}

/**
 * \brief Parses all the relocations of the binary and stores them into bin->relocs
 * \param bin Mach-O object
 * \param buf Buffer containing the Mach-O binary
 */
RZ_IPI void MACH0_(parse_relocs)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->relocs = rz_skiplist_new((RzListFree)&free, (RzListComparator)&reloc_comparator);
	if (!bin->relocs) {
		return;
	}
	if (MACH0_(has_chained_fixups)(bin)) {
		parse_relocs_from_chained_fixups(bin->relocs, bin);
	} else {
		parse_relocs_from_bind_opcodes(bin->relocs, bin, buf);
		parse_relocs_from_indirect_syms(bin->relocs, bin);
		parse_relocs_from_extrels(bin->relocs, bin, buf);
	}
}

/**
 * \brief Returns the relocations parsed by MACH0_(new_buf)()
 * \param bin Mach-O object
 * \return The relocations, owned by \p bin, or NULL if none were parsed
 */
RZ_IPI RZ_BORROW RzSkipList *MACH0_(get_relocs)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->relocs;
}

/**
 * \brief Collects the relocations which should be patched (only the external ones)
 */
static RzPVector /*<struct reloc_t *>*/ *parse_patchable_relocs(struct MACH0_(obj_t) * obj) {
	if (!obj->options.patch_relocs || !obj->relocs) {
		return NULL;
	}
	RzPVector *patchable_relocs = rz_pvector_new(NULL);
	if (!patchable_relocs) {
		return NULL;
	}
	RzSkipListNode *it;
	struct reloc_t *reloc;
	rz_skiplist_foreach (obj->relocs, it, reloc) {
		if (!reloc->external) {
			// right now, we only care about patching external relocs
			// others might be interesting too in the future though, for example in object files.
			continue;
		}
		rz_pvector_push(patchable_relocs, reloc);
	}
	return patchable_relocs;
}

/**
 * \brief Checks if the binary has relocations to patch
 * \param obj Mach-O object
 * \return true if there is at least one patchable relocation
 */
RZ_IPI bool MACH0_(needs_reloc_patching)(RZ_NONNULL const struct MACH0_(obj_t) * obj) {
	rz_return_val_if_fail(obj, false);
	return obj->patchable_relocs && rz_pvector_len(obj->patchable_relocs);
}

/**
 * \brief Returns the size of each target in the reloc targets virtual file
 * \param obj Mach-O object
 * \return 8, or 0 when the bits of the binary are unknown
 */
RZ_IPI ut64 MACH0_(reloc_target_size)(RZ_NONNULL const struct MACH0_(obj_t) * obj) {
	rz_return_val_if_fail(obj, 0);
	int bits = MACH0_(get_bits_from_hdr)(&obj->hdr);
	if (bits) {
		return 8;
	}
	return bits / 8;
}

/**
 * \brief Returns the size of the reloc targets virtual file
 * \param obj Mach-O object
 * \return The number of patchable relocations times the size of each target
 */
RZ_IPI ut64 MACH0_(reloc_targets_vfile_size)(RZ_NONNULL const struct MACH0_(obj_t) * obj) {
	rz_return_val_if_fail(obj, 0);
	if (!obj->patchable_relocs) {
		return 0;
	}
	return rz_pvector_len(obj->patchable_relocs) * MACH0_(reloc_target_size)(obj);
}

/**
 * \brief Returns the virtual address where the reloc targets are mapped
 * \param obj Mach-O object
 * \return The base virtual address computed by MACH0_(new_buf)()
 */
RZ_IPI ut64 MACH0_(reloc_targets_map_base)(RZ_NONNULL const struct MACH0_(obj_t) * obj) {
	rz_return_val_if_fail(obj, 0);
	return obj->reloc_targets_map_base;
}

/**
 * \brief Computes the value to patch at the location of the relocation
 * \return false when the relocation cannot be patched
 */
static bool reloc_patch_value(const struct MACH0_(obj_t) * bin, const struct reloc_t *reloc, ut64 symbol_at, ut64 *value) {
	ut64 pc = reloc->addr;
	ut64 ins_len = 0;

	if (!reloc->chained) {
		switch (bin->hdr.cputype) {
		case CPU_TYPE_X86_64: {
			switch (reloc->type) {
			case X86_64_RELOC_UNSIGNED:
				break;
			case X86_64_RELOC_BRANCH:
				pc -= 1;
				ins_len = 5;
				break;
			default:
				RZ_LOG_WARN("mach0: unsupported reloc type for X86_64 (%d), please file a bug.\n", reloc->type);
				return false;
			}
			break;
		}
		case CPU_TYPE_ARM64:
		case CPU_TYPE_ARM64_32:
			pc = reloc->addr & ~3;
			ins_len = 4;
			break;
		case CPU_TYPE_ARM:
			break;
		default:
			RZ_LOG_WARN("mach0: unsupported architecture for patching relocs, please file a bug. %s\n", MACH0_(get_cputype_from_hdr)(&bin->hdr));
			return false;
		}
	}

	*value = symbol_at;
	if (reloc->pc_relative) {
		*value = symbol_at - pc - ins_len;
	}
	return true;
}

static void add_patch(struct MACH0_(obj_t) * obj, ut64 paddr, ut32 size, ut64 value) {
	struct mach0_patch_t patch = {
		.paddr = paddr,
		.size = size,
		.value = value,
	};
	rz_vector_push(&obj->patches, &patch);
}

static void chained_fixup_patch_cb(struct mach0_chained_fixup_t *fixup, void *user) {
	if (fixup->is_bind) {
		// bind fixups are patched as relocations
		return;
	}
	add_patch(user, fixup->paddr, fixup->size, fixup->result);
}

/**
 * \brief Computes the writes needed to patch the external relocs and the chained pointers
 * \param obj Mach-O object, with the relocations and the chained fixups already parsed
 *
 * This patches both classic Mach-O relocs and modern dyld chained pointers;
 * the patches are stored in obj->patches and applied by MACH0_(apply_patches)().
 */
RZ_IPI void MACH0_(parse_patches)(RZ_NONNULL struct MACH0_(obj_t) * obj) {
	rz_return_if_fail(obj);
	obj->patchable_relocs = parse_patchable_relocs(obj);

	RzPVector *maps = MACH0_(get_maps_unpatched)(obj, 0);
	obj->reloc_targets_map_base = rz_bin_relocs_patch_find_targets_map_base(maps, MACH0_(reloc_target_size)(obj));
	rz_pvector_free(maps);

	bool needs_reloc_patch = MACH0_(needs_reloc_patching)(obj);
	bool needs_chained_patch = MACH0_(has_chained_fixups)(obj);
	if (!needs_reloc_patch && !needs_chained_patch) {
		return;
	}
	obj->has_patched_vfile = true;

	if (needs_reloc_patch) {
		ut64 cdsz = MACH0_(reloc_target_size)(obj);
		ut64 size = MACH0_(reloc_targets_vfile_size)(obj);
		if (!size) {
			return;
		}
		RzBinRelocTargetBuilder *targets = rz_bin_reloc_target_builder_new(cdsz, obj->reloc_targets_map_base);
		if (!targets) {
			return;
		}
		void **it;
		rz_pvector_foreach (obj->patchable_relocs, it) {
			struct reloc_t *reloc = *it;
			ut64 sym_addr = rz_bin_reloc_target_builder_get_target(targets, reloc->ord);
			reloc->target = sym_addr;
			ut64 value = 0;
			if (reloc_patch_value(obj, reloc, sym_addr, &value)) {
				add_patch(obj, reloc->offset, RZ_MIN(sizeof(ut64), reloc->size), value);
			}
		}
		rz_bin_reloc_target_builder_free(targets);
	}

	if (needs_chained_patch) {
		// clang-format off
		MACH0_(chained_fixups_foreach)(obj, chained_fixup_patch_cb, obj);
		// clang-format on
	}
}

/**
 * \brief Whether a virtual file with the patched relocs has to be provided
 * \param obj Mach-O object
 * \return true if the patched virtual file is needed (even when there are no patches)
 */
RZ_IPI bool MACH0_(needs_patched_vfile)(RZ_NONNULL const struct MACH0_(obj_t) * obj) {
	rz_return_val_if_fail(obj, false);
	return obj->has_patched_vfile;
}

/**
 * \brief Writes all the patches computed by MACH0_(new_buf)() into \p out_buf
 * \param obj Mach-O object
 * \param out_buf Output buffer (usually a sparse overlay of the file) where the patches are written
 *
 * The values are written with the endianness of the binary, like the pointers they patch.
 * Patches with a size other than 1, 2, 4 or 8 bytes are skipped.
 */
RZ_IPI void MACH0_(apply_patches)(RZ_NONNULL const struct MACH0_(obj_t) * obj, RZ_NONNULL RZ_OUT RzBuffer *out_buf) {
	rz_return_if_fail(obj && out_buf);
	const struct mach0_patch_t *patch;
	rz_vector_foreach (&obj->patches, patch) {
		ut8 tmp[8] = { 0 };
		switch (patch->size) {
		case 1:
			tmp[0] = (ut8)patch->value;
			break;
		case 2:
			rz_write_ble16(tmp, (ut16)patch->value, obj->big_endian);
			break;
		case 4:
			rz_write_ble32(tmp, (ut32)patch->value, obj->big_endian);
			break;
		case 8:
			rz_write_ble64(tmp, patch->value, obj->big_endian);
			break;
		default:
			// skip only this patch, the others are still applied
			RZ_LOG_DEBUG("mach0: skipping patch of unsupported size %" PFMT32u " at 0x%" PFMT64x "\n", patch->size, patch->paddr);
			continue;
		}
		rz_buf_write_at(out_buf, patch->paddr, tmp, patch->size);
	}
}
