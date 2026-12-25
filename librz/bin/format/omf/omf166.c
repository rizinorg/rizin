// SPDX-FileCopyrightText: 2015 ampotos <mercie_i@epitech.eu>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "omf166.h"

/**
 * \file omf166.c
 * \brief Conventions
 *
 * Record format
 * The OMF-Records have the basic format as shown in the example below:
 *
 * *****************************************
 * * RecType | RecLen | Content | CheckSum *
 * *****************************************
 *
 * The Record-Type field ’RecType’ is the first byte in each record and identifies the
 * record by an the 8 bit record number.
 * The Record-Length field ’RecLen’ contains the number of bytes in the record
 * exclusive the RecTyp and RecLen field. RecLen is a 16 Bit value.
 * The format of the Content field depends upon record type. The number of bytes
 * and there layout depends upon the record type.
 * The Checksum field is always the last field in each record and contains the check
 * sum, which is the 2’s complement of the sum (modulus 256) of all other bytes in
 * the record. Therefore, the sum of all bytes in a record modulus 256 equals zero.
 *
 * Index values
 * Many of the OMF166 records use some index to refer to other records. The high
 * order bit of the first (and possibly the only one) byte determines whether the index
 * occupies one or two bytes. If the bit is 0, then the index is a number in range 0 to
 * 0x7F, occupying one byte. If the bit is 1, then the index is a number in range 0x80
 * and 0x7FFF, occupying two bytes; the value is constructed as follows: the low order
 * 8 bits are in the second byte, and the high order 7 bites are in the first byte.
 * Throughout this document, names with the suffix ’Index’ specify an index of the form
 * just described, for example GroupIndex, SectionIndex, TypeIndex.
 *
 * Representation of Names (Name format)
 * A name is represented by the leading length of the name, which is a byte value
 * followed by the name itself, for example:
 *
 *  *********************
 *  * 4 | K | E | I | L *
 *  *********************
 *
 * A name may represent a null name, which is denoted by a value 0 with no other bytes
 * following the zero length name:
 *  *****
 *  * 0 *
 *  *****
 * Note that names represented in this manner never have a null terminator as is the
 * case with C language style strings.
 * Names are used in almost all symbolic debug records to specify symbolic names.
 * Null names may be used by BLKDEF records to specify unnamed do-blocks.
 *
 */

static bool is_data_ti(const rz_bin_omf166_obj *obj, const ut16 ti_index) {
	bool found = false;
	const OMF_type *type = ht_up_find(obj->ht_types, ti_index, &found);
	return found ? type->is_data : false;
}

#define OMF166_MAX_TYPE_DEPTH       32
#define OMF166_SYMB_BASE_SIZE       4 ///< 32-bit base address (DEBSYM frame_method == 0)
#define OMF166_SYMB_TAIL_SIZE       3 ///< Offset16 + REP8
#define OMF166_COMMENT_HDR_SIZE     2 ///< ComTyp_b2 + ComTyp_b1
#define OMF166_DEPLST_META_SIZE     5 ///< Mark8 + Time32
#define OMF166_LINNUM_FRAME_SIZE    2 ///< FrameNumber16
#define OMF166_LINNUM_ENTRY_SIZE    4 ///< LineNumber16 + Offset16
#define OMF166_UNK3_DUMP_MIN_SIZE   15 ///< Fixed 15-byte debug dump in load_omf_unk3
#define OMF166_TYPNEW_COMP_CNT_SIZE 2 ///< NrOfComp16
#define OMF166_TYPNEW_COMP_HDR_SIZE 8 ///< TI16 + Offset16 + Reserved16 + REP8 + POS8
#define OMF166_TYPNEW_COMP_MIN_SIZE (OMF166_TYPNEW_COMP_HDR_SIZE + 1) ///< Header + 1-byte name length
#define OMF166_TYPNEW_PTR_SIZE      5 ///< Size8 + Attrib8 + Reserved16 + TI8
#define OMF166_TYPNEW_ARRAY_SIZE    8 ///< Dims8 + Attrib8 + TI16 + DimSz32
#define OMF166_TYPNEW_FUNC_SIZE     5 ///< Attrib8 + RTypeTI16 + ParmListTI16
#define OMF166_TYPNEW_STRUCT_SIZE   7 ///< Attrib8 + Size32 + MemberTI16

static const char *name_of_ti_depth(const rz_bin_omf166_obj *obj, const ut16 ti_index, ut32 depth) {
	if (ti_index == 0x00) {
		return "void";
	}
	if (depth >= OMF166_MAX_TYPE_DEPTH) {
		return NULL;
	}
	bool found = false;
	const OMF_type *type = ht_up_find(obj->ht_types, ti_index, &found);
	if (!found) {
		return NULL;
	}

	switch (type->descr_type) {
	case FINAL_TYPE: {
		return type->label;
	}
	case COMPONENT_LIST_DESCRIPTOR: {
		return type->label ? type->label : "COMPONENT_LIST";
	}
	case POINTER_DESCRIPTOR: {
		const char *x = name_of_ti_depth(obj, type->descriptor.pointer.ti, depth + 1);
		static char x2[MAX_NAME_LEN + 1] = { 0 };
		char tmp[MAX_NAME_LEN + 1] = { 0 };
		rz_str_ncpy(tmp, x ? x : "void", sizeof(tmp));
		switch (type->descriptor.pointer.attrib) {
		case 1: ///< "POINTER: 1 = Data pointer (PAGE:OFFSET)"
		case 2: ///< "POINTER: 2 = Function pointer (SEG:OFFSET)"
		case 4: ///< "POINTER: 4 = Huge pointer (linear 32-Bit)"
		case 8: ///< "POINTER: 8 = Xhuge pointer (linear 32-Bit)"
			rz_snprintf(x2, sizeof(x2), "%s *", tmp);
			break;
		default:
			rz_str_ncpy(x2, tmp, sizeof(x2));
			break;
		}
		return x2;
	}
	case ARRAY_DESCRIPTOR: {
		return type->label ? type->label : "ARRAY";
	}
	case FUNCTION_DESCRIPTOR: {
		return type->descriptor.function.attrib ? "Near-Function" : "Far-Function";
	}
	case STRUCT_UNION_DESCRIPTOR: {
		return type->descriptor.struct_union.tagname;
	}
	case BITFIELD_DESCRIPTOR: {
		return "BITFIELD";
	}
	default: {
		rz_warn_if_reached();
		return NULL;
	}
	}
}

static const char *name_of_ti(const rz_bin_omf166_obj *obj, const ut16 ti_index) {
	return name_of_ti_depth(obj, ti_index, 0);
}

static bool omf_read_string(RZ_NONNULL const ut8 *src, RZ_NONNULL RZ_INOUT size_t *offset, const size_t buf_size, RZ_NONNULL RZ_OUT char *str, RZ_NULLABLE RZ_OUT ut8 *out_len) {
	rz_return_val_if_fail(src && offset && str, false);
	if (*offset >= buf_size) {
		RZ_LOG_WARN("File may be corrupted (truncated string length). [ offset: %" PFMTSZu ", bufsize: %" PFMTSZu " ]\n", *offset, buf_size);
		str[0] = '\0';
		if (out_len) {
			*out_len = 0;
		}
		return false;
	}
	const ut8 n = rz_read_le8_offset(src, offset);
	if (n > buf_size - *offset) {
		RZ_LOG_WARN("File may be corrupted (Overflow detected). [ n: %u, bufsize: %" PFMTSZu " ]\n", n, buf_size);
		str[0] = '\0';
		if (out_len) {
			*out_len = 0;
		}
		return false;
	}
	memcpy(str, src + *offset, n);
	str[n] = '\0';
	if (out_len) {
		*out_len = n;
	}
	return true;
}

ut16 omf166_max_record_size(void) {
	return OMF166_RECORD_MAX_SIZE;
}

const char *name_of_iTyp(ut8 iTyp) {
	switch (iTyp) {
	case ITYP_OUTPUTFILE: {
		return "Outputfile";
	}
	case ITYP_INPUTFILE: {
		return "Inputfile";
	}
	case ITYP_INCLUDEFILE: {
		return "Includefile";
	}
	case ITYP_COMMANDFILE: {
		return "Commandfile";
	}
	case ITYP_OBJECT_INPUTFILE: {
		return "Object-Inputfile";
	}
	case ITYP_INVOCATION_LINE: {
		return "InvocationLine";
	}
	default: {
		RZ_LOG_WARN("UNKNOWN iTyp (%" PFMT32x ").\n", iTyp);
		return "UNKNOWN";
	}
	}
}

const char *get_data_type166(ut8 data_type) {
	switch (data_type) {
	case 0: {
		return "BIT";
	}
	case 1: {
		return "DATA";
	}
	case 2: {
		return "CODE";
	}
	case 3: {
		return "CONST";
	}
	default: {
		rz_warn_if_reached();
		return NULL;
	}
	}
}

ut32 c166_get_perms_from_class(const ut8 class_id) {
	switch (class_id) {
	case C166_CLASS_ICODE:
	case C166_CLASS_FCODE:
	case C166_CLASS_NCODE:
		return RZ_PERM_RX;
	case C166_CLASS_FCONST:
	case C166_CLASS_HCONST:
	case C166_CLASS_XCONST:
	case C166_CLASS_NCONST:
		return RZ_PERM_R;
	case C166_CLASS_SDATA:
	case C166_CLASS_SDATA0:
	case C166_CLASS_IDATA:
	case C166_CLASS_IDATA0:
	case C166_CLASS_FDATA:
	case C166_CLASS_FDATA0:
	case C166_CLASS_HDATA:
	case C166_CLASS_HDATA0:
	case C166_CLASS_XDATA:
	case C166_CLASS_XDATA0:
	case C166_CLASS_NDATA:
	case C166_CLASS_NDATA0:
	case C166_CLASS_BIT:
	case C166_CLASS_BIT0:
	case C166_CLASS_BDATA:
	case C166_CLASS_BDATA0:
	case C166_CLASS_EBDATA:
	case C166_CLASS_EBDATA0:
		return RZ_PERM_RW;
	default:
		return RZ_PERM_R;
	}
}

bool is_valid_omf166_type(ut8 type) {
	const ut8 types[] = {
		OMF166_RTXDEF, OMF166_DEPLST, OMF166_REGMSK, OMF166_TYPNEW,
		OMF166_BLKEND, OMF166_THEADR, OMF166_LHEADR, OMF166_COMMENT,
		OMF166_MODEND, OMF166_LINNUM, OMF166_LNAMES, OMF166_LIBLOC,
		OMF166_LIBNAMES, OMF166_LIBDICT, OMF166_LIBHDR, OMF166_PHEADR,
		OMF166_PECDEF, OMF166_SSKDEF, OMF166_MODINF, OMF166_TSKDEF,
		OMF166_REGDEF, OMF166_SECDEF, OMF166_TYPDEF, OMF166_GRPDEF,
		OMF166_PUBDEF, OMF166_GLBDEF, OMF166_EXTDEF, OMF166_LOCSYM,
		OMF166_BLKDEF, OMF166_DEBSYM, OMF166_LEDATA, OMF166_PEDATA,
		OMF166_VECTAB, OMF166_FIXUPP, OMF166_TSKEND, OMF166_XSECDEF,
		OMF166_UNKNOWN0, OMF166_INCLUDES, OMF166_UNKNOWN2, OMF166_UNKNOWN3,
		OMF166_UNKNOWN4, OMF166_UNKNOWN5,
		0
	};
	for (int ct = 0; types[ct]; ct++) {
		if (types[ct] == type) {
			return true;
		}
	}
	RZ_LOG_ERROR("Invalid record type: 0x%02x\n", type);
	return false;
}

bool rz_bin_checksum_omf166_ok(const ut8 *buf, size_t buf_size) {
	ut8 checksum = 0;

	if (buf_size < 3) {
		RZ_LOG_ERROR("Invalid record (too short)\n");
		return false;
	}
	ut16 size = rz_read_le16(buf + 1);
	if (buf_size < size + 3) {
		RZ_LOG_ERROR("Invalid record (too short)\n");
		return false;
	}
	// Some compiler set checksum to 0
	if (!buf[size + 2]) {
		return true;
	}
	size += 3;
	for (; size; size--) {
		if (buf_size < size) {
			RZ_LOG_ERROR("Invalid record (too short)\n");
			return false;
		}
		checksum += buf[size - 1];
	}
	if (checksum)
		RZ_LOG_ERROR("Invalid record checksum\n");
	return !checksum ? true : false;
}

static int load_omf166_global_sym_record(const rz_bin_omf166_obj *obj, const OMF_record *record, const ut8 *buf, const size_t buf_size) {
	OMF_symbol *sym = NULL;
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	size_t ct = OMF_RECORD_HDR_SIZE;
	ut32 base = 0;

	if (record->size <= 3) {
		return false;
	}
	if (record->type == OMF166_DEBSYM) {
		const ut8 frame_method = rz_read_le8_offset(buf, &ct) & 0x7; ///< 0b00000111
		/**
		 * Frame method 0: DATUM specifies an address base field
		 * (GI,SI,Framenumber)
		 * Frame method 2: DATUM specifies a BLKDEF index.
		 * All other frame methods are illegal in absolute object files.
		 */
		if (frame_method == 0x02) {
			base = rz_read_le8_offset(buf, &ct);
		} else if (frame_method == 0x0) {
			///< A DEBSYM record whose FRAMEINFO field is 0 is functionally
			///< equivalent to a LOCSYM record.
			if (limit - ct < OMF166_SYMB_BASE_SIZE) {
				return false;
			}
			base = rz_read_le32_offset(buf, &ct);
		} else {
			RZ_LOG_ERROR("Invalid frame method: 0x%x\n", frame_method);
			base = rz_read_le8_offset(buf, &ct);
		}
	} else {
		base = rz_read_le32_offset(buf, &ct);
	}

	if (record->size <= ct) {
		RZ_LOG_ERROR("Invalid sym record (bad size)\n");
		return false;
	}

	while (record->size > ct && ct < limit) {
		sym = RZ_NEW0(OMF_symbol);
		if (!sym) {
			return false;
		}
		sym->rec_type = record->type;
		sym->base = base;
		sym->seg_idx = base >> 16;
		if (!omf_read_string(buf, &ct, limit, sym->name, &sym->n)) {
			RZ_FREE(sym);
			break;
		}

		ct += sym->n;
		if (limit - ct < OMF166_SYMB_TAIL_SIZE) {
			RZ_FREE(sym);
			break;
		}
		sym->offset = rz_read_le16_offset(buf, &ct);
		sym->REP8 = rz_read_le8_offset(buf, &ct);
		sym->V = sym->REP8 >> 7;
		sym->REP = (sym->REP8 & 0x70) >> 4;
		sym->bpos = sym->REP8 & 0x0F;
		sym->ti = omf_get_idx_offset(buf, limit - ct, &ct);

		sym->is_data = is_data_ti(obj, sym->ti);
		const ut8 rep = (sym->REP8 & 0x70) >> 4;

		switch (rep) {
		case REP_BIT:
		case REP_VAR:
		case REP_REGBANK:
		case REP_INTNO:
		case REP_CONST:
		case REP_REGVAR:
		case REP_AUTO:
			sym->is_data = true;
			break;
		default:
			sym->is_data = false;
			break;
		}
		rz_pvector_push(obj->symbols_vec, sym);
	}
	return true;
}

static int load_omf_data(const rz_bin_omf166_obj *obj, const ut8 *buf, const size_t buf_size, const OMF_record *record) {
	size_t ct = 4;
	if ((!(record->type & 1) && record->size < 4) || (record->size < 6)) {
		RZ_LOG_ERROR("Invalid Ledata record (bad size)\n");
		return false;
	}

	OMF_ledatas *lep = RZ_NEW0(OMF_ledatas);
	if (!lep) {
		return false;
	}

	lep->seg_idx = omf_get_idx_offset(buf, buf_size - ct, &ct);
	if (lep->seg_idx & 0xff00) {
		if ((!(record->type & 1) && record->size < 5) || (record->size < 7)) {
			RZ_LOG_ERROR("Invalid Ledata record (bad size)\n");
			RZ_FREE(lep);
			return false;
		}
	}
	lep->offset = rz_read_le16_offset(buf, &ct);
	rz_pvector_push(obj->ledatas_vec, lep);
	return true;
}

static int load_omf_blkdef(const rz_bin_omf166_obj *obj, const OMF_record *record, const ut8 *buf, const size_t buf_size) {
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	size_t ct = OMF_RECORD_HDR_SIZE;
	OMF_blocks *block = RZ_NEW0(OMF_blocks);
	if (!block) {
		return false;
	}
	block->GroupIndex = omf_get_idx_offset(buf, limit - ct, &ct); ///< ????
	block->SectionIndex = omf_get_idx_offset(buf, limit - ct, &ct); ///< ????

	if (!block->GroupIndex && !block->SectionIndex) {
		if (limit - ct < OMF_BLKDEF_FRAME_SIZE) {
			RZ_FREE(block);
			return false;
		}
		block->FrameNumber = rz_read_le16_offset(buf, &ct);
	}

	if (!omf_read_string(buf, &ct, limit, block->name, &block->n)) {
		RZ_FREE(block);
		return false;
	}

	ct += block->n;
	if (limit - ct < OMF_BLKDEF_TAIL_SIZE) {
		RZ_FREE(block);
		return false;
	}
	block->BlockOffset16 = rz_read_le16_offset(buf, &ct);
	block->BlockLength16 = rz_read_le16_offset(buf, &ct);
	block->PInfoProcedure = (rz_read_le8_offset(buf, &ct) & 0x80);

	ct += 2; ///< RESERVED16
	block->TI = omf_get_idx_offset(buf, limit - ct, &ct);

	if (block->n > 0) {
		rz_pvector_push(obj->blocks_vec, block);
	} else {
		RZ_FREE(block);
	}
	return true;
}

static int load_comment_data(const rz_bin_omf166_obj *obj, const ut8 *buf, const OMF_record *record, const size_t buf_size) {
	if (!(obj && obj->coments_vec)) {
		return false;
	}

	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	size_t ct = OMF_RECORD_HDR_SIZE;
	if (limit < ct + OMF166_COMMENT_HDR_SIZE + OMF_RECORD_CHKSUM_SIZE) {
		return false;
	}

	OMF_coments *comment = RZ_NEW0(OMF_coments);
	if (!comment) {
		return false;
	}

	const ut8 ComTyp_b2 = rz_read_le8_offset(buf, &ct);
	const ut8 ComTyp_b1 = rz_read_le8_offset(buf, &ct);
	comment->nopurge = (ComTyp_b1 & 0x80) >> 7;
	comment->is_filename = (ComTyp_b2 == 0x4b);
	const size_t n = limit - OMF_RECORD_CHKSUM_SIZE - ct;
	comment->n = n <= MAX_NAME_LEN ? (ut8)n : MAX_NAME_LEN;
	memcpy(comment->text, buf + ct, comment->n); ///< TODO: may be omf_read_string
	comment->text[comment->n] = '\0';
	rz_pvector_push(obj->coments_vec, comment);
	return true;
}

static int load_grpdef_data(const rz_bin_omf166_obj *obj, const ut8 *buf, const OMF_record *record, ut64 global_ct) {
	(void)obj;
	(void)buf;
	/*
	 * Group Definition Record - Used to combine sections
	 *
	 * B1  | RecLen  | Seg | RESERVED8 |           CHANKS Data                  | Chks
	 * B1  | 0D 00   | C0  |   10      | FF 05   FF 0C   FF 0D   FF 0E   FF 18  | 33
	 * B1  | 05 00   | 40  |   06      | FF 0F                                  | F6
	 * B1  | 05 00   | C0  |   12      | FF 14                                  | 65
	 */
	RZ_LOG_DEBUG("load_omf = GRPDEF  =  [%05d] [0x%08" PFMT64x "] 0x%02x\n",
		record->size, global_ct, record->type);
	return true;
}

static int load_deplst_data(const ut8 *buf, const OMF_record *record, const size_t buf_size) {
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	size_t ct = OMF_RECORD_HDR_SIZE;
	while (ct < record->size && ct < limit) {
		/**
		 * iTyp | Mark8 | Time32 | Name(s)
		 *
		 * `iTyp` - Specifies the type of the dependency descriptor
		 * `Mark8` - Byte, required to be zero.
		 * `Time32` - File creation date in Microsoft’s ’fstat()’ format.
		 * `n` - size of Pathname.
		 * `Name` - Specifies the Pathname of one file.

		In case of iTyp 4, more than one pathname may be specified.
		*/
		const ut8 iTyp = rz_read_le8_offset(buf, &ct);
		ut8 Mark8 = 0;
		ut32 Time32 = 0;
		if (iTyp != ITYP_INVOCATION_LINE) {
			if (limit - ct < OMF166_DEPLST_META_SIZE) {
				break;
			}
			Mark8 = rz_read_le8_offset(buf, &ct);
			Time32 = rz_read_le32_offset(buf, &ct);
		}
		char pathname[MAX_NAME_LEN + 1] = RZ_EMPTY;
		ut8 n = 0;
		if (!omf_read_string(buf, &ct, limit, pathname, &n)) {
			break;
		}
		(void)Mark8;
		(void)Time32;
#if RZ_BUILD_DEBUG
		RZ_LOG_DEBUG("iTyp: [0x%02x] `%16s`, Mark8: 0x%02x, Time32: %d, n: %3d `%s`\n",
			iTyp, name_of_iTyp(iTyp), Mark8, Time32, n, pathname);
#endif
		ct += n;
	}
	return true;
}

static int load_linnum_data(const rz_bin_omf166_obj *obj, const ut8 *buf, const size_t buf_size, const OMF_record *record) {
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	size_t ct = OMF_RECORD_HDR_SIZE;
	if (ct >= limit) {
		return false;
	}

	const ut16 GroupIndex = omf_get_idx_offset(buf, limit - ct, &ct);
	const ut16 SectionIndex = omf_get_idx_offset(buf, limit - ct, &ct);

	ut16 FrameNumber = 0x00;
	if (!GroupIndex && !SectionIndex) {
		if (limit - ct < OMF166_LINNUM_FRAME_SIZE) {
			return false;
		}
		FrameNumber = rz_read_le16_offset(buf, &ct);
	}

	while (ct < record->size && limit - ct >= OMF166_LINNUM_ENTRY_SIZE) {
		OMF_linnums *linnum = RZ_NEW0(OMF_linnums);
		if (!linnum) {
			return false;
		}
		linnum->LineNumber = rz_read_le16_offset(buf, &ct);
		const ut16 offset = rz_read_le16_offset(buf, &ct);
		linnum->address = ((ut64)FrameNumber << 16) | offset;
		const OMF_coments *comment = rz_pvector_tail(obj->coments_vec);
		if (comment) {
			linnum->n = comment->n;
			rz_str_ncpy(linnum->filename, comment->text, RZ_MIN((size_t)comment->n + 1, sizeof(linnum->filename)));
		}
		rz_pvector_push(obj->linnums_vec, linnum);
	}
	return true;
}

static int load_omf_pedata(rz_bin_omf166_obj *obj, const ut8 *buf, const OMF_record *record, const ut64 global_ct) {
	if (!(obj && obj->pe_vec)) {
		return false;
	}

	OMF_pes *pe = RZ_NEW0(OMF_pes);
	if (!pe) {
		return false;
	}

	size_t ct = 3;
	pe->SegmentNumber8 = rz_read_le8_offset(buf, &ct);
	pe->offset = rz_read_le16_offset(buf, &ct);
	pe->data_type = rz_read_le8_offset(buf, &ct);
	pe->isVector = (record->type == OMF166_VECTAB);

	/**
	 * 0xB9  | RecLen     |         ABS-Address         | DatTyp |        Data        | Chks
	 *       |            | SegmentNumber8 |  Offset16  |
	 * 0xc0  | 0x4c 0x1e  |     0x01       |  0x49 0x4e |  0x56  |  0x41 0x4c .. 0x00 | 0x36
	 *
	 *    DatTyp	0: BIT  1: DATA  2: CODE  3: CONST
	 */
	pe->psize = record->size - 1 - (ct - 3);
	pe->size = pe->psize;
	pe->paddr = global_ct + ct;

	if (pe->isVector) {
		obj->base_addr = (ut32)pe->SegmentNumber8 << 16;
		ut64 addr = obj->base_addr + pe->offset;
		rz_vector_push(obj->interrupts, &addr);
	}
	rz_pvector_push(obj->pe_vec, pe);
	return true;
}

static int load_omf_unk1(const rz_bin_omf166_obj *obj, const ut8 *buf, const size_t buf_size, const OMF_record *record, const ut64 global_ct) {
	/**
	 * 61    40 00    2C 03 9D 55 01 00
	 * 38    43 3A 5C 4B 65 69 6C ... 5C 47 65 74 6C 69 6E 65 2E 63
	 * C:\Keil_v5\c166\Examples\XC16x Devices\MEASURE\Getline.c
	 * CA
	 */
#if RZ_BUILD_DEBUG
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	OMF_debug_includes *dip = RZ_NEW0(OMF_debug_includes);
	if (!dip) {
		return false;
	}
	size_t offset = 9;
	if (!omf_read_string(buf, &offset, limit, dip->name, &dip->n)) {
		RZ_FREE(dip);
		return true;
	}
	RZ_LOG_DEBUG("load_omf = INCLUDES  =  [%05d] [0x%08" PFMT64x "] 0x%02x (%10" PFMTSZu ")\t `%s`\n",
		record->size, global_ct, record->type, buf_size, dip->name);
	rz_pvector_push(obj->includes_vec, dip);

#endif
	return true;
}

static int load_omf_unk2(const ut8 *buf, const size_t buf_size, const OMF_record *record, const ut64 global_ct) {
#if RZ_BUILD_DEBUG
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	char name[MAX_NAME_LEN + 1] = RZ_EMPTY;
	size_t offset = 7;
	if (offset < limit) {
		omf_read_string(buf, &offset, limit, name, NULL);
		RZ_LOG_DEBUG("load_omf = UNKNOWN2  =  [%05d] [0x%08" PFMT64x "] 0x%02x (%10" PFMTSZu ")\t 0x%02x 0x%02x 0x%02x 0x%02x  `%s`\n",
			record->size, global_ct,
			record->type, buf_size,
			buf[3], buf[4], buf[5], buf[6],
			name);
	}
#endif
	return true;
}

static int load_omf_unk3(const ut8 *buf, const size_t buf_size, const OMF_record *record, const ut64 global_ct) {
#if RZ_BUILD_DEBUG
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	char name[MAX_NAME_LEN + 1] = RZ_EMPTY;
	size_t offset = 7;
	if (offset < limit && buf[offset] <= limit - offset - 1) {
		omf_read_string(buf, &offset, limit, name, NULL);
	}
	RZ_LOG_DEBUG("load_omf = UNKNOWN3  =  [%05d] [0x%08" PFMT64x "] 0x%02x (%10" PFMTSZu ")\t `%s`\n",
		record->size, global_ct, record->type, buf_size, name);
	if (limit >= OMF166_UNK3_DUMP_MIN_SIZE) {
		RZ_LOG_DEBUG("%02x %02x %02x \n%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
			buf[0], buf[1], buf[2],
			buf[3], buf[4], buf[5], buf[6], buf[7],
			buf[8], buf[9], buf[10], buf[11], buf[12],
			buf[13], buf[14]);
	}
#endif
	return true;
}

static int load_omf_unk4(const ut8 *buf, const size_t buf_size, const OMF_record *record, const ut64 global_ct) {
#if RZ_BUILD_DEBUG
	RZ_LOG_DEBUG("load_omf = UNKNOWN4  =  [%05d] [0x%08" PFMT64x "] 0x%02x (%10" PFMTSZu ")\n", record->size, global_ct, record->type, buf_size);
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	size_t ct = OMF_RECORD_HDR_SIZE;
	if (ct + 6 > limit) {
		return false;
	}
	const ut16 count = rz_read_le16_offset(buf, &ct);
	if (count == 0) {
		return false;
	}

	RZ_LOG_DEBUG("count: %2d [%02x %02x]\n%02x %02x\n",
		count, buf[ct], buf[ct + 1], buf[ct + 2], buf[ct + 3]);
	ct += 2;
	if ((size_t)count > (limit - ct) / 16) {
		return false;
	}

	for (ut16 i = 0; i < count; i++) {
		const ut8 b1 = rz_read_le8_offset(buf, &ct);
		const ut8 b2 = rz_read_le8_offset(buf, &ct);
		const ut8 b3 = rz_read_le8_offset(buf, &ct);
		const ut8 b4 = rz_read_le8_offset(buf, &ct);
		const ut16 line = rz_read_le16_offset(buf, &ct);

		RZ_LOG_DEBUG("%02x %02x %02x %02x  [line: %5d]   %02x %02x %s (0x%02x) %02x %02x %02x %02x %02x %02x %02x\n",
			b1, b2, b3, b4, line,
			buf[ct], buf[ct + 1],
			buf[ct + 2] ? "references" : "definition", buf[ct + 2],
			buf[ct + 3], buf[ct + 4], buf[ct + 5],
			buf[ct + 6], buf[ct + 7], buf[ct + 8], buf[ct + 9]);
		ct += 10;
	}
#endif
	return true;
}

static int load_omf_secdef(rz_bin_omf166_obj *obj, const ut8 *buf, const OMF_record *record) {
	size_t ct = 3;
	OMF_sections *section = RZ_NEW0(OMF_sections);
	if (!section) {
		return false;
	}

	const ut8 SecTyp = rz_read_le8_offset(buf, &ct); // ct = 3
	section->Type = SecTyp >> 6; ///< 0:=BIT, 1:=DATA, 2:=CODE, 3:=CONST
	section->X = (SecTyp & 0x20) >> 5; ///< is set if the section is of type ’xhuge’ (length 0 ... 16M).
	section->H = (SecTyp & 0x10) >> 4; ///< is set if the section is of type ’huge’ (length 0 ... 64K).
	section->bitpos = SecTyp & 0x0F;
	section->SecAtr = rz_read_le8_offset(buf, &ct); // ct = 4
	section->SegmentNumber8 = rz_read_le8_offset(buf, &ct); // ct = 5
	ct++;
	section->offset = rz_read_le16_offset(buf, &ct); // ct = 7
	section->Seclen = record->type == OMF166_XSECDEF ? rz_read_le32_offset(buf, &ct) : rz_read_le16_offset(buf, &ct); // ct = 9
	section->isXSec = (record->type == OMF166_XSECDEF);

	/*
		0xC5 |   RecLen   | SecTyp | SecAtr |   base |      |           |   Seclen   |                 | ChkSum
		0xb0   0x0c 0x00     0x80     0x00      0xc0   0x00   0x8a 0x16   0x50 0x02     0x1b 0x02 0x01    0xf4
		0xb0   0x0c 0x00     0x50     0x00      0xc0   0x00   0x4c 0x1e   0x6f 0x00     0x1c 0x04 0x01    0x3a
	*/
	section->index = rz_read_le8_offset(buf, &ct) - 1;
	section->class_index = rz_read_le8_offset(buf, &ct) - 1;
	rz_pvector_push(obj->sections_vec, section);
	obj->SEC_INDEX++;
	return true;
}

/**
 * \brief The MODINF record loader
 *
 * \details The MODINF record provides module information such as memory model used in
 * translation. ModInf, which is a byte value, uses bits to represent the specific
 * information. The bits within the ModInf byte are as follows:
 * 7 6 5 4 3 2 1 0
 * *********************************
 * * D | F | x | m | m | m | C | M *
 * *********************************
 *   |   |   |               |   +----> [NON]SEGMENTED
 *   |   |   |   \----+---/  +--------> [NO]CASE
 *   |   |   |        +---------------> MEMORY MODEL
 *   |   |   +------------------------> MOD167
 *   |   +----------------------------> FLOAT-USED
 *   +--------------------------------> DOUBLE-USED
 * [Non]Segmented:
 *	If bit is set, then the segmented cpu mode was choosen for the module.
 * [No]Case:
 *	If bit is set, then names are to be considered case sensitive. This info is intended
 *	for the linker when combining object modules.
 * Memory Model:
 * The three bit model specifier gives the memory model choosen on translation:
 *	1: Tiny
 *	2: Small
 *	3: Compact
 *	4: Medium
 *	5: Large
 * Mod167:
 *	If bit is set, then the module is intended to be executed on an 80C167 CPU,
 *	otherwise the module is for a 80C166 CPU.
 * Float used:
 *	The module contains single precision float operations. This bit is intended for the
 *	 linker for automatic selection of libraries.
 * Double used:
 *	The module contains double precision float operations. This bit is intended for the
 *	linker for automatic selection of libraries.
 *
 * \param obj Plugin format data
 * \param buf Buffer for parsing
 * \param record Pointer to new record for filling data
 * \return True is success, false is something wrong
 */
static int load_omf_modinf(rz_bin_omf166_obj *obj, const ut8 *buf, const OMF_record *record) {
#if RZ_BUILD_DEBUG
	RZ_LOG_DEBUG("0x%02x 0x%02x 0x%02x 0x%02x 0x%02x\n", buf[0], buf[1], buf[2], buf[3], buf[4]);
#endif
	const ut16 ct = 3;
	if (!(record->type & 1) && record->size != 2) {
		RZ_LOG_ERROR("Invalid MODINF record (bad size)\n");
		return false;
	}
	obj->modinfo = rz_read_le8(buf + ct);
	return true;
}

/**
 * \brief Each compound type will force creation of a type record, which describes
 * the type of a variable or function.
 *
 * \details The layout of the type record is as shown:
 * ******************************************
 * * 0xF0 | RecLen | Type-Descriptor | Chks *
 * ******************************************
 * The NEWTYPE records are implictely numbered by sequenece, i.e. the first
 * record has number 0, the second number one and so on. The debug records
 * (LOCSYM, PUBDEF, ...) refer to a type record using an index, called TI
 * (TypeIndex) for short. The index uses the general format used within OMF166
 * and has a special interpretation.
 *
 * \param obj Plugin format data
 * \param buf Buffer for parsing
 * \param buf_size Global size of buf
 * \return True is success, false is something wrong
 */
static int load_omf_typnew(rz_bin_omf166_obj *obj, const OMF_record *record, const ut8 *buf, const size_t buf_size) {
	const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
	size_t cct = OMF_RECORD_HDR_SIZE;

	obj->TI_INDEX = obj->TI_INDEX | 0x80;

	OMF_type *newtype = RZ_NEW0(OMF_type);
	if (!newtype) {
		return false;
	}
	newtype->index = obj->TI_INDEX;
	newtype->descr_type = rz_read_le8_offset(buf, &cct);

	switch (newtype->descr_type) {
	case COMPONENT_LIST_DESCRIPTOR: {
		newtype->is_data = true;
		/**
		 * \code
		 *  0x20 | NrOfComp16 | Components [*]  { TI16 | OFFS32 | REP8 | POS8 | n,’name’ }
		 * \endcode
		 */
		if (limit - cct < OMF166_TYPNEW_COMP_CNT_SIZE) {
			RZ_FREE(newtype);
			return false;
		}
		const ut16 raw_count = rz_read_le16_offset(buf, &cct);
		if (raw_count == 0 || raw_count > (limit - cct) / OMF166_TYPNEW_COMP_MIN_SIZE) {
			RZ_FREE(newtype);
			return false;
		}
		newtype->label = rz_str_dup("COMPONENT_LIST_DESCRIPTOR");
		newtype->descriptor.components.index = obj->TI_INDEX;
		newtype->descriptor.components.count = raw_count;
		newtype->descriptor.components.comp =
			RZ_NEWS0(OMF_component, newtype->descriptor.components.count);
		if (!newtype->descriptor.components.comp) {
			RZ_FREE(newtype->label);
			RZ_FREE(newtype);
			return false;
		}

		for (ut16 i = 0; i < newtype->descriptor.components.count; i++) {
			if (limit - cct < OMF166_TYPNEW_COMP_HDR_SIZE) {
				RZ_FREE(newtype->descriptor.components.comp);
				RZ_FREE(newtype->label);
				RZ_FREE(newtype);
				return false;
			}
			OMF_component *component = newtype->descriptor.components.comp + i;
			component->index = obj->TI_INDEX;
			component->ti = rz_read_le16_offset(buf, &cct);
			component->offset = rz_read_le16_offset(buf, &cct);
			cct += 2; ///< RESERVED16
			component->REP8 = rz_read_le8_offset(buf, &cct);
			component->POS8 = rz_read_le8_offset(buf, &cct);
			if (!omf_read_string(buf, &cct, limit, component->name, &component->n)) {
				RZ_FREE(newtype->descriptor.components.comp);
				RZ_FREE(newtype->label);
				RZ_FREE(newtype);
				return false;
			}
			cct += component->n;
		}
		break;
	}
	case POINTER_DESCRIPTOR: {
		if (limit - cct < OMF166_TYPNEW_PTR_SIZE) {
			RZ_FREE(newtype);
			return false;
		}
		newtype->label = rz_str_dup("POINTER_DESCRIPTOR");
		newtype->descriptor.pointer.size = rz_read_le8_offset(buf, &cct);
		newtype->descriptor.pointer.attrib = rz_read_le8_offset(buf, &cct);
		///< RESERVED16
		cct += 2;
		///< Specs bug (must be le16 by datasheet)
		newtype->descriptor.pointer.ti = rz_read_le8_offset(buf, &cct);
		break;
	}
	case ARRAY_DESCRIPTOR: {
		newtype->is_data = true;
		///< 0x22 | DIMS8 | ATTRIB8 | TI16 | DIMSZ32 [*]
		cct = 4;
		if (limit - cct < OMF166_TYPNEW_ARRAY_SIZE) {
			RZ_FREE(newtype);
			return false;
		}
		newtype->descriptor.array.dims = rz_read_le8_offset(buf, &cct);
		newtype->descriptor.array.attrib = rz_read_le8_offset(buf, &cct);
		newtype->descriptor.array.ti = rz_read_le16_offset(buf, &cct);
		newtype->descriptor.array.dimsz = rz_read_le32_offset(buf, &cct);
		char array_length[MAX_NAME_LEN + 1] = RZ_EMPTY;
		if (newtype->descriptor.array.dimsz != 0xFFFFFFFF) {
			rz_strf(array_length, "%d", newtype->descriptor.array.dimsz);
		}
		newtype->label = rz_str_newf("%s array[%s]",
			name_of_ti(obj, newtype->descriptor.array.ti),
			array_length);
		break;
	}
	case FUNCTION_DESCRIPTOR: {
		///<  0x23 | ATTRIB8 | RTYPE-TI16 | PARMLIST-TI16
		///<  0x23   0x01       0x44 0x00    0x82 0x00 0x1f
		///<  0x23   0x01       0x4a 0x00    0x4a 0x00 0x51
		///<  0x23   0x01       0x44 0x00    0x4a 0x00 0x57
		cct = 4;
		if (limit - cct < OMF166_TYPNEW_FUNC_SIZE) {
			RZ_FREE(newtype);
			return false;
		}
		newtype->descriptor.function.attrib = rz_read_le8_offset(buf, &cct);
		newtype->descriptor.function.rtype_ti = rz_read_le16_offset(buf, &cct);
		newtype->descriptor.function.parmlist_ti = rz_read_le16_offset(buf, &cct);
		newtype->label = rz_str_dup(newtype->descriptor.function.attrib ? "Near-Function" : "Far-Function");
		break;
	}
	case STRUCT_UNION_DESCRIPTOR: {
		///< 0x24 | ATTRIB8 | SIZE32 | MEMBER-TI16 | tagname
		cct = 4;
		if (limit - cct < OMF166_TYPNEW_STRUCT_SIZE) {
			RZ_FREE(newtype);
			return false;
		}
		newtype->descriptor.struct_union.is_struct = (rz_read_le8_offset(buf, &cct) == 1);
		newtype->descriptor.struct_union.size = rz_read_le32_offset(buf, &cct);
		newtype->descriptor.struct_union.member_ti = rz_read_le16_offset(buf, &cct);
		if (!omf_read_string(buf, &cct, limit, newtype->descriptor.struct_union.tagname, &newtype->descriptor.struct_union.n)) {
			RZ_FREE(newtype);
			return false;
		}
		newtype->label = rz_str_dup(newtype->descriptor.struct_union.tagname);
		break;
	}
	case BITFIELD_DESCRIPTOR: {
		newtype->label = rz_str_dup("BITFIELD_DESCRIPTOR");
		///< 0x25 | TI16 | OFFSET8 | WIDTH8
		break;
	}
	default: {
		rz_warn_if_reached();
		break;
	}
	}

	if (!ht_up_insert(obj->ht_types, obj->TI_INDEX, newtype)) {
		RZ_LOG_WARN("omf166: duplicate type index 0x%02x, skipping type entry\n", obj->TI_INDEX);
		if (newtype->descr_type == COMPONENT_LIST_DESCRIPTOR) {
			RZ_FREE(newtype->descriptor.components.comp);
		}
		RZ_FREE(newtype->label);
		RZ_FREE(newtype);
		return true;
	}
	obj->TI_INDEX++;
	return true;
}

ut8 rz_bin_omf166_get_bits(RZ_NONNULL void *target_obj) {
	rz_bin_omf166_obj *obj = (rz_bin_omf166_obj *)target_obj;
	obj->bits = 16;
	return obj->bits;
}

bool rz_bin_format_omf166_load_content(RZ_NONNULL void *target_obj, OMF_record *record, const ut8 *buf, const ut64 global_ct, const size_t buf_size) {
	// generic loader just copy data from buf to content
	rz_bin_omf166_obj *obj = (rz_bin_omf166_obj *)target_obj;
	if (!record->size) {
		RZ_LOG_ERROR("Invalid record (size to short)\n");
		return false;
	}

	switch (record->type) {
	case OMF166_LNAMES: {
		return load_omf_lnames(obj->lnames_vec, record, buf, buf_size);
	}
	case OMF166_GLBDEF:
	case OMF166_LOCSYM:
	case OMF166_PUBDEF:
	case OMF166_DEBSYM: {
		return load_omf166_global_sym_record(obj, record, buf, buf_size);
	}
	case OMF166_BLKDEF: {
		return load_omf_blkdef(obj, record, buf, buf_size);
	}
	case OMF166_VECTAB:
	case OMF166_PEDATA: {
		return load_omf_pedata(obj, buf, record, global_ct);
	}
	case OMF166_LHEADR:
	case OMF166_THEADR: {
		const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
		char name[MAX_NAME_LEN + 1] = RZ_EMPTY;
		size_t offset = OMF_RECORD_HDR_SIZE;
		omf_read_string(buf, &offset, limit, name, NULL);
		RZ_LOG_DEBUG("load_omf = %s  =  [0x%08" PFMT64x "] (%05d) `%s`\n",
			record->type == OMF166_THEADR ? "THEADR" : "LHEADR",
			global_ct,
			record->size,
			name);
		return true;
	}
	case OMF166_MODINF: {
		return load_omf_modinf(obj, buf, record);
	}
	case OMF166_MODEND: {
		RZ_LOG_DEBUG("load_omf = MODEND  =  [%05d] [0x%08" PFMT64x "] 0x%02x (%" PFMTSZu ")\n",
			record->size, global_ct, record->type, buf_size);
		return true;
	}
	case OMF166_BLKEND: {
		RZ_LOG_DEBUG("load_omf = BLKEND  =  [%05d] [0x%08" PFMT64x "] 0x%02x (%" PFMTSZu ")\n",
			record->size, global_ct, record->type, buf_size);
		return true;
	}
	case OMF166_LINNUM: {
		return load_linnum_data(obj, buf, buf_size, record);
	}
	case OMF166_REGDEF: {
		/**
		 *     Type | RecLen | Offset | Base | n  | NAME             | RegMask | RESERVED | Chks
		 *      E3    0F 00    00 00     FC    07   INTREGS            FF FF      00         F1
		 *      E3    18 00    00 20     FC    10   ?C_MAINREGISTERS   FF FF      00         1D
		 */
		RZ_LOG_DEBUG("load_omf = REGDEF  =  [%05d] [0x%08" PFMT64x "] 0x%02x (%" PFMTSZu ")\n",
			record->size, global_ct, record->type, buf_size);
		return true;
	}
	case OMF166_COMMENT: {
		return load_comment_data(obj, buf, record, buf_size);
	}
	case OMF166_GRPDEF: {
		return load_grpdef_data(obj, buf, record, global_ct);
	}
	case OMF166_DEPLST: {
		return load_deplst_data(buf, record, buf_size);
	}
	case OMF166_LEDATA: {
		return load_omf_data(obj, buf, buf_size, record);
	}

	case OMF166_TYPNEW: {
		return load_omf_typnew(obj, record, buf, buf_size);
	}

	case OMF166_SECDEF:
	case OMF166_XSECDEF: {
		return load_omf_secdef(obj, buf, record);
	}
	case OMF166_UNKNOWN0: {
		/**
		 *	60    5E 00    00 02 03 00 95 00 00 00 0C 00 00
		 *	05  69 64 61 74 61						= idata
		 *	05  73 64 61 74 61						= sdata
		 *	05  62 64 61 74 61						= bdata
		 *	04  6E 65 61 72							= near
		 *	03  66 61 72							= far
		 *	0A  6E 65 61 72 20 63 6F 6E 73 74				= near const
		 *	09  66 61 72 20 63 6F 6E 73 74					= far const
		 *	04  68 75 67 65							= huge
		 *	0A  68 75 67 65 20 63 6F 6E 73 74				= huge const
		 *	05  78 68 75 67 65						= xhuge
		 *	0B  78 68 75 67 65 20 63 6F 6E 73 74				= xhuge const
		 *	DB
		 */
		size_t left = 14;
		const size_t limit = RZ_MIN(buf_size, (size_t)record->size + OMF_RECORD_HDR_SIZE);
		while (record->size - 1 > left && left < limit) {
			char name[MAX_NAME_LEN + 1] = RZ_EMPTY;
			ut8 n = 0;
			if (!omf_read_string(buf, &left, limit, name, &n)) {
				return false;
			}
			left += n;
		}
		return true;
	}
	case OMF166_INCLUDES: {
		return load_omf_unk1(obj, buf, buf_size, record, global_ct);
	}
	case OMF166_UNKNOWN2: {
		return load_omf_unk2(buf, buf_size, record, global_ct);
	}
	case OMF166_UNKNOWN3: {
		return load_omf_unk3(buf, buf_size, record, global_ct);
	}
	case OMF166_UNKNOWN4: {
		return load_omf_unk4(buf, buf_size, record, global_ct);
	}
	case OMF166_SSKDEF: {
		RZ_LOG_DEBUG("load_omf: [%05d] [0x%08" PFMT64x "] 0x%02x (%" PFMTSZu ")\n",
			record->size, global_ct, record->type, buf_size);
		return true;
	}
	default: {
		RZ_LOG_DEBUG("load_omf: [%05d] [0x%08" PFMT64x "] 0x%02x (%" PFMTSZu ")\t",
			record->size, global_ct, record->type, buf_size);
		rz_warn_if_reached();
		break;
	}
	}
	return true;
}

static void typnew_free(void *value) {
	OMF_type *type = value;
	if (!type) {
		return;
	}
	if (type->descr_type == FINAL_TYPE) {
		RZ_FREE(type->descriptor.final_types.label);
	}
	if (type->descr_type == FUNCTION_DESCRIPTOR && type->rz_type) {
		rz_type_callable_free((RzCallable *)type->rz_type);
	}
	if (type->descr_type == COMPONENT_LIST_DESCRIPTOR) {
		RZ_FREE(type->descriptor.components.comp);
	}
	RZ_FREE(type->label);
	RZ_FREE(type);
}

bool rz_bin_format_omf166_init_internal_storage(RZ_NONNULL void *target_obj) {
	rz_bin_omf166_obj *obj = (rz_bin_omf166_obj *)target_obj;
	obj->ht_types = ht_up_new(NULL, (HtUPFreeValue)typnew_free);
	if (!obj->ht_types) {
		return false;
	}

	const OMF_types final_types[] = {
		{ 0x40, true, 0, "untyped" },
		{ 0x41, true, 1, "bit" },
		{ 0x42, true, 8, "char" },
		{ 0x43, true, 8, "unsigned char" },
		{ 0x44, true, 32, "int" },
		{ 0x45, true, 32, "unsigned int" },
		{ 0x46, true, 32, "long" },
		{ 0x47, true, 32, "unsigned long" },
		{ 0x48, true, 32, "float" }, ///< (32-Bit IEEE)
		{ 0x49, true, 64, "double" }, ///< (64-Bit IEEE)
		{ 0x4A, false, 0, "void" },
		{ 0x4B, false, 0, "label" },
		{ 0x4C, true, 4, "<a166 BITWORD>" },
		{ 0x4D, false, 0, "<a166 NEAR>" },
		{ 0x4E, false, 0, "<a166 FAR>" },
		{ 0x4F, true, 3, "<a166 DATA3>" },
		{ 0x50, true, 4, "<a166 DATA4>" },
		{ 0x51, true, 8, "<a166 DATA8>" },
		{ 0x52, true, 16, "<a166 DATA16>" },
		{ 0x53, false, 0, "<a166 INTNO>" },
		{ 0x54, false, 0, "<a166 REGBANK>" }
	};
	const int ft_count = RZ_ARRAY_SIZE(final_types);
	for (ut8 i = 0; i < (ut8)ft_count; i++) {
		OMF_type *newtype = RZ_NEW0(OMF_type);
		if (!newtype) {
			return false;
		}
		newtype->index = final_types[i].index;
		newtype->descr_type = FINAL_TYPE;
		newtype->is_data = final_types[i].is_data;
		newtype->label = rz_str_dup(final_types[i].label);
		newtype->descriptor.final_types.index = final_types[i].index;
		newtype->descriptor.final_types.is_data = final_types[i].is_data;
		newtype->descriptor.final_types.size = final_types[i].size;
		newtype->descriptor.final_types.label = rz_str_dup(final_types[i].label);
		if (!ht_up_insert(obj->ht_types, final_types[i].index, newtype)) {
			eprintf("error insert `%s (0x%x)`\n", final_types[i].label, final_types[i].index);
		}
	}

	new_pv_and_check(obj->sections_vec, free, false);
	new_pv_and_check(obj->symbols_vec, free, false);
	new_pv_and_check(obj->blocks_vec, free, false);
	new_pv_and_check(obj->pe_vec, free, false);
	new_pv_and_check(obj->lnames_vec, free, false);
	new_pv_and_check(obj->deplsts_vec, free, false);
	new_pv_and_check(obj->linnums_vec, omf_linnums_free, false);
	new_pv_and_check(obj->coments_vec, free, false);
	new_pv_and_check(obj->includes_vec, free, false);
	new_pv_and_check(obj->ledatas_vec, free, false);

	obj->interrupts = rz_vector_new(sizeof(ut64), NULL, NULL);
	return true;
}

static int block_cmp(const void *a, const void *b, void *user) {
	(void)user;
	const OMF_blocks *sa = a;
	const OMF_blocks *sb = b;
	// first, sort by addr
	if (sa->BlockOffset16 < sb->BlockOffset16) {
		return -1;
	}
	if (sa->BlockOffset16 > sb->BlockOffset16) {
		return 1;
	}
	return 0;
}

static int section_cmp(const void *a, const void *b, void *user) {
	(void)user;
	const OMF_sections *sa = a;
	const OMF_sections *sb = b;
	const ut32 a_offset = (sa->SegmentNumber8 << 16) | sa->offset;
	const ut32 b_offset = (sb->SegmentNumber8 << 16) | sb->offset;
	// first, sort by addr
	if (a_offset < b_offset) {
		return -1;
	}
	if (a_offset > b_offset) {
		return 1;
	}
	return 0;
}

bool rz_bin_format_omf166_post_init(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;
	if (!obj) {
		return false;
	}

	const size_t linc = rz_pvector_len(obj->linnums_vec);
	if (linc > 0) {
		rz_pvector_sort(obj->linnums_vec, omf_line_sample_cmp, NULL);
	}

	const size_t bc = rz_pvector_len(obj->blocks_vec);
	if (!bc) {
		return true;
	}
	rz_pvector_sort(obj->sections_vec, section_cmp, NULL);
	rz_pvector_sort(obj->blocks_vec, block_cmp, NULL);
	void **it;
	rz_pvector_foreach (obj->blocks_vec, it) {
		const OMF_blocks *block = (OMF_blocks *)*it;
		ut32 offset = (block->FrameNumber << 16) | block->BlockOffset16;
		void **iter = rz_pvector_find(obj->symbols_vec, &offset, find_symbol_by_vaddr, NULL);
		if (!iter) {
			OMF_symbol *sym = RZ_NEW0(OMF_symbol);
			if (!sym) {
				break;
			}
			sym->is_data = false;
			sym->base = block->FrameNumber << 16;
			const size_t name_len = RZ_MIN(block->n, MAX_NAME_LEN);
			sym->n = (ut8)name_len;
			memcpy(sym->name, block->name, name_len);
			sym->name[name_len] = '\0';
			sym->size = block->BlockLength16;
			sym->seg_idx = block->FrameNumber;
			sym->offset = offset & 0xFFFF;
			sym->ti = block->TI;
			sym->rec_type = OMF166_BLKDEF;
			RZ_LOG_DEBUG("New sym: `%s`\n", sym->name);
			rz_pvector_push(obj->symbols_vec, sym);
		} else {
			OMF_symbol *sym = *iter;
			sym->size = block->BlockLength16;
		}
	}
	return true;
}

void rz_bin_free_all_omf166_obj(RZ_NONNULL void *target_obj) {
	if (!target_obj) {
		return;
	}
	rz_bin_omf166_obj *obj = (rz_bin_omf166_obj *)target_obj;
	if (obj->interrupts) {
		rz_vector_free(obj->interrupts);
	}
	ht_up_free(obj->ht_types);

	PVEC_FREE(obj->sections_vec);
	PVEC_FREE(obj->symbols_vec);
	PVEC_FREE(obj->blocks_vec);
	PVEC_FREE(obj->pe_vec);
	PVEC_FREE(obj->lnames_vec);
	PVEC_FREE(obj->deplsts_vec);
	PVEC_FREE(obj->linnums_vec);
	PVEC_FREE(obj->coments_vec);
	PVEC_FREE(obj->includes_vec);
	PVEC_FREE(obj->ledatas_vec);
	RZ_FREE(obj);
}

RzBinAddr *rz_bin_omf166_get_entry(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;
	if (!obj) {
		return NULL;
	}
#if 1
	RzBinAddr *addr = RZ_NEW0(RzBinAddr);
	if (!addr) {
		return NULL;
	}
	addr->vaddr = obj->base_addr;
	return addr;
#else
	if (!rz_pvector_len(obj->symbols_vec)) {
		return NULL;
	}
	const RzPVector *v = obj->symbols_vec;
	void **it;
	rz_pvector_foreach (v, it) {
		const char *start_symbol_name = "?C_STARTUP"; ///< May be "RESET" or "main"
		const OMF_symbol *symbol = (OMF_symbol *)*it;
		if (RZ_STR_NE(symbol->name, start_symbol_name)) {
			continue;
		}
		RzBinAddr *addr = RZ_NEW0(RzBinAddr);
		if (!addr) {
			return NULL;
		}
		addr->vaddr = symbol->base + symbol->offset;
		return addr;
	}
	return NULL;
#endif
}

static int offset_cmp(const void *a, const void *b, void *user) {
	(void)user;
	const OMF_symbol *sa = a;
	const OMF_symbol *sb = b;
	// first, sort by addr
	if (sa->offset < sb->offset) {
		return -1;
	}
	if (sa->offset > sb->offset) {
		return 1;
	}
	return strcmp(sa->name, sb->name);
}

RzPVector /*<RzBinSection *>*/ *omf166_maps(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;

	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!ret) {
		return NULL;
	}

	RzBinMap *ram_sfr = RZ_NEW0(RzBinMap);
	if (!ram_sfr) {
		rz_pvector_free(ret);
		return NULL;
	}
	ram_sfr->paddr = 0;
	ram_sfr->vaddr = 0xF000;
	ram_sfr->psize = 0;
	ram_sfr->vsize = 0x1000;
	ram_sfr->perm = RZ_PERM_RW;
	ram_sfr->name = rz_str_dup("ram_sfr");
	rz_pvector_push(ret, ram_sfr);

	RzBinMap *map = NULL;
	void **it;
	rz_pvector_foreach (obj->pe_vec, it) {
		const OMF_pes *pe = (OMF_pes *)*it;
		map = RZ_NEW0(RzBinMap);
		if (!map) {
			rz_pvector_free(ret);
			return NULL;
		}
		map->paddr = pe->paddr;
		map->vaddr = (pe->SegmentNumber8 << 16) + pe->offset;
		map->psize = pe->size;
		map->vsize = pe->size;
		map->perm = get_perm_by_type(pe->data_type);
		map->name = rz_str_dup(get_data_type166(pe->data_type));
		rz_pvector_push(ret, map);
	}
	return ret;
}

RzPVector /*<RzBinSection *>*/ *omf166_sections(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;

	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!ret) {
		return NULL;
	}

	if (!obj->sections_vec) {
		return ret;
	}
	void **it;
	rz_pvector_foreach (obj->sections_vec, it) {
		const OMF_sections *section = (OMF_sections *)*it;

		RzBinSection *new = RZ_NEW0(RzBinSection);
		if (!new) {
			rz_pvector_free(ret);
			return NULL;
		}

		const OMF_lnames *lname = (OMF_lnames *)rz_pvector_at(obj->lnames_vec, section->index);
		if (!lname) {
			rz_warn_if_reached();
			RZ_FREE(new);
			continue;
		}
		const OMF_lnames *c_lname = (OMF_lnames *)rz_pvector_at(obj->lnames_vec, section->class_index);
		if (!c_lname) {
			rz_warn_if_reached();
			RZ_FREE(new);
			continue;
		}
		const char *name = RZ_STR_ISNOTEMPTY(lname->name) ? lname->name : "UNKNOWN";
		const char *class_name = RZ_STR_ISNOTEMPTY(c_lname->name) ? c_lname->name : "UNKNOWN";
		new->name = rz_str_newf("%s_%s", name, class_name);
		new->size = section->Seclen;
		new->vsize = section->Seclen;
		new->vaddr = (section->SegmentNumber8 << 16) + section->offset;
		new->has_strings = section->Type != OMF_SEC_TYPE_CODE;
		new->is_data = section->Type != OMF_SEC_TYPE_CODE;
		new->is_segment = 0;
		new->perm = c166_get_perms_from_class(section->class_index);
		rz_pvector_push(ret, new);
	}
	return ret;
}

RzPVector /*<RzBinSection *>*/ *omf166_symbols(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;
	if (!obj) {
		return NULL;
	}

	if (!rz_pvector_len(obj->symbols_vec)) {
		return NULL;
	}

	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	if (!ret) {
		return NULL;
	}

	rz_pvector_sort(obj->symbols_vec, offset_cmp, NULL);
	void **it;
	rz_pvector_foreach (obj->symbols_vec, it) {
		const OMF_symbol *p = (OMF_symbol *)*it;
		if (p->is_data)
			continue;
		const char *name = NULL;
		if (p->ti == 0x4B) {
			name = rz_str_newf("label.%s", p->name);
		} else if (p->ti == 0x4D) {
			name = rz_str_newf("a166_NEAR.%s", p->name);
		} else if (p->ti == 0x4E) {
			name = rz_str_newf("a166_FAR.%s", p->name);
		} else if (p->ti == 0x53) {
			name = rz_str_newf("a166_INTNO.%s", p->name);
		} else if (p->ti == 0x54) {
			name = rz_str_newf("a166_REGBANK.%s", p->name);
		} else {
			name = rz_str_dup(p->name);
		}

		RzBinSymbol *sym = rz_bin_symbol_new(name, p->offset, p->base + p->offset);
		RZ_FREE(name);
		sym->forwarder = "NONE";
		sym->size = (ut32)p->size;
		if (p->ti == 0x4D) {
			sym->bits = 16; ///< NEAR
		} else {
			sym->bits = 32;
		}

		switch (p->rec_type) {
		case OMF166_GLBDEF:
		case OMF166_PUBDEF:
			sym->bind = RZ_BIN_BIND_GLOBAL_STR;
			sym->type = RZ_BIN_TYPE_FUNC_STR;
			break;
		case OMF166_LOCSYM:
			sym->bind = RZ_BIN_BIND_LOCAL_STR;
			sym->type = RZ_BIN_TYPE_FUNC_STR;
			break;
		default:
			sym->bind = RZ_BIN_BIND_UNKNOWN_STR;
			sym->type = RZ_BIN_TYPE_UNKNOWN_STR;
			break;
		}
		rz_pvector_push(ret, sym);
	}
	populate_isr_table(obj->interrupts, ret, obj->base_addr);
	return ret;
}

RzStructuredData *omf166_structure(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;
	if (!obj) {
		return NULL;
	}

	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}

	char *cpu = cpu_name(obj->cpu);
	rz_structured_data_map_add_string(info, "cpu", cpu);
	free(cpu);
	rz_structured_data_map_add_unsigned(info, "bits", obj->bits, false);

	rz_structured_data_map_add_unsigned(info, "isr_count",
		rz_vector_len(obj->interrupts), false);

	RzStructuredData *omf = rz_structured_data_map_add_map(info, "omf166");
	if (!omf) {
		rz_structured_data_free(info);
		return NULL;
	}
	rz_structured_data_map_add_unsigned(omf, "base_addr", obj->base_addr, true);

	RzStructuredData *modinfo = rz_structured_data_map_add_map(omf, "modinfo");
	if (!modinfo) {
		rz_structured_data_free(info);
		return NULL;
	}

	RZ_LOG_DEBUG("OMF166_MODINF: 0x%02x\n", obj->modinfo);
	/*
	  7   6   5   4   3   2   1   0
	*********************************
	* D | F | x | m | m | m | C | M *
	*********************************
	  |   |   |               |   +----> [NON]SEGMENTED
	  |   |   |   \----+---/  +--------> [NO]CASE
	  |   |   |        +---------------> MEMORY MODEL
	  |   |   +------------------------> MOD167
	  |   +----------------------------> FLOAT-USED
	  +--------------------------------> DOUB
	*/

	/**
	 * The module contains double precision float operations.
	 * This bit is intended for the linker for automatic selection of libraries.
	 */
	rz_structured_data_map_add_boolean(modinfo, "DoubleUsed", obj->modinfo >> 7);
	/**
	 * The module contains single precision float operations.
	 * This bit is intended for the linker for automatic selection of libraries.
	 */
	rz_structured_data_map_add_boolean(modinfo, "FloatUsed", (obj->modinfo & 0x40) >> 6);
	/**
	 * If bit is set, then the module is intended to be executed on an 80C167 CPU,
	 * otherwise the module is for a 80C166 CPU.
	 */
	rz_structured_data_map_add_boolean(modinfo, "MOD167", (obj->modinfo & 0x20) >> 5);
	/**
	 * If bit is set, then names are to be considered case sensitive.
	 * This info is intended for the linker when combining object modules.
	 */
	rz_structured_data_map_add_boolean(modinfo, "CaseSensitive", (obj->modinfo & 0x02) >> 1);
	///< If bit is set, then the segmented cpu mode was choosen for the module.
	rz_structured_data_map_add_boolean(modinfo, "Segmented", (obj->modinfo & 0x01));
	char *mm = c166_get_memory_model(obj->modinfo);
	rz_structured_data_map_add_string(modinfo, "MemoryModel", mm);
	free(mm);

	const size_t num_sections = rz_pvector_len(obj->sections_vec);
	rz_structured_data_map_add_unsigned(omf, "num_sections", num_sections, false);

	RzStructuredData *sections = rz_structured_data_map_add_array(omf, "sections");
	if (!sections) {
		rz_structured_data_free(info);
		return NULL;
	}

	void **it;
	rz_pvector_foreach (obj->sections_vec, it) {
		const OMF_sections *osection = (OMF_sections *)*it;

		RzStructuredData *section = rz_structured_data_array_add_map(sections);
		if (!section) {
			return NULL;
		}
		const OMF_lnames *lname = (OMF_lnames *)rz_pvector_at(obj->lnames_vec, osection->index);
		if (!lname) {
			rz_warn_if_reached();
			continue;
		}
		const OMF_lnames *c_lname = (OMF_lnames *)rz_pvector_at(obj->lnames_vec, osection->class_index);
		if (!c_lname) {
			rz_warn_if_reached();
			continue;
		}
		const char *name = RZ_STR_ISNOTEMPTY(lname->name) ? lname->name : "UNKNOWN";
		const char *class_name = RZ_STR_ISNOTEMPTY(c_lname->name) ? c_lname->name : "UNKNOWN";
		char *fname = rz_str_newf("%s_%s", name, class_name);

		rz_structured_data_map_add_string(section, "name", rz_str_get(fname));
		free(fname);
		rz_structured_data_map_add_unsigned(section, "name_idx", osection->SegmentNumber8, true);
		rz_structured_data_map_add_unsigned(section, "vaddr", (osection->SegmentNumber8 << 16) + osection->offset, true);
		rz_structured_data_map_add_unsigned(section, "size", osection->Seclen, false);
		if (osection->isXSec) {
			rz_structured_data_map_add_boolean(section, "isXSec", osection->isXSec);
		}
		if (osection->H) {
			rz_structured_data_map_add_boolean(section, "isHuge", osection->H);
		}
		if (osection->X) {
			rz_structured_data_map_add_boolean(section, "isXhuge", osection->X);
		}
		switch (osection->Type) { // = SecTyp >> 6; ///< 0:=BIT, 1:=DATA, 2:=CODE, 3:=CONST
		case 0:
			rz_structured_data_map_add_string(section, "type", "BIT");
			break;
		case 1:
			rz_structured_data_map_add_string(section, "type", "DATA");
			break;
		case 2:
			rz_structured_data_map_add_string(section, "type", "CODE");
			break;
		case 3:
			rz_structured_data_map_add_string(section, "type", "CONST");
			break;
		default:
			rz_structured_data_map_add_string(section, "type", "UNKNOWN");
			break;
		}
	}
	return info;
}

RzBinInfo *omf166_info(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;
	if (!obj) {
		return NULL;
	}

	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}

	ret->type = c166_get_memory_model(obj->modinfo);
	ret->bclass = rz_str_dup("OMF (Object Module Format)");
	ret->rclass = rz_str_dup("OMF166");
	ret->compiler = rz_str_dup("keil");
	ret->os = rz_str_dup("c166");
	ret->cpu = cpu_name(obj->cpu);
	ret->machine = rz_str_dup("Siemens/Infineon C166 family microcontroller");
	ret->arch = rz_str_dup("c166");
	ret->big_endian = false;
	ret->has_va = true;
	ret->bits = 16;
	ret->dbg_info = 0;
	ret->has_nx = false;
	return ret;
}

ut64 omf166_baddr(RZ_NONNULL const void *target_obj) {
	const rz_bin_omf166_obj *obj = (const rz_bin_omf166_obj *)target_obj;
	return obj->base_addr;
}
