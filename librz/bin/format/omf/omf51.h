// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef OMF51_H
#define OMF51_H

#include "rz_type.h"
#include "omf_common.h"
#include "c166/c166_raw.h"

/**
 *	SYM INFO (symbol information)
 *	|  7  |  6  |  5  |   4 3   | 2  1  0
 *	| IND | VAR | RBF | SYM REG | USAGE TYPE
 *
 *	IND (indirectly_callable)
 *	This bit specifies (when set) that the procedure is indirecly_callable.
 *	This Field is meaningful only for public procedure symbols.
 *
 *	VAR
 *	This bit specifies (when set) that the public symbol is a variable (i.e. not a procedure).
 *
 *	RBF (register bank flag)
 *	This bit specifies (when set) that symbol register (SYM REG) field is valid, i.e. when the
 *	bit is not set all register banks may be used by the procedure. This field is meaningful
 *	only for public procedure symbols.
 *
 *	SYM REG
 *	This field specifies the register bank which is used in the procedure. The field is
 *	meaningful only for procedure symbols.
 *	Bits 4 and 5 have the following meaning:
 *		00 - register bank # 0.
 *		01 - register bank # 1.
 *		10 - register bank # 2.
 *		11 - register bank # 3.
 *	The combination of non-zero SYM REG for nonprocedure symbols is reserved for future use.
 *
 *	USAGE TYPE (USG TYP)
 *	This field specifies the usage of the symbol:
 *		0 - CODE address.
 *		1 - XDATA address.
 *		2 - DATA address.
 *		3 - IDATA address.
 *		4 - BIT address.
 *		5 - NUMBER. A typeless number. Can match any external symbol and be used in any context.
 */

/**
 * SEG ID
 * SEG INFO
 * REL TYP
 *
 * Segment Base
 * Segment Size
 * Segment Name
 */

typedef struct {
	ut16 index;
	ut8 path_n; ///< n max 255, so name array len is 255 + '\0'
	char path[MAX_NAME_LEN_TERM];
	ut8 name_n; ///< n max 255, so name array len is 255 + '\0'
	char name[MAX_NAME_LEN_TERM];
} OMF_groupdef;

typedef struct {
	ut16 unk1;
	ut8 type;
	ut16 unk2;
	ut16 unk3;
	ut32 addr;
	ut16 unk4;
	ut16 unk5;
	ut16 unk6;
	ut8 n; ///< n max 255, so name array len is 255 + '\0'
	char name[MAX_NAME_LEN_TERM];
} OMF_regs;

typedef struct {
	ut16 index;
	ut8 class_index;
	ut8 Type; ///< The ’Type’ field is two bits and specifies the type of the section as follows: 0:=BIT, 1:=DATA, 2:=CODE, 3:=CONST
	bool X; ///< The ’X’ bit is set if the section is of type ’xhuge’ (length 0 ... 16M).
	bool H; ///< The ’H’ bit is set if the section is of type ’huge’ (length 0 ... 64K).
	ut8 bitpos; ///< The ’bitpos’ field has the same meaning as defined in the Siemens OMF166 spec.
	ut8 SecAtr; ///< May be Alignment, always equals 0 (Absolute segment in omf51)
	ut8 SegmentNumber8; ///< The segment number specifies the segment, which is in range 0 to 3 for the 80C166 and 0 to 256 for the 80C167.
	ut32 offset;
	ut32 Seclen;
	bool isXSec; ///< XSECDEF and SECDEF is same records
} OMF51_sections;

typedef struct {
	ut8 bits; ///< Address width of the target architecture.
	ut64 base_addr; ///< Base address used when mapping object addresses.
	C16xCpuType cpu; ///< Detected C16x CPU model, when available.
	ut8 modinfo; ///< Module configuration flags from the OMF header.
	int TI_INDEX; ///< Current type index while parsing type records.
	int SEC_INDEX; ///< Current section index while parsing section records.
	RzTypeDB *typedb; ///< Type database used when applying debug information.
	HtUP /*<OMF_type *>*/ *ht_types; ///< Types keyed by OMF type index.
	RzPVector /*<OMF_regs *>*/ *regs_vec; ///< SFR and register definitions.
	RzPVector /*<OMF_groupdef *>*/ *group_vec; ///< Group definitions.
	RzPVector /*<OMF_debug_includes *>*/ *includes_vec; ///< Source include records.
	RzPVector /*<OMF_ledatas *>*/ *ledatas_vec; ///< Data record locations.
	RzPVector /*<OMF_lnames *>*/ *lnames_vec; ///< Logical names.
	RzPVector /*<OMF_deplsts *>*/ *deplsts_vec; ///< Dependency list records.
	RzPVector /*<OMF_linnums *>*/ *linnums_vec; ///< Source line records.
	RzPVector /*<OMF_regmsks *>*/ *regmsks_vec; ///< Register mask records.
	RzPVector /*<OMF_coments *>*/ *coments_vec; ///< Comment records.
	RzPVector /*<OMF_sections *>*/ *sections_vec; ///< Section definitions.
	RzPVector /*<OMF_symbol *>*/ *symbols_vec; ///< Parsed symbols.
	RzPVector /*<OMF_blocks *>*/ *blocks_vec; ///< Procedure and lexical scope blocks.
	RzPVector /*<OMF_pes *>*/ *pe_vec; ///< Data and interrupt vector records.
	RzVector /*<ut64>*/ *interrupts; ///< Interrupt addresses.
	// ut32 nb_symbol; ///< Number of parsed symbols.
} rz_bin_omf51_obj;

RZ_IPI bool is_valid_omf51_type(const ut8 type);
RZ_IPI bool rz_bin_format_omf51_load_content(RZ_NONNULL void *target_obj, OMF_record *record, const ut8 *buf, const ut64 global_ct, const size_t buf_size);
RZ_IPI ut16 omf51_max_record_size(void);
RZ_IPI ut8 rz_bin_omf51_get_bits(RZ_NONNULL void *target_obj);
RZ_IPI RzPVector /*<RzBinMap *>*/ *omf51_maps(RZ_NONNULL const void *target_obj);
RZ_IPI RzPVector /*<RzBinSection *>*/ *omf51_symbols(RZ_NONNULL const void *target_obj);
RZ_IPI RzPVector /*<RzBinSection *>*/ *omf51_sections(RZ_NONNULL const void *target_obj);
RZ_IPI RzBinInfo *omf51_info(RZ_NONNULL const void *target_obj);
RZ_IPI void rz_bin_free_all_omf51_obj(RZ_NONNULL void *target_obj);
RZ_IPI bool rz_bin_format_omf51_post_init(RZ_NONNULL const void *target_obj);

RZ_IPI bool rz_bin_format_omf51_init_internal_storage(RZ_NONNULL void *target_obj);
RZ_IPI rz_bin_omf51_obj *rz_bin_format_omf51_load(RZ_NONNULL const ut8 *buf, ut64 size);
RZ_IPI void rz_bin_format_omf51_fini(rz_bin_omf51_obj *obj);
RZ_IPI RzBinAddr *rz_bin_omf51_get_entry(RZ_NONNULL const void *target_obj);
RZ_IPI const char *get_data_type51(ut8 data_type);
RZ_IPI ut64 omf51_baddr(RZ_NONNULL const void *target_obj);

#endif // OMF51_H
