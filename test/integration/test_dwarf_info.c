// SPDX-FileCopyrightText: 2020 HoundThe <cgkajm@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include <rz_bin_dwarf.h>
#include "../unit/minunit.h"

#define UNIT(i) cu = rz_vector_index_ptr(&dw->info->units, i);
#define DIE(i)  die = rz_vector_index_ptr(&cu->dies, i);
#define ATTR(i) attr = rz_vector_index_ptr(&die->attrs, i);

#define check_attr_string(attr_idx, expect_string) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_streq(rz_bin_dwarf_attr_string(attr, dw, 0), expect_string, "Wrong string attribute information")

#define check_attr_name(attr_idx, expect_name) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(attr->at, expect_name, "Wrong attribute name")

#define check_attr_address(attr_idx, expect_addr) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(rz_bin_dwarf_attr_udata(attr), expect_addr, "Wrong attribute name")

#define check_attr_form(attr_idx, expect_form) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(attr->form, expect_form, "Wrong attribute name")

#define check_attr_data(attr_idx, expect_data) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(rz_bin_dwarf_attr_udata(attr), expect_data, "Wrong attribute data")

#define check_attr_block_length(attr_idx, expect_len) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(rz_bin_dwarf_attr_block(attr)->length, expect_len, "Wrong attribute block length")

#define check_attr_block_data(attr_idx, data_idx, expect_data) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(rz_bin_dwarf_block_data(rz_bin_dwarf_attr_block(attr))[data_idx], expect_data, "Wrong attribute block data")

#define check_attr_reference(attr_idx, expect_ref) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(rz_bin_dwarf_attr_udata(attr), expect_ref, "Wrong attribute reference")

#define check_attr_flag(attr_idx, expect_flag) \
	attr = rz_vector_index_ptr(&die->attrs, attr_idx); \
	mu_assert_eq(rz_bin_dwarf_attr_flag(attr), expect_flag, "Wrong attribute flag")

#define check_die_abbr_code(expect_code) \
	mu_assert_eq(die->abbrev_code, expect_code, "Wrong abbrev code")

#define check_die_length(len) \
	mu_assert_eq(rz_vector_len(&die->attrs), len, "Wrong DIE length information")

#define check_die_tag(tg) \
	mu_assert_eq(die->tag, tg, "Wrong DIE tag")

#define check_basic_unit_header(vers, len, is64bit, addr_size, abbr_offset) \
	do { \
		mu_assert_eq(hdr.encoding.version, vers, "Wrong header version information"); \
		mu_assert_eq(hdr.length, len, "Wrong header length information"); \
		mu_assert_eq(hdr.encoding.is_64bit, is64bit, "Wrong header is_64bit information"); \
		mu_assert_eq(hdr.encoding.address_size, addr_size, "Wrong header address_size information"); \
		mu_assert_eq(hdr.abbrev_offset, abbr_offset, "Wrong header abbrev_offset information"); \
	} while (0)

bool test_dwarf3_c(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/dwarf3_c.elf", &opt);
	mu_assert_notnull(bf, "couldn't open file");

	RzBinDWARF *dw = rz_bin_dwarf_from_file(bf);

	mu_assert_eq(rz_bin_dwarf_abbrev_count(dw->abbrev), 7, "Incorrect number of abbreviation");
	mu_assert_eq(rz_vector_len(&dw->info->units), 1, "Incorrect number of info compilation units");

	// check header
	RzBinDwarfCompUnit *cu = rz_vector_head(&dw->info->units);
	RzBinDwarfCompUnitHdr hdr = cu->hdr;

	check_basic_unit_header(3, 0xa9, false, 8, 0x0);

	mu_assert_eq(rz_vector_len(&cu->dies), 11, "Wrong attribute information");
	mu_assert_eq(cu->offset, 0x0, "Wrong attribute information");

	// check some of the attributes
	int i = 0;
	RzBinDwarfDie *die;
	RzBinDwarfAttr *attr;

	DIE(0);
	check_die_abbr_code(1);
	check_die_length(7);
	check_die_tag(DW_TAG_compile_unit);

	check_attr_name(0, DW_AT_producer);
	check_attr_string(2, "main.c");

	DIE(++i);
	check_die_abbr_code(2);
	DIE(++i);
	check_die_abbr_code(3);
	DIE(++i);
	check_die_abbr_code(4);
	DIE(++i);
	check_die_abbr_code(5);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(6);
	DIE(++i);
	check_die_abbr_code(7);

	check_attr_string(0, "b");
	check_attr_data(3, 15);

	DIE(++i);
	check_die_abbr_code(7);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(0);

	rz_bin_dwarf_free(dw);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_dwarf4_cpp_multiple_modules(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/dwarf4_many_comp_units.elf", &opt);
	mu_assert_notnull(bf, "couldn't open file");

	RzBinDWARF *dw = rz_bin_dwarf_from_file(bf);

	mu_assert_eq(rz_bin_dwarf_abbrev_count(dw->abbrev), 37, "Incorrect number of abbreviation");
	mu_assert_notnull(dw->info, "Failed parsing of debug_info");
	mu_assert_eq(rz_vector_len(&dw->info->units), 2, "Incorrect number of info compilation units");

	// check header
	RzBinDwarfCompUnit *cu = rz_vector_index_ptr(&dw->info->units, 0);
	RzBinDwarfCompUnitHdr hdr = cu->hdr;
	check_basic_unit_header(4, 0x2c0, false, 8, 0x0);

	// check some of the attributes
	mu_assert_eq(rz_vector_len(&cu->dies), 73, "Wrong attribute information");
	mu_assert_eq(cu->offset, 0x0, "Wrong attribute information");

	int i = 0;
	RzBinDwarfDie *die;
	RzBinDwarfAttr *attr;

	DIE(i);
	check_die_abbr_code(1);
	check_die_length(7);
	check_die_tag(DW_TAG_compile_unit);

	check_attr_name(0, DW_AT_producer);
	check_attr_string(2, "../main.cpp");
	check_attr_name(6, DW_AT_ranges);
	check_attr_reference(6, 0x0);

	DIE(++i);
	check_die_abbr_code(2);
	DIE(++i);
	check_die_abbr_code(3);
	DIE(++i);
	check_die_abbr_code(3);
	DIE(++i);
	check_die_abbr_code(3);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	// i == 6
	check_die_abbr_code(4);
	//	check_attr_reference(0, 0x6e);
	check_attr_data(1, 4);
	check_attr_string(2, "Bird");
	check_attr_data(3, 8);
	check_attr_data(4, 1);
	check_attr_data(5, 9);
	DIE(++i);
	check_die_abbr_code(5);
	check_die_tag(DW_TAG_member);
	check_attr_string(0, "_vptr$Bird");
	check_attr_reference(1, 0xc5);
	check_attr_data(2, 0);
	check_attr_flag(3, true);

	DIE(++i);
	check_die_abbr_code(6);
	DIE(++i);
	check_die_abbr_code(7);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(8);
	DIE(++i);
	check_die_abbr_code(7);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(9);
	check_die_tag(DW_TAG_subprogram);
	check_die_length(10);
	check_attr_string(0, "_ZN4Bird3flyEv");
	check_attr_string(1, "fly");
	check_attr_data(2, 1);
	check_attr_data(3, 12);
	check_attr_reference(4, 0xd8);
	check_attr_name(6, DW_AT_vtable_elem_location);
	check_attr_form(7, DW_FORM_flag_present);
	check_attr_flag(7, true);
	check_attr_name(8, DW_AT_external);
	check_attr_flag(8, true);
	check_attr_name(9, DW_AT_containing_type);
	check_attr_reference(9, 0x6e);
	DIE(++i);
	check_die_abbr_code(7);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(10);
	DIE(++i);
	check_die_abbr_code(11);
	DIE(++i);
	check_die_abbr_code(12);
	DIE(++i);
	check_die_abbr_code(13);
	check_die_tag(DW_TAG_base_type);
	check_die_length(3);
	DIE(++i);
	check_die_abbr_code(10);
	DIE(++i);
	check_die_abbr_code(14);
	DIE(++i);
	check_die_abbr_code(15);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(4);
	i = 66;
	DIE(i);
	check_die_abbr_code(18);
	check_die_length(5);
	check_attr_reference(3, 0x2a7);
	DIE(++i);
	check_die_abbr_code(15);
	check_die_length(4);
	check_attr_block_length(0, 2);
	check_attr_block_data(0, 0, 0x91);
	check_attr_block_data(0, 1, 0x78);
	check_attr_string(1, "this");
	check_attr_reference(2, 0x2be);
	check_attr_flag(3, true);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(10);
	DIE(++i);
	check_die_abbr_code(10);
	check_die_tag(DW_TAG_pointer_type);
	DIE(++i);
	check_die_abbr_code(10);
	DIE(++i);
	check_die_abbr_code(0);

	UNIT(1);
	hdr = cu->hdr;
	check_basic_unit_header(4, 0x192, false, 8, 0xfd);

	// check some of the attributes
	mu_assert_eq(rz_vector_len(&cu->dies), 42, "Wrong attribute information");
	mu_assert_eq(cu->offset, 0x2c4, "Wrong attribute information");

	i = 0;
	DIE(i);
	check_die_abbr_code(1);
	check_die_length(7);
	check_die_tag(DW_TAG_compile_unit);
	check_attr_name(0, DW_AT_producer);
	check_attr_string(0, "clang version 10.0.0-4ubuntu1 ");
	check_attr_data(1, 33);
	check_attr_string(2, "../mammal.cpp");
	check_attr_address(5, 0x0);
	check_attr_form(5, DW_FORM_addr);
	check_attr_name(6, DW_AT_ranges);
	check_attr_reference(6, 0xb0);
	DIE(++i);
	check_die_abbr_code(2);
	DIE(++i);
	check_die_abbr_code(3);
	DIE(++i);
	check_die_abbr_code(4);
	DIE(++i);
	check_die_abbr_code(5);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(++i);
	check_die_abbr_code(6);
	DIE(++i);
	check_die_abbr_code(5);
	DIE(++i);
	check_die_abbr_code(0);
	DIE(35);
	i = 35;
	check_die_abbr_code(8);
	check_die_tag(DW_TAG_pointer_type);
	check_die_length(1);
	check_attr_form(0, DW_FORM_ref4);
	check_attr_reference(0, 0x407);
	DIE(++i);
	check_die_abbr_code(19);
	check_die_tag(DW_TAG_subprogram);
	check_die_length(5);
	check_attr_name(2, DW_AT_frame_base);
	check_attr_block_length(2, 1);
	check_attr_block_data(2, 0, 0x56);
	check_attr_reference(3, 0x442);
	check_attr_reference(4, 0x410);
	i = 40;
	DIE(i);
	check_die_abbr_code(8);
	DIE(++i);
	check_die_abbr_code(0);

	rz_bin_dwarf_free(dw);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_dwarf2_big_endian(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/ppc64_sudoku_dwarf", &opt);
	mu_assert_notnull(bf, "couldn't open file");

	RzBinDWARF *dw = rz_bin_dwarf_from_file(bf);
	mu_assert_notnull(dw, "Failed parsing of DWARF");
	mu_assert_eq(rz_bin_dwarf_abbrev_count(dw->abbrev), 108, "Incorrect number of abbreviation");
	mu_assert_notnull(dw->info, "Failed parsing of debug_info");
	mu_assert_eq(rz_vector_len(&dw->info->units), 1, "Incorrect number of info compilation units");

	// check header
	RzBinDwarfCompUnit *cu = rz_vector_index_ptr(&dw->info->units, 0);
	RzBinDwarfCompUnitHdr hdr = cu->hdr;
	check_basic_unit_header(2, 0x38b9, false, 8, 0x0);

	int i = 0;
	RzBinDwarfDie *die;
	RzBinDwarfAttr *attr;

	DIE(i);
	check_die_abbr_code(1);
	check_die_length(7);
	check_die_tag(DW_TAG_compile_unit);

	check_attr_name(0, DW_AT_producer);
	check_attr_string(0, "GNU C++14 9.3.0 -msecure-plt -mabi=elfv2 -mcpu=970 -gdwarf-2 -gstrict-dwarf -O1");
	check_attr_name(1, DW_AT_language);
	check_attr_data(1, DW_LANG_C_plus_plus);

	check_attr_name(4, DW_AT_low_pc);
	check_attr_reference(4, 0x0000000010000ec4);
	check_attr_name(5, DW_AT_high_pc);
	check_attr_reference(5, 0x0000000010001c48);
	check_attr_name(6, DW_AT_stmt_list);
	check_attr_reference(6, 0x0);

	i += 2;
	DIE(i);
	check_die_abbr_code(3);
	check_die_tag(DW_TAG_base_type);

	check_attr_name(0, DW_AT_byte_size);
	check_attr_data(0, 0x08);

	check_attr_name(1, DW_AT_encoding);
	check_attr_data(1, DW_ATE_unsigned);

	check_attr_name(2, DW_AT_name);
	check_attr_string(2, "long unsigned int");

	DIE(++i);
	check_die_abbr_code(4);
	DIE(++i);
	check_die_abbr_code(2);
	DIE(++i);
	check_die_abbr_code(3);
	DIE(++i);
	check_die_abbr_code(2);
	DIE(++i);
	// i == 7
	check_die_abbr_code(5);
	check_die_tag(DW_TAG_structure_type);

	check_attr_name(0, DW_AT_name);
	check_attr_string(0, "_IO_FILE");

	check_attr_name(1, DW_AT_byte_size);
	check_attr_data(1, 0x01);

	check_attr_name(2, DW_AT_decl_file);
	check_attr_name(3, DW_AT_decl_line);
	check_attr_name(4, DW_AT_decl_column);
	check_attr_name(5, DW_AT_sibling);

	i = 1668 - 4;
	DIE(i);
	check_die_abbr_code(108);
	check_die_tag(DW_TAG_subprogram);

	check_attr_name(0, DW_AT_abstract_origin);
	check_attr_reference(0, 0x2f32);

	check_attr_name(1, DW_AT_MIPS_linkage_name);
	check_attr_string(1, "_Z8isnumberc");

	check_attr_name(2, DW_AT_low_pc);
	check_attr_reference(2, 0x0000000010001aa4);

	check_attr_name(3, DW_AT_high_pc);
	check_attr_reference(3, 0x0000000010001ac8);

	rz_bin_dwarf_free(dw);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static RzBinEndianReader *make_owned_reader(const ut8 *bytes, size_t len) {
	ut8 *copy = malloc(len);
	if (!copy) {
		return NULL;
	}
	memcpy(copy, bytes, len);
	RzBinEndianReader *r = RZ_NEW0(RzBinEndianReader);
	if (!r) {
		free(copy);
		return NULL;
	}
	r->data = copy;
	r->owned = true;
	r->length = len;
	return r;
}

bool test_dwarf_malformed_ops_and_abbrevs(void) {
	// 1. Truncated .debug_abbrev after pushing an attribute def must not leak decl.defs
	static const ut8 trunc_abbrev[] = { 1, 1, 0, 1, 1, 2 }; // code=1, tag=1, no children, attr=1/form=1, truncated attr=2
	RzBinEndianReader *ar = make_owned_reader(trunc_abbrev, sizeof(trunc_abbrev));
	mu_assert_notnull(ar, "alloc abbrev reader");
	mu_assert_null(rz_bin_dwarf_abbrev_new(ar), "truncated abbrev rejected without leak");

	RzBinDWARF dw = { 0 };
	RzBinDwarfCompUnit cu = { 0 };
	cu.hdr.encoding.version = 5;
	cu.hdr.encoding.address_size = 8;

	// 2. INT64_MIN / -1 in DW_OP_div must not raise SIGFPE
	// BINARY_OP pops lhs (a) from top of stack, then rhs (b), so push rhs (-1) first.
	static const ut8 div_ovf[] = {
		DW_OP_const1s, 0xff,
		DW_OP_const8s, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
		DW_OP_div
	};
	RzBinEndianReader r = { .data = (ut8 *)div_ovf, .length = sizeof(div_ovf) };
	RzBinDwarfEvaluation *ev = rz_bin_dwarf_evaluation_new(&r, &dw, &cu, NULL);
	mu_assert_notnull(ev, "eval div new");
	RzBinDwarfEvaluationResult res = { 0 };
	mu_assert_false(rz_bin_dwarf_evaluation_evaluate(ev, &res), "INT64_MIN / -1 fails cleanly");
	rz_bin_dwarf_evaluation_free(ev);

	// 3. Backward DW_OP_skip loop must hit default iteration bound instead of hanging
	static const ut8 skip_loop[] = { DW_OP_skip, 0xfd, 0xff }; // skip -3 -> offset 0
	RzBinEndianReader r_skip = { .data = (ut8 *)skip_loop, .length = sizeof(skip_loop) };
	ev = rz_bin_dwarf_evaluation_new(&r_skip, &dw, &cu, NULL);
	mu_assert_notnull(ev, "eval skip new");
	memset(&res, 0, sizeof(res));
	mu_assert_false(rz_bin_dwarf_evaluation_evaluate(ev, &res), "DW_OP_skip self-loop terminates");
	mu_assert_true(ev->iteration > RZ_BIN_DWARF_EVAL_DEFAULT_MAX_ITERATIONS, "DW_OP_skip hit default iteration limit");
	rz_bin_dwarf_evaluation_free(ev);

	// 3b. Division by zero and signed overflow in DW_OP_mod must fail cleanly without SIGFPE
	static const ut8 mod_zero[] = { DW_OP_const1u, 0x00, DW_OP_const1u, 0x01, DW_OP_mod };
	RzBinEndianReader r_mod = { .data = (ut8 *)mod_zero, .length = sizeof(mod_zero) };
	ev = rz_bin_dwarf_evaluation_new(&r_mod, &dw, &cu, NULL);
	mu_assert_notnull(ev, "eval mod new");
	memset(&res, 0, sizeof(res));
	mu_assert_false(rz_bin_dwarf_evaluation_evaluate(ev, &res), "DW_OP_mod by zero fails cleanly");
	rz_bin_dwarf_evaluation_free(ev);

	// 3c. DW_OP_swap / DW_OP_rot stack underflow with heap-allocated DW_OP_implicit_value fails without leak
	static const ut8 swap_underflow[] = { DW_OP_implicit_value, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, DW_OP_swap };
	RzBinEndianReader r_swap = { .data = (ut8 *)swap_underflow, .length = sizeof(swap_underflow) };
	ev = rz_bin_dwarf_evaluation_new(&r_swap, &dw, &cu, NULL);
	mu_assert_notnull(ev, "eval swap new");
	memset(&res, 0, sizeof(res));
	mu_assert_false(rz_bin_dwarf_evaluation_evaluate(ev, &res), "DW_OP_swap underflow fails cleanly");
	rz_bin_dwarf_evaluation_free(ev);

	static const ut8 rot_underflow[] = {
		DW_OP_implicit_value, 0x04, 0x11, 0x22, 0x33, 0x44,
		DW_OP_implicit_value, 0x04, 0x55, 0x66, 0x77, 0x88,
		DW_OP_rot
	};
	RzBinEndianReader r_rot = { .data = (ut8 *)rot_underflow, .length = sizeof(rot_underflow) };
	ev = rz_bin_dwarf_evaluation_new(&r_rot, &dw, &cu, NULL);
	mu_assert_notnull(ev, "eval rot new");
	memset(&res, 0, sizeof(res));
	mu_assert_false(rz_bin_dwarf_evaluation_evaluate(ev, &res), "DW_OP_rot underflow fails cleanly");
	rz_bin_dwarf_evaluation_free(ev);

	// 4. Self-referencing DW_OP_fbreg inside DW_AT_frame_base must not recurse infinitely
	static const ut8 fbreg_self[] = { DW_OP_fbreg, 0x00 };
	RzBinDwarfDie fn_die = { 0 };
	rz_vector_init(&fn_die.attrs, sizeof(RzBinDwarfAttr), NULL, NULL);
	RzBinDwarfAttr fb = { 0 };
	fb.at = DW_AT_frame_base;
	fb.form = DW_FORM_exprloc;
	fb.value.kind = RzBinDwarfAttr_Block;
	fb.value.block.data = (ut8 *)fbreg_self;
	fb.value.block.length = sizeof(fbreg_self);
	rz_vector_push(&fn_die.attrs, &fb);
	RzBinDwarfLocation *loc = rz_bin_dwarf_location_from_block(&fb.value.block, &dw, &cu, &fn_die);
	mu_assert_notnull(loc, "self-referencing fbreg returns waiting location");
	mu_assert_eq(loc->kind, RzBinDwarfLocationKind_EVALUATION_WAITING, "self-referencing fbreg yields EVALUATION_WAITING");
	rz_bin_dwarf_location_free(loc);
	rz_vector_fini(&fn_die.attrs);

	// 5. address_size > 8 must not trigger undefined shift in addrmask_from_size
	cu.hdr.encoding.address_size = 9;
	static const ut8 nop_op[] = { DW_OP_const1s, 0x01 };
	RzBinEndianReader r_addr9 = { .data = (ut8 *)nop_op, .length = sizeof(nop_op) };
	ev = rz_bin_dwarf_evaluation_new(&r_addr9, &dw, &cu, NULL);
	mu_assert_notnull(ev, "eval addr9 new");
	mu_assert_eq(ev->addr_mask, UT64_MAX, "address_size > 8 clamps addr_mask to UT64_MAX");
	memset(&res, 0, sizeof(res));
	mu_assert_true(rz_bin_dwarf_evaluation_evaluate(ev, &res), "eval with address_size > 8 succeeds");
	rz_bin_dwarf_evaluation_free(ev);

	mu_end;
}

bool all_tests() {
	mu_run_test(test_dwarf3_c);
	mu_run_test(test_dwarf4_cpp_multiple_modules);
	mu_run_test(test_dwarf2_big_endian);
	mu_run_test(test_dwarf_malformed_ops_and_abbrevs);
	return tests_passed != tests_run;
}

mu_main(all_tests)
