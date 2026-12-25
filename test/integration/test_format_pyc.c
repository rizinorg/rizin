// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include <rz_asm.h>
#include <rz_core.h>
#include "../unit/minunit.h"

bool test_pyc_disasm_and_marshal_safety(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzBin *bin = core->bin;
	RzAsm *a = core->rasm;

	// 1) Python 3.6 .pyc testing:
	//    - LOAD_CONST 0 (empty tuple () -> no buf[-1] heap underflow)
	//    - LOAD_CONST 1 (nested tuple ((), "ok") -> no type confusion)
	//    - MAKE_FUNCTION 0x0f (all flags -> no UAF/double-free)
	//    - COMPARE_OP 0xff (out-of-range -> no cmp_op OOB read)
	//    - truncated 1-byte buffer (no code[1] OOB read)
	const ut8 pyc36[] = {
		0x33, 0x0d, 0x0d, 0x0a, // Python 3.6.0 magic
		0x00, 0x00, 0x00, 0x00, // mtime
		0x00, 0x00, 0x00, 0x00, // size
		'c', // TYPE_CODE_v1 at 0x0c
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // kwonlyargcount
		0x00, 0x00, 0x00, 0x00, // nlocals
		0x04, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x08, 0x00, 0x00, 0x00, // code (8 bytes)
		0x64, 0x00, // LOAD_CONST 0 (empty tuple)
		0x64, 0x01, // LOAD_CONST 1 (nested tuple)
		0x84, 0x0f, // MAKE_FUNCTION 0x0f (all 4 flags)
		0x6b, 0xff, // COMPARE_OP 0xff (out-of-range)
		')', 0x02, // consts: 2 elements
		')', 0x00, //   [0]: empty tuple ()
		')', 0x02, ')', 0x00, 'z', 0x02, 'o', 'k', //   [1]: ((), "ok")
		')', 0x00, // names
		')', 0x00, // varnames
		')', 0x00, // freevars
		')', 0x00, // cellvars
		'z', 0x07, 't', 'e', 's', 't', '.', 'p', 'y', // filename
		'z', 0x08, '<', 'm', 'o', 'd', 'u', 'l', 'e', '>', // name
		0x01, 0x00, 0x00, 0x00, // firstlineno
		's', 0x00, 0x00, 0x00, 0x00 // lnotab
	};
	RzBuffer *buf36 = rz_buf_new_with_bytes(pyc36, sizeof(pyc36));
	mu_assert_notnull(buf36, "pyc36 buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "test36.pyc";
	RzBinFile *bf36 = rz_bin_open_buf(bin, buf36, &opt);
	mu_assert_notnull(bf36, "open pyc36");
	mu_assert_streq(bf36->o->plugin->name, "pyc", "pyc plugin");

	const RzPVector /*<RzBinAddr *>*/ *entries = rz_bin_object_get_entries(bf36->o);
	mu_assert_notnull(entries, "pyc36 entries");
	mu_assert_eq(rz_pvector_len(entries), 1, "one entry");
	RzBinAddr *entry = rz_pvector_at(entries, 0);
	ut64 pc = entry->vaddr;

	mu_assert_true(rz_asm_use(a, "pyc"), "asm use pyc");
	rz_asm_set_pc_align(a, 1);
	rz_asm_set_cpu(a, bf36->o->info->cpu);
	mu_assert_true(rz_asm_set_bits(a, bf36->o->info->bits), "asm bits");

	const ut8 code_bytes[] = { 0x64, 0x00, 0x64, 0x01, 0x84, 0x0f, 0x6b, 0xff };
	RzAsmOp aop = { 0 };

	rz_asm_set_pc(a, pc);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes, 2), 2, "LOAD_CONST empty tuple");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "()", "empty tuple formatted");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, pc + 2);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes + 2, 2), 2, "LOAD_CONST nested tuple");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "((),ok)", "nested tuple formatted safely");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, pc + 4);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes + 4, 2), 2, "MAKE_FUNCTION 0x0f");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "default, keyword-only, annotation, closure", "MAKE_FUNCTION flags");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, pc + 6);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes + 6, 2), 2, "COMPARE_OP out-of-range");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "255", "out-of-range compare op formatted safely");
	rz_asm_op_fini(&aop);

	// Truncated 1-byte buffer must not read code[1] out of bounds
	rz_asm_set_pc(a, pc);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes, 1), 0, "truncated 1-byte instruction rejected");
	rz_asm_op_fini(&aop);

	rz_bin_file_delete(bin, bf36);
	rz_buf_free(buf36);

	// 2) Python 3.11 crafted marshal: non-tuple localsplusnames (TYPE_INT)
	const ut8 pyc311_bad_type[] = {
		0xa7, 0x0d, 0x0d, 0x0a, // Python 3.11 magic (3495)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c', // TYPE_CODE_v1 at 0x10
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // posonlyargcount
		0x00, 0x00, 0x00, 0x00, // kwonlyargcount
		0x01, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // code
		')', 0x00, // consts
		')', 0x00, // names
		'i', 0x01, 0x00, 0x00, 0x00, // localsplusnames: TYPE_INT (invalid!)
		's', 0x01, 0x00, 0x00, 0x00, 0x20, // localspluskinds
		'z', 0x01, 'f', // filename
		'z', 0x01, 'm', // name
		'z', 0x01, 'm', // qualname
		0x01, 0x00, 0x00, 0x00, // firstlineno
		's', 0x00, 0x00, 0x00, 0x00, // lnotab
		's', 0x00, 0x00, 0x00, 0x00 // exceptiontable
	};
	RzBuffer *buf311a = rz_buf_new_with_bytes(pyc311_bad_type, sizeof(pyc311_bad_type));
	mu_assert_notnull(buf311a, "pyc311 bad type buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_bad_type.pyc";
	RzBinFile *bf311a = rz_bin_open_buf(bin, buf311a, &opt);
	mu_assert_notnull(bf311a, "open pyc311 bad type");
	RzPVector /*<RzBinSection *>*/ *secs_a = rz_bin_object_get_sections(bf311a->o);
	mu_assert_eq(rz_pvector_len(secs_a), 0, "invalid localsplusnames yields no code sections");
	rz_pvector_free(secs_a);
	rz_bin_file_delete(bin, bf311a);
	rz_buf_free(buf311a);

	// 3) Python 3.11 crafted marshal: localspluskinds shorter than localsplusnames (3 names, 1 byte)
	const ut8 pyc311_short_kinds[] = {
		0xa7, 0x0d, 0x0d, 0x0a,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c',
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		')', 0x00,
		')', 0x00,
		')', 0x03, 'z', 0x01, 'a', 'z', 0x01, 'b', 'z', 0x01, 'c', // 3 names
		's', 0x01, 0x00, 0x00, 0x00, 0x20, // only 1 byte of kinds!
		'z', 0x01, 'f',
		'z', 0x01, 'm',
		'z', 0x01, 'm',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf311b = rz_buf_new_with_bytes(pyc311_short_kinds, sizeof(pyc311_short_kinds));
	mu_assert_notnull(buf311b, "pyc311 short kinds buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_short_kinds.pyc";
	RzBinFile *bf311b = rz_bin_open_buf(bin, buf311b, &opt);
	mu_assert_notnull(bf311b, "open pyc311 short kinds");
	RzPVector /*<RzBinSection *>*/ *secs_b = rz_bin_object_get_sections(bf311b->o);
	mu_assert_eq(rz_pvector_len(secs_b), 0, "truncated localspluskinds yields no code sections");
	rz_pvector_free(secs_b);
	rz_bin_file_delete(bin, bf311b);
	rz_buf_free(buf311b);

	rz_core_free(core);
	mu_end;
}

bool test_pyc_extended_disasm_and_marshal(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzBin *bin = core->bin;
	RzAsm *a = core->rasm;
	RzBinOptions opt = { 0 };

	// 1) Python 3.6 .pyc covering:
	//    - consts[0]: TYPE_STRING with FLAG_REF (0x80 | 's') -> stored in refs[0]
	//    - consts[1]: TYPE_REF (index 0) -> copy_object(TYPE_STRING) + pyc_obj_to_string(TYPE_REF)
	//    - consts[2]: TYPE_INTERNED ('t') -> free_object(TYPE_INTERNED) + pyc_obj_to_string(TYPE_INTERNED)
	//    - consts[3]: TYPE_STRINGREF ('R', index 0) -> free_object(TYPE_STRINGREF)
	//    - consts[4]: nested TYPE_CODE_v1 ('c') with valid name/filename
	//    - consts[5]: nested TYPE_CODE_v1 ('c') with non-string name/filename (TYPE_ELLIPSIS '.')
	//    - consts[6]: 34-level deeply nested tuple -> hits PYC_MAX_FORMAT_DEPTH ("(...)")
	//    - consts[7]: tuple containing TYPE_ELLIPSIS (non-string data -> skipped cleanly)
	//    - names: ("nm", TYPE_ELLIPSIS)
	//    - varnames: ("lv", TYPE_ELLIPSIS)
	//    - freevars: (TYPE_ELLIPSIS, "fv"), cellvars: ("cv",)
	const ut8 pyc36_ext[] = {
		0x33, 0x0d, 0x0d, 0x0a, // Python 3.6.0 magic
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		'c', // root TYPE_CODE_v1
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // kwonlyargcount
		0x02, 0x00, 0x00, 0x00, // nlocals
		0x04, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x20, 0x00, 0x00, 0x00, // code (32 bytes = 16 insns)
		0x64, 0x00, // LOAD_CONST 0 (TYPE_STRING)
		0x64, 0x01, // LOAD_CONST 1 (TYPE_REF -> TYPE_STRING)
		0x64, 0x02, // LOAD_CONST 2 (TYPE_INTERNED)
		0x64, 0x03, // LOAD_CONST 3 (TYPE_STRINGREF)
		0x64, 0x04, // LOAD_CONST 4 (CODE valid)
		0x64, 0x05, // LOAD_CONST 5 (CODE non-string name/file)
		0x64, 0x06, // LOAD_CONST 6 (deep tuple > 32)
		0x64, 0x07, // LOAD_CONST 7 (tuple with TYPE_ELLIPSIS)
		0x65, 0x00, // LOAD_NAME 0 ("nm")
		0x65, 0x01, // LOAD_NAME 1 (TYPE_ELLIPSIS -> non-string)
		0x7c, 0x00, // LOAD_FAST 0 ("lv")
		0x7c, 0x01, // LOAD_FAST 1 (TYPE_ELLIPSIS -> non-string)
		0x88, 0x00, // LOAD_DEREF 0 (cellvar "cv")
		0x88, 0x01, // LOAD_DEREF 1 (freevar[0] = TYPE_ELLIPSIS)
		0x88, 0x02, // LOAD_DEREF 2 (freevar[1] = "fv")
		0x6b, 0x00, // COMPARE_OP 0 ("<")
		')', 0x08, // consts: 8 elements
		// [0]: FLAG_REF | 's' "s0"
		(ut8)('s' | 0x80), 0x02, 0x00, 0x00, 0x00, 's', '0',
		// [1]: 'r' ref index 0
		'r', 0x00, 0x00, 0x00, 0x00,
		// [2]: 't' TYPE_INTERNED "in"
		't', 0x02, 0x00, 0x00, 0x00, 'i', 'n',
		// [3]: 'R' TYPE_STRINGREF index 0
		'R', 0x00, 0x00, 0x00, 0x00,
		// [4]: nested TYPE_CODE_v1 valid name/filename
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00,
		'z', 0x03, 'f', '.', 'p',
		'z', 0x02, 'f', 'n',
		0x01, 0x00, 0x00, 0x00, 's', 0x00, 0x00, 0x00, 0x00,
		// [5]: nested TYPE_CODE_v1 with TYPE_ELLIPSIS ('.') filename and name
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00,
		'.', '.',
		0x01, 0x00, 0x00, 0x00, 's', 0x00, 0x00, 0x00, 0x00,
		// [6]: 34-level nested small tuple
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 0,
		// [7]: tuple containing TYPE_ELLIPSIS
		')', 0x01, '.',
		// names: ("nm", TYPE_ELLIPSIS)
		')', 0x02, 'z', 0x02, 'n', 'm', '.',
		// varnames: ("lv", TYPE_ELLIPSIS)
		')', 0x02, 'z', 0x02, 'l', 'v', '.',
		// freevars: (TYPE_ELLIPSIS, "fv")
		')', 0x02, '.', 'z', 0x02, 'f', 'v',
		// cellvars: ("cv",)
		')', 0x01, 'z', 0x02, 'c', 'v',
		// filename, name, firstlineno, lnotab
		'z', 0x04, 'a', '.', 'p', 'y',
		'z', 0x03, 'm', 'o', 'd',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf_ext = rz_buf_new_with_bytes(pyc36_ext, sizeof(pyc36_ext));
	mu_assert_notnull(buf_ext, "pyc36_ext buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc36_ext.pyc";
	RzBinFile *bf_ext = rz_bin_open_buf(bin, buf_ext, &opt);
	mu_assert_notnull(bf_ext, "open pyc36_ext");
	const RzPVector /*<RzBinAddr *>*/ *entries = rz_bin_object_get_entries(bf_ext->o);
	mu_assert_notnull(entries, "pyc36_ext entries");
	RzBinAddr *entry = rz_pvector_at(entries, 0);
	ut64 pc = entry->vaddr;

	mu_assert_true(rz_asm_use(a, "pyc"), "asm use pyc");
	rz_asm_set_pc_align(a, 1);
	rz_asm_set_cpu(a, bf_ext->o->info->cpu);
	mu_assert_true(rz_asm_set_bits(a, bf_ext->o->info->bits), "asm bits");

	const ut8 code_ext[] = {
		0x64, 0x00, 0x64, 0x01, 0x64, 0x02, 0x64, 0x03,
		0x64, 0x04, 0x64, 0x05, 0x64, 0x06, 0x64, 0x07,
		0x65, 0x00, 0x65, 0x01, 0x7c, 0x00, 0x7c, 0x01,
		0x88, 0x00, 0x88, 0x01, 0x88, 0x02, 0x6b, 0x00
	};
	RzAsmOp aop = { 0 };
	// Zero-length buffer must return 0 safely
	rz_asm_set_pc(a, pc);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_ext, 0), 0, "0-byte buffer rejected");
	rz_asm_op_fini(&aop);

	for (size_t off = 0; off < sizeof(code_ext); off += 2) {
		rz_asm_set_pc(a, pc + off);
		mu_assert_eq(rz_asm_disassemble(a, &aop, code_ext + off, 2), 2, "pyc36_ext insn disasm");
		if (off == 8) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "CodeObject(fn) from f.p", "code obj formatted");
		} else if (off == 12) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "(...)", "deep tuple capped");
		} else if (off == 24) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "cv", "LOAD_DEREF cellvar formatted");
		} else if (off == 28) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "fv", "LOAD_DEREF freevar indexed past cellvars");
		} else if (off == 30) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "<", "valid compare op formatted");
		}
		rz_asm_op_fini(&aop);
	}
	rz_bin_file_delete(bin, bf_ext);
	rz_buf_free(buf_ext);

	// 2) Python 2.7 .pyc (ops->bits == 16): test 2-byte truncated buffer (< 3) and non-tuple consts/names/varnames
	const ut8 pyc27_bad_lists[] = {
		0x03, 0xf3, 0x0d, 0x0a, // Python 2.7 magic
		0x00, 0x00, 0x00, 0x00, // mtime
		'c',
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // nlocals
		0x02, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x09, 0x00, 0x00, 0x00, // code (9 bytes = 3 x 3-byte ops)
		0x64, 0x00, 0x00, // LOAD_CONST 0
		0x65, 0x00, 0x00, // LOAD_NAME 0
		0x7c, 0x00, 0x00, // LOAD_FAST 0
		'i', 0x01, 0x00, 0x00, 0x00, // consts: TYPE_INT (not tuple!)
		'i', 0x02, 0x00, 0x00, 0x00, // names: TYPE_INT (not tuple!)
		'i', 0x03, 0x00, 0x00, 0x00, // varnames: TYPE_INT (not tuple!)
		'(', 0x00, 0x00, 0x00, 0x00, // freevars
		'(', 0x00, 0x00, 0x00, 0x00, // cellvars
		's', 0x03, 0x00, 0x00, 0x00, 'a', '.', 'p', // filename
		's', 0x01, 0x00, 0x00, 0x00, 'm', // name
		0x01, 0x00, 0x00, 0x00, // firstlineno
		's', 0x00, 0x00, 0x00, 0x00 // lnotab
	};
	RzBuffer *buf27 = rz_buf_new_with_bytes(pyc27_bad_lists, sizeof(pyc27_bad_lists));
	mu_assert_notnull(buf27, "pyc27 buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc27_bad_lists.pyc";
	RzBinFile *bf27 = rz_bin_open_buf(bin, buf27, &opt);
	mu_assert_notnull(bf27, "open pyc27");
	const RzPVector /*<RzBinAddr *>*/ *entries27 = rz_bin_object_get_entries(bf27->o);
	mu_assert_notnull(entries27, "pyc27 entries");
	ut64 pc27 = ((RzBinAddr *)rz_pvector_at(entries27, 0))->vaddr;

	rz_asm_set_cpu(a, bf27->o->info->cpu);
	mu_assert_true(rz_asm_set_bits(a, bf27->o->info->bits), "asm bits 2.7");

	const ut8 code27[] = { 0x64, 0x00, 0x00, 0x65, 0x00, 0x00, 0x7c, 0x00, 0x00 };
	// 2-byte truncated buffer for 16-bit oparg must return 0
	rz_asm_set_pc(a, pc27);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code27, 2), 0, "pyc27 2-byte truncated rejected");
	rz_asm_op_fini(&aop);

	for (size_t off = 0; off < sizeof(code27); off += 3) {
		rz_asm_set_pc(a, pc27 + off);
		mu_assert_eq(rz_asm_disassemble(a, &aop, code27 + off, 3), 3, "pyc27 non-tuple lists handled");
		rz_asm_op_fini(&aop);
	}
	rz_bin_file_delete(bin, bf27);
	rz_buf_free(buf27);

	// 3) Python 3.11 valid localsplusnames/kinds referenced via FLAG_REF/TYPE_REF with embedded 0x00
	//    (exercises binary-safe copy_object(TYPE_STRING) preserving size and bytes past NUL)
	const ut8 pyc311_valid[] = {
		0xa7, 0x0d, 0x0d, 0x0a,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		// consts: 1 element = FLAG_REF | TYPE_STRING containing embedded 0x00 + local/cell/free kinds
		')', 0x01, (ut8)('s' | 0x80), 0x04, 0x00, 0x00, 0x00, 0x00, 0x20, 0x40, 0x80,
		')', 0x00, // names
		// localsplusnames: 4 entries matching the 4-byte kinds string (0x00, LOCAL, CELL, FREE)
		')', 0x04, 'z', 0x01, 'z', 'z', 0x01, 'a', 'z', 0x01, 'b', 'z', 0x01, 'c',
		// localspluskinds: TYPE_REF -> refs[0] (must preserve size=4 and bytes after 0x00)
		'r', 0x00, 0x00, 0x00, 0x00,
		'z', 0x01, 'f', 'z', 0x01, 'm', 'z', 0x01, 'm',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf311v = rz_buf_new_with_bytes(pyc311_valid, sizeof(pyc311_valid));
	mu_assert_notnull(buf311v, "pyc311_valid buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_valid.pyc";
	RzBinFile *bf311v = rz_bin_open_buf(bin, buf311v, &opt);
	mu_assert_notnull(bf311v, "open pyc311_valid");
	mu_assert_notnull(bf311v->o, "pyc311_valid bin object");
	RzPVector *secs311 = rz_bin_object_get_sections(bf311v->o);
	mu_assert_notnull(secs311, "pyc311_valid sections");
	mu_assert_true(rz_pvector_len(secs311) > 0, "pyc311_valid binary-safe TYPE_REF kinds parsed sections");
	rz_pvector_free(secs311);
	rz_bin_file_delete(bin, bf311v);
	rz_buf_free(buf311v);

	const ut8 pyc311_bad_kinds[] = {
		0xa7, 0x0d, 0x0d, 0x0a,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		')', 0x00, ')', 0x00,
		')', 0x01, 'z', 0x01, 'a',
		'i', 0x01, 0x00, 0x00, 0x00, // localspluskinds: TYPE_INT (invalid!)
		'z', 0x01, 'f', 'z', 0x01, 'm', 'z', 0x01, 'm',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf311k = rz_buf_new_with_bytes(pyc311_bad_kinds, sizeof(pyc311_bad_kinds));
	mu_assert_notnull(buf311k, "pyc311_bad_kinds buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_bad_kinds.pyc";
	RzBinFile *bf311k = rz_bin_open_buf(bin, buf311k, &opt);
	if (bf311k) {
		rz_bin_file_delete(bin, bf311k);
	}
	rz_buf_free(buf311k);

	// 4) Oversized string/unicode/interned/ascii (n = 0x7fffffff == ST32_MAX) inside TYPE_CODE_v1
	const ut8 huge_tags[] = { 's', 'u', 't', 'a', 'A' };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(huge_tags); i++) {
		ut8 pyc36_huge_str[] = {
			0x33, 0x0d, 0x0d, 0x0a, // Python 3.6.0 magic
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			'c', // TYPE_CODE_v1 at offset 0x0c so get_entrypoint() matches
			0x00, 0x00, 0x00, 0x00, // argcount
			0x00, 0x00, 0x00, 0x00, // kwonlyargcount
			0x00, 0x00, 0x00, 0x00, // nlocals
			0x00, 0x00, 0x00, 0x00, // stacksize
			0x00, 0x00, 0x00, 0x00, // flags
			0x00, 0xff, 0xff, 0xff, 0x7f
		};
		pyc36_huge_str[sizeof(pyc36_huge_str) - 5] = huge_tags[i];
		RzBuffer *buf_hs = rz_buf_new_with_bytes(pyc36_huge_str, sizeof(pyc36_huge_str));
		mu_assert_notnull(buf_hs, "pyc36_huge_str buf");
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "pyc36_huge_str.pyc";
		RzBinFile *bf_hs = rz_bin_open_buf(bin, buf_hs, &opt);
		if (bf_hs) {
			RzPVector *secs_hs = rz_bin_object_get_sections(bf_hs->o);
			mu_assert_true(!secs_hs || rz_pvector_empty(secs_hs), "oversized marshal string yields 0 sections");
			rz_pvector_free(secs_hs);
			rz_bin_file_delete(bin, bf_hs);
		}
		rz_buf_free(buf_hs);
	}

	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_pyc_disasm_and_marshal_safety);
	mu_run_test(test_pyc_extended_disasm_and_marshal);
	return tests_passed != tests_run;
}

mu_main(all_tests)
