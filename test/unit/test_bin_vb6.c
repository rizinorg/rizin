// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_bin.h>
#include <rz_io.h>
#include <rz_util.h>
#include "minunit.h"

/*
 * Minimal in-memory PE32 + VB6 P-code image layout (0x1000 bytes):
 *   0x000..0x1ff : DOS + NT + 2 Section headers (.text RVA 0x1000, .data RVA 0x3000)
 *   0x200..0x5ff : .text (VA 0x401000..0x4013ff)
 *   0x600..0xfff : .data (VA 0x403000..0x4039ff)
 */
#define IMG_SIZE  0x1000
#define IMG_BASE  0x00400000u
#define TEXT_OFF  0x200u
#define TEXT_SIZE 0x400u
#define TEXT_RVA  0x1000u
#define TEXT_VA   (IMG_BASE + TEXT_RVA)
#define DATA_OFF  0x600u
#define DATA_SIZE 0xa00u
#define DATA_RVA  0x3000u
#define DATA_VA   (IMG_BASE + DATA_RVA)

#define TEXT_PTR(rel) (TEXT_VA + (rel))
#define DATA_PTR(rel) (DATA_VA + (rel))

static void w16(ut8 *b, ut32 off, ut16 v) {
	rz_write_le16(b + off, v);
}

static void w32(ut8 *b, ut32 off, ut32 v) {
	rz_write_le32(b + off, v);
}

static void wstr(ut8 *b, ut32 off, const char *s) {
	memcpy(b + off, s, strlen(s) + 1);
}

/**
 * Build a minimal valid PE32 image importing MSVBVM60.DLL (`ThunRTMain`, `rtcMsgBox`).
 * Returns heap-allocated IMG_SIZE buffer and sets \p iat_rtc_msgbox to the VA of rtcMsgBox's IAT slot.
 */
static ut8 *make_base_pe32(ut32 vb_header_va, ut32 *iat_rtc_msgbox) {
	ut8 *img = calloc(1, IMG_SIZE);
	if (!img) {
		return NULL;
	}
	// DOS header
	img[0] = 'M';
	img[1] = 'Z';
	w32(img, 0x3c, 0x80);
	// NT headers at 0x80
	memcpy(img + 0x80, "PE\0\0", 4);
	w16(img, 0x84, 0x014c); // Machine = i386
	w16(img, 0x86, 2); // NumberOfSections
	w16(img, 0x94, 0xe0); // SizeOfOptionalHeader
	w16(img, 0x96, 0x0102); // Executable | 32-bit
	// Optional header at 0x98
	w16(img, 0x98, 0x010b); // PE32
	w32(img, 0x98 + 0x10, TEXT_RVA); // AddressOfEntryPoint = 0x401000
	w32(img, 0x98 + 0x1c, IMG_BASE); // ImageBase
	w32(img, 0x98 + 0x20, 0x1000); // SectionAlignment
	w32(img, 0x98 + 0x24, 0x200); // FileAlignment
	w32(img, 0x98 + 0x38, 0x4000); // SizeOfImage
	w32(img, 0x98 + 0x3c, 0x200); // SizeOfHeaders
	w16(img, 0x98 + 0x44, 2); // Subsystem = GUI
	w32(img, 0x98 + 0x5c, 16); // NumberOfRvaAndSizes
	// Import directory at DATA_RVA + 0x800
	ut32 imp_rel = 0x800;
	w32(img, 0x98 + 0x60 + 8, DATA_RVA + imp_rel); // Import Directory RVA
	w32(img, 0x98 + 0x60 + 12, 40); // Size
	// Section 0: .text
	ut32 s0 = 0x178;
	memcpy(img + s0, ".text", 5);
	w32(img, s0 + 8, 0x1000); // VirtualSize
	w32(img, s0 + 12, TEXT_RVA);
	w32(img, s0 + 16, TEXT_SIZE);
	w32(img, s0 + 20, TEXT_OFF);
	w32(img, s0 + 36, 0x60000020);
	// Section 1: .data
	ut32 s1 = s0 + 40;
	memcpy(img + s1, ".data", 5);
	w32(img, s1 + 8, 0x1000);
	w32(img, s1 + 12, DATA_RVA);
	w32(img, s1 + 16, DATA_SIZE);
	w32(img, s1 + 20, DATA_OFF);
	w32(img, s1 + 36, 0xc0000040);

	// Entry stub at .text+0: push vb_header_va; call rel32
	img[TEXT_OFF + 0] = 0x68;
	w32(img, TEXT_OFF + 1, vb_header_va);
	img[TEXT_OFF + 5] = 0xe8;
	w32(img, TEXT_OFF + 6, 0);

	// Import descriptor at DATA_OFF + 0x800
	ut32 iat_rel = 0x840;
	ut32 dll_rel = 0x860;
	ut32 fn0_rel = 0x880;
	ut32 fn1_rel = 0x8a0;
	w32(img, DATA_OFF + imp_rel + 0, DATA_RVA + iat_rel); // OriginalFirstThunk
	w32(img, DATA_OFF + imp_rel + 12, DATA_RVA + dll_rel); // Name
	w32(img, DATA_OFF + imp_rel + 16, DATA_RVA + iat_rel); // FirstThunk
	w32(img, DATA_OFF + iat_rel + 0, DATA_RVA + fn0_rel);
	w32(img, DATA_OFF + iat_rel + 4, DATA_RVA + fn1_rel);
	w32(img, DATA_OFF + iat_rel + 8, 0);
	wstr(img, DATA_OFF + dll_rel, "MSVBVM60.DLL");
	w16(img, DATA_OFF + fn0_rel, 0);
	wstr(img, DATA_OFF + fn0_rel + 2, "ThunRTMain");
	w16(img, DATA_OFF + fn1_rel, 0);
	wstr(img, DATA_OFF + fn1_rel + 2, "rtcMsgBox");
	if (iat_rtc_msgbox) {
		*iat_rtc_msgbox = DATA_PTR(iat_rel + 4);
	}
	return img;
}

static void write_pcode_proc(ut8 *img, ut32 text_rel, const ut8 *code, ut16 code_len, ut32 obj_info_va) {
	memcpy(img + TEXT_OFF + text_rel, code, code_len);
	ut32 dsc_off = TEXT_OFF + text_rel + code_len;
	w32(img, dsc_off + 0, obj_info_va);
	w16(img, dsc_off + 8, code_len);
	w16(img, dsc_off + 10, code_len);
}

static void write_cached_dllfunc_thunk(ut8 *img, ut32 text_rel, ut32 desc_va) {
	ut32 o = TEXT_OFF + text_rel;
	img[o + 0] = 0xa1;
	w32(img, o + 1, DATA_PTR(0x7f0));
	const ut8 mid[6] = { 0x0b, 0xc0, 0x74, 0x02, 0xff, 0xe0 };
	memcpy(img + o + 5, mid, sizeof(mid));
	img[o + 11] = 0x68;
	w32(img, o + 12, desc_va);
	img[o + 16] = 0xb8;
	w32(img, o + 17, TEXT_PTR(0x10));
	const ut8 tail[4] = { 0xff, 0xd0, 0xff, 0xe0 };
	memcpy(img + o + 21, tail, sizeof(tail));
}

static void write_uncached_dllfunc_thunk(ut8 *img, ut32 text_rel, ut32 desc_va) {
	ut32 o = TEXT_OFF + text_rel;
	img[o + 0] = 0x68;
	w32(img, o + 1, desc_va);
	img[o + 5] = 0xb8;
	w32(img, o + 6, TEXT_PTR(0x10));
	img[o + 10] = 0xff;
	img[o + 11] = 0xd0;
}

static void write_pcode_event_thunk(ut8 *img, ut32 text_rel, ut32 adj, ut32 proc_dsc_va) {
	ut32 o = TEXT_OFF + text_rel;
	img[o + 0] = 0xb8;
	w32(img, o + 1, adj);
	img[o + 5] = 0x66;
	img[o + 6] = 0x3d;
	img[o + 7] = 0x33;
	img[o + 8] = 0xc0;
	img[o + 9] = 0xba;
	w32(img, o + 10, proc_dsc_va);
	img[o + 14] = 0x68;
	w32(img, o + 15, TEXT_PTR(0x10));
	img[o + 19] = 0xc3;
}

static bool has_import(const RzPVector *imports, const char *lib, const char *name, ut32 *count_out) {
	ut32 count = 0;
	void **it;
	rz_pvector_foreach (imports, it) {
		const RzBinImport *imp = *it;
		if (imp->libname && imp->name && RZ_STR_EQ(imp->libname, lib) && RZ_STR_EQ(imp->name, name)) {
			count++;
		}
	}
	if (count_out) {
		*count_out = count;
	}
	return count > 0;
}

static const RzBinSymbol *find_symbol(const RzPVector *symbols, const char *name, bool imported) {
	void **it;
	rz_pvector_foreach (symbols, it) {
		const RzBinSymbol *sym = *it;
		if (sym->is_imported == imported && sym->name && RZ_STR_EQ(sym->name, name)) {
			return sym;
		}
	}
	return NULL;
}

static bool test_vb6_pcode_external_apis(void) {
	ut32 iat_rtc_msgbox = 0;
	ut8 *img = make_base_pe32(DATA_PTR(0x000), &iat_rtc_msgbox);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x20)); // sub_main thunk
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // project_info

	// ProjectInfo at DATA+0x080 (extends past +0x23c for ExternalTable)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300)); // object_table
	w32(img, DATA_OFF + 0x080 + 0x20, 0); // native_code = 0 (P-code)
	w32(img, DATA_OFF + 0x080 + 0x234, DATA_PTR(0x500)); // external_table
	w32(img, DATA_OFF + 0x080 + 0x238, 4); // external_count

	// ObjectTable at DATA+0x300
	w16(img, DATA_OFF + 0x300 + 0x2a, 1); // total_objects
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360)); // object_array
	w32(img, DATA_OFF + 0x300 + 0x40, DATA_PTR(0x480)); // project_name

	// PublicObjectDescriptor at DATA+0x360
	w32(img, DATA_OFF + 0x360 + 0x00, DATA_PTR(0x3a0)); // object_info
	w32(img, DATA_OFF + 0x360 + 0x18, DATA_PTR(0x490)); // name = "ModApi"
	w32(img, DATA_OFF + 0x360 + 0x1c, 1); // method_count
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18001); // standard module

	// ObjectInfo at DATA+0x3a0
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300)); // object_table
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360)); // public_object
	w16(img, DATA_OFF + 0x3a0 + 0x20, 1); // method_count
	w32(img, DATA_OFF + 0x3a0 + 0x24, DATA_PTR(0x400)); // methods
	w16(img, DATA_OFF + 0x3a0 + 0x28, 5); // constants
	w32(img, DATA_OFF + 0x3a0 + 0x34, DATA_PTR(0x420)); // constant_pool

	// Names
	wstr(img, DATA_OFF + 0x480, "ApiTest");
	wstr(img, DATA_OFF + 0x490, "ModApi");
	wstr(img, DATA_OFF + 0x580, "kernel32.dll");
	wstr(img, DATA_OFF + 0x590, "VirtualAlloc");
	wstr(img, DATA_OFF + 0x5a0, "ws2_32.dll");
	wstr(img, DATA_OFF + 0x5b0, "urlmon.dll");
	wstr(img, DATA_OFF + 0x5c0, "URLDownloadToFileA");
	wstr(img, DATA_OFF + 0x5e0, "user32");
	wstr(img, DATA_OFF + 0x5f0, "CallWindowProcW");

	// ExternalTable at DATA+0x500 (4 entries: 3 declares + 1 non-declare type 6)
	// [0] type=7 -> CallApiStub at DATA+0x530 (kernel32.dll!VirtualAlloc)
	w32(img, DATA_OFF + 0x500 + 0, 7);
	w32(img, DATA_OFF + 0x500 + 4, DATA_PTR(0x530));
	// [1] type=7 -> CallApiStub at DATA+0x540 (ws2_32.dll ordinal 115)
	w32(img, DATA_OFF + 0x500 + 8, 7);
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x540));
	// [2] type=7 -> CallApiStub at DATA+0x550 (urlmon.dll!URLDownloadToFileA, declare-only)
	w32(img, DATA_OFF + 0x500 + 16, 7);
	w32(img, DATA_OFF + 0x500 + 20, DATA_PTR(0x550));
	// [3] type=6 -> global object (ignored)
	w32(img, DATA_OFF + 0x500 + 24, 6);
	w32(img, DATA_OFF + 0x500 + 28, DATA_PTR(0x550));

	// CallApiStub descriptors
	w32(img, DATA_OFF + 0x530 + 0, DATA_PTR(0x580));
	w32(img, DATA_OFF + 0x530 + 4, DATA_PTR(0x590));
	w16(img, DATA_OFF + 0x530 + 8, 0);
	w16(img, DATA_OFF + 0x530 + 10, 4);

	w32(img, DATA_OFF + 0x540 + 0, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x540 + 4, 0);
	w16(img, DATA_OFF + 0x540 + 8, 115);
	w16(img, DATA_OFF + 0x540 + 10, 2); // BY_ORDINAL

	w32(img, DATA_OFF + 0x550 + 0, DATA_PTR(0x5b0));
	w32(img, DATA_OFF + 0x550 + 4, DATA_PTR(0x5c0));
	w16(img, DATA_OFF + 0x550 + 8, 0);
	w16(img, DATA_OFF + 0x550 + 10, 4);

	// Pool-only CallApiStub at DATA+0x560 (not in ExternalTable)
	w32(img, DATA_OFF + 0x560 + 0, DATA_PTR(0x5e0));
	w32(img, DATA_OFF + 0x560 + 4, DATA_PTR(0x5f0));
	w16(img, DATA_OFF + 0x560 + 8, 0);
	w16(img, DATA_OFF + 0x560 + 10, 4);

	// Thunks in .text
	ut32 thunk_valloc = TEXT_PTR(0x100);
	ut32 thunk_ws2 = TEXT_PTR(0x120);
	ut32 thunk_valloc_dup = TEXT_PTR(0x140);
	ut32 thunk_iat_msgbox = TEXT_PTR(0x160);
	ut32 thunk_pool_only = TEXT_PTR(0x170);
	write_cached_dllfunc_thunk(img, 0x100, DATA_PTR(0x530));
	write_uncached_dllfunc_thunk(img, 0x120, DATA_PTR(0x540));
	write_cached_dllfunc_thunk(img, 0x140, DATA_PTR(0x530)); // duplicate desc_va
	img[TEXT_OFF + 0x160] = 0xff;
	img[TEXT_OFF + 0x161] = 0x25;
	w32(img, TEXT_OFF + 0x162, iat_rtc_msgbox);
	write_cached_dllfunc_thunk(img, 0x170, DATA_PTR(0x560));

	// Constant pool at DATA+0x420
	w32(img, DATA_OFF + 0x420 + 0, thunk_valloc);
	w32(img, DATA_OFF + 0x420 + 4, thunk_ws2);
	w32(img, DATA_OFF + 0x420 + 8, thunk_valloc_dup);
	w32(img, DATA_OFF + 0x420 + 12, thunk_iat_msgbox);
	w32(img, DATA_OFF + 0x420 + 16, thunk_pool_only);

	// Sub Main P-code at .text+0x40: 4x ImpAdCallFPR4 (0x0a <u16 pool> <u16 args>) + ExitProc (0x14)
	const ut8 pcode[] = {
		0x0a,
		0x00,
		0x00,
		0x10,
		0x00, // pool[0] -> VirtualAlloc
		0x0a,
		0x01,
		0x00,
		0x08,
		0x00, // pool[1] -> ws2_32!Ordinal_115
		0x0a,
		0x03,
		0x00,
		0x04,
		0x00, // pool[3] -> MSVBVM60.DLL!rtcMsgBox
		0x0a,
		0x04,
		0x00,
		0x14,
		0x00, // pool[4] -> user32!CallWindowProcW
		0x14, // ExitProc
	};
	write_pcode_proc(img, 0x40, pcode, sizeof(pcode), DATA_PTR(0x3a0));
	ut32 main_dsc_va = TEXT_PTR(0x40 + sizeof(pcode));
	w32(img, DATA_OFF + 0x400, main_dsc_va);

	// Sub Main ProcCallEngine thunk at .text+0x20
	img[TEXT_OFF + 0x20] = 0xba;
	w32(img, TEXT_OFF + 0x21, main_dsc_va);
	img[TEXT_OFF + 0x25] = 0xb9;
	w32(img, TEXT_OFF + 0x26, TEXT_PTR(0x10));
	img[TEXT_OFF + 0x2a] = 0xff;
	img[TEXT_OFF + 0x2b] = 0xe1;

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_api_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin");

	// Imports include all 4 unique Declare APIs (no duplicate for thunk_valloc_dup)
	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_notnull(imports, "imports");
	ut32 valloc_count = 0;
	mu_assert_true(has_import(imports, "kernel32.dll", "VirtualAlloc", &valloc_count), "VirtualAlloc import");
	mu_assert_eq(valloc_count, 1, "no duplicate import for second thunk");
	mu_assert_true(has_import(imports, "ws2_32.dll", "Ordinal_115", NULL), "ordinal declare import");
	mu_assert_true(has_import(imports, "urlmon.dll", "URLDownloadToFileA", NULL), "declare-only import");
	mu_assert_true(has_import(imports, "user32", "CallWindowProcW", NULL), "pool-only declare import");

	// Symbols include thunked external APIs and IAT jump stub, but not declare-only entry
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	const RzBinSymbol *s_valloc = find_symbol(symbols, "VirtualAlloc", true);
	mu_assert_notnull(s_valloc, "VirtualAlloc imported symbol");
	mu_assert_eq(s_valloc->vaddr, thunk_valloc, "VirtualAlloc thunk VA");
	mu_assert_eq(s_valloc->size, 25, "cached thunk size");
	const RzBinSymbol *s_ws2 = find_symbol(symbols, "Ordinal_115", true);
	mu_assert_notnull(s_ws2, "ws2_32 ordinal symbol");
	mu_assert_eq(s_ws2->vaddr, thunk_ws2, "uncached thunk VA");
	mu_assert_eq(s_ws2->ordinal, 115, "ordinal preserved");
	const RzBinSymbol *s_msgbox = find_symbol(symbols, "rtcMsgBox", true);
	mu_assert_notnull(s_msgbox, "msvbvm60 IAT jmp symbol");
	mu_assert_eq(s_msgbox->vaddr, thunk_iat_msgbox, "IAT jmp stub VA");
	mu_assert_null(find_symbol(symbols, "URLDownloadToFileA", true), "declare-only has no symbol");

	// Analysis resolves ImpAdCallFPR4 to CALL with exact jump targets
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(analysis && rz_analysis_use(analysis, "vb6"), "vb6 analysis");
	rz_bin_bind(bin, rz_analysis_get_bin_bind(analysis));
	const ut32 expected_jumps[4] = { thunk_valloc, thunk_ws2, thunk_iat_msgbox, thunk_pool_only };
	for (size_t i = 0; i < 4; i++) {
		RzAnalysisOp op;
		ut64 pc = TEXT_PTR(0x40 + (ut32)(i * 5));
		int sz = rz_analysis_op(analysis, &op, pc, pcode + i * 5, sizeof(pcode) - (int)(i * 5), RZ_ANALYSIS_OP_MASK_DISASM);
		mu_assert_eq(sz, 5, "ImpAdCallFPR4 size");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_CALL, "resolved external call");
		mu_assert_eq(op.jump, expected_jumps[i], "external thunk target");
		rz_analysis_op_fini(&op);
	}

	// Structured header reports Declares count
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "bin_structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml");
	mu_assert_notnull(strstr(yaml, "Declares: 4"), "Declares field");
	free(yaml);
	rz_structured_data_free(sd);

	rz_analysis_free(analysis);
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb6_pcode_controls_and_events(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000 (sub_main = 0 -> form startup)
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x02c, 0); // no Sub Main
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // project_info

	// ProjectInfo at DATA+0x080
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x100)); // object_table
	w32(img, DATA_OFF + 0x080 + 0x20, 0); // P-code

	// ObjectTable at DATA+0x100
	w16(img, DATA_OFF + 0x100 + 0x2a, 1); // total_objects
	w32(img, DATA_OFF + 0x100 + 0x30, DATA_PTR(0x160)); // object_array
	w32(img, DATA_OFF + 0x100 + 0x40, DATA_PTR(0x280)); // project_name

	// PublicObjectDescriptor at DATA+0x160 (Form with COM interface + OptionalObjectInfo)
	ut32 obj_info_va = DATA_PTR(0x1a0);
	w32(img, DATA_OFF + 0x160 + 0x00, obj_info_va);
	w32(img, DATA_OFF + 0x160 + 0x18, DATA_PTR(0x290)); // "Form1"
	w32(img, DATA_OFF + 0x160 + 0x1c, 4); // method_count
	w32(img, DATA_OFF + 0x160 + 0x28, 0x18083); // interface + optional

	// ObjectInfo at DATA+0x1a0 (size 0x38)
	w32(img, DATA_OFF + 0x1a0 + 0x04, DATA_PTR(0x100)); // object_table
	w32(img, DATA_OFF + 0x1a0 + 0x18, DATA_PTR(0x160)); // public_object
	w16(img, DATA_OFF + 0x1a0 + 0x20, 4); // method_count
	w32(img, DATA_OFF + 0x1a0 + 0x24, DATA_PTR(0x260)); // methods

	// OptionalObjectInfo at DATA+0x1d8 (0x1a0 + 0x38)
	ut32 opt_off = DATA_OFF + 0x1d8;
	w32(img, opt_off + 0x20, 4); // 4 controls (Form, Timer1, Custom1, bad-backptr)
	w32(img, opt_off + 0x24, DATA_PTR(0x300)); // ControlInfo[4]

	// Names
	wstr(img, DATA_OFF + 0x280, "FormApp");
	wstr(img, DATA_OFF + 0x290, "Form1");
	wstr(img, DATA_OFF + 0x2a0, "Form");
	wstr(img, DATA_OFF + 0x2b0, "Timer1");
	wstr(img, DATA_OFF + 0x2c0, "Custom1");
	wstr(img, DATA_OFF + 0x2d0, "Broken1");

	// GUIDs at DATA+0x400
	const ut8 guid_form[16] = { 0x3a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	const ut8 guid_timer[16] = { 0x2a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	const ut8 guid_custom[16] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 };
	memcpy(img + DATA_OFF + 0x400, guid_form, 16);
	memcpy(img + DATA_OFF + 0x410, guid_timer, 16);
	memcpy(img + DATA_OFF + 0x420, guid_custom, 16);

	// 4 P-code procedures in .text: proc_0 (helper), proc_1 (Timer1_Timer), proc_2 (Form_Load), proc_3 (Custom1_Event2)
	const ut8 ret_op[1] = { 0x14 };
	ut32 proc_rel[4] = { 0x40, 0x80, 0xc0, 0x100 };
	ut32 dsc_va[4];
	for (int i = 0; i < 4; i++) {
		write_pcode_proc(img, proc_rel[i], ret_op, sizeof(ret_op), obj_info_va);
		dsc_va[i] = TEXT_PTR(proc_rel[i] + sizeof(ret_op));
		w32(img, DATA_OFF + 0x260 + i * 4, dsc_va[i]);
	}

	// Event thunks in .text
	write_pcode_event_thunk(img, 0x140, 0x3c, dsc_va[2]); // Form_Load -> proc_2
	write_pcode_event_thunk(img, 0x160, 0x38, dsc_va[1]); // Timer1_Timer -> proc_1
	write_pcode_event_thunk(img, 0x180, 0x34, dsc_va[3]); // Custom1_Event2 -> proc_3

	// ControlInfo[0] = Form (31 events, slot 6 = Form_Load)
	ut32 c0 = DATA_OFF + 0x300;
	w16(img, c0 + 0x00, 0x40);
	w16(img, c0 + 0x02, 31);
	w32(img, c0 + 0x08, DATA_PTR(0x400));
	w32(img, c0 + 0x18, DATA_PTR(0x500));
	w32(img, c0 + 0x20, DATA_PTR(0x2a0));
	w32(img, DATA_OFF + 0x500 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x500 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x500 + 0x18 + 6 * 4, TEXT_PTR(0x140));

	// ControlInfo[1] = Timer1 (1 event, slot 0 = Timer)
	ut32 c1 = c0 + 0x28;
	w16(img, c1 + 0x00, 0x40);
	w16(img, c1 + 0x02, 1);
	w32(img, c1 + 0x08, DATA_PTR(0x410));
	w32(img, c1 + 0x18, DATA_PTR(0x5c0));
	w32(img, c1 + 0x20, DATA_PTR(0x2b0));
	w32(img, DATA_OFF + 0x5c0 + 0x04, DATA_PTR(0x328));
	w32(img, DATA_OFF + 0x5c0 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x5c0 + 0x18 + 0, TEXT_PTR(0x160));

	// ControlInfo[2] = Custom1 (3 events, slot 2 = Custom1_Event2)
	ut32 c2 = c1 + 0x28;
	w16(img, c2 + 0x00, 0x40);
	w16(img, c2 + 0x02, 3);
	w32(img, c2 + 0x08, DATA_PTR(0x420));
	w32(img, c2 + 0x18, DATA_PTR(0x5e0));
	w32(img, c2 + 0x20, DATA_PTR(0x2c0));
	w32(img, DATA_OFF + 0x5e0 + 0x04, DATA_PTR(0x350));
	w32(img, DATA_OFF + 0x5e0 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x5e0 + 0x18 + 2 * 4, TEXT_PTR(0x180));

	// ControlInfo[3] = Broken1 (corrupted EventTable back-pointer -> must be skipped)
	ut32 c3 = c2 + 0x28;
	w16(img, c3 + 0x00, 0x40);
	w16(img, c3 + 0x02, 1);
	w32(img, c3 + 0x08, DATA_PTR(0x410));
	w32(img, c3 + 0x18, DATA_PTR(0x610));
	w32(img, c3 + 0x20, DATA_PTR(0x2d0));
	w32(img, DATA_OFF + 0x610 + 0x04, DATA_PTR(0x999)); // wrong ctrl_va
	w32(img, DATA_OFF + 0x610 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x610 + 0x18 + 0, TEXT_PTR(0x140));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_form_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 form");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin");

	// Entry point selects Form_Load (proc_2), not proc_0
	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_eq(rz_pvector_len(entries), 1, "single entry");
	const RzBinAddr *entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, TEXT_PTR(proc_rel[2]), "entry0 is Form_Load");
	mu_assert_null(bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN), "no fabricated Sub Main");

	// Renamed event symbols & preserved non-event proc_0
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(find_symbol(symbols, "Form1.Form_Load", false), "Form_Load");
	mu_assert_notnull(find_symbol(symbols, "Form1.Timer1_Timer", false), "Timer1_Timer");
	mu_assert_notnull(find_symbol(symbols, "Form1.Custom1_Event2", false), "Custom1_Event2");
	mu_assert_notnull(find_symbol(symbols, "Form1.proc_0", false), "non-event proc_0 preserved");

	// Verify Form_Initialize (slot 23) fallback when Form_Load (slot 6) is absent
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x500 + 0x18 + 6 * 4, 0);
	w32(img, DATA_OFF + 0x500 + 0x18 + 23 * 4, TEXT_PTR(0x140));
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 form_init");
	entries = rz_bin_object_get_entries(bf->o);
	entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, TEXT_PTR(proc_rel[2]), "entry0 falls back to Form_Initialize");
	mu_assert_notnull(find_symbol(rz_bin_object_get_symbols(bf->o), "Form1.Form_Initialize", false), "Form_Initialize");

	// Verify fallback to procedures[0] when neither Sub Main nor Form_Load/Initialize exist,
	// plus Class GUID, unknown OLB Data1, invalid event thunk bytes, and named public method.
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x500 + 0x18 + 23 * 4, 0);
	// Named method table for proc_0 ("PublicFoo")
	w32(img, DATA_OFF + 0x160 + 0x20, DATA_PTR(0x660));
	w32(img, DATA_OFF + 0x660, DATA_PTR(0x680));
	wstr(img, DATA_OFF + 0x680, "PublicFoo");
	// Switch ControlInfo[1] GUID to Class IID (slot 0 -> Initialize)
	const ut8 guid_class[16] = { 0x21, 0x3d, 0xfb, 0xfc, 0xfa, 0xa0, 0x68, 0x10, 0xa7, 0x38, 0x08, 0x00, 0x2b, 0x33, 0x71, 0xb5 };
	memcpy(img + DATA_OFF + 0x410, guid_class, 16);
	// Switch ControlInfo[2] GUID to unknown VB6.OLB Data1 (0x33ad4fff) and corrupt its event thunk
	const ut8 guid_unk_olb[16] = { 0xff, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	memcpy(img + DATA_OFF + 0x420, guid_unk_olb, 16);
	img[TEXT_OFF + 0x180] = 0x90; // invalid event thunk opcode
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 edge");
	entries = rz_bin_object_get_entries(bf->o);
	entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, TEXT_PTR(proc_rel[0]), "entry0 falls back to procedures[0]");
	symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(find_symbol(symbols, "Form1.PublicFoo", false), "named method preserved");
	mu_assert_notnull(find_symbol(symbols, "Form1.Timer1_Initialize", false), "Class GUID slot 0");
	mu_assert_notnull(find_symbol(symbols, "Form1.proc_3", false), "corrupt event thunk skipped");

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb6_external_api_malformed(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080));
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x080 + 0x234, DATA_PTR(0x500));
	w32(img, DATA_OFF + 0x080 + 0x238, 4);

	w16(img, DATA_OFF + 0x300 + 0x2a, 1);
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360));
	w32(img, DATA_OFF + 0x360 + 0x00, DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x360 + 0x1c, 1);
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18001);
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360));
	w16(img, DATA_OFF + 0x3a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x3a0 + 0x24, DATA_PTR(0x400));
	w16(img, DATA_OFF + 0x3a0 + 0x28, 2);
	w32(img, DATA_OFF + 0x3a0 + 0x34, DATA_PTR(0x420));

	// Bad ExternalTable stubs: bad DLL VA, control char in DLL, unterminated 256B name, bad func VA
	w32(img, DATA_OFF + 0x500 + 0, 7);
	w32(img, DATA_OFF + 0x500 + 4, DATA_PTR(0x530));
	w32(img, DATA_OFF + 0x500 + 8, 7);
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x540));
	w32(img, DATA_OFF + 0x500 + 16, 7);
	w32(img, DATA_OFF + 0x500 + 20, DATA_PTR(0x550));
	w32(img, DATA_OFF + 0x500 + 24, 7);
	w32(img, DATA_OFF + 0x500 + 28, DATA_PTR(0x560));

	// [0] invalid DLL VA
	w32(img, DATA_OFF + 0x530, 0xdeadbeef);
	w32(img, DATA_OFF + 0x534, DATA_PTR(0x580));
	// [1] control char in DLL name
	img[DATA_OFF + 0x580] = 0x01;
	w32(img, DATA_OFF + 0x540, DATA_PTR(0x580));
	w32(img, DATA_OFF + 0x544, DATA_PTR(0x590));
	wstr(img, DATA_OFF + 0x590, "FuncOk");
	// [2] valid DLL, invalid func VA
	wstr(img, DATA_OFF + 0x5a0, "ok.dll");
	w32(img, DATA_OFF + 0x550, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x554, 0xdeadbeef);
	// [3] unterminated 256-byte DLL name
	memset(img + DATA_OFF + 0x600, 'A', 260);
	w32(img, DATA_OFF + 0x560, DATA_PTR(0x600));
	w32(img, DATA_OFF + 0x564, DATA_PTR(0x590));

	// Pool entry pointing to non-thunk code (exercises unknown callee branch in vb6_decode)
	w32(img, DATA_OFF + 0x420 + 0, TEXT_PTR(0x200));
	w32(img, DATA_OFF + 0x420 + 4, 0);
	img[TEXT_OFF + 0x200] = 0x90;

	const ut8 pcode[] = { 0x0a, 0x00, 0x00, 0x00, 0x00, 0x14 };
	write_pcode_proc(img, 0x40, pcode, sizeof(pcode), DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x400, TEXT_PTR(0x40 + sizeof(pcode)));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_malformed.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 malformed");
	mu_assert_null(find_symbol(rz_bin_object_get_symbols(bf->o), "FuncOk", true), "malformed declares rejected");

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_true(analysis && rz_analysis_use(analysis, "vb6"), "vb6 analysis");
	rz_bin_bind(bin, rz_analysis_get_bin_bind(analysis));
	RzAnalysisOp op;
	mu_assert_eq(rz_analysis_op(analysis, &op, TEXT_PTR(0x40), pcode, sizeof(pcode), 0), 5, "decode");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_UCALL, "unresolved call stays UCALL");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb6_import_deduplication(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080));

	// ProjectInfo at DATA+0x080: 3 Declare entries
	// [0] "KERNEL32.DLL"!VirtualAlloc
	// [1] "kernel32"!VirtualAlloc (distinct CallApiStub VA, same API without .dll / lowercase)
	// [2] "msvbvm60"!rtcMsgBox (duplicates PE IAT "MSVBVM60.DLL"!rtcMsgBox)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x080 + 0x234, DATA_PTR(0x500));
	w32(img, DATA_OFF + 0x080 + 0x238, 3);

	w16(img, DATA_OFF + 0x300 + 0x2a, 1);
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360));
	w32(img, DATA_OFF + 0x360 + 0x00, DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x360 + 0x18, DATA_PTR(0x490));
	w32(img, DATA_OFF + 0x360 + 0x1c, 1);
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18001);

	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360));
	w16(img, DATA_OFF + 0x3a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x3a0 + 0x24, DATA_PTR(0x400));
	w16(img, DATA_OFF + 0x3a0 + 0x28, 3);
	w32(img, DATA_OFF + 0x3a0 + 0x34, DATA_PTR(0x420));

	wstr(img, DATA_OFF + 0x490, "ModDedup");
	wstr(img, DATA_OFF + 0x580, "KERNEL32.DLL");
	wstr(img, DATA_OFF + 0x590, "kernel32");
	wstr(img, DATA_OFF + 0x5a0, "VirtualAlloc");
	wstr(img, DATA_OFF + 0x5b0, "msvbvm60");
	wstr(img, DATA_OFF + 0x5c0, "rtcMsgBox");

	w32(img, DATA_OFF + 0x500 + 0, 7);
	w32(img, DATA_OFF + 0x500 + 4, DATA_PTR(0x530));
	w32(img, DATA_OFF + 0x500 + 8, 7);
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x540));
	w32(img, DATA_OFF + 0x500 + 16, 7);
	w32(img, DATA_OFF + 0x500 + 20, DATA_PTR(0x550));

	w32(img, DATA_OFF + 0x530 + 0, DATA_PTR(0x580));
	w32(img, DATA_OFF + 0x530 + 4, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x540 + 0, DATA_PTR(0x590));
	w32(img, DATA_OFF + 0x540 + 4, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x550 + 0, DATA_PTR(0x5b0));
	w32(img, DATA_OFF + 0x550 + 4, DATA_PTR(0x5c0));

	ut32 thunk0 = TEXT_PTR(0x100);
	ut32 thunk1 = TEXT_PTR(0x120);
	ut32 thunk2 = TEXT_PTR(0x140);
	write_cached_dllfunc_thunk(img, 0x100, DATA_PTR(0x530));
	write_cached_dllfunc_thunk(img, 0x120, DATA_PTR(0x540));
	write_cached_dllfunc_thunk(img, 0x140, DATA_PTR(0x550));

	w32(img, DATA_OFF + 0x420 + 0, thunk0);
	w32(img, DATA_OFF + 0x420 + 4, thunk1);
	w32(img, DATA_OFF + 0x420 + 8, thunk2);

	const ut8 pcode[] = { 0x14 };
	write_pcode_proc(img, 0x40, pcode, sizeof(pcode), DATA_PTR(0x3a0));
	w32(img, DATA_OFF + 0x400, TEXT_PTR(0x40 + sizeof(pcode)));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_dedup.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 dedup");

	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_notnull(imports, "imports");
	ut32 valloc_total = 0;
	ut32 msgbox_total = 0;
	void **it;
	rz_pvector_foreach (imports, it) {
		const RzBinImport *imp = *it;
		if (imp->name && RZ_STR_EQ(imp->name, "VirtualAlloc")) {
			valloc_total++;
		}
		if (imp->name && RZ_STR_EQ(imp->name, "rtcMsgBox")) {
			msgbox_total++;
		}
	}
	mu_assert_eq(valloc_total, 1, "VirtualAlloc emitted once across distinct CallApiStub descriptors");
	mu_assert_eq(msgbox_total, 1, "rtcMsgBox not duplicated against existing PE IAT import");

	// All 3 thunks remain present as imported symbols at their distinct VAs
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	ut32 valloc_syms = 0;
	ut32 msgbox_syms = 0;
	rz_pvector_foreach (symbols, it) {
		const RzBinSymbol *sym = *it;
		if (sym->is_imported && sym->name && RZ_STR_EQ(sym->name, "VirtualAlloc")) {
			valloc_syms++;
		}
		if (sym->is_imported && sym->name && RZ_STR_EQ(sym->name, "rtcMsgBox")) {
			msgbox_syms++;
		}
	}
	mu_assert_eq(valloc_syms, 2, "both VirtualAlloc thunks kept as symbols");
	mu_assert_eq(msgbox_syms, 1, "rtcMsgBox thunk kept as symbol");

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static void write_native_event_thunk_long(ut8 *img, ut32 text_rel, ut32 adj, ut32 target_va) {
	ut32 o = TEXT_OFF + text_rel;
	ut32 thunk_va = TEXT_PTR(text_rel);
	img[o + 0] = 0x81;
	img[o + 1] = 0x6c;
	img[o + 2] = 0x24;
	img[o + 3] = 0x04;
	w32(img, o + 4, adj);
	img[o + 8] = 0xe9;
	w32(img, o + 9, target_va - (thunk_va + 13));
}

static void write_native_event_thunk_short(ut8 *img, ut32 text_rel, ut8 adj, ut32 target_va) {
	ut32 o = TEXT_OFF + text_rel;
	ut32 thunk_va = TEXT_PTR(text_rel);
	img[o + 0] = 0x83;
	img[o + 1] = 0x6c;
	img[o + 2] = 0x24;
	img[o + 3] = 0x04;
	img[o + 4] = adj;
	img[o + 5] = 0xe9;
	w32(img, o + 6, target_va - (thunk_va + 10));
}

static bool test_vb6_native_pe_metadata(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000 (native_code != 0 -> stays pe/x86)
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 9782);
	ut32 sub_main_va = TEXT_PTR(0x40);
	w32(img, DATA_OFF + 0x02c, sub_main_va); // direct x86 Sub Main VA
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // project_info

	// ProjectInfo at DATA+0x080 (native_code != 0)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x300)); // object_table
	w32(img, DATA_OFF + 0x080 + 0x20, DATA_PTR(0x700)); // native_code != 0
	w32(img, DATA_OFF + 0x080 + 0x234, DATA_PTR(0x500)); // external_table
	w32(img, DATA_OFF + 0x080 + 0x238, 2); // external_count

	// ObjectTable at DATA+0x300
	w16(img, DATA_OFF + 0x300 + 0x2a, 1);
	w32(img, DATA_OFF + 0x300 + 0x30, DATA_PTR(0x360));
	w32(img, DATA_OFF + 0x300 + 0x40, DATA_PTR(0x480));

	// PublicObjectDescriptor at DATA+0x360 (Form1 with COM interface + OptionalObjectInfo)
	ut32 obj_info_va = DATA_PTR(0x3a0);
	w32(img, DATA_OFF + 0x360 + 0x00, obj_info_va);
	w32(img, DATA_OFF + 0x360 + 0x18, DATA_PTR(0x490)); // "Form1"
	w32(img, DATA_OFF + 0x360 + 0x28, 0x18083);

	// ObjectInfo at DATA+0x3a0 (size 0x38)
	w32(img, DATA_OFF + 0x3a0 + 0x04, DATA_PTR(0x300));
	w32(img, DATA_OFF + 0x3a0 + 0x18, DATA_PTR(0x360));

	// OptionalObjectInfo at DATA+0x3d8
	ut32 opt_off = DATA_OFF + 0x3d8;
	w32(img, opt_off + 0x20, 2); // Form, Timer1
	w32(img, opt_off + 0x24, DATA_PTR(0x600)); // ControlInfo[2]
	w16(img, opt_off + 0x28, 2); // method_link_count
	w32(img, opt_off + 0x30, DATA_PTR(0x460)); // method_link_table

	// Names
	wstr(img, DATA_OFF + 0x480, "NativeApp");
	wstr(img, DATA_OFF + 0x490, "Form1");
	wstr(img, DATA_OFF + 0x4a0, "Form");
	wstr(img, DATA_OFF + 0x4b0, "Timer1");
	wstr(img, DATA_OFF + 0x580, "kernel32.dll");
	wstr(img, DATA_OFF + 0x590, "LoadLibraryA");
	wstr(img, DATA_OFF + 0x5a0, "user32");
	wstr(img, DATA_OFF + 0x5b0, "CallWindowProcA");

	// ExternalTable (2 declares)
	w32(img, DATA_OFF + 0x500 + 0, 7);
	w32(img, DATA_OFF + 0x500 + 4, DATA_PTR(0x530));
	w32(img, DATA_OFF + 0x500 + 8, 7);
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x540));

	w32(img, DATA_OFF + 0x530 + 0, DATA_PTR(0x580));
	w32(img, DATA_OFF + 0x530 + 4, DATA_PTR(0x590));
	w16(img, DATA_OFF + 0x530 + 10, 4);
	w32(img, DATA_OFF + 0x540 + 0, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x540 + 4, DATA_PTR(0x5b0));
	w16(img, DATA_OFF + 0x540 + 10, 4);

	// GUIDs at DATA+0x680
	const ut8 guid_form[16] = { 0x3a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	const ut8 guid_timer[16] = { 0x2a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	memcpy(img + DATA_OFF + 0x680, guid_form, 16);
	memcpy(img + DATA_OFF + 0x690, guid_timer, 16);

	// Native x86 functions & thunks in .text
	ut32 form_load_va = TEXT_PTR(0x80);
	ut32 timer_va = TEXT_PTR(0xa0);
	ut32 extra_method_va = TEXT_PTR(0xc0);
	img[TEXT_OFF + 0x40] = 0xc3; // Sub Main
	img[TEXT_OFF + 0x80] = 0xc3; // Form_Load
	img[TEXT_OFF + 0xa0] = 0xc3; // Timer1_Timer
	img[TEXT_OFF + 0xc0] = 0xc3; // method_1

	write_native_event_thunk_long(img, 0x100, 0x3b, form_load_va);
	write_native_event_thunk_short(img, 0x120, 0x3f, timer_va);
	// Method link entries: [0] -> Form_Load (duplicate, skipped), [1] -> extra_method_va
	img[TEXT_OFF + 0x140] = 0xe9;
	w32(img, TEXT_OFF + 0x141, form_load_va - (TEXT_PTR(0x140) + 5));
	img[TEXT_OFF + 0x150] = 0xe9;
	w32(img, TEXT_OFF + 0x151, extra_method_va - (TEXT_PTR(0x150) + 5));
	w32(img, DATA_OFF + 0x460 + 0, TEXT_PTR(0x140));
	w32(img, DATA_OFF + 0x460 + 4, TEXT_PTR(0x150));

	// Native DllFunctionCall thunks in .text
	ut32 thunk_loadlib = TEXT_PTR(0x180);
	ut32 thunk_cwp = TEXT_PTR(0x1a0);
	write_cached_dllfunc_thunk(img, 0x180, DATA_PTR(0x530));
	write_cached_dllfunc_thunk(img, 0x1a0, DATA_PTR(0x540));

	// ControlInfo[0] = Form (slot 6 -> Form_Load)
	ut32 c0 = DATA_OFF + 0x600;
	w16(img, c0 + 0x00, 0x40);
	w16(img, c0 + 0x02, 31);
	w32(img, c0 + 0x08, DATA_PTR(0x680));
	w32(img, c0 + 0x18, DATA_PTR(0x720));
	w32(img, c0 + 0x20, DATA_PTR(0x4a0));
	w32(img, DATA_OFF + 0x720 + 0x04, DATA_PTR(0x600));
	w32(img, DATA_OFF + 0x720 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x720 + 0x18 + 6 * 4, TEXT_PTR(0x100));

	// ControlInfo[1] = Timer1 (slot 0 -> Timer1_Timer via short thunk)
	ut32 c1 = c0 + 0x28;
	w16(img, c1 + 0x00, 0x40);
	w16(img, c1 + 0x02, 1);
	w32(img, c1 + 0x08, DATA_PTR(0x690));
	w32(img, c1 + 0x18, DATA_PTR(0x7c0));
	w32(img, c1 + 0x20, DATA_PTR(0x4b0));
	w32(img, DATA_OFF + 0x7c0 + 0x04, DATA_PTR(0x628));
	w32(img, DATA_OFF + 0x7c0 + 0x08, obj_info_va);
	w32(img, DATA_OFF + 0x7c0 + 0x18 + 0, TEXT_PTR(0x120));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_native_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open native vb6");
	mu_assert_streq(bf->o->plugin->name, "pe", "native VB6 stays pe");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "bin info");
	mu_assert_streq(info->arch, "x86", "native VB6 stays x86");

	// main resolves to native Sub Main
	RzBinAddr *main_sym = bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "native main");
	mu_assert_eq(main_sym->vaddr, sub_main_va, "native Sub Main VA");
	free(main_sym);

	// Imports include Declare Win32 APIs
	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_true(has_import(imports, "kernel32.dll", "LoadLibraryA", NULL), "native LoadLibraryA import");
	mu_assert_true(has_import(imports, "user32", "CallWindowProcA", NULL), "native CallWindowProcA import");

	// Symbols include native Main, event handlers, method link, and DllFunctionCall thunks
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	const RzBinSymbol *s_main = find_symbol(symbols, "NativeApp.Main", false);
	mu_assert_notnull(s_main, "NativeApp.Main");
	mu_assert_eq(s_main->vaddr, sub_main_va, "NativeApp.Main VA");
	const RzBinSymbol *s_load = find_symbol(symbols, "Form1.Form_Load", false);
	mu_assert_notnull(s_load, "Form1.Form_Load");
	mu_assert_eq(s_load->vaddr, form_load_va, "Form_Load VA");
	const RzBinSymbol *s_timer = find_symbol(symbols, "Form1.Timer1_Timer", false);
	mu_assert_notnull(s_timer, "Form1.Timer1_Timer");
	mu_assert_eq(s_timer->vaddr, timer_va, "Timer1_Timer VA");
	const RzBinSymbol *s_meth = find_symbol(symbols, "Form1.method_1", false);
	mu_assert_notnull(s_meth, "Form1.method_1");
	mu_assert_eq(s_meth->vaddr, extra_method_va, "method_1 VA");
	const RzBinSymbol *s_ll = find_symbol(symbols, "LoadLibraryA", true);
	mu_assert_notnull(s_ll, "native LoadLibraryA thunk symbol");
	mu_assert_eq(s_ll->vaddr, thunk_loadlib, "LoadLibraryA thunk VA");
	const RzBinSymbol *s_cwp = find_symbol(symbols, "CallWindowProcA", true);
	mu_assert_notnull(s_cwp, "native CallWindowProcA thunk symbol");
	mu_assert_eq(s_cwp->vaddr, thunk_cwp, "CallWindowProcA thunk VA");

	// Classes expose Form1 with its native methods
	const RzPVector *classes = rz_bin_object_get_classes(bf->o);
	mu_assert_notnull(classes, "native classes");
	mu_assert_eq(rz_pvector_len(classes), 1, "Form1 class");
	const RzBinClass *klass = rz_pvector_at(classes, 0);
	mu_assert_streq(klass->name, "Form1", "Form1 class name");
	mu_assert_eq(rz_list_length(klass->methods), 3, "Form_Load + Timer1_Timer + method_1");

	// iH exposes VB6 map with Mode: native
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "bin_structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml");
	mu_assert_notnull(strstr(yaml, "Mode: \"native\""), "native mode");
	mu_assert_notnull(strstr(yaml, "Declares: 2"), "native declares");
	free(yaml);
	rz_structured_data_free(sd);

	// Form-only native app (sub_main == 0) with CNT_CODE-only .text (no MEM_EXECUTE flag)
	// still resolves main to Form_Load and locates DllFunctionCall thunks.
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x02c, 0);
	w32(img, 0x178 + 36, 0xd8000020);
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open native form-only");
	main_sym = bf->o->plugin->binsym(bf, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "native Form_Load main");
	mu_assert_eq(main_sym->vaddr, form_load_va, "Form_Load VA as main");
	free(main_sym);
	mu_assert_notnull(find_symbol(rz_bin_object_get_symbols(bf->o), "LoadLibraryA", true),
		"CNT_CODE-only section still resolves LoadLibraryA thunk");

	// Negative test: plain PE32 (corrupted VB5! magic) loads cleanly without VB6 metadata
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	memset(img + DATA_OFF + 0x000, 0, 4);
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open plain PE32");
	mu_assert_streq(bf->o->plugin->name, "pe", "plain PE32");
	mu_assert_null(find_symbol(rz_bin_object_get_symbols(bf->o), "Form1.Form_Load", false), "no VB6 symbols on plain PE");
	sd = bf->o->plugin->bin_structure(bf);
	yaml = rz_structured_data_to_yaml(sd);
	mu_assert_null(strstr(yaml, "VB6:"), "no VB6 header on plain PE");
	free(yaml);
	rz_structured_data_free(sd);

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb6_native_com_usercontrol_and_export_stub(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// Mark PE as DLL (IMAGE_FILE_DLL = 0x2000) with COM Export Directory inside .text (TEXT+0x200)
	w16(img, 0x96, 0x2102);
	// Overwrite EP with non-EXE DllMain so VBHeader must come from multi-push export_stub()
	img[TEXT_OFF + 0] = 0x5a;
	w32(img, 0x98 + 0x60 + 0, TEXT_RVA + 0x200); // Export Dir RVA
	w32(img, 0x98 + 0x60 + 4, 40); // Export Dir Size
	w32(img, TEXT_OFF + 0x200 + 20, 2); // NumberOfFunctions = 2
	w32(img, TEXT_OFF + 0x200 + 28, TEXT_RVA + 0x230); // AddressOfFunctions
	// Export[0]: 4 extra pushes (must be rejected)
	w32(img, TEXT_OFF + 0x230 + 0, TEXT_RVA + 0x10);
	ut32 e0 = TEXT_OFF + 0x10;
	img[e0 + 0] = 0x58; // pop eax
	img[e0 + 1] = 0x68;
	w32(img, e0 + 2, DATA_PTR(0x000));
	for (ut32 p = 0; p < 4; p++) {
		img[e0 + 6 + p * 5] = 0x68;
		w32(img, e0 + 7 + p * 5, 0x1234 + p);
	}
	img[e0 + 26] = 0x50; // push eax
	img[e0 + 27] = 0xe9; // jmp rel32
	// Export[1]: 2 extra pushes (`pop eax; push hdr; push imm; push imm; push eax; jmp rel32`)
	w32(img, TEXT_OFF + 0x230 + 4, TEXT_RVA + 0x40);
	ut32 e1 = TEXT_OFF + 0x40;
	img[e1 + 0] = 0x58;
	img[e1 + 1] = 0x68;
	w32(img, e1 + 2, DATA_PTR(0x000));
	img[e1 + 6] = 0x68;
	w32(img, e1 + 7, DATA_PTR(0x010));
	img[e1 + 11] = 0x68;
	w32(img, e1 + 12, DATA_PTR(0x014));
	img[e1 + 16] = 0x50;
	img[e1 + 17] = 0xe9;
	w32(img, e1 + 18, 0);

	// VBHeader at DATA+0x000
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080));

	// ProjectInfo at DATA+0x080 with mapped CodeStart / CodeEnd
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x080 + 0x0c, TEXT_PTR(0x100)); // code_start
	w32(img, DATA_OFF + 0x080 + 0x10, TEXT_PTR(0x200)); // code_end
	w32(img, DATA_OFF + 0x080 + 0x20, DATA_PTR(0x0c0)); // native_code != 0

	// ObjectTable at DATA+0x100 (2 objects: COM class + UserControl with 0x80 bit CLEAR)
	w16(img, DATA_OFF + 0x100 + 0x2a, 2);
	w32(img, DATA_OFF + 0x100 + 0x30, DATA_PTR(0x160));
	w32(img, DATA_OFF + 0x100 + 0x40, DATA_PTR(0x480));

	// Obj[0]: COM class "MemMgr", type=0x118003 (bit 7 CLEAR!), po_mcnt=4 (2 private NULL + 2 COM vtable methods)
	ut32 oinfo0 = DATA_PTR(0x200);
	w32(img, DATA_OFF + 0x160 + 0x00, oinfo0);
	w32(img, DATA_OFF + 0x160 + 0x18, DATA_PTR(0x490)); // "MemMgr"
	w32(img, DATA_OFF + 0x160 + 0x1c, 4);
	w32(img, DATA_OFF + 0x160 + 0x20, DATA_PTR(0x500)); // method_names[4]
	w32(img, DATA_OFF + 0x160 + 0x28, 0x118003);

	// ObjInfo[0] at DATA+0x200, cpool = oinfo0 + 0x78 -> has_optional_object_info = true!
	w32(img, DATA_OFF + 0x200 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x200 + 0x0c, DATA_PTR(0x560)); // private_object
	w32(img, DATA_OFF + 0x200 + 0x18, DATA_PTR(0x160));
	w32(img, DATA_OFF + 0x200 + 0x34, oinfo0 + 0x78); // constant_pool == oinfo + 0x38 + 0x40
	// OptObjInfo[0] at DATA+0x238: 2 method links, base_vtable_slots = 0 (vtable base 0x1c)
	w16(img, DATA_OFF + 0x238 + 0x28, 2);
	w16(img, DATA_OFF + 0x238 + 0x2a, 0);
	w32(img, DATA_OFF + 0x238 + 0x30, DATA_PTR(0x520));

	// PrivateObjectDescriptor[0] at DATA+0x560: +0x04=oinfo0, +0x18=FuncTypeTable at DATA+0x580
	w32(img, DATA_OFF + 0x560 + 0x04, oinfo0);
	w32(img, DATA_OFF + 0x560 + 0x18, DATA_PTR(0x580));
	// FuncTypeTable[4]: [0]=0, [1]=0, [2]->voff 0x21 (slot 1), [3]->voff 0x1d (slot 0) (out-of-order!)
	w32(img, DATA_OFF + 0x580 + 8, DATA_PTR(0x5a0));
	w32(img, DATA_OFF + 0x580 + 12, DATA_PTR(0x5a8));
	w16(img, DATA_OFF + 0x5a0 + 2, 0x0021); // aligned 0x20 -> slot 1
	w16(img, DATA_OFF + 0x5a8 + 2, 0x001d); // aligned 0x1c -> slot 0

	// method_names[4] at DATA+0x500: [2]="ReadLong" (slot 1), [3]="PID" (slot 0)
	w32(img, DATA_OFF + 0x500 + 8, DATA_PTR(0x4b0));
	w32(img, DATA_OFF + 0x500 + 12, DATA_PTR(0x4c0));

	// Native method jump stubs for Obj[0] at TEXT+0x100, TEXT+0x110 -> targets TEXT+0x140, TEXT+0x150
	w32(img, DATA_OFF + 0x520 + 0, TEXT_PTR(0x100));
	w32(img, DATA_OFF + 0x520 + 4, TEXT_PTR(0x110));
	img[TEXT_OFF + 0x100] = 0xe9;
	w32(img, TEXT_OFF + 0x101, TEXT_PTR(0x140) - (TEXT_PTR(0x100) + 5));
	img[TEXT_OFF + 0x110] = 0xe9;
	w32(img, TEXT_OFF + 0x111, TEXT_PTR(0x150) - (TEXT_PTR(0x110) + 5));
	img[TEXT_OFF + 0x140] = 0xc3;
	img[TEXT_OFF + 0x150] = 0xc3;

	// Obj[1]: UserControl "Deck", type=0x1da803 (bit 7 CLEAR!), direct method_names fallback (no PrivObj)
	ut32 oinfo1 = DATA_PTR(0x280);
	w32(img, DATA_OFF + 0x190 + 0x00, oinfo1);
	w32(img, DATA_OFF + 0x190 + 0x18, DATA_PTR(0x4a0)); // "Deck"
	w32(img, DATA_OFF + 0x190 + 0x1c, 2);
	w32(img, DATA_OFF + 0x190 + 0x20, DATA_PTR(0x530));
	w32(img, DATA_OFF + 0x190 + 0x28, 0x1da803);

	w32(img, DATA_OFF + 0x280 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x280 + 0x0c, UT32_MAX); // no PrivateObjectDescriptor -> direct fallback
	w32(img, DATA_OFF + 0x280 + 0x18, DATA_PTR(0x190));
	w32(img, DATA_OFF + 0x280 + 0x34, oinfo1 + 0x78); // constant_pool == oinfo + 0x78
	w16(img, DATA_OFF + 0x2b8 + 0x28, 2);
	w16(img, DATA_OFF + 0x2b8 + 0x2a, 0x1e2);
	w32(img, DATA_OFF + 0x2b8 + 0x30, DATA_PTR(0x540));

	w32(img, DATA_OFF + 0x530 + 0, DATA_PTR(0x4d0)); // "ShowAboutBox"
	w32(img, DATA_OFF + 0x530 + 4, 0); // unnamed -> fallback method_1
	w32(img, DATA_OFF + 0x540 + 0, TEXT_PTR(0x120));
	w32(img, DATA_OFF + 0x540 + 4, TEXT_PTR(0x130));
	img[TEXT_OFF + 0x120] = 0xe9;
	w32(img, TEXT_OFF + 0x121, TEXT_PTR(0x160) - (TEXT_PTR(0x120) + 5));
	img[TEXT_OFF + 0x130] = 0xe9;
	w32(img, TEXT_OFF + 0x131, TEXT_PTR(0x170) - (TEXT_PTR(0x130) + 5));
	img[TEXT_OFF + 0x160] = 0xc3;
	img[TEXT_OFF + 0x170] = 0xc3;

	wstr(img, DATA_OFF + 0x480, "ComOcx");
	wstr(img, DATA_OFF + 0x490, "MemMgr");
	wstr(img, DATA_OFF + 0x4a0, "Deck");
	wstr(img, DATA_OFF + 0x4b0, "ReadLong");
	wstr(img, DATA_OFF + 0x4c0, "PID");
	wstr(img, DATA_OFF + 0x4d0, "ShowAboutBox");

	// Also simulate an oversized .text VirtualSize overlapping .data/.idata to test raw import fallback
	w32(img, 0x178 + 8, 0x187e914);

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_com_ocx.ocx";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open native vb6 ocx");
	mu_assert_streq(bf->o->plugin->name, "pe", "native ocx stays pe");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_streq(info->lang, "vb", "lang vb even with overlapping .text vsize");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	const RzBinSymbol *s_pid = find_symbol(syms, "MemMgr.PID", false);
	mu_assert_notnull(s_pid, "MemMgr.PID via PrivObj vtable mapping");
	mu_assert_eq(s_pid->vaddr, TEXT_PTR(0x140), "PID mapped to slot 0");
	const RzBinSymbol *s_rl = find_symbol(syms, "MemMgr.ReadLong", false);
	mu_assert_notnull(s_rl, "MemMgr.ReadLong via PrivObj vtable mapping");
	mu_assert_eq(s_rl->vaddr, TEXT_PTR(0x150), "ReadLong mapped to slot 1");
	const RzBinSymbol *s_about = find_symbol(syms, "Deck.ShowAboutBox", false);
	mu_assert_notnull(s_about, "Deck.ShowAboutBox via UserControl OptObjInfo + method_names");
	mu_assert_eq(s_about->vaddr, TEXT_PTR(0x160), "ShowAboutBox VA");
	const RzBinSymbol *s_m1 = find_symbol(syms, "Deck.method_1", false);
	mu_assert_notnull(s_m1, "unnamed Deck method falls back to method_1");
	mu_assert_eq(s_m1->vaddr, TEXT_PTR(0x170), "Deck.method_1 VA");

	const RzPVector *classes = rz_bin_object_get_classes(bf->o);
	mu_assert_notnull(classes, "classes");
	mu_assert_eq(rz_pvector_len(classes), 2, "MemMgr and Deck classes");

	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "bin_structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml");
	mu_assert_notnull(strstr(yaml, "CodeStart: 0x401100"), "CodeStart exposed");
	mu_assert_notnull(strstr(yaml, "CodeEnd: 0x401200"), "CodeEnd exposed");
	free(yaml);
	rz_structured_data_free(sd);

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static const RzBinString *find_string(const RzPVector *strings, const char *text) {
	void **it;
	rz_pvector_foreach (strings, it) {
		const RzBinString *s = *it;
		if (s->string && RZ_STR_EQ(s->string, text)) {
			return s;
		}
	}
	return NULL;
}

static size_t append_u8(ut8 *buf, size_t off, ut8 v) {
	buf[off] = v;
	return off + 1;
}

static size_t append_u16(ut8 *buf, size_t off, ut16 v) {
	rz_write_le16(buf + off, v);
	return off + 2;
}

static size_t append_u32(ut8 *buf, size_t off, ut32 v) {
	rz_write_le32(buf + off, v);
	return off + 4;
}

static size_t append_ascii_prop(ut8 *buf, size_t off, ut8 opcode, const char *s) {
	size_t n = strlen(s);
	off = append_u8(buf, off, opcode);
	off = append_u16(buf, off, (ut16)n);
	memcpy(buf + off, s, n + 1);
	return off + n + 1;
}

static size_t build_sample_formdata(ut8 *blob) {
	size_t p = 0;
	// FormDataHeader (0x61 bytes)
	rz_write_le16(blob + 0x00, 0xccff);
	rz_write_le16(blob + 0x02, 0x0031);
	blob[0x04] = 6;
	p = 0x61;
	// Designer record: cid=0, name="MainFrm", cType=13 (Form)
	p = append_u8(blob, p, 0);
	p = append_u16(blob, p, 7);
	memcpy(blob + p, "MainFrm", 8);
	p += 8;
	p = append_u8(blob, p, 13);
	// Form properties: Caption (1), BackColor (3), ScaleMode (25, mode=0 user 20B),
	// DrawWidth (28, INT16), AutoRedraw (32, FLAG),
	// Tag (47, UTF-16LE "CfgTag"), ClientSize (53, 16B), Icon (35, BMP), Picture (33, default), Font (64)
	p = append_ascii_prop(blob, p, 1, "Main Caption");
	p = append_u8(blob, p, 3);
	p = append_u32(blob, p, 0x8000000f);
	p = append_u8(blob, p, 25);
	p = append_u8(blob, p, 0);
	memset(blob + p, 0, 19);
	p += 19;
	p = append_u8(blob, p, 28);
	p = append_u16(blob, p, 2);
	p = append_u8(blob, p, 32);
	p = append_u8(blob, p, 47);
	p = append_u16(blob, p, 6);
	const char *tag = "CfgTag";
	for (size_t i = 0; i < 6; i++) {
		p = append_u16(blob, p, (ut16)(ut8)tag[i]);
	}
	p = append_u8(blob, p, 53);
	p = append_u32(blob, p, 120);
	p = append_u32(blob, p, 240);
	p = append_u32(blob, p, 4800);
	p = append_u32(blob, p, 3600);
	p = append_u8(blob, p, 35);
	p = append_u32(blob, p, 10);
	memset(blob + p, 0, 8);
	blob[p + 8] = 'B';
	blob[p + 9] = 'M';
	p += 10;
	p = append_u8(blob, p, 33);
	p = append_u32(blob, p, UT32_MAX);
	p = append_u8(blob, p, 64);
	memset(blob + p, 0, 4);
	p += 4;
	p = append_u16(blob, p, 700); // Bold
	p = append_u32(blob, p, 80000); // 8pt
	p = append_u8(blob, p, 5);
	memcpy(blob + p, "Arial", 5);
	p += 5;
	p = append_u8(blob, p, 0xff); // designer terminator

	// 0x01 NewChild: Frame1 (cType=3)
	p = append_u8(blob, p, 0x01);
	size_t r0 = p;
	p += 4;
	p = append_u8(blob, p, 1);
	p = append_u16(blob, p, 6);
	memcpy(blob + p, "Frame1", 7);
	p += 7;
	p = append_u8(blob, p, 3);
	p = append_ascii_prop(blob, p, 1, "Group");
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + r0, (ut32)(p - r0));

	// 0x01 Nested child inside Frame1: Text1 (cType=2) with wide Bounds, Text, and DataFormat (55)
	p = append_u8(blob, p, 0x01);
	size_t r1 = p;
	p += 4;
	p = append_u8(blob, p, 2);
	p = append_u16(blob, p, 5);
	memcpy(blob + p, "Text1", 6);
	p += 6;
	p = append_u8(blob, p, 2);
	// Bounds (opcode 4, wide 0x8000 + 4x i32)
	p = append_u8(blob, p, 4);
	p = append_u16(blob, p, 0x8000);
	p = append_u32(blob, p, 40000);
	p = append_u32(blob, p, 100);
	p = append_u32(blob, p, 1200);
	p = append_u32(blob, p, 400);
	// Text (opcode 11)
	p = append_ascii_prop(blob, p, 11, "PayloadText");
	// DataFormat (opcode 56, StdDataFormat v0x60002 with custom block)
	p = append_u8(blob, p, 56);
	p = append_u32(blob, p, 0x6b263850);
	p = append_u32(blob, p, 0x60002);
	memset(blob + p, 0, 0x10);
	p += 0x10;
	p = append_u32(blob, p, 1); // has_custom = 1
	memset(blob + p, 0, 0x0c + 0x30); // tlen/flen2/nlen + 0x30 custom block
	p += 0x0c + 0x30;
	p = append_u32(blob, p, 0); // first_day_of_week
	p = append_u32(blob, p, 0); // first_week_of_year
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + r1, (ut32)(p - r1));

	// 0x02 EndChildren of Frame1
	p = append_u8(blob, p, 0x02);

	// 0x03 Sibling: Timer1 (cType=11, Enabled=0, Interval=5000)
	p = append_u8(blob, p, 0x03);
	size_t r2 = p;
	p += 4;
	p = append_u8(blob, p, 3);
	p = append_u16(blob, p, 6);
	memcpy(blob + p, "Timer1", 7);
	p += 7;
	p = append_u8(blob, p, 11);
	p = append_u8(blob, p, 2);
	p = append_u8(blob, p, 0);
	p = append_u8(blob, p, 3);
	p = append_u32(blob, p, 5000);
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + r2, (ut32)(p - r2));

	// 0x03 Sibling: Control array Option1(2) (cType=6, bit 31 set)
	p = append_u8(blob, p, 0x03);
	size_t r3 = p;
	p += 4;
	p = append_u8(blob, p, 4);
	p = append_u16(blob, p, 2); // array_index = 2
	p = append_u16(blob, p, 7);
	memcpy(blob + p, "Option1", 8);
	p += 8;
	p = append_u8(blob, p, 6);
	p = append_ascii_prop(blob, p, 1, "Choice2");
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + r3, 0x80000000u | (ut32)(p - r3));

	// 0x03 Sibling: List1 (cType=8) with List (20) + ItemData (33)
	p = append_u8(blob, p, 0x03);
	size_t r4 = p;
	p += 4;
	p = append_u8(blob, p, 5);
	p = append_u16(blob, p, 5);
	memcpy(blob + p, "List1", 6);
	p += 6;
	p = append_u8(blob, p, 8);
	p = append_u8(blob, p, 20); // List
	p = append_u16(blob, p, 2);
	p = append_u16(blob, p, 7);
	p = append_u16(blob, p, 5);
	memcpy(blob + p, "ItemA", 5);
	p += 5;
	p = append_u16(blob, p, 5);
	memcpy(blob + p, "ItemB", 5);
	p += 5;
	p = append_u8(blob, p, 33); // ItemData
	p = append_u16(blob, p, 2);
	p = append_u16(blob, p, 3);
	p = append_u16(blob, p, 1);
	p = append_u8(blob, p, '0');
	p = append_u16(blob, p, 1);
	p = append_u8(blob, p, '1');
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + r4, (ut32)(p - r4));

	// 0x03 Sibling: Hosted ActiveX Sock1 (cType=0xFF, ProgID="MSWinsockLib.Winsock", OleObjectBlob=45)
	p = append_u8(blob, p, 0x03);
	size_t r5 = p;
	p += 4;
	p = append_u8(blob, p, 6);
	p = append_u16(blob, p, 5);
	memcpy(blob + p, "Sock1", 6);
	p += 6;
	p = append_u8(blob, p, 0xff);
	p = append_u16(blob, p, 20);
	memcpy(blob + p, "MSWinsockLib.Winsock", 21);
	p += 21;
	p = append_u8(blob, p, 45); // OleObjectBlob
	p = append_u32(blob, p, 0x0009424c);
	p = append_u32(blob, p, 4);
	p = append_u32(blob, p, 0x11223344);
	p = append_u8(blob, p, 3); // Bounds (compact 8B)
	p = append_u16(blob, p, 100);
	p = append_u16(blob, p, 200);
	p = append_u16(blob, p, 420);
	p = append_u16(blob, p, 420);
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + r5, (ut32)(p - r5));

	// 0x02 Close top-level controls, 0x05 MenuStart: mnuFile (has submenu opcode 7) -> 0x02 mnuExit -> 0x03 -> 0x03 -> 0x04
	p = append_u8(blob, p, 0x02);
	p = append_u8(blob, p, 0x05);
	size_t rm0 = p;
	p += 4;
	p = append_u8(blob, p, 7);
	p = append_u16(blob, p, 7);
	memcpy(blob + p, "mnuFile", 8);
	p += 8;
	p = append_u8(blob, p, 19);
	p = append_ascii_prop(blob, p, 3, "&File");
	p = append_u8(blob, p, 7); // submenu flag (bool byte)
	p = append_u8(blob, p, 1);
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + rm0, (ut32)(p - rm0));

	p = append_u8(blob, p, 0x02);
	size_t rm1 = p;
	p += 4;
	p = append_u8(blob, p, 8);
	p = append_u16(blob, p, 7);
	memcpy(blob + p, "mnuExit", 8);
	p += 8;
	p = append_u8(blob, p, 19);
	p = append_ascii_prop(blob, p, 3, "E&xit");
	p = append_u8(blob, p, 0xff);
	rz_write_le32(blob + rm1, (ut32)(p - rm1));

	p = append_u8(blob, p, 0x03);
	p = append_u8(blob, p, 0x03);
	p = append_u8(blob, p, 0x04);
	return p;
}

static bool test_vb6_gui_table_and_properties(void) {
	// Test both P-code (bin_vb6) and Native PE32 (bin_pe) GUITable + FormData parsing.
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");

	// VBHeader at DATA+0x000 with form_count=1, gui_table=DATA_PTR(0x280)
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x040)); // sub_main
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // ProjectInfo
	w16(img, DATA_OFF + 0x044, 1); // form_count
	w32(img, DATA_OFF + 0x04c, DATA_PTR(0x280)); // gui_table

	// ProjectInfo at DATA+0x080 (P-code: native_code=0)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x100)); // ObjectTable

	// ObjectTable at DATA+0x100 (1 object)
	w16(img, DATA_OFF + 0x100 + 0x2a, 1);
	w32(img, DATA_OFF + 0x100 + 0x30, DATA_PTR(0x160));
	w32(img, DATA_OFF + 0x100 + 0x40, DATA_PTR(0x1d0));
	wstr(img, DATA_OFF + 0x1d0, "GuiProj");

	// PublicObject at DATA+0x160
	w32(img, DATA_OFF + 0x160 + 0x00, DATA_PTR(0x1a0));
	w32(img, DATA_OFF + 0x160 + 0x18, DATA_PTR(0x1e0));
	w32(img, DATA_OFF + 0x160 + 0x1c, 1);
	w32(img, DATA_OFF + 0x160 + 0x28, 0x18001);
	wstr(img, DATA_OFF + 0x1e0, "Module1");

	// ObjectInfo at DATA+0x1a0
	w32(img, DATA_OFF + 0x1a0 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x1a0 + 0x18, DATA_PTR(0x160));
	w16(img, DATA_OFF + 0x1a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x1a0 + 0x24, DATA_PTR(0x200));

	// P-code Sub Main at TEXT+0x080 -> ProcDscInfo at TEXT+0x084
	const ut8 pcode[] = { 0xf4, 0x01, 0x14 };
	write_pcode_proc(img, 0x080, pcode, sizeof(pcode), DATA_PTR(0x1a0));
	w32(img, DATA_OFF + 0x200, TEXT_PTR(0x080 + sizeof(pcode)));
	// Sub Main thunk at TEXT+0x040
	img[TEXT_OFF + 0x040] = 0xba;
	w32(img, TEXT_OFF + 0x041, TEXT_PTR(0x080 + sizeof(pcode)));
	img[TEXT_OFF + 0x045] = 0xb9;
	w32(img, TEXT_OFF + 0x046, 0x66000000);
	img[TEXT_OFF + 0x04a] = 0xff;
	img[TEXT_OFF + 0x04b] = 0xe1;

	// FormData blob at DATA+0x300 (fits well before Import Directory at DATA+0x800)
	size_t fsz = build_sample_formdata(img + DATA_OFF + 0x300);
	mu_assert_true(fsz < 0x480, "formdata fits before imports");

	// GUITableInfo entry at DATA+0x280 (0x50 bytes)
	w32(img, DATA_OFF + 0x280 + 0x00, 0x50);
	w32(img, DATA_OFF + 0x280 + 0x28, 0); // Form
	w32(img, DATA_OFF + 0x280 + 0x40, (ut32)fsz);
	w32(img, DATA_OFF + 0x280 + 0x48, DATA_PTR(0x300));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_gui_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 gui pcode");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin");

	// Verify iH structured Forms/Controls/Properties
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "bin_structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(yaml, "yaml");
	mu_assert_notnull(strstr(yaml, "Name: \"MainFrm\""), "form name");
	mu_assert_notnull(strstr(yaml, "Caption: \"Main Caption\""), "form caption");
	mu_assert_notnull(strstr(yaml, "Tag: \"CfgTag\""), "form UTF-16 Tag");
	mu_assert_notnull(strstr(yaml, "Font: \"Arial 8pt Bold\""), "form font");
	mu_assert_notnull(strstr(yaml, "Icon: \"BMP (10B)\""), "form BMP icon");
	mu_assert_notnull(strstr(yaml, "Text: \"PayloadText\""), "TextBox text");
	mu_assert_notnull(strstr(yaml, "Interval: \"5000\""), "Timer interval");
	mu_assert_notnull(strstr(yaml, "ArrayIndex: 2"), "control array index");
	mu_assert_notnull(strstr(yaml, "ProgID: \"MSWinsockLib.Winsock\""), "ActiveX ProgID");
	mu_assert_notnull(strstr(yaml, "OleObjectBlob: \"4B\""), "ActiveX OleObjectBlob");
	mu_assert_notnull(strstr(yaml, "Caption: \"E&xit\""), "Menu submenu child");
	free(yaml);
	rz_structured_data_free(sd);

	// Verify iz exposes designer strings with exact VAs/paddrs
	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	mu_assert_notnull(strings, "strings");
	const RzBinString *s_cap = find_string(strings, "Main Caption");
	mu_assert_notnull(s_cap, "Caption in iz");
	mu_assert_true(s_cap->vaddr > DATA_PTR(0x300) && s_cap->vaddr < DATA_PTR(0x300) + fsz, "Caption VA in FormData");
	mu_assert_notnull(find_string(strings, "CfgTag"), "UTF-16 Tag in iz");
	mu_assert_notnull(find_string(strings, "PayloadText"), "TextBox.Text in iz");
	mu_assert_notnull(find_string(strings, "ItemA"), "ListBox.List[0] in iz");
	mu_assert_notnull(find_string(strings, "MSWinsockLib.Winsock"), "ActiveX ProgID in iz");

	// Also verify native VB6 PE32 exposes identical Forms in iH and strings in iz
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x080 + 0x20, DATA_PTR(0x240)); // native_code != 0
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x080)); // native Sub Main VA
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb6 gui native");
	mu_assert_streq(bf->o->plugin->name, "pe", "pe plugin for native VB6");
	sd = bf->o->plugin->bin_structure(bf);
	yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(strstr(yaml, "Name: \"MainFrm\""), "native form name");
	mu_assert_notnull(strstr(yaml, "Text: \"PayloadText\""), "native TextBox text");
	free(yaml);
	rz_structured_data_free(sd);
	strings = rz_bin_object_get_strings(bf->o);
	mu_assert_notnull(find_string(strings, "CfgTag"), "native UTF-16 Tag in iz");
	mu_assert_notnull(find_string(strings, "PayloadText"), "native TextBox.Text in iz");

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb6_gui_table_malformed(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 8176);
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x040));
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080));
	w16(img, DATA_OFF + 0x044, 3); // 3 malformed GUITable entries
	w32(img, DATA_OFF + 0x04c, DATA_PTR(0x280));
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x100));
	w16(img, DATA_OFF + 0x100 + 0x2a, 1);
	w32(img, DATA_OFF + 0x100 + 0x30, DATA_PTR(0x160));
	w32(img, DATA_OFF + 0x160 + 0x00, DATA_PTR(0x1a0));
	w32(img, DATA_OFF + 0x160 + 0x1c, 1);
	w32(img, DATA_OFF + 0x160 + 0x28, 0x18001);
	w32(img, DATA_OFF + 0x1a0 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x1a0 + 0x18, DATA_PTR(0x160));
	w16(img, DATA_OFF + 0x1a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x1a0 + 0x24, DATA_PTR(0x200));
	const ut8 pcode[] = { 0xf4, 0x01, 0x14 };
	write_pcode_proc(img, 0x080, pcode, sizeof(pcode), DATA_PTR(0x1a0));
	w32(img, DATA_OFF + 0x200, TEXT_PTR(0x080 + sizeof(pcode)));
	img[TEXT_OFF + 0x040] = 0xba;
	w32(img, TEXT_OFF + 0x041, TEXT_PTR(0x080 + sizeof(pcode)));
	img[TEXT_OFF + 0x045] = 0xb9;
	w32(img, TEXT_OFF + 0x046, 0x66000000);
	img[TEXT_OFF + 0x04a] = 0xff;
	img[TEXT_OFF + 0x04b] = 0xe1;

	// Entry 0: bad FormData magic -> skipped
	w32(img, DATA_OFF + 0x280 + 0x00, 0x50);
	w32(img, DATA_OFF + 0x280 + 0x40, 0x80);
	w32(img, DATA_OFF + 0x280 + 0x48, DATA_PTR(0x400));
	w16(img, DATA_OFF + 0x400, 0xdead);

	// Entry 1: valid header, corrupt designer property triggering fallback scan + truncated child record
	w32(img, DATA_OFF + 0x2d0 + 0x00, 0x50);
	w32(img, DATA_OFF + 0x2d0 + 0x40, 0x88);
	w32(img, DATA_OFF + 0x2d0 + 0x48, DATA_PTR(0x480));
	ut8 *f1 = img + DATA_OFF + 0x480;
	rz_write_le16(f1 + 0x00, 0xccff);
	rz_write_le16(f1 + 0x02, 0x0031);
	f1[0x61] = 0;
	rz_write_le16(f1 + 0x62, 1);
	f1[0x64] = 'F';
	f1[0x65] = 0;
	f1[0x66] = 13; // Form
	f1[0x67] = 0xfe; // unknown opcode followed by another unknown -> triggers fallback scan
	f1[0x68] = 0xfe;
	f1[0x69] = 0xff;
	f1[0x6a] = 0x01; // NewChild marker
	rz_write_le32(f1 + 0x6b, 0x10); // plausible 16B record
	f1[0x6f] = 1; // cid
	rz_write_le16(f1 + 0x70, 0x7fff); // truncated name_len -> parse_control_record rejects cleanly

	// Entry 2: struct_size == 0 -> stops table walk without looping
	w32(img, DATA_OFF + 0x320 + 0x00, 0);

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb6_gui_bad.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open malformed gui");
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "bin_structure malformed gui");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(strstr(yaml, "Name: \"F\""), "partial valid form preserved");
	free(yaml);
	rz_structured_data_free(sd);

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static bool test_vb5_pcode_and_native(void) {
	ut32 iat_msgbox = 0;
	ut8 *img = make_base_pe32(DATA_PTR(0x000), &iat_msgbox);
	mu_assert_notnull(img, "alloc image");
	// Switch imported runtime DLL from MSVBVM60.DLL to MSVBVM50.DLL (same 12-char length).
	wstr(img, DATA_OFF + 0x860, "MSVBVM50.DLL");

	// VBHeader at DATA+0x000 with VB5 runtime_build (4395 = VB5 SP3) and 1 form
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 4395);
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x040)); // sub_main
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // ProjectInfo
	w16(img, DATA_OFF + 0x044, 1); // form_count
	w32(img, DATA_OFF + 0x04c, DATA_PTR(0x280)); // gui_table

	// ProjectInfo at DATA+0x080 (P-code: native_code=0)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x100)); // ObjectTable

	// ObjectTable at DATA+0x100 (1 object)
	w16(img, DATA_OFF + 0x100 + 0x2a, 1);
	w32(img, DATA_OFF + 0x100 + 0x30, DATA_PTR(0x160));
	w32(img, DATA_OFF + 0x100 + 0x40, DATA_PTR(0x240));
	wstr(img, DATA_OFF + 0x240, "Vb5Proj");

	// PublicObject at DATA+0x160
	w32(img, DATA_OFF + 0x160 + 0x00, DATA_PTR(0x1a0));
	w32(img, DATA_OFF + 0x160 + 0x18, DATA_PTR(0x250));
	w32(img, DATA_OFF + 0x160 + 0x1c, 1);
	w32(img, DATA_OFF + 0x160 + 0x28, 0x18001);
	wstr(img, DATA_OFF + 0x250, "Module1");

	// ObjectInfo at DATA+0x1a0 with constant pool referencing rtcMsgBox IAT jmp stub
	w32(img, DATA_OFF + 0x1a0 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x1a0 + 0x18, DATA_PTR(0x160));
	w16(img, DATA_OFF + 0x1a0 + 0x20, 1);
	w32(img, DATA_OFF + 0x1a0 + 0x24, DATA_PTR(0x200));
	w16(img, DATA_OFF + 0x1a0 + 0x28, 1); // constants = 1
	w32(img, DATA_OFF + 0x1a0 + 0x34, DATA_PTR(0x220)); // pool

	// IAT jmp stub at TEXT+0x060: jmp dword ptr [iat_msgbox]
	img[TEXT_OFF + 0x060] = 0xff;
	img[TEXT_OFF + 0x061] = 0x25;
	w32(img, TEXT_OFF + 0x062, iat_msgbox);
	w32(img, DATA_OFF + 0x220, TEXT_PTR(0x060));

	// P-code Sub Main at TEXT+0x080
	const ut8 pcode[] = { 0xf4, 0x01, 0x14 };
	write_pcode_proc(img, 0x080, pcode, sizeof(pcode), DATA_PTR(0x1a0));
	w32(img, DATA_OFF + 0x200, TEXT_PTR(0x080 + sizeof(pcode)));
	// Sub Main thunk at TEXT+0x040
	img[TEXT_OFF + 0x040] = 0xba;
	w32(img, TEXT_OFF + 0x041, TEXT_PTR(0x080 + sizeof(pcode)));
	img[TEXT_OFF + 0x045] = 0xb9;
	w32(img, TEXT_OFF + 0x046, 0x66000000);
	img[TEXT_OFF + 0x04a] = 0xff;
	img[TEXT_OFF + 0x04b] = 0xe1;

	// Minimal FormData blob at DATA+0x300
	ut8 *fb = img + DATA_OFF + 0x300;
	rz_write_le16(fb + 0x00, 0xccff);
	rz_write_le16(fb + 0x02, 0x0031);
	size_t fp = 0x61;
	fp = append_u8(fb, fp, 0);
	fp = append_u16(fb, fp, 5);
	memcpy(fb + fp, "FrmV5", 6);
	fp += 6;
	fp = append_u8(fb, fp, 13);
	fp = append_ascii_prop(fb, fp, 1, "VB5 Caption");
	fp = append_u8(fb, fp, 0xff);
	fp = append_u8(fb, fp, 0x04);
	w32(img, DATA_OFF + 0x280 + 0x00, 0x50);
	w32(img, DATA_OFF + 0x280 + 0x40, (ut32)fp);
	w32(img, DATA_OFF + 0x280 + 0x48, DATA_PTR(0x300));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb5_pcode_test.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb5 pcode");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin handles vb5 pcode");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "vb5 pcode info");
	mu_assert_streq(info->machine, "Visual Basic 5 P-code", "vb5 machine");
	mu_assert_streq(info->lang, "vb", "vb5 lang");
	RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(sd, "vb5 pcode structure");
	char *yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(strstr(yaml, "ProjectName: \"Vb5Proj\""), "vb5 project name");
	mu_assert_notnull(strstr(yaml, "Runtime: \"VB5\""), "vb5 runtime marker");
	mu_assert_notnull(strstr(yaml, "Caption: \"VB5 Caption\""), "vb5 form caption");
	free(yaml);
	rz_structured_data_free(sd);
	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(find_symbol(syms, "Module1.Main", false), "vb5 Sub Main symbol");
	const RzBinSymbol *s_msgbox = find_symbol(syms, "rtcMsgBox", true);
	mu_assert_notnull(s_msgbox, "vb5 IAT thunk symbol");
	mu_assert_streq(s_msgbox->libname, "MSVBVM50.DLL", "vb5 IAT thunk libname");
	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	mu_assert_notnull(find_string(strings, "VB5 Caption"), "vb5 form string in iz");

	// Switch to VB5 native PE32 (native_code != 0, Sub Main = native code VA)
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w32(img, DATA_OFF + 0x080 + 0x20, DATA_PTR(0x260));
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x080));
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	opt.filename = "vb5_native_test.exe";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb5 native");
	mu_assert_streq(bf->o->plugin->name, "pe", "pe plugin handles vb5 native");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "vb5 native info");
	mu_assert_streq(info->lang, "vb", "vb5 native lang");
	sd = bf->o->plugin->bin_structure(bf);
	yaml = rz_structured_data_to_yaml(sd);
	mu_assert_notnull(strstr(yaml, "Runtime: \"VB5\""), "vb5 native runtime marker");
	mu_assert_notnull(strstr(yaml, "Mode: \"native\""), "vb5 native mode marker");
	mu_assert_notnull(strstr(yaml, "Caption: \"VB5 Caption\""), "vb5 native form caption");
	free(yaml);
	rz_structured_data_free(sd);
	strings = rz_bin_object_get_strings(bf->o);
	mu_assert_notnull(find_string(strings, "VB5 Caption"), "vb5 native form string in iz");

	// Negative test: PE importing MSVBVM50.DLL without VB5! header stays plain PE
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	memcpy(img + DATA_OFF + 0x000, "NOPE", 4);
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	opt.filename = "vb5_no_header.exe";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open plain msvbvm50 pe");
	mu_assert_streq(bf->o->plugin->name, "pe", "plain pe plugin");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_streq(info->lang, "vb", "plain msvbvm50 lang");
	sd = bf->o->plugin->bin_structure(bf);
	yaml = rz_structured_data_to_yaml(sd);
	mu_assert_null(strstr(yaml, "VB6:"), "no VB6 header without VB5! magic");
	free(yaml);
	rz_structured_data_free(sd);

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

static void write_vb5_short_pcode_thunk(ut8 *img, ut32 text_rel, ut32 proc_dsc_va) {
	ut32 o = TEXT_OFF + text_rel;
	img[o + 0] = 0x33; // xor eax, eax
	img[o + 1] = 0xc0;
	img[o + 2] = 0xba; // mov edx, proc_dsc_va
	w32(img, o + 3, proc_dsc_va);
	img[o + 7] = 0x68; // push MethCallEngine
	w32(img, o + 8, TEXT_PTR(0x10));
	img[o + 12] = 0xc3; // ret
}

static bool test_vb5_pcode_stale_methods_and_fallbacks(void) {
	ut8 *img = make_base_pe32(DATA_PTR(0x000), NULL);
	mu_assert_notnull(img, "alloc image");
	// Switch runtime import to MSVBVM50.DLL
	wstr(img, DATA_OFF + 0x860, "MSVBVM50.DLL");

	// VBHeader at DATA+0x000
	memcpy(img + DATA_OFF + 0x000, "VB5!", 4);
	w16(img, DATA_OFF + 0x004, 3724);
	w32(img, DATA_OFF + 0x02c, TEXT_PTR(0x020)); // Sub Main 12B ProcCallEngine thunk
	w32(img, DATA_OFF + 0x030, DATA_PTR(0x080)); // ProjectInfo

	// ProjectInfo at DATA+0x080 (P-code: native_code = 0)
	w32(img, DATA_OFF + 0x080 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x080 + 0x20, 0);

	// ObjectTable at DATA+0x100: 3 objects
	//   Obj[0]: stale/uncompiled slot with unmapped object_info=0x00902ae8 (skipped!)
	//   Obj[1]: Form1 with stale info->methods=0x05931db0 + 13B OptObjInfo.lpMethodLinkTable + 13B EventTable
	//   Obj[2]: ModBas (.bas module) with stale info->methods=0x069a7fc0 -> Sub Main + scanned ProcDscInfo
	w16(img, DATA_OFF + 0x100 + 0x2a, 3);
	w32(img, DATA_OFF + 0x100 + 0x30, DATA_PTR(0x160));
	w32(img, DATA_OFF + 0x100 + 0x40, DATA_PTR(0x480));

	// Obj[0]: stale unmapped object_info at DATA+0x160
	w32(img, DATA_OFF + 0x160 + 0x00, 0x00902ae8);
	w32(img, DATA_OFF + 0x160 + 0x18, DATA_PTR(0x490));
	w32(img, DATA_OFF + 0x160 + 0x28, 0x180c3);

	// Obj[1]: Form1 at DATA+0x190
	ut32 oinfo1 = DATA_PTR(0x200);
	w32(img, DATA_OFF + 0x190 + 0x00, oinfo1);
	w32(img, DATA_OFF + 0x190 + 0x18, DATA_PTR(0x4a0)); // "Form1"
	w32(img, DATA_OFF + 0x190 + 0x1c, 2);
	w32(img, DATA_OFF + 0x190 + 0x20, DATA_PTR(0x500)); // method_names[2]: ["SaveScore", NULL]
	w32(img, DATA_OFF + 0x190 + 0x28, 0x18083);

	// ObjInfo[1] at DATA+0x200 (stale unmapped methods pointer)
	w32(img, DATA_OFF + 0x200 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x200 + 0x0c, UT32_MAX);
	w32(img, DATA_OFF + 0x200 + 0x18, DATA_PTR(0x190));
	w16(img, DATA_OFF + 0x200 + 0x20, 2);
	w32(img, DATA_OFF + 0x200 + 0x24, 0x05931db0); // stale IDE heap pointer
	w32(img, DATA_OFF + 0x200 + 0x34, oinfo1 + 0x78);

	// OptObjInfo[1] at DATA+0x238: 1 control (Form, 13B Form_Load thunk) + 2 method links (13B thunks)
	w32(img, DATA_OFF + 0x238 + 0x20, 1);
	w32(img, DATA_OFF + 0x238 + 0x24, DATA_PTR(0x540)); // ControlInfo[1]
	w16(img, DATA_OFF + 0x238 + 0x28, 2);
	w16(img, DATA_OFF + 0x238 + 0x2a, 0x1b7);
	w32(img, DATA_OFF + 0x238 + 0x30, DATA_PTR(0x510)); // lpMethodLinkTable[2]

	// Obj[2]: ModBas at DATA+0x1c0 (.bas module without OptionalObjectInfo, stale unmapped methods)
	ut32 oinfo2 = DATA_PTR(0x280);
	w32(img, DATA_OFF + 0x1c0 + 0x00, oinfo2);
	w32(img, DATA_OFF + 0x1c0 + 0x18, DATA_PTR(0x4b0)); // "ModBas"
	w32(img, DATA_OFF + 0x1c0 + 0x1c, 2);
	w32(img, DATA_OFF + 0x1c0 + 0x28, 0x18001);

	w32(img, DATA_OFF + 0x280 + 0x04, DATA_PTR(0x100));
	w32(img, DATA_OFF + 0x280 + 0x0c, UT32_MAX);
	w32(img, DATA_OFF + 0x280 + 0x18, DATA_PTR(0x1c0));
	w16(img, DATA_OFF + 0x280 + 0x20, 2);
	w32(img, DATA_OFF + 0x280 + 0x24, 0x069a7fc0); // stale IDE heap pointer

	// Names & Form GUID
	wstr(img, DATA_OFF + 0x480, "Vb5Real");
	wstr(img, DATA_OFF + 0x490, "StaleForm");
	wstr(img, DATA_OFF + 0x4a0, "Form1");
	wstr(img, DATA_OFF + 0x4b0, "ModBas");
	wstr(img, DATA_OFF + 0x4c0, "SaveScore");
	wstr(img, DATA_OFF + 0x4d0, "Form");
	const ut8 guid_form[16] = { 0x3a, 0x4f, 0xad, 0x33, 0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93 };
	memcpy(img + DATA_OFF + 0x520, guid_form, 16);

	w32(img, DATA_OFF + 0x500 + 0, DATA_PTR(0x4c0)); // "SaveScore"
	w32(img, DATA_OFF + 0x500 + 4, 0); // unnamed -> renamed by 13B EventTable to Form1.Form_Load

	// 4 valid 4-byte-aligned P-code procedures in .text (each total_size = 24):
	//   Form1.SaveScore:  code TEXT+0x080 (4B), desc TEXT+0x084
	//   Form1.Form_Load:  code TEXT+0x0c0 (4B), desc TEXT+0x0c4
	//   ModBas.Main:      code TEXT+0x100 (4B), desc TEXT+0x104
	//   Corrupt overlap:  desc TEXT+0x120 claiming pcode_size=0x30 (0x0f0..0x120 overlaps ModBas.Main -> skipped!)
	//   ModBas.proc_1:    code TEXT+0x160 (4B), desc TEXT+0x164 (recovered by bounded backpointer scan!)
	const ut8 pcode4[4] = { 0x14, 0x00, 0x00, 0x00 };
	ut32 dsc_save = TEXT_PTR(0x084);
	ut32 dsc_load = TEXT_PTR(0x0c4);
	ut32 dsc_main = TEXT_PTR(0x104);
	ut32 dsc_bas1 = TEXT_PTR(0x164);

	write_pcode_proc(img, 0x080, pcode4, sizeof(pcode4), oinfo1);
	w16(img, TEXT_OFF + 0x084 + 10, 24);
	write_pcode_proc(img, 0x0c0, pcode4, sizeof(pcode4), oinfo1);
	w16(img, TEXT_OFF + 0x0c4 + 10, 24);
	write_pcode_proc(img, 0x100, pcode4, sizeof(pcode4), oinfo2);
	w16(img, TEXT_OFF + 0x104 + 10, 24);
	// Corrupt overlapping descriptor for ModBas at TEXT+0x120 (0x120 - 0x30 = 0x0f0 overlaps 0x100..0x104)
	w32(img, TEXT_OFF + 0x120 + 0, oinfo2);
	w16(img, TEXT_OFF + 0x120 + 8, 0x30);
	w16(img, TEXT_OFF + 0x120 + 10, 24);
	write_pcode_proc(img, 0x160, pcode4, sizeof(pcode4), oinfo2);
	w16(img, TEXT_OFF + 0x164 + 10, 24);

	// Sub Main 12B ProcCallEngine thunk at TEXT+0x020
	img[TEXT_OFF + 0x020] = 0xba;
	w32(img, TEXT_OFF + 0x021, dsc_main);
	img[TEXT_OFF + 0x025] = 0xb9;
	w32(img, TEXT_OFF + 0x026, TEXT_PTR(0x10));
	img[TEXT_OFF + 0x02a] = 0xff;
	img[TEXT_OFF + 0x02b] = 0xe1;

	// 13-byte VB5 thunks for Form1 at TEXT+0x200 and TEXT+0x220
	write_vb5_short_pcode_thunk(img, 0x200, dsc_save);
	write_vb5_short_pcode_thunk(img, 0x220, dsc_load);
	w32(img, DATA_OFF + 0x510 + 0, TEXT_PTR(0x200));
	w32(img, DATA_OFF + 0x510 + 4, TEXT_PTR(0x220));

	// ControlInfo[0] = Form (slot 6 = Form_Load -> 13B thunk TEXT+0x220)
	ut32 c0 = DATA_OFF + 0x540;
	w16(img, c0 + 0x00, 0x40);
	w16(img, c0 + 0x02, 7);
	w32(img, c0 + 0x08, DATA_PTR(0x520));
	w32(img, c0 + 0x18, DATA_PTR(0x580));
	w32(img, c0 + 0x20, DATA_PTR(0x4d0));
	w32(img, DATA_OFF + 0x580 + 0x04, DATA_PTR(0x540));
	w32(img, DATA_OFF + 0x580 + 0x08, oinfo1);
	w32(img, DATA_OFF + 0x580 + 0x18 + 6 * 4, TEXT_PTR(0x220));

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	RzBuffer *buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, UT64_MAX, 0, false);
	opt.filename = "vb5_real_fallback.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open vb5 with stale object/methods");
	mu_assert_streq(bf->o->plugin->name, "vb6", "vb6 plugin handles vb5 fallback");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_streq(info->machine, "Visual Basic 5 P-code", "vb5 machine");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	const RzBinSymbol *s_save = find_symbol(syms, "Form1.SaveScore", false);
	mu_assert_notnull(s_save, "Form1.SaveScore via 13B lpMethodLinkTable");
	mu_assert_eq(s_save->vaddr, TEXT_PTR(0x080), "SaveScore VA");
	const RzBinSymbol *s_load = find_symbol(syms, "Form1.Form_Load", false);
	mu_assert_notnull(s_load, "Form1.Form_Load via 13B EventTable");
	mu_assert_eq(s_load->vaddr, TEXT_PTR(0x0c0), "Form_Load VA");
	const RzBinSymbol *s_main = find_symbol(syms, "ModBas.Main", false);
	mu_assert_notnull(s_main, "ModBas.Main recovered despite corrupt overlap");
	mu_assert_eq(s_main->vaddr, TEXT_PTR(0x100), "ModBas.Main VA");
	const RzBinSymbol *s_bas1 = find_symbol(syms, "ModBas.proc_1", false);
	mu_assert_notnull(s_bas1, "ModBas.proc_1 recovered by ProcDscInfo backpointer scan");
	mu_assert_eq(s_bas1->vaddr, TEXT_PTR(0x160), "ModBas.proc_1 VA");

	// Entry point resolves to ModBas.Main
	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_eq(rz_pvector_len(entries), 1, "single entry");
	const RzBinAddr *entry = rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, TEXT_PTR(0x100), "entry0 is ModBas.Main");
	mu_assert_eq(dsc_bas1 - 4, TEXT_PTR(0x160), "sanity");

	// Negative test: if ALL PublicObjectDescriptor slots are stale/unmapped, reject cleanly to PE
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	w16(img, DATA_OFF + 0x100 + 0x2a, 1); // only Obj[0] (unmapped 0x00902ae8)
	buf = rz_buf_new_with_bytes(img, IMG_SIZE);
	opt.filename = "vb5_all_stale.exe";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open all-stale vb5 as pe");
	mu_assert_streq(bf->o->plugin->name, "pe", "all-stale vb5 rejected by vb6");

	rz_buf_free(buf);
	rz_bin_free(bin);
	rz_io_free(io);
	free(img);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_vb6_pcode_external_apis);
	mu_run_test(test_vb6_pcode_controls_and_events);
	mu_run_test(test_vb6_external_api_malformed);
	mu_run_test(test_vb6_import_deduplication);
	mu_run_test(test_vb6_native_pe_metadata);
	mu_run_test(test_vb6_native_com_usercontrol_and_export_stub);
	mu_run_test(test_vb6_gui_table_and_properties);
	mu_run_test(test_vb6_gui_table_malformed);
	mu_run_test(test_vb5_pcode_and_native);
	mu_run_test(test_vb5_pcode_stale_methods_and_fallbacks);
	return tests_passed != tests_run;
}

mu_main(all_tests)
