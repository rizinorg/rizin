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

int all_tests(void) {
	mu_run_test(test_vb6_pcode_external_apis);
	mu_run_test(test_vb6_pcode_controls_and_events);
	mu_run_test(test_vb6_external_api_malformed);
	mu_run_test(test_vb6_import_deduplication);
	return tests_passed != tests_run;
}

mu_main(all_tests)
