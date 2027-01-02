// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool test_itanium_vmi_offsets_and_rel_vtable(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_b(core->config, "io.cache", true);

	// Load real ELF64 binary to get valid .text/.rodata/.data.rel.ro/.got sections
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/elf-virtualtable", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open elf-virtualtable");
	rz_core_bin_load(core, "bins/elf/analysis/elf-virtualtable", UT64_MAX);
	rz_analysis_class_recover_all(core->analysis);

	// Verify existing standard Itanium classes still recover cleanly
	mu_assert_true(rz_analysis_class_exists(core->analysis, "A"), "class A exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "B"), "class B exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "C"), "class C exists");

	// Verify VtableInfo offset_to_top & VMI recovery using an in-memory multi-inheritance layout
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzPVector *secs = rz_bin_object_get_sections(obj);
	ut64 rodata_va = 0, text_va = 0;
	void **it;
	rz_pvector_foreach (secs, it) {
		RzBinSection *s = *it;
		if (!s->is_segment && !strcmp(s->name, ".rodata")) {
			rodata_va = s->vaddr;
		} else if (!s->is_segment && !strcmp(s->name, ".text")) {
			text_va = s->vaddr;
		}
	}
	rz_pvector_free(secs);
	mu_assert_neq(rodata_va, 0, "found .rodata");
	mu_assert_neq(text_va, 0, "found .text");

	// Write synthetic secondary Itanium vtable at rodata_va + 0x100 with offset_to_top = -16,
	// pointing to VMI typeinfo at rodata_va + 0x180 (bases: Base1 @ +0, Base2 @ +0x10)
	ut64 vt_pri = rodata_va + 0x100;
	ut64 vt_sec = rodata_va + 0x140;
	ut64 ti_der = rodata_va + 0x180;
	ut64 ti_b1 = rodata_va + 0x1d0;
	ut64 ti_b2 = rodata_va + 0x1f0;
	ut64 str_der = rodata_va + 0x210;
	ut64 str_b1 = rodata_va + 0x220;
	ut64 str_b2 = rodata_va + 0x230;

	ut8 tmp8[8];
	ut8 tmp4[4];
	// Type names
	rz_io_write_at(core->io, str_der, (const ut8 *)"7Derived", 9);
	rz_io_write_at(core->io, str_b1, (const ut8 *)"5Base1", 7);
	rz_io_write_at(core->io, str_b2, (const ut8 *)"5Base2", 7);

	// ti_b1 & ti_b2 (__class_type_info)
	rz_write_le64(tmp8, 0);
	rz_io_write_at(core->io, ti_b1, tmp8, 8);
	rz_write_le64(tmp8, str_b1);
	rz_io_write_at(core->io, ti_b1 + 8, tmp8, 8);
	rz_write_le64(tmp8, 0);
	rz_io_write_at(core->io, ti_b2, tmp8, 8);
	rz_write_le64(tmp8, str_b2);
	rz_io_write_at(core->io, ti_b2 + 8, tmp8, 8);

	// ti_der (__vmi_class_type_info: vptr=0, name=str_der, flags=0, count=2, [b1, 0x2], [b2, 0x1002])
	rz_write_le64(tmp8, 0);
	rz_io_write_at(core->io, ti_der, tmp8, 8);
	rz_write_le64(tmp8, str_der);
	rz_io_write_at(core->io, ti_der + 8, tmp8, 8);
	rz_write_le32(tmp4, 0); // vmi_flags
	rz_io_write_at(core->io, ti_der + 16, tmp4, 4);
	rz_write_le32(tmp4, 2); // vmi_base_count
	rz_io_write_at(core->io, ti_der + 20, tmp4, 4);
	rz_write_le64(tmp8, ti_b1);
	rz_io_write_at(core->io, ti_der + 24, tmp8, 8);
	rz_write_le64(tmp8, 0x0002); // public, offset 0
	rz_io_write_at(core->io, ti_der + 32, tmp8, 8);
	rz_write_le64(tmp8, ti_b2);
	rz_io_write_at(core->io, ti_der + 40, tmp8, 8);
	rz_write_le64(tmp8, (0x10ULL << 8) | 0x2); // public, offset +0x10
	rz_io_write_at(core->io, ti_der + 48, tmp8, 8);

	// Primary vtable (offset_to_top = 0, rtti = ti_der, slot0 = text_va, slot1 = 0 (pure virtual), slot2 = text_va + 8)
	rz_write_le64(tmp8, 0);
	rz_io_write_at(core->io, vt_pri - 16, tmp8, 8);
	rz_write_le64(tmp8, ti_der);
	rz_io_write_at(core->io, vt_pri - 8, tmp8, 8);
	rz_write_le64(tmp8, text_va);
	rz_io_write_at(core->io, vt_pri, tmp8, 8);
	rz_write_le64(tmp8, 0);
	rz_io_write_at(core->io, vt_pri + 8, tmp8, 8);
	rz_write_le64(tmp8, text_va + 8);
	rz_io_write_at(core->io, vt_pri + 16, tmp8, 8);

	// Secondary vtable (offset_to_top = -16, rtti = ti_der, slot0 = text_va + 16)
	rz_write_le64(tmp8, (ut64)(st64)-16);
	rz_io_write_at(core->io, vt_sec - 16, tmp8, 8);
	rz_write_le64(tmp8, ti_der);
	rz_io_write_at(core->io, vt_sec - 8, tmp8, 8);
	rz_write_le64(tmp8, text_va + 16);
	rz_io_write_at(core->io, vt_sec, tmp8, 8);

	RVTableContext ctx;
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable begin");
	RVTableInfo *vp = rz_analysis_vtable_parse_at(&ctx, vt_pri);
	RVTableInfo *vs = rz_analysis_vtable_parse_at(&ctx, vt_sec);
	mu_assert_notnull(vp, "parsed primary vtable");
	mu_assert_notnull(vs, "parsed secondary vtable");
	mu_assert_eq(rz_vector_len(&vp->methods), 2, "primary vtable skipped NULL pure-virtual slot and kept slot2");
	mu_assert_eq(rz_analysis_vtable_info_get_size(&ctx, vp), 24, "primary vtable size 3*8 including NULL slot");
	mu_assert_eq((st64)vs->offset_to_top, -16, "secondary vtable offset_to_top == -16");

	// Xref targeting the slot immediately after a NULL slot must stop vtable parsing
	mu_assert_true(rz_analysis_xrefs_set(core->analysis, text_va, vt_pri + 16, RZ_ANALYSIS_XREF_TYPE_DATA), "set xref");
	RVTableInfo *vp_xref = rz_analysis_vtable_parse_at(&ctx, vt_pri);
	mu_assert_notnull(vp_xref, "parsed primary vtable with xref");
	mu_assert_eq(rz_vector_len(&vp_xref->methods), 1, "xref across NULL slot stops vtable");
	mu_assert_eq(rz_analysis_vtable_info_get_size(&ctx, vp_xref), 8, "stopped vtable size 1*8");
	rz_analysis_vtable_info_free(vp_xref);

	RzList *vts = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
	rz_list_append(vts, vp);
	rz_list_append(vts, vs);
	rz_analysis_rtti_itanium_recover_all(&ctx, vts);
	rz_list_free(vts);

	mu_assert_true(rz_analysis_class_exists(core->analysis, "Derived"), "Derived recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Base1"), "Base1 auto-created");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Base2"), "Base2 auto-created");

	// Verify secondary vtable offset == 16
	RzVector *class_vts = rz_analysis_class_vtable_get_all(core->analysis, "Derived");
	mu_assert_notnull(class_vts, "Derived vtables");
	mu_assert_eq(rz_vector_len(class_vts), 2, "Derived has 2 vtables");
	bool saw_off_0 = false, saw_off_16 = false;
	RzAnalysisVTable *vt;
	rz_vector_foreach (class_vts, vt) {
		if (vt->addr == vt_pri && vt->offset == 0) {
			saw_off_0 = true;
		}
		if (vt->addr == vt_sec && vt->offset == 16) {
			saw_off_16 = true;
		}
	}
	rz_vector_free(class_vts);
	mu_assert_true(saw_off_0, "primary vtable offset 0");
	mu_assert_true(saw_off_16, "secondary vtable offset 16");

	// Verify VMI base offsets (Base1 @ 0, Base2 @ 16)
	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "Derived");
	mu_assert_notnull(bases, "Derived bases");
	mu_assert_eq(rz_vector_len(bases), 2, "Derived has 2 VMI bases");
	bool saw_b1 = false, saw_b2 = false;
	RzAnalysisBaseClass *bc;
	rz_vector_foreach (bases, bc) {
		if (RZ_STR_EQ(bc->class_name, "Base1") && bc->offset == 0) {
			saw_b1 = true;
		}
		if (RZ_STR_EQ(bc->class_name, "Base2") && bc->offset == 16) {
			saw_b2 = true;
		}
	}
	rz_vector_free(bases);
	mu_assert_true(saw_b1, "Base1 offset 0");
	mu_assert_true(saw_b2, "Base2 offset 16");

	rz_core_free(core);
	mu_end;
}

static bool test_msvc_mi_no_duplicate_and_direct_bases(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_b(core->config, "io.cache", true);

	RzCoreFile *fh = rz_core_file_open(core, "bins/pe/cpp_sample.exe", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open cpp_sample.exe");
	rz_core_bin_load(core, "bins/pe/cpp_sample.exe", UT64_MAX);
	rz_config_set(core->config, "analysis.cpp.abi", "msvc");

	// Find .rdata and .text sections in cpp_sample.exe (PE64)
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	RzPVector *secs = rz_bin_object_get_sections(obj);
	ut64 baddr = rz_bin_get_baddr(core->bin);
	ut64 rdata_va = 0, text_va = 0;
	void **it;
	rz_pvector_foreach (secs, it) {
		RzBinSection *s = *it;
		if (!s->is_segment && !strcmp(s->name, ".rdata")) {
			rdata_va = s->vaddr;
		} else if (!s->is_segment && !strcmp(s->name, ".text")) {
			text_va = s->vaddr;
		}
	}
	rz_pvector_free(secs);
	mu_assert_neq(rdata_va, 0, "found .rdata");
	mu_assert_neq(text_va, 0, "found .text");

	// Build 64-bit MSVC RTTI for: Leaf : Mid (Mid : BaseA, BaseB) with 2 COLs for Leaf (offset 0 and offset 16)
	ut64 base = rdata_va + 0x200;
	ut64 col1 = base + 0x00;
	ut64 col2 = base + 0x20;
	ut64 chd = base + 0x40;
	ut64 bca = base + 0x58;
	ut64 bcd0 = base + 0x70; // Leaf (num_contained=3)
	ut64 bcd1 = base + 0x90; // Mid  (num_contained=2, mdisp=0, pdisp=-1)
	ut64 bcd2 = base + 0xb0; // BaseA (num_contained=0, mdisp=0, pdisp=-1)
	ut64 bcd3 = base + 0xd0; // BaseB (num_contained=0, mdisp=16, pdisp=-1)
	ut64 td_leaf = base + 0x100;
	ut64 td_mid = base + 0x130;
	ut64 td_ba = base + 0x160;
	ut64 td_bb = base + 0x190;
	ut64 vt1 = base + 0x200;
	ut64 vt2 = base + 0x220;

	ut8 u8[8], u4[4];
	// Type descriptors
	rz_write_le64(u8, 0);
	rz_io_write_at(core->io, td_leaf, u8, 8);
	rz_io_write_at(core->io, td_leaf + 8, u8, 8);
	rz_io_write_at(core->io, td_leaf + 16, (const ut8 *)".?AVLeaf@@", 11);

	rz_io_write_at(core->io, td_mid, u8, 8);
	rz_io_write_at(core->io, td_mid + 8, u8, 8);
	rz_io_write_at(core->io, td_mid + 16, (const ut8 *)".?AVMid@@", 10);

	rz_io_write_at(core->io, td_ba, u8, 8);
	rz_io_write_at(core->io, td_ba + 8, u8, 8);
	rz_io_write_at(core->io, td_ba + 16, (const ut8 *)".?AVBaseA@@", 12);

	rz_io_write_at(core->io, td_bb, u8, 8);
	rz_io_write_at(core->io, td_bb + 8, u8, 8);
	rz_io_write_at(core->io, td_bb + 16, (const ut8 *)".?AVBaseB@@", 12);

	// COL1 (Leaf primary vtable @ offset 0)
	rz_write_le32(u4, 1);
	rz_io_write_at(core->io, col1 + 0, u4, 4);
	rz_write_le32(u4, 0); // vtable_offset = 0
	rz_io_write_at(core->io, col1 + 4, u4, 4);
	rz_io_write_at(core->io, col1 + 8, u4, 4);
	rz_write_le32(u4, (ut32)(td_leaf - baddr));
	rz_io_write_at(core->io, col1 + 12, u4, 4);
	rz_write_le32(u4, (ut32)(chd - baddr));
	rz_io_write_at(core->io, col1 + 16, u4, 4);
	rz_write_le32(u4, (ut32)(col1 - baddr));
	rz_io_write_at(core->io, col1 + 20, u4, 4);

	// COL2 (Leaf secondary vtable @ offset 16, same td_leaf!)
	rz_write_le32(u4, 1);
	rz_io_write_at(core->io, col2 + 0, u4, 4);
	rz_write_le32(u4, 16); // vtable_offset = 16
	rz_io_write_at(core->io, col2 + 4, u4, 4);
	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, col2 + 8, u4, 4);
	rz_write_le32(u4, (ut32)(td_leaf - baddr));
	rz_io_write_at(core->io, col2 + 12, u4, 4);
	rz_write_le32(u4, (ut32)(chd - baddr));
	rz_io_write_at(core->io, col2 + 16, u4, 4);
	rz_write_le32(u4, (ut32)(col2 - baddr));
	rz_io_write_at(core->io, col2 + 20, u4, 4);

	// CHD (4 entries in base_class_array)
	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, chd + 0, u4, 4);
	rz_write_le32(u4, 1); // multiple inheritance
	rz_io_write_at(core->io, chd + 4, u4, 4);
	rz_write_le32(u4, 4); // num_base_classes
	rz_io_write_at(core->io, chd + 8, u4, 4);
	rz_write_le32(u4, (ut32)(bca - baddr));
	rz_io_write_at(core->io, chd + 12, u4, 4);

	// Base class array (4 RVA32s)
	rz_write_le32(u4, (ut32)(bcd0 - baddr));
	rz_io_write_at(core->io, bca + 0, u4, 4);
	rz_write_le32(u4, (ut32)(bcd1 - baddr));
	rz_io_write_at(core->io, bca + 4, u4, 4);
	rz_write_le32(u4, (ut32)(bcd2 - baddr));
	rz_io_write_at(core->io, bca + 8, u4, 4);
	rz_write_le32(u4, (ut32)(bcd3 - baddr));
	rz_io_write_at(core->io, bca + 12, u4, 4);

	// Helper layout: td_rva, num_contained, mdisp, pdisp, vdisp, attrs
	ut64 bcds[4] = { bcd0, bcd1, bcd2, bcd3 };
	ut64 tds[4] = { td_leaf, td_mid, td_ba, td_bb };
	ut32 contained[4] = { 3, 2, 0, 0 };
	st32 mdisps[4] = { 0, 0, 0, 16 };
	for (int i = 0; i < 4; i++) {
		rz_write_le32(u4, (ut32)(tds[i] - baddr));
		rz_io_write_at(core->io, bcds[i] + 0, u4, 4);
		rz_write_le32(u4, contained[i]);
		rz_io_write_at(core->io, bcds[i] + 4, u4, 4);
		rz_write_le32(u4, (ut32)mdisps[i]);
		rz_io_write_at(core->io, bcds[i] + 8, u4, 4);
		rz_write_le32(u4, (ut32)-1); // pdisp = -1 (non-virtual)
		rz_io_write_at(core->io, bcds[i] + 12, u4, 4);
		rz_write_le32(u4, 0); // vdisp
		rz_io_write_at(core->io, bcds[i] + 16, u4, 4);
		rz_write_le32(u4, 0x40); // attrs
		rz_io_write_at(core->io, bcds[i] + 20, u4, 4);
	}

	// Vtables: [vt - 8] = COL, [vt] = func
	rz_write_le64(u8, col1);
	rz_io_write_at(core->io, vt1 - 8, u8, 8);
	rz_write_le64(u8, text_va + 0x10);
	rz_io_write_at(core->io, vt1, u8, 8);

	rz_write_le64(u8, col2);
	rz_io_write_at(core->io, vt2 - 8, u8, 8);
	rz_write_le64(u8, text_va + 0x20);
	rz_io_write_at(core->io, vt2, u8, 8);

	RVTableContext ctx;
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "msvc vtable begin");
	RVTableInfo *v1 = rz_analysis_vtable_parse_at(&ctx, vt1);
	RVTableInfo *v2 = rz_analysis_vtable_parse_at(&ctx, vt2);
	mu_assert_notnull(v1, "v1 parsed");
	mu_assert_notnull(v2, "v2 parsed");

	RzList *vts = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
	rz_list_append(vts, v1);
	rz_list_append(vts, v2);
	rz_analysis_rtti_msvc_recover_all(&ctx, vts);
	rz_list_free(vts);

	mu_assert_true(rz_analysis_class_exists(core->analysis, "Leaf"), "Leaf created");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "Leaf.1"), "no spurious Leaf.1 duplicate for secondary COL");

	// Leaf must have 2 vtables (offset 0 and offset 16)
	RzVector *leaf_vts = rz_analysis_class_vtable_get_all(core->analysis, "Leaf");
	mu_assert_eq(rz_vector_len(leaf_vts), 2, "Leaf has 2 merged vtables");
	bool has_vt0 = false, has_vt16 = false;
	RzAnalysisVTable *vt;
	rz_vector_foreach (leaf_vts, vt) {
		if (vt->addr == vt1 && vt->offset == 0) {
			has_vt0 = true;
		}
		if (vt->addr == vt2 && vt->offset == 16) {
			has_vt16 = true;
		}
	}
	rz_vector_free(leaf_vts);
	mu_assert_true(has_vt0, "Leaf primary vtable offset 0");
	mu_assert_true(has_vt16, "Leaf secondary vtable offset 16");

	// Leaf must have ONLY Mid as direct base (not BaseA/BaseB directly)
	RzVector *leaf_bases = rz_analysis_class_base_get_all(core->analysis, "Leaf");
	mu_assert_eq(rz_vector_len(leaf_bases), 1, "Leaf has 1 direct base (Mid)");
	RzAnalysisBaseClass *lb = rz_vector_index_ptr(leaf_bases, 0);
	mu_assert_streq(lb->class_name, "Mid", "Leaf direct base is Mid");
	rz_vector_free(leaf_bases);

	// Mid must have BaseA (@ 0) and BaseB (@ 16) from recursive subtree recovery
	RzVector *mid_bases = rz_analysis_class_base_get_all(core->analysis, "Mid");
	mu_assert_eq(rz_vector_len(mid_bases), 2, "Mid has 2 direct bases (BaseA, BaseB)");
	bool has_ba = false, has_bb = false;
	RzAnalysisBaseClass *mb;
	rz_vector_foreach (mid_bases, mb) {
		if (RZ_STR_EQ(mb->class_name, "BaseA") && mb->offset == 0) {
			has_ba = true;
		}
		if (RZ_STR_EQ(mb->class_name, "BaseB") && mb->offset == 16) {
			has_bb = true;
		}
	}
	rz_vector_free(mid_bases);
	mu_assert_true(has_ba, "Mid -> BaseA @ 0");
	mu_assert_true(has_bb, "Mid -> BaseB @ 16");

	// Non-zero parent mdisp + invalid TD inside subtree:
	// Leaf2 : Mid2 (mdisp=0x10, contained=3) [BadBase (invalid), SubA (mdisp=0x10), SubB (mdisp=0x20)], Right (mdisp=0x30)
	ut64 base2 = rdata_va + 0x500;
	ut64 col3 = base2 + 0x00;
	ut64 chd2 = base2 + 0x20;
	ut64 bca2 = base2 + 0x38;
	ut64 bcd2s[6] = {
		base2 + 0x60, base2 + 0x80, base2 + 0xa0,
		base2 + 0xc0, base2 + 0xe0, base2 + 0x100
	};
	ut64 td_l2 = base2 + 0x130;
	ut64 td_m2 = base2 + 0x160;
	ut64 td_bad = base2 + 0x190;
	ut64 td_sa = base2 + 0x1c0;
	ut64 td_sb = base2 + 0x1f0;
	ut64 td_rt = base2 + 0x220;
	ut64 vt3 = base2 + 0x260;

	rz_write_le64(u8, 0);
	const char *names2[6] = { ".?AVLeaf2@@", ".?AVMid2@@", NULL, ".?AVSubA@@", ".?AVSubB@@", ".?AVRight@@" };
	ut64 tds2[6] = { td_l2, td_m2, td_bad, td_sa, td_sb, td_rt };
	for (int i = 0; i < 6; i++) {
		rz_io_write_at(core->io, tds2[i], u8, 8);
		rz_io_write_at(core->io, tds2[i] + 8, u8, 8);
		if (names2[i]) {
			rz_io_write_at(core->io, tds2[i] + 16, (const ut8 *)names2[i], strlen(names2[i]) + 1);
		} else {
			ut8 inv = 0xff;
			rz_io_write_at(core->io, tds2[i] + 16, &inv, 1);
		}
	}
	rz_write_le32(u4, 1);
	rz_io_write_at(core->io, col3 + 0, u4, 4);
	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, col3 + 4, u4, 4);
	rz_io_write_at(core->io, col3 + 8, u4, 4);
	rz_write_le32(u4, (ut32)(td_l2 - baddr));
	rz_io_write_at(core->io, col3 + 12, u4, 4);
	rz_write_le32(u4, (ut32)(chd2 - baddr));
	rz_io_write_at(core->io, col3 + 16, u4, 4);
	rz_write_le32(u4, (ut32)(col3 - baddr));
	rz_io_write_at(core->io, col3 + 20, u4, 4);

	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, chd2 + 0, u4, 4);
	rz_write_le32(u4, 1);
	rz_io_write_at(core->io, chd2 + 4, u4, 4);
	rz_write_le32(u4, 6);
	rz_io_write_at(core->io, chd2 + 8, u4, 4);
	rz_write_le32(u4, (ut32)(bca2 - baddr));
	rz_io_write_at(core->io, chd2 + 12, u4, 4);

	ut32 contained2[6] = { 5, 3, 0, 0, 0, 0 };
	st32 mdisps2[6] = { 0, 0x10, 0x10, 0x10, 0x20, 0x30 };
	for (int i = 0; i < 6; i++) {
		rz_write_le32(u4, (ut32)(bcd2s[i] - baddr));
		rz_io_write_at(core->io, bca2 + i * 4, u4, 4);
		rz_write_le32(u4, (ut32)(tds2[i] - baddr));
		rz_io_write_at(core->io, bcd2s[i] + 0, u4, 4);
		rz_write_le32(u4, contained2[i]);
		rz_io_write_at(core->io, bcd2s[i] + 4, u4, 4);
		rz_write_le32(u4, (ut32)mdisps2[i]);
		rz_io_write_at(core->io, bcd2s[i] + 8, u4, 4);
		rz_write_le32(u4, (ut32)-1);
		rz_io_write_at(core->io, bcd2s[i] + 12, u4, 4);
		rz_write_le32(u4, 0);
		rz_io_write_at(core->io, bcd2s[i] + 16, u4, 4);
		rz_write_le32(u4, 0x40);
		rz_io_write_at(core->io, bcd2s[i] + 20, u4, 4);
	}
	rz_write_le64(u8, col3);
	rz_io_write_at(core->io, vt3 - 8, u8, 8);
	rz_write_le64(u8, text_va + 0x30);
	rz_io_write_at(core->io, vt3, u8, 8);

	RVTableInfo *v3 = rz_analysis_vtable_parse_at(&ctx, vt3);
	mu_assert_notnull(v3, "v3 parsed");
	RzList *vts2 = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
	rz_list_append(vts2, v3);
	rz_analysis_rtti_msvc_recover_all(&ctx, vts2);
	rz_list_free(vts2);

	RzVector *l2_bases = rz_analysis_class_base_get_all(core->analysis, "Leaf2");
	mu_assert_eq(rz_vector_len(l2_bases), 2, "Leaf2 has 2 direct bases (Mid2, Right) despite invalid TD");
	bool has_m2 = false, has_rt = false;
	rz_vector_foreach (l2_bases, mb) {
		if (RZ_STR_EQ(mb->class_name, "Mid2") && mb->offset == 0x10) {
			has_m2 = true;
		}
		if (RZ_STR_EQ(mb->class_name, "Right") && mb->offset == 0x30) {
			has_rt = true;
		}
	}
	rz_vector_free(l2_bases);
	mu_assert_true(has_m2, "Leaf2 -> Mid2 @ 0x10");
	mu_assert_true(has_rt, "Leaf2 -> Right @ 0x30");

	RzVector *m2_bases = rz_analysis_class_base_get_all(core->analysis, "Mid2");
	mu_assert_eq(rz_vector_len(m2_bases), 2, "Mid2 has 2 direct bases (SubA, SubB)");
	bool has_sa = false, has_sb = false;
	rz_vector_foreach (m2_bases, mb) {
		if (RZ_STR_EQ(mb->class_name, "SubA") && mb->offset == 0) {
			has_sa = true;
		}
		if (RZ_STR_EQ(mb->class_name, "SubB") && mb->offset == 0x10) {
			has_sb = true;
		}
	}
	rz_vector_free(m2_bases);
	mu_assert_true(has_sa, "Mid2 -> SubA @ 0 (parent-relative)");
	mu_assert_true(has_sb, "Mid2 -> SubB @ 0x10 (parent-relative)");

	rz_core_free(core);
	mu_end;
}

static bool test_stripped_objc_superclass_recovery(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/mach0/hello-macos-arm64-objc-stubs-stripped", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open stripped objc mach0");
	rz_core_bin_load(core, "bins/mach0/hello-macos-arm64-objc-stubs-stripped", UT64_MAX);
	rz_analysis_class_recover_all(core->analysis);

	// Stripped ObjC binary has classes with NSObject superclass in __objc_classlist
	RzPVector *classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_notnull(classes, "classes recovered");
	bool found_base_link = false;
	void **it;
	rz_pvector_foreach (classes, it) {
		SdbKv *kv = *it;
		RzVector *bases = rz_analysis_class_base_get_all(core->analysis, sdbkv_key(kv));
		if (bases && !rz_vector_empty(bases)) {
			found_base_link = true;
		}
		rz_vector_free(bases);
	}
	rz_pvector_free(classes);
	mu_assert_true(found_base_link, "stripped ObjC superclass inheritance recovered");

	rz_core_free(core);
	mu_end;
}

static bool test_clang_relative_vtable_recovery(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_b(core->config, "io.cache", true);

	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/elf-virtualtable", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open elf-virtualtable");
	rz_core_bin_load(core, "bins/elf/analysis/elf-virtualtable", UT64_MAX);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	RzPVector *secs = rz_bin_object_get_sections(obj);
	RzBinSection *rodata_sec = NULL;
	ut64 rodata_va = 0, rodata_sz = 0, text_va = 0;
	void **it;
	rz_pvector_foreach (secs, it) {
		RzBinSection *s = *it;
		if (!s->is_segment && !strcmp(s->name, ".rodata")) {
			rodata_sec = s;
			rodata_va = s->vaddr;
			rodata_sz = s->vsize;
		} else if (!s->is_segment && !strcmp(s->name, ".text")) {
			text_va = s->vaddr;
		}
	}
	rz_pvector_free(secs);
	mu_assert_notnull(rodata_sec, "found .rodata section");
	mu_assert_neq(rodata_va, 0, "found .rodata");
	mu_assert_neq(text_va, 0, "found .text");

	// Zero .rodata, then add a standard-vtable false positive alongside the relative vtable
	ut8 *zeros = calloc(1, (size_t)rodata_sz);
	rz_io_write_at(core->io, rodata_va, zeros, rodata_sz);
	free(zeros);

	// Place typeinfo (__class_type_info) at rodata_va + 0x80 and name at rodata_va + 0xc0
	ut64 ti = rodata_va + 0x80;
	ut64 tname = rodata_va + 0xc0;
	ut64 ti_vt = rodata_va + 0x140;
	ut64 vt = rodata_va + 0x20;
	ut64 std_fp = rodata_va + 0x100;
	ut8 u8[8], u4[4];
	rz_io_write_at(core->io, tname, (const ut8 *)"6RelCls", 8);
	// Relative-ABI typeinfo vtable has an 8-byte header (2 * int32)
	rz_flag_set(core->flags, "_ZTVN10__cxxabiv117__class_type_infoE", ti_vt, 1);
	rz_write_le64(u8, ti_vt + 8);
	rz_io_write_at(core->io, ti, u8, 8);
	rz_write_le64(u8, tname);
	rz_io_write_at(core->io, ti + 8, u8, 8);
	// Standard-vtable false positive [0, 0, text_va + 0x10] must not disable relative-vtable scan
	rz_write_le64(u8, text_va + 0x10);
	rz_io_write_at(core->io, std_fp, u8, 8);

	// Write relative vtable at vt: [vt-8]=0, [vt-4]=(ti-vt), [vt+0]=(text_va-vt), [vt+4]=0 (pure), [vt+8]=(text_va+8-vt)
	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, vt - 8, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(ti - vt));
	rz_io_write_at(core->io, vt - 4, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(text_va - vt));
	rz_io_write_at(core->io, vt, u4, 4);
	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, vt + 4, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(text_va + 8 - vt));
	rz_io_write_at(core->io, vt + 8, u4, 4);

	RVTableContext ctx;
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable begin");
	RzList *vts = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vts, "found relative vtable");
	RVTableInfo *rel_vt = NULL;
	ut32 rel_count = 0;
	RzListIter *vit;
	RVTableInfo *vcur;
	rz_list_foreach (vts, vit, vcur) {
		if (vcur->is_relative) {
			rel_vt = vcur;
			rel_count++;
		}
	}
	mu_assert_eq(rel_count, 1, "exactly 1 relative vtable");
	mu_assert_notnull(rel_vt, "relative vtable present");
	mu_assert_eq(rel_vt->saddr, vt, "relative vtable addr");
	mu_assert_eq(rz_vector_len(&rel_vt->methods), 2, "2 methods across pure-virtual slot");
	mu_assert_eq(rz_analysis_vtable_info_get_size(&ctx, rel_vt), 12, "relative vtable size 3*4 including NULL slot");

	rz_analysis_rtti_itanium_recover_all(&ctx, vts);
	rz_list_free(vts);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "RelCls"), "RelCls recovered from relative vtable");

	// Guard against 64-bit wraparound in relative-vtable section bounds
	ut64 saved_va = rodata_sec->vaddr;
	ut64 saved_sz = rodata_sec->vsize;
	rodata_sec->vaddr = UT64_MAX - 3;
	rodata_sec->vsize = 16;
	rz_list_free(rz_analysis_vtable_search(&ctx));
	rodata_sec->vaddr = UT64_MAX - 15;
	rodata_sec->vsize = 16;
	rz_list_free(rz_analysis_vtable_search(&ctx));
	rodata_sec->vaddr = saved_va;
	rodata_sec->vsize = saved_sz;

	rz_core_free(core);
	mu_end;
}

static bool (*test_orig_read_addr)(RzAnalysis *analysis, ut64 addr, ut64 *buf) = NULL;
static size_t test_custom_read_calls = 0;

static bool test_custom_read_addr_wrap(RzAnalysis *analysis, ut64 addr, ut64 *buf) {
	test_custom_read_calls++;
	return test_orig_read_addr(analysis, addr, buf);
}

static bool test_clang_relative_vtable_rebased_and_chunked(void) {
	// 1. Rebased ELF64 binary (baddr_shift != 0) + custom read_addr fallback
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_b(core->config, "io.cache", true);

	const ut64 baddr = 0x10000000;
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/elf-virtualtable", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open rebased elf-virtualtable");
	rz_core_bin_load(core, "bins/elf/analysis/elf-virtualtable", baddr);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	mu_assert_neq(obj->baddr_shift, 0, "rebased binary has non-zero baddr_shift");

	RzPVector *secs = rz_bin_object_get_sections(obj);
	ut64 rodata_va = 0, rodata_sz = 0, text_va = 0;
	void **it;
	rz_pvector_foreach (secs, it) {
		RzBinSection *s = *it;
		if (!s->is_segment && RZ_STR_EQ(s->name, ".rodata")) {
			rodata_va = rz_bin_object_addr_with_base(obj, s->vaddr);
			rodata_sz = s->vsize;
		} else if (!s->is_segment && RZ_STR_EQ(s->name, ".text")) {
			text_va = rz_bin_object_addr_with_base(obj, s->vaddr);
		}
	}
	rz_pvector_free(secs);
	mu_assert_neq(rodata_va, 0, "found rebased .rodata");
	mu_assert_neq(text_va, 0, "found rebased .text");
	mu_assert_true(rodata_sz >= 0x90, "rodata large enough");

	ut8 *zeros = calloc(1, (size_t)rodata_sz);
	mu_assert_notnull(zeros, "alloc zeros");
	rz_io_write_at(core->io, rodata_va, zeros, rodata_sz);
	free(zeros);

	ut64 vt = rodata_va + 0x20;
	ut64 ti = rodata_va + 0x40;
	ut64 tname = rodata_va + 0x60;
	ut64 ti_vt = rodata_va + 0x80;
	ut8 u8[8], u4[4];
	rz_io_write_at(core->io, tname, (const ut8 *)"10RebasedRel", 13);
	rz_flag_set(core->flags, "_ZTVN10__cxxabiv117__class_type_infoE", ti_vt, 1);
	rz_write_le64(u8, ti_vt + 8);
	rz_io_write_at(core->io, ti, u8, 8);
	rz_write_le64(u8, tname);
	rz_io_write_at(core->io, ti + 8, u8, 8);

	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, vt - 8, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(ti - vt));
	rz_io_write_at(core->io, vt - 4, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(text_va - vt));
	rz_io_write_at(core->io, vt, u4, 4);

	RVTableContext ctx;
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable begin");
	RzList *vts = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vts, "found rebased relative vtable");
	bool found_rebased = false;
	RzListIter *vit;
	RVTableInfo *vcur;
	rz_list_foreach (vts, vit, vcur) {
		if (vcur->is_relative && vcur->saddr == vt) {
			found_rebased = true;
		}
	}
	mu_assert_true(found_rebased, "rebased relative vtable discovered via chunked scan");
	rz_analysis_rtti_itanium_recover_all(&ctx, vts);
	rz_list_free(vts);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "RebasedRel"), "RebasedRel recovered");

	// Custom read_addr forces unbuffered fallback path and must find the same relative vtable
	test_orig_read_addr = ctx.read_addr;
	test_custom_read_calls = 0;
	ctx.read_addr = test_custom_read_addr_wrap;
	vts = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vts, "custom read_addr fallback found rebased relative vtable");
	mu_assert_true(test_custom_read_calls > 0, "custom read_addr callback invoked");
	found_rebased = false;
	rz_list_foreach (vts, vit, vcur) {
		if (vcur->is_relative && vcur->saddr == vt) {
			found_rebased = true;
		}
	}
	rz_list_free(vts);
	mu_assert_true(found_rebased, "custom read_addr fallback recovered relative vtable");
	rz_core_free(core);

	// 2. Relative vtable header straddling the 64 KiB chunk boundary
	core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new chunk boundary");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set(core->config, "analysis.cpp.abi", "itanium");
	fh = rz_core_file_open(core, "malloc://0x14000", RZ_PERM_RWX, 0);
	mu_assert_notnull(fh, "open malloc://0x14000");
	rz_core_bin_load(core, "malloc://0x14000", 0);
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions bopt;
		rz_bin_options_init(&bopt, fh->fd, 0, 0, false);
		bopt.filename = "synthetic_rel_chunk";
		rz_bin_open_io(core->bin, &bopt);
		bf = rz_bin_cur(core->bin);
	}
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_notnull(bf->o, "cur binobj");
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}

	const ut64 syn_text = 0x1000;
	const ut64 syn_rodata = 0x2000;
	const ut64 syn_rodata_sz = 0x12000;
	RzBinSection *s_text = RZ_NEW0(RzBinSection);
	RzBinSection *s_ro = RZ_NEW0(RzBinSection);
	mu_assert_notnull(s_text, "alloc .text");
	mu_assert_notnull(s_ro, "alloc .rodata");
	s_text->name = rz_str_dup(".text");
	s_text->vaddr = syn_text;
	s_text->size = 0x1000;
	s_text->vsize = 0x1000;
	s_text->perm = RZ_PERM_RX;
	s_ro->name = rz_str_dup(".rodata");
	s_ro->vaddr = syn_rodata;
	s_ro->size = syn_rodata_sz;
	s_ro->vsize = syn_rodata_sz;
	s_ro->perm = RZ_PERM_R;
	rz_pvector_push(bf->o->sections, s_text);
	rz_pvector_push(bf->o->sections, s_ro);

	// Place off_to_top at syn_rodata + 0xfff8, rtti_rel at +0xfffc, slot0 at +0x10000 (straddles 64 KiB boundary)
	const ut64 bvt = syn_rodata + 0x10000;
	const ut64 bti = syn_rodata + 0x10080;
	const ut64 bname = syn_rodata + 0x100c0;
	rz_io_write_at(core->io, bname, (const ut8 *)"11BoundaryRel", 14);
	rz_write_le64(u8, 0);
	rz_io_write_at(core->io, bti, u8, 8);
	rz_write_le64(u8, bname);
	rz_io_write_at(core->io, bti + 8, u8, 8);

	rz_write_le32(u4, 0);
	rz_io_write_at(core->io, bvt - 8, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(bti - bvt));
	rz_io_write_at(core->io, bvt - 4, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(syn_text + 0x20 - bvt));
	rz_io_write_at(core->io, bvt, u4, 4);
	rz_write_le32(u4, (ut32)(st32)(syn_text + 0x40 - bvt));
	rz_io_write_at(core->io, bvt + 4, u4, 4);

	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "chunk boundary vtable begin");
	vts = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vts, "found chunk-boundary relative vtable");
	bool found_boundary = false;
	rz_list_foreach (vts, vit, vcur) {
		if (vcur->is_relative && vcur->saddr == bvt && rz_vector_len(&vcur->methods) == 2) {
			found_boundary = true;
		}
	}
	rz_list_free(vts);
	mu_assert_true(found_boundary, "relative vtable straddling 64 KiB chunk boundary recovered");

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_itanium_vmi_offsets_and_rel_vtable);
	mu_run_test(test_clang_relative_vtable_recovery);
	mu_run_test(test_clang_relative_vtable_rebased_and_chunked);
	mu_run_test(test_msvc_mi_no_duplicate_and_direct_bases);
	mu_run_test(test_stripped_objc_superclass_recovery);
	return tests_passed != tests_run;
}

mu_main(all_tests)
