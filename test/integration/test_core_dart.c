// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static size_t write_dart_snapshot(ut8 *dst, ut64 payload_sz, ut64 kind, const char *vhash,
	const char *features, const char *extra_uris) {
	rz_write_le32(dst, 0xdcdcf5f5U);
	rz_write_le64(dst + 4, payload_sz);
	rz_write_le64(dst + 12, kind);
	memcpy(dst + 20, vhash, 32);
	size_t flen = strlen(features);
	memcpy(dst + 52, features, flen + 1);
	size_t pos = 52 + flen + 1;
	// Clustered stream header (base-128 with terminator >= 128): base=12, objs=42, clusters=5
	dst[pos++] = 128 + 12;
	dst[pos++] = 128 + 42;
	dst[pos++] = 128 + 5;
	if (extra_uris) {
		size_t ulen = strlen(extra_uris);
		memcpy(dst + pos, extra_uris, ulen + 1);
		pos += ulen + 1;
	}
	return pos;
}

static bool test_dart_aot_snapshot_and_cli(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/nim/chatserver-dbg", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open elf fixture");
	rz_core_bin_load(core, "bins/nim/chatserver-dbg", UT64_MAX);
	rz_config_set_b(core->config, "io.cache", true);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	RzBinSection *ro_sec = NULL;
	ut64 ro_va = 0, text_va = 0;
	void **sit;
	rz_pvector_foreach (secs, sit) {
		RzBinSection *s = *sit;
		if (!s || s->is_segment || !s->name) {
			continue;
		}
		if (!strcmp(s->name, ".rodata")) {
			ro_sec = s;
			ro_va = s->vaddr;
		} else if (!strcmp(s->name, ".text")) {
			text_va = s->vaddr;
		}
	}
	mu_assert("found .rodata and .text", ro_sec && ro_va != 0 && text_va != 0);

	ut8 snap_buf[512] = { 0 };
	size_t vm_len = write_dart_snapshot(snap_buf, 0x100, 3,
		"839937ddd3133a1c0758aeeefce5448c",
		"product arm64 compressed-pointers",
		"dart:core dart:io package:myapp/main.dart");
	rz_io_write_at(core->io, ro_va, snap_buf, (int)vm_len);

	// GNU build-id note at ro_va + 0x120
	ut8 bid[32] = { 4, 0, 0, 0, 16, 0, 0, 0, 3, 0, 0, 0, 'G', 'N', 'U', 0,
		0x4b, 0x70, 0x26, 0xf5, 0x1f, 0xba, 0x33, 0x58,
		0x3a, 0x81, 0xde, 0x18, 0x9d, 0x33, 0x0e, 0x4b };
	rz_io_write_at(core->io, ro_va + 0x120, bid, sizeof(bid));

	// Instructions image header at text_va
	ut8 ihdr[16] = { 0 };
	rz_write_le64(ihdr, 0x17110);
	rz_write_le64(ihdr + 8, 0x40);
	rz_io_write_at(core->io, text_va, ihdr, sizeof(ihdr));

	// First test stripped magic-scan fallback (before adding symbols) with io.ff disabled
	rz_config_set_b(core->config, "io.ff", false);
	RzCoreDartInfo *fallback = rz_core_dart_parse(core);
	mu_assert_notnull(fallback, "stripped magic-scan fallback succeeded");
	mu_assert_notnull(fallback->vm_data, "fallback vm_data parsed");
	mu_assert_streq(fallback->vm_data->version_hash, "839937ddd3133a1c0758aeeefce5448c", "version_hash");
	mu_assert_eq(fallback->vm_data->num_objects, 42, "clustered num_objects");
	rz_core_dart_info_free(fallback);

	// Fallback skips sec->size == 0 (NOBITS) and clamps vsize > 16 MiB instead of skipping
	ut64 orig_ro_sz = ro_sec->size;
	ut64 orig_ro_vsz = ro_sec->vsize;
	ro_sec->size = 0;
	mu_assert_null(rz_core_dart_parse(core), "sec->size == 0 skipped in fallback scan");
	ro_sec->size = 0x200;
	ro_sec->vsize = 20U * 1024U * 1024U;
	fallback = rz_core_dart_parse(core);
	mu_assert_notnull(fallback, "large vsize clamped in fallback scan");
	rz_core_dart_info_free(fallback);
	ro_sec->size = orig_ro_sz;
	ro_sec->vsize = orig_ro_vsz;
	rz_config_set_b(core->config, "io.ff", true);

	// Now add official _kDart* symbols and test full symbol + CLI path
	RzBinSymbol *s_vm = RZ_NEW0(RzBinSymbol);
	s_vm->name = rz_str_dup("_kDartVmSnapshotData");
	s_vm->vaddr = ro_va;
	s_vm->size = vm_len;
	rz_pvector_push(obj->symbols, s_vm);

	RzBinSymbol *s_vi = RZ_NEW0(RzBinSymbol);
	s_vi->name = rz_str_dup("_kDartVmSnapshotInstructions");
	s_vi->vaddr = text_va;
	rz_pvector_push(obj->symbols, s_vi);

	RzBinSymbol *s_bid = RZ_NEW0(RzBinSymbol);
	s_bid->name = rz_str_dup("_kDartSnapshotBuildId");
	s_bid->vaddr = ro_va + 0x120;
	s_bid->size = 32;
	rz_pvector_push(obj->symbols, s_bid);

	char *out = rz_core_cmd_str(core, "aald");
	mu_assert_notnull(out, "aald output");
	mu_assert_notnull(strstr(out, "kind=kFullAOT"), "aald kind");
	mu_assert_notnull(strstr(out, "package:myapp/main.dart"), "aald package URI");
	mu_assert_notnull(strstr(out, "4b7026f51fba33583a81de189d330e4b"), "aald build_id");
	free(out);

	char *json = rz_core_cmd_str(core, "aaldj");
	mu_assert_notnull(json, "aaldj output");
	mu_assert_notnull(strstr(json, "\"version_hash\":\"839937ddd3133a1c0758aeeefce5448c\""), "aaldj hash");
	mu_assert_notnull(strstr(json, "\"libraries\":["), "aaldj libraries");
	free(json);

	mu_assert_notnull(rz_flag_get(core->flags, "dart.vm.data"), "dart.vm.data flag");
	mu_assert_notnull(rz_flag_get(core->flags, "dart.vm.instructions"), "dart.vm.instructions flag");

	// Unsized 20-byte SHA-1 GNU build-id note (sym_size == 0)
	ut8 bid_sha1[36] = { 4, 0, 0, 0, 20, 0, 0, 0, 3, 0, 0, 0, 'G', 'N', 'U', 0,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
		0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14 };
	rz_io_write_at(core->io, ro_va + 0x160, bid_sha1, sizeof(bid_sha1));
	s_bid->vaddr = ro_va + 0x160;
	s_bid->size = 0;
	RzCoreDartInfo *info = rz_core_dart_parse(core);
	mu_assert_notnull(info, "parse with unsized sha1 build_id");
	mu_assert_streq(info->build_id, "0102030405060708090a0b0c0d0e0f1011121314", "unsized sha1 build_id");
	rz_core_dart_info_free(info);

	// Wrong note type (4 instead of 3) is rejected
	bid_sha1[8] = 4;
	rz_io_write_at(core->io, ro_va + 0x160, bid_sha1, sizeof(bid_sha1));
	info = rz_core_dart_parse(core);
	mu_assert_notnull(info, "parse with invalid note type");
	mu_assert_null(info->build_id, "invalid note type rejected");
	rz_core_dart_info_free(info);
	bid_sha1[8] = 3;

	// Non-NUL-terminated GNU name is rejected
	bid_sha1[15] = 'X';
	rz_io_write_at(core->io, ro_va + 0x160, bid_sha1, sizeof(bid_sha1));
	info = rz_core_dart_parse(core);
	mu_assert_notnull(info, "parse with non-NUL GNU name");
	mu_assert_null(info->build_id, "non-NUL GNU name rejected");
	rz_core_dart_info_free(info);
	bid_sha1[15] = 0;

	// Truncated read at mapping boundary (24 bytes available < 16 + 20) is rejected
	ut64 trunc_va = 0x70000000ULL;
	RzIODesc *td = rz_io_open_at(core->io, "malloc://0x18", RZ_PERM_RW, 0, trunc_va, NULL);
	mu_assert_notnull(td, "open isolated 24-byte map");
	rz_io_write_at(core->io, trunc_va, bid_sha1, 24);
	s_bid->vaddr = trunc_va;
	s_bid->size = 0;
	info = rz_core_dart_parse(core);
	mu_assert_notnull(info, "parse with truncated build_id");
	mu_assert_null(info->build_id, "truncated build_id rejected");
	rz_core_dart_info_free(info);

	// 10th-byte varint overflow (b = 130 at shift 63) is rejected
	ut8 ovf_buf[128] = { 0 };
	rz_write_le32(ovf_buf, 0xdcdcf5f5U);
	rz_write_le64(ovf_buf + 4, 0x80);
	rz_write_le64(ovf_buf + 12, 3);
	memcpy(ovf_buf + 20, "839937ddd3133a1c0758aeeefce5448c", 32);
	ovf_buf[52] = '\0';
	memset(ovf_buf + 53, 0x7f, 9);
	ovf_buf[62] = 130; // overflows bit 64
	ovf_buf[63] = 128 + 1;
	ovf_buf[64] = 128 + 2;
	rz_io_write_at(core->io, ro_va + 0x200, ovf_buf, 65);
	s_vm->vaddr = ro_va + 0x200;
	s_vm->size = 65;
	info = rz_core_dart_parse(core);
	mu_assert_notnull(info, "parse with overflowing varint");
	mu_assert_eq(info->vm_data->num_base_objects, 0, "overflowing varint rejected (base)");
	mu_assert_eq(info->vm_data->num_objects, 0, "overflowing varint rejected (objs)");
	mu_assert_eq(info->vm_data->num_clusters, 0, "overflowing varint rejected (clusters)");
	rz_core_dart_info_free(info);

	// 10th-byte varint max valid (b = 129 at shift 63 -> UT64_MAX) is accepted
	ovf_buf[62] = 129;
	rz_io_write_at(core->io, ro_va + 0x200, ovf_buf, 65);
	info = rz_core_dart_parse(core);
	mu_assert_notnull(info, "parse with max ut64 varint");
	mu_assert_eq(info->vm_data->num_base_objects, UT64_MAX, "max ut64 varint accepted");
	mu_assert_eq(info->vm_data->num_objects, 1, "objs after max varint");
	mu_assert_eq(info->vm_data->num_clusters, 2, "clusters after max varint");
	rz_core_dart_info_free(info);

	rz_core_free(core);
	mu_end;
}

static bool test_dart_missing_snapshot(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x100", RZ_PERM_RW, 0);
	rz_core_bin_load(core, NULL, 0);
	mu_assert_null(rz_core_dart_parse(core), "no snapshot returns NULL");
	mu_assert_false(rz_core_analysis_recover_dart(core, NULL), "recover returns false");
	rz_core_free(core);
	mu_end;
}

static bool test_dart_rebase_physical_and_flagspace(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/nim/chatserver-dbg", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open elf fixture");
	const ut64 custom_baddr = 0x10000000ULL;
	mu_assert_true(rz_core_bin_load(core, "bins/nim/chatserver-dbg", custom_baddr), "load rebased elf");
	rz_config_set_b(core->config, "io.cache", true);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	mu_assert_neq(obj->baddr_shift, 0, "baddr_shift is non-zero");

	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	const RzBinSection *ro_sec = NULL;
	void **sit;
	rz_pvector_foreach (secs, sit) {
		const RzBinSection *s = *sit;
		if (s && !s->is_segment && s->name && !strcmp(s->name, ".rodata")) {
			ro_sec = s;
			break;
		}
	}
	mu_assert_notnull(ro_sec, "found .rodata");
	ut64 ro_rebased = rz_bin_object_addr_with_base(obj, ro_sec->vaddr);
	mu_assert_neq(ro_rebased, ro_sec->vaddr, "rebased address differs from raw vaddr");

	ut8 snap_buf[512] = { 0 };
	size_t vm_len = write_dart_snapshot(snap_buf, 0x100, 3,
		"839937ddd3133a1c0758aeeefce5448c",
		"product arm64 compressed-pointers",
		"dart:core package:rebased/app.dart");
	rz_io_write_at(core->io, ro_rebased, snap_buf, (int)vm_len);

	// Stripped fallback scan resolves rebased section address
	size_t depth_before = rz_stack_size(core->intr->break_stack);
	RzCoreDartInfo *info = rz_core_dart_parse(core);
	mu_assert_eq(rz_stack_size(core->intr->break_stack), depth_before, "break_stack balanced");
	mu_assert_notnull(info, "rebased fallback parse succeeded");
	mu_assert_notnull(info->vm_data, "rebased vm_data parsed");
	mu_assert_eq(info->vm_data->vaddr, ro_rebased, "vm_data vaddr includes baddr_shift");
	rz_core_dart_info_free(info);

	// Symbol path with unshifted sym->vaddr and physical sym->paddr
	RzBinSymbol *s_vm = RZ_NEW0(RzBinSymbol);
	s_vm->name = rz_str_dup("_kDartVmSnapshotData");
	s_vm->vaddr = ro_sec->vaddr;
	s_vm->paddr = ro_sec->paddr;
	s_vm->size = vm_len;
	rz_pvector_push(obj->symbols, s_vm);

	// Flagspace preservation + comment via rz_core_meta_comment_add
	rz_flag_space_set(core->flags, "custom_dart_fs");
	mu_assert_true(rz_core_analysis_recover_dart(core, NULL), "recover_dart rebased");
	mu_assert_streq(rz_flag_space_cur_name(core->flags), "custom_dart_fs", "flagspace preserved");
	RzFlagItem *f = rz_flag_get(core->flags, "dart.vm.data");
	mu_assert_notnull(f, "dart.vm.data flag set");
	mu_assert_eq(f->offset, ro_rebased, "dart.vm.data flag at rebased address");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, ro_rebased);
	mu_assert_notnull(cmt, "snapshot comment added");
	mu_assert_notnull(strstr(cmt, "Dart VM snapshot"), "snapshot comment content");

	// io.va=false physical mode
	rz_config_set_b(core->config, "io.va", false);
	rz_io_write_at(core->io, ro_sec->paddr, snap_buf, (int)vm_len);
	info = rz_core_dart_parse(core);
	mu_assert_eq(rz_stack_size(core->intr->break_stack), depth_before, "break_stack balanced (io.va=false)");
	mu_assert_notnull(info, "physical parse succeeded");
	mu_assert_notnull(info->vm_data, "physical vm_data parsed");
	mu_assert_eq(info->vm_data->vaddr, ro_sec->paddr, "vm_data uses paddr when io.va=false");
	rz_core_dart_info_free(info);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_dart_aot_snapshot_and_cli);
	mu_run_test(test_dart_missing_snapshot);
	mu_run_test(test_dart_rebase_physical_and_flagspace);
	return tests_passed != tests_run;
}

mu_main(all_tests)
