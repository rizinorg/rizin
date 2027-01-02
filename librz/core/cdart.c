// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file cdart.c
 * \brief Dart / Flutter AOT binary analysis: parses _kDartVmSnapshotData and
 *        _kDartIsolateSnapshotData headers (magic 0xdcdcf5f5), clustered stream
 *        counters, instructions image headers, and dart:/package: library URIs.
 */

#include <rz_core.h>
#include "core_private.h"

#define DART_SNAPSHOT_MAGIC  0xdcdcf5f5U
#define DART_MAX_FEATURE_LEN 512U
#define DART_MAX_SCAN_DATA   (16 * 1024 * 1024)
#define DART_MAX_LIBRARIES   4096U
#define DART_MAX_URI_LEN     256U

static void dart_snapshot_free(RzCoreDartSnapshot *s) {
	if (!s) {
		return;
	}
	free(s->features);
	free(s);
}

/**
 * \brief Free an RzCoreDartInfo structure and all owned allocations.
 */
RZ_API void rz_core_dart_info_free(RZ_NULLABLE RzCoreDartInfo *info) {
	if (!info) {
		return;
	}
	dart_snapshot_free(info->vm_data);
	dart_snapshot_free(info->isolate_data);
	free(info->build_id);
	rz_pvector_free(info->libraries);
	free(info);
}

static const char *dart_snapshot_kind_name(ut64 kind) {
	static const char *const names[] = {
		"kFull",
		"kFullCore",
		"kFullJIT",
		"kFullAOT",
		"kNone",
	};
	return kind < RZ_ARRAY_SIZE(names) ? names[kind] : "unknown";
}

/**
 * \brief Decode Dart clustered snapshot unsigned varint (7-bit chunks; bit 7 set terminates).
 */
static bool dart_read_unsigned(const ut8 *buf, size_t len, size_t *pos, ut64 *out) {
	ut64 result = 0;
	ut32 shift = 0;
	while (*pos < len && shift < 64) {
		ut8 b = buf[(*pos)++];
		if (b >= 128) {
			ut64 val = (ut64)(b - 128);
			if (shift == 63 && val > 1) {
				return false;
			}
			result |= val << shift;
			*out = result;
			return true;
		}
		if (shift == 63) {
			return false;
		}
		result |= (ut64)b << shift;
		shift += 7;
	}
	return false;
}

static bool dart_is_hex_ascii(const ut8 *p, size_t n) {
	for (size_t i = 0; i < n; i++) {
		ut8 c = p[i];
		bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
		if (!ok) {
			return false;
		}
	}
	return true;
}

static RzCoreDartSnapshot *dart_parse_snapshot_at(RzCore *core, ut64 vaddr, bool be) {
	ut8 hdr[20 + 32 + DART_MAX_FEATURE_LEN + 64] = { 0 };
	int rd = rz_io_nread_at(core->io, vaddr, hdr, sizeof(hdr));
	if (rd < 56) {
		return NULL;
	}
	ut32 magic = rz_read_ble32(hdr, be);
	if (magic != DART_SNAPSHOT_MAGIC) {
		return NULL;
	}
	ut64 size = rz_read_ble64(hdr + 4, be);
	ut64 kind = rz_read_ble64(hdr + 12, be);
	if (kind > 16 || !dart_is_hex_ascii(hdr + 20, 32)) {
		return NULL;
	}

	RzCoreDartSnapshot *snap = RZ_NEW0(RzCoreDartSnapshot);
	if (!snap) {
		return NULL;
	}
	snap->vaddr = vaddr;
	snap->size = size;
	snap->kind = kind;
	memcpy(snap->version_hash, hdr + 20, 32);
	snap->version_hash[32] = '\0';

	// Features string starts at offset 52 and is NUL-terminated
	size_t fstart = 52;
	size_t flen = 0;
	while (fstart + flen < (size_t)rd && flen < DART_MAX_FEATURE_LEN && hdr[fstart + flen] != '\0') {
		ut8 c = hdr[fstart + flen];
		if (c < 0x20 || c > 0x7e) {
			break;
		}
		flen++;
	}
	if (fstart + flen < (size_t)rd && hdr[fstart + flen] == '\0') {
		snap->features = rz_str_ndup((const char *)(hdr + fstart), flen);
		size_t cpos = fstart + flen + 1;
		// Clustered snapshot stream header: num_base_objects, num_objects, num_clusters
		ut64 nbase = 0, nobjs = 0, nclus = 0;
		if (dart_read_unsigned(hdr, (size_t)rd, &cpos, &nbase) &&
			dart_read_unsigned(hdr, (size_t)rd, &cpos, &nobjs) &&
			dart_read_unsigned(hdr, (size_t)rd, &cpos, &nclus)) {
			snap->num_base_objects = nbase;
			snap->num_objects = nobjs;
			snap->num_clusters = nclus;
		}
	}
	return snap;
}

static bool dart_is_uri_char(ut8 c) {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' ||
		c == '/' || c == ':' || c == '$';
}

static void dart_extract_libraries(RzCore *core, ut64 vaddr, ut64 size, RzCoreDartInfo *info, HtSP *seen) {
	if (!core || !info || !seen || size < 16 || rz_interrupt_is_breaked(core->intr)) {
		return;
	}
	size_t scan_sz = (size_t)RZ_MIN(size, (ut64)DART_MAX_SCAN_DATA);
	ut8 *buf = malloc(scan_sz);
	if (!buf) {
		return;
	}
	int rd = rz_io_nread_at(core->io, vaddr, buf, scan_sz);
	if (rd <= 16) {
		free(buf);
		return;
	}
	size_t len = (size_t)rd;
	for (size_t i = 0; i < len && len - i >= 5 && rz_pvector_len(info->libraries) < DART_MAX_LIBRARIES; i++) {
		if ((i & 0xfff) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		bool is_pkg = (len - i >= 8 && !memcmp(buf + i, "package:", 8));
		bool is_dart = (!is_pkg && !memcmp(buf + i, "dart:", 5));
		if (!is_pkg && !is_dart) {
			continue;
		}
		if (i > 0 && dart_is_uri_char(buf[i - 1])) {
			continue;
		}
		size_t j = i + (is_pkg ? 8 : 5);
		while (j < len && j - i < DART_MAX_URI_LEN && dart_is_uri_char(buf[j])) {
			j++;
		}
		size_t ulen = j - i;
		if (is_pkg) {
			// Require package:<name>/<path>.dart to filter generic prefixes
			if (ulen < 14 || !memchr(buf + i + 8, '/', ulen - 8) ||
				memcmp(buf + j - 5, ".dart", 5) != 0) {
				i = j;
				continue;
			}
		} else if (ulen < 7) {
			i = j;
			continue;
		}
		char *uri = rz_str_ndup((const char *)(buf + i), ulen);
		if (uri) {
			bool found = false;
			ht_sp_find(seen, uri, &found);
			if (!found && rz_pvector_push(info->libraries, uri)) {
				ht_sp_insert(seen, uri, (void *)1);
			} else {
				free(uri);
			}
		}
		i = j;
	}
	free(buf);
}

static void dart_parse_build_id(RzCore *core, ut64 vaddr, ut64 sym_size, bool be, RzCoreDartInfo *info) {
	ut8 raw[64] = { 0 };
	size_t to_read = (size_t)RZ_MIN(sym_size ? sym_size : (ut64)sizeof(raw), (ut64)sizeof(raw));
	if (to_read < 20) {
		return;
	}
	int rd = rz_io_nread_at(core->io, vaddr, raw, to_read);
	if (rd < 20) {
		return;
	}
	// GNU ELF build-id note layout: namesz(4)=4, descsz(4)=16/20, type(4)=3, "GNU\0", desc[]
	ut32 namesz = rz_read_ble32(raw, be);
	ut32 descsz = rz_read_ble32(raw + 4, be);
	ut32 type = rz_read_ble32(raw + 8, be);
	if (namesz == 4 && descsz >= 8 && descsz <= 32 && type == 3 &&
		16 + (size_t)descsz <= (size_t)rd && !memcmp(raw + 12, "GNU\0", 4)) {
		char *hex = malloc((size_t)descsz * 2 + 1);
		if (hex) {
			rz_hex_bin2str(raw + 16, (int)descsz, hex);
			info->build_id = hex;
		}
	}
}

static ut64 dart_file_va_to_paddr(RzBinObject *obj, ut64 file_va) {
	if (!obj || file_va == UT64_MAX) {
		return UT64_MAX;
	}
	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	if (!secs) {
		return UT64_MAX;
	}
	void **it;
	rz_pvector_foreach (secs, it) {
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || sec->paddr == UT64_MAX || sec->vaddr == UT64_MAX || !sec->size) {
			continue;
		}
		if (file_va >= sec->vaddr && file_va - sec->vaddr < sec->size) {
			ut64 delta = file_va - sec->vaddr;
			return UT64_ADD_OVFCHK(sec->paddr, delta) ? UT64_MAX : sec->paddr + delta;
		}
	}
	return UT64_MAX;
}

static ut64 dart_resolve_addr(RzBinObject *obj, ut64 paddr, ut64 vaddr, bool use_va) {
	if (use_va) {
		if (vaddr == UT64_MAX || vaddr == 0) {
			return UT64_MAX;
		}
		if (obj->info && !obj->info->has_va) {
			return paddr;
		}
		return rz_bin_object_addr_with_base(obj, vaddr);
	}
	if (paddr != UT64_MAX) {
		return paddr;
	}
	if (vaddr != UT64_MAX && vaddr != 0) {
		return dart_file_va_to_paddr(obj, vaddr);
	}
	return UT64_MAX;
}

/**
 * \brief Parse Dart/Flutter AOT snapshot headers, instructions images, and library URIs.
 * \param core Active RzCore instance.
 * \return Newly allocated RzCoreDartInfo (free with rz_core_dart_info_free()), or NULL if no Dart snapshot found.
 */
RZ_API RZ_OWN RzCoreDartInfo *rz_core_dart_parse(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, NULL);
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	if (!obj || !core->io) {
		return NULL;
	}
	const RzBinInfo *binfo = obj->info;
	bool be = binfo ? binfo->big_endian : rz_config_get_b(core->config, "cfg.bigendian");
	const bool use_va = core->io->va;

	ut64 vm_data_va = UT64_MAX, iso_data_va = UT64_MAX;
	ut64 vm_data_sz = 0, iso_data_sz = 0;
	ut64 vm_instr_va = UT64_MAX, iso_instr_va = UT64_MAX;
	ut64 build_id_va = UT64_MAX, build_id_sz = 0;

	rz_interrupt_break_push(core->intr, NULL, NULL);

	const RzPVector *syms = rz_bin_object_get_symbols(obj);
	if (syms) {
		void **it;
		rz_pvector_foreach (syms, it) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			const RzBinSymbol *sym = *it;
			if (!sym || RZ_STR_ISEMPTY(sym->name)) {
				continue;
			}
			ut64 sym_addr = dart_resolve_addr(obj, sym->paddr, sym->vaddr, use_va);
			if (sym_addr == UT64_MAX) {
				continue;
			}
			if (strstr(sym->name, "_kDartVmSnapshotData")) {
				vm_data_va = sym_addr;
				vm_data_sz = sym->size;
			} else if (strstr(sym->name, "_kDartIsolateSnapshotData")) {
				iso_data_va = sym_addr;
				iso_data_sz = sym->size;
			} else if (strstr(sym->name, "_kDartVmSnapshotInstructions")) {
				vm_instr_va = sym_addr;
			} else if (strstr(sym->name, "_kDartIsolateSnapshotInstructions")) {
				iso_instr_va = sym_addr;
			} else if (strstr(sym->name, "_kDartSnapshotBuildId")) {
				build_id_va = sym_addr;
				build_id_sz = sym->size;
			}
		}
	}

	RzCoreDartInfo *info = RZ_NEW0(RzCoreDartInfo);
	if (!info) {
		rz_interrupt_break_pop(core->intr);
		return NULL;
	}
	info->vm_instr_vaddr = vm_instr_va;
	info->isolate_instr_vaddr = iso_instr_va;
	info->libraries = rz_pvector_new(free);
	if (!info->libraries) {
		rz_core_dart_info_free(info);
		rz_interrupt_break_pop(core->intr);
		return NULL;
	}

	if (!rz_interrupt_is_breaked(core->intr)) {
		if (vm_data_va != UT64_MAX) {
			info->vm_data = dart_parse_snapshot_at(core, vm_data_va, be);
		}
		if (iso_data_va != UT64_MAX) {
			info->isolate_data = dart_parse_snapshot_at(core, iso_data_va, be);
		}
	}

	// Fallback: scan non-executable sections for 0xdcdcf5f5 snapshot headers if symbols are stripped
	if (!info->vm_data && !info->isolate_data && !rz_interrupt_is_breaked(core->intr)) {
		const RzPVector *secs = rz_bin_object_get_sections_all(obj);
		if (secs) {
			ut8 magic_bytes[4];
			rz_write_ble32(magic_bytes, DART_SNAPSHOT_MAGIC, be);
			size_t total_scanned = 0;
			void **sit;
			rz_pvector_foreach (secs, sit) {
				if (total_scanned >= DART_MAX_SCAN_DATA || rz_interrupt_is_breaked(core->intr)) {
					break;
				}
				const RzBinSection *sec = *sit;
				if (!sec || sec->is_segment || (sec->perm & RZ_PERM_X) || sec->size == 0) {
					continue;
				}
				ut64 sec_addr = dart_resolve_addr(obj, sec->paddr, sec->vaddr, use_va);
				ut64 sec_len = use_va ? RZ_MIN(sec->vsize, sec->size) : sec->size;
				if (sec_addr == UT64_MAX || sec_len < 64) {
					continue;
				}
				size_t remaining = DART_MAX_SCAN_DATA - total_scanned;
				size_t scan_sz = (size_t)RZ_MIN(sec_len, (ut64)remaining);
				if (scan_sz < 64) {
					break;
				}
				ut8 *buf = calloc(1, scan_sz);
				if (!buf) {
					continue;
				}
				total_scanned += scan_sz;
				if (rz_io_read_at_mapped(core->io, sec_addr, buf, scan_sz)) {
					size_t pos = 0;
					while (pos + 56 <= scan_sz && !rz_interrupt_is_breaked(core->intr)) {
						const ut8 *hit = rz_mem_mem(buf + pos, scan_sz - pos, magic_bytes, 4);
						if (!hit) {
							break;
						}
						size_t rel = (size_t)(hit - buf);
						if (UT64_ADD_OVFCHK(sec_addr, rel)) {
							break;
						}
						RzCoreDartSnapshot *snap = dart_parse_snapshot_at(core, sec_addr + rel, be);
						if (snap) {
							if (!info->vm_data) {
								info->vm_data = snap;
							} else if (!info->isolate_data) {
								info->isolate_data = snap;
								break;
							} else {
								dart_snapshot_free(snap);
								break;
							}
						}
						pos = rel + 4;
					}
				}
				free(buf);
				if (info->vm_data && info->isolate_data) {
					break;
				}
			}
		}
	}

	if (!info->vm_data && !info->isolate_data) {
		rz_core_dart_info_free(info);
		rz_interrupt_break_pop(core->intr);
		return NULL;
	}

	if (vm_instr_va != UT64_MAX) {
		ut8 ihdr[16] = { 0 };
		if (rz_io_read_at_mapped(core->io, vm_instr_va, ihdr, sizeof(ihdr))) {
			info->vm_instr_size = rz_read_ble64(ihdr, be);
		}
	}
	if (iso_instr_va != UT64_MAX) {
		ut8 ihdr[16] = { 0 };
		if (rz_io_read_at_mapped(core->io, iso_instr_va, ihdr, sizeof(ihdr))) {
			info->isolate_instr_size = rz_read_ble64(ihdr, be);
		}
	}
	if (build_id_va != UT64_MAX) {
		dart_parse_build_id(core, build_id_va, build_id_sz, be, info);
	}

	HtSP *seen = ht_sp_new(HT_STR_DUP, NULL, NULL);
	if (seen) {
		if (info->isolate_data && !rz_interrupt_is_breaked(core->intr)) {
			ut64 sz = iso_data_sz ? iso_data_sz : info->isolate_data->size;
			dart_extract_libraries(core, info->isolate_data->vaddr, sz, info, seen);
		}
		if (info->vm_data && !rz_interrupt_is_breaked(core->intr)) {
			ut64 sz = vm_data_sz ? vm_data_sz : info->vm_data->size;
			dart_extract_libraries(core, info->vm_data->vaddr, sz, info, seen);
		}
		ht_sp_free(seen);
	}

	rz_interrupt_break_pop(core->intr);
	return info;
}

static void dart_print_snapshot_json(PJ *pj, const char *key, const RzCoreDartSnapshot *s) {
	if (!s) {
		return;
	}
	pj_ko(pj, key);
	pj_kn(pj, "vaddr", s->vaddr);
	pj_kn(pj, "size", s->size);
	pj_kn(pj, "kind", s->kind);
	pj_ks(pj, "kind_name", dart_snapshot_kind_name(s->kind));
	pj_ks(pj, "version_hash", s->version_hash);
	if (s->features) {
		pj_ks(pj, "features", s->features);
	}
	pj_kn(pj, "num_base_objects", s->num_base_objects);
	pj_kn(pj, "num_objects", s->num_objects);
	pj_kn(pj, "num_clusters", s->num_clusters);
	pj_end(pj);
}

static void dart_print_snapshot_std(RzCore *core, const char *label, const RzCoreDartSnapshot *s) {
	if (!s) {
		return;
	}
	rz_cons_printf(core->cons, "  %s @ 0x%" PFMT64x " size=0x%" PFMT64x " kind=%s hash=%s\n",
		label, s->vaddr, s->size, dart_snapshot_kind_name(s->kind), s->version_hash);
	if (s->features) {
		rz_cons_printf(core->cons, "    features: %s\n", s->features);
	}
	if (s->num_objects || s->num_clusters) {
		rz_cons_printf(core->cons, "    clustered: base=%" PFMT64u " objects=%" PFMT64u " clusters=%" PFMT64u "\n",
			s->num_base_objects, s->num_objects, s->num_clusters);
	}
}

/**
 * \brief Recover and annotate Dart/Flutter AOT snapshot metadata and library URIs.
 * \param core Active RzCore instance.
 * \param state Optional command output state (standard or JSON).
 * \return true if Dart AOT snapshot metadata was found.
 */
RZ_API bool rz_core_analysis_recover_dart(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core, false);
	RzCoreDartInfo *info = rz_core_dart_parse(core);
	if (!info) {
		RZ_LOG_ERROR("No Dart AOT snapshot found.\n");
		return false;
	}

	if (core->flags) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
		if (info->vm_data) {
			rz_flag_set(core->flags, "dart.vm.data", info->vm_data->vaddr,
				(ut32)RZ_MIN(info->vm_data->size ? info->vm_data->size : 1, (ut64)UT32_MAX));
		}
		if (info->isolate_data) {
			rz_flag_set(core->flags, "dart.isolate.data", info->isolate_data->vaddr,
				(ut32)RZ_MIN(info->isolate_data->size ? info->isolate_data->size : 1, (ut64)UT32_MAX));
		}
		if (info->vm_instr_vaddr != UT64_MAX) {
			rz_flag_set(core->flags, "dart.vm.instructions", info->vm_instr_vaddr,
				(ut32)RZ_MIN(info->vm_instr_size ? info->vm_instr_size : 1, (ut64)UT32_MAX));
		}
		if (info->isolate_instr_vaddr != UT64_MAX) {
			rz_flag_set(core->flags, "dart.isolate.instructions", info->isolate_instr_vaddr,
				(ut32)RZ_MIN(info->isolate_instr_size ? info->isolate_instr_size : 1, (ut64)UT32_MAX));
		}
		rz_flag_space_pop(core->flags);
	}
	if (core->analysis) {
		if (info->vm_data) {
			char *cmt = rz_str_newf("Dart VM snapshot (%s, hash=%s)",
				dart_snapshot_kind_name(info->vm_data->kind), info->vm_data->version_hash);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, info->vm_data->vaddr);
				free(cmt);
			}
		}
		if (info->isolate_data) {
			char *cmt = rz_str_newf("Dart Isolate snapshot (%s, hash=%s)",
				dart_snapshot_kind_name(info->isolate_data->kind), info->isolate_data->version_hash);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, info->isolate_data->vaddr);
				free(cmt);
			}
		}
	}

	void **it;
	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		if (info->build_id) {
			pj_ks(pj, "build_id", info->build_id);
		}
		dart_print_snapshot_json(pj, "vm_data", info->vm_data);
		dart_print_snapshot_json(pj, "isolate_data", info->isolate_data);
		if (info->vm_instr_vaddr != UT64_MAX) {
			pj_kn(pj, "vm_instr_vaddr", info->vm_instr_vaddr);
			pj_kn(pj, "vm_instr_size", info->vm_instr_size);
		}
		if (info->isolate_instr_vaddr != UT64_MAX) {
			pj_kn(pj, "isolate_instr_vaddr", info->isolate_instr_vaddr);
			pj_kn(pj, "isolate_instr_size", info->isolate_instr_size);
		}
		pj_ka(pj, "libraries");
		rz_pvector_foreach (info->libraries, it) {
			pj_s(pj, (const char *)*it);
		}
		pj_end(pj);
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_cons_printf(core->cons, "Dart AOT snapshot (libraries: %" PFMTSZu ")\n", rz_pvector_len(info->libraries));
		if (info->build_id) {
			rz_cons_printf(core->cons, "  build_id: %s\n", info->build_id);
		}
		dart_print_snapshot_std(core, "vm_data", info->vm_data);
		dart_print_snapshot_std(core, "isolate_data", info->isolate_data);
		if (info->vm_instr_vaddr != UT64_MAX) {
			rz_cons_printf(core->cons, "  vm_instructions @ 0x%" PFMT64x " size=0x%" PFMT64x "\n",
				info->vm_instr_vaddr, info->vm_instr_size);
		}
		if (info->isolate_instr_vaddr != UT64_MAX) {
			rz_cons_printf(core->cons, "  isolate_instructions @ 0x%" PFMT64x " size=0x%" PFMT64x "\n",
				info->isolate_instr_vaddr, info->isolate_instr_size);
		}
		rz_pvector_foreach (info->libraries, it) {
			rz_cons_printf(core->cons, "  lib  %s\n", (const char *)*it);
		}
	}

	rz_core_dart_info_free(info);
	return true;
}
