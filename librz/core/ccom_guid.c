// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_set.h>
#include "core_private.h"

#define COM_GUID_MAX_SECTION_SIZE (64 * 1024 * 1024)
#define COM_GUID_MAX_HITS         4096
#define COM_GUID_RAW_SIZE         16

/**
 * \brief Frees a COM GUID scan hit.
 */
RZ_API void rz_core_com_guid_hit_free(RZ_NULLABLE RzCoreComGuidHit *hit) {
	if (!hit) {
		return;
	}
	free(hit->guid);
	free(hit->name);
	free(hit->section);
	free(hit);
}

static RZ_OWN Sdb *com_guid_open_db(RzCore *core) {
	if (!core || !core->sys_path) {
		return NULL;
	}
	char *fmt_dir = rz_path_system(core->sys_path, RZ_SDB_FORMAT);
	if (!fmt_dir) {
		return NULL;
	}
	char *sdb_path = rz_file_path_join(fmt_dir, "com_guids.sdb");
	free(fmt_dir);
	if (!sdb_path) {
		return NULL;
	}
	Sdb *db = NULL;
	if (rz_file_exists(sdb_path)) {
		db = sdb_new(NULL, sdb_path, 0);
	}
	free(sdb_path);
	return db;
}

static bool com_guid_normalize(const char *input, char out[37]) {
	if (RZ_STR_ISEMPTY(input)) {
		return false;
	}
	if (*input == '{') {
		input++;
	}
	size_t i = 0;
	for (; i < 36 && input[i]; i++) {
		char c = input[i];
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (c != '-') {
				return false;
			}
			out[i] = '-';
			continue;
		}
		if (c >= 'A' && c <= 'F') {
			c = (char)(c - 'A' + 'a');
		}
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
			return false;
		}
		out[i] = c;
	}
	if (i != 36) {
		return false;
	}
	if (input[36] && !(input[36] == '}' && input[37] == '\0')) {
		return false;
	}
	out[36] = '\0';
	return true;
}

/**
 * \brief Look up a canonical Windows COM CLSID/IID/FOLDERID GUID in `format/com_guids.sdb`.
 * \param core RzCore instance
 * \param guid GUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, with optional `{...}` braces)
 * \return Owned symbol name (e.g. `CLSID_ShellLink`), or NULL if unknown
 */
RZ_API RZ_OWN char *rz_core_com_guid_lookup(RZ_NONNULL RzCore *core, RZ_NONNULL const char *guid) {
	rz_return_val_if_fail(core && guid, NULL);
	char norm[37];
	if (!com_guid_normalize(guid, norm)) {
		return NULL;
	}
	Sdb *db = com_guid_open_db(core);
	if (!db) {
		return NULL;
	}
	const char *val = sdb_const_get(db, norm);
	char *res = RZ_STR_ISNOTEMPTY(val) ? rz_str_dup(val) : NULL;
	sdb_free(db);
	return res;
}

static inline ut64 com_guid_prefilter_key(ut32 d1, ut16 d2, ut8 d4_0, ut8 d4_7) {
	return ((ut64)d1 << 32) | ((ut64)d2 << 16) | ((ut64)d4_0 << 8) | (ut64)d4_7;
}

static bool collect_prefilter_cb(void *user, const SdbKv *kv) {
	RzSetU *prefilter = user;
	const char *key = sdbkv_key(kv);
	if (!key || strlen(key) != 36) {
		return true;
	}
	char p1[9], p2[5], p40[3], p47[3];
	memcpy(p1, key, 8);
	p1[8] = '\0';
	memcpy(p2, key + 9, 4);
	p2[4] = '\0';
	memcpy(p40, key + 19, 2);
	p40[2] = '\0';
	memcpy(p47, key + 34, 2);
	p47[2] = '\0';
	ut32 d1 = (ut32)strtoul(p1, NULL, 16);
	ut16 d2 = (ut16)strtoul(p2, NULL, 16);
	ut8 d4_0 = (ut8)strtoul(p40, NULL, 16);
	ut8 d4_7 = (ut8)strtoul(p47, NULL, 16);
	rz_set_u_add(prefilter, com_guid_prefilter_key(d1, d2, d4_0, d4_7));
	return true;
}

static void annotate_com_guid_hit(RzCore *core, const RzCoreComGuidHit *hit) {
	if (!core || !hit || RZ_STR_ISEMPTY(hit->name) || RZ_STR_ISEMPTY(hit->guid)) {
		return;
	}
	if (core->flags) {
		char *flag_name = rz_str_newf("guid.%s", hit->name);
		if (flag_name) {
			RzFlagItem *existing = rz_flag_get(core->flags, flag_name);
			if (existing && existing->offset != hit->vaddr) {
				free(flag_name);
				flag_name = rz_str_newf("guid.%s.0x%" PFMT64x, hit->name, hit->vaddr);
			}
		}
		if (flag_name) {
			bool pushed = rz_flag_space_push(core->flags, "guids");
			rz_flag_set(core->flags, flag_name, hit->vaddr, COM_GUID_RAW_SIZE);
			if (pushed) {
				rz_flag_space_pop(core->flags);
			}
			free(flag_name);
		}
	}
	if (core->analysis) {
		char *comment = rz_str_newf("COM GUID: %s ({%s})", hit->name, hit->guid);
		if (comment) {
			rz_core_meta_comment_add(core, comment, hit->vaddr);
			free(comment);
		}
	}
}

static void scan_range_for_com_guids(RzCore *core, Sdb *db, RzSetU *prefilter, RzSetU *seen_vaddr,
	ut64 vaddr, ut64 size, const char *sec_name, bool annotate, RzPVector /*<RzCoreComGuidHit *>*/ *hits) {
	if (size < COM_GUID_RAW_SIZE || size > COM_GUID_MAX_SECTION_SIZE || rz_pvector_len(hits) >= COM_GUID_MAX_HITS) {
		return;
	}
	if (UT64_ADD_OVFCHK(vaddr, size)) {
		size = UT64_MAX - vaddr;
		if (size < COM_GUID_RAW_SIZE) {
			return;
		}
	}
	ut8 *buf = calloc(1, (size_t)size);
	if (!buf) {
		return;
	}
	int nread = rz_io_nread_at(core->io, vaddr, buf, (size_t)size);
	if (nread < COM_GUID_RAW_SIZE) {
		free(buf);
		return;
	}
	const size_t len = RZ_MIN((size_t)nread, (size_t)size);
	for (size_t off = 0; off + COM_GUID_RAW_SIZE <= len && rz_pvector_len(hits) < COM_GUID_MAX_HITS; off += 4) {
		if ((off & 0xfffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const ut32 d1 = rz_read_at_le32(buf, off);
		const ut16 d2 = rz_read_at_le16(buf, off + 4);
		if (!rz_set_u_contains(prefilter, com_guid_prefilter_key(d1, d2, buf[off + 8], buf[off + 15]))) {
			continue;
		}
		const ut64 hit_va = vaddr + off;
		if (rz_set_u_contains(seen_vaddr, hit_va)) {
			continue;
		}
		const ut16 d3 = rz_read_at_le16(buf, off + 6);
		char uuid_str[37];
		rz_strf(uuid_str, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
			d1, d2, d3, buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11],
			buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15]);
		const char *name = sdb_const_get(db, uuid_str);
		if (RZ_STR_ISEMPTY(name)) {
			continue;
		}
		RzCoreComGuidHit *hit = RZ_NEW0(RzCoreComGuidHit);
		if (!hit) {
			break;
		}
		hit->vaddr = hit_va;
		hit->guid = rz_str_dup(uuid_str);
		hit->name = rz_str_dup(name);
		hit->section = rz_str_dup(sec_name ? sec_name : "");
		if (!hit->guid || !hit->name || !hit->section || !rz_pvector_push(hits, hit)) {
			rz_core_com_guid_hit_free(hit);
			break;
		}
		rz_set_u_add(seen_vaddr, hit_va);
		if (annotate) {
			annotate_com_guid_hit(core, hit);
		}
		off += COM_GUID_RAW_SIZE - 4;
	}
	free(buf);
}

/**
 * \brief Scan readable binary sections (or mapped IO ranges) for well-known Windows COM CLSID/IID/FOLDERID GUIDs.
 * \param core RzCore instance
 * \param annotate When true, create `guid.<name>` flags in the `guids` flagspace and attach `COM GUID` comments
 * \return Owned RzPVector of RzCoreComGuidHit*, or NULL on error
 */
RZ_API RZ_OWN RzPVector /*<RzCoreComGuidHit *>*/ *rz_core_com_guid_scan(RZ_NONNULL RzCore *core, bool annotate) {
	rz_return_val_if_fail(core, NULL);
	RzPVector *hits = rz_pvector_new((RzPVectorFree)rz_core_com_guid_hit_free);
	if (!hits) {
		return NULL;
	}
	Sdb *db = com_guid_open_db(core);
	if (!db) {
		return hits;
	}
	RzSetU *prefilter = rz_set_u_new();
	RzSetU *seen_vaddr = rz_set_u_new();
	if (!prefilter || !seen_vaddr) {
		rz_set_u_free(prefilter);
		rz_set_u_free(seen_vaddr);
		sdb_free(db);
		return hits;
	}
	sdb_foreach(db, collect_prefilter_cb, prefilter);

	const bool va = !core->io || core->io->va;
	bool scanned_sections = false;
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	const RzPVector *sections = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (sections && !rz_pvector_empty(sections)) {
		void **it;
		rz_pvector_foreach (sections, it) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			const RzBinSection *sec = *it;
			if (!sec || sec->is_segment || !(sec->perm & RZ_PERM_R)) {
				continue;
			}
			ut64 scan_addr = UT64_MAX;
			ut64 scan_sz = 0;
			if (va) {
				if (sec->vaddr == UT64_MAX || sec->vsize < COM_GUID_RAW_SIZE) {
					continue;
				}
				scan_addr = rz_bin_object_addr_with_base(obj, sec->vaddr);
				scan_sz = sec->size ? RZ_MIN(sec->size, sec->vsize) : sec->vsize;
			} else {
				if (sec->paddr == UT64_MAX || sec->size < COM_GUID_RAW_SIZE) {
					continue;
				}
				scan_addr = sec->paddr;
				scan_sz = sec->size;
			}
			scanned_sections = true;
			scan_range_for_com_guids(core, db, prefilter, seen_vaddr,
				scan_addr, scan_sz, sec->name, annotate, hits);
		}
	}
	if (!scanned_sections && core->io && !rz_interrupt_is_breaked(core->intr)) {
		if (core->io->va) {
			RzPVector *maps = rz_io_maps(core->io);
			if (maps) {
				void **it;
				rz_pvector_foreach (maps, it) {
					if (rz_interrupt_is_breaked(core->intr)) {
						break;
					}
					const RzIOMap *map = *it;
					if (!map || !(map->perm & RZ_PERM_R) || map->itv.size < COM_GUID_RAW_SIZE) {
						continue;
					}
					scan_range_for_com_guids(core, db, prefilter, seen_vaddr,
						map->itv.addr, map->itv.size, map->name, annotate, hits);
				}
			}
		} else {
			ut64 io_sz = rz_io_size(core->io);
			if (io_sz >= COM_GUID_RAW_SIZE) {
				ut64 scan_sz = RZ_MIN(io_sz, (ut64)COM_GUID_MAX_SECTION_SIZE);
				scan_range_for_com_guids(core, db, prefilter, seen_vaddr,
					0, scan_sz, "", annotate, hits);
			}
		}
	}
	rz_interrupt_break_pop(core->intr);

	rz_set_u_free(seen_vaddr);
	rz_set_u_free(prefilter);
	sdb_free(db);
	return hits;
}
