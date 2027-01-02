// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util.h>
#include <rz_util/rz_utf16.h>
#include <rz_flag.h>
#include "core_private.h"

#define NATIVEAOT_RTR_MAGIC           0x00525452U ///< "RTR\0"
#define NATIVEAOT_RTR_HEADER_SIZE     16U
#define NATIVEAOT_MAX_SECTIONS        512U
#define NATIVEAOT_MAX_SCAN_BYTES      (32U * 1024U * 1024U)
#define NATIVEAOT_MAX_HYDRATED_BYTES  (64U * 1024U * 1024U)
#define NATIVEAOT_MAX_STR_CHARS       4096U
#define NATIVEAOT_NATIVEFORMAT_MAGIC  0xDEADDFFDU
#define NATIVEAOT_MAX_SHORT_PAYLOAD   28U
#define NATIVEAOT_MODINFO_HAS_END_PTR 1U

#define NATIVEAOT_SEC_EAGER_CCTOR     205
#define NATIVEAOT_SEC_FROZEN_OBJECTS  206
#define NATIVEAOT_SEC_DEHYDRATED_DATA 207
#define NATIVEAOT_SEC_EMBEDDED_META   313
#define NATIVEAOT_SEC_COMMON_FIXUPS   327

static const char *nativeaot_section_name(st32 id) {
	switch (id) {
	case 200: return "StringTable";
	case 201: return "GCStaticRegion";
	case 202: return "ThreadStaticRegion";
	case 203: return "InterfaceDispatchTable";
	case 204: return "TypeManagerIndirection";
	case 205: return "EagerCctor";
	case 206: return "FrozenObjectRegion";
	case 207: return "DehydratedData";
	case 208: return "ThreadStaticOffsetRegion";
	case 209: return "ImportAddressTables";
	case 210: return "ModuleInitializerList";
	case 211: return "MethodEntrypoints";
	case 213: return "ReadOnlyData";
	case 301: return "TypeMap";
	case 302: return "ArrayMap";
	case 303: return "PointerTypeMap";
	case 304: return "FnPtrTypeMap";
	case 306: return "GenericInstanceMap";
	case 307: return "GenericParameterMap";
	case 308: return "MethodDefEntrypoints";
	case 309: return "FieldMap";
	case 310: return "StackTraceEmbeddedMetadata";
	case 311: return "StackTraceMethodMapping";
	case 313: return "EmbeddedMetadata";
	case 316: return "FieldAccessMap";
	case 319: return "VirtualInvokeMap";
	case 321: return "GenericVirtualMethodTable";
	case 322: return "InterfaceGenericVirtualMethodTable";
	case 324: return "BlobIdResourceIndex";
	case 325: return "BlobIdResourceData";
	case 327: return "CommonFixupsTable";
	case 330: return "GenericsHashtable";
	case 331: return "GenericMethodsHashtable";
	case 332: return "ExactMethodInstantiationsHashtable";
	case 333: return "ExternalTypeMap";
	case 334: return "ProxyTypeMap";
	default: return "Unknown";
	}
}

static void nativeaot_section_free(RzCoreNativeAotSection *sec) {
	free(sec);
}

static void nativeaot_string_free(RzCoreNativeAotString *s) {
	if (!s) {
		return;
	}
	free(s->value);
	free(s);
}

/**
 * \brief Frees an RzCoreNativeAotInfo structure and all owned vectors/strings.
 * \param info RzCoreNativeAotInfo instance (may be NULL)
 */
RZ_API void rz_core_nativeaot_info_free(RZ_NULLABLE RzCoreNativeAotInfo *info) {
	if (!info) {
		return;
	}
	rz_pvector_free(info->sections);
	rz_vector_fini(&info->eager_cctors);
	rz_pvector_free(info->strings);
	free(info);
}

static bool buf_ensure_cap(ut8 **buf, size_t *cap, size_t need, size_t max_out) {
	if (need > max_out) {
		return false;
	}
	if (need <= *cap) {
		return true;
	}
	size_t new_cap = *cap ? *cap : RZ_MIN((size_t)4096, max_out);
	while (new_cap < need) {
		if (new_cap > max_out / 2) {
			new_cap = max_out;
			break;
		}
		new_cap *= 2;
	}
	ut8 *grown = realloc(*buf, new_cap);
	if (!grown) {
		return false;
	}
	*buf = grown;
	*cap = new_cap;
	return true;
}

/**
 * \brief Decodes a .NET NativeAOT DehydratedData (section ID 207) command stream into its hydrated memory image.
 * \param src Compressed DehydratedData bytes (starting with the 4-byte relative destination offset)
 * \param src_len Byte length of src
 * \param src_va Virtual address of src[0] in the binary
 * \param word_size Target pointer size in bytes (4 or 8)
 * \param fixups Optional resolved CommonFixupsTable (section ID 327) target virtual addresses
 * \param n_fixups Number of entries in fixups
 * \param max_out Maximum hydrated output bytes permitted
 * \param dest_va_out Receives the destination runtime virtual address of hydrated byte 0
 * \param out_len Receives the total hydrated byte length
 * \return Newly allocated hydrated buffer on success, or NULL on invalid/truncated input
 */
static RZ_OWN ut8 *nativeaot_hydrate_impl(RZ_NONNULL const ut8 *src, size_t src_len, ut64 src_va,
	ut32 word_size, RZ_NULLABLE const ut64 *fixups, size_t n_fixups, size_t max_out,
	RZ_OUT ut64 *dest_va_out, RZ_OUT size_t *out_len, RZ_NULLABLE RzInterrupt *intr) {
	rz_return_val_if_fail(src && dest_va_out && out_len, NULL);
	*dest_va_out = 0;
	*out_len = 0;
	if (src_len < 4 || (word_size != 4 && word_size != 8) || max_out == 0) {
		return NULL;
	}
	if (max_out > NATIVEAOT_MAX_HYDRATED_BYTES) {
		max_out = NATIVEAOT_MAX_HYDRATED_BYTES;
	}

	st32 rel_dest = (st32)rz_read_le32(src);
	ut64 dest_va = src_va + (ut64)(st64)rel_dest;

	ut8 *out = NULL;
	size_t len = 0;
	size_t cap = 0;
	size_t pos = 4;
	size_t iters = 0;

	while (pos < src_len) {
		if ((iters++ & 0xfff) == 0 && rz_interrupt_is_breaked(intr)) {
			free(out);
			return NULL;
		}
		ut8 b = src[pos++];
		ut8 cmd = b & 0x7;
		ut32 pay = b >> 3;
		if (pay == 29) {
			if (pos + 1 > src_len) {
				free(out);
				return NULL;
			}
			pay = (ut32)src[pos] + NATIVEAOT_MAX_SHORT_PAYLOAD;
			pos += 1;
		} else if (pay == 30) {
			if (pos + 2 > src_len) {
				free(out);
				return NULL;
			}
			pay = (ut32)rz_read_le16(src + pos) + NATIVEAOT_MAX_SHORT_PAYLOAD;
			pos += 2;
		} else if (pay == 31) {
			if (pos + 4 > src_len) {
				free(out);
				return NULL;
			}
			ut32 raw = rz_read_le32(src + pos);
			if (raw > UT32_MAX - NATIVEAOT_MAX_SHORT_PAYLOAD) {
				free(out);
				return NULL;
			}
			pay = raw + NATIVEAOT_MAX_SHORT_PAYLOAD;
			pos += 4;
		}

		switch (cmd) {
		case 0: { // Copy
			if (pay > src_len - pos || pay > max_out - len) {
				free(out);
				return NULL;
			}
			if (!buf_ensure_cap(&out, &cap, len + pay, max_out)) {
				free(out);
				return NULL;
			}
			if (pay > 0) {
				memcpy(out + len, src + pos, pay);
				pos += pay;
				len += pay;
			}
			break;
		}
		case 1: { // ZeroFill
			if (pay > max_out - len) {
				free(out);
				return NULL;
			}
			if (!buf_ensure_cap(&out, &cap, len + pay, max_out)) {
				free(out);
				return NULL;
			}
			if (pay > 0) {
				memset(out + len, 0, pay);
				len += pay;
			}
			break;
		}
		case 2: { // RelPtr32Reloc (indexed into CommonFixupsTable)
			if (4 > max_out - len || !buf_ensure_cap(&out, &cap, len + 4, max_out)) {
				free(out);
				return NULL;
			}
			ut32 val = 0;
			if (fixups && pay < n_fixups) {
				val = (ut32)(fixups[pay] - (dest_va + len));
			}
			rz_write_le32(out + len, val);
			len += 4;
			break;
		}
		case 3: { // PtrReloc (indexed into CommonFixupsTable)
			if (word_size > max_out - len || !buf_ensure_cap(&out, &cap, len + word_size, max_out)) {
				free(out);
				return NULL;
			}
			ut64 val = (fixups && pay < n_fixups) ? fixups[pay] : 0;
			if (word_size == 8) {
				rz_write_le64(out + len, val);
			} else {
				rz_write_le32(out + len, (ut32)val);
			}
			len += word_size;
			break;
		}
		case 4: { // InlineRelPtr32Reloc
			if (pay > (src_len - pos) / 4 || (size_t)pay > (max_out - len) / 4) {
				free(out);
				return NULL;
			}
			if (!buf_ensure_cap(&out, &cap, len + (size_t)pay * 4, max_out)) {
				free(out);
				return NULL;
			}
			for (ut32 i = 0; i < pay; i++) {
				st32 rel = (st32)rz_read_le32(src + pos);
				ut64 target = (src_va + pos) + (ut64)(st64)rel;
				ut32 out_rel = (ut32)(target - (dest_va + len));
				rz_write_le32(out + len, out_rel);
				pos += 4;
				len += 4;
			}
			break;
		}
		case 5: { // InlinePtrReloc
			if (pay > (src_len - pos) / 4 || (size_t)pay > (max_out - len) / word_size) {
				free(out);
				return NULL;
			}
			if (!buf_ensure_cap(&out, &cap, len + (size_t)pay * word_size, max_out)) {
				free(out);
				return NULL;
			}
			for (ut32 i = 0; i < pay; i++) {
				st32 rel = (st32)rz_read_le32(src + pos);
				ut64 target = (src_va + pos) + (ut64)(st64)rel;
				if (word_size == 8) {
					rz_write_le64(out + len, target);
				} else {
					rz_write_le32(out + len, (ut32)target);
				}
				pos += 4;
				len += word_size;
			}
			break;
		}
		default:
			free(out);
			return NULL;
		}
	}

	if (!out) {
		out = calloc(1, 1);
		if (!out) {
			return NULL;
		}
	}
	*dest_va_out = dest_va;
	*out_len = len;
	return out;
}

/**
 * \brief Decodes a .NET NativeAOT DehydratedData (section ID 207) command stream into its hydrated memory image.
 * \param src Compressed DehydratedData bytes (starting with the 4-byte relative destination offset)
 * \param src_len Byte length of src
 * \param src_va Virtual address of src[0] in the binary
 * \param word_size Target pointer size in bytes (4 or 8)
 * \param fixups Optional resolved CommonFixupsTable (section ID 327) target virtual addresses
 * \param n_fixups Number of entries in fixups
 * \param max_out Maximum hydrated output bytes permitted
 * \param dest_va_out Receives the destination runtime virtual address of hydrated byte 0
 * \param out_len Receives the total hydrated byte length
 * \return Newly allocated hydrated buffer on success, or NULL on invalid/truncated input
 */
RZ_API RZ_OWN ut8 *rz_core_nativeaot_hydrate(RZ_NONNULL const ut8 *src, size_t src_len, ut64 src_va,
	ut32 word_size, RZ_NULLABLE const ut64 *fixups, size_t n_fixups, size_t max_out,
	RZ_OUT ut64 *dest_va_out, RZ_OUT size_t *out_len) {
	return nativeaot_hydrate_impl(src, src_len, src_va, word_size, fixups, n_fixups, max_out,
		dest_va_out, out_len, NULL);
}

static ut64 nativeaot_file_va_to_paddr(RZ_NULLABLE RzBinObject *obj, ut64 file_va) {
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

static ut64 nativeaot_resolve_sec_addr(RZ_NONNULL RzBinObject *obj, RZ_NONNULL const RzBinSection *sec, bool use_va) {
	if (use_va) {
		if (sec->vaddr == UT64_MAX) {
			return UT64_MAX;
		}
		if (obj->info && !obj->info->has_va) {
			return sec->paddr;
		}
		return rz_bin_object_addr_with_base(obj, sec->vaddr);
	}
	return sec->paddr;
}

static ut64 nativeaot_va_to_io_addr(RZ_NULLABLE RzBinObject *obj, ut64 addr, bool use_va) {
	if (!obj || use_va || (obj->info && !obj->info->has_va)) {
		return addr;
	}
	return nativeaot_file_va_to_paddr(obj, addr);
}

static ut64 nativeaot_flag_addr(RZ_NULLABLE RzBinObject *obj, ut64 addr, bool use_va) {
	if (!obj || use_va || (obj->info && !obj->info->has_va)) {
		return addr;
	}
	ut64 paddr = nativeaot_file_va_to_paddr(obj, addr);
	return paddr != UT64_MAX ? paddr : addr;
}

static bool validate_rtr_header_in_buf(const ut8 *buf, size_t len, size_t off, ut64 base_va,
	RZ_NULLABLE RzBinObject *obj, bool use_va, RzCoreNativeAotInfo *out) {
	if (off + NATIVEAOT_RTR_HEADER_SIZE > len || UT64_ADD_OVFCHK(base_va, off)) {
		return false;
	}
	if (rz_read_le32(buf + off) != NATIVEAOT_RTR_MAGIC) {
		return false;
	}
	ut16 maj = rz_read_le16(buf + off + 4);
	ut16 minv = rz_read_le16(buf + off + 6);
	ut32 flags = rz_read_le32(buf + off + 8);
	ut16 nsecs = rz_read_le16(buf + off + 12);
	ut8 esz = buf[off + 14];
	ut8 etype = buf[off + 15];

	if (maj < 1 || maj > 32 || minv > 100 || nsecs < 1 || nsecs > NATIVEAOT_MAX_SECTIONS) {
		return false;
	}
	if ((esz != 16 && esz != 24) || etype != 1) {
		return false;
	}
	size_t table_bytes = (size_t)nsecs * (size_t)esz;
	if (off + NATIVEAOT_RTR_HEADER_SIZE + table_bytes > len) {
		return false;
	}

	ut32 known_hits = 0;
	const ut8 *rows = buf + off + NATIVEAOT_RTR_HEADER_SIZE;
	for (ut16 i = 0; i < nsecs; i++) {
		const ut8 *row = rows + (size_t)i * esz;
		st32 sid = (st32)rz_read_le32(row);
		ut32 sflags = rz_read_le32(row + 4);
		ut64 start = esz == 24 ? rz_read_le64(row + 8) : (ut64)rz_read_le32(row + 8);
		ut64 end = esz == 24 ? rz_read_le64(row + 16) : (ut64)rz_read_le32(row + 12);
		if (sid < 100 || sid > 500) {
			return false;
		}
		if ((sflags & NATIVEAOT_MODINFO_HAS_END_PTR) && end < start) {
			return false;
		}
		if (sid >= 200 && sid <= 399) {
			known_hits++;
		}
	}
	if (known_hits == 0) {
		return false;
	}

	const bool apply_baddr = obj && use_va && (!obj->info || obj->info->has_va);
	out->rtr_header_addr = base_va + off;
	out->major_version = maj;
	out->minor_version = minv;
	out->flags = flags;
	out->entry_size = esz;
	out->entry_type = etype;

	for (ut16 i = 0; i < nsecs; i++) {
		const ut8 *row = rows + (size_t)i * esz;
		RzCoreNativeAotSection *sec = RZ_NEW0(RzCoreNativeAotSection);
		if (!sec) {
			rz_pvector_clear(out->sections);
			return false;
		}
		sec->section_id = (st32)rz_read_le32(row);
		sec->flags = rz_read_le32(row + 4);
		ut64 raw_start = esz == 24 ? rz_read_le64(row + 8) : (ut64)rz_read_le32(row + 8);
		ut64 raw_end = esz == 24 ? rz_read_le64(row + 16) : (ut64)rz_read_le32(row + 12);
		sec->start = (apply_baddr && raw_start) ? rz_bin_object_addr_with_base(obj, raw_start) : raw_start;
		sec->end = (apply_baddr && raw_end) ? rz_bin_object_addr_with_base(obj, raw_end) : raw_end;
		sec->name = nativeaot_section_name(sec->section_id);
		if (!rz_pvector_push(out->sections, sec)) {
			nativeaot_section_free(sec);
			rz_pvector_clear(out->sections);
			return false;
		}
	}
	return true;
}

static bool scan_range_for_rtr(RzCore *core, ut64 addr, ut64 size,
	RZ_NULLABLE RzBinObject *obj, bool use_va, RzCoreNativeAotInfo *info) {
	if (!size || size > NATIVEAOT_MAX_SCAN_BYTES || rz_interrupt_is_breaked(core->intr)) {
		return false;
	}
	ut8 *buf = malloc((size_t)size);
	if (!buf) {
		return false;
	}
	int nr = rz_io_nread_at(core->io, addr, buf, (size_t)size);
	bool found = false;
	for (size_t off = 0; nr > 0 && off + NATIVEAOT_RTR_HEADER_SIZE <= (size_t)nr; off += 4) {
		if ((off & 0xfff) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		if (buf[off] == 'R' && buf[off + 1] == 'T' && buf[off + 2] == 'R' && buf[off + 3] == 0) {
			if (validate_rtr_header_in_buf(buf, (size_t)nr, off, addr, obj, use_va, info)) {
				found = true;
				break;
			}
		}
	}
	free(buf);
	return found;
}

static bool is_preferred_rtr_section(RZ_NULLABLE const char *name) {
	return name && (strstr(name, "rdata") || strstr(name, "rodata") || strstr(name, "__const") || strstr(name, "__DATA_CONST"));
}

static bool find_rtr_header(RzCore *core, RZ_NULLABLE RzBinObject *obj, bool use_va,
	RzCoreNativeAotInfo *info, ut64 *hydrated_sec_vsize) {
	*hydrated_sec_vsize = 0;
	const RzPVector *secs = obj ? rz_bin_object_get_sections_all(obj) : NULL;

	if (secs && !rz_pvector_empty(secs)) {
		const bool is_macho = obj->info && obj->info->rclass && strstr(obj->info->rclass, "mach");
		size_t total_scanned = 0;
		void **it;
		// Pass 1: record hydrated section vsize and scan preferred read-only data sections
		rz_pvector_foreach (secs, it) {
			if (rz_interrupt_is_breaked(core->intr)) {
				return false;
			}
			const RzBinSection *sec = *it;
			if (!sec || !sec->name || sec->is_segment) {
				continue;
			}
			if (RZ_STR_EQ(sec->name, "hydrated") || RZ_STR_EQ(sec->name, "__hydrated") ||
				(is_macho && (rz_str_endswith(sec->name, ".__hydrated") || rz_str_endswith(sec->name, ".hydrated")))) {
				*hydrated_sec_vsize = sec->vsize;
			}
		}
		rz_pvector_foreach (secs, it) {
			if (total_scanned >= NATIVEAOT_MAX_SCAN_BYTES || rz_interrupt_is_breaked(core->intr)) {
				return false;
			}
			const RzBinSection *sec = *it;
			if (!sec || !sec->name || sec->is_segment || !sec->size || (sec->perm & RZ_PERM_X)) {
				continue;
			}
			if (is_preferred_rtr_section(sec->name)) {
				ut64 sec_addr = nativeaot_resolve_sec_addr(obj, sec, use_va);
				if (sec_addr == UT64_MAX) {
					continue;
				}
				ut64 scan_sz = RZ_MIN(sec->size, (ut64)(NATIVEAOT_MAX_SCAN_BYTES - total_scanned));
				total_scanned += (size_t)scan_sz;
				if (scan_range_for_rtr(core, sec_addr, scan_sz, obj, use_va, info)) {
					return true;
				}
			}
		}
		// Pass 2: fallback to any remaining non-executable readable section
		rz_pvector_foreach (secs, it) {
			if (total_scanned >= NATIVEAOT_MAX_SCAN_BYTES || rz_interrupt_is_breaked(core->intr)) {
				return false;
			}
			const RzBinSection *sec = *it;
			if (!sec || sec->is_segment || !sec->size || (sec->perm & RZ_PERM_X) ||
				!(sec->perm & RZ_PERM_R) || is_preferred_rtr_section(sec->name)) {
				continue;
			}
			ut64 sec_addr = nativeaot_resolve_sec_addr(obj, sec, use_va);
			if (sec_addr == UT64_MAX) {
				continue;
			}
			ut64 scan_sz = RZ_MIN(sec->size, (ut64)(NATIVEAOT_MAX_SCAN_BYTES - total_scanned));
			total_scanned += (size_t)scan_sz;
			if (scan_range_for_rtr(core, sec_addr, scan_sz, obj, use_va, info)) {
				return true;
			}
		}
		return false;
	}

	// Fallback for raw/malloc IO descriptors without a parsed RzBinObject
	if (core->io && core->io->desc) {
		ut64 sz = rz_io_desc_size(core->io->desc);
		if (sz > 0 && sz <= 4 * 1024 * 1024) {
			return scan_range_for_rtr(core, 0, sz, obj, use_va, info);
		}
	}
	return false;
}

static const RzCoreNativeAotSection *find_rtr_section(const RzCoreNativeAotInfo *info, st32 id) {
	void **it;
	rz_pvector_foreach (info->sections, it) {
		const RzCoreNativeAotSection *s = *it;
		if (s && s->section_id == id) {
			return s;
		}
	}
	return NULL;
}

static bool rtr_section_has_range(RZ_NULLABLE const RzCoreNativeAotSection *sec) {
	return sec && (sec->flags & NATIVEAOT_MODINFO_HAS_END_PTR) && sec->end > sec->start;
}

static ut64 *load_common_fixups(RzCore *core, RZ_NULLABLE RzBinObject *obj, bool use_va,
	const RzCoreNativeAotSection *sec, size_t *n_out) {
	*n_out = 0;
	if (!rtr_section_has_range(sec) || rz_interrupt_is_breaked(core->intr)) {
		return NULL;
	}
	ut64 io_addr = nativeaot_va_to_io_addr(obj, sec->start, use_va);
	if (io_addr == UT64_MAX) {
		return NULL;
	}
	ut64 sz = sec->end - sec->start;
	if (sz < 4 || sz > NATIVEAOT_MAX_SCAN_BYTES) {
		return NULL;
	}
	size_t count = (size_t)(sz / 4);
	ut8 *raw = malloc((size_t)sz);
	ut64 *fixups = calloc(count, sizeof(ut64));
	if (!raw || !fixups) {
		free(raw);
		free(fixups);
		return NULL;
	}
	int nr = rz_io_nread_at(core->io, io_addr, raw, (size_t)sz);
	if (nr < 4) {
		free(raw);
		free(fixups);
		return NULL;
	}
	size_t actual = (size_t)nr / 4;
	size_t resolved = 0;
	for (size_t i = 0; i < actual; i++) {
		if ((i & 0xfff) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		st32 rel = (st32)rz_read_le32(raw + i * 4);
		fixups[i] = (sec->start + i * 4) + (ut64)(st64)rel;
		resolved++;
	}
	free(raw);
	*n_out = resolved;
	return fixups;
}

static bool validate_utf16_string(const ut8 *raw, ut32 char_len) {
	if (!raw || char_len == 0 || char_len > NATIVEAOT_MAX_STR_CHARS) {
		return false;
	}
	bool has_printable = false;
	for (ut32 i = 0; i < char_len; i++) {
		ut16 ch = rz_read_le16(raw + (size_t)i * 2);
		if (ch == 0) {
			return false;
		}
		if (ch >= 0xD800 && ch <= 0xDBFF) {
			if (i + 1 >= char_len) {
				return false;
			}
			ut16 lo = rz_read_le16(raw + (size_t)(i + 1) * 2);
			if (lo < 0xDC00 || lo > 0xDFFF) {
				return false;
			}
			has_printable = true;
			i++;
			continue;
		}
		if (ch >= 0xDC00 && ch <= 0xDFFF) {
			return false;
		}
		if ((ch >= 0x20 && ch < 0x7f) || ch >= 0xA0) {
			has_printable = true;
		} else if (ch != '\t' && ch != '\n' && ch != '\r' && ch != '\v' && ch != '\f') {
			return false;
		}
	}
	return has_printable;
}

static void extract_frozen_strings(const ut8 *buf, size_t len, ut64 base_va, ut32 word_size,
	RzPVector /*<RzCoreNativeAotString *>*/ *out_strings, RZ_NULLABLE RzInterrupt *intr) {
	if (!buf || len < word_size + 6 || !out_strings || rz_interrupt_is_breaked(intr)) {
		return;
	}
	RzPVector /*<RzCoreNativeAotString *>*/ *candidates = rz_pvector_new((RzPVectorFree)nativeaot_string_free);
	HtUU *mt_counts = ht_uu_new();
	if (!candidates || !mt_counts) {
		rz_pvector_free(candidates);
		ht_uu_free(mt_counts);
		return;
	}

	ut64 top_mt = 0;
	ut64 top_count = 0;

	for (size_t off = 0; off + word_size + 6 <= len;) {
		if ((off & 0xfff) == 0 && rz_interrupt_is_breaked(intr)) {
			break;
		}
		ut64 mt = word_size == 8 ? rz_read_le64(buf + off) : (ut64)rz_read_le32(buf + off);
		ut32 slen = rz_read_le32(buf + off + word_size);
		size_t hdr_sz = (size_t)word_size + 4;
		if (mt != 0 && slen >= 1 && slen <= NATIVEAOT_MAX_STR_CHARS &&
			hdr_sz + ((size_t)slen + 1) * 2 <= len - off && !UT64_ADD_OVFCHK(base_va, off)) {
			const ut8 *chars = buf + off + hdr_sz;
			ut16 nul = rz_read_le16(chars + (size_t)slen * 2);
			if (nul == 0 && validate_utf16_string(chars, slen)) {
				char *utf8 = (char *)rz_str_utf16_to_utf8(chars, (size_t)slen * 2, false);
				if (utf8 && *utf8) {
					RzCoreNativeAotString *st = RZ_NEW0(RzCoreNativeAotString);
					if (st) {
						st->vaddr = base_va + off;
						st->mt_addr = mt;
						st->length = slen;
						st->value = utf8;
						if (rz_pvector_push(candidates, st)) {
							bool found_mt = false;
							ut64 cnt = ht_uu_find(mt_counts, mt, &found_mt);
							cnt = found_mt ? cnt + 1 : 1;
							ht_uu_update(mt_counts, mt, cnt);
							if (cnt > top_count) {
								top_count = cnt;
								top_mt = mt;
							}
							size_t step = RZ_ROUND(hdr_sz + ((size_t)slen + 1) * 2, word_size);
							off += step ? step : word_size;
							continue;
						}
						nativeaot_string_free(st);
					} else {
						free(utf8);
					}
				} else {
					free(utf8);
				}
			}
		}
		off += word_size;
	}

	// When >= 3 strings share a dominant System.String MethodTable*, filter to that exact MT
	const bool filter_mt = top_count >= 3;
	void **it;
	rz_pvector_foreach (candidates, it) {
		RzCoreNativeAotString *st = *it;
		if (!st || (filter_mt && st->mt_addr != top_mt)) {
			continue;
		}
		if (rz_pvector_push(out_strings, st)) {
			*it = NULL;
		}
	}

	rz_pvector_free(candidates);
	ht_uu_free(mt_counts);
}

/**
 * \brief Parses .NET NativeAOT ReadyToRun metadata, hydrates DehydratedData, and extracts frozen System.String objects and EagerCctors.
 * \param core RzCore instance
 * \return Owned RzCoreNativeAotInfo on success, or NULL if the binary is not a NativeAOT image
 */
RZ_API RZ_OWN RzCoreNativeAotInfo *rz_core_nativeaot_parse(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->io, NULL);

	RzCoreNativeAotInfo *info = RZ_NEW0(RzCoreNativeAotInfo);
	if (!info) {
		return NULL;
	}
	info->sections = rz_pvector_new((RzPVectorFree)nativeaot_section_free);
	info->strings = rz_pvector_new((RzPVectorFree)nativeaot_string_free);
	rz_vector_init(&info->eager_cctors, sizeof(ut64), NULL, NULL);
	if (!info->sections || !info->strings) {
		rz_core_nativeaot_info_free(info);
		return NULL;
	}

	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	const bool use_va = core->io->va;
	rz_interrupt_break_push(core->intr, NULL, NULL);

	ut64 hydrated_sec_vsize = 0;
	if (!find_rtr_header(core, obj, use_va, info, &hydrated_sec_vsize)) {
		rz_interrupt_break_pop(core->intr);
		rz_core_nativeaot_info_free(info);
		return NULL;
	}

	ut32 word_size = info->entry_size == 16 ? 4 : 8;

	// 1. Parse EagerCctor (section ID 205: array of int32 relative pointers)
	const RzCoreNativeAotSection *cctor_sec = find_rtr_section(info, NATIVEAOT_SEC_EAGER_CCTOR);
	if (rtr_section_has_range(cctor_sec) && !rz_interrupt_is_breaked(core->intr)) {
		ut64 csz = cctor_sec->end - cctor_sec->start;
		ut64 cctor_io = nativeaot_va_to_io_addr(obj, cctor_sec->start, use_va);
		if (cctor_io != UT64_MAX && csz >= 4 && csz <= 1024 * 1024) {
			ut8 *cbuf = malloc((size_t)csz);
			if (cbuf) {
				int nr = rz_io_nread_at(core->io, cctor_io, cbuf, (size_t)csz);
				for (size_t off = 0; nr > 0 && off + 4 <= (size_t)nr; off += 4) {
					if ((off & 0xfff) == 0 && rz_interrupt_is_breaked(core->intr)) {
						break;
					}
					st32 rel = (st32)rz_read_le32(cbuf + off);
					ut64 target = (cctor_sec->start + (ut64)off) + (ut64)(st64)rel;
					target = nativeaot_flag_addr(obj, target, use_va);
					rz_vector_push(&info->eager_cctors, &target);
				}
				free(cbuf);
			}
		}
	}

	// 2. Check EmbeddedMetadata (section ID 313) for NativeFormat 0xDEADDFFD magic
	const RzCoreNativeAotSection *meta_sec = find_rtr_section(info, NATIVEAOT_SEC_EMBEDDED_META);
	if (rtr_section_has_range(meta_sec) && !rz_interrupt_is_breaked(core->intr)) {
		info->metadata_addr = nativeaot_flag_addr(obj, meta_sec->start, use_va);
		info->metadata_size = meta_sec->end - meta_sec->start;
		ut64 meta_io = nativeaot_va_to_io_addr(obj, meta_sec->start, use_va);
		ut8 mbuf[4] = { 0 };
		if (meta_io != UT64_MAX && rz_io_nread_at(core->io, meta_io, mbuf, 4) == 4 &&
			rz_read_le32(mbuf) == NATIVEAOT_NATIVEFORMAT_MAGIC) {
			info->has_native_format_metadata = true;
		}
	}

	// 3. Load CommonFixupsTable (section ID 327) and hydrate DehydratedData (section ID 207)
	size_t n_fixups = 0;
	ut64 *fixups = load_common_fixups(core, obj, use_va, find_rtr_section(info, NATIVEAOT_SEC_COMMON_FIXUPS), &n_fixups);

	ut8 *hydrated = NULL;
	ut64 hydrated_va = 0;
	size_t hydrated_len = 0;
	const RzCoreNativeAotSection *dehyd_sec = find_rtr_section(info, NATIVEAOT_SEC_DEHYDRATED_DATA);
	if (rtr_section_has_range(dehyd_sec) && !rz_interrupt_is_breaked(core->intr)) {
		ut64 dsz = dehyd_sec->end - dehyd_sec->start;
		ut64 dehyd_io = nativeaot_va_to_io_addr(obj, dehyd_sec->start, use_va);
		if (dehyd_io != UT64_MAX && dsz >= 4 && dsz <= NATIVEAOT_MAX_SCAN_BYTES) {
			ut8 *dbuf = malloc((size_t)dsz);
			if (dbuf) {
				int nr = rz_io_nread_at(core->io, dehyd_io, dbuf, (size_t)dsz);
				if (nr >= 4) {
					size_t max_out = hydrated_sec_vsize ? (size_t)RZ_MIN(hydrated_sec_vsize, NATIVEAOT_MAX_HYDRATED_BYTES)
									    : (16U * 1024U * 1024U);
					hydrated = nativeaot_hydrate_impl(dbuf, (size_t)nr, dehyd_sec->start,
						word_size, fixups, n_fixups, max_out, &hydrated_va, &hydrated_len, core->intr);
					if (hydrated) {
						info->hydrated_addr = nativeaot_flag_addr(obj, hydrated_va, use_va);
						info->hydrated_size = hydrated_len;
					}
				}
				free(dbuf);
			}
		}
	}
	free(fixups);

	// 4. Extract System.String objects from FrozenObjectRegion (section ID 206)
	const RzCoreNativeAotSection *frozen_sec = find_rtr_section(info, NATIVEAOT_SEC_FROZEN_OBJECTS);
	if (rtr_section_has_range(frozen_sec) && !rz_interrupt_is_breaked(core->intr)) {
		ut64 fsz = frozen_sec->end - frozen_sec->start;
		if (hydrated && frozen_sec->start >= hydrated_va &&
			frozen_sec->start - hydrated_va < hydrated_len &&
			fsz <= hydrated_len - (frozen_sec->start - hydrated_va)) {
			extract_frozen_strings(hydrated + (frozen_sec->start - hydrated_va), (size_t)fsz,
				nativeaot_flag_addr(obj, frozen_sec->start, use_va), word_size, info->strings, core->intr);
		} else if (fsz <= NATIVEAOT_MAX_SCAN_BYTES) {
			ut64 frozen_io = nativeaot_va_to_io_addr(obj, frozen_sec->start, use_va);
			if (frozen_io != UT64_MAX) {
				ut8 *fbuf = malloc((size_t)fsz);
				if (fbuf) {
					int nr = rz_io_nread_at(core->io, frozen_io, fbuf, (size_t)fsz);
					if (nr > 0) {
						extract_frozen_strings(fbuf, (size_t)nr,
							nativeaot_flag_addr(obj, frozen_sec->start, use_va),
							word_size, info->strings, core->intr);
					}
					free(fbuf);
				}
			}
		}
	}
	free(hydrated);
	rz_interrupt_break_pop(core->intr);

	return info;
}

static void annotate_nativeaot_info(RzCore *core, const RzCoreNativeAotInfo *info) {
	ut32 word_size = info->entry_size == 16 ? 4 : 8;
	if (core->flags) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
		rz_flag_set(core->flags, "sym.nativeaot.rtr_header", info->rtr_header_addr, NATIVEAOT_RTR_HEADER_SIZE);
		for (size_t i = 0; i < rz_vector_len(&info->eager_cctors); i++) {
			ut64 addr = *(const ut64 *)rz_vector_index_ptr(&info->eager_cctors, i);
			char fname[64];
			rz_strf(fname, "sym.nativeaot.cctor.%" PFMTSZu, i);
			rz_flag_set(core->flags, fname, addr, 1);
		}
		rz_flag_space_pop(core->flags);

		rz_flag_space_push(core->flags, RZ_FLAGS_FS_STRINGS);
		void **it;
		size_t idx = 0;
		rz_pvector_foreach (info->strings, it) {
			const RzCoreNativeAotString *st = *it;
			if (!st || RZ_STR_ISEMPTY(st->value)) {
				continue;
			}
			char short_name[40];
			size_t out_i = 0;
			for (const char *p = st->value; *p && out_i + 1 < sizeof(short_name); p++) {
				char c = *p;
				short_name[out_i++] = (IS_PRINTABLE(c) && (IS_DIGIT(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_')) ? c : '_';
			}
			short_name[out_i] = '\0';
			char flag_name[96];
			rz_strf(flag_name, "str.aot.%" PFMTSZu ".%s", idx, short_name);
			ut64 str_size = (ut64)word_size + 4 + ((ut64)st->length + 1) * 2;
			rz_flag_set(core->flags, flag_name, st->vaddr, (ut32)RZ_MIN(str_size, UT32_MAX));
			idx++;
		}
		rz_flag_space_pop(core->flags);
	}

	if (core->analysis) {
		char *hdr_cmt = rz_str_newf("NativeAOT ReadyToRun v%u.%u (%" PFMTSZu " sections)",
			info->major_version, info->minor_version, rz_pvector_len(info->sections));
		if (hdr_cmt) {
			rz_core_meta_comment_add(core, hdr_cmt, info->rtr_header_addr);
			free(hdr_cmt);
		}
		for (size_t i = 0; i < rz_vector_len(&info->eager_cctors); i++) {
			ut64 addr = *(const ut64 *)rz_vector_index_ptr(&info->eager_cctors, i);
			char *cmt = rz_str_newf("NativeAOT EagerCctor[%" PFMTSZu "]", i);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, addr);
				free(cmt);
			}
		}
		void **it;
		rz_pvector_foreach (info->strings, it) {
			const RzCoreNativeAotString *st = *it;
			if (!st || RZ_STR_ISEMPTY(st->value)) {
				continue;
			}
			ut64 str_size = (ut64)word_size + 4 + ((ut64)st->length + 1) * 2;
			rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF8,
				st->vaddr, str_size, st->value);
		}
	}
}

/**
 * \brief Recovers and annotates .NET NativeAOT ReadyToRun metadata, eager cctors, and hydrated frozen strings (`aaln`/`aalnj`).
 * \param core RzCore instance
 * \param state Optional command output state (standard or JSON)
 * \return true if a NativeAOT ReadyToRun header was found and processed
 */
RZ_API bool rz_core_analysis_recover_nativeaot(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core, false);

	RzCoreNativeAotInfo *info = rz_core_nativeaot_parse(core);
	if (!info) {
		RZ_LOG_ERROR("No .NET NativeAOT ReadyToRun header found.\n");
		return false;
	}

	annotate_nativeaot_info(core, info);

	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_kn(pj, "rtr_header", info->rtr_header_addr);
		pj_ki(pj, "major_version", info->major_version);
		pj_ki(pj, "minor_version", info->minor_version);
		pj_kn(pj, "flags", info->flags);
		pj_ki(pj, "entry_size", info->entry_size);
		pj_kn(pj, "hydrated_addr", info->hydrated_addr);
		pj_kn(pj, "hydrated_size", info->hydrated_size);
		pj_kb(pj, "has_native_format_metadata", info->has_native_format_metadata);
		pj_kn(pj, "metadata_addr", info->metadata_addr);
		pj_kn(pj, "metadata_size", info->metadata_size);

		pj_ka(pj, "sections");
		void **it;
		rz_pvector_foreach (info->sections, it) {
			const RzCoreNativeAotSection *s = *it;
			pj_o(pj);
			pj_ki(pj, "id", s->section_id);
			pj_ks(pj, "name", s->name);
			pj_kn(pj, "flags", s->flags);
			pj_kn(pj, "start", s->start);
			pj_kn(pj, "end", s->end);
			pj_end(pj);
		}
		pj_end(pj);

		pj_ka(pj, "eager_cctors");
		for (size_t i = 0; i < rz_vector_len(&info->eager_cctors); i++) {
			ut64 addr = *(const ut64 *)rz_vector_index_ptr(&info->eager_cctors, i);
			pj_n(pj, addr);
		}
		pj_end(pj);

		pj_ka(pj, "strings");
		rz_pvector_foreach (info->strings, it) {
			const RzCoreNativeAotString *st = *it;
			pj_o(pj);
			pj_kn(pj, "vaddr", st->vaddr);
			pj_kn(pj, "mt_addr", st->mt_addr);
			pj_kn(pj, "length", st->length);
			pj_ks(pj, "value", st->value);
			pj_end(pj);
		}
		pj_end(pj);
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_cons_printf(core->cons, "NativeAOT ReadyToRun v%u.%u at 0x%" PFMT64x " (sections: %" PFMTSZu ", eager_cctors: %" PFMTSZu ", frozen_strings: %" PFMTSZu ")\n",
			info->major_version, info->minor_version, info->rtr_header_addr,
			rz_pvector_len(info->sections), rz_vector_len(&info->eager_cctors), rz_pvector_len(info->strings));
		if (info->hydrated_size) {
			rz_cons_printf(core->cons, "  hydrated: 0x%" PFMT64x " (size 0x%" PFMT64x ")\n",
				info->hydrated_addr, info->hydrated_size);
		}
		if (info->metadata_size) {
			rz_cons_printf(core->cons, "  metadata: 0x%" PFMT64x " (size 0x%" PFMT64x ", NativeFormat: %s)\n",
				info->metadata_addr, info->metadata_size,
				info->has_native_format_metadata ? "yes" : "no");
		}
		void **it;
		rz_pvector_foreach (info->sections, it) {
			const RzCoreNativeAotSection *s = *it;
			rz_cons_printf(core->cons, "  section[%3d] %-34s 0x%" PFMT64x "..0x%" PFMT64x " (flags=%u)\n",
				s->section_id, s->name, s->start, s->end, s->flags);
		}
		for (size_t i = 0; i < rz_vector_len(&info->eager_cctors); i++) {
			ut64 addr = *(const ut64 *)rz_vector_index_ptr(&info->eager_cctors, i);
			rz_cons_printf(core->cons, "  cctor[%" PFMTSZu "] 0x%" PFMT64x "\n", i, addr);
		}
	}

	rz_core_nativeaot_info_free(info);
	return true;
}
