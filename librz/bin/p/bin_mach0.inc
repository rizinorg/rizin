// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include <rz_core.h>
#include "../i/private.h"
#include "mach0/mach0.h"
#include "objc/mach0_classes.h"
#include <rz_util/ht_uu.h>

// wip settings

static RzBinInfo *mach0_info(RzBinFile *bf);

static Sdb *mach0_get_sdb(RzBinFile *bf) {
	RzBinObject *o = bf->o;
	if (!o) {
		return NULL;
	}
	struct MACH0_(obj_t) *bin = (struct MACH0_(obj_t) *)o->bin_obj;
	return bin ? bin->kv : NULL;
}

static char *mach0_entitlements(RzBinFile *bf, bool json) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	struct MACH0_(obj_t) *bin = bf->o->bin_obj;
	if (!bin->signature) {
		return NULL;
	}
	if (json) {
		PJ *pj = pj_new();
		pj_s(pj, (const char *)bin->signature);
		return pj_drain(pj);
	} else {
		return rz_str_dup((const char *)bin->signature);
	}
}

static bool mach0_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	rz_return_val_if_fail(bf && obj && buf, false);
	struct MACH0_(opts_t) opts;
	MACH0_(opts_set_default)
	(&opts);
	struct MACH0_(obj_t) *res = MACH0_(new_buf)(buf, &opts);
	if (res) {
		sdb_ns_set(sdb, "info", res->kv);
		obj->bin_obj = res;
		return true;
	}
	return false;
}

static void mach0_destroy(RzBinFile *bf) {
	MACH0_(mach0_free)
	(bf->o->bin_obj);
}

static ut64 mach0_baddr(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, UT64_MAX);
	struct MACH0_(obj_t) *bin = bf->o->bin_obj;
	return MACH0_(get_baddr)(bin);
}

static RzPVector /*<RzBinVirtualFile *>*/ *mach0_virtual_files(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	struct MACH0_(obj_t) *obj = bf->o->bin_obj;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_virtual_file_free);
	if (!ret) {
		return NULL;
	}

	// virtual file for reloc targets (where the relocs will point into)
	ut64 rtmsz = MACH0_(reloc_targets_vfile_size)(obj);
	if (rtmsz) {
		RzBuffer *buf = rz_buf_new_empty(rtmsz);
		if (!buf) {
			return ret;
		}
		RzBinVirtualFile *vf = RZ_NEW0(RzBinVirtualFile);
		if (!vf) {
			rz_buf_free(buf);
			return ret;
		}
		vf->buf = buf;
		vf->buf_owned = true;
		vf->name = rz_str_dup(MACH0_VFILE_NAME_RELOC_TARGETS);
		rz_pvector_push(ret, vf);
	}

	// virtual file mirroring the raw file, but with relocs patched
	if (MACH0_(needs_patched_vfile)(obj)) {
		RzBuffer *out_buf = rz_buf_new_sparse_overlay(bf->buf, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
		if (!out_buf) {
			return ret;
		}
		MACH0_(apply_patches)(obj, out_buf);
		// from now on, all writes should propagate through to the actual file
		rz_buf_sparse_set_write_mode(out_buf, RZ_BUF_SPARSE_WRITE_MODE_THROUGH);
		RzBinVirtualFile *vf = RZ_NEW0(RzBinVirtualFile);
		if (!vf) {
			rz_buf_free(out_buf);
			return ret;
		}
		vf->buf = out_buf;
		vf->buf_owned = true;
		vf->name = rz_str_dup(MACH0_VFILE_NAME_PATCHED);
		rz_pvector_push(ret, vf);
	}
	return ret;
}

static RzPVector /*<RzBinMap *>*/ *mach0_maps(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	return MACH0_(get_maps)(bf->o->bin_obj, bf->o->boffset);
}

static RzPVector /*<RzBinSection *>*/ *mach0_sections(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	return MACH0_(get_segments)(bf->o->bin_obj, bf->o->boffset);
}

static RzStructuredData *mach0_structure(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);
	return MACH0_(mach_structure)(bf->o->bin_obj);
}

static RzPVector /*<RzBinField *>*/ *mach0_fields(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj && bf->rbin, NULL);
	struct MACH0_(obj_t) *bin = bf->o->bin_obj;
	RzIO *io = bf->rbin->iob.io;
	// the fields are reported at the virtual address of the header when io.va is enabled
	ut64 base = io && io->va ? MACH0_(paddr_to_vaddr)(bin, 0) : 0;
	return MACH0_(mach_fields)(bin, base);
}

/**
 * \brief Adds the offset of the Mach-O in the opened file \p boffset to the physical address \p paddr
 * \return The physical address of the opened file, or UT64_MAX if \p paddr is UT64_MAX (i.e. unknown) or it overflows
 */
static ut64 mach0_add_boffset(ut64 paddr, ut64 boffset) {
	if (paddr == UT64_MAX || UT64_ADD_OVFCHK(paddr, boffset)) {
		return UT64_MAX;
	}
	return paddr + boffset;
}

/**
 * \brief Removes the thumb bit from \p vaddr and \p paddr when \p vaddr is a valid address with it set
 * \return true if the thumb bit was set
 */
static bool mach0_realign_thumb(ut64 *paddr, ut64 *vaddr) {
	if (*vaddr == UT64_MAX || !(*vaddr & 1)) {
		return false;
	}
	(*vaddr)--;
	if (*paddr != 0 && *paddr != UT64_MAX) {
		(*paddr)--;
	}
	return true;
}

/**
 * \brief Converts a virtual address into a physical address of the opened file
 * \return The physical address (including the offset of the Mach-O in the file), or UT64_MAX if \p vaddr is not mapped
 */
static ut64 mach0_vaddr_to_file_paddr(RzBinFile *bf, ut64 vaddr) {
	ut64 paddr = 0;
	if (!MACH0_(vaddr_to_paddr_checked)(bf->o->bin_obj, vaddr, &paddr)) {
		return UT64_MAX;
	}
	return paddr + bf->o->boffset;
}

/**
 * \brief Creates the entry of a constructor/destructor
 * \param hpaddr Physical address of the pointer to the function
 * \param vaddr Virtual address of the function (value of the pointer)
 */
static RzBinAddr *newEntry(RzBinFile *bf, ut64 hpaddr, ut64 vaddr, int type, int bits) {
	RzBinAddr *ptr = RZ_NEW0(RzBinAddr);
	if (ptr) {
		// realign due to thumb
		if (bits == 16 && vaddr != UT64_MAX && vaddr & 1) {
			vaddr--;
		}
		ptr->vaddr = vaddr;
		ptr->paddr = mach0_vaddr_to_file_paddr(bf, vaddr);
		ptr->hpaddr = hpaddr;
		ptr->bits = bits;
		ptr->type = type;
	}
	return ptr;
}

static void process_constructors(RzBinFile *bf, RzPVector /*<RzBinAddr *>*/ *ret, int bits) {
	RzPVector *secs = mach0_sections(bf);
	void **iter;
	RzBinSection *sec;
	int type;
	const ut64 buf_size = rz_buf_size(bf->buf);
	const bool big_endian = ((struct MACH0_(obj_t) *)bf->o->bin_obj)->big_endian;
	rz_pvector_foreach (secs, iter) {
		sec = *iter;
		type = -1;
		if (strstr(sec->name, "_mod_fini_func")) {
			type = RZ_BIN_ENTRY_TYPE_FINI;
		} else if (strstr(sec->name, "_mod_init_func")) {
			type = RZ_BIN_ENTRY_TYPE_INIT;
		}
		if (type != -1) {
			// sec->paddr is a physical address of the opened file, bf->buf holds only the Mach-O (e.g. a fat slice)
			const ut64 buf_off = sec->paddr - bf->o->boffset;
			// the section size comes from the file
			if (!sec->size || sec->paddr < bf->o->boffset || buf_off > buf_size || sec->size > buf_size - buf_off) {
				RZ_LOG_ERROR("process_constructors: cannot process section %s\n", sec->name);
				continue;
			}
			ut8 *buf = calloc(sec->size, 1);
			if (!buf) {
				continue;
			}
			st64 read = rz_buf_read_at(bf->buf, buf_off, buf, sec->size);
			if (read < 0 || (ut64)read < sec->size) {
				RZ_LOG_ERROR("process_constructors: cannot process section %s\n", sec->name);
				free(buf);
				continue;
			}
			// the pointers have the size and the endianness of the binary (16 bits is thumb, i.e. 32 bit pointers)
			const ut64 ptr_size = bits == 64 ? 8 : 4;
			for (ut64 i = 0; i + ptr_size <= sec->size; i += ptr_size) {
				const ut64 vaddr = rz_read_ble(buf + i, big_endian, ptr_size * 8);
				RzBinAddr *ba = newEntry(bf, sec->paddr + i, vaddr, type, bits);
				if (ba) {
					rz_pvector_push(ret, ba);
				}
			}
			free(buf);
		}
	}
	rz_pvector_free(secs);
}

static RzPVector /*<RzBinAddr *>*/ *mach0_entries(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o, NULL);

	RzBinAddr *ptr = NULL;
	struct addr_t *entry = NULL;

	RzPVector *ret = rz_pvector_new(free);
	if (!ret) {
		return NULL;
	}

	int bits = MACH0_(get_bits)(bf->o->bin_obj);
	if (!(entry = MACH0_(get_entrypoint)(bf->o->bin_obj))) {
		return ret;
	}
	if ((ptr = RZ_NEW0(RzBinAddr))) {
		ptr->paddr = mach0_add_boffset(entry->offset, bf->o->boffset);
		ptr->vaddr = entry->addr;
		// physical address of the header field, when known
		ptr->hpaddr = entry->haddr ? entry->haddr + bf->o->boffset : 0;
		ptr->bits = bits;
		// realign due to thumb
		if (bits == 16) {
			mach0_realign_thumb(&ptr->paddr, &ptr->vaddr);
		}
		rz_pvector_push(ret, ptr);
	}

	process_constructors(bf, ret, bits);
	// constructors
	free(entry);
	return ret;
}

static void _handle_arm_thumb(struct MACH0_(obj_t) * bin, RzBinSymbol **p) {
	RzBinSymbol *ptr = *p;
	// the lowest bit of the virtual address marks thumb functions
	if (bin && mach0_realign_thumb(&ptr->paddr, &ptr->vaddr)) {
		ptr->bits = 16;
	}
}

static RzPVector /*<RzBinSymbol *>*/ *mach0_symbols(RzBinFile *bf) {
	struct MACH0_(obj_t) * bin;
	int i;
	const struct symbol_t *syms = NULL;
	RzBinSymbol *ptr = NULL;
	RzBinObject *obj = bf ? bf->o : NULL;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	int wordsize = 0;
	if (!ret) {
		return NULL;
	}
	if (!obj || !obj->bin_obj) {
		free(ret);
		return NULL;
	}
	bool isStripped = false;
	wordsize = MACH0_(get_bits)(obj->bin_obj);

	// OLD CODE
	if (!(syms = MACH0_(get_symbols)(obj->bin_obj))) {
		return ret;
	}
	RzSetU *symcache = rz_set_u_new();
	bin = (struct MACH0_(obj_t) *)obj->bin_obj;
	for (i = 0; !syms[i].last; i++) {
		if (syms[i].name == NULL || syms[i].name[0] == '\0' || syms[i].addr < 100) {
			continue;
		}
		if (!(ptr = RZ_NEW0(RzBinSymbol))) {
			break;
		}
		ptr->name = rz_str_dup((char *)syms[i].name);
		ptr->is_imported = syms[i].is_imported;
		ptr->forwarder = "NONE";
		ptr->bind = (syms[i].type == RZ_BIN_MACH0_SYMBOL_TYPE_LOCAL) ? RZ_BIN_BIND_LOCAL_STR : RZ_BIN_BIND_GLOBAL_STR;
		ptr->type = RZ_BIN_TYPE_FUNC_STR;
		ptr->vaddr = syms[i].addr;
		ptr->paddr = mach0_add_boffset(syms[i].offset, obj->boffset);
		ptr->size = syms[i].size;
		ptr->bits = syms[i].bits;
		if (bin->hdr.cputype == CPU_TYPE_ARM && wordsize < 64) {
			_handle_arm_thumb(bin, &ptr);
		}
		ptr->ordinal = i;
		bin->dbg_info = strncmp(ptr->name, "radr://", 7) ? 0 : 1;
		rz_set_u_add(symcache, ptr->vaddr);
		rz_pvector_push(ret, ptr);
	}
	// functions from LC_FUNCTION_STARTS
	if (bin->func_start) {
		ut64 value = 0, address = 0;
		const ut8 *temp = bin->func_start;
		const ut8 *temp_end = bin->func_start + bin->func_size;
		while (temp + 3 < temp_end && *temp) {
			const ut8 *next = rz_uleb128(temp, (int)RZ_MIN(temp_end - temp, ST32_MAX - 1), &value, NULL);
			if (!next || next <= temp) {
				break;
			}
			temp = next;
			address += value;
			ptr = RZ_NEW0(RzBinSymbol);
			if (!ptr) {
				break;
			}
			// the function starts are offsets from the base virtual address
			ptr->vaddr = bin->baddr + address;
			ptr->paddr = mach0_vaddr_to_file_paddr(bf, ptr->vaddr);
			ptr->size = 0;
			ptr->name = rz_str_newf("func.%08" PFMT64x, ptr->vaddr);
			ptr->type = RZ_BIN_TYPE_FUNC_STR;
			ptr->forwarder = "NONE";
			ptr->bind = RZ_BIN_BIND_LOCAL_STR;
			ptr->ordinal = i++;
			if (bin->hdr.cputype == CPU_TYPE_ARM && wordsize < 64) {
				_handle_arm_thumb(bin, &ptr);
			}
			rz_pvector_push(ret, ptr);
			// if any func is not found in syms then we can consider it is stripped
			if (!isStripped) {
				if (!rz_set_u_contains(symcache, ptr->vaddr)) {
					isStripped = true;
				}
			}
		}
	}
	if (isStripped) {
		bin->dbg_info |= RZ_BIN_DBG_STRIPPED;
	}
	rz_set_u_free(symcache);
	return ret;
}

static RzBinImport *import_from_name(RzBin *rbin, const char *orig_name, HtPP /*<char *, RzBinImport *>*/ *imports_by_name) {
	if (imports_by_name) {
		bool found = false;
		RzBinImport *ptr = ht_pp_find(imports_by_name, orig_name, &found);
		if (found) {
			return ptr;
		}
	}

	RzBinImport *ptr = NULL;
	if (!(ptr = RZ_NEW0(RzBinImport))) {
		return NULL;
	}

	char *name = (char *)orig_name;
	const char *_objc_class = "_OBJC_CLASS_$";
	const int _objc_class_len = strlen(_objc_class);
	const char *_objc_metaclass = "_OBJC_METACLASS_$";
	const int _objc_metaclass_len = strlen(_objc_metaclass);
	char *type = "FUNC";

	if (!strncmp(name, _objc_class, _objc_class_len)) {
		name += _objc_class_len;
		type = "OBJC_CLASS";
	} else if (!strncmp(name, _objc_metaclass, _objc_metaclass_len)) {
		name += _objc_metaclass_len;
		type = "OBJC_METACLASS";
	}

	// Remove the extra underscore that every import seems to have in Mach-O.
	if (*name == '_') {
		name++;
	}
	ptr->name = rz_str_dup(name);
	ptr->bind = "NONE";
	ptr->type = rz_str_constpool_get(&rbin->constpool, type);

	if (imports_by_name) {
		ht_pp_insert(imports_by_name, orig_name, ptr);
	}

	return ptr;
}

static void mach0_import_fini_kv(HtPPKv *kv, RZ_UNUSED void *user) {
	rz_bin_import_free(kv->value);
}

typedef struct {
	RzBin *bin;
	struct MACH0_(obj_t) * obj;
	RzPVector /*<RzBinImport *>*/ *imports_dst;
} ImportsForeachCtx;

static void imports_foreach_cb(char *name, int ord, void *user) {
	ImportsForeachCtx *ctx = user;
	RzBinImport *ptr = import_from_name(ctx->bin, name, NULL);
	if (!ptr) {
		free(name);
		return;
	}
	ptr->ordinal = ord;
	if (ptr->ordinal < rz_pvector_len(&ctx->obj->imports_by_ord)) {
		rz_pvector_set(&ctx->obj->imports_by_ord, ptr->ordinal, ptr);
	}
	if (!strcmp(name, "_NSConcreteGlobalBlock")) {
		ctx->obj->has_blocks_ext = true;
	}
	rz_pvector_push(ctx->imports_dst, ptr);
	free(name);
}

static RzPVector /*<RzBinImport *>*/ *mach0_imports(RzBinFile *bf) {
	RzBinObject *obj = bf ? bf->o : NULL;
	struct MACH0_(obj_t) *bin = bf ? bf->o->bin_obj : NULL;
	if (!obj || !bin || !obj->bin_obj) {
		return NULL;
	}
	bin->has_blocks_ext = false;
	RzPVector *ret = rz_pvector_new((RzListFree)rz_bin_import_free);
	if (!ret) {
		return NULL;
	}
	if (!rz_pvector_len(&bin->imports_by_ord)) {
		size_t count = MACH0_(imports_count)(bin);
		if (count) {
			void **imp = rz_pvector_insert_range(&bin->imports_by_ord, 0, NULL, count);
			if (imp) {
				memset(imp, 0, sizeof(void *) * rz_pvector_len(&bin->imports_by_ord));
			}
		}
	}
	ImportsForeachCtx ctx = { bf->rbin, bin, ret };
	// clang-format off
	MACH0_(imports_foreach)(bin, imports_foreach_cb, &ctx);
	// clang-format on
	return ret;
}

static RzPVector /*<RzBinReloc *>*/ *mach0_relocs(RzBinFile *bf) {
	RzPVector *ret = NULL;
	struct MACH0_(obj_t) *bin = NULL;
	RzBinObject *obj = bf ? bf->o : NULL;
	if (bf && bf->o) {
		bin = bf->o->bin_obj;
	}
	if (!obj || !obj->bin_obj || !(ret = rz_pvector_new(free))) {
		return NULL;
	}
	if (!bin->imports_by_name) {
		HtPPOptions options = {
			.finiKV = mach0_import_fini_kv,
		};
		bin->imports_by_name = ht_pp_new_opt(&options);
		if (!bin->imports_by_name) {
			rz_pvector_free(ret);
			return NULL;
		}
	}

	RzSkipList *relocs = MACH0_(get_relocs)(bf->o->bin_obj);
	if (!relocs) {
		return ret;
	}
	RzSkipListNode *it;
	struct reloc_t *reloc;
	rz_skiplist_foreach (relocs, it, reloc) {
		RzBinReloc *ptr = RZ_NEW0(RzBinReloc);
		if (!ptr) {
			break;
		}
		ptr->type = reloc->type;
		ptr->additive = 0;
		if (reloc->name[0]) {
			RzBinImport *imp;
			if (!(imp = import_from_name(bf->rbin, (char *)reloc->name, bin->imports_by_name))) {
				free(ptr);
				break;
			}
			ptr->import = imp;
		} else if (reloc->ord >= 0 && reloc->ord < rz_pvector_len(&bin->imports_by_ord)) {
			ptr->import = rz_pvector_at(&bin->imports_by_ord, reloc->ord);
		}
		ptr->addend = reloc->addend;
		ptr->vaddr = reloc->addr;
		ptr->paddr = mach0_add_boffset(reloc->offset, bf->o->boffset);
		ptr->target_vaddr = reloc->target;
		rz_pvector_push(ret, ptr);
	}
	return ret;
}

static RzPVector /*<char *>*/ *mach0_libs(RzBinFile *bf) {
	int i;
	char *ptr = NULL;
	struct lib_t *libs;
	RzPVector *ret = NULL;
	RzBinObject *obj = bf ? bf->o : NULL;

	if (!obj || !obj->bin_obj || !(ret = rz_pvector_new(free))) {
		return NULL;
	}
	if ((libs = MACH0_(get_libs)(obj->bin_obj))) {
		for (i = 0; !libs[i].last; i++) {
			ptr = rz_str_dup(libs[i].name);
			rz_pvector_push(ret, ptr);
		}
		free(libs);
	}
	return ret;
}

static RzBinInfo *mach0_info(RzBinFile *bf) {
	struct MACH0_(obj_t) *bin = NULL;
	char *str;

	rz_return_val_if_fail(bf && bf->o, NULL);
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}

	bin = bf->o->bin_obj;
	if (bf->file) {
		ret->file = rz_str_dup(bf->file);
	}
	if ((str = MACH0_(get_class)(bin))) {
		ret->bclass = str;
	}
	if (bin) {
		ret->dbg_info = bin->dbg_info;
		ret->lang = bin->lang;
		ret->is_encrypted = bin->is_encrypted;
		ret->bits = MACH0_(get_bits)(bin);
	}
	ret->intrp = rz_str_dup(MACH0_(get_intrp)(bin));
	ret->compiler = rz_str_dup("");
	ret->rclass = rz_str_dup("mach0");
	ret->os = rz_str_dup("darwin");
	ret->subsystem = rz_str_dup(MACH0_(get_platform)(bin));
	ret->arch = strdup(MACH0_(get_cputype)(bin));
	ret->cpu = MACH0_(get_cpusubtype)(bin);
	ret->machine = MACH0_(get_cpusubtype)(bin);
	ret->type = MACH0_(get_filetype)(bin);
	ret->big_endian = bin->big_endian;
	ret->bits = MACH0_(get_bits)(bin);
	ret->has_va = true;
	ret->has_pie = MACH0_(is_pie)(bin);
	ret->has_nx = MACH0_(has_nx)(bin);
	ret->has_ptr_auth = MACH0_(has_ptr_auth)(bin);
	ret->extra_dict = MACH0_(get_security)(bin);

	return ret;
}

static RzPVector /*<RzBinClass *>*/ *mach0_classes(RzBinFile *bf) {
	return MACH0_(parse_classes)(bf, NULL);
}
