// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 pancake
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>

#include "core_private.h"

/* The reference analysis code has been based on Alvaro's
 * rzpipe-python script which was based on FireEye script for IDA Pro.
 *
 * https://www.fireeye.com/blog/threat-research/2017/03/introduction_to_reve.html
 */

typedef struct {
	RzCore *core;
	RzBinObject *obj;
	bool va;
	HtUP *up;
	size_t word_size;
	RzBinSection *_selrefs;
	RzBinSection *_msgrefs;
	RzBinSection *_const;
	RzBinSection *_data;
} RzCoreObjc;

const size_t objc2ClassSize = 0x28;
const size_t objc2ClassInfoOffs = 0x20;
const size_t objc2ClassMethSize = 0x18;
const size_t objc2ClassSmallMethSize = 0x0c;
const size_t objc2ClassBaseMethsOffs = 0x20;
const size_t objc2ClassMethImpOffs = 0x10;

#define OBJC_METHOD_LIST_FLAG_IS_SMALL   0x80000000U
#define OBJC_METHOD_LIST_FLAG_DIRECT_SEL 0x40000000U

#define OBJC_BLOCK_SMALL_DESCRIPTOR (1U << 22)
#define OBJC_BLOCK_HAS_COPY_DISPOSE (1U << 25)
#define OBJC_BLOCK_IS_GLOBAL        (1U << 28)
#define OBJC_BLOCK_HAS_SIGNATURE    (1U << 30)

#define OBJC_BLOCK_SMALL_DESC_BASE_SIZE      12
#define OBJC_BLOCK_SMALL_DESC_COPY_DISP_SIZE 20
#define OBJC_BLOCK_SMALL_DESC_SIZE_MASK      0x7fffffffU

#define OBJC_STUB_MAX_IMPS 1

static void array_add(RzCoreObjc *o, ut64 va, ut64 xrefs_to) {
	bool found = false;
	RzVector *vec = ht_up_find(o->up, va, &found);
	if (!found || !vec) {
		vec = rz_vector_new(sizeof(ut64), NULL, NULL);
		ht_up_insert(o->up, va, vec);
	}
	ut64 *addr;
	rz_vector_foreach (vec, addr) {
		if (xrefs_to == *addr) {
			return;
		}
	}
	// extend vector and insert new element
	rz_vector_push(vec, &xrefs_to);
}

static inline bool isValid(ut64 addr) {
	return (addr != 0LL && addr != UT64_MAX);
}

static inline bool isInvalid(ut64 addr) {
	return !isValid(addr);
}

static inline ut64 objc_sec_addr(RzBinObject *obj, const RzBinSection *s, bool va) {
	return va ? rz_bin_object_addr_with_base(obj, s->vaddr) : s->paddr;
}

static inline ut64 objc_sec_size(const RzBinSection *s, bool va) {
	return va ? s->vsize : s->size;
}

static ut64 objc_resolve_ptr(RzBinObject *obj, ut64 raw_va, bool va) {
	if (isInvalid(raw_va)) {
		return UT64_MAX;
	}
	if (!obj) {
		return va ? raw_va : UT64_MAX;
	}
	if (va) {
		if (!obj->baddr_shift) {
			return raw_va;
		}
		ut64 shifted = rz_bin_object_addr_with_base(obj, raw_va);
		if (rz_bin_get_section_at(obj, shifted, true)) {
			return shifted;
		}
		if (rz_bin_get_section_at(obj, raw_va, true)) {
			return raw_va;
		}
		return shifted;
	}
	ut64 target_va = rz_bin_object_addr_with_base(obj, raw_va);
	RzBinSection *sec = rz_bin_get_section_at(obj, target_va, true);
	if (!sec && obj->baddr_shift) {
		target_va = raw_va;
		sec = rz_bin_get_section_at(obj, target_va, true);
	}
	if (!sec) {
		return UT64_MAX;
	}
	ut64 sec_va = rz_bin_object_addr_with_base(obj, sec->vaddr);
	if (target_va < sec_va) {
		return UT64_MAX;
	}
	ut64 delta = target_va - sec_va;
	if (delta >= sec->size || UT64_ADD_OVFCHK(sec->paddr, delta)) {
		return UT64_MAX;
	}
	return sec->paddr + delta;
}

static inline bool inBetween(const RzCoreObjc *o, const RzBinSection *s, ut64 addr) {
	if (!o || !s || isInvalid(addr)) {
		return false;
	}
	const ut64 from = objc_sec_addr(o->obj, s, o->va);
	const ut64 sz = objc_sec_size(s, o->va);
	if (UT64_ADD_OVFCHK(from, sz)) {
		return false;
	}
	const ut64 to = from + sz;
	return addr >= from && addr < to;
}

static ut32 readDword(RzCoreObjc *objc, ut64 addr, bool *success) {
	ut8 buf[4];
	*success = rz_io_read_at_mapped(objc->core->io, addr, buf, sizeof(buf));
	return rz_read_le32(buf);
}

static ut64 readQword(RzCoreObjc *objc, ut64 addr, bool *success) {
	ut8 buf[8] = { 0 };
	*success = rz_io_read_at_mapped(objc->core->io, addr, buf, sizeof(buf));
	return rz_read_le64(buf);
}

static void objc_analyze(RzCore *core) {
	const char *notify = "Analyzing code to find selfref references";
	rz_core_notify_begin(core, "%s", notify);
	(void)rz_core_analysis_refs(core, 0);
	if (!strcmp("arm", rz_config_get(core->config, "asm.arch"))) {
		const bool emu_lazy = rz_config_get_i(core->config, "emu.lazy");
		rz_config_set_i(core->config, "emu.lazy", true);
		rz_core_analysis_esil_default(core);
		rz_config_set_i(core->config, "emu.lazy", emu_lazy);
	}
	rz_core_notify_done(core, "%s", notify);
}

static ut64 getRefPtr(RzCoreObjc *o, ut64 classMethodsVA, bool *rfound) {
	*rfound = false;

	bool readSuccess;
	ut64 rawNamePtr = readQword(o, classMethodsVA, &readSuccess);
	if (!readSuccess) {
		return UT64_MAX;
	}
	ut64 namePtr = objc_resolve_ptr(o->obj, rawNamePtr, o->va);
	if (isInvalid(namePtr)) {
		return UT64_MAX;
	}

	size_t cnt = 0;
	ut64 ref = UT64_MAX;
	bool isMsgRef = false;

	RzVector *vec = ht_up_find(o->up, namePtr, rfound);
	if (!*rfound || !vec) {
		*rfound = false;
		return false;
	}
	ut64 *addr;
	rz_vector_foreach (vec, addr) {
		const ut64 at = *addr;
		if (inBetween(o, o->_selrefs, at)) {
			isMsgRef = false;
			ref = at;
		} else if (inBetween(o, o->_msgrefs, at)) {
			isMsgRef = true;
			ref = at;
		} else if (inBetween(o, o->_const, at)) {
			cnt++;
		}
	}
	if (cnt > 1 || ref == 0 || ref == UT64_MAX) {
		*rfound = false;
		return UT64_MAX;
	}
	return isMsgRef ? ref - 8 : ref;
}

static bool objc_build_refs(RzCoreObjc *objc) {
	ut64 off;
	rz_return_val_if_fail(objc->_const && objc->_selrefs, false);

	const ut64 va_const = objc_sec_addr(objc->obj, objc->_const, objc->va);
	size_t ss_const = objc_sec_size(objc->_const, objc->va);
	const ut64 va_selrefs = objc_sec_addr(objc->obj, objc->_selrefs, objc->va);
	size_t ss_selrefs = objc_sec_size(objc->_selrefs, objc->va);

	// TODO: check if ss_const or ss_selrefs are too big before going further
	size_t maxsize = RZ_MAX(ss_const, ss_selrefs);
	if (maxsize == 0) {
		return false;
	}
	ut8 *buf = calloc(1, maxsize);
	if (!buf) {
		return false;
	}
	const size_t word_size = objc->word_size; // assuming 8 because of the read_le64
	if (!rz_io_read_at_mapped(objc->core->io, va_const, buf, ss_const)) {
		RZ_LOG_ERROR("aao: Cannot read the whole const section %zu\n", ss_const);
		free(buf);
		return false;
	}
	for (off = 0; off + word_size < ss_const && (off + 8) < maxsize; off += word_size) {
		if (rz_interrupt_is_breaked(objc->core->intr)) {
			free(buf);
			return false;
		}
		ut64 va = va_const + off;
		ut64 xrefs_to = objc_resolve_ptr(objc->obj, rz_read_le64(buf + off), objc->va);
		if (isValid(xrefs_to)) {
			array_add(objc, va, xrefs_to);
		}
	}
	if (!rz_io_read_at_mapped(objc->core->io, va_selrefs, buf, ss_selrefs)) {
		RZ_LOG_ERROR("aao: Cannot read the whole selrefs section\n");
		free(buf);
		return false;
	}
	for (off = 0; off + word_size < ss_selrefs && (off + 8) < maxsize; off += word_size) {
		if (rz_interrupt_is_breaked(objc->core->intr)) {
			free(buf);
			return false;
		}
		ut64 va = va_selrefs + off;
		ut64 xrefs_to = objc_resolve_ptr(objc->obj, rz_read_le64(buf + off), objc->va);
		if (isValid(xrefs_to)) {
			array_add(objc, xrefs_to, va);
		}
	}
	free(buf);
	return true;
}

static RzCoreObjc *core_objc_new(RzCore *core) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *sections = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	if (!sections) {
		return false;
	}
	RzCoreObjc *o = RZ_NEW0(RzCoreObjc);
	if (!o) {
		return NULL;
	}
	o->core = core;
	o->obj = obj;
	o->va = core->io->va;
	o->word_size = rz_asm_is_bits(core->rasm, 64) ? 8 : 4;
	if (o->word_size != 8) {
		RZ_LOG_WARN("aao is experimental on 32bit binaries\n");
	}

	RzBinSection *s;
	void **iter;
	rz_pvector_foreach (sections, iter) {
		s = *iter;
		const char *name = s->name;
		if (strstr(name, "__objc_data")) {
			o->_data = s;
		} else if (strstr(name, "__objc_selrefs")) {
			o->_selrefs = s;
		} else if (strstr(name, "__objc_msgrefs")) {
			o->_msgrefs = s;
		} else if (strstr(name, "__objc_const")) {
			o->_const = s;
		}
	}
	if (!o->_const || !o->_selrefs || ((o->_selrefs || o->_msgrefs) && !(o->_data && o->_const))) {
		free(o);
		return NULL;
	}
	o->up = ht_up_new(NULL, (HtUPFreeValue)rz_vector_free);

	return o;
}

static void core_objc_free(RzCoreObjc *o) {
	if (o) {
		ht_up_free(o->up);
		free(o);
	}
}

static bool objc_find_refs(RzCore *core) {
	RzCoreObjc *objc = core_objc_new(core);
	if (!objc) {
		RZ_LOG_DEBUG("Could not find necessary Objective-C sections...\n");
		return false;
	}

	if (!objc_build_refs(objc)) {
		core_objc_free(objc);
		return false;
	}
	const char *notify = "Parsing metadata in ObjC to find hidden xrefs";
	rz_core_notify_begin(core, "%s", notify);

	size_t total_xrefs = 0;
	bool readSuccess = true;
	const ut64 va_data = objc_sec_addr(objc->obj, objc->_data, objc->va);
	const ut64 ss_data = objc_sec_size(objc->_data, objc->va);
	for (ut64 off = 0; off < ss_data && readSuccess; off += objc2ClassSize) {
		if (!readSuccess || rz_interrupt_is_breaked(core->intr)) {
			break;
		}

		ut64 va = va_data + off;
		// XXX do a single rz_io_read_at_mapped() and just rz_read_le64() here
		ut64 rawClassRo = readQword(objc, va + objc2ClassInfoOffs, &readSuccess) & ~7ULL;
		if (!readSuccess || isInvalid(rawClassRo)) {
			continue;
		}
		ut64 classRoVA = objc_resolve_ptr(objc->obj, rawClassRo, objc->va);
		if (isInvalid(classRoVA)) {
			continue;
		}
		ut64 rawClassMethods = readQword(objc, classRoVA + objc2ClassBaseMethsOffs, &readSuccess);
		if (!readSuccess || isInvalid(rawClassMethods)) {
			continue;
		}
		ut64 classMethodsVA = objc_resolve_ptr(objc->obj, rawClassMethods, objc->va);
		if (isInvalid(classMethodsVA)) {
			continue;
		}

		ut32 entsize_flags = readDword(objc, classMethodsVA, &readSuccess);
		if (!readSuccess) {
			continue;
		}
		ut32 count = readDword(objc, classMethodsVA + 4, &readSuccess);
		if (!readSuccess || ((ut32)count == UT32_MAX)) {
			continue;
		}

		const bool is_small = (entsize_flags & OBJC_METHOD_LIST_FLAG_IS_SMALL) != 0;
		const bool is_direct_sel = (entsize_flags & OBJC_METHOD_LIST_FLAG_DIRECT_SEL) != 0;
		const size_t meth_stride = is_small ? objc2ClassSmallMethSize : objc2ClassMethSize;
		classMethodsVA += 8; // advance to start of class methods array
		ut64 span = (ut64)meth_stride * count;
		if (span > 0xfffff || classMethodsVA > UT64_MAX - span) {
			RZ_LOG_WARN("objc: the input binary might be malformed or this could be a bug.\n");
			continue;
		}
		ut64 to = classMethodsVA + span;
		for (va = classMethodsVA; va < to; va += meth_stride) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			bool found = false;
			ut64 selRefVA = UT64_MAX;
			ut64 funcVA = UT64_MAX;
			if (is_small) {
				bool ok_name = false, ok_imp = false;
				st32 name_rel = (st32)readDword(objc, va, &ok_name);
				st32 imp_rel = (st32)readDword(objc, va + 8, &ok_imp);
				if (!ok_name || !ok_imp) {
					break;
				}
				ut64 name_ptr = va + (ut64)(st64)name_rel;
				funcVA = (va + 8) + (ut64)(st64)imp_rel;
				if (is_direct_sel) {
					RzVector *vec = ht_up_find(objc->up, name_ptr, &found);
					if (found && vec) {
						ut64 *addr_it;
						rz_vector_foreach (vec, addr_it) {
							if (inBetween(objc, objc->_selrefs, *addr_it)) {
								selRefVA = *addr_it;
								break;
							}
						}
					}
					found = isValid(selRefVA);
				} else if (inBetween(objc, objc->_selrefs, name_ptr)) {
					selRefVA = name_ptr;
					found = true;
				} else {
					bool ok_sel = false;
					ut64 sel_str = objc_resolve_ptr(objc->obj, readQword(objc, name_ptr, &ok_sel), objc->va);
					if (ok_sel && isValid(sel_str)) {
						RzVector *vec = ht_up_find(objc->up, sel_str, &found);
						if (found && vec) {
							ut64 *addr_it;
							rz_vector_foreach (vec, addr_it) {
								if (inBetween(objc, objc->_selrefs, *addr_it)) {
									selRefVA = *addr_it;
									break;
								}
							}
						}
						found = isValid(selRefVA);
					}
				}
			} else {
				selRefVA = getRefPtr(objc, va, &found);
				if (found) {
					bool succ = false;
					funcVA = objc_resolve_ptr(objc->obj, readQword(objc, va + objc2ClassMethImpOffs, &succ), objc->va);
					if (!succ) {
						break;
					}
				}
			}
			if (!found || isInvalid(funcVA)) {
				continue;
			}

			RzList *list = rz_analysis_xrefs_get_to(core->analysis, selRefVA);
			if (list) {
				RzListIter *iter;
				RzAnalysisXRef *xref;
				rz_list_foreach (list, iter, xref) {
					rz_analysis_xrefs_set(core->analysis, xref->from, funcVA, RZ_ANALYSIS_XREF_TYPE_CODE);
					total_xrefs++;
				}
			}
			rz_list_free(list);
		}
	}
	rz_core_notify_done(core, "%s", notify);

	const ut64 va_selrefs = objc_sec_addr(objc->obj, objc->_selrefs, objc->va);
	const ut64 sz_selrefs = objc_sec_size(objc->_selrefs, objc->va);
	const ut64 ss_selrefs = UT64_ADD_OVFCHK(va_selrefs, sz_selrefs) ? UT64_MAX : va_selrefs + sz_selrefs;

	rz_core_notify_begin(core, "Found %zu objc xrefs...", total_xrefs);
	size_t total_words = 0;
	const size_t word_size = objc->word_size;
	for (ut64 a = va_selrefs; a < ss_selrefs && !rz_interrupt_is_breaked(core->intr); a += word_size) {
		rz_meta_set(core->analysis, RZ_META_TYPE_DATA, a, word_size, NULL);
		total_words++;
		if (UT64_ADD_OVFCHK(a, word_size)) {
			break;
		}
	}
	rz_core_notify_done(core, "Found %zu objc xrefs in %zu dwords.", total_xrefs, total_words);
	core_objc_free(objc);
	return true;
}

typedef struct {
	RzCore *core;
	HtSP /*<const char *, RzVector<ut64> *>*/ *sel_to_imps;
	RzSetU *seen_stubs;
	size_t linked;
} ObjcStubLinkCtx;

static bool link_objc_stub_flag_cb(RzFlagItem *fi, void *user) {
	ObjcStubLinkCtx *ctx = user;
	if (rz_interrupt_is_breaked(ctx->core->intr)) {
		return false;
	}
	if (!fi) {
		return true;
	}
	const char *sel = NULL;
	const char *candidates[2] = { fi->realname, fi->name };
	for (size_t i = 0; i < 2 && !sel; i++) {
		if (RZ_STR_ISEMPTY(candidates[i])) {
			continue;
		}
		const char *needle = strstr(candidates[i], "objc_msgSend$");
		if (needle) {
			sel = needle + strlen("objc_msgSend$");
			break;
		}
		needle = strstr(candidates[i], "stub.objc_msgSend_");
		if (needle) {
			sel = needle + strlen("stub.objc_msgSend_");
			break;
		}
	}
	if (RZ_STR_ISEMPTY(sel)) {
		return true;
	}
	RzVector *imps = ht_sp_find(ctx->sel_to_imps, sel, NULL);
	if (!imps || rz_vector_empty(imps) || rz_vector_len(imps) > OBJC_STUB_MAX_IMPS) {
		return true;
	}
	if (rz_set_u_contains(ctx->seen_stubs, fi->offset)) {
		return true;
	}
	rz_set_u_add(ctx->seen_stubs, fi->offset);
	RzList *callers = rz_analysis_xrefs_get_to(ctx->core->analysis, fi->offset);
	if (!callers) {
		return true;
	}
	RzListIter *it;
	RzAnalysisXRef *xref;
	rz_list_foreach (callers, it, xref) {
		if (!xref || (xref->type != RZ_ANALYSIS_XREF_TYPE_CALL && xref->type != RZ_ANALYSIS_XREF_TYPE_CODE)) {
			continue;
		}
		ut64 *imp;
		rz_vector_foreach (imps, imp) {
			rz_analysis_xrefs_set(ctx->core->analysis, xref->from, *imp, RZ_ANALYSIS_XREF_TYPE_CALL);
			ctx->linked++;
		}
	}
	rz_list_free(callers);
	return true;
}

static size_t objc_link_msg_send_stubs(RzCore *core) {
	if (!core || !core->bin || !core->flags || !core->analysis) {
		return 0;
	}
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *classes = obj ? rz_bin_object_get_classes(obj) : NULL;
	if (!classes || rz_pvector_empty(classes)) {
		return 0;
	}
	HtSP *sel_to_imps = ht_sp_new(HT_STR_DUP, NULL, (HtSPFreeValue)rz_vector_free);
	if (!sel_to_imps) {
		return 0;
	}
	void **cit;
	rz_pvector_foreach (classes, cit) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzBinClass *cls = *cit;
		if (!cls || !cls->methods) {
			continue;
		}
		RzListIter *mit;
		const RzBinSymbol *m;
		rz_list_foreach (cls->methods, mit, m) {
			if (!m || RZ_STR_ISEMPTY(m->name)) {
				continue;
			}
			ut64 m_addr = core->io->va ? rz_bin_object_addr_with_base(obj, m->vaddr) : m->paddr;
			if (isInvalid(m_addr)) {
				continue;
			}
			RzVector *vec = ht_sp_find(sel_to_imps, m->name, NULL);
			if (!vec) {
				vec = rz_vector_new(sizeof(ut64), NULL, NULL);
				if (!vec || !ht_sp_insert(sel_to_imps, m->name, vec)) {
					rz_vector_free(vec);
					continue;
				}
			}
			if (rz_vector_len(vec) > OBJC_STUB_MAX_IMPS) {
				continue;
			}
			bool dup = false;
			ut64 *existing;
			rz_vector_foreach (vec, existing) {
				if (*existing == m_addr) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				rz_vector_push(vec, &m_addr);
			}
		}
	}
	size_t linked = 0;
	if (!rz_interrupt_is_breaked(core->intr)) {
		RzSetU *seen_stubs = rz_set_u_new();
		if (seen_stubs) {
			ObjcStubLinkCtx ctx = {
				.core = core,
				.sel_to_imps = sel_to_imps,
				.seen_stubs = seen_stubs,
				.linked = 0,
			};
			rz_flag_foreach(core->flags, link_objc_stub_flag_cb, &ctx);
			linked = ctx.linked;
			rz_set_u_free(seen_stubs);
		}
	}
	ht_sp_free(sel_to_imps);
	return linked;
}

RZ_API bool rz_core_analysis_objc_refs(RzCore *core, bool auto_analysis) {
	rz_return_val_if_fail(core, 0);
	if (!auto_analysis) {
		objc_analyze(core);
	}
	bool ok = objc_find_refs(core);
	size_t stub_links = objc_link_msg_send_stubs(core);
	return ok || stub_links > 0;
}

static const ut8 objc_stubs_pattern_x86_64[] = {
	0x48, 0x8b, 0x35, 0x00, 0x00, 0x00, 0x00, // mov   rsi, qword [<str pointer addr>]
	0xff, 0x25, 0x00, 0x00, 0x00, 0x00 // jmp   qword reloc.objc_msgSend
};
static const ut8 objc_stubs_mask_x86_64[] = {
	0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, // mov   rsi, qword [<str pointer addr>]
	0xff, 0xff, 0x00, 0x00, 0x00, 0x00 // jmp   qword reloc.objc_msgSend
};

// clang -arch arm64e ...
static const ut8 objc_stubs_pattern_arm64e[] = {
	0x01, 0x00, 0x00, 0x90, // adrp  x1, <section.__DATA.__objc_const>
	0x21, 0x00, 0x40, 0xf9, // ldr   x1, [x1, <selector string ptr offset>]
	0x11, 0x00, 0x00, 0x90, // adrp  x17, <reloc base>
	0x31, 0x02, 0x00, 0x91, // add   x17, x17, <reloc offset>
	0x30, 0x02, 0x40, 0xf9, // ldr   x16, [x17]
	0x11, 0x0a, 0x1f, 0xd7, // braa  x16, x17
	0x20, 0x00, 0x20, 0xd4, // brk   1
	0x20, 0x00, 0x20, 0xd4 // brk   1
};
static const ut8 objc_stubs_mask_arm64e[] = {
	0x1f, 0x00, 0x00, 0x9f, // adrp  x1, <section.__DATA.__objc_const>
	0xff, 0x03, 0xc0, 0xff, // ldr   x1, [x1, <selector string ptr offset>]
	0x1f, 0x00, 0x00, 0x9f, // adrp  x17, <reloc base>
	0xff, 0x03, 0xc0, 0xff, // add   x17, x17, <reloc offset>
	0xff, 0xff, 0xff, 0xff, // ldr   x16, [x17]
	0xff, 0xff, 0xff, 0xff, // braa  x16, x17
	0xff, 0xff, 0xff, 0xff, // brk   1
	0xff, 0xff, 0xff, 0xff // brk   1
};

// clang -arch arm64 ...
static const ut8 objc_stubs_pattern_arm64[] = {
	0x01, 0x00, 0x00, 0x90, // adrp  x1, <section.__DATA.__objc_const>
	0x21, 0x00, 0x40, 0xf9, // ldr   x1, [x1, <selector string ptr offset>]
	0x10, 0x00, 0x00, 0x90, // adrp  x16, <reloc base>
	0x10, 0x02, 0x40, 0xf9, // ldr   x16, [x17, <reloc offset>]
	0x00, 0x02, 0x1f, 0xd6, // br    x16
	0x20, 0x00, 0x20, 0xd4, // brk   1
	0x20, 0x00, 0x20, 0xd4, // brk   1
	0x20, 0x00, 0x20, 0xd4 // brk   1
};
static const ut8 objc_stubs_mask_arm64[] = {
	0x1f, 0x00, 0x00, 0x9f, // adrp  x1, <section.__DATA.__objc_const>
	0xff, 0x03, 0xc0, 0xff, // ldr   x1, [x1, <selector string ptr offset>]
	0x1f, 0x00, 0x00, 0x9f, // adrp  x16, <reloc base>
	0xff, 0x03, 0xc0, 0xff, // ldr   x16, [x16, <reloc offset>]
	0xff, 0xff, 0xff, 0xff, // br    x16
	0xff, 0xff, 0xff, 0xff, // brk   1
	0xff, 0xff, 0xff, 0xff, // brk   1
	0xff, 0xff, 0xff, 0xff // brk   1
};

// clang -arch arm64 -Wl,-objc_stubs_small ... (-arch arm64e -Wl,-objc_stubs_small exists too but generates nonsense)
static const ut8 objc_stubs_pattern_arm64_small[] = {
	0x01, 0x00, 0x00, 0x90, // adrp  x1, <section.__DATA.__objc_const>
	0x21, 0x00, 0x40, 0xf9, // ldr   x1, [x1, <selector string ptr offset>]
	0x00, 0x00, 0x00, 0x14 // b    <sym.imp.objc_msgSend>
};
static const ut8 objc_stubs_mask_arm64_small[] = {
	0x1f,
	0x00,
	0x00,
	0x9f, // adrp  x1, <section.__DATA.__objc_const>
	0xff,
	0x03,
	0xc0,
	0xff, // ldr   x1, [x1, <selector string ptr offset>]
	0x00,
	0x00,
	0x00,
	0xfc, // b    <sym.imp.objc_msgSend>
};

static const ut8 objc_stubs_pattern_arm64_32[] = {
	0x01, 0x00, 0x00, 0x90, // adrp  x1, <section.__DATA.__objc_const>
	0x21, 0x00, 0x40, 0xb9, // ldr   w1, [x1, <selector string ptr offset>]
	0x10, 0x00, 0x00, 0x90, // adrp  x16, <reloc base>
	0x10, 0x02, 0x40, 0xb9, // ldr   w16, [x17, <reloc offset>]
	0x00, 0x02, 0x1f, 0xd6, // br    x16
	0x20, 0x00, 0x20, 0xd4, // brk   1
	0x20, 0x00, 0x20, 0xd4, // brk   1
	0x20, 0x00, 0x20, 0xd4 // brk   1
};
static const ut8 objc_stubs_mask_arm64_32[] = {
	0x1f, 0x00, 0x00, 0x9f, // adrp  x1, <section.__DATA.__objc_const>
	0xff, 0x03, 0xc0, 0xff, // ldr   w1, [x1, <selector string ptr offset>]
	0x1f, 0x00, 0x00, 0x9f, // adrp  x16, <reloc base>
	0xff, 0x03, 0xc0, 0xff, // ldr   w16, [x16, <reloc offset>]
	0xff, 0xff, 0xff, 0xff, // br    x16
	0xff, 0xff, 0xff, 0xff, // brk   1
	0xff, 0xff, 0xff, 0xff, // brk   1
	0xff, 0xff, 0xff, 0xff // brk   1
};

static const ut8 objc_stubs_pattern_arm64_32_small[] = {
	0x01, 0x00, 0x00, 0x90, // adrp  x1, <section.__DATA.__objc_const>
	0x21, 0x00, 0x40, 0xb9, // ldr   w1, [x1, <selector string ptr offset>]
	0x00, 0x00, 0x00, 0x14 // b    <sym.imp.objc_msgSend>
};
static const ut8 objc_stubs_mask_arm64_32_small[] = {
	0x1f,
	0x00,
	0x00,
	0x9f, // adrp  x1, <section.__DATA.__objc_const>
	0xff,
	0x03,
	0xc0,
	0xff, // ldr   w1, [x1, <selector string ptr offset>]
	0x00,
	0x00,
	0x00,
	0xfc, // b    <sym.imp.objc_msgSend>
};

static ut64 arm64_adrp_get_addr(ut64 pc, ut32 op) {
	ut64 imm = (((op >> 5) & 0x7ffff) << 2) | ((op >> 29) & 3);
	imm <<= 12;
	if (imm & (1ULL << 32)) {
		// sign extend
		imm = (((ut64)-1LL) << 33) | imm;
	}
	return (pc & ~0xfffULL) + imm;
}

static ut64 arm64_get_imm12(ut32 op) {
	return (op >> 10) & 0xfff;
}

/**
 * Try to read the actual selector string through a pointer
 *
 * \param str_ptr_addr the address where a pointer to the selector string is
 * \param ptr_size size of the pointer in bytes
 * \param selector_out buffer to write the selector string to
 * \param selector_out_sz buffer size of \p selector_out
 */
static bool read_selector_indirect(RzCore *core, ut64 str_ptr_addr, size_t ptr_size, char *selector_out, size_t selector_out_sz) {
	ut8 ptr[8] = { 0 };
	if (!rz_io_read_at_mapped(core->io, str_ptr_addr, ptr, ptr_size)) {
		return false;
	}
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	ut64 raw_str_addr = ptr_size == 4 ? rz_read_le32(ptr) : rz_read_le64(ptr);
	ut64 str_addr = objc_resolve_ptr(obj, raw_str_addr, core->io->va);
	if (isInvalid(str_addr)) {
		return false;
	}
	if (rz_io_nread_at(core->io, str_addr, (ut8 *)selector_out, selector_out_sz - 1) <= 0) {
		return false;
	}
	selector_out[selector_out_sz - 1] = '\0';
	return true;
}

static bool objc_stubs_extract_arm64(RzCore *core, ut8 *stub_contents, ut64 addr, char *selector_out, size_t selector_out_sz, size_t ptr_size) {
	ut64 str_base = arm64_adrp_get_addr(addr, rz_read_le32(stub_contents));
	ut64 str_off = arm64_get_imm12(rz_read_le32(stub_contents + 4)) * ptr_size;
	ut64 str_ptr = str_base + str_off;
	return read_selector_indirect(core, str_ptr, ptr_size, selector_out, selector_out_sz);
}

static bool objc_stubs_extract_arm64_64(RzCore *core, ut8 *stub_contents, ut64 addr, char *selector_out, size_t selector_out_sz) {
	return objc_stubs_extract_arm64(core, stub_contents, addr, selector_out, selector_out_sz, 8);
}

static bool objc_stubs_extract_arm64_32(RzCore *core, ut8 *stub_contents, ut64 addr, char *selector_out, size_t selector_out_sz) {
	return objc_stubs_extract_arm64(core, stub_contents, addr, selector_out, selector_out_sz, 4);
}

static bool objc_stubs_extract_x86_64(RzCore *core, ut8 *stub_contents, ut64 addr, char *selector_out, size_t selector_out_sz) {
	// mov   rsi, qword [<str pointer addr>]
	// Encoded as:
	//   48 - REX opcode for 64bit operand
	//   8b - opcode: MOV Gv, Ev
	//   35 - ModRM:
	//          reg = 6 = rsi
	//          mod / r/m = 0 / 5 = disp32
	//   followed by 4 bytes forming the disp32
	st32 disp32 = rz_read_le32(stub_contents + 3);
	ut64 str_ptr = addr + 7 + (st64)disp32;
	return read_selector_indirect(core, str_ptr, 8, selector_out, selector_out_sz);
}

typedef struct {
	const ut8 *pattern;
	const ut8 *mask;
	size_t size;
	bool (*extract_selector_str)(RzCore *core, ut8 *stub_contents, ut64 addr, char *selector_out, size_t selector_out_sz);
} ObjcStubsPattern;

#define PATTERN(name, extract_fn) \
	{ objc_stubs_pattern_##name, objc_stubs_mask_##name, sizeof(objc_stubs_pattern_##name), extract_fn }

static const ObjcStubsPattern objc_stubs_patterns[] = {
	PATTERN(arm64e, objc_stubs_extract_arm64_64),
	PATTERN(arm64, objc_stubs_extract_arm64_64),
	PATTERN(arm64_small, objc_stubs_extract_arm64_64),
	PATTERN(arm64_32, objc_stubs_extract_arm64_32),
	PATTERN(arm64_32_small, objc_stubs_extract_arm64_32),
	PATTERN(x86_64, objc_stubs_extract_x86_64),
	{ 0 }
};

#undef PATTERN

static bool flag_with_space_exists_at(RzCore *core, ut64 addr, RzSpace *space) {
	const RzList *existing = rz_flag_get_list(core->flags, addr);
	if (!existing) {
		return false;
	}
	RzListIter *it;
	RzFlagItem *fi;
	rz_list_foreach (existing, it, fi) {
		if (fi->space && fi->space == space) {
			// Do not create a flag if there is already a symbol (unstripped bin)
			return true;
		}
	}
	return false;
}

static void apply_selector_stub_at(RzCore *core, ut64 addr, ut32 size, char *selector) {
	char name[512];
	RzFlagItem *fi = rz_flag_set_next(core->flags, rz_strf(name, "stub.objc_msgSend$%s", selector), addr, size);
	if (!fi) {
		return;
	}
	rz_flag_item_set_realname(core->flags, fi, rz_strf(name, "objc_msgSend$%s", selector));
	// If there is already a function (e.g. from aa), rename it too
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, addr);
	if (fcn) {
		rz_core_analysis_function_rename(core, addr, fi->name);
	}
}

static void analyze_objc_stubs(RzCore *core, ut64 start, ut64 size) {
	// Selecting only a subset of the known patterns would be possible by checking the architecture.
	// But as long as there are only a few, checking them all for all binaries is ok.
	const ObjcStubsPattern *patterns = objc_stubs_patterns;

	size_t max_pattern_sz = 0;
	size_t min_pattern_sz = SIZE_MAX;
	for (const ObjcStubsPattern *pattern = patterns; pattern->pattern; pattern++) {
		if (pattern->size > max_pattern_sz) {
			max_pattern_sz = pattern->size;
		}
		if (pattern->size < min_pattern_sz) {
			min_pattern_sz = pattern->size;
		}
	}
	ut64 offset = 0;
	ut8 *stub_contents = malloc(max_pattern_sz);
	if (!stub_contents) {
		return;
	}
	RzSpace *symbols_space = rz_spaces_get(&core->flags->spaces, RZ_FLAGS_FS_SYMBOLS);
	rz_flag_space_push(core->flags, "objc-stubs");
	rz_interrupt_break_push(core->intr, NULL, NULL);
	while (offset + min_pattern_sz <= size && !rz_interrupt_is_breaked(core->intr)) {
		ut64 addr = start + offset;
		size_t read_sz = RZ_MIN(max_pattern_sz, size - offset);
		if (!rz_io_read_at_mapped(core->io, addr, stub_contents, read_sz)) {
			RZ_LOG_ERROR("Failed to read in __objc_stubs at 0x%" PFMT64x "\n", addr);
			break;
		}
		ut64 stride = 0;
		for (const ObjcStubsPattern *pattern = patterns; pattern->pattern; pattern++) {
			if (pattern->size > read_sz) {
				// not enough bytes remaining in section for this pattern to match
				continue;
			}
			if (!rz_mem_eq_masked(stub_contents, pattern->pattern, pattern->mask, pattern->size)) {
				// no match
				continue;
			}
			stride = pattern->size;
			if (flag_with_space_exists_at(core, addr, symbols_space)) {
				// there is already a symbol, no need to annotate
				break;
			}
			char selector[256];
			if (!pattern->extract_selector_str(core, stub_contents, addr, selector, sizeof(selector))) {
				break;
			}
			// An optional sanity check here would be to also assert that really objc_msgSend is
			// called and no other function.
			apply_selector_stub_at(core, addr, pattern->size, selector);
			break;
		}
		if (!stride) {
			RZ_LOG_ERROR("Failed to match any known pattern against __objc_stubs contents. "
				     "If this is not a manually modified binary, please consider opening an "
				     "issue to let the rizin team know about this new format.\n");
			// no pattern matched, cancel the entire search because the section is not in a known format.
			break;
		}
		offset += stride;
	}
	rz_interrupt_break_pop(core->intr);
	rz_flag_space_pop(core->flags);
	free(stub_contents);
}

/**
 * Analyze the __objc_stubs section and assign names to all detected
 * selector stubs found
 */
RZ_API void rz_core_analysis_objc_stubs(RzCore *core) {
	rz_return_if_fail(core);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *sections = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	if (!sections) {
		return;
	}
	RzBinSection *stubs_section;
	void **iter;
	rz_pvector_foreach (sections, iter) {
		stubs_section = *iter;
		if (strstr(stubs_section->name, "__objc_stubs")) {
			goto found;
		}
	}
	RZ_LOG_ERROR("__objc_stubs section not found for analysis\n");
	return;
found:
	analyze_objc_stubs(core,
		objc_sec_addr(obj, stubs_section, core->io->va),
		objc_sec_size(stubs_section, core->io->va));
}

/**
 * \brief Frees an RzCoreObjcBlock entry.
 * \param blk Block entry (may be NULL)
 */
RZ_API void rz_core_objc_block_free(RZ_NULLABLE RzCoreObjcBlock *blk) {
	if (!blk) {
		return;
	}
	free(blk->signature);
	free(blk);
}

static bool is_exec_section_addr(RzBinObject *obj, ut64 addr, bool va) {
	if (isInvalid(addr)) {
		return false;
	}
	RzBinSection *sec = rz_bin_get_section_at(obj, addr, va);
	return sec && (sec->perm & RZ_PERM_X);
}

static bool is_got_or_ptr_table_section(RzBin *bin, const RzBinSection *sec) {
	if (!sec) {
		return false;
	}
	if (RZ_STR_ISNOTEMPTY(sec->name) &&
		(rz_str_endswith(sec->name, ".__got") ||
			rz_str_endswith(sec->name, ".__auth_got") ||
			rz_str_endswith(sec->name, ".__nl_symbol_ptr") ||
			rz_str_endswith(sec->name, ".__la_symbol_ptr") ||
			rz_str_endswith(sec->name, ".__auth_ptr") ||
			!strcmp(sec->name, ".got") ||
			!strcmp(sec->name, ".got.plt"))) {
		return true;
	}
	if (bin) {
		char *stype = rz_bin_section_type_to_string(bin, sec->type);
		if (stype) {
			bool is_ptr_table = !strcmp(stype, "NON_LAZY_SYMBOL_POINTERS") ||
				!strcmp(stype, "LAZY_SYMBOL_POINTERS");
			free(stype);
			return is_ptr_table;
		}
	}
	return false;
}

static char *read_objc_block_signature(RzCore *core, ut64 sig_va) {
	if (isInvalid(sig_va)) {
		return NULL;
	}
	char buf[256] = { 0 };
	int n = rz_io_nread_at(core->io, sig_va, (ut8 *)buf, sizeof(buf) - 1);
	if (n <= 0) {
		return NULL;
	}
	if ((size_t)n < sizeof(buf) - 1 && !memchr(buf, '\0', (size_t)n)) {
		return NULL;
	}
	buf[n] = '\0';
	if (!buf[0]) {
		return NULL;
	}
	for (size_t i = 0; buf[i]; i++) {
		if (!IS_PRINTABLE(buf[i])) {
			return NULL;
		}
	}
	return rz_str_dup(buf);
}

/**
 * \brief Parses Objective-C Block_literal_1 and Block_descriptor_1 structures referenced by
 *        `_NSConcreteGlobalBlock` / `_NSConcreteStackBlock` relocations.
 * \param core RzCore instance
 * \return Owned RzPVector of RzCoreObjcBlock entries
 */
RZ_API RZ_OWN RzPVector /*<RzCoreObjcBlock *>*/ *rz_core_analysis_parse_objc_blocks(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->io, NULL);
	RzPVector *blocks = rz_pvector_new((RzPVectorFree)rz_core_objc_block_free);
	if (!blocks) {
		return NULL;
	}
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	RzBinRelocStorage *relocs = obj ? obj->relocs : NULL;
	if (!relocs || !relocs->relocs_count) {
		return blocks;
	}

	const ut32 ptr_sz = rz_asm_is_bits(core->rasm, 32) ? 4 : 8;
	const bool be = rz_asm_is_big_endian_set(core->rasm);
	const bool va = core->io->va;
	const size_t lit_sz = ptr_sz == 8 ? 32 : 20;
	HtUP *seen = ht_up_new(NULL, NULL);
	if (!seen) {
		return blocks;
	}

	for (size_t i = 0; i < relocs->relocs_count; i++) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzBinReloc *rel = relocs->relocs[i];
		if (!rel) {
			continue;
		}
		ut64 rel_addr = va ? rz_bin_object_addr_with_base(obj, rel->vaddr) : rel->paddr;
		if (isInvalid(rel_addr)) {
			continue;
		}
		const char *rname = NULL;
		if (rel->import && RZ_STR_ISNOTEMPTY(rel->import->name)) {
			rname = rel->import->name;
		} else if (rel->symbol && RZ_STR_ISNOTEMPTY(rel->symbol->name)) {
			rname = rel->symbol->name;
		}
		if (!rname) {
			continue;
		}
		const bool is_global = strstr(rname, "NSConcreteGlobalBlock") != NULL;
		const bool is_stack = !is_global && strstr(rname, "NSConcreteStackBlock") != NULL;
		if (!is_global && !is_stack) {
			continue;
		}
		RzBinSection *rel_sec = rz_bin_get_section_at(obj, rel_addr, va);
		if (!rel_sec || is_got_or_ptr_table_section(core->bin, rel_sec)) {
			continue;
		}
		bool dup = false;
		ht_up_find(seen, rel_addr, &dup);
		if (dup) {
			continue;
		}
		ht_up_insert(seen, rel_addr, (void *)1);

		ut8 lbuf[32] = { 0 };
		if (rz_io_nread_at(core->io, rel_addr, lbuf, lit_sz) != (int)lit_sz) {
			continue;
		}
		ut32 flags = rz_read_ble32(lbuf + ptr_sz, be);
		ut64 invoke = objc_resolve_ptr(obj, rz_read_ble(lbuf + ptr_sz + 8, be, (int)(ptr_sz * 8)), va);
		ut64 desc = objc_resolve_ptr(obj, rz_read_ble(lbuf + ptr_sz + 8 + ptr_sz, be, (int)(ptr_sz * 8)), va);
		if (!is_exec_section_addr(obj, invoke, va) || isInvalid(desc)) {
			continue;
		}

		ut8 dbuf[48] = { 0 };
		const bool is_small_desc = (flags & OBJC_BLOCK_SMALL_DESCRIPTOR) != 0;
		size_t desc_need;
		if (is_small_desc) {
			desc_need = (flags & OBJC_BLOCK_HAS_COPY_DISPOSE)
				? OBJC_BLOCK_SMALL_DESC_COPY_DISP_SIZE
				: OBJC_BLOCK_SMALL_DESC_BASE_SIZE;
		} else {
			desc_need = (size_t)ptr_sz * 2;
			if (flags & OBJC_BLOCK_HAS_COPY_DISPOSE) {
				desc_need += (size_t)ptr_sz * 2;
			}
			if (flags & OBJC_BLOCK_HAS_SIGNATURE) {
				desc_need += (size_t)ptr_sz;
			}
		}
		if (desc_need > sizeof(dbuf) || rz_io_nread_at(core->io, desc, dbuf, desc_need) != (int)desc_need) {
			continue;
		}

		ut64 block_size = 0;
		ut64 copy_helper = 0;
		ut64 dispose_helper = 0;
		char *signature = NULL;
		if (is_small_desc) {
			block_size = rz_read_ble32(dbuf, be) & OBJC_BLOCK_SMALL_DESC_SIZE_MASK;
			if (flags & OBJC_BLOCK_HAS_SIGNATURE) {
				st32 sig_rel = (st32)rz_read_ble32(dbuf + 4, be);
				if (sig_rel != 0) {
					ut64 sig_va = (desc + 4) + (ut64)(st64)sig_rel;
					signature = read_objc_block_signature(core, sig_va);
				}
			}
			if (flags & OBJC_BLOCK_HAS_COPY_DISPOSE) {
				st32 copy_rel = (st32)rz_read_ble32(dbuf + 12, be);
				st32 dispose_rel = (st32)rz_read_ble32(dbuf + 16, be);
				if (copy_rel != 0) {
					ut64 target = (desc + 12) + (ut64)(st64)copy_rel;
					if (is_exec_section_addr(obj, target, va)) {
						copy_helper = target;
					}
				}
				if (dispose_rel != 0) {
					ut64 target = (desc + 16) + (ut64)(st64)dispose_rel;
					if (is_exec_section_addr(obj, target, va)) {
						dispose_helper = target;
					}
				}
			}
		} else {
			block_size = rz_read_ble(dbuf + ptr_sz, be, (int)(ptr_sz * 8));
			size_t off = (size_t)ptr_sz * 2;
			if (flags & OBJC_BLOCK_HAS_COPY_DISPOSE) {
				ut64 copy_va = objc_resolve_ptr(obj, rz_read_ble(dbuf + off, be, (int)(ptr_sz * 8)), va);
				ut64 dispose_va = objc_resolve_ptr(obj, rz_read_ble(dbuf + off + ptr_sz, be, (int)(ptr_sz * 8)), va);
				if (is_exec_section_addr(obj, copy_va, va)) {
					copy_helper = copy_va;
				}
				if (is_exec_section_addr(obj, dispose_va, va)) {
					dispose_helper = dispose_va;
				}
				off += (size_t)ptr_sz * 2;
			}
			if (flags & OBJC_BLOCK_HAS_SIGNATURE) {
				ut64 sig_va = objc_resolve_ptr(obj, rz_read_ble(dbuf + off, be, (int)(ptr_sz * 8)), va);
				signature = read_objc_block_signature(core, sig_va);
			}
		}

		RzCoreObjcBlock *blk = RZ_NEW0(RzCoreObjcBlock);
		if (!blk) {
			free(signature);
			break;
		}
		blk->addr = rel_addr;
		blk->flags = flags;
		blk->invoke_addr = invoke;
		blk->descriptor_addr = desc;
		blk->block_size = block_size;
		blk->copy_helper = copy_helper;
		blk->dispose_helper = dispose_helper;
		blk->signature = signature;
		blk->is_global = is_global || ((flags & OBJC_BLOCK_IS_GLOBAL) != 0);

		if (!rz_pvector_push(blocks, blk)) {
			rz_core_objc_block_free(blk);
			break;
		}
	}

	ht_up_free(seen);
	return blocks;
}

/**
 * \brief Recovers and annotates Objective-C block literals and their invoke/helper functions (`aalob`/`aalobj`).
 * \param core RzCore instance
 * \param state Optional command output state (standard or JSON)
 * \return true on success
 */
RZ_API bool rz_core_analysis_objc_blocks(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && core->analysis, false);
	RzPVector *blocks = rz_core_analysis_parse_objc_blocks(core);
	if (!blocks) {
		return false;
	}

	if (core->flags) {
		rz_flag_space_push(core->flags, "objc-blocks");
	}
	void **it;
	rz_pvector_foreach (blocks, it) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzCoreObjcBlock *b = *it;
		if (!b || isInvalid(b->invoke_addr)) {
			continue;
		}
		rz_analysis_xrefs_set(core->analysis, b->addr, b->invoke_addr, RZ_ANALYSIS_XREF_TYPE_CODE);
		if (core->flags) {
			char fname[96];
			rz_strf(fname, "objc.block.%" PFMT64x, b->addr);
			rz_flag_set(core->flags, fname, b->addr, (ut32)(b->block_size ? b->block_size : 32));
			rz_strf(fname, "objc.block.invoke.%" PFMT64x, b->invoke_addr);
			rz_flag_set(core->flags, fname, b->invoke_addr, 1);
			if (isValid(b->copy_helper)) {
				rz_strf(fname, "objc.block.copy.%" PFMT64x, b->copy_helper);
				rz_flag_set(core->flags, fname, b->copy_helper, 1);
			}
			if (isValid(b->dispose_helper)) {
				rz_strf(fname, "objc.block.dispose.%" PFMT64x, b->dispose_helper);
				rz_flag_set(core->flags, fname, b->dispose_helper, 1);
			}
		}
		char *cmt = RZ_STR_ISNOTEMPTY(b->signature)
			? rz_str_newf("ObjC block invoke (%s)", b->signature)
			: rz_str_dup("ObjC block invoke");
		if (cmt) {
			const char *existing = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, b->invoke_addr);
			if (RZ_STR_ISEMPTY(existing)) {
				rz_core_meta_comment_add(core, cmt, b->invoke_addr);
			} else if (!strstr(existing, cmt)) {
				char *merged = rz_str_newf("%s; %s", existing, cmt);
				if (merged) {
					rz_core_meta_comment_add(core, merged, b->invoke_addr);
					free(merged);
				}
			}
			free(cmt);
		}
	}
	if (core->flags) {
		rz_flag_space_pop(core->flags);
	}

	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_a(pj);
		rz_pvector_foreach (blocks, it) {
			const RzCoreObjcBlock *b = *it;
			pj_o(pj);
			pj_kn(pj, "addr", b->addr);
			pj_kn(pj, "invoke", b->invoke_addr);
			pj_kn(pj, "descriptor", b->descriptor_addr);
			pj_kn(pj, "copy_helper", b->copy_helper);
			pj_kn(pj, "dispose_helper", b->dispose_helper);
			pj_kn(pj, "size", b->block_size);
			pj_kn(pj, "flags", b->flags);
			pj_kb(pj, "is_global", b->is_global);
			pj_ks(pj, "signature", RZ_STR_ISNOTEMPTY(b->signature) ? b->signature : "");
			pj_end(pj);
		}
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_pvector_foreach (blocks, it) {
			const RzCoreObjcBlock *b = *it;
			rz_cons_printf(core->cons, "0x%" PFMT64x " %s invoke=0x%" PFMT64x " desc=0x%" PFMT64x " size=0x%" PFMT64x " flags=0x%x%s%s\n",
				b->addr, b->is_global ? "global" : "stack", b->invoke_addr, b->descriptor_addr,
				b->block_size, b->flags, RZ_STR_ISNOTEMPTY(b->signature) ? " sig=" : "",
				RZ_STR_ISNOTEMPTY(b->signature) ? b->signature : "");
		}
	}

	rz_pvector_free(blocks);
	return true;
}
