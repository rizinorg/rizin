// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

/**
 * Rust trait object pointers carry a data pointer and a vtable pointer. rustc
 * starts each vtable with drop_in_place (maybe null), size, align.
 * Remaining entries can be methods, vacant slots, or pointers
 * to supertrait vtables used for trait upcasting.
 *
 * This scans data sections for headers and recovers methods
 * from demangled <Type as Trait>::method symbols.
 * Stores the results in classes as "impl Type as Trait"'s for
 * devirtualize_rust.c
 *
 * https://doc.rust-lang.org/reference/types/trait-object.html
 * https://github.com/rust-lang/rust/blob/main/compiler/rustc_middle/src/ty/vtable.rs
 */

#define RUST_VTABLE_DROP_SLOT    0
#define RUST_VTABLE_SIZE_SLOT    1
#define RUST_VTABLE_ALIGN_SLOT   2
#define RUST_VTABLE_HEADER_SLOTS 3
#define RUST_VTABLE_CHUNK_SIZE   65536

/**
 * \brief Sorted non-segment section interval used to accelerate executable address checks.
 */
typedef struct rust_section_interval_t {
	ut64 from;
	ut64 to;
	bool is_exec;
} RustSectionInterval;

/**
 * \brief Pre-sorted executable section interval cache with overlap fallback.
 */
typedef struct rust_exec_cache_t {
	RzVector /*<RustSectionInterval>*/ intervals;
	ut64 min_exec;
	ut64 max_exec;
	bool has_exec;
	bool overlaps;
} RustExecCache;

static int rust_section_interval_cmp(const void *a, const void *b, void *user) {
	(void)user;
	const RustSectionInterval *ia = a;
	const RustSectionInterval *ib = b;
	int cmp = RZ_NUM_CMP(ia->from, ib->from);
	return cmp ? cmp : RZ_NUM_CMP(ia->to, ib->to);
}

static int rust_section_interval_addr_cmp(ut64 addr, const void *b) {
	const RustSectionInterval *iv = b;
	return RZ_NUM_CMP(addr, iv->from);
}

/**
 * \brief Check whether \p sec holds executable code rather than Mach-O `__TEXT` constant data.
 *
 * Mach-O sections such as `.__TEXT.__const` and `.__TEXT.__cstring` inherit `RZ_PERM_X`
 * from the `__TEXT` segment even though they contain non-executable data.
 */
static bool section_is_rust_exec(RZ_NULLABLE const RzBinSection *sec) {
	return sec && (sec->perm & RZ_PERM_X) &&
		!rz_bin_section_is_rodata(sec) &&
		!(sec->name && rz_str_endswith(sec->name, ".__cstring"));
}

/**
 * \brief Initialize a sorted executable-section interval table from \p sections.
 *
 * Falls back to uncached `get_vsect_at()` queries when an executable section overlaps
 * any other section, wraps around 64-bit address space, or allocation fails.
 */
static void rust_exec_cache_init(
	RustExecCache *cache,
	RzBinObject *obj,
	const RzPVector /*<RzBinSection *>*/ *sections) {
	rz_return_if_fail(cache);
	ZERO_FILL(*cache);
	rz_vector_init(&cache->intervals, sizeof(RustSectionInterval), NULL, NULL);
	cache->min_exec = UT64_MAX;
	rz_return_if_fail(sections);
	size_t cap = rz_pvector_len(sections);
	if (!cap) {
		return;
	}
	if (!rz_vector_reserve(&cache->intervals, cap)) {
		cache->overlaps = true;
		cache->has_exec = true;
		return;
	}
	void **iter;
	rz_pvector_foreach (sections, iter) {
		RzBinSection *sec = *iter;
		if (!sec || sec->is_segment || !sec->vsize) {
			continue;
		}
		bool is_exec = section_is_rust_exec(sec);
		ut64 from = rz_bin_object_addr_with_base(obj, sec->vaddr);
		if (UT64_ADD_OVFCHK(from, sec->vsize)) {
			cache->overlaps = true;
			if (is_exec) {
				cache->has_exec = true;
			}
			continue;
		}
		ut64 to = from + sec->vsize;
		if (is_exec) {
			cache->has_exec = true;
			if (from < cache->min_exec) {
				cache->min_exec = from;
			}
			if (to > cache->max_exec) {
				cache->max_exec = to;
			}
		}
		RustSectionInterval interval = {
			.from = from,
			.to = to,
			.is_exec = is_exec,
		};
		rz_vector_push(&cache->intervals, &interval);
	}
	size_t count = rz_vector_len(&cache->intervals);
	if (count > 1) {
		rz_vector_sort(&cache->intervals, rust_section_interval_cmp, false, NULL);
		ut64 max_to = 0;
		ut64 max_exec_to = 0;
		for (size_t i = 0; i < count; i++) {
			const RustSectionInterval *curr = rz_vector_index_ptr(&cache->intervals, i);
			if ((curr->is_exec && curr->from < max_to) ||
				(!curr->is_exec && curr->from < max_exec_to)) {
				cache->overlaps = true;
				break;
			}
			if (curr->to > max_to) {
				max_to = curr->to;
			}
			if (curr->is_exec && curr->to > max_exec_to) {
				max_exec_to = curr->to;
			}
		}
	}
	if (!cache->overlaps) {
		// Compact to disjoint executable intervals only so binary search stays minimal.
		size_t write_idx = 0;
		for (size_t i = 0; i < count; i++) {
			const RustSectionInterval *curr = rz_vector_index_ptr(&cache->intervals, i);
			if (curr->is_exec) {
				if (write_idx != i) {
					*(RustSectionInterval *)rz_vector_index_ptr(&cache->intervals, write_idx) = *curr;
				}
				write_idx++;
			}
		}
		cache->intervals.len = write_idx;
	}
}

static void rust_exec_cache_fini(RustExecCache *cache) {
	rz_vector_fini(&cache->intervals);
}

static bool rust_vtable_has_default_read_addr(const RVTableContext *context) {
	RVTableContext def = { 0 };
	if (!context || !context->analysis || !rz_analysis_vtable_begin(context->analysis, &def)) {
		return false;
	}
	return context->read_addr == def.read_addr && context->word_size == def.word_size;
}

/**
 * \brief Trait method recovered from a vtable slot and its demangled Rust symbol.
 */
typedef struct rust_trait_method_t {
	ut64 addr;
	ut64 vtable_offset;
	char *name;
	char *real_name;
	char *impl_type;
	char *trait_name;
} RustTraitMethod;

static void trait_method_fini(void *e, void *user) {
	RustTraitMethod *method = e;
	RZ_FREE(method->name);
	RZ_FREE(method->real_name);
	RZ_FREE(method->impl_type);
	RZ_FREE(method->trait_name);
}

static bool addr_in_text_section(RzAnalysis *analysis, ut64 addr) {
	RzBinSection *section = analysis->binb.get_vsect_at(analysis->binb.bin, addr);
	return section_is_rust_exec(section);
}

static bool rust_exec_cache_contains(
	RZ_NULLABLE const RustExecCache *cache, RzAnalysis *analysis, ut64 addr) {
	if (!cache || cache->overlaps) {
		return addr_in_text_section(analysis, addr);
	}
	if (!cache->has_exec || addr < cache->min_exec || addr >= cache->max_exec) {
		return false;
	}
	size_t lo = 0;
	rz_vector_upper_bound(&cache->intervals, addr, lo, rust_section_interval_addr_cmp);
	if (!lo) {
		return false;
	}
	const RustSectionInterval *iv = rz_vector_index_ptr(&cache->intervals, lo - 1);
	return addr < iv->to;
}

static bool vtable_header_values_valid(
	RZ_NULLABLE const RustExecCache *cache, RzAnalysis *analysis,
	ut64 drop, ut64 size, ut64 align) {
	if (rz_bits_count_ones_ut64(align) != 1) {
		return false;
	}
	if (size && ((size % align) || align > size)) {
		return false;
	}
	if (drop && !rust_exec_cache_contains(cache, analysis, drop)) {
		return false;
	}
	return true;
}

static bool vtable_header_is_valid(
	RVTableContext *context, RZ_NULLABLE const RustExecCache *cache, ut64 addr) {
	ut64 drop = UT64_MAX;
	ut64 size = UT64_MAX;
	ut64 align = UT64_MAX;
	if (!context->read_addr(context->analysis, addr + (RUST_VTABLE_DROP_SLOT * context->word_size), &drop) ||
		!context->read_addr(context->analysis, addr + (RUST_VTABLE_SIZE_SLOT * context->word_size), &size) ||
		!context->read_addr(context->analysis, addr + (RUST_VTABLE_ALIGN_SLOT * context->word_size), &align)) {
		return false;
	}
	return vtable_header_values_valid(cache, context->analysis, drop, size, align);
}

static char *demangled_name_at(RzAnalysis *analysis, ut64 addr) {
	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	if (!obj) {
		return NULL;
	}

	RzBinSymbol *sym = rz_bin_object_get_symbol_at(obj, addr - obj->baddr_shift, true);
	if (!sym && obj->baddr_shift) {
		sym = rz_bin_object_get_symbol_at(obj, addr, true);
	}
	if (sym && RZ_STR_ISNOTEMPTY(sym->dname)) {
		return rz_str_dup(sym->dname);
	}

	if (sym && sym->name && analysis->binb.demangle) {
		return analysis->binb.demangle(analysis->binb.bin, "rust", sym->name);
	}
	return NULL;
}

static bool parse_demangled_trait_method(const char *demangled, RustTraitMethod *method) {
	if (RZ_STR_ISEMPTY(demangled) || demangled[0] != '<') {
		return false;
	}

	const char *inside = demangled + 1;
	const char *impl_end = NULL;
	const char *trait_start = NULL;
	const char *trait_end = NULL;
	int depth = 0;

	for (const char *p = inside; *p; p++) {
		if (*p == '<') {
			depth++;
			continue;
		}
		if (*p == '>' && p[-1] != '-') {
			if (!depth) {
				if (strncmp(p, ">::", 3)) {
					return false;
				}
				trait_end = p;
				break;
			}
			depth--;
			continue;
		}
		if (!depth && !trait_start && !strncmp(p, " as ", 4)) {
			impl_end = p;
			trait_start = p + 4;
			p += 3;
		}
	}

	if (!impl_end || !trait_end) {
		return false;
	}

	const char *suffix = trait_end + 3;
	// Strip trailing symbol hash (::h + 16 hex) to get the real method name
	const char *hash_sep = rz_str_rstr(suffix, "::h");
	bool has_hash = hash_sep && hash_sep > suffix && strlen(hash_sep) == 19 && strspn(hash_sep + 3, "0123456789abcdef") == 16;
	const char *name_end;
	if (has_hash) {
		name_end = hash_sep;
	} else {
		name_end = suffix + strlen(suffix);
	}

	method->impl_type = rz_str_ndup(inside, impl_end - inside);
	method->trait_name = rz_str_ndup(trait_start, trait_end - trait_start);
	method->name = rz_str_ndup(suffix, name_end - suffix);

	return method->impl_type && method->trait_name && method->name;
}

static bool parse_method_name(RzAnalysis *analysis, ut64 addr, RustTraitMethod *method) {
	char *name = demangled_name_at(analysis, addr);
	if (!name) {
		return false;
	}

	bool ok = parse_demangled_trait_method(name, method);
	if (ok) {
		method->real_name = name;
	} else {
		trait_method_fini(method, NULL);
		RZ_FREE(name);
	}
	return ok;
}

/**
 * \brief Check that \p needed bytes starting at \p addr fit within \p section virtual bounds.
 */
static bool section_has_room(RzBinObject *obj, RzBinSection *section, ut64 addr, ut64 needed) {
	if (UT64_ADD_OVFCHK(addr, needed)) {
		return false;
	}
	ut64 sec_vaddr = rz_bin_object_addr_with_base(obj, section->vaddr);
	return addr >= sec_vaddr &&
		addr - sec_vaddr <= section->vsize &&
		section->vsize - (addr - sec_vaddr) >= needed;
}

static RZ_OWN RzVector /*<RustTraitMethod>*/ *parse_rust_vtable(
	RVTableContext *context,
	RzBinObject *obj,
	RZ_NULLABLE const RustExecCache *cache,
	RzAnalysisVTable *vtable,
	ut64 end) {
	if (!vtable_header_is_valid(context, cache, vtable->addr)) {
		return NULL;
	}

	RzVector *methods = rz_vector_new(sizeof(RustTraitMethod), trait_method_fini, NULL);
	if (!methods) {
		return NULL;
	}

	ut64 header_size = RUST_VTABLE_HEADER_SLOTS * context->word_size;
	ut64 slot_addr = vtable->addr + header_size;
	vtable->size = header_size;
	for (; end - slot_addr >= context->word_size; slot_addr += context->word_size) {
		if (rz_interrupt_is_breaked(context->analysis->intr)) {
			break;
		}
		ut64 method_addr = UT64_MAX;
		if (!context->read_addr(context->analysis, slot_addr, &method_addr)) {
			break;
		}

		bool next_header = end - slot_addr >= header_size && vtable_header_is_valid(context, cache, slot_addr);
		if (!method_addr) {
			if (next_header) {
				break;
			}
			continue;
		}

		if (!rust_exec_cache_contains(cache, context->analysis, method_addr)) {
			RzBinSection *section = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, method_addr);
			if (!section || !rz_bin_section_is_rodata(section) ||
				method_addr % context->word_size ||
				!section_has_room(obj, section, method_addr, header_size) ||
				!vtable_header_is_valid(context, cache, method_addr)) {
				break;
			}
			vtable->size = slot_addr - vtable->addr + context->word_size;
			continue;
		}

		RustTraitMethod method = {
			.addr = method_addr,
			.vtable_offset = slot_addr - vtable->addr,
		};
		bool parsed = parse_method_name(context->analysis, method_addr, &method);
		if (!parsed && next_header) {
			break;
		}
		vtable->size = slot_addr - vtable->addr + context->word_size;
		if (!parsed) {
			continue;
		}

		if (!rz_vector_push(methods, &method)) {
			trait_method_fini(&method, NULL);
			break;
		}
	}

	if (rz_vector_empty(methods)) {
		rz_vector_free(methods);
		return NULL;
	}
	return methods;
}

static char *trait_impl_name_from_methods(RzVector /*<RustTraitMethod>*/ *methods) {
	RustTraitMethod *best = NULL;
	ut64 best_count = 0;
	RustTraitMethod *candidate;
	rz_vector_foreach (methods, candidate) {
		ut64 count = 0;
		RustTraitMethod *method;
		rz_vector_foreach (methods, method) {
			if (method->trait_name && !strcmp(candidate->trait_name, method->trait_name)) {
				count++;
			}
		}
		if (count > best_count) {
			best = candidate;
			best_count = count;
		}
	}
	if (best) {
		return rz_str_newf("impl %s as %s", best->impl_type, best->trait_name);
	}
	return NULL;
}

static void apply_rust_vtable(RVTableContext *context, RzAnalysisVTable *vtable, RzVector /*<RustTraitMethod>*/ *methods) {
	RzAnalysis *analysis = context->analysis;
	char *trait_impl_name = trait_impl_name_from_methods(methods);
	if (!trait_impl_name) {
		return;
	}

	if (!rz_analysis_class_exists(analysis, trait_impl_name)) {
		rz_analysis_class_create(analysis, trait_impl_name);
	}

	rz_analysis_class_vtable_set(analysis, trait_impl_name, vtable);
	rz_analysis_class_vtable_fini(vtable);
	RustTraitMethod *rmethod;
	rz_vector_foreach (methods, rmethod) {
		bool conflict = false;
		RzAnalysisMethod existing;
		if (rz_analysis_class_method_get(analysis, trait_impl_name, rmethod->name, &existing) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
			conflict = existing.addr != rmethod->addr || existing.vtable_offset != rmethod->vtable_offset;
			rz_analysis_class_method_fini(&existing);
		}
		char *name = NULL;
		if (conflict) {
			name = rz_str_newf("%s.0x%" PFMT64x ".slot_0x%" PFMT64x, rmethod->name, rmethod->addr, rmethod->vtable_offset);
		} else {
			name = rz_str_dup(rmethod->name);
		}
		if (!name) {
			continue;
		}
		RzAnalysisMethod method = {
			.name = name,
			.real_name = rz_str_dup(rmethod->real_name),
			.addr = rmethod->addr,
			.vtable_offset = rmethod->vtable_offset,
			.method_type = RZ_ANALYSIS_CLASS_METHOD_VIRTUAL,
		};
		rz_analysis_class_method_set(analysis, trait_impl_name, &method);
		rz_analysis_class_method_fini(&method);
	}
	RZ_FREE(trait_impl_name);
}

/**
 * Rust trait object pointers carry a data pointer and a vtable pointer.
 * starts each vtable with drop_in_place (maybe null), size, align.
 * Remaining entries can be methods, vacant slots, or pointers
 * to supertrait vtables used for trait upcasting.
 *
 * This scans data sections for headers and recovers methods
 * from demangled <Type as Trait>::method symbols.
 * Stores the results in classes as "impl Type as Trait"'s for
 * devirtualize_rust.c
 *
 * https://doc.rust-lang.org/reference/types/trait-object.html
 * https://github.com/rust-lang/rust/blob/main/compiler/rustc_middle/src/ty/vtable.rs
 */
RZ_API void rz_analysis_rtti_rust(RZ_NONNULL RzAnalysis *analysis) {
	RVTableContext context;
	if (!rz_analysis_vtable_begin(analysis, &context)) {
		return;
	}

	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	const RzPVector *sections = NULL;
	if (obj) {
		sections = analysis->binb.get_sections(obj);
	}
	if (!sections) {
		return;
	}

	RustExecCache exec_cache;
	rust_exec_cache_init(&exec_cache, obj, sections);
	if (!exec_cache.has_exec) {
		rust_exec_cache_fini(&exec_cache);
		return;
	}

	const ut8 ws = context.word_size;
	const bool be = analysis->big_endian;
	const ut64 header_size = (ut64)RUST_VTABLE_HEADER_SLOTS * ws;
	RzIOBind *iob = &analysis->iob;
	const bool use_buffered = rust_vtable_has_default_read_addr(&context) && iob->io && iob->nread_at;
	ut8 *chunk = use_buffered ? malloc(RUST_VTABLE_CHUNK_SIZE) : NULL;

	rz_interrupt_break_push(analysis->intr, NULL, NULL);
	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (sections, iter) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		section = *iter;
		if (!rz_bin_section_is_rodata(section)) {
			continue;
		}
		ut64 sec_vaddr = rz_bin_object_addr_with_base(obj, section->vaddr);
		ut64 scan_size = RZ_MIN(section->size, section->vsize);
		if (scan_size < header_size || UT64_ADD_OVFCHK(sec_vaddr, scan_size)) {
			continue;
		}

		ut64 end = sec_vaddr + scan_size;
		ut64 addr = RZ_ROUND(sec_vaddr, ws);
		if (addr < sec_vaddr || addr > end || end - addr < header_size) {
			continue;
		}

		ut64 chunk_base = 0;
		size_t chunk_len = 0;
		bool chunk_valid = false;
		bool use_chunk = chunk != NULL;
		while (end - addr >= header_size) {
			if (use_chunk && (!chunk_valid || addr < chunk_base || (addr - chunk_base) > chunk_len - header_size)) {
				if (rz_interrupt_is_breaked(analysis->intr)) {
					break;
				}
				chunk_valid = false;
				chunk_len = 0;
				ut64 remaining = end - addr;
				ut64 max_nowrap = UT64_MAX - addr;
				if (remaining > max_nowrap) {
					remaining = max_nowrap;
				}
				size_t req_len = (size_t)RZ_MIN(remaining, (ut64)RUST_VTABLE_CHUNK_SIZE);
				if (req_len >= header_size) {
					int nread = iob->nread_at(iob->io, addr, chunk, req_len);
					if (nread >= (int)header_size) {
						chunk_base = addr;
						chunk_len = (size_t)nread;
						chunk_valid = true;
					} else {
						// Avoid repeating 64 KiB reads on every word across an unmapped hole.
						use_chunk = false;
						if (nread <= 0) {
							if (ws > end - addr) {
								break;
							}
							addr += ws;
							continue;
						}
					}
				}
			}

			if (chunk_valid) {
				size_t off = (size_t)(addr - chunk_base);
				ut64 drop = rz_read_ble(chunk + off + (RUST_VTABLE_DROP_SLOT * ws), be, ws * 8);
				ut64 size = rz_read_ble(chunk + off + (RUST_VTABLE_SIZE_SLOT * ws), be, ws * 8);
				ut64 align = rz_read_ble(chunk + off + (RUST_VTABLE_ALIGN_SLOT * ws), be, ws * 8);
				if (!vtable_header_values_valid(&exec_cache, analysis, drop, size, align)) {
					if (ws > end - addr) {
						break;
					}
					addr += ws;
					continue;
				}
			} else if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}

			RzAnalysisVTable vtable = { .addr = addr };
			RzVector *methods = parse_rust_vtable(&context, obj, &exec_cache, &vtable, end);
			if (methods) {
				apply_rust_vtable(&context, &vtable, methods);
				rz_vector_free(methods);
			}
			if (ws > end - addr) {
				break;
			}
			addr += ws;
		}
	}
	rz_interrupt_break_pop(analysis->intr);
	free(chunk);
	rust_exec_cache_fini(&exec_cache);
}
