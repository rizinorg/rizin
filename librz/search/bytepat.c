// SPDX-FileCopyrightText: 2006-2019 esteve <eslack.org>
// SPDX-FileCopyrightText: 2006-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_search.h>
#include <rz_util.h>

#define BSIZE      (1024 * 1024)
#define MAX_PATLEN 1024

/**
 * \brief Frees a pattern found by rz_search_pattern_find().
 *
 * \param pattern The pattern, it can be NULL.
 */
RZ_API void rz_search_pattern_free(RZ_NULLABLE RzSearchPattern *pattern) {
	if (!pattern) {
		return;
	}
	free(pattern->bytes);
	rz_vector_free(pattern->addresses);
	free(pattern);
}

static RzSearchPattern *pattern_new(RZ_NONNULL const ut8 *bytes, size_t size, ut64 first) {
	RzSearchPattern *pattern = RZ_NEW0(RzSearchPattern);
	if (!pattern) {
		return NULL;
	}
	pattern->bytes = rz_mem_dup(bytes, size);
	pattern->size = size;
	pattern->addresses = rz_vector_new(sizeof(ut64), NULL, NULL);
	if (!pattern->bytes || !pattern->addresses || !rz_vector_push(pattern->addresses, &first)) {
		rz_search_pattern_free(pattern);
		return NULL;
	}
	return pattern;
}

static bool is_found(RZ_NONNULL RzPVector /*<RzSearchPattern *>*/ *patterns, RZ_NONNULL const ut8 *bytes, size_t size) {
	void **it;
	rz_pvector_foreach (patterns, it) {
		RzSearchPattern *pattern = *it;
		if (!memcmp(pattern->bytes, bytes, size)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Finds the byte patterns that are repeated in a range.
 *
 * Every pattern of `s->pattern_size` bytes that occurs more than once is
 * returned once, with all the addresses where it occurs, in the order of
 * its first address. The search can be canceled with the interrupt of the
 * bound io, which returns the patterns found until then.
 *
 * \param s The search, with the io bound and the pattern size set
 * \param from The start of the range
 * \param to The end of the range (excluded)
 * \return The patterns, or NULL when the pattern size or the memory are not valid.
 */
RZ_API RZ_OWN RzPVector /*<RzSearchPattern *>*/ *rz_search_pattern_find(RZ_NONNULL RzSearch *s, ut64 from, ut64 to) {
	rz_return_val_if_fail(s && s->iob.read_at, NULL);
	size_t patlen = s->pattern_size;
	if (patlen < 1 || patlen > MAX_PATLEN) {
		RZ_LOG_ERROR("search: Invalid pattern length (must be > 0 and <= %d)\n", MAX_PATLEN);
		return NULL;
	}
	if (from >= to || to - from < patlen) {
		return rz_pvector_new((RzPVectorFree)rz_search_pattern_free);
	}
	ut8 *block = malloc(BSIZE + MAX_PATLEN);
	RzPVector *patterns = rz_pvector_new((RzPVectorFree)rz_search_pattern_free);
	if (!block || !patterns) {
		goto fail;
	}
	RzInterrupt *intr = s->iob.io ? s->iob.io->intr : NULL;
	ut8 bytes[MAX_PATLEN];

	for (ut64 bact = from; bact < to && to - bact >= patlen;) {
		if (rz_interrupt_is_breaked(intr)) {
			break;
		}
		if (!s->iob.read_at(s->iob.io, bact, bytes, patlen)) {
			break;
		}
		if (is_found(patterns, bytes, patlen)) {
			bact++;
			continue;
		}
		RzSearchPattern *found = NULL;
		ut64 bproc = bact + patlen;
		while (bproc < to && to - bproc >= patlen) {
			// the blocks overlap by patlen - 1 bytes to find the patterns across them
			ut64 left = to - bproc;
			size_t step = left < BSIZE ? left : BSIZE;
			size_t len = left < step + patlen - 1 ? left : step + patlen - 1;
			if (!s->iob.read_at(s->iob.io, bproc, block, len)) {
				break;
			}
			for (size_t i = 0; i + patlen <= len && i < step; i++) {
				if (memcmp(&block[i], bytes, patlen)) {
					continue;
				}
				if (!found) {
					found = pattern_new(bytes, patlen, bact);
					if (!found || !rz_pvector_push(patterns, found)) {
						rz_search_pattern_free(found);
						goto fail;
					}
				}
				ut64 addr = bproc + i;
				if (!rz_vector_push(found->addresses, &addr)) {
					goto fail;
				}
			}
			bproc += step;
		}
		bact += found ? patlen : 1;
	}
	free(block);
	return patterns;
fail:
	free(block);
	rz_pvector_free(patterns);
	return NULL;
}

/**
 * \brief Reports the byte patterns that are repeated in a range.
 *
 * For every pattern of `s->pattern_size` bytes that occurs more than once the
 * bytes, the addresses and the number of times found are printed on stderr.
 * The search can be canceled with the interrupt of the bound io.
 *
 * \param s The search, with the io bound and the pattern size set
 * \param from The start of the range
 * \param to The end of the range (excluded)
 * \return False when the pattern size or the memory are not valid, true otherwise.
 */
RZ_API bool rz_search_pattern(RZ_NONNULL RzSearch *s, ut64 from, ut64 to) {
	rz_return_val_if_fail(s, false);
	eprintf("Searching patterns between 0x%08" PFMT64x " and 0x%08" PFMT64x "\n", from, to);
	if (s->pattern_size < 1 || s->pattern_size > MAX_PATLEN) {
		eprintf("Invalid pattern length (must be > 0 and <= %d)\n", MAX_PATLEN);
		return false;
	}
	RzPVector *patterns = rz_search_pattern_find(s, from, to);
	if (!patterns) {
		return false;
	}
	size_t pcnt = 0;
	void **it;
	rz_pvector_foreach (patterns, it) {
		RzSearchPattern *pattern = *it;
		eprintf("\nbytes: %" PFMTSZu ": ", pcnt);
		for (size_t k = 0; k < pattern->size; k++) {
			eprintf("%02x", pattern->bytes[k]);
		}
		eprintf("\nfound: %" PFMTSZu ": ", pcnt);
		ut64 *addr;
		rz_vector_foreach (pattern->addresses, addr) {
			eprintf("0x%08" PFMT64x " ", *addr);
		}
		eprintf("\ncount: %" PFMTSZu ": %" PFMTSZu "\n", pcnt, rz_vector_len(pattern->addresses));
		pcnt++;
	}
	eprintf("\n");
	rz_pvector_free(patterns);
	return true;
}
