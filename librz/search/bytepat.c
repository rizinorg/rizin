// SPDX-FileCopyrightText: 2006-2019 esteve <eslack.org>
// SPDX-FileCopyrightText: 2006-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_search.h>
#include <rz_util.h>

#define BSIZE      (1024 * 1024)
#define MAX_PATLEN 1024

typedef struct _fnditem {
	ut8 str[MAX_PATLEN];
	struct _fnditem *next;
} fnditem;

/**
 * \brief Frees the list of the patterns already reported.
 *
 * \param fi The first item of the list, it can be NULL.
 */
static void fini_fi(RZ_NULLABLE RZ_OWN fnditem *fi) {
	while (fi) {
		fnditem *next = fi->next;
		free(fi);
		fi = next;
	}
}

/**
 * \brief Adds a pattern to the beginning of the list of the reported ones.
 *
 * \param head The head of the list
 * \param blk The pattern to add
 * \param patlen The length of the pattern
 * \return True when the pattern was added.
 */
static bool add_fi(RZ_NONNULL fnditem **head, RZ_NONNULL const ut8 *blk, size_t patlen) {
	fnditem *item = RZ_NEW(fnditem);
	if (!item) {
		return false;
	}
	memcpy(item->str, blk, patlen);
	item->next = *head;
	*head = item;
	return true;
}

static bool is_fi_present(RZ_NULLABLE fnditem *head, RZ_NONNULL const ut8 *blk, size_t patlen) {
	for (fnditem *p = head; p; p = p->next) {
		if (!memcmp(blk, p->str, patlen)) {
			return true;
		}
	}
	return false;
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
	size_t patlen = s->pattern_size;

	eprintf("Searching patterns between 0x%08" PFMT64x " and 0x%08" PFMT64x "\n", from, to);
	if (patlen < 1 || patlen > MAX_PATLEN) {
		eprintf("Invalid pattern length (must be > 0 and <= %d)\n", MAX_PATLEN);
		return false;
	}
	ut8 *block = malloc(BSIZE + MAX_PATLEN);
	if (!block) {
		return false;
	}
	RzInterrupt *intr = s->iob.io ? s->iob.io->intr : NULL;
	ut8 pattern[MAX_PATLEN];
	fnditem *reported = NULL;
	size_t pcnt = 0;
	bool ok = true;

	for (ut64 bact = from; bact < to && to - bact >= patlen;) {
		if (rz_interrupt_is_breaked(intr)) {
			break;
		}
		if (!s->iob.read_at(s->iob.io, bact, pattern, patlen)) {
			break;
		}
		if (is_fi_present(reported, pattern, patlen)) {
			bact++;
			continue;
		}
		size_t found = 0;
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
				if (memcmp(&block[i], pattern, patlen)) {
					continue;
				}
				if (!found) {
					if (!add_fi(&reported, pattern, patlen)) {
						ok = false;
						goto end;
					}
					eprintf("\nbytes: %" PFMTSZu ": ", pcnt);
					for (size_t k = 0; k < patlen; k++) {
						eprintf("%02x", pattern[k]);
					}
					eprintf("\nfound: %" PFMTSZu ": 0x%08" PFMT64x " ", pcnt, bact);
				}
				found++;
				eprintf("0x%08" PFMT64x " ", bproc + i);
			}
			bproc += step;
		}
		if (found) {
			eprintf("\ncount: %" PFMTSZu ": %" PFMTSZu "\n", pcnt, found + 1);
			pcnt++;
			bact += patlen;
		} else {
			bact++;
		}
	}
end:
	eprintf("\n");
	fini_fi(reported);
	free(block);
	return ok;
}
