// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

static inline ut64 read_uleb128(ut8 **p, ut8 *end) {
	const char *error = NULL;
	ut64 v;
	if (*p >= end) {
		RZ_LOG_ERROR("mach0: uleb128 out of bounds\n");
		return UT64_MAX;
	}
	// rz_uleb128() takes an int length (and treats ST32_MAX as unknown), clamp it
	const ptrdiff_t len = RZ_MIN(end - *p, (ptrdiff_t)ST32_MAX - 1);
	const ut8 *next = rz_uleb128(*p, (int)len, &v, &error);
	if (next) {
		*p = (ut8 *)next;
	}
	if (error) {
		RZ_LOG_ERROR("mach0: %s", error);
		RZ_FREE(error);
		return UT64_MAX;
	}
	return v;
}

static inline size_t get_word_size(struct MACH0_(obj_t) * bin) {
	const size_t word_size = MACH0_(get_bits)(bin) / 8;
	return RZ_MAX(word_size, 4);
}
