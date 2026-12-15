// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "asm_private.h"
#include <rz_asm.h>

RZ_API RzAsmCode *rz_asm_code_new(void) {
	return RZ_NEW0(RzAsmCode);
}

RZ_API void *rz_asm_code_free(RzAsmCode *acode) {
	if (acode) {
		rz_list_free(acode->equs);
		free(acode->bytes);
		free(acode->assembly);
		free(acode);
	}
	return NULL;
}

RZ_API void rz_asm_equ_item_free(RzAsmEqu *equ) {
	if (equ) {
		free(equ->key);
		free(equ->value);
		free(equ);
	}
}

static RzAsmEqu *__asm_equ_new(const char *key, const char *value) {
	RzAsmEqu *equ = RZ_NEW0(RzAsmEqu);
	if (equ) {
		equ->key = rz_str_dup(key);
		equ->value = rz_str_dup(value);
	}
	return equ;
}

RZ_API bool rz_asm_code_set_equ(RzAsmCode *code, const char *key, const char *value) {
	rz_return_val_if_fail(code && key && value, false);

	if (code->equs) {
		RzAsmEqu *equ;
		RzListIter *iter;
		rz_list_foreach (code->equs, iter, equ) {
			if (!strcmp(equ->key, key)) {
				free(equ->value);
				equ->value = rz_str_dup(value);
				return true;
			}
		}
	} else {
		code->equs = rz_list_newf((RzListFree)rz_asm_equ_item_free);
	}
	rz_list_append(code->equs, __asm_equ_new(key, value));
	return true;
}

static inline bool equ_is_word_char(char c) {
	return isalnum((ut8)c) || c == '_' || c == '.' || c == '$';
}

/**
 * \brief Replaces the whole-word occurrences of \p key in \p str with \p value.
 *
 * The first word of the instruction is the mnemonic and it is never replaced
 * when it is followed by operands, otherwise a label named like a mnemonic
 * (e.g. `add:`) would replace every `add` instruction.
 *
 * \param str The string to modify (owned by this function)
 * \param key The word to look for
 * \param value The text to put in place of the word
 * \return The new string, or NULL on failure; \p str is always freed
 */
static RZ_OWN char *equ_replace_word(RZ_OWN RZ_NONNULL char *str, const char *key, const char *value) {
	size_t key_len = strlen(key);
	if (!key_len) {
		return str;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	const char *mnemonic_end = str;
	while (isspace((ut8)*mnemonic_end)) {
		mnemonic_end++;
	}
	while (*mnemonic_end && !isspace((ut8)*mnemonic_end)) {
		mnemonic_end++;
	}
	bool has_operands = *mnemonic_end != '\0';
	const char *cur = str;
	while (*cur) {
		const char *found = strstr(cur, key);
		if (!found) {
			break;
		}
		const char *end = found + key_len;
		bool word_start = found == str || !equ_is_word_char(found[-1]) || !equ_is_word_char(key[0]);
		bool word_end = !*end || !equ_is_word_char(*end) || !equ_is_word_char(key[key_len - 1]);
		bool is_mnemonic = has_operands && end <= mnemonic_end;
		if (!word_start || !word_end || is_mnemonic) {
			// not a whole word: keep the first character and look further
			rz_strbuf_append_n(&sb, cur, found - cur + 1);
			cur = found + 1;
			continue;
		}
		rz_strbuf_append_n(&sb, cur, found - cur);
		rz_strbuf_append(&sb, value);
		cur = end;
	}
	rz_strbuf_append(&sb, cur);
	free(str);
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Replaces the labels and the `.equ` words of an instruction with their values.
 *
 * Only whole words are replaced, and the mnemonic of the instruction is kept as it is.
 *
 * \param code The assembled code holding the equs
 * \param str The instruction to modify (owned by this function)
 * \return The instruction with the equs replaced, it must be freed by the caller
 */
RZ_API RZ_OWN char *rz_asm_code_equ_replace(RZ_NONNULL RzAsmCode *code, RZ_OWN RZ_NONNULL char *str) {
	rz_return_val_if_fail(code && str, NULL);
	RzAsmEqu *equ;
	RzListIter *iter;
	rz_list_foreach (code->equs, iter, equ) {
		str = equ_replace_word(str, equ->key, equ->value);
		if (!str) {
			return NULL;
		}
	}
	return str;
}

RZ_API char *rz_asm_code_get_hex(RzAsmCode *acode) {
	rz_return_val_if_fail(acode, NULL);
	char *str = calloc(acode->len + 1, 2);
	if (str) {
		rz_hex_bin2str(acode->bytes, acode->len, str);
	}
	return str;
}