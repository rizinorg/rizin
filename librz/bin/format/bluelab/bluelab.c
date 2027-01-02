// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bluelab.h"

#define BLUELAB_TEXT_TRAP       "#!TRAP_INFO" ///< line of the text form naming a trap
#define BLUELAB_TEXT_TRAP_SIZE  11 ///< size of BLUELAB_TEXT_TRAP
#define BLUELAB_TEXT_WORD       '@' ///< first character of a word line of the text form
#define BLUELAB_TEXT_CHECK_SIZE 0x10000 ///< bytes of the text form read to find the magic
#define BLUELAB_TEXT_MAX_SIZE   0x8000000 ///< bigger text files are refused
#define BLUELAB_HEX_ADDR_DIGITS 8 ///< most hex digits of an address of the text form
#define BLUELAB_HEX_WORD_DIGITS 4 ///< hex digits of a word of the text form

/// "BIGvmApp", the first words of every application
static const ut16 bluelab_magic_words[BLUELAB_MAGIC_WORDS] = { 0x4249, 0x4776, 0x6d41, 0x7070 };

/**
 * \brief Text form being parsed: the words, the traps and the expected address.
 */
typedef struct {
	RzVector /*<ut16>*/ *words; ///< decoded words
	RzPVector /*<BluelabTrap *>*/ *traps; ///< NULL to skip the trap lines
	ut64 next_address; ///< address the next word line must have
	size_t max_words; ///< stop after this many words, 0 for no limit
} BluelabTextParser;

/**
 * \brief Frees \p trap.
 */
static void bluelab_trap_free(RZ_NULLABLE BluelabTrap *trap) {
	if (!trap) {
		return;
	}
	free(trap->name);
	free(trap);
}

/**
 * \brief Returns true for a space or a tab.
 */
static bool bluelab_is_blank(char c) {
	return c == ' ' || c == '\t';
}

/**
 * \brief Skips the spaces and tabs at \p *pos.
 */
static void bluelab_skip_blanks(RZ_NONNULL const char *line, size_t size, RZ_NONNULL RZ_INOUT size_t *pos) {
	while (*pos < size && bluelab_is_blank(line[*pos])) {
		(*pos)++;
	}
}

/**
 * \brief Reads between 1 and \p max_digits hexadecimal digits at \p *pos.
 *
 * \return false when there is no digit or more than \p max_digits
 */
static bool bluelab_parse_hex(RZ_NONNULL const char *line, size_t size, RZ_NONNULL RZ_INOUT size_t *pos, size_t max_digits, RZ_NONNULL RZ_OUT ut64 *value) {
	size_t digits = 0;
	*value = 0;
	while (*pos < size) {
		char c = line[*pos];
		ut8 digit;
		if (c >= '0' && c <= '9') {
			digit = c - '0';
		} else if (c >= 'a' && c <= 'f') {
			digit = c - 'a' + 10;
		} else if (c >= 'A' && c <= 'F') {
			digit = c - 'A' + 10;
		} else {
			break;
		}
		if (++digits > max_digits) {
			return false;
		}
		*value = (*value << 4) | digit;
		(*pos)++;
	}
	return digits > 0;
}

/**
 * \brief Parses `#!TRAP_INFO <trapset> <name>`.
 */
static bool bluelab_parse_trap_line(RZ_NONNULL BluelabTextParser *parser, RZ_NONNULL const char *line, size_t size) {
	size_t pos = BLUELAB_TEXT_TRAP_SIZE;
	if (pos >= size || !bluelab_is_blank(line[pos])) {
		return false;
	}
	bluelab_skip_blanks(line, size, &pos);
	ut32 trapset = 0;
	size_t digits = 0;
	while (pos < size && line[pos] >= '0' && line[pos] <= '9' && digits < 9) {
		trapset = trapset * 10 + (ut32)(line[pos] - '0');
		pos++;
		digits++;
	}
	if (!digits || pos >= size || !bluelab_is_blank(line[pos])) {
		return false;
	}
	bluelab_skip_blanks(line, size, &pos);
	size_t name_start = pos;
	while (pos < size && !bluelab_is_blank(line[pos])) {
		pos++;
	}
	size_t name_size = pos - name_start;
	bluelab_skip_blanks(line, size, &pos);
	if (!name_size || pos != size) {
		return false;
	}
	if (!parser->traps) {
		return true;
	}
	BluelabTrap *trap = RZ_NEW0(BluelabTrap);
	if (!trap) {
		return false;
	}
	trap->trapset = trapset;
	trap->name = rz_str_ndup(line + name_start, name_size);
	if (!trap->name || !rz_pvector_push(parser->traps, trap)) {
		bluelab_trap_free(trap);
		return false;
	}
	return true;
}

/**
 * \brief Parses `@<address> <word>`; the addresses must follow each other.
 */
static bool bluelab_parse_word_line(RZ_NONNULL BluelabTextParser *parser, RZ_NONNULL const char *line, size_t size) {
	size_t pos = 1;
	ut64 address = 0;
	ut64 word = 0;
	if (!bluelab_parse_hex(line, size, &pos, BLUELAB_HEX_ADDR_DIGITS, &address) || pos >= size || !bluelab_is_blank(line[pos])) {
		return false;
	}
	bluelab_skip_blanks(line, size, &pos);
	size_t word_start = pos;
	if (!bluelab_parse_hex(line, size, &pos, BLUELAB_HEX_WORD_DIGITS, &word) || pos - word_start != BLUELAB_HEX_WORD_DIGITS) {
		return false;
	}
	bluelab_skip_blanks(line, size, &pos);
	if (pos != size) {
		return false;
	}
	if (rz_vector_len(parser->words) && address != parser->next_address) {
		return false;
	}
	parser->next_address = address + 1;
	ut16 value = (ut16)word;
	return rz_vector_push(parser->words, &value) != NULL;
}

/**
 * \brief Parses the lines of the text form.
 *
 * \param parser where the words and traps go
 * \param text the text, which is not NUL terminated
 * \param size size of \p text
 * \param truncated true when \p text is only the beginning of the file: its last, maybe partial, line is ignored
 * \return false when a line is neither empty, nor a trap, nor a word
 */
static bool bluelab_parse_text(RZ_NONNULL BluelabTextParser *parser, RZ_NONNULL const char *text, size_t size, bool truncated) {
	size_t start = 0;
	while (start < size) {
		if (parser->max_words && rz_vector_len(parser->words) >= parser->max_words) {
			return true;
		}
		size_t end = start;
		while (end < size && text[end] != '\n') {
			end++;
		}
		if (end == size && truncated) {
			return true;
		}
		size_t line_size = end - start;
		if (line_size && text[start + line_size - 1] == '\r') {
			line_size--;
		}
		const char *line = text + start;
		bool ok = true;
		if (!line_size) {
			ok = true;
		} else if (line[0] == BLUELAB_TEXT_WORD) {
			ok = bluelab_parse_word_line(parser, line, line_size);
		} else if (line_size >= BLUELAB_TEXT_TRAP_SIZE && !memcmp(line, BLUELAB_TEXT_TRAP, BLUELAB_TEXT_TRAP_SIZE)) {
			ok = bluelab_parse_trap_line(parser, line, line_size);
		} else {
			ok = false;
		}
		if (!ok) {
			return false;
		}
		start = end + 1;
	}
	return true;
}

/**
 * \brief Reads the first \p size bytes of \p buf into a new array.
 */
static RZ_OWN char *bluelab_read_text(RZ_NONNULL RZ_BORROW RzBuffer *buf, ut64 size) {
	char *text = malloc(size ? size : 1);
	if (!text) {
		return NULL;
	}
	if (rz_buf_read_at(buf, 0, (ut8 *)text, size) != (st64)size) {
		free(text);
		return NULL;
	}
	return text;
}

/**
 * \brief Returns true when \p buf starts like the text form.
 */
static bool bluelab_looks_like_text(RZ_NONNULL RzBuffer *buf) {
	char start[BLUELAB_TEXT_TRAP_SIZE];
	st64 read = rz_buf_read_at(buf, 0, (ut8 *)start, sizeof(start));
	if (read < 1) {
		return false;
	}
	return start[0] == BLUELAB_TEXT_WORD || (read == sizeof(start) && !memcmp(start, BLUELAB_TEXT_TRAP, BLUELAB_TEXT_TRAP_SIZE));
}

/**
 * \brief Returns true when \p buf is an application, in text or binary form.
 */
RZ_IPI bool bluelab_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	ut8 magic[BLUELAB_MAGIC_SIZE];
	if (rz_buf_read_at(buf, 0, magic, sizeof(magic)) == sizeof(magic) && !memcmp(magic, BLUELAB_MAGIC, sizeof(magic))) {
		return true;
	}
	if (!bluelab_looks_like_text(buf)) {
		return false;
	}
	ut64 size = RZ_MIN(rz_buf_size(buf), BLUELAB_TEXT_CHECK_SIZE);
	char *text = bluelab_read_text(buf, size);
	RzVector *words = rz_vector_new(sizeof(ut16), NULL, NULL);
	bool ok = false;
	if (text && words) {
		BluelabTextParser parser = { .words = words, .max_words = BLUELAB_MAGIC_WORDS };
		ok = bluelab_parse_text(&parser, text, size, size < rz_buf_size(buf)) && rz_vector_len(words) == BLUELAB_MAGIC_WORDS;
		for (size_t i = 0; ok && i < BLUELAB_MAGIC_WORDS; i++) {
			ok = *(ut16 *)rz_vector_index_ptr(words, i) == bluelab_magic_words[i];
		}
	}
	rz_vector_free(words);
	free(text);
	return ok;
}

/**
 * \brief Decodes the text form of \p buf into the words of \p obj->image and the traps.
 */
static bool bluelab_decode_text(RZ_NONNULL BluelabObj *obj, RZ_NONNULL RZ_BORROW RzBuffer *buf) {
	ut64 size = rz_buf_size(buf);
	if (size > BLUELAB_TEXT_MAX_SIZE) {
		RZ_LOG_ERROR("bluelab: the text application is too big\n");
		return false;
	}
	char *text = bluelab_read_text(buf, size);
	RzVector *words = rz_vector_new(sizeof(ut16), NULL, NULL);
	if (!text || !words) {
		free(text);
		rz_vector_free(words);
		return false;
	}
	BluelabTextParser parser = { .words = words, .traps = obj->traps };
	bool ok = bluelab_parse_text(&parser, text, size, false);
	free(text);
	if (!ok) {
		RZ_LOG_ERROR("bluelab: invalid line in the text application\n");
		rz_vector_free(words);
		return false;
	}
	size_t n_words = rz_vector_len(words);
	ut8 *bytes = malloc(n_words ? n_words * BLUELAB_WORD_SIZE : 1);
	if (!bytes) {
		rz_vector_free(words);
		return false;
	}
	for (size_t i = 0; i < n_words; i++) {
		rz_write_le16(bytes + i * BLUELAB_WORD_SIZE, *(ut16 *)rz_vector_index_ptr(words, i));
	}
	rz_vector_free(words);
	obj->image = rz_buf_new_with_pointers(bytes, n_words * BLUELAB_WORD_SIZE, true);
	if (!obj->image) {
		free(bytes);
		return false;
	}
	return true;
}

/**
 * \brief Reads and checks the header of the words in \p buf.
 */
static bool bluelab_parse_header(RZ_NONNULL BluelabHeader *header, RZ_NONNULL RZ_BORROW RzBuffer *buf, ut64 image_size) {
	ut64 offset = 0;
	for (size_t i = 0; i < BLUELAB_HEADER_WORDS; i++) {
		if (!rz_buf_read_le16_offset(buf, &offset, &header->words[i])) {
			RZ_LOG_ERROR("bluelab: cannot read the header\n");
			return false;
		}
	}
	for (size_t i = 0; i < BLUELAB_MAGIC_WORDS; i++) {
		if (header->words[i] != bluelab_magic_words[i]) {
			RZ_LOG_ERROR("bluelab: invalid magic\n");
			return false;
		}
	}
	const ut16 *w = header->words;
	header->header_size = w[4];
	header->code_size = ((ut32)w[5] << 16) | w[6];
	header->const_size = w[7];
	header->data_size = w[8];
	header->stack_size = w[9];
	header->main = w[10];
	header->large_model = w[11];
	header->trap_version = w[12];
	header->total_size = ((ut32)w[17] << 16) | w[18];
	ut64 words = (ut64)header->header_size + header->code_size + header->const_size;
	if (header->header_size < BLUELAB_HEADER_WORDS || words * BLUELAB_WORD_SIZE > image_size) {
		RZ_LOG_ERROR("bluelab: the code and const segments do not fit in the file\n");
		return false;
	}
	return true;
}

/**
 * \brief Decodes a BlueLab VM application, in text or binary form.
 *
 * \param buf the file, only read during the call
 * \return the decoded application, or NULL when \p buf is not a valid one
 */
RZ_IPI RZ_OWN BluelabObj *bluelab_new_buf(RZ_NONNULL RZ_BORROW RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	BluelabObj *obj = RZ_NEW0(BluelabObj);
	if (!obj) {
		return NULL;
	}
	obj->traps = rz_pvector_new((RzPVectorFree)bluelab_trap_free);
	if (!obj->traps) {
		bluelab_free(obj);
		return NULL;
	}
	ut8 magic[BLUELAB_MAGIC_SIZE];
	bool is_binary = rz_buf_read_at(buf, 0, magic, sizeof(magic)) == sizeof(magic) && !memcmp(magic, BLUELAB_MAGIC, sizeof(magic));
	if (!is_binary) {
		obj->is_text = true;
		if (!bluelab_decode_text(obj, buf)) {
			bluelab_free(obj);
			return NULL;
		}
	}
	RzBuffer *words = obj->is_text ? obj->image : buf;
	obj->image_size = rz_buf_size(words);
	if (!bluelab_parse_header(&obj->header, words, obj->image_size)) {
		bluelab_free(obj);
		return NULL;
	}
	return obj;
}

/**
 * \brief Frees \p obj.
 */
RZ_IPI void bluelab_free(RZ_NULLABLE RZ_OWN BluelabObj *obj) {
	if (!obj) {
		return;
	}
	rz_buf_free(obj->image);
	rz_pvector_free(obj->traps);
	free(obj);
}

/**
 * \brief Returns the offset in bytes of the code in the words of \p obj.
 */
RZ_IPI ut64 bluelab_code_offset(RZ_NONNULL const BluelabObj *obj) {
	rz_return_val_if_fail(obj, 0);
	return (ut64)obj->header.header_size * BLUELAB_WORD_SIZE;
}

/**
 * \brief Returns the offset in bytes of the CONST segment in the words of \p obj.
 */
RZ_IPI ut64 bluelab_const_offset(RZ_NONNULL const BluelabObj *obj) {
	rz_return_val_if_fail(obj, 0);
	return ((ut64)obj->header.header_size + obj->header.code_size) * BLUELAB_WORD_SIZE;
}

/**
 * \brief Returns the xap2 asm.cpu of the memory model of \p obj.
 *
 * \return "large" or "small", or NULL when the model field has another value
 */
RZ_IPI RZ_OWN char *bluelab_cpu(RZ_NONNULL const BluelabObj *obj) {
	rz_return_val_if_fail(obj, NULL);
	switch (obj->header.large_model) {
	case 0: return rz_str_dup("small");
	case 1: return rz_str_dup("large");
	default: return NULL;
	}
}
