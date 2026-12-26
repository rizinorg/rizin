// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Yaroslav Stavnichiy <yarosla@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <errno.h>

#include <rz_util/rz_utf8.h>
#include <rz_util/rz_hex.h>
#include <rz_util/rz_json.h>
#include <rz_util/rz_num.h>
#include <rz_util/rz_assert.h>
#include <rz_util/rz_pj.h>
#include <float.h>

#if 0
// optional error printing
#define RZ_JSON_REPORT_ERROR(msg, p) fprintf(stderr, "RZ_JSON PARSE ERROR (%d): " msg " at %s\n", __LINE__, p)
#else
#define RZ_JSON_REPORT_ERROR(msg, p) \
	do { \
		(void)(msg); \
		(void)(p); \
	} while (0)
#endif

static RzJson *json_new(void) {
	return RZ_NEW0(RzJson);
}

static RzJson *create_json(RzJsonType type, const char *key, RzJson *parent) {
	RzJson *js = json_new();
	if (!js) {
		return NULL;
	}
	js->type = type;
	js->key = key;
	if (!parent->children.last) {
		parent->children.first = parent->children.last = js;
	} else {
		parent->children.last->next = js;
		parent->children.last = js;
	}
	parent->children.count++;
	return js;
}

RZ_API void rz_json_free(RzJson *js) {
	if (!js) {
		return;
	}
	if (js->type == RZ_JSON_OBJECT || js->type == RZ_JSON_ARRAY) {
		RzJson *p = js->children.first;
		RzJson *p1;
		while (p) {
			p1 = p->next;
			rz_json_free(p);
			p = p1;
		}
	}
	free(js);
}

#define RZ_JSON_MAX_DEPTH 1024

static inline bool is_json_ws(char c) {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static char *parse_string(char *s, char **end, bool strict) {
	char *p = s;
	char *d = s;
	char c;
	while ((c = *p++)) {
		if (c == '"') {
			if (!strict) {
				*d = '\0';
			}
			*end = p;
			return s;
		}
		if (strict && (ut8)c < 0x20) {
			RZ_JSON_REPORT_ERROR("unescaped control character", p - 1);
			return NULL;
		}
		if (c == '\\') {
			switch (*p) {
			case '\\':
			case '/':
			case '"':
				if (!strict) {
					*d++ = *p;
				}
				p++;
				break;
			case 'b':
				if (!strict) {
					*d++ = '\b';
				}
				p++;
				break;
			case 'f':
				if (!strict) {
					*d++ = '\f';
				}
				p++;
				break;
			case 'n':
				if (!strict) {
					*d++ = '\n';
				}
				p++;
				break;
			case 'r':
				if (!strict) {
					*d++ = '\r';
				}
				p++;
				break;
			case 't':
				if (!strict) {
					*d++ = '\t';
				}
				p++;
				break;
			case 'u': { // unicode
				char *ps = p - 1;
				ut8 high = 0, low = 0;
				if (rz_hex_to_byte(&high, p[1]) || rz_hex_to_byte(&high, p[2]) || rz_hex_to_byte(&low, p[3]) || rz_hex_to_byte(&low, p[4])) {
					RZ_JSON_REPORT_ERROR("invalid unicode escape", p - 1);
					return NULL;
				}
				RzCodePoint codepoint = (RzCodePoint)high << 8 | (RzCodePoint)low;
				if (strict && (codepoint & 0xfc00) == 0xdc00) {
					RZ_JSON_REPORT_ERROR("unexpected low surrogate", ps);
					return NULL;
				}
				if ((codepoint & 0xfc00) == 0xd800) { // high surrogate; need one more unicode to succeed
					if (p[5] != '\\' || p[6] != 'u') {
						RZ_JSON_REPORT_ERROR("invalid unicode surrogate", ps);
						return NULL;
					}
					p += 6;
					high = low = 0;
					if (rz_hex_to_byte(&high, p[1]) || rz_hex_to_byte(&high, p[2]) || rz_hex_to_byte(&low, p[3]) || rz_hex_to_byte(&low, p[4])) {
						RZ_JSON_REPORT_ERROR("invalid unicode surrogate", ps);
						return NULL;
					}
					RzCodePoint codepoint2 = (RzCodePoint)high << 8 | (RzCodePoint)low;
					if ((codepoint2 & 0xfc00) != 0xdc00) {
						RZ_JSON_REPORT_ERROR("invalid unicode surrogate", ps);
						return NULL;
					}
					codepoint = 0x10000 + ((codepoint - 0xd800) << 10) + (codepoint2 - 0xdc00);
				}
				if (!strict) {
					d += rz_utf8_encode((ut8 *)d, codepoint);
				}
				p += 5;
				break;
			}
			default:
				if (strict) {
					RZ_JSON_REPORT_ERROR("invalid escape sequence", p);
					return NULL;
				}
				// leave untouched
				*d++ = c;
				break;
			}
		} else if (!strict) {
			*d++ = c;
		}
	}
	RZ_JSON_REPORT_ERROR("no closing quote for string", s);
	return NULL;
}

static char *skip_strict_number(char *p) {
	if (*p == '-') {
		p++;
	}
	if (*p == '0') {
		p++;
	} else if (*p >= '1' && *p <= '9') {
		while (*p >= '0' && *p <= '9') {
			p++;
		}
	} else {
		return NULL;
	}
	if (*p == '.') {
		p++;
		if (*p < '0' || *p > '9') {
			return NULL;
		}
		while (*p >= '0' && *p <= '9') {
			p++;
		}
	}
	if (*p == 'e' || *p == 'E') {
		p++;
		if (*p == '+' || *p == '-') {
			p++;
		}
		if (*p < '0' || *p > '9') {
			return NULL;
		}
		while (*p >= '0' && *p <= '9') {
			p++;
		}
	}
	return p;
}

static char *skip_block_comment(char *ps) {
	// ps is at "/* ..."
	// caller must ensure that ps[0], ps[1] and ps[2] are valid.
	char *p = ps + 2;
	if (!*p) {
		RZ_JSON_REPORT_ERROR("endless comment", ps);
		return NULL;
	}
REPEAT:
	p = strchr(p + 1, '/');
	if (!p) {
		RZ_JSON_REPORT_ERROR("endless comment", ps);
		return NULL;
	}
	if (p[-1] != '*') {
		goto REPEAT;
	}
	return p + 1;
}

static char *skip_whitespace(char *p, bool strict) {
	while (*p) {
		if (!strict && *p == '/') {
			if (p[1] == '/') { // line comment
				char *ps = p;
				p = strchr(p + 2, '\n');
				if (!p) {
					RZ_JSON_REPORT_ERROR("endless comment", ps);
					return NULL; // error
				}
				p++;
			} else if (p[1] == '*') { // block comment
				p = skip_block_comment(p);
				if (!p) {
					return NULL;
				}
				continue;
			} else {
				RZ_JSON_REPORT_ERROR("unexpected chars", p);
				return NULL; // error
			}
			continue;
		} else if (strict ? !is_json_ws(*p) : !IS_WHITECHAR(*p)) {
			break;
		}
		p++;
	}
	return p;
}

static char *parse_key(const char **key, char *p, bool strict) {
	if (*p != '"') {
		RZ_JSON_REPORT_ERROR("unexpected chars", p);
		return NULL;
	}
	*key = parse_string(p + 1, &p, strict);
	if (!*key) {
		return NULL; // propagate error
	}
	p = skip_whitespace(p, strict);
	if (!p || *p != ':') {
		RZ_JSON_REPORT_ERROR("unexpected chars", p);
		return NULL;
	}
	return p + 1;
}

static char *parse_value(RzJson *parent, const char *key, char *p, bool strict, int depth) {
	if (depth > RZ_JSON_MAX_DEPTH) {
		RZ_JSON_REPORT_ERROR("maximum nesting depth exceeded", p);
		return NULL;
	}
	RzJson *js;
	p = skip_whitespace(p, strict);
	if (!p) {
		return NULL;
	}
	switch (*p) {
	case '\0':
		RZ_JSON_REPORT_ERROR("unexpected end of text", p);
		return NULL; // error
	case '{':
		js = parent ? create_json(RZ_JSON_OBJECT, key, parent) : NULL;
		p = skip_whitespace(p + 1, strict);
		if (!p) {
			return NULL;
		}
		if (*p == '}') {
			return p + 1;
		}
		while (1) {
			const char *new_key = NULL;
			p = parse_key(&new_key, p, strict);
			if (!p) {
				return NULL; // error
			}
			p = parse_value(js, new_key, p, strict, depth + 1);
			if (!p) {
				return NULL; // error
			}
			p = skip_whitespace(p, strict);
			if (!p) {
				return NULL;
			}
			if (*p == ',') {
				char *commapos = p;
				p = skip_whitespace(p + 1, strict);
				if (!p) {
					return NULL;
				}
				if (*p == '}') {
					RZ_JSON_REPORT_ERROR("trailing comma", commapos);
					return NULL;
				}
			} else if (*p == '}') {
				return p + 1; // end of object
			} else {
				RZ_JSON_REPORT_ERROR("unexpected chars", p);
				return NULL;
			}
		}
	case '[':
		js = parent ? create_json(RZ_JSON_ARRAY, key, parent) : NULL;
		p = skip_whitespace(p + 1, strict);
		if (!p) {
			return NULL;
		}
		if (*p == ']') {
			return p + 1;
		}
		while (1) {
			p = parse_value(js, NULL, p, strict, depth + 1);
			if (!p) {
				return NULL; // error
			}
			p = skip_whitespace(p, strict);
			if (!p) {
				return NULL;
			}
			if (*p == ',') {
				char *commapos = p;
				p = skip_whitespace(p + 1, strict);
				if (!p) {
					return NULL;
				}
				if (*p == ']') {
					RZ_JSON_REPORT_ERROR("trailing comma", commapos);
					return NULL;
				}
			} else if (*p == ']') {
				return p + 1; // end of array
			} else {
				RZ_JSON_REPORT_ERROR("unexpected chars", p);
				return NULL;
			}
		}
	case '"': {
		const char *str = parse_string(p + 1, &p, strict);
		if (!str) {
			return NULL; // propagate error
		}
		if (parent) {
			js = create_json(RZ_JSON_STRING, key, parent);
			js->str_value = str;
		}
		return p;
	}
	case '-':
	case '0':
	case '1':
	case '2':
	case '3':
	case '4':
	case '5':
	case '6':
	case '7':
	case '8':
	case '9': {
		if (strict) {
			return skip_strict_number(p);
		}
		js = create_json(RZ_JSON_INTEGER, key, parent);
		errno = 0;
		char *pe;
		if (*p == '-') {
			js->num.s_value = (st64)strtoll(p, &pe, 10);
		} else {
			js->num.u_value = (ut64)strtoull(p, &pe, 10);
		}
		if (pe == p) {
			RZ_JSON_REPORT_ERROR("invalid number", p);
			return NULL; // error
		}
		if (*pe == '.' || *pe == 'e' || *pe == 'E') { // double value
			js->type = RZ_JSON_DOUBLE;
			errno = 0;
			js->num.dbl_value = rz_num_str_to_double(p, &pe);
			// Accept underflow, but reject overflow even if rounding returns a finite value.
			if (pe == p || (errno == ERANGE && fabs(js->num.dbl_value) > DBL_MIN)) {
				RZ_JSON_REPORT_ERROR("invalid fractional number", p);
				return NULL; // error
			}
		} else {
			if (errno == ERANGE) {
				RZ_JSON_REPORT_ERROR("invalid integer", p);
				return NULL;
			}
			if (*p == '-') {
				js->num.dbl_value = (double)js->num.s_value;
			} else {
				js->num.dbl_value = (double)js->num.u_value;
			}
		}
		return pe;
	}
	case 't':
		if (!strncmp(p, "true", 4)) {
			if (parent) {
				js = create_json(RZ_JSON_BOOLEAN, key, parent);
				js->num.u_value = 1;
			}
			return p + 4;
		}
		RZ_JSON_REPORT_ERROR("unexpected chars", p);
		return NULL; // error
	case 'f':
		if (!strncmp(p, "false", 5)) {
			if (parent) {
				js = create_json(RZ_JSON_BOOLEAN, key, parent);
				js->num.u_value = 0;
			}
			return p + 5;
		}
		RZ_JSON_REPORT_ERROR("unexpected chars", p);
		return NULL; // error
	case 'n':
		if (!strncmp(p, "null", 4)) {
			if (parent) {
				create_json(RZ_JSON_NULL, key, parent);
			}
			return p + 4;
		}
		RZ_JSON_REPORT_ERROR("unexpected chars", p);
		return NULL; // error
	default:
		RZ_JSON_REPORT_ERROR("unexpected chars", p);
		return NULL; // error
	}
	return NULL;
}

RZ_API RzJson *rz_json_parse(char *text) {
	RzJson js = { 0 };
	if (!parse_value(&js, 0, text, false, 0)) {
		if (js.children.first) {
			rz_json_free(js.children.first);
		}
		return 0;
	}
	return js.children.first;
}

/**
 * \brief Validate that \p text contains a single strict RFC 8259 JSON value.
 * \param text NUL-terminated string to validate without modifying it or allocating nodes.
 * \return true if \p text is a single valid RFC 8259 JSON value with only optional surrounding whitespace.
 */
RZ_API bool rz_json_validate(RZ_NONNULL const char *text) {
	rz_return_val_if_fail(text, false);
	char *p = skip_whitespace((char *)text, true);
	if (!*p) {
		return false;
	}
	p = parse_value(NULL, NULL, p, true, 0);
	if (!p) {
		return false;
	}
	p = skip_whitespace(p, true);
	return *p == '\0';
}

/**
 * \brief Validate that \p text is a stream of zero or more strict RFC 8259 JSON values.
 * \param text NUL-terminated string to validate without modifying it or allocating nodes.
 * \return true if every value in the stream is valid RFC 8259 JSON with no trailing garbage.
 */
RZ_API bool rz_json_validate_stream(RZ_NONNULL const char *text) {
	rz_return_val_if_fail(text, false);
	char *p = skip_whitespace((char *)text, true);
	while (*p) {
		char start = *p;
		p = parse_value(NULL, NULL, p, true, 0);
		if (!p) {
			return false;
		}
		if (start != '{' && start != '[' && start != '"') {
			if (*p != '\0' && !is_json_ws(*p) && *p != '{' && *p != '[' && *p != '"') {
				return false;
			}
		}
		p = skip_whitespace(p, true);
	}
	return true;
}

// getter with explicit size parameter, since in rz_json_get_path our key is
// not zero-terminated.
static const RzJson *rz_json_get_len(const RzJson *json, const char *key, size_t keysize) {
	// items of an array have no keys, and in a scalar the children overlap the value
	if (json->type != RZ_JSON_OBJECT) {
		return NULL;
	}
	RzJson *js;
	for (js = json->children.first; js; js = js->next) {
		if (js->key && !strncmp(js->key, key, keysize) && !js->key[keysize]) {
			return js;
		}
	}
	return NULL;
}

/**
 * \brief Get the member of an object by its key
 * \param json The object
 * \param key The whole key of the member
 * \return The first member with \p key, or NULL if there is none
 */
RZ_API const RzJson *rz_json_get(const RzJson *json, const char *key) {
	rz_return_val_if_fail(json && key, NULL);
	return rz_json_get_len(json, key, strlen(key));
}

/**
 * \brief Get an array item or an object member by position
 * \param json The JSON value to inspect
 * \param idx Zero-based index in input order
 * \return The item, or NULL for a scalar or an out-of-range index
 */
RZ_API const RzJson *rz_json_item(const RzJson *json, size_t idx) {
	rz_return_val_if_fail(json, NULL);
	// in a scalar the children overlap the value
	if (json->type != RZ_JSON_ARRAY && json->type != RZ_JSON_OBJECT) {
		return NULL;
	}
	for (const RzJson *js = json->children.first; js; js = js->next) {
		if (idx == 0) {
			return js;
		}
		idx--;
	}
	return NULL;
}

/**
 * \brief Get a value inside \p json by its path
 * \param json The value to look into
 * \param path Steps of `.key` for a member and `[index]` for an item, as `[0].methods[1].flags[0]`
 * \return The value, or NULL if \p path is empty or invalid, or leads to nothing
 */
RZ_API const RzJson *rz_json_get_path(const RzJson *json, const char *path) {
	rz_return_val_if_fail(json && path, NULL);
	const RzJson *js = json;
	const char *key;
	size_t keysize;
	ut64 index;

	while (*path) {
		switch (*path++) {
		case '\0':
			break;
		case '[':
			key = path;
			index = (ut64)strtoull(key, (char **)&path, 10);
			if (key == path || *path != ']') {
				RZ_JSON_REPORT_ERROR("JSON path: expected ]", path - 1);
				return NULL;
			}
			++path;
			js = rz_json_item(js, index);
			if (!js) {
				return NULL;
			}
			break;
		case '.':
			key = path;
			for (keysize = 0; key[keysize]; ++keysize) {
				if (strchr(".[", key[keysize])) {
					break;
				}
			}
			if (keysize == 0) {
				RZ_JSON_REPORT_ERROR("JSON path: expected key", path - 1);
				return NULL;
			}
			js = rz_json_get_len(js, key, keysize);
			if (!js) {
				return NULL;
			}
			path = key + keysize;
			break;
		default:
			RZ_JSON_REPORT_ERROR("JSON path: unexpected char", path - 1);
			return NULL;
		}
	}
	// js == json means we've not done any access at all
	return (js == json) ? NULL : js;
}

// The signed and unsigned fields share storage. Only dbl_value preserves the sign.
static inline bool json_int_negative(const RzJson *json) {
	return json->num.dbl_value < 0;
}

static void json_pj_recurse(const RzJson *json, PJ *pj, bool with_key) {
	rz_return_if_fail(json && pj);
	switch (json->type) {
	case RZ_JSON_NULL: {
		if (with_key && json->key) {
			pj_knull(pj, json->key);
		} else {
			pj_null(pj);
		}
		break;
	}
	case RZ_JSON_OBJECT: {
		if (with_key && json->key) {
			pj_ko(pj, json->key);
		} else {
			pj_o(pj);
		}
		RzJson *baby;
		for (baby = json->children.first; baby; baby = baby->next) {
			// Always print keys for children
			json_pj_recurse(baby, pj, true);
		}
		pj_end(pj);
		break;
	}
	case RZ_JSON_ARRAY: {
		if (with_key && json->key) {
			pj_ka(pj, json->key);
		} else {
			pj_a(pj);
		}
		RzJson *baby;
		for (baby = json->children.first; baby; baby = baby->next) {
			// Always print keys for children
			json_pj_recurse(baby, pj, true);
		}
		pj_end(pj);
		break;
	}
	case RZ_JSON_STRING: {
		if (with_key && json->key) {
			pj_ks(pj, json->key, json->str_value);
		} else {
			pj_s(pj, json->str_value);
		}
		break;
	}
	case RZ_JSON_INTEGER: {
		bool negative = json_int_negative(json);
		if (with_key && json->key) {
			if (negative) {
				pj_kN(pj, json->key, json->num.s_value);
			} else {
				pj_kn(pj, json->key, json->num.u_value);
			}
		} else if (negative) {
			pj_N(pj, json->num.s_value);
		} else {
			pj_n(pj, json->num.u_value);
		}
		break;
	}
	case RZ_JSON_DOUBLE: {
		if (with_key && json->key) {
			pj_kd(pj, json->key, json->num.dbl_value);
		} else {
			pj_d(pj, json->num.dbl_value);
		}
		break;
	}
	case RZ_JSON_BOOLEAN: {
		if (with_key && json->key) {
			pj_kb(pj, json->key, (bool)json->num.u_value);
		} else {
			pj_b(pj, (bool)json->num.u_value);
		}
	}
	}
}

/**
 * \brief Print the contents of \p json into \p pj
 * \param json the data to read from
 * \param pj the PJ to print into
 * \param with_key whether to include the root key of \p json, i.e. `"key": <val>`, vs. `<val>`
 */
RZ_API void rz_json_to_pj(const RzJson *json, RZ_NONNULL PJ *pj, bool with_key) {
	rz_return_if_fail(json && pj);
	json_pj_recurse(json, pj, with_key);
}

/**
 * \brief Render a JSON value, preserving the sign of parsed integers.
 * \param json Value to render
 * \param with_key Include the member name if present
 * \return An owned string, or NULL on failure. A string value without its key
 * is returned without surrounding quotes.
 */
RZ_API RZ_OWN char *rz_json_as_string(const RzJson *json, bool with_key) {
	rz_return_val_if_fail(json, NULL);
	if (json->type == RZ_JSON_STRING && (!with_key || !json->key)) {
		// Printing string without surrounding quotes
		return rz_str_dup(json->str_value);
	}
	PJ *pj = pj_new();
	if (!pj) {
		return NULL;
	}
	json_pj_recurse(json, pj, with_key);
	return pj_drain(pj);
}

static bool json_value_eq(const RzJson *a, const RzJson *b);

static bool json_int_eq(const RzJson *a, const RzJson *b) {
	return json_int_negative(a) == json_int_negative(b) && a->num.u_value == b->num.u_value;
}

/**
 * \brief Compare an integer with a double without rounding the integer to double.
 *
 * Check the range before casting. The exclusive upper bound is exact in double,
 * whereas converting UT64_MAX to double can round it up to 2^64.
 */
static bool json_int_eq_double(const RzJson *integer, double d) {
	static const double ut64_limit = 0x1p64;
	if (d != floor(d)) {
		return false;
	}
	if (json_int_negative(integer)) {
		return d < 0 && d >= ST64_MIN && (st64)d == integer->num.s_value;
	}
	return d >= 0 && d < ut64_limit && (ut64)d == integer->num.u_value;
}

/**
 * \brief Find an occurrence of a key among the remaining object members.
 * \param member First member to search
 * \param key Key to match
 * \param skip Number of matches to skip. Zero selects the first match.
 * \return The matching member, or NULL if too few occurrences remain.
 */
static const RzJson *json_member_nth(const RzJson *member, const char *key, size_t skip) {
	for (; member; member = member->next) {
		if (!RZ_STR_EQ(member->key, key)) {
			continue;
		}
		if (skip == 0) {
			return member;
		}
		skip--;
	}
	return NULL;
}

/**
 * \brief Two objects are equal if each key has the same sequence of values in both.
 *
 * Different keys may appear in any order. RzJson preserves duplicates, so the
 * first value of a key in one object must match its first value in the other.
 */
static bool json_object_eq(const RzJson *a, const RzJson *b) {
	if (a->children.count != b->children.count) {
		return false;
	}
	const RzJson *left = a->children.first;
	const RzJson *right = b->children.first;
	// Objects written in the same order need only one pass.
	while (left && right && RZ_STR_EQ(left->key, right->key)) {
		if (!json_value_eq(left, right)) {
			return false;
		}
		left = left->next;
		right = right->next;
	}
	// The common prefix consumed the same number of occurrences of each key.
	for (const RzJson *member = left; member; member = member->next) {
		size_t skip = 0;
		for (const RzJson *prev = left; prev != member; prev = prev->next) {
			if (RZ_STR_EQ(prev->key, member->key)) {
				skip++;
			}
		}
		const RzJson *match = json_member_nth(right, member->key, skip);
		if (!match || !json_value_eq(member, match)) {
			return false;
		}
	}
	return true;
}

static bool json_array_eq(const RzJson *a, const RzJson *b) {
	const RzJson *x = a->children.first;
	const RzJson *y = b->children.first;
	for (; x && y; x = x->next, y = y->next) {
		if (!json_value_eq(x, y)) {
			return false;
		}
	}
	return !x && !y;
}

static bool json_value_eq(const RzJson *a, const RzJson *b) {
	if (a->type == RZ_JSON_INTEGER && b->type == RZ_JSON_DOUBLE) {
		return json_int_eq_double(a, b->num.dbl_value);
	}
	if (a->type == RZ_JSON_DOUBLE && b->type == RZ_JSON_INTEGER) {
		return json_int_eq_double(b, a->num.dbl_value);
	}
	if (a->type != b->type) {
		return false;
	}
	switch (a->type) {
	case RZ_JSON_NULL: return true;
	case RZ_JSON_OBJECT: return json_object_eq(a, b);
	case RZ_JSON_ARRAY: return json_array_eq(a, b);
	case RZ_JSON_STRING: return RZ_STR_EQ(a->str_value, b->str_value);
	case RZ_JSON_INTEGER: return json_int_eq(a, b);
	case RZ_JSON_DOUBLE: return a->num.dbl_value == b->num.dbl_value;
	case RZ_JSON_BOOLEAN: return a->num.u_value == b->num.u_value;
	default: break;
	}
	return false;
}

/**
 * \brief Check if two JSON values are equal
 *
 * Objects must have the same keys. For each key, the values must compare equal
 * in the order they occur. For example, `{"a":1,"b":0,"a":2}` equals
 * `{"b":0,"a":1,"a":2}`. Swapping the two values of `a` changes the object.
 *
 * Arrays compare element by element in order. Numbers compare by exact value,
 * so `1` equals `1.0`. When comparing two members directly, their keys are ignored.
 *
 * \param a The first JSON value
 * \param b The second JSON value
 * \return true if the values are equal, false otherwise
 */
RZ_API bool rz_json_eq(RZ_NONNULL RZ_BORROW const RzJson *a, RZ_NONNULL RZ_BORROW const RzJson *b) {
	rz_return_val_if_fail(a && b, false);
	return json_value_eq(a, b);
}

// Equality needs to reject trailing input even though rz_json_parse() accepts a prefix.
static RzJson *json_parse_whole(char *text) {
	RzJson js = { 0 };
	char *end = parse_value(&js, 0, text, false, 0);
	if (end) {
		end = skip_whitespace(end, false);
	}
	if (!end || *end) {
		rz_json_free(js.children.first);
		return NULL;
	}
	return js.children.first;
}

/**
 * \brief Compare two complete JSON texts using rz_json_eq().
 *
 * Each text must contain a single value. Surrounding whitespace and comments
 * are allowed.
 *
 * \param sa The first JSON text
 * \param sb The second JSON text
 * \return true if both texts parse successfully and their values are equal
 */
RZ_API bool rz_json_string_eq(RZ_NONNULL RZ_BORROW const char *sa, RZ_NONNULL RZ_BORROW const char *sb) {
	rz_return_val_if_fail(sa && sb, false);
	char *sa_dup = rz_str_dup(sa);
	char *sb_dup = rz_str_dup(sb);
	RzJson *a = NULL;
	RzJson *b = NULL;
	bool ret = false;
	if (!sa_dup || !sb_dup) {
		goto beach;
	}
	a = json_parse_whole(sa_dup);
	if (!a) {
		goto beach;
	}
	b = json_parse_whole(sb_dup);
	if (!b) {
		goto beach;
	}
	ret = rz_json_eq(a, b);
beach:
	free(sa_dup);
	free(sb_dup);
	rz_json_free(a);
	rz_json_free(b);
	return ret;
}
