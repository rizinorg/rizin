// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_type.h>
#include <rz_util.h>
#include <rz_arch.h>
#include <rz_parse.h>
#include "analysis_private.h"
#include "rz_analysis.h"

#define isx86separator(x) ( \
	(x) == ' ' || (x) == '\t' || (x) == '\n' || (x) == '\r' || (x) == ' ' || \
	(x) == ',' || (x) == ';' || (x) == '[' || (x) == ']' || \
	(x) == '(' || (x) == ')' || (x) == '{' || (x) == '}' || (x) == '\x1b')

// GNU syntax prefix of a floating-point immediate, e.g. "0e-4096" for -4096.0.
#define M68K_FLOAT_PREFIX "0e"
// A packed immediate that is no valid BCD number is printed as ':' and its 96 bits in hex.
#define M68K_PACKED_RAW_DIGITS 24

static bool isvalidflag(RzFlagItem *flag) {
	if (flag) {
		if (strstr(flag->name, "main") || strstr(flag->name, "entry")) {
			return true;
		}
		if (strchr(flag->name, '.')) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Replaces a number in the disassembly.
 *
 * \param data The disassembly. It is reallocated, other pointers into it become invalid.
 * \param num_start Start of the number in \p data.
 * \param num_end End of the number in \p data.
 * \param value The text to insert instead of the number.
 * \return Pointer to the text after \p value in \p data. The search for the next number
 * has to continue there, because \p value can contain digits itself.
 */
static char *replace_number_token(RZ_NONNULL RZ_INOUT char **data, RZ_NONNULL char *num_start, RZ_NONNULL char *num_end, RZ_NONNULL const char *value) {
	const size_t prefix_len = num_start - *data;
	char *replaced = rz_str_newf("%.*s%s%s", (int)prefix_len, *data, value, num_end);
	if (!replaced) {
		return num_end;
	}
	free(*data);
	*data = replaced;
	return replaced + prefix_len + strlen(value);
}

static RZ_OWN char *enum_hint_name(RzParse *p, RzAnalysisHint *hint, ut64 off) {
	if (RZ_STR_ISEMPTY(hint->enum_name) || !p->analb.analysis || !p->analb.analysis->typedb) {
		return NULL;
	}

	const char *member = rz_type_db_enum_member_by_val(
		p->analb.analysis->typedb, hint->enum_name, off);
	if (!member) {
		// Not an exact member: the value may be the bitwise OR of several flag
		// members (e.g. the access(2) mode R_OK|W_OK == 6). Render it as the OR
		// of the matching members when it decomposes cleanly.
		return rz_type_db_enum_get_bitfield(
			p->analb.analysis->typedb, hint->enum_name, off);
	}
	return rz_str_newf("%s.%s", hint->enum_name, member);
}

static int parse_number(const char *str) {
	const char *p = str;
	// Parse as hexadecmial (0x notation)
	if (!strncmp(p, "0x", 2)) {
		for (p += 2; *p && IS_HEXCHAR(*p); p++) {
		}
		return p - str;
	}
	// Parse as hexadecimal (trailing 'h' notation)
	for (; *p; p++) {
		if (IS_HEXCHAR(*p)) {
			continue;
		}
		if (*p == 'h' || *p == 'H') {
			return p - str + 1;
		}
		break;
	}
	// Parse as decimal
	for (; *p && IS_DIGIT(*p); p++) {
	}
	return p - str;
}

/**
 * \brief Returns a pointer to the next number (hex and decimal) in the string.
 * This function ignores numbers from ansi excape codes.
 * It also ignroes numbers with a prefix of: '\w', '*', '.'.
 *
 * \param str The string to search the number in.
 *
 * \return Pointer into \p str where the number starts or NULL if not found or a failure occurred.
 */
static char *find_next_number(char *str) {
	rz_return_val_if_fail(str, NULL);
	bool ansi = false;
	if (rz_regex_contains("\x1b\\[[0-9;]*m", str, RZ_REGEX_ZERO_TERMINATED, RZ_REGEX_EXTENDED, 0)) {
		ansi = true;
	}
	// In both modes the number must not directly follow a visible '\w', '.' or
	// '*' character, so that number fragments inside identifiers are never
	// picked up. This matters for flag names inserted earlier (case labels
	// like case.<switch-address>.<case-number>, see issue #4238) and for the
	// default stack variable/argument names (var_78h, arg_10h), whose
	// hex-offset tail is NOT a numeric literal. Without this rule in the
	// ansi mode, the colored opstr tokenizes e.g. "var_78h" into separately
	// colored "var", "_" and "78h" segments, the "78h" tail is picked up as
	// a number token and evaluated, which both breaks the identifier and
	// makes RzNum warn about the deprecated trailing-'h' base suffix on
	// every colored disassembly line.
	const char *search = (ansi ? "((?:[^\\w.*\x1b]|^)(?:\x1b\\[[0-9;]*m)+(?<number>(0x[a-fA-F0-9]+)|\\d+))" :
				   // The exclusion pattern [^\w.*] excludes all numbers with a '\w', '.' and '*' prefix.
				   // This is only done because the previous parsing did it like this.
				   // And not doing it, breaks substitutions from before.
				   // Because previously inserted flag names in the opstr, can contain numbers
				   // (e.g. case labels like: case.<switch-address>.<case-number>).
			// See: https://github.com/rizinorg/rizin/issues/4238 for more details of this problem.
			"(([^\\w.*]|^)(?<number>(0x[a-fA-F0-9]+)|\\d+))");
	RzRegex *re = rz_regex_new(search, RZ_REGEX_EXTENDED, RZ_REGEX_DEFAULT, NULL);
	RzPVector *match = rz_regex_match_first(re, str, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	if (rz_pvector_empty(match)) {
		rz_pvector_free(match);
		rz_regex_free(re);
		return NULL;
	}
	RzRegexMatch *m = rz_pvector_at(match, rz_regex_get_group_idx_by_name(re, "number"));
	char *number_ptr = str + m->start;
	rz_pvector_free(match);
	rz_regex_free(re);
	return number_ptr;
}

static char *skip_digits(RZ_NONNULL char *str) {
	while (IS_DIGIT(*str)) {
		str++;
	}
	return str;
}

static char *skip_ansi_codes(RZ_NONNULL char *str) {
	while (*str == '\x1b') {
		str += strcspn(str, "m");
		if (*str) {
			str++;
		}
	}
	return str;
}

/**
 * \brief Checks if \p str starts with an M68k floating-point literal that RzNum would misread.
 *
 * All M68k addresses have the prefix "0x", so the number of digits is enough
 * to recognize the raw form of a packed immediate.
 */
static bool is_m68k_float(RZ_NONNULL const char *str) {
	return rz_str_startswith_icase(str, M68K_FLOAT_PREFIX) ||
		strspn(str, "0123456789abcdefABCDEF") == M68K_PACKED_RAW_DIGITS;
}

/**
 * \brief Skips a floating-point literal, so that no part of it is read as an address.
 *
 * Colorizing splits a literal like "4096.000000" into "4096", "." and "000000",
 * therefore the escape codes inside of it are skipped too.
 *
 * M68k additionally has literals like "0e-4096", "0e1.5e+10" or "0enan".
 * RzNum would read the first one in scientific notation as 0 * 10^-4096.
 * Raw packed immediates like ":1000000e0000000000000000" are skipped as well.
 *
 * \param str The string starting with a number. It can contain ANSI escape codes.
 * \param m68k Set if the string is M68k assembly.
 * \return Pointer to the end of the literal, or \p str if it does not start with one.
 */
static char *skip_float(RZ_NONNULL char *str, bool m68k) {
	if (m68k && is_m68k_float(str)) {
		char *end = str;
		while (*end && !isx86separator(*end)) {
			end = skip_ansi_codes(end + 1);
		}
		return end;
	}
	char *point = skip_ansi_codes(skip_digits(str));
	if (*point != '.') {
		return str;
	}
	char *fraction = skip_ansi_codes(point + 1);
	return IS_DIGIT(*fraction) ? skip_digits(fraction) : str;
}

/**
 * \brief Replaces the register names in the disassembly with the names of their roles.
 *
 * \param reg The registers of the architecture.
 * \param str The disassembly.
 * \param x86 Set if the 32-bit names of the registers should be replaced, too.
 * \return The disassembly with the replaced names or NULL if there is not enough memory.
 */
static RZ_OWN char *replace_registers(RZ_NULLABLE RzReg *reg, RZ_NONNULL RZ_OWN char *str, bool x86) {
	for (int i = 0; str && i < RZ_REG_NAME_LAST; i++) {
		const char *name = rz_reg_get_name(reg, i);
		if (!name || i == RZ_REG_NAME_PC) {
			continue;
		}
		const char *role = rz_reg_get_role(i);
		if (!role) {
			break;
		}
		str = rz_str_replace(str, name, role, true);
		if (str && x86 && *name == 'r') {
			char *name32 = rz_str_newf("e%s", name + 1);
			if (name32) {
				str = rz_str_replace(str, name32, role, true);
			}
			free(name32);
		}
	}
	return str;
}

/**
 * \brief Checks if the number in [\p start, \p end) has a suffix that RzNum reads as a unit.
 *
 * In Lua assembly "2k" is the constant with the index 2 and not 2048.
 */
static bool has_unit_suffix(RZ_NONNULL const char *start, RZ_NONNULL const char *end) {
	return end > start && strchr("kKmMgG", end[-1]);
}

/**
 * \brief Reads the number at \p start.
 *
 * \param start The number, see find_next_number().
 * \param x86 Set if x86 separators end the number.
 * \param m68k Set if the string is M68k assembly.
 * \param end Set to the end of the number.
 * \param value Set to the value of the number.
 * \return False if the number can not be an address. \p value is not set then.
 */
static bool read_number(RZ_NONNULL char *start, bool x86, bool m68k, RZ_NONNULL RZ_OUT char **end, RZ_NONNULL RZ_OUT ut64 *value) {
	*end = skip_float(start, m68k);
	if (*end != start) {
		return false;
	}
	char *ptr = start;
	if (x86) {
		while (*ptr && !isx86separator(*ptr)) {
			ptr++;
		}
	} else {
		while (*ptr && *ptr != '\x1b' && !IS_SEPARATOR(*ptr)) {
			ptr++;
		}
	}
	*end = ptr;
	if (has_unit_suffix(start, ptr)) {
		return false;
	}
	// Evaluate only the number token, not the trailing operand
	// syntax (']', separators, comments) that follows it. ptr is
	// the token boundary computed just above; terminate the string
	// there so the evaluator receives a clean expression, then put
	// the byte back so the surrounding code can keep using it.
	char saved_sep = *ptr;
	*ptr = '\0';
	*value = rz_num_math(NULL, start);
	*ptr = saved_sep;
	return true;
}

/// Checks if \p number is one of the numbers in \p str.
static bool contains_number(RZ_NONNULL char *str, ut64 number, bool x86, bool m68k) {
	while ((str = find_next_number(str))) {
		char *end;
		ut64 value;
		if (read_number(str, x86, m68k, &end, &value) && value == number) {
			return true;
		}
		str = end;
	}
	return false;
}

/**
 * \brief Checks if \p hint changes how the number at the index \p idx is shown.
 *
 * In functions with 16 or 32 bits every instruction has a hint, but most of them only set the bits.
 */
static bool has_number_hint(RZ_NULLABLE const RzAnalysisHint *hint, int idx) {
	return hint && hint->nword == idx && (hint->offset || hint->enum_name || hint->immbase);
}

/**
 * \brief Checks if the given asm string is an x86 "lea" instruction.
 *
 * \param asm_str The asm string.
 * \return true The asm string represents a "lea" instruction.
 * \return false Otherwise.
 */
static bool is_lea(const char *asm_str) {
	rz_return_val_if_fail(asm_str, false);
	bool colored = asm_str[0] == '\x1b';
	if (!colored) {
		return strlen(asm_str) > 4 && rz_str_startswith_icase(asm_str, "lea") && asm_str[3] == ' ';
	}
	RzRegex *re = rz_regex_new("(^\x1b\\[\\d{1,3}mlea\x1b\\[0m.+)", RZ_REGEX_EXTENDED | RZ_REGEX_CASELESS, 0, NULL);
	if (!re) {
		return false;
	}
	bool res = rz_regex_match(re, asm_str, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT) != RZ_REGEX_ERROR_NOMATCH;
	rz_regex_free(re);
	return res;
}

static void filter(RzParse *p, ut64 addr, RzFlag *f, RzAnalysisHint *hint, const char *input, char *str, int len, bool big_endian) {
	char *ptr2, *ptr_backup;
	RzAnalysisFunction *fcn;
	RzFlagItem *flag;
	ut64 off;
	bool x86 = false;
	bool m68k = false;
	bool arm = false;
	bool c16x = false;
	if (p && p->analb.analysis) {
		if (strstr(p->analb.analysis->cur->arch, "c166")) {
			c16x = true;
		}
	}
	if (p && p->cur && p->cur->name) {
		if (strstr(p->cur->name, "x86")) {
			x86 = true;
		}
		if (strstr(p->cur->name, "m68k")) {
			m68k = true;
			x86 = true;
		}
		if (strstr(p->cur->name, "arm")) {
			arm = true;
		}
	}
	if (!input || !p) {
		return;
	}
	char *data = rz_str_dup(input);
	if (data && p->subreg) {
		data = replace_registers(p->analb.analysis->reg, data, x86);
	}
	if (!data) {
		return;
	}
	char *ptr = data;
	// The address that a relative operand refers to. Only one of the numbers can stand for it,
	// the others are only replaced if they are addresses themselves.
	ut64 subrel_addr = p->subrel_addr;
	char *nptr;
	int count = 0;
	for (count = 0; (nptr = find_next_number(ptr)); count++) {
		ptr = nptr;

		if (!read_number(ptr, x86, m68k, &ptr2, &off)) {
			ptr = ptr2;
			continue;
		}
		const bool hinted = !c16x && has_number_hint(hint, count);
		if (off >= p->minval) {
			fcn = p->analb.get_fcn_in(p->analb.analysis, off, 0);
			if (fcn && fcn->addr == off) {
				const char *name = fcn->name;
				// TODO: implement realname with flags, because functions dont hold this yet
				if (f && f->realnames) {
					flag = p->flag_get(f, off);
					if (flag && flag->realname) {
						name = flag->realname;
					}
				}
				ptr = replace_number_token(&data, ptr, ptr2, name);
				subrel_addr = 0;
				continue;
			}
			if (f) {
				RzFlagItem *flag2;
				bool lea = x86 && is_lea(data);
				bool remove_brackets = false;
				flag = p->flag_get(f, off);
				if ((!flag || arm) && subrel_addr && !contains_number(ptr2, subrel_addr, x86, m68k)) {
					remove_brackets = lea || arm;
					flag2 = p->flag_get(f, subrel_addr);
					if (!flag || arm) {
						flag = flag2;
					}
				}
				if (flag && !strncmp(flag->name, "section.", 8)) {
					flag = rz_flag_get_i(f, off);
				}
				const char *label = fcn ? p->label_get(fcn, off) : NULL;
				if (label || isvalidflag(flag)) {
					if (p->notin_flagspace) {
						if (flag && p->flagspace == flag->space) {
							ptr = ptr2;
							continue;
						}
					} else if (flag && p->flagspace && (p->flagspace != flag->space)) {
						ptr = ptr2;
						continue;
					}
					ptr_backup = ptr;
					if (remove_brackets && ptr != ptr2 && *ptr) {
						if (*ptr2 == ']') {
							ptr2++;
							for (ptr--; ptr > data && *ptr != '['; ptr--) {
								;
							}
							if (ptr == data) {
								ptr = ptr_backup;
							}
						}
					}
					char *flagname = NULL;
					if (label) {
						flagname = rz_str_newf(".%s", label);
					} else {
						flagname = rz_str_dup(f->realnames ? flag->realname : flag->name);
					}
					int maxflagname = p->maxflagnamelen;
					if (maxflagname > 0 && flagname && strlen(flagname) > maxflagname) {
						char *doublelower = (char *)rz_str_rstr(flagname, "__");
						char *doublecolon = (char *)rz_str_rstr(flagname, "::");
						char *token = NULL;
						if (doublelower && doublecolon) {
							token = RZ_MAX(doublelower, doublecolon);
						} else {
							token = doublelower ? doublelower : doublecolon;
						}
						if (token) {
							const char *mod = doublecolon ? "(cxx)" : "(...)";
							char *newstr = rz_str_newf("%s%s", mod, token);
							free(flagname);
							flagname = newstr;
						} else {
							const char *lower = rz_str_rstr(flagname, "_");
							char *newstr;
							if (lower) {
								newstr = rz_str_newf("..%s", lower + 1);
							} else {
								newstr = rz_str_newf("..%s", flagname + (strlen(flagname) - maxflagname));
							}
							free(flagname);
							flagname = newstr;
						}
					}
					const size_t flag_len = flagname ? strlen(flagname) : 0;
					ptr = replace_number_token(&data, ptr, ptr2, rz_str_get(flagname));
					subrel_addr = 0;
					free(flagname);
					bool banned = false;
					{
						const char *p = strchr(data, '[');
						const char *a = strchr(data, '+');
						const char *m = strchr(data, '*');
						if (p && (a || m)) {
							banned = true;
						}
					}
					if (p->subrel_addr && !banned && lea && flag_len > 0) { // TODO: use remove_brackets
						char *ptr_end = ptr - 1;
						char *ptr_right = ptr_end + 1, *ptr_left, *ptr_esc;
						bool ansi_found = false;
						while (*ptr_right) {
							if (*ptr_right == 0x1b) {
								while (*ptr_right && *ptr_right != 'm') {
									ptr_right++;
								}
								if (*ptr_right) {
									ptr_right++;
								}
								ansi_found = true;
								continue;
							}
							if (*ptr_right == ']') {
								ptr_left = ptr_esc = ptr_end - flag_len;
								while (ptr_left >= data) {
									if (*ptr_left == '[' &&
										(ptr_left == data || *(ptr_left - 1) != 0x1b)) {
										break;
									}
									ptr_left--;
								}
								if (ptr_left < data) {
									break;
								}
								for (; ptr_esc >= data && *ptr_esc != 0x1b; ptr_esc--) {
									;
								}
								if (ptr_esc < data) {
									ptr_esc = ptr_end - flag_len + 1;
								}
								int copied_len = ptr_end - ptr_esc + 1;
								if (copied_len < 1) {
									break;
								}
								memmove(ptr_left, ptr_esc, copied_len);
								ptr = ptr_left + copied_len;
								char *dptr_left = strcpy(ptr_left + copied_len,
									(ansi_found && ptr_right - ptr_end + 1 >= 4) ? Color_RESET : "");
								int dlen = strlen(dptr_left);
								dptr_left += dlen;
								char *dptr_end = ptr_right + 1;
								while (*dptr_end) {
									dptr_end++;
								}
								int llen = dptr_end - (ptr_right + 1);
								memmove(dptr_left, ptr_right + 1, llen);
								dptr_left[llen] = 0;
							}
							break;
						}
					}
					continue;
				}
				if (p->subtail && !hinted) { //  && off > UT32_MAX && addr > UT32_MAX)
					if (off != UT64_MAX) {
						// Keep a suffix like in "0x1230.l"
						char *num_end = ptr + parse_number(ptr);
						if (off == addr) {
							ptr = replace_number_token(&data, ptr, num_end, "$$");
							continue;
						}
						ut64 tail = rz_num_tail_base(NULL, addr, off);
						if (tail != UT64_MAX) {
							char str[128];
							snprintf(str, sizeof(str), "..%" PFMT64x, tail);
							ptr = replace_number_token(&data, ptr, num_end, str);
							continue;
						}
					}
				}
			}
		}
		if (hinted) {
			char *num_start = ptr;
			char *num_end = ptr2;
			int pnumleft, immbase = hint->immbase;
			char num[256] = { 0 }, *pnum, *tmp;
			int tmp_count;
			if (hint->offset) {
				ptr = replace_number_token(&data, num_start, num_end, hint->offset);
				continue;
			}
			char *member = enum_hint_name(p, hint, off);
			if (member) {
				ptr = replace_number_token(&data, num_start, num_end, member);
				free(member);
				continue;
			}
			strncpy(num, num_start, sizeof(num) - 2);
			pnum = num + parse_number(num);
			*pnum = 0;
			switch (immbase) {
			case 0:
				// The enum has no such member
				ptr = ptr2;
				continue;
			case 1: // hack for ascii
				tmp_count = 0;
				for (tmp = data; tmp < num_start; tmp++) {
					if (*tmp == 0x1b) {
						while (tmp < num_start - 1 && *tmp != 'm') {
							tmp++;
						}
						continue;
					} else if (*tmp == '[') {
						tmp_count++;
					} else if (*tmp == ']') {
						tmp_count--;
					}
				}
				if (tmp_count > 0) {
					ptr = ptr2;
					continue;
				}
				memset(num, 0, sizeof(num));
				pnum = num;
				*pnum++ = '\'';
				pnumleft = sizeof(num) - 2;
				// Convert *off* to ascii string, byte by byte.
				// Since *num* is 256 bytes long, we can omit
				// overflow checks.
				while (off) {
					ut8 ch;
					if (big_endian) {
						ch = off & 0xff;
						off >>= 8;
					} else {
						ch = off >> (8 * (sizeof(off) - 1));
						off <<= 8;
					}

					// Skip first '\x00' bytes
					if (num[1] == '\0' && ch == '\0') {
						continue;
					}
					if (IS_PRINTABLE(ch)) {
						*pnum++ = ch;
						pnumleft--;
					} else {
						int sz = snprintf(pnum, pnumleft, "\\x%2.2x", ch);
						if (sz < 0) {
							break;
						}
						pnum += sz;
						pnumleft -= sz;
					}
				}
				*pnum++ = '\'';
				*pnum = '\0';
				break;
			case 2:
				rz_num_to_bits(num, off);
				strcat(num, "b");
				break;
			case 3: {
				ut64 swap = 0;
				if (big_endian) {
					swap = off & 0xffff;
				} else {
					if (off >> 32) {
						swap = rz_swap_ut64(off);
					} else if (off >> 16) {
						swap = rz_swap_ut32(off);
					} else {
						swap = rz_swap_ut16(off);
					}
				}
				snprintf(num, sizeof(num), "htons (%d)", (int)(swap & 0xFFFF));
			} break;
			case 8:
				snprintf(num, sizeof(num), "0%o", (int)off);
				break;
			case 10: {
				const RzList *regs = rz_reg_get_list(p->analb.analysis->reg, RZ_REG_TYPE_GPR);
				RzRegItem *reg;
				RzListIter *iter;
				bool imm32 = false;
				rz_list_foreach (regs, iter, reg) {
					// Do not search in inserted names, "esp" is part of "sym.response"
					if (reg->size == 32 && rz_str_casestr(input, reg->name)) {
						imm32 = true;
						break;
					}
				}
				if (imm32) {
					snprintf(num, sizeof(num), "%" PFMT32d, (st32)off);
					break;
				}
				snprintf(num, sizeof(num), "%" PFMT64d, (st64)off);
			} break;
			case 11:
				snprintf(num, sizeof(num), "%" PFMT64u, off);
				break;
			case 32: {
				ut32 ip32 = off;
				ut8 ip[sizeof(ut32)];
				rz_write_le32(ip, ip32);
				snprintf(num, sizeof(num), "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
			} break;
			case 80:
				if (p && p->analb.analysis && p->analb.analysis->syscall) {
					RzSyscallItem *si;
					si = rz_syscall_get(p->analb.analysis->syscall, off, -1);
					if (si) {
						snprintf(num, sizeof(num), "%s()", si->name);
						rz_syscall_item_free(si);
					} else {
						snprintf(num, sizeof(num), "unknown()");
					}
				}
				break;
			case 16:
				/* do nothing */
			default:
				snprintf(num, sizeof(num), "0x%" PFMT64x, (ut64)off);
				break;
			}
			ptr = replace_number_token(&data, num_start, num_end, num);
			continue;
		}
		ptr = ptr2;
	}
	// `data` is a colorized operand that may be longer than the
	// destination buffer. rz_str_ncpy() truncates and always
	// NUL-terminates (plain strncpy did neither, letting the operand run
	// into the adjacent strsub[] buffer). A byte-bounded cut can still
	// split a trailing ANSI escape, so when truncation happens re-trim to
	// the visible length: rz_str_ansi_trim() consumes escapes atomically
	// and stops at the last visible glyph, dropping the partial escape so
	// we never emit a garbled "\x1b[..." sequence. See issue #3831.
	if (rz_str_ncpy(str, data, len) >= (size_t)len) {
		rz_str_ansi_trim(str, -1, rz_str_ansi_len(str));
	}
	free(data);
}

/**
 * \brief Replaces the numbers in the disassembly of an instruction with names and applies the hint.
 *
 * Every number that is the address of a function, a label or a flag is replaced with its name.
 * If none of the numbers is the address \c p->subrel_addr of a relative operand, the flag there
 * replaces the first number without a name.
 *
 * \param p The parser with the settings.
 * \param addr The address of the instruction.
 * \param f The flags. If it is NULL, only addresses of functions are replaced.
 * \param hint Changes how the number with the index \c hint->nword is shown if it has no name.
 * \param data The disassembly. It can contain ANSI escape codes.
 * \param str The buffer for the result, which is truncated if it does not fit.
 * \param len The size of \p str in bytes.
 * \param big_endian Set if the instruction is big endian.
 * \return The result of the filter of the parse plugin, or false if it has none.
 */
// XXX this function have too many parameters, we need to simplify this
// XXX too many arguments here
// TODO we shouhld use RzCoreBind and use the hintGet/flagGet methods, but we can also have rflagbind+ranalbind, but kiss pls
// TODO: NEW SIGNATURE: RZ_API char *rz_parse_filter(RzParse *p, ut64 addr, const char *str)
// DEPRECATE
RZ_API bool rz_parse_filter(RzParse *p, ut64 addr, RzFlag *f, RzAnalysisHint *hint, char *data, char *str, int len, bool big_endian) {
	filter(p, addr, f, hint, data, str, len, big_endian);
	if (p->cur && p->cur->filter) {
		return p->cur->filter(p, addr, f, data, str, len, big_endian);
	}
	return false;
}

// easier to use, should replace rz_parse_filter(), but its not using rflag, analhint, endian, etc
RZ_API char *rz_parse_filter_dup(RzParse *p, ut64 addr, const char *opstr) {
	const size_t out_len = 256;
	char *in = rz_str_dup(opstr);
	char *out = calloc(out_len, 1);
	if (!rz_parse_filter(p, addr, NULL, NULL, in, out, out_len, false)) {
		free(out);
		return NULL;
	}
	return out;
}
