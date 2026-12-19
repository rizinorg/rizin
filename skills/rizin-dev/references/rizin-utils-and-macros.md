# Rizin Utilities, Macros & Idiomatic Helpers

Verified against `rizinorg/rizin` `dev` (`v0.10.0`). Always consult this before writing generic C loops, string scanners, byte parsers, overflow checks, or container boilerplate — maintainers routinely request replacing generic C with these helpers.

---

## 1. "Instead of Generic C -> Use Rizin Idiom" Quick Reference

| Don't Write (Generic C) | Use Instead (Rizin Idiom) | Header |
|---|---|---|
| `!strcmp(a, b)` / `strcmp(a, b) != 0` | `RZ_STR_EQ(a, b)` / `RZ_STR_NE(a, b)` (NULL-safe!) | `<rz_util/rz_str.h>` |
| `!s || !*s` / `strlen(s) == 0` | `RZ_STR_ISEMPTY(s)` / `RZ_STR_ISNOTEMPTY(s)` | `<rz_util/rz_str.h>` |
| `s ? strdup(s) : NULL` | `rz_str_dup(s)` or `RZ_STR_DUP(s)` | `<rz_util/rz_str.h>` |
| `strndup(s, n)` | `rz_str_ndup(s, n)` (Windows-portable, NULL-safe) | `<rz_util/rz_str.h>` |
| `strncmp(s, pfx, strlen(pfx)) == 0` | `rz_str_startswith(s, pfx)` / `rz_str_endswith(s, sfx)` (+ `_icase`) | `<rz_util/rz_str.h>` |
| `s ? s : ""` | `rz_str_get(s)` (`rz_str_get_null(s)` -> `"null"`) | `<rz_util/rz_str.h>` |
| `char k[64]; snprintf(k, sizeof(k), ...); use(k);` | `char k[64]; use(rz_strf(k, ...));` (fixed stack array only; heap/unbounded -> `rz_str_newf` / `RzStrBuf`) | `<rz_util/rz_str.h>` |
| `malloc`/`realloc` string builder loop | `RzStrBuf` (`rz_strbuf_init`/`append`/`appendf`/`drain`) | `<rz_util/rz_strbuf.h>` |
| `malloc(sizeof(T))` / `calloc(1, sizeof(T))` | `RZ_NEW(T)` / `RZ_NEW0(T)` (`RZ_NEWS`/`RZ_NEWS0` for arrays, `RZ_NEWCOPY`) | `<rz_types.h>` |
| `free(p); p = NULL;` | `RZ_FREE(p)` (`RZ_FREE_CUSTOM(p, fn)` for custom destructors) | `<rz_types.h>` |
| `memset(&s, 0, sizeof(s))` | `ZERO_FILL(s)` | `<rz_types.h>` |
| `sizeof(arr) / sizeof(arr[0])` | `RZ_ARRAY_SIZE(arr)` | `<rz_types.h>` |
| `dst = src; src = NULL;` | `RZ_PTR_MOVE(dst, src)` | `<rz_types.h>` |
| `if (!p) { return NULL; }` for `RZ_NONNULL` param | `rz_return_val_if_fail(p, NULL)` / `rz_return_if_fail(p)` | `<rz_util/rz_assert.h>` |
| `fprintf(stderr, ...)` / `eprintf(...)` in `librz/` | `RZ_LOG_ERROR(...)` / `RZ_LOG_WARN(...)` / `RZ_LOG_DEBUG(...)` | `<rz_util/rz_log.h>` |
| `(a < b) ? a : b` / clamp / range check | `RZ_MIN(a, b)`, `RZ_MAX(a, b)`, `RZ_ABS(x)`, `RZ_DIM(x, lo, hi)`, `RZ_BETWEEN(lo, x, hi)`, `RZ_BETWEEN_EXCL(lo, x, hi)`, `RZ_ROUND(x, align)` | `<rz_types_base.h>` |
| `if (a > UT64_MAX - b)` / manual mul overflow | `UT64_ADD_OVFCHK(a, b)`, `UT64_MUL_OVFCHK(a, b)`, `SZT_ADD_OVFCHK`, `ST64_*_OVFCHK` | `<rz_types_overflow.h>` |
| `(b[0] \| b[1]<<8 \| ...)` / unaligned `*(ut32*)p` | `rz_read_{le,be}{8,16,24,32,64,128}` / `rz_read_me*` / `rz_read_ble*(p, big_endian)` / `rz_read_at_*` / `rz_read_{le,be}*_offset` / `rz_write_*` | `<rz_endian.h>` |
| `rz_buf_read_at(b, off, tmp, 4); rz_read_le32(tmp);` / `offsetof` struct-overlay macros | `&&`-chained `rz_buf_read_{8,le,be,ble}{16,32,64}{,_at,_offset}` / `rz_buf_read_ble{16,32,64}_array_offset` / `rz_buf_write_*` (returns `bool`, `_offset` auto-advances `off`) | `<rz_util/rz_buf.h>` |
| Manual `rz_buf_read_at` + NUL-scan + `rz_str_ndup` for strings | `rz_buf_get_nstring(b, off, max, must_null)` | `<rz_util/rz_buf.h>` |
| Manual UTF-8/UTF-16/UTF-32/EBCDIC byte loops | `RzStrEnc`, `rz_unicode_*`, `rz_utf{8,16,32}_*`, `rz_str_utf{16,32}_to_utf8`, `rz_str_stringify_raw_buffer`, `rz_str_*_to_{ascii,unicode}`, `rz_scan_strings*` | `<rz_util/rz_unicode.h>`, `rz_utf{8,16,32}.h`, `rz_ebcdic.h`, `rz_str.h` |
| `for (it = l->head; it; it = it->next)` | `rz_list_foreach(l, it, v)` / `rz_list_foreach_safe(l, it, tmp, v)` / `rz_pvector_foreach(v, it)` / `rz_vector_foreach(v, elem)` | `<rz_list.h>`, `<rz_vector.h>` |
| Manual `char *p` scanning for text patterns/directives | PCRE2 `RzRegex` (`rz_regex_new`, `rz_regex_match_first`, `rz_regex_match_all`) | `<rz_util/rz_regex.h>` |
| `rz_str_newf("%s/%s", a, b)` for paths | `rz_file_path_join(a, b)` or compile-time `RZ_JOIN_2_PATHS("a", "b")`..`RZ_JOIN_5_PATHS` | `<rz_util/rz_file.h>`, `<rz_types.h>` |
| `fopen`/`fseek`/`fread` whole file | `rz_file_slurp(path, &sz)` / `rz_file_dump(path, buf, len, append)` / `rz_buf_new_slurp(path)` | `<rz_util/rz_file.h>`, `<rz_util/rz_buf.h>` |
| `%llu` / `%lx` / `%zu` in format strings | `%" PFMT64u "`, `%" PFMT64x "`, `%" PFMTSZu "` (MSVC/32-bit portable) | `<rz_types.h>` |
| `ok ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR` | `bool2status(ok)` (in `librz/core/cmd/*.c`) | `librz/core/core_private.h` |
| Manual JSON `rz_cons_printf("{\"a\":...}")` / parsing | `PJ` (`pj_new`, `pj_o`, `pj_ks`, `pj_kn`, `pj_a`, `pj_end`), `RzJson` (`rz_json_parse`), `RzStructuredData` (`rz_structured_data_to_{json,pj,yaml}`), `rz_print_json_indent` | `<rz_util/rz_pj.h>`, `rz_json.h`, `rz_structured_data.h`, `rz_print.h` |
| Ad-hoc `<tag>` `strstr()` XML parsing / binary AXML | Bundled streaming `yxml` (`yxml_init`/`yxml_parse`/`yxml_eof`, Meson `yxml_dep`); Android binary XML: `rz_axml_decode` | `<yxml.h>`, `<rz_util/rz_axml.h>` |
| Manual ASCII table column alignment | `RzTable` (`rz_table_new`, `rz_table_set_columnsf`, `rz_table_add_rowf`) | `<rz_util/rz_table.h>` |
| Manual `1000` / `1000000` time multipliers | `RZ_USEC_PER_SEC`, `RZ_USEC_PER_MSEC`, `RZ_NSEC_PER_SEC`, `RZ_NSEC_PER_MSEC`, `rz_time_now_mono()` | `<rz_util/rz_time.h>` |
| Manual interrupt check blocks | `rz_interrupt_is_breaked(intr)` | `<rz_util/rz_interrupt.h>` |
| Manual `isspace`/`isdigit`/`isxdigit` (locale-dependent!) | `IS_WHITECHAR(c)`, `IS_WHITESPACE(c)`, `IS_DIGIT(c)`, `IS_HEXCHAR(c)`, `IS_PRINTABLE(c)`, `IS_UPPER(c)`, `IS_LOWER(c)`, `IS_ALPHA(c)`, `IS_ALPHANUM(c)` | `<rz_util/rz_str_util.h>` |
| Manual binary search / dedup on arrays | `rz_pvector_lower_bound`, `rz_pvector_find_sorted`, `rz_pvector_insert_sorted`, `rz_pvector_uniq`, `rz_vector_lower_bound`, `rz_vector_find_sorted` | `<rz_vector.h>` |
| `ut64` visited-address list (`O(n)` scan) | `RzSetU` (`rz_set_u_new`/`add`/`contains`/`free`) or `RzSetS` for string sets | `<rz_util/rz_set.h>` |
| `ht_*` custom string-key boilerplate | `ht_sp_new(HT_STR_DUP, dup, free)`, `ht_ss_new(HT_STR_DUP, HT_STR_DUP)`, `ht_su_new(HT_STR_DUP)`, `ht_up_new(dup, free)`, `ht_uu_new()` | `<rz_util/ht_*.h>` |
| Deprecated `rz_config_{get,set}{,_b,_i}` / `rz_config_toggle` | `rz_config_{get,set}_{bool,integer,string,interval}` / `rz_config_toggle_bool` (note: new setters require the evar to already exist; register new evars via `rz_config_add_*_bind()`) | `<rz_config.h>` |
| Direct `core->bin` / `core->config` / `core->cons` derefs | `rz_core_get_bin(core)`, `rz_core_get_config(core)`, `rz_core_get_cons(core)` | `<rz_core.h>` |

---

## 2. Catalog by Header

### Core Types, Ownership & Memory (`<rz_types.h>`, `<rz_types_base.h>`, `<rz_util/rz_alloc.h>`)
- **Fixed-width types**: `ut8`, `ut16`, `ut32`, `ut64`, `ut128`, `ut256`, `st8`, `st16`, `st32`, `st64`, `utptr`.
- **Limits**: `UT64_MAX`, `UT32_MAX`, `UT16_MAX`, `UT8_MAX`, `ST64_MAX`, `ST64_MIN`, `ST32_MAX`, `ST32_MIN`, `SZT_MAX`, `UT32_LO(x)`, `UT32_HI(x)`.
- **Alloc / Free**: `RZ_NEW(T)`, `RZ_NEW0(T)`, `RZ_NEWS(T, n)`, `RZ_NEWS0(T, n)`, `RZ_NEWCOPY(T, ptr)`, `RZ_FREE(p)`, `RZ_FREE_CUSTOM(p, fn)`, `ZERO_FILL(obj)`, `rz_malloc_aligned(sz, align)`, `rz_free_aligned(p)`.
- **Ownership & nullability annotations** (parsed by `rz-bindgen`):
  - `RZ_OWN` (ownership transferred), `RZ_BORROW` (not owned), `RZ_OWN_IF_VALID`
  - `RZ_NONNULL` (**must** pair with `rz_return_*_if_fail` in implementation), `RZ_NULLABLE`
  - `RZ_IN`, `RZ_OUT`, `RZ_INOUT`, `RZ_DEPRECATE`, `RZ_UNUSED`, `RZ_API`, `RZ_IPI`
- **Math / Bounds / Alignment**: `RZ_MIN(a,b)`, `RZ_MAX(a,b)`, `RZ_ABS(x)`, `RZ_DIM(x, lo, hi)` (clamps `x` into `[lo, hi]`), `RZ_BETWEEN(lo, x, hi)` (`lo <= x <= hi`), `RZ_BETWEEN_EXCL(lo, x, hi)` (`lo <= x < hi`), `RZ_ROUND(x, y)` (round up to multiple of `y`), `BITS2BYTES(n)`, `RZ_PTR_ALIGN(p, a)`, `RZ_PTR_ALIGN_NEXT(p, a)`, `RZ_PACKED(...)`, `RZ_ALIGNED(n)`.
- **Bit macros**: `B_IS_SET(x, n)`, `B_SET(x, n)`, `B_UNSET(x, n)`, `B_TOGGLE(x, n)`, `B_EVEN(x)`, `B_ODD(x)`, `RZ_BIT_MASK32(hi, lo)`, `RZ_BIT_MASK64(hi, lo)`.
- **Refcounting & Intrinsics**: `RZ_REF_TYPE`, `RZ_REF_FUNCTIONS(Struct, prefix)`, `rz_ref(x)`, `rz_ref_init(x)`, `rz_unref(x, fn)`, `container_of(ptr, type, member)`, `rz_offsetof(type, member)`, `RZ_LIKELY(x)`, `RZ_UNLIKELY(x)`, `RZ_PRINTF_CHECK(fmt_idx, vararg_idx)`.
- **Portable format specifiers**: `PFMT64x`, `PFMT64X`, `PFMT64d`, `PFMT64u`, `PFMT64o`, `PFMT32x`/`d`/`u`, `PFMTSZx`/`d`/`u`/`o`, `PFMTDPTR`.
- **Permissions**: `RZ_PERM_R`, `RZ_PERM_W`, `RZ_PERM_X`, `RZ_PERM_RW`, `RZ_PERM_RX`, `RZ_PERM_RWX`.

### Overflow Checking (`<rz_types_overflow.h>`)
- **Signed & unsigned overflow checks** (uses `__builtin_*_overflow` on GCC/Clang, portable fallback elsewhere):
  - `{UT8,UT16,UT32,UT64,SZT,ST8,ST16,ST32,ST64}_{ADD,SUB,MUL}_OVFCHK(a, b)` -> returns `bool` (`true` if overflow/underflow).
  - `SSZT_ADD_OVFCHK(a, b)`, `SSZT_SUB_OVFCHK(a, b)`.
- **Note**: Under non-GCC/Clang compilers (TCC/MSVC), double-check unsigned `SUB_OVFCHK` edge cases; for simple range checks (`off >= size || len > size - off`), direct unsigned comparison is often cleaner and avoids macro pitfalls.

### Assertions & Logging (`<rz_util/rz_assert.h>`, `<rz_util/rz_log.h>`)
- **Precondition guards** (behavior controlled by `RZ_CHECKS_LEVEL`: 2 = log+return default, 3 = real `assert()` in CI):
  - `rz_return_if_fail(expr)` / `rz_return_val_if_fail(expr, val)`
  - `rz_return_if_reached()` / `rz_return_val_if_reached(val)`
  - `rz_goto_if_fail(expr, label)` / `rz_goto_if_reached(label)`
  - `rz_break_if_fail(expr)` / `rz_break_if_reached()`
  - `rz_warn_if_fail(expr)` / `rz_warn_if_reached()` (logs warning, does **not** return)
  - `RZ_STATIC_ASSERT(expr)` (inside function bodies)
- **Logging**: `RZ_LOG_DEBUG`, `RZ_LOG_VERBOSE`, `RZ_LOG_INFO`, `RZ_LOG_WARN`, `RZ_LOG_ERROR`, `RZ_LOG_FATAL` (traps with `rz_sys_breakpoint()`), `RZ_LOG(lvl, tag, fmt, ...)`. Always prefer `RZ_LOG_*` over `eprintf` in library code.

### Strings, `rz_strf` & String Builders (`<rz_util/rz_str.h>`, `<rz_util/rz_strbuf.h>`, `<rz_util/rz_str_util.h>`, `<rz_util/rz_str_constpool.h>`)
- **Macros**: `RZ_STR_EQ(a, b)`, `RZ_STR_NE(a, b)`, `RZ_STR_ISEMPTY(s)`, `RZ_STR_ISNOTEMPTY(s)`, `RZ_STR_DUP(s)`, `rz_str_array(arr, idx)`.
- **Local stack formatting (`rz_strf`)**: `rz_strf(buf, fmt, ...)` wraps `snprintf(buf, sizeof(buf), fmt, ...)` and evaluates directly to `buf` (logging a fatal assertion if `snprintf < 0`). Use for short temporary keys/labels without heap allocation:
  ```c
  char k[64], v[64];
  sdb_set(db, rz_strf(k, "addr.%" PFMT64x ".noreturn", addr), rz_strf(v, "%d", val));
  ```
  `buf` **must** be a fixed stack array (`char buf[N]`), never a `char *` pointer (otherwise `sizeof(buf)` truncates to `sizeof(char *)`). Use `rz_str_newf()` or `RzStrBuf` when the string outlives the scope or has unbounded length.
- **Compare / Search / Predicates**: `rz_str_cmp`, `rz_str_casecmp`, `rz_str_ncasecmp`, `rz_str_startswith`, `rz_str_startswith_icase`, `rz_str_endswith`, `rz_str_endswith_icase`, `rz_str_casestr`, `rz_str_nstr`, `rz_str_case_nstr`, `rz_str_glob(str, pat)`, `rz_str_isnumber(s)`, `rz_str_is_true`/`false`/`bool`, `rz_str_cmp_list(csv, item, sep)`, `rz_str_char_count`, `rz_str_word_count`.
- **Alloc / Format / Copy / Join / Split**: `rz_str_dup`, `rz_str_ndup`, `rz_str_newf`, `rz_str_newlen`, `rz_str_ncpy`, `rz_str_ncat`, `rz_str_append`, `rz_str_append_owned`, `rz_str_appendf`, `rz_str_prepend`, `rz_str_repeat`, `rz_str_pad`, `rz_str_between(s, pfx, sfx)`, `rz_str_split(s, ch)` (in-place NUL split), `rz_str_split_list(s, sep, n)`, `rz_str_split_duplist(s, sep, trim)`, `rz_str_split_dupset(s, sep, trim)`, `rz_str_list_join(list, sep)`, `rz_str_array_join(arr, n, sep)`.
- **Trim / Replace / Sanitize**: `rz_str_trim`, `rz_str_trim_head`, `rz_str_trim_head_ro`, `rz_str_trim_tail`, `rz_str_trim_char`, `rz_str_trim_dup`, `rz_str_replace`, `rz_str_replace_char`, `rz_str_replace_regex`, `rz_str_replace_icase`, `rz_str_case(s, up)`, `rz_str_sanitize`, `rz_str_sanitize_sdb_key`, `rz_str_escape_sh`, `rz_str_uri_encode`/`decode`.
- **String Builder (`RzStrBuf`)**: Stack-embedded (`rz_strbuf_init(&sb)` + `rz_strbuf_drain_nofree(&sb)` or `rz_strbuf_fini(&sb)`) or heap (`rz_strbuf_new` + `rz_strbuf_drain` / `rz_strbuf_free`). Methods: `rz_strbuf_set`/`setf`/`setbin`, `rz_strbuf_append`/`append_n`/`appendf`/`vappendf`/`append_signed_hex`/`prepend`, `rz_strbuf_slice`, `rz_strbuf_reserve`, `rz_strbuf_get`, `rz_strbuf_length`, `rz_strbuf_is_empty`, `rz_strbuf_equals`.
- **String Interning (`RzStrConstPool`)**: `rz_str_constpool_init`/`fini`/`get` (deduplicates repeated constant strings in parsers/analyzers).
- **Character classes (`rz_str_util.h`)**: ASCII-only, locale-independent `IS_NULLSTR`, `IS_WHITECHAR`, `IS_WHITESPACE`, `IS_SEPARATOR`, `IS_DIGIT`, `IS_OCTAL`, `IS_HEXCHAR`, `IS_PRINTABLE`, `IS_UPPER`, `IS_LOWER`, `IS_ALPHA`, `IS_ALPHANUM`.

### Unicode & Character Encodings (`<rz_util/rz_unicode.h>`, `<rz_util/rz_utf8.h>`, `<rz_util/rz_utf16.h>`, `<rz_util/rz_utf32.h>`, `<rz_util/rz_ebcdic.h>`, `<rz_util/rz_punycode.h>`, `<rz_util/rz_str.h>`, `<rz_util/rz_str_search.h>`)
- **Encoding enum & metadata (`rz_str.h`)**:
  - `RzStrEnc`: `RZ_STRING_ENC_8BIT`, `RZ_STRING_ENC_UTF8`, `RZ_STRING_ENC_MUTF8` (Android DEX Modified UTF-8), `RZ_STRING_ENC_UTF16LE`, `RZ_STRING_ENC_UTF16BE`, `RZ_STRING_ENC_UTF32LE`, `RZ_STRING_ENC_UTF32BE`, `RZ_STRING_ENC_IBM037`, `RZ_STRING_ENC_IBM290`, `RZ_STRING_ENC_EBCDIC_UK`, `RZ_STRING_ENC_EBCDIC_US`, `RZ_STRING_ENC_EBCDIC_ES`, `RZ_STRING_ENC_GUESS`, `RZ_STRING_ENC_SETTINGS`.
  - Helpers: `rz_str_enc_as_string(enc)`, `rz_str_enc_string_as_type(name)`, `rz_str_guess_encoding_from_buffer(buf, len)`, `rz_string_enc_is_utf(enc)`, `rz_string_enc_is_utf_native_endian(enc)`, `rz_string_enc_code_point_width(enc)`, `rz_string_enc_same_char_width_as_utf8(enc)`, `rz_string_code_points_align(enc, align)`.
  - Unified raw-buffer stringify: `rz_str_stringify_raw_buffer(&opt, &out_len)` with `RzStrStringifyOpt` (encoding, `wrap_at`, `escape_nl`, `json`, `stop_at_nil`, `stop_at_unprintable`, `urlencode`, `user_unprintable`).
- **Unicode code points (`rz_unicode.h`)**:
  - `RzCodePoint` (`ut32`; cast signed `char` via `(ut8)` first so high bytes do not sign-extend).
  - BOM detection: `rz_unicode_bom_encoding(ptr, len)`.
  - Classification & case mapping: `rz_unicode_code_point_is_{printable,defined,legal_decode,control,surrogate,private,format}`, `rz_unicode_code_point_find_{lower,upper}`, `rz_unicode_{code_point,byte}_escape`.
- **UTF-8 & MUTF-8 (`rz_utf8.h`, `rz_str.h`)**:
  - `rz_utf8_decode(buf, len, &cp, check_is_def)`, `rz_utf8_encode(dst, cp)`, `rz_utf8_encode_str(cps, dst, dst_len)`, `rz_mutf8_decode(ptr, len, &cp)`, `rz_utf8_size`, `rz_utf8_strlen`, `rz_utf8_strnlen`, `rz_utf8_byte_length`, `rz_utf_block_{name,idx,list}`.
  - Display width & inspection: `rz_str_is_utf8`, `rz_str_utf8_{cols,ansi_cols,num_ucp,charsize,charsize_prev,charsize_last,codepoint,get_width_utf16}`, `rz_str_char_fullwidth`.
  - Windows-only wide/ACP conversion (`#if __WINDOWS__` in `rz_utf8.h`): `rz_utf16_to_utf8{,_l}`, `rz_utf8_to_utf16{,_l}`, `rz_acp_to_utf8{,_l}`, `rz_utf8_to_acp{,_l}`.
- **UTF-16 & UTF-32 (`rz_utf16.h`, `rz_utf32.h`, `rz_str.h`)**:
  - Decode/encode: `rz_utf16{,le,be}_decode`, `rz_utf16_encode(buf, cp, big_endian)`, `rz_utf16_is_printable_code_point`, `rz_utf32{,le,be}_decode`, `rz_utf32_encode(buf, cp, big_endian)`, `rz_utf32_valid_code_point`.
  - String conversion: `rz_str_utf16_to_utf8(src, len, little_endian)`, `rz_str_utf32_to_utf8(src, len, little_endian)`, `rz_str_utf8_to_utf16(utf8, big_endian)`, `rz_str_utf8_to_utf32(utf8, big_endian)`.
- **Encoding-aware escaping (`rz_str.h`)**: `RzStrEscOptions` with `rz_str_escape_utf8`, `rz_str_escape_utf16{le,be}`, `rz_str_escape_utf32{le,be}`, `rz_str_escape_utf8_for_json`, `rz_str_escape_mutf8_for_json`, `rz_str_escape_code_point` (avoid deprecated `rz_str_escape`, `rz_str_escape_8bit`, `rz_str_escape_dot`, `rz_str_utf16_encode`).
- **EBCDIC & Punycode (`rz_ebcdic.h`, `rz_punycode.h`)**:
  - `rz_str_{ibm037,ibm290,ebcdic_uk,ebcdic_us,ebcdic_es}_{to,from}_{ascii,unicode}`, `rz_str_ebcdic_valid_code_point`.
  - `rz_punycode_encode(src, len, &dstlen)`, `rz_punycode_decode(src, len, &dstlen)`.
- **Encoding-aware string scanning (`rz_str_search.h`)**: `rz_scan_strings`, `rz_scan_strings_raw`, `rz_scan_strings_whole_buf`, `rz_scan_strings_single_raw`, `rz_scan_strings_single_at_start_raw` (`RzUtilStrScanOptions`). `RzDetectedString.string` is **always UTF-8** regardless of in-memory encoding; `byte_mem_map` maps UTF-8 offsets back to memory offsets when character widths differ.

### Endianness, Bits, LEB128, Intervals & Math (`<rz_endian.h>`, `<rz_util/rz_bits.h>`, `<rz_util/rz_uleb128.h>`, `<rz_util/rz_itv.h>`, `<rz_util/rz_num.h>`, `<rz_util/rz_bitvector.h>`, `<rz_util/rz_float.h>`)
- **Endian reads/writes (`rz_endian.h`)** — unaligned-safe (`memcpy` / byte shifts), never cast raw byte buffers to `ut16*`/`ut32*`/`ut64*`:
  - Fixed-endian integers: `rz_read_{le,be}{8,16,24,32,64,128}(src)`, middle-endian `rz_read_me{16,32,64}(src)`, matching `rz_write_{le,be,me}*`.
  - Floating-point: `rz_read_{le,be,me}_{float,double}(src)`, `rz_read_ble_{float,double}(src, big_endian)`, matching `rz_write_*`.
  - Runtime endianness: `rz_read_ble{8,16,24,32,64,128}(src, big_endian)`, variable-width `rz_read_ble(src, big_endian, size)` (1/2/4/8 bytes), matching `rz_write_ble*`.
  - Offset helpers: `rz_read_at_{le,be,me,ble}*(src, offset[, big_endian])`, `rz_write_at_{le,be,me,ble}*`, and auto-advancing `rz_read8_offset(src, &off)` / `rz_read_{le,be}{16,32,64,128}_offset(src, &off)` (mutates `size_t *off`).
  - Byte swaps & host order: `rz_swap_ut{16,32,64}`, `rz_swap_2b_ut{32,64}`, `rz_swap_4b_ut64`, `RZ_HOST_IS_BIG_ENDIAN` / `RZ_HOST_IS_LITTLE_ENDIAN` (and `rz_mem_swap_bytes_{2,4}{,_inplace}`, `rz_mem_swap_bytes_n_inplace` in `<rz_util/rz_mem.h>`).
  - Note: `rz_read_*` returns `UT*_MAX` on `NULL` and does **not** bounds-check raw pointers — prefer `rz_buf_read_*_offset()` on untrusted binary input. Never call `rz_swap_ut*()` to undo a wrong-endian read; use the matching `rz_buf_read_{le,be,ble}*` / `rz_read_*` helper directly.
- **Bit operations (`rz_bits.h`)**: `rz_bits_count_ones_ut{32,64}`, `rz_bits_leading_zeros(ut64)`, `rz_bits_trailing_zeros(ut64)`, `rz_bits_extract(ut64, ut32, ut32)`, `rz_bits_sign_ext*` (check exact width helpers in `rz_bits.h`).
- **LEB128 (`rz_uleb128.h`)**: `rz_uleb128(data, datalen, &val, &err)`, `rz_sleb128(&data, end)`, `read_u{32,64}_leb128`, `read_i{32,64}_leb128`, `rz_uleb128_encode`.
- **Intervals (`rz_itv.h`)**: `RzInterval { ut64 addr, size }` with `rz_itv_begin`, `rz_itv_end`, `rz_itv_size`, `rz_itv_eq`, `rz_itv_include`, `rz_itv_contain`, `rz_itv_overlap`, `rz_itv_intersect`.
- **Numbers (`rz_num.h`)**: `rz_num_get(num, str)`, `rz_num_math_ut64(num, expr)`, `rz_num_math_ut64_checked(num, expr, &out)`, `rz_num_math_value(num, expr)` (avoid deprecated `rz_num_math`), `rz_num_align_delta(v, align)`, `rz_num_bitmask(n)`, `rz_num_units(buf, len, num)`, `rz_num_is_valid_input`.
- **Arbitrary-width bitvectors & IEEE floats (`rz_bitvector.h`, `rz_float.h`)**: Used by RzIL (`RzBitVector`, `RzFloat`) — always use `rz_bv_*` and `rz_float_*` instead of ad-hoc shift/FP emulation in lifters.

### Buffers (`RzBuffer`), Memory, Hex, Base Encodings & Compression (`<rz_util/rz_buf.h>`, `<rz_util/rz_mem.h>`, `<rz_util/rz_hex.h>`, `<rz_util/rz_base{16,32,36,64,85,91}.h>`)
- **`RzBuffer` (`rz_buf.h`)**:
  - Constructors & lifetime: `rz_buf_new_empty(len)`, `rz_buf_new_with_bytes(bytes, len)` (copies), `rz_buf_new_from_bytes(bytes, len)` (takes ownership), `rz_buf_new_with_pointers(bytes, len, steal)`, `rz_buf_new_with_buf(b)`, `rz_buf_new_slice(b, off, sz)`, `rz_buf_new_slurp(file)`, `rz_buf_new_file`, `rz_buf_new_mmap`, `rz_buf_new_sparse(fill)`, `rz_buf_new_sparse_overlay(b, write_mode)`, `rz_buf_new_with_io` / `rz_buf_new_with_io_fd`, `rz_buf_new_with_string(s)`, `rz_buf_new_with_methods(methods, user, type)`. Reference-counted via `rz_buf_ref(b)` / `rz_buf_free(b)`.
  - Cursor & sizing: `rz_buf_size(b)`, `rz_buf_tell(b)`, `rz_buf_seek(b, addr, RZ_BUF_{SET,CUR,END})`, `rz_buf_resize(b, newsize)`, `rz_buf_set_overflow_byte(b, fill)`, `rz_buf_peek(b)` (requires >= 1 remaining byte).
  - Typed endian reads/writes (preferred over raw `rz_buf_read_at` + `rz_read_*` or `offsetof` struct-overlay macros):
    - Reads (return `bool`): `rz_buf_read8{,_at,_offset}`, `rz_buf_read_{le,be,ble}{16,32,64}{,_at,_offset}` (`rz_buf_read_ble128{,_at}` also exists), `rz_buf_read_ble{16,32,64}_array_offset(b, &off, dst, count, big_endian)`, `rz_buf_read_offset(b, &off, dst, sz)`. `_offset` advances `*off` only on success; structure decoders should return a single `&&`-chained `read_<struct>(RzBuffer *b, ut64 *offset, ...)` helper.
    - Wide/backward scans: read into a stack chunk (`ut8 chunk[4096]` + `rz_buf_read_offset()`) rather than per-dword `rz_buf_read_le32_offset()` loops when scanning potentially large ranges (e.g. up to `e_lfanew`).
    - Writes (return `bool`): `rz_buf_write8{,_at,_offset}`, `rz_buf_write_{le,be,ble}{16,32,64}{,_at,_offset}` (`rz_buf_write_ble128{,_at}` also exists), `rz_buf_write_offset(b, &off, src, sz)`.
  - Raw, formatted & mutation ops: `rz_buf_read{,_at}`, `rz_buf_write{,_at}`, `rz_buf_fread{,_at}`, `rz_buf_fwrite{,_at}`, `rz_buf_append_{bytes,nbytes,string,buf,buf_slice,ut16,ut32,ut64}`, `rz_buf_prepend_bytes`, `rz_buf_insert_bytes`, `rz_buf_set_bytes`, `rz_buf_dump(b, file)`.
  - Strings, LEB128, scanning & sparse/compression: `rz_buf_get_string(b, addr)`, `rz_buf_get_nstring(b, addr, max, must_null)`, `rz_buf_read_string`, `rz_buf_to_string`, `rz_buf_{u,s}leb128{,_at}`, `rz_buf_fwd_scan`, `rz_buf_get_whole_hot_paths(b, &sz)` (replaces deprecated `rz_buf_data`), `rz_buf_sparse_{get_chunks,set_write_mode,populated_in}`, `rz_{deflate,inflate}{,w}_buf`, `rz_lzma_{dec,enc,alone_dec}_buf`.
- **Memory (`rz_mem.h`)**: `rz_mem_dup(src, len)`, `rz_mem_mem(hay, hlen, needle, nlen)`, `rz_mem_mem_aligned`, `rz_mem_eq(a, b, len)`, `rz_mem_eq_masked`, `rz_mem_is_zero(b, len)`, `rz_mem_reverse(b, len)`, `rz_mem_swap_bytes_{2,4}{,_inplace}`, `rz_mem_swap_bytes_n_inplace`, `rz_mem_align_padding(addr, align)`, `rz_mem_copybits`, `rz_inflate` / `rz_inflate_ignore_header` / `rz_deflate` / `rz_lzma_dec_buf`.
- **Hex & Base encodings**: `rz_hex_str2bin(in, out)`, `rz_hex_bin2str(in, len, out)`, `rz_hex_bin2strdup(in, len)`, `rz_hex_digit_to_byte`, `rz_base64_encode_dyn`/`decode_dyn`, `rz_base32_encode_dyn`/`decode_dyn` (plus `rz_base{16,36,85,91}.h`).

### Containers & Algorithms (`<rz_vector.h>`, `<rz_list.h>`, `<rz_util/rz_set.h>`, `<rz_util/ht_*.h>`, `<rz_util/rz_graph.h>`, `<rz_util/rz_intervaltree.h>`, `<rz_util/rz_rbtree.h>`, `<rz_util/rz_stack.h>`, `<rz_util/rz_idpool.h>`, `<rz_util/rz_iterator.h>`)
> Remember `bindgen-linter`: **always** annotate container types with element comments `/*<Type *>*/` (even in `static` helpers in `.c` files).

- **`RzVector` (flat value array) & `RzPVector` (pointer array — preferred over `RzList` for new code)**:
  - Iteration: `rz_vector_foreach(vec, elem_ptr)`, `rz_vector_enumerate(vec, elem_ptr, i)`, `rz_pvector_foreach(pvec, void_ptr_ptr)` (deref `*it`), `rz_pvector_foreach_prev`, `rz_pvector_enumerate(pvec, it, i)`.
  - Ops: `rz_pvector_push`, `rz_pvector_pop`, `rz_pvector_at`, `rz_pvector_len`, `rz_pvector_empty`, `rz_pvector_sort(v, cmp, user)`, `rz_pvector_lower_bound`, `rz_pvector_find_sorted`, `rz_pvector_insert_sorted`, `rz_pvector_uniq`, `rz_pvector_remove_at`, `rz_pvector_remove_data`, `rz_pvector_shrink`.
  - Free-fn difference: `RzVectorFree(void *elem_in_array, void *user)` vs `RzPVectorFree(void *stored_ptr)` (standard `free` works directly for `RzPVector`).
- **`RzList` (doubly-linked list)**:
  - `rz_list_foreach(list, it, var)`, `rz_list_foreach_enum(list, it, var, i)`, `rz_list_foreach_safe(list, it, tmp, var)` (**mandatory** when deleting during iteration), `rz_list_foreach_prev{_safe}`.
  - `rz_list_newf(free_fn)`, `rz_list_append`, `rz_list_prepend`, `rz_list_pop`, `rz_list_pop_head`, `rz_list_delete`, `rz_list_delete_val`, `rz_list_sort`, `rz_list_uniq`, `rz_list_join`, `rz_list_clone`.
- **Hash Tables (`ht_pp.h`, `ht_pu.h`, `ht_sp.h`, `ht_ss.h`, `ht_su.h`, `ht_up.h`, `ht_uu.h`)**:
  - Naming: `Ht<Key><Val>` where `P`=`void*`, `U`=`ut64`, `S`=`char*`.
  - String ownership enum `HtStrOption`: `HT_STR_DUP` (copies & frees), `HT_STR_OWN` (takes ownership & frees), `HT_STR_CONST` (borrows static/external string, never frees).
  - Ops: `ht_<xy>_insert` (fails if key exists), `ht_<xy>_update` (inserts or overwrites), `ht_<xy>_find(ht, key, &found)` (always pass `&found` when value can be `0`/`NULL`!), `ht_<xy>_delete`, `ht_<xy>_size`, `ht_<xy>_foreach`, `ht_<xy>_as_iter{,_keys,_kv,_mut}`.
- **Sets (`rz_set.h`)**: `RzSetU` (`ut64` set: `rz_set_u_new`/`add`/`contains`/`delete`/`take`/`union`/`intersection`/`free`) and `RzSetS` (`char*` set: `rz_set_s_new(HT_STR_DUP)`/`add`/`contains`/`to_vector`/`free`).
- **Specialized containers**:
  - `RzGraph` (`rz_graph.h`): `rz_graph_add_node`/`edge`, `rz_graph_dfs`, `rz_graph_find_sccs`, `rz_graph_find_back_edges`.
  - `RzIntervalTree` (`rz_intervaltree.h`): O(log n) interval overlap/point queries (`rz_interval_tree_all_at`, `rz_interval_tree_all_in`).
  - `RBTree` / `RContRBTree` (`rz_rbtree.h`): Intrusive and container red-black trees.
  - `RzStack` (`rz_stack.h`), `RzIDPool` / `RzIDStorage` (`rz_idpool.h`), `RzIterator` (`rz_iterator.h`, `rz_iterator_foreach`).

### Regex (`<rz_util/rz_regex.h>`)
- Backed by **PCRE2** (`RzRegex` UTF-8, `RzRegex16`, `RzRegex32`, `RzRegexMulti`).
- Core API: `rz_regex_new(pat, cflags, jflags, cctx)`, `rz_regex_free`, `rz_regex_match_first`, `rz_regex_match_all`, `rz_regex_match_all_not_grouped`, `rz_regex_find`, `rz_regex_contains`, `rz_regex_get_group_idx_by_name`.
- Flags: `RZ_REGEX_DEFAULT`, `RZ_REGEX_CASELESS`, `RZ_REGEX_MULTILINE`, `RZ_REGEX_DOTALL`, `RZ_REGEX_LITERAL`, `RZ_REGEX_EXTENDED`.
- **Gotcha**:
  - `rz_regex_match_first()` explicitly rejects patterns containing `\K` (`librz/util/regex.c:739`); use capture groups or lookbehind instead.
  - Under `RZ_REGEX_EXTENDED` on UTF-8 `rz_regex_new()`, spaces are internally replaced with `\s` (unlike PCRE2 default on `rz_regex_new_16/32`).

### Files, Paths, Process & System (`<rz_util/rz_file.h>`, `<rz_util/rz_path.h>`, `<rz_util/rz_sys.h>`, `<rz_util/rz_subprocess.h>`)
- **Files (`rz_file.h`)**: `rz_file_slurp(path, &sz)`, `rz_file_slurp_range`, `rz_file_slurp_lines`, `rz_file_dump(path, data, len, append)`, `rz_file_exists`, `rz_file_is_regular`, `rz_file_is_directory`, `rz_file_size`, `rz_file_rm`, `rz_file_copy`, `rz_file_temp(pfx)`, `rz_file_mkstemp(pfx, &path)`, `rz_file_basename`, `rz_file_dirname`, `rz_file_abspath`, `rz_file_path_join(a, b)`, `rz_file_globsearch`.
- **System (`rz_sys.h`)**: `rz_sys_getenv` (returns `RZ_OWN char *` — must free!), `rz_sys_getenv_as_bool(key, def)`, `rz_sys_getenv_as_unsigned(key, def)`, `rz_sys_setenv`, `rz_sys_mkdir`/`mkdirp`, `rz_sys_dir(path)`, `rz_sys_fopen` (UTF-8 Windows-safe!), `rz_sys_open`, `rz_sys_sleep`/`usleep`, `rz_sys_getpid`, `rz_sys_breakpoint()`.
- **Subprocess (`rz_subprocess.h`)**: `rz_subprocess_start`, `rz_subprocess_wait`, `rz_subprocess_out`, `rz_subprocess_err`, `rz_subprocess_ret`, `rz_subprocess_free` (cross-platform POSIX + Windows; never raw `popen`/`system`).

### JSON, Structured Data, XML, Tables & Commands (`<rz_util/rz_pj.h>`, `<rz_util/rz_json.h>`, `<rz_util/rz_structured_data.h>`, `<rz_util/rz_print.h>`, `<yxml.h>`, `<rz_util/rz_axml.h>`, `<rz_util/rz_table.h>`, `<rz_cmd.h>`)
- **JSON writer (`PJ`, `rz_pj.h`)**:
  - Lifecycle: `pj_new()`, `pj_reset(pj)`, `pj_string(pj)` (borrowed), `pj_drain(pj)` (owned string + frees `PJ`), `pj_free(pj)`.
  - Containers & keys: `pj_o`/`pj_a`/`pj_end`, `pj_k`, `pj_ko`/`pj_ka`, `pj_ks`, `pj_kn` (`ut64`), `pj_kN` (`st64`), `pj_ki` (`int`), `pj_kd` (`double`), `pj_kf` (`float`), `pj_kb` (`bool`), `pj_kr` (byte array), `pj_knull`.
  - Bare values: `pj_s` (escaped quoted string), `pj_S` (escaped unquoted), `pj_j` (raw JSON), `pj_n`/`pj_N`/`pj_i`/`pj_d`/`pj_f`/`pj_b`/`pj_r`/`pj_null`/`pj_raw`. Enforces `RZ_PRINT_JSON_DEPTH_LIMIT` (`128`).
- **JSON parser (`RzJson`, `rz_json.h`)**:
  - `rz_json_parse(char *text)` parses in-place (**mutates `text`**, supports `//` and `/* */` comments; all string pointers reference `text`), freed via `rz_json_free(js)`.
  - Lookup & utilities: `rz_json_get(node, key)`, `rz_json_item(node, idx)`, `rz_json_get_path(node, "[0].methods[1].flags[0]")`, `rz_json_to_pj(node, pj, with_key)`, `rz_json_as_string(node, with_key)`, `rz_json_eq(a, b)`, `rz_json_string_eq(sa, sb)`.
  - Node inspection: check `node->type` (`RZ_JSON_{NULL,OBJECT,ARRAY,STRING,INTEGER,DOUBLE,BOOLEAN}`) and read `node->str_value`, `node->num.{u_value,s_value,dbl_value}`, `node->children.{count,first,last}`, `node->next`.
- **JSON pretty-printing (`rz_print.h`)**: `rz_print_json_indent(s, color, tab, palette)`.
- **Structured data (`RzStructuredData`, `rz_structured_data.h`)**:
  - Format-agnostic map/array builder (`rz_structured_data_new_{map,array}`, `rz_structured_data_{map,array}_add_{map,array,unsigned,signed,double,float,boolean,string,string_n,bytes,null}`, `rz_structured_data_free`).
  - Serializes cleanly to JSON (`rz_structured_data_to_json`, `rz_structured_data_to_pj`), YAML (`rz_structured_data_to_yaml`), or a custom `RzStructuredDataIterator` (`rz_structured_data_iterate`).
- **XML parsing (`yxml` subproject, `#include <yxml.h>`, Meson `yxml_dep`)**:
  - Rizin bundles the streaming, zero-allocation `yxml` parser (`subprojects/yxml/`; reference usage: `librz/bin/format/xnu/rz_cf_dict.c`, wired via `yxml_dep` in `meson.build`). Do not write ad-hoc `<tag>` `strstr()` XML parsers in new code.
  - Pattern: allocate a work buffer, call `yxml_init(&x, buf, bufsize)`, feed bytes via `yxml_parse(&x, ch)` handling `YXML_ELEMSTART`, `YXML_CONTENT`, `YXML_ELEMEND`, `YXML_ATTRSTART`, `YXML_ATTRVAL`, `YXML_ATTREND`, `YXML_PI*` (negative returns `YXML_ESYN`/`YXML_ESTACK`/`YXML_ECLOSE`/`YXML_EREF`/`YXML_EEOF` are errors; use `yxml_symlen(&x, x.elem)` for lengths), and validate termination with `yxml_eof(&x)`.
- **Android binary XML (`rz_axml.h`)**: `rz_axml_decode(buffer, size)` decodes compiled Android binary XML (e.g. `AndroidManifest.xml`) to an owned UTF-8 XML string (used by `pFA`).
- **Tables (`RzTable`, `rz_table.h`)**: `rz_table_new()`, `rz_table_set_columnsf(t, "nxs", "col1", "col2", "col3")`, `rz_table_add_rowf(t, "nxs", ...)`, `rz_table_tostring`, `rz_table_tojson`, `rz_table_query`, `rz_table_free`.
- **Command output state (`RzCmdStateOutput`, `rz_cmd.h`)**: `rz_cmd_state_output_init`/`fini`/`print`, `rz_cmd_state_output_array_start`/`end`, `rz_cmd_state_output_set_columnsf`. In `librz/core/cmd/*.c`, always return `bool2status(ok)` (`librz/core/core_private.h`).

### Time, Interrupts & Threading (`<rz_util/rz_time.h>`, `<rz_util/rz_interrupt.h>`, `<rz_th.h>`, `<rz_util/rz_th_ht.h>`)
- **Time (`rz_time.h`)**: `RZ_NSEC_PER_SEC`, `RZ_NSEC_PER_MSEC`, `RZ_USEC_PER_SEC`, `RZ_NSEC_PER_USEC`, `RZ_USEC_PER_MSEC`; `rz_time_now()` (wall us), `rz_time_now_mono()` (monotonic us), `rz_time_stamp_to_str`, `rz_time_date_{dos,hfs,w32,now}_to_string`, thread-safe `rz_gmtime_r`/`rz_localtime_r`/`rz_asctime_r`/`rz_ctime_r`.
- **Interrupts (`rz_interrupt.h`)**: `rz_interrupt_is_breaked(intr)`, `rz_interrupt_raise`, `rz_interrupt_break_push`/`pop`/`clear`/`end`/`timeout`.
- **Threading (`rz_th.h`, `rz_util/rz_th_ht.h`)**: `RzThread`, `RzThreadLock`, `RzThreadCond`, `RzThreadSemaphore`, `RzThreadPool`, `RzThreadQueue`, `RzThreadRingBuf`, `RzAtomicBool`, `rz_th_iterate_list`, `rz_th_iterate_pvector`, thread-safe `RzThreadHt*` wrappers.

---

## 3. High-Frequency Gotchas

1. **`RZ_STR_EQ(a, b)` is NULL-safe**: returns `true` when both are `NULL`, `false` when only one is `NULL` (via `rz_str_cmp(a, b, -1)`). Do not write `a && b && RZ_STR_EQ(a, b)` unless `NULL == NULL` must be `false`.
2. **`rz_strf(buf, ...)` requires a fixed array**: passing a `char *` pointer truncates to `sizeof(char *)` (8 bytes). Use `rz_str_newf` or `RzStrBuf` for dynamic sizes.
3. **`ht_*_find(ht, key, &found)`**: for `HtUU`/`HtSU`/`HtPU` (where `0` is a valid value) or `Ht*P` (if `NULL` can be stored), always check `bool found = false; val = ht_*_find(ht, k, &found);`.
4. **`rz_list_foreach_safe` when mutating**: calling `rz_list_delete(list, it)` inside plain `rz_list_foreach` is a UAF.
5. **`rz_sys_getenv()` allocates**: unlike libc `getenv()`, `rz_sys_getenv()` returns an `RZ_OWN char *` that the caller must `free()`.
6. **`rz_json_parse()` mutates its input**: pass a writable duplicate if the caller still needs the original string; parsed `str_value`/`key` pointers borrow directly from that buffer and become invalid once it is freed.
7. **`rz_buf_read_*_offset(b, &off, &out)`**: advances `*off` only on success; returns `bool` (`false` on short read/EOF). Prefer it over manual `off += 4` arithmetic and over raw `rz_read_*` (which does not bounds-check raw pointers and returns `UT*_MAX` on `NULL`).
8. **Inverted endianness boolean in UTF conversion helpers**: `rz_str_utf{16,32}_to_utf8(src, len, bool little_endian)` takes `little_endian`, whereas `rz_str_utf8_to_utf{16,32}(s, bool big_endian)` and `rz_utf{16,32}_{decode,encode}(..., bool big_endian)` take `big_endian`. Always double-check the parameter name in the header.
9. **`RzCodePoint` sign extension**: `RzCodePoint` is `ut32`; cast `char` through `(ut8)` before assigning to `RzCodePoint` so bytes `>= 0x80` do not sign-extend on signed-`char` platforms.
10. **`yxml_parse()` buffer lifetime & EOF check**: `x.data` is overwritten on the next `yxml_parse()` call (append chunks into an `RzStrBuf`), and always call `yxml_eof(&x)` after the loop to catch truncated documents or unclosed tags.
11. **`RZ_FREE` vs `free`**: `RZ_FREE(p)` expands to `{ free((void *)p); p = NULL; }` (no `do..while(0)` wrapper — always use braces in `if (...) { RZ_FREE(p); }`).
12. **`rz_return_*_if_fail` and Codecov (`-Dchecks_level=3`)**: use for `RZ_NONNULL` API contracts and true invariants only; never add redundant checks already guaranteed by the caller (see [internals-and-gotchas.md](internals-and-gotchas.md)).
