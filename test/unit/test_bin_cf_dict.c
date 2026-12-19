// SPDX-FileCopyrightText: 2026 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "../../librz/bin/format/xnu/rz_cf_dict.h"
#include "minunit.h"

static RzCFValueDict *parse_data(const char *b64) {
	char *xml = rz_str_newf("<dict><key>k</key><data>%s</data></dict>", b64);
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)xml, strlen(xml));
	RzCFValueDict *dict = rz_cf_value_dict_parse(buf, 0, strlen(xml), RZ_CF_OPTION_NONE);
	rz_buf_free(buf);
	free(xml);
	return dict;
}

static RzBuffer *get_data(RzCFValueDict *dict) {
	if (!dict || rz_list_length(dict->pairs) != 1) {
		return NULL;
	}
	RzCFKeyValue *kv = rz_list_get_n(dict->pairs, 0);
	if (!kv->value || kv->value->type != RZ_CF_DATA) {
		return NULL;
	}
	return ((RzCFValueData *)kv->value)->value;
}

static bool check_data(const char *b64, const ut8 *expect, ut64 expect_len) {
	RzCFValueDict *dict = parse_data(b64);
	mu_assert_notnull(dict, "dict parsed");
	RzBuffer *data = get_data(dict);
	mu_assert_notnull(data, "data value");
	mu_assert_eq(rz_buf_size(data), expect_len, "decoded size");
	ut8 got[64] = { 0 };
	mu_assert_eq(rz_buf_read_at(data, 0, got, expect_len), expect_len, "read decoded");
	mu_assert_memeq(got, expect, expect_len, "decoded bytes");
	rz_cf_value_dict_free(dict);
	return true;
}

bool test_cf_dict_data_partial_group(void) {
	// 40 bytes of 0xff are 52 base64 chars + "/w" (4k+2) or "//8" (4k+3).
	// The decode buffer used to be (len / 4) * 3 + 1 bytes, too small for
	// the last partial group.
	ut8 ff[42];
	memset(ff, 0xff, sizeof(ff));
	char b64[64] = { 0 };
	memset(b64, '/', 52);
	strcpy(b64 + 52, "/w");
	if (!check_data(b64, ff, 40)) {
		return false;
	}
	strcpy(b64 + 52, "//8");
	if (!check_data(b64, ff, 41)) {
		return false;
	}
	strcpy(b64 + 52, "////");
	if (!check_data(b64, ff, 42)) {
		return false;
	}
	mu_end;
}

bool test_cf_dict_data_invalid(void) {
	// One trailing base64 char cannot be decoded: the plist is rejected.
	RzCFValueDict *dict = parse_data("QUJD/");
	mu_assert_null(dict, "invalid data rejected");

	// Same invalid data inside an array must reject cleanly without leaking parse state.
	const char *xml = "<dict><key>a</key><array><data>QUJD/</data></array></dict>";
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)xml, strlen(xml));
	dict = rz_cf_value_dict_parse(buf, 0, strlen(xml), RZ_CF_OPTION_NONE);
	mu_assert_null(dict, "invalid array data rejected");
	rz_buf_free(buf);

	// Array with IDREF must check array->values, not NULL dict->pairs.
	const char *xml_idref = "<dict><key>a</key><array ID=\"0\"><integer>1</integer></array><key>b</key><array IDREF=\"0\"/></dict>";
	buf = rz_buf_new_with_bytes((const ut8 *)xml_idref, strlen(xml_idref));
	dict = rz_cf_value_dict_parse(buf, 0, strlen(xml_idref), RZ_CF_OPTION_SUPPORT_IDREF);
	mu_assert_notnull(dict, "array IDREF parsed without NULL deref");
	rz_cf_value_dict_free(dict);
	rz_buf_free(buf);

	// Array with IDREF that already has elements must reject cleanly.
	const char *xml_idref_nonempty = "<dict><key>a</key><array ID=\"0\"><integer>1</integer></array><key>b</key><array IDREF=\"0\"><integer>2</integer></array></dict>";
	buf = rz_buf_new_with_bytes((const ut8 *)xml_idref_nonempty, strlen(xml_idref_nonempty));
	dict = rz_cf_value_dict_parse(buf, 0, strlen(xml_idref_nonempty), RZ_CF_OPTION_SUPPORT_IDREF);
	mu_assert_null(dict, "array IDREF with existing elements rejected");
	rz_buf_free(buf);

	// Duplicate key overwrites previous key without leaking, and non-dict root rejects cleanly.
	const char *xml_dup_key = "<dict><key>first</key><key>second</key><integer>1</integer></dict>";
	buf = rz_buf_new_with_bytes((const ut8 *)xml_dup_key, strlen(xml_dup_key));
	dict = rz_cf_value_dict_parse(buf, 0, strlen(xml_dup_key), RZ_CF_OPTION_NONE);
	mu_assert_notnull(dict, "duplicate key parsed without leak");
	rz_cf_value_dict_free(dict);
	rz_buf_free(buf);

	const char *xml_root_array = "<array><integer>1</integer></array>";
	buf = rz_buf_new_with_bytes((const ut8 *)xml_root_array, strlen(xml_root_array));
	dict = rz_cf_value_dict_parse(buf, 0, strlen(xml_root_array), RZ_CF_OPTION_NONE);
	mu_assert_null(dict, "non-dict root rejected without leak");
	rz_buf_free(buf);

	// Nested dict transfers ownership of state->dict cleanly.
	const char *xml_nested = "<dict><key>outer</key><dict><key>inner</key><integer>42</integer></dict></dict>";
	buf = rz_buf_new_with_bytes((const ut8 *)xml_nested, strlen(xml_nested));
	dict = rz_cf_value_dict_parse(buf, 0, strlen(xml_nested), RZ_CF_OPTION_NONE);
	mu_assert_notnull(dict, "nested dict parsed");
	rz_cf_value_dict_free(dict);
	rz_buf_free(buf);

	// Unexpected XML nesting inside scalar/key must reject without leaking child value.
	const char *xml_bad_nest = "<dict><string><dict></dict></string></dict>";
	buf = rz_buf_new_with_bytes((const ut8 *)xml_bad_nest, strlen(xml_bad_nest));
	dict = rz_cf_value_dict_parse(buf, 0, strlen(xml_bad_nest), RZ_CF_OPTION_NONE);
	mu_assert_null(dict, "unexpected nesting rejected without leak");
	rz_buf_free(buf);
	mu_end;
}

int all_tests() {
	mu_run_test(test_cf_dict_data_partial_group);
	mu_run_test(test_cf_dict_data_invalid);
	return tests_passed != tests_run;
}

mu_main(all_tests)
