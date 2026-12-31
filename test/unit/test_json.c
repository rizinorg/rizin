// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Yaroslav Stavnichiy <yarosla@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only
/* rz_json based on nxjson by Yaroslav Stavnichiy */

#include <rz_util/rz_json.h>
#include <rz_util/rz_strbuf.h>
#include <rz_util/rz_print.h>
#include <float.h>
#include <fenv.h>
#include <locale.h>
#include "minunit.h"

typedef struct json_test_t {
	const char *json;
	int (*check)(RzJson *j);
} JsonTest;

static int check_expected_0(RzJson *j) {
	RzJson *child_0, *child_1, *child_2;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 16, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "some-int", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 195, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "array1", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_0->children.count, 7, "array size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_1->num.u_value, 3, "integer value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_1->num.dbl_value < (5.1 + 1.0e-13) && child_1->num.dbl_value > (5.1 - 1.0e-13));
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_1->num.u_value, -7, "integer value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "nine", "string value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_1->num.u_value, 1, "boolean value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_1->num.u_value, 0, "boolean value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "last", "string value");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "array2", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_0->children.count, 2, "array size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "/*", "string value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "*/", "string value");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "some-bool", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_0->num.u_value, 1, "boolean value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "other-bool", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_0->num.u_value, 0, "boolean value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "some-dbl", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (-1.0e-4 + 1.0e-13) && child_0->num.dbl_value > (-1.0e-4 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "some-null", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_NULL, "null type");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "hello", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "world!", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "str1", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "//", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "str2", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\\", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "str3", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "text /*text*/ text", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "str4", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\\text\\", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "str5", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "?text?", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "str\t6\\", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "text\ntext\ttext", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "str7", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "text\xe1\x88\xb4text\xe5\x99\xb8", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "obj", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_0->children.count, 2, "object size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "object child");
	mu_assert_notnull(child_1->key, "object child key not null");
	mu_assert_streq(child_1->key, "KEY", "object child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "VAL", "string value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "object child");
	mu_assert_notnull(child_1->key, "object child key not null");
	mu_assert_streq(child_1->key, "obj", "object child key");
	mu_assert_eq(child_1->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_1->children.count, 1, "object size");
	child_2 = child_1->children.first;
	mu_assert_notnull(child_2, "object child");
	mu_assert_notnull(child_2->key, "object child key not null");
	mu_assert_streq(child_2->key, "KEY", "object child key");
	mu_assert_eq(child_2->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_2->str_value, "VAL", "string value");
	child_2 = child_2->next;
	mu_assert_null(child_2, "last child null");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_4(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 4, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 1, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 2, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 3, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "last", "string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_5(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(j->str_value, "string value", "string value");
	mu_assert_streq_free(rz_json_as_string(j, true), "string value", "string as string");
	return MU_PASSED;
}

static int check_expected_6(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(j->num.u_value, 1, "boolean value");
	mu_assert_streq_free(rz_json_as_string(j, true), "true", "boolean as string");
	return MU_PASSED;
}

static int check_expected_7(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		j->num.dbl_value < (-1.0e-2 + 1.0e-13) && j->num.dbl_value > (-1.0e-2 - 1.0e-13));
	mu_assert_streq_free(rz_json_as_string(j, true), "-0.01", "double as string");
	return MU_PASSED;
}

static int check_expected_8(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_NULL, "null type");
	mu_assert_streq_free(rz_json_as_string(j, true), "null", "null as string");
	return MU_PASSED;
}

static int check_expected_9(RzJson *j) {
	RzJson *child_0, *child_1, *child_2, *child_3, *child_4, *child_5;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 1, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "glossary", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_0->children.count, 2, "object size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "object child");
	mu_assert_notnull(child_1->key, "object child key not null");
	mu_assert_streq(child_1->key, "title", "object child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "example glossary", "string value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "object child");
	mu_assert_notnull(child_1->key, "object child key not null");
	mu_assert_streq(child_1->key, "GlossDiv", "object child key");
	mu_assert_eq(child_1->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_1->children.count, 2, "object size");
	child_2 = child_1->children.first;
	mu_assert_notnull(child_2, "object child");
	mu_assert_notnull(child_2->key, "object child key not null");
	mu_assert_streq(child_2->key, "title", "object child key");
	mu_assert_eq(child_2->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_2->str_value, "S", "string value");
	child_2 = child_2->next;
	mu_assert_notnull(child_2, "object child");
	mu_assert_notnull(child_2->key, "object child key not null");
	mu_assert_streq(child_2->key, "GlossList", "object child key");
	mu_assert_eq(child_2->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_2->children.count, 1, "array size");
	child_3 = child_2->children.first;
	mu_assert_notnull(child_3, "array child");
	mu_assert_null(child_3->key, "array child key");
	mu_assert_eq(child_3->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_3->children.count, 7, "object size");
	child_4 = child_3->children.first;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "ID", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "SGML", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "SortAs", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "SGML", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "GlossTerm", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "Standard Generalized Markup Language", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "Acronym", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "SGML", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "Abbrev", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "ISO 8879:1986", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "GlossDef", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "A meta-markup language, used to create markup languages such as DocBoo"
					    "k.",
		"string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "GlossSeeAlso", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_4->children.count, 3, "array size");
	child_5 = child_4->children.first;
	mu_assert_notnull(child_5, "array child");
	mu_assert_null(child_5->key, "array child key");
	mu_assert_eq(child_5->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_5->str_value, "GML", "string value");
	child_5 = child_5->next;
	mu_assert_notnull(child_5, "array child");
	mu_assert_null(child_5->key, "array child key");
	mu_assert_eq(child_5->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_5->str_value, "XML", "string value");
	child_5 = child_5->next;
	mu_assert_notnull(child_5, "array child");
	mu_assert_null(child_5->key, "array child key");
	mu_assert_eq(child_5->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_5->str_value, "markup", "string value");
	child_5 = child_5->next;
	mu_assert_null(child_5, "last child null");
	child_4 = child_4->next;
	mu_assert_null(child_4, "last child null");
	child_3 = child_3->next;
	mu_assert_null(child_3, "last child null");
	child_2 = child_2->next;
	mu_assert_null(child_2, "last child null");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_10(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 3, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "this", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "is", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "really", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "simple", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "json", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "right?", "string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_11(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(j->num.u_value, 0, "boolean value");
	return MU_PASSED;
}

static int check_expected_13(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(j->num.u_value, 1221, "integer value");
	return MU_PASSED;
}

static int check_expected_14(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 0, "object size");
	child_0 = j->children.first;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_19(RzJson *j) {
	RzJson *child_0, *child_1, *child_2;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 9, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "foo", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "bar", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "baz", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_0->num.u_value, 1, "boolean value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_0->num.u_value, 0, "boolean value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_NULL, "null type");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_0->children.count, 1, "object size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "object child");
	mu_assert_notnull(child_1->key, "object child key not null");
	mu_assert_streq(child_1->key, "key", "object child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "value", "string value");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_0->children.count, 4, "array size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_NULL, "null type");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_NULL, "null type");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_NULL, "null type");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_1->children.count, 0, "array size");
	child_2 = child_1->children.first;
	mu_assert_null(child_2, "last child null");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\n\x0d\\", "string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_22(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(j->str_value, "\xf0\x90\x8c\x82M\xd0\xb0\xe4\xba\x8c\xf0\x90\x8c\x82", "string value");
	return MU_PASSED;
}

static int check_expected_23(RzJson *j) {
	RzJson *child_0, *child_1, *child_2, *child_3, *child_4, *child_5;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 1, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "glossary", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_0->children.count, 2, "object size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "object child");
	mu_assert_notnull(child_1->key, "object child key not null");
	mu_assert_streq(child_1->key, "title", "object child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "example glossary", "string value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "object child");
	mu_assert_notnull(child_1->key, "object child key not null");
	mu_assert_streq(child_1->key, "GlossDiv", "object child key");
	mu_assert_eq(child_1->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_1->children.count, 2, "object size");
	child_2 = child_1->children.first;
	mu_assert_notnull(child_2, "object child");
	mu_assert_notnull(child_2->key, "object child key not null");
	mu_assert_streq(child_2->key, "title", "object child key");
	mu_assert_eq(child_2->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_2->str_value, "S", "string value");
	child_2 = child_2->next;
	mu_assert_notnull(child_2, "object child");
	mu_assert_notnull(child_2->key, "object child key not null");
	mu_assert_streq(child_2->key, "GlossList", "object child key");
	mu_assert_eq(child_2->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_2->children.count, 1, "array size");
	child_3 = child_2->children.first;
	mu_assert_notnull(child_3, "array child");
	mu_assert_null(child_3->key, "array child key");
	mu_assert_eq(child_3->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(child_3->children.count, 7, "object size");
	child_4 = child_3->children.first;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "ID", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "SGML", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "SortAs", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "SGML", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "GlossTerm", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "Standard Generalized Markup Language", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "Acronym", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "SGML", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "Abbrev", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "ISO 8879:1986", "string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "GlossDef", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_4->str_value, "A meta-markup language, used to create markup languages such as DocBoo"
					    "k.",
		"string value");
	child_4 = child_4->next;
	mu_assert_notnull(child_4, "object child");
	mu_assert_notnull(child_4->key, "object child key not null");
	mu_assert_streq(child_4->key, "GlossSeeAlso", "object child key");
	mu_assert_eq(child_4->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_4->children.count, 3, "array size");
	child_5 = child_4->children.first;
	mu_assert_notnull(child_5, "array child");
	mu_assert_null(child_5->key, "array child key");
	mu_assert_eq(child_5->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_5->str_value, "GML", "string value");
	child_5 = child_5->next;
	mu_assert_notnull(child_5, "array child");
	mu_assert_null(child_5->key, "array child key");
	mu_assert_eq(child_5->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_5->str_value, "XML", "string value");
	child_5 = child_5->next;
	mu_assert_notnull(child_5, "array child");
	mu_assert_null(child_5->key, "array child key");
	mu_assert_eq(child_5->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_5->str_value, "markup", "string value");
	child_5 = child_5->next;
	mu_assert_null(child_5, "last child null");
	child_4 = child_4->next;
	mu_assert_null(child_4, "last child null");
	child_3 = child_3->next;
	mu_assert_null(child_3, "last child null");
	child_2 = child_2->next;
	mu_assert_null(child_2, "last child null");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_24(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 5, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (1.1999999999999999e-4 + 1.0e-13) && child_0->num.dbl_value > (1.1999999999999999e-4 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (6.0e-6 + 1.0e-13) && child_0->num.dbl_value > (6.0e-6 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (6.0e-6 + 1.0e-13) && child_0->num.dbl_value > (6.0e-6 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (1.0e-6 + 1.0e-13) && child_0->num.dbl_value > (1.0e-6 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (1.0e-6 + 1.0e-13) && child_0->num.dbl_value > (1.0e-6 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_25(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 4, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (10.0 + 1.0e-13) && child_0->num.dbl_value > (10.0 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (10.0 + 1.0e-13) && child_0->num.dbl_value > (10.0 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (3.141569 + 1.0e-13) && child_0->num.dbl_value > (3.141569 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		child_0->num.dbl_value < (1000.0 + 1.0e-13) && child_0->num.dbl_value > (1000.0 - 1.0e-13));
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_26(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(j->str_value, "", "string value");
	return MU_PASSED;
}

static int check_expected_27(RzJson *j) {
	RzJson *child_0, *child_1;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 2, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "some", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "utf-8", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "strings", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(child_0->children.count, 3, "array size");
	child_1 = child_0->children.first;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "\xd0\xad\xd1\x82\xd0\xbe", "string value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "\xd1\x80\xd1\x83\xd1\x81\xd1\x81\xd0\xba\xd0\xb8\xd0\xb9", "string value");
	child_1 = child_1->next;
	mu_assert_notnull(child_1, "array child");
	mu_assert_null(child_1->key, "array child key");
	mu_assert_eq(child_1->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_1->str_value, "\xd1\x82\xd0\xb5\xd0\xba\xd1\x81\xd1\x82", "string value");
	child_1 = child_1->next;
	mu_assert_null(child_1, "last child null");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_28(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(j->num.u_value, 2009, "integer value");
	return MU_PASSED;
}

static int check_expected_29(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 1, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "U+10ABCD", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\xf4\x8a\xaf\x8d", "string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_30(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 11, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 1, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 2, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 3, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 4, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 5, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 6, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 7, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 123456789, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, -123456789, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 2147483647, "integer value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, -2147483647, "integer value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_31(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 1, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\xd0\x94\xd0\xb0 \xd0\x9c\xd1 \xd0\x95\xd0\xb1\xd0\xb0 \xd0\x9c\xd0\xb0\xd0\xb9\xd0\xba\xd0\xb0\xd1\x82\xd0\xb0", "string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_32(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 1, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "bad thing", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(child_0->num.u_value, 10, "integer value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_35(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		j->num.dbl_value < (1000.0 + 1.0e-13) && j->num.dbl_value > (1000.0 - 1.0e-13));
	return MU_PASSED;
}

static int check_expected_36(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_DOUBLE, "double type");
	mu_assert("double value",
		j->num.dbl_value < (10.0 + 1.0e-13) && j->num.dbl_value > (10.0 - 1.0e-13));
	return MU_PASSED;
}

static int check_expected_37(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	mu_assert_eq(j->children.count, 3, "object size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "boolean, true", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_0->num.u_value, 1, "boolean value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "boolean, false", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_BOOLEAN, "boolean type");
	mu_assert_eq(child_0->num.u_value, 0, "boolean value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "object child");
	mu_assert_notnull(child_0->key, "object child key not null");
	mu_assert_streq(child_0->key, "null", "object child key");
	mu_assert_eq(child_0->type, RZ_JSON_NULL, "null type");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_38(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 1, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\n foo / bar \x0d\x0c\\\xef\xbf\xbf\t\x08\"\\ and you can't escape thi"
					    "\\s",
		"string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_39(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 3, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\n foo / bar \x0d\x0c\\\xef\xbf\xbf\t\x08\"\\", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\"and this string has an escape at the beginning", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "and this string has no escapes", "string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_40(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(j->str_value, "la di dah.  this is a string, and I can do this, \n, but not this\n", "string value");
	return MU_PASSED;
}

static int check_expected_43(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(j->num.u_value, 123, "integer value");
	return MU_PASSED;
}

static int check_expected_45(RzJson *j) {
	RzJson *child_0;
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 4, "array size");
	child_0 = j->children.first;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\xd0\x94\xd0\xb0", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\xd0\x9c\xd1\x83", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\xd0\x95\xd0\xb1\xd0\xb0", "string value");
	child_0 = child_0->next;
	mu_assert_notnull(child_0, "array child");
	mu_assert_null(child_0->key, "array child key");
	mu_assert_eq(child_0->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(child_0->str_value, "\xd0\x9c\xd0\xb0\xd0\xb9\xd0\xba\xd0\xb0\xd1\x82\xd0\xb0", "string value");
	child_0 = child_0->next;
	mu_assert_null(child_0, "last child null");
	return MU_PASSED;
}

static int check_expected_46(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(j->str_value, "foobar", "string value");
	return MU_PASSED;
}

static int check_expected_48(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_STRING, "string type");
	mu_assert_streq(j->str_value, "\xd0\x9f\xd1\x80\xd0\xbe\xd0\xb2\xd0\xb5\xd1\x80\xd0\xba\xd0\xb0", "string value");
	return MU_PASSED;
}

static int check_expected_57(RzJson *j) {
	const RzJson *nonexist = rz_json_get_path(j, "[0].nonexist");
	mu_assert_null(nonexist, "nonexisting object null");

	// try a few invalid paths
	mu_assert_null(rz_json_get_path(j, "[].things[0].path"), "invalid path [].things[0].path");
	mu_assert_null(rz_json_get_path(j, "[0].things[0]."), "invalid path [0].things[0].");
	mu_assert_null(rz_json_get_path(j, "[0].things[0]."), "invalid path [0].things[0].");

	static const char *paths[] = {
		"[0].things[0].path",
		"[0].things[1].path",
		"[0].things[2].path",
		"[1].things[0].path",
		"[1].things[0].child.path",
		"[1].things[1].path",
		"[1].things[1].child.path",
	};
	for (int i = 1; i < sizeof(paths) / sizeof(paths[0]); i++) {
		const char *path = paths[i];
		const RzJson *found = rz_json_get_path(j, path);
		mu_assert_notnull(found, path);
		mu_assert_eq(found->type, RZ_JSON_STRING, "type is string");
		mu_assert_streq(found->str_value, path, "correct object found");
	}
	return MU_PASSED;
}

static int check_expected_58(RzJson *j) {
	char *json_str =
		"{\"some-int\":195,\"array1\":[3,5.1,-7,\"nine\",true,false,\"last\"],"
		"\"array2\":[\"/*\",\"*/\"],\"some-bool\":true,\"other-bool\":false,"
		"\"some-dbl\":-0.0001,\"some-null\":null,\"hello\":\"world!\","
		"\"str1\":\"//\",\"str2\":\"\\\\\","
		"\"str3\":\"text /*text*/ text\",\"str4\":\"\\\\text\\\\\","
		"\"str5\":\"\\\\?text\\\\?\",\"str\\t6\\\\\":\"text\\ntext\\ttext\","
		"\"obj\":{\"KEY\":\"VAL\",\"obj\":{\"KEY\":\"VAL\"}}}";
	char *jsonstr = rz_json_as_string(j, true);
	mu_assert_streq_free(jsonstr, json_str, "RzJson as string");
	return MU_PASSED;
}

static int check_expected_59(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_INTEGER, "integer type");
	mu_assert_eq(j->num.u_value, 42, "integer value");
	mu_assert_streq_free(rz_json_as_string(j, true), "42", "integer as string");
	return MU_PASSED;
}

static int check_expected_60(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_OBJECT, "object type");
	const RzJson *kv = rz_json_get_path(j, ".bla");
	mu_assert_streq(kv->str_value, "foo", "string value");
	mu_assert_streq_free(rz_json_as_string(kv, true), "\"bla\":\"foo\"", "key-value as string");
	mu_assert_streq_free(rz_json_as_string(kv, false), "foo", "value as string");
	return MU_PASSED;
}

static int check_expected_61(RzJson *j) {
	mu_assert_eq(j->type, RZ_JSON_ARRAY, "array type");
	mu_assert_eq(j->children.count, 3, "array size");
	const RzJson *child = j->children.first;
	mu_assert_eq(child->type, RZ_JSON_DOUBLE, "double type");
	mu_assert_true(child->num.dbl_value == DBL_MIN, "smallest normal value");
	child = child->next;
	mu_assert_eq(child->type, RZ_JSON_DOUBLE, "double type");
	mu_assert_true(child->num.dbl_value == 4.9406564584124654e-324, "smallest subnormal value");
	child = child->next;
	mu_assert_eq(child->type, RZ_JSON_DOUBLE, "double type");
	mu_assert_true(child->num.dbl_value == 0.0 && signbit(child->num.dbl_value), "underflow to -0.0");
	return MU_PASSED;
}

JsonTest tests[] = {
	{ // 0
		"    {\n      \"some-int\": 195,\n      \"array1\": [ 3, 5.1, -7, \"nin"
		"e\", /*11,*/ true, false, \"last\" ],\n      \"array2\":[\"/*\",\"*/\""
		"],\n      \"some-bool\": true,\n      \"other-bool\": false,\n      \""
		"some-dbl\": -1e-4,\n      \"some-null\": null,\n      \"hello\": \"wor"
		"ld!\",\n      \"str1\": \"//\",\n      \"str2\": \"\\\\\",\n      \"st"
		"r3\": \"text /*text*/ text\",\n      \"str4\": \"\\\\text\\\\\",\n    "
		"  \"str5\": \"\\?text\\?\",\n      \"str\\t6\\\\\": \"text\\ntext\\tte"
		"xt\",\n      \"str7\": \"text\\u1234text\\u5678\",\n      //\"other\":"
		" \"/OTHER/\",\n      \"obj\": {\"KEY\":\"VAL\", \"obj\":{\"KEY\":\"VAL"
		"\"}}\n    }\n",
		check_expected_0 },
	{ // 1
		"\"unterminated string",
		NULL },
	{ // 2
		"{\"key\":\"val\"",
		NULL },
	{ // 3
		"[ \"unterminated \\string\\\" ]\n",
		NULL },
	{ // 4
		"// array\n[1,2,3,\"last\"]",
		check_expected_4 },
	{ // 5
		"\"string value\"\n",
		check_expected_5 },
	{ // 6
		"true",
		check_expected_6 },
	{ // 7
		"-1e-2",
		check_expected_7 },
	{ // 8
		"null",
		check_expected_8 },
	{ // 9
		"{ \"glossary\": { /* you */ \"title\": /**/ \"example glossary\", /*sh"
		"ould*/\"GlossDiv\": { \"title\": /*never*/\"S\", /*ever*/\"GlossList\""
		": [ { \"ID\": \"SGML\", \"SortAs\": \"SGML\", \"GlossTerm\": \"Standar"
		"d Generalized Markup Language\", \"Acronym\": \"SGML\", \"Abbrev\": \""
		"ISO 8879:1986\", \"GlossDef\": \"A meta-markup language, used to creat"
		"e markup languages such as DocBook.\", /*see*/\"GlossSeeAlso\":/*comin"
		"g*/[/*out*/\"GML\"/*of*/,/*the*/\"XML\"/*parser!*/, \"markup\"] /*hey*"
		"/}/*ho*/]/*hey*/}/*ho*/} }  // and the parser won't even get this far,"
		" so chill.  /* hah!\n",
		check_expected_9 },
	{ // 10
		"{\n  \"this\": \"is\", // ignore this\n  \"really\": \"simple\",\n  /*"
		" ignore\nthis\ntoo * / \n** //\n(/\n******/\n  \"json\": \"right?\"\n}"
		"\n",
		check_expected_10 },
	{ // 11
		"falsex\n",
		check_expected_11 },
	{ // 12
		"{ \"123\":\n",
		NULL },
	{ // 13
		"1221 21\n",
		check_expected_13 },
	{ // 14
		"\n{}\n{}\n",
		check_expected_14 },
	{ // 15
		"[",
		NULL },
	{ // 16
		"{\n",
		NULL },
	{ // 17
		"[ \"foo\", \"bar\"\n",
		NULL },
	{ // 18
		"]\n",
		NULL },
	{ // 19
		"[\"foo\",\n \"bar\", \"baz\",\n true,false,null,{\"key\":\"value\"},\n"
		" [null,null,null,[]],\n \"\\n\\r\\\\\"\n]\n",
		check_expected_19 },
	{ // 20
		"[ 100000000000000000000000000000, -100000000000000000000000000000, \"e"
		"nd\" ]\n",
		NULL },
	{ // 21
		"[\"this\",\"is\",\"what\",\"should\",\"be\",\n \"a happy bit of json\""
		",\n \"but someone, misspelled \\\"true\\\"\", ture,\n \"who says JSON "
		"is easy for humans to generate?\"]\n",
		NULL },
	{ // 22
		"/* This string contains Unicode surrogate \xf0\x90\x8c\x82 both in UTF"
		"-8 and escaped */ \"\xf0\x90\x8c\x82\\u004d\\u0430\\u4e8c\\ud800\\udf0"
		"2\"\n",
		check_expected_22 },
	{ // 23
		"{ \"glossary\": { \"title\": \"example glossary\", \"GlossDiv\": { \"t"
		"itle\": \"S\", \"GlossList\": [ { \"ID\": \"SGML\", \"SortAs\": \"SGML"
		"\", \"GlossTerm\": \"Standard Generalized Markup Language\", \"Acronym"
		"\": \"SGML\", \"Abbrev\": \"ISO 8879:1986\", \"GlossDef\": \"A meta-ma"
		"rkup language, used to create markup languages such as DocBook.\", \"G"
		"lossSeeAlso\": [\"GML\", \"XML\", \"markup\"] } ] } } }\n",
		check_expected_23 },
	{ // 24
		"[0.00011999999999999999, 6E-06, 6E-06, 1E-06, 1E-06]\n",
		check_expected_24 },
	{ // 25
		"[ 0.1e2, 1e1, 3.141569, 10000000000000e-10]\n",
		check_expected_25 },
	{ // 26
		"\"\"\n",
		check_expected_26 },
	{ // 27
		"{\"some\":\"utf-8\", \"strings\":[\"\xd0\xad\xd1\x82\xd0\xbe\",\"\xd1"
		"\x80\xd1\x83\xd1\x81\xd1\x81\xd0\xba\xd0\xb8\xd0\xb9\",\"\xd1\x82\xd0"
		"\xb5\xd0\xba\xd1\x81\xd1\x82\"]}",
		check_expected_27 },
	{ // 28
		"2009-10-20@20:38:21.539575\n",
		check_expected_28 },
	{ // 29
		"{ \"U+10ABCD\": \"\xf4\x8a\xaf\x8d\" }\n\n",
		check_expected_29 },
	{ // 30
		"[ 1,2,3,4,5,6,7,\n  123456789 , -123456789,\n  2147483647, -2147483647"
		" ]\n",
		check_expected_30 },
	{ // 31
		"/* invalid utf-8 */ [\"\xd0\x94\xd0\xb0 \xd0\x9c\xd1 \xd0\x95\xd0\xb1"
		"\xd0\xb0 \xd0\x9c\xd0\xb0\xd0\xb9\xd0\xba\xd0\xb0\xd1\x82\xd0\xb0\"]\n",
		check_expected_31 },
	{ // 32
		"{ \"bad thing\": 010 }\n",
		check_expected_32 },
	{ // 33
		"[\n\t\t\"foo\", true,\n\t\ttrue, \"blue\",\n\t\t\"baby where are you?"
		"\", \"oh boo hoo!\",\n        - \n]\n\n",
		NULL },
	{ // 34
		"}\n",
		NULL },
	{ // 35
		"10.e2\n",
		check_expected_35 },
	{ // 36
		"10e\n",
		check_expected_36 },
	{ // 37
		"{\n\t\"boolean, true\": true,\n\t\"boolean, false\": false,\n\t\"null"
		"\": null\n}\n",
		check_expected_37 },
	{ // 38
		"[\"\\n foo \\/ bar \\r\\f\\\\\\uffff\\t\\b\\\"\\\\ and you can't escap"
		"e thi\\s\"]\n",
		check_expected_38 },
	{ // 39
		"[\"\\n foo \\/ bar \\r\\f\\\\\\uffff\\t\\b\\\"\\\\\",\n \"\\\"and this"
		" string has an escape at the beginning\",\n \"and this string has no e"
		"scapes\" ]\n",
		check_expected_39 },
	{ // 40
		"\"la di dah.  this is a string, and I can do this, \\n, but not this\n"
		"\"\n",
		check_expected_40 },
	{ // 41
		"/*",
		NULL },
	{ // 42
		"/*abc /",
		NULL },
	{ // 43
		"/*/\\*/ 123",
		check_expected_43 },
	{ // 44
		"/*/ 123",
		NULL },
	{ // 45
		"[\"\\u0414\\u0430\",\n \"\\u041c\\u0443\",\n \"\\u0415\\u0431\\u0430\""
		",\n \"\\u041c\\u0430\\u0439\\u043a\\u0430\\u0442\\u0430\"]\n",
		check_expected_45 },
	{ // 46
		"\"\\u0066\\u006f\\u006f\\u0062\\u0061\\u0072\"\n",
		check_expected_46 },
	{ // 47
		"/* invalid unicode surrogate */ \"\\ud800\"\n",
		NULL },
	{ // 48
		"\"\\u041F\\u0440\\u043E\\u0432\\u0435\\u0440\\u043a\\u0430\"",
		check_expected_48 },
	{ // 49
		"\"\\u04FG\"",
		NULL },
	{ // 50
		"\"\\u0",
		NULL },
	{ // 51
		"\"\\u04\"",
		NULL },
	{ // 52
		"{,}\n",
		NULL },
	{ // 53
		"[,]\n",
		NULL },
	{ // 54
		"[{}{}]\n",
		NULL },
	{ // 55
		"[42,/*nope*/,1337]\n",
		NULL },
	{ // 56
		"{\"hello\":42,/*stuff*/,\"invalid\":123}\n",
		NULL },
	{ // 57
		"["
		"{\"things\": ["
		"    {\"path\": \"[0].things[0].path\"},"
		"    {\"path\": \"[0].things[1].path\"},"
		"    {\"path\": \"[0].things[2].path\"}"
		"]},"
		"{\"things\": ["
		"    {\"path\": \"[1].things[0].path\","
		"      \"child\": {\"path\": \"[1].things[0].child.path\"}"
		"    },"
		"    {\"path\": \"[1].things[1].path\","
		"      \"child\": {\"path\": \"[1].things[1].child.path\"}"
		"    }"
		"]}"
		"]",
		check_expected_57 },
	{ // 58
		"    {\n      \"some-int\": 195,\n      \"array1\": [ 3, 5.1, -7, \"nin"
		"e\", /*11,*/ true, false, \"last\" ],\n      \"array2\":[\"/*\",\"*/\""
		"],\n      \"some-bool\": true,\n      \"other-bool\": false,\n      \""
		"some-dbl\": -1e-4,\n      \"some-null\": null,\n      \"hello\": \"wor"
		"ld!\",\n      \"str1\": \"//\",\n      \"str2\": \"\\\\\",\n      \"st"
		"r3\": \"text /*text*/ text\",\n      \"str4\": \"\\\\text\\\\\",\n    "
		"  \"str5\": \"\\?text\\?\",\n      \"str\\t6\\\\\": \"text\\ntext\\tte"
		"xt\",\n      //\"other\":"
		" \"/OTHER/\",\n      \"obj\": {\"KEY\":\"VAL\", \"obj\":{\"KEY\":\"VAL"
		"\"}}\n    }\n",
		check_expected_58 },
	{ // 59
		"42",
		check_expected_59 },
	{ // 60
		"{\n \"bla\": \"foo\"\n}\n",
		check_expected_60 },
	{ // 61
		"[2.2250738585072014e-308, 4.94065645841247e-324, -1e-400]",
		check_expected_61 },
	{ // 62
		"[1e400]",
		NULL },
};

static int test_json(int test_number, char *input, int (*check)(RzJson *j)) {
	RzJson *json = rz_json_parse(input);
	if (!check) {
		mu_assert_null(json, "parse failure expected");
	} else {
		mu_assert_notnull(json, "parse failed");
		if (!check(json)) {
			return MU_ERR;
		}
		rz_json_free(json);
	}
	mu_end;
}

static int test_json_float_range() {
	const char *values[] = {
		"18446744073709551616.0", "-9223372036854775809.0",
		"123456789012345678901234567890e-20"
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		char *input = strdup(values[i]);
		RzJson *json = rz_json_parse(input);
		bool valid = json && json->type == RZ_JSON_DOUBLE &&
			json->num.dbl_value == strtod(values[i], NULL);
		rz_json_free(json);
		free(input);
		mu_assert(values[i], valid);
	}
	mu_end;
}

static int test_json_overflow_rounding() {
#if defined(FE_TONEAREST) && defined(FE_DOWNWARD) && defined(FE_UPWARD) && defined(FE_TOWARDZERO)
	const int modes[] = { FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO };
	int saved = fegetround();
	if (saved < 0) {
		mu_ignore;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(modes); i++) {
		if (fesetround(modes[i])) {
			continue;
		}
		char positive[] = "1e400";
		char negative[] = "-1e400";
		RzJson *a = rz_json_parse(positive);
		RzJson *b = rz_json_parse(negative);
		bool rejected = !a && !b;
		rz_json_free(a);
		rz_json_free(b);
		int restored = fesetround(saved);
		mu_assert_eq(restored, 0, "restore rounding mode");
		mu_assert_true(rejected, "overflow must fail even when rounded to a finite value");
	}
	mu_end;
#else
	mu_ignore;
#endif
}

static int test_json_eq() {
	char *input1 = strdup("{\"foo\": \"bar\"}");
	char *input2 = strdup("{\"foo\": \"bar\"}");
	RzJson *json = rz_json_parse(input1);
	RzJson *json2 = rz_json_parse(input2);
	mu_assert_notnull(json, "parse failed");
	mu_assert_notnull(json2, "parse failed");
	mu_assert("jsons are not equal", rz_json_eq(json, json2));
	free(input1);
	free(input2);
	rz_json_free(json);
	rz_json_free(json2);

	input1 = strdup("{\"foo\": \"bar\"}");
	input2 = strdup("{\"foo\": \"baz\"}");
	json = rz_json_parse(input1);
	json2 = rz_json_parse(input2);
	mu_assert_notnull(json, "parse failed");
	mu_assert_notnull(json2, "parse failed");
	mu_assert("jsons are equal", !rz_json_eq(json, json2));
	free(input1);
	free(input2);
	rz_json_free(json);
	rz_json_free(json2);

	mu_assert("invalid JSON is not eq", !rz_json_string_eq("", ""));
	mu_assert("JSON string is eq", rz_json_string_eq("{\"foo\": \"bar\",\n \"x\":1}", "{\"foo\": \"bar\", \"x\": 1}"));
	mu_assert("JSON string is not eq", !rz_json_string_eq("{\"foo\": \"bar\",\n \"x\":1}", "{\"foo\": \"baz\", \"x\": 2}"));
	mu_end;
}

static int test_json_eq_values() {
	static const struct {
		const char *a;
		const char *b;
		bool eq;
	} cases[] = {
		{ "{\"a\":1,\"b\":[1,{\"c\":2,\"d\":3}]}", "{\"b\":[1,{\"d\":3,\"c\":2}],\"a\":1}", true },
		{ "[1,2]", "[2,1]", false },
		{ "{\"a\":1}", "{\"b\":1}", false },
		{ "{\"a\":1}", "{\"a\":1,\"b\":2}", false },
		{ "{\"a\":1,\"a\":2}", "{\"a\":1,\"a\":2}", true },
		{ "{\"b\":0,\"a\":1,\"a\":2}", "{\"a\":1,\"b\":0,\"a\":2}", true },
		{ "{\"a\":1,\"b\":0,\"a\":2}", "{\"a\":1,\"a\":2,\"b\":0}", true },
		{ "{\"b\":0,\"a\":1,\"a\":2}", "{\"a\":2,\"b\":0,\"a\":1}", false },
		{ "{\"b\":0,\"a\":1,\"a\":1}", "{\"a\":1,\"b\":0,\"b\":0}", false },
		{ "{\"a\":1,\"a\":2}", "{\"a\":2,\"a\":1}", false },
		{ "{\"a\":1,\"a\":1}", "{\"a\":1,\"a\":2}", false },
		{ "-1", "18446744073709551615", false },
		{ "-1", "-1", true },
		{ "0", "-0", true },
		{ "1", "1.0", true },
		{ "-1", "-1.0", true },
		{ "1", "1.5", false },
		{ "9007199254740993", "9007199254740992.0", false },
		{ "9223372036854775808", "9223372036854775808.0", true },
		{ "-9223372036854775808", "-9223372036854775808.0", true },
		{ "-9223372036854775808", "-9223372036854777856.0", false },
		{ "18446744073709549568", "18446744073709549568.0", true },
		{ "18446744073709551615", "18446744073709551616.0", false },
		{ "1e-10", "2e-10", false },
		{ "1.0", "1.00000001", false },
		{ "0.1", "0.10", true },
		{ "0.0", "-0.0", true },
		{ "true", "1", false },
		{ "null", "0", false },
		{ "\"1\"", "1", false },
		{ "[]", "{}", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char msg[256];
		snprintf(msg, sizeof(msg), "%s %s %s", cases[i].a, cases[i].eq ? "==" : "!=", cases[i].b);
		mu_assert(msg, rz_json_string_eq(cases[i].a, cases[i].b) == cases[i].eq);
		mu_assert(msg, rz_json_string_eq(cases[i].b, cases[i].a) == cases[i].eq);
	}

	// the keys of the values compared are not part of them
	char text[] = "{\"x\":\"v\",\"y\":\"v\",\"z\":\"w\"}";
	char value[] = "\"v\"";
	RzJson *json = rz_json_parse(text);
	RzJson *v = rz_json_parse(value);
	mu_assert_notnull(json, "parse");
	mu_assert_notnull(v, "parse");
	mu_assert_true(rz_json_eq(rz_json_get(json, "x"), rz_json_get(json, "y")), "members of other keys");
	mu_assert_true(rz_json_eq(rz_json_get(json, "x"), v), "member and value");
	mu_assert_false(rz_json_eq(rz_json_get(json, "x"), rz_json_get(json, "z")), "other values");
	rz_json_free(json);
	rz_json_free(v);
	mu_end;
}

static int test_json_string_eq_whole() {
	mu_assert_false(rz_json_string_eq("1 2", "1"), "text after the value");
	mu_assert_false(rz_json_string_eq("{}", "{} x"), "text after the value");
	mu_assert_false(rz_json_string_eq("[1][2]", "[1]"), "second value");
	mu_assert_false(rz_json_string_eq("1 /*", "1"), "unterminated comment after the value");
	mu_assert_true(rz_json_string_eq(" 1 \n\t", "1"), "whitespace around the value");
	mu_assert_true(rz_json_string_eq("1 // one\n", "/* one */ 1"), "comments around the value");
	mu_end;
}

static int test_json_get_key() {
	char text[] = "{\"ab\":1,\"a\":2,\"\":3,\"abc\":{\"ab\":4,\"a\":5}}";
	RzJson *json = rz_json_parse(text);
	mu_assert_notnull(json, "parse");
	const RzJson *v = rz_json_get(json, "a");
	mu_assert_notnull(v, "a");
	mu_assert_eq(v->num.u_value, 2, "a, not ab");
	v = rz_json_get(json, "ab");
	mu_assert_notnull(v, "ab");
	mu_assert_eq(v->num.u_value, 1, "ab");
	v = rz_json_get(json, "");
	mu_assert_notnull(v, "empty key");
	mu_assert_eq(v->num.u_value, 3, "empty key, not the first one");
	mu_assert_null(rz_json_get(json, "abcd"), "longer key");
	mu_assert_null(rz_json_get(json, "b"), "missing key");
	v = rz_json_get_path(json, ".abc.a");
	mu_assert_notnull(v, ".abc.a");
	mu_assert_eq(v->num.u_value, 5, ".abc.a, not .abc.ab");
	mu_assert_null(rz_json_get_path(json, ".abc.b"), ".abc.b");
	rz_json_free(json);
	mu_end;
}

static int test_json_get_no_members() {
	char text[] = "{\"i\":7,\"d\":1.5,\"s\":\"x\",\"b\":true,\"n\":null,\"o\":{\"k\":8},\"a\":[9]}";
	RzJson *json = rz_json_parse(text);
	mu_assert_notnull(json, "parse");
	const char *keys[] = { "i", "d", "s", "b", "n" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		const RzJson *v = rz_json_get(json, keys[i]);
		mu_assert_notnull(v, keys[i]);
		mu_assert_null(rz_json_get(v, "k"), "member of a value without members");
		mu_assert_null(rz_json_item(v, 0), "item of a value without items");
	}
	mu_assert_null(rz_json_get_path(json, ".i.k"), "path through an integer");
	mu_assert_null(rz_json_get_path(json, ".d[0]"), "path through a double");
	mu_assert_null(rz_json_get(rz_json_get(json, "a"), "k"), "member of an array");
	const RzJson *v = rz_json_get_path(json, ".a[0]");
	mu_assert_notnull(v, ".a[0]");
	mu_assert_eq(v->num.u_value, 9, ".a[0]");
	v = rz_json_get_path(json, ".o.k");
	mu_assert_notnull(v, ".o.k");
	mu_assert_eq(v->num.u_value, 8, ".o.k");
	v = rz_json_get_path(json, ".o[0]");
	mu_assert_notnull(v, ".o[0]");
	mu_assert_eq(v->num.u_value, 8, "member of an object by its index");
	mu_assert_true(rz_json_item(json, 1) == rz_json_get(json, "d"), "second object member");
	mu_assert_null(rz_json_item(json, json->children.count), "past the last member");
	rz_json_free(json);
	mu_end;
}

static int test_json_as_string_int() {
	const char *values[] = {
		"18446744073709551615", "9223372036854775808", "9223372036854775807",
		"0", "-1", "-9223372036854775808"
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		char *text = rz_str_newf("{\"k\":%s}", values[i]);
		RzJson *json = rz_json_parse(text);
		mu_assert_notnull(json, values[i]);
		const RzJson *v = rz_json_get(json, "k");
		mu_assert_notnull(v, values[i]);
		mu_assert_streq_free(rz_json_as_string(v, false), values[i], "integer as string");
		char *expected = rz_str_newf("\"k\":%s", values[i]);
		mu_assert_streq_free(rz_json_as_string(v, true), expected, "member as string");
		free(expected);
		rz_json_free(json);
		free(text);
	}
	mu_end;
}

static int test_json_locale() {
	// Exercise both comma and multibyte decimal points.
	static const char *locales[] = { "de_DE.UTF-8", "ps_AF.UTF-8", "German_Germany.1252" };
	char *got[RZ_ARRAY_SIZE(locales)] = { 0 };
	bool tested[RZ_ARRAY_SIZE(locales)] = { 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(locales); i++) {
		if (!setlocale(LC_NUMERIC, locales[i])) {
			continue;
		}
		tested[i] = true;
		char text[] = "{\"a\":[1.5,-2.5e-3,0.1,1e2],\"b\":0.5}";
		RzJson *json = rz_json_parse(text);
		got[i] = json ? rz_json_as_string(json, false) : NULL;
		rz_json_free(json);
	}
	// Restore the locale before assertions can return from the test.
	setlocale(LC_NUMERIC, "C");
	bool any = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(locales); i++) {
		if (tested[i]) {
			any = true;
			mu_assert_streq_free(got[i], "{\"a\":[1.5,-0.0025,0.1,100.0],\"b\":0.5}", locales[i]);
		}
	}
	if (!any) {
		mu_ignore;
	}
	mu_end;
}

static int test_json_indent_long_colors_and_tab() {
	// Color escape sequences and tabs longer than the 10 bytes the
	// output buffer used to reserve per input character.
	const char *palette[] = {
		"\x1b[1;38;2;197;15;31m",
		"\x1b[1;38;2;19;161;14m",
		"\x1b[1;38;2;240;240;240m\x1b[48;2;18;18;18m",
		"\x1b[1;38;2;193;156;0m\x1b[48;2;18;18;18m",
		"\x1b[0m",
		NULL
	};
	RzStrBuf *sb = rz_strbuf_new("[");
	for (int i = 0; i < 64; i++) {
		rz_strbuf_appendf(sb, "%s\"%.*s\"", i ? "," : "", i, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	}
	rz_strbuf_append(sb, "]");
	char *in = rz_strbuf_drain(sb);
	char *out = rz_print_json_indent(in, true, "  ", palette);
	mu_assert_notnull(out, "colored output");
	free(out);
	out = rz_print_json_indent("[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]", false, "                                ", NULL);
	mu_assert_notnull(out, "long tab output");
	mu_assert_true(strstr(out, "1") != NULL, "value kept");
	free(out);
	free(in);
	mu_end;
}

static int test_json_validate_stream(void) {
	const char *valid_cases[] = {
		"",
		" \t\r\n ",
		"{}",
		"[]",
		"null",
		"true",
		"false",
		"0",
		"-0",
		"1234567890",
		"-42.5e+10",
		"1e-3",
		"1E3",
		"\"hello \\\" \\\\ \\/ \\b \\f \\n \\r \\t \\u0041\"",
		"\"\\uD83D\\uDE00\"",
		"\"\\uD800\\uDC00\\uDBFF\\uDFFF\"",
		"{\"a\":[1,true,false,null,{\"b\":\"c\"}],\"d\":2}",
		"{\"a\":1}\n[2,3]\ntrue\nnull\n",
		"{}[]\"s\"",
		"1{}",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(valid_cases); i++) {
		mu_assert_true(rz_json_validate_stream(valid_cases[i]), valid_cases[i]);
	}

	const char *invalid_cases[] = {
		"this is not json lol",
		"{",
		"}",
		"[",
		"]",
		"{\"a\":1,}",
		"{\"a\":}",
		"{\"a\":1 \"b\":2}",
		"[1,]",
		"[1 2]",
		"{a:1}",
		"{\"a\" 1}",
		"{\"unterminated\":1",
		"{\"a\n\":1}",
		"-",
		"-a",
		"01",
		"-01",
		"+1",
		".5",
		"1.",
		"1e",
		"1e+",
		"1e-",
		"\"unterminated",
		"\"raw\nnewline\"",
		"\"bad\\xescape\"",
		"\"bad\\u123g\"",
		"\"\\uD800\"",
		"\"\\uD800x\"",
		"\"\\uD800\\uZZZZ\"",
		"\"\\uD800\\u0041\"",
		"\"\\uDC00\"",
		"\"\\uDFFF\"",
		"// comment\n{}",
		"/* comment */ {}",
		"{} garbage",
		"truefalse",
		"123abc",
		"null1",
		"tru",
		"fal",
		"nul",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(invalid_cases); i++) {
		mu_assert_false(rz_json_validate_stream(invalid_cases[i]), invalid_cases[i]);
	}

	// Deep nesting beyond RZ_JSON_MAX_DEPTH must be rejected safely without stack overflow.
	size_t depth = 1034;
	char *deep = malloc(depth * 2 + 1);
	mu_assert_notnull(deep, "alloc deep");
	memset(deep, '[', depth);
	memset(deep + depth, ']', depth);
	deep[depth * 2] = '\0';
	mu_assert_false(rz_json_validate_stream(deep), "excessive nesting rejected");
	free(deep);
	mu_end;
}

static bool test_json_validate_single(void) {
	mu_assert_true(rz_json_validate("{}"), "empty object");
	mu_assert_true(rz_json_validate("  [1, \"a\", true, null] \r\n"), "array with surrounding ws");
	mu_assert_true(rz_json_validate("42"), "number");
	mu_assert_false(rz_json_validate(""), "empty rejected");
	mu_assert_false(rz_json_validate("   \n\t "), "whitespace-only rejected");
	mu_assert_false(rz_json_validate("{}{}"), "multi-value stream rejected");
	mu_assert_false(rz_json_validate("123 trailing"), "trailing garbage rejected");
	mu_assert_false(rz_json_validate("{\"a\":1} extra"), "object with trailing garbage rejected");
	mu_end;
}

static int all_tests(void) {
	size_t i;
	for (i = 1; i < sizeof(tests) / sizeof(tests[0]); i++) {
		char *input = strdup(tests[i].json);
		char testname[256];
		snprintf(testname, sizeof(testname), "test_json (%u)", (unsigned int)i);
		mu_run_test_named(test_json, testname, i, input, tests[i].check);
		free(input);
	}
	mu_run_test(test_json_float_range);
	mu_run_test(test_json_overflow_rounding);
	mu_run_test(test_json_eq);
	mu_run_test(test_json_eq_values);
	mu_run_test(test_json_string_eq_whole);
	mu_run_test(test_json_get_key);
	mu_run_test(test_json_get_no_members);
	mu_run_test(test_json_as_string_int);
	mu_run_test(test_json_locale);
	mu_run_test(test_json_indent_long_colors_and_tab);
	mu_run_test(test_json_validate_stream);
	mu_run_test(test_json_validate_single);
	return tests_passed != tests_run;
}

mu_main(all_tests)
