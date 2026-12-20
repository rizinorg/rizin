// SPDX-FileCopyrightText: 2018 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_file_slurp(void) {

#ifdef __WINDOWS__
#define S_IRWXU _S_IREAD | _S_IWRITE
#endif

	const char *test_file = "./empty_file";
	size_t s;
	const char *some_words = "some words";

	int f = open(test_file, O_CREAT, S_IRWXU);
	mu_assert_neq(f, -1, "cannot create empty file");
	close(f);

	char *content = rz_file_slurp(test_file, &s);
	mu_assert_notnull(content, "content should not be NULL");
	mu_assert_eq(s, 0, "size should be zero");
	mu_assert_eq(strlen(content), 0, "returned buffer should be empty");
	free(content);

	f = open(test_file, O_WRONLY, S_IRWXU);
	mu_assert_neq(f, -1, "cannot reopen empty file");
	rz_xwrite(f, some_words, strlen(some_words));
	close(f);

	content = rz_file_slurp(test_file, &s);
	mu_assert_eq(s, strlen(some_words), "size should be correct");
	mu_assert_eq(strlen(content), strlen(some_words), "size for the buffer should be correct");
	mu_assert_streq(content, some_words, "content should match");
	free(content);

	unlink(test_file);

	mu_end;
}

#define test_leading_zeros_case(x, expect) \
	mu_assert_eq(rz_bits_leading_zeros(x), expect, "should be " #expect)

bool test_leading_zeros(void) {
	test_leading_zeros_case(0ULL, 64);
	test_leading_zeros_case(1ULL, 63);

	test_leading_zeros_case(0xffffffffffffffffULL, 0);
	test_leading_zeros_case(0xffffffffULL, 32);
	test_leading_zeros_case(0x80000000ULL, 32);
	test_leading_zeros_case(0x100000000ULL, 31);
	test_leading_zeros_case(0x40000000ULL, 33);
	test_leading_zeros_case(0x400000000ULL, 29);

	test_leading_zeros_case(0x1000000000000, 15);
	test_leading_zeros_case(0x800000000000, 16);
	test_leading_zeros_case(0x400000000000, 17);
	test_leading_zeros_case(0x200000000000, 18);
	test_leading_zeros_case(0x100000000000, 19);
	mu_end;
}

bool test_path_prefix(void) {
	size_t equal;
	RzPath *sys_path = rz_path_new();
	if (!sys_path) {
		mu_assert_eq(1, 0, "initialization error");
	}
	const char *output = rz_path_prefix(sys_path);
	equal = strcmp(output, RZ_PREFIX);
	mu_assert_eq(equal, 0, "not equal");
	rz_path_free(sys_path);
	mu_end;
}

bool test_getopt_long_option(void) {
	RzGetopt opt;
	int c;
	RzPVector cmd_catalog_values;
	rz_pvector_init(&cmd_catalog_values, NULL);
	rz_pvector_push(&cmd_catalog_values, "json");
	enum {
		TEST_LONG_CMD_CATALOG = RZ_GETOPT_LONG_BASE,
	};
	RzGetoptLong cmd_catalog = {
		"cmd-catalog", TEST_LONG_CMD_CATALOG, &cmd_catalog_values, "json"
	};
	RzVector longopts;
	rz_vector_init(&longopts, sizeof(RzGetoptLong), NULL, NULL);
	rz_vector_push(&longopts, &cmd_catalog);

	const char *argv_default[] = { "test", "--cmd-catalog" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_default), argv_default, "", &longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "long option should return descriptor value");
	mu_assert_streq(opt.arg, "json", "long option should use default value");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_default), "long option should be consumed");

	const char *argv_arg[] = { "test", "--cmd-catalog", "json" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_arg), argv_arg, "", &longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "long option with separated argument should return descriptor value");
	mu_assert_streq(opt.arg, "json", "separated long option value should be available in opt.arg");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_arg), "long option with separated argument should consume option and value");

	const char *argv_eq_arg[] = { "test", "--cmd-catalog=json" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_eq_arg), argv_eq_arg, "", &longopts);
	opt.err = 0;
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, '?', "long option with inline argument should not be supported");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_eq_arg), "unsupported inline long option argument should be consumed");

	const char *argv_bad_separated_arg[] = { "test", "--cmd-catalog", "yaml" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_bad_separated_arg), argv_bad_separated_arg, "", &longopts);
	opt.err = 0;
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, '?', "unknown separated long option value should be rejected");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_bad_separated_arg), "long option with bad separated value should consume option and value");

	const char *argv_next_option[] = { "test", "--cmd-catalog", "--cmd-catalog" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_next_option), argv_next_option, "", &longopts);
	opt.err = 0;
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, '?', "long option should reject another long option as its value");
	mu_assert_eq(opt.ind, 2, "invalid long-option value should not consume the next long option");
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "unconsumed long option should be parsed next");

	const char *argv_end[] = { "test", "--", "--cmd-catalog" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_end), argv_end, "", &longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, -1, "exact -- should end option parsing");
	mu_assert_eq(opt.ind, 2, "exact -- should be consumed");

	RzGetoptLong flag = { "flag", TEST_LONG_CMD_CATALOG, NULL, NULL };
	RzVector flag_longopts;
	rz_vector_init(&flag_longopts, sizeof(RzGetoptLong), NULL, NULL);
	rz_vector_push(&flag_longopts, &flag);
	const char *argv_flag[] = { "test", "--flag", "positional" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_flag), argv_flag, "", &flag_longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "flag long option should return descriptor value");
	mu_assert_null(opt.arg, "flag long option should not have an argument");
	mu_assert_eq(opt.ind, 2, "flag long option should not consume following argv entry");

	const char *argv_compat[] = { "test", "--cmd-catalog" };
	rz_getopt_init(&opt, RZ_ARRAY_SIZE(argv_compat), argv_compat, "-");
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, -1, "long-option parsing should be opt-in");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_compat), "legacy -- handling should be preserved without longopts");
	rz_vector_fini(&flag_longopts);
	rz_vector_fini(&longopts);
	rz_pvector_fini(&cmd_catalog_values);
	mu_end;
}

bool test_getopt_reentrant(void) {
	// Test grouped options because they retain meaningful state between calls.
	const char *argv_first[] = { "test", "-ab" };
	const char *argv_second[] = { "test", "-xy" };
	RzGetopt first;
	RzGetopt second;
	rz_getopt_init(&first, RZ_ARRAY_SIZE(argv_first), argv_first, "ab");
	rz_getopt_init(&second, RZ_ARRAY_SIZE(argv_second), argv_second, "xy");

	mu_assert_eq(rz_getopt_next(&first), 'a', "first parser should consume its first grouped option");
	mu_assert_eq(rz_getopt_next(&second), 'x', "second parser should consume its first grouped option");
	mu_assert_eq(rz_getopt_next(&first), 'b', "first parser should retain its grouped-option state");
	mu_assert_eq(rz_getopt_next(&second), 'y', "second parser should retain its grouped-option state");
	mu_assert_eq(rz_getopt_next(&first), -1, "first parser should reach the end of its arguments");
	mu_assert_eq(rz_getopt_next(&second), -1, "second parser should reach the end of its arguments");
	mu_end;
}

bool test_path_normalize_expand(void) {
	char *out;

	out = rz_path_normalize_expand("", strlen(""));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, ".", "empty input should normalize to '.'");
	free(out);

	out = rz_path_normalize_expand("foo/bar", strlen("foo/bar"));
	mu_assert_notnull(out, "result should not be NULL");
#ifdef __WINDOWS__
	mu_assert_streq(out, ".\\foo\\bar", "relative path should be prefixed with '.\\'");
#else
	mu_assert_streq(out, "./foo/bar", "relative path should be prefixed with './'");
#endif
	free(out);
	out = rz_path_normalize_expand(".hidden_dir", strlen(".hidden_dir"));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, ".hidden_dir", "dotfile should be preserved");
	free(out);

	out = rz_path_normalize_expand("/home/user/.././etc", strlen("/home/user/.././etc"));
	mu_assert_notnull(out, "result should not be NULL");
#ifdef __WINDOWS__
	free(out);
	out = rz_path_normalize_expand("C:\\Users\\Test", strlen("C:\\Users\\Test"));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, "C:\\Users\\Test", "Windows absolute path should be unchanged");
#else
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, "/home/user/.././etc", "absolute path should be unchanged");
#endif
	free(out);

	out = rz_path_normalize_expand("/home/user/./doc/././", strlen("/home/user/./doc/././"));
	mu_assert_notnull(out, "result should not be NULL");
#ifdef __WINDOWS__
	free(out);
	out = rz_path_normalize_expand("C:\\Users\\Test\\.\\.\\", strlen("C:\\Users\\Test\\.\\.\\"));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, "C:\\Users\\Test\\.\\.\\", "should preserve . in absolute paths");
#else
	mu_assert_streq(out, "/home/user/./doc/././", "should preserve . in absolute paths");
#endif
	free(out);

	mu_end;
}

bool test_protobuf_decode_malformed(void) {
	// 1. 64-bit wrapping length 0xffffffff7fffffff (would wrap pointer and attempt 2 GiB read).
	static const ut8 wrap_2gb[] = {
		0x0a, 0xff, 0xff, 0xff, 0xff, 0xf7, 0xff, 0xff, 0xff, 0xff, 0x01, 0x41, 0x42
	};
	ut8 *buf = malloc(sizeof(wrap_2gb));
	mu_assert_notnull(buf, "alloc wrap_2gb");
	memcpy(buf, wrap_2gb, sizeof(wrap_2gb));
	char *res = rz_protobuf_decode(buf, sizeof(wrap_2gb), false);
	mu_assert_notnull(res, "wrap_2gb decode returns cleanly");
	free(res);
	free(buf);

	// 2. 64-bit wrapping length (ut64)-11 (would wrap buffer back by 1 byte -> infinite loop).
	static const ut8 wrap_loop[] = {
		0x0a, 0xf5, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
	};
	buf = malloc(sizeof(wrap_loop));
	mu_assert_notnull(buf, "alloc wrap_loop");
	memcpy(buf, wrap_loop, sizeof(wrap_loop));
	res = rz_protobuf_decode(buf, sizeof(wrap_loop), false);
	mu_assert_notnull(res, "wrap_loop decode terminates cleanly");
	free(res);
	free(buf);

	// 3. Truncated varints across wire types (read_u64/u32_leb128 returning 0).
	static const ut8 trunc_cases[][2] = {
		{ 0x08, 0x80 }, // WIRE_VARINT
		{ 0x09, 0x80 }, // WIRE_64_BIT
		{ 0x0a, 0x80 }, // WIRE_LEN_DELIM
		{ 0x0d, 0x80 }, // WIRE_32_BIT
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(trunc_cases); i++) {
		buf = malloc(sizeof(trunc_cases[i]));
		mu_assert_notnull(buf, "alloc trunc case");
		memcpy(buf, trunc_cases[i], sizeof(trunc_cases[i]));
		res = rz_protobuf_decode(buf, sizeof(trunc_cases[i]), false);
		mu_assert_notnull(res, "truncated varint returns cleanly");
		free(res);
		free(buf);
	}

	// 4. Deeply nested (> 64 levels) WIRE_LEN_DELIM messages must hit depth cap without stack overflow.
	const size_t depth = 72;
	ut8 nested[512];
	size_t nlen = 2;
	nested[0] = 0x08;
	nested[1] = 0x01;
	for (size_t d = 0; d < depth; d++) {
		ut8 hdr[3];
		size_t hlen = 0;
		hdr[hlen++] = 0x0a; // field 1, WIRE_LEN_DELIM
		if (nlen < 0x80) {
			hdr[hlen++] = (ut8)nlen;
		} else {
			hdr[hlen++] = (ut8)((nlen & 0x7f) | 0x80);
			hdr[hlen++] = (ut8)(nlen >> 7);
		}
		memmove(nested + hlen, nested, nlen);
		memcpy(nested, hdr, hlen);
		nlen += hlen;
	}
	buf = malloc(nlen);
	mu_assert_notnull(buf, "alloc nested");
	memcpy(buf, nested, nlen);
	res = rz_protobuf_decode(buf, nlen, false);
	mu_assert_notnull(res, "deeply nested protobuf terminates cleanly");
	free(res);
	free(buf);

	// 5. Valid delimited string still decodes cleanly.
	static const ut8 valid_str[] = { 0x0a, 0x05, 'h', 'e', 'l', 'l', 'o' };
	res = rz_protobuf_decode(valid_str, sizeof(valid_str), false);
	mu_assert_notnull(res, "valid string decode");
	mu_assert_streq(res, "1: \"hello\"\n", "valid string content");
	free(res);

	mu_end;
}

bool test_asn1_stringify_bits(void) {
	// 1-byte bitstring with non-zero unused bits must be rejected (no heap underflow)
	const ut8 invalid_unused[] = { 0x01 };
	mu_assert_null(rz_asn1_stringify_bits(invalid_unused, sizeof(invalid_unused)),
		"1-byte bitstring with unused bits should return NULL");

	// Unused-bits octet > 7 is invalid per X.690
	const ut8 invalid_high_unused[] = { 0x08, 0xff };
	mu_assert_null(rz_asn1_stringify_bits(invalid_high_unused, sizeof(invalid_high_unused)),
		"bitstring with >7 unused bits should return NULL");

	// Empty 0-bit bitstring (1 byte, 0 unused bits)
	const ut8 empty_bits[] = { 0x00 };
	RzASN1String *s = rz_asn1_stringify_bits(empty_bits, sizeof(empty_bits));
	mu_assert_notnull(s, "empty bitstring should succeed");
	mu_assert_streq(s->string, "", "empty bitstring should produce empty string");
	rz_asn1_string_free(s);

	// Valid DER bitstring (e.g. X.509 keyUsage 01 86)
	const ut8 valid_bits[] = { 0x01, 0x86 };
	s = rz_asn1_stringify_bits(valid_bits, sizeof(valid_bits));
	mu_assert_notnull(s, "valid bitstring should succeed");
	mu_assert_streq(s->string, "0110000", "valid bitstring should match expected bits");
	rz_asn1_string_free(s);

	mu_end;
}

bool test_asn1_stringify_string_and_x509_params(void) {
	// Leading NUL byte yields empty filtered string -> must return NULL without leaking
	const ut8 nul_byte[] = { 0x00 };
	mu_assert_null(rz_asn1_stringify_string(nul_byte, sizeof(nul_byte)),
		"NUL-only string should return NULL without leaking");

	// Minimal DER X.509 Certificate whose AlgorithmIdentifier has a 1-byte {0x00} parameter:
	// SEQUENCE { SEQUENCE {}, SEQUENCE { OID 2.5.4.3, OCTET STRING { 0x00 } }, BIT STRING { 0x00, 0xaa } }
	const ut8 cert_der[] = {
		0x30, 0x10,
		0x30, 0x00,
		0x30, 0x08,
		0x06, 0x03, 0x55, 0x04, 0x03,
		0x04, 0x01, 0x00,
		0x03, 0x02, 0x00, 0xaa
	};
	RzX509Certificate *cert = rz_x509_certificate_parse2(cert_der, sizeof(cert_der));
	mu_assert_notnull(cert, "minimal X.509 cert should parse");
	mu_assert_notnull(cert->algorithmIdentifier.parameters, "AlgorithmIdentifier parameters should be parsed");

	RzStructuredData *sd = rz_x509_certificate_to_structure(cert);
	mu_assert_notnull(sd, "X.509 cert to structure should not crash on 1-byte NUL parameter");
	rz_structured_data_free(sd);
	rz_x509_certificate_free(cert);

	mu_end;
}

static ut32 asn1_max_tree_depth(const RzASN1Object *obj) {
	if (!obj) {
		return 0;
	}
	ut32 max_child = 0;
	for (ut32 i = 0; i < obj->list.length; i++) {
		ut32 d = asn1_max_tree_depth(obj->list.objects[i]);
		if (d > max_child) {
			max_child = d;
		}
	}
	return 1 + max_child;
}

bool test_asn1_deep_nesting(void) {
	// Deeply nested ASN.1 DER SEQUENCE (2000 levels) must terminate cleanly without stack overflow.
	const ut32 depth = 2000;
	const ut32 der_len = depth * 4;
	ut8 *der = malloc(der_len);
	mu_assert_notnull(der, "alloc nested der");
	for (ut32 i = 0; i < depth; i++) {
		ut32 rem = (depth - 1 - i) * 4;
		der[i * 4 + 0] = 0x30;
		der[i * 4 + 1] = 0x82;
		der[i * 4 + 2] = (ut8)((rem >> 8) & 0xff);
		der[i * 4 + 3] = (ut8)(rem & 0xff);
	}
	RzASN1Object *obj = rz_asn1_object_parse(der, der_len, 0);
	mu_assert_notnull(obj, "nested ASN.1 DER parsed up to default depth limit");
	mu_assert_eq(asn1_max_tree_depth(obj), RZ_ASN1_DEFAULT_MAX_DEPTH, "nested DER tree capped at RZ_ASN1_DEFAULT_MAX_DEPTH");
	char *s = rz_asn1_to_string(obj, 0);
	mu_assert_notnull(s, "nested ASN.1 DER to_string");
	free(s);
	RzStructuredData *sd = rz_asn1_to_structure(obj, false, 0);
	mu_assert_notnull(sd, "nested ASN.1 DER to_structure");
	rz_structured_data_free(sd);
	rz_asn1_object_free(obj);

	// Configurable lower depth (16 and 1) and render-time depth capping.
	obj = rz_asn1_object_parse(der, der_len, 16);
	mu_assert_notnull(obj, "nested ASN.1 DER parsed with custom lower depth");
	mu_assert_eq(asn1_max_tree_depth(obj), 16, "nested DER tree capped at custom depth 16");
	s = rz_asn1_to_string(obj, 3);
	mu_assert_notnull(s, "nested ASN.1 DER to_string with depth 3");
	mu_assert_notnull(strstr(s, ": 2: cons"), "to_string includes depth 2");
	mu_assert_null(strstr(s, ": 3: cons"), "to_string stops before depth 3");
	free(s);
	sd = rz_asn1_to_structure(obj, true, 3);
	mu_assert_notnull(sd, "nested ASN.1 DER to_structure with depth 3");
	rz_structured_data_free(sd);
	rz_asn1_object_free(obj);

	obj = rz_asn1_object_parse(der, der_len, 1);
	mu_assert_notnull(obj, "nested ASN.1 DER parsed with depth 1");
	mu_assert_eq(asn1_max_tree_depth(obj), 1, "depth 1 parses root object only");
	mu_assert_null(obj->list.objects, "depth 1 does not allocate children");
	rz_asn1_object_free(obj);

	// Configurable higher depth (> default 128) parses and renders past default.
	obj = rz_asn1_object_parse(der, der_len, 200);
	mu_assert_notnull(obj, "nested ASN.1 DER parsed with custom higher depth");
	mu_assert_eq(asn1_max_tree_depth(obj), 200, "nested DER tree expands to custom depth 200");
	s = rz_asn1_to_string(obj, 200);
	mu_assert_notnull(s, "nested ASN.1 DER to_string with depth 200");
	mu_assert_notnull(strstr(s, ":199: cons"), "to_string renders up to depth 199");
	free(s);
	sd = rz_asn1_to_structure(obj, true, 200);
	mu_assert_notnull(sd, "nested ASN.1 DER to_structure with depth 200");
	rz_structured_data_free(sd);
	rz_asn1_object_free(obj);
	free(der);

	// Deeply nested BER indefinite-length SEQUENCE (2000 levels) must not stack-overflow asn1_ber_indefinite.
	const ut32 ber_len = depth * 4;
	ut8 *ber = calloc(1, ber_len);
	mu_assert_notnull(ber, "alloc nested ber");
	for (ut32 i = 0; i < depth; i++) {
		ber[i * 2 + 0] = 0x30;
		ber[i * 2 + 1] = 0x80;
	}
	RzASN1Object *ber_hdr = rz_asn1_object_parse_header(ber, ber_len, 0);
	mu_assert_notnull(ber_hdr, "nested ASN.1 BER header parsed with default depth");
	rz_asn1_object_free(ber_hdr);
	ber_hdr = rz_asn1_object_parse_header(ber, ber_len, 16);
	mu_assert_notnull(ber_hdr, "nested ASN.1 BER header parsed with custom depth");
	rz_asn1_object_free(ber_hdr);

	RzASN1Object *ber_obj = rz_asn1_object_parse(ber, ber_len, 0);
	mu_assert_notnull(ber_obj, "nested ASN.1 BER parsed up to default depth limit");
	mu_assert_true(asn1_max_tree_depth(ber_obj) <= RZ_ASN1_DEFAULT_MAX_DEPTH, "nested BER tree capped at RZ_ASN1_DEFAULT_MAX_DEPTH");
	s = rz_asn1_to_string(ber_obj, 0);
	mu_assert_notnull(s, "nested ASN.1 BER to_string");
	free(s);
	sd = rz_asn1_to_structure(ber_obj, false, 0);
	mu_assert_notnull(sd, "nested ASN.1 BER to_structure");
	rz_structured_data_free(sd);
	rz_asn1_object_free(ber_obj);

	ber_obj = rz_asn1_object_parse(ber, ber_len, 16);
	mu_assert_notnull(ber_obj, "nested ASN.1 BER parsed with custom depth");
	mu_assert_true(asn1_max_tree_depth(ber_obj) <= 16, "nested BER tree capped at custom depth 16");
	rz_asn1_object_free(ber_obj);
	free(ber);

	// 1-level BER indefinite-length SEQUENCE with max_depth=1 still computes root length.
	const ut8 ber_single[] = { 0x30, 0x80, 0x05, 0x00, 0x00, 0x00 };
	ber_hdr = rz_asn1_object_parse_header(ber_single, sizeof(ber_single), 1);
	mu_assert_notnull(ber_hdr, "single BER indefinite header with depth 1");
	mu_assert_eq(ber_hdr->length, 4, "single BER indefinite header length");
	rz_asn1_object_free(ber_hdr);
	mu_end;
}

int all_tests() {
	mu_run_test(test_file_slurp);
	mu_run_test(test_leading_zeros);
	mu_run_test(test_path_prefix);
	mu_run_test(test_getopt_long_option);
	mu_run_test(test_getopt_reentrant);
	mu_run_test(test_path_normalize_expand);
	mu_run_test(test_protobuf_decode_malformed);
	mu_run_test(test_asn1_stringify_bits);
	mu_run_test(test_asn1_stringify_string_and_x509_params);
	mu_run_test(test_asn1_deep_nesting);
	return tests_passed != tests_run;
}

mu_main(all_tests)
