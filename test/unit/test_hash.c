// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_hash.h>
#include <rz_th.h>
#include "../../librz/hash/algorithms/crc/crca.h"
#include "minunit.h"

typedef struct {
	const ut8 *input;
	size_t input_size;
	const char *algo;
	const char *expected;
} hash_data_t;

typedef struct {
	const ut8 *input;
	size_t input_size;
	const ut8 *key;
	size_t key_size;
	const char *algo;
	const char *expected;
} hmac_data_t;

static hmac_data_t hmacs_to_test[] = {
#define INDATA(v, x) .v = (ut8 *)(x), .v##_size = (sizeof(x) - 1)
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "md4", .expected = "5110f44d655399f9e0e9bc0182eac2ff" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "md5", .expected = "d281b8d617a0917ba067048227a94833" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha1", .expected = "1c6989f139c68b7f55ecf88c4a288b6a45062894" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha256", .expected = "f44d2995b9a376a8bfa5250144e16970f0a4b11684c7dafd8b70718bcbd87bd9" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha384", .expected = "726c71ed3a2f057c71b4c8bc4e2b0c53fa16e93671c45bb9587eb3f30468c3b56b2fe8845e7acf2b49fc68f6e3942040" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha512", .expected = "610c4763276013ae15bdc3896cc9397027d3b69cd6b450e13a872c529750dd135e0ead3b23a3a4bde0e31d851eac33c0eb800dd9741235845c4ac1d8b51d6696" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-224", .expected = "1d6f2333df4a435fb48ddb6df3e81a613b8f0b348ea45da6a2465bf3" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-256", .expected = "742e23a9e17b9a712b283e2d280caa7d43c9e298656f37c4744096c194914614" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-384", .expected = "1285af685ffd58fd556260ce5efe4e72e8232abd293a3d46bedb1fc68f8562acd62f5929cfb833390a8499726416e5a4" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "sha3-512", .expected = "1919c4d0c58ab2375dc9b5aa8170a026db42e15b7d32cd89e3d55f302ddff13913c51fa99b715f7caa8bdb35eb504bbaa60041f0b4ae834648f398a0fd82a74c" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "keccak-256", .expected = "5f606149b835b63bd33aba780307a8e1e50e7639632889b53af007eee5da2e4e" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "keccak-384", .expected = "bd32febc09355ac121869071c0c7430f8439d6f1b8ceb61e7f63e9b44416d0cced61dc48859da85cb1f33de8c69464c7" },
	{ INDATA(input, "HelloWorld"), INDATA(key, "SuperSecretKeyWithSoManyWordsThatCouldBeBad"), .algo = "keccak-512", .expected = "405a62c2b44156181c8a786a8b7758039f962adb70df5b88061c429856c210373ec9adfae0b7968b4c2d0c87ca6dfe1cd972eae45f765507752e09855b934bb6" },
#undef INDATA
};

static hash_data_t hashes_to_test[] = {
#define INDATA(x) .input = (ut8 *)(x), .input_size = (sizeof(x) - 1)
	{ INDATA("password"), .algo = "md2", .expected = "f03881a88c6e39135f0ecc60efd609b9" },
	{ INDATA("password"), .algo = "md4", .expected = "8a9d093f14f8701df17732b2bb182c74" },
	{ INDATA("password"), .algo = "md5", .expected = "5f4dcc3b5aa765d61d8327deb882cf99" },
	{ INDATA("password"), .algo = "sha1", .expected = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8" },
	{ INDATA("password"), .algo = "sha256", .expected = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8" },
	{ INDATA("password"), .algo = "sha384", .expected = "a8b64babd0aca91a59bdbb7761b421d4f2bb38280d3a75ba0f21f2bebc45583d446c598660c94ce680c47d19c30783a7" },
	{ INDATA("password"), .algo = "sha512", .expected = "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86" },
	{ INDATA("password"), .algo = "sha3-224", .expected = "c3f847612c3780385a859a1993dfd9fe7c4e6d7f477148e527e9374c" },
	{ INDATA("password"), .algo = "sha3-256", .expected = "c0067d4af4e87f00dbac63b6156828237059172d1bbeac67427345d6a9fda484" },
	{ INDATA("password"), .algo = "sha3-384", .expected = "9c1565e99afa2ce7800e96a73c125363c06697c5674d59f227b3368fd00b85ead506eefa90702673d873cb2c9357eafc" },
	{ INDATA("password"), .algo = "sha3-512", .expected = "e9a75486736a550af4fea861e2378305c4a555a05094dee1dca2f68afea49cc3a50e8de6ea131ea521311f4d6fb054a146e8282f8e35ff2e6368c1a62e909716" },
	{ INDATA("password"), .algo = "murmur3-x86-32", .expected = "7cc00d26" },
	{ INDATA("password"), .algo = "murmur3-x86-128", .expected = "695a03df695a03df5bcfb52d38c8196c" },
	{ INDATA("password"), .algo = "murmur3-x64-128", .expected = "4f345112bc5a9590d5bd0cde2957bf46" },
	{ INDATA("password"), .algo = "keccak-256", .expected = "b68fe43f0d1a0d7aef123722670be50268e15365401c442f8806ef83b612976b" },
	{ INDATA("password"), .algo = "keccak-384", .expected = "e0779e9bb200a589bc70e499a9f7db1006e181519394990ef41800bebe452c23b4a8372fd89df8d5e0d951af240be7bc" },
	{ INDATA("password"), .algo = "keccak-512", .expected = "a6818b8188b36c44d17784c5551f63accc5deaf8786f9d0ad1ae3cd8d887cbab4f777286dbb315fb14854c8774dc0d10b5567e4a705536cc2a1d61ec0a16a7a6" },
	{ INDATA("password"), .algo = "shake-128", .expected = "0ac28ef634f3a8415ae5ef6e614bf11f1a18df4d1fa05a4dd1e6a0acd93bfc57" },
	{ INDATA("password"), .algo = "shake-256", .expected = "a5ee08f8e3abe7d592f6de77f1d3298a1149eba68b97f091c90b7736a1be63ab2d425f94c5346cac64807f20f654c5ad9063a4d12902c5e45533491215754883" },
	{ INDATA("password"), .algo = "sm3", .expected = "08594e140bcc046e345325435218f67a85c38c63de6443b197b544d70ee62f26" },
	{ INDATA("password"), .algo = "blake3", .expected = "7f2611ba158b6dcea4a69c229c303358c5e04493abeadee106a4bfa464d55787" },
	{ INDATA("password"), .algo = "blake2b", .expected = "7c863950ac93c93692995e4732ce1e1466ad74a775352ffbaaf2a4a4ce9b549d0b414a1f3150452be6c7c72c694a7cb46f76452917298d33e67611f0a42addb8" },
	{ INDATA("password"), .algo = "blake2bp", .expected = "080da63448654deb2826ef1ba1d64757a86f4c244f2133b5d6d8f469d002817c13b84f8f13267a7e184e7376e4ba5474fe7d54d9c3f673db98082d3a474f7841" },
	{ INDATA("password"), .algo = "blake2xb", .expected = "67847f0ef823e963181c83c5e509d951eb4a1a913630712669305358e870af17e414adcd1c008c74d22df605f3cd62a754dfd89686685391a0ed00b955666b7f" },
	{ INDATA("password"), .algo = "blake2s", .expected = "4c81099df884bd6e14a639d648bccd808512e48af211ae4f44d545ea6d5e5f2b" },
	{ INDATA("password"), .algo = "blake2sp", .expected = "6aa61cf2fe9824e67d30317c353e4b6f9ecd6203db5b7679c9a1ceaab787f1b8" },
	{ INDATA("password"), .algo = "blake2xs", .expected = "666e7dfa9ce67d0b762f8abb4a66d361d744682f8df50d37cdb62ee469ad9b55" },
	{ INDATA("password"), .algo = "fletcher8", .expected = "76" },
	{ INDATA("password"), .algo = "fletcher16", .expected = "7698" },
	{ INDATA("password"), .algo = "fletcher32", .expected = "cda87d23" },
	{ INDATA("password"), .algo = "fletcher64", .expected = "e7d0e5d75732594b" },
	{ INDATA("password"), .algo = "fnv1a", .expected = "364b5f18" },
	{ INDATA("password"), .algo = "jenkins", .expected = "08d63509" },
	{ INDATA("password"), .algo = "adler32", .expected = "7403910f" },
	{ INDATA("password"), .algo = "crc8smbus", .expected = "4f" },
	{ INDATA("password"), .algo = "crc8cdma2000", .expected = "d6" },
	{ INDATA("password"), .algo = "crc8darc", .expected = "57" },
	{ INDATA("password"), .algo = "crc8dvbs2", .expected = "b0" },
	{ INDATA("password"), .algo = "crc8ebu", .expected = "ff" },
	{ INDATA("password"), .algo = "crc8icode", .expected = "8e" },
	{ INDATA("password"), .algo = "crc8itu", .expected = "1a" },
	{ INDATA("password"), .algo = "crc8maxim", .expected = "b5" },
	{ INDATA("password"), .algo = "crc8rohc", .expected = "f1" },
	{ INDATA("password"), .algo = "crc8wcdma", .expected = "ad" },
	{ INDATA("password"), .algo = "crc15can", .expected = "2dbc" },
	{ INDATA("password"), .algo = "crc16", .expected = "c877" },
	{ INDATA("password"), .algo = "crc16citt", .expected = "147a" },
	{ INDATA("password"), .algo = "crc16usb", .expected = "3cc8" },
	{ INDATA("password"), .algo = "crc16hdlc", .expected = "55a1" },
	{ INDATA("password"), .algo = "crc16augccitt", .expected = "c47d" },
	{ INDATA("password"), .algo = "crc16buypass", .expected = "7e5b" },
	{ INDATA("password"), .algo = "crc16cdma2000", .expected = "c1f8" },
	{ INDATA("password"), .algo = "crc16dds110", .expected = "70bb" },
	{ INDATA("password"), .algo = "crc16dectr", .expected = "c868" },
	{ INDATA("password"), .algo = "crc16dectx", .expected = "c869" },
	{ INDATA("password"), .algo = "crc16dnp", .expected = "8237" },
	{ INDATA("password"), .algo = "crc16en13757", .expected = "17f7" },
	{ INDATA("password"), .algo = "crc16genibus", .expected = "eb85" },
	{ INDATA("password"), .algo = "crc16maxim", .expected = "3788" },
	{ INDATA("password"), .algo = "crc16mcrf4xx", .expected = "aa5e" },
	{ INDATA("password"), .algo = "crc16riello", .expected = "8b92" },
	{ INDATA("password"), .algo = "crc16t10dif", .expected = "fe6b" },
	{ INDATA("password"), .algo = "crc16teledisk", .expected = "06b3" },
	{ INDATA("password"), .algo = "crc16tms37157", .expected = "d6a5" },
	{ INDATA("password"), .algo = "crca", .expected = "83e8" },
	{ INDATA("password"), .algo = "crc16kermit", .expected = "d6d2" },
	{ INDATA("password"), .algo = "crc16modbus", .expected = "c337" },
	{ INDATA("password"), .algo = "crc16x25", .expected = "55a1" },
	{ INDATA("password"), .algo = "crc16xmodem", .expected = "2544" },
	{ INDATA("password"), .algo = "crc24", .expected = "00c0b593" },
	{ INDATA("password"), .algo = "crc32", .expected = "35c246d5" },
	{ INDATA("password"), .algo = "crc32ecma267", .expected = "c052c9e1" },
	{ INDATA("password"), .algo = "crc32c", .expected = "7c3e8628" },
	{ INDATA("password"), .algo = "crc32bzip2", .expected = "4fa7edbb" },
	{ INDATA("password"), .algo = "crc32d", .expected = "e9eca318" },
	{ INDATA("password"), .algo = "crc32mpeg2", .expected = "b0581244" },
	{ INDATA("password"), .algo = "crc32posix", .expected = "26a356e2" },
	{ INDATA("password"), .algo = "crc32q", .expected = "6f0ccd44" },
	{ INDATA("password"), .algo = "crc32jamcrc", .expected = "ca3db92a" },
	{ INDATA("password"), .algo = "crc32xfer", .expected = "d393113f" },
	{ INDATA("password"), .algo = "crc64", .expected = "d58a75cf65cbba3c" },
	{ INDATA("password"), .algo = "crc64ecma182", .expected = "d58a75cf65cbba3c" },
	{ INDATA("password"), .algo = "crc64we", .expected = "d6d9348dc305ec51" },
	{ INDATA("password"), .algo = "crc64xz", .expected = "973e3e8df55a98d9" },
	{ INDATA("password"), .algo = "crc64iso", .expected = "f07dcc2aac6c740e" },
	{ INDATA("password"), .algo = "xor8", .expected = "1f" },
	{ INDATA("password"), .algo = "xor16", .expected = "740f" },
	{ INDATA("password"), .algo = "xxhash32", .expected = "ed6c6c10" },
	{ INDATA("password"), .algo = "xxhash64", .expected = "90007daf3980ef1f" },
	{ INDATA("password"), .algo = "parity", .expected = "01" },
	{ INDATA("password"), .algo = "entropy", .expected = "2.75000000" },
	{ INDATA("password"), .algo = "entropy_fract", .expected = "0.91666667" },
	{ INDATA("abcdefgh"), .algo = "temperature", .expected = "1.00000000" },
	{ INDATA("a"), .algo = "temperature", .expected = "0.00000000" },
	{ INDATA("password"), .algo = "chisquare", .expected = "312.00000000" },
	{ INDATA("admin"), .algo = "chisquare", .expected = "251.00000000" },
	{ INDATA("password"), .algo = "ioc", .expected = "0.03571429" },
	{ INDATA("admin"), .algo = "ioc", .expected = "0.00000000" },
	{ INDATA("password"), .algo = "minentropy", .expected = "2.00000000" },
	{ INDATA("admin"), .algo = "minentropy", .expected = "2.32192809" },
	{ INDATA("password"), .algo = "serialcorr", .expected = "-0.16463233" },
	{ INDATA("admin"), .algo = "serialcorr", .expected = "-0.18296530" }
#undef INDATA
};

bool test_message_digest_configure() {
	bool boolean;
	RzHashCfg *md = NULL;
	RzHash *rh = rz_hash_new();

	md = rz_hash_cfg_new(rh);
	mu_assert_notnull(md, "rz_hash_cfg_new");

	boolean = rz_hash_cfg_configure(md, "gibberish");
	mu_assert_false(boolean, "rz_hash_cfg_configure 'gibberish'");

	boolean = rz_hash_cfg_configure(md, "");
	mu_assert_false(boolean, "rz_hash_cfg_configure ''");

	boolean = rz_hash_cfg_configure(md, "md5");
	mu_assert_true(boolean, "rz_hash_cfg_configure 'md5'");

	boolean = rz_hash_cfg_configure(md, "sha1");
	mu_assert_true(boolean, "rz_hash_cfg_configure 'sha1'");

	boolean = rz_hash_cfg_configure(md, "sha1");
	mu_assert_false(boolean, "rz_hash_cfg_configure 'sha1' again");

	boolean = rz_hash_cfg_configure(md, "all");
	mu_assert_false(boolean, "rz_hash_cfg_configure can't configure 'all' when other algos has been configured");

	rz_hash_cfg_free(md);

	md = rz_hash_cfg_new_with_algo2(rh, "gibberish");
	mu_assert_null(md, "rz_hash_cfg_new_with_algo2 with gibberish algo");

	md = rz_hash_cfg_new_with_algo2(rh, "");
	mu_assert_null(md, "rz_hash_cfg_new_with_algo2 with '' algo");

	rz_hash_free(rh);
	mu_end;
}

bool test_message_digest_hmac_stringified() {
	char message[256];
	char *result = NULL;
	bool boolean;
	RzHashSize size;
	RzHashCfg *md = NULL;
	RzHash *rh = rz_hash_new();

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hmacs_to_test); ++i) {
		hmac_data_t *hd = &hmacs_to_test[i];

		md = rz_hash_cfg_new_with_algo(rh, hd->algo, hd->key, hd->key_size);
		snprintf(message, sizeof(message), "rz_hash_cfg_new_with_algo hmac-%s digest", hd->algo);
		mu_assert_notnull(md, message);

		boolean = rz_hash_cfg_update(md, hd->input, hd->input_size);
		snprintf(message, sizeof(message), "rz_hash_cfg_update hmac-%s digest", hd->algo);
		mu_assert_true(boolean, message);

		boolean = rz_hash_cfg_final(md);
		snprintf(message, sizeof(message), "rz_hash_cfg_final hmac-%s digest", hd->algo);
		mu_assert_true(boolean, message);

		result = rz_hash_cfg_get_result_string(md, hd->algo, &size, false);
		snprintf(message, sizeof(message), "rz_hash_cfg_get_result_string hmac-%s digest", hd->algo);
		mu_assert_streq(result, hd->expected, message);

		free(result);
		result = NULL;
		rz_hash_cfg_free(md);
	}
	free(result);
	rz_hash_free(rh);

	mu_end;
}

bool test_message_digest_api_stringified() {
	char message[256];
	char *result = NULL;
	bool boolean;
	RzHashSize size;
	RzHashCfg *md = NULL;
	RzHash *rh = rz_hash_new();

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hashes_to_test); ++i) {
		hash_data_t *hd = &hashes_to_test[i];

		md = rz_hash_cfg_new_with_algo2(rh, hd->algo);
		snprintf(message, sizeof(message), "rz_hash_cfg_new_with_algo %s digest", hd->algo);
		mu_assert_notnull(md, message);

		boolean = rz_hash_cfg_update(md, hd->input, hd->input_size);
		snprintf(message, sizeof(message), "rz_hash_cfg_update %s digest", hd->algo);
		mu_assert_true(boolean, message);

		boolean = rz_hash_cfg_final(md);
		snprintf(message, sizeof(message), "rz_hash_cfg_final %s digest", hd->algo);
		mu_assert_true(boolean, message);

		result = rz_hash_cfg_get_result_string(md, hd->algo, &size, false);
		snprintf(message, sizeof(message), "rz_hash_cfg_get_result_string %s digest", hd->algo);
		mu_assert_streq(result, hd->expected, message);

		free(result);
		result = NULL;
		rz_hash_cfg_free(md);
	}
	free(result);
	rz_hash_free(rh);

	mu_end;
}

bool test_message_digest_small_block_stringified() {
	char message[256];
	char *result = NULL;
	RzHashSize size;
	RzHash *rh = rz_hash_new();

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hashes_to_test); ++i) {
		hash_data_t *hd = &hashes_to_test[i];
		snprintf(message, sizeof(message), "calculate %s digest", hd->algo);
		result = rz_hash_cfg_calculate_small_block_string(rh, hd->algo, hd->input, hd->input_size, &size, false);
		mu_assert_streq(result, hd->expected, message);
		free(result);
		result = NULL;
	}
	free(result);
	rz_hash_free(rh);

	mu_end;
}

bool test_shake_edge_cases() {
	RzHash *rh = rz_hash_new();
	mu_assert_notnull(rh, "rz_hash_new");

	{
		ut8 data[170];
		for (size_t i = 0; i < 170; i++) {
			data[i] = (ut8)i;
		}

		RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, "shake-128");
		mu_assert_notnull(md, "shake-128 cfg");
		rz_hash_cfg_update(md, data, 3);
		rz_hash_cfg_update(md, data + 3, 2);
		rz_hash_cfg_update(md, data + 5, 6);
		rz_hash_cfg_update(md, data + 11, 152);
		rz_hash_cfg_update(md, data + 163, 6);
		rz_hash_cfg_update(md, data + 169, 1);
		rz_hash_cfg_final(md);

		RzHashCfg *md_ref = rz_hash_cfg_new_with_algo2(rh, "shake-128");
		mu_assert_notnull(md_ref, "shake-128 ref cfg");
		rz_hash_cfg_update(md_ref, data, 170);
		rz_hash_cfg_final(md_ref);

		RzHashSize size, size_ref;
		char *res = rz_hash_cfg_get_result_string(md, "shake-128", &size, false);
		char *res_ref = rz_hash_cfg_get_result_string(md_ref, "shake-128", &size_ref, false);
		mu_assert_streq(res, res_ref, "shake-128 chunked matches reference");

		free(res);
		free(res_ref);
		rz_hash_cfg_free(md);
		rz_hash_cfg_free(md_ref);
	}

	{
		ut8 data[138];
		for (size_t i = 0; i < 138; i++) {
			data[i] = (ut8)i;
		}

		RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, "shake-256");
		mu_assert_notnull(md, "shake-256 cfg");
		rz_hash_cfg_update(md, data, 3);
		rz_hash_cfg_update(md, data + 3, 2);
		rz_hash_cfg_update(md, data + 5, 6);
		rz_hash_cfg_update(md, data + 11, 120);
		rz_hash_cfg_update(md, data + 131, 6);
		rz_hash_cfg_update(md, data + 137, 1);
		rz_hash_cfg_final(md);

		RzHashCfg *md_ref = rz_hash_cfg_new_with_algo2(rh, "shake-256");
		mu_assert_notnull(md_ref, "shake-256 ref cfg");
		rz_hash_cfg_update(md_ref, data, 138);
		rz_hash_cfg_final(md_ref);

		RzHashSize size, size_ref;
		char *res = rz_hash_cfg_get_result_string(md, "shake-256", &size, false);
		char *res_ref = rz_hash_cfg_get_result_string(md_ref, "shake-256", &size_ref, false);
		mu_assert_streq(res, res_ref, "shake-256 chunked matches reference");

		free(res);
		free(res_ref);
		rz_hash_cfg_free(md);
		rz_hash_cfg_free(md_ref);
	}

	rz_hash_free(rh);
	mu_end;
}

bool test_crc_table_streaming(void) {
	ut8 data[512];
	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = (ut8)(i * 37 + 13);
	}
	const size_t chunks[] = { 1, 31, 32, 0, 17, 255, 176 };
	RzHash *rh = rz_hash_new();
	mu_assert_notnull(rh, "rz_hash_new");

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hashes_to_test); i++) {
		const char *algo = hashes_to_test[i].algo;
		if (!rz_str_startswith(algo, "crc")) {
			continue;
		}
		RzHashCfg *md_byte = rz_hash_cfg_new_with_algo2(rh, algo);
		RzHashCfg *md_bulk = rz_hash_cfg_new_with_algo2(rh, algo);
		RzHashCfg *md_mix = rz_hash_cfg_new_with_algo2(rh, algo);
		mu_assert_notnull(md_byte, algo);
		mu_assert_notnull(md_bulk, algo);
		mu_assert_notnull(md_mix, algo);

		for (size_t j = 0; j < sizeof(data); j++) {
			mu_assert_true(rz_hash_cfg_update(md_byte, &data[j], 1), algo);
		}
		mu_assert_true(rz_hash_cfg_update(md_bulk, data, sizeof(data)), algo);
		size_t off = 0;
		for (size_t c = 0; c < RZ_ARRAY_SIZE(chunks); c++) {
			mu_assert_true(rz_hash_cfg_update(md_mix, data + off, chunks[c]), algo);
			off += chunks[c];
		}
		mu_assert_eq(off, sizeof(data), "chunk sum");
		mu_assert_true(rz_hash_cfg_final(md_byte), algo);
		mu_assert_true(rz_hash_cfg_final(md_bulk), algo);
		mu_assert_true(rz_hash_cfg_final(md_mix), algo);

		RzHashSize sz_byte, sz_bulk, sz_mix;
		char *s_byte = rz_hash_cfg_get_result_string(md_byte, algo, &sz_byte, false);
		char *s_bulk = rz_hash_cfg_get_result_string(md_bulk, algo, &sz_bulk, false);
		char *s_mix = rz_hash_cfg_get_result_string(md_mix, algo, &sz_mix, false);
		mu_assert_streq(s_bulk, s_byte, algo);
		mu_assert_streq(s_mix, s_byte, algo);

		free(s_byte);
		free(s_bulk);
		free(s_mix);
		rz_hash_cfg_free(md_byte);
		rz_hash_cfg_free(md_bulk);
		rz_hash_cfg_free(md_mix);
	}
	rz_hash_free(rh);
	mu_end;
}

bool test_crc_reuse_and_uninit(void) {
	ut8 data[512];
	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = (ut8)(i * 37 + 13);
	}
	RzHash *rh = rz_hash_new();
	mu_assert_notnull(rh, "rz_hash_new");

	for (size_t i = 0; i < RZ_ARRAY_SIZE(hashes_to_test); i++) {
		const hash_data_t *hd = &hashes_to_test[i];
		const char *algo = hd->algo;
		if (!rz_str_startswith(algo, "crc")) {
			continue;
		}
		const RzHashPlugin *plugin = rz_hash_plugin_by_name(rh, algo);
		mu_assert_notnull(plugin, algo);

		void *ctx = plugin->context_new();
		mu_assert_notnull(ctx, algo);
		RzHashSize dgst_sz = plugin->digest_size(ctx);
		mu_assert_true(dgst_sz > 0 && dgst_sz <= 8, algo);
		const utcrc *first_table = ((RzCrc *)ctx)->table;
		mu_assert_notnull(first_table, algo);

		ut8 dgst_short[8] = { 0 };
		ut8 dgst_long[8] = { 0 };
		ut8 dgst_short2[8] = { 0 };
		char hex[17] = { 0 };

		// Cycle 1: short input (< 32 bytes) on reused plugin context
		mu_assert_true(plugin->init(ctx), algo);
		mu_assert_ptreq(((RzCrc *)ctx)->table, first_table, algo);
		mu_assert_true(plugin->update(ctx, hd->input, hd->input_size), algo);
		mu_assert_true(plugin->final(ctx, dgst_short), algo);
		rz_hex_bin2str(dgst_short, (int)dgst_sz, hex);
		mu_assert_streq(hex, hd->expected, algo);

		// Cycle 2: long input (512 bytes) on same plugin context
		mu_assert_true(plugin->init(ctx), algo);
		mu_assert_ptreq(((RzCrc *)ctx)->table, first_table, algo);
		mu_assert_true(plugin->update(ctx, data, sizeof(data)), algo);
		mu_assert_true(plugin->final(ctx, dgst_long), algo);

		// Cycle 3: short input again proves state resets cleanly while table stays cached
		mu_assert_true(plugin->init(ctx), algo);
		mu_assert_ptreq(((RzCrc *)ctx)->table, first_table, algo);
		mu_assert_true(plugin->update(ctx, hd->input, hd->input_size), algo);
		mu_assert_true(plugin->final(ctx, dgst_short2), algo);
		mu_assert_memeq(dgst_short2, dgst_short, dgst_sz, algo);
		plugin->context_free(ctx);

		// Repeated rz_hash_cfg_init/update/final on the same RzHashCfg
		RzHashCfg *md = rz_hash_cfg_new_with_algo2(rh, algo);
		mu_assert_notnull(md, algo);
		mu_assert_true(rz_hash_cfg_update(md, data, sizeof(data)), algo);
		mu_assert_true(rz_hash_cfg_final(md), algo);
		RzHashSize cfg_sz = 0;
		const ut8 *cfg_res = rz_hash_cfg_get_result(md, algo, &cfg_sz);
		mu_assert_notnull(cfg_res, algo);
		mu_assert_eq(cfg_sz, dgst_sz, algo);
		mu_assert_memeq(cfg_res, dgst_long, dgst_sz, algo);

		mu_assert_true(rz_hash_cfg_init(md), algo);
		mu_assert_true(rz_hash_cfg_update(md, hd->input, hd->input_size), algo);
		mu_assert_true(rz_hash_cfg_final(md), algo);
		char *cfg_str = rz_hash_cfg_get_result_string(md, algo, NULL, false);
		mu_assert_streq(cfg_str, hd->expected, algo);
		free(cfg_str);
		rz_hash_cfg_free(md);

		// Stack-allocated poisoned RzCrc structs (non-zero garbage simulating uninitialized stack)
		RzCrc stack_ctx;
		ut8 dgst_stack[8] = { 0 };
		memset(&stack_ctx, 0xaa, sizeof(stack_ctx));
		mu_assert_true(plugin->init(&stack_ctx), algo);
		mu_assert_ptreq(stack_ctx.table, first_table, algo);
		mu_assert_true(plugin->update(&stack_ctx, data, sizeof(data)), algo);
		mu_assert_true(plugin->final(&stack_ctx, dgst_stack), algo);
		mu_assert_memeq(dgst_stack, dgst_long, dgst_sz, algo);

		memset(&stack_ctx, 0xff, sizeof(stack_ctx));
		mu_assert_true(plugin->init(&stack_ctx), algo);
		mu_assert_ptreq(stack_ctx.table, first_table, algo);
		mu_assert_true(plugin->update(&stack_ctx, hd->input, hd->input_size), algo);
		mu_assert_true(plugin->final(&stack_ctx, dgst_stack), algo);
		mu_assert_memeq(dgst_stack, dgst_short, dgst_sz, algo);

		// Verify bit-by-bit fallback (table == NULL) matches cached table across all presets
		ut8 dgst_bit[8] = { 0 };
		mu_assert_true(plugin->init(&stack_ctx), algo);
		stack_ctx.table = NULL;
		mu_assert_true(plugin->update(&stack_ctx, data, 0), algo);
		mu_assert_true(plugin->update(&stack_ctx, data, sizeof(data)), algo);
		mu_assert_true(plugin->final(&stack_ctx, dgst_bit), algo);
		mu_assert_memeq(dgst_bit, dgst_long, dgst_sz, algo);

		// Verify small_block (internal stack RzCrc) on 512-byte input
		ut8 *sb_dgst = NULL;
		RzHashSize sb_sz = 0;
		mu_assert_true(plugin->small_block(data, sizeof(data), &sb_dgst, &sb_sz), algo);
		mu_assert_notnull(sb_dgst, algo);
		mu_assert_eq(sb_sz, dgst_sz, algo);
		mu_assert_memeq(sb_dgst, dgst_long, dgst_sz, algo);
		free(sb_dgst);
	}

	rz_hash_free(rh);
	mu_end;
}

typedef struct {
	const RzHash *rh;
	bool ok;
} CrcThreadCtx;

static void *crc_thread_worker(void *user) {
	CrcThreadCtx *tctx = (CrcThreadCtx *)user;
	static const char *algos[] = { "crc8smbus", "crc15can", "crc16", "crc24", "crc32", "crc64xz" };
	static const char *expected[] = { "4f", "2dbc", "c877", "00c0b593", "35c246d5", "973e3e8df55a98d9" };
	const ut8 input[] = "password";
	bool ok = true;

	for (size_t iter = 0; iter < 16 && ok; iter++) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(algos) && ok; i++) {
			const RzHashPlugin *plugin = rz_hash_plugin_by_name(tctx->rh, algos[i]);
			if (!plugin) {
				ok = false;
				break;
			}
			RzCrc stack_ctx;
			memset(&stack_ctx, 0x55, sizeof(stack_ctx));
			ut8 dgst[8] = { 0 };
			char hex[17] = { 0 };
			if (!plugin->init(&stack_ctx) ||
				!plugin->update(&stack_ctx, input, sizeof(input) - 1) ||
				!plugin->final(&stack_ctx, dgst)) {
				ok = false;
				break;
			}
			RzHashSize sz = plugin->digest_size(&stack_ctx);
			if (sz == 0 || sz > sizeof(dgst)) {
				ok = false;
				break;
			}
			rz_hex_bin2str(dgst, (int)sz, hex);
			if (strcmp(hex, expected[i]) != 0) {
				ok = false;
				break;
			}
		}
	}
	tctx->ok = ok;
	return NULL;
}

bool test_crc_multithreaded(void) {
	RzHash *rh = rz_hash_new();
	mu_assert_notnull(rh, "rz_hash_new");

	CrcThreadCtx ctxs[4];
	RzThread *threads[4] = { NULL };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(threads); i++) {
		ctxs[i].rh = rh;
		ctxs[i].ok = false;
		threads[i] = rz_th_new(crc_thread_worker, &ctxs[i]);
		mu_assert_notnull(threads[i], "rz_th_new");
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(threads); i++) {
		mu_assert_true(rz_th_wait(threads[i]), "rz_th_wait");
		rz_th_free(threads[i]);
		mu_assert_true(ctxs[i].ok, "worker crc check");
	}

	rz_hash_free(rh);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_crc_multithreaded);
	mu_run_test(test_message_digest_configure);
	mu_run_test(test_message_digest_api_stringified);
	mu_run_test(test_message_digest_hmac_stringified);
	mu_run_test(test_message_digest_small_block_stringified);
	mu_run_test(test_shake_edge_cases);
	mu_run_test(test_crc_table_streaming);
	mu_run_test(test_crc_reuse_and_uninit);
	return tests_passed != tests_run;
}

mu_main(all_tests)
