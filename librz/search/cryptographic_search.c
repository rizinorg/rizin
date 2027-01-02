// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_search.h>
#include <rz_vector.h>
#include <rz_util.h>

#include "search_internal.h"

#include "cryptographic_search_aes.c"
#include "cryptographic_search_sm4.c"
#include "cryptographic_search_pki.c"
#include "cryptographic_search_x509.c"
#include "cryptographic_search_pgp.c"
#include "cryptographic_search_constants.c"

typedef RzSearchHit *(*CryptographicCallback)(ut64 address, const ut8 *buffer, size_t size);

typedef struct cryptographic_method_t {
	const char *name;
	CryptographicCallback find;
	size_t max_element_size;
} CryptographicMethod;

typedef struct cryptographic_search_ctx_t {
	RzPVector /*<void *>*/ *methods;
	CryptoConstantsIndex *constants_idx;
	size_t max_element_size;
} CryptographicSearchCtx;

static CryptographicMethod cryptographic_methods[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ENUM_SIZE] = {
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128] = { "aes128", aes_128_find, AES128_SEARCH_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_192] = { "aes192", aes_192_find, AES192_SEARCH_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_256] = { "aes256", aes_256_find, AES256_SEARCH_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_SM4_BE] = { "sm4be", sm4_be_find, SM4_SEARCH_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_SM4_LE] = { "sm4le", sm4_le_find, SM4_SEARCH_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA] = { "rsa", rsa_find, PKI_RSA_MAX_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ECC] = { "ecc", ecc_find, PKI_ECC_MAX_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_PKCS8_PRIVKEY] = { "pkcs8_pkey", pkcs8_privkey_find, PKI_PKCS8_MAX_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_X509] = { "x509", x509_find, X509_SEARCH_MAX_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_PGP] = { "pgp", pgp_find, PGP_SEARCH_MAX_LENGTH },
	[RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS] = { "constants", NULL, 0 },
};

static void cryptographic_search_ctx_free(void *user) {
	if (!user) {
		return;
	}
	CryptographicSearchCtx *ctx = (CryptographicSearchCtx *)user;
	rz_pvector_free(ctx->methods);
	crypto_constants_index_free(ctx->constants_idx);
	free(ctx);
}

static bool cryptographic_add_constants(CryptographicSearchCtx *ctx) {
	if (ctx->constants_idx) {
		RZ_LOG_WARN("search: constants already in cryptographic search collection!\n");
		return true;
	}
	ctx->constants_idx = crypto_constants_index_new();
	if (!ctx->constants_idx) {
		RZ_LOG_ERROR("search: failed to initialize cryptographic constants index\n");
		return false;
	}
	ctx->max_element_size = RZ_MAX(ctx->max_element_size, ctx->constants_idx->max_len);
	return true;
}

static bool cryptographic_push_hit(RzSearchFindOpt *fopts, RzThreadQueue /*<RzSearchHit *>*/ *hits,
	size_t *n_hits, size_t *match_len, RzSearchHit *hit) {
	if (!rz_th_queue_push(hits, hit, true)) {
		rz_search_hit_free(hit);
		return false;
	}
	(*n_hits)++;
	if (!fopts->match_overlap) {
		*match_len = RZ_MIN(*match_len, hit->size);
	}
	return true;
}

RZ_API bool rz_search_collection_cryptographic_name_to_type(RZ_NONNULL const char *name, RzSearchCollectionCryptographicType *type) {
	rz_return_val_if_fail(name && type, false);

	if (RZ_STR_ISEMPTY(name)) {
		return false;
	}

	for (RzSearchCollectionCryptographicType mtype = 0; mtype < RZ_ARRAY_SIZE(cryptographic_methods); ++mtype) {
		const char *mname = cryptographic_methods[mtype].name;
		if (rz_str_casecmp(name, mname)) {
			continue;
		}
		*type = mtype;
		return true;
	}
	return false;
}

static bool cryptographic_find(RzSearchFindOpt *fopts, void *user, ut64 address, const RzBuffer *buffer,
	RZ_OUT RzThreadQueue /*<RzSearchHit *>*/ *hits, RZ_OUT size_t *n_hits) {
	CryptographicSearchCtx *ctx = (CryptographicSearchCtx *)user;

	ut64 n_bytes = 0;
	// Remove const classifier. Because the buffer API is not constified, unfortunately.
	const ut8 *bytes = rz_buf_get_whole_hot_paths((RzBuffer *)buffer, &n_bytes);

	RzSearchHit *hit = NULL;
	CryptographicCallback find_cb = NULL;
	void **it;

	*n_hits = 0;
	for (size_t offset = 0; offset < n_bytes;) {
		if (fopts->alignment > 1 && rz_mem_align_padding(address + offset, fopts->alignment) != 0) {
			// Match has not the correct alignment in memory.
			offset += rz_mem_align_padding(address + offset, fopts->alignment);
			continue;
		}
		size_t leftovers = n_bytes - offset;
		size_t match_len = SIZE_MAX;
		rz_pvector_foreach (ctx->methods, it) {
			find_cb = (CryptographicCallback)*it;
			hit = find_cb(address + offset, bytes + offset, leftovers);
			if (!hit) {
				continue;
			}
			if (!cryptographic_push_hit(fopts, hits, n_hits, &match_len, hit)) {
				return false;
			}
			if (!fopts->match_overlap) {
				break;
			}
		}
		if (ctx->constants_idx && (fopts->match_overlap || match_len == SIZE_MAX)) {
			hit = constants_find(ctx->constants_idx, address + offset, bytes + offset, leftovers);
			if (hit && !cryptographic_push_hit(fopts, hits, n_hits, &match_len, hit)) {
				return false;
			}
		}
		if (fopts->match_overlap || !match_len || match_len >= n_bytes) {
			offset++;
		} else {
			offset += match_len;
		}
	}
	return true;
}

static bool cryptographic_is_empty(void *user) {
	CryptographicSearchCtx *ctx = (CryptographicSearchCtx *)user;
	return rz_pvector_empty(ctx->methods) && !ctx->constants_idx;
}

/**
 * \brief      Allocates and initialize a pkey RzSearchCollection
 *
 * \return     On success returns a valid pointer, otherwise NULL
 */
RZ_API RZ_OWN RzSearchCollection *rz_search_collection_cryptographic() {
	CryptographicSearchCtx *ctx = RZ_NEW0(CryptographicSearchCtx);
	if (!ctx) {
		RZ_LOG_ERROR("search: cannot allocate internal data for cryptographic search collection\n");
		return NULL;
	}
	ctx->methods = rz_pvector_new(NULL);
	if (!ctx->methods) {
		free(ctx);
		RZ_LOG_ERROR("search: cannot allocate internal data for cryptographic search collection\n");
		return NULL;
	}

	return rz_search_collection_new_bytes_space(cryptographic_find, cryptographic_is_empty, cryptographic_search_ctx_free, ctx);
}

/**
 * \brief      Adds a new cryptographic method into a cryptographic RzSearchCollection.
 *
 * \param[in]  col   The RzSearchCollection to use.
 * \param[in]  type  The cryptographic method to add.
 *
 * \return     On success returns true, otherwise false.
 */
RZ_API bool rz_search_collection_cryptographic_add(RZ_NONNULL RzSearchCollection *col, RzSearchCollectionCryptographicType type) {
	rz_return_val_if_fail(col, false);

	if (!rz_search_collection_has_find_callback(col, cryptographic_find)) {
		RZ_LOG_ERROR("search: cannot add cryptographic method to non-cryptographic search collection\n");
		return false;
	}

	CryptographicSearchCtx *ctx = (CryptographicSearchCtx *)col->user;

	if (type >= RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL) {
		CryptographicCallback find_cb;
		for (size_t i = 0; i < RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ENUM_SIZE; ++i) {
			if (i == RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS) {
				if (!cryptographic_add_constants(ctx)) {
					return false;
				}
				continue;
			}
			find_cb = cryptographic_methods[i].find;
			if (rz_pvector_contains(ctx->methods, find_cb)) {
				RZ_LOG_WARN("search: %s already in cryptographic search collection!\n", cryptographic_methods[i].name);
				continue;
			}
			if (!rz_pvector_push(ctx->methods, find_cb)) {
				const char *name = cryptographic_methods[i].name;
				RZ_LOG_ERROR("search: cannot add %s to cryptographic search collection\n", name);
				return false;
			}
			ctx->max_element_size = RZ_MAX(ctx->max_element_size, cryptographic_methods[i].max_element_size);
		}
		return true;
	}

	if (type == RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS) {
		return cryptographic_add_constants(ctx);
	}

	if (!cryptographic_methods[type].find) {
		RZ_LOG_ERROR("The crypto type has no search method defined.\n");
		return false;
	}

	CryptographicCallback find = cryptographic_methods[type].find;
	const char *name = cryptographic_methods[type].name;

	if (rz_pvector_contains(ctx->methods, find)) {
		RZ_LOG_WARN("search: %s already in cryptographic search collection!\n", name);
		return true; // do not fail.
	} else if (!rz_pvector_push(ctx->methods, find)) {
		RZ_LOG_ERROR("search: failed to add %s to cryptographic search collection\n", name);
		return false;
	}
	ctx->max_element_size = RZ_MAX(ctx->max_element_size, cryptographic_methods[type].max_element_size);

	return true;
}

/**
 * \brief Returns the element size required to satisfy the overlap window of all
 * cryptographic methods in this collection.
 *
 * \param col The cryptographic search collection.
 *
 * \return The required element size in bytes, or 0 on failure.
 */
RZ_API ut64 rz_search_cryptographic_get_element_size(RZ_NONNULL RzSearchCollection *col) {
	rz_return_val_if_fail(col, 0);
	if (!rz_search_collection_has_find_callback(col, cryptographic_find)) {
		RZ_LOG_ERROR("search: requires a cryptographic search collection. But the given collection isn't one.\n");
		return 0;
	}
	CryptographicSearchCtx *ctx = (CryptographicSearchCtx *)col->user;
	if (cryptographic_is_empty(ctx)) {
		RZ_LOG_ERROR("search: no cryptographic methods added to search collection.\n");
		return 0;
	}
	return ctx->max_element_size;
}
