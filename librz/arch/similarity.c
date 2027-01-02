// SPDX-FileCopyrightText: 2022-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2022-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"
#include <rz_diff.h>
#include <math.h>

/** \file similarity.c
 *
 * The code uses the levenshtein distance to calculate the similarity
 * of two functions or basic blocks.
 *
 * The functions basic blocks are attached together to for a unique
 * raw blob of bytes before being used for the similarity calculation.
 *
 * If two signatures are of the same size, memcmp is used to perform
 * a fast compare which speeds up the computation and skips the levenshtein
 * distance calculation which is more expensive to perform.
 */

#define iob_read_at(addr, buf, size) (analysis->iob.read_at(analysis->iob.io, addr, buf, size))

typedef ut8 *(*AllocateBuffer)(RzAnalysis *analysis, void *data, ut8 **buffer, ut32 *buf_sz);

typedef struct shared_context_t {
	const RzList /*<void *>*/ *list_b;
	RzThreadQueue /*<void *>*/ *queue;
	RzThreadQueue /*<RzAnalysisMatchPair *>*/ *matches;
	RzThreadQueue /*<RzAnalysisBlock *>*/ *unmatch;
	AllocateBuffer alloc;
	RzThreadLock *lock_a;
	RzThreadLock *lock_b;
	RzAnalysis *analysis_a;
	RzAnalysis *analysis_b;
	RzAtomicBool *loop;
} SharedContext;

typedef struct match_ui_info_t {
	SharedContext *shared;
	void *user;
	RzAnalysisMatchThreadInfoCb callback;
} MatchUIInfo;

static bool shared_context_init(SharedContext *context, RzAnalysis *analysis_a, RzAnalysis *analysis_b, RzList /*<void *>*/ *list_a, RzList /*<void *>*/ *list_b, AllocateBuffer alloc_cb) {
	RzThreadLock *lock_a = rz_th_lock_new(true);
	RzThreadLock *lock_b = analysis_a == analysis_b ? lock_a : rz_th_lock_new(true);
	RzThreadQueue *queue = rz_th_queue_from_list(list_a, NULL);
	RzThreadQueue *matches = rz_th_queue_new(RZ_THREAD_QUEUE_UNLIMITED, NULL);
	RzThreadQueue *unmatch = rz_th_queue_new(RZ_THREAD_QUEUE_UNLIMITED, NULL);
	RzAtomicBool *loop = rz_atomic_bool_new(true);
	if (!lock_a || !lock_b || !queue || !matches || !unmatch || !loop) {
		rz_th_lock_free(lock_a);
		lock_a = NULL;
		rz_th_lock_free(lock_b);
		rz_th_queue_free(queue);
		rz_th_queue_free(matches);
		rz_th_queue_free(unmatch);
		rz_atomic_bool_free(loop);
		return false;
	}
	context->queue = queue;
	context->list_b = list_b;
	context->matches = matches;
	context->unmatch = unmatch;
	context->alloc = alloc_cb;
	context->lock_a = lock_a;
	context->lock_b = lock_b;
	context->analysis_a = analysis_a;
	context->analysis_b = analysis_b;
	context->loop = loop;
	return true;
}

static void shared_context_fini(SharedContext *context) {
	rz_th_queue_free(context->queue);
	rz_th_queue_free(context->matches);
	rz_th_queue_free(context->unmatch);
	rz_th_lock_free(context->lock_a);
	if (context->lock_a != context->lock_b) {
		rz_th_lock_free(context->lock_b);
	}
}

static bool shared_context_alloc_a(SharedContext *context, void *ptr, ut8 **buffer, ut32 *buf_sz) {
	rz_th_lock_enter(context->lock_a);
	bool res = context->alloc(context->analysis_a, ptr, buffer, buf_sz);
	rz_th_lock_leave(context->lock_a);
	return res;
}

static bool shared_context_alloc_b(SharedContext *context, void *ptr, ut8 **buffer, ut32 *buf_sz) {
	rz_th_lock_enter(context->lock_b);
	bool res = context->alloc(context->analysis_b, ptr, buffer, buf_sz);
	rz_th_lock_leave(context->lock_b);
	return res;
}

static bool basic_block_data_new(RzAnalysis *analysis, RzAnalysisBlock *bb, ut8 **buffer, ut32 *buf_sz) {
	rz_return_val_if_fail(analysis && bb && buffer && buf_sz, false);
	ut8 *data = NULL;

	if (bb->size < 1 ||
		!(data = malloc(bb->size)) ||
		!iob_read_at(bb->addr, data, bb->size)) {
		goto fail;
	}

	*buf_sz = bb->size;
	*buffer = data;
	return true;

fail:
	free(data);
	return false;
}

static bool function_data_new(RzAnalysis *analysis, RzAnalysisFunction *fcn, ut8 **buffer, ut32 *buf_sz) {
	rz_return_val_if_fail(analysis && fcn && buffer && buf_sz, false);
	size_t size = 0, current = 0;
	ut8 *data = NULL;
	RzAnalysisBlock *bb = NULL;
	void **it;

	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		size += bb->size;
	}

	if (size < 1 || !(data = malloc(size))) {
		goto fail;
	}

	current = 0;
	rz_pvector_foreach (fcn->bbs, it) {
		bb = (RzAnalysisBlock *)*it;
		if (bb->size > 0 && !iob_read_at(bb->addr, data + current, bb->size)) {
			goto fail;
		}
		current += bb->size;
	}

	*buf_sz = size;
	*buffer = data;
	return true;

fail:
	free(data);
	return false;
}

static double calculate_similarity(const ut8 *buf_a, ut32 size_a, const ut8 *buf_b, ut32 size_b) {
	if (size_a == size_b && !memcmp(buf_a, buf_b, size_b)) {
		return 1.0;
	}
	double similarity = 0.0;
	if (!rz_diff_levenshtein_distance(buf_a, size_a, buf_b, size_b, NULL, &similarity)) {
		return 0.0;
	}
	return similarity;
}

static double analysis_similarity_generic(RzAnalysis *analysis_a, void *ptr_a, RzAnalysis *analysis_b, void *ptr_b, AllocateBuffer callback_new) {
	ut8 *buf_a = NULL, *buf_b = NULL;
	ut32 size_a = 0, size_b = 0;
	double similarity = 0.0;
	bool ret = true;

	if (!callback_new(analysis_a, ptr_a, &buf_a, &size_a) ||
		!callback_new(analysis_b, ptr_b, &buf_b, &size_b)) {
		ret = false;
		goto fail;
	}

	similarity = calculate_similarity(buf_a, size_a, buf_b, size_b);

fail:
	free(buf_a);
	free(buf_b);
	return ret ? similarity : -1.0;
}

/**
 * \brief      Calculates the similarity of two basic blocks
 *
 * \param      analysis  The RzAnalysis struct to use
 * \param      bb_a      The input basic block A to compare
 * \param      bb_b      The input basic block B to compare
 *
 * \return     On success returns a value between 0.0 and 1.0, othewise negative
 */
RZ_API double rz_analysis_similarity_basic_block(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisBlock *bb_a, RZ_NONNULL RzAnalysisBlock *bb_b) {
	rz_return_val_if_fail(analysis && bb_a && bb_b, -1.0);
	return analysis_similarity_generic(analysis, bb_a, analysis, bb_b, (AllocateBuffer)basic_block_data_new);
}

/**
 * \brief      Calculates the similarity of two functions
 *
 * \param      analysis  The RzAnalysis struct to use
 * \param      fcn_a     The input function A to compare
 * \param      fcn_b     The input function B to compare
 *
 * \return     On success returns a value between 0.0 and 1.0, othewise negative
 */
RZ_API double rz_analysis_similarity_function(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisFunction *fcn_a, RZ_NONNULL RzAnalysisFunction *fcn_b) {
	rz_return_val_if_fail(analysis && fcn_a && fcn_b, -1.0);
	return analysis_similarity_generic(analysis, fcn_a, analysis, fcn_b, (AllocateBuffer)function_data_new);
}

/**
 * \brief      Calculates the similarity of two basic blocks
 *
 * \param      analysis_a  The RzAnalysis struct for bb_a to use
 * \param      bb_a        The input basic block A to compare
 * \param      analysis_b  The RzAnalysis struct for bb_b to use
 * \param      bb_b        The input basic block B to compare
 *
 * \return     On success returns a value between 0.0 and 1.0, othewise negative
 */
RZ_API double rz_analysis_similarity_basic_block_2(RZ_NONNULL RzAnalysis *analysis_a, RZ_NONNULL RzAnalysisBlock *bb_a, RZ_NONNULL RzAnalysis *analysis_b, RZ_NONNULL RzAnalysisBlock *bb_b) {
	rz_return_val_if_fail(analysis_a && analysis_b && bb_a && bb_b, -1.0);
	return analysis_similarity_generic(analysis_a, bb_a, analysis_b, bb_b, (AllocateBuffer)basic_block_data_new);
}

/**
 * \brief      Calculates the similarity of two functions
 *
 * \param      analysis_a  The RzAnalysis struct for fcn_a to use
 * \param      fcn_a       The input function A to compare
 * \param      analysis_b  The RzAnalysis struct for fcn_b to use
 * \param      fcn_b       The input function B to compare
 *
 * \return     On success returns a value between 0.0 and 1.0, othewise negative
 */
RZ_API double rz_analysis_similarity_function_2(RZ_NONNULL RzAnalysis *analysis_a, RZ_NONNULL RzAnalysisFunction *fcn_a, RZ_NONNULL RzAnalysis *analysis_b, RZ_NONNULL RzAnalysisFunction *fcn_b) {
	rz_return_val_if_fail(analysis_a && analysis_b && fcn_a && fcn_b, -1.0);
	return analysis_similarity_generic(analysis_a, fcn_a, analysis_b, fcn_b, (AllocateBuffer)function_data_new);
}

static RZ_OWN RzAnalysisMatchPair *match_pair_new(const void *pair_a, const void *pair_b, double similarity) {
	RzAnalysisMatchPair *result = RZ_NEW0(RzAnalysisMatchPair);
	if (!result) {
		return NULL;
	}

	result->pair_a = pair_a;
	result->pair_b = pair_b;
	result->similarity = similarity;
	return result;
}

// this thread does not care about thread-safety since it only prints
// data that will always be available during its lifetime.
static void *match_thread_ui(MatchUIInfo *ui_info) {
	SharedContext *shared = ui_info->shared;
	RzAnalysisMatchThreadInfoCb callback = ui_info->callback;
	void *user = ui_info->user;
	do {
		size_t n_left = rz_th_queue_size(shared->queue);
		size_t n_matches = rz_th_queue_size(shared->matches);
		if (!callback(n_left, n_matches, user)) {
			rz_atomic_bool_set(shared->loop, false);
			rz_list_free(rz_th_queue_pop_all(shared->queue));
			break;
		}
		rz_sys_usleep(100000);
	} while (!rz_th_queue_is_empty(shared->queue));
	return NULL;
}

static RZ_OWN RzAnalysisMatchResult *analysis_match_result_new(RZ_NONNULL RzAnalysisMatchOpt *opt, RZ_NONNULL RzList /*<void *>*/ *list_a, RZ_NONNULL RzList /*<void *>*/ *list_b, RzThreadFunction thread_cb, AllocateBuffer alloc_cb) {
	size_t pool_size = 1;
	RzListIter *iter;
	RzAnalysisMatchPair *pair = NULL;
	RzAnalysisMatchResult *result = NULL;
	RzList *unmatch_a = rz_list_newf((RzListFree)free);
	RzList *unmatch_b = rz_list_clone(list_b);
	RzThreadPool *pool = rz_th_pool_new(RZ_THREAD_N_CORES_ALL_AVAILABLE);
	RzThread *user_thread = NULL;
	SharedContext shared = { 0 };
	MatchUIInfo ui_info = { 0 };

	if (!unmatch_a || !unmatch_b || !pool || !shared_context_init(&shared, opt->analysis_a, opt->analysis_b, list_a, list_b, alloc_cb)) {
		RZ_LOG_ERROR("analysis_match: cannot initialize search context\n");
		goto fail;
	}

	pool_size = rz_th_pool_size(pool);
	RZ_LOG_VERBOSE("analysis_match: using %u threads\n", (ut32)pool_size);
	for (size_t i = 0; i < pool_size; ++i) {
		rz_th_pool_add_thread(pool, rz_th_new((RzThreadFunction)thread_cb, &shared));
	}

	if (opt->callback) {
		ui_info.shared = &shared;
		ui_info.user = opt->user;
		ui_info.callback = opt->callback;
		user_thread = rz_th_new((RzThreadFunction)match_thread_ui, &ui_info);
		if (!user_thread) {
			rz_atomic_bool_set(shared.loop, false);
			rz_list_free(rz_th_queue_pop_all(shared.queue));
			rz_th_pool_wait(pool);
			goto fail;
		}
	}

	rz_th_queue_close_when_empty(shared.queue);
	rz_th_pool_wait(pool);

	if (!rz_atomic_bool_get(shared.loop)) {
		if (user_thread) {
			rz_th_wait(user_thread);
		}
		goto fail;
	}

	result = RZ_NEW0(RzAnalysisMatchResult);
	if (!result) {
		goto fail;
	}

	result->matches = rz_th_queue_pop_all(shared.matches);
	result->unmatch_a = rz_th_queue_pop_all(shared.unmatch);
	result->unmatch_b = unmatch_b;

	if (user_thread) {
		rz_th_wait(user_thread);
		opt->callback(0, rz_list_length(result->matches), opt->user);
	}

	// there is no need to sort unmatch_b because it is already sorted.
	rz_list_foreach (result->matches, iter, pair) {
		rz_list_delete_val(unmatch_b, (void *)pair->pair_b);
	}

	rz_th_pool_free(pool);
	rz_th_free(user_thread);
	shared_context_fini(&shared);
	return result;

fail:
	rz_th_pool_free(pool);
	shared_context_fini(&shared);
	rz_list_free(unmatch_a);
	rz_list_free(unmatch_b);
	rz_th_free(user_thread);
	return NULL;
}

/**
 * \brief      Frees a valid pointer to a RzAnalysisMatchResult struct
 *
 * \param[in]  result  The analysis match result to be freed
 */
RZ_API void rz_analysis_match_result_free(RZ_NULLABLE RzAnalysisMatchResult *result) {
	if (!result) {
		return;
	}
	rz_list_free(result->matches);
	rz_list_free(result->unmatch_a);
	rz_list_free(result->unmatch_b);
	free(result);
}

static void *shared_queue_pop(SharedContext *shared) {
	void *data = NULL;
	if (!rz_atomic_bool_get(shared->loop) ||
		!rz_th_queue_pop(shared->queue, false, &data)) {
		return NULL;
	}
	return data;
}

static void *analysis_match_basic_blocks(SharedContext *shared) {
	double max_similarity = 0.0, calc_similarity = 0.0;
	const RzListIter *iter = NULL;
	RzAnalysisBlock *bb_a = NULL, *bb_b = NULL, *match = NULL;
	RzAnalysisMatchPair *pair = NULL;
	ut32 size_a = 0, size_b = 0;
	ut8 *buf_a = NULL, *buf_b = NULL;

	while ((bb_a = shared_queue_pop(shared))) {
		if (!shared_context_alloc_a(shared, bb_a, &buf_a, &size_a)) {
			RZ_LOG_ERROR("analysis_match: cannot allocate buffer for block 0x%08" PFMT64x " (A)\n", bb_a->addr);
			rz_th_queue_push(shared->unmatch, bb_a, true);
			continue;
		}

		match = NULL;
		max_similarity = 0.0;
		rz_list_foreach (shared->list_b, iter, bb_b) {
			if (!rz_atomic_bool_get(shared->loop)) {
				break;
			} else if (!shared_context_alloc_b(shared, bb_b, &buf_b, &size_b)) {
				RZ_LOG_ERROR("analysis_match: cannot allocate buffer for block 0x%08" PFMT64x " (B)\n", bb_b->addr);
				continue;
			}

			calc_similarity = calculate_similarity(buf_a, size_a, buf_b, size_b);
			free(buf_b);

			if (calc_similarity < RZ_ANALYSIS_SIMILARITY_THRESHOLD && calc_similarity <= max_similarity) {
				continue;
			}
			max_similarity = calc_similarity;
			match = bb_b;
			if (max_similarity >= 1.0) {
				break;
			}
		}
		free(buf_a);

		if (match && (pair = match_pair_new(bb_a, match, max_similarity))) {
			rz_th_queue_push(shared->matches, pair, true);
			continue;
		}
		rz_th_queue_push(shared->unmatch, bb_a, true);
	}

	return NULL;
}

/**
 * \brief      Finds matching basic blocks of 2 given functions using the same RzAnalysis core
 *
 * \param      fcn_a  The input function A
 * \param      fcn_b  The input function B
 * \param      opt    The RzAnalysisMatchOpt struct to use
 *
 * \return     On success returns a valid pointer to RzAnalysisMatchResult otherwise NULL
 */
RZ_API RZ_OWN RzAnalysisMatchResult *rz_analysis_match_basic_blocks(RZ_NONNULL RzAnalysisFunction *fcn_a, RZ_NONNULL RzAnalysisFunction *fcn_b, RZ_NONNULL RzAnalysisMatchOpt *opt) {
	rz_return_val_if_fail(opt && opt->analysis_a && opt->analysis_b && fcn_a && fcn_b, NULL);

	// convert RzList functions into RzPVector.
	RzList *list_a = rz_list_new();
	RzList *list_b = rz_list_new();
	void **it;

	if (!list_a || !list_b) {
		RZ_LOG_ERROR("analysis_match: cannot allocate basic block lists\n");
		rz_list_free(list_a);
		rz_list_free(list_b);
		return NULL;
	}

	rz_pvector_foreach (fcn_a->bbs, it) {
		rz_list_append(list_a, *it);
	}

	rz_pvector_foreach (fcn_b->bbs, it) {
		rz_list_append(list_b, *it);
	}

	RzAnalysisMatchResult *res = analysis_match_result_new(opt, list_a, list_b, (RzThreadFunction)analysis_match_basic_blocks, (AllocateBuffer)basic_block_data_new);
	rz_list_free(list_a);
	rz_list_free(list_b);
	return res;
}

static bool function_name_cmp(RzAnalysisFunction *fcn_a, RzAnalysisFunction *fcn_b) {
	if (RZ_STR_ISEMPTY(fcn_b->name) ||
		!strncmp(fcn_b->name, "fcn.", strlen("fcn.")) ||
		RZ_STR_ISEMPTY(fcn_a->name) ||
		!strncmp(fcn_a->name, "fcn.", strlen("fcn."))) {
		return false;
	}

	return !strcmp(fcn_a->name, fcn_b->name);
}

static void *analysis_match_functions(SharedContext *shared) {
	double max_similarity = 0.0, calc_similarity = 0.0;
	const RzListIter *iter = NULL;
	RzAnalysisFunction *fcn_a = NULL, *fcn_b = NULL, *match = NULL;
	RzAnalysisMatchPair *pair = NULL;
	ut32 size_a = 0, size_b = 0;
	ut8 *buf_a = NULL, *buf_b = NULL;

	while ((fcn_a = shared_queue_pop(shared))) {
		if (!shared_context_alloc_a(shared, fcn_a, &buf_a, &size_a)) {
			RZ_LOG_ERROR("analysis_match: cannot allocate buffer for function %s (A)\n", fcn_a->name);
			rz_th_queue_push(shared->unmatch, fcn_a, true);
			continue;
		}

		match = NULL;
		max_similarity = 0.0;
		rz_list_foreach (shared->list_b, iter, fcn_b) {
			if (!rz_atomic_bool_get(shared->loop)) {
				break;
			} else if (!shared_context_alloc_b(shared, fcn_b, &buf_b, &size_b)) {
				RZ_LOG_ERROR("analysis_match: cannot allocate buffer for function %s (B)\n", fcn_b->name);
				continue;
			}

			calc_similarity = calculate_similarity(buf_a, size_a, buf_b, size_b);
			free(buf_b);

			if (function_name_cmp(fcn_a, fcn_b)) {
				max_similarity = calc_similarity;
				match = fcn_b;
				break;
			} else if (calc_similarity < RZ_ANALYSIS_SIMILARITY_THRESHOLD || calc_similarity <= max_similarity) {
				continue;
			}
			max_similarity = calc_similarity;
			match = fcn_b;
			if (max_similarity >= 1.0) {
				break;
			}
		}
		free(buf_a);

		if (match && (pair = match_pair_new(fcn_a, match, max_similarity))) {
			rz_th_queue_push(shared->matches, pair, true);
			continue;
		}
		rz_th_queue_push(shared->unmatch, fcn_a, true);
	}

	return NULL;
}

static void *analysis_match_one_function(SharedContext *shared) {
	RzAnalysisFunction *fcn_a = NULL, *fcn_b = NULL;
	RzAnalysisMatchPair *pair = NULL;
	ut32 size_a = 0, size_b = 0;
	ut8 *buf_a = NULL, *buf_b = NULL;

	fcn_b = rz_list_first_val(shared->list_b);
	if (!shared_context_alloc_a(shared, fcn_b, &buf_b, &size_b)) {
		RZ_LOG_ERROR("analysis_match: cannot allocate buffer for function %s (B)\n", fcn_b->name);
		return NULL;
	}

	while ((fcn_a = shared_queue_pop(shared))) {
		if (!shared_context_alloc_b(shared, fcn_a, &buf_a, &size_a)) {
			RZ_LOG_ERROR("analysis_match: cannot allocate buffer for function %s (A)\n", fcn_a->name);
			free(buf_b);
			return NULL;
		}

		double similarity = calculate_similarity(buf_a, size_a, buf_b, size_b);
		free(buf_a);

		if (!(pair = match_pair_new(fcn_a, fcn_b, similarity))) {
			RZ_LOG_ERROR("analysis_match: cannot allocate match pair\n");
			free(buf_b);
			return NULL;
		}
		rz_th_queue_push(shared->matches, pair, true);
	}

	free(buf_b);
	return NULL;
}

/**
 * \brief      Finds matching functions of 2 given lists of functions using the same RzAnalysis core
 *
 * \param      list_a  The input list A of functions
 * \param      list_b  The input list B of functions
 * \param      opt     The RzAnalysisMatchOpt struct to use
 *
 * \return     On success returns a valid pointer to RzAnalysisMatchResult otherwise NULL
 */
RZ_API RZ_OWN RzAnalysisMatchResult *rz_analysis_match_functions(RzList /*<RzAnalysisFunction *>*/ *list_a, RzList /*<RzAnalysisFunction *>*/ *list_b, RZ_NONNULL RzAnalysisMatchOpt *opt) {
	rz_return_val_if_fail(opt && opt->analysis_a && opt->analysis_b && list_a && list_b, NULL);
	if (rz_list_length(list_a) == 1) {
		return analysis_match_result_new(opt, list_b, list_a, (RzThreadFunction)analysis_match_one_function, (AllocateBuffer)function_data_new);
	}
	return analysis_match_result_new(opt, list_a, list_b, (RzThreadFunction)analysis_match_functions, (AllocateBuffer)function_data_new);
}

/**
 * \brief Function performs equality check of two functions \p fcn_a and \p fcn_b
 */
RZ_API bool rz_analysis_function_eq(RZ_NONNULL RzAnalysisFunction *fcn_a, RZ_NONNULL RzAnalysisFunction *fcn_b) {
	rz_return_val_if_fail(fcn_a && fcn_b, false);
	if (rz_pvector_len(fcn_a->bbs) != rz_pvector_len(fcn_b->bbs)) {
		return false;
	}

	size_t len = rz_pvector_len(fcn_a->bbs);
	for (unsigned int i = 0; i < len; i++) {
		RzAnalysisBlock *bb_a = (RzAnalysisBlock *)rz_pvector_at(fcn_a->bbs, i);
		RzAnalysisBlock *bb_b = (RzAnalysisBlock *)rz_pvector_at(fcn_b->bbs, i);
		if (!bb_a || !bb_b) {
			return false;
		}
		if (bb_a->size != bb_b->size && bb_a->ninstr != bb_b->ninstr) {
			return false;
		}
		if (bb_a->bbhash != bb_b->bbhash) {
			return false;
		}
	}
	return true;
}

typedef enum {
	SEM_CAT_CALL = 0,
	SEM_CAT_JMP,
	SEM_CAT_CJMP,
	SEM_CAT_CMP,
	SEM_CAT_ARITH,
	SEM_CAT_MULDIV,
	SEM_CAT_BITWISE,
	SEM_CAT_MEM,
	SEM_CAT_STACK,
	SEM_CAT_MOV,
	SEM_CAT_RET,
	SEM_CAT_OTHER,
	SEM_CAT_COUNT,
} SemanticOpCategory;

typedef struct {
	ut32 n_bbs;
	ut32 n_edges;
	ut32 n_instrs;
	ut32 n_calls_out;
	ut32 n_calls_in;
	ut32 op_hist[SEM_CAT_COUNT];
	RzVector /*<ut64>*/ constants;
	RzVector /*<ut32>*/ str_hashes;
} SemanticFcnProfile;

static SemanticOpCategory semantic_op_category(ut32 op_type) {
	switch (op_type & RZ_ANALYSIS_OP_TYPE_MASK) {
	case RZ_ANALYSIS_OP_TYPE_CALL:
	case RZ_ANALYSIS_OP_TYPE_UCALL:
	case RZ_ANALYSIS_OP_TYPE_RCALL:
	case RZ_ANALYSIS_OP_TYPE_ICALL:
	case RZ_ANALYSIS_OP_TYPE_IRCALL:
	case RZ_ANALYSIS_OP_TYPE_CCALL:
	case RZ_ANALYSIS_OP_TYPE_UCCALL:
		return SEM_CAT_CALL;
	case RZ_ANALYSIS_OP_TYPE_JMP:
	case RZ_ANALYSIS_OP_TYPE_UJMP:
	case RZ_ANALYSIS_OP_TYPE_RJMP:
	case RZ_ANALYSIS_OP_TYPE_IJMP:
	case RZ_ANALYSIS_OP_TYPE_IRJMP:
		return SEM_CAT_JMP;
	case RZ_ANALYSIS_OP_TYPE_CJMP:
	case RZ_ANALYSIS_OP_TYPE_UCJMP:
	case RZ_ANALYSIS_OP_TYPE_MJMP:
		return SEM_CAT_CJMP;
	case RZ_ANALYSIS_OP_TYPE_CMP:
	case RZ_ANALYSIS_OP_TYPE_ACMP:
		return SEM_CAT_CMP;
	case RZ_ANALYSIS_OP_TYPE_ADD:
	case RZ_ANALYSIS_OP_TYPE_SUB:
	case RZ_ANALYSIS_OP_TYPE_ABS:
		return SEM_CAT_ARITH;
	case RZ_ANALYSIS_OP_TYPE_MUL:
	case RZ_ANALYSIS_OP_TYPE_DIV:
	case RZ_ANALYSIS_OP_TYPE_MOD:
		return SEM_CAT_MULDIV;
	case RZ_ANALYSIS_OP_TYPE_AND:
	case RZ_ANALYSIS_OP_TYPE_OR:
	case RZ_ANALYSIS_OP_TYPE_XOR:
	case RZ_ANALYSIS_OP_TYPE_NOT:
	case RZ_ANALYSIS_OP_TYPE_SHL:
	case RZ_ANALYSIS_OP_TYPE_SHR:
	case RZ_ANALYSIS_OP_TYPE_SAL:
	case RZ_ANALYSIS_OP_TYPE_SAR:
	case RZ_ANALYSIS_OP_TYPE_ROL:
	case RZ_ANALYSIS_OP_TYPE_ROR:
		return SEM_CAT_BITWISE;
	case RZ_ANALYSIS_OP_TYPE_LOAD:
	case RZ_ANALYSIS_OP_TYPE_STORE:
	case RZ_ANALYSIS_OP_TYPE_LEA:
		return SEM_CAT_MEM;
	case RZ_ANALYSIS_OP_TYPE_PUSH:
	case RZ_ANALYSIS_OP_TYPE_UPUSH:
	case RZ_ANALYSIS_OP_TYPE_RPUSH:
	case RZ_ANALYSIS_OP_TYPE_POP:
		return SEM_CAT_STACK;
	case RZ_ANALYSIS_OP_TYPE_MOV:
	case RZ_ANALYSIS_OP_TYPE_CMOV:
	case RZ_ANALYSIS_OP_TYPE_XCHG:
	case RZ_ANALYSIS_OP_TYPE_CAST:
		return SEM_CAT_MOV;
	case RZ_ANALYSIS_OP_TYPE_RET:
	case RZ_ANALYSIS_OP_TYPE_CRET:
		return SEM_CAT_RET;
	default:
		return SEM_CAT_OTHER;
	}
}

static int semantic_u64_cmp(const void *pa, const void *pb) {
	ut64 a = *(const ut64 *)pa;
	ut64 b = *(const ut64 *)pb;
	return a < b ? -1 : (a > b ? 1 : 0);
}

static int semantic_u32_cmp(const void *pa, const void *pb) {
	ut32 a = *(const ut32 *)pa;
	ut32 b = *(const ut32 *)pb;
	return a < b ? -1 : (a > b ? 1 : 0);
}

static void semantic_vec_sort_unique_u64(RzVector /*<ut64>*/ *vec) {
	size_t n = rz_vector_len(vec);
	if (n <= 1) {
		return;
	}
	ut64 *a = (ut64 *)vec->a;
	qsort(a, n, sizeof(ut64), semantic_u64_cmp);
	size_t w = 1;
	for (size_t i = 1; i < n; i++) {
		if (a[i] != a[w - 1]) {
			a[w++] = a[i];
		}
	}
	vec->len = w;
}

static void semantic_vec_sort_unique_u32(RzVector /*<ut32>*/ *vec) {
	size_t n = rz_vector_len(vec);
	if (n <= 1) {
		return;
	}
	ut32 *a = (ut32 *)vec->a;
	qsort(a, n, sizeof(ut32), semantic_u32_cmp);
	size_t w = 1;
	for (size_t i = 1; i < n; i++) {
		if (a[i] != a[w - 1]) {
			a[w++] = a[i];
		}
	}
	vec->len = w;
}

static void semantic_profile_fini(SemanticFcnProfile *p) {
	rz_vector_fini(&p->constants);
	rz_vector_fini(&p->str_hashes);
}

static bool semantic_profile_extract(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisFunction *fcn, RZ_OUT SemanticFcnProfile *out) {
	memset(out, 0, sizeof(*out));
	rz_vector_init(&out->constants, sizeof(ut64), NULL, NULL);
	rz_vector_init(&out->str_hashes, sizeof(ut32), NULL, NULL);

	if (!fcn->bbs || rz_pvector_empty(fcn->bbs)) {
		return false;
	}

	const ut64 fcn_min = rz_analysis_function_min_addr(fcn);
	const ut64 fcn_max = rz_analysis_function_max_addr(fcn);

	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		RzAnalysisBlock *bb = *it;
		if (!bb || bb->size == 0) {
			continue;
		}
		out->n_bbs++;
		if (bb->jump != UT64_MAX) {
			out->n_edges++;
		}
		if (bb->fail != UT64_MAX) {
			out->n_edges++;
		}
		if (bb->switch_op && bb->switch_op->cases) {
			out->n_edges += (ut32)rz_pvector_len(bb->switch_op->cases);
		}

		ut8 *data = malloc(bb->size);
		if (!data) {
			continue;
		}
		if (!iob_read_at(bb->addr, data, bb->size)) {
			free(data);
			continue;
		}

		ut64 off = 0;
		while (off < bb->size) {
			RzAnalysisOp op = { 0 };
			int step = rz_analysis_op(analysis, &op, bb->addr + off, data + off, bb->size - off, RZ_ANALYSIS_OP_MASK_BASIC);
			if (step <= 0) {
				rz_analysis_op_fini(&op);
				break;
			}
			out->n_instrs++;
			out->op_hist[semantic_op_category(op.type)]++;
			if (op.val != UT64_MAX && op.val >= 0x100 && op.val < 0x00007fff00000000ULL &&
				!(op.val >= fcn_min && op.val < fcn_max)) {
				rz_vector_push(&out->constants, &op.val);
			}
			rz_analysis_op_fini(&op);
			off += (ut64)step;
		}
		free(data);
	}

	RzList *xrefs_from = rz_analysis_function_get_xrefs_from(fcn);
	if (xrefs_from) {
		RzListIter *xit;
		RzAnalysisXRef *xref;
		rz_list_foreach (xrefs_from, xit, xref) {
			if (xref->type == RZ_ANALYSIS_XREF_TYPE_CALL) {
				out->n_calls_out++;
			} else if (xref->type == RZ_ANALYSIS_XREF_TYPE_DATA || xref->type == RZ_ANALYSIS_XREF_TYPE_STRING) {
				ut64 msize = 0;
				RzAnalysisMetaItem *mi = rz_meta_get_at(analysis, xref->to, RZ_META_TYPE_STRING, &msize);
				if (mi && RZ_STR_ISNOTEMPTY(mi->str)) {
					ut32 h = rz_diff_hash_data((const ut8 *)mi->str, (ut32)strlen(mi->str));
					rz_vector_push(&out->str_hashes, &h);
				}
			}
		}
		rz_list_free(xrefs_from);
	}

	RzList *xrefs_to = rz_analysis_function_get_xrefs_to(fcn);
	if (xrefs_to) {
		RzListIter *xit;
		RzAnalysisXRef *xref;
		rz_list_foreach (xrefs_to, xit, xref) {
			if (xref->type == RZ_ANALYSIS_XREF_TYPE_CALL) {
				out->n_calls_in++;
			}
		}
		rz_list_free(xrefs_to);
	}

	semantic_vec_sort_unique_u64(&out->constants);
	semantic_vec_sort_unique_u32(&out->str_hashes);
	return out->n_instrs > 0;
}

static double semantic_ratio_u32(ut32 a, ut32 b) {
	if (a == 0 && b == 0) {
		return 1.0;
	}
	ut32 mx = RZ_MAX(a, b);
	ut32 mn = RZ_MIN(a, b);
	return (double)mn / (double)mx;
}

static double semantic_cosine_hist(const ut32 a[SEM_CAT_COUNT], const ut32 b[SEM_CAT_COUNT]) {
	double dot = 0.0, norm_a = 0.0, norm_b = 0.0;
	for (size_t i = 0; i < SEM_CAT_COUNT; i++) {
		dot += (double)a[i] * (double)b[i];
		norm_a += (double)a[i] * (double)a[i];
		norm_b += (double)b[i] * (double)b[i];
	}
	if (norm_a <= 0.0 || norm_b <= 0.0) {
		return 0.0;
	}
	return dot / (sqrt(norm_a) * sqrt(norm_b));
}

static double semantic_jaccard_u64(const RzVector /*<ut64>*/ *a, const RzVector /*<ut64>*/ *b) {
	size_t la = rz_vector_len(a);
	size_t lb = rz_vector_len(b);
	if (la == 0 && lb == 0) {
		return -1.0;
	}
	const ut64 *pa = (const ut64 *)a->a;
	const ut64 *pb = (const ut64 *)b->a;
	size_t ia = 0, ib = 0, inter = 0;
	while (ia < la && ib < lb) {
		if (pa[ia] == pb[ib]) {
			inter++;
			ia++;
			ib++;
		} else if (pa[ia] < pb[ib]) {
			ia++;
		} else {
			ib++;
		}
	}
	size_t uni = la + lb - inter;
	return uni > 0 ? (double)inter / (double)uni : 0.0;
}

static double semantic_jaccard_u32(const RzVector /*<ut32>*/ *a, const RzVector /*<ut32>*/ *b) {
	size_t la = rz_vector_len(a);
	size_t lb = rz_vector_len(b);
	if (la == 0 && lb == 0) {
		return -1.0;
	}
	const ut32 *pa = (const ut32 *)a->a;
	const ut32 *pb = (const ut32 *)b->a;
	size_t ia = 0, ib = 0, inter = 0;
	while (ia < la && ib < lb) {
		if (pa[ia] == pb[ib]) {
			inter++;
			ia++;
			ib++;
		} else if (pa[ia] < pb[ib]) {
			ia++;
		} else {
			ib++;
		}
	}
	size_t uni = la + lb - inter;
	return uni > 0 ? (double)inter / (double)uni : 0.0;
}

static double semantic_profile_similarity(const SemanticFcnProfile *a, const SemanticFcnProfile *b) {
	const double op_sim = semantic_cosine_hist(a->op_hist, b->op_hist);

	ut32 cyc_a = a->n_edges + 2 > a->n_bbs ? a->n_edges + 2 - a->n_bbs : 1;
	ut32 cyc_b = b->n_edges + 2 > b->n_bbs ? b->n_edges + 2 - b->n_bbs : 1;
	const double cfg_sim = (semantic_ratio_u32(a->n_bbs, b->n_bbs) +
				       semantic_ratio_u32(a->n_edges, b->n_edges) +
				       semantic_ratio_u32(a->n_instrs, b->n_instrs) +
				       semantic_ratio_u32(cyc_a, cyc_b)) /
		4.0;

	const double cg_sim = (semantic_ratio_u32(a->n_calls_out, b->n_calls_out) +
				      semantic_ratio_u32(a->n_calls_in, b->n_calls_in)) /
		2.0;

	double total_w = 0.40 + 0.25 + 0.15;
	double score = 0.40 * op_sim + 0.25 * cfg_sim + 0.15 * cg_sim;

	double c_sim = semantic_jaccard_u64(&a->constants, &b->constants);
	if (c_sim >= 0.0) {
		score += 0.10 * c_sim;
		total_w += 0.10;
	}
	double s_sim = semantic_jaccard_u32(&a->str_hashes, &b->str_hashes);
	if (s_sim >= 0.0) {
		score += 0.10 * s_sim;
		total_w += 0.10;
	}

	double res = score / total_w;
	if (res < 0.0) {
		return 0.0;
	}
	if (res > 1.0) {
		return 1.0;
	}
	return res;
}

/**
 * \brief Calculates semantic similarity of two functions using CFG structure,
 *        opcode-category histograms, call-graph degrees, constants, and string xrefs.
 *
 * Unlike byte-level Levenshtein similarity, semantic matching remains resilient
 * to address shifts, register allocation changes, and minor compiler re-ordering.
 *
 * \return Similarity score in [0.0, 1.0], or negative on error.
 */
RZ_API double rz_analysis_similarity_function_semantic_2(RZ_NONNULL RzAnalysis *analysis_a, RZ_NONNULL RzAnalysisFunction *fcn_a, RZ_NONNULL RzAnalysis *analysis_b, RZ_NONNULL RzAnalysisFunction *fcn_b) {
	rz_return_val_if_fail(analysis_a && analysis_b && fcn_a && fcn_b, -1.0);
	SemanticFcnProfile pa, pb;
	bool ok_a = semantic_profile_extract(analysis_a, fcn_a, &pa);
	bool ok_b = semantic_profile_extract(analysis_b, fcn_b, &pb);
	double sim = (ok_a && ok_b) ? semantic_profile_similarity(&pa, &pb) : -1.0;
	semantic_profile_fini(&pa);
	semantic_profile_fini(&pb);
	return sim;
}

typedef struct {
	size_t idx_a;
	size_t idx_b;
	double score;
} SemanticCandidate;

static int semantic_candidate_cmp_desc(const void *pa, const void *pb) {
	const SemanticCandidate *a = pa;
	const SemanticCandidate *b = pb;
	if (a->score > b->score) {
		return -1;
	}
	if (a->score < b->score) {
		return 1;
	}
	if (a->idx_a != b->idx_a) {
		return a->idx_a < b->idx_a ? -1 : 1;
	}
	return a->idx_b < b->idx_b ? -1 : (a->idx_b > b->idx_b ? 1 : 0);
}

#define SEMANTIC_MATCH_TOP_K 32

/**
 * \brief Performs one-to-one semantic function matching across two function lists.
 *
 * Pre-extracts semantic feature profiles once per function (`O(N + M)`), retains
 * exact name matches plus up to `SEMANTIC_MATCH_TOP_K` highest-scoring candidates
 * per function, and assigns best unique matches above `RZ_ANALYSIS_SIMILARITY_THRESHOLD`.
 */
RZ_API RZ_OWN RzAnalysisMatchResult *rz_analysis_match_functions_semantic(RZ_NONNULL RzList /*<RzAnalysisFunction *>*/ *list_a, RZ_NONNULL RzList /*<RzAnalysisFunction *>*/ *list_b, RZ_NONNULL RzAnalysisMatchOpt *opt) {
	rz_return_val_if_fail(opt && opt->analysis_a && opt->analysis_b && list_a && list_b, NULL);

	const size_t na = rz_list_length(list_a);
	const size_t nb = rz_list_length(list_b);
	RzAnalysisMatchResult *res = RZ_NEW0(RzAnalysisMatchResult);
	if (!res) {
		return NULL;
	}
	res->matches = rz_list_newf(free);
	res->unmatch_a = rz_list_new();
	res->unmatch_b = rz_list_new();
	if (!res->matches || !res->unmatch_a || !res->unmatch_b) {
		rz_analysis_match_result_free(res);
		return NULL;
	}

	if (na == 0 || nb == 0) {
		RzListIter *it;
		RzAnalysisFunction *f;
		rz_list_foreach (list_a, it, f) {
			if (!rz_list_append(res->unmatch_a, f)) {
				rz_analysis_match_result_free(res);
				return NULL;
			}
		}
		rz_list_foreach (list_b, it, f) {
			if (!rz_list_append(res->unmatch_b, f)) {
				rz_analysis_match_result_free(res);
				return NULL;
			}
		}
		return res;
	}

	bool oom = false;
	RzAnalysisFunction **fcns_a = RZ_NEWS0(RzAnalysisFunction *, na);
	RzAnalysisFunction **fcns_b = RZ_NEWS0(RzAnalysisFunction *, nb);
	SemanticFcnProfile *profs_a = RZ_NEWS0(SemanticFcnProfile, na);
	SemanticFcnProfile *profs_b = RZ_NEWS0(SemanticFcnProfile, nb);
	bool *ok_a = RZ_NEWS0(bool, na);
	bool *ok_b = RZ_NEWS0(bool, nb);
	bool *used_a = RZ_NEWS0(bool, na);
	bool *used_b = RZ_NEWS0(bool, nb);
	RzVector cands;
	rz_vector_init(&cands, sizeof(SemanticCandidate), NULL, NULL);
	if (!fcns_a || !fcns_b || !profs_a || !profs_b || !ok_a || !ok_b || !used_a || !used_b) {
		oom = true;
		goto cleanup;
	}

	size_t i = 0;
	RzListIter *it;
	RzAnalysisFunction *f;
	rz_list_foreach (list_a, it, f) {
		fcns_a[i] = f;
		ok_a[i] = semantic_profile_extract(opt->analysis_a, f, &profs_a[i]);
		i++;
	}
	size_t j = 0;
	rz_list_foreach (list_b, it, f) {
		fcns_b[j] = f;
		ok_b[j] = semantic_profile_extract(opt->analysis_b, f, &profs_b[j]);
		j++;
	}

	for (i = 0; i < na && !oom; i++) {
		if (!ok_a[i]) {
			continue;
		}
		SemanticCandidate topk[SEMANTIC_MATCH_TOP_K];
		size_t topk_len = 0;
		size_t min_idx = 0;
		for (j = 0; j < nb; j++) {
			if (!ok_b[j]) {
				continue;
			}
			double sim = semantic_profile_similarity(&profs_a[i], &profs_b[j]);
			if (function_name_cmp(fcns_a[i], fcns_b[j])) {
				SemanticCandidate c = { i, j, sim };
				if (!rz_vector_push(&cands, &c)) {
					oom = true;
					break;
				}
			} else if (sim >= RZ_ANALYSIS_SIMILARITY_THRESHOLD) {
				if (topk_len < SEMANTIC_MATCH_TOP_K) {
					topk[topk_len] = (SemanticCandidate){ i, j, sim };
					if (topk_len == 0 || sim < topk[min_idx].score) {
						min_idx = topk_len;
					}
					topk_len++;
				} else if (sim > topk[min_idx].score) {
					topk[min_idx] = (SemanticCandidate){ i, j, sim };
					min_idx = 0;
					for (size_t t = 1; t < topk_len; t++) {
						if (topk[t].score < topk[min_idx].score) {
							min_idx = t;
						}
					}
				}
			}
		}
		for (size_t t = 0; t < topk_len && !oom; t++) {
			if (!rz_vector_push(&cands, &topk[t])) {
				oom = true;
			}
		}
	}
	if (oom) {
		goto cleanup;
	}

	size_t ncands = rz_vector_len(&cands);
	if (ncands > 1) {
		qsort(cands.a, ncands, sizeof(SemanticCandidate), semantic_candidate_cmp_desc);
	}

	for (size_t k = 0; k < ncands; k++) {
		SemanticCandidate *c = rz_vector_index_ptr(&cands, k);
		if (used_a[c->idx_a] || used_b[c->idx_b]) {
			continue;
		}
		RzAnalysisMatchPair *pair = match_pair_new(fcns_a[c->idx_a], fcns_b[c->idx_b], c->score);
		if (!pair || !rz_list_append(res->matches, pair)) {
			free(pair);
			oom = true;
			goto cleanup;
		}
		used_a[c->idx_a] = true;
		used_b[c->idx_b] = true;
	}

	for (i = 0; i < na; i++) {
		if (!used_a[i] && !rz_list_append(res->unmatch_a, fcns_a[i])) {
			oom = true;
			goto cleanup;
		}
	}
	for (j = 0; j < nb; j++) {
		if (!used_b[j] && !rz_list_append(res->unmatch_b, fcns_b[j])) {
			oom = true;
			goto cleanup;
		}
	}

cleanup:
	rz_vector_fini(&cands);
	if (profs_a) {
		for (i = 0; i < na; i++) {
			semantic_profile_fini(&profs_a[i]);
		}
	}
	if (profs_b) {
		for (j = 0; j < nb; j++) {
			semantic_profile_fini(&profs_b[j]);
		}
	}
	free(fcns_a);
	free(fcns_b);
	free(profs_a);
	free(profs_b);
	free(ok_a);
	free(ok_b);
	free(used_a);
	free(used_b);
	if (oom) {
		rz_analysis_match_result_free(res);
		return NULL;
	}
	return res;
}
