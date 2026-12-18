// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Interpreter Driver
 *
 * Main loop spawning and serving interpreter threads,
 * as well as integrating results as they are emitted.
 *
 * Threads:
 * - rz_absint_driver_run is the entrypoint and contains the single main loop that has access to all of rizin.
 * - n interpreter threads are started that take care of the actual interpretation and analysis work.
 *   They communicate with the main loop through channels whenever they need any information from rizin.
 *
 * Channels:
 * - 1 InterpDriver.entry_points_ch      (1 main -> n threads)
 *     Main fills it with entrypoints and interpreters pop and analyze them until the queue is empty.
 * - 1 InterpDriver.main_ch              (n threads -> 1 main)
 *     Interpreters push io, instruction request and analysis results to this for the main loop to handle.
 * - n InterpThread.ch                   (1 main -> 1 thread)
 *     For io and instruction requests, main replies with the result to the thread that sent the request.
 */

#include "inquiry/absint/absint_priv.h"
#include "rz_util/rz_assert.h"
#include "rz_util/rz_intervaltree.h"
#include "rz_util/rz_iterator.h"
#include "rz_util/rz_log.h"
#include "rz_util/rz_strbuf.h"
#include "rz_vector.h"
#include <rz_inquiry/rz_icfg.h>
#include <rz_inquiry/rz_absint.h>

typedef struct interp_thread InterpThread;

/**
 * \brief Request from an interpreter to the main loop
 */
typedef struct interp_driver_message_t {
	enum {
		DRIVER_MESSAGE_IO_READ, ///< The interpreter requests an IO read.
		DRIVER_MESSAGE_LIFT_BLOCK, ///< The interpreter requests lifting a block.
		DRIVER_MESSAGE_INTERP_RESULT ///< The interpreter delivers its results.
	} type;
	InterpThread *sender;
	union {
		struct {
			RzAbsIntIOReadRequest *request;
		} io_read;
		struct {
			ut64 addr;
		} lift_block;
		struct {
			ut64 entry;
			RzAbsIntResult *res;
		} interp_result;
	} payload;
} InterpDriverMessage;

#define DRIVER_MAIN_CH_SIZE 16 ///< TODO: optimize this to be small but blocking any interpreters under practical circumstances

typedef struct interp_driver_t {
	/**
	 * \brief Main -> Interpreters.
	 * Main delivers entry points to multiple interpreters with this.
	 * TODO: The queue is not the optimal data structure (needs heap data).
	 * But rbuf may lead to starvation.
	 */
	RzThreadQueue /*<ut64 *>*/ *entry_points_ch;
	/**
	 * \brief Interpreters -> Main.
	 * Multiple interpreters send info requests and analysis results with this.
	 */
	RzThreadRingBuf /*<InterpDriverMessage>*/ *main_ch;
	/**
	 * \brief Flags of result types the interpreters collect.
	 */
	RzAbsIntResultDimen dimens;
	/**
	 * \brief Flags for what is logged.
	 */
	RzAbsIntTraceOptions trace_opts;
} InterpDriver;

/**
 * \brief Answer from the main loop to an interpreter thread
 * Currently corresponds to exactly one request sent on InterpDriver.main_ch.
 */
typedef struct interp_thread_message_t {
	enum {
		INTERP_ANSWER_IO_READ,
		INTERP_ANSWER_LIFT_BLOCK
	} type;
	union {
		RzAbsIntIOReadResult io_read_result; ///< Flags of the IO read result (ok, top, error/stop).
		const RzILCacheBlock *lift_block_result; ///< The requested IL block. NULL in case of failure.
	} payload;
} InterpDriverAnswer;

struct interp_thread {
	InterpDriver *driver;
	RzThread *th;
	RzAbsIntInstance *inst;

	/**
	 * \brief Channel to this thread.
	 * Main delivers responses to requests on InterpDriver.main_ch to this in the exact order they were requested.
	 */
	RzThreadRingBuf /*<InterpDriverAnswer>*/ *ch;
} /* InterpThread */;

static void *interp_th(void *user) {
	InterpThread *ctx = user;
	RzAbsIntInstance *inst = ctx->inst;
	while (true) {
		ut64 *entry_point;
		if (!rz_th_queue_pop(ctx->driver->entry_points_ch, false, (void **)&entry_point)) {
			// closed, no more entry points to interpret
			break;
		}
		ut64 entry_point_val = *entry_point;
		free(entry_point);
		RzAbsIntResult *res = NULL;
		RzAbsIntResultCode code = rz_absint_run(inst, entry_point_val, ctx->driver->dimens, &res);
		if (code == RZ_ABSINT_RESULT_BREAK) {
			break;
		}
		InterpDriverMessage msg = {
			.type = DRIVER_MESSAGE_INTERP_RESULT,
			.sender = ctx,
			.payload = {
				.interp_result = {
					.entry = entry_point_val,
					.res = res } }
		};
		rz_th_ring_buf_put(ctx->driver->main_ch, &msg);
	}
	return NULL;
}

static RzAbsIntIOReadResult send_io_read(RZ_NONNULL RzAbsIntIOReadRequest *req, void *user) {
	InterpThread *th = user;
	InterpDriverMessage msg = {
		.type = DRIVER_MESSAGE_IO_READ,
		.sender = th,
		.payload = {
			.io_read = {
				.request = req } }
	};
	if (rz_th_ring_buf_put(th->driver->main_ch, &msg) != RZ_THREAD_RING_BUF_OK) {
		return RZ_ABSINT_IO_READ_RESULT_BREAK;
	}
	InterpDriverAnswer ret;
	if (rz_th_ring_buf_take_blocking(th->ch, &ret) != RZ_THREAD_RING_BUF_OK) {
		return RZ_ABSINT_IO_READ_RESULT_BREAK;
	}
	rz_return_val_if_fail(ret.type == INTERP_ANSWER_IO_READ, RZ_ABSINT_IO_READ_RESULT_BREAK);
	return ret.payload.io_read_result;
}

static RzAbsIntLiftBlockResult send_lift_il_block(ut64 addr, const RzILCacheBlock **block_out, void *user) {
	InterpThread *th = user;
	InterpDriverMessage msg = {
		.type = DRIVER_MESSAGE_LIFT_BLOCK,
		.sender = th,
		.payload = {
			.lift_block = {
				.addr = addr } }
	};
	if (rz_th_ring_buf_put(th->driver->main_ch, &msg) != RZ_THREAD_RING_BUF_OK) {
		return RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK;
	}
	InterpDriverAnswer ret;
	if (rz_th_ring_buf_take_blocking(th->ch, &ret) != RZ_THREAD_RING_BUF_OK) {
		return RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK;
	}
	rz_return_val_if_fail(ret.type == INTERP_ANSWER_LIFT_BLOCK, RZ_ABSINT_LIFT_BLOCK_RESULT_BREAK);
	if (ret.payload.lift_block_result) {
		*block_out = ret.payload.lift_block_result;
		return RZ_ABSINT_LIFT_BLOCK_RESULT_OK;
	}
	return RZ_ABSINT_LIFT_BLOCK_RESULT_FAILED;
}

static InterpThread *interp_thread_new(RzAnalysis *analysis, InterpDriver *driver) {
	InterpThread *ctx = RZ_NEW(InterpThread);
	if (!ctx) {
		return NULL;
	}
	ctx->driver = driver;
	ctx->ch = rz_th_ring_buf_new(1, sizeof(InterpDriverAnswer)); // At the moment, threads directly wait after a single request, so size 1 is enough
	if (!ctx->ch) {
		goto err_ctx;
	}
	RzAbsIntConfig interp_config = {
		.val_domain = rz_absint_builtin_value_domain(RZ_ABSINT_VALUE_DOMAIN_CONST),
		.trace_opts = driver->trace_opts,
		.cb_user = ctx,
		.io_read = send_io_read,
		.lift_block = send_lift_il_block
	};
	ctx->inst = rz_absint_instance_new(analysis, &interp_config);
	if (!ctx->inst) {
		goto err_ch;
	}
	ctx->th = rz_th_new(interp_th, ctx);
	if (!ctx->th) {
		goto err_inst;
	}
	return ctx;
err_inst:
	rz_absint_instance_free(ctx->inst);
err_ch:
	rz_th_ring_buf_free(ctx->ch);
err_ctx:
	free(ctx);
	return NULL;
}

static void interp_thread_free(InterpThread *th) {
	if (!th) {
		return;
	}
	rz_th_ring_buf_close(th->ch);
	rz_th_wait(th->th);
	rz_th_free(th->th);
	rz_th_ring_buf_free(th->ch);
	rz_absint_instance_free(th->inst);
	free(th);
}

static RzAbsIntIOReadResult handle_io_request(RzIO *io, const RzAnalysisILContext *il_ctx, RzAbsIntIOReadRequest *io_req) {
	RZ_LOG_DEBUG("inquiry: Received IO read request: mem:%" PFMTSZd " 0x%" PFMT64x "\n",
		io_req->mem_idx,
		rz_bv_to_ut64(io_req->addr));
	RzILMemIndex mem_idx = io_req->mem_idx;
	if (mem_idx >= rz_vector_len(&il_ctx->memory)) {
		rz_warn_if_reached();
		return RZ_ABSINT_IO_READ_RESULT_TOP;
	}
	if (rz_bv_len(io_req->addr) == 64 && rz_bv_msb(io_req->addr)) {
		// TODO: remove this when not needed anymore
		// https://github.com/rizinorg/rizin/issues/5806
		RZ_LOG_ERROR("Due to the Unix seek() implementation, addresses with the "
			     "63 bit set can't be addresses.\n");
		return RZ_ABSINT_IO_READ_RESULT_TOP;
	}
	RzAnalysisILMem *mem = rz_vector_index_ptr(&il_ctx->memory, mem_idx);
	if (!mem->base_buf) {
		return RZ_ABSINT_IO_READ_RESULT_TOP;
	}
	// TODO: here only memory should be read that can be assumed to be constant!
	// https://github.com/rizinorg/rizin/issues/6655
	RzIOMap *map = rz_io_map_get(io, rz_bv_to_ut64(io_req->addr));
	if (!map || !(map->perm & RZ_PERM_R) || (map->perm & RZ_PERM_W)) {
		return RZ_ABSINT_IO_READ_RESULT_TOP;
	}
	bool ok = rz_il_loadw_into(mem->base_buf, io_req->ld_data, io_req->addr, io_req->n_bits, io_req->big_endian);
	RZ_LOG_DEBUG("inquiry: Sent IO read result. Success = %s.\n", rz_str_bool(ok));
	return ok ? RZ_ABSINT_IO_READ_RESULT_OK : RZ_ABSINT_IO_READ_RESULT_TOP;
}

RZ_API bool rz_absint_add_control_flow_to_icfg(
	RZ_NONNULL RzICFG *icfg,
	const RZ_NONNULL RzAbsIntResult *res,
	RZ_NULLABLE RZ_OUT RzSetU *fcn_entry_points,
	RZ_NULLABLE RZ_OUT RzThreadQueue /*<ut64 *>*/ *entry_points_ch) {
	rz_return_val_if_fail(icfg && res, false);
	bool success = true;
	RzAbsIntBlock *block;
	RzIntervalTreeIter it;
	rz_interval_tree_foreach_prev(&res->blocks, it, block) {
		ut64 start = rz_absint_block_get_start(block);
		ut64 end_excl = rz_absint_block_get_end(block) + 1;
		ut64 new_shared_block_addr = UT64_MAX;
		RzICFGStatus s = rz_icfg_add_node(icfg, start, end_excl - start, &block->insn_offsets, res->entry, &new_shared_block_addr, NULL);
		if (s == RZ_ICFG_STATUS_ERR) {
			RZ_LOG_WARN("Failed to add block 0x%" PFMT64x " to iCFG.\n", start);
			success = false;
			continue;
		} else if (s == RZ_ICFG_STATUS_SKIP) {
			continue;
		}
		if (new_shared_block_addr != UT64_MAX) {
			// The edge case of the test "Unaligned block 1".
			// Please check it out for details.
			// TLDR: The block here was split due to an partially unaligned overlap
			// with another block. The two blocks share the last instructoins, but
			// not the first ones (while still covering the same address range).
			// The new shared of the two inherits all the edges from its parents.
			start = new_shared_block_addr;
		}
		ut64 *to;
		rz_vector_foreach (&block->jump_targets, to) {
			rz_icfg_prepare_edge(icfg, start, *to, RZ_ICFG_EDGE_TYPE_JUMP);
		}
		rz_vector_foreach (&block->call_targets, to) {
			if (fcn_entry_points && entry_points_ch && !rz_set_u_contains(fcn_entry_points, *to)) {
				ut64 *tmp = RZ_NEW(ut64);
				if (!tmp) {
					rz_warn_if_reached();
					break;
				}
				*tmp = *to;
				rz_set_u_add(fcn_entry_points, *to);
				rz_th_queue_push(entry_points_ch, tmp, true);
			}
			rz_icfg_prepare_edge(icfg, start, *to, RZ_ICFG_EDGE_TYPE_CALL);
		}
		if (block->is_fallthrough) {
			rz_icfg_prepare_edge(icfg, start, end_excl, RZ_ICFG_EDGE_TYPE_FALLTHROUGH);
		}
	}
	return success;
}

RZ_API bool rz_absint_apply_icfg_to_analysis(
	RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL RzBin *bin,
	RZ_NONNULL RzIO *io,
	RZ_NONNULL RzICFG *icfg,
	RZ_NULLABLE RzAnalysisFcnNameChooser fcn_name_chooser,
	RZ_NULLABLE void *fcn_name_chooser_priv) {
	rz_return_val_if_fail(analysis && icfg, false);
	size_t missing_nodes = rz_icfg_apply(icfg);
	if (missing_nodes > 0) {
		RZ_LOG_WARN("The analysis didn't find nodes for all edges.\n");
	}
	if (!rz_icfg_solve_conflicts(icfg, bin, io)) {
		RZ_LOG_WARN("Some errors occurred during iCFG conflict solving.\n");
	}

	if (!rz_icfg_copy_to_analysis(icfg, analysis, fcn_name_chooser, fcn_name_chooser_priv)) {
		RZ_LOG_WARN("Some errors occurred during the RzInquiry -> RzAnalysis conversion.\n");
	}
	const HtUP *overlaps = rz_icfg_get_unaligned_overlaps(icfg);
	if (!overlaps) {
		goto warn_fail;
	}
	RzIterator iter;
	if (!ht_up_as_iter_kv(overlaps, &iter)) {
		goto warn_fail;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);

	const HtUPKv *kv;
	rz_iterator_foreach(&iter, kv) {
		rz_strbuf_append(&sb, "overlaps: ");
		size_t i = 0;
		ut64 *a;
		rz_vector_foreach ((const RzVector *)kv->value, a) {
			if (i++ != 0) {
				rz_strbuf_append(&sb, ", ");
			}
			rz_strbuf_appendf(&sb, "0x%08" PFMT64x, *a);
		}
		rz_meta_set_string(analysis, RZ_META_TYPE_COMMENT, kv->key, rz_strbuf_get(&sb));
		rz_strbuf_set(&sb, "");
	}
	rz_iterator_fini(&iter);
	rz_strbuf_fini(&sb);
	return true;
warn_fail:
	rz_warn_if_reached();
	return false;
}

/**
 * \brief The main loop of multi-threaded abstract interpretation.
 * It initialises: The IL cache, communication channels with the interpreter threads and collects the entry points to analyze.
 * It then spawns n interpreter threads, serving them IO requests, IL block lifting requests, collecting their results.
 */
RZ_API bool rz_absint_driver_run(RZ_NONNULL RZ_BORROW RzAbsIntDriverConfig *config, RZ_NONNULL RZ_BORROW RzICFG *icfg) {
	rz_return_val_if_fail(config && config->analysis && config->io && config->bin && config->fcn_entry_points && config->n_threads > 0 && icfg, false);
	bool return_code = true;
	bool breaked = false;

	RzILCacheConfig il_cache_config = RZ_IL_CACHE_CONFIG_NOP_UNLIFTED;
	if (config->trace_opts & RZ_ABSINT_TRACE_IL_BLOCK) {
		il_cache_config |= RZ_IL_CACHE_CONFIG_TRACE;
	}
	RzILCache *il_cache = rz_il_cache_new(config->analysis, config->io, il_cache_config);
	if (!il_cache) {
		goto err_none;
	}

	InterpDriver driver = {
		.dimens = config->dimens,
		.trace_opts = config->trace_opts
	};
	driver.entry_points_ch = rz_th_queue_new(RZ_THREAD_QUEUE_UNLIMITED, free);
	if (!driver.entry_points_ch) {
		goto err_il_cache;
	}
	driver.main_ch = rz_th_ring_buf_new(DRIVER_MAIN_CH_SIZE, sizeof(InterpDriverMessage));
	if (!driver.main_ch) {
		goto err_entry_points_ch;
	}

	// Push all root entries
	size_t entries_pushed = 0;
	RzIterator it = (RzIterator){ 0 };
	if (!rz_set_u_as_iter(config->fcn_entry_points, &it)) {
		goto err_main_ch;
	}
	ut64 *entry;
	rz_iterator_foreach(&it, entry) {
		ut64 *tmp = RZ_NEW(ut64);
		if (!tmp) {
			rz_iterator_fini(&it);
			goto err_main_ch;
		}
		*tmp = *entry;
		if (!rz_th_queue_push(driver.entry_points_ch, tmp, true)) {
			rz_iterator_fini(&it);
			goto err_main_ch;
		}
		entries_pushed++;
	}
	rz_iterator_fini(&it);

	InterpThread **threads = RZ_NEWS0(InterpThread *, config->n_threads);
	if (!threads) {
		goto err_main_ch;
	}

	// Initialize and spawn the interpreters.
	for (size_t i = 0; i < config->n_threads; ++i) {
		threads[i] = interp_thread_new(config->analysis, &driver);
		if (!threads[i]) {
			goto err_threads;
		}
	}

	rz_interrupt_break_push(config->intr, NULL, NULL);

	// Serve the interpreters
	size_t entries_finished = 0;
	while (entries_finished < entries_pushed) {
		if (rz_interrupt_is_breaked(config->intr)) {
			breaked = true;
			break;
		}
		InterpDriverMessage msg;
		if (rz_th_ring_buf_take_blocking(driver.main_ch, &msg) != RZ_THREAD_RING_BUF_OK) {
			// closed
			break;
		}
		if (rz_interrupt_is_breaked(config->intr)) {
			breaked = true;
			break;
		}
		switch (msg.type) {
		case DRIVER_MESSAGE_IO_READ: {
			RzAbsIntIOReadResult res = handle_io_request(config->io, msg.sender->inst->il_ctx, msg.payload.io_read.request);
			InterpDriverAnswer res_msg = {
				.type = INTERP_ANSWER_IO_READ,
				.payload = {
					.io_read_result = res }
			};
			if (rz_th_ring_buf_put(msg.sender->ch, &res_msg) != RZ_THREAD_RING_BUF_OK) {
				// should not be closed
				rz_warn_if_reached();
			}
			break;
		}
		case DRIVER_MESSAGE_LIFT_BLOCK: {
			const RzILCacheBlock *block = rz_il_cache_lift_il_block(il_cache, msg.payload.lift_block.addr);
			InterpDriverAnswer res_msg = {
				.type = INTERP_ANSWER_LIFT_BLOCK,
				.payload = {
					.lift_block_result = block }
			};
			if (rz_th_ring_buf_put(msg.sender->ch, &res_msg) != RZ_THREAD_RING_BUF_OK) {
				// should not be closed
				rz_warn_if_reached();
			}
			break;
		}
		case DRIVER_MESSAGE_INTERP_RESULT: {
			RzAbsIntResult *res = msg.payload.interp_result.res;
			if (res) {
				if (!rz_absint_add_control_flow_to_icfg(icfg, res, config->fcn_entry_points, driver.entry_points_ch)) {
					RZ_LOG_WARN("Failed to copy blocks to iCFG\n");
				}
				entries_pushed = rz_set_u_size(config->fcn_entry_points);
				rz_absint_result_apply_to_analysis(config->analysis, res);
				rz_absint_result_free(msg.sender->inst, res);
			} else {
				RZ_LOG_WARN("Failed to analyze entry point 0x%" PFMT64x "\n", msg.payload.interp_result.entry);
			}
			entries_finished++;
			break;
		}
		default:
			rz_warn_if_reached();
			break;
		}
	}

	if (!rz_absint_apply_icfg_to_analysis(
		    config->analysis,
		    config->bin,
		    config->io,
		    icfg,
		    config->choose_fcn_name,
		    config->choose_fcn_name_priv_data)) {
		RZ_LOG_WARN("Failed to convert resolved icfg to analysis.\n");
		return_code = false;
	}

	rz_interrupt_break_pop(config->intr);

err_threads:
	// Close channels to make interp threads stop.
	rz_th_queue_close(driver.entry_points_ch);
	rz_th_ring_buf_close(driver.main_ch);
	for (size_t i = 0; i < config->n_threads; i++) {
		interp_thread_free(threads[i]);
	}
	free(threads);
err_main_ch:
	rz_th_ring_buf_free(driver.main_ch);
err_entry_points_ch:
	rz_th_queue_free(driver.entry_points_ch);
err_il_cache:
	rz_il_cache_free(il_cache);
err_none:
	return return_code && !breaked;
}
