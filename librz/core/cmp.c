// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cmp.h>
#include <rz_asm.h>
#include <rz_list.h>
#include <limits.h>

/** \brief Keep a short read from turning I/O fill bytes into instructions. */
static RZ_OWN ut8 *cmp_disasm_read(RzIO *io, ut64 addr, ut32 len) {
	// The invalid-instruction formatter can read a word at the end of a block.
	ut8 *buf = calloc((size_t)len + sizeof(ut32), 1);
	if (!buf) {
		return NULL;
	}
	if (rz_io_nread_at(io, addr, buf, len) != (int)len) {
		RZ_LOG_ERROR("Cannot read %" PFMT32u " bytes at 0x%" PFMT64x ".\n", len, addr);
		free(buf);
		return NULL;
	}
	return buf;
}

/** \brief Decode at the instruction's own PC, even when the other block advanced further. */
static RZ_OWN ut8 *cmp_disasm_at(RzAsm *rasm, ut64 addr, const ut8 *buf, int len, ut32 *size) {
	RzAsmOp op = { 0 };
	rz_asm_set_pc(rasm, addr);
	rz_asm_disassemble(rasm, &op, buf, len);
	*size = RZ_MAX(op.size, 1);
	ut8 *text = (ut8 *)rz_strbuf_drain_nofree(&op.buf_asm);
	rz_asm_op_fini(&op);
	return text;
}

/**
 * \brief Compare memory at \p addr1 with the memory at \p addr2
 *
 * \param core Current RzCore instance
 * \param addr1 address to read data from
 * \param addr2 address to read data from
 * \param len Number of bytes to compare, limited to INT_MAX by rz_io_nread_at().
 * \return RzCompareData* A pointer to RzCompareData comparison
 */
RZ_API RZ_OWN RzCompareData *rz_core_cmp_mem_mem(RzCore *core, ut64 addr1, ut64 addr2, ut32 len) {
	rz_return_val_if_fail(core, NULL);
	if (len > INT_MAX) {
		return NULL;
	}

	// A zero-byte comparison is valid even where malloc(0) returns NULL.
	ut8 *buf1 = malloc(RZ_MAX(len, 1));
	ut8 *buf2 = malloc(RZ_MAX(len, 1));
	if (!buf1 || !buf2) {
		goto error_goto;
	}
	if (!(rz_io_nread_at(core->io, addr1, buf1, len) == len && rz_io_nread_at(core->io, addr2, buf2, len) == len)) {
		RZ_LOG_ERROR("Cannot read %u bytes at provided addresses: 0x%" PFMT64x " 0x%" PFMT64x "\n", len, addr1, addr2);
		goto error_goto;
	}
	RzCompareData *cmp = RZ_NEW0(RzCompareData);
	if (!cmp) {
		goto error_goto;
	}
	cmp->len = len;
	cmp->data1 = buf1;
	cmp->addr1 = addr1;
	cmp->data2 = buf2;
	cmp->addr2 = addr2;
	cmp->same = rz_mem_eq(cmp->data1, cmp->data2, len);
	return cmp;

error_goto:
	free(buf1);
	free(buf2);
	return NULL;
}

/**
 * \brief Compare mem at \p addr with data \p data
 *
 * \param core Current RzCore instance
 * \param addr address to read data from
 * \param data Data to be compared
 * \param len Number of bytes to compare, limited to INT_MAX by rz_io_nread_at().
 * \return RzCompareData* A pointer to RzCompareData comparison (the data1 corresponds to the data at addr (and addr1 = addr) and data2 is the str data (and addr2 = UT64_MAX))
 */
RZ_API RZ_OWN RzCompareData *rz_core_cmp_mem_data(RzCore *core, ut64 addr, RZ_NONNULL const ut8 *data, ut32 len) {
	rz_return_val_if_fail(core && data, NULL);
	if (len > INT_MAX) {
		return NULL;
	}

	ut8 *buf1 = malloc(len * sizeof(ut8));
	if (!buf1) {
		RZ_LOG_ERROR("Cannot read at address: 0x%" PFMT64x "\n", addr);
		goto error_goto;
	}
	if (rz_io_nread_at(core->io, addr, buf1, len) != len) {
		RZ_LOG_ERROR("Cannot read %u bytes at provided address: 0x%" PFMT64x "\n", len, addr);
		goto error_goto;
	}
	RzCompareData *cmp = RZ_NEW0(RzCompareData);
	if (!cmp) {
		goto error_goto;
	}
	cmp->len = len;
	cmp->data1 = buf1;
	cmp->addr1 = addr;
	cmp->data2 = rz_mem_dup(data, len);
	cmp->addr2 = UT64_MAX;
	cmp->same = rz_mem_eq(cmp->data1, cmp->data2, len);
	return cmp;

error_goto:
	free(buf1);
	return NULL;
}

/**
 * \brief Print a comparison \p cmp according to the print mode \p mode
 *
 * \param core Current RzCore instance
 * \param cmp Byte comparison. Instruction pairs use rz_core_cmp_disasm_print().
 * \param state RzCmdStateOutput to be used (options: standard, json) (NULL means standard)
 * \return int Number of lines/diffs printed (-1 if failed)
 */
RZ_API int rz_core_cmp_print(RzCore *core, RZ_NONNULL const RzCompareData *cmp, RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && cmp, -1);

	int i, eq = 0;
	bool data_str = cmp->addr2 == UT64_MAX;
	if (cmp->len > INT_MAX) {
		return -1;
	}
	RzOutputMode mode = RZ_OUTPUT_MODE_STANDARD;
	PJ *pj = NULL;
	if (state) {
		mode = state->mode;
		pj = state->d.pj;
	}
	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_o(pj);
		pj_k(pj, "diff_bytes");
		pj_a(pj);
	}
	for (i = 0; i < cmp->len; i++) {
		if (cmp->data1[i] == cmp->data2[i]) {
			eq++;
			continue;
		}
		switch (mode) {
		case RZ_OUTPUT_MODE_STANDARD:
			rz_cons_printf(core->cons, "0x%08" PFMT64x, cmp->addr1 + i);
			if (!data_str) {
				rz_cons_printf(core->cons, "  ->  0x%08" PFMT64x, cmp->addr2 + i);
			}
			rz_cons_printf(core->cons, " (byte=%.2d)   %02x '%c'  ->  %02x '%c'\n", i + 1,
				cmp->data1[i], (IS_PRINTABLE(cmp->data1[i])) ? cmp->data1[i] : ' ',
				cmp->data2[i], (IS_PRINTABLE(cmp->data2[i])) ? cmp->data2[i] : ' ');
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(pj);
			pj_kn(pj, "offset1", cmp->addr1 + i);
			pj_kn(pj, "offset2", data_str ? i : cmp->addr2 + i);
			pj_ki(pj, "rel_offset", i);
			pj_ki(pj, "value1", (int)cmp->data1[i]);
			pj_ki(pj, "value2", (int)cmp->data2[i]);
			pj_end(pj);
			break;
		default:
			rz_warn_if_reached();
		}
	}
	if (mode == RZ_OUTPUT_MODE_STANDARD) {
		int percent = cmp->len ? (int)((ut64)eq * 100 / cmp->len) : 0;
		rz_cons_printf(core->cons, "Compare %d/%" PFMT32u " equal bytes (%d%%)\n", eq, cmp->len, percent);
	} else if (mode == RZ_OUTPUT_MODE_JSON) {
		pj_end(pj);
		pj_ki(pj, "equal_bytes", eq);
		pj_ki(pj, "total_bytes", cmp->len);
		pj_end(pj);
	}
	return cmp->len - eq;
}

/**
 * \brief Compare instructions in order until either block ends.
 *
 * \param core Current RzCore instance
 * \param addr1 Start of the first block
 * \param addr2 Start of the second block
 * \param len Number of bytes to read from each block
 * \return Instruction pairs, an empty list for zero bytes, or NULL on failure.
 */
RZ_API RZ_OWN RzList /*<RzCompareData *>*/ *rz_core_cmp_disasm(RzCore *core, ut64 addr1, ut64 addr2, ut32 len) {
	rz_return_val_if_fail(core, NULL);
	if (len > INT_MAX || (len && RZ_MAX(addr1, addr2) > UT64_MAX - (len - 1))) {
		RZ_LOG_ERROR("Invalid disassembly comparison range.\n");
		return NULL;
	}
	RzList /*<RzCompareData *>*/ *pairs = rz_list_newf((RzListFree)rz_core_cmp_free);
	if (!pairs || !len) {
		return pairs;
	}
	ut64 pc = rz_asm_get_pc(core->rasm);
	ut8 *left = cmp_disasm_read(core->io, addr1, len);
	ut8 *right = left ? cmp_disasm_read(core->io, addr2, len) : NULL;
	if (!right) {
		goto fail;
	}
	for (ut32 i = 0, j = 0; i < len && j < len;) {
		RzCompareData *pair = RZ_NEW0(RzCompareData);
		if (!pair) {
			goto fail;
		}
		ut32 size1, size2;
		pair->len = UT32_MAX;
		pair->addr1 = addr1 + i;
		pair->addr2 = addr2 + j;
		pair->data1 = cmp_disasm_at(core->rasm, pair->addr1, left + i, len - i, &size1);
		pair->data2 = cmp_disasm_at(core->rasm, pair->addr2, right + j, len - j, &size2);
		if (!pair->data1 || !pair->data2 || !rz_list_append(pairs, pair)) {
			rz_core_cmp_free(pair);
			goto fail;
		}
		pair->same = !strcmp((const char *)pair->data1, (const char *)pair->data2);
		i += size1;
		j += size2;
	}
	goto cleanup;
fail:
	rz_list_free(pairs);
	pairs = NULL;
cleanup:
	rz_asm_set_pc(core->rasm, pc);
	free(left);
	free(right);
	return pairs;
}

/**
 * \brief Free RzCompareData object
 *
 * \param cmp RzCompareData object to be freed
 * \return void
 */
RZ_API void rz_core_cmp_free(RzCompareData *cmp) {
	if (!cmp) {
		return;
	}
	RZ_FREE(cmp->data1);
	RZ_FREE(cmp->data2);
	free(cmp);
}

/**
 * \brief Print the instruction comparison data \p compare
 *
 * \param core Current RzCore instance
 * \param compare list of RzCompareData of instructions
 * \param unified print in unified form
 * \return True on success.
 */
RZ_API bool rz_core_cmp_disasm_print(RzCore *core, const RzList /*<RzCompareData *>*/ *compare, bool unified) {
	rz_return_val_if_fail(core && compare, false);
	int hascolor = rz_config_get_i(core->config, "scr.color");
	int cols = core->print->cols * 2;
	RzConsPrintablePalette *pal = &core->cons->context->pal;
	RzListIter *it;
	RzCompareData *cmp;

	if (unified) {
		rz_list_foreach (compare, it, cmp) {
			if (cmp->same) {
				rz_cons_printf(core->cons, " 0x%08" PFMT64x "  %s\n",
					cmp->addr1, cmp->data1);
			} else {
				if (hascolor) {
					rz_cons_print(core->cons, pal->graph_false);
				}
				rz_cons_printf(core->cons, "-0x%08" PFMT64x "  %s\n",
					cmp->addr1, cmp->data1);
				if (hascolor) {
					rz_cons_print(core->cons, pal->graph_true);
				}
				rz_cons_printf(core->cons, "+0x%08" PFMT64x "  %s\n",
					cmp->addr2, cmp->data2);
				if (hascolor) {
					rz_cons_print(core->cons, Color_RESET);
				}
			}
		}
	} else {
		rz_list_foreach (compare, it, cmp) {
			if (hascolor) {
				rz_cons_print(core->cons, cmp->same ? pal->graph_true : pal->graph_false);
			}
			rz_cons_printf(core->cons, " 0x%08" PFMT64x "  %-*s ",
				cmp->addr1, cols, cmp->data1);
			rz_cons_printf(core->cons, "%c 0x%08" PFMT64x "  %s\n",
				cmp->same ? '=' : '!', cmp->addr2, cmp->data2);
			if (hascolor) {
				rz_cons_print(core->cons, Color_RESET);
			}
		}
	}

	return true;
}

/**
 * \defgroup cmpwatch Memory watcher functions API
 * API for memory watcher functions
 * \{
 */
RZ_API void rz_core_cmpwatch_free(RzCoreCmpWatcher *w) {
	if (!w) {
		return;
	}
	free(w->ndata);
	free(w->odata);
	free(w);
}

/**
 * \brief Get the memory watcher at address \p addr
 *
 * \param core Current RzCore instance
 * \param addr Expected address for the memory watcher to be found
 * \return RzCoreCmpWatcher* Pointer to the found memory watcher; NULL if not found
 */
RZ_API RzCoreCmpWatcher *rz_core_cmpwatch_get(RzCore *core, ut64 addr) {
	rz_return_val_if_fail(core, NULL);
	RzListIter *iter;
	RzCoreCmpWatcher *w;
	rz_list_foreach (core->watchers, iter, w) {
		if (addr == w->addr) {
			return w;
		}
	}
	return NULL;
}

/**
 * \brief Add a memory watcher at address \p addr od size \p size and command \p cmd
 *
 * \param core Current RzCore instance
 * \param addr Address where to add the new memory watcher
 * \param size Size of the memory watcher to be addded
 * \param cmd Command to be associated with the memory watcher
 * \return bool true if successful, false otherwise
 */
RZ_API bool rz_core_cmpwatch_add(RzCore *core, ut64 addr, int size, const char *cmd) {
	rz_return_val_if_fail(core, false);
	RzCoreCmpWatcher *cmpw;
	bool to_add = false;
	if (size < 1) {
		return false;
	}
	cmpw = rz_core_cmpwatch_get(core, addr);
	if (!cmpw) {
		to_add = true;
		cmpw = RZ_NEW(RzCoreCmpWatcher);
		if (!cmpw) {
			return false;
		}
		cmpw->addr = addr;
	}
	ut8 *ndata = malloc(size);
	if (!ndata) {
		if (to_add) {
			free(cmpw);
		}
		return false;
	}
	if (!to_add) {
		RZ_FREE(cmpw->odata);
		RZ_FREE(cmpw->ndata);
	} else {
		cmpw->odata = NULL;
	}
	cmpw->size = size;
	snprintf(cmpw->cmd, sizeof(cmpw->cmd), "%s", cmd);
	cmpw->ndata = ndata;
	rz_io_nread_at(core->io, addr, cmpw->ndata, size);
	if (to_add) {
		rz_list_append(core->watchers, cmpw);
	}
	return true;
}

/**
 * \brief Delete a memory watcher at address \p addr
 *
 * \param core Current RzCore instance
 * \param addr Address of the memory watcher to be deleted (if UT64_MAX, then all memory watchers will be deleted)
 * \return bool true if found and deleted; false otherwise
 */
RZ_API bool rz_core_cmpwatch_del(RzCore *core, ut64 addr) {
	rz_return_val_if_fail(core, false);
	int ret = false;
	RzCoreCmpWatcher *w;
	RzListIter *iter, *iter2;
	rz_list_foreach_safe (core->watchers, iter, iter2, w) {
		if (w->addr == addr || addr == UT64_MAX) {
			rz_list_delete(core->watchers, iter);
			ret = true;
		}
	}
	return ret;
}

/**
 * \brief Show/print the memory watcher present at address \p addr
 *
 * \param core Current RzCore instance
 * \param addr Address of the memory watcher to be printed (if UT64_MAX, then all memory watchers will be printed)
 * \param mode Output mode: RZ_OUTPUT_MODE_STANDARD or RZ_OUTPUT_MODE_JSON
 *
 * Prints nothing, or an empty JSON array, if no memory watcher is found at \p addr.
 */
RZ_API void rz_core_cmpwatch_show(RzCore *core, ut64 addr, RzOutputMode mode) {
	rz_return_if_fail(core);
	char cmd[128];
	RzListIter *iter;
	RzCoreCmpWatcher *w;
	PJ *pj = NULL;
	if (mode == RZ_OUTPUT_MODE_JSON) {
		pj = pj_new();
		if (!pj) {
			return;
		}
		pj_a(pj);
	}
	rz_list_foreach (core->watchers, iter, w) {
		if (addr != UT64_MAX && w->addr != addr) {
			continue;
		}
		int is_diff = w->odata ? memcmp(w->odata, w->ndata, w->size) : 0;
		switch (mode) {
		case RZ_OUTPUT_MODE_STANDARD:
			rz_cons_printf(core->cons, "0x%08" PFMT64x "%s\n", w->addr, is_diff ? " modified" : "");
			snprintf(cmd, sizeof(cmd), "%s @ %" PFMT64d " @!%d", w->cmd, w->addr, w->size);
			rz_core_cmd0(core, cmd);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(pj);
			pj_kn(pj, "addr", w->addr);
			pj_ki(pj, "size", w->size);
			pj_ks(pj, "cmd", w->cmd);
			pj_kb(pj, "modified", is_diff);
			pj_end(pj);
			break;
		default:
			rz_warn_if_reached();
		}
	}
	if (pj) {
		pj_end(pj);
		rz_cons_println(core->cons, pj_string(pj));
		pj_free(pj);
	}
}

/**
 * \brief Update the memory watcher at address \p addr
 *
 * \param core Current RzCore instance
 * \param addr Address of the memory watcher to be updated (if UT64_MAX, then all memory watchers will be updated)
 * \return bool true if any memory watcher was updated; false otherwise
 */
RZ_API bool rz_core_cmpwatch_update(RzCore *core, ut64 addr) {
	rz_return_val_if_fail(core, false);
	RzCoreCmpWatcher *w;
	RzListIter *iter;
	bool ret = false;
	rz_list_foreach (core->watchers, iter, w) {
		if (addr != UT64_MAX && w->addr != addr) {
			continue;
		}
		free(w->odata);
		w->odata = w->ndata;
		w->ndata = malloc(w->size);
		if (!w->ndata) {
			return false;
		}
		rz_io_nread_at(core->io, w->addr, w->ndata, w->size);
		ret = true;
	}
	return ret;
}

/**
 * \brief Revert/reset a memory watcher at address \p addr
 *
 * \param core Current RzCore instance
 * \param addr Address of the memory watcher to be reset (if UT64_MAX, then all memory watchers will be reset)
 * \return bool true if the memory watcher was resetted; false otherwise
 */
RZ_API bool rz_core_cmpwatch_revert(RzCore *core, ut64 addr) {
	rz_return_val_if_fail(core, false);
	RzCoreCmpWatcher *w;
	int ret = false;
	RzListIter *iter;
	rz_list_foreach (core->watchers, iter, w) {
		if (w->addr == addr || addr == UT64_MAX) {
			if (w->odata) {
				free(w->ndata);
				w->ndata = w->odata;
				w->odata = NULL;
				ret = true;
			}
		}
	}
	return ret;
}
/** \} */
