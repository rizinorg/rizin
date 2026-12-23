// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file wasm_structs.h
 * Writers of the WebAssembly binary structures, with the RzBuffer offset API:
 * each writer writes the fields at the offset and moves past them.
 *
 * This header is private to RzBin, unlike wasm.h which the wasm disassembler includes
 * too, so it also declares the creator of wasm_create.c.
 */

#ifndef WASM_STRUCTS_H
#define WASM_STRUCTS_H

#include "wasm.h"

RZ_IPI ut64 wasm_uleb128_size(ut64 value);
RZ_IPI bool wasm_write_uleb128(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut64 value);
RZ_IPI bool wasm_write_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut32 version);
RZ_IPI bool wasm_write_section_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmSection *s);
RZ_IPI bool wasm_write_type_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmTypeEntry *s);
RZ_IPI bool wasm_write_limits(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmResizableLimits *s);
RZ_IPI bool wasm_write_code_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmCodeEntry *s, RZ_NULLABLE const ut8 *code);
RZ_IPI bool wasm_write_data_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const RzBinWasmDataEntry *s, RZ_NONNULL const ut8 *init_expr, RZ_NULLABLE const ut8 *data);

RZ_IPI RZ_OWN RzBuffer *wasm_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt);

#endif /* WASM_STRUCTS_H */
