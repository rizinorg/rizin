// SPDX-FileCopyrightText: 2026 <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_ALLOC_I_H
#define RZ_ALLOC_I_H

#include <rz_types.h>
#include <rz_th.h>
#include <rz_util/rz_intervaltree.h>
#include <rz_util/rz_log.h>
#include <rz_util/rz_alloc_tl_temp.h>

/**
 * \file
 * \brief Custom memory allocator with "passthrough" and "memory arena" backends.
 *
 * Passthrough allocator:
 *
 * 		A thin wrapper around `malloc()`/`free()`/`realloc()`.
 *
 * Memory arena allocator:
 *
 * 		Pre-allocates a large buffer (potentially split in chunks) and breaks it
 * 		into smaller blocks, allocated through an ever-increasing `offset` index.
 * 		The arena itself is reference-counted.
 *
 * 		Supports two modes:
 *
 * 		  - Manual Memory Management (MM): each allocated block is expected to be
 * 				freed by the user. The arena is freed when all it's references are dropped
 * 				and all it's blocks are freed (which also keep a reference to the arena).
 * 				Attempting to free a block more than once logs a warning, and doesn't
 * 				decrease references further.
 *
 * 		  - Garbage Collection (GC): blocks are not freed by the user individually, but in
 *	 			bulk when the arena is torn down. The arena is freed when it's
 *				references are dropped (blocks don't hold references to the arena in
 *				this mode). Attempting to free a GC'ed block generates a warning.
 *
 * Examples:
 *
 * 		```
 * 		// Passthrough (stdlib) allocator
 * 		void *block = rz_alloc_new(rz_alloc_stdlib_allocator(), size);
 * 		rz_alloc_free(block);
 *		```
 *
 *		```
 * 		// Arena allocator (MM mode): blocks are freed individually
 * 		RzAlloc *arena = rz_alloc_arena_new(RZ_ARENA_MODE_MM, initial_capacity);
 * 		void *block = rz_alloc_new(arena, size);
 * 		rz_alloc_free(block);
 * 		rz_alloc_arena_free(arena); // it's also valid to free the arena before the blocks
 *		```
 *
 *		```
 * 		// Arena allocator (GC mode): blocks are freed all at once
 * 		RzAlloc *arena = rz_alloc_arena_new(RZ_ARENA_MODE_GC, initial_capacity);
 * 		void *block = rz_alloc_new(arena, size);
 * 		rz_alloc_arena_free(arena); // frees `block` too
 *		```
 */

typedef enum rz_alloc_type_t {
	RZ_ALLOC_TYPE_STDLIB,
	RZ_ALLOC_TYPE_ARENA,
} RzAllocType;

typedef struct rz_alloc_t RzAlloc;

typedef enum rz_arena_mode_t {
	RZ_ARENA_MODE_MM, ///< manual memory management: blocks are freed individually via rz_alloc_free()
	RZ_ARENA_MODE_GC, ///< garbage collection: blocks are never freed individually; the whole arena is torn down when owner releases its last reference
} RzArenaMode;

RZ_API RZ_BORROW RzAlloc *rz_alloc_stdlib_allocator(void);
RZ_API RZ_BORROW RzAlloc *rz_alloc_default_allocator(void);
RZ_API RZ_OWN RzAlloc *rz_alloc_arena_new(RzArenaMode mode, size_t capacity);
RZ_API RZ_OWN RzAlloc *rz_alloc_arena_add_ref(RZ_NONNULL RzAlloc *alloc);
RZ_API void rz_alloc_arena_free(RZ_NULLABLE RzAlloc *alloc);

RZ_API RZ_OWN void *rz_alloc_new(RZ_NONNULL RzAlloc *alloc, size_t size);
RZ_API RZ_OWN void *rz_alloc_new0(RZ_NONNULL RzAlloc *alloc, size_t size);
RZ_API RZ_OWN void *rz_alloc_realloc(RZ_NULLABLE void *ptr, size_t size);
RZ_API void rz_alloc_free(RZ_NULLABLE void *ptr);
RZ_API RZ_BORROW RzAlloc *rz_alloc_allocator_of(RZ_NONNULL void *ptr);

RZ_API void rz_alloc_tla_select_begin(RZ_NONNULL RzAlloc *alloc);
RZ_API void rz_alloc_tla_select_end(RZ_NONNULL RzAlloc *alloc);
RZ_API RZ_BORROW RzAlloc *rz_alloc_tla_get(void);
RZ_API RZ_OWN void *rz_alloc_tla_new(size_t size);
RZ_API RZ_OWN void *rz_alloc_tla_new0(size_t size);

#endif // RZ_ALLOC_I_H
