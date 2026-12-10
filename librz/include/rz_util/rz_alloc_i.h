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

#define RZ_ALLOC_ARENA_ALIGN             16 // should be multiple of 8
#define RZ_ALLOC_ARENA_ALIGN_SHIFT       4 // log2(RZ_ALLOC_ARENA_ALIGN) // todo: remove perhaps
#define RZ_ALLOC_CHUNK_HDR_LOOKBACK_BITS 16
#define RZ_ALLOC_ARENA_MAX_CHUNK_SIZE \
	(((size_t)1 << RZ_ALLOC_CHUNK_HDR_LOOKBACK_BITS) << RZ_ALLOC_ARENA_ALIGN_SHIFT)

typedef enum rz_alloc_type_t {
	RZ_ALLOC_TYPE_STDLIB,
	RZ_ALLOC_TYPE_ARENA,
} RzAllocType;

typedef struct rz_alloc_t {
	RzAllocType type;
} RzAlloc;

static inline RzAlloc *rz_alloc_stdlib_allocator(void) {
	static const RzAlloc stdlib_allocator = { .type = RZ_ALLOC_TYPE_STDLIB };
	return (RzAlloc *)&stdlib_allocator;
}

/**
 * \brief Ambient, thread-local allocator.
 *
 * Lets a caller implicitly hand an allocator down to code that doesn't take
 * one as an explicit parameter (e.g. opbuilder-style macros), by bracketing
 * the call(s) that should use it with RZ_ALLOC_SELECT_BEGIN()/_END().
 *
 * Nesting is not supported: RZ_ALLOC_SELECT_BEGIN() warns if a selection
 * is already active, and rejects (with a warning) being passed NULL - it
 * only ever selects a real allocator; use RZ_ALLOC_SELECT_END() to clear a
 * selection instead. RZ_ALLOC_SELECT_END() takes the same allocator passed
 * to the matching _BEGIN() and warns if it doesn't match what's currently
 * selected.
 */
extern RZ_ALLOC_TH_LOCAL RzAlloc *rz_alloc_ambient_allocator;

/**
 * Select `alloc` as the ambient allocator for the call(s) that follow.
 */
#define RZ_ALLOC_SELECT_BEGIN(alloc) rz_alloc_select_begin(alloc)

/**
 * End the selection started by the matching RZ_ALLOC_SELECT_BEGIN(alloc).
 */
#define RZ_ALLOC_SELECT_END(alloc)   rz_alloc_select_end(alloc)

/**
 * Get the currently-selected ambient allocator (see RZ_ALLOC_SELECT_BEGIN()).
 */
#define RZ_ALLOC_GET_SELECTED()      rz_alloc_selected_get()

static inline void rz_alloc_select_begin(RzAlloc *alloc) {
	if (RZ_UNLIKELY(!alloc)) {
		RZ_LOG_WARN("rz_alloc_select_begin: selecting NULL is not valid; use RZ_ALLOC_SELECT_END() to clear a selection\n");
		return;
	}
	if (RZ_UNLIKELY(rz_alloc_ambient_allocator)) {
		RZ_LOG_WARN("rz_alloc_select_begin: overwriting already-selected allocator %p with %p (missing RZ_ALLOC_SELECT_END()?)\n",
			rz_alloc_ambient_allocator, alloc);
	}
	rz_alloc_ambient_allocator = alloc;
}

static inline void rz_alloc_select_end(RzAlloc *alloc) {
	if (RZ_UNLIKELY(rz_alloc_ambient_allocator != alloc)) {
		RZ_LOG_WARN("rz_alloc_select_end: expected selected allocator %p, got %p (mismatched RZ_ALLOC_SELECT_BEGIN()/_END()?)\n",
			alloc, rz_alloc_ambient_allocator);
	}
	return rz_alloc_ambient_allocator = NULL;
}

static inline RzAlloc *rz_alloc_selected_get(void) {
	return rz_alloc_ambient_allocator ? rz_alloc_ambient_allocator : rz_alloc_stdlib_allocator();
}

typedef struct rz_arena_chunk_t {
	void *arena; ///< pointer back to the arena
	struct rz_arena_chunk_t *next; ///< chain of all currently-live chunks
	ut32 ref_count; // todo: lock or atomic
	ut8 *buffer; ///< backing storage for arena-allocated nodes (part of the chunk's allocation unit)
	size_t capacity; ///< total capacity of the buffer
	size_t offset; ///< offset of the next free byte in buffer
} RzArenaChunk;

typedef enum rz_arena_mode_t {
	RZ_ARENA_MODE_MM, ///< manual memory management: blocks are freed individually via rz_alloc_free()
	RZ_ARENA_MODE_GC, ///< garbage collection: blocks are never freed individually; the whole arena is torn down when owner releases its last reference
} RzArenaMode;

typedef struct rz_arena_alloc_t {
	RzAlloc base;
	ut32 ref_count;
	RzArenaMode mode;
	RzArenaChunk *first_chunk; ///< linked list of buffer chunks
	size_t initial_capacity; ///< capacity to be reserved for initial buffer chunk allocation
} RzArenaAlloc;

#define RZ_ALLOC_ARENA_CHUNK_HDR_SIZE \
	(((sizeof(RzArenaChunk) + RZ_ALLOC_ARENA_ALIGN - 1) / RZ_ALLOC_ARENA_ALIGN) * RZ_ALLOC_ARENA_ALIGN)

// alignof(uintptr_t): malloc's returned pointer is at least this aligned, and
// adding a multiple of it preserves that alignment for the payload pointer.
#define RZ_ALLOC_BLOCK_HDR_SIZE (sizeof(struct { ut8 a; uintptr_t b; }) - sizeof(uintptr_t))

// Opaque header prepended to every block, right before the pointer returned
// to the caller.
typedef struct rz_arena_block_hdr_t {
	struct {
		ut32 alloc_type : 1;
		ut32 freed : 1;
		ut32 gc : 1; ///< copied from the owning arena's mode at allocation time, so rz_alloc_free() can skip GC blocks without chasing chunk->arena
		ut32 chunk_hdr_lookback : RZ_ALLOC_CHUNK_HDR_LOOKBACK_BITS; ///< (block - chunk->buffer) >> RZ_ALLOC_ARENA_ALIGN_SHIFT; chunk header size is added back separately since it's a compile-time constant
	};
} RzArenaBlockHdr;

// Allocate buffer chunk for a memory arena
static inline RzArenaChunk *rz_arena_chunk_new(RzArenaAlloc *arena, size_t capacity) {
	if (capacity > RZ_ALLOC_ARENA_MAX_CHUNK_SIZE) {
		RZ_LOG_WARN("rz_arena_chunk_new: requested capacity %" PFMT64u " exceeds max chunk size %" PFMT64u ", truncating\n",
			(ut64)capacity, (ut64)RZ_ALLOC_ARENA_MAX_CHUNK_SIZE);
		capacity = RZ_ALLOC_ARENA_MAX_CHUNK_SIZE;
	}

	RzArenaChunk *chunk = malloc(RZ_ALLOC_ARENA_CHUNK_HDR_SIZE + capacity);
	if (!chunk) {
		return NULL;
	}

	chunk->ref_count = 1;
	chunk->next = NULL;
	chunk->capacity = capacity;
	chunk->offset = 0;
	chunk->buffer = (ut8 *)chunk + RZ_ALLOC_ARENA_CHUNK_HDR_SIZE;
	chunk->arena = arena;

	// Keep arena reference only in MM mode
	if (arena->mode == RZ_ARENA_MODE_MM) {
		arena->ref_count += 1; // todo: atomic
	}

	return chunk;
}

// Allocate new memory arena
static inline RzAlloc *rz_alloc_arena_new(RzArenaMode mode, size_t capacity) {
	RzArenaAlloc *arena = RZ_NEW0(RzArenaAlloc);
	if (!arena) {
		return NULL;
	}
	arena->base.type = RZ_ALLOC_TYPE_ARENA;
	arena->mode = mode;
	arena->ref_count = 1;
	arena->first_chunk = NULL;
	arena->initial_capacity = capacity;
	return (RzAlloc *)arena;
}

// Add an arena reference, so the caller can share it with another owner
static inline RzAlloc *rz_alloc_arena_add_ref(RzAlloc *alloc) {
	RzArenaAlloc *arena = (RzArenaAlloc *)alloc;
	arena->ref_count += 1; // todo: atomic
	return alloc;
}

// Release an arena reference
static inline void rz_alloc_arena_free(RzAlloc *alloc) {
	RzArenaAlloc *arena = (RzArenaAlloc *)alloc;
	if (arena->ref_count-- != 1) { // todo: atomic
		return;
	}

	if (arena->mode == RZ_ARENA_MODE_GC) {
		// Free all buffer chunks together with all allocated blocks
		RzArenaChunk *chunk = arena->first_chunk;
		while (chunk) {
			RzArenaChunk *next = chunk->next;
			free(chunk);
			chunk = next;
		}
	} else {
		// All references are dropped. This means chunks should already be released.
		rz_warn_if_fail(arena->first_chunk == NULL);
	}
	free(arena);
}

// Add a reference to a buffer chunk
static inline void rz_arena_chunk_add_ref(RzArenaChunk *chunk) {
	chunk->ref_count += 1; // todo: atomic
}

// Release reference of a buffer chunk
static inline void rz_arena_chunk_free(RzArenaChunk *chunk) {
	if (chunk->ref_count-- != 1) { // todo: atomic
		return;
	}

	RzArenaAlloc *arena = (RzArenaAlloc *)chunk->arena;
	if (arena->first_chunk == chunk) {
		arena->first_chunk = chunk->next;
	} else {
		RzArenaChunk *prev = arena->first_chunk;
		while (prev && prev->next != chunk) {
			prev = prev->next;
		}
		if (prev) {
			prev->next = chunk->next;
		}
	}
	free(chunk);
	rz_alloc_arena_free((RzAlloc *)arena);
}

// Allocate a memory block via a custom allocator `alloc`
static inline void *rz_alloc_new(RzAlloc *alloc, size_t size) {
	switch (alloc->type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		RzArenaBlockHdr *block = malloc(RZ_ALLOC_BLOCK_HDR_SIZE + size); // todo: use RZ_NEW equivalent if needed
		if (!block) {
			return NULL;
		}
		block->alloc_type = RZ_ALLOC_TYPE_STDLIB;
		return (ut8 *)block + RZ_ALLOC_BLOCK_HDR_SIZE;
	}
	case RZ_ALLOC_TYPE_ARENA: {
		// Align block size up to the arena alignment so next allocation is correctly aligned as well
		size_t block_size = ((RZ_ALLOC_BLOCK_HDR_SIZE + size + RZ_ALLOC_ARENA_ALIGN - 1) / RZ_ALLOC_ARENA_ALIGN) * RZ_ALLOC_ARENA_ALIGN;
		if (RZ_UNLIKELY(block_size > RZ_ALLOC_ARENA_MAX_CHUNK_SIZE)) {
			RZ_LOG_WARN("rz_alloc_new: requested size %" PFMT64u " exceeds max chunk size %" PFMT64u "\n",
				(ut64)block_size, (ut64)RZ_ALLOC_ARENA_MAX_CHUNK_SIZE);
			return NULL;
		}
		RzArenaAlloc *arena = (RzArenaAlloc *)alloc;
		RzArenaChunk *chunk_ref = arena->first_chunk;
		RzArenaChunk *chunk = arena->first_chunk;
		if (RZ_UNLIKELY(!chunk)) {
			/* Lazy-initialize first chunk */
			chunk = rz_arena_chunk_new(arena, RZ_MAX(arena->initial_capacity, block_size));
			if (!chunk) {
				return NULL;
			}
			arena->first_chunk = chunk;
		} else if (RZ_UNLIKELY(chunk->offset + block_size > chunk->capacity)) {
			/* Grow */
			size_t new_chunk_capacity = RZ_MIN(chunk->capacity * 2, RZ_ALLOC_ARENA_MAX_CHUNK_SIZE);
			if (new_chunk_capacity < block_size) {
				new_chunk_capacity = block_size;
			}
			new_chunk_capacity = RZ_MAX(new_chunk_capacity, block_size);
			RzArenaChunk *new_chunk = rz_arena_chunk_new(arena, new_chunk_capacity);
			if (!new_chunk) {
				return NULL;
			}
			new_chunk->next = chunk;
			arena->first_chunk = new_chunk;
			chunk = new_chunk;
		}
		RzArenaBlockHdr *block = (RzArenaBlockHdr *)(chunk->buffer + chunk->offset);
		chunk->offset += block_size;
		block->alloc_type = RZ_ALLOC_TYPE_ARENA;
		block->freed = 0;
		block->gc = (arena->mode == RZ_ARENA_MODE_GC);
		block->chunk_hdr_lookback = (ut32)(((ut8 *)block - chunk->buffer) >> RZ_ALLOC_ARENA_ALIGN_SHIFT);
		rz_arena_chunk_add_ref(chunk);
		if (chunk != chunk_ref) {
			// Drop the chunk's initial reference, since only the allocated blocks should keep one
			rz_arena_chunk_free(chunk); // todo: just skip add_ref for new chunks
		}
		return (ut8 *)block + RZ_ALLOC_BLOCK_HDR_SIZE;
	}
	}
	return NULL;
}

// Allocate a zero-initialized memory block via a custom allocator `alloc`
static inline void *rz_alloc_new0(RzAlloc *alloc, size_t size) {
	switch (alloc->type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		RzArenaBlockHdr *block = calloc(1, size + RZ_ALLOC_BLOCK_HDR_SIZE); // todo: use RZ_NEWS0
		if (!block) {
			return NULL;
		}
		block->alloc_type = RZ_ALLOC_TYPE_STDLIB;
		return (ut8 *)block + RZ_ALLOC_BLOCK_HDR_SIZE;
	}
	case RZ_ALLOC_TYPE_ARENA: {
		void *p = rz_alloc_new(alloc, size);
		if (p) {
			memset(p, 0, size);
		}
		return p;
	}
	}
	return NULL;
}

// TODO
static inline void *rz_alloc_realloc(RzAlloc *alloc, void *ptr, size_t size) {
	switch (alloc->type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		RzArenaBlockHdr *block = (RzArenaBlockHdr *)((ut8 *)ptr - RZ_ALLOC_BLOCK_HDR_SIZE);
		block = realloc(block, RZ_ALLOC_BLOCK_HDR_SIZE + size);
		if (!block) {
			return NULL;
		}
		return (ut8 *)block + RZ_ALLOC_BLOCK_HDR_SIZE;
	}
	case RZ_ALLOC_TYPE_ARENA:
		// Not supported: no per-node size is tracked, so a safe copy-bound
		// can't be determined, and no RzIL op node is ever resized anyway.
		return NULL;
	}
	return NULL;
}

// Release a memory block allocated via custom allocator
static inline void rz_alloc_free(void *ptr) {
	RzArenaBlockHdr *block = (RzArenaBlockHdr *)((ut8 *)ptr - RZ_ALLOC_BLOCK_HDR_SIZE);

	switch (block->alloc_type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		free(block);
		return;
	}
	case RZ_ALLOC_TYPE_ARENA: {
		if (RZ_UNLIKELY(block->gc)) {
			// Blocks are not supposed to be freed individually
			RZ_LOG_WARN("rz_alloc_free: attempted free of a GC'd arena block %p\n", ptr);
			return;
		}
		if (RZ_UNLIKELY(block->freed)) {
			RZ_LOG_WARN("rz_alloc_free: double free of arena block %p\n", ptr);
			return;
		}
		block->freed = 1;
		RzArenaChunk *chunk = (RzArenaChunk *)((ut8 *)block - RZ_ALLOC_ARENA_CHUNK_HDR_SIZE - ((size_t)block->chunk_hdr_lookback << RZ_ALLOC_ARENA_ALIGN_SHIFT));
		rz_arena_chunk_free(chunk);
		return;
	}
	}
}

#endif // RZ_ALLOC_I_H
