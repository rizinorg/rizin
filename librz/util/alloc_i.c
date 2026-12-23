// SPDX-FileCopyrightText: 2026 <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_alloc_i.h>

#define RZ_ALLOC_ARENA_ALIGN_SHIFT       4 // resulting RZ_ALLOC_ARENA_ALIGN should be multiple of 8
#define RZ_ALLOC_ARENA_ALIGN             (1u << RZ_ALLOC_ARENA_ALIGN_SHIFT)
#define RZ_ALLOC_CHUNK_HDR_LOOKBACK_BITS 29 // fills the rest of the block header's first ut32, alongside its 3 flag bits
#define RZ_ALLOC_ARENA_MAX_CHUNK_SIZE \
	(((size_t)1 << RZ_ALLOC_CHUNK_HDR_LOOKBACK_BITS) << RZ_ALLOC_ARENA_ALIGN_SHIFT)

/**
 * \brief Private definition backing the opaque RzAlloc struct.
 */
struct rz_alloc_t {
	RzAllocType type;
};

/**
 * \brief A single buffer chunk backing a memory arena; an arena may hold multiple
 * chunks, linked together via `next`.
 */
typedef struct rz_arena_chunk_t {
	void *arena; ///< pointer back to the arena
	struct rz_arena_chunk_t *next; ///< chain of all currently-live chunks
	ut32 ref_count; // todo: lock or atomic
	ut8 *buffer; ///< backing storage for arena-allocated nodes (part of the chunk's allocation unit)
	size_t capacity; ///< total capacity of the buffer
	size_t offset; ///< offset of the next free byte in buffer
} RzArenaChunk;

/**
 * \brief Private definition backing a memory arena allocator (RZ_ALLOC_TYPE_ARENA).
 */
typedef struct rz_arena_alloc_t {
	RzAlloc base;
	ut32 ref_count;
	RzArenaMode mode;
	RzArenaChunk *first_chunk; ///< linked list of buffer chunks
	size_t initial_capacity; ///< capacity to be reserved for initial buffer chunk allocation
	RzArenaChunk *spare_storage; ///< keep pointer to last chunk so it can be reused (only for MM mode)
} RzArenaAlloc;

#define RZ_ALLOC_ARENA_CHUNK_HDR_SIZE \
	(((sizeof(RzArenaChunk) + RZ_ALLOC_ARENA_ALIGN - 1) / RZ_ALLOC_ARENA_ALIGN) * RZ_ALLOC_ARENA_ALIGN)

typedef struct rz_alloc_align_probe_t {
	ut8 a;
	uintptr_t b;
} RzAllocAlignProbe;

#define RZ_ALLOC_UINTPTR_ALIGN (sizeof(RzAllocAlignProbe) - sizeof(uintptr_t)) // alignof(uintptr_t)

/**
 * \brief Opaque header prepended to every block.
 */
RZ_PACKED(struct rz_arena_block_hdr_t {
	struct {
		ut32 alloc_type : 1;
		ut32 freed : 1;
		ut32 gc : 1; ///< copied from the owning arena's mode at allocation time.
		ut32 size_m1 : RZ_ALLOC_CHUNK_HDR_LOOKBACK_BITS; ///< (block_size / RZ_ALLOC_ARENA_ALIGN) minus 1.
	};
	ut32 chunk_hdr_lookback; ///< distance of the block relative to the chunk header (only low RZ_ALLOC_CHUNK_HDR_LOOKBACK_BITS bits are used).
});
typedef struct rz_arena_block_hdr_t RzArenaBlockHdr;

/**
 * \brief Size of the header reserved before every block's payload pointer.
 *
 * Rounds sizeof(RzArenaBlockHdr) up to a multiple of alignof(uintptr_t), so
 * the payload pointer returned to the caller stays uintptr_t-aligned.
 */
#define RZ_ALLOC_BLOCK_HDR_SIZE \
	(((sizeof(RzArenaBlockHdr) + RZ_ALLOC_UINTPTR_ALIGN - 1) / RZ_ALLOC_UINTPTR_ALIGN) * RZ_ALLOC_UINTPTR_ALIGN)

/**
 * \brief Largest payload size that can be passed to rz_arena_block_size() without
 * overflowing the size_t arithmetic it performs internally.
 */
#define RZ_ALLOC_ARENA_MAX_PAYLOAD_SIZE \
	(RZ_ALLOC_ARENA_MAX_CHUNK_SIZE - RZ_ALLOC_BLOCK_HDR_SIZE - (RZ_ALLOC_ARENA_ALIGN - 1))

/**
 * \brief Get the shared passthrough allocator, backed directly by malloc()/free()/realloc().
 *
 * \return a borrowed, static RzAlloc singleton
 */
RZ_API RzAlloc *rz_alloc_stdlib_allocator(void) {
	static const RzAlloc stdlib_allocator = { .type = RZ_ALLOC_TYPE_STDLIB };
	return (RzAlloc *)&stdlib_allocator;
}

/**
 * \brief Returns the default allocator.
 *
 * \return a borrowed RzAlloc
 */
RZ_API RzAlloc *rz_alloc_default_allocator(void) {
	return rz_alloc_stdlib_allocator();
}

/**
 * Allocate buffer chunk for a memory arena
 */
static RzArenaChunk *rz_arena_chunk_new(RzArenaAlloc *arena, size_t capacity) {
	if (capacity > RZ_ALLOC_ARENA_MAX_CHUNK_SIZE) {
		RZ_LOG_WARN("rz_arena_chunk_new: requested capacity %" PFMT64u " exceeds max chunk size %" PFMT64u ", truncating\n",
			(ut64)capacity, (ut64)RZ_ALLOC_ARENA_MAX_CHUNK_SIZE);
		capacity = RZ_ALLOC_ARENA_MAX_CHUNK_SIZE;
	}

	if (arena->spare_storage) {
		if (arena->spare_storage->capacity >= capacity) {
			RzArenaChunk *chunk = arena->spare_storage;
			arena->spare_storage = NULL;
			chunk->ref_count = 1; // todo: atomic store
			chunk->next = NULL;
			chunk->offset = 0;
			if (arena->mode == RZ_ARENA_MODE_MM) {
				arena->ref_count += 1; // todo: atomic
			}
			return chunk;
		}
		free(arena->spare_storage);
		arena->spare_storage = NULL;
	}

	RzArenaChunk *chunk = malloc(RZ_ALLOC_ARENA_CHUNK_HDR_SIZE + capacity);
	if (RZ_UNLIKELY(!chunk)) {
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

/**
 * \brief Create a new memory arena allocator.
 *
 * \param mode RZ_ARENA_MODE_MM (blocks freed individually) or RZ_ARENA_MODE_GC
 * (blocks freed in bulk when the arena is freed)
 * \param capacity capacity to reserve for the arena's first buffer chunk
 * \return newly-created arena allocator, or NULL on failure
 */
RZ_API RzAlloc *rz_alloc_arena_new(RzArenaMode mode, size_t capacity) {
	RzArenaAlloc *arena = RZ_NEW0(RzArenaAlloc);
	if (RZ_UNLIKELY(!arena)) {
		return NULL;
	}
	arena->base.type = RZ_ALLOC_TYPE_ARENA;
	arena->mode = mode;
	arena->ref_count = 1;
	arena->first_chunk = NULL;
	arena->initial_capacity = capacity;
	arena->spare_storage = NULL;
	return (RzAlloc *)arena;
}

/**
 * \brief Add a reference to an arena allocator, so the caller can share it with another owner.
 *
 * \param alloc arena allocator to add a reference to
 * \return \p alloc, with its reference count incremented
 */
RZ_API RzAlloc *rz_alloc_arena_add_ref(RzAlloc *alloc) {
	RzArenaAlloc *arena = (RzArenaAlloc *)alloc;
	arena->ref_count += 1; // todo: atomic
	return alloc;
}

/**
 * \brief Release a reference to an arena allocator.
 *
 * \param alloc arena allocator to release a reference to
 */
RZ_API void rz_alloc_arena_free(RzAlloc *alloc) {
	if (!alloc) {
		return;
	}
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
	free(arena->spare_storage);
	free(arena);
}

/**
 * Add a reference to a buffer chunk
 */
static void rz_arena_chunk_add_ref(RzArenaChunk *chunk) {
	chunk->ref_count += 1; // todo: atomic
}

/**
 * Release reference of a buffer chunk
 */
static void rz_arena_chunk_free(RzArenaChunk *chunk) {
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
	if (!arena->spare_storage) {
		arena->spare_storage = chunk;
	} else {
		free(chunk);
	}
	rz_alloc_arena_free((RzAlloc *)arena);
}

/**
 * Recover the owning chunk of an arena block from its header's chunk_hdr_lookback field.
 */
static RzArenaChunk *rz_arena_chunk_from_block(RzArenaBlockHdr *block) {
	return (RzArenaChunk *)((ut8 *)block - RZ_ALLOC_ARENA_CHUNK_HDR_SIZE - ((size_t)block->chunk_hdr_lookback << RZ_ALLOC_ARENA_ALIGN_SHIFT));
}

/**
 * \brief Round a payload size up to the arena alignment, including the block
 * header, so the resulting block size is correctly aligned for the next
 * allocation.
 *
 * \param size requested block payload size in bytes
 * \return total block size (header + payload), rounded up to RZ_ALLOC_ARENA_ALIGN
 */
static size_t rz_arena_block_size(size_t size) {
	return ((RZ_ALLOC_BLOCK_HDR_SIZE + size + RZ_ALLOC_ARENA_ALIGN - 1) / RZ_ALLOC_ARENA_ALIGN) * RZ_ALLOC_ARENA_ALIGN;
}

/**
 * \brief Allocate a memory block via a custom allocator.
 *
 * \param alloc allocator to allocate from
 * \param size size in bytes of the block to allocate
 * \return newly-allocated block, or NULL on failure
 */
RZ_API void *rz_alloc_new(RzAlloc *alloc, size_t size) {
	switch (alloc->type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		if (RZ_UNLIKELY(size > SIZE_MAX - RZ_ALLOC_BLOCK_HDR_SIZE)) {
			RZ_LOG_WARN("rz_alloc_new: requested size %" PFMT64u " is too large\n", (ut64)size);
			return NULL;
		}
		RzArenaBlockHdr *block = malloc(RZ_ALLOC_BLOCK_HDR_SIZE + size); // todo: use RZ_NEW equivalent if needed
		if (RZ_UNLIKELY(!block)) {
			return NULL;
		}
		block->alloc_type = RZ_ALLOC_TYPE_STDLIB;
		return (ut8 *)block + RZ_ALLOC_BLOCK_HDR_SIZE;
	}
	case RZ_ALLOC_TYPE_ARENA: {
		if (RZ_UNLIKELY(size > RZ_ALLOC_ARENA_MAX_PAYLOAD_SIZE)) {
			RZ_LOG_WARN("rz_alloc_new: requested size %" PFMT64u " exceeds max chunk size %" PFMT64u "\n",
				(ut64)size, (ut64)RZ_ALLOC_ARENA_MAX_CHUNK_SIZE);
			return NULL;
		}
		size_t block_size = rz_arena_block_size(size);
		RzArenaAlloc *arena = (RzArenaAlloc *)alloc;
		RzArenaChunk *chunk_ref = arena->first_chunk;
		RzArenaChunk *chunk = arena->first_chunk;
		if (RZ_UNLIKELY(!chunk)) {
			/* Lazy-initialize first chunk */
			chunk = rz_arena_chunk_new(arena, RZ_MAX(arena->initial_capacity, block_size));
			if (RZ_UNLIKELY(!chunk)) {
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
			if (RZ_UNLIKELY(!new_chunk)) {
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
		block->size_m1 = (ut32)((block_size >> RZ_ALLOC_ARENA_ALIGN_SHIFT) - 1);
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

/**
 * \brief Allocate a zero-initialized memory block via a custom allocator.
 *
 * \param alloc allocator to allocate from
 * \param size size in bytes of the block to allocate
 * \return newly-allocated, zero-initialized block, or NULL on failure
 */
RZ_API void *rz_alloc_new0(RzAlloc *alloc, size_t size) {
	switch (alloc->type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		if (RZ_UNLIKELY(size > SIZE_MAX - RZ_ALLOC_BLOCK_HDR_SIZE)) {
			RZ_LOG_WARN("rz_alloc_new0: requested size %" PFMT64u " is too large\n", (ut64)size);
			return NULL;
		}
		RzArenaBlockHdr *block = calloc(1, size + RZ_ALLOC_BLOCK_HDR_SIZE); // todo: use RZ_NEWS0
		if (RZ_UNLIKELY(!block)) {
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

/**
 * \brief Resize a block previously allocated via `rz_alloc_new()`/`rz_alloc_new0()`.
 *
 * \param ptr block to resize; if NULL, a new block is allocated using the default allocator
 * \param size new size in bytes
 * \return resized block (may differ from \p ptr), or NULL on failure
 */
RZ_API void *rz_alloc_realloc(void *ptr, size_t size) {
	if (RZ_UNLIKELY(!ptr)) {
		// The `rz_alloc_new*()` APIs return a non-NULL pointer even for size of `0`.
		// So if `ptr` is `NULL` here it means it hasn't been allocated via the
		// `rz_alloc_new*()` functions.
		return rz_alloc_new(rz_alloc_default_allocator(), size);
	}
	RzArenaBlockHdr *block = (RzArenaBlockHdr *)((ut8 *)ptr - RZ_ALLOC_BLOCK_HDR_SIZE);
	switch (block->alloc_type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		if (RZ_UNLIKELY(size > SIZE_MAX - RZ_ALLOC_BLOCK_HDR_SIZE)) {
			RZ_LOG_WARN("rz_alloc_realloc: requested size %" PFMT64u " is too large\n", (ut64)size);
			return NULL;
		}
		block = realloc(block, RZ_ALLOC_BLOCK_HDR_SIZE + size);
		if (RZ_UNLIKELY(!block)) {
			return NULL;
		}
		return (ut8 *)block + RZ_ALLOC_BLOCK_HDR_SIZE;
	}
	case RZ_ALLOC_TYPE_ARENA: {
		if (RZ_UNLIKELY(size > RZ_ALLOC_ARENA_MAX_PAYLOAD_SIZE)) {
			RZ_LOG_WARN("rz_alloc_realloc: requested size %" PFMT64u " exceeds max chunk size %" PFMT64u "\n",
				(ut64)size, (ut64)RZ_ALLOC_ARENA_MAX_CHUNK_SIZE);
			return NULL;
		}
		size_t old_block_size = ((size_t)block->size_m1 + 1) << RZ_ALLOC_ARENA_ALIGN_SHIFT;
		if (rz_arena_block_size(size) <= old_block_size) {
			// In case of shrinking, no need to do anything
			return ptr;
		}
		void *new_ptr = rz_alloc_new((RzAlloc *)rz_arena_chunk_from_block(block)->arena, size);
		if (RZ_UNLIKELY(!new_ptr)) {
			return NULL;
		}
		memcpy(new_ptr, ptr, RZ_MIN(old_block_size - RZ_ALLOC_BLOCK_HDR_SIZE, size));
		if (!block->gc) {
			rz_alloc_free(ptr);
		}
		return new_ptr;
	}
	}
	return NULL;
}

/**
 * \brief Free a block allocated via `rz_alloc_new*()`/`rz_alloc_realloc()`.
 *
 * \param ptr block to free
 */
RZ_API void rz_alloc_free(void *ptr) {
	if (!ptr) {
		return;
	}
	RzArenaBlockHdr *block = (RzArenaBlockHdr *)((ut8 *)ptr - RZ_ALLOC_BLOCK_HDR_SIZE);

	switch (block->alloc_type) {
	case RZ_ALLOC_TYPE_STDLIB: {
		free(block);
		return;
	}
	case RZ_ALLOC_TYPE_ARENA: {
		if (RZ_UNLIKELY(block->gc)) {
			// Blocks are not supposed to be freed individually in GC mode
			RZ_LOG_WARN("rz_alloc_free: attempted free of a GC'd arena block %p\n", ptr);
			return;
		}
		if (RZ_UNLIKELY(block->freed)) {
			RZ_LOG_WARN("rz_alloc_free: double free of arena block %p\n", ptr);
			return;
		}
		block->freed = 1;
		rz_arena_chunk_free(rz_arena_chunk_from_block(block));
		return;
	}
	}
}

/**
 * \brief Recover the allocator a block was allocated with.
 *
 * \param ptr block previously allocated with rz_alloc_new()/rz_alloc_new0()
 * \return a borrowed RzAlloc
 */
RZ_API RZ_BORROW RzAlloc *rz_alloc_allocator_of(RZ_NONNULL void *ptr) {
	RzArenaBlockHdr *block = (RzArenaBlockHdr *)((ut8 *)ptr - RZ_ALLOC_BLOCK_HDR_SIZE);
	switch (block->alloc_type) {
	case RZ_ALLOC_TYPE_STDLIB:
		return rz_alloc_stdlib_allocator();
	case RZ_ALLOC_TYPE_ARENA:
		return (RzAlloc *)rz_arena_chunk_from_block(block)->arena;
	}
	return NULL;
}

static RZ_ALLOC_TH_LOCAL RzAlloc *rz_alloc_ambient_allocator = NULL;

/**
 * \brief Returns the allocator currently selected via rz_alloc_tla_select_begin(),
 * or the default allocator if none is selected.
 *
 * \return a borrowed RzAlloc
 */
RZ_API RZ_BORROW RzAlloc *rz_alloc_tla_get(void) {
	return rz_alloc_ambient_allocator ? rz_alloc_ambient_allocator : rz_alloc_default_allocator();
}

/**
 * \brief Select `alloc` as the thread-local (ambient) allocator.
 *
 * Nesting is not supported: warns if a selection is already active, or if
 * `alloc` is a NULL pointer. `rz_alloc_tla_select_end()` should be used to
 * clear a selection instead.
 *
 * \param alloc allocator to select as ambient for the call(s) that follow
 */
RZ_API void rz_alloc_tla_select_begin(RzAlloc *alloc) {
	if (RZ_UNLIKELY(!alloc)) {
		RZ_LOG_WARN("rz_alloc_tla_select_begin: selecting NULL is not valid; use rz_alloc_tla_select_end() to clear a selection\n");
		return;
	}
	if (RZ_UNLIKELY(rz_alloc_ambient_allocator)) {
		RZ_LOG_WARN("rz_alloc_tla_select_begin: overwriting already-selected allocator %p with %p (missing rz_alloc_tla_select_end()?)\n",
			rz_alloc_ambient_allocator, alloc);
	}
	rz_alloc_ambient_allocator = alloc;
}

/**
 * \brief End the selection started by the matching rz_alloc_tla_select_begin(alloc).
 *
 * \param alloc allocator passed to the matching rz_alloc_tla_select_begin() call
 */
RZ_API void rz_alloc_tla_select_end(RzAlloc *alloc) {
	if (RZ_UNLIKELY(rz_alloc_ambient_allocator != alloc)) {
		RZ_LOG_WARN("rz_alloc_tla_select_end: expected selected allocator %p, got %p (mismatched rz_alloc_tla_select_begin()/_end()?)\n",
			alloc, rz_alloc_ambient_allocator);
	}
	rz_alloc_ambient_allocator = NULL;
}

/**
 * \brief Perform a rz_alloc_new() using the currently-selected thread-local
 * (ambient) allocator.
 *
 * \param size size in bytes of the block to allocate
 * \return newly-allocated block, or NULL on failure
 */
RZ_API void *rz_alloc_tla_new(size_t size) {
	return rz_alloc_new(rz_alloc_tla_get(), size);
}

/**
 * \brief Perform a rz_alloc_new0() using the currently-selected thread-local
 * (ambient) allocator.
 *
 * \param size size in bytes of the block to allocate
 * \return newly-allocated, zero-initialized block, or NULL on failure
 */
RZ_API void *rz_alloc_tla_new0(size_t size) {
	return rz_alloc_new0(rz_alloc_tla_get(), size);
}
