// SPDX-FileCopyrightText: 2023 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * Implements common bit operation perfomed on values.
 */

#include <rz_util/rz_assert.h>
#include <rz_il/rz_il_opcodes.h>
#include <rz_types.h>

/**
 * \brief Builds a \p bits wide bitvector constant with every bit set.
 *
 * Up to 64 bits this is the same literal as rz_il_op_new_bitv_from_ut64(bits, -1),
 * which only sets the low 64 bits of wider bitvectors. Wider ones are built as ~0.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_all_ones(ut32 bits) {
	if (bits <= 64) {
		return rz_il_op_new_bitv_from_ut64(bits, -1);
	}
	return rz_il_op_new_log_not(rz_il_op_new_bitv_from_ut64(bits, 0));
}

/**
 * \brief Builds a mask with the low \p count bits set.
 *
 * Performed operation: (~0 >> (bits - count));
 *
 * \param count Number of bits to set, at most \p bits. It must be a bitvector of size \p count_bits.
 * \param count_bits Width of \p count.
 * \param bits Width of the result.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_low_bits(RZ_OWN RzILOpBitVector *count, ut32 count_bits, ut32 bits) {
	rz_return_val_if_fail(count && count_bits && bits, NULL);
	RzILOpPure *unused_bits = rz_il_op_new_sub(rz_il_op_new_bitv_from_ut64(count_bits, bits), count);
	return rz_il_op_new_shiftr(rz_il_op_new_b0(), rz_il_all_ones(bits), unused_bits);
}

/**
 * \brief Builds a mask with the low \p count bits set, or all bits if \p count exceeds \p bits.
 *
 * Performed operation: ~(~0 << count);
 *
 * Unlike rz_il_low_bits(), \p count is not limited to \p bits.
 *
 * \param count Number of bits to set. Passed bitvector can be of any width.
 * \param bits Width of the result.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_low_bits_saturated(RZ_OWN RzILOpBitVector *count, ut32 bits) {
	rz_return_val_if_fail(count && bits, NULL);
	return rz_il_op_new_shiftl(rz_il_op_new_b1(), rz_il_op_new_bitv_from_ut64(bits, 0), count);
}

/**
 * \brief Clears all bits of \p x but the lowest one that is set. The result is 0 if \p x is 0.
 *
 * Performed operation: (x & -x);
 *
 * \p x appears twice in the result, so a large expression is better held in a variable.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_lowest_set_bit(RZ_OWN RzILOpBitVector *x) {
	rz_return_val_if_fail(x, NULL);
	return rz_il_op_new_log_and(x, rz_il_op_new_neg(rz_il_op_pure_dup(x)));
}

/**
 * \brief The smaller of the unsigned numbers \p x and \p y, which must be of the same size.
 *
 * Performed operation: (x <= y ? x : y);
 *
 * Both appear twice in the result, so large expressions are better held in variables.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_umin(RZ_OWN RzILOpBitVector *x, RZ_OWN RzILOpBitVector *y) {
	rz_return_val_if_fail(x && y, NULL);
	return rz_il_op_new_ite(rz_il_op_new_ule(rz_il_op_pure_dup(x), rz_il_op_pure_dup(y)), x, y);
}

/**
 * \brief The larger of the unsigned numbers \p x and \p y, which must be of the same size.
 *
 * Performed operation: (x <= y ? y : x);
 *
 * Both appear twice in the result, so large expressions are better held in variables.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_umax(RZ_OWN RzILOpBitVector *x, RZ_OWN RzILOpBitVector *y) {
	rz_return_val_if_fail(x && y, NULL);
	return rz_il_op_new_ite(rz_il_op_new_ule(rz_il_op_pure_dup(x), rz_il_op_pure_dup(y)), y, x);
}

/**
 * \brief Extracts \p length bits from \p start of \p value.
 *
 * Performed operation: ((value >> start) & (~0 >> (bits - length)));
 *
 * \param value The value to extract the bits from. It must be a bitvector of size \p bits.
 * \param start The start index of the bits to extract. Passed bitvector can be of any width.
 * \param length Number of bits to extract. Passed bitvector must be 32bits in size.
 * \param bits Width of \p value and of the result.
 *
 * \return A \p bits wide bitvector with the extracted value, zero extended.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_extract(RZ_OWN RzILOpBitVector *value, RZ_OWN RzILOpBitVector *start, RZ_OWN RzILOpBitVector *length, ut32 bits) {
	rz_return_val_if_fail(value && start && length && bits, NULL);
	RzILOpPure *shifted = rz_il_op_new_shiftr(rz_il_op_new_b0(), value, start);
	return rz_il_op_new_log_and(shifted, rz_il_low_bits(length, 32, bits));
}

/**
 * \brief Deposits \p fieldval in \p value. The \p fieldval is inserted at \p start until \p start + \p length.
 *
 * Performed operation: ((value & (~((~0 >> (bits - length)) << start))) | ((fieldval << start) & ((~0 >> (bits - length)) << start)));
 *
 * \param value The value to deposit \p fieldval into. It must be a bitvector of size \p bits.
 * \param start The start index to deposit \p fieldval into. Passed bitvector can be of any width.
 * \param length Number of bits to deposit. Passed bitvector must be 32bits in size.
 * \param fieldval The bits to deposit into \p value. It must be a bitvector of size \p bits.
 * \param bits Width of \p value, \p fieldval and the result.
 *
 * \return \p value where bits[start:length] are replaced with \p fieldval.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_deposit(RZ_OWN RzILOpBitVector *value, RZ_OWN RzILOpBitVector *start, RZ_OWN RzILOpBitVector *length, RZ_OWN RzILOpBitVector *fieldval, ut32 bits) {
	rz_return_val_if_fail(value && start && length && fieldval && bits, NULL);
	RzILOpPure *field_mask = rz_il_op_new_shiftl(rz_il_op_new_b0(), rz_il_low_bits(length, 32, bits), start);
	RzILOpPure *kept = rz_il_op_new_log_and(value, rz_il_op_new_log_not(field_mask));
	RzILOpPure *placed = rz_il_op_new_shiftl(rz_il_op_new_b0(), fieldval, rz_il_op_pure_dup(start));
	RzILOpPure *inserted = rz_il_op_new_log_and(placed, rz_il_op_pure_dup(field_mask));
	return rz_il_op_new_log_or(kept, inserted);
}

/**
 * \brief Builds a mask with the bits from \p start up to, but not including, \p end set.
 *
 * Performed operation: ((~0 >> (bits - end)) & (~0 << start));
 *
 * The mask is empty if \p start >= \p end.
 *
 * \param start The index of the first set bit. Passed bitvector can be of any width.
 * \param end The index just past the last set bit, at most \p bits. It must be a bitvector of size \p end_bits.
 * \param end_bits Width of \p end.
 * \param bits Width of the result.
 *
 * \return A \p bits wide bitvector with exactly the bits in [start, end) set.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_bit_range(RZ_OWN RzILOpBitVector *start, RZ_OWN RzILOpBitVector *end, ut32 end_bits, ut32 bits) {
	rz_return_val_if_fail(start && end && end_bits && bits, NULL);
	RzILOpPure *below_end = rz_il_low_bits(end, end_bits, bits);
	RzILOpPure *from_start = rz_il_op_new_shiftl(rz_il_op_new_b0(), rz_il_all_ones(bits), start);
	return rz_il_op_new_log_and(below_end, from_start);
}

/**
 * \brief Replaces the bits of \p old_value selected by \p mask with those of \p new_value.
 *
 * Performed operation: (old_value ^ ((old_value ^ new_value) & mask));
 *
 * \p old_value appears twice in the result, so a large expression is better held in a variable.
 * All arguments must be bitvectors of the same size.
 *
 * \param old_value Provides the bits where \p mask is 0.
 * \param new_value Provides the bits where \p mask is 1. Unlike the field value of rz_il_deposit(), it is not shifted.
 * \param mask Selects the bits to replace.
 *
 * \return A bitvector of the same size as the arguments.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_blend(RZ_OWN RzILOpBitVector *old_value, RZ_OWN RzILOpBitVector *new_value, RZ_OWN RzILOpBitVector *mask) {
	rz_return_val_if_fail(old_value && new_value && mask, NULL);
	RzILOpPure *changed = rz_il_op_new_log_xor(rz_il_op_pure_dup(old_value), new_value);
	return rz_il_op_new_log_xor(old_value, rz_il_op_new_log_and(changed, mask));
}

/**
 * \brief Shifts \p value right by \p distance, filling with its sign bit if \p arithmetic is set and with zeros otherwise.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_shift_right(RZ_OWN RzILOpBitVector *value, RZ_OWN RzILOpBitVector *distance, bool arithmetic) {
	rz_return_val_if_fail(value && distance, NULL);
	return arithmetic ? rz_il_op_new_shiftr_arith(value, distance) : rz_il_op_new_shiftr(rz_il_op_new_b0(), value, distance);
}

/**
 * \brief Bitwise ~(\p x & \p y).
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_nand(RZ_OWN RzILOpBitVector *x, RZ_OWN RzILOpBitVector *y) {
	return rz_il_op_new_log_not(rz_il_op_new_log_and(x, y));
}

/**
 * \brief Bitwise ~(\p x | \p y).
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_nor(RZ_OWN RzILOpBitVector *x, RZ_OWN RzILOpBitVector *y) {
	return rz_il_op_new_log_not(rz_il_op_new_log_or(x, y));
}

/**
 * \brief Bitwise ~(\p x ^ \p y).
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_xnor(RZ_OWN RzILOpBitVector *x, RZ_OWN RzILOpBitVector *y) {
	return rz_il_op_new_log_not(rz_il_op_new_log_xor(x, y));
}

/**
 * \brief Bitwise \p x & ~\p y.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_andn(RZ_OWN RzILOpBitVector *x, RZ_OWN RzILOpBitVector *y) {
	return rz_il_op_new_log_and(x, rz_il_op_new_log_not(y));
}

/**
 * \brief Bitwise \p x | ~\p y.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_orn(RZ_OWN RzILOpBitVector *x, RZ_OWN RzILOpBitVector *y) {
	return rz_il_op_new_log_or(x, rz_il_op_new_log_not(y));
}

/**
 * \brief Extracts \p length bits from \p start of \p value and returns them as U32.
 *
 * Performed operation: ((value >> start) & (~0U >> (0x20 - length)));
 *
 * \param value The value to extract the bits from. It must be a bitvector of size 32.
 * \param start The start index of the bits to extract. Passed bitvector can be of any width.
 * \param length Number of bits to extract. Passed bitvector must be 32bits in size.
 *
 * \return A 32bit wide bitvector with the extracted value.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_extract32(RZ_BORROW RzILOpBitVector *value, RZ_BORROW RzILOpBitVector *start, RZ_BORROW RzILOpBitVector *length) {
	return rz_il_extract(value, start, length, 32);
}

/**
 * \brief Extracts \p length bits from \p start of \p value and returns them as U64.
 *
 * Performed operation: ((value >> start) & (~0ULL >> (0x40 - length)));
 *
 * \param value The value to extract the bits from. It must be a bitvector of size 64.
 * \param start The start index of the bits to extract. Passed bitvector can be of any width.
 * \param length Number of bits to extract. Passed bitvector must be 32bits in size.
 *
 * \return A 64bit wide bitvector with the extracted value.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_extract64(RZ_BORROW RzILOpBitVector *value, RZ_BORROW RzILOpBitVector *start, RZ_BORROW RzILOpBitVector *length) {
	return rz_il_extract(value, start, length, 64);
}

/**
 * \brief Extracts \p length bits from \p start from \p value and returns them as S32. The extracted value is sign extended.
 *
 * Performed operation: (((st32) (value << 0x20 - length - start)) >> 0x20 - length);
 *
 * \param value The value to extract the bits from. It must be a bitvector of size 32.
 * \param start The start index of the bits to extract. Passed bitvector must be 32bits in size.
 * \param length Number of bits to extract. Passed bitvector must be 32bits in size.
 *
 * \return A 32bit wide sign extended bitvector with the extracted value.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_sextract32(RZ_BORROW RzILOpBitVector *value, RZ_BORROW RzILOpBitVector *start, RZ_BORROW RzILOpBitVector *length) {
	rz_return_val_if_fail(value && start && length, NULL);
	RzILOpPure *op_SUB_1 = rz_il_op_new_sub(rz_il_op_new_bitv_from_st64(32, 0x20), length);
	RzILOpPure *op_SUB_2 = rz_il_op_new_sub(op_SUB_1, start);
	RzILOpPure *op_LSHIFT_3 = rz_il_op_new_shiftl(rz_il_op_new_b0(), value, op_SUB_2);
	RzILOpPure *op_SUB_6 = rz_il_op_new_sub(rz_il_op_new_bitv_from_st64(32, 0x20), rz_il_op_pure_dup(length));
	RzILOpPure *op_RSHIFT_7 = rz_il_op_new_shiftr_arith(rz_il_op_new_cast(32, rz_il_op_new_b0(), op_LSHIFT_3), op_SUB_6);
	return op_RSHIFT_7;
}

/**
 * \brief Extracts \p length bits from \p start from \p value and returns them as S64. The extracted value is sign extended.
 *
 * Performed operation: (((st64) (value << 0x40 - length - start)) >> 0x40 - length);
 *
 * \param value The value to extract the bits from. It must be a bitvector of size 64.
 * \param start The start index of the bits to extract. Passed bitvector must be 32bits in size.
 * \param length Number of bits to extract. Passed bitvector must be 32bits in size.
 *
 * \return A 64bit wide sign extended bitvector with the extracted value.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_sextract64(RZ_BORROW RzILOpBitVector *value, RZ_BORROW RzILOpBitVector *start, RZ_BORROW RzILOpBitVector *length) {
	rz_return_val_if_fail(value && start && length, NULL);
	RzILOpPure *op_SUB_1 = rz_il_op_new_sub(rz_il_op_new_bitv_from_st64(32, 0x40), length);
	RzILOpPure *op_SUB_2 = rz_il_op_new_sub(op_SUB_1, start);
	RzILOpPure *op_LSHIFT_3 = rz_il_op_new_shiftl(rz_il_op_new_b0(), value, op_SUB_2);
	RzILOpPure *op_SUB_6 = rz_il_op_new_sub(rz_il_op_new_bitv_from_st64(32, 0x40), rz_il_op_pure_dup(length));
	RzILOpPure *op_RSHIFT_7 = rz_il_op_new_shiftr_arith(rz_il_op_new_cast(64, rz_il_op_new_b0(), op_LSHIFT_3), op_SUB_6);
	return op_RSHIFT_7;
}

/**
 * \brief Deposits \p fieldval in \p value. The \p fieldval is inserted at \p start until \p start + \p length.
 *
 * Performed operation: ((value & (~((~0ULL >> (0x40 - length)) << start))) | ((fieldval << start) & ((~0ULL >> (0x40 - length)) << start)));
 *
 * \param value The value to deposit \p fieldval into. It must be a bitvector of size 64.
 * \param start The start index to deposit \p fieldval into. Passed bitvector can be of any width.
 * \param length Number of bits to deposit. Passed bitvector must be 32bits in size.
 * \param fieldval The bits to deposit into \p value into. It must be a bitvector of size 64.
 *
 * \return \p value where bits[start:length] are replaced with \p fieldval
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_deposit64(RZ_BORROW RzILOpBitVector *value, RZ_BORROW RzILOpBitVector *start, RZ_BORROW RzILOpBitVector *length, RZ_BORROW RzILOpBitVector *fieldval) {
	return rz_il_deposit(value, start, length, fieldval, 64);
}

/**
 * \brief Deposits \p fieldval in \p value. The \p fieldval is inserted at \p start until \p start + \p length.
 *
 * Performed operation: ((value & (~((~0U >> (0x20 - length)) << start))) | ((fieldval << start) & ((~0U >> (0x20 - length)) << start)));
 *
 * \param value The value to deposit \p fieldval into. It must be a bitvector of size 32.
 * \param start The start index to deposit \p fieldval into. Passed bitvector can be of any width.
 * \param length Number of bits to deposit. Passed bitvector must be 32bits in size.
 * \param fieldval The bits to deposit into \p value into. It must be a bitvector of size 32.
 *
 * \return \p value where bits[start:length] are replaced with \p fieldval.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_deposit32(RZ_BORROW RzILOpBitVector *value, RZ_BORROW RzILOpBitVector *start, RZ_BORROW RzILOpBitVector *length, RZ_BORROW RzILOpBitVector *fieldval) {
	return rz_il_deposit(value, start, length, fieldval, 32);
}

/**
 * \brief Performes a byte swap of \p t.
 *
 * Perfomed operation: (((((st32) t) & 0xff00) >> 0x8) | ((((st32) t) & 0xff) << 0x8));
 *
 * \param t A 16bit wide bitvector for which to swap the bytes.
 *
 * \return The bitvector \p t with swapped bytes.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_bswap16(RZ_BORROW RzILOpBitVector *t) {
	rz_return_val_if_fail(t, NULL);
	RzILOpPure *op_AND_2 = rz_il_op_new_log_and(rz_il_op_new_cast(32, rz_il_op_new_b0(), t), rz_il_op_new_bitv_from_st64(32, 0xff00));
	RzILOpPure *op_RSHIFT_4 = rz_il_op_new_shiftr_arith(op_AND_2, rz_il_op_new_bitv_from_st64(32, 8));
	RzILOpPure *op_AND_7 = rz_il_op_new_log_and(rz_il_op_new_cast(32, rz_il_op_new_b0(), rz_il_op_pure_dup(t)), rz_il_op_new_bitv_from_st64(32, 0xff));
	RzILOpPure *op_LSHIFT_9 = rz_il_op_new_shiftl(rz_il_op_new_b0(), op_AND_7, rz_il_op_new_bitv_from_st64(32, 8));
	RzILOpPure *op_OR_10 = rz_il_op_new_log_or(op_RSHIFT_4, op_LSHIFT_9);
	return rz_il_op_new_cast(16, rz_il_op_new_b0(), op_OR_10);
}

/**
 * \brief Performes a byte swap of \p t.
 *
 * Perfomed operation:
 *   ((t & ((ut32) 0xff)) << 0x18)
 * | ((t & ((ut32) 0xff00)) << 0x8))
 * | ((t & ((ut32) 0xff0000)) >> 0x8))
 * | ((t & ((ut32) 0xff000000)) >> 0x18));
 *
 * \param t A 32bit wide bitvector for which to swap the bytes.
 *
 * \return The bitvector \p t with swapped bytes.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_bswap32(RZ_BORROW RzILOpBitVector *t) {
	rz_return_val_if_fail(t, NULL);
	RzILOpPure *op_AND_2 = rz_il_op_new_log_and(t, rz_il_op_new_cast(32, rz_il_op_new_b0(), rz_il_op_new_bitv_from_st64(32, 0xff)));
	RzILOpPure *op_LSHIFT_4 = rz_il_op_new_shiftl(rz_il_op_new_b0(), op_AND_2, rz_il_op_new_bitv_from_st64(32, 24));
	RzILOpPure *op_AND_7 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_cast(32, rz_il_op_new_b0(), rz_il_op_new_bitv_from_st64(32, 0xff00)));
	RzILOpPure *op_LSHIFT_9 = rz_il_op_new_shiftl(rz_il_op_new_b0(), op_AND_7, rz_il_op_new_bitv_from_st64(32, 8));
	RzILOpPure *op_OR_10 = rz_il_op_new_log_or(op_LSHIFT_4, op_LSHIFT_9);
	RzILOpPure *op_AND_13 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_cast(32, rz_il_op_new_b0(), rz_il_op_new_bitv_from_st64(32, 0xff0000)));
	RzILOpPure *op_RSHIFT_15 = rz_il_op_new_shiftr(rz_il_op_new_b0(), op_AND_13, rz_il_op_new_bitv_from_st64(32, 8));
	RzILOpPure *op_OR_16 = rz_il_op_new_log_or(op_OR_10, op_RSHIFT_15);
	RzILOpPure *op_AND_19 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_cast(32, rz_il_op_new_b0(), rz_il_op_new_bitv_from_st64(32, 0xff000000)));
	RzILOpPure *op_RSHIFT_21 = rz_il_op_new_shiftr(rz_il_op_new_b0(), op_AND_19, rz_il_op_new_bitv_from_st64(32, 24));
	RzILOpPure *op_OR_22 = rz_il_op_new_log_or(op_OR_16, op_RSHIFT_21);
	return op_OR_22;
}

/**
 * \brief Performs a byte swap of \p t.
 *
 * Perfomed operation:
 *   ((t & 0xff) << 0x38)
 * | ((t & 0xff00) << 0x28))
 * | ((t & 0xff0000) << 0x18))
 * | ((t & 0xff000000) << 0x8))
 * | ((t & 0xff00000000) >> 0x8))
 * | ((t & 0xff0000000000) >> 0x18))
 * | ((t & 0xff000000000000) >> 0x28))
 * | ((t & 0xff00000000000000) >> 0x38));
 *
 * \param t A 64bit wide bitvector for which to swap the bytes.
 *
 * \return The bitvector \p t with swapped bytes.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_bswap64(RZ_BORROW RzILOpBitVector *t) {
	RzILOpPure *op_AND_1 = rz_il_op_new_log_and(t, rz_il_op_new_bitv_from_ut64(64, 0xff));
	RzILOpPure *op_LSHIFT_3 = rz_il_op_new_shiftl(rz_il_op_new_b0(), op_AND_1, rz_il_op_new_bitv_from_st64(32, 0x38));
	RzILOpPure *op_AND_5 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_bitv_from_ut64(64, 0xff00));
	RzILOpPure *op_LSHIFT_7 = rz_il_op_new_shiftl(rz_il_op_new_b0(), op_AND_5, rz_il_op_new_bitv_from_st64(32, 0x28));
	RzILOpPure *op_OR_8 = rz_il_op_new_log_or(op_LSHIFT_3, op_LSHIFT_7);
	RzILOpPure *op_AND_10 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_bitv_from_ut64(64, 0xff0000));
	RzILOpPure *op_LSHIFT_12 = rz_il_op_new_shiftl(rz_il_op_new_b0(), op_AND_10, rz_il_op_new_bitv_from_st64(32, 24));
	RzILOpPure *op_OR_13 = rz_il_op_new_log_or(op_OR_8, op_LSHIFT_12);
	RzILOpPure *op_AND_15 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_bitv_from_ut64(64, 0xff000000));
	RzILOpPure *op_LSHIFT_17 = rz_il_op_new_shiftl(rz_il_op_new_b0(), op_AND_15, rz_il_op_new_bitv_from_st64(32, 8));
	RzILOpPure *op_OR_18 = rz_il_op_new_log_or(op_OR_13, op_LSHIFT_17);
	RzILOpPure *op_AND_20 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_bitv_from_ut64(64, 0xff00000000));
	RzILOpPure *op_RSHIFT_22 = rz_il_op_new_shiftr(rz_il_op_new_b0(), op_AND_20, rz_il_op_new_bitv_from_st64(32, 8));
	RzILOpPure *op_OR_23 = rz_il_op_new_log_or(op_OR_18, op_RSHIFT_22);
	RzILOpPure *op_AND_25 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_bitv_from_ut64(64, 0xff0000000000));
	RzILOpPure *op_RSHIFT_27 = rz_il_op_new_shiftr(rz_il_op_new_b0(), op_AND_25, rz_il_op_new_bitv_from_st64(32, 24));
	RzILOpPure *op_OR_28 = rz_il_op_new_log_or(op_OR_23, op_RSHIFT_27);
	RzILOpPure *op_AND_30 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_bitv_from_ut64(64, 0xff000000000000));
	RzILOpPure *op_RSHIFT_32 = rz_il_op_new_shiftr(rz_il_op_new_b0(), op_AND_30, rz_il_op_new_bitv_from_st64(32, 0x28));
	RzILOpPure *op_OR_33 = rz_il_op_new_log_or(op_OR_28, op_RSHIFT_32);
	RzILOpPure *op_AND_35 = rz_il_op_new_log_and(rz_il_op_pure_dup(t), rz_il_op_new_bitv_from_ut64(64, 0xff00000000000000));
	RzILOpPure *op_RSHIFT_37 = rz_il_op_new_shiftr(rz_il_op_new_b0(), op_AND_35, rz_il_op_new_bitv_from_st64(32, 0x38));
	RzILOpPure *op_OR_38 = rz_il_op_new_log_or(op_OR_33, op_RSHIFT_37);
	return op_OR_38;
}

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * \brief Reverse the bit order of a 32-bit value.
 *
 * \param x The value to reverse.
 *
 * \return A pure expression where bit i of the result is bit 31 - i of \p x.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_bitrev32(RZ_OWN RzILOpBitVector *x) {
#define REVSTAGE(vn, s, m) LOGOR(SHIFTL0(LOGAND(VARLP(vn), U32(m)), U32(s)), LOGAND(SHIFTR0(VARLP(vn), U32(s)), U32(m)))
	return LET("_r0", x,
		LET("_r1", REVSTAGE("_r0", 1, 0x55555555),
			LET("_r2", REVSTAGE("_r1", 2, 0x33333333),
				LET("_r3", REVSTAGE("_r2", 4, 0x0f0f0f0f),
					LET("_r4", REVSTAGE("_r3", 8, 0x00ff00ff),
						REVSTAGE("_r4", 16, 0x0000ffff))))));
#undef REVSTAGE
}

/**
 * \brief Population count of each byte of a 32-bit value.
 *
 * \param x The value whose bytes are counted.
 *
 * \return A pure expression where each result byte holds the number of set bits in the matching byte of \p x.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_popcount_bytes32(RZ_OWN RzILOpBitVector *x) {
	return LET("_b0", x,
		LET("_b1", SUB(VARLP("_b0"), LOGAND(SHIFTR0(VARLP("_b0"), U32(1)), U32(0x55555555))),
			LET("_b2", ADD(LOGAND(VARLP("_b1"), U32(0x33333333)), LOGAND(SHIFTR0(VARLP("_b1"), U32(2)), U32(0x33333333))),
				LOGAND(ADD(VARLP("_b2"), SHIFTR0(VARLP("_b2"), U32(4))), U32(0x0f0f0f0f)))));
}

/**
 * \brief Deinterleave the bits of a 32-bit value.
 *
 * \param x The value to deinterleave.
 *
 * \return A pure expression where the even bits of \p x are packed into the low halfword of the result and the odd bits into the high halfword.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_deinterleave32(RZ_OWN RzILOpBitVector *x) {
#define CMPR(vn, sh, m) LOGAND(LOGOR(VARLP(vn), SHIFTR0(VARLP(vn), U32(sh))), U32(m))
	return LET("_dx", x,
		LET("_e0", LOGAND(VARLP("_dx"), U32(0x55555555)),
			LET("_e1", CMPR("_e0", 1, 0x33333333),
				LET("_e2", CMPR("_e1", 2, 0x0f0f0f0f),
					LET("_e3", CMPR("_e2", 4, 0x00ff00ff),
						LET("_elo", CMPR("_e3", 8, 0x0000ffff),
							LET("_o0", LOGAND(SHIFTR0(VARLP("_dx"), U32(1)), U32(0x55555555)),
								LET("_o1", CMPR("_o0", 1, 0x33333333),
									LET("_o2", CMPR("_o1", 2, 0x0f0f0f0f),
										LET("_o3", CMPR("_o2", 4, 0x00ff00ff),
											LET("_ohi", CMPR("_o3", 8, 0x0000ffff),
												LOGOR(SHIFTL0(VARLP("_ohi"), U32(16)), VARLP("_elo")))))))))))));
#undef CMPR
}

/**
 * \brief Interleave the halfwords of a 32-bit value.
 *
 * \param x The value to interleave.
 *
 * \return A pure expression where the low halfword of \p x is spread into the even bit positions of the result and the high halfword into the odd ones.
 */
RZ_API RZ_OWN RzILOpBitVector *rz_il_interleave32(RZ_OWN RzILOpBitVector *x) {
#define SPRD(vn, sh, m) LOGAND(LOGOR(VARLP(vn), SHIFTL0(VARLP(vn), U32(sh))), U32(m))
	return LET("_sx", x,
		LET("_l0", LOGAND(VARLP("_sx"), U32(0x0000ffff)),
			LET("_l1", SPRD("_l0", 8, 0x00ff00ff),
				LET("_l2", SPRD("_l1", 4, 0x0f0f0f0f),
					LET("_l3", SPRD("_l2", 2, 0x33333333),
						LET("_llo", SPRD("_l3", 1, 0x55555555),
							LET("_h0", LOGAND(SHIFTR0(VARLP("_sx"), U32(16)), U32(0x0000ffff)),
								LET("_h1", SPRD("_h0", 8, 0x00ff00ff),
									LET("_h2", SPRD("_h1", 4, 0x0f0f0f0f),
										LET("_h3", SPRD("_h2", 2, 0x33333333),
											LET("_hhi", SPRD("_h3", 1, 0x55555555),
												LOGOR(SHIFTL0(VARLP("_hhi"), U32(1)), VARLP("_llo")))))))))))));
#undef SPRD
}

#include <rz_il/rz_il_opbuilder_end.h>

/**
 *  \brief [NE] not eq x y binary predicate for bitwise equality
 */
RZ_API RZ_OWN RzILOpBool *rz_il_op_new_ne(RZ_NONNULL RzILOpPure *x, RZ_NONNULL RzILOpPure *y) {
	rz_return_val_if_fail(x && y, NULL);
	RzILOpBool *result = rz_il_op_new_eq(x, y);
	if (!result) {
		return NULL;
	}
	return rz_il_op_new_bool_inv(result);
}

static inline RZ_OWN RzILOpBool *_any_fl_is_nan(RZ_NONNULL RZ_OWN RzILOpFloat *x, RZ_NONNULL RZ_OWN RzILOpFloat *y) {
	return rz_il_op_new_bool_or(rz_il_op_new_is_nan(x), rz_il_op_new_is_nan(y));
}

static inline RZ_OWN RzILOpBool *_fl_is_less(RZ_NONNULL RZ_BORROW RzILOpFloat *x, RZ_NONNULL RZ_BORROW RzILOpFloat *y) {
	RzILOpFloat *x_dup = rz_il_op_pure_dup(x);
	RzILOpFloat *y_dup = rz_il_op_pure_dup(y);
	return rz_il_op_new_forder(x_dup, y_dup);
}

RZ_API RZ_OWN RzILOpBool *rz_il_op_new_fneq(RZ_NONNULL RZ_OWN RzILOpFloat *x, RZ_NONNULL RZ_OWN RzILOpFloat *y) {
	rz_return_val_if_fail(x && y, NULL);
	RzILOpBool *is_nan = _any_fl_is_nan(x, y);
	RzILOpBool *not_equal = rz_il_op_new_bool_or(_fl_is_less(x, y), _fl_is_less(y, x));
	return rz_il_op_new_bool_or(is_nan, not_equal);
}

RZ_API RZ_OWN RzILOpBool *rz_il_op_new_feq(RZ_NONNULL RZ_OWN RzILOpFloat *x, RZ_NONNULL RZ_OWN RzILOpFloat *y) {
	rz_return_val_if_fail(x && y, NULL);
	return rz_il_op_new_bool_inv(rz_il_op_new_fneq(x, y));
}

RZ_API RZ_OWN RzILOpBool *rz_il_op_new_flt(RZ_NONNULL RZ_OWN RzILOpFloat *x, RZ_NONNULL RZ_OWN RzILOpFloat *y) {
	rz_return_val_if_fail(x && y, NULL);
	RzILOpBool *not_nan = rz_il_op_new_bool_inv(_any_fl_is_nan(x, y));
	RzILOpBool *is_less = _fl_is_less(x, y);
	return rz_il_op_new_bool_and(not_nan, is_less);
}

RZ_API RZ_OWN RzILOpBool *rz_il_op_new_fle(RZ_NONNULL RZ_OWN RzILOpFloat *x, RZ_NONNULL RZ_OWN RzILOpFloat *y) {
	rz_return_val_if_fail(x && y, NULL);
	RzILOpBool *not_nan = rz_il_op_new_bool_inv(_any_fl_is_nan(x, y));
	RzILOpBool *is_great = _fl_is_less(y, x);
	return rz_il_op_new_bool_and(not_nan, rz_il_op_new_bool_inv(is_great));
}

RZ_API RZ_OWN RzILOpBool *rz_il_op_new_fgt(RZ_NONNULL RZ_OWN RzILOpFloat *x, RZ_NONNULL RZ_OWN RzILOpFloat *y) {
	rz_return_val_if_fail(x && y, NULL);
	RzILOpBool *not_nan = rz_il_op_new_bool_inv(_any_fl_is_nan(x, y));
	RzILOpBool *is_great = _fl_is_less(y, x);
	return rz_il_op_new_bool_and(not_nan, is_great);
}

RZ_API RZ_OWN RzILOpBool *rz_il_op_new_fge(RZ_NONNULL RZ_OWN RzILOpFloat *x, RZ_NONNULL RZ_OWN RzILOpFloat *y) {
	rz_return_val_if_fail(x && y, NULL);
	RzILOpBool *not_nan = rz_il_op_new_bool_inv(_any_fl_is_nan(x, y));
	RzILOpBool *is_less = _fl_is_less(x, y);
	return rz_il_op_new_bool_and(not_nan, rz_il_op_new_bool_inv(is_less));
}
