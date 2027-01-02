// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file bluelab.h
 * CSR BlueLab VM application (`.app`), the XAP2 code that runs in the virtual
 * machine of the BlueCore firmware.
 *
 * The file is a sequence of 16-bit words: a 24-word header starting with
 * "BIGvmApp", the code words, then the words of the CONST segment. CSR's
 * assembler writes it as text (`#!TRAP_INFO <trapset> <name>` lines, then one
 * `@<address> <word>` line per word); the binary form holds the same words,
 * little endian.
 *
 * The header fields were identified by comparing applications with their
 * assembler sources; the unknown words are kept as they are.
 */

#ifndef BLUELAB_H
#define BLUELAB_H

#include <rz_types.h>
#include <rz_util.h>
#include <rz_bin.h>

#define BLUELAB_WORD_SIZE    2 ///< size in bytes of one word
#define BLUELAB_HEADER_WORDS 24 ///< words of the header
#define BLUELAB_MAGIC_WORDS  4 ///< words of the "BIGvmApp" magic
#define BLUELAB_MAGIC        "IBvGAmpp" ///< "BIGvmApp" as little endian words
#define BLUELAB_MAGIC_SIZE   8 ///< size in bytes of the magic
/// data word address of the CONST segment (`.PACK {CONST, INITC}, {H'7400, H'D400}` of the startup code)
#define BLUELAB_CONST_BASE 0x7400
/// address of data word 0: XAP2 is a Harvard machine, rizin maps its data space here (XAP2_IL_DATA_BASE of the xap2 arch)
#define BLUELAB_DATA_VADDR 0x2000000

/**
 * \brief Header of a BlueLab VM application.
 */
typedef struct {
	ut16 words[BLUELAB_HEADER_WORDS]; ///< header as read from the file
	ut16 header_size; ///< words of the header, the code follows it
	ut32 code_size; ///< words of code (word 5 is the high half, word 6 the low half)
	ut16 const_size; ///< words of the CONST segment, which follows the code
	ut16 data_size; ///< words of initialised and zeroed data
	ut16 stack_size; ///< words of stack
	ut16 main; ///< code word address of main()
	ut16 large_model; ///< 1 for code compiled for the large memory model (inferred from the samples)
	ut16 trap_version; ///< version of the firmware traps, the same as the first CONST word
	ut32 total_size; ///< words of the whole file (word 17 is the high half, word 18 the low half)
} BluelabHeader;

/**
 * \brief Firmware trap (system call) used by the application, from the text form.
 */
typedef struct {
	ut32 trapset; ///< trap set number
	char *name; ///< name of the trap
} BluelabTrap;

/**
 * \brief Decoded BlueLab VM application.
 */
typedef struct {
	BluelabHeader header;
	bool is_text; ///< the file is the text form written by the assembler
	RzBuffer *image; ///< text form only: the decoded words, little endian (owned), NULL otherwise
	ut64 image_size; ///< size in bytes of the words
	RzPVector /*<BluelabTrap *>*/ *traps; ///< traps of the text form
} BluelabObj;

RZ_IPI bool bluelab_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN BluelabObj *bluelab_new_buf(RZ_NONNULL RZ_BORROW RzBuffer *buf);
RZ_IPI void bluelab_free(RZ_NULLABLE RZ_OWN BluelabObj *obj);
RZ_IPI ut64 bluelab_code_offset(RZ_NONNULL const BluelabObj *obj);
RZ_IPI ut64 bluelab_const_offset(RZ_NONNULL const BluelabObj *obj);
RZ_IPI RZ_OWN char *bluelab_cpu(RZ_NONNULL const BluelabObj *obj);

#endif /* BLUELAB_H */
