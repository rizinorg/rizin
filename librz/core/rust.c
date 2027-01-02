// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include <rz_util/rz_bits.h>
#include <rz_util/rz_str_util.h>
#include <rz_util/rz_unicode.h>
#include <rz_util/rz_utf8.h>

#include "core_private.h"

#define RUST_MAX_STRING_SIZE         4096
#define RUST_MIN_STRING_SIZE         2
#define RUST_MIN_CODE_STR_LEN        4
#define RUST_MIN_DATA_STR_LEN        4
#define RUST_MIN_UNRELOC_LEN         6
#define RUST_MIN_PRINTABLE_CHARS     2
#define RUST_UNRELOC_ALNUM_RATIO_DIV 2
#define RUST_MAX_PANIC_PATH_LEN      512
#define RUST_MAX_PANIC_LINE          500000
#define RUST_MAX_PANIC_COL           4096
#define RUST_SCAN_CHUNK_SZ           65536
#define RUST_MAX_BB_SIZE             (1U * 1024U * 1024U)
#define RUST_TRACK_STACK_SLOTS       8
#define RUST_BUF_HEADROOM            64
#define RUST_BUF_MIN_CAP             512
#define RUST_FLAG_STR_PREFIX         "str."
#define RUST_FLAG_STR_PREFIX_LEN     (sizeof(RUST_FLAG_STR_PREFIX) - 1)
#define RUST_FLAG_MAX_NAME_LEN       48
#define RUST_SRC_EXT                 ".rs"
#define RUST_SRC_EXT_LEN             (sizeof(RUST_SRC_EXT) - 1)
#define RUST_MIN_PANIC_PATH_LEN      (RUST_SRC_EXT_LEN + 1)
#define RUST_MAX_CRATE_NAME_LEN      128
#define RUST_SLICE_FIELDS            2
#define RUST_PANIC_COL_OFFSET        sizeof(ut32)
#define RUST_PANIC_LINE_COL_SIZE     (sizeof(ut32) * 2)
#define PE_RELOC_TYPE_ABSOLUTE       0
#define RUST_X86_NUM_REGS            8
#define RUST_X86_REG_EAX             0
#define RUST_X86_REG_ECX             1
#define RUST_X86_REG_EDX             2
#define RUST_X86_REG_EBX             3
#define RUST_X86_REG_ESP             4
#define RUST_X86_REG_EBP             5
#define RUST_X86_REG_ESI             6
#define RUST_X86_REG_EDI             7
#define RUST_X86_OP_PUSH_REG_MIN     0x50
#define RUST_X86_OP_PUSH_REG_MAX     0x57
#define RUST_X86_OP_PUSH_IMM32       0x68
#define RUST_X86_OP_ADD_EAX_IMM32    0x05
#define RUST_X86_CALL_NEXT_LEN       5
#define RUST_X86_ADD_EAX_IMM32_LEN   5
#define RUST_X86_PUSH_IMM32_LEN      5
#define RUST_X86_ADD_IMM32_LEN       6
#define RUST_X86_ADD_ESP_IMM8_LEN    3
#define RUST_X86_MODRM_MIN_LEN       3
#define RUST_X86_LEA_DISP32_LEN      6
#define RUST_X86_MOV_STACK_IMM32_LEN 7
#define RUST_X86_SCAN_OVERLAP        32
#define RUST_X86_THUNK_LEN           4
#define RUST_X86_THUNK_MODRM_MASK    0xc7
#define RUST_X86_THUNK_MODRM_VAL     0x04
#define RUST_X86_THUNK_SIB_ESP       0x24
#define RUST_X86_THUNK_CACHE_NONE    ((uintptr_t)1)
#define RUST_X86_THUNK_CACHE_BIAS    ((uintptr_t)2)
#define RUST_X86_OP_INT3             0xcc
#define RUST_X86_OP_PUSH_EBP         0x55
#define RUST_X86_MODRM_MOV_EBP_ESP   0xe5
#define RUST_ARM32_NUM_REGS          16
#define RUST_ARM32_REG_R0            0
#define RUST_ARM32_REG_R1            1
#define RUST_ARM32_REG_R2            2
#define RUST_ARM32_REG_R3            3
#define RUST_ARM32_REG_SP            13
#define RUST_ARM32_REG_PC            15
#define RUST_ARM32_INSN_SIZE         4
#define RUST_ARM32_PC_BIAS           8
#define RUST_ARM32_MIN_BLOCK_SIZE    (RUST_ARM32_INSN_SIZE * 2)
#define RUST_ARM32_SCAN_OVERLAP      32
#define RUST_ARM32_COND_SHIFT        28
#define RUST_ARM32_COND_AL           0xeU
#define RUST_ARM32_COND_NV           0xfU
#define RUST_ARM32_RD_SHIFT          12
#define RUST_ARM32_RN_SHIFT          16
#define RUST_ARM32_REG_MASK          0xfU
#define RUST_ARM32_MOV16_HI_SHIFT    16
#define RUST_ARM32_MOV16_HI_MASK     0xfU
#define RUST_ARM32_MOV16_LO_BITS     12
#define RUST_ARM32_ROT_SHIFT         8
#define RUST_ARM32_ROT_MASK          0xfU
#define RUST_ARM32_ROT_STEP          2U
#define RUST_ARM32_IMM8_MASK         0xffU
#define RUST_ARM32_BITS              32U
#define RUST_ARM32_LDR_PC_MASK       0x0f7f0000U
#define RUST_ARM32_LDR_PC_OP         0x051f0000U
#define RUST_ARM32_LDR_U_BIT         (1U << 23)
#define RUST_ARM32_IMM12_MASK        0xfffU
#define RUST_ARM32_ADD_PC_RM_MASK    0x0fff0ff0U
#define RUST_ARM32_ADD_PC_RM_OP      0x008f0000U
#define RUST_ARM32_ADD_RN_PC_MASK    0x0ff00fffU
#define RUST_ARM32_ADD_RN_PC_OP      0x0080000fU
#define RUST_ARM32_MOVW_MASK         0x0ff00000U
#define RUST_ARM32_MOVW_OP           0x03000000U
#define RUST_ARM32_MOVT_OP           0x03400000U
#define RUST_ARM32_MOV_IMM_MASK      0x0fef0000U
#define RUST_ARM32_MOV_IMM_OP        0x03a00000U
#define RUST_ARM32_MOV_REG_MASK      0x0fff0ff0U
#define RUST_ARM32_MOV_REG_OP        0x01a00000U
#define RUST_ARM32_ADD_SP_IMM_MASK   0x0fff0000U
#define RUST_ARM32_ADD_SP_IMM_OP     0x028d0000U
#define RUST_ARM32_STR_SP_MASK       0x0fff0000U
#define RUST_ARM32_STR_SP_OP         0x058d0000U
#define RUST_ARM32_BRANCH_MASK       0x0e000000U
#define RUST_ARM32_BRANCH_OP         0x0a000000U
#define RUST_ARM32_BL_BIT            0x01000000U
#define RUST_ARM32_IMM24_MASK        0x00ffffffU
#define RUST_ARM32_IMM24_BITS        24
#define RUST_ARM32_BX_LR_MASK        0x0fffffffU
#define RUST_ARM32_BX_LR_OP          0x012fff1eU
#define RUST_ARM32_POP_PC_MASK       0x0fff8000U
#define RUST_ARM32_POP_PC_OP         0x08bd8000U
#define RUST_PANIC_CALL_WINDOW       8
#define RUST_PANIC_CALL_WINDOW_BYTES 64
#define RUST_PANIC_CALLEE_SCAN_INSNS 48
#define RUST_PANIC_CALLEE_PROBE_SZ   256
#define RUST_PANIC_MIN_CALLS         2

#define RUST_X64_REG_RAX            0
#define RUST_X64_REG_RCX            1
#define RUST_X64_REG_RDX            2
#define RUST_X64_REG_RBX            3
#define RUST_X64_REG_RSP            4
#define RUST_X64_REG_RBP            5
#define RUST_X64_REG_RSI            6
#define RUST_X64_REG_RDI            7
#define RUST_X64_REG_R8             8
#define RUST_X64_REG_R9             9
#define RUST_X64_REG_R10            10
#define RUST_X64_REG_R11            11
#define RUST_X64_REG_R12            12
#define RUST_X64_REG_R13            13
#define RUST_X64_REG_R14            14
#define RUST_X64_REG_R15            15
#define RUST_X64_NUM_REGS           16
#define RUST_X64_MAX_INSN           16
#define RUST_X64_MODRM_MOD_SHIFT    6
#define RUST_X64_MODRM_REG_SHIFT    3
#define RUST_X64_MODRM_MOD_MASK     0x03
#define RUST_X64_MODRM_REG_MASK     0x07
#define RUST_X64_MODRM_MOD_DISP0    0
#define RUST_X64_MODRM_MOD_DISP8    1
#define RUST_X64_MODRM_MOD_DISP32   2
#define RUST_X64_MODRM_MOD_REG      3
#define RUST_X64_MODRM_REG_MODE     0xc0
#define RUST_X64_MODRM_RIP_MASK     0xc7
#define RUST_X64_MODRM_RIP_VAL      0x05
#define RUST_X64_MODRM_IMM_REG_MASK 0xf8
#define RUST_X64_REX_PREFIX_MASK    0xf0
#define RUST_X64_REX_PREFIX_VAL     0x40
#define RUST_X64_REX_B              0x01
#define RUST_X64_REX_R              0x04
#define RUST_X64_REX_W_BIT          0x08
#define RUST_X64_REX_EXT_B          0x41
#define RUST_X64_REX_W              0x48
#define RUST_X64_REX_WB             0x49
#define RUST_X64_REX_WR             0x4c
#define RUST_X64_REX_WRB            0x4d
#define RUST_X64_OP_XOR_RM_R        0x31
#define RUST_X64_OP_XOR_R_RM        0x33
#define RUST_X64_OP_POP_MIN         0x58
#define RUST_X64_OP_POP_MAX         0x5f
#define RUST_X64_OP_PUSH_IMM8       0x6a
#define RUST_X64_OP_ADD_SUB_IMM32   0x81
#define RUST_X64_OP_ADD_SUB_IMM8    0x83
#define RUST_X64_MODRM_ADD_RSP      0xc4
#define RUST_X64_MODRM_SUB_RSP      0xec
#define RUST_X64_OP_MOV_RM_R        0x89
#define RUST_X64_OP_MOV_R_RM        0x8b
#define RUST_X64_OP_LEA             0x8d
#define RUST_X64_OP_MOV_IMM32_MIN   0xb8
#define RUST_X64_OP_MOV_IMM32_MAX   0xbf
#define RUST_X64_OP_RET_IMM16       0xc2
#define RUST_X64_OP_RET             0xc3
#define RUST_X64_OP_MOV_RM_IMM32    0xc7
#define RUST_X64_OP_CALL_REL32      0xe8
#define RUST_X64_OP_JMP_REL32       0xe9
#define RUST_X64_OP_JMP_REL8        0xeb
#define RUST_X64_OP_GRP5            0xff
#define RUST_X64_GRP5_CALL_INDIR    2
#define RUST_X64_GRP5_JMP_INDIR     4
#define RUST_X64_LEA_RIP_LEN        7
#define RUST_X64_MOV_IMM32_LEN      5
#define RUST_X64_MOV_REX_IMM32_LEN  6
#define RUST_X64_MOV_R64_IMM32_LEN  7
#define RUST_X64_MOV_STACK_MIN_LEN  8
#define RUST_X64_PUSH_POP_MIN_LEN   3
#define RUST_X64_PUSH_POP_REX_LEN   4
#define RUST_X64_MOV_REG_MIN_LEN    3
#define RUST_X64_MOV_MEM_MIN_LEN    4
#define RUST_X64_XOR_MIN_LEN        2
#define RUST_X64_XOR_REX_MIN_LEN    3
#define RUST_X64_ADD_SUB_IMM8_LEN   4
#define RUST_X64_ADD_SUB_IMM32_LEN  7
#define RUST_X64_GRP5_MIN_LEN       2
#define RUST_X64_GRP5_REX_MIN_LEN   3
#define RUST_X64_SCAN_PREFIX_BYTES  8
#define RUST_X64_SCAN_TAIL_BYTES    64
#define RUST_X64_FOLLOW_WIN_BYTES   32
#define RUST_X64_FOLLOW_MAX_STEPS   4
#define RUST_WRAPPER_MIN_BYTES      8
#define RUST_WRAPPER_READ_BYTES     128
#define RUST_WRAPPER_MAX_CALLS      2
#define RUST_LTO_MAIN_READ_BYTES    2048
#define RUST_TRAMPOLINE_READ_BYTES  32
#define RUST_TRAMPOLINE_MAX_INSNS   10
#define RUST_ENTRY_HOP1_READ_BYTES  128
#define RUST_ENTRY_HOP2_READ_BYTES  1024
#define RUST_ENTRY_MAX_HOPS         8
#define RUST_ENTRY_MAX_SUBHOPS      24
#define RUST_X64_MODRM_CALL_RDI     0xd7
#define RUST_X64_MODRM_CALL_RCX     0xd1
#define RUST_X64_OP_HLT             0xf4
#define RUST_X64_ENDBR_LEN          4
#define RUST_X64_ENDBR_B0           0xf3
#define RUST_X64_ENDBR_B1           0x0f
#define RUST_X64_ENDBR_B2           0x1e
#define RUST_X64_ENDBR64_B3         0xfa
#define RUST_X64_ENDBR32_B3         0xfb
#define RUST_ARM64_BLR_X0_INSN      0xd63f0000U
#define RUST_X64_CALL_REL32_LEN     5
#define RUST_X64_JMP_REL8_LEN       2
#define RUST_X64_CALL_RIP_LEN       6
#define RUST_X64_CALL_RIP_DISP_OFF  2
#define RUST_X64_MODRM_CALL_RIP     0x15
#define RUST_X64_MODRM_JMP_RIP      0x25

#define RUST_THUMB_INSN_MIN_SIZE   2
#define RUST_THUMB_INSN_WIDE_SIZE  4
#define RUST_THUMB_MIN_BLOCK_SIZE  4
#define RUST_THUMB_WIDE_THRESHOLD  0xe800U
#define RUST_THUMB_WIDE_MASK       0xf800U
#define RUST_THUMB_PC_BIAS         4
#define RUST_THUMB_SCAN_OVERLAP    32
#define RUST_THUMB2_MOVW_MASK      0xfbf0U
#define RUST_THUMB2_MOVW_OP        0xf240U
#define RUST_THUMB2_MOVT_OP        0xf2c0U
#define RUST_THUMB2_HW2_BIT15      0x8000U
#define RUST_THUMB2_MOV_IMM_MASK   0xfbefU
#define RUST_THUMB2_MOV_IMM_OP     0xf04fU
#define RUST_THUMB2_LDR_PC_MASK    0xff7fU
#define RUST_THUMB2_LDR_PC_OP      0xf85fU
#define RUST_THUMB2_LDR_PC_U_BIT   0x0080U
#define RUST_THUMB2_STR_SP_HW1     0xf8cdU
#define RUST_THUMB2_BRANCH_MASK    0xf800U
#define RUST_THUMB2_BRANCH_OP      0xf000U
#define RUST_THUMB2_POP_W_HW1      0xe8bdU
#define RUST_THUMB2_TBB_MASK       0xfff0U
#define RUST_THUMB2_TBB_OP         0xe8d0U
#define RUST_THUMB2_TBB_HW2_MASK   0x00e0U
#define RUST_THUMB2_LDM_STM_MASK   0xfe50U
#define RUST_THUMB2_LDM_OP         0xe810U
#define RUST_THUMB2_STM_OP         0xe800U
#define RUST_THUMB2_WB_RN_MASK     0x002fU
#define RUST_THUMB2_WB_BIT         0x0020U
#define RUST_THUMB2_LDRD_MASK      0xfe40U
#define RUST_THUMB2_LDRD_OP        0xe840U
#define RUST_THUMB2_LOAD_BIT       0x0010U
#define RUST_THUMB2_LDRD_DUAL_MASK 0x0120U
#define RUST_THUMB2_DP_SHIFT_MASK  0xfe00U
#define RUST_THUMB2_DP_SHIFT_OP    0xea00U
#define RUST_THUMB2_LS_SINGLE_MASK 0xfe00U
#define RUST_THUMB2_LS_SINGLE_OP   0xf800U
#define RUST_THUMB2_LS_RN_MASK     0x008fU
#define RUST_THUMB2_LS_WB_MASK     0x0900U
#define RUST_THUMB2_DP_REG_MASK    0xfe00U
#define RUST_THUMB2_DP_REG_OP      0xfa00U
#define RUST_THUMB2_LMUL_MASK      0xff80U
#define RUST_THUMB2_LMUL_OP        0xfb80U
#define RUST_THUMB16_OP5_MASK      0xf800U
#define RUST_THUMB16_OP4_MASK      0xf000U
#define RUST_THUMB16_OP8_MASK      0xff00U
#define RUST_THUMB16_MOVS_IMM_OP   0x2000U
#define RUST_THUMB16_LDR_PC_OP     0x4800U
#define RUST_THUMB16_ADD_PC_MASK   0xff78U
#define RUST_THUMB16_ADD_PC_OP     0x4478U
#define RUST_THUMB16_MOV_PC_MASK   0xff87U
#define RUST_THUMB16_MOV_PC_OP     0x4687U
#define RUST_THUMB16_MOV_HI_OP     0x4600U
#define RUST_THUMB16_STR_SP_OP     0x9000U
#define RUST_THUMB16_BX_OP         0x4700U
#define RUST_THUMB16_B_OP          0xe000U
#define RUST_THUMB16_BCOND_OP      0xd000U
#define RUST_THUMB16_POP_PC_OP     0xbd00U
#define RUST_THUMB16_CBZ_MASK      0xf500U
#define RUST_THUMB16_CBZ_OP        0xb100U
#define RUST_THUMB16_ADD_SP_OP     0xb000U
#define RUST_THUMB16_PUSH_MASK     0xfe00U
#define RUST_THUMB16_PUSH_OP       0xb400U
#define RUST_THUMB16_POP_OP        0xbc00U
#define RUST_THUMB16_LDM_OP        0xc800U
#define RUST_THUMB16_SHIFT_MASK    0xe000U
#define RUST_THUMB16_LS_REG_OP     0x5000U
#define RUST_THUMB16_LS_IMM_MIN    0x6000U
#define RUST_THUMB16_LS_IMM_MAX    0x9000U
#define RUST_THUMB16_LS_LOAD_BIT   0x0800U
#define RUST_THUMB16_EXTEND_OP     0xb200U
#define RUST_THUMB16_REV_OP        0xba00U
#define RUST_THUMB16_ADDSUB_IMM_OP 0x3000U
#define RUST_THUMB16_LDR_SP_OP     0x9800U
#define RUST_THUMB16_ADR_SP_OP     0xa000U
#define RUST_THUMB16_ALU_MASK      0xfc00U
#define RUST_THUMB16_ALU_OP        0x4000U
#define RUST_THUMB16_ADD_HI_OP     0x4400U

#define RUST_RISCV_NUM_REGS       32
#define RUST_RISCV_REG_SP         2
#define RUST_RISCV_REG_A0         10
#define RUST_RISCV_REG_A7         17
#define RUST_RISCV_INSN_MIN_SIZE  2
#define RUST_RISCV_INSN_STD_SIZE  4
#define RUST_RISCV_MIN_BLOCK_SIZE 4
#define RUST_RISCV_SCAN_OVERLAP   32
#define RUST_RISCV_STD_OP_MASK    0x3U
#define RUST_RISCV_OPCODE_MASK    0x7fU
#define RUST_RISCV_REG_MASK       0x1fU
#define RUST_RISCV_FUNCT3_MASK    0x7U
#define RUST_RISCV_UIMM_MASK      0xfffff000U
#define RUST_RISCV_OP_LOAD        0x03U
#define RUST_RISCV_OP_IMM         0x13U
#define RUST_RISCV_OP_AUIPC       0x17U
#define RUST_RISCV_OP_IMM32       0x1bU
#define RUST_RISCV_OP_STORE       0x23U
#define RUST_RISCV_OP_AMO         0x2fU
#define RUST_RISCV_OP_REG         0x33U
#define RUST_RISCV_OP_LUI         0x37U
#define RUST_RISCV_OP_REG32       0x3bU
#define RUST_RISCV_OP_BRANCH      0x63U
#define RUST_RISCV_OP_JALR        0x67U
#define RUST_RISCV_OP_JAL         0x6fU
#define RUST_RISCV_F3_ADDI        0x0U
#define RUST_RISCV_F3_SD          0x3U

#define RUST_PPC64_NUM_REGS       32
#define RUST_PPC64_REG_SP         1
#define RUST_PPC64_REG_TOC        2
#define RUST_PPC64_REG_R3         3
#define RUST_PPC64_REG_R10        10
#define RUST_PPC64_REG_R12        12
#define RUST_PPC64_INSN_SIZE      4
#define RUST_PPC64_MIN_BLOCK_SIZE (RUST_PPC64_INSN_SIZE * 2)
#define RUST_PPC64_SCAN_OVERLAP   32
#define RUST_PPC64_TOC_BIAS       0x8000ULL
#define RUST_PPC64_OP_MASK        0x3fU
#define RUST_PPC64_REG_MASK       0x1fU
#define RUST_PPC64_IMM16_MASK     0xffffU
#define RUST_PPC64_DS_MASK        0xfffcU
#define RUST_PPC64_XO_MASK        0x3ffU
#define RUST_PPC64_OP_MULLI       7U
#define RUST_PPC64_OP_SUBFIC      8U
#define RUST_PPC64_OP_ADDIC       12U
#define RUST_PPC64_OP_ADDIC_DOT   13U
#define RUST_PPC64_OP_ADDI        14U
#define RUST_PPC64_OP_ADDIS       15U
#define RUST_PPC64_OP_BC          16U
#define RUST_PPC64_OP_B           18U
#define RUST_PPC64_OP_B_EXT       19U
#define RUST_PPC64_OP_RLWINM      21U
#define RUST_PPC64_OP_ORI         24U
#define RUST_PPC64_OP_ORIS        25U
#define RUST_PPC64_OP_ANDIS       29U
#define RUST_PPC64_OP_RLD         30U
#define RUST_PPC64_OP_EXT31       31U
#define RUST_PPC64_OP_LWZ         32U
#define RUST_PPC64_OP_LWZU        33U
#define RUST_PPC64_OP_LBZ         34U
#define RUST_PPC64_OP_LBZU        35U
#define RUST_PPC64_OP_LHZ         40U
#define RUST_PPC64_OP_LHZU        41U
#define RUST_PPC64_OP_LHA         42U
#define RUST_PPC64_OP_LHAU        43U
#define RUST_PPC64_OP_LD          58U
#define RUST_PPC64_OR_MASK        0xfc0007feU
#define RUST_PPC64_OR_OP          0x7c000378U
#define RUST_PPC64_STD_SP_MASK    0xfc1f0003U
#define RUST_PPC64_STD_SP_OP      0xf8010000U
#define RUST_PPC64_STDU_SP_OP     0xf8010001U

#define RUST_ARM64_NUM_REGS       32
#define RUST_ARM64_REG_X0         0
#define RUST_ARM64_REG_X1         1
#define RUST_ARM64_ZR_REG         31
#define RUST_ARM64_ARG_REG_MAX    7
#define RUST_ARM64_INSN_SIZE      4
#define RUST_ARM64_MIN_BLOCK_SIZE (RUST_ARM64_INSN_SIZE * 2)
#define RUST_ARM64_SCAN_OVERLAP   32
#define RUST_ARM64_REG_MASK       0x1fU
#define RUST_ARM64_PAGE_SHIFT     12
#define RUST_ARM64_PAGE_MASK      (~0xfffULL)
#define RUST_ARM64_PC_REL_MASK    0x9f000000U
#define RUST_ARM64_ADRP_OP        0x90000000U
#define RUST_ARM64_ADR_OP         0x10000000U
#define RUST_ARM64_IMM_LO_SHIFT   29
#define RUST_ARM64_IMM_LO_BITS    2
#define RUST_ARM64_IMM_LO_MASK    0x3U
#define RUST_ARM64_IMM_HI_SHIFT   5
#define RUST_ARM64_IMM_HI_MASK    0x7ffffU
#define RUST_ARM64_IMM21_BITS     21
#define RUST_ARM64_ADD_IMM_MASK   0xff800000U
#define RUST_ARM64_ADD_IMM_OP     0x91000000U
#define RUST_ARM64_RN_SHIFT       5
#define RUST_ARM64_IMM12_SHIFT    10
#define RUST_ARM64_IMM12_MASK     0xfffU
#define RUST_ARM64_ADD_SH_BIT     (1U << 22)
#define RUST_ARM64_MOVZ_MASK      0x7fe00000U
#define RUST_ARM64_MOVZ_OP        0x52800000U
#define RUST_ARM64_IMM16_SHIFT    5
#define RUST_ARM64_IMM16_MASK     0xffffU
#define RUST_ARM64_STR_SP_MASK    0xffc003e0U
#define RUST_ARM64_STR_SP_OP      0xf90003e0U
#define RUST_ARM64_STR_SCALE      8
#define RUST_ARM64_MOV_REG_MASK   0xffe0ffe0U
#define RUST_ARM64_MOV_REG_OP     0xaa0003e0U
#define RUST_ARM64_RM_SHIFT       16
#define RUST_ARM64_RT2_SHIFT      10
#define RUST_ARM64_BRANCH_MASK    0x7c000000U
#define RUST_ARM64_BRANCH_OP      0x14000000U
#define RUST_ARM64_B_UNCOND_MASK  0xfc000000U
#define RUST_ARM64_BL_BIT         0x80000000U
#define RUST_ARM64_IMM26_MASK     0x03ffffffU
#define RUST_ARM64_IMM26_BITS     26
#define RUST_ARM64_BRANCH_SHIFT   2
#define RUST_ARM64_DP_IMM_S_BIT   (1U << 29)
#define RUST_ARM64_BCOND_MASK     0xff000010U
#define RUST_ARM64_BCOND_OP       0x54000000U
#define RUST_ARM64_CBZ_MASK       0x7e000000U
#define RUST_ARM64_CBZ_OP         0x34000000U
#define RUST_ARM64_TBZ_MASK       0x7e000000U
#define RUST_ARM64_TBZ_OP         0x36000000U
#define RUST_ARM64_BR_REG_MASK    0xfe000000U
#define RUST_ARM64_BR_REG_OP      0xd6000000U
#define RUST_ARM64_BR_LINK_BIT    0x00200000U
#define RUST_ARM64_ADD_SUB_SP_MSK 0xbf80001fU
#define RUST_ARM64_ADD_SUB_SP_OP  0x9100001fU
#define RUST_ARM64_INTR_CHECK_MSK 0x3ffU
#define RUST_ARM64_RET_INSN       0xd65f03c0U
#define RUST_ARM64_RETAA_INSN     0xd65f0bffU
#define RUST_ARM64_RETAB_INSN     0xd65f0fffU
#define RUST_ARM64_DP_IMM_MASK    0x1c000000U
#define RUST_ARM64_DP_IMM_OP      0x10000000U
#define RUST_ARM64_DP_REG_MASK    0x0e000000U
#define RUST_ARM64_DP_REG_OP      0x0a000000U
#define RUST_ARM64_LDP_GPR_MASK   0x3e400000U
#define RUST_ARM64_LDP_GPR_OP     0x28400000U
#define RUST_ARM64_LDR_GPR_MASK   0x3e000000U
#define RUST_ARM64_LDR_GPR_OP     0x38000000U
#define RUST_ARM64_LDR_OPC_MASK   0x00c00000U
#define RUST_ARM64_PRFM_MASK      0xc0c00000U
#define RUST_ARM64_PRFM_OP        0xc0800000U
#define RUST_ARM64_LDR_LIT_MASK   0x3f000000U
#define RUST_ARM64_LDR_LIT_OP     0x18000000U
#define RUST_ARM64_PRFM_LIT_MASK  0xc0000000U
#define RUST_ARM64_LDXR_GPR_MASK  0x3f400000U
#define RUST_ARM64_LDXR_GPR_OP    0x08400000U

typedef struct {
	const char *marker;
	bool skip_index_dir;
} RustCratePathMarker;

static const char *const rust_excluded_data_sections[] = {
	".rsrc",
	".reloc",
	".pdata",
	".idata",
	".tls",
	".eh_frame",
	".symtab",
	".strtab",
	".shstrtab",
};

static const char *const rust_stdlib_path_substrings[] = {
	"/library/core/",
	"\\library\\core\\",
	"/library/std/",
	"\\library\\std\\",
	"/library/alloc/",
	"\\library\\alloc\\",
	"/library/panic_",
	"\\library\\panic_",
	"/src/libcore/",
	"\\src\\libcore\\",
	"/src/libstd/",
	"\\src\\libstd\\",
	"/src/libstd_unicode/",
	"\\src\\libstd_unicode\\",
	"/src/liballoc/",
	"\\src\\liballoc\\",
	"/src/libpanic_",
	"\\src\\libpanic_",
	"/rustc/",
	"\\rustc\\",
	"/rustc-",
	"\\rustc-",
};

static const char *const rust_stdlib_path_prefixes[] = {
	"library/core/",
	"library\\core\\",
	"library/std/",
	"library\\std\\",
	"library/alloc/",
	"library\\alloc\\",
	"library/panic_",
	"library\\panic_",
	"src/libcore/",
	"src\\libcore\\",
	"src/libstd/",
	"src\\libstd\\",
	"src/libstd_unicode/",
	"src\\libstd_unicode\\",
	"src/liballoc/",
	"src\\liballoc\\",
	"src/libpanic_",
	"src\\libpanic_",
	"core/src/",
	"core\\src\\",
	"std/src/",
	"std\\src\\",
	"alloc/src/",
	"alloc\\src\\",
};

static const RustCratePathMarker rust_crate_path_markers[] = {
	{ "registry/src/", true },
	{ "registry\\src\\", true },
	{ "/cargo/registry/", true },
	{ "\\cargo\\registry\\", true },
	{ "/rust/deps/", false },
	{ "/rust/deps\\", false },
	{ "\\rust\\deps\\", false },
	{ ".cargo/git/checkouts/", false },
	{ ".cargo\\git\\checkouts\\", false },
	{ "/vendor/", false },
	{ "\\vendor\\", false },
};

typedef struct {
	ut64 start;
	ut64 end;
} RustMemRange;

typedef struct {
	bool has_ptr;
	bool has_imm;
	ut64 ptr_val;
	ut64 ptr_pc;
	ut64 imm_val;
} RustRegVal;

typedef struct {
	bool valid;
	bool is_rbp;
	st64 disp;
	bool has_ptr;
	bool has_imm;
	bool has_got;
	ut64 ptr_val;
	ut64 ptr_pc;
	ut64 imm_val;
	ut64 got_base;
} RustStackSlot;

typedef struct {
	ut64 pc;
	const char *file;
} RustUserLocXref;

typedef struct {
	RzCore *core;
	RzBinObject *obj;
	RzVector /*<RustMemRange>*/ data_ranges;
	RzVector /*<RustMemRange>*/ exec_ranges;
	RzVector /*<ut64>*/ loc_xref_pcs;
	RzVector /*<RustUserLocXref>*/ user_loc_xrefs;
	RzSetU *seen_strings;
	RzSetU *seen_loc_xrefs;
	RzSetS *seen_crates;
	RzSetS *seen_user_files;
	RzSetS *seen_source_files;
	HtUP /*<RzCoreRustPanicLoc *>*/ *loc_by_addr;
	RzCoreRustInfo *info;
	ut32 word_size;
	ut32 bits;
	bool big_endian;
	bool has_relocs;
	bool is_pe;
	ut64 pe_baddr;
	char *raw_buf;
	char *flag_buf;
	size_t buf_cap;
} RustRecoverCtx;

static void rust_panic_loc_free(RzCoreRustPanicLoc *loc) {
	if (!loc) {
		return;
	}
	free(loc->file);
	free(loc->crate_name);
	free(loc);
}

static void rust_user_fcn_free(RzCoreRustUserFcn *uf) {
	if (!uf) {
		return;
	}
	free(uf->name);
	free(uf->file);
	free(uf);
}

static int compare_user_fcn_addr(const void *a, const void *b, void *user) {
	const RzCoreRustUserFcn *fa = a;
	const RzCoreRustUserFcn *fb = b;
	return RZ_NUM_CMP(fa->addr, fb->addr);
}

static int compare_str_ptr(const void *a, const void *b, void *user) {
	return strcmp((const char *)a, (const char *)b);
}

static int reloc_vaddr_cmp(ut64 ref, RzBinReloc *reloc) {
	return RZ_NUM_CMP(ref, reloc->vaddr);
}

static bool range_contains(const RzVector /*<RustMemRange>*/ *ranges, ut64 addr, ut64 len) {
	if (!addr || addr == UT64_MAX || UT64_ADD_OVFCHK(addr, len)) {
		return false;
	}
	ut64 end = addr + len;
	RustMemRange *r;
	rz_vector_foreach (ranges, r) {
		if (addr >= r->start && end <= r->end) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Checks whether any non-padding relocation targets a candidate Rust data range.
 */
static bool detect_data_relocs(const RustRecoverCtx *ctx) {
	if (!ctx->obj || !ctx->obj->relocs || !ctx->obj->relocs->relocs_count) {
		return false;
	}
	RzBinRelocStorage *storage = ctx->obj->relocs;
	for (size_t i = 0; i < storage->relocs_count; i++) {
		RzBinReloc *rel = storage->relocs[i];
		if (!rel || rel->import || (ctx->is_pe && rel->type == PE_RELOC_TYPE_ABSOLUTE)) {
			continue;
		}
		ut64 va;
		if (ctx->is_pe) {
			if (ctx->pe_baddr == UT64_MAX || UT64_ADD_OVFCHK(ctx->pe_baddr, rel->vaddr)) {
				continue;
			}
			va = ctx->pe_baddr + rel->vaddr;
		} else {
			va = rz_bin_object_addr_with_base(ctx->obj, rel->vaddr);
		}
		if (range_contains(&ctx->data_ranges, va, 1)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Checks whether \p addr has an active relocation entry in the binary.
 */
static bool rust_addr_has_reloc(const RustRecoverCtx *ctx, ut64 addr) {
	if (!ctx->has_relocs || !ctx->obj || !ctx->obj->relocs || !ctx->obj->relocs->relocs) {
		return false;
	}
	ut64 query;
	if (ctx->is_pe) {
		if (ctx->pe_baddr == UT64_MAX || addr < ctx->pe_baddr) {
			return false;
		}
		query = addr - ctx->pe_baddr;
	} else {
		query = addr - ctx->obj->baddr_shift;
	}
	RzBinRelocStorage *storage = ctx->obj->relocs;
	size_t idx = 0;
	rz_array_lower_bound(storage->relocs, storage->relocs_count, query, idx, reloc_vaddr_cmp);
	for (; idx < storage->relocs_count && storage->relocs[idx]->vaddr == query; idx++) {
		if (storage->relocs[idx]->import ||
			(ctx->is_pe && storage->relocs[idx]->type == PE_RELOC_TYPE_ABSOLUTE)) {
			continue;
		}
		return true;
	}
	return false;
}

static bool section_is_macho_rodata(const RzBinSection *sec) {
	if (!sec || sec->is_segment || !sec->name || !sec->vsize) {
		return false;
	}
	return rz_str_endswith(sec->name, ".__const") ||
		rz_str_endswith(sec->name, ".__cstring") ||
		RZ_STR_EQ(sec->name, "__const") ||
		RZ_STR_EQ(sec->name, "__cstring");
}

static bool section_is_named_rodata(const RzBinSection *sec) {
	if (!sec || sec->is_segment || !sec->name || !sec->vsize) {
		return false;
	}
	return strstr(sec->name, "rodata") ||
		strstr(sec->name, "rdata") ||
		RZ_STR_EQ(sec->name, ".data.rel.ro") ||
		RZ_STR_EQ(sec->name, ".data.rel.ro.local") ||
		section_is_macho_rodata(sec);
}

static bool section_is_rust_data_candidate(const RzBinSection *sec, bool allow_fallback) {
	if (!sec || sec->is_segment || !sec->size || !sec->vsize ||
		!(sec->perm & RZ_PERM_R)) {
		return false;
	}
	// Mach-O __TEXT.__const and __TEXT.__cstring inherit RZ_PERM_X from __TEXT.
	if (section_is_macho_rodata(sec)) {
		return true;
	}
	if (sec->perm & RZ_PERM_X) {
		return false;
	}
	if (section_is_named_rodata(sec) ||
		(sec->name && (RZ_STR_EQ(sec->name, ".data") || rz_str_endswith(sec->name, "__data")))) {
		return true;
	}
	if (!allow_fallback) {
		return false;
	}
	if (!sec->name) {
		return true;
	}
	if (rz_str_startswith(sec->name, ".debug")) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_excluded_data_sections); i++) {
		if (RZ_STR_EQ(sec->name, rust_excluded_data_sections[i])) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Collects backed virtual address ranges of candidate Rust data sections.
 */
static void collect_memory_ranges(RustRecoverCtx *ctx) {
	const RzPVector /*<RzBinSection *>*/ *sections = rz_bin_object_get_sections_all(ctx->obj);
	if (!sections) {
		return;
	}
	bool has_named = false;
	void **it;
	rz_pvector_foreach (sections, it) {
		if (section_is_named_rodata(*it)) {
			has_named = true;
			break;
		}
	}
	rz_pvector_foreach (sections, it) {
		RzBinSection *sec = *it;
		if (!sec || sec->is_segment || !sec->vsize) {
			continue;
		}
		ut64 start = rz_bin_object_addr_with_base(ctx->obj, sec->vaddr);
		ut64 scan_size = sec->size > 0 ? RZ_MIN(sec->size, sec->vsize) : sec->vsize;
		if (UT64_ADD_OVFCHK(start, scan_size)) {
			continue;
		}
		ut64 end = start + scan_size;
		bool is_exec = !section_is_macho_rodata(sec) && (sec->perm & RZ_PERM_X) != 0;
		if (is_exec && sec->size > 0) {
			RustMemRange r = { .start = start, .end = end };
			rz_vector_push(&ctx->exec_ranges, &r);
		} else if (section_is_rust_data_candidate(sec, !has_named)) {
			RustMemRange r = { .start = start, .end = end };
			rz_vector_push(&ctx->data_ranges, &r);
		}
	}
}

static bool ensure_str_buf(RustRecoverCtx *ctx, size_t str_len) {
	size_t req = str_len + RUST_BUF_HEADROOM;
	if (req <= ctx->buf_cap) {
		return true;
	}
	size_t new_cap = RZ_MAX(req, (size_t)RUST_BUF_MIN_CAP);
	char *nraw = realloc(ctx->raw_buf, new_cap);
	if (!nraw) {
		return false;
	}
	ctx->raw_buf = nraw;
	char *nflag = realloc(ctx->flag_buf, new_cap);
	if (!nflag) {
		return false;
	}
	ctx->flag_buf = nflag;
	ctx->buf_cap = new_cap;
	return true;
}

/**
 * \brief Validates that \p buf contains a printable Rust UTF-8 string slice.
 */
static bool is_valid_rust_utf8_bounds(const ut8 *buf, size_t len, size_t max_len, bool strict_unreloc) {
	if (len == 0 || len > max_len) {
		return false;
	}
	size_t off = 0;
	size_t printable = 0;
	size_t ascii_alnum = 0;
	ut8 first = buf[0];
	bool all_same = true;
	while (off < len) {
		if (buf[off] != first) {
			all_same = false;
		}
		RzCodePoint cp = 0;
		size_t clen = rz_utf8_decode(buf + off, len - off, &cp, true);
		if (clen == 0 || cp == 0) {
			return false;
		}
		if (rz_unicode_code_point_is_control(cp)) {
			if (!IS_WHITECHAR(cp)) {
				return false;
			}
		} else {
			if (cp != ' ') {
				printable++;
			}
			if (IS_ALPHANUM(cp) || cp == '_' || cp == '/' ||
				cp == '\\' || cp == '.' || cp == ':') {
				ascii_alnum++;
			}
		}
		off += clen;
	}
	if (printable < RUST_MIN_PRINTABLE_CHARS) {
		return false;
	}
	if (strict_unreloc && (all_same || ascii_alnum * RUST_UNRELOC_ALNUM_RATIO_DIV < printable)) {
		return false;
	}
	return true;
}

static bool is_valid_rust_utf8(const ut8 *buf, size_t len, bool strict_unreloc) {
	return is_valid_rust_utf8_bounds(buf, len, RUST_MAX_STRING_SIZE, strict_unreloc);
}

static void format_rust_str_flag_name(RustRecoverCtx *ctx, const char *str, size_t str_len, ut64 addr) {
	size_t flag_len = RZ_MIN(str_len, (size_t)RUST_FLAG_MAX_NAME_LEN);
	memcpy(ctx->flag_buf, RUST_FLAG_STR_PREFIX, RUST_FLAG_STR_PREFIX_LEN);
	memcpy(ctx->flag_buf + RUST_FLAG_STR_PREFIX_LEN, str, flag_len);
	ctx->flag_buf[RUST_FLAG_STR_PREFIX_LEN + flag_len] = '\0';
	rz_name_filter(ctx->flag_buf + RUST_FLAG_STR_PREFIX_LEN, (int)flag_len, true);
	if (strlen(ctx->flag_buf) <= RUST_FLAG_STR_PREFIX_LEN) {
		snprintf(ctx->flag_buf, ctx->buf_cap, "str.rust.%" PFMT64x, addr);
	} else {
		RzFlagItem *clash = rz_flag_get(ctx->core->flags, ctx->flag_buf);
		if (clash && clash->offset != addr) {
			size_t cur_len = strlen(ctx->flag_buf);
			snprintf(ctx->flag_buf + cur_len, ctx->buf_cap - cur_len, "_%" PFMT64x, addr);
		}
	}
}

/**
 * \brief Trims or removes a pre-existing run-on `rz_bin` string covering \p str_addr.
 */
static void trim_overlapping_bin_string(RustRecoverCtx *ctx, ut64 str_addr) {
	if (!str_addr) {
		return;
	}
	RzSpace *str_space = rz_flag_space_get(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	ut64 base = UT64_MAX;
	RzFlagItem *prev_flag = NULL;

	RzIntervalNode *meta_node = rz_meta_get_in(ctx->core->analysis, str_addr, RZ_META_TYPE_STRING);
	if (meta_node && meta_node->start < str_addr) {
		base = meta_node->start;
		prev_flag = rz_flag_get_by_spaces(ctx->core->flags, base, RZ_FLAGS_FS_STRINGS, NULL);
	} else {
		rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
		RzFlagItem *cand = rz_flag_get_at(ctx->core->flags, str_addr - 1, true);
		rz_flag_space_pop(ctx->core->flags);
		if (cand && cand->offset < str_addr && cand->size > 0 &&
			!UT64_ADD_OVFCHK(cand->offset, cand->size) &&
			cand->offset + cand->size > str_addr) {
			base = cand->offset;
			prev_flag = cand;
		}
	}

	if (base == UT64_MAX || rz_set_u_contains(ctx->seen_strings, base)) {
		return;
	}

	ut64 new_size = str_addr - base;
	RzBin *bin = rz_core_get_bin(ctx->core);
	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
	RzBinString *existing = (bf && bf->o && bf->o->strings)
		? rz_bin_object_get_string_at(bf->o, base, true)
		: NULL;

	char *pbuf = NULL;
	bool valid_prefix = false;
	if (new_size >= RUST_MIN_STRING_SIZE && new_size <= RUST_MAX_BB_SIZE) {
		pbuf = malloc((size_t)new_size + 1);
		if (pbuf) {
			int nr = rz_io_nread_at(ctx->core->io, base, (ut8 *)pbuf, (int)new_size);
			if (nr >= 0 && (ut64)nr == new_size) {
				pbuf[new_size] = '\0';
				valid_prefix = is_valid_rust_utf8_bounds((const ut8 *)pbuf,
					(size_t)new_size, RUST_MAX_BB_SIZE, false);
			}
		}
	}

	if (!valid_prefix) {
		if (existing && rz_bin_string_database_remove(bf->o->strings, base, true)) {
			rz_bin_string_free(existing);
		}
		rz_meta_del(ctx->core->analysis, RZ_META_TYPE_STRING, base, 1);
		if (prev_flag && str_space && prev_flag->space == str_space) {
			rz_flag_unset(ctx->core->flags, prev_flag);
		}
		free(pbuf);
		return;
	}

	if (existing) {
		char *dup = rz_str_ndup(pbuf, (size_t)new_size);
		if (dup) {
			free(existing->string);
			existing->string = dup;
			existing->length = (ut32)rz_utf8_strnlen((const ut8 *)dup, (size_t)new_size);
			existing->size = (ut32)new_size;
			existing->type = RZ_STRING_ENC_UTF8;
		}
	}
	rz_meta_set_with_subtype(ctx->core->analysis, RZ_META_TYPE_STRING,
		RZ_STRING_ENC_UTF8, base, new_size, pbuf);
	if (prev_flag && str_space && prev_flag->space == str_space) {
		rz_flag_unset(ctx->core->flags, prev_flag);
		format_rust_str_flag_name(ctx, pbuf, (size_t)new_size, base);
		rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
		rz_flag_set(ctx->core->flags, ctx->flag_buf, base, (ut32)new_size);
		rz_flag_space_pop(ctx->core->flags);
	}
	free(pbuf);
}

/**
 * \brief Inserts or updates a recovered Rust UTF-8 string in the binary string database.
 */
static bool add_or_update_rust_bin_string(RzCore *core, const char *str, ut64 vaddr, ut32 size) {
	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
	if (!bf || !bf->o || !bf->o->strings) {
		return false;
	}
	RzBinString *existing = rz_bin_object_get_string_at(bf->o, vaddr, true);
	if (existing && existing->vaddr == vaddr) {
		if (existing->size == size) {
			return true;
		}
		char *dup = rz_str_ndup(str, size);
		if (!dup) {
			return false;
		}
		free(existing->string);
		existing->string = dup;
		existing->length = (ut32)rz_utf8_strnlen((const ut8 *)dup, size);
		existing->size = size;
		existing->type = RZ_STRING_ENC_UTF8;
		return true;
	}

	char *dup = rz_str_ndup(str, size);
	if (!dup) {
		return false;
	}
	RzBinString *bstr = RZ_NEW0(RzBinString);
	if (!bstr) {
		free(dup);
		return false;
	}
	bstr->paddr = rz_io_v2p(core->io, vaddr);
	bstr->vaddr = vaddr;
	bstr->length = (ut32)rz_utf8_strnlen((const ut8 *)dup, size);
	bstr->size = size;
	bstr->string = dup;
	bstr->type = RZ_STRING_ENC_UTF8;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		rz_bin_string_free(bstr);
		return false;
	}
	return true;
}

/**
 * \brief Validates and registers a recovered Rust `&str` slice, metadata, flag, and xref.
 */
static bool register_rust_string(RustRecoverCtx *ctx, ut64 str_addr, ut64 str_size,
	ut64 xref_from, bool is_code_src, bool strict_unreloc) {
	if (str_size < RUST_MIN_STRING_SIZE || str_size > RUST_MAX_STRING_SIZE ||
		!range_contains(&ctx->data_ranges, str_addr, str_size)) {
		return false;
	}

	RzFlagItem *sym_fi = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_SYMBOLS, NULL);
	if (sym_fi && rz_str_startswith(sym_fi->name, "sym.")) {
		return false;
	}

	if (!ensure_str_buf(ctx, (size_t)str_size)) {
		return false;
	}
	int nread = rz_io_nread_at(ctx->core->io, str_addr, (ut8 *)ctx->raw_buf, (int)str_size);
	if (nread < 0 || (ut64)nread != str_size) {
		return false;
	}
	ctx->raw_buf[str_size] = '\0';
	if (!is_valid_rust_utf8((const ut8 *)ctx->raw_buf, (size_t)str_size, strict_unreloc)) {
		return false;
	}

	if (xref_from != UT64_MAX) {
		rz_analysis_xrefs_set(ctx->core->analysis, xref_from, str_addr, RZ_ANALYSIS_XREF_TYPE_STRING);
	}

	if (rz_set_u_contains(ctx->seen_strings, str_addr)) {
		return true;
	}

	trim_overlapping_bin_string(ctx, str_addr);

	if (!add_or_update_rust_bin_string(ctx->core, ctx->raw_buf, str_addr, (ut32)str_size)) {
		return false;
	}

	rz_meta_set_with_subtype(ctx->core->analysis, RZ_META_TYPE_STRING,
		RZ_STRING_ENC_UTF8, str_addr, str_size, ctx->raw_buf);

	format_rust_str_flag_name(ctx, ctx->raw_buf, (size_t)str_size, str_addr);

	RzSpace *str_space = rz_flag_space_get(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *old_str = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_STRINGS, NULL);
	if (old_str && str_space && old_str->space == str_space) {
		rz_flag_unset(ctx->core->flags, old_str);
	}
	rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	rz_flag_set(ctx->core->flags, ctx->flag_buf, str_addr, (ut32)str_size);
	rz_flag_space_pop(ctx->core->flags);

	rz_set_u_add(ctx->seen_strings, str_addr);
	ctx->info->strings_recovered++;
	if (is_code_src) {
		ctx->info->code_strings_recovered++;
	} else {
		ctx->info->data_strings_recovered++;
	}
	return true;
}

static bool is_valid_rust_source_path(const char *path, size_t len) {
	if (len < RUST_MIN_PANIC_PATH_LEN || len > RUST_MAX_PANIC_PATH_LEN ||
		memcmp(path + len - RUST_SRC_EXT_LEN, RUST_SRC_EXT, RUST_SRC_EXT_LEN)) {
		return false;
	}
	bool has_sep = false;
	for (size_t i = 0; i < len; i++) {
		ut8 c = (ut8)path[i];
		if (!IS_PRINTABLE(c)) {
			return false;
		}
		if (c == '"' || c == '*' || c == '?' || c == '<' || c == '>' || c == '|' || c == ';') {
			return false;
		}
		if (c == '/' || c == '\\') {
			has_sep = true;
		}
	}
	if (!has_sep) {
		// Bare filename like "main.rs": require identifier-like characters only.
		for (size_t i = 0; i < len - RUST_SRC_EXT_LEN; i++) {
			ut8 c = (ut8)path[i];
			if (!(IS_ALPHANUM(c) || c == '_' || c == '-' || c == '.')) {
				return false;
			}
		}
	}
	return true;
}

static bool is_rust_stdlib_path(const char *path) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_stdlib_path_substrings); i++) {
		if (strstr(path, rust_stdlib_path_substrings[i])) {
			return true;
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_stdlib_path_prefixes); i++) {
		if (rz_str_startswith(path, rust_stdlib_path_prefixes[i])) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Extracts the Cargo crate name from a panic source path when present.
 */
static RZ_OWN char *extract_cargo_crate_name(const char *path) {
	const char *p = NULL;
	size_t skip_prefix = 0;
	bool skip_index_dir = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_crate_path_markers); i++) {
		p = strstr(path, rust_crate_path_markers[i].marker);
		if (p) {
			skip_prefix = strlen(rust_crate_path_markers[i].marker);
			skip_index_dir = rust_crate_path_markers[i].skip_index_dir;
			break;
		}
	}
	if (!p) {
		return NULL;
	}
	p += skip_prefix;
	if (skip_index_dir) {
		const char *sep = strpbrk(p, "/\\");
		if (!sep || !sep[1]) {
			return NULL;
		}
		p = sep + 1;
	}
	const char *end = strpbrk(p, "/\\");
	size_t clen = end ? (size_t)(end - p) : strlen(p);
	if (clen == 0 || clen > RUST_MAX_CRATE_NAME_LEN) {
		return NULL;
	}
	return rz_str_ndup(p, clen);
}

static void add_unique_string(RzPVector /*<char *>*/ *vec, RzSetS *seen, const char *s) {
	if (RZ_STR_ISEMPTY(s) || rz_set_s_contains(seen, s)) {
		return;
	}
	char *dup = rz_str_dup(s);
	if (!dup) {
		return;
	}
	if (!rz_pvector_push(vec, dup)) {
		free(dup);
		return;
	}
	rz_set_s_add(seen, dup);
}

static void annotate_panic_location_ref(RustRecoverCtx *ctx, ut64 pc, const RzCoreRustPanicLoc *loc) {
	if (!loc || rz_set_u_contains(ctx->seen_loc_xrefs, pc)) {
		return;
	}
	rz_set_u_add(ctx->seen_loc_xrefs, pc);
	if (range_contains(&ctx->exec_ranges, pc, 2)) {
		rz_vector_push(&ctx->loc_xref_pcs, &pc);
		if (loc->is_user_code && loc->file) {
			RustUserLocXref ux = { .pc = pc, .file = loc->file };
			rz_vector_push(&ctx->user_loc_xrefs, &ux);
		}
	}
	rz_analysis_xrefs_set(ctx->core->analysis, pc, loc->addr, RZ_ANALYSIS_XREF_TYPE_DATA);
	char *comment = rz_str_newf("rust panic: %s:%u:%u", loc->file, loc->line, loc->col);
	if (comment) {
		rz_core_meta_comment_add(ctx->core, comment, pc);
		free(comment);
	}
}

static bool try_recover_panic_location(RustRecoverCtx *ctx, ut64 entry_va,
	ut64 str_ptr, ut64 str_len, const ut8 *line_col_buf) {
	if (str_len < RUST_MIN_PANIC_PATH_LEN || str_len > RUST_MAX_PANIC_PATH_LEN ||
		!range_contains(&ctx->data_ranges, str_ptr, str_len)) {
		return false;
	}
	ut32 line = rz_read_ble32(line_col_buf, ctx->big_endian);
	ut32 col = rz_read_ble32(line_col_buf + RUST_PANIC_COL_OFFSET, ctx->big_endian);
	if (line < 1 || line > RUST_MAX_PANIC_LINE || col < 1 || col > RUST_MAX_PANIC_COL) {
		return false;
	}
	if (!ensure_str_buf(ctx, (size_t)str_len)) {
		return false;
	}
	int pr = rz_io_nread_at(ctx->core->io, str_ptr, (ut8 *)ctx->raw_buf, (int)str_len);
	if (pr != (int)str_len || !is_valid_rust_source_path(ctx->raw_buf, (size_t)str_len)) {
		return false;
	}
	RzCoreRustPanicLoc *loc = RZ_NEW0(RzCoreRustPanicLoc);
	if (!loc) {
		return false;
	}
	loc->addr = entry_va;
	loc->file_addr = str_ptr;
	loc->file = rz_str_ndup(ctx->raw_buf, (size_t)str_len);
	if (!loc->file) {
		rust_panic_loc_free(loc);
		return false;
	}
	loc->crate_name = extract_cargo_crate_name(loc->file);
	loc->line = line;
	loc->col = col;
	loc->is_user_code = !loc->crate_name && !is_rust_stdlib_path(loc->file);
	if (!rz_pvector_push(ctx->info->panic_locs, loc)) {
		rust_panic_loc_free(loc);
		return false;
	}
	ht_up_insert(ctx->loc_by_addr, entry_va, loc);
	add_unique_string(ctx->info->source_files, ctx->seen_source_files, loc->file);
	if (loc->crate_name) {
		add_unique_string(ctx->info->crates, ctx->seen_crates, loc->crate_name);
	} else if (loc->is_user_code) {
		add_unique_string(ctx->info->user_files, ctx->seen_user_files, loc->file);
	}
	register_rust_string(ctx, str_ptr, str_len, entry_va, false, false);
	// Annotate any existing xrefs pointing to this panic::Location.
	RzList /*<RzAnalysisXRef *>*/ *xrefs = rz_analysis_xrefs_get_to(ctx->core->analysis, entry_va);
	if (xrefs) {
		RzListIter *xit;
		RzAnalysisXRef *xr;
		rz_list_foreach (xrefs, xit, xr) {
			annotate_panic_location_ref(ctx, xr->from, loc);
		}
		rz_list_free(xrefs);
	}
	return true;
}

/**
 * \brief Scans data sections for `core::panic::Location` records and static `&str` pairs.
 */
static void recover_rust_panic_locations_and_data_strings(RustRecoverCtx *ctx) {
	ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
	if (!buf) {
		return;
	}
	const ut32 pair_size = ctx->word_size * RUST_SLICE_FIELDS;
	const ut32 loc_size = pair_size + RUST_PANIC_LINE_COL_SIZE;

	RustMemRange *r;
	rz_vector_foreach (&ctx->data_ranges, r) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 rem = r->start % ctx->word_size;
		if (rem != 0 && UT64_ADD_OVFCHK(r->start, ctx->word_size - rem)) {
			continue;
		}
		ut64 cur = rem ? r->start + (ctx->word_size - rem) : r->start;
		while (cur < r->end && r->end - cur >= pair_size) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			size_t chunk_len = (size_t)RZ_MIN(r->end - cur, (ut64)RUST_SCAN_CHUNK_SZ);
			if (chunk_len < pair_size) {
				break;
			}
			int nread = rz_io_nread_at(ctx->core->io, cur, buf, (int)chunk_len);
			if (nread < (int)pair_size) {
				break;
			}
			size_t avail = (size_t)nread;
			size_t i = 0;
			while (i + pair_size <= avail) {
				if (i > 0 && chunk_len < r->end - cur && i + loc_size > avail) {
					break;
				}
				ut64 entry_va = cur + i;
				ut64 str_ptr = rz_read_ble(buf + i, ctx->big_endian, ctx->bits);
				ut64 str_len = rz_read_ble(buf + i + ctx->word_size, ctx->big_endian, ctx->bits);

				bool reloc_ok = !ctx->has_relocs ||
					(rust_addr_has_reloc(ctx, entry_va) &&
						!rust_addr_has_reloc(ctx, entry_va + ctx->word_size));

				// Check core::panic::Location { file: &str (ptr, len), line: u32, col: u32 }
				if (reloc_ok && i + loc_size <= avail &&
					try_recover_panic_location(ctx, entry_va, str_ptr, str_len, buf + i + pair_size)) {
					i += loc_size;
					continue;
				}

				// Static &str slice (ptr, len): e.g., const &str, &[&str], fmt::Arguments pieces
				ut64 min_data_len = ctx->has_relocs ? RUST_MIN_DATA_STR_LEN : RUST_MIN_UNRELOC_LEN;
				if (reloc_ok && str_len >= min_data_len && str_len <= RUST_MAX_STRING_SIZE &&
					range_contains(&ctx->data_ranges, str_ptr, str_len)) {
					if (register_rust_string(ctx, str_ptr, str_len, entry_va, false, !ctx->has_relocs)) {
						i += pair_size;
						continue;
					}
				}

				i += ctx->word_size;
			}
			if (i == 0) {
				break;
			}
			cur += i;
		}
	}
	free(buf);
}

static inline int x64_modrm_reg(ut8 rex, ut8 modrm) {
	return ((rex & RUST_X64_REX_R) << 1) | ((modrm >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK);
}

static inline int x64_modrm_rm(ut8 rex, ut8 modrm) {
	return ((rex & RUST_X64_REX_B) << RUST_X64_MODRM_REG_SHIFT) | (modrm & RUST_X64_MODRM_REG_MASK);
}

static inline st64 arm64_decode_imm21(ut32 insn) {
	ut64 immlo = (insn >> RUST_ARM64_IMM_LO_SHIFT) & RUST_ARM64_IMM_LO_MASK;
	ut64 immhi = (insn >> RUST_ARM64_IMM_HI_SHIFT) & RUST_ARM64_IMM_HI_MASK;
	return rz_bits_sign_ext64((immhi << RUST_ARM64_IMM_LO_BITS) | immlo, RUST_ARM64_IMM21_BITS);
}

static bool x64_is_str_reg_pair(int ptr_reg, int len_reg) {
	// Win64 & SysV Rust/C ABI adjacent argument and return register pairs:
	// (rcx, rdx), (rdx, r8), (r8, r9), (rdi, rsi), (rsi, rdx), (rdx, rcx), (rcx, r8), (rax, rdx)
	return (ptr_reg == RUST_X64_REG_RCX && len_reg == RUST_X64_REG_RDX) ||
		(ptr_reg == RUST_X64_REG_RDX && len_reg == RUST_X64_REG_R8) ||
		(ptr_reg == RUST_X64_REG_R8 && len_reg == RUST_X64_REG_R9) ||
		(ptr_reg == RUST_X64_REG_RDI && len_reg == RUST_X64_REG_RSI) ||
		(ptr_reg == RUST_X64_REG_RSI && len_reg == RUST_X64_REG_RDX) ||
		(ptr_reg == RUST_X64_REG_RDX && len_reg == RUST_X64_REG_RCX) ||
		(ptr_reg == RUST_X64_REG_RCX && len_reg == RUST_X64_REG_R8) ||
		(ptr_reg == RUST_X64_REG_RAX && len_reg == RUST_X64_REG_RDX);
}

static inline bool x64_is_lea_rip(const ut8 *b, size_t len) {
	return len >= RUST_X64_LEA_RIP_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WR) &&
		b[1] == RUST_X64_OP_LEA &&
		(b[2] & RUST_X64_MODRM_RIP_MASK) == RUST_X64_MODRM_RIP_VAL;
}

static RustStackSlot *stack_slot_acquire(RustStackSlot *slots, bool is_rbp, st64 disp) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].is_rbp == is_rbp && slots[i].disp == disp) {
			return &slots[i];
		}
	}
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (!slots[i].valid) {
			slots[i] = (RustStackSlot){ .valid = true, .is_rbp = is_rbp, .disp = disp };
			return &slots[i];
		}
	}
	memmove(slots, slots + 1, (RUST_TRACK_STACK_SLOTS - 1) * sizeof(RustStackSlot));
	slots[RUST_TRACK_STACK_SLOTS - 1] = (RustStackSlot){ .valid = true, .is_rbp = is_rbp, .disp = disp };
	return &slots[RUST_TRACK_STACK_SLOTS - 1];
}

static void stack_slot_record_ptr(RustStackSlot *slots, bool is_rbp, st64 disp, ut64 ptr_val, ut64 ptr_pc) {
	RustStackSlot *slot = stack_slot_acquire(slots, is_rbp, disp);
	slot->has_ptr = true;
	slot->has_imm = false;
	slot->has_got = false;
	slot->ptr_val = ptr_val;
	slot->ptr_pc = ptr_pc;
}

static void stack_slot_record_imm(RustStackSlot *slots, bool is_rbp, st64 disp, ut64 imm_val) {
	RustStackSlot *slot = stack_slot_acquire(slots, is_rbp, disp);
	slot->has_imm = true;
	slot->has_ptr = false;
	slot->has_got = false;
	slot->imm_val = imm_val;
}

static void stack_slot_record_got(RustStackSlot *slots, bool is_rbp, st64 disp, ut64 got_base) {
	RustStackSlot *slot = stack_slot_acquire(slots, is_rbp, disp);
	slot->has_got = true;
	slot->has_ptr = false;
	slot->has_imm = false;
	slot->got_base = got_base;
}

static bool stack_slot_find_got(const RustStackSlot *slots, bool is_rbp, st64 disp, RZ_OUT ut64 *got_base_out) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].has_got && slots[i].is_rbp == is_rbp && slots[i].disp == disp) {
			*got_base_out = slots[i].got_base;
			return true;
		}
	}
	return false;
}

static void stack_slot_clear(RustStackSlot *slots, bool is_rbp, st64 disp) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].is_rbp == is_rbp && slots[i].disp == disp) {
			slots[i] = (RustStackSlot){ 0 };
			return;
		}
	}
}

static void stack_slots_clear_sp(RustStackSlot *slots) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && !slots[i].is_rbp) {
			slots[i] = (RustStackSlot){ 0 };
		}
	}
}

static bool rust_op_is_ret(ut32 bt) {
	return bt == RZ_ANALYSIS_OP_TYPE_RET || bt == RZ_ANALYSIS_OP_TYPE_CRET;
}

static void flush_stack_str_pairs(RustRecoverCtx *ctx, RustStackSlot *slots) {
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (!slots[i].valid || !slots[i].has_ptr) {
			continue;
		}
		for (size_t j = 0; j < RUST_TRACK_STACK_SLOTS; j++) {
			if (!slots[j].valid || !slots[j].has_imm || slots[j].is_rbp != slots[i].is_rbp) {
				continue;
			}
			if (slots[j].disp == slots[i].disp + (st64)ctx->word_size &&
				slots[j].imm_val >= RUST_MIN_CODE_STR_LEN &&
				slots[j].imm_val <= RUST_MAX_STRING_SIZE) {
				register_rust_string(ctx, slots[i].ptr_val, slots[j].imm_val,
					slots[i].ptr_pc, true, true);
				slots[i].has_ptr = false;
				slots[j].has_imm = false;
				break;
			}
		}
	}
}

static void try_emit_x64_reg_pairs(RustRecoverCtx *ctx, RustRegVal regs[RUST_X64_NUM_REGS]) {
	for (int p = 0; p < RUST_X64_NUM_REGS; p++) {
		if (!regs[p].has_ptr) {
			continue;
		}
		for (int l = 0; l < RUST_X64_NUM_REGS; l++) {
			if (!regs[l].has_imm || !x64_is_str_reg_pair(p, l)) {
				continue;
			}
			if (regs[l].imm_val >= RUST_MIN_CODE_STR_LEN &&
				regs[l].imm_val <= RUST_MAX_STRING_SIZE &&
				register_rust_string(ctx, regs[p].ptr_val, regs[l].imm_val,
					regs[p].ptr_pc, true, true)) {
				regs[p].has_ptr = false;
				regs[l].has_imm = false;
				break;
			}
		}
	}
}

static bool decode_x64_stack_modrm(const ut8 *b, size_t len, size_t modrm_off,
	bool *is_rbp_out, st64 *disp_out, size_t *after_disp_out) {
	if (modrm_off >= len) {
		return false;
	}
	ut8 modrm = b[modrm_off];
	ut8 mod = (modrm >> RUST_X64_MODRM_MOD_SHIFT) & RUST_X64_MODRM_MOD_MASK;
	ut8 rm = modrm & RUST_X64_MODRM_REG_MASK;
	size_t pos = modrm_off + 1;
	bool is_rbp = false;
	if (rm == RUST_X64_REG_RSP && mod != RUST_X64_MODRM_MOD_REG) {
		if (pos >= len) {
			return false;
		}
		ut8 sib = b[pos++];
		if ((sib & RUST_X64_MODRM_REG_MASK) != RUST_X64_REG_RSP ||
			((sib >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK) != RUST_X64_REG_RSP) {
			return false;
		}
		is_rbp = false;
	} else if (rm == RUST_X64_REG_RBP &&
		(mod == RUST_X64_MODRM_MOD_DISP8 || mod == RUST_X64_MODRM_MOD_DISP32)) {
		is_rbp = true;
	} else {
		return false;
	}
	st64 disp = 0;
	if (mod == RUST_X64_MODRM_MOD_DISP8) {
		if (pos >= len) {
			return false;
		}
		disp = (st8)b[pos++];
	} else if (mod == RUST_X64_MODRM_MOD_DISP32) {
		if (pos + sizeof(st32) > len) {
			return false;
		}
		disp = (st32)rz_read_le32(b + pos);
		pos += sizeof(st32);
	} else if (mod != RUST_X64_MODRM_MOD_DISP0) {
		return false;
	}
	*is_rbp_out = is_rbp;
	*disp_out = disp;
	*after_disp_out = pos;
	return true;
}

static size_t scan_x64_insn_window(RustRecoverCtx *ctx, ut64 pc, const ut8 *b, size_t len,
	RustRegVal regs[RUST_X64_NUM_REGS], RustStackSlot slots[RUST_TRACK_STACK_SLOTS]) {
	// 1. LEA r64, [rip + disp32]: 48|4c 8d modrm disp32 (7 bytes)
	if (x64_is_lea_rip(b, len)) {
		int reg = x64_modrm_reg(b[0], b[2]);
		st32 disp = (st32)rz_read_le32(b + 3);
		ut64 target = pc + RUST_X64_LEA_RIP_LEN + (st64)disp;
		RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
		if (loc) {
			annotate_panic_location_ref(ctx, pc, loc);
		}
		regs[reg] = (RustRegVal){ 0 };
		if (range_contains(&ctx->data_ranges, target, 1)) {
			regs[reg].has_ptr = true;
			regs[reg].ptr_val = target;
			regs[reg].ptr_pc = pc;
			try_emit_x64_reg_pairs(ctx, regs);
		}
		return RUST_X64_LEA_RIP_LEN;
	}

	// 2. MOV r32, imm32: b8..bf imm32 (5 bytes) or 41 b8..bf imm32 (6 bytes)
	if (len >= RUST_X64_MOV_IMM32_LEN &&
		b[0] >= RUST_X64_OP_MOV_IMM32_MIN && b[0] <= RUST_X64_OP_MOV_IMM32_MAX) {
		int reg = b[0] - RUST_X64_OP_MOV_IMM32_MIN;
		ut32 imm = rz_read_le32(b + 1);
		regs[reg] = (RustRegVal){ .has_imm = true, .imm_val = imm };
		try_emit_x64_reg_pairs(ctx, regs);
		return RUST_X64_MOV_IMM32_LEN;
	}
	if (len >= RUST_X64_MOV_REX_IMM32_LEN && b[0] == RUST_X64_REX_EXT_B &&
		b[1] >= RUST_X64_OP_MOV_IMM32_MIN && b[1] <= RUST_X64_OP_MOV_IMM32_MAX) {
		int reg = RUST_X64_REG_R8 + (b[1] - RUST_X64_OP_MOV_IMM32_MIN);
		ut32 imm = rz_read_le32(b + 2);
		regs[reg] = (RustRegVal){ .has_imm = true, .imm_val = imm };
		try_emit_x64_reg_pairs(ctx, regs);
		return RUST_X64_MOV_REX_IMM32_LEN;
	}

	// 3. MOV r64, sign-ext imm32: 48|49 c7 c0..c7 imm32 (7 bytes)
	if (len >= RUST_X64_MOV_R64_IMM32_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WB) &&
		b[1] == RUST_X64_OP_MOV_RM_IMM32 &&
		(b[2] & RUST_X64_MODRM_IMM_REG_MASK) == RUST_X64_MODRM_REG_MODE) {
		int reg = x64_modrm_rm(b[0], b[2]);
		st32 simm = (st32)rz_read_le32(b + 3);
		regs[reg] = (RustRegVal){ 0 };
		if (simm > 0) {
			regs[reg].has_imm = true;
			regs[reg].imm_val = (ut64)simm;
			try_emit_x64_reg_pairs(ctx, regs);
		}
		return RUST_X64_MOV_R64_IMM32_LEN;
	}

	// 3b. PUSH imm8; POP r64: 6a imm8 (58..5f | 41 58..5f) — LLVM -Os/-Oz idiom
	if (len >= RUST_X64_PUSH_POP_MIN_LEN && b[0] == RUST_X64_OP_PUSH_IMM8 && (st8)b[1] > 0) {
		int reg = -1;
		size_t insn_len = 0;
		if (b[2] >= RUST_X64_OP_POP_MIN &&
			b[2] <= RUST_X64_OP_POP_MAX) {
			reg = b[2] - RUST_X64_OP_POP_MIN;
			insn_len = RUST_X64_PUSH_POP_MIN_LEN;
		} else if (len >= RUST_X64_PUSH_POP_REX_LEN && b[2] == RUST_X64_REX_EXT_B &&
			b[3] >= RUST_X64_OP_POP_MIN &&
			b[3] <= RUST_X64_OP_POP_MAX) {
			reg = RUST_X64_REG_R8 + (b[3] - RUST_X64_OP_POP_MIN);
			insn_len = RUST_X64_PUSH_POP_REX_LEN;
		}
		if (reg >= 0) {
			regs[reg] = (RustRegVal){ .has_imm = true, .imm_val = (ut64)(st8)b[1] };
			try_emit_x64_reg_pairs(ctx, regs);
			return insn_len;
		}
	}

	// 4. MOV r/m64, r64: 48|49|4c|4d 89 modrm ... (reg-to-reg or stack store)
	if (len >= RUST_X64_MOV_REG_MIN_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WB ||
			b[0] == RUST_X64_REX_WR || b[0] == RUST_X64_REX_WRB) &&
		b[1] == RUST_X64_OP_MOV_RM_R) {
		int src_reg = x64_modrm_reg(b[0], b[2]);
		if ((b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int dst_reg = x64_modrm_rm(b[0], b[2]);
			regs[dst_reg] = regs[src_reg];
			try_emit_x64_reg_pairs(ctx, regs);
			return RUST_X64_MOV_REG_MIN_LEN;
		}
		if (len >= RUST_X64_MOV_MEM_MIN_LEN && (b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WR)) {
			bool is_rbp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, len, 2, &is_rbp, &disp, &after)) {
				if (regs[src_reg].has_ptr) {
					stack_slot_record_ptr(slots, is_rbp, disp, regs[src_reg].ptr_val, regs[src_reg].ptr_pc);
					flush_stack_str_pairs(ctx, slots);
				} else if (regs[src_reg].has_imm) {
					stack_slot_record_imm(slots, is_rbp, disp, regs[src_reg].imm_val);
					flush_stack_str_pairs(ctx, slots);
				} else {
					stack_slot_clear(slots, is_rbp, disp);
				}
				return after;
			}
		}
	}

	// 5. MOV qword [rsp/rbp + disp], imm32: 48 c7 modrm [sib] [disp] imm32
	if (len >= RUST_X64_MOV_STACK_MIN_LEN && b[0] == RUST_X64_REX_W &&
		b[1] == RUST_X64_OP_MOV_RM_IMM32 &&
		((b[2] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK) == 0) {
		bool is_rbp = false;
		st64 disp = 0;
		size_t after = 0;
		if (decode_x64_stack_modrm(b, len, 2, &is_rbp, &disp, &after) &&
			after + sizeof(st32) <= len) {
			st32 simm = (st32)rz_read_le32(b + after);
			if (simm > 0) {
				stack_slot_record_imm(slots, is_rbp, disp, (ut64)simm);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, is_rbp, disp);
			}
			return after + sizeof(st32);
		}
	}

	// 6. Clobber tracking for XOR reg, reg, MOV r64/r32, POP r64, and ADD/SUB rsp, imm
	if (len >= RUST_X64_ADD_SUB_IMM8_LEN && b[0] == RUST_X64_REX_W &&
		b[1] == RUST_X64_OP_ADD_SUB_IMM8 &&
		(b[2] == RUST_X64_MODRM_ADD_RSP || b[2] == RUST_X64_MODRM_SUB_RSP)) {
		memset(slots, 0, sizeof(RustStackSlot) * RUST_TRACK_STACK_SLOTS);
		return RUST_X64_ADD_SUB_IMM8_LEN;
	}
	if (len >= RUST_X64_ADD_SUB_IMM32_LEN && b[0] == RUST_X64_REX_W &&
		b[1] == RUST_X64_OP_ADD_SUB_IMM32 &&
		(b[2] == RUST_X64_MODRM_ADD_RSP || b[2] == RUST_X64_MODRM_SUB_RSP)) {
		memset(slots, 0, sizeof(RustStackSlot) * RUST_TRACK_STACK_SLOTS);
		return RUST_X64_ADD_SUB_IMM32_LEN;
	}
	if (b[0] >= RUST_X64_OP_POP_MIN && b[0] <= RUST_X64_OP_POP_MAX) {
		int reg = b[0] - RUST_X64_OP_POP_MIN;
		regs[reg] = (RustRegVal){ 0 };
		return 1;
	}
	if (len >= 2 && b[0] == RUST_X64_REX_EXT_B &&
		b[1] >= RUST_X64_OP_POP_MIN && b[1] <= RUST_X64_OP_POP_MAX) {
		int reg = RUST_X64_REG_R8 + (b[1] - RUST_X64_OP_POP_MIN);
		regs[reg] = (RustRegVal){ 0 };
		return 2;
	}
	if (len >= RUST_X64_XOR_MIN_LEN &&
		(b[0] == RUST_X64_OP_XOR_RM_R || b[0] == RUST_X64_OP_XOR_R_RM) &&
		(b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
		int reg = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
		int rm = b[1] & RUST_X64_MODRM_REG_MASK;
		if (reg == rm) {
			regs[reg] = (RustRegVal){ 0 };
			return RUST_X64_XOR_MIN_LEN;
		}
	}
	if (len >= RUST_X64_XOR_REX_MIN_LEN &&
		(b[0] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL &&
		(b[1] == RUST_X64_OP_XOR_RM_R || b[1] == RUST_X64_OP_XOR_R_RM) &&
		(b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
		int reg = x64_modrm_reg(b[0], b[2]);
		int rm = x64_modrm_rm(b[0], b[2]);
		if (reg == rm) {
			regs[reg] = (RustRegVal){ 0 };
			return RUST_X64_XOR_REX_MIN_LEN;
		}
	}
	if (len >= RUST_X64_MOV_REG_MIN_LEN &&
		(b[0] == RUST_X64_REX_W || b[0] == RUST_X64_REX_WB ||
			b[0] == RUST_X64_REX_WR || b[0] == RUST_X64_REX_WRB) &&
		b[1] == RUST_X64_OP_MOV_R_RM) {
		int dst_reg = x64_modrm_reg(b[0], b[2]);
		if ((b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int src_reg = x64_modrm_rm(b[0], b[2]);
			regs[dst_reg] = regs[src_reg];
			try_emit_x64_reg_pairs(ctx, regs);
			return RUST_X64_MOV_REG_MIN_LEN;
		}
		regs[dst_reg] = (RustRegVal){ 0 };
		return 0;
	}
	// 32-bit MOV r32, r/m32 or r/m32, r32 clears tracked 64-bit pointer/len state in dst
	if (len >= 2 && (b[0] == RUST_X64_OP_MOV_RM_R || b[0] == RUST_X64_OP_MOV_R_RM)) {
		if (b[0] == RUST_X64_OP_MOV_R_RM) {
			int dst_reg = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			regs[dst_reg] = (RustRegVal){ 0 };
		} else if ((b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int dst_reg = b[1] & RUST_X64_MODRM_REG_MASK;
			regs[dst_reg] = (RustRegVal){ 0 };
		}
		return (b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE ? 2 : 0;
	}
	if (len >= RUST_X64_MOV_REG_MIN_LEN &&
		(b[0] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL &&
		!(b[0] & RUST_X64_REX_W_BIT) &&
		(b[1] == RUST_X64_OP_MOV_RM_R || b[1] == RUST_X64_OP_MOV_R_RM)) {
		if (b[1] == RUST_X64_OP_MOV_R_RM) {
			int dst_reg = x64_modrm_reg(b[0], b[2]);
			regs[dst_reg] = (RustRegVal){ 0 };
		} else if ((b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int dst_reg = x64_modrm_rm(b[0], b[2]);
			regs[dst_reg] = (RustRegVal){ 0 };
		}
		return (b[2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE ? RUST_X64_MOV_REG_MIN_LEN : 0;
	}

	// 7. Reset tracking on CALL / JMP / RET boundaries (including REX-prefixed indirect FF)
	bool has_rex_grp5 = len >= RUST_X64_GRP5_REX_MIN_LEN &&
		(b[0] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL &&
		b[1] == RUST_X64_OP_GRP5;
	size_t grp5_modrm_off = has_rex_grp5 ? 2 : 1;
	bool is_grp5 = has_rex_grp5 || (len >= RUST_X64_GRP5_MIN_LEN && b[0] == RUST_X64_OP_GRP5);
	ut8 grp5_ext = is_grp5
		? ((b[grp5_modrm_off] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK)
		: 0;
	bool is_indir_call = is_grp5 && grp5_ext == RUST_X64_GRP5_CALL_INDIR;
	bool is_indir_jmp = is_grp5 && grp5_ext == RUST_X64_GRP5_JMP_INDIR;
	if (b[0] == RUST_X64_OP_CALL_REL32 || b[0] == RUST_X64_OP_JMP_REL32 ||
		b[0] == RUST_X64_OP_JMP_REL8 || b[0] == RUST_X64_OP_RET ||
		b[0] == RUST_X64_OP_RET_IMM16 || is_indir_call || is_indir_jmp) {
		try_emit_x64_reg_pairs(ctx, regs);
		flush_stack_str_pairs(ctx, slots);
		memset(regs, 0, sizeof(RustRegVal) * RUST_X64_NUM_REGS);
		if (b[0] == RUST_X64_OP_RET || b[0] == RUST_X64_OP_RET_IMM16 ||
			b[0] == RUST_X64_OP_JMP_REL32 || b[0] == RUST_X64_OP_JMP_REL8 ||
			is_indir_jmp) {
			memset(slots, 0, sizeof(RustStackSlot) * RUST_TRACK_STACK_SLOTS);
		}
	}
	return 0;
}

static void try_emit_arm64_reg_pair(RustRecoverCtx *ctx, RustRegVal regs[RUST_ARM64_NUM_REGS], ut32 ptr_reg) {
	if (ptr_reg >= RUST_ARM64_ARG_REG_MAX || !regs[ptr_reg].has_ptr || !regs[ptr_reg + 1].has_imm) {
		return;
	}
	ut64 len = regs[ptr_reg + 1].imm_val;
	if (len >= RUST_MIN_CODE_STR_LEN && len <= RUST_MAX_STRING_SIZE &&
		register_rust_string(ctx, regs[ptr_reg].ptr_val, len, regs[ptr_reg].ptr_pc, true, true)) {
		regs[ptr_reg].has_ptr = false;
		regs[ptr_reg + 1].has_imm = false;
	}
}

static void scan_arm64_block(RustRecoverCtx *ctx, ut64 base_addr, const ut8 *buf, size_t size, void *user) {
	(void)user;
	RustRegVal regs[RUST_ARM64_NUM_REGS] = { 0 };
	ut64 page_base[RUST_ARM64_NUM_REGS] = { 0 };
	bool has_page[RUST_ARM64_NUM_REGS] = { 0 };
	ut64 page_pc[RUST_ARM64_NUM_REGS] = { 0 };
	RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };

	for (size_t off = 0; off + RUST_ARM64_INSN_SIZE <= size; off += RUST_ARM64_INSN_SIZE) {
		if ((off & RUST_ARM64_INTR_CHECK_MSK) == 0 && rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 pc = base_addr + off;
		ut32 insn = rz_read_le32(buf + off);
		ut32 rd = insn & RUST_ARM64_REG_MASK;

		// ADD/SUB sp, sp, #imm invalidates SP-relative tracked slots
		if ((insn & RUST_ARM64_ADD_SUB_SP_MSK) == RUST_ARM64_ADD_SUB_SP_OP) {
			ZERO_FILL(slots);
			continue;
		}

		// ADRP Xd, label: op=1, bit 28..24 = 10000
		if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADRP_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				page_base[rd] = (pc & RUST_ARM64_PAGE_MASK) + ((ut64)imm21 << RUST_ARM64_PAGE_SHIFT);
				has_page[rd] = true;
				page_pc[rd] = pc;
				regs[rd] = (RustRegVal){ 0 };
			}
			continue;
		}

		// ADR Xd, label
		if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADR_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				ut64 target = pc + (ut64)imm21;
				has_page[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, target, 1)) {
					regs[rd].has_ptr = true;
					regs[rd].ptr_val = target;
					regs[rd].ptr_pc = pc;
					try_emit_arm64_reg_pair(ctx, regs, rd);
				}
			}
			continue;
		}

		// ADD Xd, Xn, #imm12 (64-bit immediate)
		if ((insn & RUST_ARM64_ADD_IMM_MASK) == RUST_ARM64_ADD_IMM_OP) {
			ut32 rn = (insn >> RUST_ARM64_RN_SHIFT) & RUST_ARM64_REG_MASK;
			ut64 imm12 = (insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK;
			if (insn & RUST_ARM64_ADD_SH_BIT) {
				imm12 <<= RUST_ARM64_PAGE_SHIFT;
			}
			if (rd < RUST_ARM64_ZR_REG) {
				if (rn < RUST_ARM64_ZR_REG && has_page[rn]) {
					ut64 target = page_base[rn] + imm12;
					ut64 ref_pc = page_pc[rn];
					has_page[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
					RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
					if (loc) {
						annotate_panic_location_ref(ctx, ref_pc, loc);
					}
					if (range_contains(&ctx->data_ranges, target, 1)) {
						regs[rd].has_ptr = true;
						regs[rd].ptr_val = target;
						regs[rd].ptr_pc = ref_pc;
						try_emit_arm64_reg_pair(ctx, regs, rd);
					}
				} else {
					has_page[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
				}
			}
			continue;
		}

		// MOVZ Wd/Xd, #imm16 (shift 0)
		if ((insn & RUST_ARM64_MOVZ_MASK) == RUST_ARM64_MOVZ_OP && rd < RUST_ARM64_ZR_REG) {
			ut64 imm16 = (insn >> RUST_ARM64_IMM16_SHIFT) & RUST_ARM64_IMM16_MASK;
			has_page[rd] = false;
			regs[rd] = (RustRegVal){ .has_imm = true, .imm_val = imm16 };
			if (rd > 0) {
				try_emit_arm64_reg_pair(ctx, regs, rd - 1);
			}
			continue;
		}

		// STR Xt, [sp, #uimm12*8]
		if ((insn & RUST_ARM64_STR_SP_MASK) == RUST_ARM64_STR_SP_OP) {
			ut64 disp = ((insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK) * RUST_ARM64_STR_SCALE;
			if (regs[rd].has_ptr) {
				stack_slot_record_ptr(slots, false, (st64)disp, regs[rd].ptr_val, regs[rd].ptr_pc);
				flush_stack_str_pairs(ctx, slots);
			} else if (regs[rd].has_imm) {
				stack_slot_record_imm(slots, false, (st64)disp, regs[rd].imm_val);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, false, (st64)disp);
			}
			continue;
		}

		// MOV Xd, Xm (ORR Xd, XZR, Xm)
		if ((insn & RUST_ARM64_MOV_REG_MASK) == RUST_ARM64_MOV_REG_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				ut32 rm = (insn >> RUST_ARM64_RM_SHIFT) & RUST_ARM64_REG_MASK;
				if (rm < RUST_ARM64_ZR_REG) {
					page_base[rd] = page_base[rm];
					has_page[rd] = has_page[rm];
					page_pc[rd] = page_pc[rm];
					regs[rd] = regs[rm];
					if (regs[rd].has_ptr) {
						try_emit_arm64_reg_pair(ctx, regs, rd);
					} else if (regs[rd].has_imm && rd > 0) {
						try_emit_arm64_reg_pair(ctx, regs, rd - 1);
					}
				} else {
					has_page[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
				}
			}
			continue;
		}

		// Branch / call / return boundaries reset register tracking
		bool is_ret = insn == RUST_ARM64_RET_INSN || insn == RUST_ARM64_RETAA_INSN ||
			insn == RUST_ARM64_RETAB_INSN;
		bool is_uncond_b = (insn & RUST_ARM64_B_UNCOND_MASK) == RUST_ARM64_BRANCH_OP;
		bool is_br_reg = (insn & RUST_ARM64_BR_REG_MASK) == RUST_ARM64_BR_REG_OP;
		bool is_uncond_br = is_br_reg && (insn & RUST_ARM64_BR_LINK_BIT) == 0;
		if ((insn & RUST_ARM64_BRANCH_MASK) == RUST_ARM64_BRANCH_OP ||
			(insn & RUST_ARM64_BCOND_MASK) == RUST_ARM64_BCOND_OP ||
			(insn & RUST_ARM64_CBZ_MASK) == RUST_ARM64_CBZ_OP ||
			(insn & RUST_ARM64_TBZ_MASK) == RUST_ARM64_TBZ_OP ||
			is_br_reg) {
			flush_stack_str_pairs(ctx, slots);
			ZERO_FILL(regs);
			ZERO_FILL(has_page);
			if (is_ret || is_uncond_b || is_uncond_br) {
				ZERO_FILL(slots);
			}
			continue;
		}

		// Invalidate destination GPRs written by unhandled loads and ALU instructions
		if ((insn & RUST_ARM64_LDP_GPR_MASK) == RUST_ARM64_LDP_GPR_OP) {
			ut32 rt2 = (insn >> RUST_ARM64_RT2_SHIFT) & RUST_ARM64_REG_MASK;
			if (rd < RUST_ARM64_ZR_REG) {
				has_page[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
			}
			if (rt2 < RUST_ARM64_ZR_REG) {
				has_page[rt2] = false;
				regs[rt2] = (RustRegVal){ 0 };
			}
			continue;
		}
		if (rd < RUST_ARM64_ZR_REG &&
			((insn & RUST_ARM64_DP_IMM_MASK) == RUST_ARM64_DP_IMM_OP ||
				(insn & RUST_ARM64_DP_REG_MASK) == RUST_ARM64_DP_REG_OP ||
				((insn & RUST_ARM64_LDR_GPR_MASK) == RUST_ARM64_LDR_GPR_OP &&
					(insn & RUST_ARM64_LDR_OPC_MASK) != 0 &&
					(insn & RUST_ARM64_PRFM_MASK) != RUST_ARM64_PRFM_OP) ||
				((insn & RUST_ARM64_LDR_LIT_MASK) == RUST_ARM64_LDR_LIT_OP &&
					(insn & RUST_ARM64_PRFM_LIT_MASK) != RUST_ARM64_PRFM_LIT_MASK) ||
				(insn & RUST_ARM64_LDXR_GPR_MASK) == RUST_ARM64_LDXR_GPR_OP)) {
			has_page[rd] = false;
			regs[rd] = (RustRegVal){ 0 };
		}
	}
}

static void append_covered_range(RzVector /*<RustMemRange>*/ *covered, ut64 start, ut64 size) {
	if (!size || UT64_ADD_OVFCHK(start, size)) {
		return;
	}
	ut64 end = start + size;
	if (!rz_vector_empty(covered)) {
		RustMemRange *last = rz_vector_index_ptr(covered, rz_vector_len(covered) - 1);
		if (start <= last->end) {
			if (end > last->end) {
				last->end = end;
			}
			return;
		}
	}
	RustMemRange r = { .start = start, .end = end };
	rz_vector_push(covered, &r);
}

static void build_uncovered_exec_ranges(const RzVector /*<RustMemRange>*/ *exec_ranges,
	const RzVector /*<RustMemRange>*/ *covered,
	RzVector /*<RustMemRange>*/ *out) {
	RustMemRange *r;
	rz_vector_foreach (exec_ranges, r) {
		ut64 cur = r->start;
		RustMemRange *c;
		rz_vector_foreach (covered, c) {
			if (c->end <= cur) {
				continue;
			}
			if (c->start >= r->end) {
				break;
			}
			if (c->start > cur) {
				RustMemRange gap = { .start = cur, .end = c->start };
				rz_vector_push(out, &gap);
			}
			cur = RZ_MAX(cur, c->end);
			if (cur >= r->end) {
				break;
			}
		}
		if (cur < r->end) {
			RustMemRange gap = { .start = cur, .end = r->end };
			rz_vector_push(out, &gap);
		}
	}
}

static void scan_x64_analyzed_fcns(RustRecoverCtx *ctx, RzVector /*<RustMemRange>*/ *covered) {
	RBTree *bb_tree = rz_analysis_get_bb_tree(ctx->core->analysis);
	if (!bb_tree || !*bb_tree) {
		return;
	}
	ut8 *bb_buf = NULL;
	ut32 bb_cap = 0;
	RBIter iter;
	RzAnalysisBlock *bb;
	rz_rbtree_foreach ((*bb_tree), iter, bb, RzAnalysisBlock, _rb) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		if (!bb->size || bb->size > RUST_MAX_BB_SIZE) {
			continue;
		}
		if (bb->size > bb_cap) {
			ut8 *nb = realloc(bb_buf, bb->size);
			if (!nb) {
				free(bb_buf);
				return;
			}
			bb_buf = nb;
			bb_cap = bb->size;
		}
		int nr = rz_io_nread_at(ctx->core->io, bb->addr, bb_buf, (int)bb->size);
		if (nr <= 0 || (!ctx->core->io->ff && (ut64)nr != bb->size)) {
			continue;
		}
		append_covered_range(covered, bb->addr, (ut64)nr);
		size_t avail = (size_t)nr;
		RustRegVal regs[RUST_X64_NUM_REGS] = { 0 };
		RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };
		if (bb->ninstr > 0 && bb->size <= UT16_MAX &&
			bb->op_pos && (size_t)(bb->ninstr - 1) <= bb->op_pos_size) {
			ut64 min_off = 0;
			for (int idx = 0; idx < bb->ninstr; idx++) {
				ut16 off = rz_analysis_block_get_op_offset(bb, idx);
				if (off >= avail) {
					break;
				}
				if ((ut64)off < min_off) {
					continue;
				}
				size_t dec_sz = scan_x64_insn_window(ctx, bb->addr + off, bb_buf + off,
					avail - off, regs, slots);
				if (dec_sz > 0) {
					min_off = (ut64)off + dec_sz;
				}
			}
		} else {
			for (ut64 off = 0; off < avail;) {
				if (rz_interrupt_is_breaked(ctx->core->intr)) {
					break;
				}
				size_t dec_sz = scan_x64_insn_window(ctx, bb->addr + off, bb_buf + off,
					avail - off, regs, slots);
				if (dec_sz > 0) {
					off += dec_sz;
					continue;
				}
				RzAnalysisOp aop = { 0 };
				rz_analysis_op_init(&aop);
				int sz = rz_analysis_op(ctx->core->analysis, &aop, bb->addr + off,
					bb_buf + off, (int)RZ_MIN(avail - off, (ut64)RUST_X64_MAX_INSN),
					RZ_ANALYSIS_OP_MASK_BASIC);
				rz_analysis_op_fini(&aop);
				off += sz > 0 ? (ut64)sz : 1;
			}
		}
		try_emit_x64_reg_pairs(ctx, regs);
		flush_stack_str_pairs(ctx, slots);
	}
	free(bb_buf);
}

static bool x64_tracks_target_ptr(const RustRegVal regs[RUST_X64_NUM_REGS],
	const RustStackSlot slots[RUST_TRACK_STACK_SLOTS], ut64 target) {
	for (size_t i = 0; i < RUST_X64_NUM_REGS; i++) {
		if (regs[i].has_ptr && regs[i].ptr_val == target) {
			return true;
		}
	}
	for (size_t i = 0; i < RUST_TRACK_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].has_ptr && slots[i].ptr_val == target) {
			return true;
		}
	}
	return false;
}

static void scan_x64_exec_sections_fast(RustRecoverCtx *ctx, const RzVector /*<RustMemRange>*/ *ranges) {
	ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ + RUST_X64_SCAN_PREFIX_BYTES + RUST_X64_SCAN_TAIL_BYTES);
	if (!buf) {
		return;
	}
	RustMemRange *r;
	rz_vector_foreach (ranges, r) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 cur = r->start;
		while (cur < r->end) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			size_t prefix = (cur > r->start) ? (size_t)RZ_MIN(cur - r->start, (ut64)RUST_X64_SCAN_PREFIX_BYTES) : 0;
			ut64 read_va = cur - prefix;
			size_t want = prefix + (size_t)RZ_MIN(r->end - cur, (ut64)(RUST_SCAN_CHUNK_SZ + RUST_X64_SCAN_TAIL_BYTES));
			int nread = rz_io_nread_at(ctx->core->io, read_va, buf, (int)want);
			if (nread < (int)(prefix + RUST_X64_LEA_RIP_LEN)) {
				break;
			}
			size_t avail = (size_t)nread;
			size_t scan_end = (avail < r->end - read_va && avail > prefix + RUST_X64_SCAN_TAIL_BYTES)
				? (avail - RUST_X64_SCAN_TAIL_BYTES)
				: avail;
			for (size_t i = prefix; i < scan_end && i + RUST_X64_LEA_RIP_LEN <= avail; i++) {
				// Fast pre-filter for x86-64 RIP-relative LEA: 48|4c 8d [mod=00,rm=101] disp32
				if (!x64_is_lea_rip(buf + i, avail - i)) {
					continue;
				}
				ut64 lea_pc = read_va + i;
				st32 disp = (st32)rz_read_le32(buf + i + 3);
				ut64 target = lea_pc + RUST_X64_LEA_RIP_LEN + (st64)disp;
				if (!range_contains(&ctx->data_ranges, target, 1)) {
					continue;
				}
				// Check panic::Location direct reference first
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, lea_pc, loc);
					continue;
				}

				int ptr_reg = x64_modrm_reg(buf[i], buf[i + 2]);
				RustRegVal regs[RUST_X64_NUM_REGS] = { 0 };
				RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };
				regs[ptr_reg].has_ptr = true;
				regs[ptr_reg].ptr_val = target;
				regs[ptr_reg].ptr_pc = lea_pc;

				// Check immediately preceding mov imm (6-byte REX.B before 5-byte form, then 7-byte form)
				if (i >= RUST_X64_MOV_REX_IMM32_LEN) {
					const ut8 *m = buf + i - RUST_X64_MOV_REX_IMM32_LEN;
					if (m[0] == RUST_X64_REX_EXT_B &&
						m[1] >= RUST_X64_OP_MOV_IMM32_MIN &&
						m[1] <= RUST_X64_OP_MOV_IMM32_MAX) {
						int lr = RUST_X64_REG_R8 + (m[1] - RUST_X64_OP_MOV_IMM32_MIN);
						if (x64_is_str_reg_pair(ptr_reg, lr)) {
							ut32 imm = rz_read_le32(m + 2);
							if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE &&
								register_rust_string(ctx, target, imm, lea_pc, true, true)) {
								continue;
							}
						}
					}
				}
				if (i >= RUST_X64_MOV_IMM32_LEN &&
					!(i >= RUST_X64_MOV_REX_IMM32_LEN &&
						(buf[i - RUST_X64_MOV_REX_IMM32_LEN] & RUST_X64_REX_PREFIX_MASK) == RUST_X64_REX_PREFIX_VAL)) {
					const ut8 *m = buf + i - RUST_X64_MOV_IMM32_LEN;
					if (m[0] >= RUST_X64_OP_MOV_IMM32_MIN &&
						m[0] <= RUST_X64_OP_MOV_IMM32_MAX) {
						int lr = m[0] - RUST_X64_OP_MOV_IMM32_MIN;
						if (x64_is_str_reg_pair(ptr_reg, lr)) {
							ut32 imm = rz_read_le32(m + 1);
							if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE &&
								register_rust_string(ctx, target, imm, lea_pc, true, true)) {
								continue;
							}
						}
					}
				}
				if (i >= RUST_X64_MOV_R64_IMM32_LEN) {
					const ut8 *m = buf + i - RUST_X64_MOV_R64_IMM32_LEN;
					if ((m[0] == RUST_X64_REX_W || m[0] == RUST_X64_REX_WB) &&
						m[1] == RUST_X64_OP_MOV_RM_IMM32 &&
						(m[2] & RUST_X64_MODRM_IMM_REG_MASK) == RUST_X64_MODRM_REG_MODE) {
						int lr = x64_modrm_rm(m[0], m[2]);
						if (x64_is_str_reg_pair(ptr_reg, lr)) {
							st32 simm = (st32)rz_read_le32(m + 3);
							if (simm >= RUST_MIN_CODE_STR_LEN && simm <= RUST_MAX_STRING_SIZE &&
								register_rust_string(ctx, target, (ut64)simm, lea_pc, true, true)) {
								continue;
							}
						}
					}
				}
				if (i >= RUST_X64_PUSH_POP_REX_LEN) {
					const ut8 *m = buf + i - RUST_X64_PUSH_POP_REX_LEN;
					if (m[0] == RUST_X64_OP_PUSH_IMM8 && (st8)m[1] >= RUST_MIN_CODE_STR_LEN &&
						m[2] == RUST_X64_REX_EXT_B &&
						m[3] >= RUST_X64_OP_POP_MIN &&
						m[3] <= RUST_X64_OP_POP_MAX) {
						int lr = RUST_X64_REG_R8 + (m[3] - RUST_X64_OP_POP_MIN);
						if (x64_is_str_reg_pair(ptr_reg, lr) &&
							register_rust_string(ctx, target, (ut64)(st8)m[1], lea_pc, true, true)) {
							continue;
						}
					}
				}
				if (i >= RUST_X64_PUSH_POP_MIN_LEN &&
					!(i >= RUST_X64_PUSH_POP_REX_LEN &&
						buf[i - RUST_X64_PUSH_POP_REX_LEN] == RUST_X64_OP_PUSH_IMM8 &&
						buf[i - RUST_X64_PUSH_POP_REX_LEN + 2] == RUST_X64_REX_EXT_B)) {
					const ut8 *m = buf + i - RUST_X64_PUSH_POP_MIN_LEN;
					if (m[0] == RUST_X64_OP_PUSH_IMM8 && (st8)m[1] >= RUST_MIN_CODE_STR_LEN &&
						m[2] >= RUST_X64_OP_POP_MIN &&
						m[2] <= RUST_X64_OP_POP_MAX) {
						int lr = m[2] - RUST_X64_OP_POP_MIN;
						if (x64_is_str_reg_pair(ptr_reg, lr) &&
							register_rust_string(ctx, target, (ut64)(st8)m[1], lea_pc, true, true)) {
							continue;
						}
					}
				}

				// Decode up to 4 subsequent instructions within 32 bytes for len or stack pair
				size_t pos = i + RUST_X64_LEA_RIP_LEN;
				size_t win_end = RZ_MIN(avail, pos + RUST_X64_FOLLOW_WIN_BYTES);
				ut32 before_code_strs = ctx->info->code_strings_recovered;
				for (int step = 0; step < RUST_X64_FOLLOW_MAX_STEPS && pos < win_end &&
					ctx->info->code_strings_recovered == before_code_strs &&
					x64_tracks_target_ptr(regs, slots, target);
					step++) {
					size_t dec_sz = scan_x64_insn_window(ctx, read_va + pos, buf + pos,
						win_end - pos, regs, slots);
					if (dec_sz > 0) {
						pos += dec_sz;
						continue;
					}
					RzAnalysisOp aop = { 0 };
					rz_analysis_op_init(&aop);
					int sz = rz_analysis_op(ctx->core->analysis, &aop, read_va + pos,
						buf + pos, (int)RZ_MIN(win_end - pos, (size_t)RUST_X64_MAX_INSN),
						RZ_ANALYSIS_OP_MASK_BASIC);
					rz_analysis_op_fini(&aop);
					if (sz <= 0) {
						break;
					}
					pos += (size_t)sz;
				}
			}
			if (avail >= r->end - read_va || scan_end <= prefix) {
				break;
			}
			cur += (scan_end - prefix);
		}
	}
	free(buf);
}

typedef void (*RustBlockScanFn)(RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len, void *user);

static void scan_exec_code_blocks(RustRecoverCtx *ctx, ut32 min_bb_size, ut32 min_uncovered_size,
	ut64 align, ut64 overlap, RustBlockScanFn scan_bb_fn, RustBlockScanFn scan_uncovered_fn, void *user) {
	RzVector /*<RustMemRange>*/ covered;
	rz_vector_init(&covered, sizeof(RustMemRange), NULL, NULL);
	RBTree *bb_tree = rz_analysis_get_bb_tree(ctx->core->analysis);
	ut8 *bb_buf = NULL;
	ut32 bb_cap = 0;
	if (bb_tree && *bb_tree) {
		RBIter iter;
		RzAnalysisBlock *bb;
		rz_rbtree_foreach ((*bb_tree), iter, bb, RzAnalysisBlock, _rb) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			if (bb->size < min_bb_size || bb->size > RUST_MAX_BB_SIZE) {
				continue;
			}
			if (bb->size > bb_cap) {
				ut8 *nb = realloc(bb_buf, bb->size);
				if (!nb) {
					free(bb_buf);
					rz_vector_fini(&covered);
					return;
				}
				bb_buf = nb;
				bb_cap = bb->size;
			}
			int nr = rz_io_nread_at(ctx->core->io, bb->addr, bb_buf, (int)bb->size);
			if (nr < (int)min_bb_size || (!ctx->core->io->ff && (ut64)nr != bb->size)) {
				continue;
			}
			append_covered_range(&covered, bb->addr, (ut64)nr);
			scan_bb_fn(ctx, bb->addr, bb_buf, (size_t)nr, user);
		}
	}
	free(bb_buf);

	RzVector /*<RustMemRange>*/ uncovered;
	rz_vector_init(&uncovered, sizeof(RustMemRange), NULL, NULL);
	build_uncovered_exec_ranges(&ctx->exec_ranges, &covered, &uncovered);
	rz_vector_fini(&covered);

	if (!rz_vector_empty(&uncovered)) {
		ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
		if (buf) {
			RustMemRange *r;
			rz_vector_foreach (&uncovered, r) {
				if (rz_interrupt_is_breaked(ctx->core->intr)) {
					break;
				}
				ut64 rem = r->start % align;
				if (rem != 0 && UT64_ADD_OVFCHK(r->start, align - rem)) {
					continue;
				}
				ut64 cur = rem ? r->start + (align - rem) : r->start;
				while (cur < r->end) {
					if (rz_interrupt_is_breaked(ctx->core->intr)) {
						break;
					}
					size_t want = (size_t)RZ_MIN(r->end - cur, (ut64)RUST_SCAN_CHUNK_SZ);
					int nr = rz_io_nread_at(ctx->core->io, cur, buf, (int)want);
					if (nr < (int)min_uncovered_size) {
						break;
					}
					scan_uncovered_fn(ctx, cur, buf, (size_t)nr, user);
					ut64 aligned = ((ut64)nr) & ~(align - 1);
					if (aligned >= r->end - cur) {
						break;
					}
					ut64 step = aligned > overlap ? aligned - overlap : aligned;
					if (!step) {
						break;
					}
					cur += step;
				}
			}
			free(buf);
		}
	}
	rz_vector_fini(&uncovered);
}

static void scan_arm64_code(RustRecoverCtx *ctx) {
	scan_exec_code_blocks(ctx, RUST_ARM64_MIN_BLOCK_SIZE, RUST_ARM64_MIN_BLOCK_SIZE,
		RUST_ARM64_INSN_SIZE, RUST_ARM64_SCAN_OVERLAP, scan_arm64_block, scan_arm64_block, NULL);
}

typedef struct {
	const char *name;
	int idx;
} RustX64RegAlias;

static const RustX64RegAlias rust_x64_reg_aliases[] = {
	{ "rax", RUST_X64_REG_RAX },
	{ "eax", RUST_X64_REG_RAX },
	{ "ax", RUST_X64_REG_RAX },
	{ "al", RUST_X64_REG_RAX },
	{ "ah", RUST_X64_REG_RAX },
	{ "rcx", RUST_X64_REG_RCX },
	{ "ecx", RUST_X64_REG_RCX },
	{ "cx", RUST_X64_REG_RCX },
	{ "cl", RUST_X64_REG_RCX },
	{ "ch", RUST_X64_REG_RCX },
	{ "rdx", RUST_X64_REG_RDX },
	{ "edx", RUST_X64_REG_RDX },
	{ "dx", RUST_X64_REG_RDX },
	{ "dl", RUST_X64_REG_RDX },
	{ "dh", RUST_X64_REG_RDX },
	{ "rbx", RUST_X64_REG_RBX },
	{ "ebx", RUST_X64_REG_RBX },
	{ "bx", RUST_X64_REG_RBX },
	{ "bl", RUST_X64_REG_RBX },
	{ "bh", RUST_X64_REG_RBX },
	{ "rsp", RUST_X64_REG_RSP },
	{ "esp", RUST_X64_REG_RSP },
	{ "sp", RUST_X64_REG_RSP },
	{ "spl", RUST_X64_REG_RSP },
	{ "rbp", RUST_X64_REG_RBP },
	{ "ebp", RUST_X64_REG_RBP },
	{ "bp", RUST_X64_REG_RBP },
	{ "bpl", RUST_X64_REG_RBP },
	{ "rsi", RUST_X64_REG_RSI },
	{ "esi", RUST_X64_REG_RSI },
	{ "si", RUST_X64_REG_RSI },
	{ "sil", RUST_X64_REG_RSI },
	{ "rdi", RUST_X64_REG_RDI },
	{ "edi", RUST_X64_REG_RDI },
	{ "di", RUST_X64_REG_RDI },
	{ "dil", RUST_X64_REG_RDI },
	{ "r8", RUST_X64_REG_R8 },
	{ "r8d", RUST_X64_REG_R8 },
	{ "r8w", RUST_X64_REG_R8 },
	{ "r8b", RUST_X64_REG_R8 },
	{ "r9", RUST_X64_REG_R9 },
	{ "r9d", RUST_X64_REG_R9 },
	{ "r9w", RUST_X64_REG_R9 },
	{ "r9b", RUST_X64_REG_R9 },
	{ "r10", RUST_X64_REG_R10 },
	{ "r10d", RUST_X64_REG_R10 },
	{ "r10w", RUST_X64_REG_R10 },
	{ "r10b", RUST_X64_REG_R10 },
	{ "r11", RUST_X64_REG_R11 },
	{ "r11d", RUST_X64_REG_R11 },
	{ "r11w", RUST_X64_REG_R11 },
	{ "r11b", RUST_X64_REG_R11 },
	{ "r12", RUST_X64_REG_R12 },
	{ "r12d", RUST_X64_REG_R12 },
	{ "r12w", RUST_X64_REG_R12 },
	{ "r12b", RUST_X64_REG_R12 },
	{ "r13", RUST_X64_REG_R13 },
	{ "r13d", RUST_X64_REG_R13 },
	{ "r13w", RUST_X64_REG_R13 },
	{ "r13b", RUST_X64_REG_R13 },
	{ "r14", RUST_X64_REG_R14 },
	{ "r14d", RUST_X64_REG_R14 },
	{ "r14w", RUST_X64_REG_R14 },
	{ "r14b", RUST_X64_REG_R14 },
	{ "r15", RUST_X64_REG_R15 },
	{ "r15d", RUST_X64_REG_R15 },
	{ "r15w", RUST_X64_REG_R15 },
	{ "r15b", RUST_X64_REG_R15 },
};

/**
 * \brief Maps an x86-64 general-purpose register alias name to its 0..15 index, or -1.
 */
static int x64_reg_name_to_idx(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return -1;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_x64_reg_aliases); i++) {
		if (RZ_STR_EQ(name, rust_x64_reg_aliases[i].name)) {
			return rust_x64_reg_aliases[i].idx;
		}
	}
	return -1;
}

static inline bool x64_is_arg0_reg(int reg, bool is_pe) {
	return is_pe ? reg == RUST_X64_REG_RCX
		     : (reg == RUST_X64_REG_RDI || reg == RUST_X64_REG_RCX);
}

static void x64_clear_wrapper_reg(int reg, ut64 reg_text[RUST_X64_NUM_REGS],
	ut64 *cand_rcx, ut64 *cand_rdi, int *arg0_stack_reg, int *vtable_reg) {
	if (reg < 0 || reg >= RUST_X64_NUM_REGS) {
		return;
	}
	reg_text[reg] = UT64_MAX;
	if (reg == RUST_X64_REG_RCX) {
		*cand_rcx = UT64_MAX;
	} else if (reg == RUST_X64_REG_RDI) {
		*cand_rdi = UT64_MAX;
	}
	if (*arg0_stack_reg == reg) {
		*arg0_stack_reg = -1;
	}
	if (*vtable_reg == reg) {
		*vtable_reg = -1;
	}
}

static void x64_reset_wrapper_regs(ut64 reg_text[RUST_X64_NUM_REGS],
	ut64 *cand_rcx, ut64 *cand_rdi, int *arg0_stack_reg, int *vtable_reg) {
	for (size_t i = 0; i < RUST_X64_NUM_REGS; i++) {
		reg_text[i] = UT64_MAX;
	}
	*cand_rcx = UT64_MAX;
	*cand_rdi = UT64_MAX;
	*arg0_stack_reg = -1;
	*vtable_reg = -1;
}

static bool inspect_x64_lang_start_wrapper(RustRecoverCtx *ctx, ut64 wrapper_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, wrapper_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 code[RUST_WRAPPER_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, wrapper_va, code, sizeof(code));
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		return false;
	}
	ut64 reg_text[RUST_X64_NUM_REGS];
	ut64 cand_rcx = UT64_MAX;
	ut64 cand_rdi = UT64_MAX;
	ut64 stack_fn_va = UT64_MAX;
	bool stack_fn_is_rbp = false;
	st64 stack_fn_disp = 0;
	int arg0_stack_reg = -1;
	bool arg0_stack_is_rbp = false;
	st64 arg0_stack_disp = 0;
	int vtable_reg = -1;
	x64_reset_wrapper_regs(reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
	ut64 user_main = UT64_MAX;
	ut64 call_target = UT64_MAX;
	ut32 calls = 0;
	ut32 calls_after_arg = 0;
	for (size_t off = 0; off < (size_t)nr;) {
		ut64 pc = wrapper_va + off;
		bool handled = false;
		// LEA r64, [rip + disp32]
		if (x64_is_lea_rip(code + off, (size_t)nr - off)) {
			handled = true;
			int reg = x64_modrm_reg(code[off], code[off + 2]);
			ut64 t = pc + RUST_X64_LEA_RIP_LEN + (st64)(st32)rz_read_le32(code + off + 3);
			x64_clear_wrapper_reg(reg, reg_text, &cand_rcx, &cand_rdi,
				&arg0_stack_reg, &vtable_reg);
			if (range_contains(&ctx->exec_ranges, t, 1)) {
				reg_text[reg] = t;
				if (reg == RUST_X64_REG_RCX) {
					cand_rcx = t;
				} else if (reg == RUST_X64_REG_RDI) {
					cand_rdi = t;
				}
			} else if (range_contains(&ctx->data_ranges, t, 1)) {
				// Inlined lang_start_internal passes trait vtable in rdx (Win64) or rsi (SysV)
				if ((ctx->is_pe && reg == RUST_X64_REG_RDX) ||
					(!ctx->is_pe && (reg == RUST_X64_REG_RSI || reg == RUST_X64_REG_RDX))) {
					vtable_reg = reg;
				}
			}
		} else if (off + RUST_X64_MOV_REG_MIN_LEN <= (size_t)nr &&
			(code[off] == RUST_X64_REX_W || code[off] == RUST_X64_REX_WB ||
				code[off] == RUST_X64_REX_WR || code[off] == RUST_X64_REX_WRB) &&
			(code[off + 1] == RUST_X64_OP_MOV_RM_R || code[off + 1] == RUST_X64_OP_MOV_R_RM) &&
			(code[off + 2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			handled = true;
			// MOV r64, r64: propagate text ptr or record MOV rdi/rcx, rsp for [rsp+0] fat pointer
			int r_reg = x64_modrm_reg(code[off], code[off + 2]);
			int r_rm = x64_modrm_rm(code[off], code[off + 2]);
			int src_reg = code[off + 1] == RUST_X64_OP_MOV_RM_R ? r_reg : r_rm;
			int dst_reg = code[off + 1] == RUST_X64_OP_MOV_RM_R ? r_rm : r_reg;
			if (src_reg == RUST_X64_REG_RSP && x64_is_arg0_reg(dst_reg, ctx->is_pe)) {
				x64_clear_wrapper_reg(dst_reg, reg_text, &cand_rcx, &cand_rdi,
					&arg0_stack_reg, &vtable_reg);
				arg0_stack_reg = dst_reg;
				arg0_stack_is_rbp = false;
				arg0_stack_disp = 0;
			} else {
				ut64 src_val = reg_text[src_reg];
				x64_clear_wrapper_reg(dst_reg, reg_text, &cand_rcx, &cand_rdi,
					&arg0_stack_reg, &vtable_reg);
				reg_text[dst_reg] = src_val;
				if (dst_reg == RUST_X64_REG_RCX) {
					cand_rcx = src_val;
				} else if (dst_reg == RUST_X64_REG_RDI) {
					cand_rdi = src_val;
				}
			}
		} else if (off + RUST_X64_MOV_MEM_MIN_LEN <= (size_t)nr &&
			(code[off] == RUST_X64_REX_W || code[off] == RUST_X64_REX_WR) &&
			code[off + 1] == RUST_X64_OP_MOV_RM_R) {
			handled = true;
			// MOV [rsp/rbp + disp], r64 (storing user_main pointer for fat pointer arg)
			int src_reg = x64_modrm_reg(code[off], code[off + 2]);
			bool is_rbp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(code, (size_t)nr, off + 2, &is_rbp, &disp, &after)) {
				if (reg_text[src_reg] != UT64_MAX) {
					stack_fn_va = reg_text[src_reg];
					stack_fn_is_rbp = is_rbp;
					stack_fn_disp = disp;
				} else if (stack_fn_va != UT64_MAX && is_rbp == stack_fn_is_rbp && disp == stack_fn_disp) {
					stack_fn_va = UT64_MAX;
				}
			}
		} else if (off + RUST_X64_MOV_MEM_MIN_LEN <= (size_t)nr &&
			(code[off] == RUST_X64_REX_W || code[off] == RUST_X64_REX_WR) &&
			code[off + 1] == RUST_X64_OP_LEA) {
			handled = true;
			// LEA rcx/rdi, [rsp/rbp + disp] for stack fat pointer arg
			int dst_reg = x64_modrm_reg(code[off], code[off + 2]);
			bool is_rbp = false;
			st64 disp = 0;
			size_t after = 0;
			x64_clear_wrapper_reg(dst_reg, reg_text, &cand_rcx, &cand_rdi,
				&arg0_stack_reg, &vtable_reg);
			if (x64_is_arg0_reg(dst_reg, ctx->is_pe) &&
				decode_x64_stack_modrm(code, (size_t)nr, off + 2, &is_rbp, &disp, &after)) {
				arg0_stack_reg = dst_reg;
				arg0_stack_is_rbp = is_rbp;
				arg0_stack_disp = disp;
			}
		}
		// Direct CALL/JMP rel32, short JMP rel8, or RIP-relative GOT indirect CALL/JMP [rip + disp32]
		ut64 t = UT64_MAX;
		bool is_call_or_jmp = false;
		bool is_tail = false;
		if (!handled) {
			if (off + RUST_X64_CALL_REL32_LEN <= (size_t)nr &&
				(code[off] == RUST_X64_OP_CALL_REL32 || code[off] == RUST_X64_OP_JMP_REL32)) {
				t = pc + RUST_X64_CALL_REL32_LEN + (st64)(st32)rz_read_le32(code + off + 1);
				is_call_or_jmp = true;
				is_tail = code[off] == RUST_X64_OP_JMP_REL32;
			} else if (off + RUST_X64_JMP_REL8_LEN <= (size_t)nr && code[off] == RUST_X64_OP_JMP_REL8) {
				t = pc + RUST_X64_JMP_REL8_LEN + (st64)(st8)code[off + 1];
				is_call_or_jmp = true;
				is_tail = true;
			} else if (off + RUST_X64_CALL_RIP_LEN <= (size_t)nr && code[off] == RUST_X64_OP_GRP5 &&
				(code[off + 1] == RUST_X64_MODRM_CALL_RIP || code[off + 1] == RUST_X64_MODRM_JMP_RIP)) {
				ut64 got_va = pc + RUST_X64_CALL_RIP_LEN +
					(st64)(st32)rz_read_le32(code + off + RUST_X64_CALL_RIP_DISP_OFF);
				ut8 ptr_buf[sizeof(ut64)];
				if (rz_io_nread_at(ctx->core->io, got_va, ptr_buf, sizeof(ptr_buf)) == sizeof(ptr_buf)) {
					t = rz_read_le64(ptr_buf);
				}
				is_call_or_jmp = true;
				is_tail = code[off + 1] == RUST_X64_MODRM_JMP_RIP;
			}
		}
		if (is_call_or_jmp) {
			calls++;
			if (t != UT64_MAX && range_contains(&ctx->exec_ranges, t, 1)) {
				ut64 cand_main = ctx->is_pe ? cand_rcx : (cand_rdi != UT64_MAX ? cand_rdi : cand_rcx);
				if (cand_main == UT64_MAX && arg0_stack_reg >= 0 && stack_fn_va != UT64_MAX &&
					arg0_stack_is_rbp == stack_fn_is_rbp && arg0_stack_disp == stack_fn_disp &&
					vtable_reg != -1) {
					cand_main = stack_fn_va;
				}
				if (cand_main != UT64_MAX) {
					calls_after_arg++;
					if (calls_after_arg == 1) {
						user_main = cand_main;
						call_target = t;
					}
				}
			}
			if (is_tail) {
				break;
			}
			x64_reset_wrapper_regs(reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
		}
		if (code[off] == RUST_X64_OP_RET || code[off] == RUST_X64_OP_RET_IMM16) {
			break;
		}
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(ctx->core->analysis, &aop, pc, code + off,
			(int)RZ_MIN((size_t)nr - off, (size_t)RUST_X64_MAX_INSN),
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
		if (!handled && !is_call_or_jmp) {
			ut32 base_type = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
			switch (base_type) {
			case RZ_ANALYSIS_OP_TYPE_UJMP:
			case RZ_ANALYSIS_OP_TYPE_IJMP:
			case RZ_ANALYSIS_OP_TYPE_MJMP:
			case RZ_ANALYSIS_OP_TYPE_RET:
			case RZ_ANALYSIS_OP_TYPE_TRAP:
				rz_analysis_op_fini(&aop);
				sz = 0;
				break;
			case RZ_ANALYSIS_OP_TYPE_UCALL:
			case RZ_ANALYSIS_OP_TYPE_ICALL:
				calls++;
				// fallthrough
			case RZ_ANALYSIS_OP_TYPE_CJMP:
				x64_reset_wrapper_regs(reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
				break;
			case RZ_ANALYSIS_OP_TYPE_PUSH:
			case RZ_ANALYSIS_OP_TYPE_POP:
				if (stack_fn_va != UT64_MAX && !stack_fn_is_rbp) {
					stack_fn_va = UT64_MAX;
				}
				if (arg0_stack_reg >= 0 && !arg0_stack_is_rbp) {
					arg0_stack_reg = -1;
				}
				if (base_type == RZ_ANALYSIS_OP_TYPE_POP && aop.dst &&
					aop.dst->type == RZ_ANALYSIS_VAL_REG && aop.dst->reg && aop.dst->reg->name) {
					x64_clear_wrapper_reg(x64_reg_name_to_idx(aop.dst->reg->name),
						reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
				}
				break;
			case RZ_ANALYSIS_OP_TYPE_CMP:
				break;
			default:
				if (aop.dst && aop.dst->type == RZ_ANALYSIS_VAL_REG &&
					aop.dst->reg && aop.dst->reg->name) {
					int dst_idx = x64_reg_name_to_idx(aop.dst->reg->name);
					if (dst_idx >= 0) {
						x64_clear_wrapper_reg(dst_idx, reg_text, &cand_rcx, &cand_rdi,
							&arg0_stack_reg, &vtable_reg);
						if (dst_idx == RUST_X64_REG_RSP) {
							if (stack_fn_va != UT64_MAX && !stack_fn_is_rbp) {
								stack_fn_va = UT64_MAX;
							}
							if (arg0_stack_reg >= 0 && !arg0_stack_is_rbp) {
								arg0_stack_reg = -1;
							}
						}
					}
					if (base_type == RZ_ANALYSIS_OP_TYPE_XCHG &&
						aop.src[0] && aop.src[0]->type == RZ_ANALYSIS_VAL_REG &&
						aop.src[0]->reg && aop.src[0]->reg->name) {
						x64_clear_wrapper_reg(x64_reg_name_to_idx(aop.src[0]->reg->name),
							reg_text, &cand_rcx, &cand_rdi, &arg0_stack_reg, &vtable_reg);
					}
				} else if (aop.dst && aop.dst->type == RZ_ANALYSIS_VAL_MEM &&
					aop.dst->reg && aop.dst->reg->name && stack_fn_va != UT64_MAX) {
					bool mem_is_rbp = RZ_STR_EQ(aop.dst->reg->name, "rbp");
					bool mem_is_rsp = RZ_STR_EQ(aop.dst->reg->name, "rsp");
					if (((mem_is_rbp && stack_fn_is_rbp) || (mem_is_rsp && !stack_fn_is_rbp)) &&
						aop.dst->delta == stack_fn_disp) {
						stack_fn_va = UT64_MAX;
					}
				}
				break;
			}
			if (sz == 0) {
				break;
			}
		}
		rz_analysis_op_fini(&aop);
		if (sz <= 0) {
			break;
		}
		off += (size_t)sz;
	}
	if (calls > RUST_WRAPPER_MAX_CALLS || calls_after_arg != 1 ||
		user_main == UT64_MAX || call_target == UT64_MAX ||
		user_main == wrapper_va || user_main == call_target) {
		return false;
	}
	*user_main_out = user_main;
	*lang_start_out = call_target;
	return true;
}

static void arm64_clear_wrapper_reg(ut32 reg, bool reg_has_page[RUST_ARM64_NUM_REGS],
	ut64 reg_text[RUST_ARM64_NUM_REGS], bool *arg0_is_sp, bool *has_vtable_arg1) {
	if (reg >= RUST_ARM64_ZR_REG) {
		return;
	}
	reg_has_page[reg] = false;
	reg_text[reg] = UT64_MAX;
	if (reg == RUST_ARM64_REG_X0) {
		*arg0_is_sp = false;
	} else if (reg == RUST_ARM64_REG_X1) {
		*has_vtable_arg1 = false;
	}
}

static void arm64_reset_wrapper_regs(bool reg_has_page[RUST_ARM64_NUM_REGS],
	ut64 reg_text[RUST_ARM64_NUM_REGS], bool *arg0_is_sp, bool *has_vtable_arg1) {
	for (size_t i = 0; i < RUST_ARM64_NUM_REGS; i++) {
		reg_text[i] = UT64_MAX;
	}
	memset(reg_has_page, 0, sizeof(bool) * RUST_ARM64_NUM_REGS);
	*arg0_is_sp = false;
	*has_vtable_arg1 = false;
}

static bool inspect_arm64_lang_start_wrapper(RustRecoverCtx *ctx, ut64 wrapper_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, wrapper_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 code[RUST_WRAPPER_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, wrapper_va, code, sizeof(code));
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		return false;
	}
	ut64 reg_page[RUST_ARM64_NUM_REGS] = { 0 };
	bool reg_has_page[RUST_ARM64_NUM_REGS] = { 0 };
	ut64 reg_text[RUST_ARM64_NUM_REGS];
	ut64 stack_fn_va = UT64_MAX;
	ut64 stack_fn_disp = 0;
	bool arg0_is_sp = false;
	ut64 arg0_sp_disp = 0;
	bool has_vtable_arg1 = false;
	arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
	ut64 user_main = UT64_MAX;
	ut64 call_target = UT64_MAX;
	ut32 calls = 0;
	ut32 calls_after_arg = 0;
	for (size_t off = 0; off + RUST_ARM64_INSN_SIZE <= (size_t)nr; off += RUST_ARM64_INSN_SIZE) {
		ut64 pc = wrapper_va + off;
		ut32 insn = rz_read_le32(code + off);
		ut32 rd = insn & RUST_ARM64_REG_MASK;
		if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADRP_OP) {
			// ADRP Xd, page
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				reg_page[rd] = (pc & RUST_ARM64_PAGE_MASK) + ((ut64)imm21 << RUST_ARM64_PAGE_SHIFT);
				reg_has_page[rd] = true;
			}
		} else if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADR_OP) {
			// ADR Xd, label
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				ut64 t = pc + (ut64)imm21;
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				if (range_contains(&ctx->exec_ranges, t, 1)) {
					reg_text[rd] = t;
				} else if (rd == RUST_ARM64_REG_X1 && range_contains(&ctx->data_ranges, t, 1)) {
					has_vtable_arg1 = true;
				}
			}
		} else if ((insn & RUST_ARM64_ADD_IMM_MASK) == RUST_ARM64_ADD_IMM_OP) {
			// ADD Xd, Xn, #imm12 (either page+offset or sp+disp)
			ut32 rn = (insn >> RUST_ARM64_RN_SHIFT) & RUST_ARM64_REG_MASK;
			ut64 imm12 = (insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK;
			if (insn & RUST_ARM64_ADD_SH_BIT) {
				imm12 <<= RUST_ARM64_PAGE_SHIFT;
			}
			if (rd < RUST_ARM64_ZR_REG) {
				if (rn == RUST_ARM64_ZR_REG && rd == RUST_ARM64_REG_X0) {
					arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
					arg0_is_sp = true;
					arg0_sp_disp = imm12;
				} else if (rn < RUST_ARM64_ZR_REG && reg_has_page[rn]) {
					ut64 t = reg_page[rn] + imm12;
					arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
					if (range_contains(&ctx->exec_ranges, t, 1)) {
						reg_text[rd] = t;
					} else if (rd == RUST_ARM64_REG_X1 && range_contains(&ctx->data_ranges, t, 1)) {
						has_vtable_arg1 = true;
					}
				} else {
					arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				}
			} else {
				stack_fn_va = UT64_MAX;
				arg0_is_sp = false;
			}
		} else if ((insn & RUST_ARM64_MOV_REG_MASK) == RUST_ARM64_MOV_REG_OP) {
			// MOV Xd, Xm (ORR Xd, XZR, Xm)
			if (rd < RUST_ARM64_ZR_REG) {
				ut32 rm = (insn >> RUST_ARM64_RM_SHIFT) & RUST_ARM64_REG_MASK;
				ut64 src_val = rm < RUST_ARM64_ZR_REG ? reg_text[rm] : UT64_MAX;
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
				reg_text[rd] = src_val;
			}
		} else if ((insn & RUST_ARM64_STR_SP_MASK) == RUST_ARM64_STR_SP_OP) {
			// STR Xt, [sp, #uimm12*8]
			ut64 disp = ((insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK) * RUST_ARM64_STR_SCALE;
			if (rd < RUST_ARM64_ZR_REG && reg_text[rd] != UT64_MAX) {
				stack_fn_va = reg_text[rd];
				stack_fn_disp = disp;
			} else if (stack_fn_va != UT64_MAX && disp == stack_fn_disp) {
				stack_fn_va = UT64_MAX;
			}
		} else if ((insn & RUST_ARM64_BRANCH_MASK) == RUST_ARM64_BRANCH_OP) {
			st64 imm26 = rz_bits_sign_ext64(insn & RUST_ARM64_IMM26_MASK, RUST_ARM64_IMM26_BITS);
			ut64 t = pc + ((ut64)imm26 << RUST_ARM64_BRANCH_SHIFT);
			calls++;
			if (range_contains(&ctx->exec_ranges, t, 1)) {
				ut64 cand_main = reg_text[RUST_ARM64_REG_X0];
				if (cand_main == UT64_MAX && arg0_is_sp && stack_fn_va != UT64_MAX &&
					arg0_sp_disp == stack_fn_disp && has_vtable_arg1) {
					cand_main = stack_fn_va;
				}
				if (cand_main != UT64_MAX) {
					calls_after_arg++;
					if (calls_after_arg == 1) {
						user_main = cand_main;
						call_target = t;
					}
				}
			}
			if ((insn & RUST_ARM64_BL_BIT) == 0) {
				break;
			}
			arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if (insn == RUST_ARM64_RET_INSN || insn == RUST_ARM64_RETAA_INSN ||
			insn == RUST_ARM64_RETAB_INSN) {
			break;
		} else if ((insn & RUST_ARM64_BR_REG_MASK) == RUST_ARM64_BR_REG_OP) {
			if ((insn & RUST_ARM64_BR_LINK_BIT) == 0) {
				break;
			}
			calls++;
			arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if ((insn & RUST_ARM64_BCOND_MASK) == RUST_ARM64_BCOND_OP ||
			(insn & RUST_ARM64_CBZ_MASK) == RUST_ARM64_CBZ_OP ||
			(insn & RUST_ARM64_TBZ_MASK) == RUST_ARM64_TBZ_OP) {
			arm64_reset_wrapper_regs(reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if ((insn & RUST_ARM64_LDP_GPR_MASK) == RUST_ARM64_LDP_GPR_OP) {
			ut32 rt2 = (insn >> RUST_ARM64_RT2_SHIFT) & RUST_ARM64_REG_MASK;
			arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
			arm64_clear_wrapper_reg(rt2, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
		} else if ((insn & RUST_ARM64_DP_IMM_MASK) == RUST_ARM64_DP_IMM_OP ||
			(insn & RUST_ARM64_DP_REG_MASK) == RUST_ARM64_DP_REG_OP ||
			((insn & RUST_ARM64_LDR_GPR_MASK) == RUST_ARM64_LDR_GPR_OP &&
				(insn & RUST_ARM64_LDR_OPC_MASK) != 0 &&
				(insn & RUST_ARM64_PRFM_MASK) != RUST_ARM64_PRFM_OP) ||
			((insn & RUST_ARM64_LDR_LIT_MASK) == RUST_ARM64_LDR_LIT_OP &&
				(insn & RUST_ARM64_PRFM_LIT_MASK) != RUST_ARM64_PRFM_LIT_MASK) ||
			(insn & RUST_ARM64_LDXR_GPR_MASK) == RUST_ARM64_LDXR_GPR_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				arm64_clear_wrapper_reg(rd, reg_has_page, reg_text, &arg0_is_sp, &has_vtable_arg1);
			} else if ((insn & RUST_ARM64_DP_IMM_MASK) == RUST_ARM64_DP_IMM_OP &&
				(insn & RUST_ARM64_DP_IMM_S_BIT) == 0) {
				stack_fn_va = UT64_MAX;
				arg0_is_sp = false;
			}
		}
	}
	if (calls > RUST_WRAPPER_MAX_CALLS || calls_after_arg != 1 ||
		user_main == UT64_MAX || call_target == UT64_MAX ||
		user_main == wrapper_va || user_main == call_target) {
		return false;
	}
	*user_main_out = user_main;
	*lang_start_out = call_target;
	return true;
}

static bool has_rust_binary_evidence(RustRecoverCtx *ctx) {
	const char *bin_lang = rz_config_get(ctx->core->config, "bin.lang");
	if (bin_lang && rz_str_startswith(bin_lang, "rust")) {
		return true;
	}
	if (!rz_pvector_empty(ctx->info->panic_locs)) {
		return true;
	}
	if (RZ_BIN_LANGUAGE_MASK(ctx->obj->lang) == RZ_BIN_LANGUAGE_RUST) {
		return true;
	}
	RzBin *bin = rz_core_get_bin(ctx->core);
	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
	if (bf && RZ_BIN_LANGUAGE_MASK(rz_bin_language_detect(bf)) == RZ_BIN_LANGUAGE_RUST) {
		return true;
	}
	return false;
}

static inline ut32 arm32_decode_mov16(ut32 insn) {
	return (((insn >> RUST_ARM32_MOV16_HI_SHIFT) & RUST_ARM32_MOV16_HI_MASK) << RUST_ARM32_MOV16_LO_BITS) |
		(insn & RUST_ARM32_IMM12_MASK);
}

static inline ut32 arm32_decode_rot_imm(ut32 insn) {
	ut32 imm8 = insn & RUST_ARM32_IMM8_MASK;
	ut32 rot = ((insn >> RUST_ARM32_ROT_SHIFT) & RUST_ARM32_ROT_MASK) * RUST_ARM32_ROT_STEP;
	return rot ? ((imm8 >> rot) | (imm8 << (RUST_ARM32_BITS - rot))) : imm8;
}

typedef struct {
	bool has_ptr;
	bool has_imm;
	bool has_got;
	ut64 ptr_val;
	ut64 ptr_pc;
	ut64 imm_val;
	ut64 got_base;
} RustX86RegVal;

static bool x86_32_is_str_reg_pair(int ptr_reg, int len_reg) {
	return (ptr_reg == RUST_X86_REG_EAX && len_reg == RUST_X86_REG_EDX) ||
		(ptr_reg == RUST_X86_REG_ECX && len_reg == RUST_X86_REG_EDX) ||
		(ptr_reg == RUST_X86_REG_EDX && len_reg == RUST_X86_REG_ECX) ||
		(ptr_reg == RUST_X86_REG_ESI && len_reg == RUST_X86_REG_EDI) ||
		(ptr_reg == RUST_X86_REG_EAX && len_reg == RUST_X86_REG_ECX);
}

static void try_emit_x86_32_reg_pairs(RustRecoverCtx *ctx, RustX86RegVal regs[RUST_X86_NUM_REGS]) {
	for (int p = 0; p < RUST_X86_NUM_REGS; p++) {
		if (!regs[p].has_ptr) {
			continue;
		}
		for (int l = 0; l < RUST_X86_NUM_REGS; l++) {
			if (!regs[l].has_imm || !x86_32_is_str_reg_pair(p, l)) {
				continue;
			}
			if (regs[l].imm_val >= RUST_MIN_CODE_STR_LEN &&
				regs[l].imm_val <= RUST_MAX_STRING_SIZE &&
				register_rust_string(ctx, regs[p].ptr_val, regs[l].imm_val,
					regs[p].ptr_pc, true, true)) {
				regs[p].has_ptr = false;
				regs[l].has_imm = false;
				break;
			}
		}
	}
}

static int x86_32_resolve_get_pc_thunk(const RustRecoverCtx *ctx, RZ_NULLABLE HtUP /*<ut64>*/ *thunk_cache, ut64 target) {
	if (thunk_cache) {
		bool found = false;
		uintptr_t cached = (uintptr_t)ht_up_find(thunk_cache, target, &found);
		if (found) {
			return cached >= RUST_X86_THUNK_CACHE_BIAS ? (int)(cached - RUST_X86_THUNK_CACHE_BIAS) : -1;
		}
	}
	int reg = -1;
	if (range_contains(&ctx->exec_ranges, target, RUST_X86_THUNK_LEN)) {
		ut8 tbuf[RUST_X86_THUNK_LEN];
		if (rz_io_nread_at(ctx->core->io, target, tbuf, sizeof(tbuf)) == (int)sizeof(tbuf) &&
			tbuf[0] == RUST_X64_OP_MOV_R_RM &&
			(tbuf[1] & RUST_X86_THUNK_MODRM_MASK) == RUST_X86_THUNK_MODRM_VAL &&
			tbuf[2] == RUST_X86_THUNK_SIB_ESP &&
			tbuf[3] == RUST_X64_OP_RET) {
			int cand = (tbuf[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			if (cand != RUST_X86_REG_ESP) {
				reg = cand;
			}
		}
	}
	if (thunk_cache) {
		uintptr_t val = reg >= 0 ? (RUST_X86_THUNK_CACHE_BIAS + (uintptr_t)reg) : RUST_X86_THUNK_CACHE_NONE;
		ht_up_insert(thunk_cache, target, (void *)val);
	}
	return reg;
}

static bool x86_32_is_callee_saved_reg(int reg) {
	return reg == RUST_X86_REG_EBX || reg == RUST_X86_REG_ESI ||
		reg == RUST_X86_REG_EDI || reg == RUST_X86_REG_EBP;
}

#define RUST_TRACK_GOT_SPILLS 4

typedef struct {
	bool valid;
	st64 disp;
	ut64 got_base;
} RustX86GotSpill;

typedef struct {
	RustX86RegVal regs[RUST_X86_NUM_REGS];
	RustX86GotSpill spills[RUST_TRACK_GOT_SPILLS];
} RustX86GotSeed;

static void x86_32_got_spill_record(RustX86GotSpill spills[RUST_TRACK_GOT_SPILLS], st64 disp, ut64 got_base) {
	for (size_t i = 0; i < RUST_TRACK_GOT_SPILLS; i++) {
		if (spills[i].valid && spills[i].disp == disp) {
			spills[i].got_base = got_base;
			return;
		}
	}
	for (size_t i = 0; i < RUST_TRACK_GOT_SPILLS; i++) {
		if (!spills[i].valid) {
			spills[i] = (RustX86GotSpill){ .valid = true, .disp = disp, .got_base = got_base };
			return;
		}
	}
	memmove(spills, spills + 1, (RUST_TRACK_GOT_SPILLS - 1) * sizeof(RustX86GotSpill));
	spills[RUST_TRACK_GOT_SPILLS - 1] = (RustX86GotSpill){ .valid = true, .disp = disp, .got_base = got_base };
}

static void x86_32_got_spill_clear(RustX86GotSpill spills[RUST_TRACK_GOT_SPILLS], st64 disp) {
	for (size_t i = 0; i < RUST_TRACK_GOT_SPILLS; i++) {
		if (spills[i].valid && spills[i].disp == disp) {
			spills[i] = (RustX86GotSpill){ 0 };
			return;
		}
	}
}

static bool x86_32_got_spill_find(const RustX86GotSpill spills[RUST_TRACK_GOT_SPILLS], st64 disp, RZ_OUT ut64 *got_base_out) {
	for (size_t i = 0; i < RUST_TRACK_GOT_SPILLS; i++) {
		if (spills[i].valid && spills[i].disp == disp) {
			*got_base_out = spills[i].got_base;
			return true;
		}
	}
	return false;
}

static bool x86_32_got_seed_has_any(RZ_NONNULL const RustX86GotSeed *seed) {
	for (int i = 0; i < RUST_X86_NUM_REGS; i++) {
		if (seed->regs[i].has_got) {
			return true;
		}
	}
	for (size_t i = 0; i < RUST_TRACK_GOT_SPILLS; i++) {
		if (seed->spills[i].valid) {
			return true;
		}
	}
	return false;
}

static void x86_32_apply_got_seed(RZ_NONNULL const RustX86GotSeed *seed,
	RustX86RegVal regs[RUST_X86_NUM_REGS], RustX86GotSpill spills[RUST_TRACK_GOT_SPILLS]) {
	memset(regs, 0, sizeof(RustX86RegVal) * RUST_X86_NUM_REGS);
	memset(spills, 0, sizeof(RustX86GotSpill) * RUST_TRACK_GOT_SPILLS);
	for (int i = 0; i < RUST_X86_NUM_REGS; i++) {
		if (seed->regs[i].has_got) {
			regs[i].has_got = true;
			regs[i].got_base = seed->regs[i].got_base;
		}
	}
	for (size_t i = 0; i < RUST_TRACK_GOT_SPILLS; i++) {
		if (seed->spills[i].valid) {
			spills[i] = seed->spills[i];
		}
	}
}

static void x86_32_capture_got_seed(const RustX86RegVal regs[RUST_X86_NUM_REGS],
	const RustX86GotSpill spills[RUST_TRACK_GOT_SPILLS], RustX86GotSeed *out) {
	for (int i = 0; i < RUST_X86_NUM_REGS; i++) {
		if (regs[i].has_got) {
			out->regs[i] = (RustX86RegVal){
				.has_got = true,
				.got_base = regs[i].got_base,
			};
		}
	}
	for (size_t i = 0; i < RUST_TRACK_GOT_SPILLS; i++) {
		if (spills[i].valid) {
			x86_32_got_spill_record(out->spills, spills[i].disp, spills[i].got_base);
		}
	}
}

static void scan_x86_32_block(RustRecoverCtx *ctx, RZ_NULLABLE HtUP /*<ut64>*/ *thunk_cache, ut64 base_va,
	const ut8 *buf, size_t len, RZ_NULLABLE const RustX86GotSeed *init_seed,
	RZ_NULLABLE RustX86GotSeed *out_got_seed, bool linear_scan) {
	RustX86RegVal regs[RUST_X86_NUM_REGS] = { 0 };
	RustX86GotSpill got_spills[RUST_TRACK_GOT_SPILLS] = { 0 };
	RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };
	RustX86GotSeed linear_seed = { 0 };
	if (init_seed) {
		x86_32_apply_got_seed(init_seed, regs, got_spills);
	}
	bool prev_push_is_imm = false;
	ut64 prev_push_imm = 0;
	bool prev_push_is_ptr = false;
	ut64 prev_push_ptr = 0;
	ut64 prev_push_pc = 0;

	for (size_t off = 0; off < len;) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		const ut8 *b = buf + off;
		size_t rem = len - off;
		ut64 pc = base_va + off;

		// New function prologue (push ebp; mov ebp, esp) or int3 padding resets linear GOT seed
		if (linear_scan && ((b[0] == RUST_X86_OP_INT3) || (rem >= 3 && b[0] == RUST_X86_OP_PUSH_EBP && b[1] == RUST_X64_OP_MOV_RM_R && b[2] == RUST_X86_MODRM_MOV_EBP_ESP))) {
			ZERO_FILL(linear_seed);
			ZERO_FILL(regs);
			ZERO_FILL(got_spills);
			ZERO_FILL(slots);
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			off += (b[0] == RUST_X86_OP_INT3) ? 1 : 3;
			continue;
		}

		// Basic block split right after `call $+5` (aac splits function at `pop r32` target)
		if (off == 0 && b[0] >= RUST_X64_OP_POP_MIN && b[0] <= RUST_X64_OP_POP_MAX &&
			base_va >= RUST_X86_CALL_NEXT_LEN) {
			ut8 prev_call[RUST_X86_CALL_NEXT_LEN];
			if (rz_io_nread_at(ctx->core->io, base_va - RUST_X86_CALL_NEXT_LEN, prev_call,
				    sizeof(prev_call)) == (int)sizeof(prev_call) &&
				prev_call[0] == RUST_X64_OP_CALL_REL32 && rz_read_le32(prev_call + 1) == 0) {
				int reg = b[0] - RUST_X64_OP_POP_MIN;
				regs[reg] = (RustX86RegVal){ .has_got = true, .got_base = (ut32)base_va };
				if (linear_scan) {
					ZERO_FILL(linear_seed);
					linear_seed.regs[reg] = regs[reg];
				}
				off += 1;
				continue;
			}
		}

		// PIC thunk: call $+5 (e8 00 00 00 00); pop r32 (58..5f)
		if (rem >= RUST_X86_CALL_NEXT_LEN + 1 && b[0] == RUST_X64_OP_CALL_REL32 &&
			rz_read_le32(b + 1) == 0 &&
			b[RUST_X86_CALL_NEXT_LEN] >= RUST_X64_OP_POP_MIN &&
			b[RUST_X86_CALL_NEXT_LEN] <= RUST_X64_OP_POP_MAX) {
			int reg = b[RUST_X86_CALL_NEXT_LEN] - RUST_X64_OP_POP_MIN;
			regs[reg] = (RustX86RegVal){ .has_got = true, .got_base = (ut32)(pc + RUST_X86_CALL_NEXT_LEN) };
			if (linear_scan) {
				ZERO_FILL(linear_seed);
				linear_seed.regs[reg] = regs[reg];
			}
			off += RUST_X86_CALL_NEXT_LEN + 1;
			continue;
		}
		// External PIC thunk: call __x86.get_pc_thunk.<reg> (mov r32, [esp]; ret)
		if (rem >= RUST_X64_CALL_REL32_LEN && b[0] == RUST_X64_OP_CALL_REL32) {
			ut64 target = (ut32)(pc + RUST_X64_CALL_REL32_LEN + rz_read_le32(b + 1));
			int treg = x86_32_resolve_get_pc_thunk(ctx, thunk_cache, target);
			if (treg >= 0) {
				regs[treg] = (RustX86RegVal){
					.has_got = true,
					.got_base = (ut32)(pc + RUST_X64_CALL_REL32_LEN),
				};
				if (linear_scan) {
					ZERO_FILL(linear_seed);
					linear_seed.regs[treg] = regs[treg];
				}
				off += RUST_X64_CALL_REL32_LEN;
				continue;
			}
		}
		// ADD r32, imm32 (81 c0..c7 imm32), SUB esp, imm32 (81 ec imm32), or ADD eax, imm32 (05 imm32)
		if (rem >= RUST_X86_ADD_IMM32_LEN && b[0] == RUST_X64_OP_ADD_SUB_IMM32 &&
			(b[1] & RUST_X64_MODRM_IMM_REG_MASK) == RUST_X64_MODRM_REG_MODE) {
			int reg = b[1] & RUST_X64_MODRM_REG_MASK;
			ut32 imm = rz_read_le32(b + 2);
			if (regs[reg].has_got) {
				regs[reg].got_base = (ut32)(regs[reg].got_base + imm);
				if (out_got_seed) {
					out_got_seed->regs[reg] = (RustX86RegVal){
						.has_got = true,
						.got_base = regs[reg].got_base,
					};
				}
				if (linear_scan) {
					linear_seed.regs[reg] = (RustX86RegVal){
						.has_got = true,
						.got_base = regs[reg].got_base,
					};
				}
			} else {
				regs[reg] = (RustX86RegVal){ 0 };
			}
			if (reg == RUST_X86_REG_ESP) {
				stack_slots_clear_sp(slots);
				prev_push_is_imm = false;
				prev_push_is_ptr = false;
			}
			off += RUST_X86_ADD_IMM32_LEN;
			continue;
		}
		if (rem >= RUST_X86_ADD_IMM32_LEN && b[0] == RUST_X64_OP_ADD_SUB_IMM32 &&
			b[1] == RUST_X64_MODRM_SUB_RSP) {
			stack_slots_clear_sp(slots);
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			off += RUST_X86_ADD_IMM32_LEN;
			continue;
		}
		if (rem >= RUST_X86_ADD_ESP_IMM8_LEN && b[0] == RUST_X64_OP_ADD_SUB_IMM8 &&
			(b[1] == RUST_X64_MODRM_ADD_RSP || b[1] == RUST_X64_MODRM_SUB_RSP)) {
			stack_slots_clear_sp(slots);
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			off += RUST_X86_ADD_ESP_IMM8_LEN;
			continue;
		}
		if (rem >= RUST_X86_ADD_EAX_IMM32_LEN && b[0] == RUST_X86_OP_ADD_EAX_IMM32) {
			ut32 imm = rz_read_le32(b + 1);
			if (regs[RUST_X86_REG_EAX].has_got) {
				regs[RUST_X86_REG_EAX].got_base = (ut32)(regs[RUST_X86_REG_EAX].got_base + imm);
				if (out_got_seed) {
					out_got_seed->regs[RUST_X86_REG_EAX] = (RustX86RegVal){
						.has_got = true,
						.got_base = regs[RUST_X86_REG_EAX].got_base,
					};
				}
				if (linear_scan) {
					linear_seed.regs[RUST_X86_REG_EAX] = (RustX86RegVal){
						.has_got = true,
						.got_base = regs[RUST_X86_REG_EAX].got_base,
					};
				}
			} else {
				regs[RUST_X86_REG_EAX] = (RustX86RegVal){ 0 };
			}
			off += RUST_X86_ADD_EAX_IMM32_LEN;
			continue;
		}
		// LEA r32, [base_reg + disp32] (8d 80..bf disp32, excluding esp SIB rm=4)
		if (rem >= RUST_X86_LEA_DISP32_LEN && b[0] == RUST_X64_OP_LEA &&
			((b[1] >> RUST_X64_MODRM_MOD_SHIFT) & RUST_X64_MODRM_MOD_MASK) == RUST_X64_MODRM_MOD_DISP32 &&
			(b[1] & RUST_X64_MODRM_REG_MASK) != RUST_X86_REG_ESP) {
			int dst = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			int base = b[1] & RUST_X64_MODRM_REG_MASK;
			st32 disp = (st32)rz_read_le32(b + 2);
			if (regs[base].has_got) {
				ut64 target = (ut32)(regs[base].got_base + (ut32)disp);
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				regs[dst] = (RustX86RegVal){ 0 };
				if (range_contains(&ctx->data_ranges, target, 1)) {
					regs[dst].has_ptr = true;
					regs[dst].ptr_val = target;
					regs[dst].ptr_pc = pc;
					try_emit_x86_32_reg_pairs(ctx, regs);
				}
			} else {
				regs[dst] = (RustX86RegVal){ 0 };
			}
			if (dst == RUST_X86_REG_ESP) {
				stack_slots_clear_sp(slots);
			}
			off += RUST_X86_LEA_DISP32_LEN;
			continue;
		}
		// MOV r32, imm32 (b8..bf imm32)
		if (rem >= RUST_X64_MOV_IMM32_LEN &&
			b[0] >= RUST_X64_OP_MOV_IMM32_MIN && b[0] <= RUST_X64_OP_MOV_IMM32_MAX) {
			int reg = b[0] - RUST_X64_OP_MOV_IMM32_MIN;
			ut32 imm = rz_read_le32(b + 1);
			regs[reg] = (RustX86RegVal){ 0 };
			RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, imm, NULL);
			if (loc) {
				annotate_panic_location_ref(ctx, pc, loc);
			}
			if (range_contains(&ctx->data_ranges, imm, 1)) {
				regs[reg].has_ptr = true;
				regs[reg].ptr_val = imm;
				regs[reg].ptr_pc = pc;
			} else if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE) {
				regs[reg].has_imm = true;
				regs[reg].imm_val = imm;
			}
			try_emit_x86_32_reg_pairs(ctx, regs);
			off += RUST_X64_MOV_IMM32_LEN;
			continue;
		}
		// PUSH imm8; POP r32 (-Os/-Oz small integer idiom)
		if (rem >= RUST_X64_PUSH_POP_MIN_LEN && b[0] == RUST_X64_OP_PUSH_IMM8 && (st8)b[1] > 0 &&
			b[2] >= RUST_X64_OP_POP_MIN &&
			b[2] <= RUST_X64_OP_POP_MAX) {
			int reg = b[2] - RUST_X64_OP_POP_MIN;
			regs[reg] = (RustX86RegVal){ .has_imm = true, .imm_val = (ut64)(st8)b[1] };
			try_emit_x86_32_reg_pairs(ctx, regs);
			off += RUST_X64_PUSH_POP_MIN_LEN;
			continue;
		}
		// PUSH imm8 (cdecl length push)
		if (rem >= 2 && b[0] == RUST_X64_OP_PUSH_IMM8) {
			stack_slots_clear_sp(slots);
			st8 simm = (st8)b[1];
			if (simm >= RUST_MIN_CODE_STR_LEN && prev_push_is_ptr) {
				register_rust_string(ctx, prev_push_ptr, (ut64)simm, prev_push_pc, true, true);
				prev_push_is_ptr = false;
				prev_push_is_imm = false;
			} else if (simm >= RUST_MIN_CODE_STR_LEN) {
				prev_push_is_imm = true;
				prev_push_imm = (ut64)simm;
				prev_push_is_ptr = false;
			} else {
				prev_push_is_imm = false;
				prev_push_is_ptr = false;
			}
			off += 2;
			continue;
		}
		// PUSH imm32 (cdecl ptr or len push)
		if (rem >= RUST_X86_PUSH_IMM32_LEN && b[0] == RUST_X86_OP_PUSH_IMM32) {
			stack_slots_clear_sp(slots);
			ut32 imm = rz_read_le32(b + 1);
			RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, imm, NULL);
			if (loc) {
				annotate_panic_location_ref(ctx, pc, loc);
			}
			if (range_contains(&ctx->data_ranges, imm, 1)) {
				if (prev_push_is_imm && prev_push_imm >= RUST_MIN_CODE_STR_LEN &&
					prev_push_imm <= RUST_MAX_STRING_SIZE) {
					register_rust_string(ctx, imm, prev_push_imm, pc, true, true);
					prev_push_is_imm = false;
					prev_push_is_ptr = false;
				} else {
					prev_push_is_ptr = true;
					prev_push_ptr = imm;
					prev_push_pc = pc;
					prev_push_is_imm = false;
				}
			} else if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE) {
				if (prev_push_is_ptr) {
					register_rust_string(ctx, prev_push_ptr, imm, prev_push_pc, true, true);
					prev_push_is_ptr = false;
					prev_push_is_imm = false;
				} else {
					prev_push_is_imm = true;
					prev_push_imm = imm;
					prev_push_is_ptr = false;
				}
			} else {
				prev_push_is_imm = false;
				prev_push_is_ptr = false;
			}
			off += RUST_X86_PUSH_IMM32_LEN;
			continue;
		}
		// PUSH r32 (50..57)
		if (b[0] >= RUST_X86_OP_PUSH_REG_MIN && b[0] <= RUST_X86_OP_PUSH_REG_MAX) {
			stack_slots_clear_sp(slots);
			int reg = b[0] - RUST_X86_OP_PUSH_REG_MIN;
			if (regs[reg].has_ptr) {
				if (prev_push_is_imm && prev_push_imm >= RUST_MIN_CODE_STR_LEN &&
					prev_push_imm <= RUST_MAX_STRING_SIZE) {
					register_rust_string(ctx, regs[reg].ptr_val, prev_push_imm, regs[reg].ptr_pc, true, true);
					prev_push_is_imm = false;
					prev_push_is_ptr = false;
				} else {
					prev_push_is_ptr = true;
					prev_push_ptr = regs[reg].ptr_val;
					prev_push_pc = regs[reg].ptr_pc;
					prev_push_is_imm = false;
				}
			} else if (regs[reg].has_imm) {
				if (prev_push_is_ptr && regs[reg].imm_val >= RUST_MIN_CODE_STR_LEN &&
					regs[reg].imm_val <= RUST_MAX_STRING_SIZE) {
					register_rust_string(ctx, prev_push_ptr, regs[reg].imm_val, prev_push_pc, true, true);
					prev_push_is_ptr = false;
					prev_push_is_imm = false;
				} else {
					prev_push_is_imm = true;
					prev_push_imm = regs[reg].imm_val;
					prev_push_is_ptr = false;
				}
			} else {
				prev_push_is_imm = false;
				prev_push_is_ptr = false;
			}
			off += 1;
			continue;
		}
		// MOV [esp/ebp + disp], r32 (89 modrm ...)
		if (rem >= RUST_X86_MODRM_MIN_LEN && b[0] == RUST_X64_OP_MOV_RM_R) {
			int src = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			if ((b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
				int dst = b[1] & RUST_X64_MODRM_REG_MASK;
				regs[dst] = regs[src];
				try_emit_x86_32_reg_pairs(ctx, regs);
				if (dst == RUST_X86_REG_ESP) {
					stack_slots_clear_sp(slots);
				}
				off += 2;
				continue;
			}
			bool is_ebp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, rem, 1, &is_ebp, &disp, &after)) {
				if (regs[src].has_got) {
					if (is_ebp) {
						x86_32_got_spill_record(got_spills, disp, regs[src].got_base);
						if (out_got_seed) {
							x86_32_got_spill_record(out_got_seed->spills, disp, regs[src].got_base);
						}
						if (linear_scan) {
							x86_32_got_spill_record(linear_seed.spills, disp, regs[src].got_base);
						}
					} else {
						stack_slot_record_got(slots, false, disp, regs[src].got_base);
					}
				} else {
					if (is_ebp) {
						x86_32_got_spill_clear(got_spills, disp);
					}
					if (regs[src].has_ptr) {
						stack_slot_record_ptr(slots, is_ebp, disp, regs[src].ptr_val, regs[src].ptr_pc);
						flush_stack_str_pairs(ctx, slots);
					} else if (regs[src].has_imm) {
						stack_slot_record_imm(slots, is_ebp, disp, regs[src].imm_val);
						flush_stack_str_pairs(ctx, slots);
					} else {
						stack_slot_clear(slots, is_ebp, disp);
					}
				}
				off += after;
				continue;
			}
		}
		// MOV dword [esp/ebp + disp], imm32 (c7 modrm ... imm32)
		if (rem >= RUST_X86_MOV_STACK_IMM32_LEN && b[0] == RUST_X64_OP_MOV_RM_IMM32 &&
			((b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK) == 0) {
			bool is_ebp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, rem, 1, &is_ebp, &disp, &after) &&
				after + sizeof(ut32) <= rem) {
				ut32 imm = rz_read_le32(b + after);
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, imm, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, imm, 1)) {
					stack_slot_record_ptr(slots, is_ebp, disp, imm, pc);
					flush_stack_str_pairs(ctx, slots);
				} else if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE) {
					stack_slot_record_imm(slots, is_ebp, disp, imm);
					flush_stack_str_pairs(ctx, slots);
				} else {
					stack_slot_clear(slots, is_ebp, disp);
				}
				off += after + sizeof(ut32);
				continue;
			}
		}

		// POP r32 (58..5f)
		if (b[0] >= RUST_X64_OP_POP_MIN && b[0] <= RUST_X64_OP_POP_MAX) {
			int reg = b[0] - RUST_X64_OP_POP_MIN;
			regs[reg] = (RustX86RegVal){ 0 };
			stack_slots_clear_sp(slots);
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			off += 1;
			continue;
		}
		// XOR r32, r32 (31/33 reg-mode)
		if (rem >= RUST_X64_XOR_MIN_LEN &&
			(b[0] == RUST_X64_OP_XOR_RM_R || b[0] == RUST_X64_OP_XOR_R_RM) &&
			(b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int reg = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			int rm = b[1] & RUST_X64_MODRM_REG_MASK;
			int dst = b[0] == RUST_X64_OP_XOR_RM_R ? rm : reg;
			regs[dst] = (RustX86RegVal){ 0 };
			if (dst == RUST_X86_REG_ESP) {
				stack_slots_clear_sp(slots);
			}
			off += RUST_X64_XOR_MIN_LEN;
			continue;
		}
		// MOV r32, r/m32 (8b modrm)
		if (rem >= 2 && b[0] == RUST_X64_OP_MOV_R_RM) {
			int dst = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			if ((b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
				int src = b[1] & RUST_X64_MODRM_REG_MASK;
				regs[dst] = regs[src];
				try_emit_x86_32_reg_pairs(ctx, regs);
				if (dst == RUST_X86_REG_ESP) {
					stack_slots_clear_sp(slots);
				}
				off += 2;
				continue;
			}
			bool is_ebp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, rem, 1, &is_ebp, &disp, &after)) {
				ut64 spilled_got = 0;
				bool found_got = is_ebp
					? x86_32_got_spill_find(got_spills, disp, &spilled_got)
					: stack_slot_find_got(slots, false, disp, &spilled_got);
				if (found_got) {
					regs[dst] = (RustX86RegVal){ .has_got = true, .got_base = spilled_got };
				} else {
					regs[dst] = (RustX86RegVal){ 0 };
				}
				if (dst == RUST_X86_REG_ESP) {
					stack_slots_clear_sp(slots);
				}
				off += after;
				continue;
			}
			regs[dst] = (RustX86RegVal){ 0 };
			if (dst == RUST_X86_REG_ESP) {
				stack_slots_clear_sp(slots);
			}
		}

		// Control flow / generic instruction fallback
		if (b[0] == RUST_X64_OP_RET || b[0] == RUST_X64_OP_RET_IMM16) {
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			if (out_got_seed) {
				x86_32_capture_got_seed(regs, got_spills, out_got_seed);
			}
			ZERO_FILL(slots);
			if (linear_scan) {
				// Cold panic blocks often follow hot-path epilogue/ret inside the same function
				x86_32_apply_got_seed(&linear_seed, regs, got_spills);
			} else {
				ZERO_FILL(regs);
				ZERO_FILL(got_spills);
			}
			off += (b[0] == RUST_X64_OP_RET_IMM16 && rem >= 3) ? 3 : 1;
			continue;
		}
		if (b[0] == RUST_X64_OP_CALL_REL32 || b[0] == RUST_X64_OP_JMP_REL32 ||
			b[0] == RUST_X64_OP_JMP_REL8) {
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			if (b[0] == RUST_X64_OP_JMP_REL32 || b[0] == RUST_X64_OP_JMP_REL8) {
				if (out_got_seed) {
					x86_32_capture_got_seed(regs, got_spills, out_got_seed);
				}
				// Preserve callee-saved GOT base and ebp-spilled GOT slots across intra-function jumps
				for (int i = 0; i < RUST_X86_NUM_REGS; i++) {
					if (x86_32_is_callee_saved_reg(i) && regs[i].has_got) {
						regs[i] = (RustX86RegVal){
							.has_got = true,
							.got_base = regs[i].got_base,
						};
					} else {
						regs[i] = (RustX86RegVal){ 0 };
					}
				}
				ZERO_FILL(slots);
			} else {
				// Preserve callee-saved GOT base across calls (ebx/esi/edi)
				regs[RUST_X86_REG_EAX] = (RustX86RegVal){ 0 };
				regs[RUST_X86_REG_ECX] = (RustX86RegVal){ 0 };
				regs[RUST_X86_REG_EDX] = (RustX86RegVal){ 0 };
			}
		}

		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(ctx->core->analysis, &aop, pc, b,
			(int)RZ_MIN(rem, (size_t)RUST_X64_MAX_INSN), RZ_ANALYSIS_OP_MASK_BASIC);
		ut32 base_type = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (base_type == RZ_ANALYSIS_OP_TYPE_UJMP || base_type == RZ_ANALYSIS_OP_TYPE_TRAP ||
			rust_op_is_ret(base_type)) {
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			if (out_got_seed) {
				x86_32_capture_got_seed(regs, got_spills, out_got_seed);
			}
			ZERO_FILL(slots);
			if (linear_scan && (base_type == RZ_ANALYSIS_OP_TYPE_TRAP || rust_op_is_ret(base_type)) &&
				b[0] != RUST_X86_OP_INT3) {
				// Cold panic blocks often follow ud2/ret within the same function
				x86_32_apply_got_seed(&linear_seed, regs, got_spills);
			} else {
				ZERO_FILL(regs);
				ZERO_FILL(got_spills);
			}
		} else if (base_type == RZ_ANALYSIS_OP_TYPE_UCALL) {
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
			regs[RUST_X86_REG_EAX] = (RustX86RegVal){ 0 };
			regs[RUST_X86_REG_ECX] = (RustX86RegVal){ 0 };
			regs[RUST_X86_REG_EDX] = (RustX86RegVal){ 0 };
		} else if (base_type == RZ_ANALYSIS_OP_TYPE_CJMP || base_type == RZ_ANALYSIS_OP_TYPE_UCJMP) {
			prev_push_is_imm = false;
			prev_push_is_ptr = false;
		}
		rz_analysis_op_fini(&aop);
		off += sz > 0 ? (size_t)sz : 1;
	}
	if (out_got_seed) {
		x86_32_capture_got_seed(regs, got_spills, out_got_seed);
	}
	try_emit_x86_32_reg_pairs(ctx, regs);
	flush_stack_str_pairs(ctx, slots);
}

static bool x86_32_scan_bb_checked(RustRecoverCtx *ctx, HtUP /*<ut64>*/ *thunk_cache, RzAnalysisBlock *bb,
	ut8 **bb_buf, ut32 *bb_cap, RZ_NULLABLE const RustX86GotSeed *init_seed,
	RZ_NULLABLE RustX86GotSeed *out_got_seed, RZ_OUT int *nr_out) {
	if (!bb || bb->size < RUST_X64_MOV_IMM32_LEN || bb->size > RUST_MAX_BB_SIZE) {
		return false;
	}
	if (bb->size > *bb_cap) {
		ut8 *nb = realloc(*bb_buf, bb->size);
		if (!nb) {
			return false;
		}
		*bb_buf = nb;
		*bb_cap = bb->size;
	}
	int nr = rz_io_nread_at(ctx->core->io, bb->addr, *bb_buf, (int)bb->size);
	if (nr < RUST_X64_MOV_IMM32_LEN || (!ctx->core->io->ff && (ut64)nr != bb->size)) {
		return false;
	}
	scan_x86_32_block(ctx, thunk_cache, bb->addr, *bb_buf, (size_t)nr, init_seed, out_got_seed, false);
	if (nr_out) {
		*nr_out = nr;
	}
	return true;
}

static void scan_x86_32_code(RustRecoverCtx *ctx) {
	RzVector /*<RustMemRange>*/ covered;
	rz_vector_init(&covered, sizeof(RustMemRange), NULL, NULL);
	HtUP /*<ut64>*/ *thunk_cache = ht_up_new(NULL, NULL);
	RzSetU *visited_bbs = rz_set_u_new();
	ut8 *bb_buf = NULL;
	ut32 bb_cap = 0;

	// Pass 1: per-function scan seeding prologue PIC GOT base and spill slots across all basic blocks
	RzList /*<RzAnalysisFunction *>*/ *fcns = rz_analysis_function_list(ctx->core->analysis);
	RzListIter *fit;
	RzAnalysisFunction *fcn;
	rz_list_foreach (fcns, fit, fcn) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		if (!fcn || !fcn->bbs || rz_pvector_empty(fcn->bbs)) {
			continue;
		}
		RzAnalysisBlock *entry_bb = NULL;
		void **bit;
		rz_pvector_foreach (fcn->bbs, bit) {
			RzAnalysisBlock *bb = *bit;
			if (bb && bb->addr == fcn->addr) {
				entry_bb = bb;
				break;
			}
		}
		RustX86GotSeed fcn_got = { 0 };
		if (entry_bb) {
			int nr = 0;
			if (x86_32_scan_bb_checked(ctx, thunk_cache, entry_bb, &bb_buf, &bb_cap,
				    NULL, &fcn_got, &nr) &&
				visited_bbs && (ut64)nr == entry_bb->size) {
				rz_set_u_add(visited_bbs, entry_bb->addr);
			}
		}
		bool has_fcn_got = x86_32_got_seed_has_any(&fcn_got);
		rz_pvector_foreach (fcn->bbs, bit) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			RzAnalysisBlock *bb = *bit;
			if (!bb || bb == entry_bb) {
				continue;
			}
			if (!has_fcn_got && visited_bbs && rz_set_u_contains(visited_bbs, bb->addr)) {
				continue;
			}
			int nr = 0;
			if (x86_32_scan_bb_checked(ctx, thunk_cache, bb, &bb_buf, &bb_cap,
				    has_fcn_got ? &fcn_got : NULL, &fcn_got, &nr) &&
				visited_bbs && (ut64)nr == bb->size) {
				rz_set_u_add(visited_bbs, bb->addr);
			}
			if (!has_fcn_got && x86_32_got_seed_has_any(&fcn_got)) {
				has_fcn_got = true;
			}
		}
	}

	// Pass 2: orphan BBs not owned by any function, preserving sorted covered order
	RBTree *bb_tree = rz_analysis_get_bb_tree(ctx->core->analysis);
	if (bb_tree && *bb_tree) {
		RBIter iter;
		RzAnalysisBlock *bb;
		rz_rbtree_foreach ((*bb_tree), iter, bb, RzAnalysisBlock, _rb) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			if (visited_bbs && rz_set_u_contains(visited_bbs, bb->addr)) {
				append_covered_range(&covered, bb->addr, bb->size);
				continue;
			}
			int nr = 0;
			if (x86_32_scan_bb_checked(ctx, thunk_cache, bb, &bb_buf, &bb_cap,
				    NULL, NULL, &nr)) {
				append_covered_range(&covered, bb->addr, (ut64)nr);
			}
		}
	}
	free(bb_buf);
	rz_set_u_free(visited_bbs);

	RzVector /*<RustMemRange>*/ uncovered;
	rz_vector_init(&uncovered, sizeof(RustMemRange), NULL, NULL);
	build_uncovered_exec_ranges(&ctx->exec_ranges, &covered, &uncovered);
	rz_vector_fini(&covered);

	if (!rz_vector_empty(&uncovered)) {
		ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
		if (buf) {
			RustMemRange *r;
			rz_vector_foreach (&uncovered, r) {
				if (rz_interrupt_is_breaked(ctx->core->intr)) {
					break;
				}
				ut64 cur = r->start;
				while (cur < r->end) {
					if (rz_interrupt_is_breaked(ctx->core->intr)) {
						break;
					}
					size_t want = (size_t)RZ_MIN(r->end - cur, (ut64)RUST_SCAN_CHUNK_SZ);
					int nr = rz_io_nread_at(ctx->core->io, cur, buf, (int)want);
					if (nr < RUST_X64_MOV_IMM32_LEN) {
						break;
					}
					scan_x86_32_block(ctx, thunk_cache, cur, buf, (size_t)nr, NULL, NULL, true);
					if ((ut64)nr >= r->end - cur) {
						break;
					}
					ut64 step = (ut64)nr > RUST_X86_SCAN_OVERLAP ? (ut64)nr - RUST_X86_SCAN_OVERLAP : (ut64)nr;
					cur += step;
				}
			}
			free(buf);
		}
	}
	rz_vector_fini(&uncovered);
	ht_up_free(thunk_cache);
}

typedef struct {
	bool has_lit;
	ut32 lit_val;
	bool has_movw;
	ut32 movw_val;
	bool has_ptr;
	ut64 ptr_val;
	ut64 ptr_pc;
	bool has_imm;
	ut64 imm_val;
} RustArm32RegVal;

static void try_emit_arm32_reg_pairs(RustRecoverCtx *ctx, RustArm32RegVal regs[RUST_ARM32_NUM_REGS]) {
	for (ut32 p = RUST_ARM32_REG_R0; p < RUST_ARM32_REG_R3; p++) {
		ut32 l = p + 1;
		if (regs[p].has_ptr && regs[l].has_imm &&
			regs[l].imm_val >= RUST_MIN_CODE_STR_LEN &&
			regs[l].imm_val <= RUST_MAX_STRING_SIZE &&
			register_rust_string(ctx, regs[p].ptr_val, regs[l].imm_val,
				regs[p].ptr_pc, true, true)) {
			regs[p].has_ptr = false;
			regs[l].has_imm = false;
		}
	}
}

static bool arm32_read_literal_u32(const RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len, ut64 lit_va, ut32 *out) {
	if (lit_va >= base_va && lit_va - base_va <= len && len - (lit_va - base_va) >= sizeof(ut32)) {
		*out = rz_read_ble32(buf + (lit_va - base_va), ctx->big_endian);
		return true;
	}
	ut8 lbuf[sizeof(ut32)];
	if (rz_io_nread_at(ctx->core->io, lit_va, lbuf, sizeof(lbuf)) == (int)sizeof(lbuf)) {
		*out = rz_read_ble32(lbuf, ctx->big_endian);
		return true;
	}
	return false;
}

static void scan_arm32_block(RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len) {
	RustArm32RegVal regs[RUST_ARM32_NUM_REGS] = { 0 };
	RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };

	for (size_t off = 0; off + RUST_ARM32_INSN_SIZE <= len; off += RUST_ARM32_INSN_SIZE) {
		if ((off & RUST_ARM64_INTR_CHECK_MSK) == 0 && rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 pc = base_va + off;
		ut32 insn = rz_read_ble32(buf + off, ctx->big_endian);
		if ((insn >> RUST_ARM32_COND_SHIFT) == RUST_ARM32_COND_NV) {
			continue;
		}
		ut32 rd = (insn >> RUST_ARM32_RD_SHIFT) & RUST_ARM32_REG_MASK;
		if ((insn & RUST_ARM32_LDR_PC_MASK) == RUST_ARM32_LDR_PC_OP && rd < RUST_ARM32_REG_SP) {
			ut32 imm12 = insn & RUST_ARM32_IMM12_MASK;
			ut64 lit_va = (insn & RUST_ARM32_LDR_U_BIT)
				? (ut32)(pc + RUST_ARM32_PC_BIAS + imm12)
				: (ut32)(pc + RUST_ARM32_PC_BIAS - imm12);
			ut32 val = 0;
			regs[rd] = (RustArm32RegVal){ 0 };
			if (arm32_read_literal_u32(ctx, base_va, buf, len, lit_va, &val)) {
				regs[rd].has_lit = true;
				regs[rd].lit_val = val;
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, val, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, val, 1)) {
					regs[rd].has_ptr = true;
					regs[rd].ptr_val = val;
					regs[rd].ptr_pc = pc;
					try_emit_arm32_reg_pairs(ctx, regs);
				}
			}
		} else if ((insn & RUST_ARM32_ADD_PC_RM_MASK) == RUST_ARM32_ADD_PC_RM_OP && rd < RUST_ARM32_REG_SP) {
			ut32 rm = insn & RUST_ARM32_REG_MASK;
			if (rm < RUST_ARM32_REG_SP && regs[rm].has_lit) {
				ut64 target = (ut32)(pc + RUST_ARM32_PC_BIAS + regs[rm].lit_val);
				regs[rd] = (RustArm32RegVal){ 0 };
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, target, 1)) {
					regs[rd].has_ptr = true;
					regs[rd].ptr_val = target;
					regs[rd].ptr_pc = pc;
					try_emit_arm32_reg_pairs(ctx, regs);
				}
			} else {
				regs[rd] = (RustArm32RegVal){ 0 };
			}
		} else if ((insn & RUST_ARM32_ADD_RN_PC_MASK) == RUST_ARM32_ADD_RN_PC_OP && rd < RUST_ARM32_REG_SP) {
			ut32 rn = (insn >> RUST_ARM32_RN_SHIFT) & RUST_ARM32_REG_MASK;
			if (rn < RUST_ARM32_REG_SP && regs[rn].has_lit) {
				ut64 target = (ut32)(pc + RUST_ARM32_PC_BIAS + regs[rn].lit_val);
				regs[rd] = (RustArm32RegVal){ 0 };
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, target, 1)) {
					regs[rd].has_ptr = true;
					regs[rd].ptr_val = target;
					regs[rd].ptr_pc = pc;
					try_emit_arm32_reg_pairs(ctx, regs);
				}
			} else {
				regs[rd] = (RustArm32RegVal){ 0 };
			}
		} else if ((insn & RUST_ARM32_MOVW_MASK) == RUST_ARM32_MOVW_OP && rd < RUST_ARM32_REG_SP) {
			ut32 imm16 = arm32_decode_mov16(insn);
			regs[rd] = (RustArm32RegVal){ .has_movw = true, .movw_val = imm16 };
			bool next_is_movt = false;
			if (off + 2 * RUST_ARM32_INSN_SIZE <= len) {
				ut32 next_insn = rz_read_ble32(buf + off + RUST_ARM32_INSN_SIZE, ctx->big_endian);
				if ((next_insn >> RUST_ARM32_COND_SHIFT) != RUST_ARM32_COND_NV &&
					(next_insn & RUST_ARM32_MOVW_MASK) == RUST_ARM32_MOVT_OP &&
					((next_insn >> RUST_ARM32_RD_SHIFT) & RUST_ARM32_REG_MASK) == rd) {
					next_is_movt = true;
				}
			}
			if (!next_is_movt && imm16 >= RUST_MIN_CODE_STR_LEN && imm16 <= RUST_MAX_STRING_SIZE) {
				regs[rd].has_imm = true;
				regs[rd].imm_val = imm16;
				try_emit_arm32_reg_pairs(ctx, regs);
			}
		} else if ((insn & RUST_ARM32_MOVW_MASK) == RUST_ARM32_MOVT_OP && rd < RUST_ARM32_REG_SP) {
			if (regs[rd].has_movw) {
				ut32 hi16 = arm32_decode_mov16(insn);
				ut64 target = ((ut64)hi16 << 16) | regs[rd].movw_val;
				regs[rd] = (RustArm32RegVal){ 0 };
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, target, 1)) {
					regs[rd].has_ptr = true;
					regs[rd].ptr_val = target;
					regs[rd].ptr_pc = pc;
					try_emit_arm32_reg_pairs(ctx, regs);
				}
			} else {
				regs[rd] = (RustArm32RegVal){ 0 };
			}
		} else if ((insn & RUST_ARM32_MOV_IMM_MASK) == RUST_ARM32_MOV_IMM_OP && rd < RUST_ARM32_REG_SP) {
			ut32 imm = arm32_decode_rot_imm(insn);
			regs[rd] = (RustArm32RegVal){ 0 };
			if (imm >= RUST_MIN_CODE_STR_LEN && imm <= RUST_MAX_STRING_SIZE) {
				regs[rd].has_imm = true;
				regs[rd].imm_val = imm;
				try_emit_arm32_reg_pairs(ctx, regs);
			}
		} else if ((insn & RUST_ARM32_MOV_REG_MASK) == RUST_ARM32_MOV_REG_OP && rd < RUST_ARM32_REG_SP) {
			ut32 rm = insn & RUST_ARM32_REG_MASK;
			if (rm < RUST_ARM32_REG_SP) {
				regs[rd] = regs[rm];
				try_emit_arm32_reg_pairs(ctx, regs);
			} else {
				regs[rd] = (RustArm32RegVal){ 0 };
			}
		} else if ((insn & RUST_ARM32_STR_SP_MASK) == RUST_ARM32_STR_SP_OP && rd < RUST_ARM32_REG_SP) {
			st64 disp = (st64)(insn & RUST_ARM32_IMM12_MASK);
			if (regs[rd].has_ptr) {
				stack_slot_record_ptr(slots, false, disp, regs[rd].ptr_val, regs[rd].ptr_pc);
				flush_stack_str_pairs(ctx, slots);
			} else if (regs[rd].has_imm) {
				stack_slot_record_imm(slots, false, disp, regs[rd].imm_val);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, false, disp);
			}
		} else if ((insn & RUST_ARM32_BRANCH_MASK) == RUST_ARM32_BRANCH_OP ||
			(insn & RUST_ARM32_BX_LR_MASK) == RUST_ARM32_BX_LR_OP ||
			(insn & RUST_ARM32_POP_PC_MASK) == RUST_ARM32_POP_PC_OP) {
			try_emit_arm32_reg_pairs(ctx, regs);
			flush_stack_str_pairs(ctx, slots);
			ZERO_FILL(regs);
			ZERO_FILL(slots);
		}
	}
	try_emit_arm32_reg_pairs(ctx, regs);
	flush_stack_str_pairs(ctx, slots);
}

static bool inspect_x86_32_lang_start_wrapper(RustRecoverCtx *ctx, ut64 wrapper_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, wrapper_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 code[RUST_WRAPPER_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, wrapper_va, code, sizeof(code));
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		return false;
	}

	ut64 reg_got[RUST_X86_NUM_REGS];
	bool reg_has_got[RUST_X86_NUM_REGS] = { 0 };
	ut64 reg_text[RUST_X86_NUM_REGS];
	bool reg_data[RUST_X86_NUM_REGS] = { 0 };
	bool reg_is_slot[RUST_X86_NUM_REGS] = { 0 };
	bool reg_slot_is_ebp[RUST_X86_NUM_REGS] = { 0 };
	st64 reg_slot_disp[RUST_X86_NUM_REGS] = { 0 };
	for (size_t i = 0; i < RUST_X86_NUM_REGS; i++) {
		reg_got[i] = 0;
		reg_text[i] = UT64_MAX;
	}
	ut64 stack_fn_va = UT64_MAX;
	bool stack_fn_is_ebp = false;
	st64 stack_fn_disp = 0;

	// Track last two pushed arguments (push_arg0 = last push = 1st cdecl arg, push_arg1 = 2nd cdecl arg)
	ut64 push_arg0_text = UT64_MAX;
	bool push_arg0_is_slot = false;
	bool push_arg0_slot_is_ebp = false;
	st64 push_arg0_slot_disp = 0;
	bool push_arg0_is_data = false;
	bool push_arg1_is_data = false;

	ut64 user_main = UT64_MAX;
	ut64 call_target = UT64_MAX;
	ut32 calls = 0;
	ut32 calls_after_arg = 0;

	for (size_t off = 0; off < (size_t)nr;) {
		ut64 pc = wrapper_va + off;
		const ut8 *b = code + off;
		size_t rem = (size_t)nr - off;

		// PIC thunk: call $+5; pop r32
		if (rem >= RUST_X86_CALL_NEXT_LEN + 1 && b[0] == RUST_X64_OP_CALL_REL32 &&
			rz_read_le32(b + 1) == 0 &&
			b[RUST_X86_CALL_NEXT_LEN] >= RUST_X64_OP_POP_MIN &&
			b[RUST_X86_CALL_NEXT_LEN] <= RUST_X64_OP_POP_MAX) {
			int reg = b[RUST_X86_CALL_NEXT_LEN] - RUST_X64_OP_POP_MIN;
			reg_has_got[reg] = true;
			reg_got[reg] = (ut32)(pc + RUST_X86_CALL_NEXT_LEN);
			reg_text[reg] = UT64_MAX;
			reg_data[reg] = false;
			reg_is_slot[reg] = false;
			off += RUST_X86_CALL_NEXT_LEN + 1;
			continue;
		}
		// External PIC thunk: call __x86.get_pc_thunk.<reg> (mov r32, [esp]; ret)
		if (rem >= RUST_X64_CALL_REL32_LEN && b[0] == RUST_X64_OP_CALL_REL32) {
			ut64 target = (ut32)(pc + RUST_X64_CALL_REL32_LEN + rz_read_le32(b + 1));
			int treg = x86_32_resolve_get_pc_thunk(ctx, NULL, target);
			if (treg >= 0) {
				reg_has_got[treg] = true;
				reg_got[treg] = (ut32)(pc + RUST_X64_CALL_REL32_LEN);
				reg_text[treg] = UT64_MAX;
				reg_data[treg] = false;
				reg_is_slot[treg] = false;
				off += RUST_X64_CALL_REL32_LEN;
				continue;
			}
		}
		// ADD r32, imm32 (81 c0..c7 imm32) or ADD eax, imm32 (05 imm32)
		if (rem >= RUST_X86_ADD_IMM32_LEN && b[0] == RUST_X64_OP_ADD_SUB_IMM32 &&
			(b[1] & RUST_X64_MODRM_IMM_REG_MASK) == RUST_X64_MODRM_REG_MODE) {
			int reg = b[1] & RUST_X64_MODRM_REG_MASK;
			if (reg_has_got[reg]) {
				reg_got[reg] = (ut32)(reg_got[reg] + rz_read_le32(b + 2));
			}
			off += RUST_X86_ADD_IMM32_LEN;
			continue;
		}
		if (rem >= RUST_X86_ADD_EAX_IMM32_LEN && b[0] == RUST_X86_OP_ADD_EAX_IMM32) {
			if (reg_has_got[RUST_X86_REG_EAX]) {
				reg_got[RUST_X86_REG_EAX] = (ut32)(reg_got[RUST_X86_REG_EAX] + rz_read_le32(b + 1));
			}
			off += RUST_X86_ADD_EAX_IMM32_LEN;
			continue;
		}
		// LEA r32, [base + disp32] or LEA r32, [ebp/esp + disp]
		if (rem >= RUST_X86_MODRM_MIN_LEN && b[0] == RUST_X64_OP_LEA) {
			int dst = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			int base = b[1] & RUST_X64_MODRM_REG_MASK;
			ut8 mod = (b[1] >> RUST_X64_MODRM_MOD_SHIFT) & RUST_X64_MODRM_MOD_MASK;
			bool is_ebp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, rem, 1, &is_ebp, &disp, &after)) {
				reg_has_got[dst] = false;
				reg_text[dst] = UT64_MAX;
				reg_data[dst] = false;
				reg_is_slot[dst] = true;
				reg_slot_is_ebp[dst] = is_ebp;
				reg_slot_disp[dst] = disp;
				off += after;
				continue;
			}
			if (rem >= RUST_X86_LEA_DISP32_LEN && mod == RUST_X64_MODRM_MOD_DISP32 &&
				base != RUST_X86_REG_ESP && reg_has_got[base]) {
				ut64 t = (ut32)(reg_got[base] + rz_read_le32(b + 2));
				reg_has_got[dst] = false;
				reg_text[dst] = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
				reg_data[dst] = range_contains(&ctx->data_ranges, t, 1);
				reg_is_slot[dst] = false;
				off += RUST_X86_LEA_DISP32_LEN;
				continue;
			}
		}
		// MOV r32, imm32
		if (rem >= RUST_X64_MOV_IMM32_LEN &&
			b[0] >= RUST_X64_OP_MOV_IMM32_MIN && b[0] <= RUST_X64_OP_MOV_IMM32_MAX) {
			int dst = b[0] - RUST_X64_OP_MOV_IMM32_MIN;
			ut32 imm = rz_read_le32(b + 1);
			reg_has_got[dst] = false;
			reg_text[dst] = range_contains(&ctx->exec_ranges, imm, 1) ? imm : UT64_MAX;
			reg_data[dst] = range_contains(&ctx->data_ranges, imm, 1);
			reg_is_slot[dst] = false;
			off += RUST_X64_MOV_IMM32_LEN;
			continue;
		}
		// MOV [ebp/esp + disp], r32
		if (rem >= RUST_X86_MODRM_MIN_LEN && b[0] == RUST_X64_OP_MOV_RM_R) {
			int src = (b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK;
			if ((b[1] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
				int dst = b[1] & RUST_X64_MODRM_REG_MASK;
				reg_has_got[dst] = reg_has_got[src];
				reg_got[dst] = reg_got[src];
				reg_text[dst] = reg_text[src];
				reg_data[dst] = reg_data[src];
				reg_is_slot[dst] = reg_is_slot[src];
				reg_slot_is_ebp[dst] = reg_slot_is_ebp[src];
				reg_slot_disp[dst] = reg_slot_disp[src];
				off += 2;
				continue;
			}
			bool is_ebp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, rem, 1, &is_ebp, &disp, &after)) {
				if (reg_text[src] != UT64_MAX) {
					stack_fn_va = reg_text[src];
					stack_fn_is_ebp = is_ebp;
					stack_fn_disp = disp;
				} else if (stack_fn_va != UT64_MAX && is_ebp == stack_fn_is_ebp && disp == stack_fn_disp) {
					stack_fn_va = UT64_MAX;
				}
				off += after;
				continue;
			}
		}
		// MOV dword [ebp/esp + disp], imm32
		if (rem >= RUST_X86_MOV_STACK_IMM32_LEN && b[0] == RUST_X64_OP_MOV_RM_IMM32 &&
			((b[1] >> RUST_X64_MODRM_REG_SHIFT) & RUST_X64_MODRM_REG_MASK) == 0) {
			bool is_ebp = false;
			st64 disp = 0;
			size_t after = 0;
			if (decode_x64_stack_modrm(b, rem, 1, &is_ebp, &disp, &after) &&
				after + sizeof(ut32) <= rem) {
				ut32 imm = rz_read_le32(b + after);
				if (range_contains(&ctx->exec_ranges, imm, 1)) {
					stack_fn_va = imm;
					stack_fn_is_ebp = is_ebp;
					stack_fn_disp = disp;
				} else if (stack_fn_va != UT64_MAX && is_ebp == stack_fn_is_ebp && disp == stack_fn_disp) {
					stack_fn_va = UT64_MAX;
				}
				off += after + sizeof(ut32);
				continue;
			}
		}
		// PUSH r32 (50..57)
		if (b[0] >= RUST_X86_OP_PUSH_REG_MIN && b[0] <= RUST_X86_OP_PUSH_REG_MAX) {
			int reg = b[0] - RUST_X86_OP_PUSH_REG_MIN;
			push_arg1_is_data = push_arg0_is_data;
			push_arg0_text = reg_text[reg];
			push_arg0_is_slot = reg_is_slot[reg];
			push_arg0_slot_is_ebp = reg_slot_is_ebp[reg];
			push_arg0_slot_disp = reg_slot_disp[reg];
			push_arg0_is_data = reg_data[reg];
			off += 1;
			continue;
		}
		// PUSH imm32 (68 imm32)
		if (rem >= RUST_X86_PUSH_IMM32_LEN && b[0] == RUST_X86_OP_PUSH_IMM32) {
			ut32 imm = rz_read_le32(b + 1);
			push_arg1_is_data = push_arg0_is_data;
			push_arg0_text = range_contains(&ctx->exec_ranges, imm, 1) ? imm : UT64_MAX;
			push_arg0_is_slot = false;
			push_arg0_is_data = range_contains(&ctx->data_ranges, imm, 1);
			off += RUST_X86_PUSH_IMM32_LEN;
			continue;
		}
		// PUSH imm8 (6a imm8)
		if (rem >= 2 && b[0] == RUST_X64_OP_PUSH_IMM8) {
			push_arg1_is_data = push_arg0_is_data;
			push_arg0_text = UT64_MAX;
			push_arg0_is_slot = false;
			push_arg0_is_data = false;
			off += 2;
			continue;
		}
		// CALL rel32 / JMP rel32
		if (rem >= RUST_X64_CALL_REL32_LEN &&
			(b[0] == RUST_X64_OP_CALL_REL32 || b[0] == RUST_X64_OP_JMP_REL32)) {
			ut64 t = (ut32)(pc + RUST_X64_CALL_REL32_LEN + rz_read_le32(b + 1));
			bool is_tail = b[0] == RUST_X64_OP_JMP_REL32;
			calls++;
			if (range_contains(&ctx->exec_ranges, t, 1)) {
				ut64 cand_main = push_arg0_text;
				if (cand_main == UT64_MAX && push_arg0_is_slot && stack_fn_va != UT64_MAX &&
					push_arg0_slot_is_ebp == stack_fn_is_ebp && push_arg0_slot_disp == stack_fn_disp &&
					push_arg1_is_data) {
					cand_main = stack_fn_va;
				}
				if (cand_main != UT64_MAX) {
					calls_after_arg++;
					if (calls_after_arg == 1) {
						user_main = cand_main;
						call_target = t;
					}
				}
			}
			if (is_tail) {
				break;
			}
			push_arg0_text = UT64_MAX;
			push_arg0_is_slot = false;
			push_arg0_is_data = false;
			push_arg1_is_data = false;
			off += RUST_X64_CALL_REL32_LEN;
			continue;
		}
		if (b[0] == RUST_X64_OP_RET || b[0] == RUST_X64_OP_RET_IMM16) {
			break;
		}
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(ctx->core->analysis, &aop, pc, b,
			(int)RZ_MIN(rem, (size_t)RUST_X64_MAX_INSN), RZ_ANALYSIS_OP_MASK_BASIC);
		rz_analysis_op_fini(&aop);
		if (sz <= 0) {
			break;
		}
		off += (size_t)sz;
	}
	if (calls > RUST_WRAPPER_MAX_CALLS || calls_after_arg != 1 ||
		user_main == UT64_MAX || call_target == UT64_MAX ||
		user_main == wrapper_va || user_main == call_target) {
		return false;
	}
	*user_main_out = user_main;
	*lang_start_out = call_target;
	return true;
}

static bool inspect_arm32_lang_start_wrapper(RustRecoverCtx *ctx, ut64 wrapper_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, wrapper_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 code[RUST_WRAPPER_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, wrapper_va, code, sizeof(code));
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		return false;
	}

	bool reg_has_lit[RUST_ARM32_NUM_REGS] = { 0 };
	ut32 reg_lit[RUST_ARM32_NUM_REGS] = { 0 };
	bool reg_has_movw[RUST_ARM32_NUM_REGS] = { 0 };
	ut32 reg_movw[RUST_ARM32_NUM_REGS] = { 0 };
	ut64 reg_text[RUST_ARM32_NUM_REGS];
	bool reg_data[RUST_ARM32_NUM_REGS] = { 0 };
	bool arg0_is_sp = false;
	ut64 arg0_sp_disp = 0;
	ut64 stack_fn_va = UT64_MAX;
	ut64 stack_fn_disp = 0;
	for (size_t i = 0; i < RUST_ARM32_NUM_REGS; i++) {
		reg_text[i] = UT64_MAX;
	}

	ut64 user_main = UT64_MAX;
	ut64 call_target = UT64_MAX;
	ut32 calls = 0;
	ut32 calls_after_arg = 0;

	for (size_t off = 0; off + RUST_ARM32_INSN_SIZE <= (size_t)nr; off += RUST_ARM32_INSN_SIZE) {
		ut64 pc = wrapper_va + off;
		ut32 insn = rz_read_ble32(code + off, ctx->big_endian);
		if ((insn >> RUST_ARM32_COND_SHIFT) == RUST_ARM32_COND_NV) {
			continue;
		}
		ut32 rd = (insn >> RUST_ARM32_RD_SHIFT) & RUST_ARM32_REG_MASK;
		if ((insn & RUST_ARM32_LDR_PC_MASK) == RUST_ARM32_LDR_PC_OP && rd < RUST_ARM32_REG_SP) {
			ut32 imm12 = insn & RUST_ARM32_IMM12_MASK;
			ut64 lit_va = (insn & RUST_ARM32_LDR_U_BIT)
				? (ut32)(pc + RUST_ARM32_PC_BIAS + imm12)
				: (ut32)(pc + RUST_ARM32_PC_BIAS - imm12);
			ut32 val = 0;
			reg_has_lit[rd] = false;
			reg_has_movw[rd] = false;
			reg_text[rd] = UT64_MAX;
			reg_data[rd] = false;
			if (rd == RUST_ARM32_REG_R0) {
				arg0_is_sp = false;
			}
			if (arm32_read_literal_u32(ctx, wrapper_va, code, (size_t)nr, lit_va, &val)) {
				reg_has_lit[rd] = true;
				reg_lit[rd] = val;
				if (range_contains(&ctx->exec_ranges, val, 1)) {
					reg_text[rd] = val;
				} else if (range_contains(&ctx->data_ranges, val, 1)) {
					reg_data[rd] = true;
				}
			}
		} else if ((insn & RUST_ARM32_ADD_PC_RM_MASK) == RUST_ARM32_ADD_PC_RM_OP && rd < RUST_ARM32_REG_SP) {
			ut32 rm = insn & RUST_ARM32_REG_MASK;
			ut64 t = (rm < RUST_ARM32_REG_SP && reg_has_lit[rm]) ? (ut32)(pc + RUST_ARM32_PC_BIAS + reg_lit[rm]) : UT64_MAX;
			reg_has_lit[rd] = false;
			reg_has_movw[rd] = false;
			reg_text[rd] = (t != UT64_MAX && range_contains(&ctx->exec_ranges, t, 1)) ? t : UT64_MAX;
			reg_data[rd] = (t != UT64_MAX && range_contains(&ctx->data_ranges, t, 1));
			if (rd == RUST_ARM32_REG_R0) {
				arg0_is_sp = false;
			}
		} else if ((insn & RUST_ARM32_ADD_RN_PC_MASK) == RUST_ARM32_ADD_RN_PC_OP && rd < RUST_ARM32_REG_SP) {
			ut32 rn = (insn >> RUST_ARM32_RN_SHIFT) & RUST_ARM32_REG_MASK;
			ut64 t = (rn < RUST_ARM32_REG_SP && reg_has_lit[rn]) ? (ut32)(pc + RUST_ARM32_PC_BIAS + reg_lit[rn]) : UT64_MAX;
			reg_has_lit[rd] = false;
			reg_has_movw[rd] = false;
			reg_text[rd] = (t != UT64_MAX && range_contains(&ctx->exec_ranges, t, 1)) ? t : UT64_MAX;
			reg_data[rd] = (t != UT64_MAX && range_contains(&ctx->data_ranges, t, 1));
			if (rd == RUST_ARM32_REG_R0) {
				arg0_is_sp = false;
			}
		} else if ((insn & RUST_ARM32_MOVW_MASK) == RUST_ARM32_MOVW_OP && rd < RUST_ARM32_REG_SP) {
			reg_has_lit[rd] = false;
			reg_has_movw[rd] = true;
			reg_movw[rd] = arm32_decode_mov16(insn);
			reg_text[rd] = UT64_MAX;
			reg_data[rd] = false;
			if (rd == RUST_ARM32_REG_R0) {
				arg0_is_sp = false;
			}
		} else if ((insn & RUST_ARM32_MOVW_MASK) == RUST_ARM32_MOVT_OP && rd < RUST_ARM32_REG_SP) {
			if (reg_has_movw[rd]) {
				ut64 t = ((ut64)arm32_decode_mov16(insn) << 16) | reg_movw[rd];
				reg_has_movw[rd] = false;
				reg_text[rd] = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
				reg_data[rd] = range_contains(&ctx->data_ranges, t, 1);
			}
		} else if ((insn & RUST_ARM32_ADD_SP_IMM_MASK) == RUST_ARM32_ADD_SP_IMM_OP && rd == RUST_ARM32_REG_R0) {
			reg_has_lit[rd] = false;
			reg_has_movw[rd] = false;
			reg_text[rd] = UT64_MAX;
			reg_data[rd] = false;
			arg0_is_sp = true;
			arg0_sp_disp = arm32_decode_rot_imm(insn);
		} else if ((insn & RUST_ARM32_MOV_IMM_MASK) == RUST_ARM32_MOV_IMM_OP && rd < RUST_ARM32_REG_SP) {
			reg_has_lit[rd] = false;
			reg_has_movw[rd] = false;
			reg_text[rd] = UT64_MAX;
			reg_data[rd] = false;
			if (rd == RUST_ARM32_REG_R0) {
				arg0_is_sp = false;
			}
		} else if ((insn & RUST_ARM32_MOV_REG_MASK) == RUST_ARM32_MOV_REG_OP && rd < RUST_ARM32_REG_SP) {
			ut32 rm = insn & RUST_ARM32_REG_MASK;
			if (rm == RUST_ARM32_REG_SP && rd == RUST_ARM32_REG_R0) {
				reg_has_lit[rd] = false;
				reg_has_movw[rd] = false;
				reg_text[rd] = UT64_MAX;
				reg_data[rd] = false;
				arg0_is_sp = true;
				arg0_sp_disp = 0;
			} else if (rm < RUST_ARM32_REG_SP) {
				reg_has_lit[rd] = reg_has_lit[rm];
				reg_lit[rd] = reg_lit[rm];
				reg_has_movw[rd] = reg_has_movw[rm];
				reg_movw[rd] = reg_movw[rm];
				reg_text[rd] = reg_text[rm];
				reg_data[rd] = reg_data[rm];
				if (rd == RUST_ARM32_REG_R0) {
					arg0_is_sp = false;
				}
			} else {
				reg_has_lit[rd] = false;
				reg_has_movw[rd] = false;
				reg_text[rd] = UT64_MAX;
				reg_data[rd] = false;
				if (rd == RUST_ARM32_REG_R0) {
					arg0_is_sp = false;
				}
			}
		} else if ((insn & RUST_ARM32_STR_SP_MASK) == RUST_ARM32_STR_SP_OP && rd < RUST_ARM32_REG_SP) {
			ut64 disp = insn & RUST_ARM32_IMM12_MASK;
			if (reg_text[rd] != UT64_MAX) {
				stack_fn_va = reg_text[rd];
				stack_fn_disp = disp;
			} else if (stack_fn_va != UT64_MAX && disp == stack_fn_disp) {
				stack_fn_va = UT64_MAX;
			}
		} else if ((insn & RUST_ARM32_BRANCH_MASK) == RUST_ARM32_BRANCH_OP) {
			ut32 cond = insn >> RUST_ARM32_COND_SHIFT;
			bool is_bl = (insn & RUST_ARM32_BL_BIT) != 0;
			if (!is_bl && cond != RUST_ARM32_COND_AL) {
				continue;
			}
			st64 imm24 = rz_bits_sign_ext64(insn & RUST_ARM32_IMM24_MASK, RUST_ARM32_IMM24_BITS);
			ut64 t = (ut32)(pc + RUST_ARM32_PC_BIAS + ((ut64)imm24 << 2));
			calls++;
			if (range_contains(&ctx->exec_ranges, t, 1)) {
				ut64 cand_main = reg_text[RUST_ARM32_REG_R0];
				if (cand_main == UT64_MAX && arg0_is_sp && stack_fn_va != UT64_MAX &&
					arg0_sp_disp == stack_fn_disp && reg_data[RUST_ARM32_REG_R1]) {
					cand_main = stack_fn_va;
				}
				if (cand_main != UT64_MAX) {
					calls_after_arg++;
					if (calls_after_arg == 1) {
						user_main = cand_main;
						call_target = t;
					}
				}
			}
			if ((insn & RUST_ARM32_BL_BIT) == 0) {
				break;
			}
			for (size_t i = 0; i < RUST_ARM32_NUM_REGS; i++) {
				reg_has_lit[i] = false;
				reg_has_movw[i] = false;
				reg_text[i] = UT64_MAX;
				reg_data[i] = false;
			}
			arg0_is_sp = false;
		} else if ((insn & RUST_ARM32_BX_LR_MASK) == RUST_ARM32_BX_LR_OP ||
			(insn & RUST_ARM32_POP_PC_MASK) == RUST_ARM32_POP_PC_OP) {
			break;
		}
	}
	if (calls > RUST_WRAPPER_MAX_CALLS || calls_after_arg != 1 ||
		user_main == UT64_MAX || call_target == UT64_MAX ||
		user_main == wrapper_va || user_main == call_target) {
		return false;
	}
	*user_main_out = user_main;
	*lang_start_out = call_target;
	return true;
}

static const char *const rust_panic_symbol_markers[] = {
	"core::panicking::panic",
	"std::panicking::begin_panic",
	"std::panicking::rust_panic",
	"core::slice::index::slice_",
	"core::slice::slice_index_",
	"core::result::unwrap_failed",
	"core::option::expect_failed",
	"alloc::raw_vec::handle_error",
	"rust_begin_unwind",
};

static bool is_known_rust_panic_symbol(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return false;
	}
	if (strstr(name, "default_hook") || strstr(name, "update_panic_count") ||
		strstr(name, "catch_unwind") || strstr(name, "panicking::try") ||
		strstr(name, "LOCAL_STDERR") || strstr(name, "HOOK") ||
		strstr(name, "drop_in_place") || strstr(name, "Payload") ||
		strstr(name, " as ") || strstr(name, "{closure") ||
		strstr(name, "{shim") || strstr(name, "vtable")) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rust_panic_symbol_markers); i++) {
		const char *m = strstr(name, rust_panic_symbol_markers[i]);
		if (!m) {
			continue;
		}
		if (m > name && m[-1] != '.' && m[-1] != '_' &&
			!(m - name >= 2 && m[-1] == ':' && m[-2] == ':' &&
				RZ_STR_EQ(rust_panic_symbol_markers[i], "rust_begin_unwind"))) {
			continue;
		}
		const char *tail = m + strlen(rust_panic_symbol_markers[i]);
		while (IS_LOWER(*tail) || IS_DIGIT(*tail) || *tail == '_') {
			tail++;
		}
		if (tail[0] == ':' && tail[1] == ':' && IS_UPPER(tail[2])) {
			continue;
		}
		return true;
	}
	return RZ_STR_EQ(name, "rust_panic") || RZ_STR_EQ(name, "sym.rust_panic");
}

typedef enum {
	RUST_CALLEE_RETURNING = 0,
	RUST_CALLEE_MAYBE_NORETURN,
	RUST_CALLEE_NORETURN,
} RustCalleeRetState;

static RustCalleeRetState rust_callee_has_no_ret(RustRecoverCtx *ctx, ut64 target) {
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(ctx->core->analysis, target);
	if (fcn && fcn->bbs && !rz_pvector_empty(fcn->bbs)) {
		bool has_pending_tail_jmp = false;
		void **it;
		rz_pvector_foreach (fcn->bbs, it) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				return RUST_CALLEE_MAYBE_NORETURN;
			}
			RzAnalysisBlock *bb = *it;
			if (!bb || bb->size == 0) {
				continue;
			}
			if (bb->size > RUST_MAX_BB_SIZE) {
				return RUST_CALLEE_RETURNING;
			}
			ut8 *bb_buf = malloc(bb->size);
			if (!bb_buf) {
				return RUST_CALLEE_RETURNING;
			}
			int nr = rz_io_nread_at(ctx->core->io, bb->addr, bb_buf, (int)bb->size);
			if (nr <= 0 || (ut64)nr < bb->size) {
				free(bb_buf);
				return RUST_CALLEE_RETURNING;
			}
			bool rejects = false;
			for (int off = 0; off < nr;) {
				RzAnalysisOp aop = { 0 };
				rz_analysis_op_init(&aop);
				int sz = rz_analysis_op(ctx->core->analysis, &aop, bb->addr + (ut64)off,
					bb_buf + off, nr - off, RZ_ANALYSIS_OP_MASK_BASIC);
				ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
				ut64 jmp = aop.jump;
				rz_analysis_op_fini(&aop);
				if (rust_op_is_ret(bt) || bt == RZ_ANALYSIS_OP_TYPE_UJMP ||
					bt == RZ_ANALYSIS_OP_TYPE_UCJMP) {
					rejects = true;
					break;
				}
				if ((bt == RZ_ANALYSIS_OP_TYPE_JMP || bt == RZ_ANALYSIS_OP_TYPE_CJMP) &&
					(jmp == UT64_MAX || !rz_analysis_function_contains(fcn, jmp))) {
					if (jmp == UT64_MAX || !range_contains(&ctx->exec_ranges, jmp, 1)) {
						rejects = true;
						break;
					}
					if (!rz_analysis_noreturn_at_addr(ctx->core->analysis, jmp)) {
						has_pending_tail_jmp = true;
					}
				}
				off += sz > 0 ? sz : 1;
			}
			free(bb_buf);
			if (rejects) {
				return RUST_CALLEE_RETURNING;
			}
		}
		return has_pending_tail_jmp ? RUST_CALLEE_MAYBE_NORETURN : RUST_CALLEE_NORETURN;
	}

	// Unanalyzed callee: linear scan up to RUST_PANIC_CALLEE_SCAN_INSNS instructions
	ut8 buf[RUST_PANIC_CALLEE_PROBE_SZ];
	int nr = rz_io_nread_at(ctx->core->io, target, buf, sizeof(buf));
	if (nr < 2) {
		return RUST_CALLEE_RETURNING;
	}
	int off = 0;
	bool saw_pending_call = false;
	for (int step = 0; step < RUST_PANIC_CALLEE_SCAN_INSNS && off < nr; step++) {
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(ctx->core->analysis, &aop, target + (ut64)off,
			buf + off, nr - off, RZ_ANALYSIS_OP_MASK_BASIC);
		ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		ut64 jmp = aop.jump;
		rz_analysis_op_fini(&aop);
		if (sz <= 0 || rust_op_is_ret(bt) || bt == RZ_ANALYSIS_OP_TYPE_UJMP ||
			bt == RZ_ANALYSIS_OP_TYPE_CJMP || bt == RZ_ANALYSIS_OP_TYPE_UCJMP) {
			return saw_pending_call ? RUST_CALLEE_MAYBE_NORETURN : RUST_CALLEE_RETURNING;
		}
		if (bt == RZ_ANALYSIS_OP_TYPE_TRAP) {
			return RUST_CALLEE_NORETURN;
		}
		if (bt == RZ_ANALYSIS_OP_TYPE_JMP) {
			if (jmp != UT64_MAX && rz_analysis_noreturn_at_addr(ctx->core->analysis, jmp)) {
				return RUST_CALLEE_NORETURN;
			}
			return (jmp != UT64_MAX && range_contains(&ctx->exec_ranges, jmp, 1))
				? RUST_CALLEE_MAYBE_NORETURN
				: RUST_CALLEE_RETURNING;
		}
		if (bt == RZ_ANALYSIS_OP_TYPE_CALL && jmp != UT64_MAX) {
			if (rz_analysis_noreturn_at_addr(ctx->core->analysis, jmp)) {
				return RUST_CALLEE_NORETURN;
			}
			if (range_contains(&ctx->exec_ranges, jmp, 1)) {
				saw_pending_call = true;
			}
		}
		off += sz;
	}
	return saw_pending_call ? RUST_CALLEE_MAYBE_NORETURN : RUST_CALLEE_RETURNING;
}

typedef struct {
	ut32 call_count;
	bool has_trap_after;
} RustPanicCalleeStat;

static void mark_rust_noreturn_addr(RustRecoverCtx *ctx, ut64 addr, RzSetU *marked) {
	if (!addr || addr == UT64_MAX || rz_set_u_contains(marked, addr)) {
		return;
	}
	rz_set_u_add(marked, addr);
	rz_analysis_noreturn_add(ctx->core->analysis, NULL, addr);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(ctx->core->analysis, addr);
	if (fcn) {
		fcn->is_noreturn = true;
	}
	ctx->info->noreturn_panics_marked++;
}

typedef struct {
	RustRecoverCtx *ctx;
	RzSetU *marked;
	RzSetU *returning;
	bool *changed;
} RustPanicPropagateCtx;

static bool propagate_panic_callee_cb(void *user, const ut64 key, const void *val) {
	RustPanicPropagateCtx *pctx = user;
	const RustPanicCalleeStat *st = val;
	if (rz_interrupt_is_breaked(pctx->ctx->core->intr)) {
		return false;
	}
	if (!st || rz_set_u_contains(pctx->marked, key) ||
		(pctx->returning && rz_set_u_contains(pctx->returning, key))) {
		return true;
	}
	if (st->has_trap_after || st->call_count >= RUST_PANIC_MIN_CALLS) {
		RustCalleeRetState state = rust_callee_has_no_ret(pctx->ctx, key);
		if (state == RUST_CALLEE_NORETURN) {
			mark_rust_noreturn_addr(pctx->ctx, key, pctx->marked);
			*pctx->changed = true;
		} else if (state == RUST_CALLEE_RETURNING && pctx->returning) {
			rz_set_u_add(pctx->returning, key);
		}
	}
	return true;
}

static void propagate_rust_panic_noreturn(RustRecoverCtx *ctx) {
	RzSetU *marked = rz_set_u_new();
	if (!marked) {
		return;
	}

	// Tier 1: known unstripped Rust panic symbols
	RzList /*<RzAnalysisFunction *>*/ *fcns = rz_analysis_function_list(ctx->core->analysis);
	RzListIter *fit;
	RzAnalysisFunction *fcn;
	rz_list_foreach (fcns, fit, fcn) {
		if (fcn && fcn->name && is_known_rust_panic_symbol(fcn->name)) {
			mark_rust_noreturn_addr(ctx, fcn->addr, marked);
		}
	}
	if (ctx->obj && ctx->obj->symbols) {
		void **sit;
		rz_pvector_foreach (ctx->obj->symbols, sit) {
			const RzBinSymbol *sym = *sit;
			if (!sym || sym->vaddr == UT64_MAX) {
				continue;
			}
			const char *sname = sym->dname ? sym->dname : sym->name;
			if (is_known_rust_panic_symbol(sname)) {
				ut64 va = rz_bin_object_addr_with_base(ctx->obj, sym->vaddr);
				if (range_contains(&ctx->exec_ranges, va, 1)) {
					mark_rust_noreturn_addr(ctx, va, marked);
				}
			}
		}
	}

	// Tier 2: stripped panic-location call-site propagation with callee no-RET verification
	if (!rz_vector_empty(&ctx->loc_xref_pcs)) {
		HtUP /*<RustPanicCalleeStat *>*/ *stats = ht_up_new(NULL, free);
		if (stats) {
			ut64 *pc_ptr;
			rz_vector_foreach (&ctx->loc_xref_pcs, pc_ptr) {
				if (rz_interrupt_is_breaked(ctx->core->intr)) {
					break;
				}
				ut64 pc = *pc_ptr;
				ut8 win[RUST_PANIC_CALL_WINDOW_BYTES];
				int nr = rz_io_nread_at(ctx->core->io, pc, win, sizeof(win));
				if (nr < 2) {
					continue;
				}
				int off = 0;
				for (int step = 0; step < RUST_PANIC_CALL_WINDOW && off < nr; step++) {
					RzAnalysisOp aop = { 0 };
					rz_analysis_op_init(&aop);
					int sz = rz_analysis_op(ctx->core->analysis, &aop, pc + (ut64)off,
						win + off, nr - off, RZ_ANALYSIS_OP_MASK_BASIC);
					ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
					ut64 jmp = aop.jump;
					rz_analysis_op_fini(&aop);
					if (sz <= 0) {
						break;
					}
					off += sz;
					if (rust_op_is_ret(bt) || bt == RZ_ANALYSIS_OP_TYPE_CJMP ||
						bt == RZ_ANALYSIS_OP_TYPE_TRAP) {
						break;
					}
					if ((bt == RZ_ANALYSIS_OP_TYPE_CALL || bt == RZ_ANALYSIS_OP_TYPE_JMP) &&
						jmp != UT64_MAX && range_contains(&ctx->exec_ranges, jmp, 1)) {
						bool trap_after = false;
						if (bt == RZ_ANALYSIS_OP_TYPE_CALL && off < nr) {
							RzAnalysisOp next_op = { 0 };
							rz_analysis_op_init(&next_op);
							int nsz = rz_analysis_op(ctx->core->analysis, &next_op, pc + (ut64)off,
								win + off, nr - off, RZ_ANALYSIS_OP_MASK_BASIC);
							if (nsz > 0 && (next_op.type & RZ_ANALYSIS_OP_TYPE_MASK) == RZ_ANALYSIS_OP_TYPE_TRAP) {
								trap_after = true;
							}
							rz_analysis_op_fini(&next_op);
						}
						RustPanicCalleeStat *st = ht_up_find(stats, jmp, NULL);
						if (!st) {
							st = RZ_NEW0(RustPanicCalleeStat);
							if (st && !ht_up_insert(stats, jmp, st)) {
								free(st);
								st = NULL;
							}
						}
						if (st) {
							st->call_count++;
							if (trap_after) {
								st->has_trap_after = true;
							}
						}
						break;
					}
				}
			}
			RzSetU *returning = rz_set_u_new();
			bool changed = true;
			RustPanicPropagateCtx pctx = {
				.ctx = ctx,
				.marked = marked,
				.returning = returning,
				.changed = &changed,
			};
			while (changed && !rz_interrupt_is_breaked(ctx->core->intr)) {
				changed = false;
				ht_up_foreach(stats, propagate_panic_callee_cb, &pctx);
			}
			rz_set_u_free(returning);
			ht_up_free(stats);
		}
	}

	rz_set_u_free(marked);
}

static inline bool x64_is_endbr(const ut8 *b, size_t rem) {
	return rem >= RUST_X64_ENDBR_LEN && b[0] == RUST_X64_ENDBR_B0 &&
		b[1] == RUST_X64_ENDBR_B1 && b[2] == RUST_X64_ENDBR_B2 &&
		(b[3] == RUST_X64_ENDBR64_B3 || b[3] == RUST_X64_ENDBR32_B3);
}

static bool is_rust_short_backtrace_trampoline_x64(const RustRecoverCtx *ctx, ut64 target) {
	if (!range_contains(&ctx->exec_ranges, target, 4)) {
		return false;
	}
	ut8 buf[RUST_TRAMPOLINE_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, target, buf, sizeof(buf));
	if (nr < 4) {
		return false;
	}
	bool saw_arg0_call = false;
	for (int off = 0, step = 0; off < nr && step < RUST_TRAMPOLINE_MAX_INSNS; step++) {
		if (x64_is_endbr(buf + off, (size_t)(nr - off))) {
			off += RUST_X64_ENDBR_LEN;
			continue;
		}
		if (off + 2 <= nr && buf[off] == RUST_X64_OP_GRP5 &&
			((ctx->is_pe && buf[off + 1] == RUST_X64_MODRM_CALL_RCX) ||
				(!ctx->is_pe && (buf[off + 1] == RUST_X64_MODRM_CALL_RDI || buf[off + 1] == RUST_X64_MODRM_CALL_RCX)))) {
			if (saw_arg0_call) {
				return false;
			}
			saw_arg0_call = true;
			off += 2;
			continue;
		}
		if (buf[off] == RUST_X64_OP_RET) {
			return saw_arg0_call;
		}
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(ctx->core->analysis, &aop, target + (ut64)off,
			buf + off, nr - off, RZ_ANALYSIS_OP_MASK_BASIC);
		ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		rz_analysis_op_fini(&aop);
		if (sz <= 0) {
			return false;
		}
		switch (bt) {
		case RZ_ANALYSIS_OP_TYPE_RET:
			return saw_arg0_call;
		case RZ_ANALYSIS_OP_TYPE_UPUSH:
		case RZ_ANALYSIS_OP_TYPE_PUSH:
		case RZ_ANALYSIS_OP_TYPE_POP:
		case RZ_ANALYSIS_OP_TYPE_SUB:
		case RZ_ANALYSIS_OP_TYPE_ADD:
		case RZ_ANALYSIS_OP_TYPE_MOV:
		case RZ_ANALYSIS_OP_TYPE_LEA:
		case RZ_ANALYSIS_OP_TYPE_XOR:
		case RZ_ANALYSIS_OP_TYPE_NOP:
		case RZ_ANALYSIS_OP_TYPE_LEAVE:
			break;
		default:
			return false;
		}
		off += sz;
	}
	return false;
}

static bool is_rust_short_backtrace_trampoline_arm64(const RustRecoverCtx *ctx, ut64 target) {
	if (!range_contains(&ctx->exec_ranges, target, RUST_ARM64_MIN_BLOCK_SIZE)) {
		return false;
	}
	ut8 buf[RUST_TRAMPOLINE_READ_BYTES] = { 0 };
	int nr = rz_io_nread_at(ctx->core->io, target, buf, sizeof(buf));
	if (nr < RUST_ARM64_MIN_BLOCK_SIZE) {
		return false;
	}
	bool saw_blr_x0 = false;
	for (int off = 0; off + RUST_ARM64_INSN_SIZE <= nr; off += RUST_ARM64_INSN_SIZE) {
		ut32 insn = rz_read_le32(buf + off);
		if (insn == RUST_ARM64_BLR_X0_INSN) {
			if (saw_blr_x0) {
				return false;
			}
			saw_blr_x0 = true;
			continue;
		}
		if (insn == RUST_ARM64_RET_INSN || insn == RUST_ARM64_RETAA_INSN ||
			insn == RUST_ARM64_RETAB_INSN) {
			return saw_blr_x0;
		}
		if ((insn & RUST_ARM64_BRANCH_MASK) == RUST_ARM64_BRANCH_OP ||
			(insn & RUST_ARM64_BCOND_MASK) == RUST_ARM64_BCOND_OP ||
			(insn & RUST_ARM64_CBZ_MASK) == RUST_ARM64_CBZ_OP ||
			(insn & RUST_ARM64_TBZ_MASK) == RUST_ARM64_TBZ_OP ||
			(insn & RUST_ARM64_BR_REG_MASK) == RUST_ARM64_BR_REG_OP) {
			return false;
		}
	}
	return false;
}

/**
 * \brief Recovers user `main` from an LTO-inlined `std::rt::lang_start_internal` in x86-64 `main`.
 */
static bool inspect_x64_lto_main(RustRecoverCtx *ctx, ut64 fn_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, fn_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 *code = malloc(RUST_LTO_MAIN_READ_BYTES);
	if (!code) {
		return false;
	}
	int nr = rz_io_nread_at(ctx->core->io, fn_va, code, RUST_LTO_MAIN_READ_BYTES);
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		free(code);
		return false;
	}
	ut64 reg_text[RUST_X64_NUM_REGS];
	for (size_t i = 0; i < RUST_X64_NUM_REGS; i++) {
		reg_text[i] = UT64_MAX;
	}
	bool found = false;
	for (size_t off = 0; off < (size_t)nr;) {
		ut64 pc = fn_va + off;
		if (x64_is_lea_rip(code + off, (size_t)nr - off)) {
			int reg = x64_modrm_reg(code[off], code[off + 2]);
			ut64 t = pc + RUST_X64_LEA_RIP_LEN +
				(st64)(st32)rz_read_le32(code + off + 3);
			reg_text[reg] = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
			off += RUST_X64_LEA_RIP_LEN;
			continue;
		}
		if (off + RUST_X64_MOV_REG_MIN_LEN <= (size_t)nr &&
			(code[off] == RUST_X64_REX_W || code[off] == RUST_X64_REX_WB ||
				code[off] == RUST_X64_REX_WR || code[off] == RUST_X64_REX_WRB) &&
			(code[off + 1] == RUST_X64_OP_MOV_RM_R || code[off + 1] == RUST_X64_OP_MOV_R_RM) &&
			(code[off + 2] & RUST_X64_MODRM_REG_MODE) == RUST_X64_MODRM_REG_MODE) {
			int r_reg = x64_modrm_reg(code[off], code[off + 2]);
			int r_rm = x64_modrm_rm(code[off], code[off + 2]);
			int src = code[off + 1] == RUST_X64_OP_MOV_RM_R ? r_reg : r_rm;
			int dst = code[off + 1] == RUST_X64_OP_MOV_RM_R ? r_rm : r_reg;
			reg_text[dst] = reg_text[src];
			off += RUST_X64_MOV_REG_MIN_LEN;
			continue;
		}
		if (off + RUST_X64_CALL_REL32_LEN <= (size_t)nr && code[off] == RUST_X64_OP_CALL_REL32) {
			ut64 t = pc + RUST_X64_CALL_REL32_LEN + (st64)(st32)rz_read_le32(code + off + 1);
			ut64 cand_main = ctx->is_pe
				? reg_text[RUST_X64_REG_RCX]
				: (reg_text[RUST_X64_REG_RDI] != UT64_MAX ? reg_text[RUST_X64_REG_RDI] : reg_text[RUST_X64_REG_RCX]);
			if (cand_main != UT64_MAX && cand_main != fn_va && cand_main != t &&
				is_rust_short_backtrace_trampoline_x64(ctx, t)) {
				*user_main_out = cand_main;
				*lang_start_out = t;
				found = true;
				break;
			}
			for (size_t i = 0; i < RUST_X64_NUM_REGS; i++) {
				reg_text[i] = UT64_MAX;
			}
			off += RUST_X64_CALL_REL32_LEN;
			continue;
		}
		if (code[off] == RUST_X64_OP_RET || code[off] == RUST_X64_OP_RET_IMM16 ||
			code[off] == RUST_X86_OP_INT3) {
			break;
		}
		RzAnalysisOp aop = { 0 };
		rz_analysis_op_init(&aop);
		int sz = rz_analysis_op(ctx->core->analysis, &aop, pc, code + off,
			(int)RZ_MIN((size_t)nr - off, (size_t)RUST_X64_MAX_INSN),
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
		ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (bt == RZ_ANALYSIS_OP_TYPE_RET || bt == RZ_ANALYSIS_OP_TYPE_TRAP) {
			rz_analysis_op_fini(&aop);
			break;
		}
		if (bt == RZ_ANALYSIS_OP_TYPE_UCALL || bt == RZ_ANALYSIS_OP_TYPE_ICALL ||
			bt == RZ_ANALYSIS_OP_TYPE_CJMP || bt == RZ_ANALYSIS_OP_TYPE_JMP ||
			bt == RZ_ANALYSIS_OP_TYPE_UJMP || bt == RZ_ANALYSIS_OP_TYPE_IJMP ||
			bt == RZ_ANALYSIS_OP_TYPE_MJMP) {
			for (size_t i = 0; i < RUST_X64_NUM_REGS; i++) {
				reg_text[i] = UT64_MAX;
			}
		} else if (aop.dst && aop.dst->type == RZ_ANALYSIS_VAL_REG &&
			aop.dst->reg && aop.dst->reg->name) {
			int dst = x64_reg_name_to_idx(aop.dst->reg->name);
			if (dst >= 0) {
				reg_text[dst] = UT64_MAX;
			}
		}
		rz_analysis_op_fini(&aop);
		if (sz <= 0) {
			break;
		}
		off += (size_t)sz;
	}
	free(code);
	return found;
}

/**
 * \brief Recovers user `main` from an LTO-inlined `std::rt::lang_start_internal` in ARM64 `main`.
 */
static bool inspect_arm64_lto_main(RustRecoverCtx *ctx, ut64 fn_va,
	ut64 *user_main_out, ut64 *lang_start_out) {
	if (!range_contains(&ctx->exec_ranges, fn_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}
	ut8 *code = malloc(RUST_LTO_MAIN_READ_BYTES);
	if (!code) {
		return false;
	}
	int nr = rz_io_nread_at(ctx->core->io, fn_va, code, RUST_LTO_MAIN_READ_BYTES);
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		free(code);
		return false;
	}
	ut64 reg_page[RUST_ARM64_NUM_REGS] = { 0 };
	bool reg_has_page[RUST_ARM64_NUM_REGS] = { 0 };
	ut64 reg_text[RUST_ARM64_NUM_REGS];
	for (size_t i = 0; i < RUST_ARM64_NUM_REGS; i++) {
		reg_text[i] = UT64_MAX;
	}
	bool found = false;
	for (size_t off = 0; off + RUST_ARM64_INSN_SIZE <= (size_t)nr; off += RUST_ARM64_INSN_SIZE) {
		ut64 pc = fn_va + off;
		ut32 insn = rz_read_le32(code + off);
		ut32 rd = insn & RUST_ARM64_REG_MASK;
		if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADRP_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				reg_page[rd] = (pc & RUST_ARM64_PAGE_MASK) + ((ut64)imm21 << RUST_ARM64_PAGE_SHIFT);
				reg_has_page[rd] = true;
				reg_text[rd] = UT64_MAX;
			}
		} else if ((insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADR_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				st64 imm21 = arm64_decode_imm21(insn);
				ut64 t = pc + (ut64)imm21;
				reg_has_page[rd] = false;
				reg_text[rd] = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
			}
		} else if ((insn & RUST_ARM64_ADD_IMM_MASK) == RUST_ARM64_ADD_IMM_OP) {
			ut32 rn = (insn >> RUST_ARM64_RN_SHIFT) & RUST_ARM64_REG_MASK;
			ut64 imm12 = (insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK;
			if (insn & RUST_ARM64_ADD_SH_BIT) {
				imm12 <<= RUST_ARM64_PAGE_SHIFT;
			}
			if (rd < RUST_ARM64_ZR_REG) {
				if (rn < RUST_ARM64_ZR_REG && reg_has_page[rn]) {
					ut64 t = reg_page[rn] + imm12;
					reg_has_page[rd] = false;
					reg_text[rd] = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
				} else {
					reg_has_page[rd] = false;
					reg_text[rd] = UT64_MAX;
				}
			}
		} else if ((insn & RUST_ARM64_MOV_REG_MASK) == RUST_ARM64_MOV_REG_OP) {
			if (rd < RUST_ARM64_ZR_REG) {
				ut32 rm = (insn >> RUST_ARM64_RM_SHIFT) & RUST_ARM64_REG_MASK;
				if (rm < RUST_ARM64_ZR_REG) {
					reg_has_page[rd] = reg_has_page[rm];
					reg_page[rd] = reg_page[rm];
					reg_text[rd] = reg_text[rm];
				} else {
					reg_has_page[rd] = false;
					reg_text[rd] = UT64_MAX;
				}
			}
		} else if ((insn & RUST_ARM64_BRANCH_MASK) == RUST_ARM64_BRANCH_OP) {
			if (insn & RUST_ARM64_BL_BIT) {
				st64 imm26 = rz_bits_sign_ext64(insn & RUST_ARM64_IMM26_MASK, RUST_ARM64_IMM26_BITS);
				ut64 t = pc + ((ut64)imm26 << RUST_ARM64_BRANCH_SHIFT);
				ut64 cand_main = reg_text[RUST_ARM64_REG_X0];
				if (cand_main != UT64_MAX && cand_main != fn_va && cand_main != t &&
					is_rust_short_backtrace_trampoline_arm64(ctx, t)) {
					*user_main_out = cand_main;
					*lang_start_out = t;
					found = true;
					break;
				}
			}
			memset(reg_has_page, 0, sizeof(reg_has_page));
			for (size_t i = 0; i < RUST_ARM64_NUM_REGS; i++) {
				reg_text[i] = UT64_MAX;
			}
		} else if (insn == RUST_ARM64_RET_INSN || insn == RUST_ARM64_RETAA_INSN ||
			insn == RUST_ARM64_RETAB_INSN) {
			break;
		} else if ((insn & RUST_ARM64_BCOND_MASK) == RUST_ARM64_BCOND_OP ||
			(insn & RUST_ARM64_CBZ_MASK) == RUST_ARM64_CBZ_OP ||
			(insn & RUST_ARM64_TBZ_MASK) == RUST_ARM64_TBZ_OP ||
			(insn & RUST_ARM64_BR_REG_MASK) == RUST_ARM64_BR_REG_OP) {
			memset(reg_has_page, 0, sizeof(reg_has_page));
			for (size_t i = 0; i < RUST_ARM64_NUM_REGS; i++) {
				reg_text[i] = UT64_MAX;
			}
		} else if ((insn & RUST_ARM64_LDP_GPR_MASK) == RUST_ARM64_LDP_GPR_OP) {
			ut32 rt2 = (insn >> RUST_ARM64_RT2_SHIFT) & RUST_ARM64_REG_MASK;
			if (rd < RUST_ARM64_ZR_REG) {
				reg_has_page[rd] = false;
				reg_text[rd] = UT64_MAX;
			}
			if (rt2 < RUST_ARM64_ZR_REG) {
				reg_has_page[rt2] = false;
				reg_text[rt2] = UT64_MAX;
			}
		} else if (rd < RUST_ARM64_ZR_REG &&
			((insn & RUST_ARM64_DP_IMM_MASK) == RUST_ARM64_DP_IMM_OP ||
				(insn & RUST_ARM64_DP_REG_MASK) == RUST_ARM64_DP_REG_OP ||
				((insn & RUST_ARM64_LDR_GPR_MASK) == RUST_ARM64_LDR_GPR_OP &&
					(insn & RUST_ARM64_LDR_OPC_MASK) != 0 &&
					(insn & RUST_ARM64_PRFM_MASK) != RUST_ARM64_PRFM_OP) ||
				((insn & RUST_ARM64_LDR_LIT_MASK) == RUST_ARM64_LDR_LIT_OP &&
					(insn & RUST_ARM64_PRFM_LIT_MASK) != RUST_ARM64_PRFM_LIT_MASK) ||
				(insn & RUST_ARM64_LDXR_GPR_MASK) == RUST_ARM64_LDXR_GPR_OP)) {
			reg_has_page[rd] = false;
			reg_text[rd] = UT64_MAX;
		}
	}
	free(code);
	return found;
}

static bool try_inspect_rust_main_candidate(RustRecoverCtx *ctx, const char *asm_arch, ut64 cand_va,
	bool allow_lto, ut64 *user_main_out, ut64 *lang_start_out, bool *is_lto_out) {
	if (is_lto_out) {
		*is_lto_out = false;
	}
	if (ctx->bits == 64) {
		if (RZ_STR_EQ(asm_arch, "x86")) {
			if (inspect_x64_lang_start_wrapper(ctx, cand_va, user_main_out, lang_start_out)) {
				return true;
			}
			if (allow_lto && inspect_x64_lto_main(ctx, cand_va, user_main_out, lang_start_out)) {
				if (is_lto_out) {
					*is_lto_out = true;
				}
				return true;
			}
			return false;
		}
		if (RZ_STR_EQ(asm_arch, "arm")) {
			if (inspect_arm64_lang_start_wrapper(ctx, cand_va, user_main_out, lang_start_out)) {
				return true;
			}
			if (allow_lto && inspect_arm64_lto_main(ctx, cand_va, user_main_out, lang_start_out)) {
				if (is_lto_out) {
					*is_lto_out = true;
				}
				return true;
			}
			return false;
		}
	} else if (ctx->bits == 32) {
		if (RZ_STR_EQ(asm_arch, "x86")) {
			return inspect_x86_32_lang_start_wrapper(ctx, cand_va, user_main_out, lang_start_out);
		}
		if (RZ_STR_EQ(asm_arch, "arm") &&
			rz_analysis_get_bits(ctx->core->analysis) == 32) {
			return inspect_arm32_lang_start_wrapper(ctx, cand_va, user_main_out, lang_start_out);
		}
	}
	return false;
}

static void entry_collect_targets(RustRecoverCtx *ctx, const char *asm_arch, ut64 fn_va,
	size_t max_bytes, size_t max_targets, RzVector /*<ut64>*/ *ptr_args, RzVector /*<ut64>*/ *calls) {
	if (!range_contains(&ctx->exec_ranges, fn_va, RUST_WRAPPER_MIN_BYTES)) {
		return;
	}
	ut8 *code = malloc(max_bytes);
	if (!code) {
		return;
	}
	int nr = rz_io_nread_at(ctx->core->io, fn_va, code, (int)max_bytes);
	if (nr < RUST_WRAPPER_MIN_BYTES) {
		free(code);
		return;
	}
	if (RZ_STR_EQ(asm_arch, "x86")) {
		ut64 last_arg_ptr = UT64_MAX;
		for (size_t off = 0; off < (size_t)nr && rz_vector_len(calls) < max_targets;) {
			ut64 pc = fn_va + off;
			const ut8 *b = code + off;
			size_t rem = (size_t)nr - off;
			if (x64_is_endbr(b, rem)) {
				off += RUST_X64_ENDBR_LEN;
				continue;
			}
			if (ctx->bits == 64 && x64_is_lea_rip(b, rem)) {
				int reg = x64_modrm_reg(b[0], b[2]);
				ut64 t = pc + RUST_X64_LEA_RIP_LEN +
					(st64)(st32)rz_read_le32(b + 3);
				if ((reg == RUST_X64_REG_RDI || reg == RUST_X64_REG_RCX) &&
					range_contains(&ctx->exec_ranges, t, 1)) {
					last_arg_ptr = t;
				}
				off += RUST_X64_LEA_RIP_LEN;
				continue;
			}
			if (ctx->bits == 32 && rem >= RUST_X86_PUSH_IMM32_LEN &&
				b[0] == RUST_X86_OP_PUSH_IMM32) {
				ut32 imm = rz_read_le32(b + 1);
				if (range_contains(&ctx->exec_ranges, imm, 1)) {
					last_arg_ptr = imm;
				}
				off += RUST_X86_PUSH_IMM32_LEN;
				continue;
			}
			if (rem >= RUST_X64_CALL_REL32_LEN &&
				(b[0] == RUST_X64_OP_CALL_REL32 || b[0] == RUST_X64_OP_JMP_REL32)) {
				ut32 rel = rz_read_le32(b + 1);
				if (rel != 0) {
					ut64 t = ctx->bits == 32
						? (ut32)(pc + RUST_X64_CALL_REL32_LEN + rel)
						: pc + RUST_X64_CALL_REL32_LEN + (st64)(st32)rel;
					if (range_contains(&ctx->exec_ranges, t, 1)) {
						if (last_arg_ptr != UT64_MAX && rz_vector_len(ptr_args) < max_targets) {
							rz_vector_push(ptr_args, &last_arg_ptr);
						}
						rz_vector_push(calls, &t);
					}
					last_arg_ptr = UT64_MAX;
				}
				off += RUST_X64_CALL_REL32_LEN;
				continue;
			}
			if (ctx->bits == 64 && rem >= RUST_X64_CALL_RIP_LEN &&
				b[0] == RUST_X64_OP_GRP5 &&
				(b[1] == RUST_X64_MODRM_CALL_RIP || b[1] == RUST_X64_MODRM_JMP_RIP)) {
				// -fno-plt RIP-relative GOT call/jmp: preserve ptr arg even when GOT target is external
				if (last_arg_ptr != UT64_MAX && rz_vector_len(ptr_args) < max_targets) {
					rz_vector_push(ptr_args, &last_arg_ptr);
				}
				ut64 got_va = pc + RUST_X64_CALL_RIP_LEN +
					(st64)(st32)rz_read_le32(b + RUST_X64_CALL_RIP_DISP_OFF);
				ut8 ptr_buf[sizeof(ut64)];
				if (rz_io_nread_at(ctx->core->io, got_va, ptr_buf, sizeof(ptr_buf)) == sizeof(ptr_buf)) {
					ut64 t = rz_read_le64(ptr_buf);
					if (range_contains(&ctx->exec_ranges, t, 1)) {
						rz_vector_push(calls, &t);
					}
				}
				last_arg_ptr = UT64_MAX;
				if (b[1] == RUST_X64_MODRM_JMP_RIP) {
					break;
				}
				off += RUST_X64_CALL_RIP_LEN;
				continue;
			}
			if (b[0] == RUST_X64_OP_RET || b[0] == RUST_X64_OP_RET_IMM16 ||
				b[0] == RUST_X86_OP_INT3 || b[0] == RUST_X64_OP_HLT) {
				break;
			}
			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			int sz = rz_analysis_op(ctx->core->analysis, &aop, pc, b,
				(int)RZ_MIN(rem, (size_t)RUST_X64_MAX_INSN), RZ_ANALYSIS_OP_MASK_BASIC);
			ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
			rz_analysis_op_fini(&aop);
			if (sz <= 0 || bt == RZ_ANALYSIS_OP_TYPE_TRAP || bt == RZ_ANALYSIS_OP_TYPE_RET) {
				break;
			}
			off += (size_t)sz;
		}
	} else if (RZ_STR_EQ(asm_arch, "arm") && ctx->bits == 32 &&
		rz_analysis_get_bits(ctx->core->analysis) == 32) {
		bool has_movw = false;
		ut32 movw_val = 0;
		bool has_lit = false;
		ut32 lit_val = 0;
		ut64 r0_ptr = UT64_MAX;
		for (size_t off = 0; off + RUST_ARM32_INSN_SIZE <= (size_t)nr &&
			rz_vector_len(calls) < max_targets;
			off += RUST_ARM32_INSN_SIZE) {
			ut64 pc = fn_va + off;
			ut32 insn = rz_read_ble32(code + off, ctx->big_endian);
			if ((insn >> RUST_ARM32_COND_SHIFT) == RUST_ARM32_COND_NV) {
				continue;
			}
			ut32 rd = (insn >> RUST_ARM32_RD_SHIFT) & RUST_ARM32_REG_MASK;
			if (rd == RUST_ARM32_REG_R0 && (insn & RUST_ARM32_MOVW_MASK) == RUST_ARM32_MOVW_OP) {
				has_movw = true;
				has_lit = false;
				movw_val = arm32_decode_mov16(insn);
			} else if (rd == RUST_ARM32_REG_R0 && (insn & RUST_ARM32_MOVW_MASK) == RUST_ARM32_MOVT_OP && has_movw) {
				ut64 t = ((ut64)arm32_decode_mov16(insn) << 16) | movw_val;
				has_movw = false;
				r0_ptr = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
			} else if (rd == RUST_ARM32_REG_R0 && (insn & RUST_ARM32_LDR_PC_MASK) == RUST_ARM32_LDR_PC_OP) {
				ut32 imm12 = insn & RUST_ARM32_IMM12_MASK;
				ut64 lit_va = (insn & RUST_ARM32_LDR_U_BIT)
					? (ut32)(pc + RUST_ARM32_PC_BIAS + imm12)
					: (ut32)(pc + RUST_ARM32_PC_BIAS - imm12);
				ut32 val = 0;
				has_movw = false;
				if (arm32_read_literal_u32(ctx, fn_va, code, (size_t)nr, lit_va, &val)) {
					has_lit = true;
					lit_val = val;
					r0_ptr = range_contains(&ctx->exec_ranges, val, 1) ? val : UT64_MAX;
				}
			} else if (rd == RUST_ARM32_REG_R0 &&
				(((insn & RUST_ARM32_ADD_PC_RM_MASK) == RUST_ARM32_ADD_PC_RM_OP &&
					 (insn & RUST_ARM32_REG_MASK) == RUST_ARM32_REG_R0) ||
					((insn & RUST_ARM32_ADD_RN_PC_MASK) == RUST_ARM32_ADD_RN_PC_OP &&
						((insn >> RUST_ARM32_RN_SHIFT) & RUST_ARM32_REG_MASK) == RUST_ARM32_REG_R0)) &&
				has_lit) {
				ut64 t = (ut32)(pc + RUST_ARM32_PC_BIAS + lit_val);
				has_lit = false;
				r0_ptr = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
			} else if ((insn & RUST_ARM32_BRANCH_MASK) == RUST_ARM32_BRANCH_OP &&
				((insn & RUST_ARM32_BL_BIT) || (insn >> RUST_ARM32_COND_SHIFT) == RUST_ARM32_COND_AL)) {
				st64 imm24 = rz_bits_sign_ext64(insn & RUST_ARM32_IMM24_MASK, RUST_ARM32_IMM24_BITS);
				ut64 t = (ut32)(pc + RUST_ARM32_PC_BIAS + ((ut64)imm24 << 2));
				if (range_contains(&ctx->exec_ranges, t, 1)) {
					if (r0_ptr != UT64_MAX && rz_vector_len(ptr_args) < max_targets) {
						rz_vector_push(ptr_args, &r0_ptr);
					}
					rz_vector_push(calls, &t);
				}
				r0_ptr = UT64_MAX;
			} else if ((insn & RUST_ARM32_BX_LR_MASK) == RUST_ARM32_BX_LR_OP ||
				(insn & RUST_ARM32_POP_PC_MASK) == RUST_ARM32_POP_PC_OP) {
				break;
			}
		}
	} else if (RZ_STR_EQ(asm_arch, "arm") && ctx->bits == 64) {
		ut64 x0_page = 0;
		bool x0_has_page = false;
		ut64 x0_ptr = UT64_MAX;
		for (size_t off = 0; off + RUST_ARM64_INSN_SIZE <= (size_t)nr &&
			rz_vector_len(calls) < max_targets;
			off += RUST_ARM64_INSN_SIZE) {
			ut64 pc = fn_va + off;
			ut32 insn = rz_read_le32(code + off);
			ut32 rd = insn & RUST_ARM64_REG_MASK;
			if (rd == RUST_ARM64_REG_X0 && (insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADRP_OP) {
				st64 imm21 = arm64_decode_imm21(insn);
				x0_page = (pc & RUST_ARM64_PAGE_MASK) + ((ut64)imm21 << RUST_ARM64_PAGE_SHIFT);
				x0_has_page = true;
			} else if (rd == RUST_ARM64_REG_X0 && (insn & RUST_ARM64_PC_REL_MASK) == RUST_ARM64_ADR_OP) {
				ut64 t = pc + (ut64)arm64_decode_imm21(insn);
				x0_has_page = false;
				x0_ptr = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
			} else if (rd == RUST_ARM64_REG_X0 && (insn & RUST_ARM64_ADD_IMM_MASK) == RUST_ARM64_ADD_IMM_OP &&
				((insn >> RUST_ARM64_RN_SHIFT) & RUST_ARM64_REG_MASK) == RUST_ARM64_REG_X0 && x0_has_page) {
				ut64 imm12 = (insn >> RUST_ARM64_IMM12_SHIFT) & RUST_ARM64_IMM12_MASK;
				if (insn & RUST_ARM64_ADD_SH_BIT) {
					imm12 <<= RUST_ARM64_PAGE_SHIFT;
				}
				ut64 t = x0_page + imm12;
				x0_has_page = false;
				x0_ptr = range_contains(&ctx->exec_ranges, t, 1) ? t : UT64_MAX;
			} else if ((insn & RUST_ARM64_BRANCH_MASK) == RUST_ARM64_BRANCH_OP) {
				st64 imm26 = rz_bits_sign_ext64(insn & RUST_ARM64_IMM26_MASK, RUST_ARM64_IMM26_BITS);
				ut64 t = pc + ((ut64)imm26 << RUST_ARM64_BRANCH_SHIFT);
				if (range_contains(&ctx->exec_ranges, t, 1)) {
					if (x0_ptr != UT64_MAX && rz_vector_len(ptr_args) < max_targets) {
						rz_vector_push(ptr_args, &x0_ptr);
					}
					rz_vector_push(calls, &t);
				}
				x0_ptr = UT64_MAX;
			} else if (insn == RUST_ARM64_RET_INSN || insn == RUST_ARM64_RETAA_INSN ||
				insn == RUST_ARM64_RETAB_INSN) {
				break;
			}
		}
	}
	free(code);
}

/**
 * \brief Traces 1-2 hops from `entry0` (CRT startup / `_start_c`) when no `main` symbol exists.
 */
static bool recover_rust_main_from_entry0(RustRecoverCtx *ctx, const char *asm_arch,
	ut64 *user_main_out, ut64 *lang_start_out) {
	ut64 entry_va = UT64_MAX;
	const RzPVector /*<RzBinAddr *>*/ *entries = rz_bin_object_get_entries(ctx->obj);
	if (entries && !rz_pvector_empty(entries)) {
		const RzBinAddr *e = rz_pvector_at(entries, 0);
		if (e && e->vaddr != UT64_MAX) {
			entry_va = rz_bin_object_addr_with_base(ctx->obj, e->vaddr);
		}
	}
	if (entry_va == UT64_MAX) {
		RzFlagItem *fi = rz_flag_get(ctx->core->flags, "entry0");
		if (fi) {
			entry_va = fi->offset;
		}
	}
	if (entry_va == UT64_MAX || !range_contains(&ctx->exec_ranges, entry_va, RUST_WRAPPER_MIN_BYTES)) {
		return false;
	}

	RzSetU *tried = rz_set_u_new();
	if (!tried) {
		return false;
	}
	bool found = false;
	bool from_crt = false;
	bool matched_lto = false;
	RzVector /*<ut64>*/ hop1_ptrs, hop1_calls;
	rz_vector_init(&hop1_ptrs, sizeof(ut64), NULL, NULL);
	rz_vector_init(&hop1_calls, sizeof(ut64), NULL, NULL);
	entry_collect_targets(ctx, asm_arch, entry_va, RUST_ENTRY_HOP1_READ_BYTES,
		RUST_ENTRY_MAX_HOPS, &hop1_ptrs, &hop1_calls);

	ut64 *addr_p;
	rz_vector_foreach (&hop1_ptrs, addr_p) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			goto out;
		}
		if (rz_set_u_contains(tried, *addr_p)) {
			continue;
		}
		rz_set_u_add(tried, *addr_p);
		if (try_inspect_rust_main_candidate(ctx, asm_arch, *addr_p, true,
			    user_main_out, lang_start_out, &matched_lto)) {
			found = true;
			goto out;
		}
	}

	rz_vector_foreach (&hop1_calls, addr_p) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			goto out;
		}
		ut64 h1 = *addr_p;
		RzVector /*<ut64>*/ hop2_ptrs, hop2_calls;
		rz_vector_init(&hop2_ptrs, sizeof(ut64), NULL, NULL);
		rz_vector_init(&hop2_calls, sizeof(ut64), NULL, NULL);
		entry_collect_targets(ctx, asm_arch, h1, RUST_ENTRY_HOP2_READ_BYTES,
			RUST_ENTRY_MAX_SUBHOPS, &hop2_ptrs, &hop2_calls);
		ut64 *h2_p;
		rz_vector_foreach (&hop2_ptrs, h2_p) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			if (rz_set_u_contains(tried, *h2_p)) {
				continue;
			}
			rz_set_u_add(tried, *h2_p);
			if (try_inspect_rust_main_candidate(ctx, asm_arch, *h2_p, true,
				    user_main_out, lang_start_out, &matched_lto)) {
				found = true;
				break;
			}
		}
		if (!found && !rz_interrupt_is_breaked(ctx->core->intr)) {
			rz_vector_foreach (&hop2_calls, h2_p) {
				if (rz_interrupt_is_breaked(ctx->core->intr)) {
					break;
				}
				if (rz_set_u_contains(tried, *h2_p)) {
					continue;
				}
				rz_set_u_add(tried, *h2_p);
				if (try_inspect_rust_main_candidate(ctx, asm_arch, *h2_p, true,
					    user_main_out, lang_start_out, &matched_lto)) {
					found = true;
					break;
				}
			}
		}
		if (!found && !rz_interrupt_is_breaked(ctx->core->intr) && !rz_set_u_contains(tried, h1)) {
			rz_set_u_add(tried, h1);
			if (try_inspect_rust_main_candidate(ctx, asm_arch, h1, true,
				    user_main_out, lang_start_out, &matched_lto)) {
				found = true;
				from_crt = true;
			}
		}
		rz_vector_fini(&hop2_ptrs);
		rz_vector_fini(&hop2_calls);
		if (found) {
			goto out;
		}
	}

	if (!rz_interrupt_is_breaked(ctx->core->intr) && !rz_set_u_contains(tried, entry_va)) {
		rz_set_u_add(tried, entry_va);
		if (try_inspect_rust_main_candidate(ctx, asm_arch, entry_va, true,
			    user_main_out, lang_start_out, &matched_lto)) {
			found = true;
			from_crt = true;
		}
	}

out:
	if (found && from_crt && !matched_lto) {
		bool peeled = false;
		if (*user_main_out != UT64_MAX && !rz_set_u_contains(tried, *user_main_out)) {
			ut64 inner_main = UT64_MAX;
			ut64 inner_lang = UT64_MAX;
			if (try_inspect_rust_main_candidate(ctx, asm_arch, *user_main_out, true,
				    &inner_main, &inner_lang, NULL)) {
				*user_main_out = inner_main;
				*lang_start_out = inner_lang;
				peeled = true;
			}
		}
		if (!peeled) {
			*user_main_out = UT64_MAX;
			*lang_start_out = UT64_MAX;
			found = false;
		}
	}
	rz_vector_fini(&hop1_ptrs);
	rz_vector_fini(&hop1_calls);
	rz_set_u_free(tried);
	return found;
}

static void recover_rust_main(RustRecoverCtx *ctx) {
	const char *asm_arch = rz_config_get_string(ctx->core->config, "asm.arch");
	if (RZ_STR_ISEMPTY(asm_arch) || (ctx->bits != 64 && ctx->bits != 32) || !has_rust_binary_evidence(ctx)) {
		return;
	}

	ut64 main_va = UT64_MAX;
	const RzBinAddr *bin_main = rz_bin_object_get_special_symbol(ctx->obj, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	if (bin_main && bin_main->vaddr != UT64_MAX) {
		main_va = rz_bin_object_addr_with_base(ctx->obj, bin_main->vaddr);
	}
	if (main_va == UT64_MAX) {
		RzFlagItem *fi = rz_flag_get(ctx->core->flags, "main");
		if (!fi) {
			fi = rz_flag_get(ctx->core->flags, "sym.main");
		}
		if (fi) {
			main_va = fi->offset;
		}
	}

	ut64 user_main = UT64_MAX;
	ut64 lang_start = UT64_MAX;
	bool found = false;
	if (main_va != UT64_MAX) {
		found = try_inspect_rust_main_candidate(ctx, asm_arch, main_va, true,
			&user_main, &lang_start, NULL);
	} else {
		found = recover_rust_main_from_entry0(ctx, asm_arch, &user_main, &lang_start);
	}
	if (!found) {
		return;
	}

	ctx->info->main_addr = user_main;
	ctx->info->lang_start_addr = lang_start;
	rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_SYMBOLS);
	if (!rz_flag_get(ctx->core->flags, "sym.rust.main")) {
		rz_flag_set(ctx->core->flags, "sym.rust.main", user_main, 1);
	}
	if (!rz_flag_get(ctx->core->flags, "sym.rust.lang_start")) {
		rz_flag_set(ctx->core->flags, "sym.rust.lang_start", lang_start, 1);
	}
	rz_flag_space_pop(ctx->core->flags);
}

static ut32 thumb2_expand_imm(ut32 imm12) {
	ut32 imm8 = imm12 & 0xffU;
	if ((imm12 >> 10) == 0) {
		switch ((imm12 >> 8) & 0x3U) {
		case 0:
			return imm8;
		case 1:
			return (imm8 << 16) | imm8;
		case 2:
			return (imm8 << 24) | (imm8 << 8);
		default:
			return imm8 * 0x01010101U;
		}
	}
	ut32 rot = (imm12 >> 7) & 0x1fU;
	ut32 unrot = 0x80U | (imm12 & 0x7fU);
	return rot ? ((unrot >> rot) | (unrot << (RUST_ARM32_BITS - rot))) : unrot;
}

static inline ut32 thumb2_decode_mov16(ut16 hw1, ut16 hw2) {
	ut32 i = (hw1 >> 10) & 0x1U;
	ut32 imm4 = hw1 & 0xfU;
	ut32 imm3 = (hw2 >> 12) & 0x7U;
	ut32 imm8 = hw2 & 0xffU;
	return (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8;
}

static void scan_thumb2_block(RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len) {
	RustArm32RegVal regs[RUST_ARM32_NUM_REGS] = { 0 };
	RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };

	for (size_t off = 0; off + RUST_THUMB_INSN_MIN_SIZE <= len;) {
		if ((off & RUST_ARM64_INTR_CHECK_MSK) == 0 && rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 pc = base_va + off;
		ut16 hw1 = rz_read_ble16(buf + off, ctx->big_endian);

		if ((hw1 & RUST_THUMB_WIDE_MASK) >= RUST_THUMB_WIDE_THRESHOLD) {
			if (off + RUST_THUMB_INSN_WIDE_SIZE > len) {
				break;
			}
			ut16 hw2 = rz_read_ble16(buf + off + 2, ctx->big_endian);
			if ((hw1 & RUST_THUMB2_MOVW_MASK) == RUST_THUMB2_MOVW_OP && (hw2 & RUST_THUMB2_HW2_BIT15) == 0) {
				// MOVW Rd, #imm16
				ut32 rd = (hw2 >> 8) & 0xfU;
				if (rd < RUST_ARM32_REG_SP) {
					ut32 imm16 = thumb2_decode_mov16(hw1, hw2);
					regs[rd] = (RustArm32RegVal){ .has_movw = true, .movw_val = imm16 };
					bool next_is_movt = false;
					if (off + 2 * RUST_THUMB_INSN_WIDE_SIZE <= len) {
						ut16 nh1 = rz_read_ble16(buf + off + 4, ctx->big_endian);
						ut16 nh2 = rz_read_ble16(buf + off + 6, ctx->big_endian);
						if ((nh1 & RUST_THUMB2_MOVW_MASK) == RUST_THUMB2_MOVT_OP &&
							(nh2 & RUST_THUMB2_HW2_BIT15) == 0 &&
							(((nh2 >> 8) & 0xfU) == rd)) {
							next_is_movt = true;
						}
					}
					if (!next_is_movt && imm16 >= RUST_MIN_CODE_STR_LEN && imm16 <= RUST_MAX_STRING_SIZE) {
						regs[rd].has_imm = true;
						regs[rd].imm_val = imm16;
						try_emit_arm32_reg_pairs(ctx, regs);
					}
				}
			} else if ((hw1 & RUST_THUMB2_MOVW_MASK) == RUST_THUMB2_MOVT_OP && (hw2 & RUST_THUMB2_HW2_BIT15) == 0) {
				// MOVT Rd, #imm16
				ut32 rd = (hw2 >> 8) & 0xfU;
				if (rd < RUST_ARM32_REG_SP) {
					if (regs[rd].has_movw) {
						ut64 target = ((ut64)thumb2_decode_mov16(hw1, hw2) << 16) | regs[rd].movw_val;
						regs[rd] = (RustArm32RegVal){ 0 };
						RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
						if (loc) {
							annotate_panic_location_ref(ctx, pc, loc);
						}
						if (range_contains(&ctx->data_ranges, target, 1)) {
							regs[rd].has_ptr = true;
							regs[rd].ptr_val = target;
							regs[rd].ptr_pc = pc;
							try_emit_arm32_reg_pairs(ctx, regs);
						}
					} else {
						regs[rd] = (RustArm32RegVal){ 0 };
					}
				}
			} else if ((hw1 & RUST_THUMB2_MOV_IMM_MASK) == RUST_THUMB2_MOV_IMM_OP && (hw2 & RUST_THUMB2_HW2_BIT15) == 0) {
				// MOV.W / MOVS.W Rd, #const
				ut32 rd = (hw2 >> 8) & 0xfU;
				if (rd < RUST_ARM32_REG_SP) {
					ut32 imm12 = (((ut32)(hw1 >> 10) & 0x1U) << 11) |
						(((ut32)(hw2 >> 12) & 0x7U) << 8) | (hw2 & 0xffU);
					ut32 val = thumb2_expand_imm(imm12);
					regs[rd] = (RustArm32RegVal){ 0 };
					if (val >= RUST_MIN_CODE_STR_LEN && val <= RUST_MAX_STRING_SIZE) {
						regs[rd].has_imm = true;
						regs[rd].imm_val = val;
						try_emit_arm32_reg_pairs(ctx, regs);
					}
				}
			} else if ((hw1 & RUST_THUMB2_LDR_PC_MASK) == RUST_THUMB2_LDR_PC_OP) {
				// LDR.W Rt, [pc, #+/-imm12]
				ut32 rt = (hw2 >> 12) & 0xfU;
				if (rt < RUST_ARM32_REG_SP) {
					ut32 imm12 = hw2 & 0xfffU;
					ut64 base_pc = (pc + RUST_THUMB_PC_BIAS) & ~3ULL;
					ut64 lit_va = (hw1 & RUST_THUMB2_LDR_PC_U_BIT) ? (ut32)(base_pc + imm12) : (ut32)(base_pc - imm12);
					ut32 val = 0;
					regs[rt] = (RustArm32RegVal){ 0 };
					if (arm32_read_literal_u32(ctx, base_va, buf, len, lit_va, &val)) {
						regs[rt].has_lit = true;
						regs[rt].lit_val = val;
						RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, val, NULL);
						if (loc) {
							annotate_panic_location_ref(ctx, pc, loc);
						}
						if (range_contains(&ctx->data_ranges, val, 1)) {
							regs[rt].has_ptr = true;
							regs[rt].ptr_val = val;
							regs[rt].ptr_pc = pc;
							try_emit_arm32_reg_pairs(ctx, regs);
						}
					}
				}
			} else if (hw1 == RUST_THUMB2_STR_SP_HW1) {
				// STR.W Rt, [sp, #imm12]
				ut32 rt = (hw2 >> 12) & 0xfU;
				st64 disp = (st64)(hw2 & 0xfffU);
				if (rt < RUST_ARM32_REG_SP) {
					if (regs[rt].has_ptr) {
						stack_slot_record_ptr(slots, false, disp, regs[rt].ptr_val, regs[rt].ptr_pc);
						flush_stack_str_pairs(ctx, slots);
					} else if (regs[rt].has_imm) {
						stack_slot_record_imm(slots, false, disp, regs[rt].imm_val);
						flush_stack_str_pairs(ctx, slots);
					} else {
						stack_slot_clear(slots, false, disp);
					}
				}
			} else if (((hw1 & RUST_THUMB2_BRANCH_MASK) == RUST_THUMB2_BRANCH_OP && (hw2 & RUST_THUMB2_HW2_BIT15) != 0) ||
				(hw1 == RUST_THUMB2_POP_W_HW1 && (hw2 & RUST_THUMB2_HW2_BIT15) != 0) ||
				((hw1 & RUST_THUMB2_TBB_MASK) == RUST_THUMB2_TBB_OP && (hw2 & RUST_THUMB2_TBB_HW2_MASK) == 0)) {
				// B.W / BL / BLX / POP.W {..., pc} / TBB / TBH
				try_emit_arm32_reg_pairs(ctx, regs);
				flush_stack_str_pairs(ctx, slots);
				ZERO_FILL(regs);
				ZERO_FILL(slots);
			} else if ((hw1 & RUST_THUMB2_LDM_STM_MASK) == RUST_THUMB2_LDM_OP) {
				// LDM.W / LDMDB.W / POP.W {reglist}
				if ((hw2 & (1U << RUST_ARM32_REG_PC)) != 0) {
					try_emit_arm32_reg_pairs(ctx, regs);
					flush_stack_str_pairs(ctx, slots);
					ZERO_FILL(regs);
					ZERO_FILL(slots);
				} else {
					for (ut32 r = 0; r < RUST_ARM32_REG_SP; r++) {
						if (hw2 & (1U << r)) {
							regs[r] = (RustArm32RegVal){ 0 };
						}
					}
					if (((hw1 & RUST_THUMB2_WB_RN_MASK) == (RUST_THUMB2_WB_BIT | RUST_ARM32_REG_SP)) ||
						(hw2 & (1U << RUST_ARM32_REG_SP))) {
						ZERO_FILL(slots);
					}
				}
			} else if ((hw1 & RUST_THUMB2_LDM_STM_MASK) == RUST_THUMB2_STM_OP) {
				// STM.W / PUSH.W: clear slots if SP writeback
				if ((hw1 & RUST_THUMB2_WB_RN_MASK) == (RUST_THUMB2_WB_BIT | RUST_ARM32_REG_SP)) {
					ZERO_FILL(slots);
				}
			} else if ((hw1 & RUST_THUMB2_LDRD_MASK) == RUST_THUMB2_LDRD_OP) {
				// LDRD / STRD / LDREX / STREX
				if ((hw1 & RUST_THUMB2_LOAD_BIT) != 0) {
					ut32 rt = (hw2 >> 12) & 0xfU;
					ut32 rt2 = (hw2 >> 8) & 0xfU;
					if (rt < RUST_ARM32_REG_SP) {
						regs[rt] = (RustArm32RegVal){ 0 };
					}
					if (rt2 < RUST_ARM32_REG_SP && (hw1 & RUST_THUMB2_LDRD_DUAL_MASK) != 0) {
						regs[rt2] = (RustArm32RegVal){ 0 };
					}
				}
				if ((hw1 & RUST_THUMB2_WB_RN_MASK) == (RUST_THUMB2_WB_BIT | RUST_ARM32_REG_SP)) {
					ZERO_FILL(slots);
				}
			} else if ((hw1 & RUST_THUMB2_DP_SHIFT_MASK) == RUST_THUMB2_DP_SHIFT_OP ||
				((hw1 & RUST_THUMB2_BRANCH_MASK) == RUST_THUMB2_BRANCH_OP && (hw2 & RUST_THUMB2_HW2_BIT15) == 0)) {
				// 32-bit data-processing (shifted register or immediate)
				ut32 rd = (hw2 >> 8) & 0xfU;
				if (rd < RUST_ARM32_REG_SP) {
					regs[rd] = (RustArm32RegVal){ 0 };
				} else if (rd == RUST_ARM32_REG_SP) {
					ZERO_FILL(slots);
				}
			} else if ((hw1 & RUST_THUMB2_LS_SINGLE_MASK) == RUST_THUMB2_LS_SINGLE_OP) {
				// 32-bit single load/store (LDR.W / STR.W / single PUSH.W / POP.W)
				if ((hw1 & RUST_THUMB2_LOAD_BIT) != 0) {
					ut32 rt = (hw2 >> 12) & 0xfU;
					if (rt == RUST_ARM32_REG_PC) {
						try_emit_arm32_reg_pairs(ctx, regs);
						flush_stack_str_pairs(ctx, slots);
						ZERO_FILL(regs);
						ZERO_FILL(slots);
					} else if (rt == RUST_ARM32_REG_SP) {
						ZERO_FILL(slots);
					} else if (rt < RUST_ARM32_REG_SP) {
						regs[rt] = (RustArm32RegVal){ 0 };
					}
				}
				if ((hw1 & RUST_THUMB2_LS_RN_MASK) == RUST_ARM32_REG_SP &&
					(hw2 & RUST_THUMB2_LS_WB_MASK) == RUST_THUMB2_LS_WB_MASK) {
					ZERO_FILL(slots);
				}
			} else if ((hw1 & RUST_THUMB2_DP_REG_MASK) == RUST_THUMB2_DP_REG_OP) {
				// 32-bit register data-processing / multiply / long multiply
				ut32 rd = (hw2 >> 8) & 0xfU;
				if (rd < RUST_ARM32_REG_SP) {
					regs[rd] = (RustArm32RegVal){ 0 };
				} else if (rd == RUST_ARM32_REG_SP) {
					ZERO_FILL(slots);
				}
				if ((hw1 & RUST_THUMB2_LMUL_MASK) == RUST_THUMB2_LMUL_OP) {
					ut32 rdlo = (hw2 >> 12) & 0xfU;
					if (rdlo < RUST_ARM32_REG_SP) {
						regs[rdlo] = (RustArm32RegVal){ 0 };
					}
				}
			}
			off += RUST_THUMB_INSN_WIDE_SIZE;
			continue;
		}

		// 16-bit Thumb instructions
		if ((hw1 & RUST_THUMB16_OP5_MASK) == RUST_THUMB16_MOVS_IMM_OP) {
			// MOVS Rd, #imm8
			ut32 rd = (hw1 >> 8) & 0x7U;
			ut32 imm8 = hw1 & 0xffU;
			regs[rd] = (RustArm32RegVal){ 0 };
			if (imm8 >= RUST_MIN_CODE_STR_LEN && imm8 <= RUST_MAX_STRING_SIZE) {
				regs[rd].has_imm = true;
				regs[rd].imm_val = imm8;
				try_emit_arm32_reg_pairs(ctx, regs);
			}
		} else if ((hw1 & RUST_THUMB16_OP5_MASK) == RUST_THUMB16_LDR_PC_OP) {
			// LDR Rt, [pc, #imm8*4]
			ut32 rt = (hw1 >> 8) & 0x7U;
			ut32 imm = (hw1 & 0xffU) << 2;
			ut64 lit_va = (ut32)(((pc + RUST_THUMB_PC_BIAS) & ~3ULL) + imm);
			ut32 val = 0;
			regs[rt] = (RustArm32RegVal){ 0 };
			if (arm32_read_literal_u32(ctx, base_va, buf, len, lit_va, &val)) {
				regs[rt].has_lit = true;
				regs[rt].lit_val = val;
				RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, val, NULL);
				if (loc) {
					annotate_panic_location_ref(ctx, pc, loc);
				}
				if (range_contains(&ctx->data_ranges, val, 1)) {
					regs[rt].has_ptr = true;
					regs[rt].ptr_val = val;
					regs[rt].ptr_pc = pc;
					try_emit_arm32_reg_pairs(ctx, regs);
				}
			}
		} else if ((hw1 & RUST_THUMB16_ADD_PC_MASK) == RUST_THUMB16_ADD_PC_OP) {
			// ADD Rdn, PC
			ut32 rd = ((hw1 & 0x80U) >> 4) | (hw1 & 0x7U);
			if (rd < RUST_ARM32_REG_SP) {
				if (regs[rd].has_lit) {
					ut64 target = (ut32)(pc + RUST_THUMB_PC_BIAS + regs[rd].lit_val);
					regs[rd] = (RustArm32RegVal){ 0 };
					RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
					if (loc) {
						annotate_panic_location_ref(ctx, pc, loc);
					}
					if (range_contains(&ctx->data_ranges, target, 1)) {
						regs[rd].has_ptr = true;
						regs[rd].ptr_val = target;
						regs[rd].ptr_pc = pc;
						try_emit_arm32_reg_pairs(ctx, regs);
					}
				} else {
					regs[rd] = (RustArm32RegVal){ 0 };
				}
			}
		} else if ((hw1 & RUST_THUMB16_MOV_PC_MASK) == RUST_THUMB16_MOV_PC_OP) {
			// MOV pc, Rm
			try_emit_arm32_reg_pairs(ctx, regs);
			flush_stack_str_pairs(ctx, slots);
			ZERO_FILL(regs);
			ZERO_FILL(slots);
		} else if ((hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_MOV_HI_OP) {
			// MOV Rd, Rm
			ut32 rd = ((hw1 & 0x80U) >> 4) | (hw1 & 0x7U);
			ut32 rm = (hw1 >> 3) & 0xfU;
			if (rd < RUST_ARM32_REG_SP) {
				if (rm < RUST_ARM32_REG_SP) {
					regs[rd] = regs[rm];
					try_emit_arm32_reg_pairs(ctx, regs);
				} else {
					regs[rd] = (RustArm32RegVal){ 0 };
				}
			} else if (rd == RUST_ARM32_REG_SP) {
				ZERO_FILL(slots);
			}
		} else if ((hw1 & RUST_THUMB16_OP5_MASK) == RUST_THUMB16_STR_SP_OP) {
			// STR Rt, [sp, #imm8*4]
			ut32 rt = (hw1 >> 8) & 0x7U;
			st64 disp = (st64)((hw1 & 0xffU) << 2);
			if (regs[rt].has_ptr) {
				stack_slot_record_ptr(slots, false, disp, regs[rt].ptr_val, regs[rt].ptr_pc);
				flush_stack_str_pairs(ctx, slots);
			} else if (regs[rt].has_imm) {
				stack_slot_record_imm(slots, false, disp, regs[rt].imm_val);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, false, disp);
			}
		} else if ((hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_BX_OP ||
			(hw1 & RUST_THUMB16_OP5_MASK) == RUST_THUMB16_B_OP ||
			(hw1 & RUST_THUMB16_OP4_MASK) == RUST_THUMB16_BCOND_OP ||
			(hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_POP_PC_OP ||
			(hw1 & RUST_THUMB16_CBZ_MASK) == RUST_THUMB16_CBZ_OP) {
			// BX / BLX / B / B<cond> / POP {..., pc} / CBZ / CBNZ
			try_emit_arm32_reg_pairs(ctx, regs);
			flush_stack_str_pairs(ctx, slots);
			ZERO_FILL(regs);
			ZERO_FILL(slots);
		} else if ((hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_ADD_SP_OP ||
			(hw1 & RUST_THUMB16_PUSH_MASK) == RUST_THUMB16_PUSH_OP) {
			// ADD/SUB sp, #imm7*4 or PUSH {reglist}
			ZERO_FILL(slots);
		} else if ((hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_POP_OP) {
			// POP {reglist} (without pc)
			ZERO_FILL(slots);
			for (ut32 r = 0; r < 8; r++) {
				if (hw1 & (1U << r)) {
					regs[r] = (RustArm32RegVal){ 0 };
				}
			}
		} else if ((hw1 & RUST_THUMB16_OP5_MASK) == RUST_THUMB16_LDM_OP) {
			// LDM Rn!, {reglist}
			for (ut32 r = 0; r < 8; r++) {
				if (hw1 & (1U << r)) {
					regs[r] = (RustArm32RegVal){ 0 };
				}
			}
		} else if ((hw1 & RUST_THUMB16_SHIFT_MASK) == 0 ||
			((hw1 & RUST_THUMB16_OP4_MASK) == RUST_THUMB16_LS_REG_OP && ((hw1 >> 9) & 0x7U) >= 3U) ||
			(hw1 >= RUST_THUMB16_LS_IMM_MIN && hw1 < RUST_THUMB16_LS_IMM_MAX &&
				(hw1 & RUST_THUMB16_LS_LOAD_BIT) != 0) ||
			(hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_EXTEND_OP ||
			(hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_REV_OP) {
			// Shift/ADD/SUB, LDR(reg/imm), SXTH/UXTH/REV writing low Rd (bits 2..0)
			regs[hw1 & 0x7U] = (RustArm32RegVal){ 0 };
		} else if ((hw1 & RUST_THUMB16_OP4_MASK) == RUST_THUMB16_ADDSUB_IMM_OP ||
			(hw1 & RUST_THUMB16_OP5_MASK) == RUST_THUMB16_LDR_SP_OP ||
			(hw1 & RUST_THUMB16_OP4_MASK) == RUST_THUMB16_ADR_SP_OP) {
			// ADDS/SUBS Rdn, #imm8 / LDR Rt, [sp, #imm] / ADR / ADD Rd, sp, #imm
			regs[(hw1 >> 8) & 0x7U] = (RustArm32RegVal){ 0 };
		} else if ((hw1 & RUST_THUMB16_ALU_MASK) == RUST_THUMB16_ALU_OP) {
			// 16-bit ALU register ops (exclude TST=8, CMP=10, CMN=11)
			ut32 subop = (hw1 >> 6) & 0xfU;
			if (subop != 8U && subop != 10U && subop != 11U) {
				regs[hw1 & 0x7U] = (RustArm32RegVal){ 0 };
			}
		} else if ((hw1 & RUST_THUMB16_OP8_MASK) == RUST_THUMB16_ADD_HI_OP) {
			// ADD Rdn, Rm (high registers)
			ut32 rd = ((hw1 & 0x80U) >> 4) | (hw1 & 0x7U);
			if (rd == RUST_ARM32_REG_PC) {
				try_emit_arm32_reg_pairs(ctx, regs);
				flush_stack_str_pairs(ctx, slots);
				ZERO_FILL(regs);
				ZERO_FILL(slots);
			} else if (rd == RUST_ARM32_REG_SP) {
				ZERO_FILL(slots);
			} else if (rd < RUST_ARM32_REG_SP) {
				regs[rd] = (RustArm32RegVal){ 0 };
			}
		}
		off += RUST_THUMB_INSN_MIN_SIZE;
	}
	try_emit_arm32_reg_pairs(ctx, regs);
	flush_stack_str_pairs(ctx, slots);
}

static void scan_arm32_bb_dispatch(RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len, void *user) {
	int abits = *(const int *)user;
	int b = rz_analysis_hint_bits_at(ctx->core->analysis, base_va, NULL);
	if (!b) {
		b = abits;
	}
	if (b == 16) {
		if (len >= RUST_THUMB_MIN_BLOCK_SIZE) {
			scan_thumb2_block(ctx, base_va, buf, len);
		}
	} else if (b == 32) {
		if (len >= RUST_ARM32_MIN_BLOCK_SIZE) {
			scan_arm32_block(ctx, base_va, buf, len);
		}
	}
}

static void scan_arm32_uncovered_dispatch(RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len, void *user) {
	int abits = *(const int *)user;
	if (abits == 16) {
		scan_thumb2_block(ctx, base_va, buf, len);
	} else if (abits == 32) {
		scan_arm32_block(ctx, base_va, buf, len);
	}
}

static void scan_arm32_code(RustRecoverCtx *ctx) {
	int abits = rz_analysis_get_bits(ctx->core->analysis);
	if (abits != 32 && abits != 16) {
		return;
	}
	ut32 min_uncovered = abits == 16 ? RUST_THUMB_MIN_BLOCK_SIZE : RUST_ARM32_MIN_BLOCK_SIZE;
	ut64 align = abits == 16 ? RUST_THUMB_INSN_MIN_SIZE : RUST_ARM32_INSN_SIZE;
	ut64 overlap = abits == 16 ? RUST_THUMB_SCAN_OVERLAP : RUST_ARM32_SCAN_OVERLAP;
	scan_exec_code_blocks(ctx, RUST_THUMB_MIN_BLOCK_SIZE, min_uncovered, align, overlap,
		scan_arm32_bb_dispatch, scan_arm32_uncovered_dispatch, &abits);
}

static void try_emit_riscv64_reg_pairs(RustRecoverCtx *ctx, RustRegVal regs[RUST_RISCV_NUM_REGS]) {
	for (ut32 p = RUST_RISCV_REG_A0; p < RUST_RISCV_REG_A7; p++) {
		ut32 l = p + 1;
		if (regs[p].has_ptr && regs[l].has_imm &&
			regs[l].imm_val >= RUST_MIN_CODE_STR_LEN &&
			regs[l].imm_val <= RUST_MAX_STRING_SIZE &&
			register_rust_string(ctx, regs[p].ptr_val, regs[l].imm_val,
				regs[p].ptr_pc, true, true)) {
			regs[p].has_ptr = false;
			regs[l].has_imm = false;
		}
	}
}

static void scan_riscv64_block(RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len, void *user) {
	(void)user;
	RustRegVal regs[RUST_RISCV_NUM_REGS] = { 0 };
	ut64 hi_val[RUST_RISCV_NUM_REGS] = { 0 };
	ut64 hi_pc[RUST_RISCV_NUM_REGS] = { 0 };
	bool has_hi[RUST_RISCV_NUM_REGS] = { 0 };
	RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };

	for (size_t off = 0; off + RUST_RISCV_INSN_MIN_SIZE <= len;) {
		if ((off & RUST_ARM64_INTR_CHECK_MSK) == 0 && rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 pc = base_va + off;
		ut16 hw = rz_read_le16(buf + off);

		if ((hw & RUST_RISCV_STD_OP_MASK) == RUST_RISCV_STD_OP_MASK) {
			// 32-bit standard RV64 instruction
			if (off + RUST_RISCV_INSN_STD_SIZE > len) {
				break;
			}
			ut32 insn = rz_read_le32(buf + off);
			ut32 op = insn & RUST_RISCV_OPCODE_MASK;
			ut32 rd = (insn >> 7) & RUST_RISCV_REG_MASK;
			ut32 funct3 = (insn >> 12) & RUST_RISCV_FUNCT3_MASK;
			ut32 rs1 = (insn >> 15) & RUST_RISCV_REG_MASK;
			if (op == RUST_RISCV_OP_AUIPC && rd != 0) {
				// AUIPC rd, imm20
				st64 imm = (st64)(st32)(insn & RUST_RISCV_UIMM_MASK);
				hi_val[rd] = pc + (ut64)imm;
				hi_pc[rd] = pc;
				has_hi[rd] = true;
				regs[rd] = (RustRegVal){ 0 };
			} else if (op == RUST_RISCV_OP_LUI && rd != 0) {
				// LUI rd, imm20
				st64 imm = (st64)(st32)(insn & RUST_RISCV_UIMM_MASK);
				hi_val[rd] = (ut64)imm;
				hi_pc[rd] = pc;
				has_hi[rd] = true;
				regs[rd] = (RustRegVal){ 0 };
			} else if (op == RUST_RISCV_OP_IMM && funct3 == RUST_RISCV_F3_ADDI && rd != 0) {
				// ADDI rd, rs1, imm12
				st64 imm12 = rz_bits_sign_ext64(insn >> 20, 12);
				if (rs1 == 0) {
					has_hi[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
					if (imm12 >= RUST_MIN_CODE_STR_LEN && imm12 <= RUST_MAX_STRING_SIZE) {
						regs[rd].has_imm = true;
						regs[rd].imm_val = (ut64)imm12;
						try_emit_riscv64_reg_pairs(ctx, regs);
					}
				} else if (has_hi[rs1]) {
					ut64 target = hi_val[rs1] + (ut64)imm12;
					ut64 ref_pc = hi_pc[rs1];
					has_hi[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
					RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
					if (loc) {
						annotate_panic_location_ref(ctx, ref_pc, loc);
					}
					if (range_contains(&ctx->data_ranges, target, 1)) {
						regs[rd].has_ptr = true;
						regs[rd].ptr_val = target;
						regs[rd].ptr_pc = ref_pc;
						try_emit_riscv64_reg_pairs(ctx, regs);
					}
				} else if (imm12 == 0) {
					has_hi[rd] = false;
					regs[rd] = regs[rs1];
					if (rd == RUST_RISCV_REG_SP) {
						ZERO_FILL(slots);
					} else {
						try_emit_riscv64_reg_pairs(ctx, regs);
					}
				} else {
					has_hi[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
					if (rd == RUST_RISCV_REG_SP) {
						ZERO_FILL(slots);
					}
				}
			} else if (op == RUST_RISCV_OP_STORE && funct3 == RUST_RISCV_F3_SD && rs1 == RUST_RISCV_REG_SP) {
				// SD rs2, imm12(sp)
				ut32 rs2 = (insn >> 20) & RUST_RISCV_REG_MASK;
				ut32 raw_imm = (((insn >> 25) & RUST_RISCV_OPCODE_MASK) << 5) |
					((insn >> 7) & RUST_RISCV_REG_MASK);
				st64 disp = rz_bits_sign_ext64(raw_imm, 12);
				if (regs[rs2].has_ptr) {
					stack_slot_record_ptr(slots, false, disp, regs[rs2].ptr_val, regs[rs2].ptr_pc);
					flush_stack_str_pairs(ctx, slots);
				} else if (regs[rs2].has_imm) {
					stack_slot_record_imm(slots, false, disp, regs[rs2].imm_val);
					flush_stack_str_pairs(ctx, slots);
				} else {
					stack_slot_clear(slots, false, disp);
				}
			} else if (op == RUST_RISCV_OP_JAL || op == RUST_RISCV_OP_JALR || op == RUST_RISCV_OP_BRANCH) {
				// JAL / JALR / B-type branch
				try_emit_riscv64_reg_pairs(ctx, regs);
				flush_stack_str_pairs(ctx, slots);
				ZERO_FILL(regs);
				ZERO_FILL(has_hi);
				if ((op == RUST_RISCV_OP_JAL || op == RUST_RISCV_OP_JALR) && rd == 0) {
					ZERO_FILL(slots);
				}
			} else if (rd != 0 &&
				(op == RUST_RISCV_OP_LOAD || op == RUST_RISCV_OP_IMM || op == RUST_RISCV_OP_IMM32 ||
					op == RUST_RISCV_OP_AMO || op == RUST_RISCV_OP_REG || op == RUST_RISCV_OP_REG32)) {
				has_hi[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
				if (rd == RUST_RISCV_REG_SP) {
					ZERO_FILL(slots);
				}
			}
			off += RUST_RISCV_INSN_STD_SIZE;
			continue;
		}

		// 16-bit compressed RVC instruction
		ut32 cop = hw & RUST_RISCV_STD_OP_MASK;
		ut32 cf3 = (hw >> 13) & RUST_RISCV_FUNCT3_MASK;
		if (cop == 1 && cf3 == 2) {
			// C.LI rd, imm6
			ut32 rd = (hw >> 7) & 0x1fU;
			if (rd != 0) {
				ut32 uimm = (((hw >> 12) & 0x1U) << 5) | ((hw >> 2) & 0x1fU);
				st64 simm = rz_bits_sign_ext64(uimm, 6);
				has_hi[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
				if (rd == RUST_RISCV_REG_SP) {
					ZERO_FILL(slots);
				} else if (simm >= RUST_MIN_CODE_STR_LEN) {
					regs[rd].has_imm = true;
					regs[rd].imm_val = (ut64)simm;
					try_emit_riscv64_reg_pairs(ctx, regs);
				}
			}
		} else if (cop == 1 && cf3 == 0) {
			// C.ADDI rd, imm6
			ut32 rd = (hw >> 7) & 0x1fU;
			ut32 uimm = (((hw >> 12) & 0x1U) << 5) | ((hw >> 2) & 0x1fU);
			st64 simm = rz_bits_sign_ext64(uimm, 6);
			if (rd == RUST_RISCV_REG_SP) {
				ZERO_FILL(slots);
			} else if (rd != 0) {
				if (has_hi[rd]) {
					ut64 target = hi_val[rd] + (ut64)simm;
					ut64 ref_pc = hi_pc[rd];
					has_hi[rd] = false;
					regs[rd] = (RustRegVal){ 0 };
					RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
					if (loc) {
						annotate_panic_location_ref(ctx, ref_pc, loc);
					}
					if (range_contains(&ctx->data_ranges, target, 1)) {
						regs[rd].has_ptr = true;
						regs[rd].ptr_val = target;
						regs[rd].ptr_pc = ref_pc;
						try_emit_riscv64_reg_pairs(ctx, regs);
					}
				} else {
					regs[rd] = (RustRegVal){ 0 };
				}
			}
		} else if (cop == 1 && cf3 == 1) {
			// C.ADDIW rd, imm6
			ut32 rd = (hw >> 7) & 0x1fU;
			if (rd != 0) {
				has_hi[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
				if (rd == RUST_RISCV_REG_SP) {
					ZERO_FILL(slots);
				}
			}
		} else if (cop == 1 && cf3 == 3) {
			ut32 rd = (hw >> 7) & 0x1fU;
			if (rd == RUST_RISCV_REG_SP) {
				ZERO_FILL(slots);
			} else if (rd != 0) {
				// C.LUI rd, imm6
				ut32 uimm = (((hw >> 12) & 0x1U) << 5) | ((hw >> 2) & 0x1fU);
				ut64 imm = (ut64)rz_bits_sign_ext64(uimm, 6) << 12;
				hi_val[rd] = imm;
				hi_pc[rd] = pc;
				has_hi[rd] = true;
				regs[rd] = (RustRegVal){ 0 };
			}
		} else if (cop == 1 && cf3 == 4) {
			// C.SRLI / C.SRAI / C.ANDI / C.SUB / C.XOR / C.OR / C.AND / C.SUBW / C.ADDW
			ut32 rd = 8 + ((hw >> 7) & 0x7U);
			has_hi[rd] = false;
			regs[rd] = (RustRegVal){ 0 };
		} else if (cop == 2 && cf3 == 4) {
			ut32 rd = (hw >> 7) & 0x1fU;
			ut32 rs2 = (hw >> 2) & 0x1fU;
			bool bit12 = (hw >> 12) & 0x1U;
			if (!bit12 && rd != 0 && rs2 != 0) {
				// C.MV rd, rs2
				has_hi[rd] = has_hi[rs2];
				hi_val[rd] = hi_val[rs2];
				hi_pc[rd] = hi_pc[rs2];
				regs[rd] = regs[rs2];
				if (rd == RUST_RISCV_REG_SP) {
					ZERO_FILL(slots);
				} else {
					try_emit_riscv64_reg_pairs(ctx, regs);
				}
			} else if (rs2 == 0) {
				// C.JR / C.JALR / C.EBREAK
				try_emit_riscv64_reg_pairs(ctx, regs);
				flush_stack_str_pairs(ctx, slots);
				ZERO_FILL(regs);
				ZERO_FILL(has_hi);
				if (!bit12) {
					ZERO_FILL(slots);
				}
			} else if (rd != 0) {
				// C.ADD rd, rs2
				has_hi[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
				if (rd == RUST_RISCV_REG_SP) {
					ZERO_FILL(slots);
				}
			}
		} else if (cop == 2 && cf3 == 7) {
			// C.SDSP rs2, uimm(sp)
			ut32 rs2 = (hw >> 2) & 0x1fU;
			st64 disp = (st64)(((((hw >> 7) & 0x7U) << 3) | ((hw >> 10) & 0x7U)) << 3);
			if (regs[rs2].has_ptr) {
				stack_slot_record_ptr(slots, false, disp, regs[rs2].ptr_val, regs[rs2].ptr_pc);
				flush_stack_str_pairs(ctx, slots);
			} else if (regs[rs2].has_imm) {
				stack_slot_record_imm(slots, false, disp, regs[rs2].imm_val);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, false, disp);
			}
		} else if (cop == 1 && (cf3 == 5 || cf3 == 6 || cf3 == 7)) {
			// C.J / C.BEQZ / C.BNEZ
			try_emit_riscv64_reg_pairs(ctx, regs);
			flush_stack_str_pairs(ctx, slots);
			ZERO_FILL(regs);
			ZERO_FILL(has_hi);
			if (cf3 == 5) {
				ZERO_FILL(slots);
			}
		} else if (cop == 0 && (cf3 == 0 || cf3 == 2 || cf3 == 3)) {
			// C.ADDI4SPN / C.LW / C.LD
			if (hw != 0) {
				ut32 rd = 8 + ((hw >> 2) & 0x7U);
				has_hi[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
			}
		} else if (cop == 2 && (cf3 == 0 || cf3 == 2 || cf3 == 3)) {
			// C.SLLI / C.LWSP / C.LDSP
			ut32 rd = (hw >> 7) & 0x1fU;
			if (rd != 0) {
				has_hi[rd] = false;
				regs[rd] = (RustRegVal){ 0 };
				if (rd == RUST_RISCV_REG_SP) {
					ZERO_FILL(slots);
				}
			}
		}
		off += RUST_RISCV_INSN_MIN_SIZE;
	}
	try_emit_riscv64_reg_pairs(ctx, regs);
	flush_stack_str_pairs(ctx, slots);
}

static void scan_riscv64_code(RustRecoverCtx *ctx) {
	scan_exec_code_blocks(ctx, RUST_RISCV_MIN_BLOCK_SIZE, RUST_RISCV_MIN_BLOCK_SIZE,
		RUST_RISCV_INSN_MIN_SIZE, RUST_RISCV_SCAN_OVERLAP, scan_riscv64_block, scan_riscv64_block, NULL);
}

typedef struct {
	bool has_hi;
	ut64 hi_val;
	ut64 hi_pc;
	bool has_ptr;
	ut64 ptr_val;
	ut64 ptr_pc;
	bool has_imm;
	ut64 imm_val;
} RustPpc64RegVal;

static void try_emit_ppc64_reg_pairs(RustRecoverCtx *ctx, RustPpc64RegVal regs[RUST_PPC64_NUM_REGS]) {
	for (ut32 p = RUST_PPC64_REG_R3; p < RUST_PPC64_REG_R10; p++) {
		ut32 l = p + 1;
		if (regs[p].has_ptr && regs[l].has_imm &&
			regs[l].imm_val >= RUST_MIN_CODE_STR_LEN &&
			regs[l].imm_val <= RUST_MAX_STRING_SIZE &&
			register_rust_string(ctx, regs[p].ptr_val, regs[l].imm_val,
				regs[p].ptr_pc, true, true)) {
			regs[p].has_ptr = false;
			regs[l].has_imm = false;
		}
	}
}

static ut64 ppc64_detect_default_toc(const RustRecoverCtx *ctx) {
	const RzPVector /*<RzBinSection *>*/ *sections = rz_bin_object_get_sections_all(ctx->obj);
	if (!sections) {
		return UT64_MAX;
	}
	ut64 toc_fallback = UT64_MAX;
	void **it;
	rz_pvector_foreach (sections, it) {
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || !sec->name) {
			continue;
		}
		if (RZ_STR_EQ(sec->name, ".got")) {
			ut64 base = rz_bin_object_addr_with_base(ctx->obj, sec->vaddr);
			if (!UT64_ADD_OVFCHK(base, RUST_PPC64_TOC_BIAS)) {
				return base + RUST_PPC64_TOC_BIAS;
			}
		} else if (toc_fallback == UT64_MAX && RZ_STR_EQ(sec->name, ".toc")) {
			ut64 base = rz_bin_object_addr_with_base(ctx->obj, sec->vaddr);
			if (!UT64_ADD_OVFCHK(base, RUST_PPC64_TOC_BIAS)) {
				toc_fallback = base + RUST_PPC64_TOC_BIAS;
			}
		}
	}
	return toc_fallback;
}

static bool ppc64_op31_writes_ra(ut32 xo) {
	switch (xo) {
	case 24: // slw
	case 26: // cntlzw
	case 27: // sld
	case 28: // and
	case 58: // cntlzd
	case 60: // andc
	case 122: // popcntb
	case 124: // nor
	case 284: // eqv
	case 316: // xor
	case 378: // popcntw
	case 412: // orc
	case 444: // or
	case 476: // nand
	case 506: // popcntd
	case 508: // cmpb
	case 536: // srw
	case 539: // srd
	case 792: // sraw
	case 794: // srad
	case 824: // srawi
	case 826: // sradi (sh[5]=0)
	case 827: // sradi (sh[5]=1)
	case 922: // extsh
	case 954: // extsb
	case 986: // extsw
		return true;
	default:
		return false;
	}
}

static void scan_ppc64_block(RustRecoverCtx *ctx, ut64 base_va, const ut8 *buf, size_t len, void *user) {
	ut64 default_toc = user ? *(const ut64 *)user : UT64_MAX;
	RustPpc64RegVal regs[RUST_PPC64_NUM_REGS] = { 0 };
	RustStackSlot slots[RUST_TRACK_STACK_SLOTS] = { 0 };
	bool has_toc = default_toc != UT64_MAX;
	ut64 toc_base = default_toc;
	bool has_toc_pending = false;
	ut64 toc_pending = 0;

	for (size_t off = 0; off + RUST_PPC64_INSN_SIZE <= len; off += RUST_PPC64_INSN_SIZE) {
		if ((off & RUST_ARM64_INTR_CHECK_MSK) == 0 && rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 pc = base_va + off;
		ut32 insn = rz_read_ble32(buf + off, ctx->big_endian);
		ut32 op = (insn >> 26) & RUST_PPC64_OP_MASK;
		ut32 rd = (insn >> 21) & RUST_PPC64_REG_MASK;
		ut32 ra = (insn >> 16) & RUST_PPC64_REG_MASK;
		st16 simm16 = (st16)(insn & RUST_PPC64_IMM16_MASK);
		ut16 uimm16 = (ut16)(insn & RUST_PPC64_IMM16_MASK);

		if (op == RUST_PPC64_OP_ADDIS) {
			// ADDIS rD, rA, simm16 (LIS when rA == 0)
			ut64 hi_off = ((ut64)(st64)simm16) << 16;
			if (rd == RUST_PPC64_REG_TOC && ra == RUST_PPC64_REG_R12) {
				toc_pending = pc + hi_off;
				has_toc_pending = true;
			} else if (ra == 0) {
				regs[rd] = (RustPpc64RegVal){
					.has_hi = true,
					.hi_val = hi_off,
					.hi_pc = pc,
				};
			} else if (ra == RUST_PPC64_REG_TOC && has_toc) {
				regs[rd] = (RustPpc64RegVal){
					.has_hi = true,
					.hi_val = toc_base + hi_off,
					.hi_pc = pc,
				};
			} else {
				regs[rd] = (RustPpc64RegVal){ 0 };
			}
			if (rd == RUST_PPC64_REG_SP) {
				ZERO_FILL(slots);
			}
		} else if (op == RUST_PPC64_OP_ADDI) {
			// ADDI rD, rA, simm16 (LI when rA == 0)
			if (rd == RUST_PPC64_REG_TOC && ra == RUST_PPC64_REG_TOC && has_toc_pending) {
				toc_base = toc_pending + (ut64)(st64)simm16;
				has_toc = true;
				has_toc_pending = false;
			} else if (ra == 0) {
				regs[rd] = (RustPpc64RegVal){ 0 };
				if (rd == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				} else if (simm16 >= RUST_MIN_CODE_STR_LEN && simm16 <= RUST_MAX_STRING_SIZE) {
					regs[rd].has_imm = true;
					regs[rd].imm_val = (ut64)simm16;
					try_emit_ppc64_reg_pairs(ctx, regs);
				}
			} else if (regs[ra].has_hi || (ra == RUST_PPC64_REG_TOC && has_toc)) {
				ut64 base = regs[ra].has_hi ? regs[ra].hi_val : toc_base;
				ut64 ref_pc = regs[ra].has_hi ? regs[ra].hi_pc : pc;
				ut64 target = base + (ut64)(st64)simm16;
				regs[rd] = (RustPpc64RegVal){ 0 };
				if (rd == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				} else {
					RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
					if (loc) {
						annotate_panic_location_ref(ctx, ref_pc, loc);
					}
					if (range_contains(&ctx->data_ranges, target, 1)) {
						regs[rd].has_ptr = true;
						regs[rd].ptr_val = target;
						regs[rd].ptr_pc = ref_pc;
						try_emit_ppc64_reg_pairs(ctx, regs);
					}
				}
			} else {
				regs[rd] = (RustPpc64RegVal){ 0 };
				if (rd == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				}
			}
		} else if (op == RUST_PPC64_OP_ORI) {
			// ORI rA, rS, uimm16 (rd field is rS, ra field is rA)
			if (regs[rd].has_hi) {
				ut64 target = regs[rd].hi_val | uimm16;
				ut64 ref_pc = regs[rd].hi_pc;
				regs[ra] = (RustPpc64RegVal){ 0 };
				if (ra == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				} else {
					RzCoreRustPanicLoc *loc = ht_up_find(ctx->loc_by_addr, target, NULL);
					if (loc) {
						annotate_panic_location_ref(ctx, ref_pc, loc);
					}
					if (range_contains(&ctx->data_ranges, target, 1)) {
						regs[ra].has_ptr = true;
						regs[ra].ptr_val = target;
						regs[ra].ptr_pc = ref_pc;
						try_emit_ppc64_reg_pairs(ctx, regs);
					}
				}
			} else if (!(rd == 0 && ra == 0 && uimm16 == 0)) {
				regs[ra] = (RustPpc64RegVal){ 0 };
				if (ra == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				}
			}
		} else if ((insn & RUST_PPC64_OR_MASK) == RUST_PPC64_OR_OP) {
			// OR rA, rS, rB (MR rA, rS when rS == rB)
			ut32 rb = (insn >> 11) & RUST_PPC64_REG_MASK;
			if (rd == rb) {
				regs[ra] = regs[rd];
				if (ra == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				} else {
					try_emit_ppc64_reg_pairs(ctx, regs);
				}
			} else {
				regs[ra] = (RustPpc64RegVal){ 0 };
				if (ra == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				}
			}
		} else if ((insn & RUST_PPC64_STD_SP_MASK) == RUST_PPC64_STD_SP_OP) {
			// STD rS, ds(r1)
			st64 disp = (st64)(st16)(insn & RUST_PPC64_DS_MASK);
			if (regs[rd].has_ptr) {
				stack_slot_record_ptr(slots, false, disp, regs[rd].ptr_val, regs[rd].ptr_pc);
				flush_stack_str_pairs(ctx, slots);
			} else if (regs[rd].has_imm) {
				stack_slot_record_imm(slots, false, disp, regs[rd].imm_val);
				flush_stack_str_pairs(ctx, slots);
			} else {
				stack_slot_clear(slots, false, disp);
			}
		} else if ((insn & RUST_PPC64_STD_SP_MASK) == RUST_PPC64_STDU_SP_OP) {
			// STDU rS, ds(r1) updates stack pointer r1
			ZERO_FILL(slots);
		} else if (op == RUST_PPC64_OP_B || op == RUST_PPC64_OP_BC || op == RUST_PPC64_OP_B_EXT) {
			// B / BL / BC / BLR / BCTR
			try_emit_ppc64_reg_pairs(ctx, regs);
			flush_stack_str_pairs(ctx, slots);
			ZERO_FILL(regs);
			has_toc_pending = false;
			if (op == RUST_PPC64_OP_B_EXT || (op == RUST_PPC64_OP_B && (insn & 0x1U) == 0)) {
				ZERO_FILL(slots);
			}
		} else if (op == RUST_PPC64_OP_EXT31) {
			// X/XO-form ALU, logical/shift, and indexed loads/stores
			ut32 xo = (insn >> 1) & RUST_PPC64_XO_MASK;
			if (xo == 0U || xo == 4U || xo == 32U || xo == 68U || xo == 144U ||
				xo == 149U || xo == 150U || xo == 151U || xo == 214U || xo == 215U ||
				xo == 407U || xo == 467U || xo == 598U) {
				// cmp / cmpl / tw / td / mtcrf / mtspr / sync / non-update indexed stores
			} else if (xo == 181U || xo == 183U || xo == 247U || xo == 439U ||
				ppc64_op31_writes_ra(xo)) {
				regs[ra] = (RustPpc64RegVal){ 0 };
				if (ra == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				}
			} else {
				regs[rd] = (RustPpc64RegVal){ 0 };
				if (rd == RUST_PPC64_REG_SP) {
					ZERO_FILL(slots);
				}
			}
		} else if (op == RUST_PPC64_OP_RLWINM || (op >= RUST_PPC64_OP_ORIS && op <= RUST_PPC64_OP_ANDIS) ||
			op == RUST_PPC64_OP_RLD) {
			// RLWINM / ORIS / XORI / XORIS / ANDI. / ANDIS. / RLDICL / RLDICR write rA
			regs[ra] = (RustPpc64RegVal){ 0 };
			if (ra == RUST_PPC64_REG_SP) {
				ZERO_FILL(slots);
			}
		} else if (op == RUST_PPC64_OP_MULLI || op == RUST_PPC64_OP_SUBFIC ||
			op == RUST_PPC64_OP_ADDIC || op == RUST_PPC64_OP_ADDIC_DOT ||
			op == RUST_PPC64_OP_LWZ || op == RUST_PPC64_OP_LWZU ||
			op == RUST_PPC64_OP_LBZ || op == RUST_PPC64_OP_LBZU ||
			op == RUST_PPC64_OP_LHZ || op == RUST_PPC64_OP_LHZU ||
			op == RUST_PPC64_OP_LHA || op == RUST_PPC64_OP_LHAU || op == RUST_PPC64_OP_LD) {
			// MULLI / SUBFIC / ADDIC[.] / LWZ[U] / LBZ[U] / LHZ[U] / LHA[U] / LD[U] write rD
			regs[rd] = (RustPpc64RegVal){ 0 };
			if (rd == RUST_PPC64_REG_SP ||
				((op == RUST_PPC64_OP_LWZU || op == RUST_PPC64_OP_LBZU ||
					 op == RUST_PPC64_OP_LHZU || op == RUST_PPC64_OP_LHAU ||
					 (op == RUST_PPC64_OP_LD && (insn & 0x3U) == 1U)) &&
					ra == RUST_PPC64_REG_SP)) {
				ZERO_FILL(slots);
			}
		}
	}
	try_emit_ppc64_reg_pairs(ctx, regs);
	flush_stack_str_pairs(ctx, slots);
}

static void scan_ppc64_code(RustRecoverCtx *ctx) {
	ut64 default_toc = ppc64_detect_default_toc(ctx);
	scan_exec_code_blocks(ctx, RUST_PPC64_MIN_BLOCK_SIZE, RUST_PPC64_MIN_BLOCK_SIZE,
		RUST_PPC64_INSN_SIZE, RUST_PPC64_SCAN_OVERLAP, scan_ppc64_block, scan_ppc64_block, &default_toc);
}

static void collect_rust_user_functions(RustRecoverCtx *ctx) {
	if (rz_vector_empty(&ctx->user_loc_xrefs)) {
		return;
	}
	RzSetU *seen_fcns = rz_set_u_new();
	if (!seen_fcns) {
		return;
	}
	RustUserLocXref *ux;
	rz_vector_foreach (&ctx->user_loc_xrefs, ux) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		RzList /*<RzAnalysisFunction *>*/ *fcns = rz_analysis_get_functions_in(ctx->core->analysis, ux->pc);
		if (!fcns) {
			continue;
		}
		RzListIter *it;
		RzAnalysisFunction *fcn;
		rz_list_foreach (fcns, it, fcn) {
			if (!fcn || rz_set_u_contains(seen_fcns, fcn->addr)) {
				continue;
			}
			RzCoreRustUserFcn *uf = RZ_NEW0(RzCoreRustUserFcn);
			if (!uf) {
				continue;
			}
			uf->addr = fcn->addr;
			uf->name = rz_str_dup(fcn->name ? fcn->name : "");
			uf->file = rz_str_dup(ux->file);
			if (!uf->name || !uf->file || !rz_pvector_push(ctx->info->user_functions, uf)) {
				rust_user_fcn_free(uf);
				continue;
			}
			rz_set_u_add(seen_fcns, fcn->addr);
		}
		rz_list_free(fcns);
	}
	rz_set_u_free(seen_fcns);
	rz_pvector_sort(ctx->info->user_functions, (RzPVectorComparator)compare_user_fcn_addr, NULL);
}

static void recover_rust_code_strings(RustRecoverCtx *ctx) {
	const char *asm_arch = rz_config_get_string(ctx->core->config, "asm.arch");
	if (RZ_STR_ISEMPTY(asm_arch)) {
		return;
	}
	if (ctx->bits == 64) {
		if (RZ_STR_EQ(asm_arch, "x86")) {
			RzVector /*<RustMemRange>*/ covered;
			rz_vector_init(&covered, sizeof(RustMemRange), NULL, NULL);
			scan_x64_analyzed_fcns(ctx, &covered);
			RzVector /*<RustMemRange>*/ uncovered;
			rz_vector_init(&uncovered, sizeof(RustMemRange), NULL, NULL);
			build_uncovered_exec_ranges(&ctx->exec_ranges, &covered, &uncovered);
			rz_vector_fini(&covered);
			if (!rz_vector_empty(&uncovered)) {
				scan_x64_exec_sections_fast(ctx, &uncovered);
			}
			rz_vector_fini(&uncovered);
		} else if (RZ_STR_EQ(asm_arch, "arm")) {
			scan_arm64_code(ctx);
		} else if (RZ_STR_EQ(asm_arch, "riscv")) {
			scan_riscv64_code(ctx);
		} else if (RZ_STR_EQ(asm_arch, "ppc")) {
			scan_ppc64_code(ctx);
		}
	} else if (ctx->bits == 32) {
		if (RZ_STR_EQ(asm_arch, "x86")) {
			scan_x86_32_code(ctx);
		} else if (RZ_STR_EQ(asm_arch, "arm")) {
			scan_arm32_code(ctx);
		}
	}
}

/**
 * \brief Frees an \ref RzCoreRustInfo structure and all owned collections.
 * \param info Structure to free (NULL-safe)
 */
RZ_API void rz_core_rust_info_free(RZ_NULLABLE RzCoreRustInfo *info) {
	if (!info) {
		return;
	}
	rz_pvector_free(info->panic_locs);
	rz_pvector_free(info->user_functions);
	rz_pvector_free(info->crates);
	rz_pvector_free(info->user_files);
	rz_pvector_free(info->source_files);
	free(info);
}

/**
 * \brief Recovers Rust `&str` literals, `core::panic::Location` entries, Cargo crates,
 *        user `.rs` source files, and user `main` via `std::rt::lang_start`.
 *
 * \param core RzCore pointer
 * \return Owned \ref RzCoreRustInfo summary, or NULL on error
 */
RZ_API RZ_OWN RzCoreRustInfo *rz_core_analysis_recover_rust_metadata(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->io && core->analysis && core->rasm, NULL);
	RzBin *bin = rz_core_get_bin(core);
	rz_return_val_if_fail(bin, NULL);

	RzBinObject *obj = rz_bin_cur_object(bin);
	if (!obj) {
		return NULL;
	}

	RzCoreRustInfo *info = RZ_NEW0(RzCoreRustInfo);
	if (!info) {
		return NULL;
	}
	info->main_addr = UT64_MAX;
	info->lang_start_addr = UT64_MAX;
	info->panic_locs = rz_pvector_new((RzPVectorFree)rust_panic_loc_free);
	info->user_functions = rz_pvector_new((RzPVectorFree)rust_user_fcn_free);
	info->crates = rz_pvector_new(free);
	info->user_files = rz_pvector_new(free);
	info->source_files = rz_pvector_new(free);
	if (!info->panic_locs || !info->user_functions || !info->crates ||
		!info->user_files || !info->source_files) {
		rz_core_rust_info_free(info);
		return NULL;
	}

	RustRecoverCtx ctx = { 0 };
	ctx.core = core;
	ctx.obj = obj;
	ctx.info = info;
	ctx.bits = rz_analysis_get_address_bits(core->analysis);
	ctx.word_size = ctx.bits / 8;
	ctx.big_endian = rz_asm_is_big_endian_set(core->rasm);
	ctx.is_pe = obj->info && obj->info->rclass && RZ_STR_EQ(obj->info->rclass, "pe");
	ctx.pe_baddr = ctx.is_pe ? rz_bin_get_baddr(bin) : UT64_MAX;
	rz_vector_init(&ctx.data_ranges, sizeof(RustMemRange), NULL, NULL);
	rz_vector_init(&ctx.exec_ranges, sizeof(RustMemRange), NULL, NULL);
	rz_vector_init(&ctx.loc_xref_pcs, sizeof(ut64), NULL, NULL);
	rz_vector_init(&ctx.user_loc_xrefs, sizeof(RustUserLocXref), NULL, NULL);
	ctx.seen_strings = rz_set_u_new();
	ctx.seen_loc_xrefs = rz_set_u_new();
	ctx.seen_crates = rz_set_s_new(HT_STR_DUP);
	ctx.seen_user_files = rz_set_s_new(HT_STR_DUP);
	ctx.seen_source_files = rz_set_s_new(HT_STR_DUP);
	ctx.loc_by_addr = ht_up_new(NULL, NULL);

	if (!ctx.seen_strings || !ctx.seen_loc_xrefs ||
		!ctx.seen_crates || !ctx.seen_user_files || !ctx.seen_source_files ||
		!ctx.loc_by_addr) {
		rz_core_rust_info_free(info);
		info = NULL;
		goto cleanup;
	}
	if (ctx.bits != 32 && ctx.bits != 64) {
		goto cleanup;
	}

	collect_memory_ranges(&ctx);
	if (rz_vector_empty(&ctx.data_ranges) && rz_vector_empty(&ctx.exec_ranges)) {
		goto cleanup;
	}
	ctx.has_relocs = !rz_vector_empty(&ctx.data_ranges) && detect_data_relocs(&ctx);

	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (!rz_vector_empty(&ctx.data_ranges)) {
		recover_rust_panic_locations_and_data_strings(&ctx);
		if (!rz_interrupt_is_breaked(core->intr)) {
			recover_rust_code_strings(&ctx);
		}
	}
	if (!rz_interrupt_is_breaked(core->intr)) {
		recover_rust_main(&ctx);
	}
	if (!rz_interrupt_is_breaked(core->intr)) {
		propagate_rust_panic_noreturn(&ctx);
	}
	if (!rz_interrupt_is_breaked(core->intr)) {
		collect_rust_user_functions(&ctx);
	}
	rz_interrupt_break_pop(core->intr);

	rz_pvector_sort(info->crates, (RzPVectorComparator)compare_str_ptr, NULL);
	rz_pvector_sort(info->user_files, (RzPVectorComparator)compare_str_ptr, NULL);
	rz_pvector_sort(info->source_files, (RzPVectorComparator)compare_str_ptr, NULL);

cleanup:
	rz_vector_fini(&ctx.data_ranges);
	rz_vector_fini(&ctx.exec_ranges);
	rz_vector_fini(&ctx.loc_xref_pcs);
	rz_vector_fini(&ctx.user_loc_xrefs);
	rz_set_u_free(ctx.seen_strings);
	rz_set_u_free(ctx.seen_loc_xrefs);
	rz_set_s_free(ctx.seen_crates);
	rz_set_s_free(ctx.seen_user_files);
	rz_set_s_free(ctx.seen_source_files);
	ht_up_free(ctx.loc_by_addr);
	free(ctx.raw_buf);
	free(ctx.flag_buf);
	return info;
}

/**
 * \brief Recovers Rust strings and metadata and returns the number of registered strings.
 * \param core RzCore pointer
 * \return Number of recovered Rust strings
 */
RZ_API ut32 rz_core_analysis_resolve_rust_strings(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && rz_core_get_bin(core) && core->io && core->analysis && core->rasm, 0);
	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	if (!info) {
		return 0;
	}
	ut32 count = info->strings_recovered;
	rz_core_rust_info_free(info);
	return count;
}
