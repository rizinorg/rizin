; SPDX-FileCopyrightText: 2026 Ashish Kumar <15678ashishk@gmail.com>
; SPDX-License-Identifier: LGPL-3.0-only

; Tree-Sitter highlight queries for the Rizin rzshell language.

(arged_stmt command: (cmd_identifier) @function)
(help_stmt  command: (cmd_identifier) @function)
(arged_stmt command: (system_identifier) @function.builtin)

(help_stmt) @keyword

(double_quoted_arg) @string
(single_quoted_arg) @string

(cmd_substitution_arg "$(" @operator)
(cmd_substitution_arg ")"  @operator)
(cmd_substitution_arg "`"  @operator)

(pipe_stmt        "|"  @operator)
(html_enable_stmt "|H" @operator)
(html_disable_stmt "|" @operator)

(fdn_redirect_operator  ">"  @operator)
(fdn_append_operator    ">>" @operator)
(html_redirect_operator)     @operator
(html_append_operator)       @operator
(file_descriptor)            @number

(grep_stmt "~" @operator)
(grep_specifier_identifier) @string.special

(tmp_seek_op     "@ "   @keyword.modifier)
(tmp_blksz_op    "@!"   @keyword.modifier)
(tmp_fromto_op   "@("   @keyword.modifier)
(tmp_fromto_op   ")"    @keyword.modifier)
(tmp_arch_op     "@a:"  @keyword.modifier)
(tmp_bits_op     "@b:"  @keyword.modifier)
(tmp_nthi_op     "@B:"  @keyword.modifier)
(tmp_eval_op     "@e:"  @keyword.modifier)
(tmp_fs_op       "@F:"  @keyword.modifier)
(tmp_reli_op     "@i:"  @keyword.modifier)
(tmp_kuery_op    "@k:"  @keyword.modifier)
(tmp_fd_op       "@o:"  @keyword.modifier)
(tmp_reg_op      "@r:"  @keyword.modifier)
(tmp_file_op     "@f:"  @keyword.modifier)
(tmp_string_op   "@s:"  @keyword.modifier)
(tmp_value_op    "@v:"  @keyword.modifier)
(tmp_hex_op      "@x:"  @keyword.modifier)

(iter_file_lines_stmt             "@@."   @keyword.repeat)
(iter_offsets_stmt                "@@="   @keyword.repeat)
(iter_offsetssizes_stmt           "@@@="  @keyword.repeat)
(iter_hit_stmt                    "@@"    @keyword.repeat)
(iter_interpret_stmt              "@@c:"  @keyword.repeat)
(iter_interpret_offsetssizes_stmt "@@@c:" @keyword.repeat)
(iter_comment_stmt                "@@C"   @keyword.repeat)
(iter_dbta_stmt)   @keyword.repeat
(iter_dbtb_stmt)   @keyword.repeat
(iter_dbts_stmt)   @keyword.repeat
(iter_threads_stmt "@@t"  @keyword.repeat)
(iter_bbs_stmt     "@@b"  @keyword.repeat)
(iter_instrs_stmt  "@@i"  @keyword.repeat)
(iter_import_stmt  "@@ii" @keyword.repeat)
(iter_sections_stmt  "@@iS"  @keyword.repeat)
(iter_segments_stmt  "@@iSS" @keyword.repeat)
(iter_symbol_stmt    "@@is"  @keyword.repeat)
(iter_string_stmt    "@@iz"  @keyword.repeat)
(iter_flags_stmt     "@@f"   @keyword.repeat)
(iter_function_stmt  "@@F"   @keyword.repeat)
(iter_iomap_stmt     "@@om"  @keyword.repeat)
(iter_dbgmap_stmt    "@@dm"  @keyword.repeat)
(iter_register_stmt  "@@r"   @keyword.repeat)
(iter_step_stmt      "@@s:"  @keyword.repeat)

(repeat_stmt arg: (number) @number)

(macro_stmt  command: _ @keyword)
(macro_name) @function.macro