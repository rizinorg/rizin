// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_parse.h>
#include "minunit.h"

static bool check_pseudo(RzParse *p, const char *asm_str, const char *expected) {
	char *out = rz_parse_pseudocode(p, asm_str);
	mu_assert_notnull(out, "rz_parse_pseudocode returned NULL");
	mu_assert_streq_free(out, expected, asm_str);
	return true;
}

bool test_java_pseudo_direct_ops(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	mu_assert_true(rz_parse_use(p, "java.pseudo"), "select java.pseudo");

	mu_assert_true(check_pseudo(p, "nop", ""), "nop");
	mu_assert_true(check_pseudo(p, "aconst_null", "push(null)"), "aconst_null");
	mu_assert_true(check_pseudo(p, "iconst_m1", "push(-1)"), "iconst_m1");
	mu_assert_true(check_pseudo(p, "iconst_5", "push(5)"), "iconst_5");
	mu_assert_true(check_pseudo(p, "lconst_1", "push(1L)"), "lconst_1");
	mu_assert_true(check_pseudo(p, "aload_0", "push(local[0])"), "aload_0");
	mu_assert_true(check_pseudo(p, "istore_2", "local[2] = pop()"), "istore_2");
	mu_assert_true(check_pseudo(p, "baload", "push((byte)array[index])"), "baload");
	mu_assert_true(check_pseudo(p, "aastore", "array[index] = pop()"), "aastore");
	mu_assert_true(check_pseudo(p, "dup", "dup()"), "dup");
	mu_assert_true(check_pseudo(p, "iadd", "push(a + b)"), "iadd");
	mu_assert_true(check_pseudo(p, "ixor", "push(a ^ b)"), "ixor");
	mu_assert_true(check_pseudo(p, "iushr", "push(a >>> b)"), "iushr");
	mu_assert_true(check_pseudo(p, "i2b", "push((byte)pop())"), "i2b");
	mu_assert_true(check_pseudo(p, "lcmp", "push(cmp(a, b))"), "lcmp");
	mu_assert_true(check_pseudo(p, "fcmpl", "push(cmpl(a, b))"), "fcmpl");
	mu_assert_true(check_pseudo(p, "fcmpg", "push(cmpg(a, b))"), "fcmpg");
	mu_assert_true(check_pseudo(p, "dcmpl", "push(cmpl(a, b))"), "dcmpl");
	mu_assert_true(check_pseudo(p, "dcmpg", "push(cmpg(a, b))"), "dcmpg");
	mu_assert_true(check_pseudo(p, "arraylength", "push(pop().length)"), "arraylength");
	mu_assert_true(check_pseudo(p, "athrow", "throw pop()"), "athrow");
	mu_assert_true(check_pseudo(p, "ireturn", "return pop()"), "ireturn");
	mu_assert_true(check_pseudo(p, "return", "return"), "return");

	rz_parse_free(p);
	mu_end;
}

bool test_java_pseudo_operand_ops(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	mu_assert_true(rz_parse_use(p, "java.pseudo"), "select java.pseudo");

	mu_assert_true(check_pseudo(p, "bipush 42", "push(42)"), "bipush");
	mu_assert_true(check_pseudo(p, "sipush -100", "push(-100)"), "sipush");
	mu_assert_true(check_pseudo(p, "ldc constant_pool.12", "push(constant_pool.12)"), "ldc preserves cp token");
	mu_assert_true(check_pseudo(p, "ldc_w constant_pool.300", "push(constant_pool.300)"), "ldc_w");
	mu_assert_true(check_pseudo(p, "ldc2_w constant_pool.301", "push(constant_pool.301)"), "ldc2_w");
	mu_assert_true(check_pseudo(p, "iload 4", "push(local[4])"), "iload");
	mu_assert_true(check_pseudo(p, "astore 7", "local[7] = pop()"), "astore");
	mu_assert_true(check_pseudo(p, "iinc 1 -1", "local[1] += -1"), "iinc");
	mu_assert_true(check_pseudo(p, "ifeq 0x20", "if (pop() == 0) goto 0x20"), "ifeq");
	mu_assert_true(check_pseudo(p, "if_icmplt 0x34", "if (a < b) goto 0x34"), "if_icmplt");
	mu_assert_true(check_pseudo(p, "ifnull 0x40", "if (pop() == null) goto 0x40"), "ifnull");
	mu_assert_true(check_pseudo(p, "goto 0x50", "goto 0x50"), "goto");
	mu_assert_true(check_pseudo(p, "tableswitch default: 0x18a", "switch (pop()) default: goto 0x18a"), "tableswitch");
	mu_assert_true(check_pseudo(p, "lookupswitch default: 0x200", "switch (pop()) default: goto 0x200"), "lookupswitch");
	mu_assert_true(check_pseudo(p, "case 3: goto 0x185", "case 3: goto 0x185"), "switch case");
	mu_assert_true(check_pseudo(p, "case -1: goto 0x10", "case -1: goto 0x10"), "negative switch case");
	mu_assert_true(check_pseudo(p, "getstatic constant_pool.2", "push(static constant_pool.2)"), "getstatic");
	mu_assert_true(check_pseudo(p, "putfield constant_pool.9", "obj.constant_pool.9 = pop()"), "putfield");
	mu_assert_true(check_pseudo(p, "invokevirtual constant_pool.4", "call constant_pool.4"), "invokevirtual");
	mu_assert_true(check_pseudo(p, "invokespecial constant_pool.1", "call special constant_pool.1"), "invokespecial");
	mu_assert_true(check_pseudo(p, "invokestatic constant_pool.8", "call static constant_pool.8"), "invokestatic");
	mu_assert_true(check_pseudo(p, "invokeinterface constant_pool.5 2", "call interface constant_pool.5 (argc=2)"), "invokeinterface");
	mu_assert_true(check_pseudo(p, "invokedynamic constant_pool.6 0", "call dynamic constant_pool.6"), "invokedynamic");
	mu_assert_true(check_pseudo(p, "new constant_pool.10", "push(new constant_pool.10)"), "new");
	mu_assert_true(check_pseudo(p, "newarray byte", "push(new byte[pop()])"), "newarray");
	mu_assert_true(check_pseudo(p, "multianewarray constant_pool.11 2", "push(new constant_pool.11[dims=2])"), "multianewarray");
	mu_assert_true(check_pseudo(p, "checkcast constant_pool.7", "checkcast(constant_pool.7)"), "checkcast");
	mu_assert_true(check_pseudo(p, "instanceof constant_pool.7", "push(pop() instanceof constant_pool.7)"), "instanceof");

	rz_parse_free(p);
	mu_end;
}

bool test_java_pseudo_negative_and_edge_cases(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	mu_assert_true(rz_parse_use(p, "java.pseudo"), "select java.pseudo");

	mu_assert_true(check_pseudo(p, "nop", ""), "nop");
	mu_assert_true(check_pseudo(p, "invalid", ""), "invalid");
	mu_assert_true(check_pseudo(p, "unknown_op 1 2", "asm(\"unknown_op 1 2\")"), "unknown op fallback");
	mu_assert_true(check_pseudo(p, "iinc 1", "local[1] += ?"), "missing operand placeholder");
	mu_assert_null(rz_parse_pseudocode(p, ""), "empty input returns NULL");

	rz_parse_free(p);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_java_pseudo_direct_ops);
	mu_run_test(test_java_pseudo_operand_ops);
	mu_run_test(test_java_pseudo_negative_and_edge_cases);
	return tests_passed != tests_run;
}

mu_main(all_tests)
