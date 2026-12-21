// SPDX-FileCopyrightText: 2020 HoundThe <cgkajm@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_analysis.h>
#include <rz_util.h>
#include <rz_util/rz_graph_drawable.h>
#include "minunit.h"

bool test_inherit_graph_creation() {
	RzCore *core = rz_core_new();
	rz_core_cmd0(core, "ac A");
	rz_core_cmd0(core, "ac B");
	rz_core_cmd0(core, "ac C");
	rz_core_cmd0(core, "ac D");
	rz_core_cmd0(core, "acb B A");
	rz_core_cmd0(core, "acb C A");
	rz_core_cmd0(core, "acb D B");
	rz_core_cmd0(core, "acb D C");
	RzGraph *graph = rz_analysis_class_get_inheritance_graph(core->analysis);
	mu_assert_notnull(graph, "Couldn't create the graph");
	mu_assert_eq(rz_graph_count_nodes(graph), 4, "Wrong node count");

	RzIterator iter = (RzIterator){ 0 };
	mu_assert_true(rz_graph_get_nodes(graph, &iter), "get_nodes iterator");
	RzGraphNode *node;
	int i = 0;
	rz_iterator_foreach(&iter, node) {
		const RzGraphNodeInfo *info = rz_graph_node_get_data(node);
		switch (i++) {
		case 0:
			mu_assert_streq(info->def.title, "A", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 2, "Wrong node out-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter A");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "B", "Wrong node name");
						break;
					case 1:
						mu_assert_streq(out_info->def.title, "C", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 1:
			mu_assert_streq(info->def.title, "B", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 1, "Wrong node out-nodes");
			mu_assert_eq(rz_graph_in_degree(graph, node), 1, "Wrong node in-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter B");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "D", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 2:
			mu_assert_streq(info->def.title, "C", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 1, "Wrong node out-nodes");
			mu_assert_eq(rz_graph_in_degree(graph, node), 1, "Wrong node in-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter C");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "D", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 3:
			mu_assert_streq(info->def.title, "D", "Wrong node name");
			mu_assert_eq(rz_graph_in_degree(graph, node), 2, "Wrong node in-nodes");
			break;
		default:
			break;
		}
	}
	rz_iterator_fini(&iter);

	rz_core_free(core);
	rz_graph_free(graph);
	mu_end;
}

bool test_inherit_graph_formats(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_cmd0(core, "ac BaseA");
	rz_core_cmd0(core, "ac BaseB");
	rz_core_cmd0(core, "ac Derived");
	rz_core_cmd0(core, "acb Derived BaseA 0");
	rz_core_cmd0(core, "acb Derived BaseB 16");

	char *dot = rz_core_cmd_str(core, "acgd");
	mu_assert_notnull(dot, "acgd output");
	mu_assert_true(strstr(dot, "digraph code {") != NULL, "DOT header");
	mu_assert_true(strstr(dot, "BaseA") != NULL && strstr(dot, "Derived") != NULL, "DOT nodes");
	free(dot);

	char *json = rz_core_cmd_str(core, "acgj");
	mu_assert_notnull(json, "acgj output");
	mu_assert_true(strstr(json, "\"nodes\"") != NULL && strstr(json, "\"BaseB\"") != NULL, "JSON nodes");
	free(json);

	char *gml = rz_core_cmd_str(core, "acgg");
	mu_assert_notnull(gml, "acgg output");
	mu_assert_true(strstr(gml, "graph\n[") != NULL && strstr(gml, "Derived") != NULL, "GML graph");
	free(gml);

	char *cmds = rz_core_cmd_str(core, "acg*");
	mu_assert_notnull(cmds, "acg* output");
	mu_assert_true(strstr(cmds, "agn ") != NULL && strstr(cmds, "age ") != NULL, "Rizin graph cmds");
	free(cmds);

	char *sub_dot = rz_core_cmd_str(core, "acgd BaseA");
	mu_assert_notnull(sub_dot, "acgd BaseA subgraph");
	mu_assert_true(strstr(sub_dot, "BaseA") != NULL && strstr(sub_dot, "Derived") != NULL, "subgraph contains ancestor/descendant");
	mu_assert_true(strstr(sub_dot, "BaseB") == NULL, "subgraph excludes unrelated sibling BaseB");
	free(sub_dot);

	/* Non-agraph formats must not clobber core->graph->is_il. */
	core->graph->is_il = true;
	char *dot_keep = rz_core_cmd_str(core, "acgd");
	mu_assert_notnull(dot_keep, "acgd with is_il");
	mu_assert_true(core->graph->is_il, "acgd preserves core->graph->is_il");
	free(dot_keep);

	/* Stale core->graph->is_il (e.g. after agI) must be cleared before acgk/acgv. */
	core->graph->is_il = true;
	char *sdb = rz_core_cmd_str(core, "acgk");
	mu_assert_notnull(sdb, "acgk output");
	mu_assert_false(core->graph->is_il, "acgk clears core->graph->is_il");
	mu_assert_true(strstr(sdb, "agraph.nodes=") != NULL, "SDB contains agraph.nodes");
	mu_assert_true(strstr(sdb, "BaseA") != NULL && strstr(sdb, "BaseB") != NULL && strstr(sdb, "Derived") != NULL, "SDB nodes");
	free(sdb);

	rz_config_set_b(core->config, "scr.interactive", false);
	core->graph->is_il = true;
	char *visual = rz_core_cmd_str(core, "acgv");
	mu_assert_notnull(visual, "acgv non-interactive output");
	mu_assert_false(core->graph->is_il, "acgv clears core->graph->is_il");
	free(visual);

	const char *missing_cmds[] = { "acgd Missing", "acgj Missing", "acgg Missing", "acg* Missing", "acgk Missing", "acgv Missing" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(missing_cmds); i++) {
		char *out = rz_core_cmd_str(core, missing_cmds[i]);
		bool is_null = out == NULL;
		free(out);
		mu_assert_true(is_null, "missing class returns NULL");
		mu_assert_neq(rz_core_cmd0(core, missing_cmds[i]), 0, "missing class returns error");
	}

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_inherit_graph_creation);
	mu_run_test(test_inherit_graph_formats);
	return tests_passed != tests_run;
}

mu_main(all_tests)
