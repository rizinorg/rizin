// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <string.h>

#include <rz_core.h>
#include <rz_util.h>

#include "../core_private.h"
#include <rz_asm.h>
#include <rz_util/rz_print.h>
#include <rz_util/rz_strbuf.h>

// TODO: skip N first elements
// TODO: show only N elements of the list
// TODO: wrap index when out of boundaries
// TODO: Add support to show class fields too
// Segfaults - stack overflow, because of recursion

typedef enum {
	TUI_CLASS_MODE_NONE = ' ',
	TUI_CLASS_MODE_CLASSES = 'c',
	TUI_CLASS_MODE_FIELDS = 'f',
	TUI_CLASS_MODE_METHODS = 'm',
	TUI_CLASS_MODE_DETAILS = 'd',
} TuiClassMode;

static void *show_class(RzCore *core, TuiClassMode mode, int *idx, RzBinClass *_c, const char *grep, const RzPVector /*<RzBinClass *>*/ *vec) {
	bool show_color = rz_config_get_i(core->config, "scr.color");
	RzListIter *iter;
	RzBinClass *c, *cur = NULL;
	RzBinSymbol *m, *mur = NULL;
	RzBinClassField *f, *fur = NULL;
	int i = 0;
	int skip = *idx - 10;
	bool found = false;

	switch (mode) {
	case TUI_CLASS_MODE_CLASSES:
		rz_cons_printf(core->cons, "[hjkl_/Cfm]> classes:\n\n");
		void **vec_it;
		rz_pvector_foreach (vec, vec_it) {
			c = *vec_it;
			if (grep) {
				if (!rz_str_casestr(c->name, grep)) {
					i++;
					continue;
				}
			} else {
				if (*idx > 10) {
					skip--;
					if (skip > 0) {
						i++;
						continue;
					}
				}
			}
			if (show_color) {
				if (i == *idx) {
					const char *clr = Color_BLUE;
					rz_cons_printf(core->cons, Color_GREEN ">>" Color_RESET " %02d %s0x%08" PFMT64x Color_YELLOW "  %s\n" Color_RESET,
						i, clr, c->addr, c->name);
				} else {
					rz_cons_printf(core->cons, "-  %02d %s0x%08" PFMT64x Color_RESET "  %s\n",
						i, core->cons->context->pal.offset, c->addr, c->name);
				}
			} else {
				rz_cons_printf(core->cons, "%s %02d 0x%08" PFMT64x "  %s\n",
					(i == *idx) ? ">>" : "- ", i, c->addr, c->name);
			}
			if (i++ == *idx) {
				cur = c;
			}
			found = true;
		}
		if (!cur) {
			*idx = i - 1;
			if (!found) {
				return NULL;
			}
			//  rz_cons_clear00 ();
			return NULL; // show_class (core, mode, idx, _c, "", list);
		}
		return cur;
	case TUI_CLASS_MODE_FIELDS:
		// show fields
		rz_cons_printf(core->cons, "[hjkl_/cFm]> fields of %s:\n\n", _c->name);
		rz_list_foreach (_c->fields, iter, f) {
			const char *name = f->name;
			if (grep) {
				if (!rz_str_casestr(name, grep)) {
					i++;
					continue;
				}
			} else {
				if (*idx > 10) {
					skip--;
					if (skip > 0) {
						i++;
						continue;
					}
				}
			}

			char *mflags = rz_str_dup("");

			if (rz_str_startswith(name, _c->name)) {
				name += strlen(_c->name);
			}
			if (show_color) {
				if (i == *idx) {
					const char *clr = Color_BLUE;
					rz_cons_printf(core->cons, Color_GREEN ">>" Color_RESET " %02d %s0x%08" PFMT64x Color_YELLOW " %s %s\n" Color_RESET,
						i, clr, f->vaddr, mflags, name);
				} else {
					rz_cons_printf(core->cons, "-  %02d %s0x%08" PFMT64x Color_RESET " %s %s\n",
						i, core->cons->context->pal.offset, f->vaddr, mflags, name);
				}
			} else {
				rz_cons_printf(core->cons, "%s %02d 0x%08" PFMT64x " %s %s\n",
					(i == *idx) ? ">>" : "- ", i, f->vaddr, mflags, name);
			}

			RZ_FREE(mflags);

			if (i++ == *idx) {
				fur = f;
			}
		}
		if (!fur) {
			*idx = i - 1;
			if (rz_list_empty(_c->fields)) {
				return NULL;
			}
			// rz_cons_clear00 ();
			return NULL; // show_class (core, mode, idx, _c, grep, list);
		}
		return fur;
		break;
	case TUI_CLASS_MODE_METHODS:
		// show methods
		if (!_c) {
			eprintf("No class selected.\n");
			return mur;
		}
		rz_cons_printf(core->cons, "[hjkl_/cfM]> methods of %s\n\n", _c->name);
		rz_list_foreach (_c->methods, iter, m) {
			const char *name = m->dname ? m->dname : m->name;
			char *mflags;
			if (grep) {
				if (!rz_str_casestr(name, grep)) {
					i++;
					continue;
				}
			} else {
				if (*idx > 10) {
					skip--;
					if (skip > 0) {
						i++;
						continue;
					}
				}
			}

			mflags = rz_core_bin_method_flags_str(m->method_flags, RZ_OUTPUT_MODE_STANDARD);

			if (show_color) {
				if (rz_str_startswith(name, _c->name)) {
					name += strlen(_c->name);
				}
				if (i == *idx) {
					const char *clr = Color_BLUE;
					rz_cons_printf(core->cons, Color_GREEN ">>" Color_RESET " %02d %s0x%08" PFMT64x Color_YELLOW " %s %s\n" Color_RESET,
						i, clr, m->vaddr, mflags, name);
				} else {
					rz_cons_printf(core->cons, "-  %02d %s0x%08" PFMT64x Color_RESET " %s %s\n",
						i, core->cons->context->pal.offset, m->vaddr, mflags, name);
				}
			} else {
				rz_cons_printf(core->cons, "%s %02d 0x%08" PFMT64x " %s %s\n",
					(i == *idx) ? ">>" : "- ", i, m->vaddr, mflags, name);
			}

			RZ_FREE(mflags);

			if (i++ == *idx) {
				mur = m;
			}
		}
		if (!mur) {
			*idx = i - 1;
			if (rz_list_empty(_c->methods)) {
				return NULL;
			}
			// rz_cons_clear00 ();
			return NULL; // show_class (core, mode, idx, _c, grep, list);
		}
		return mur;
		break;

	default:
		break;
	}
	return NULL;
}

RZ_IPI int rz_core_visual_classes(RzCore *core) {
	int ch, index = 0;
	char cmd[1024];
	TuiClassMode mode = TUI_CLASS_MODE_CLASSES;
	RzBinClass *cur = NULL;
	RzBinSymbol *mur = NULL;
	RzBinClassField *fur = NULL;
	void *ptr;
	int oldcur = 0;
	char *grep = NULL;
	bool grepmode = false;
	RzLine *line = core->cons->line;
	RzBinObject *bin_obj = rz_bin_cur_object(core->bin);
	const RzPVector *vec = rz_bin_object_get_classes(bin_obj);
	if (!vec || rz_pvector_empty(vec)) {
		rz_cons_message(core->cons, "No Classes");
		return false;
	}
	for (;;) {
		int cols;
		rz_cons_clear00(core->cons);
		if (grepmode) {
			rz_cons_printf(core->cons, "Grep: %s\n", grep ? grep : "");
		}
		ptr = show_class(core, mode, &index, cur, grep, vec);
		switch (mode) {
		case TUI_CLASS_MODE_FIELDS:
			fur = (RzBinClassField *)ptr;
			break;
		case TUI_CLASS_MODE_METHODS:
			mur = (RzBinSymbol *)ptr;
			break;
		case TUI_CLASS_MODE_CLASSES:
			cur = (RzBinClass *)ptr;
			break;
		default:
			break;
		}

		/* update terminal size */
		(void)rz_cons_get_size(core->cons, &cols);
		rz_cons_visual_flush(core->cons);
		ch = rz_cons_readchar(core->cons);
		if (ch == -1 || ch == 4) {
			RZ_FREE(grep);
			return false;
		}

		if (grepmode) {
			switch (ch) {
			case 127:
				if (grep) {
					int len = strlen(grep);
					if (len < 1) {
						grepmode = false;
					} else {
						grep[len - 1] = 0;
					}
				}
				break;
			case ' ':
			case '\r':
			case '\n':
				RZ_FREE(grep);
				grepmode = false;
				break;
			default:
				grep = grep
					? rz_str_appendf(grep, "%c", ch)
					: rz_str_newf("%c", ch);
				break;
			}
			continue;
		}

		ch = rz_cons_arrow_to_hjkl(core->cons, ch); // get ESC+char, return 'hjkl' char
		switch (ch) {
		case 'C':
			rz_config_toggle(core->config, "scr.color");
			break;
		case '_':
			if (rz_core_visual_hudclasses(core)) {
				return true;
			}
			break;
		case 'J': index += 10; break;
		case 'j': index++; break;
		case 'k':
			if (--index < 0) {
				index = 0;
			}
			break;
		case 'K':
			index -= 10;
			if (index < 0) {
				index = 0;
			}
			break;
		case 'g':
			index = 0;
			break;
		case 'G':
			index = rz_pvector_len(vec) - 1;
			break;
		case 'i': {
			char *num = rz_cons_prompt(core->cons, "Index:", NULL);
			if (num) {
				index = atoi(num);
				free(num);
			}
		} break;
		case 'p':
			if (mode == TUI_CLASS_MODE_METHODS && mur) {
				rz_core_seek(core, mur->vaddr, true);
				rz_core_analysis_function_add(core, NULL, core->offset, false);
				rz_core_cmd0(core, "pdf~..");
			}
			break;
		case 'm': // methods
			mode = TUI_CLASS_MODE_METHODS;
			break;
		case 'f': // fields
			mode = TUI_CLASS_MODE_FIELDS;
			break;
		case 'h':
		case 127: // backspace
		case 'b': // back
		case 'Q':
		case 'c':
		case 'q':
			if (mode == TUI_CLASS_MODE_CLASSES) {
				return true;
			}
			mode = TUI_CLASS_MODE_CLASSES;
			index = oldcur;
			break;
		case '/':
			grepmode = true;
			break;
		case 'l':
		case ' ':
		case '\r':
		case '\n':
			if (mur && mode == TUI_CLASS_MODE_METHODS) {
				rz_core_seek(core, mur->vaddr, true);
				return true;
			}
			if (fur) {
				rz_core_seek(core, fur->vaddr, true);
				return true;
			}
			if (cur) {
				oldcur = index;
				index = 0;
				mode = TUI_CLASS_MODE_METHODS;
			}
			break;
		case '?':
			rz_cons_clear00(core->cons);
			rz_cons_printf(core->cons,
				"\nVF: Visual Classes help:\n\n"
				" q     - quit menu\n"
				" j/k   - down/up keys\n"
				" h/b   - go back\n"
				" g/G   - go first/last item\n"
				" i     - specify index\n"
				" /     - grep mode\n"
				" C     - toggle colors\n"
				" f     - show class fields\n"
				" m     - show class methods\n"
				" l/' ' - accept current selection\n"
				" p     - preview method disasm with less\n"
				" :     - enter command\n");
			rz_cons_flush(core->cons);
			rz_cons_any_key(core->cons, NULL);
			break;
		case ':':
			rz_cons_show_cursor(core->cons, true);
			rz_cons_set_raw(core->cons, 0);
			cmd[0] = '\0';
			rz_line_set_prompt(line, ":> ");
			if (rz_cons_fgets(core->cons, cmd, sizeof(cmd), 0, NULL) < 0) {
				cmd[0] = '\0';
			}
			// line[strlen(line)-1]='\0';
			rz_core_cmd(core, cmd, 1);
			rz_cons_set_raw(core->cons, 1);
			rz_cons_show_cursor(core->cons, false);
			if (cmd[0]) {
				rz_cons_any_key(core->cons, NULL);
			}
			// cons_gotoxy(0,0);
			rz_cons_clear(core->cons);
			break;
		}
	}
	return true;
}

static void analysis_class_print(RzCons *cons, RzAnalysis *analysis, const char *class_name) {
	RzVector *bases = rz_analysis_class_base_get_all(analysis, class_name);
	RzVector *vtables = rz_analysis_class_vtable_get_all(analysis, class_name);
	RzVector *methods = rz_analysis_class_method_get_all(analysis, class_name);

	rz_cons_print(cons, class_name);
	if (bases) {
		RzAnalysisBaseClass *base;
		bool first = true;
		rz_vector_foreach (bases, base) {
			if (first) {
				rz_cons_print(cons, ": ");
				first = false;
			} else {
				rz_cons_print(cons, ", ");
			}
			rz_cons_print(cons, base->class_name);
		}
		rz_vector_free(bases);
	}

	rz_cons_print(cons, "\n");

	if (vtables) {
		RzAnalysisVTable *vtable;
		rz_vector_foreach (vtables, vtable) {
			rz_cons_printf(cons, "  %2s vtable 0x%" PFMT64x " @ +0x%" PFMT64x " size:+0x%" PFMT64x "\n", vtable->id, vtable->addr, vtable->offset, vtable->size);
		}
		rz_vector_free(vtables);
	}

	rz_cons_print(cons, "\n");

	if (methods) {
		RzAnalysisMethod *meth;
		rz_vector_foreach (methods, meth) {
			rz_cons_printf(cons, "  %s @ 0x%" PFMT64x, meth->name, meth->addr);
			if (meth->vtable_offset >= 0) {
				rz_cons_printf(cons, " (vtable + 0x%" PFMT64x ")\n", (ut64)meth->vtable_offset);
			} else {
				rz_cons_print(cons, "\n");
			}
		}
		rz_vector_free(methods);
	}
}

static const char *show_analysis_classes(RzCore *core, TuiClassMode mode, int *idx, RzPVector /*<SdbKv *>*/ *classes, const char *class_name, const char *grep) {
	bool show_color = rz_config_get_i(core->config, "scr.color");
	const char *cur_class = NULL;
	size_t count = 0;
	void **iter;
	SdbKv *kv;

	rz_cons_printf(core->cons, "[hjkl_/Cfm]> analysis classes:\n\n");

	if (mode == TUI_CLASS_MODE_DETAILS && class_name) {
		analysis_class_print(core->cons, core->analysis, class_name);
		return class_name;
	}

	rz_pvector_foreach (classes, iter) {
		kv = *iter;
		const char *name = sdbkv_key(kv);
		if (!grep || !*grep || rz_str_casestr(name, grep)) {
			count++;
		}
	}

	if (!count) {
		rz_cons_printf(core->cons, "No matching classes.\n");
		return NULL;
	}

	if (*idx < 0) {
		*idx = 0;
	}
	if ((size_t)*idx >= count) {
		*idx = (int)(count - 1);
	}

	size_t start = *idx > 10 ? (size_t)(*idx - 10) : 0;
	size_t end = start + 21;
	if (end > count) {
		end = count;
	}

	size_t current = 0;
	rz_pvector_foreach (classes, iter) {
		kv = *iter;
		const char *name = sdbkv_key(kv);
		if (grep && *grep && !rz_str_casestr(name, grep)) {
			continue;
		}
		if (current >= start && current < end) {
			const char *pointer = "- ";
			const char *txt_clr = "";
			if (current == (size_t)*idx) {
				cur_class = name;
				if (show_color) {
					pointer = Color_GREEN ">>";
					txt_clr = Color_YELLOW;
				} else {
					pointer = ">>";
				}
			}
			if (show_color) {
				rz_cons_printf(core->cons, "%s" Color_RESET " %02zu %s%s\n"
					Color_RESET, pointer, current, txt_clr, name);
			} else {
				rz_cons_printf(core->cons, "%s %02zu %s\n", pointer, current, name);
			}
		}
		current++;
		if (current >= end) {
			break;
		}
	}

	return cur_class;
}
RZ_IPI int rz_core_visual_analysis_classes(RzCore *core) {
	int ch, index = 0;
	char command[1024];
	RzPVector *classes = rz_analysis_class_get_all(core->analysis, true);
	int oldcur = 0;
	TuiClassMode mode = TUI_CLASS_MODE_NONE;
	const char *class_name = "";
	char *grep = NULL;
	bool grepmode = false;
	RzLine *line = core->cons->line;
	if (!classes || rz_pvector_empty(classes)) {
    	rz_cons_message(core->cons, "No Classes");
    	rz_pvector_free(classes);
    	return false;
}

	for (;;) {
		int cols;
		rz_cons_clear00(core->cons);

		if (grepmode) {
			rz_cons_printf(core->cons, "Grep: %s_\n", grep ? grep : "");
		}
		class_name = show_analysis_classes(core, mode, &index, classes, class_name, grep);

		/* update terminal size */
		(void)rz_cons_get_size(core->cons, &cols);
		rz_cons_visual_flush(core->cons);
		ch = rz_cons_readchar(core->cons);
		if (ch == -1 || ch == 4) {
			goto cleanup;
		}

		if (grepmode) {
			switch (ch) {
			case 27:
				grepmode = false;
				break;
			case 127:
			case 8:
				if (grep && *grep) {
					grep[strlen(grep) - 1] = '\0';
					if (!*grep) RZ_FREE(grep);
				} else {
					grepmode = false;
				}
				index = 0;
				break;
			case '\r':
			case '\n':
				grepmode = false;
				break;
			default:
				if (ch >= 32 && ch < 127) {
					char *updated = grep ? rz_str_appendf(grep, "%c", ch) : rz_str_newf("%c", ch);
					if (updated) grep = updated;
					index = 0;
				}
				break;
			}
			continue;
		}

		ch = rz_cons_arrow_to_hjkl(core->cons, ch); // get ESC+char, return 'hjkl' char
		switch (ch) {
		case '/':
			grepmode = true;
			break;
		case 'C':
			rz_config_toggle(core->config, "scr.color");
			break;
		case 'J':
		case 'j':
		case 'k':
		case 'K':
		case 'g':
		case 'G': {
			size_t count = 0;
			void **iter;
			SdbKv *kv;
			rz_pvector_foreach (classes, iter) {
				kv = *iter;
				const char *name = sdbkv_key(kv);
				if (!grep || !*grep || rz_str_casestr(name, grep)) {
					count++;
				}
			}
			if (!count) {
				index = 0;
				break;
			}
			switch (ch) {
			case 'J':
				index = (size_t)index + 10 >= count ? (int)(count - 1) : index + 10;
				break;
			case 'j':
				index = ((size_t)index + 1) % count;
				break;
			case 'k':
				index = index > 0 ? index - 1 : (int)(count - 1);
				break;
			case 'K':
				index = index > 10 ? index - 10 : 0;
				break;
			case 'g':
				index = 0;
				break;
			case 'G':
				index = (int)(count - 1);
				break;
			}
			break;
		}
		case 'h':
		case 127: // backspace
		case 'b': // back
		case 'Q':
		case 'c':
		case 'q':
			if (mode == TUI_CLASS_MODE_NONE) {
				goto cleanup;
			}
			mode = TUI_CLASS_MODE_NONE;
			index = oldcur;
			break;
		case 'l':
		case ' ':
		case '\r':
		case '\n':
			if (class_name) {
				oldcur = index;
				mode = TUI_CLASS_MODE_DETAILS;
			}
			break;
		case '?':
			rz_cons_clear00(core->cons);
			rz_cons_printf(core->cons,
				"\nVF: Visual Classes help:\n\n"
				" q     - quit menu\n"
				" j/k   - down/up keys\n"
				" h/b   - go back\n"
				" g/G   - go first/last item\n"
				" /     - filter classes\n"
				" l/' ' - accept current selection\n"
				" :     - enter command and refresh\n");
			rz_cons_flush(core->cons);
			rz_cons_any_key(core->cons, NULL);
			break;
		case ':': {
			char *selected_name = class_name ? rz_str_dup(class_name) : NULL;
			rz_cons_show_cursor(core->cons, true);
			rz_cons_set_raw(core->cons, 0);
			command[0] = '\0';
			rz_line_set_prompt(line, ":> ");
			if (rz_cons_fgets(core->cons, command, sizeof(command), 0, NULL) < 0) {
				command[0] = '\0';
			}
			if (command[0]) {
				rz_core_cmd(core, command, 1);
			}
			rz_cons_set_raw(core->cons, 1);
			rz_cons_show_cursor(core->cons, false);
			if (command[0]) {
				rz_cons_any_key(core->cons, NULL);
			}

			RzPVector *updated = rz_analysis_class_get_all(core->analysis, true);
			if (updated) {
				rz_pvector_free(classes);
				classes = updated;
				index = 0;
				if (selected_name) {
					size_t visible = 0;
					void **iter;
					SdbKv *kv;
					rz_pvector_foreach (classes, iter) {
						kv = *iter;
						const char *name = sdbkv_key(kv);
						if (grep && *grep && !rz_str_casestr(name, grep)) {
							continue;
						}
						if (!strcmp(name, selected_name)) {
							index = (int)visible;
							break;
						}
						visible++;
					}
				}
			}
			RZ_FREE(selected_name);
			oldcur = index;
			mode = TUI_CLASS_MODE_NONE;
			class_name = NULL;
			rz_cons_clear(core->cons);
			break;
		}
		}
	}
cleanup:
	RZ_FREE(grep);
	rz_pvector_free(classes);
	return true;
}
