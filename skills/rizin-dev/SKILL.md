---
name: rizin-dev
description: >-
  Development workflow, testing, Codecov coverage, and pre-PR checks for the
  rizinorg/rizin repository. Use when developing or reviewing Rizin C/YAML/test
  changes, managing isolated git worktrees, selecting real rizin-testbins
  fixtures, running meson/rz-test/ASan/LSan/linters, or verifying local gcov -b
  patch coverage. Don't use for reverse engineering malware binaries with Rizin
  (use rizin-analysis instead).
license: LGPL-3.0-only
---

# Rizin Development Skill (`rizinorg/rizin`)

Workflow guide for contributing to `rizinorg/rizin`. Always verify details against live headers, `CONTRIBUTING.md`, `DEVELOPERS.md`, and `AGENTS.md`.

- Module map, `cmd_descs`, `bindgen-linter`, `librz/bin` design, and CI test details: [architecture-and-testing.md](references/architecture-and-testing.md)
- Worktree `subprojects/*` & `test/bins` symlink helper: [rizin_worktree_deps.py](scripts/rizin_worktree_deps.py)
- Local `gcov -b` diff coverage & Codecov PR audit script: [rizin_check_coverage.py](scripts/rizin_check_coverage.py)

---

## 1. Contribution & Scope Rules

1. **AI Policy (`CONTRIBUTING.md` & `AGENTS.md`)**:
   - **Never** use AI tools on issues labeled `good first issue`.
   - Every AI-assisted commit **must** end with `Co-authored-by agent: <AGENT_NAME>/<MODEL_NAME>` (`AGENTS.md` must never be edited).
   - Leave PR descriptions and review comments for the human contributor to write and edit by hand.
2. **Git Hygiene & Scope**:
   - Keep the main checkout on `dev`; work in isolated worktrees under `$MAIN/.worktrees/<slug>` (add `.worktrees/` to `.git/info/exclude`).
   - Always `git rebase origin/dev` and `git push --force-with-lease`. Never merge `dev` into a PR branch (merge commits inflate `pr_changes.diff` in `.github/workflows/leaks.yml`).
   - Keep each PR focused on one logical bug, feature, or subsystem.
3. **Code Style (`DEVELOPERS.md`)**:
   - Follow `DEVELOPERS.md` strictly: SPDX headers on new files, `snake_case`, no unexplained magic numbers (use named constants, `sizeof`, `RZ_ARRAY_SIZE`), Doxygen `/** \brief ... */` in `.c` files (trailing `///<` on struct members in `.h`), braces on all `if`/`while`, and `<= 100` columns.
   - Annotate pointer parameters/returns consistently across `.h` and `.c` (`RZ_OWN`, `RZ_BORROW`, `RZ_NONNULL`, `RZ_NULLABLE`, `RZ_OUT`, `RZ_INOUT`). Note that `const` on a returned pointer already implies borrow (do not write `RZ_BORROW const`).

---

## 2. Search `librz` Before Writing Generic C

Before writing raw libc calls, manual byte/string loops, ad-hoc parsers, or custom containers, search `librz/include/rz_util/` and `librz/include/` (`git grep` / reading the headers directly) for existing Rizin helpers and macros. Avoid APIs marked `RZ_DEPRECATE`, and check adjacent code in the same subsystem for the established idiom.

Key header areas to check first:
- **Buffers (`RzBuffer`)**: `<rz_util/rz_buf.h>` — constructors, slices, typed endian `rz_buf_read_*` / `rz_buf_write_*` (prefer over raw byte arrays + `rz_read_*`), strings, LEB128, sparse buffers, and compression.
- **Endianness, bits & memory**: `<rz_endian.h>`, `<rz_util/rz_mem.h>`, `<rz_util/rz_bits.h>`, `<rz_util/rz_uleb128.h>`, `<rz_util/rz_bitvector.h>` — unaligned-safe LE/BE/ME/BLE reads, writes, and swaps.
- **Strings & stack formatting**: `<rz_util/rz_str.h>` (including `RZ_STR_*` macros and `rz_strf()` for fixed-size stack arrays only — never pass a `char *`), `<rz_util/rz_strbuf.h>`, `<rz_util/rz_str_util.h>` (locale-independent ASCII char classes).
- **Unicode & character encodings**: `<rz_util/rz_unicode.h>`, `<rz_util/rz_utf8.h>`, `<rz_util/rz_utf16.h>`, `<rz_util/rz_utf32.h>`, `<rz_util/rz_ebcdic.h>`, `<rz_util/rz_punycode.h>`, `<rz_util/rz_str_search.h>` (`RzStrEnc`, MUTF-8/UTF-16/UTF-32/EBCDIC conversion, escaping, and string scanning — verify `big_endian` vs `little_endian` parameter semantics in each header).
- **JSON & structured data**: `<rz_util/rz_pj.h>` (`PJ` writer), `<rz_util/rz_json.h>` (`RzJson` in-place parser), `<rz_util/rz_structured_data.h>` (JSON/YAML), `<rz_util/rz_print.h>`.
- **XML**: bundled streaming `yxml` (`<yxml.h>`, Meson `yxml_dep`; see `librz/bin/format/xnu/rz_cf_dict.c`) and Android binary XML (`<rz_util/rz_axml.h>`).
- **Containers, regex, files, time, interrupts, overflow & diagnostics**: `<rz_vector.h>`, `<rz_list.h>`, `<rz_util/ht_*.h>`, `<rz_util/rz_set.h>`, `<rz_util/rz_itv.h>`, `<rz_util/rz_regex.h>`, `<rz_util/rz_file.h>`, `<rz_util/rz_subprocess.h>`, `<rz_util/rz_time.h>`, `<rz_util/rz_interrupt.h>`, `<rz_types_overflow.h>`, `<rz_util/rz_assert.h>`, `<rz_util/rz_log.h>`, `<rz_config.h>`, `<rz_core.h>` (`rz_core_get_*` accessors).

---

## 3. Worktree & Build Setup

Fresh worktrees lack pre-fetched `subprojects/*` and `test/bins`. Link them from the main clone with `rizin_worktree_deps.py`, and **unlink before `git status` or `git commit`** (directory symlinks show as untracked):

```bash
MAIN="$(git rev-parse --show-toplevel)"
WT="$MAIN/.worktrees/<slug>"
DEPS="python3 $MAIN/skills/rizin-dev/scripts/rizin_worktree_deps.py"

git -C "$MAIN" fetch origin dev
git -C "$MAIN" worktree add -b <branch> "$WT" origin/dev
$DEPS link "$WT"
```

Always pass `-Dsubprojects_check=false` when running `meson setup` locally (Meson `>= 1.x` writes `.invalid` subproject HEAD refs).

| Profile | Meson Setup Command |
|---|---|
| **Codecov / Pre-PR** | `meson setup <build> "$WT" -Dbuildtype=debug -Db_coverage=true -Dchecks_level=3 -Dsubprojects_check=false -Denable_tests=true -Denable_rz_test=true` |
| **ASan + UBSan** | `CFLAGS="-DASAN=1 -DRZ_ASSERT_STDOUT=1 -ftrivial-auto-var-init=pattern -funsigned-char" meson setup <build> "$WT" -Dbuildtype=debugoptimized -Db_sanitize=address,undefined -Dsubprojects_check=false` |
| **LSan** | `CFLAGS="-DRZ_ASSERT_STDOUT=1 -ftrivial-auto-var-init=pattern -funsigned-char" meson setup <build> "$WT" -Dbuildtype=debug -Db_sanitize=leak -Dsubprojects_check=false` |
| **Installed prefix (SDB/data tests)** | `meson setup <build> "$WT" --prefix=<prefix> -Dsubprojects_check=false && ninja -C <build> install` |

---

## 4. Real-Binary-First Testing

Search `test/bins/` (`ls test/bins/<format>/` and probe candidates with `rz-bin -I`/`-S`) before writing a test. Avoid synthetic PE/ELF/Mach-O byte builders or mock `RzBinPlugin`s when a real `rizin-testbins` binary covers the path.

| What You Are Testing | Where to Put It | Why |
|---|---|---|
| CLI commands, output modes, format/arch/disasm/IL regressions on real binaries | `test/db/{cmd,formats,asm,rzil}/*` | Runs via `rz-test` after `rizin-testbins` checkout. |
| C API tests opening `bins/...`, or targeted mutations/truncations of real binaries | `test/integration/test_*.c` | CI runs `--suite integration` **after** checking out `rizin-testbins`. |
| Pure non-binary APIs, overflow/NULL/OOM guards, wire mocks, uncompilable cases | `test/unit/test_*.c` | CI runs `--suite unit` **before** `rizin-testbins` is checked out; no `bins/...` or `rz_core_cmd0` calls allowed here. |

---

## 5. Pre-PR Verification Gate

1. **Tests**:
   ```bash
   meson test -C <build> <target> --print-errorlogs
   meson test -C <build> --suite integration <target> --print-errorlogs
   BINDIRS=$(printf "%s:" <build>/binrz/*)
   (cd "$WT/test" && PATH="${BINDIRS}${PATH}" <build>/binrz/rz-test/rz-test -L db/cmd/<suite>)
   ```
   Run unit tests via `meson test` (not bare `ninja test/unit/test_foo`) so `<build>/librz/arch/types/*.sdb` targets build first.
2. **Branch-Strict Coverage (`gcov -b`)**:
   ```bash
   python3 "$WT/skills/rizin-dev/scripts/rizin_check_coverage.py" \
     --repo "$WT" --build <cov-build> --base origin/dev
   ```
   Target full coverage of non-error logic (`>= 80%` strict patch coverage); inspect every `MISS` and `PARTIAL` line and remove dead/redundant guards.
3. **Memory Safety (LSan / ASan)**:
   - Fast check (no rebuild): preload `liblsan.so` (`LD_PRELOAD="$(gcc -print-file-name=liblsan.so)" LSAN_OPTIONS="print_suppressions=0" ...`).
   - Exact `leaks.yml` check: run `--suite unit` with `LSAN_OPTIONS="log_path=<dir>/leaks"` on an LSan build, then run `"$WT/sys/lsan_check.py" <diff> <dir>`.
4. **Compilers & Linters (`linter.yml`)**:
   - Compile-check modified `.c` files with both `gcc` and `clang` `-Wall -Werror`.
   - Format check: `clang-format --style=file:"$WT/.clang-format" <file.c> | diff -u <file.c> -`.
   - `cmd_descs/*.yaml` changes: run `yamllint -d "{rules: {line-length: {max: 120}}}"`, regenerate `cmd_descs.{c,h}` via `librz/core/cmd_descs/cmd_descs_generate.py`, run `python3 sys/check_cmd_json_modes.py --base HEAD^1`, and update `test/db/json/json4` if command counts changed.
   - Python changes: `black --check <files.py>` and `pylint --disable=R1737 <files.py>`.
   - Verify container element comments `/*<Type *>*/` for `bindgen-linter` (see [architecture-and-testing.md](references/architecture-and-testing.md)).
5. **Clean & Commit**:
   - Run `$DEPS unlink "$WT"` and verify `git -C "$WT" status -sb` shows only intended changes.
   - Format commits per `CONTRIBUTING.md` (capitalized imperative subject, no `feat:`/`fix:` prefixes, `Co-authored-by agent: <AGENT_NAME>/<MODEL_NAME>`).
