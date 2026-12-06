---
name: rizin-dev
description: >-
  Development, internals, testing, Codecov coverage, and PR workflow for the
  rizinorg/rizin repository. Use when developing or reviewing
  Rizin C/YAML/test changes, managing isolated Rizin git worktrees, selecting
  real rizin-testbins fixtures, running meson/rz-test/ASan/LSan/linters, or
  verifying local gcov -b Codecov patch coverage before opening or updating a
  Rizin pull request. Don't use for reverse engineering malware binaries with
  Rizin (use rizin-analysis or rizin-mcp instead).
license: LGPL-3.0-only
---

# Rizin Development Skill (`rizinorg/rizin`)

Engineering runbook for `rizinorg/rizin` (`origin` = `rizinorg/rizin`, `fork` = `<your-fork>/rizin`).

- Deep internals, module map, and CI/compiler/CodeQL/LSan gotchas: [internals-and-gotchas.md](references/internals-and-gotchas.md)
- Idiomatic Rizin utilities, macros, `RzBuffer`, endianness, `rz_strf`, Unicode/encodings, JSON/XML & containers catalog: [rizin-utils-and-macros.md](references/rizin-utils-and-macros.md)
- Real-binary-first test policy, `rizin-testbins` catalog, and all test suites: [testbins-and-test-suites.md](references/testbins-and-test-suites.md)
- Local `gcov -b` diff coverage & Codecov PR audit script: [rizin_check_coverage.py](scripts/rizin_check_coverage.py)
- Worktree `subprojects/*` & `test/bins` symlink helper: [rizin_worktree_deps.sh](scripts/rizin_worktree_deps.sh)
- Bulk open-PR CI, conflict, stack, magic-number, and trailer audit script: [rizin_audit_prs.py](scripts/rizin_audit_prs.py)

---

## 1. Hard Contribution & Safety Rules

1. **AI Policy (`CONTRIBUTING.md` & `AGENTS.md`)**:
   - **NEVER** use AI tools on issues labeled `good first issue` (maintainers close them immediately).
   - Every AI-assisted commit **MUST** end with `Co-authored-by agent: <AGENT_NAME>/<MODEL_NAME>` (`AGENTS.md` must never be edited).
   - Check the AI disclosure box in the PR checklist and include a concise 1-line `AI disclosure:` footer in `**Detailed description**`.
2. **Public PR Hygiene**:
   - Never include private/internal identifiers (internal issue trackers, internal hostnames/domains, private sample hashes, or confidential artifacts) in code, tests, commits, or PR comments. When giving discovery context on a private sample, describe generic binary/workload characteristics publicly.
   - Pure Markdown only (no LaTeX `$...$` / `$$...$$`).
3. **Never Merge `dev` Into a PR Branch**:
   - Always `git rebase origin/dev` and `git push --force-with-lease`. GitHub's "Update branch" merge commit inflates `pr_changes.diff` in `.github/workflows/get_real_pr_shas.yml` and triggers false-positive `linux-gcc-tests-lsan` failures on untouched upstream files.
4. **Never Work Directly on `dev`**:
   - Keep the main repository checkout on `dev`. Do all PR/branch work in isolated worktrees under `$MAIN/.worktrees/<slug>` (excluded via `.git/info/exclude`; avoid `.cache/` or other hidden cache directories that tools/sandboxes often restrict).
   - Note: `git add` / `git commit` / `git worktree add` inside a linked worktree writes to `<main>/.git/worktrees/` (may require write access to `.git/` in restricted sandboxes).
5. **Single Logical Unit & Subsystem Splits for Faster Review**:
   - Keep each PR focused on one bug/feature/subsystem. Never bundle unrelated subsystems (e.g., `luac` + `pyc` + `omf`, or `core` + `flag` + `bin` + `type`) into one PR — split them into independent single-subsystem PRs so subsystem maintainers can review and merge quickly.
   - If stacked on another open PR, declare `> **Depends on #<N>**` at the top of `**Detailed description**` and keep commits cleanly cherry-pickable (`git format-patch -1 | git apply -C1`).
   - When splitting an open multi-subsystem PR: open replacement PRs as Draft, link them to the tracking issue with `Part of #<N>` (never repeat `Closes #<N>` across sibling PRs so the first merge does not prematurely close the issue), close the superseded parent with a comment linking every replacement PR, and update tracking issue checklists (move open items to the top of each category above `**Merged / closed:**`, striking through superseded PRs rather than deleting history).
   - Before rebasing a conflicting PR after a major upstream rewrite, audit each hunk against `origin/dev` first: close the PR if 100% superseded, or narrow it to only the remaining delta plus regression tests.
6. **No Magic Numbers (`DEVELOPERS.md`)**:
   - Avoid unexplained numeric literals in both production code and tests (array sizes, header offsets, timeouts, loop caps, buffer capacities, synthetic test lengths). Use named `#define` constants (`#undef` local/test-scoped macros when appropriate), `sizeof(...)`, `RZ_ARRAY_SIZE(...)`, `CHAR_BIT`, or `<rz_util/rz_time.h>` constants.

---

## 2. Worktree & Build Setup

### Create Worktree & Link Offline Subprojects

Fresh worktrees lack pre-fetched `subprojects/*` (offline/sandboxed `meson setup` fails trying to clone `capstone-next`) and `test/bins`. Use [rizin_worktree_deps.sh](scripts/rizin_worktree_deps.sh):

```bash
MAIN="$(git rev-parse --show-toplevel)"
WT="$MAIN/.worktrees/<slug>"
DEPS="$MAIN/skills/rizin-dev/scripts/rizin_worktree_deps.sh"

grep -qxF '.worktrees/' "$MAIN/.git/info/exclude" || printf '\n.worktrees/\n' >> "$MAIN/.git/info/exclude"
git -C "$MAIN" fetch origin dev
git -C "$MAIN" worktree add -b <branch> "$WT" origin/dev
"$DEPS" link "$WT"           # symlinks main repo's subprojects/* and test/bins
```

> [!IMPORTANT]
> Run `"$DEPS" unlink "$WT"` before `git status` / `git commit` — symlinks to directories do not match trailing-slash `.gitignore` entries and will show as `??` untracked.

### Build Profiles (Always Pass `-Dsubprojects_check=false`)

Meson `>= 1.x` sets `subprojects/rizin-grammar-c/.git/HEAD` to `ref: refs/heads/.invalid`, failing `sys/check_meson_subproject.py` unless `-Dsubprojects_check=false` is passed.

| Purpose | Meson Setup Command |
|---|---|
| **Codecov / Pre-PR (matches `ci.yml` `linux-gcc-tests-codecov`)** | `meson setup /tmp/rz-cov "$WT" -Dbuildtype=debug -Db_coverage=true -Dchecks_level=3 -Dsubprojects_check=false -Denable_tests=true -Denable_rz_test=true` |
| **ASan + UBSan (matches `ci.yml` `linux-gcc-tests-asan`)** | `CFLAGS="-DASAN=1 -DRZ_ASSERT_STDOUT=1 -ftrivial-auto-var-init=pattern -funsigned-char" meson setup /tmp/rz-asan "$WT" -Dbuildtype=debugoptimized -Db_sanitize=address,undefined -Dsubprojects_check=false` |
| **LSan (matches `leaks.yml` `linux-gcc-tests-lsan`)** | `CFLAGS="-DRZ_ASSERT_STDOUT=1 -ftrivial-auto-var-init=pattern -funsigned-char" meson setup /tmp/rz-lsan "$WT" -Dbuildtype=debug -Db_sanitize=leak -Dsubprojects_check=false` |
| **Benchmarks** | `meson setup /tmp/rz-bench "$WT" -Dbuildtype=release -Denable_benchmarks=true -Dsubprojects_check=false` |
| **Full `rz-test` needing shared data** | `meson setup /tmp/rz-pfx-build "$WT" --prefix=/tmp/rz-prefix -Dsubprojects_check=false && ninja -C /tmp/rz-pfx-build install` |

> [!NOTE]
> Some newer GCC versions trigger pre-existing `-Wmaybe-uninitialized` in `librz/bin/dwarf/aranges.c` under `-Db_coverage=true --werror`. Build the tree without `--werror`, then compile-check every modified `.c` file strictly with both `gcc` and `clang` `-Wall -Werror`.

---

## 3. Real-Binary-First Test Placement Policy

Before writing any test, check `test/bins/` first (full catalog in [testbins-and-test-suites.md](references/testbins-and-test-suites.md)). **Do not** write synthetic PE/ELF/Mach-O/WASM byte builders or mock `RzBinPlugin`s when a real `rizin-testbins` binary covers the path.

| What You Are Testing | Where to Put It | Why (CI Order) |
|---|---|---|
| CLI commands, output modes (`table`/`j`/`q`), format/arch/disasm/IL regressions on real binaries | `test/db/cmd/*`, `test/db/formats/*`, `test/db/asm/*`, `test/db/rzil/*` | Runs via `rz-test` after `rizin-testbins` checkout; `db/asm/*` with an IL column exercises `rz-asm -I` under both LSan and Codecov. |
| Corrupt/malformed/truncated real binary headers | `test/integration/*` (`rz_file_slurp` + word patch + `rz_buf_new_with_bytes` + `rz_bin_open_buf`, or `rz_buf_new_slice()`) or `test/db/*` with `FILE=malloc://...` (for `RzCore`/`RzIO`-only mutations, `e io.cache=true` + `wx`/`wv4` works, but **`io.cache` / `io.pcache.write` + `oba` does NOT mutate the `RzIODesc` read by `rz_bin_open` on read-only `FILE=bins/...` fixtures**) | Real binary structure with minimal targeted mutation instead of 200-line fake header builders; always assert a negative mutation case so tests cannot pass false-green against unpatched disk bytes. |
| C API tests opening `bins/...` | `test/integration/test_*.c` | `ci.yml` runs `Run unit tests (meson)` (`--suite unit`) **before** `Checkout our Testsuite Binaries` (`rizin-testbins`); `Run integration tests and rz-test` (`--suite integration`) runs after. |
| Pure non-binary APIs, `NULL`/OOM/overflow (`UT64_*_OVFCHK`) guards, `rz_core_bin_print()` dispatch edge cases, wire mocks (`socketpair` GDB/WinKD), uncompilable structures (cycles, illegal opcodes, `>8192` cache eviction) | `test/unit/test_*.c` | Self-contained (`rz_buf_new_with_bytes`, `malloc://`, `hex://`); zero `bins/` dependency. |

> [!TIP]
> Test-hygiene rules:
> - **No `rz_core_cmd0` or visual-graph unit tests**: any test calling `rz_core_cmd0` or validating ASCII graphs (`acg`) belongs in `test/db/*` regression tests. In `test/unit/*.c`, call C APIs directly (`rz_core_analysis_esil_reinit`, `rz_core_analysis_esil_init_mem`, `rz_core_seek`, `rz_reg_setv`, `rz_core_analysis_fcn`, `rz_analysis_function_rename`, `rz_analysis_class_create`, `rz_analysis_class_base_set`).
> - **Merge same-file `test/db/*` tests**: combine short consecutive tests using the same `FILE=` with `echo "--- ... ---"` separators to save process spawns.
> - **Avoid leak-only, trivial, or duplicate tests**: one error-case test is enough; drop trivial unit tests that only exercise a single internal helper or standalone "call and exit to prove LSan passes" tests when existing suites or real `rizin-testbins` already exercise the path.
> - **Types / SDB changes (`librz/arch/types/*.sdb.txt`, `librz/type/`)**: configure with `--prefix=<dir>` and run `ninja install` (placing `<dir>/bin` first on `PATH`) before running `rz-test` so newly added `.sdb` files are discovered; run `rz-test` across `db/cmd/types`, `db/analysis/vars`, `db/analysis/rl78`, `db/cmd/dwarf`, and offline tests in `db/formats/pdb`. Preserve `type.<NAME>=s`/`z` on string typedefs (read by `rz_type_db_format_get()`) when removing legacy `=p` overrides, and never clobber existing DWARF/user types via unconditional `rz_type_db_load_sdb()` overwrites in runtime backfill loaders.
> - **RzIL lifter PRs**: add every new mnemonic to `test/db/asm/<arch>`. For large lifter batches, prefer a single self-checking binary in `rizin-testbins` (per-group functions, failure-ID register + `fail: jmp fail` loop, `aezi; aezsu loc.pass`) over hundreds of lines of inline `wa ...; aezs` tests, and cross-check against native CPU or `rz-tracetest`.

---

## 4. Mandatory Pre-PR Verification Gate

Run every applicable check **before** pushing or marking a PR Ready for review.

### Step 1: Targeted & Regression Tests

```bash
BUILD=/tmp/rz-cov
# 1. Unit tests (build .sdb types automatically via meson test)
meson test -C "$BUILD" <target_name> --print-errorlogs

# 2. Integration tests (requires test/bins symlinked)
meson test -C "$BUILD" --suite integration <target_name> --print-errorlogs

# 3. rz-test against uninstalled build (ALL 12 binrz/* dirs must be on PATH)
"$DEPS" link "$WT"
BINDIRS=$(printf "%s:" "$BUILD"/binrz/*)
(cd "$WT/test" && PATH="${BINDIRS}${PATH}" "$BUILD/binrz/rz-test/rz-test" -L db/cmd/cmd_help db/cmd/<suite>)
```

- Selective `ninja test/unit/test_foo` skips `<build>/librz/arch/types/*.sdb` (`TEST_BUILD_TYPES_DIR`); always run via `meson test -C "$BUILD" <name>` (which builds `.sdb` deps) or full `ninja -C "$BUILD"`.
- `unit - rizin:socket` requires socket `bind()` access (fails in network-isolated sandboxes).
- `test_sdb_sdb` leaves an untracked `.sync_disk_db` in CWD — delete it if run from repo root.

### Step 2: Codecov Pre-PR Gate (`gcov -b` Strict Branch Coverage)

CI runs `linux-gcc-tests-codecov` with `-Dbuildtype=debug -Db_coverage=true -Dchecks_level=3` (`.github/workflows/ci.yml`). `codecov.yml` enforces `patch.default.target: auto` (project baseline ~`51.8%`, `0.5%` threshold), and `CONTRIBUTING.md` requires **full test coverage of non-error logic**.

```bash
# Reset .gcda, run your unit + integration + rz-test suites on /tmp/rz-cov, then:
python3 "$WT/skills/rizin-dev/scripts/rizin_check_coverage.py" \
  --repo "$WT" --build /tmp/rz-cov --base origin/dev
```

- Target **>= 80% strict (branch-aware) patch coverage** on your own commit (`100%` of non-abort testable lines/branches). Note: Meson `.gcno` files embed relative source paths, so direct `gcov -b -t <gcda>` invocations must run with `cwd=<build_dir>`.
- Inspect every `MISS` and `PARTIAL` line printed by the script:
  - **Dead/uncalled code**: delete unused guards (e.g. `if (!bf || !bf->o)` in `bin_*.c` `destroy()` callbacks — `rz_bin_file_cur_plugin()` already guarantees `bf && bf->o`) or exercise every `RZ_API` dispatch path.
  - **Structural partials (acceptable under `-Dchecks_level=3`)**: `rz_return_*_if_fail()` (expands to `assert(expr); if (!(expr))` — aborts on false branch), `rz_warn_if_reached()` / `rz_warn_if_fail()`, OOM `if (!ptr)` branches, and `rz_pvector_foreach` (`(vec)->v.len` inside `for` after `if (!rz_pvector_empty(vec))`).
- To audit an open or stacked PR's live Codecov report split by commit:

```bash
python3 "$WT/skills/rizin-dev/scripts/rizin_check_coverage.py" --pr <PR_NUMBER> --repo "$WT"
```

### Step 3: Memory Safety (LSan & ASan/UBSan)

**Fast check (0 rebuilds)** — preload `liblsan.so` onto your coverage/debug binaries:

```bash
LSAN=$(gcc -print-file-name=liblsan.so)
LD_PRELOAD="$LSAN" LSAN_OPTIONS="print_suppressions=0" "$BUILD/test/unit/test_<name>"
LD_PRELOAD="$LSAN" LSAN_OPTIONS="print_suppressions=0" "$BUILD/binrz/rizin/rizin" -escr.color=0 -N -q -c "<cmds>" "$MAIN/test/bins/<file>" >/dev/null
```

**Exact CI `leaks.yml` reproduction** (when touching allocations, ownership, or high-churn core files):

```bash
mkdir -p /tmp/lsan_logs && rm -f /tmp/lsan_logs/*
LSAN_OPTIONS="log_path=/tmp/lsan_logs/leaks" meson test -C /tmp/rz-lsan --suite unit -q || true
git -C "$WT" diff --unified=0 origin/dev..HEAD > /tmp/pr_changes.diff
"$WT/sys/lsan_check.py" /tmp/pr_changes.diff /tmp/lsan_logs
```

> [!WARNING]
> `sys/lsan_check.py` keys modified files by **basename only** (`Path.name`) and flags any leak frame inside a `--unified=0` diff hunk. Wrapping a pre-existing leaky call or letting a branch lag behind `dev` causes false-positive "New leaks" failures. Never use `ASAN_OPTIONS` for `-Db_sanitize=leak` log paths — use `LSAN_OPTIONS`.

### Step 4: Compiler Portability & Linters (`linter.yml`)

Run before committing:

```bash
# 1. Strict compiler check (GCC + Clang -Wall -Werror) on every modified .c file
# (extract exact flags from /tmp/rz-cov/compile_commands.json + -Wall -Werror -fsyntax-only)

# 2. clang-format (CI uses clang-format-20; verify zero diff on modified hunks)
clang-format --style=file:"$WT/.clang-format" "$WT/<file.c>" | diff -u "$WT/<file.c>" -

# 3. If librz/core/cmd_descs/*.yaml changed:
yamllint -d "{rules: {line-length: {max: 120}}}" "$WT"/librz/core/cmd_descs/*.yaml
"$WT/librz/core/cmd_descs/cmd_descs_generate.py" --output-dir /tmp "$WT"/librz/core/cmd_descs/*.yaml
diff /tmp/cmd_descs.c "$WT/librz/core/cmd_descs/cmd_descs.c" && diff /tmp/cmd_descs.h "$WT/librz/core/cmd_descs/cmd_descs.h"
(cd "$WT" && python3 sys/check_cmd_json_modes.py --base HEAD^1)
#    If commands were added or removed, update the exact `?+j` executable/leaf counts in `test/db/json/json4` and run `rz-test db/json/json4`.

# 4. If Python files changed:
black --check <files.py> && pylint --disable=R1737 <files.py>

# 5. Manual check on every new/modified C function (maintainer review checklist — consult references/rizin-utils-and-macros.md before writing helpers):
#    - SPDX header (`// SPDX-FileCopyrightText: ...` + `// SPDX-License-Identifier: LGPL-3.0-only`) on new files
#    - Symbol visibility & naming: `RZ_API` only for public API, `RZ_IPI` for library-internal, `static` for file-local; private symbols/structs/include-guards drop `rz_` / `rz_bin_`; function names use lowercase `snake_case` (never `camelCase`)
#    - `_free` / `_fini` contract: return `void` (never `return x_free(obj);` — call `x_free(obj); return NULL;`), accept `NULL` with early return and no assert, annotate `RZ_NULLABLE` (+ `RZ_OWN` for `_free`); exception: fixed API callbacks (e.g. `RzBufferMethods.fini`)
#    - Pointer modifiers & `.h`/`.c` parity: annotate every pointer param/return with ownership (`RZ_OWN`/`RZ_BORROW`/`RZ_OWN_IF_VALID`), nullability (`RZ_NONNULL`/`RZ_NULLABLE`), and direction (`RZ_OUT`/`RZ_INOUT`), keeping `.h` and `.c` identical; `RZ_NULLABLE` = graceful `if (!p)` check, `RZ_NONNULL` = `rz_return_*_if_fail(...)` assert
#    - Doxygen `/** \brief ... */` in `.c` (not `.h`) on new/changed functions; document `NULL` error returns in `\return`; use single-line trailing `///< ...` comments on struct/plugin members in `.h`
#    - Mark read-only borrowed container getters `RZ_BORROW const` (e.g. `RZ_BORROW const RzVector *`) and reuse existing `librz/util` structs (`RzInterval`, etc.) instead of new 2-field wrappers
#    - Container element type annotations `/*<RzBinSection *>*/` on ALL RzPVector/RzList/Ht* (including `static` helpers — `bindgen-linter` checks them!)
#    - New `rz_config` API (`rz_config_{get,set}_{bool,integer,string,interval}`, `rz_config_toggle_bool`) instead of deprecated `rz_config_{get,set}{,_b,_i}` / `rz_config_toggle`, and `rz_core_get_{bin,config,cons}(core)` instead of direct `core->bin` / `core->config`
#    - `RZ_STR_EQ(a, b)` / `RZ_STR_NE(a, b)` instead of `strcmp(a, b)` (including in `test/unit/*.c`); `rz_strf(buf, fmt, ...)` for fixed-size stack temp strings (never pass a `char *`)
#    - Use `<rz_util/rz_buf.h>` (`rz_buf_read_{le,be,ble}{16,32,64}_offset`/`rz_buf_write_*`) for scalar `RzBuffer` reads (instead of `ut8 raw[N]` + `rz_buf_read_at()` + `rz_read_*()`) and `<rz_endian.h>` (`rz_read_{le,be,me,ble}*`/`rz_write_*`/`rz_swap_ut*`) instead of manual byte shifts or unaligned casts
#    - Use Rizin encoding helpers (`RzStrEnc`, `rz_unicode_*`, `rz_utf{8,16,32}_*`, `rz_ebcdic`, `rz_str_stringify_raw_buffer`, `rz_scan_strings*`), JSON (`PJ`, `RzJson`, `RzStructuredData`, `rz_print_json_indent`), and XML (`yxml` via `yxml_dep`, `rz_axml_decode`) instead of hand-rolled parsers/encoders
#    - Every `RZ_NONNULL` parameter MUST have a matching `rz_return_*_if_fail(...)` assert
#    - `RZ_LOG_ERROR` / `RZ_LOG_WARN` instead of raw `eprintf` (format parsers prefix `<module>: <lowercase message>\n`); use `rz_warn_if_reached()` (or `RZ_LOG_WARN`) on corrupt/malformed binary overflow paths and unsupported/skipped records
#    - Control flow: invert conditions and early-return, use `switch` for multi-way flag/enum dispatch, consolidate error cleanup via `goto err`, and extract large inline blocks into `static` helpers
#    - Extract repeated checks/constants into named macros or `static inline` helpers (reuse `rz_interrupt_is_breaked()` and `<rz_util/rz_time.h>` constants instead of magic multipliers)
#    - Prefer `RzRegex` (`<rz_util/rz_regex.h>`, no `\K`) + explicit arch/format tables over hand-rolled char scanners
#    - Python tools (`sys/*.py`) must be OS-independent (`pathlib.Path`, Windows + POSIX)
#    - `bool2status(expr)` in `librz/core/cmd/*.c` handlers (not `expr ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR`)
#    - `<= 100` column width (tab=8), braces on all `if`/`while`
```

### Step 4b: Pre-Push Cross-Boundary & Adversarial Self-Review

Before committing, inspect every non-trivial hunk **beyond the diff** by tracing callers, callees, and `origin/dev` invariants. For non-trivial or multi-subsystem PRs (especially before drafting maintainer design questions), run a **3-Axis Adversarial Design Probe** — drilling into the weakest assumptions one concrete question at a time:

1. **Mechanisms & failures**: What core assumptions can silently fail or corrupt state (e.g., newer toolchain ABI/header shifts, `-B` base-address rebasing vs relocated IO pointers, `ht_sp_update()` overwriting DWARF/user types, or tests passing false-green without the fix)?
2. **Bottlenecks**: Where are the hidden memory, time, or I/O scaling limits on large/adversarial binaries (unbounded whole-section/table allocations -> use `<= 1 MiB` sliding windows; `O(N^2)` dedup/scans -> use `RzSetS`/monotonic cursors; repeated full-section passes -> merge into one chunked pass; long loops -> check `rz_cons_is_breaked()`)?
3. **Alternatives**: Why won't a simpler or lower-layer design work (e.g., centralizing shared semantics in `librz/arch/` instead of duplicating them in `librz/core/` and decompiler plugins, reusing existing `rz_analysis_op()`/RTTI metadata vs static tables, or splitting independent subsystems into separate PRs)?

Also verify these cross-boundary invariants:

- **Callers & post-conditions**: grep all callers of every modified function (including teardown/disconnect/error paths) to verify no caller still reads freed/cleared state or relies on an old return value (`NULL` vs `EMPTY()`, `true` vs `false`, `UT64_MAX` vs `0`).
- **Debug vs. release behavior**: verify error/bounds paths under `-Dbuildtype=release` (`-Dchecks_level=0`), not only debug builds where `rz_return_*_if_fail()` aborts or short-circuits differently.
- **Adversarial complexity & bounds**: check every loop driven by untrusted binary tables (PE/ELF/Mach-O/CLR/OMF/etc.) for `O(N^2)` scans (use monotonic cursors `start = RZ_MAX(start, next)` when indexing parent-to-child ranges, plus `O(N)` maps/dedupe sets and work budgets), non-monotonic ranges, duplicate RVAs, and cyclic references. Validate untrusted counts and header/body lengths before allocating or propagating sizes using overflow-safe comparisons (`count >= MAX` rather than `ut32 + 1 > MAX`; `paddr < buf_sz && buf_sz - paddr >= hdr && buf_sz - paddr - hdr >= body`), validate any struct/parameter-controlled length **locally** before reading/copying into a fixed-size stack buffer (e.g. `ut8 bytes[sizeof(ut64)]` — check `len != sizeof(ut32) && len != sizeof(ut64)` or `len <= sizeof(buf)` inside the helper itself rather than relying on caller invariants), gate table readers on completion flags (`!obj->has_tables`) when multi-table init can fail partway, and check real OS loader quirks (`bins/pe/tinynet.exe`) before tightening spec checks.
- **Layering & arch neutrality**: keep format/arch semantics in their plugins (`binb.get_name`, `op->type`, `op->sign`, `val->access`, `rz_core_arch_bits_at()`), never by matching plugin names or disassembly mnemonic strings in generic `librz/core/` or `librz/arch/fcn.c`; check big-endian and 32/64-bit widths explicitly.
- **Test honesty**: verify new tests fail without the fix, never codify a regression on `test/bins/*` (e.g. a real fixture suddenly parsing as invalid), never silently "fix" pre-existing failing tests or adjust test expectations just to make a test pass (document every expectation change), avoid coverage-only mutated-struct or fake-endian mocks, and check recent `origin/dev` ordering/behavior changes after rebasing.

### Step 5: Clean Worktree, Commit, Push & Open PR

```bash
"$DEPS" unlink "$WT"
git -C "$WT" status -sb    # must show ONLY intended tracked changes
```

- **Commit format (`CONTRIBUTING.md` + `AGENTS.md`)**:
  - Capitalized single-line subject, present simple tense (`Add`/`Fix`/`Use`/`Update`), NO `feat:`/`fix:`/`perf:` prefixes, backticks around commands/identifiers.
  - Blank line + `* ` bullet list (1–3 brief bullets).
  - Blank line + `Co-authored-by agent: <AGENT_NAME>/<MODEL_NAME>`.
- **Push & PR Update Hygiene**:
  - **Bulk pre-triage**: run `python3 skills/rizin-dev/scripts/rizin_audit_prs.py --all` (supports `--pr a,b,c-d`, `--only-ready`, `--only-draft`, `--author all`, `--check-deprecated-api`, `--json`, and `--request-rebase [--apply]` to ping PR authors with exact conflicting files while deduplicating by head SHA) before auditing or rebasing open PRs.
  - **Avoid unnecessary CI runs during bulk updates**: all workflows skip `pull_request` jobs while `draft == true`; convert Ready PRs to Draft (`gh pr ready --undo <N>`) **before** pushing when doing bulk rebases or cleanups.
  - **Push**: `git -C "$WT" push --force-with-lease fork <branch>` (if HTTPS fails with `without workflow scope`, push via SSH `git@github.com:<your-fork>/rizin.git` or sync `.github/workflows` ancestor commits to `fork`).
  - **Verify before commenting**: always complete `git push` and verify the PR is still `OPEN` at the pushed head SHA **before** posting any PR comment or editing the PR body (avoids posting stale comments if a maintainer merges right before a force-push).
- **PR Description (mandatory `.github/PULL_REQUEST_TEMPLATE.md` structure — `triage` fails without it)**:
  - Keep all 4 bold headers (`**Your checklist for this pull request**`, `**Detailed description**`, `**Test plan**`, `**Closing issues**`).
  - `**Detailed description**`: optional `> **Depends on #<N>**` callout, brief `Context` (how/where hit — describe generic binary/workload traits publicly, never expose private sample hashes on GitHub) + `Root cause` (exact mechanism), 2–3 concise Fix/Scope/Tests bullets, an optional standalone `### Open questions for reviewers` subsection (1–2 bullets framing Option A vs Option B + chosen default, separated from the Context/Fix bullets) ONLY for genuine architectural/API/IR trade-offs with no settled upstream precedent (never for objective bugs, conflicts, or linter/Doxygen issues, which must be fixed before review), and 1-line `AI disclosure:` footer when AI-assisted.
  - `**Test plan**`: brief runnable command block + 1–3 concise pass-count bullets (no ASCII walls or boilerplate setup scripts).
  - Open as `--draft` if stacked or waiting on CI verification.
  - Note: `.github/workflows/labeler.yml` cancels prior `triage` runs on `dev` if multiple PRs are opened back-to-back — stagger PR creation by ~30–60s.
