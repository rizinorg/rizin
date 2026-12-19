# Rizin Internals & Hard-Won Gotchas

Verified against `rizinorg/rizin` `dev` (`v0.10.0`). Always verify assumptions against live source before editing.

## 1. Repository & Module Map

### `librz/` Libraries
| Module | Responsibility | Key Files / Entry Points |
|---|---|---|
| `util` | Containers (`RzVector`, `RzPVector`, `RzList`, `HtPP`/`HtUP`/`HtSP`), `RzBuffer`, `RzTable`, `RzStrBuf`, `PJ`, `RzInterrupt`, `RzLog`, `RzRegex`, SDB, overflow macros | `librz/include/rz_vector.h`, `rz_types_overflow.h`, `rz_util/rz_assert.h`, `librz/util/table.c`, `file.c`, `interrupt.c` |
| `io` | Virtual/physical I/O, maps, `io.cache`, `io.pcache.write`, I/O plugins (`malloc://`, `hex://`, `zip://`, `dmp://`, `gdb://`) | `librz/io/io.c`, `p/io_*.c` |
| `bin` | Format parsers (`elf`, `pe`/`pe64`, `mach0`, `dex`, `wasm`, `dmp`, `mdmp`, `pdb`, `pyc`, `nro`, `pebble`, `vsf`, `qnx`, `java`, `mz`), `RzBinFile`/`RzBinObject`, symbols/relocs/trycatch/function_ranges/RTTI | `librz/bin/bin.c`, `bfile.c`, `bobj.c`, `p/bin_*.c`, `format/*`, `dwarf/*` |
| `arch` | Disassemblers (`asm`), analyzers (`analysis`), functions/basic blocks, jump tables, vtables, RTTI, types/vars, ESIL, RzIL lifting, Golang/Rust recovery | `librz/arch/fcn.c`, `jmptbl.c`, `vtable.c`, `rtti_rust.c`, `class.c`, `filter.c`, `p/*`, `isa/*` |
| `il` | RzIL AST, VM, validation (`rz_il_validate_effect`), events | `librz/il/il_vm.c`, `il_validate.c` |
| `inquiry` | Experimental RzIL-based abstract interpretation (`RzAbsInt`, `il_cache`, value domains; API subject to change — see `librz/inquiry/README.md` & [rizin.re/research](https://rizin.re/research/)) | `librz/include/rz_inquiry/{rz_absint,rz_il_cache}.h`, `librz/inquiry/absint/*`, `librz/core/cmd/cmd_inquiry.c`, `test/unit/test_inquiry_absint.c`, `test/db/inquiry/absint` |
| `core` | `RzCore` orchestrator, `cmd/` handlers, `cmd_descs/*.yaml`, `cbin.c`, `canalysis.c`, `disasm.c`, `cconfig.c`, `serialize_core.c`, `tui/` | `librz/core/core.c`, `cbin.c`, `canalysis.c`, `cmd/cmd_*.c`, `cmd_descs/*.yaml` |
| `cons` | Console buffering, colors (`RZ_COLOR`/`scr.color`), grep (`~`, JSON path `~{...}`), HUD | `librz/cons/cons.c`, `grep.c` |
| `flag` | Flag spaces, `ht_name` / realname mapping, offset lookup | `librz/flag/flag.c` |
| `reg`, `debug`, `diff`, `sign`, `search`, `type`, `demangler`, `crypto`, `hash`, `syscall`, `magic`, `egg`, `lang`, `mark`, `socket`, `config`, `main` | Specialized subsystems + CLI entrypoints (`librz/main/rizin.c`, `rz-bin.c`, `rz-asm.c`, etc.) | `librz/sign/{pat,flirt}.c`, `librz/debug/p/native/*` |

---

## 2. Command System (`cmd_descs` & `librz/core/cmd/`)

1. **Adding or modifying a command**:
   - Edit `librz/core/cmd_descs/cmd_<group>.yaml`.
   - Regenerate C tables: `./librz/core/cmd_descs/cmd_descs_generate.py --output-dir librz/core/cmd_descs librz/core/cmd_descs/*.yaml`.
   - Validate YAML + JSON modes: `yamllint -d "{rules: {line-length: {max: 120}}}" librz/core/cmd_descs/*.yaml` and `./sys/check_cmd_json_modes.py --base HEAD^1`.
2. **Handler return values**:
   - Always use `bool2status(expr)` (`librz/core/core_private.h`) in `librz/core/cmd/*.c` handlers instead of `expr ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR`.
   - Return `RZ_CMD_STATUS_ERROR` on failure so `_sj` and `cfg.json.status=true` observe errors (never silently fall through and return `RZ_CMD_STATUS_OK`).
3. **Output modes (`RzCmdStateOutput`)**:
   - Commands supporting `RZ_OUTPUT_MODE_TABLE | RZ_OUTPUT_MODE_JSON | RZ_OUTPUT_MODE_QUIET` use `rz_cmd_state_output_set_columnsf()`, `rz_cmd_state_output_array_start()`, and `rz_cmd_state_output_array_end()`.
   - When adding a `rz_core_bin_*_print()` helper, pair it with an `RZ_CORE_BIN_ACC_*` flag in `librz/include/rz_core.h` and a `wrap_mode(...)` branch in `rz_core_bin_print()` (check whether it should be excluded from `RZ_CORE_BIN_ACC_ALL` to avoid breaking `ia`/`iI` golden tests).
4. **Config & Project serialization (`serialize_core.c`)**:
   - `Po` / `-p` restores saved `/core/config` and overwrites every eval var **not** listed in `config_exclude_load[]` (`librz/core/serialize_core.c`). Session/UI/output knobs (`log.*`, `scr.*`, `cfg.*`, `prj.compress`) belong in `config_exclude_load[]`.

---

## 3. Coding Style, Static Analysis & Bindgen Rules

- **File structure (`DEVELOPERS.md`)**: SPDX header -> `#include` -> `static` globals -> `static` helpers -> `RZ_IPI` -> `RZ_API`.
- **Doxygen**: Write `/** \brief ... \param ... \return ... */` in `.c` files (not `.h`), on all new or meaningfully changed functions, explicitly documenting `NULL` error returns in `\return`. On struct/plugin members in `.h` files, use single-line trailing `///< ...` comments on the declaration line rather than multi-line blocks above each field.
- **API design & control flow**:
  - Reuse existing `librz/util` types (`RzInterval`, etc.) instead of inventing new 2-field wrappers, and return `RZ_BORROW const` from read-only borrowed container getters.
  - When a `librz/bin` API returns addresses that could be physical on paddr-only formats, pass an explicit `RZ_OUT bool *is_vaddr` flag instead of assuming VA.
  - Prefer `rz_core_get_bin(core)`, `rz_core_get_config(core)`, and `rz_core_get_cons(core)` over direct `core->bin` / `core->config` / `core->cons` derefs.
  - Use `rz_warn_if_reached()` or `RZ_LOG_WARN` on corrupt/malformed binary overflow paths and unsupported/skipped records; consolidate error cleanup with `goto err;`; invert conditions to early-return; use `switch` over multi-branch `if`/`else if` on flag/enum discriminators; extract large inline blocks into `static` helpers.
- **`bindgen-linter` (`rz-bindgen/src/lint.py`)**: Enforces element type comments (`/*<RzBinSection *>*/`, `/*<SdbKv *>*/`, `/*<void *>*/`, `/*<char *>*/`) on `RzPVector`, `RzList`, `RzVector`, and `Ht*` declarations — **including `static` helper functions in `librz/*.c`**, not just `RZ_API` headers.
- **`rz_return_*_if_fail()` vs runtime `if`**:
  - Use `rz_return_*_if_fail()` strictly for programmer-invariant preconditions.
  - Under `-Dchecks_level=3` (Codecov CI), `rz_return_val_if_fail(expr, val)` expands to `assert(expr); if (!(expr))` on one line, creating a permanent `gcov` partial line when the failure branch is unreachable. Never add redundant `rz_return_*_if_fail` or unreachable `if (!bf || !bf->o)` checks inside callbacks where the caller already guarantees invariants (e.g. `rz_bin_file_cur_plugin(bf)` in `librz/bin/bfile.c` guarantees `bf && bf->o` before invoking `plugin->destroy(bf)`).
- **Architecture & RzIL generality**: Rizin supports niche/non-x86 ISAs (e.g. Hexagon, LoongArch, C6000, big-endian, 16-bit, >64-bit vectors) and relies on mathematically well-defined `RzIL` (`rz_il_validate_effect`, `RzBitVector`). Do not hardcode x86/ARM/little-endian/64-bit assumptions in core analysis, IL, or `inquiry` code.
- **`rz_cmd_desc_details_free()`**: Dereferences its argument unconditionally without a NULL check (`librz/core/cmd/cmd_api.c`); callers must guard `if (!detail_it) return;`.

### `librz/bin` Format Parser Architecture
- **Buffer-free format objects (eager load-time decoding)**: Do not store `RzBuffer *b` (`rz_buf_ref`) inside parsed format structs (e.g. `PeObj`, `MiniDmpObj`, `RzBinDotnetObj`). Pass `RZ_BORROW RZ_NONNULL RzBuffer *buf` only into `*_new_buf()` / `*_init_*()` at load time, decode headers/tables/heaps/strings/exceptions eagerly into owned `RzVector`/`RzPVector` fields, and drop `buf` once `load_buffer` returns. Post-load getters then take `RZ_NONNULL const <Obj> *` with zero runtime I/O.
- **Internal symbol & annotation conventions**: Mark cross-TU format functions `RZ_IPI`, drop redundant `rz_bin_` prefixes on format-local structs/helpers (`PeObj`, `mdmp_new_buf`, `mdmp_free`), use `const` on read-only format objects, and pair `RZ_BORROW`, `RZ_INOUT` (`ut64 *offset`), `RZ_OUT`, and `RZ_NULLABLE RZ_OWN` (`*_free`) consistently.
- **Sub-format decoupling & shared callbacks**: Place reusable sub-format parsers in their own `librz/bin/format/<subfmt>/` directory (e.g. `format/dotnet/`), keep container glue thin (`format/pe/pe_clr.c`), and unify overlapping plugin callbacks (`bin_pe.inc` `pe_trycatch` handling both x64 SEH and CLR EH).
- **OS loader quirks & partial-init gating**: Verify real crafted fixtures before clamping strictly to spec (e.g. `clear_missing_data_directories()` uses `RZ_MAX(fitting_from_SizeOfOptionalHeader, NumberOfRvaAndSizes)` because the Windows/.NET loader reads `DataDirectory[14]` on `bins/pe/tinynet.exe` despite `NumberOfRvaAndSizes = 2`). When multi-table parsing can fail partway, gate all table readers on a completion flag (`!clr->has_tables`) so partially decoded state is never exposed.

---

## 4. Platform, Compiler, Sanitizer & CodeQL Traps

| Trap | Mechanism | Fix / Rule |
|---|---|---|
| **GCC `-O2` ASan `-Werror=array-bounds`** | `mu_fail()` in `test/unit/minunit.h` does not `return` when `mu_test_status == MU_TEST_BROKEN`, so `calloc()` + `mu_assert_notnull(p)` followed by deref trips `-Werror=array-bounds` (`address zero`). | Use stack arrays (`ut8 buf[N] = { 0 };`) or explicit `if (!p) { ... return false; }` guards before dereferencing heap pointers in unit tests. |
| **macOS Clang `-Werror,-Wunused-function`** | `macos-meson-clang-tests` compiles with Clang `-Wall -Werror`. `static` helpers called only inside `#if __linux__ && __x86_64__` fail on macOS/ARM64. | Place platform-gated `static` helpers inside the exact matching `#if` block. |
| **macOS `TMPDIR` double slash** | macOS `TMPDIR` ends with `/`; `rz_file_temp()` produces `.../T//prefix.xxx`, breaking `zip://<path>//<entry>` (`strstr(..., "//")` in `io_zip.c`). | Collapse `//` when constructing URI paths from `rz_file_temp()`. |
| **Windows AppVeyor `debug` crash** | Calling `rz_debug_use(dbg, "native")` before `rz_io_bind()` leaves `dbg->iob.get_w32dbg_wrap == NULL`, causing `0xc0000005` in `w32_init()`. | Always call `rz_io_bind()` before `rz_debug_use()`. |
| **Windows CRLF & POSIX portability** | `rz-test` outputs on Windows contain `\r\n` (use `rz_test_crlf2lf_buf()` for length-aware NUL-safe normalization). Use `PFMTSZu`, `PFMT64x`/`PFMT64u`, `_close` under `__WINDOWS__`, and explicit `e asm.arch=x86; e asm.bits=64` for cross-arch tests on ARM64 macOS. | Never use raw `%zu`/`%lx` or assume x86_64 host arch in tests. |
| **TCC / MSVC overflow macros** | Fallback `UT*_SUB_OVFCHK` on non-GCC/Clang compilers had subtle behavior; prefer direct range comparisons (`addr >= maxoff`) where unambiguous, or verified `rz_types_overflow.h` helpers. | Always check `ubuntu-tcc-test` and AppVeyor CI. |
| **CodeQL `cpp/toctou`** | Calling `chmod(filename, ...)` on a path after using it in tests triggers CodeQL TOCTOU alerts. | Use `rz_file_rm(filename)` instead to simulate reopen failure. |
| **CodeQL `cpp/use-after-free` on struct fields** | `RZ_FREE(ctx->sub.field)` followed by populating via an out-param helper before dereferencing triggers false-positive critical UAF alerts. | Build into a local pointer first, then swap `free(ctx->sub.field); ctx->sub.field = local;`. |
| **`rz_analysis_new(NULL)` `intr`** | Standalone `rz_analysis_new(NULL)` leaves `analysis->intr == NULL` (only `rz_core_init()` binds `core->intr`) and `rz_analysis_free()` does not free it. | Unit tests testing interrupt guards directly on `RzAnalysis` must allocate and free `analysis->intr` themselves. |
| **`rz_bin_open_buf()` `bopt.filename`** | `rz_bin_options_init()` zeroes `bopt.filename`, and `rz_bin_file_new_from_buffer()` fails `rz_return_val_if_fail(file, NULL)`. | Always set non-NULL `bopt.filename` when calling `rz_bin_open_buf()`. Note `rz_bin_load_filter(bin, 0)` skips `plugin->relocs()` while still allocating an empty `RzBinRelocStorage`. |
| **Standalone `rizin -q -c` ANSI color** | `UNCOLORIZE_NONTTY` is `0` in `librz/main/rizin.c`; `-q -c` emits ANSI escapes unless `-e scr.color=0` or `RZ_COLOR=0` (or `-0`) is set. | Pass `-escr.color=0 -N -q` in scripted/LSan CLI invocations. |
| **Deterministic interrupt testing** | Avoid `sleep()` races in interrupt tests. | Use `rz_core_task_enqueue_oneshot()` + `core->tasks.ctx_switch` to trigger `core->intr` deterministically on the N-th `rz_core_task_yield()`. |
| **Socket/RSP mock tests (`rzgdb`)** | `subprojects/rzgdb/src/packet.c` counts each `rz_socket_read()` against `g->num_retries`. | Send `$payload#xx` in a single contiguous `send()` on `AF_UNIX` `socketpair` and set `num_retries >= 16`. |
| **Multi-include `.inc` `gcov` clobber** | `pic_highend_analysis.c` and `pic_midrange_analysis.c` both `#include "pic_il.inc"`; sequential `gcov` overwrites `pic_il.inc.gcov`. | Run `gcov` in separate temp directories per `.gcda` and merge counts. |
| **`lsan_check.py` attribution** | `sys/lsan_check.py` matches leak stack frames by **filename basename** (`Path.name`) and `--unified=0` diff line numbers. | Never touch lines wrapping pre-existing leaky paths unnecessarily; always rebase onto `origin/dev` so shifted lines don't collide with upstream leaks. |
| **Short-read uninitialized tail** | In physical mode (`io->va == false`), `rz_io_nread_at()` does not zero unread tail bytes on short reads (`0 < nr < len`), and `rz_buf_read_at()` may return fewer bytes than requested. | Always capture the returned byte count (`nr`/`got`) and bound parsing/scanning loops by actual bytes read, not requested buffer length. |
| **`rz_interrupt_break_timeout()` nesting & leak** | `rz_interrupt_break_pop()` does not clear `intr->timeout`, and arming when `intr->timeout != 0` zeroes an outer deadline. | Arm only when `!intr->timeout`, track a local flag, and clear with `rz_interrupt_break_timeout(intr, 0)` before `rz_interrupt_break_pop()`. |
| **Self-aliasing in setters & copy APIs** | Freeing `obj->str` before `rz_str_dup(s)` causes UAF if `s == obj->str` (and clears the field on OOM); clearing `dst` before copying from `src` wipes state when `dst == src`. | Duplicate into a local pointer and check OOM before `free(obj->str)`; add `if (dst == src) { return true; }` at the top of in-place copy helpers. |
| **Capstone `< 6` vs `>= 6` operands** | In `librz/arch/isa/*`, Capstone `< 6` encodes post-index immediates in `IMM(mem_idx + 1)` with `MEMDISP == 0` even when `ISPOSTINDEX64()` is true, and passes indexed vector lanes to `MOV`. | Gate `ISPOSTINDEX64()`/`MEMDISP` behind `#if CS_NEXT_VERSION >= 6` and check `INSOP64(0).vector_index == -1` before matching scalar SIMD registers. |
| **`rz_core_bin_load()` + `rz_meta_rebase()`** | `rz_core_bin_load()` inserts bin strings, reloc data, and demangled comments directly at `new_base`; running `rz_meta_rebase()` afterward double-shifts them to `new_base + diff`. | Swap out `rz_analysis_get_meta(core->analysis)` before `rz_core_bin_load()` and merge/deduplicate rebased prior meta afterward (restoring on load failure). |
| **32-bit signed `time_t` portability** | `time_t` is 32-bit signed on some targets; casting `st64`/`ut64` directly to `time_t` silently truncates out-of-range timestamps before `gmtime`/`rz_ctime_r`. | Guard conversion with `sizeof(time_t) < 8` / `(time_t)val != val` checks and test across `TZ` values. |
| **`bool` helper returning `-1`** | Returning `-1` from a `bool`-typed function evaluates to `true` in C99, silently masking error paths (e.g., invalid seek offsets). | Always return explicit `false` on error paths in `bool` functions. |
| **Bulk endian array reads & bin object replacement** | Hand-rolled loops or custom events duplicate core helpers and drift out of sync with upstream `RzBin`. | Use `rz_buf_read_ble{16,32,64}_array_offset()` for endian tables and reuse `RZ_EVENT_BIN_OBJECT_REPLACED` (`RzEventBinObjectReplaced`) when replacing `bf->o`. |
| **Manual `RzList` field zeroing before `rz_list_free()`** | Zeroing `list->head = list->tail = NULL; list->length = 0;` before `rz_list_free(list)` leaks every `RzListIter` node (`linux-gcc-tests-lsan`). | Use `rz_list_join()` or transfer list ownership cleanly without manually clearing internal links. |
| **Appending failed sub-parsers to container lists** | Pushing wrapper structs onto `RzList`/`RzPVector` without checking `!wrapper->bin` leaves `NULL` inner objects that crash downstream iterators. | Check `!wrapper->bin || !rz_list_append(...)` and free the wrapper on either failure. |
| **`io.cache` / `io.pcache.write` + `oba` false-green tests** | `rz_bin_open` reads through `rz_io_fd_read_at()` directly from the underlying `RzIODesc`, bypassing `io.cache` on read-only on-disk `FILE=bins/...` fixtures; `oba` silently re-parses original disk bytes. | Always verify a negative mutation test fails detection, and use `FILE=malloc://...` or `test/integration/*` (`rz_file_slurp` + `rz_buf_new_with_bytes` + `rz_bin_open_buf`) for patched `RzBin` tests. |
| **`rz_type_db_load_sdb()` overwriting DWARF/user types** | `rz_type_db_load_sdb()` updates `RzTypeDB` via `ht_sp_update()`, unconditionally replacing richer DWARF or user types (e.g., clobbering DWARF `struct string` with an SDB `typedef`). | Use non-overwriting merge semantics in language/runtime type backfill loaders and verify `test/db/cmd/dwarf` whenever editing runtime SDBs. |
| **Unvalidated length into fixed stack buffer / scalar `RzBuffer` reads** | Passing a struct or parameter length (e.g. `ptrsize`, `field_size`) directly into a read targeting `ut8 buf[sizeof(ut64)]` risks a stack buffer overflow if a caller invariant ever drifts; `ut8 raw[4]` + `rz_buf_read_at()` + `rz_read_le32()` duplicates typed buffer helpers. | Validate the width locally (`len != sizeof(ut32) && len != sizeof(ut64)` or `len <= sizeof(buf)`) right before the read, and use typed `rz_buf_read_{le,be,ble}{16,32,64}_offset()` for scalar `RzBuffer` reads. |
