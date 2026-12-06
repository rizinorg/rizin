# Rizin Architecture, Conventions & CI Testing Reference

Verify all symbols and behavior against live `origin/dev` source before editing.

## 1. Repository & Module Map

| Module | Responsibility | Key Paths |
|---|---|---|
| `util` | Containers, `RzBuffer`, `RzTable`, `RzStrBuf`, `PJ`, `RzJson`, `RzRegex`, `RzInterrupt`, `RzLog`, SDB, overflow & encoding helpers | `librz/include/rz_util/`, `librz/util/` |
| `io` | Virtual/physical I/O, maps, `io.cache`, I/O plugins (`malloc://`, `hex://`, `zip://`, `gdb://`) | `librz/io/` |
| `bin` | Format parsers (`elf`, `pe`, `mach0`, `dex`, `wasm`, `pdb`, `dwarf`, ...), `RzBinFile`/`RzBinObject` | `librz/bin/{bin,bfile,bobj}.c`, `p/bin_*.c`, `format/`, `dwarf/` |
| `arch` | Disassemblers, analyzers, functions/BBs, jump tables, vtables, RTTI, types/vars, ESIL, RzIL lifting | `librz/arch/`, `librz/arch/p/`, `librz/arch/isa/` |
| `il` | RzIL AST, VM, effect validation (`rz_il_validate_effect`) | `librz/il/` |
| `inquiry` | Experimental RzIL abstract interpretation (`RzAbsInt`, `il_cache`; see `librz/inquiry/README.md`) | `librz/inquiry/` |
| `core` | `RzCore`, command handlers, `cmd_descs/*.yaml`, `cbin.c`, `canalysis.c`, `disasm.c`, `serialize_core.c` | `librz/core/` |
| `cons`, `flag`, `reg`, `type`, `debug`, `diff`, `sign`, `search`, `demangler`, `crypto`, `hash`, `config`, `main` | Console/grep, flags, registers, `RzTypeDB`, debugging, signatures, CLI entrypoints | `librz/<mod>/`, `binrz/` |

---

## 2. Structural Conventions Beyond `DEVELOPERS.md`

- **`bindgen-linter` (`rz-bindgen/src/lint.py`)**: Enforces element type comments (`/*<RzBinSection *>*/`, `/*<char *>*/`, `/*<void *>*/`, etc.) on `RzPVector`, `RzList`, `RzVector`, and `Ht*` declarations — **including `static` helpers in `librz/*.c`**, not only `RZ_API` headers.
- **Command system (`librz/core/cmd_descs/` & `librz/core/cmd/`)**:
  - Edit `cmd_<group>.yaml`, then regenerate `cmd_descs.{c,h}` via `librz/core/cmd_descs/cmd_descs_generate.py`.
  - Return `bool2status(expr)` (`librz/core/core_private.h`) in command handlers and return `RZ_CMD_STATUS_ERROR` on failure so structured JSON error modes observe it.
  - Session/UI/output eval vars (`log.*`, `scr.*`, `cfg.*`, `prj.compress`) that should not be overwritten by project load (`Po`/`-p`) belong in `config_exclude_load[]` (`librz/core/serialize_core.c`).
- **Precondition asserts & Codecov (`-Dchecks_level=3`)**:
  - Use `rz_return_*_if_fail()` strictly for `RZ_NONNULL` / programmer-invariant preconditions. Under `-Dchecks_level=3`, each expands to `assert(expr); if (!(expr))` and creates a permanent `gcov` partial line; do not add redundant checks already guaranteed by callers.
  - Use `rz_warn_if_reached()` or `RZ_LOG_WARN` on corrupt/malformed binary paths rather than `eprintf`.
- **`librz/bin` format parser architecture**:
  - Prefer buffer-free format objects: pass `RZ_BORROW RZ_NONNULL RzBuffer *buf` into load-time constructors (`*_new_buf()` / `*_init_*()`), decode headers/tables eagerly into owned containers, and drop `buf` after `load_buffer` returns so post-load getters take `RZ_NONNULL const <Obj> *` with no runtime I/O.
  - Mark cross-TU format helpers `RZ_IPI` and drop redundant `rz_bin_` prefixes on format-internal symbols/structs.
  - Place reusable sub-formats under `librz/bin/format/<subfmt>/` with thin container glue.
- **Portability & defensive parsing**:
  - Rizin supports 32/64-bit, big-endian, niche ISAs (e.g. Hexagon, LoongArch, C6000), Linux/macOS/Windows, GCC/Clang/MSVC/TCC. Use portable format specifiers (`PFMT64x`, `PFMTSZu`), avoid x86/LE/POSIX assumptions in generic code and tests, and validate untrusted binary counts/lengths locally before allocating or reading into fixed-size buffers.
  - Check real binaries in `test/bins/` before tightening format spec checks (OS loaders often accept non-spec inputs).

---

## 3. CI Test Execution Order & Test Authoring

### CI Pipeline Constraints
- **`.github/workflows/ci.yml`**:
  1. `meson test -C build --suite unit --print-errorlogs` runs **before** `rizin-testbins` is checked out (`test/unit/` must have zero `bins/...` dependencies).
  2. `Checkout our Testsuite Binaries` populates `test/bins/`.
  3. `meson test -C build --suite integration --print-errorlogs` and `cd test && rz-test -j $(nproc) -L` run **after** `test/bins/` is available.
- **`.github/workflows/leaks.yml`**: Runs `--suite unit`, `--suite integration`, and `rz-test -q` with `LSAN_OPTIONS="log_path=<dir>/leaks"` (not `ASAN_OPTIONS`), then filters leaks against `git diff --unified=0` via `sys/lsan_check.py` (which matches frames by filename basename + diff hunk lines).

### Authoring & Running Tests
- **Finding real fixtures**: Inspect `test/bins/<format>/` directly (e.g. `ls`/`find` + `rz-bin -I`/`-S`). Only open a `rizinorg/rizin-testbins` PR (with minimal source + build recipe) when no existing binary has the required feature.
- **Mutated/truncated binary tests**:
  - In `test/integration/`: slurp a real `bins/...` fixture with `rz_file_slurp()`, patch minimal bytes via `rz_write_*()` (or slice with `rz_buf_new_slice()`), and open via `rz_buf_new_with_bytes()` + `rz_bin_open_buf()` (always set a non-NULL `bopt.filename`).
  - In `test/db/`: use `FILE=malloc://...` when patching bytes for `RzBin` (`io.cache` does **not** intercept `rz_bin_open()` reading read-only on-disk `FILE=bins/...` descriptors). Always verify a negative test fails without the fix.
- **`test/db/` conventions**:
  - Combine consecutive tests sharing the same `FILE=` with separator `echo` lines to save process spawns.
  - Use `FILE=--` for no-file tests, `EXPECT_ERR` explicitly when `ERROR:`/`WARNING:` output is expected, and `-escr.color=0 -N -q` in standalone `rizin` CLI invocations.
  - In `test/db/asm/<arch>`, adding `[offset] [IL]` columns exercises `rz-asm -I` (`rz_il_validate_effect`) under both LSan and Codecov.
- **Installed prefix for data/SDB tests**: Changes under `librz/arch/types/*.sdb.txt` or `librz/type/` require `ninja install` into `--prefix=<dir>` with `<dir>/bin` first on `PATH` before running `rz-test` (check `db/cmd/types`, `db/analysis/vars`, `db/cmd/dwarf`).
- **Meson target names**: Drop the `test_` prefix (e.g. `test/unit/test_flags.c` -> `meson test -C <build> flags`). Register new test files in `test/unit/meson.build` or `test/integration/meson.build`.
- **Benchmarks**: Configure with `-Dbuildtype=release -Denable_benchmarks=true -Dsubprojects_check=false` and run `meson test -C <build> <name> --benchmark -v`.
