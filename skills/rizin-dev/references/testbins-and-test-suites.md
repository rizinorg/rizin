# Rizin Test Suites & `rizin-testbins` Catalog

## 1. CI Test Execution Order (Critical Constraint)

In `.github/workflows/ci.yml` (`build-and-test` job):
1. `Run unit tests (meson)`: `meson test -C build --suite unit --print-errorlogs` — runs **BEFORE** `rizin-testbins` is checked out! Zero `test/unit/` tests may open `bins/...`.
2. `Checkout our Testsuite Binaries`: checks out `rizinorg/rizin-testbins` into `test/bins`.
3. `Run integration tests and rz-test`: `meson test -C build --suite integration --print-errorlogs` — C tests opening `bins/...` MUST live here.
4. `Run integration tests and rz-test`: `cd test && rz-test -j $(nproc) -L -o results.json` — runs `test/db/{asm,cmd,formats,json,rzil,tools,abi,analysis,...}`.
5. `Run fuzz tests` (on `coverage` or `fuzz` branches): `rz-test -LF bins/fuzzed @fuzz` and `rz-test -j1 -LF bins/fuzzed-memhungry @fuzz`.

In `.github/workflows/leaks.yml`:
- Runs `--suite unit`, `--suite integration`, and `rz-test -q` with `LSAN_OPTIONS="log_path=/tmp/lsan_logs/leaks"`, then `./sys/lsan_check.py pr_changes.diff /tmp/lsan_logs`.

---

## 2. Real-Binary-First Test Policy

1. **Always check `test/bins/` first** before authoring a test.
   ```bash
   ls "$MAIN/test/bins/<format>/"
   ```
2. **Preferred order of test placement**:
   - **1st choice (`test/db/`)**: `rz-test` regression test against a real binary in `test/bins/`. Match the conventions of the target file (e.g., `test/db/cmd/cmd_i`, `test/db/cmd/cmd_ac`, `test/db/formats/elf/*`, `test/db/asm/*`).
   - **2nd choice (`test/integration/`)**: C test opening real `bins/...` files (e.g., `test/integration/test_bin.c`, `test/integration/test_analysis_fcn.c`) when testing internal/C API behavior or needing `rz_buf_new_slice()` truncations.
   - **3rd choice (`test/unit/`)**: Reserved strictly for:
     - Pure non-binary APIs (`rz_util`, `rz_reg`, `rz_flag`, `rz_table`, `rz_ovf`, `rz_diff`, `rz_il`, `rz_cmd`).
     - `NULL` / OOM / overflow (`UT64_*_OVFCHK`) / `rz_core_bin_print()` dispatch edge cases.
     - Protocol wire mocks (`AF_UNIX` `socketpair` for GDB RSP / WinKD).
     - Uncompilable edge cases (cyclic class graphs, illegal encodings, `>8` funcs/BB, `>8192` op-cache eviction).
3. **Corrupt / truncated / edge-case binary inputs without synthetic builders**:
   - In `test/db/`: open a real binary and apply minimal in-memory patches:
     ```
     e io.pcache.write=true
     wx <minimal_bytes> @ <paddr>
     oba 0
     ```
     (or `e io.cache=true` + `wv4` for VA patching without modifying disk).
   - In `test/integration/`: read real `bins/...` into an `RzBuffer`, slice with `rz_buf_new_slice(buf, 0, trunc_len)` for truncation tests, or use the `open_patched_<fmt>()` baseline-delta pattern (see `test/integration/test_bin.c`): slurp a real fixture (`bins/pe/Lab05-01.dll`), record unmodified symbol/reloc counts, patch 1–4 `ut32` words in a `rz_mem_dup()` copy with `rz_write_le32()` + `rz_buf_new_with_bytes()` + `rz_bin_open_buf()`, and assert exact deltas across edge tables (`UT32_MAX`, boundary caps, empty blocks, zero RVA).
4. **Adding a new binary to `rizin-testbins`**:
   - Only when no existing binary in `test/bins/` has the required feature (e.g., stripped Rust PE/ELF, WASM with all 3 `"name"` subsections, valid EDK2 TE, OMAP-bearing PDB).
   - Keep fixtures tiny, include `src/<name>.<ext>` + build recipe, open PR on `rizinorg/rizin-testbins`, and reference it in the `rizin` PR.

---

## 3. Curated `test/bins/` Fixture Catalog

Local checkout: `$MAIN/test/bins/`

| Format / Feature | Verified Fixtures in `test/bins/` | Notes |
|---|---|---|
| **PE64 / SEH / `.pdata`** | `bins/pe/seh_x64.exe`, `bins/pe/hello_world/hello_world_o264bit.exe`, `bins/pe/testx64.exe`, `bins/pe/microsoft_seh_tests/x64/{xcpt4,nested_collided}.exe` | `seh_x64.exe` has 31 valid `.pdata` entries; ideal for function ranges, `iF`, `af` bounds, trycatch. |
| **PE64 ARM64 `.pdata`** | `bins/pe/hello_world_arm/hello_world_arm64{,_ZiZoO2}.exe`, `bins/pe/microsoft_seh_tests/ARM64/xcpt4.exe` | Real ARM64 packed & `.xdata` unwind records. |
| **PE32 / minimal / no `.pdata`** | `bins/pe/tiny.exe`, `bins/pe/version_mini.exe` | `tiny.exe` has empty `.pdata`; `version_mini.exe` has `.rsrc` (`wLength` at `0x258`). |
| **PE TLS, Exports & Relocs** | `bins/pe/tls.exe`, `bins/pe/tls64.exe`, `bins/pe/Lab05-01.dll`, `bins/pe/dllnoreloc.dll`, `bins/pe/relocsstripped.exe` | `Lab05-01.dll` has real exports + >1000 relocs (baseline for patched header tests); `dllnoreloc.dll` has synthetic DataDir pointing at `MZ`; `relocsstripped.exe` sets `RELOCS_STRIPPED` (`bin->relocs = NULL`). |
| **PE / .NET (CLR)** | `bins/pe/dotnet20.exe`, `bins/pe/tinynet.exe`, `bins/pe/fakenet.exe` | `dotnet20.exe` has standard `#~` metadata; `tinynet.exe` has `NumberOfRvaAndSizes = 2` with CLR at `DataDirectory[14]`; `fakenet.exe` is a non-CLR negative fixture. |
| **ELF64 / `.eh_frame` / Symbols** | `bins/elf/analysis/hello-linux-x86_64`, `bins/elf/hello_world`, `bins/elf/ls`, `bins/elf/openbsd-hello-x64`, `bins/elf/analysis/dynamic-poffset`, `bins/elf/redpill`, `bins/elf/rust`, `bins/elf/analysis/no_sections.elf` | `no_sections.elf` tests sectionless ELF paths; `hello-linux-x86_64` / `dynamic-poffset` / `redpill` cover `.eh_frame` FDEs. |
| **ELF Multi-Arch & Jump Tables** | `bins/elf/ppc/emulateme-ppc64be`, `bins/elf/ppc/emulateme-ppc32be`, `bins/elf/analysis/bug-it-bb` (Thumb), `bins/elf/analysis/{mips-hello,busybox-mips}`, `bins/jmptbl/test_gcc_7.2.0_64.out` | `test_gcc_7.2.0_64.out` has real delta jump table (`main` `0x53d`, table `0x7d4`). |
| **ELF C++ Vtables / Classes** | `bins/elf/ppc_classes`, `bins/elf/analysis/a.out.asan`, `bins/elf/struct_sample`, `bins/elf/analysis/elf-virtualtable`, `bins/elf/analysis/classes_Polygon` | Real C++ vtables across BE/LE, `io.va=true/false`. |
| **ELF Core / Object** | `bins/elf/core/core-linux-x86_64`, `bins/elf/pngrutil_o`, `bins/elf/analysis/filetime.c-clang-x64-O0.o` | Core dumps and relocatable `.o` objects. |
| **Mach-O / Swift / ObjC / Fat** | `bins/mach0/arm64-objc-bin`, `bins/mach0/swift-bin-multi-inherit`, `bins/mach0/TestRTTI-arm64`, `bins/mach0/calculate-macos-fat-arm64-x86_64`, `bins/mach0/fatmach0-3true` | Real ObjC/Swift classes, multi-inheritance, fat archives. |
| **DEX / Java** | `bins/dex/Hello.dex`, `bins/dex/dex38.dex`, `bins/java/Hello.class` | Dalvik and JVM class parsers. |
| **WASM** | `bins/wasm/empty.wasm`, `bins/wasm/dotnet.wasm` | `dotnet.wasm` has Function name subsection. |
| **WinKD / DMP / PDB** | `bins/dmp/triage_x64.dmp` (Win10 19041 x64), `bins/pdb/minimal.pdb` | Note: existing `bins/pdb/*` all have `omap_to_src == 0xffff`. |
| **Python `.pyc`** | `bins/pyc/py27.pyc`, `bins/pyc/py310.pyc` | Real bytecode cache/destroy tests. |
| **Other Formats** | `bins/pebble/pebble-app.bin`, `bins/nro/appstore.nro`, `bins/vsf/c64-rambo2-norom.vsf`, `bins/qnx/test.x`, `bins/mz/cblp0.exe`, `bins/zip/standard.zip`, `bins/ar/libgdbr.a`, `bins/fuzzed/hang_1.dms` (4B truncated TE) | Real niche format loaders. |

> [!NOTE]
> Shallow local checkouts of `test/bins` may lack a few files (e.g. `bins/elf/x86-common-relocs{32,64}.so`, `bins/tms320/elf/c28x_reloc.eabi.elf`).

---

## 4. Writing & Running Each Test Type

### `test/db/cmd/*` & `test/db/formats/*`
```text
NAME=descriptive unique test name
FILE=bins/pe/seh_x64.exe
CMDS=<<EOF
iF~:0..4
iFj~{[0]}
EOF
EXPECT=<<EOF
...
EOF
EXPECT_ERR=<<EOF
...
EOF
RUN
```
- Use `FILE=--` for no-file tests (e.g., testing `GET_CHECK_CUR_BINFILE` error paths).
- Use `FILE==` only for pure command/disasm display tests that need no binary (matching existing files like `test/db/cmd/cmd_pd2`).
- `REGEXP_FILTER_OUT` compiles with `RZ_REGEX_EXTENDED` (PCRE2 `/x`, ignoring unescaped spaces) — escape literal spaces (`\ `) or omit them.
- Do not leave `EXPECT_ERR` empty if a command intentionally emits `ERROR:`/`WARNING:`; specify `EXPECT_ERR` explicitly.

### `test/db/asm/*` (Assembly, Disassembly & RzIL)
```text
d "ret" c3 0x0 (jmp (loadw 64 (var rsp)))
```
- Adding the `[offset] [IL]` columns runs `rz-asm -I` (`RZ_ANALYSIS_OP_MASK_IL` + `rz_il_validate_effect` + `rz_analysis_op_fini`) under both `linux-gcc-tests-lsan` and `linux-gcc-tests-codecov`.
- In `db/rzil/x86`, `aezv`/`ar` parse via `rz_num_math` (`ut64` max); to load arbitrary 80-bit `st0` values, write 10 LE bytes to memory and execute `fld tbyte [rsi]` (`db 2e`).

### Running `rz-test` Locally
- **Uninstalled build** (fast iteration):
  ```bash
  BINDIRS=$(printf "%s:" /tmp/rz-cov/binrz/*)
  (cd "$WT/test" && PATH="${BINDIRS}${PATH}" /tmp/rz-cov/binrz/rz-test/rz-test -L db/cmd/cmd_i)
  ```
  Pass `-e db/cmd/cmd_pipe` when running the full `db/` suite locally (matches CI).
- **Installed prefix** (required for tests needing `/share/rizin/{magic,format,types,syscall,opcodes}`):
  ```bash
  meson setup /tmp/rz-pfx-build "$WT" --prefix=/tmp/rz-prefix -Dsubprojects_check=false
  ninja -C /tmp/rz-pfx-build install
  (cd "$WT/test" && HOME=/tmp /tmp/rz-prefix/bin/rz-test -L -e db/cmd/cmd_pipe db/cmd/...)
  ```
  (Note: `db/cmd/cmd_search_z` expects relative `../librz/` paths from build tree.)

### Unit Tests (`test/unit/`) & Integration Tests (`test/integration/`)
- Meson target name drops `test_` prefix (e.g. `test_flags.c` -> `meson test -C build flags`, `test_core_bin.c` -> `meson test -C build core_bin`).
- Always pass `--print-errorlogs`.
- Check `test/unit/meson.build` and `test/integration/meson.build` when adding a new test file.

### Benchmarks (`test/bench/`)
```bash
meson setup /tmp/rz-bench "$WT" -Dbuildtype=release -Denable_benchmarks=true -Dsubprojects_check=false
ninja -C /tmp/rz-bench test/bench/bench_<name>
meson test -C /tmp/rz-bench <name> --benchmark -v
```
