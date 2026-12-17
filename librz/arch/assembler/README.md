# Multi-line assembler

This directory implements `rz_asm_assemble_source()`: it turns a source with
labels, directives, macros and instructions into bytes. The syntax follows
GNU as where possible. The instructions themselves are encoded by the
selected `RzAsmPlugin`; this code handles everything around them.

`rz_asm_assemble_instruction()` (in `../asm.c`) is the single-instruction
API: it calls the plugin once, with no labels or directives, and returns an
`RzAsmAssembleStatus`.

## Files

| File                  | Content                                                                                       |
|-----------------------|-----------------------------------------------------------------------------------------------|
| `assembler_private.h` | Shared types (`Assembler`, `AsmStmt`, `AssemblerDir`, `AssemblerArch`, ...) and `RZ_IPI` functions |
| `assembler.c`         | Pipeline: parsing, symbols, expressions, layout passes, literal pools, link, public API      |
| `directives.c`        | Generic directives (`.byte`, `.align`, `.section`, `.include`, ...) and directive lookup     |
| `conditionals.c`      | Conditional assembly (`.if` family, `.else`, `.elseif`, `.endif`) and `.err`, `.error`, `.warning` |
| `macros.c`            | Macros (`.macro`, `.endm`, `.exitm`, `.purgem`) and repeated blocks (`.rept`, `.irp`, `.irpc`, `.endr`) |
| `arch_arm.c`          | arm: `@` comments, `.arm`, `.thumb`, `.syntax`, `.thumb_func`                                 |
| `arch_sh.c`           | sh: `!` comments                                                                              |
| `arch_x86.c`          | x86: `.align` in bytes, `.intel_syntax`, `.att_syntax`                                        |

The public declarations are in `librz/include/rz_asm.h`. The fallback to
another plugin of the same architecture, when the selected one cannot
assemble, is `asm_get_assemble_callback()` in `../asm.c`.

## Pipeline

```
source ──► 1. parse ──► 2. collect ──► 3. layout (passes until stable) ──► 4. encode ──► 5. link ──► RzAssemblerOutput
            │
            ├─ comments removed, statements split
            ├─ .include, .if, .macro, .rept ... run here
            └─ macro invocations expanded here
```

1. **Parse** (`assembler_parse()`): the text is split into statements. A
   statement ends at a newline or at `;`. Each statement is a label (`name:`),
   a directive (`.name args`) or an instruction (anything else); `name = expr`
   is the same as `.set name, expr`. Some directives run during parsing
   instead of being kept (`AssemblerDir.parse`):
   - `.include` parses another file in place;
   - the conditional directives keep or drop the following statements;
   - `.macro` and the repeated blocks record their body as text, up to
     `.endm`/`.endr`. A repeated block is expanded and parsed as soon as it
     ends. A macro is expanded and parsed each time a statement starts with
     its name.

   Parsing produces the `Assembler.stmts` vector.
2. **Collect** (`assembler_collect()`): every label and constant
   (`.equ`/`.set`) is registered in `Assembler.symbols`, so forward
   references are known. A duplicate name is an error.
3. **Layout** (`assembler_layout_and_encode()`): passes over all the
   statements (`assembler_pass()`) run until no symbol value and no section
   base changes, up to `ASSEMBLER_MAX_PASSES`. Each pass gives every statement
   its address and assembles it with the values known so far. During these
   passes, errors are ignored and an instruction that cannot be encoded yet
   gets size 0.
4. **Encode**: a last pass in strict mode (`Assembler.final`), where every
   error is reported. If a symbol still changes here, the assembly fails.
5. **Link** (`assembler_link()`): the sections are concatenated (`.text`
   first, then the others in order of appearance), each followed by its
   literal pool, into an `RzAssemblerOutput`.

The `RzAsm` state that the directives can change (plugin, bits, cpu,
endianness, syntax) is saved by `assembler_new()`. It is restored at the
start of every pass and when the assembler is freed, so the caller's
`RzAsm` is unchanged afterwards.

## Statements and symbols

- `AsmStmt` keeps the text of a statement, where it comes from (file and
  line, for the error messages) and, after each pass, its section, address
  and encoded bytes.
- Labels take the address of the next statement. Constants are evaluated
  at every pass by `.set`/`.equ`, so they can depend on labels defined later.
- Before an instruction is passed to the plugin, `assembler_substitute()`
  replaces each symbol with its value, and `.` with the statement address.
  The mnemonic is never replaced. In the first pass, a symbol defined later
  takes the statement address as a placeholder.
- Names that the source does not define can be resolved by an external
  lookup (`rz_asm_set_symbol_lookup()`, for example the flags in rizin).
  To avoid replacing a register by a flag with the same name, an
  instruction is first encoded as written, and the lookup is used only if
  that fails.
- Expressions are evaluated with `rz_num_math_value()` after substitution
  (`assembler_eval()`). Character constants such as `'a'` and `'\n'` are
  accepted.
- The conditions of `.if` and the count of `.rept` are evaluated while
  parsing (`assembler_parse_eval()`), as in GNU as. So they can use only the
  constants defined before them and the external symbols, never labels or `.`.

## Sections and literal pools

`.section name` switches the output section of the following statements.
An instruction operand written as `=expr` (as in `ldr r0, =value` on arm)
puts `expr` into the literal pool of the current section and becomes the
address of that slot. The plugin then decides whether it can encode a load
from that address. Slots are 4 bytes, or 8 bytes on 64 bits, aligned, and
equal values share one slot. The pool is placed after the last statement of
its section.

## Directives

A directive is described by an `AssemblerDir` entry:

- `handler` (`AsmDirHandler`) runs at every pass. It can change the state,
  for example `.arch` or `.bits`, or emit bytes with `assembler_emit()`.
  Because it runs in source order, a state change affects only the
  following statements.
- `parse` (`AsmDirParse`) runs once, while parsing (`.include`, the
  conditionals and the macros). The statement is not kept.
- `defines_symbol` marks `.equ`/`.set`, whose name is registered by the
  collect step.
- `conditional` marks the directives that must be seen also inside a false
  conditional block, to track the nesting.

The generic directives are in `generic_directives[]` in `directives.c`; each
entry has a short comment with its syntax, and each handler has a doxygen
comment that explains it in full. `rz-asm -hh` lists the directives
(`rz_asm_list_directives()`).

## Architecture specific behavior

An `AssemblerArch` changes the generic behavior for one architecture
(`RzAsmPlugin.arch`):

- `comments`: extra characters that start a comment (`;`, `#` and `//` work
  everywhere, `/* */` too);
- `align_in_bytes`: `.align n` aligns to `n` bytes instead of `2^n`, as GNU
  as does on that architecture;
- `directives`: extra directives, looked up after the generic ones.

The parser uses the descriptor of the architecture selected at that point
of the source (`Assembler.parse_arch`, changed by `.arch`). So after
`.arch arm`, `@` starts a comment and `.thumb` is known.

To add an architecture:

1. If it only needs `align_in_bytes`, add a one-line descriptor next to the
   others in `assembler.c`.
2. Otherwise, create `arch_<name>.c` with the directive handlers, a
   directive table and an `RZ_IPI const AssemblerArch assembler_arch_<name>`.
   Declare it in `assembler_private.h` and add the file to
   `librz/arch/meson.build`.
3. Add the descriptor to `assembler_archs[]` in `assembler.c`.

## Errors

Errors are logged with `assembler_error()`/`assembler_warn()`. Both
prefix the message with `assembler:`, the file (for included files) and the
line. Statements produced by a macro or a repeated block report the line of
the invocation. On failure, `rz_asm_assemble_source()` returns NULL.

The plugins never log. They return an `RzAsmAssembleStatus`, with an
optional message set through `rz_asm_assemble_error()`, and the assembler
reports it in the final pass.

## Limits

| Limit                         | Value                         |
|-------------------------------|-------------------------------|
| Output size                   | `ASSEMBLER_MAX_SIZE` (`ST32_MAX`) |
| Layout passes                 | `ASSEMBLER_MAX_PASSES` (16)   |
| Nested `.include`             | `ASSEMBLER_MAX_INCLUDE_DEPTH` (16) |
| Nested macro expansions       | `ASSEMBLER_MAX_MACRO_DEPTH` (100) |
| `.rept` count                 | `UT16_MAX`                    |

## Tests

- `test/unit/test_assembler.c`: unit tests for the directives, macros,
  conditionals, symbol lookup, round trips and `rz_asm_assemble_instruction()`.
- `test/db/tools/rz_asm`, `test/db/cmd/cmd_pa` and `test/db/asm/*`:
  integration tests through `rz-asm` and `rizin`.
