# DEVELOPERS

This file is aimed at developers who want to work on the Rizin code base.

## Modules

The libraries live in [librz/](librz/) and the command-line programs in
[binrz/](binrz/). Keep reusable operations in the library that owns the data.
This lets other callers use the same code without running a command and
parsing its output.

Before adding a helper, look in the module and in
[librz/include/rz_util/](librz/include/rz_util/). Check the module's
`meson.build` for libraries it already uses, such as `yxml` for XML in
[`librz/bin`](librz/bin/meson.build).

For example, search the headers for UTF-16 helpers, then locate the
declaration and definition of `rz_utf16_decode()`. The second command
skips indented calls. Add `-W` for function context.

```sh
git grep -ni utf16 -- librz/include/
git grep -nG '^[^[:blank:]].*rz_utf16_decode(' -- librz/
```

Search for the name alone to see how callers and tests use the function.

```sh
git grep -nw rz_utf16_decode -- librz/util/ test/unit/
```

Check the units and error returns before reusing a function.
`rz_utf16_decode()` returns the number of bytes consumed for one code point.
It returns zero on failure, so a loop that simply adds the result to its
offset can get stuck. Avoid APIs marked `RZ_DEPRECATE` in new code.

## Documentation

There is support for Doxygen document generation in this repo.
By running `doxygen` in the root of this repository, it will autodetect the
Doxyfile and generate HTML documentation into
[doc/doxygen/html/index.html](./doc/doxygen/html/index.html).

To get the same output CI produces, including the
[Doxygen Awesome](https://github.com/jothepro/doxygen-awesome-css) theme, build
the `doc` target instead:

```bash
meson setup build -Denable_doc=true
ninja -C build doc
```

The documentation ends up in `build/doc/html/index.html`. Configuring with
`-Dwerror=true` additionally turns every Doxygen diagnostic into an error, which
is what the CI job does; it needs the same Doxygen version as CI (the one
shipped by Ubuntu 24.04), since newer releases report more broken references.

If you're contributing code or willing to update existing code, you should use the
doxygen C-style comments to improve documentation and comments in code.
See the [Doxygen Manual](http://www.doxygen.nl/manual/index.html)
for more info. Example usage can be found [here](http://www.doxygen.nl/manual/docblocks.html).

Document functions in their `.c` files. Explain what callers need to know
about units, failure cases and object lifetimes. For example, callers of
[`rz_buf_new_with_bytes()`](librz/util/buf.c) need to know when they can
release the input.

```c
/**
 * \brief Create a buffer with a copy of the input.
 * \param bytes Input data. May be NULL only if \p len is zero.
 * \param len Number of bytes to copy.
 * \return A buffer to release with rz_buf_free(), or NULL on failure.
 *
 * The caller may reuse or free \p bytes as soon as the function returns.
 */
```

Annotate pointer parameters in the function signature. Use `const` for
read-only data and `RZ_OUT` for output-only parameters. Use `RZ_OWN` when
the function takes ownership and `RZ_BORROW` when the caller retains it.
See [Custom Pointer Modifiers](#custom-pointer-modifiers) for details.

In order to improve the documentation and help newcomers, documenting code is mandatory.

You should add or update the documentation of:
- code written by you.
- existing Rizin code you changed.

Exceptions:
- Trivial changes.

If you have not updated the documentation, explain why.
E.g.: `Bug fix did not change the general behavior of the function. No documentation update needed.`

## Code style

### C

In order to contribute with patches or plugins, we encourage you to use the same
coding style as the rest of the code base.

* Use git-clang-format-20 to format your code. If clang-format-20 is not available on
  your Debian-based distribution, you can install it from https://apt.llvm.org/.
  You should invoke it as below (after making sure that your local copy of `dev`
  is up-to-date and your branch is up-to-date with `dev`):

```bash
git-clang-format-20 --extensions c,cpp,h,hpp,inc --style file dev
```

  There is a script available to run on all source files; you will need python and
  the gitpython python library, which you may install e.g. from pip. Invoke it as
  follows (after making sure that your local copy of `dev` is up-to-date and your
  branch is up-to-date with `dev`):

```bash
./sys/clang-format.py
```

* Lines should be at most 100 chars. A tab is considered as 8 chars. If it makes
  things more readable, you can use more than 100 characters, but this should be
  the exception, not the rule.

* Always use braces for if and while.

* In general, don't use goto. The goto statement only comes in handy when a
  function exits from multiple locations and some common work such as cleanup
  has to be done. If there is no cleanup needed, then just return directly.
* Choose label names which say what the goto does or why the goto exists.  An
  example of a good name could be "out_buffer:" if the goto frees "buffer".
  Avoid using GW-BASIC names like "err1:" and "err2:".
* Use `rz_return_*` functions to check preconditions that are caused by
  programmers' errors. Please note the difference between conditions that should
  never happen, and that are handled through `rz_return_*` functions, and
  conditions that can happen at runtime (e.g. `malloc()` returns `NULL`, input coming
  from user, etc.), and should be handled in the usual way through if-else.

```c
int check(RzCore *c, int a, int b) {
	rz_return_val_if_fail(c, false);
	rz_return_val_if_fail(a >= 0 && b >= 1, false);

	if (a == 0) {
		/* do something */
		...
	}
	... /* do something else */
}
```

* Use `rz_warn_if_reached()` macros to emit a runtime warning if the code path is reached.
  It is often useful in a switch cases handling, in the default case:

```c
switch(something) {
	case EXPECTED_CASE1:
		...
		break;
	case EXPECTED_CASE2:
		...
		break;
	case UNEXPECTED_CASE:
		rz_warn_if_reached();
		break;
	...
}
```

* Do not use magic numbers in your code. Magic numbers are constant numbers
  which are important but it isn't trivial to know what they mean.
  These numbers must be defined in a macro or, if type is important, in a typed constant.

```c
// BAD
//
// What does 8 mean here? Is it an instruction length, some kind of word width?
for (ut64 offset = paddr; offset + 8 <= end; offset += 8) {
```

```c
// GOOD
#define ARM64_PTR_WIDTH 8
for (ut64 offset = paddr; offset + ARM64_PTR_WIDTH <= end; offset += ARM64_PTR_WIDTH) {
...
#undef ARM64_PTR_WIDTH
```

* Split long conditional expressions into small `static inline` functions to make them more readable:

```diff
+static inline bool inRange(RzBreakpointItem *b, ut64 addr) {
+       return (addr >= b->addr && addr < (b->addr + b->size));
+}
+
+static inline bool matchProt(RzBreakpointItem *b, int rwx) {
+       return (!rwx || (rwx && b->rwx));
+}
+
 RZ_API RzBreakpointItem *rz_bp_get_in(RzBreakpoint *bp, ut64 addr, int rwx) {
        RzBreakpointItem *b;
        RzListIter *iter;
        rz_list_foreach (bp->bps, iter, b) {
-               if (addr >= b->addr && addr < (b->addr+b->size) && \
-                       (!rwx || rwx&b->rwx))
+               if (inRange(b, addr) && matchProt(b, rwx)) {
                        return b;
+               }
        }
        return NULL;
 }
```

* Structure in the C files

The structure of the C files in Rizin must be like this:

```c
// SPDX-License-Identifier: LGPL-3.0-only
/* Copyright ... */           ## copyright
#include <rz_core.h>           ## includes
static int globals            ## const, define, global variables
static void helper(void) {}   ## static functions
RZ_IPI void internal(void) {}  ## internal apis (used only inside the library)
RZ_API void public(void) {}    ## public apis starting with constructor/destructor
```

* Why return int vs enum

The reason why many places in Rizin-land functions return int instead of an enum type is because enums can't be OR'ed; otherwise, it breaks the usage within a switch statement and swig can't handle that stuff.

```
rz_core_wrap.cxx:28612:60: error: assigning to 'RzRegisterType' from incompatible type 'long'
  arg2 = static_cast< long >(val2); if (arg1) (arg1)->type = arg2; resultobj = SWIG_Py_Void(); return resultobj; fail:
                                                           ^ ~~~~
rz_core_wrap.cxx:32103:61: error: assigning to 'RzDebugReasonType' from incompatible type 'int'
    arg2 = static_cast< int >(val2); if (arg1) (arg1)->type = arg2; resultobj = SWIG_Py_Void(); return resultobj; fail:
                                                            ^ ~~~~
3 warnings and 2 errors generated.
````

* Do not use `assert.h`, use `rz_util/rz_assert.h` instead.

* You can use `export RZ_DEBUG_ASSERT=1` to set a breakpoint when hitting an assert.

* Function names should be explicit enough to not require a comment
  explaining what it does when seen elsewhere in code.

* Use `static` for functions local to a file, `RZ_IPI` for functions shared
  within a library and `RZ_API` for its public API.

* The bindings need the element type of each generic container in a
  struct field, parameter or return type. Put it after the container
  type, as in `RzVector /*<ut64>*/` for values or `RzPVector /*<char *>*/`
  for pointers. The [bindings linter](.github/workflows/linter.yml) also
  checks `static` functions. Keep type comments and
  [pointer modifiers](#custom-pointer-modifiers) consistent between
  declarations and definitions.

* Avoid using global variables, they are evil.

* Do not write ultra-large functions: split them into multiple or simplify
  the algorithm, only external-copy-pasted-not-going-to-be-maintained code
  can be accepted in this way. (gnu code, external disassemblers, etc..)

* Use the Rizin types instead of the ones in `<stdint.h>`, which are known to cause some
  portability issues. So, instead of `uint8_t`, use `ut8`, etc.. As a bonus point they
  are shorter to write.

* Never ever use `%lld` or `%llx`. This is not portable. Always use the `PFMT64x`
  macros. Those are similar to the ones in GLIB. See all macroses in `librz/include/rz_types.h`.

* Never use `offsetof()` macros - it's not supported by some compilers. Use `rz_offsetof()` instead.

* Add a single space after the `//` when writing inline comments:

* When a macro uses `sizeof` to determine a buffer's capacity, pass an
  array. For example, [`rz_strf()`](librz/include/rz_util/rz_str.h) would
  use the size of the pointer if you passed a `char *`.

* Don't overuse macros!
  Moving syntactically repetitive code patterns up to 3 lines into a macro is fine.
  But anything that hides non-trivial semantics is not allowed.
  It makes debugging really hard, hides code logic, and screws test coverage reports.

  Examples:
  ```c
  // OK: If the member `ops` is very often accessed in the code,
  // it is fine to simplify the syntax with a macro.
  #define GET_OP_N(n) insn->details->ops[n]
  ```

  ```c
  // OK: Repetitive but **simple** initialization patterns.
  #define TOKEN(_type, _pat) \
  	do { \
  		RzAsmTokenPattern *pat = RZ_NEW0(RzAsmTokenPattern); \
  		pat->type = RZ_ASM_TOKEN_##_type; \
  		pat->pattern = rz_str_dup(_pat); \
  		rz_pvector_push(pvec, pat); \
  	} while (0)

  // [...]
  void set_tokens() {
    RzVector *pvec = rz_pvector_new();
  	TOKEN(RZ_ASM_TOKEN_REGISTER, "(ptr)");
  	TOKEN(RZ_ASM_TOKEN_OPERATOR, "(\\[)|(\\])");
  	TOKEN(RZ_ASM_TOKEN_SEPARATOR, "(\\s+)");
  }
  ```

  ```c
  // OK: Repetitive but **simple** function definitions implemented for each **type**.
  // This case is rare!
  //
  // In C++ or other languages this would be done with templates or generics.
  // C doesn't have this, so macros are fine in this case.
  #define DEF_TEMPLATE_FCN(T) \
  T template_like_function() { \
    return (T) (sizeof(T) * sizeof(T)); \
  }
  DEF_TEMPLATE_FCN(ut8);
  DEF_TEMPLATE_FCN(ut16);
  DEF_TEMPLATE_FCN(ut32);
  DEF_TEMPLATE_FCN(ut64);
  ```

  ```c
  // NOT OK: This hides semantics.
  // Implement the case in a static function instead and call it.
  #define REPETITIVE_CASE(n) \
    int i = some_fcn(n); \
    i <<= 8; \
    i &= 0x80000; \
    ret = i * other_fcn(n); \
    break;

  // [...]
  switch(x) {
  case 1:
    REPETITIVE_CASE(1)
  case 2:
    REPETITIVE_CASE(2)
  case 3:
    REPETITIVE_CASE(3)
  }
  ```

```c
int sum = 0; // set sum to 0
```

* If you want to iterate over values of your struct, implement `bool mystruct_as_iter(RzIterator *iterator)` and `bool mystruct_as_iter_mut(RzIterator *iterator)` for them.
  See `rz_iterator.h` for details about the iterator.

* If you need bitmaps, do not shift and OR the bits manually on `ut32`. Use bit vectors from `rz_bitvector.h` instead.

### Shell Scripts

* Use `#!/bin/sh`

* Do not use bashisms `[[`, `$'...'` etc.

* Use our [shellcheck.sh](https://github.com/rizinorg/rizin/blob/master/sys/shellcheck.sh) script to check for problems and for bashisms.

### Python Scripts

* Code must run under Python 3.6 (for [Debian "wheezy" compatibility](https://github.com/rizinorg/rizin/pull/2870#issuecomment-1205338140)).

## Manage Endianness

Use the byte order specified by the data format. Dereferencing a byte
buffer as a `ut32 *` assumes the host's byte order and may violate alignment
and aliasing rules.

### Endian helper functions

For bytes already in memory, check that the entire field is available
before using the helpers in [rz_endian.h](librz/include/rz_endian.h).
They take a pointer without a length.

```c
const ut8 bytes[] = { 0x10, 0x20, 0x30, 0x40 };
ut32 le = rz_read_le32(bytes); // 0x40302010
ut32 be = rz_read_be32(bytes); // 0x10203040
```

For an [RzBuffer](librz/include/rz_util/rz_buf.h), use a typed read and
check its result. When the file header determines the byte order, pass
that information to the reader.

```c
ut32 count;
if (!rz_buf_read_ble32_at(buf, offset, &count, big_endian)) {
	return false;
}
```

When reading a fixed-size record with `rz_buf_read_at()`, compare the byte
count with the full record size. A short read can still return a positive
count.

Validate counts and lengths against the remaining input and the destination
capacity before allocating or copying. Check for
[arithmetic overflow](librz/include/rz_types_overflow.h) before computing
sizes. A valid 64-bit length may still be too large for `size_t` on a
32-bit host.

## Packed structures

Due to the various differences between platforms and compilers Rizin
has a special helper macro - `RZ_PACKED()`. Instead of non-portable
`#pragma pack` or `__attribute__((packed))` it is advised to use this macro
instead. To wrap the code inside of it you just need to write:
```c
RZ_PACKED(union mystruct {
	int a;
	char b;
})
```
or in case of typedef:
```c
RZ_PACKED(typedef structmystruct {
	int a;
	char b;
})
```

## Commands

Edit the YAML files in [librz/core/cmd_descs/](librz/core/cmd_descs/).
Configure Meson with PyYAML installed and rebuild. Include any changes to
the generated `cmd_descs.c` and `cmd_descs.h` in the same commit, since
builds without PyYAML use the checked-in files. See the
[command guide](doc/rzshell.md) for handlers and output modes.

## JSON

Use [PJ](librz/include/rz_util/rz_pj.h) to write JSON so that strings are
escaped correctly. In a command handler that receives an `RzCmdStateOutput`,
the command framework owns the writer and prints the result.

```c
if (state->mode == RZ_OUTPUT_MODE_JSON) {
	PJ *pj = state->d.pj;
	pj_o(pj);
	pj_ki(pj, "id", id);
	pj_ks(pj, "name", name);
	pj_end(pj);
}
```

If you create your own writer with `pj_new()`, use `pj_string()` to borrow
its output and `pj_free()` when done. To keep the output, `pj_drain()`
frees the writer and returns a string for the caller to free.

To read JSON, pass a writable string to
[`rz_json_parse()`](librz/include/rz_util/rz_json.h). It parses in place.
Keep the string alive until you free the tree with `rz_json_free()`.

## Choosing a test

Test the interface whose behavior changed.

* For a self-contained C API test, call the function directly in
  [test/unit/](test/unit/). The [CI build](.github/workflows/ci.yml)
  runs these tests before fetching `test/bins/`.
* For interactions between modules or an API test that needs a sample
  binary from `test/bins/`, use [test/integration/](test/integration/).
* For command output or diagnostics, add an `rz-test` case in [test/db/](test/db/).
  See [test/db/cmd/](test/db/cmd/) for commands and [test/db/asm/](test/db/asm/)
  for assembly and disassembly.

For a regression, check that the test fails for the expected reason before
the fix and passes afterwards. When updating expected output, check that
each difference follows from the intended change.

Look for an existing input in
[rizin-testbins](https://github.com/rizinorg/rizin-testbins) before adding
a binary. To test how a parser handles truncation, first check that the
original loads, then truncate a copy and check the result. This rules out
a test that passes just because the file was missing.

See [test/README.md](test/README.md) for test formats and how to run tests.
When reporting a speedup, run the [benchmark](test/README.md#benchmarks)
before and after the change with the same input and build options.

## Licenses

Rizin is trying to comply with the Software Package Data Exchange® (SPDX®),
an open standard to communicate in a clear way licenses and copyrights, among
other things, of a software. All files in the repository should either have
an header specifying the copyright and the license that apply or an entry in
the [REUSE.toml](REUSE.toml) file. All pieces of code copied from other projects
should have a license/copyright entry as well.

In particular, the SPDX header may look like:
```C
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only
```

You can use the [REUSE Software](https://reuse.software/) to check the
compliance of the project and get the licenses/copyright of each file.

## Custom Pointer Modifiers

In Rizin code, there are some conventions to help developers use pointers more safely, which are defined in `librz/include/rz_types.h`:

```c
#define RZ_IN           /* do not use, implicit */
#define RZ_OUT          /* parameter is written, not read */
#define RZ_INOUT        /* parameter is read and written / return value is copy of RZ_INOUT parameter */
#define RZ_OWN          /* pointer ownership is transferred */
#define RZ_BORROW       /* pointer ownership is not transferred, it must not be freed by the receiver */
#define RZ_OWN_IF_VALID /* pointer ownership is transferred if parameter is valid, otherwise it is not transferred */
#define RZ_NONNULL      /* pointer cannot be null */
#define RZ_NULLABLE     /* pointer can be null */
#define RZ_DEPRECATE    /* should not be used in new code and should/will be removed in the future */
```

### Usage of Modifiers

Most of these modifiers are self-explanatory, and you can see brief explanations in the comments. However, `RZ_OWN`, `RZ_BORROW` and `RZ_OWN_IF_VALID` can be a bit tricky for new developers.

Sometimes it may not be immediately clear whether the object you are getting from a function or passing to a function should be freed or not by the caller.
Rizin uses `RZ_OWN`, `RZ_BORROW` and `RZ_OWN_IF_VALID` to indicate pointer ownership,
so you don't have to read complicated function definitions to know whether the caller should still free objects or not.

You can use the 3 modifiers in 2 places, and their explanations are as follows:

- **Before the return type of a function**:
  - `RZ_OWN`: The ownership of the returned object is transferred to the caller. The caller *owns* the object, so it must free it (or ensure that something else frees it).
  - `RZ_BORROW`: The ownership of the returned object is not transferred. The caller can use the object, but it does not own it, so it should not free it.
- **Before the parameter of a function**:
  - `RZ_OWN`: The ownership of the passed argument is transferred to the callee. The callee now owns the passed object and it is its duty to free it (or ensure that something else frees it). In any case, the caller should not care anymore about freeing that passed object.
  - `RZ_BORROW`: The ownership of the passed argument is *not* transferred to the callee, which can use it but it should not free it. After calling this function, the caller still owns the passed object and it should ensure that at some point it is freed.
  - `RZ_OWN_IF_VALID`: If the passed argument is valid as determined by the callee, the same semantics as `RZ_OWN` apply (callee owns the passed object). Otherwise, the same semantics as `RZ_BORROW` apply (callee returns ownership of passed object to caller).

### Guidelines for Functions

#### Functions Returning Pointers
- **Arguments (Pointers)**: Must have both ownership and nullability definitions specified.
- **Return Value**: Must have ownership defined and, unless otherwise specified, it is assumed to be `RZ_NULLABLE`.

#### Functions Handling `NULL` Pointers
- **Arguments (Pointers)**: Must be marked with `RZ_NULLABLE`.
- **Assertions**: There should not be any assertions on these arguments as the function is expected to handle `NULL` pointers.

### Examples:

```c
RZ_OWN MyString *capitalize_str(RZ_BORROW char *s) {
  MyString *m = RZ_NEWS(MyString);
  m->s = strdup(s);
  capitalize(m->s);
  return m;
}

int main() {
  char *s = rz_str_dup("Hello World");
  MyString *m = capitalize_str(s);
  // s was RZ_BORROW, so main MUST free it
  free(s);
  // ... use m ....
  // m was RZ_OWN, so main now has to free it
  my_string_free(m);
}
```

```c
RZ_BORROW MyString *capitalize_str(RZ_BORROW MyFile *f, RZ_OWN char *s) {
  MyString *m = RZ_NEWS(MyString);
  m->s = s;
  capitalize(m->s);
  f->m = m;
  return m;
}

int main() {
  char *s = strdup("Hello World");
  MyFile *f = create_my_file();
  MyString *m = capitalize_str(f, s);
  // s was RZ_OWN, so main does not need to free it. s is now owned by `m`
  // ... use m ....
  // m was RZ_BORROW, so main is just borrowing it from `f`, and it does not have to free it.
  my_file_free(f);
  // f was created by main and never transferred to anything else, so main needs to free it.
}
```

- You should use these modifiers consistently in both function definition and declaration.
- You should use these modifiers when and only when it makes sense. For example, if your function returns `const char *`, the caller should not free it because of the `const`. So specifying `RZ_BORROW` in this case is probably redundant.
- Since they are used as indications to developers with no special compiler-time restrictions, there is no good way to check if you have used them correctly.
