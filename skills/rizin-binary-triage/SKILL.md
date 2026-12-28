---
name: rizin-binary-triage
description: >-
  Quick binary triage with Rizin: open with analysis (-A), and inspect
  format info, sections, strings, imports, and entrypoints via rz-bin or i*.
license: LGPL-3.0-only
---

# Rizin binary triage

First-pass metadata on an unknown executable. For output bounding, JSON parsing, and deeper analysis workflow, defer to [`skills/rizin-analysis/SKILL.md`](../rizin-analysis/SKILL.md).

## Open and analyze

```sh
rizin -A /path/to/binary          # runs deep auto-analysis (aaa)
```

`-A` is documented in `rizin -h` / `binrz/man/rizin.1` as running analysis equivalent to `aaa`.

Prefer a **single** JSON object from `rz-bin` rather than concatenating several `*j` dumps from `rizin -qc` (those are separate documents and unbounded `izj`/`izzj` can blow agent context):

```sh
rz-bin -j -I -S -i -z /path/to/binary
```

Inside a session, bound large string tables with table queries instead of raw `izj`/`izzj`:

```
iz:*/head/40:json
izx:string/str/http:json
```

## Info commands (`i` family)

| Command | Purpose |
| --- | --- |
| `i` / `ia` | File info / summary of imports, exports, sections, … |
| `iI` / `iIj` | Binary info (arch, bits, baddr, …); `j` for JSON |
| `iS` / `iSj` | Sections (`iSS` for segments) |
| `iz` | Strings from the binary string table (prefer `iz:...:json` bounds) |
| `izz` | Strings scanned across the whole file (bound before dumping) |
| `izx` | Strings that have xrefs |
| `ii` / `iij` | Imports |
| `ie` / `iej` | Entrypoints (`iee` for init/fini-style entries) |
| `iE` / `iEj` | Exports |
| `is` / `isj` | Symbols |
| `il` / `ilj` | Linked libraries |

Query live help with `i?` / `iI??` rather than guessing flags.

## Practical sequence

1. `rz-bin -j -I -S -i -z binary` (or `rizin -A binary`)
2. Skim info / sections / imports / entrypoints
3. Sample strings with a bounded query (`iz:*/head/40:json`)
4. Hand off interesting addresses to analysis (`pdf` / `axt` — see rizin-analysis / rizin-disasm-analysis)
