---
name: rizin-search
description: >-
  Search inside binaries with Rizin: strings (/z), hex (/x), values (/v),
  assemble (/a), disasm sequences (/ad), magic (/m), cryptographic material
  (/cm), and ROP gadgets (/R). Companion: rz-find.
license: LGPL-3.0-only
---

# Rizin searching

Focused search cheatsheet. For output bounding (`/zt:*/head/N:json`), session ergonomics, and radare2→Rizin traps, defer to [`skills/rizin-analysis/SKILL.md`](../rizin-analysis/SKILL.md).

## In-session search

`/` is a command *group* with no bare handler (`cmd_descs.yaml`); do not run `/ <str>` (that is radare2-style). Lead with concrete subcommands:

| Command | Purpose |
| --- | --- |
| `/z "<str>"` | String search (optional encoding/flags; see `/z??`) |
| `/x <hex>` | Raw hexadecimal pattern search |
| `/v <value>` | Search for numeric values |
| `/a "<asm>"` | Assemble the instruction and search its bytes |
| `/ad "ins1;ins2"` | Match linear disassembly instruction sequences (e.g. `/ad "push; mov"`) |
| `/m` | Magic signature / magic constants search (`/mb` for recognized binary headers) |
| `/cm [type]` | Cryptographic material (`all`, `aes128`/`192`/`256`, `sm4be`/`le`, `rsa`, `ecc`, `safecurves`, `x509`) |
| `/R` | List / filter return-terminated ROP gadgets |

Examples:

```
/x 9090c3
/z "HTTP"
/a "nop"
/ad "push; mov"
/m
/cm aes256
/Rq "pop rdi"              # filter ret-terminated gadgets by instruction text
/R "pop rdi; ret"          # same idea with an explicit multi-insn filter string
```

`/R` already enumerates return-terminated gadgets (`cmd_search.yaml`); quote filters that contain spaces or `;` so the shell parser does not split them into a second command.

Append `j` where supported for JSON (e.g. `/xj`, `/zj`, `/Rj`). Restrict range with eval/search config or `@` modifiers as documented in `/?` / `e??` (`search.from`, `search.to`, …). Bound large result sets with table queries (see rizin-analysis).

## Outside rizin: `rz-find`

```sh
rz-find -x 9090c3 /path/to/binary
rz-find -s 'password' /path/to/dir
```

See `binrz/man/rz-find.1` for `-x` (hex), string modes, and recursive directory search.

## Tips

- Run `aaa` first when you need hits correlated with functions/xrefs.
- Large `/R` scans can be slow on big code sections; narrow the range when possible.
- Help: `/?`, `/z??`, `/x??`, `/v??`, `/a??`, `/ad??`, `/m??`, `/cm??`, `/R??`.
