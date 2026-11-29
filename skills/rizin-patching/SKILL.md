---
name: rizin-patching
description: >-
  Patch binaries in Rizin: reopen writable (oo+ or -w), write hex (wx),
  assemble into place (wa / wai / wao), and dry-run via io.cache (wc*).
license: LGPL-3.0-only
---

# Rizin patching and writing

Focused add-on for mutating binaries. For headless session ergonomics, JSON/`*j` parsing, and radare2→Rizin traps, see [`skills/rizin-analysis/SKILL.md`](../rizin-analysis/SKILL.md).

## Open writable

```sh
rizin -w /path/to/binary          # open in write mode (-w)
```

Inside a session that was opened read-only:

```
oo+                               # reopen current file in write mode
```

`oo+` is defined in `cmd_open` as “Reopen current file or file <fd> in write mode”. Writes modify the mapped file; keep backups.

## Write bytes and instructions

| Command | Purpose |
| --- | --- |
| `wx <hex>` | Write hexadecimal bytes at the current offset |
| `wa "<asm>"` | Assemble instruction(s) and write at the current offset |
| `wai "<asm>"` | Assemble and write *inside* the current instruction (pad remainder with nops) |
| `wao nop` | Rewrite the current opcode as a nop (other `wao` operators: see `wao??`) |

Unquoted `;` is a statement delimiter in the shell parser, so multi-instruction assembly must be quoted (see `test/db/cmd/write`):

```
wx 90c3 @ 0x401000         # nop; ret (x86) without mutating seek
wa "nop; ret" @ 0x401000   # assemble then write (arch from asm.arch/bits)
wai "nop" @ 0x401000       # instruction-safe shorter write + nop pad
wao nop @ 0x401000         # turn current insn into a nop
```

Verify with `px` / `pd` after writing. For one-shot patches, `-q` already quits — no trailing `; q`:

```sh
rizin -w -qc 'wx 90c3 @ 0x401000' /path/to/binary
```

## Dry-run with write cache

Enable the write cache so patches stay in memory until committed:

```
e io.cache=true
wx 90c3 @ 0x401000
wc                          # list cached writes
# wci                     # commit all cached writes to the file
# wc-*                    # discard the entire write cache
```

## Safety

- Confirm `asm.arch` / `asm.bits` before `wa` / `wai` / `wao`.
- Prefer smallest change (`wx` for known opcodes, `wa`/`wai`/`wao` when assembling).
- Help: `oo?`, `wx??`, `wa??`, `wai??`, `wao??`, `wc??`.
