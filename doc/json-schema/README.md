# Rizin JSON Output Schemas

This directory contains versioned [JSON Schema (Draft 2020-12)](https://json-schema.org/draft/2020-12/schema) specifications for Rizin's core JSON (`*j`) commands.

## Layout

- `v1/<cmd>.schema.json`: Version 1 schemas for 30 core binary-info, analysis, disassembly, cross-reference, flag, IO, register, comment, and type JSON commands.
- Each schema declares:
  - `$schema`: `https://json-schema.org/draft/2020-12/schema`
  - `$id`: `https://rizin.re/schemas/v1/<cmd>.schema.json`
  - `x-rizin-command`: canonical base command name in `librz/core/cmd_descs/*.yaml`

## Validation

Run schema structure, command-descriptor registration, and validator self-tests (no Rizin build required):

```bash
python3 sys/validate_json_schemas.py --check-schemas --self-test
```

Validate live `rizin` JSON output against all v1 schemas using `test/bins` fixtures:

```bash
python3 sys/validate_json_schemas.py --check-schemas --rizin build/binrz/rizin/rizin --bins test/bins
```
