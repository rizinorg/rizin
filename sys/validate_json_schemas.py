#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only
"""Validate doc/json-schema/v1/*.schema.json definitions and live rizin *j outputs."""

import argparse
import glob
import json
import os
import re
import subprocess
import sys

DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
VALID_JSON_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}


def _check_type(value, expected):
    if isinstance(expected, list):
        return any(_check_type(value, t) for t in expected)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def validate_instance(value, schema, root=None, path="$"):
    """Validate a JSON instance against a Draft 2020-12 schema subset."""
    if root is None:
        root = schema
    errors = []

    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            return [f"{path}: unsupported $ref {ref!r}"]
        def_name = ref[len("#/$defs/"):]
        defs = root.get("$defs", {})
        if def_name not in defs:
            return [f"{path}: missing $defs entry {def_name!r}"]
        return validate_instance(value, defs[def_name], root, path)

    if "anyOf" in schema:
        if not any(not validate_instance(value, sub, root, path) for sub in schema["anyOf"]):
            errors.append(f"{path}: value did not match anyOf branches")
            return errors

    if "type" in schema and not _check_type(value, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']!r}, got {type(value).__name__}")
        return errors

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: value {value} < minimum {schema['minimum']}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string length {len(value)} < minLength {schema['minLength']}")

    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                errors.extend(validate_instance(v, props[k], root, f"{path}.{k}"))
            elif addl is False:
                errors.append(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                errors.extend(validate_instance(v, addl, root, f"{path}.{k}"))

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: array length {len(value)} < minItems {schema['minItems']}")
        if "items" in schema:
            item_schema = schema["items"]
            for idx, item in enumerate(value):
                errors.extend(validate_instance(item, item_schema, root, f"{path}[{idx}]"))

    return errors


def _validate_schema_node(node, path="$"):
    errors = []
    if not isinstance(node, dict):
        return [f"{path}: schema node must be an object"]
    if "type" in node:
        t = node["type"]
        if isinstance(t, str):
            if t not in VALID_JSON_TYPES:
                errors.append(f"{path}: invalid type {t!r}")
        elif isinstance(t, list):
            for entry in t:
                if entry not in VALID_JSON_TYPES:
                    errors.append(f"{path}: invalid union type {entry!r}")
        else:
            errors.append(f"{path}: type must be string or array")
    for k, sub in node.get("properties", {}).items():
        errors.extend(_validate_schema_node(sub, f"{path}.properties.{k}"))
    if "items" in node:
        errors.extend(_validate_schema_node(node["items"], f"{path}.items"))
    if isinstance(node.get("additionalProperties"), dict):
        errors.extend(_validate_schema_node(node["additionalProperties"], f"{path}.additionalProperties"))
    for idx, sub in enumerate(node.get("anyOf", [])):
        errors.extend(_validate_schema_node(sub, f"{path}.anyOf[{idx}]"))
    for k, sub in node.get("$defs", {}).items():
        errors.extend(_validate_schema_node(sub, f"{path}.$defs.{k}"))
    return errors


def load_yaml_json_commands(repo_root):
    """Collect command names that support JSON output from librz/core/cmd_descs/*.yaml."""
    cmds = set()
    yaml_dir = os.path.join(repo_root, "librz", "core", "cmd_descs")
    name_re = re.compile(r"^(\s*)(?:-\s*)?name:\s*([^\s#]+)\s*$")
    for path in sorted(glob.glob(os.path.join(yaml_dir, "cmd_*.yaml"))):
        cur_name = None
        args_indent = None
        with open(path, encoding="utf-8") as f:
            for line in f:
                stripped = line.lstrip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(line) - len(stripped)
                if args_indent is not None and indent <= args_indent:
                    args_indent = None
                if stripped.startswith(("args:", "details:")):
                    args_indent = indent
                    continue
                if args_indent is not None:
                    continue
                m = name_re.match(line)
                if m:
                    cand = m.group(2).strip("\"'")
                    if not cand.startswith("RZ_"):
                        cur_name = cand
                        if cur_name.endswith("j"):
                            cmds.add(cur_name)
                    continue
                if "RZ_OUTPUT_MODE_JSON" in stripped and cur_name:
                    cmds.add(cur_name + "j")
    return cmds


def check_schemas(repo_root):
    schema_dir = os.path.join(repo_root, "doc", "json-schema", "v1")
    files = sorted(glob.glob(os.path.join(schema_dir, "*.schema.json")))
    if not files:
        print(f"ERROR: no schemas found in {schema_dir}", file=sys.stderr)
        return False

    yaml_cmds = load_yaml_json_commands(repo_root)
    ok = True
    for fp in files:
        fname = os.path.basename(fp)
        cmd_name = fname[:-len(".schema.json")]
        try:
            with open(fp, encoding="utf-8") as f:
                schema = json.load(f)
        except Exception as e:
            print(f"ERROR: {fname}: invalid JSON: {e}", file=sys.stderr)
            ok = False
            continue

        errs = []
        if schema.get("$schema") != DRAFT_2020_12:
            errs.append(f"$schema must be {DRAFT_2020_12!r}")
        expected_id = f"https://rizin.re/schemas/v1/{fname}"
        if schema.get("$id") != expected_id:
            errs.append(f"$id must be {expected_id!r}")
        if not schema.get("title"):
            errs.append("missing title")
        x_cmd = schema.get("x-rizin-command")
        if x_cmd != cmd_name:
            errs.append(f"x-rizin-command {x_cmd!r} must match filename command {cmd_name!r}")
        if yaml_cmds and cmd_name not in yaml_cmds:
            errs.append(f"command {cmd_name!r} not registered with JSON mode in cmd_*.yaml")
        errs.extend(_validate_schema_node(schema))

        if errs:
            ok = False
            for err in errs:
                print(f"ERROR: {fname}: {err}", file=sys.stderr)

    if ok:
        print(f"OK: validated {len(files)} JSON schema files in doc/json-schema/v1/")
    return ok


def validate_live(repo_root, rizin_bin, bins_dir):
    elf = os.path.join(bins_dir, "elf", "analysis", "hello-arm32")
    pe_net = os.path.join(bins_dir, "pe", "ch22.exe")
    for req_file in (elf, pe_net):
        if not os.path.isfile(req_file):
            print(f"ERROR: missing fixture {req_file}", file=sys.stderr)
            return False

    # Map schema name -> (target_file, command_to_run)
    cases = [
        ("iIj", elf, "iIj"),
        ("iSj", elf, "iSj"),
        ("iij", elf, "iij"),
        ("isj", elf, "isj"),
        ("iEj", elf, "iEj"),
        ("izj", elf, "izj"),
        ("ilj", elf, "ilj"),
        ("iej", elf, "iej"),
        ("iMj", elf, "iMj"),
        ("icj", pe_net, "icj"),
        ("iRj", pe_net, "iRj"),
        ("iwj", pe_net, "iwj"),
        ("iHj", pe_net, "iHj"),
        ("aflj", elf, "aa; aflj"),
        ("afij", elf, "aa; afij @ main"),
        ("afbj", elf, "aa; afbj @ main"),
        ("afvlj", elf, "aa; afvlj @ main"),
        ("afsj", elf, "aa; afsj @ main"),
        ("axlj", elf, "aa; axlj"),
        ("axtj", elf, "aa; axtj @ main"),
        ("axfj", elf, "aa; axfj @ main"),
        ("pdj", elf, "aa; pdj 4 @ main"),
        ("pdfj", elf, "aa; pdfj @ main"),
        ("aoj", elf, "aa; aoj 2 @ main"),
        ("flj", elf, "flj"),
        ("omlj", elf, "omlj"),
        ("olj", elf, "olj"),
        ("CClj", elf, "CC test @ main; CClj"),
        ("arj", elf, "arj"),
        ("pxj", elf, "pxj 8 @ main"),
    ]

    schema_dir = os.path.join(repo_root, "doc", "json-schema", "v1")
    ok = True
    for name, target, cmd in cases:
        schema_path = os.path.join(schema_dir, f"{name}.schema.json")
        with open(schema_path, encoding="utf-8") as f:
            schema = json.load(f)
        env = os.environ.copy()
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        proc = subprocess.run(
            [rizin_bin, "-N", "-e", "scr.color=0", "-e", "scr.utf8=0", "-q", "-c", cmd, target],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        if proc.returncode != 0:
            print(f"ERROR: live run failed for {name} (rc={proc.returncode}): {proc.stderr[:200]}", file=sys.stderr)
            ok = False
            continue
        raw = proc.stdout.strip()
        try:
            instance = json.loads(raw)
        except json.JSONDecodeError as e:
            print(f"ERROR: {name}: invalid JSON output: {e} (raw={raw[:120]!r})", file=sys.stderr)
            ok = False
            continue
        errs = validate_instance(instance, schema)
        if errs:
            ok = False
            print(f"ERROR: {name}: schema validation failed ({len(errs)} errors):", file=sys.stderr)
            for err in errs[:5]:
                print(f"  - {err}", file=sys.stderr)

    if ok:
        print(f"OK: validated live rizin output against all {len(cases)} v1 schemas")
    return ok


def run_self_test():
    schema = {
        "type": "object",
        "required": ["name", "size"],
        "properties": {
            "name": {"type": "string", "minLength": 1},
            "size": {"type": "integer", "minimum": 0},
            "tags": {"type": "array", "items": {"type": "string"}},
        },
        "additionalProperties": False,
    }
    assert not validate_instance({"name": "main", "size": 16, "tags": ["a"]}, schema)
    assert validate_instance({"name": "main"}, schema)
    assert validate_instance({"name": "main", "size": True}, schema)
    assert validate_instance({"name": "main", "size": -1}, schema)
    assert validate_instance({"name": "main", "size": 1, "extra": 2}, schema)
    assert validate_instance({"name": "main", "size": 1, "tags": [123]}, schema)
    print("OK: validator self-tests passed")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--check-schemas", action="store_true", help="Validate all schema files and YAML registrations")
    parser.add_argument("--self-test", action="store_true", help="Run validator unit self-tests")
    parser.add_argument("--rizin", help="Path to rizin binary for live output validation")
    parser.add_argument("--bins", help="Path to test/bins directory for live output validation")
    args = parser.parse_args()

    if not (args.check_schemas or args.self_test or args.rizin):
        args.check_schemas = True
        args.self_test = True

    ok = True
    if args.self_test:
        ok = run_self_test() and ok
    if args.check_schemas:
        ok = check_schemas(args.repo) and ok
    if args.rizin:
        bins = args.bins or os.path.join(args.repo, "test", "bins")
        ok = validate_live(args.repo, args.rizin, bins) and ok
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
