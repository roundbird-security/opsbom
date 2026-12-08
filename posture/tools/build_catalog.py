#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
"""Compatibility entry point: build or check every generated posture file with tools/build_posture.py.

Usage: python3 tools/build_catalog.py          write the checkers, catalog files and expect files of the official packs
       python3 tools/build_catalog.py --check  exit 1 when a generated file is stale, 2 when a pack file is malformed

The catalog rows live in the item metas (packs/<pack>/<platform>/items/<ID>/meta.tsv); catalog/kisa-*.tsv and the
CATALOG blocks of the checkers are generated from them. This tool runs tools/build_posture.py without options (or
with --check) and, on a successful check, prints one line "catalog ok: N unix, N windows items, N controls".
Exit codes are those of tools/build_posture.py.
"""
import importlib.util
import pathlib
import sys


def main():
    """Run tools/build_posture.py on the official packs; return its exit code."""
    sys.dont_write_bytecode = True  # no __pycache__ in the source tree
    spec = importlib.util.spec_from_file_location("build_posture", pathlib.Path(__file__).with_name("build_posture.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    check = "--check" in sys.argv[1:]
    unknown = [a for a in sys.argv[1:] if a != "--check"]
    if unknown:
        print(f"build_catalog: unknown argument {unknown[0]} (use --check or nothing)", file=sys.stderr)
        return 2
    return mod.main(["--check"] if check else [], catalog_summary=True)


if __name__ == "__main__":
    sys.exit(main())
