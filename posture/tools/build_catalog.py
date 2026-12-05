#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
"""Generate the CATALOG block of the two check scripts from catalog/*.tsv.

Usage: python3 tools/build_catalog.py          rewrite the blocks, then rebuild the checkers
       python3 tools/build_catalog.py --check  exit 1 when a block is stale or the catalog is inconsistent

Unix items (kisa-unix-2026.tsv) go to posture_check.sh; Windows server and PC items
(kisa-windows-2026.tsv, kisa-pc-2026.tsv) go to posture_check.ps1.
The block sits between "# BEGIN CATALOG" and "# END CATALOG". Line format:
id|severity|category|policy|control|risk|title_en  (ASCII only, so the scripts stay ASCII).
In bash it is CATALOG='...'; in PowerShell a single-quoted here-string $CATALOG = @' ... '@.

The checkers are assembled from fragments by tools/build_posture.py. This tool writes the block into the
core fragment of each checker that holds it (src/<platform>/parts/), then runs tools/build_posture.py to
rebuild the official checkers. --check compares the block of the fragment and of the checker.

Also checked: ids, severity, risk, category, policy flag and control of every row, the Korean text
columns, and that each item has a check function in an item fragment of some pack
(packs/*/<platform>/items/*/check.*). A rewrite goes through a temporary file next to the fragment that
keeps the fragment's mode, then replaces it.
Prints one "FAIL ..." line per problem. Exit: 0 consistent (or blocks rewritten), 1 a problem found,
2 tools/build_posture.py found a layout error.
"""
import importlib.util
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CAT = ROOT / "catalog"
# platform: (item catalogs, check script, fragment platform directory, id pattern, check function pattern)
PLATFORMS = {
    "unix": ([CAT / "kisa-unix-2026.tsv"], ROOT / "posture_check.sh", "linux",
             r"[UX]-\d\d", lambda i: rf"^c_{i}\(\)"),
    "windows": ([CAT / "kisa-windows-2026.tsv", CAT / "kisa-pc-2026.tsv"], ROOT / "posture_check.ps1", "windows",
                r"(W|PC)-\d\d", lambda i: rf"^function c_{i.replace('-', '_')}\b"),
}
CONTROLS = CAT / "controls.tsv"
CATEGORIES = {"account", "file", "service", "patch", "log", "security", "ext"}
BLOCK = re.compile(r"(# BEGIN CATALOG[^\n]*\n)(.*?)(# END CATALOG)", re.S)


def rows(path):
    """Rows of a catalog TSV file as dicts keyed by its header line; # lines are comments."""
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    head = lines[0].split("\t")
    return [dict(zip(head, l.split("\t"))) for l in lines[1:]]


def problems(items, controls, idpat, item_files, fnpat):
    """Consistency errors of one platform's items: field values, unknown controls, missing check functions
    (searched in item_files, the item fragments of every pack)."""
    errs, seen = [], set()
    ctl = {c["control_id"]: c for c in controls}
    for c in controls:
        if c["default_risk"] not in ("L", "M", "H"):
            errs.append(f"control {c['control_id']}: default_risk {c['default_risk']}")
    for r in items:
        i = r["id"]
        if not re.fullmatch(idpat, i): errs.append(f"{i}: malformed id")
        if i in seen: errs.append(f"{i}: duplicate")
        seen.add(i)
        if r["severity"] not in ("H", "M", "L"): errs.append(f"{i}: severity {r['severity']}")
        if r["risk"] not in ("L", "M", "H"): errs.append(f"{i}: risk {r['risk']}")
        if r["category"] not in CATEGORIES: errs.append(f"{i}: category {r['category']}")
        if r["policy"] not in ("0", "1"): errs.append(f"{i}: policy {r['policy']}")
        if r["control"] not in ctl: errs.append(f"{i}: unknown control {r['control']}")
        if not r["title_en"].isascii() or "|" in r["title_en"] or "'" in r["title_en"]: errs.append(f"{i}: title_en must be ASCII without | or '")
        for k in ("title_ko", "criterion_ko", "risk_reason_ko"):
            if not r.get(k): errs.append(f"{i}: {k} empty")
    check = "".join(f.read_text(encoding="utf-8") for f in item_files)
    for r in items:
        if not re.search(fnpat(r["id"]), check, re.M): errs.append(f"{r['id']}: no check function in an item fragment")
    return errs


def catalog_fragment(platform, ext):
    """The core fragment of platform that holds the BEGIN CATALOG line, or None unless exactly one does."""
    found = [p for p in sorted((ROOT / "src" / platform / "parts").glob(f"*.{ext}"))
             if "# BEGIN CATALOG" in p.read_text(encoding="utf-8")]
    return found[0] if len(found) == 1 else None


def build_checkers():
    """Rebuild the official checkers from the fragments with tools/build_posture.py; return its exit code."""
    sys.dont_write_bytecode = True  # no __pycache__ in the source tree
    spec = importlib.util.spec_from_file_location("build_posture", pathlib.Path(__file__).with_name("build_posture.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.main([])


def block(items, ps):
    """Text of the CATALOG block for bash, or for PowerShell when ps is true."""
    body = "\n".join("|".join([r["id"], r["severity"], r["category"], r["policy"], r["control"], r["risk"], r["title_en"]]) for r in items)
    return f"$CATALOG = @'\n{body}\n'@\n" if ps else f"CATALOG='{body}'\n"


def main():
    """Check every platform and, without --check, rewrite stale blocks; return the exit code."""
    check = "--check" in sys.argv[1:]
    controls = rows(CONTROLS)
    errs, counts = [], []
    for name, (cats, chk, plat, idpat, fnpat) in PLATFORMS.items():
        items = [r for c in cats for r in rows(c)]
        counts.append(f"{len(items)} {name}")
        errs += problems(items, controls, idpat, sorted(ROOT.glob(f"packs/*/{plat}/items/*/check{chk.suffix}")), fnpat)
        frag = catalog_fragment(plat, chk.suffix[1:])
        if frag is None:
            errs.append(f"src/{plat}/parts: not exactly one fragment with a BEGIN CATALOG line"); continue
        # the checker is generated from the fragment: rewrite the fragment, compare both
        errs += sync(items, [frag, chk] if check else [frag], check)
    rc = 0 if check else build_checkers()
    for e in errs:
        print(f"FAIL {e}")
    if not errs and check:
        print(f"catalog ok: {', '.join(counts)} items, {len(controls)} controls")
    return 1 if errs else rc


def sync(items, scripts, check):
    """Compare the CATALOG block of each script or fragment with the catalog; rewrite it unless check is true."""
    errs = []
    for s in scripts:
        if not s.exists():
            errs.append(f"{s.name}: not found"); continue
        want = block(items, s.suffix == ".ps1")
        text = s.read_text(encoding="utf-8")
        m = BLOCK.search(text)
        if not m:
            errs.append(f"{s.name}: no BEGIN/END CATALOG block"); continue
        if m.group(2) != want:
            if check:
                errs.append(f"{s.name}: CATALOG block is stale (run tools/build_catalog.py)")
            else:
                tmp = s.with_suffix(".tmp")
                tmp.write_text(text[:m.start(2)] + want + text[m.end(2):], encoding="utf-8", newline="\n")
                tmp.chmod(s.stat().st_mode & 0o7777)
                tmp.replace(s)
                print(f"updated {s.name}")
    return errs


if __name__ == "__main__":
    sys.exit(main())
