#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
"""Assemble posture_check.sh and posture_check.ps1 from their source fragments.

Usage: python3 tools/build_posture.py                     write both checkers in place from packs/official.txt
       python3 tools/build_posture.py --check             exit 1 when a checker differs from its fragments
       options: --platform linux|windows   one checker only
                --packs ID,ID,...          packs to include, in this order (default: packs/official.txt)
                --out-dir DIR              write (or compare) the checkers in DIR instead of in place

Layout (paths below posture/):
  src/<platform>/parts/NN-name.<ext>               core fragments of the checker
  src/<platform>/assembly.txt                      core fragments in output order; the line @packs marks
                                                   where the selected packs are inserted
  packs/official.txt                               first-party packs, one id per line, in build order
  packs/<pack>/<platform>/order.txt                fragments of the pack in output order: lib/<file> or items/<ID>
  packs/<pack>/<platform>/lib/<file>               helper blocks of the pack
  packs/<pack>/<platform>/items/<ID>/check.<ext>   comment lines and function of one item
In the three list files, blank lines and lines that start with # are ignored. A pack without a <platform>
directory adds nothing to that checker.

Every fragment starts with the copyright and SPDX lines (after the shebang in the first core fragment).
The first fragment keeps them and every other fragment loses them, so the checker carries them once.
The CATALOG block, written into a core fragment by tools/build_catalog.py, keeps the rows of the selected
items only: a row whose item is in a pack that is not selected is left out. Every row must belong to an item
of some pack, and every selected item must have a row.

Without --out-dir the checkers are written in place. A pack selection other than packs/official.txt needs
--out-dir, and that directory must not be the posture directory, so that a custom build never replaces the
official checkers. A checker is written only when its content changes, through a temporary file in the same
directory that is then renamed over it; it keeps the mode of the file it replaces (0644 for a new file).
A checker that would hold no item is not built: an error with --platform, otherwise "skipped FILE".
Output: "updated FILE" per written checker; with --check one "FAIL FILE: ..." line per stale checker, or one
"posture ok" line. Exit: 0 current or written, 1 a checker is stale (--check), 2 usage or layout error
(one line on stderr).
"""
import argparse
import os
import pathlib
import re
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEADER = "# Copyright 2026 RoundBird Inc.\n# SPDX-License-Identifier: Apache-2.0\n"
# platform: checker file name, fragment extension, check function name of an item id, pattern of item
# function definitions (group 1 is the name after c_), prefix and suffix of the CATALOG block body
PLATFORMS = {
    "linux": {
        "artifact": "posture_check.sh", "ext": "sh",
        "function": lambda i: f"c_{i}",
        "defines": re.compile(r"^(c_[A-Za-z0-9_-]+)\(\)", re.M),
        "rows": re.compile(r"(CATALOG=')(.*)('\n)", re.S),
    },
    "windows": {
        "artifact": "posture_check.ps1", "ext": "ps1",
        "function": lambda i: "c_" + i.replace("-", "_"),
        "defines": re.compile(r"^function\s+(c_\w+)", re.M | re.I),
        "rows": re.compile(r"(\$CATALOG = @'\n)(.*)(\n'@\n)", re.S),
    },
}
BLOCK = re.compile(r"(# BEGIN CATALOG[^\n]*\n)(.*?)(# END CATALOG)", re.S)
PACK_ID = re.compile(r"[a-z0-9][a-z0-9._-]*")
ITEM_ID = re.compile(r"[A-Z]+-\d+")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
PACKS_MARK = "@packs"


class LayoutError(Exception):
    """A fragment or list file is missing, duplicated, unlisted or malformed (exit 2)."""


def show(path):
    """Path for messages: relative to the posture directory when it is inside it."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def read_list(path):
    """Entries of a list file (assembly.txt, order.txt, official.txt) without comments and blank lines;
    an entry listed twice is an error."""
    if not path.is_file():
        raise LayoutError(f"{show(path)}: not found")
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line in entries:
            raise LayoutError(f"{show(path)}: {line} is listed twice")
        entries.append(line)
    return entries


def read_fragment(path, first):
    """Text of one fragment. The first fragment of a checker is kept whole (its header follows an optional
    shebang); any other fragment must start with the two header lines, which are dropped."""
    if not path.is_file():
        raise LayoutError(f"{show(path)}: fragment not found")
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise LayoutError(f"{show(path)}: not UTF-8") from None
    head = text.split("\n", 1)[1] if first and text.startswith("#!") and "\n" in text else text
    if not head.startswith(HEADER):
        raise LayoutError(f"{show(path)}: does not start with the copyright and SPDX lines")
    return text if first else text[len(HEADER):]


def unlisted(directory, listed, what):
    """Raise for the first entry of directory that is not in listed (names relative to directory)."""
    if directory.is_dir():
        for p in sorted(directory.iterdir()):
            if p.name not in listed:
                raise LayoutError(f"{show(p)}: {what} not listed")


def pack_fragments(pack, platform, items):
    """Texts of one pack's fragments for platform, in its order.txt order. Adds each item id to items
    (id -> pack) and checks that the item fragment defines exactly its own function c_<ID>."""
    cfg = PLATFORMS[platform]
    base = ROOT / "packs" / pack / platform
    if not base.is_dir():
        return []
    texts, libs, item_dirs = [], set(), set()
    for entry in read_list(base / "order.txt"):
        kind, _, name = entry.partition("/")
        if kind == "lib" and NAME.fullmatch(name) and name.endswith("." + cfg["ext"]):
            libs.add(name)
            texts.append(read_fragment(base / "lib" / name, False))
        elif kind == "items" and ITEM_ID.fullmatch(name):
            if name in items:
                raise LayoutError(f"item {name} is listed in packs {items[name]} and {pack}")
            items[name] = pack
            item_dirs.add(name)
            path = base / "items" / name / f"check.{cfg['ext']}"
            text = read_fragment(path, False)
            want = cfg["function"](name)
            found = cfg["defines"].findall(text)
            if found != [want]:
                got = ", ".join(found) or "no item function"
                raise LayoutError(f"{show(path)}: defines {got}, expected {want} (directory name {name})")
            texts.append(text)
        else:
            raise LayoutError(f"{show(base / 'order.txt')}: {entry} is not lib/<name>.{cfg['ext']} or items/<ID>")
    unlisted(base / "lib", libs, "fragment")
    unlisted(base / "items", item_dirs, "item")
    return texts


def known_items(platform):
    """Item ids that have a directory in any pack under packs/ for platform."""
    return {p.name for p in (ROOT / "packs").glob(f"*/{platform}/items/*") if p.is_dir()}


def filter_catalog(text, platform, items, where):
    """Leave out the CATALOG rows of items in packs that are not selected; text is unchanged when every row
    is kept. A row without an item in any pack, or a selected item without a row, is an error."""
    m = BLOCK.search(text)
    if not m:
        raise LayoutError(f"{where}: no BEGIN/END CATALOG block")
    body = PLATFORMS[platform]["rows"].fullmatch(m.group(2))
    if not body:
        raise LayoutError(f"{where}: CATALOG block not in the form tools/build_catalog.py writes")
    rows = body.group(2).split("\n") if body.group(2) else []
    known = known_items(platform)
    keep, ids = [], set()
    for row in rows:
        i = row.split("|", 1)[0]
        ids.add(i)
        if i in items:
            keep.append(row)
        elif i not in known:
            raise LayoutError(f"{where}: catalog row {i} has no item in any pack")
    missing = sorted(set(items) - ids)
    if missing:
        raise LayoutError(f"{where}: item {missing[0]} has no catalog row")
    if len(keep) == len(rows):
        return text
    new = body.group(1) + "\n".join(keep) + body.group(3)
    return text[:m.start(2)] + new + text[m.end(2):]


def assemble(platform, packs):
    """Checker text for platform (the core fragments of assembly.txt with the packs at @packs) and the
    number of items in it."""
    src = ROOT / "src" / platform
    entries = read_list(src / "assembly.txt")
    if entries.count(PACKS_MARK) != 1 or entries[0] == PACKS_MARK:
        raise LayoutError(f"{show(src / 'assembly.txt')}: needs one {PACKS_MARK} line after the first fragment")
    texts, items = [], {}
    for entry in entries:
        if entry == PACKS_MARK:
            for pack in packs:
                texts += pack_fragments(pack, platform, items)
        elif NAME.fullmatch(entry) and entry.endswith("." + PLATFORMS[platform]["ext"]):
            texts.append(read_fragment(src / "parts" / entry, not texts))
        else:
            raise LayoutError(f"{show(src / 'assembly.txt')}: {entry} is not a fragment name")
    unlisted(src / "parts", set(entries), "fragment")
    return filter_catalog("".join(texts), platform, items, f"{platform} checker"), len(items)


def write(target, data):
    """Replace target with data through a temporary file in its directory; keep target's mode (0644 if new)."""
    target.parent.mkdir(parents=True, exist_ok=True)
    mode = target.stat().st_mode & 0o7777 if target.exists() else 0o644
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


class Parser(argparse.ArgumentParser):
    """Argument parser whose usage errors are one line with exit 2."""

    def error(self, message):
        print(f"build_posture: {message}", file=sys.stderr)
        sys.exit(2)


def selection(args):
    """Pack ids to build, the output directory (None = in place) and the platforms; raises LayoutError."""
    official = read_list(ROOT / "packs" / "official.txt")
    packs = official if args.packs is None else [p.strip() for p in args.packs.split(",")]
    if not packs or "" in packs:
        raise LayoutError("--packs needs a comma separated list of pack ids")
    for p in packs:
        if not PACK_ID.fullmatch(p) or not (ROOT / "packs" / p).is_dir():
            raise LayoutError(f"pack {p} not found under packs/")
        if packs.count(p) > 1:
            raise LayoutError(f"pack {p} is listed twice")
    out = pathlib.Path(args.out_dir) if args.out_dir else None
    if packs != official:
        if out is None:
            raise LayoutError("a pack selection other than packs/official.txt needs --out-dir")
        if out.resolve() == ROOT:
            raise LayoutError("--out-dir must not be the posture directory for a pack selection other than packs/official.txt")
    platforms = [args.platform] if args.platform else list(PLATFORMS)
    return packs, out, platforms


def main(argv=None):
    """Build or check the selected checkers; return the exit code."""
    ap = Parser(prog="build_posture", description="Assemble the posture checkers from their fragments.")
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 when a checker is stale")
    ap.add_argument("--platform", choices=sorted(PLATFORMS), help="build one checker only")
    ap.add_argument("--packs", help="comma separated pack ids, in build order (default: packs/official.txt)")
    ap.add_argument("--out-dir", help="directory for the checkers (default: in place)")
    args = ap.parse_args(argv)
    try:
        packs, out, platforms = selection(args)
        built = []
        for p in platforms:
            text, count = assemble(p, packs)
            if count == 0 and args.platform:
                raise LayoutError(f"no selected pack has {p} items")
            if count == 0:
                print(f"skipped {PLATFORMS[p]['artifact']}: no selected pack has {p} items")
                continue
            built.append((p, text.encode("utf-8")))
    except LayoutError as e:
        print(f"build_posture: {e}", file=sys.stderr)
        return 2
    stale = 0
    for platform, data in built:
        target = (out or ROOT) / PLATFORMS[platform]["artifact"]
        current = target.read_bytes() if target.is_file() else None
        if current == data:
            continue
        if args.check:
            why = "not found" if current is None else "differs from its fragments"
            print(f"FAIL {show(target)}: {why} (run tools/build_posture.py)")
            stale += 1
        else:
            write(target, data)
            print(f"updated {show(target)}")
    if args.check and not stale:
        names = ", ".join(PLATFORMS[p]["artifact"] for p, _ in built)
        print(f"posture ok: {names} match the fragments of packs {', '.join(packs)}")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
