#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
"""Assemble posture_check.sh and posture_check.ps1 from their source fragments and packs, and generate the
catalog files and test expect files of the official packs.

Usage: python3 tools/build_posture.py                     write every generated file in place from packs/official.txt
       python3 tools/build_posture.py --check             exit 1 when a generated file differs from its sources
       options: --platform linux|windows   one checker only (catalog and expect files are then not generated)
                --packs ID,ID,...          packs to include, in this order (default: packs/official.txt)
                --out-dir DIR              write (or compare) the checkers in DIR instead of in place

Layout (paths below posture/):
  src/<platform>/parts/NN-name.<ext>               core fragments of the checker; exactly one holds the empty
                                                   "# BEGIN CATALOG" / "# END CATALOG" lines that this tool fills
  src/<platform>/assembly.txt                      core fragments in output order; the line @packs marks where the
                                                   fragments of the selected packs are inserted
  packs/official.txt                               first-party packs, one id per line, in build order
  packs/<pack>/pack.tsv                            pack description, key<TAB>value (keys in PACK_KEYS)
  packs/<pack>/profiles/<profile>.tsv              column header "item", then one item id of this pack per line
  packs/<pack>/mappings/<framework>.tsv            column header "item<TAB>ref", then item id and reference id
  packs/<pack>/<platform>/order.txt                fragments of the pack in output order: lib/<file> or items/<ID>
  packs/<pack>/<platform>/lib/<file>               helper blocks of the pack
  packs/<pack>/<platform>/items/<ID>/check.<ext>   comment lines and function of one item
  packs/<pack>/<platform>/items/<ID>/meta.tsv      column header (META_COLUMNS) and the catalog row of the item
  packs/<pack>/<platform>/items/<ID>/expect.tsv    optional: header (EXPECT_COLUMNS) and the item's expected statuses
  packs/<pack>/windows/vars.txt                    optional: script-level variables of the pack that items read; they
                                                   are copied into the item runspace (see PACK_VARIABLES)
  catalog/aggregates.txt                           which catalog/kisa-*.tsv file holds the rows of which profiles
  tests/expect/layout.txt                          head and step lines of the generated tests/expect/*.expect files
In list files (assembly.txt, order.txt, official.txt) and TSV files, blank lines and lines that start with # are
ignored; in a list file an entry listed twice is an error. A pack without a <platform> directory adds nothing to
that checker. Nothing else may be in a pack directory, and no entry in it may be a symbolic link.

Every fragment starts with the copyright and SPDX lines (after the shebang in the first core fragment). The first
fragment keeps them and every other fragment loses them, so the checker carries them once. A pack fragment may
instead start with "# Copyright <year> <holder>" and "# SPDX-License-Identifier: <the license of pack.tsv>"; such a
header is kept in the checker, so that the notice of a pack from another publisher stays with its code.

The CATALOG block of a checker is generated from the selected packs and holds, for that platform:
  CATALOG         id|severity|category|policy|control|risk|pack|flags|title per item, in build order (packs in
                  --packs order, items in order.txt order); flags is a comma separated subset of FLAGS
  PACKS           id|version|kind|license|items|sha256 per selected pack with items on the platform
  PROFILES        profile|pack|ID,ID,... per profile with items on the platform (packs in build order, profiles
                  by name); the item list keeps the profile file's order, restricted to the platform
  MAPPINGS        ID|framework|REF,REF,... per item with references (items in build order, frameworks by name)
  BUILD_OFFICIAL  1 (PowerShell $true) only for the official in-place build, else 0 ($false)
  PACK_VARIABLES  (Windows only) the names in vars.txt of the selected packs, in build order
Values written into the block are restricted to characters that need no quoting in bash, PowerShell or JSON.

Pack digest (PACKS, results.json tool.build.packs[].sha256): every regular file below packs/<pack>/, sorted by
its path relative to that directory (byte order, "/" separators); for each file one line
"<sha256 of its bytes, lower-case hex>  <relative path>\n" (the format of sha256sum); the digest is the sha256 of
these lines. Same result: cd packs/<pack> && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum

Generated files: the checkers; for the official in-place build of both platforms also the catalog files named
in catalog/aggregates.txt and the expect files named in tests/expect/layout.txt.

Without --out-dir the files are written in place. A pack selection other than packs/official.txt needs --out-dir,
and that directory must not be the posture directory, so that a custom build never replaces the official files.
A file is written only when its content changes, through a temporary file in the same directory that is then
renamed over it; it keeps the mode of the file it replaces (0644 for a new file). A checker that would hold no
item is not built: an error with --platform, otherwise "skipped FILE".
Output: "updated FILE" per written file; with --check one "FAIL FILE: ..." line per stale file, or one
"posture ok" line. Exit: 0 current or written, 1 a file is stale (--check), 2 usage, layout or content error
(one line on stderr).
"""
import argparse
import hashlib
import os
import pathlib
import re
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEADER = "# Copyright 2026 RoundBird Inc.\n# SPDX-License-Identifier: Apache-2.0\n"
# header of a pack fragment: a copyright line (group 1 the year) and the SPDX line (group 2 the license id)
PACK_HEADER = re.compile(r"# Copyright ([0-9]{4}(?:-[0-9]{4})?) [^\n]+\n# SPDX-License-Identifier: ([^\n]*)\n")
# platform: checker file name, fragment extension, check function name of an item id, pattern of item
# function definitions (group 1 is the function name), body of the CATALOG block from its rows
PLATFORMS = {
    "linux": {
        "artifact": "posture_check.sh", "ext": "sh",
        "function": lambda i: f"c_{i}",
        "defines": re.compile(r"^(c_[A-Za-z0-9_-]+)\(\)", re.M),
        "block": lambda name, rows: f"{name}='" + "\n".join(rows) + "'\n",
        "value": lambda name, value: f"{name}={value}\n",
    },
    "windows": {
        "artifact": "posture_check.ps1", "ext": "ps1",
        "function": lambda i: "c_" + i.replace("-", "_"),
        "defines": re.compile(r"^function\s+(c_\w+)", re.M | re.I),
        "block": lambda name, rows: f"${name} = @'\n" + "".join(r + "\n" for r in rows) + "'@\n",
        "value": lambda name, value: f"${name} = {value}\n",
    },
}
BLOCK = re.compile(r"(# BEGIN CATALOG[^\n]*\n)(.*?)(# END CATALOG)", re.S)
# pack, profile and framework ids; item ids (bash function c_<ID>, PowerShell c_ + ID with - as _)
PACK_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
ITEM_ID = re.compile(r"[A-Z][A-Z0-9]*(-[A-Z0-9]+)+")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
PACKS_MARK = "@packs"
PACK_KEYS = ("id", "name", "version", "kind", "license", "publisher", "source", "description")
KINDS = ("baseline", "advisory")
META_COLUMNS = ("id", "severity", "category", "policy", "control", "risk", "title_en", "title_ko", "criterion_ko",
                "note_ko", "risk_reason_ko", "flags")
# item flags (meta column flags, "-" for none): fs-scan = a filesystem walk, run with 5x the time limit and reported
# MANUAL without an enforceable time limit; win-server / win-pc = Windows item for -Baseline server / pc only (an
# item with neither runs in both)
FLAGS = {"linux": ("fs-scan",), "windows": ("fs-scan", "win-pc", "win-server")}
EXPECT_COLUMNS = ("scenario", "status", "family", "note")
CATEGORIES = ("account", "file", "service", "patch", "log", "security", "ext")
STATUSES = ("PASS", "FAIL", "MANUAL", "NA", "ERROR")
# values that are written into the checkers and into results.json without escaping
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,31}")
LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}")
REF_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:()/+-]{0,63}")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
VARIABLE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
ASSIGNED = re.compile(r"^\$([A-Za-z_][A-Za-z0-9_]*)\s*=", re.M)


class LayoutError(Exception):
    """A fragment, list or pack file is missing, duplicated, unlisted or malformed (exit 2)."""


def show(path):
    """Path for messages: relative to the posture directory when it is inside it (a symbolic link is named, not
    followed)."""
    try:
        return (path.parent.resolve() / path.name).relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def read_text(path, what="file"):
    """UTF-8 text of a regular file that is not a symbolic link."""
    if path.is_symlink() or not path.is_file():
        raise LayoutError(f"{show(path)}: {what} not found")
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise LayoutError(f"{show(path)}: not UTF-8") from None


def read_list(path):
    """Entries of a list file (assembly.txt, order.txt, official.txt, vars.txt) without comments and blank lines;
    an entry listed twice is an error."""
    entries = []
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line in entries:
            raise LayoutError(f"{show(path)}: {line} is listed twice")
        entries.append(line)
    return entries


def read_tsv(path, columns):
    """Rows of a TSV file as tuples. The first line that is not a comment must be the column header given in
    columns; every row has exactly that many fields, none with a control character."""
    lines = [l for l in read_text(path).split("\n") if l.strip() and not l.startswith("#")]
    if not lines or tuple(lines[0].split("\t")) != tuple(columns):
        raise LayoutError(f"{show(path)}: the column header must be {' '.join(columns)}")
    rows = []
    for line in lines[1:]:
        f = tuple(line.split("\t"))
        if len(f) != len(columns) or any(CONTROL_CHARS.search(x) for x in f):
            raise LayoutError(f"{show(path)}: row {f[0]!r} needs {len(columns)} tab-separated fields without control characters")
        rows.append(f)
    return rows


def read_fragment(path, first, license_id=None):
    """Text of one fragment. The first fragment of a checker is kept whole (its header follows an optional
    shebang); any other core fragment must start with the two header lines, which are dropped. A pack fragment
    (license_id = the pack license) must start with a copyright line and the SPDX line of that license; the header
    is dropped when it is HEADER and kept otherwise."""
    text = read_text(path, "fragment")
    if license_id is not None:
        m = PACK_HEADER.match(text)
        if not m or m.group(2) != license_id:
            raise LayoutError(f"{show(path)}: does not start with a copyright line and the SPDX line of the pack license {license_id}")
        return text[len(HEADER):] if text.startswith(HEADER) else text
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


def controls():
    """Control ids of catalog/controls.tsv (hand-maintained, shared by every pack)."""
    lines = [l for l in read_text(ROOT / "catalog" / "controls.tsv").splitlines() if l.strip() and not l.startswith("#")]
    head = lines[0].split("\t")
    return {dict(zip(head, l.split("\t")))["control_id"] for l in lines[1:]}


def check_meta(path, item, known_controls, platform):
    """The catalog row of one item from its meta.tsv, as a dict, after the checks on every column; flags "-"
    becomes an empty string."""
    rows = read_tsv(path, META_COLUMNS)
    if len(rows) != 1:
        raise LayoutError(f"{show(path)}: needs exactly one row")
    r = dict(zip(META_COLUMNS, rows[0]))
    bad = None
    if r["id"] != item:
        bad = f"id {r['id']} is not the directory name {item}"
    elif r["severity"] not in ("H", "M", "L"):
        bad = f"severity {r['severity']}"
    elif r["risk"] not in ("L", "M", "H"):
        bad = f"risk {r['risk']}"
    elif r["category"] not in CATEGORIES:
        bad = f"category {r['category']}"
    elif r["policy"] not in ("0", "1"):
        bad = f"policy {r['policy']}"
    elif r["control"] not in known_controls:
        bad = f"unknown control {r['control']}"
    elif not r["title_en"] or not r["title_en"].isascii() or "|" in r["title_en"] or "'" in r["title_en"]:
        bad = "title_en must be ASCII without | or '"
    else:
        bad = next((f"{k} empty" for k in ("title_ko", "criterion_ko", "risk_reason_ko") if not r[k]), None)
    flags = [] if r["flags"] == "-" else r["flags"].split(",")
    if not bad and (any(f not in FLAGS[platform] for f in flags) or flags != sorted(set(flags)) or len(flags) > 2
                    or {"win-pc", "win-server"} <= set(flags)):
        bad = f"flags {r['flags']!r}: use - or a sorted comma separated list of {', '.join(FLAGS[platform])} (not both win-pc and win-server)"
    if bad:
        raise LayoutError(f"{show(path)}: {bad}")
    r["flags"] = ",".join(flags)
    return r


def check_expect(path):
    """Expected-status rows of one item (scenario, status, family, note); '-' is an empty family or note."""
    rows = read_tsv(path, EXPECT_COLUMNS)
    for scen, st, fam, note in rows:
        if not re.fullmatch(r"[a-z0-9-]+(/[a-z0-9-]+)?", scen) or st not in STATUSES or (fam != "-" and not NAME.fullmatch(fam)) or not note:
            raise LayoutError(f"{show(path)}: row {scen} {st} {fam} is malformed")
    return rows


class Pack:
    """One pack directory, read and checked as a whole (every platform), independent of what is built.

    Attributes: id, info (pack.tsv), items (platform -> item ids in order.txt order), meta (id -> row dict, flags
    as a comma separated string), expect (id -> rows), profiles (profile id -> item ids), mappings (framework ->
    item id -> ref ids), variables (Windows vars.txt names), sha256 (pack digest, see the module notes)."""

    def __init__(self, pack_id, known_controls, directory=None):
        """Read packs/<pack_id>, or directory when given (a pack outside the tree, checked before it is added)."""
        self.id, self.dir = pack_id, pathlib.Path(directory) if directory else ROOT / "packs" / pack_id
        if not PACK_ID.fullmatch(pack_id) or self.dir.is_symlink() or not self.dir.is_dir():
            raise LayoutError(f"pack {pack_id} not found under packs/" if directory is None else f"{show(self.dir)}: pack directory not found")
        self.check_tree()
        self.info = self.read_info()
        self.items, self.meta, self.expect, self.order, self.variables = {}, {}, {}, {}, []
        for platform in PLATFORMS:
            if (self.dir / platform).is_dir():
                self.read_platform(platform, known_controls)
        if not self.meta:
            raise LayoutError(f"{show(self.dir)}: the pack has no item")
        self.profiles = self.read_ids("profiles", ("item",))
        self.mappings = self.read_ids("mappings", ("item", "ref"))
        self.sha256 = self.digest()

    def digest(self):
        """sha256 of the sha256sum lines of every file below the pack directory, sorted by relative path bytes."""
        files = sorted((p.relative_to(self.dir).as_posix() for p in self.dir.rglob("*") if p.is_file()), key=str.encode)
        lines = "".join(f"{hashlib.sha256((self.dir / f).read_bytes()).hexdigest()}  {f}\n" for f in files)
        return hashlib.sha256(lines.encode("utf-8")).hexdigest()

    def check_tree(self):
        """Refuse symbolic links and entries outside the pack layout (the pack digest covers every file)."""
        allowed_top = {"pack.tsv", "profiles", "mappings"} | set(PLATFORMS)
        for dirpath, dirnames, filenames in os.walk(self.dir):
            for n in dirnames + filenames:
                p = pathlib.Path(dirpath) / n
                if p.is_symlink():
                    raise LayoutError(f"{show(p)}: symbolic link in a pack")
                if not (p.is_dir() or p.is_file()):
                    raise LayoutError(f"{show(p)}: not a regular file")
        for p in sorted(self.dir.iterdir()):
            if p.name not in allowed_top or (p.name == "pack.tsv") == p.is_dir():
                raise LayoutError(f"{show(p)}: not part of the pack layout")

    def read_info(self):
        """pack.tsv as a dict; every key of PACK_KEYS exactly once, id equal to the directory name."""
        path, info = self.dir / "pack.tsv", {}
        for line in read_text(path).split("\n"):
            if not line.strip() or line.startswith("#"):
                continue
            k, sep, v = line.partition("\t")
            if not sep or k not in PACK_KEYS or k in info or not v.strip() or CONTROL_CHARS.search(v):
                raise LayoutError(f"{show(path)}: line {k!r} is not a known key<TAB>value line, or is repeated or empty")
            info[k] = v
        missing = [k for k in PACK_KEYS if k not in info]
        if missing:
            raise LayoutError(f"{show(path)}: {missing[0]} missing")
        if info["id"] != self.id:
            raise LayoutError(f"{show(path)}: id {info['id']} is not the directory name {self.id}")
        for k, pat in (("version", VERSION), ("license", LICENSE)):
            if not pat.fullmatch(info[k]):
                raise LayoutError(f"{show(path)}: {k} {info[k]!r} is malformed")
        if info["kind"] not in KINDS:
            raise LayoutError(f"{show(path)}: kind must be {' or '.join(KINDS)}")
        return info

    def read_platform(self, platform, known_controls):
        """Item ids, metas and expect rows of one platform directory; fragments are read by fragments()."""
        cfg, base = PLATFORMS[platform], self.dir / platform
        allowed = {"order.txt", "lib", "items"} | ({"vars.txt"} if platform == "windows" else set())
        unlisted(base, allowed, "entry")
        self.order[platform] = read_list(base / "order.txt")
        ids, libs = [], set()
        for entry in self.order[platform]:
            kind, _, name = entry.partition("/")
            if kind == "lib" and NAME.fullmatch(name) and name.endswith("." + cfg["ext"]):
                libs.add(name)
            elif kind == "items" and ITEM_ID.fullmatch(name):
                if name in self.meta:
                    raise LayoutError(f"item {name} is listed for two platforms of pack {self.id}")
                d = base / "items" / name
                unlisted(d, {f"check.{cfg['ext']}", "meta.tsv", "expect.tsv"}, "file")
                self.meta[name] = check_meta(d / "meta.tsv", name, known_controls, platform)
                if (d / "expect.tsv").exists():
                    self.expect[name] = check_expect(d / "expect.tsv")
                ids.append(name)
            else:
                raise LayoutError(f"{show(base / 'order.txt')}: {entry} is not lib/<name>.{cfg['ext']} or items/<ID>")
        unlisted(base / "lib", libs, "fragment")
        unlisted(base / "items", set(ids), "item")
        self.items[platform] = ids
        if platform == "windows":
            self.read_variables(base, libs, ids)

    def read_variables(self, base, libs, ids):
        """vars.txt of the Windows directory: every name a valid variable name that a fragment of the pack assigns
        at column 0, and every variable assigned at column 0 listed (an unlisted one is $null in the item runspace)."""
        path = base / "vars.txt"
        self.variables = read_list(path) if path.exists() else []
        bad = next((v for v in self.variables if not VARIABLE.fullmatch(v)), None)
        if bad:
            raise LayoutError(f"{show(path)}: {bad} is not a variable name [A-Z][A-Z0-9_]*")
        assigned = set()
        for p in [base / "lib" / n for n in sorted(libs)] + [base / "items" / i / "check.ps1" for i in ids]:
            assigned |= set(ASSIGNED.findall(read_text(p, "fragment")))
        missing = [v for v in self.variables if v not in assigned]
        if missing:
            raise LayoutError(f"{show(path)}: {missing[0]} is not assigned at column 0 in a fragment of the pack")
        extra = sorted(assigned - set(self.variables))
        if extra:
            raise LayoutError(f"{show(base)}: variable {extra[0]} is assigned in a fragment but not listed in vars.txt")

    def read_ids(self, sub, columns):
        """profiles/ (id -> item ids) or mappings/ (framework -> item id -> ref ids); the file name without .tsv is
        the profile or framework id; item ids must be items of this pack."""
        out, d = {}, self.dir / sub
        if not d.is_dir():
            return out
        for p in sorted(d.iterdir()):
            if p.suffix != ".tsv" or not PACK_ID.fullmatch(p.stem):
                raise LayoutError(f"{show(p)}: name must be <id>.tsv with a lower-case id")
            rows = read_tsv(p, columns)
            if not rows:
                raise LayoutError(f"{show(p)}: no row")
            seen = set()
            for r in rows:
                if r[0] not in self.meta:
                    raise LayoutError(f"{show(p)}: {r[0]} is not an item of pack {self.id}")
                if r in seen:
                    raise LayoutError(f"{show(p)}: {' '.join(r)} is listed twice")
                if len(r) > 1 and not REF_ID.fullmatch(r[1]):
                    raise LayoutError(f"{show(p)}: reference id {r[1]!r} is malformed")
                seen.add(r)
            if sub == "profiles":
                out[p.stem] = [r[0] for r in rows]
            else:
                m = out.setdefault(p.stem, {})
                for item, ref in rows:
                    m.setdefault(item, []).append(ref)
        return out

    def fragments(self, platform):
        """Texts of this pack's fragments for platform, in order.txt order; each item fragment must define exactly
        its own check function."""
        cfg, base, texts = PLATFORMS[platform], self.dir / platform, []
        for entry in self.order.get(platform, []):
            kind, _, name = entry.partition("/")
            if kind == "lib":
                texts.append(read_fragment(base / "lib" / name, False, self.info["license"]))
                continue
            path = base / "items" / name / f"check.{cfg['ext']}"
            text = read_fragment(path, False, self.info["license"])
            want, found = cfg["function"](name), cfg["defines"].findall(text)
            if found != [want]:
                got = ", ".join(found) or "no item function"
                raise LayoutError(f"{show(path)}: defines {got}, expected {want} (directory name {name})")
            texts.append(text)
        return texts


def load_packs(ids):
    """The packs of ids, in order; an item id may belong to one of them only."""
    known, packs, owner = controls(), [], {}
    for p in ids:
        pack = Pack(p, known)
        for i in pack.meta:
            if i in owner:
                raise LayoutError(f"item {i} is in packs {owner[i]} and {p}")
            owner[i] = p
        packs.append(pack)
    return packs


def block(packs, platform, official):
    """Text of the CATALOG block for platform (see the module notes) and the number of items in it."""
    cfg, rows, packs_rows, prof_rows, map_rows, variables, profile_owner = PLATFORMS[platform], [], [], [], [], [], {}
    for pack in packs:
        ids = pack.items.get(platform, [])
        for i in ids:
            m = pack.meta[i]
            rows.append("|".join([m[k] for k in ("id", "severity", "category", "policy", "control", "risk")]
                                 + [pack.id, m["flags"], m["title_en"]]))
            for fw in sorted(pack.mappings):
                if i in pack.mappings[fw]:
                    map_rows.append(f"{i}|{fw}|{','.join(pack.mappings[fw][i])}")
        if ids:
            packs_rows.append("|".join([pack.id, pack.info["version"], pack.info["kind"], pack.info["license"],
                                        str(len(ids)), pack.sha256]))
        for prof in sorted(pack.profiles):
            if prof in profile_owner:
                raise LayoutError(f"profile {prof} is in packs {profile_owner[prof]} and {pack.id}")
            profile_owner[prof] = pack.id
            members = [i for i in pack.profiles[prof] if i in ids]
            if members:
                prof_rows.append(f"{prof}|{pack.id}|{','.join(members)}")
        if platform == "windows":
            dup = next((v for v in pack.variables if v in variables), None)
            if dup:
                raise LayoutError(f"variable {dup} of pack {pack.id} is also listed by another pack")
            variables += pack.variables
    text = (cfg["block"]("CATALOG", rows) + cfg["block"]("PACKS", packs_rows) + cfg["block"]("PROFILES", prof_rows)
            + cfg["block"]("MAPPINGS", map_rows))
    if platform == "windows":
        text += cfg["value"]("BUILD_OFFICIAL", "$true" if official else "$false")
        text += cfg["value"]("PACK_VARIABLES", "@(" + ", ".join(f"'{v}'" for v in variables) + ")")
    else:
        text += cfg["value"]("BUILD_OFFICIAL", "1" if official else "0")
    return text, len(rows)


def assemble(platform, packs, official):
    """Checker text for platform (the core fragments of assembly.txt with the packs at @packs and the CATALOG block
    filled) and the number of items in it."""
    src = ROOT / "src" / platform
    entries = read_list(src / "assembly.txt")
    if entries.count(PACKS_MARK) != 1 or entries[0] == PACKS_MARK:
        raise LayoutError(f"{show(src / 'assembly.txt')}: needs one {PACKS_MARK} line after the first fragment")
    texts = []
    for entry in entries:
        if entry == PACKS_MARK:
            for pack in packs:
                texts += pack.fragments(platform)
        elif NAME.fullmatch(entry) and entry.endswith("." + PLATFORMS[platform]["ext"]):
            texts.append(read_fragment(src / "parts" / entry, not texts))
        else:
            raise LayoutError(f"{show(src / 'assembly.txt')}: {entry} is not a fragment name")
    unlisted(src / "parts", set(entries), "fragment")
    text = "".join(texts)
    blocks = list(BLOCK.finditer(text))
    if len(blocks) != 1 or blocks[0].group(2):
        raise LayoutError(f"{platform} checker: needs exactly one empty BEGIN/END CATALOG block in the core fragments")
    m = blocks[0]
    body, count = block(packs, platform, official)
    return text[:m.start(2)] + body + text[m.end(2):], count


def layout_sections(path):
    """Sections of a layout file: [(head words, lines)], where a line "== words" starts a section; lines before the
    first such line are the file's own comments."""
    sections = []
    for line in read_text(path).split("\n")[:-1]:
        if line.startswith("== "):
            sections.append((line[3:].split(), []))
        elif sections:
            sections[-1][1].append(line)
    if not sections:
        raise LayoutError(f"{show(path)}: no == line")
    return sections


def catalog_files(packs):
    """catalog/<file> -> text for each file of catalog/aggregates.txt: its head lines, the column header and the
    meta rows of the items of its profiles, in build order. Every item belongs to exactly one file."""
    profiles = {k: v for p in packs for k, v in p.profiles.items()}
    order = [i for p in packs for plat in PLATFORMS for i in p.items.get(plat, [])]
    meta = {i: m for p in packs for i, m in p.meta.items()}
    out, placed = {}, {}
    path = ROOT / "catalog" / "aggregates.txt"
    for words, lines in layout_sections(path):
        if len(words) != 2 or not re.fullmatch(r"kisa-[a-z0-9-]+\.tsv", words[0]):
            raise LayoutError(f"{show(path)}: == line {' '.join(words)} needs a file name kisa-*.tsv and profiles")
        want = set()
        for prof in words[1].split(","):
            if prof not in profiles:
                raise LayoutError(f"{show(path)}: unknown profile {prof}")
            want |= set(profiles[prof])
        rows = []
        for i in order:
            if i in want:
                if i in placed:
                    raise LayoutError(f"{show(path)}: item {i} is in {placed[i]} and {words[0]}")
                placed[i] = words[0]
                rows.append("\t".join((meta[i][k] or "-") if k == "flags" else meta[i][k] for k in META_COLUMNS))
        out[ROOT / "catalog" / words[0]] = "".join(l + "\n" for l in lines + ["\t".join(META_COLUMNS)] + rows)
    missing = [i for i in order if i not in placed]
    if missing:
        raise LayoutError(f"{show(path)}: item {missing[0]} is in no catalog file")
    return out


def expect_files(packs):
    """tests/expect/<file> -> text for each file of tests/expect/layout.txt: its head lines, then per step its
    lines; the item lines of a scenario (file name without .expect, or FILE/STEP) follow, in build order."""
    order = [i for p in packs for plat in PLATFORMS for i in p.items.get(plat, [])]
    expect = {i: rows for p in packs for i, rows in p.expect.items()}
    lines_of = {}
    for i in order:
        for scen, st, fam, note in expect.get(i, []):
            line = f"{i} {st}" + ("" if fam == "-" else f" {fam}") + ("" if note == "-" else f"   # {note}")
            lines_of.setdefault(scen, []).append(line)
    out, used, path = {}, set(), ROOT / "tests" / "expect" / "layout.txt"
    for words, lines in layout_sections(path):
        if len(words) != 1 or not re.fullmatch(r"[a-z0-9-]+\.expect", words[0]):
            raise LayoutError(f"{show(path)}: == line {' '.join(words)} needs one file name *.expect")
        name = words[0][:-len(".expect")]
        text, scen = [], name
        for line in lines:
            if line.startswith("-- "):
                text += lines_of.get(scen, [])
                used.add(scen)
                scen = f"{name}/{line[3:].strip()}"
            else:
                text.append(line)
        text += lines_of.get(scen, [])
        used.add(scen)
        out[ROOT / "tests" / "expect" / words[0]] = "".join(l + "\n" for l in text)
    unknown = sorted(set(lines_of) - used)
    if unknown:
        raise LayoutError(f"{show(path)}: scenario {unknown[0]} of an item expect.tsv is not in the layout")
    return out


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
    """Pack ids to build, the output directory (None = in place), the platforms and whether this is the official
    in-place build; raises LayoutError."""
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
    in_place = out is None or out.resolve() == ROOT
    if packs != official:
        if out is None:
            raise LayoutError("a pack selection other than packs/official.txt needs --out-dir")
        if in_place:
            raise LayoutError("--out-dir must not be the posture directory for a pack selection other than packs/official.txt")
    platforms = [args.platform] if args.platform else list(PLATFORMS)
    return packs, out, platforms, packs == official and in_place


def generate(args):
    """Every file this run generates, as [(target path, bytes, kind)], and the item count per platform; kind is
    "checker", "catalog" or "expect". Raises LayoutError."""
    ids, out, platforms, official = selection(args)
    packs = load_packs(ids)
    files, counts = [], {}
    for p in platforms:
        text, count = assemble(p, packs, official)
        counts[p] = count
        if count == 0 and args.platform:
            raise LayoutError(f"no selected pack has {p} items")
        if count == 0:
            print(f"skipped {PLATFORMS[p]['artifact']}: no selected pack has {p} items")
            continue
        files.append(((out or ROOT) / PLATFORMS[p]["artifact"], text.encode("utf-8"), "checker"))
    if official and not args.platform:
        files += [(t, d.encode("utf-8"), "catalog") for t, d in catalog_files(packs).items()]
        files += [(t, d.encode("utf-8"), "expect") for t, d in expect_files(packs).items()]
    return ids, files, counts


SOURCES = {"checker": "its fragments", "catalog": "the item metas", "expect": "the item expect lines"}


def main(argv=None, catalog_summary=False):
    """Build or check the generated files; return the exit code. catalog_summary: on a successful --check print the
    "catalog ok" line of tools/build_catalog.py instead of the "posture ok" line."""
    ap = Parser(prog="build_posture", description="Assemble the posture checkers and generated files from packs.")
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 when a generated file is stale")
    ap.add_argument("--platform", choices=sorted(PLATFORMS), help="build one checker only")
    ap.add_argument("--packs", help="comma separated pack ids, in build order (default: packs/official.txt)")
    ap.add_argument("--out-dir", help="directory for the checkers (default: in place)")
    args = ap.parse_args(argv)
    try:
        packs, files, counts = generate(args)
    except LayoutError as e:
        print(f"build_posture: {e}", file=sys.stderr)
        return 2
    stale = 0
    for target, data, kind in files:
        current = target.read_bytes() if target.is_file() else None
        if current == data:
            continue
        if args.check:
            why = "not found" if current is None else f"differs from {SOURCES[kind]}"
            print(f"FAIL {show(target)}: {why} (run tools/build_posture.py)")
            stale += 1
        else:
            write(target, data)
            print(f"updated {show(target)}")
    if args.check and not stale:
        if catalog_summary:
            print(f"catalog ok: {counts.get('linux', 0)} unix, {counts.get('windows', 0)} windows items, {len(controls())} controls")
        else:
            names = [show(t) for t, _, k in files if k == "checker"]
            n = {k: sum(1 for _, _, x in files if x == k) for k in ("catalog", "expect")}
            extra = f", {n['catalog']} catalog files and {n['expect']} expect files" if n["catalog"] else ""
            print(f"posture ok: {', '.join(names)}{extra} match the sources of packs {', '.join(packs)}")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
