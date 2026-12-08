#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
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
  src/<platform>/identity.tsv                      result identifiers, notices and help lines that belong to an
                                                   official pack (see identity()); the first core fragment has one
                                                   line "# @help-notice" that the help lines of the build replace,
                                                   and one {{KEY}} per key of HELP_KEYS that the value of KEY
                                                   replaces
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
ignored; in a list file an entry listed twice is an error. Every file read has LF line endings. A pack without a
<platform> directory adds nothing to that checker; a <platform> directory lists at least one item. Nothing else may
be in a pack directory, and no entry in it may be a symbolic link.

Code checks (check_code), on the fragments of the core and the selected packs of each checker: a pack fragment holds
at its top level only function definitions and assignments of literal values (sh_top_level, ps_top_level: bash
NAME() { ...; } or function NAME { ...; } with the body a brace group, and NAME=literal, NAME+=literal, NAME[0]=literal
or NAME=( literal ... ) with integer subscripts only; PowerShell function NAME { ... } and $NAME = literal for a NAME
of its vars.txt); no pack assigns a reserved variable of the shell at its top level (reserved_variable); a function
is defined once (the core alone may define one twice, in the branches of a condition; PowerShell names compare
without case, and a pack function has no scope prefix); a pack function is not named like a command that the core
calls; a top-level variable of a pack is assigned by no other pack and is not one of the core or of the CATALOG block.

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
  BASELINE_ID, EXTENSION_ID, NOTICE (Linux) / BASELINE_IDS, NOTICE_EN, NOTICE_KO (Windows)
                  the values of identity.tsv for the selected packs (identity())
Linux holds the rows and the identity values in single-quoted strings (NAME='...') and BUILD_OFFICIAL as 1 or 0;
Windows holds the rows and the notices in here-strings ($NAME = @'...'@, ended by a line that starts with '@), the
PACK_VARIABLES names and the BASELINE_IDS values in single-quoted strings inside @( ) and @{ }, and BUILD_OFFICIAL as
$true or $false. No value may therefore contain ', and no field of a row may contain |, the field separator. The
values that the checkers copy into results.json without JSON escaping (ids, versions, kinds, licenses, digests,
flags, profile and reference ids, the identifiers of identity.tsv) are restricted to characters that need no
escaping there. A value that reaches results.csv (title_en, control) does not start with =, +, -, @, tab or CR.

Pack digest (PACKS, results.json tool.build.packs[].sha256): every regular file below packs/<pack>/, sorted by
its path relative to that directory (byte order, "/" separators); for each file one line
"<sha256 of its bytes, lower-case hex>  <relative path>\n" (the format of sha256sum); the digest is the sha256 of
these lines. Same result: cd packs/<pack> && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum

Generated files: the checkers; for the official in-place build of both platforms also the catalog files named
in catalog/aggregates.txt and the expect files named in tests/expect/layout.txt.

Without --out-dir the files are written in place. A pack selection other than packs/official.txt needs --out-dir,
and that directory must not be the posture directory (compared by device and inode), so that a custom build never
replaces the official files. A file is written only when its content changes; every file of a run is first written
to a temporary file in its directory, and only when all are written are they renamed over the targets, so a run
changes all of its files or none. A file keeps the mode of the file it replaces (0644 for a new file). A checker that
would hold no item is not built: an error with --platform, otherwise "skipped FILE".
Output: "updated FILE" per written file; with --check one "FAIL FILE: ..." line per stale file, or one
"posture ok" line. Exit: 0 current or written, 1 a file is stale (--check), 2 usage, layout or content error, or a
file that cannot be read or written (one line on stderr).
"""
import argparse
import hashlib
import os
import pathlib
import re
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEADER = "# Copyright 2026 RoundBird Inc.\n# SPDX-License-Identifier: AGPL-3.0-only\n"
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
# src/<platform>/identity.tsv: the result identifiers and notices that a checker carries only when it is built with
# the official pack named in the row (see identity()); HELP_MARK in the first core fragment becomes the help notice,
# and each {{help-...}} there becomes the one-line value of that key (HELP_KEYS)
IDENTITY_KEYS = {"linux": ("baseline", "extension", "notice", "help", "help-only", "help-full"),
                 "windows": ("baseline-server", "baseline-pc", "notice-en", "notice-ko", "help", "help-only",
                             "help-baseline", "help-full")}
HELP_KEYS = {p: tuple(k for k in keys if k.startswith("help-")) for p, keys in IDENTITY_KEYS.items()}
PLACEHOLDER = re.compile(r"\{\{[^{}\n]*\}\}")
IDENTITY_ID = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]{0,63})?")
HELP_MARK = "# @help-notice\n"
# variables that the generated CATALOG block assigns: they are variables of the core
BLOCK_VARIABLES = {"linux": ("CATALOG", "PACKS", "PROFILES", "MAPPINGS", "BUILD_OFFICIAL", "BASELINE_ID", "EXTENSION_ID", "NOTICE"),
                   "windows": ("CATALOG", "PACKS", "PROFILES", "MAPPINGS", "BUILD_OFFICIAL", "PACK_VARIABLES", "BASELINE_IDS",
                               "NOTICE_EN", "NOTICE_KO")}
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
# first characters that make a spreadsheet read a results.csv field as a formula
CSV_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
# values that are written into the checkers and into results.json without escaping
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,31}")
LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,63}")
REF_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:()/+-]{0,63}")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
VARIABLE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
ASSIGNED = re.compile(r"^\$([A-Za-z_][A-Za-z0-9_]*)\s*=", re.M)


# ---------------------------------------------------------------- shell code reader (generator checks and pack lint)
class LexError(Exception):
    """Text that the code readers cannot split into tokens (unterminated quote or substitution)."""


class Word:
    """One shell word: parts (kind, value), kind lit / sq / dq (literal text), var ($NAME or ${...} text), cmd
    (token list of a $(...) or `...` substitution) or arith (text of $((...)) or ((...)))."""
    __slots__ = ("parts", "line")

    def __init__(self, parts, line):
        self.parts, self.line = parts, line

    def static(self):
        """Literal text of the word, or None when it holds an expansion."""
        if any(k not in ("lit", "sq", "dq") for k, _ in self.parts):
            return None
        return "".join(v for _, v in self.parts)

    def shown(self):
        """The word as text for messages, expansions abbreviated."""
        out = []
        for k, v in self.parts:
            out.append(v if k in ("lit", "sq", "dq") else ("$" + v if not v.startswith("${") else v) if k == "var"
                       else "$(...)" if k == "cmd" else "$((...))")
        return "".join(out)[:80]


class BashLexer:
    """Split bash text into tokens: ("word", Word, line), ("op", text, line) for operators and newlines (fd prefixes
    of redirections are part of the op), ("body", Word, line) for here-document text. Comments are dropped; quoted
    text and substitutions stay inside words."""
    OPS = ("&&", "||", ";;&", ";;", ";&", "|&", "&>>", "&>", ">>", ">&", ">|", "<<<", "<<-", "<<", "<&", "<>",
           ";", "&", "|", "(", ")", "<", ">")
    META = set(";&|()<> \t\n")

    def __init__(self, text):
        self.s, self.i, self.line = text, 0, 1

    def at(self, k=0):
        j = self.i + k
        return self.s[j] if j < len(self.s) else ""

    def adv(self, n=1):
        self.line += self.s.count("\n", self.i, self.i + n)
        self.i += n

    def fail(self, why):
        raise LexError(f"line {self.line}: {why}")

    def match_paren(self, i):
        """Index of the ')' that closes the '(' at i (quotes skipped)."""
        s, depth, j = self.s, 0, i
        while j < len(s):
            c = s[j]
            if c == "\\":
                j += 2
                continue
            if c == "'":
                j = s.find("'", j + 1)
                if j < 0:
                    break
            elif c == '"':
                j += 1
                while j < len(s) and s[j] != '"':
                    j += 2 if s[j] == "\\" else 1
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return j
            j += 1
        self.fail("unbalanced parenthesis")

    def tokens(self, stop=None):
        """Tokens up to the end, or up to the unmatched ')' (stop=')') or backquote (stop='`') that ends a
        substitution."""
        toks, parts, wline, depth, heredocs = [], None, 0, 0, []
        s = self.s

        def add(kind, val):
            nonlocal parts, wline
            if parts is None:
                parts, wline = [], self.line
            if kind in ("lit", "sq", "dq") and parts and parts[-1][0] == kind:
                parts[-1] = (kind, parts[-1][1] + val)
            else:
                parts.append((kind, val))

        def end():
            nonlocal parts
            if parts is not None:
                toks.append(("word", Word(parts, wline), wline))
                parts = None

        while self.i < len(s):
            c = s[self.i]
            if c == "`" and stop == "`":
                end()
                self.adv()
                return toks
            if c == "\\":
                if self.at(1) == "\n":
                    self.adv(2)
                    continue
                add("lit", self.at(1))
                self.adv(2)
                continue
            if c == "'":
                j = s.find("'", self.i + 1)
                if j < 0:
                    self.fail("unterminated single quote")
                add("sq", s[self.i + 1:j])
                self.adv(j + 1 - self.i)
                continue
            if c == '"':
                self.adv()
                self.dquote(add, '"')
                continue
            if c == "$":
                self.dollar(add, False)
                continue
            if c == "`":
                self.adv()
                add("cmd", self.tokens("`"))
                continue
            if c == "#" and parts is None:
                j = s.find("\n", self.i)
                self.adv((len(s) if j < 0 else j) - self.i)
                continue
            if c == "\n":
                end()
                toks.append(("op", "\n", self.line))
                self.adv()
                for h in heredocs:
                    self.heredoc(h, toks)
                heredocs = []
                continue
            if c in " \t":
                end()
                self.adv()
                continue
            if c in "<>" and self.at(1) == "(" and parts is None:
                self.adv(2)
                add("cmd", self.tokens(")"))
                continue
            if c in ";&|()<>":
                if c == "(" and parts is not None:
                    last = parts[-1]
                    if last[0] == "lit" and (last[1].endswith("=") or last[1][-1:] in ("@", "!", "+", "*", "?")):
                        # array assignment or extended glob: the text stays one literal, followed by the expansions
                        # and substitutions of its elements, so that the word is not static and its commands are read
                        j = self.match_paren(self.i)
                        add("lit", s[self.i:j + 1])
                        inner = BashLexer(s[self.i + 1:j])
                        inner.line = self.line
                        for kind, val, _ in inner.tokens():
                            if kind in ("word", "body"):
                                for k, v in val.parts:
                                    if k not in ("lit", "sq", "dq"):
                                        add(k, v)
                        self.adv(j + 1 - self.i)
                        continue
                if c == "(" and parts is None and self.at(1) == "(" and (not toks or toks[-1][0] == "op"):
                    j = self.match_paren(self.i)       # arithmetic command ((...))
                    content = s[self.i + 2:j - 1]
                    add("arith", content)
                    for sub in arith_cmds(content):
                        add("cmd", sub)
                    self.adv(j + 1 - self.i)
                    end()
                    continue
                fd = ""
                if c in "<>" and parts is not None and len(parts) == 1 and parts[0][0] == "lit" and parts[0][1].isdigit():
                    fd, parts = parts[0][1], None
                end()
                op = next(o for o in self.OPS if s.startswith(o, self.i))
                if op == ")" and stop == ")" and depth == 0:
                    self.adv()
                    return toks
                depth += 1 if op == "(" else -1 if op == ")" else 0
                toks.append(("op", fd + op, self.line))
                self.adv(len(op))
                if op in ("<<", "<<-"):
                    heredocs.append(self.heredoc_word(op == "<<-", toks))
                continue
            add("lit", c)
            self.adv()
        if stop:
            self.fail("unterminated command substitution" if stop == ")" else "unterminated backquote")
        end()
        return toks

    def dquote(self, add, stop):
        """Double-quoted text up to stop (None: to the end, for here-documents)."""
        s, buf = self.s, []

        def flush():
            if buf:
                add("dq", "".join(buf))
                buf.clear()
        while self.i < len(s):
            c = s[self.i]
            if stop and c == stop:
                flush()
                self.adv()
                return
            if c == "\\" and self.at(1) in ('$', '`', '"', '\\', '\n'):
                if self.at(1) != "\n":
                    buf.append(self.at(1))
                self.adv(2)
                continue
            if c == "$":
                flush()
                self.dollar(add, True)
                continue
            if c == "`":
                flush()
                self.adv()
                add("cmd", self.tokens("`"))
                continue
            buf.append(c)
            self.adv()
        if stop:
            self.fail("unterminated double quote")
        flush()

    def dollar(self, add, quoted):
        """One $ expansion at the current position."""
        s, n = self.s, self.at(1)
        if n == "(" and self.at(2) == "(":
            j = self.match_paren(self.i + 1)
            content = s[self.i + 3:j - 1]
            self.adv(j + 1 - self.i)
            add("arith", content)
            for sub in arith_cmds(content):
                add("cmd", sub)
            return
        if n == "(":
            self.adv(2)
            add("cmd", self.tokens(")"))
            return
        if n == "{":
            self.adv(2)
            buf, depth, subs = ["${"], 1, []
            while self.i < len(s):
                c = s[self.i]
                if c == "\\":
                    buf.append(s[self.i:self.i + 2])
                    self.adv(2)
                    continue
                if c == "$" and self.at(1) == "(":
                    self.adv(2)
                    subs.append(self.tokens(")"))
                    buf.append("$(...)")
                    continue
                if c == "`":
                    self.adv()
                    subs.append(self.tokens("`"))
                    buf.append("`...`")
                    continue
                if c == '"':
                    # a double-quoted word inside ${...}: its substitutions run too
                    self.adv()
                    inner = []
                    self.dquote(lambda k, v: inner.append((k, v)), '"')
                    subs += [v for k, v in inner if k == "cmd"]
                    buf.append('"..."')
                    continue
                if c in "'\"":
                    j = self.i + 1
                    while j < len(s) and s[j] != c:
                        j += 2 if (c == '"' and s[j] == "\\") else 1
                    buf.append(s[self.i:j + 1])
                    self.adv(j + 1 - self.i)
                    continue
                depth += 1 if c == "{" else -1 if c == "}" else 0
                buf.append(c)
                self.adv()
                if depth == 0:
                    add("var", "".join(buf))
                    for sub in subs:
                        add("cmd", sub)
                    return
            self.fail("unterminated ${")
        if n == "'" and not quoted:
            j = self.i + 2
            while j < len(s) and s[j] != "'":
                j += 2 if s[j] == "\\" else 1
            if j >= len(s):
                self.fail("unterminated $'")
            add("sq", s[self.i + 2:j])
            self.adv(j + 1 - self.i)
            return
        if n == '"' and not quoted:
            self.adv(2)
            self.dquote(add, '"')
            return
        m = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-]").match(s, self.i + 1)
        if m:
            add("var", m.group(0))
            self.adv(1 + len(m.group(0)))
            return
        add("dq" if quoted else "lit", "$")
        self.adv()

    def heredoc_word(self, strip, toks):
        """Delimiter of a here-document after << (appended to toks as a word); returns (delimiter, strip, quoted)."""
        s = self.s
        while self.at() in (" ", "\t"):
            self.adv()
        j = self.i
        while j < len(s) and s[j] not in self.META:
            j += 1
        raw = s[self.i:j]
        # only a plain word, or one word in single or double quotes: other forms (backslashes, partial quotes,
        # expansions) end the document at a line that a reader of the code may not expect
        m = HEREDOC_DELIM.fullmatch(raw)
        if not m:
            self.fail(f"here-document delimiter {raw!r}: use a word of letters, digits and _ (quoted or not)")
        delim = next(g for g in m.groups() if g)
        toks.append(("word", Word([("sq", delim)], self.line), self.line))
        self.adv(j - self.i)
        return delim, strip, raw != delim

    def heredoc(self, h, toks):
        """Body of one here-document after the newline that ends its command (appended to toks)."""
        delim, strip, quoted = h
        s, start, body = self.s, self.line, []
        while True:
            if self.i >= len(s):
                self.fail(f"here-document {delim} not closed")
            j = s.find("\n", self.i)
            j = len(s) if j < 0 else j
            line = s[self.i:j]
            self.adv(min(j + 1, len(s)) - self.i)
            if (line.lstrip("\t") if strip else line) == delim:
                break
            body.append(line + "\n")
        text = "".join(body)
        if quoted:
            toks.append(("body", Word([("sq", text)], start), start))
            return
        sub, parts = BashLexer(text), []

        def add(kind, val):
            parts.append((kind, val))
        sub.dquote(add, None)
        toks.append(("body", Word(parts, start), start))


def nested_cmds(toks):
    """Token lists of the substitutions inside the words of toks (one level)."""
    out = []
    for kind, val, _ in toks:
        if kind in ("word", "body"):
            out += [v for k, v in val.parts if k == "cmd"]
    return out


def arith_cmds(content):
    """Token lists of the command substitutions inside the text of an arithmetic expression."""
    return nested_cmds(BashLexer(content).tokens()) if "$(" in content or "`" in content else []


HEREDOC_DELIM = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)|'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\"")
# assignments inside an arithmetic expression (x=1, x+=1, x++, --x) and ${x:=v} / ${x=v}
ARITH_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]\s*)?(?:(?:[-+*/%&|^]|<<|>>)?=(?!=)|\+\+|--)"
                          r"|(?:\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*)")
PARAM_ASSIGN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?:?=")


def target_names(words):
    """Variable names that the command made of words assigns through its arguments: read and getopts targets,
    the array of mapfile and readarray, printf -v, let; [] when it is none of these."""
    lits = [w.static() for w in words]
    while lits and lits[0] in ("command", "builtin"):
        lits = lits[1:]
    if not lits:
        return []
    name, args, out = lits[0], lits[1:], []
    with_value = {"read": "adinNptu", "mapfile": "dnOsuCc", "readarray": "dnOsuCc", "printf": "v"}.get(name)
    positional, k = [], 0
    if with_value is not None:
        while k < len(args):
            a = args[k]
            if a == "--":
                positional += args[k + 1:]
                break
            if a is not None and a.startswith("-") and len(a) > 1:
                for n, ch in enumerate(a[1:]):
                    if ch in with_value:
                        value = a[n + 2:] or (args[k + 1] if k + 1 < len(args) else None)
                        if not a[n + 2:]:
                            k += 1
                        if (name, ch) in (("read", "a"), ("printf", "v")):
                            out.append(value)
                        break
                k += 1
                continue
            positional += args[k:]
            break
    if name == "read":
        out += positional
    elif name in ("mapfile", "readarray"):
        out.append(positional[-1] if positional else "MAPFILE")
    elif name == "getopts":
        out += args[1:2] + ["OPTARG", "OPTIND"]
    elif name == "let":
        out += [m.group(1) or m.group(2) for a in args if a for m in ARITH_ASSIGN.finditer(a)]
    return [re.sub(r"\[.*", "", n) for n in out if n]


class Cmd:
    """One simple command: words (after leading assignments), redirections [(op, Word)], line, the function it is
    in (None at the top level of the file) and whether it runs inside a command substitution (nested)."""
    __slots__ = ("words", "redirs", "line", "func", "nested")

    def __init__(self, line, func, nested=False):
        self.words, self.redirs, self.line, self.func, self.nested = [], [], line, func, nested

    def name(self):
        """Literal command name, None when it is an expansion, "" when there is no command word."""
        return self.words[0].static() if self.words else ""


# NAME=, NAME+=, NAME[subscript]= (a subscript may hold one level of brackets, as in Z[a[1]]=)
ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[(?:[^\[\]]|\[[^\[\]]*\])*\])?\+?=")
# [subscript]= or [subscript]+= at the start of an element of an array literal NAME=( ... )
ELEMENT = re.compile(r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]\+?=")


def arith_names(text):
    """Variable names that an arithmetic expression assigns (x=1, x+=1, x++, --x)."""
    return [m.group(1) or m.group(2) for m in ARITH_ASSIGN.finditer(text)]


def subscripts(text):
    """Subscripts (without brackets) of the assignment word text NAME[...]=value: the one of NAME and those of the
    [...]= elements of an array literal value ( ... ). bash evaluates the subscripts of an indexed array as
    arithmetic, which can assign variables and, through the value of a variable, run command substitutions."""
    m = ASSIGN.match(text)
    if not m:
        return []
    out = [m.group(2)[1:-1]] if m.group(2) else []
    value = text[m.end():]
    if value.startswith("(") and ")" in value:
        try:
            toks = BashLexer(value[1:value.rindex(")")]).tokens()
        except LexError:
            return out
        for kind, val, _ in toks:
            e = ELEMENT.match(val.static() or "") if kind == "word" else None
            if e:
                out.append(e.group(1))
    return out


def unquoted_expansion(word):
    """The first unquoted character of the assignment word that bash expands although the word holds no $ or
    backquote: a ~ (tilde expansion looks up a home directory) and, in the elements of an array literal ( ... ),
    also * ? [ (pathname expansion reads directories); None when there is none. The [N]= of an element is not
    counted."""
    text = word.static() or ""
    m = ASSIGN.match(text)
    if not m:
        return None
    value = text[m.end():]
    if not value.startswith("("):
        lits = [v for k, v in word.parts if k == "lit"]
        lits[0:1] = [lits[0][m.end():]] if lits and lits[0].startswith(text[:m.end()]) else lits[0:1]
        return "~" if any("~" in v for v in lits) else None
    try:
        toks = BashLexer(value[1:value.rindex(")")] if ")" in value else value[1:]).tokens()
    except LexError:
        return None
    for kind, val, _ in toks:
        if kind != "word":
            continue
        lits = [v for k, v in val.parts if k == "lit"]
        e = ELEMENT.match(lits[0]) if lits else None
        if e:
            lits[0] = lits[0][e.end():]
        bad = next((c for v in lits for c in v if c in "~*?["), None)
        if bad:
            return bad
    return None


REDIRECT = re.compile(r"[0-9]*(<<<|<<-|<<|<&|<>|<|>>|>&|>\||>|&>>|&>)")
RESERVED_OPEN = {"if", "then", "elif", "else", "do", "while", "until", "!", "time", "{"}
RESERVED_CLOSE = {"fi", "done", "}"}
DECLARE = {"local", "declare", "typeset", "export", "readonly"}


class BashCode:
    """Commands, function definitions and assignments of a bash text.

    commands: [Cmd] (also those inside substitutions); functions: {name: line}; assigns: [(name, line, func,
    prefix)] for every assignment, including names given to local / declare / typeset / export / readonly (and the
    target of a -n name reference), read, mapfile, readarray, printf -v, getopts, let, for and select, arithmetic
    (also inside the subscripts of NAME[...]= and of the [...]= elements of an array literal) and ${NAME:=value},
    where prefix is the literal name of the command the assignment is a prefix of (NAME=value command ...), else
    None; plain: [(name, line, func, word)] for the assignments that are not the prefix of a command (word is the
    whole NAME=value word); calls: {function: set of literal command names called in its body}; defs: [(name,
    line)] of every function definition, in text order; problems: [(line, why)] for a function whose body is not a
    brace group { ...; } that follows the definition (after line breaks only); such a function gets no body."""

    def __init__(self, text):
        self.commands, self.functions, self.assigns, self.plain, self.defs, self.problems = [], {}, [], [], [], []
        self.walk(BashLexer(text).tokens(), None, False)
        self.calls = {}
        for c in self.commands:
            if c.func and c.name():
                self.calls.setdefault(c.func, set()).add(c.name())

    def walk(self, toks, func, nested):
        """Read one token list; func is the function the list is in, nested tells whether it is a substitution."""
        cur, mode, cases, braces, fn, prefix = None, None, 0, [], func, []
        i = 0

        def body(j, name, line):
            """Index after the "{" that opens the body of function name, whose definition ends before token j; the
            body must be a brace group after line breaks only. Any other body (a subshell, if, case, while, for, ...)
            is a problem, and j is returned unchanged with no function opened."""
            nonlocal fn
            while j < len(toks) and toks[j][:2] == ("op", "\n"):
                j += 1
            if j < len(toks) and toks[j][0] == "word" and toks[j][1].static() == "{":
                braces.append(name)
                fn = name
                return j + 1
            self.problems.append((line, f"function {name}: the body is not a brace group {{ ...; }}; define it as "
                                        "NAME() { ...; } or function NAME { ...; }"))
            return j

        def finish():
            nonlocal cur
            command = cur.name() if cur is not None and cur.words else None
            for name, line, f, word in prefix:
                self.assigns.append((name, line, f, command))
                if command is None:
                    self.plain.append((name, line, f, word))
            prefix.clear()
            if cur is not None:
                self.commands.append(cur)
                declare = cur.name() in DECLARE
                ref = declare and any((w.static() or "").startswith("-") and "n" in (w.static() or "") for w in cur.words[1:])
                for w in cur.words[1:] if declare else []:
                    st = w.parts[0][1] if w.parts and w.parts[0][0] == "lit" else ""
                    m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", st)
                    if m and not st.startswith("-"):
                        self.assigns.append((m.group(0), cur.line, cur.func, None))
                        # declare -n NAME=TARGET: an assignment to NAME assigns TARGET
                        t = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\+?=([A-Za-z_][A-Za-z0-9_]*)(\[.*)?", w.static() or "")
                        if ref and t:
                            self.assigns.append((t.group(1), cur.line, cur.func, None))
                for name in target_names(cur.words):
                    self.assigns.append((name, cur.line, cur.func, None))
                cur = None
        while i < len(toks):
            kind, val, line = toks[i]
            if kind in ("word", "body"):
                for sub in [v for k, v in val.parts if k == "cmd"]:
                    self.walk(sub, fn, True)
                for k, v in val.parts:
                    found = ([m.group(1) or m.group(2) for m in ARITH_ASSIGN.finditer(v)] if k == "arith"
                             else PARAM_ASSIGN.findall(v) if k == "var" else [])
                    self.assigns += [(n, line, fn, None) for n in found]
            if kind == "body":
                i += 1
                continue
            if kind == "op":
                if cur is not None and cur.name() == "[[" and cur.words[-1].static() != "]]":
                    i += 1
                    continue
                if REDIRECT.fullmatch(val):
                    target = toks[i + 1][1] if i + 1 < len(toks) and toks[i + 1][0] == "word" else None
                    if target is not None:
                        for sub in [v for k, v in target.parts if k == "cmd"]:
                            self.walk(sub, fn, True)
                    if cur is None:
                        cur = Cmd(line, fn, nested)
                    cur.redirs.append((val, target))
                    i += 2 if target is not None else 1
                    continue
                if mode == "pattern":
                    if val == ")":
                        mode = None
                    i += 1
                    continue
                finish()
                if val in (";;", ";&", ";;&") and cases:
                    mode = "pattern"
                elif mode == "for" and val in (";", "\n"):
                    mode = None
                i += 1
                continue
            st = val.static()
            if mode == "for":
                if toks[i - 1][:2] in (("word", "for"), ("word", "select")) or (
                        toks[i - 1][0] == "word" and toks[i - 1][1].static() in ("for", "select")):
                    m = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", st or "")
                    if m:
                        self.assigns.append((st, line, fn, None))
                i += 1
                continue
            if mode == "case-subject":
                mode = "case-in"
                i += 1
                continue
            if mode == "case-in":
                mode = "pattern"
                i += 1
                continue
            if mode == "pattern":
                if st == "esac":
                    cases -= 1
                    mode = None
                i += 1
                continue
            if cur is None:
                if st in RESERVED_OPEN:
                    if st == "{":
                        braces.append(None)
                    i += 1
                    continue
                if st in RESERVED_CLOSE:
                    if st == "}" and braces:
                        if braces.pop():
                            fn = next((b for b in reversed(braces) if b), func)
                    i += 1
                    continue
                if st == "esac" and cases:
                    cases -= 1
                    i += 1
                    continue
                if st in ("for", "select"):
                    mode = "for"
                    i += 1
                    continue
                if st == "case":
                    cases += 1
                    mode = "case-subject"
                    i += 1
                    continue
                if st == "function" and i + 1 < len(toks) and toks[i + 1][0] == "word":
                    name, nline = toks[i + 1][1].static(), toks[i + 1][2]
                    self.functions.setdefault(name, nline)
                    self.defs.append((name, nline))
                    i += 2
                    if i + 1 < len(toks) and toks[i][:2] == ("op", "(") and toks[i + 1][:2] == ("op", ")"):
                        i += 2
                    i = body(i, name, nline)
                    continue
                if (st and i + 2 < len(toks) and toks[i + 1][:2] == ("op", "(") and toks[i + 2][:2] == ("op", ")")):
                    self.functions.setdefault(st, line)
                    self.defs.append((st, line))
                    i = body(i + 3, st, line)
                    continue
                first = val.parts[0] if val.parts else ("", "")
                m = ASSIGN.match(first[1]) if first[0] == "lit" else None
                if m:
                    prefix.append((m.group(1), line, fn, val))
                    # arithmetic in the subscripts (Z[KEEP_ADDR=1]=x assigns KEEP_ADDR)
                    for sub in subscripts(first[1]):
                        self.assigns += [(n, line, fn, None) for n in arith_names(sub)]
                    i += 1
                    continue
                cur = Cmd(line, fn, nested)
            cur.words.append(val)
            i += 1
        finish()


# ---------------------------------------------------------------- PowerShell code reader (generator checks and pack lint)
HERE_STRING = re.compile(r"@['\"][ \t]*\r?\n")  # start of a here-string: @' or @" at the end of a line


class PsCode:
    """Tokens of a PowerShell text: (kind, text, line) with kind word, var, str (the value of a string literal),
    op or nl; comments are dropped. The code of $(...) inside an expandable string is read as tokens too and
    inserted after the string token, between ("op", "$(") and ("op", ")"). functions: {name: (line, index of the
    body's first token, index after its last)}; start: set of token indexes in command position; comments: start
    offsets of the comments outside strings, in text order.

    Comments: PowerShell starts a comment with # only at the start of a token, and where a token starts depends on
    the mode of its tokenizer. In command arguments a # continues the word, variable, number or operator text before
    it (Write-Output $a#b and a=#b are one argument each); in an expression it starts a comment after a variable, a
    number, a member name, an operator or a closing bracket ($C = 1#c). After white space, a string, ; , | & ( ) { }
    @( @{ $( and a redirection it starts a comment in both modes. The reader follows the statement mode (command or
    expression, per bracket level) and refuses (LexError) a # or <# directly after other text where its decision
    would depend on more of PowerShell's grammar than it follows, and a # inside the $( ) of an expandable string;
    tests/data/ps-comments.json holds the cases checked against the tokenizer of PowerShell."""
    OPS = ("2>&1", "::", "..", "+=", "-=", "*=", "/=", "%=", "++", "--", ">>", "&&", "||", "@(", "@{", "$(",
           "{", "}", "(", ")", "[", "]", ";", ",", "|", "&", "=", "+", "*", "/", "%", "!", "<", ">", ".", ":")
    WORD_END = set(" \t\r\n{}()[];,|&'\"=<>")
    # number literals that Windows PowerShell 5.1 and PowerShell 7 both read as one number token (decimal, real and
    # hexadecimal, the suffixes l and d, a multiplier kb ... pb); other suffixes are numbers in PowerShell 7 only
    NUMBER = (r"-?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?[lLdD]?|0[xX][0-9a-fA-F]+[lL]?)"
              r"(?:[kKmMgGtTpP][bB])?")
    # one number, or a range of numbers (1..2), as the reader keeps it in one word
    NUMBERS = re.compile(rf"{NUMBER}(?:\.\.{NUMBER})?")
    # a # right after one of these tokens starts a comment in commands and in expressions (and so does <#)
    COMMENT_AFTER_OP = {")", "}", ";", ",", "|", "&", "&&", "||", "(", "{", "@(", "@{", "$(", "2>&1"}
    ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%="}
    # statement keywords: a statement or block follows / a ( condition ), [type] or option follows / a name follows
    KW_STATEMENT = {"return", "throw", "exit", "else", "try", "finally", "do", "begin", "process", "end", "dynamicparam"}
    KW_EXPRESSION = {"if", "elseif", "while", "switch", "foreach", "for", "until", "param", "catch", "trap", "in"}
    KW_NAME = {"function", "filter", "workflow", "configuration", "class", "enum", "break", "continue", "data", "using"}

    def __init__(self, text):
        self.s, self.toks, self.comments = text, [], []
        self.lex(0, 1, None)
        self.mark()

    def fail(self, line, why):
        raise LexError(f"line {line}: {why}")

    def lex(self, i, line, stop):
        """Append the tokens from i to self.toks; with stop=')' end at the unmatched ')' (subexpression in a
        string). Returns (index after, line)."""
        s, toks, depth = self.s, self.toks, 0
        # statement mode per bracket level, [mode, opener, flag]: mode "start" (a statement starts), "cmd" (command
        # name and arguments), "expr" (expression), "key" / "hkey" (a hashtable key starts / was read); flag: a "["
        # that indexes the value before it, or a "$(" glued to the word before it
        levels = [["start", None, False]]
        recent = []            # (kind, text, start, end, glued to the token before) of the last tokens of this call
        state = {"closed": None, "comment_end": -1}

        def emit(kind, val, start, end):
            """Append a token and update the statement mode."""
            last = recent[-1] if recent else None
            glued = last is not None and last[3] == start
            lvl, closed = levels[-1], None
            mode = lvl[0]
            if kind == "nl" or (kind == "op" and val in (";", "|", "&&", "||")):
                lvl[0] = "key" if lvl[1] == "@{" else "start"
            elif kind == "op" and val in ("(", "$(", "@(", "{", "@{", "["):
                if mode in ("start", "key"):
                    lvl[0] = "expr" if mode == "start" else "hkey"
                if val == "[":
                    flag = glued and (last[0] == "var" or last[1] in (")", "]") or self.member_word(recent))
                else:
                    # a$(1) (read as the word a$ and a "(") and $a$(1) continue one argument word in a command
                    flag = glued and last[0] in ("word", "var", "str") and (val == "$(" or last[1].endswith("$"))
                levels.append(["key" if val == "@{" else "expr" if val == "[" else "start", val, flag])
            elif kind == "op" and val in (")", "}", "]"):
                if len(levels) > 1:
                    closed = levels.pop()
            elif kind == "op" and val in self.ASSIGN_OPS:
                # an assignment in an expression starts its value; at the start of a statement or in command
                # arguments = is text of a word (=x, a=b)
                lvl[0] = "start" if mode in ("expr", "hkey") else "cmd"
            elif mode == "start":
                if kind == "word":
                    w = val.lower()
                    lvl[0] = ("start" if w in self.KW_STATEMENT else "expr" if w in self.KW_EXPRESSION
                              else "cmd" if w in self.KW_NAME or not self.NUMBERS.fullmatch(val) else "expr")
                else:
                    lvl[0] = "cmd" if (kind, val) in (("op", "&"), ("op", ".")) else "expr"
            elif mode == "key":
                lvl[0] = "hkey"
            state["closed"] = closed
            toks.append((kind, val, line))
            recent.append((kind, val, start, end, glued))
            del recent[:-3]

        def hash_comment(i, word):
            """True when the # at i starts a comment, False when it continues a token; word is the text of the word
            that the # is in (from its start up to the #), or None when the # starts a token. Raises LexError where
            PowerShell decides by grammar that this reader does not follow."""
            if i == 0 or s[i - 1] in " \t\r\n" or state["comment_end"] == i:
                return True
            mode = levels[-1][0]
            unsure = f"a # directly after {s[max(0, i - 12):i]!r}: whether PowerShell reads a comment here depends " \
                     "on its grammar; put white space before a comment, or quote a # that belongs to a word"
            if word is not None:
                if mode == "start" and self.NUMBERS.fullmatch(word):
                    return True
                if mode == "start" and (word[0].isalpha() or word[0] in "_\\/") and word.lower() not in (
                        self.KW_STATEMENT | self.KW_EXPRESSION | self.KW_NAME):
                    return False
                if mode == "cmd":
                    if self.member_word(recent, i - len(word)):
                        return True
                    if word.startswith("-"):
                        return word.endswith(":")
                    if word[0] != "@":
                        return False
                if mode == "expr" and (self.NUMBERS.fullmatch(word) or word.startswith("-")
                                       or self.member_word(recent, i - len(word))):
                    return True
                self.fail(line, unsure)
            kind, val, _, _, glued = recent[-1] if recent else ("", "", 0, 0, False)
            closed = state["closed"]
            if kind == "str" and not (mode == "cmd" and glued):
                return True
            if kind == "var" and mode in ("cmd", "expr"):
                return mode == "expr"
            if kind == "op":
                if val in self.COMMENT_AFTER_OP or re.fullmatch(r"[0-9*]?>>?", val):
                    if not (val == ")" and closed and closed[2] and mode == "cmd"):
                        return True
                elif val == "]":
                    if closed and closed[1] == "[" and (closed[2] or mode == "expr"):
                        return True
                elif val in self.ASSIGN_OPS:
                    return mode != "cmd"
                elif mode == "expr":
                    return True
                elif mode == "cmd" and not (val in (".", "::") and glued):
                    return False
            self.fail(line, unsure)

        while i < len(s):
            c = s[i]
            if c == "<" and s.startswith("<#", i):
                if not (i == 0 or s[i - 1] in " \t\r\n" or state["comment_end"] == i
                        or (recent and recent[-1][0] == "op" and recent[-1][1] in self.COMMENT_AFTER_OP)):
                    self.fail(line, f"<# directly after {s[max(0, i - 12):i]!r}: PowerShell may read it as part of a "
                                    "word; put white space before a block comment")
                j = s.find("#>", i + 2)
                if j < 0:
                    self.fail(line, "unterminated block comment")
                if stop is None:
                    self.comments.append(i)
                line += s.count("\n", i, j)
                i = state["comment_end"] = j + 2
                continue
            if c == "#" and hash_comment(i, None):
                if stop is None:
                    self.comments.append(i)
                j = s.find("\n", i)
                i = len(s) if j < 0 else j
                continue
            if c == "\n":
                emit("nl", "\n", i, i + 1)
                line += 1
                i += 1
                continue
            if c in " \t\r":
                i += 1
                continue
            if c == "`" and s.startswith("`\n", i):
                line += 1
                i += 2
                continue
            if c == "@" and HERE_STRING.match(s, i):
                q = s[i + 1]
                j = s.find("\n" + q + "@", i)
                if j < 0:
                    self.fail(line, "unterminated here-string")
                body = s[s.find("\n", i) + 1:j]
                emit("str", body, i, j + 3)
                if q == '"':
                    self.inner(body, line)
                line += s.count("\n", i, j + 3)
                i = j + 3
                continue
            if c == "'":
                j, buf = i + 1, []
                while True:
                    if j >= len(s):
                        self.fail(line, "unterminated string")
                    if s[j] == "'":
                        if s.startswith("''", j):
                            buf.append("'")
                            j += 2
                            continue
                        break
                    buf.append(s[j])
                    j += 1
                emit("str", "".join(buf), i, j + 1)
                line += s.count("\n", i, j)
                i = j + 1
                continue
            if c == '"':
                j, buf = i + 1, []
                while True:
                    if j >= len(s):
                        self.fail(line, "unterminated string")
                    ch = s[j]
                    if ch == "`" and j + 1 < len(s):
                        buf.append(s[j:j + 2])
                        j += 2
                        continue
                    if ch == '"':
                        if s.startswith('""', j):
                            buf.append('"')
                            j += 2
                            continue
                        break
                    if ch == "$" and s.startswith("$(", j):
                        k = self.close_sub(j + 1, line)
                        buf.append(s[j:k + 1])
                        j = k + 1
                        continue
                    buf.append(ch)
                    j += 1
                body = "".join(buf)
                emit("str", body, i, j + 1)
                self.inner(body, line)
                line += s.count("\n", i, j)
                i = j + 1
                continue
            if c == "$" and i + 1 < len(s) and s[i + 1] != "(":
                if s[i + 1] == "{":
                    j = s.find("}", i)
                    if j < 0:
                        self.fail(line, "unterminated ${")
                    emit("var", s[i:j + 1], i, j + 1)
                    i = j + 1
                    continue
                m = re.compile(r"\$([A-Za-z]+:)?[A-Za-z0-9_?^$]+|\$_").match(s, i)
                if m:
                    emit("var", m.group(0), i, m.end())
                    i = m.end()
                    continue
            m = re.compile(r"([0-9*])(>>|>)").match(s, i) if c in "0123456789*" else None
            if m and not s.startswith("2>&1", i):
                emit("op", m.group(0), i, m.end())
                i = m.end()
                continue
            op = next((o for o in self.OPS if s.startswith(o, i)), None)
            if op and not (op == "." and i + 1 < len(s) and s[i + 1].isdigit()):
                if op == ")" and stop == ")" and depth == 0:
                    return i + 1, line
                depth += 1 if op in ("(", "@(", "$(") else -1 if op == ")" else 0
                emit("op", op, i, i + len(op))
                i += len(op)
                continue
            j, comment = i, False
            while j < len(s) and s[j] not in self.WORD_END:
                if s[j] == "#" and j > i and hash_comment(j, s[i:j]):
                    comment = True
                    break
                j += 2 if s[j] == "`" else 1
            j = max(j, i + 1)
            emit("word", s[i:j], i, j)   # member names are split off in mark()
            i = j
            if comment:
                if stop is None:
                    self.comments.append(i)
                j = s.find("\n", i)
                i = len(s) if j < 0 else j
        if stop:
            self.fail(line, "unterminated subexpression")
        return i, line

    @staticmethod
    def member_word(recent, start=None):
        """The word that starts at start (default: the last token of recent) follows a "." or "::" that is glued to
        a variable, a word, a string or a closing bracket before it: a member name ($a.b, [T]::M, $x.y.z)."""
        if start is None:
            if not recent or recent[-1][0] != "word":
                return False
            recent, start = recent[:-1], recent[-1][2]
        if len(recent) < 2:
            return False
        dot, before = recent[-1], recent[-2]
        return (dot[0] == "op" and dot[1] in (".", "::") and dot[3] == start and dot[4]
                and (before[0] in ("var", "word", "str") or before[1] in (")", "]")))

    def close_sub(self, i, line):
        """Index of the ')' that closes the '(' at i inside an expandable string (quotes inside skipped). A # or <#
        outside the quotes is refused: PowerShell would read a comment there that runs to the end of the line."""
        s, depth, j = self.s, 0, i
        while j < len(s):
            ch = s[j]
            if ch in "'\"":
                k = s.find(ch, j + 1)
                if k < 0:
                    break
                j = k + 1
                continue
            if ch == "#":
                self.fail(line, "a # inside $( ) in a string starts a comment there; move the code out of the string")
            depth += 1 if ch == "(" else -1 if ch == ")" else 0
            if depth == 0:
                return j
            j += 1
        self.fail(line, "unterminated $( in a string")

    def inner(self, body, line):
        """Tokens of every $(...) inside the text of an expandable string (a # inside one is refused, close_sub)."""
        j = 0
        while True:
            k = body.find("$(", j)
            if k < 0:
                return
            if k > 0 and body[k - 1] == "`":
                j = k + 2
                continue
            sub = PsCode.__new__(PsCode)
            sub.s, sub.toks, sub.comments = body, [], []
            sub.close_sub(k + 1, line)
            end, _ = sub.lex(k + 2, line, ")")
            self.toks.append(("op", "$(", line))
            self.toks.extend(sub.toks)
            self.toks.append(("op", ")", line))
            j = end

    def mark(self):
        """Split a dotted member word after . or :: into one word per member ($x.A.B(), [T]::A.B()), read a quoted
        member name ($x.'Invoke'()) as a word, record member names chosen at run time ($x.$m, $x.(...), $x."$m"),
        command positions, function bodies and the token spans of every function definition."""
        toks, out, self.dynamic_members = self.toks, [], set()
        for t in toks:
            member = out and out[-1][:2] in (("op", "."), ("op", "::"))
            if member and t[0] == "str":
                if "$" in t[1]:
                    self.dynamic_members.add(len(out))
                t = ("word", t[1], t[2])
            elif member and (t[0] == "var" or t[:2] in (("op", "("), ("op", "$("))):
                self.dynamic_members.add(len(out))
            if t[0] == "word" and "." in t[1] and member:
                pieces = t[1].split(".")
                out.append(("word", pieces[0], t[2]))
                for piece in pieces[1:]:
                    out.append(("op", ".", t[2]))
                    out.append(("word", piece, t[2]))
                continue
            out.append(t)
        self.toks = toks = out
        self.start = set()
        prev = None
        for n, t in enumerate(toks):
            if t[0] == "nl":
                prev = t
                continue
            if prev is None or prev[0] == "nl" or (prev[0] == "op" and prev[1] in ("{", "(", ";", "|", "=", "+=", "-=", "&", "$(", "@(", "&&", "||", "}")) \
                    or (prev[0] == "word" and prev[1].lower() in ("return", "else", "try", "finally")):
                self.start.add(n)
            prev = t
        self.functions, self.spans = {}, []
        for n, t in enumerate(toks):
            if t[0] == "word" and t[1].lower() in ("function", "filter") and n + 1 < len(toks) and toks[n + 1][0] == "word":
                j = n + 2
                if j < len(toks) and toks[j][:2] == ("op", "("):
                    j = self.match(j, "(", ")")
                    j += 1
                while j < len(toks) and toks[j][0] == "nl":
                    j += 1
                if j < len(toks) and toks[j][:2] == ("op", "{"):
                    end = self.match(j, "{", "}")
                    self.functions.setdefault(toks[n + 1][1], (toks[n + 1][2], j, end + 1))
                    self.spans.append((n, end + 1, toks[n + 1][1], toks[n + 1][2]))

    def match(self, j, open_, close):
        """Index of the token that closes the bracket at j ("@{" and "$(" / "@(" count as openers)."""
        depth, toks = 0, self.toks
        opens = {"{": ("{", "@{"), "(": ("(", "@(", "$(")}[open_]
        for k in range(j, len(toks)):
            if toks[k][0] == "op" and toks[k][1] in opens:
                depth += 1
            elif toks[k][0] == "op" and toks[k][1] == close:
                depth -= 1
                if depth == 0:
                    return k
        self.fail(toks[j][2], f"unbalanced {open_}")

    def func_at(self, n):
        """Name of the innermost function whose body holds token n, or None (top level)."""
        best = None
        for name, (_, a, b) in self.functions.items():
            if a <= n < b and (best is None or a > self.functions[best][1]):
                best = name
        return best

    def assigned(self):
        """[(variable name without $ and scope, scope or '', line, token index)] of the assignments ($x = ...)."""
        out = []
        for n, t in enumerate(self.toks):
            if t[0] == "var" and n + 1 < len(self.toks) and self.toks[n + 1][0] == "op" and self.toks[n + 1][1] in ("=", "+=", "-=", "*=", "/=", "%=", "++", "--"):
                m = re.fullmatch(r"\$(?:\{)?([A-Za-z]+:)?([^}]*)\}?", t[1])
                out.append((m.group(2), (m.group(1) or "").lower().rstrip(":"), t[2], n))
        return out


# ---------------------------------------------------------------- top level of a fragment
PS_NUMBER = re.compile(r"-?[0-9][0-9a-fA-FxX.]*")
PS_LITERAL_VARS = {"$true", "$false", "$null"}
# Variables that pack code must not assign anywhere (tools/posturectl.py pack lint, rule core-state, with the
# exemptions of its PREFIX_ALLOWED): the command search path, the dynamic loader, start-up files, word splitting
# and globbing, shell options, tracing, the function nesting limit, and the home and temporary directories.
SH_PROTECTED = {"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "BASH_ENV", "ENV", "CDPATH", "GLOBIGNORE",
                "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "HOME", "TMPDIR", "BASH_XTRACEFD", "FUNCNEST", "IFS"}
# Variables that a pack fragment must not assign at its top level, nor list in windows/vars.txt (reserved_variable).
# bash: SH_PROTECTED; every name that starts with BASH (bash's own variables: BASH_ENV, BASH_CMDS, BASH_ARGV0,
# BASH_COMPAT, BASHOPTS ...), LC_ (locale categories) or LD_ (dynamic loader); and the shell variables of the bash
# manual that change how the shell parses, expands, finds and runs commands, reads input, times and traces, or what
# it passes to the programs it starts.
SH_RESERVED = SH_PROTECTED | {"EXECIGNORE", "GLOBSORT", "POSIXLY_CORRECT", "LANG", "TIMEFORMAT", "TMOUT", "OPTIND",
                              "OPTARG", "OPTERR", "SECONDS", "RANDOM", "SRANDOM", "PWD", "OLDPWD", "SHELL", "UID",
                              "EUID", "PPID", "GROUPS", "HOSTNAME", "TERM"}
SH_RESERVED_PREFIX = ("BASH", "LC_", "LD_")
# PowerShell (compared without case): the automatic variables and the preference variables (also every name that
# ends in "preference") of about_Automatic_Variables and about_Preference_Variables, which change how PowerShell
# reports errors, formats output, loads modules, binds parameters and runs native commands.
PS_RESERVED = {v.lower() for v in (
    "_ $ ? ^ args ConsoleFileName EnabledExperimentalFeatures Error ErrorView Event EventArgs EventSubscriber "
    "ExecutionContext false foreach FormatEnumerationLimit HOME Host input IsCoreCLR IsLinux IsMacOS IsWindows "
    "LASTEXITCODE LogCommandHealthEvent LogCommandLifecycleEvent LogEngineHealthEvent LogEngineLifecycleEvent "
    "LogProviderHealthEvent LogProviderLifecycleEvent Matches MaximumAliasCount MaximumDriveCount MaximumErrorCount "
    "MaximumFunctionCount MaximumHistoryCount MaximumVariableCount MyInvocation NestedPromptLevel null OFS "
    "OutputEncoding PID PROFILE PSBoundParameters PSCmdlet PSCommandPath PSCulture PSDebugContext "
    "PSDefaultParameterValues PSEdition PSEmailServer PSHOME PSItem PSNativeCommandArgumentPassing PSScriptRoot "
    "PSSenderInfo PSSessionApplicationName PSSessionConfigurationName PSSessionOption PSStyle PSUICulture "
    "PSVersionTable PWD Sender ShellId StackTrace switch this Transcript true").split()}


def reserved_variable(platform, name):
    """True when name (without $ and scope) is a variable that changes how the shell behaves: SH_RESERVED or a name
    with one of SH_RESERVED_PREFIX (bash); PS_RESERVED or a name ending in "preference", without regard to case
    (PowerShell)."""
    if platform == "linux":
        return name in SH_RESERVED or name.startswith(SH_RESERVED_PREFIX)
    n = name.lower()
    return n in PS_RESERVED or n.endswith("preference")


def sh_top_level(code):
    """Problems [(line, why)] of a bash fragment (BashCode) that would act when the checker loads, or that the
    reader cannot delimit: a function body that is not a brace group; at the top level every command (also one
    inside a substitution or a redirection alone), every assignment whose value is not literal text, a subscript
    other than a non-negative integer literal (NAME[i]= and the [i]= elements of an array literal), an unquoted
    character that bash expands in a value (unquoted_expansion), and an assignment of a reserved variable
    (reserved_variable). What a fragment may hold at its top level: function
    definitions NAME() { ...; } / function NAME { ...; } and NAME=literal, NAME+=literal, NAME[0]=literal and
    NAME=( literal ... ) assignments."""
    out = list(code.problems)
    out += [(c.line, f"command {(c.words[0].shown() if c.words else 'redirection')!r} at the top level runs when the checker loads")
            for c in code.commands if c.func is None]
    for name, line, func, word in code.plain:
        if func is not None:
            continue
        text = word.static()
        if text is None:
            out.append((line, f"the value assigned to {name} at the top level is not literal text; it would run when the checker loads"))
            continue
        bad = next((s for s in subscripts(text) if not re.fullmatch(r"[0-9]+", s)), None)
        if bad is not None:
            out.append((line, f"subscript [{bad}] of {name} at the top level: only a non-negative integer literal is "
                              "accepted (bash evaluates other subscripts as arithmetic when the checker loads)"))
        char = unquoted_expansion(word)
        if char:
            out.append((line, f"unquoted {char} in the value of {name} at the top level: bash expands it when the "
                              "checker loads (home directory or file names); quote it"))
    _, top, _ = code_names("linux", code)
    out += [(line, f"{name} at the top level changes how the shell or the programs it starts behave; a pack does not assign it")
            for name, line in top.items() if reserved_variable("linux", name)]
    return out


def ps_statements(code):
    """Statements outside the function definitions of a PsCode, as lists of token indexes (split at a line end or
    ; outside brackets)."""
    inside = set()
    for a, b, _, _ in code.spans:
        inside.update(range(a, b))
    statements, cur, depth = [], [], 0
    for n, (kind, val, _) in enumerate(code.toks):
        if n in inside:
            continue
        if depth == 0 and (kind == "nl" or (kind, val) == ("op", ";")):
            if cur:
                statements.append(cur)
            cur = []
            continue
        if kind == "op":
            depth += 1 if val in ("(", "@(", "$(", "@{", "{", "[") else -1 if val in (")", "}", "]") else 0
        cur.append(n)
    if cur:
        statements.append(cur)
    return statements


def ps_top_level(code, declared):
    """Problems [(line, why)] of the code outside the function definitions of a PowerShell fragment (PsCode). Only
    "$NAME = value" with NAME in declared (case-insensitive) may stand there, where value is made of strings
    without subexpressions, numbers, $true, $false, $null, @( ) and @{ key = value } (and commas); NAME, and the name
    of a $script: or $global: assignment anywhere in the fragment, is not a reserved variable (reserved_variable)."""
    toks, names, out = code.toks, {d.lower() for d in declared}, []
    _, top, _ = code_names("windows", code)
    out += [(line, f"${key} changes how PowerShell behaves; a pack does not assign it at the top level or with a scope")
            for key, line in top.items() if reserved_variable("windows", key)]
    for st in ps_statements(code):
        first = toks[st[0]]
        if not (len(st) > 2 and first[0] == "var" and toks[st[1]][:2] == ("op", "=")):
            out.append((first[2], f"{first[1]!r} at the top level runs when the checker loads; only function definitions and literal assignments of the variables in vars.txt"))
            continue
        name = first[1][1:]
        if reserved_variable("windows", name):
            continue
        if name.lower() not in names:
            out.append((first[2], f"${name} is assigned at the top level but is not listed in windows/vars.txt"))
            continue
        stack, bad = [], None
        for k, n in enumerate(st[2:], 2):
            kind, val, line = toks[n]
            nxt = toks[st[k + 1]] if k + 1 < len(st) else ("nl", "", line)
            if kind in ("str", "nl") or (kind == "var" and val.lower() in PS_LITERAL_VARS) or (kind == "word" and PS_NUMBER.fullmatch(val)):
                continue
            if (kind == "word" or kind == "str") and stack[-1:] == ["@{"] and nxt[:2] == ("op", "="):
                continue
            if kind == "op" and val in ("@(", "@{", "("):
                stack.append(val)
                continue
            if kind == "op" and ((val == ")" and stack[-1:] in (["@("], ["("])) or (val == "}" and stack[-1:] == ["@{"])):
                stack.pop()
                continue
            if kind == "op" and (val == "," or (val in (";", "=") and stack[-1:] == ["@{"])):
                continue
            bad = (line, val)
            break
        if bad:
            out.append((bad[0], f"{bad[1]!r} in the value of ${name}: a top-level value is made of literals only"))
    return out


def read_code(platform, text):
    """BashCode or PsCode of a fragment text (raises LexError)."""
    return BashCode(text) if platform == "linux" else PsCode(text)


def code_names(platform, code):
    """Names of one fragment: (function definitions [(name, line)], top-level variables {key: line}, commands
    called). Keys are the names as the shell compares them: bash as written, PowerShell in lower case. PowerShell
    top-level variables include $script: and $global: assignments anywhere in the fragment."""
    if platform == "linux":
        variables = {}
        for name, line, func, pre in code.assigns:
            if func is None and pre is None:
                variables.setdefault(name, line)
        return list(code.defs), variables, {c.name() for c in code.commands if c.name()}
    variables = {}
    for name, scope, line, n in code.assigned():
        if code.func_at(n) is None or scope in ("script", "global"):
            variables.setdefault(name.lower(), line)
    commands = {t[1].lower() for n, t in enumerate(code.toks) if t[0] == "word" and n in code.start}
    return [(name, line) for _, _, name, line in code.spans], variables, commands


def check_code(platform, frags):
    """Refuse what a selection of packs would silently change in the checker: frags is [(pack id or None for the
    core, path, text, variables of vars.txt)] in output order. A pack fragment holds at its top level only
    function definitions and literal assignments (sh_top_level, ps_top_level); a function is defined once across
    the core and the packs, except where the core defines one twice (PowerShell: case-insensitive, no scope prefix
    in a pack); a pack function is not named
    like a command that the core calls; a top-level variable of a pack is not one of the core (or of the CATALOG
    block) or of another pack. Raises LayoutError."""
    ps = platform == "windows"
    funcs, variables, core_calls = {}, {}, set()
    for v in BLOCK_VARIABLES[platform]:
        variables[v.lower() if ps else v] = (None, "the CATALOG block")
    who = lambda owner: "the core" if owner is None else f"pack {owner}"
    for owner, path, text, declared in frags:
        try:
            code = read_code(platform, text)
        except LexError as e:
            raise LayoutError(f"{show(path)}: the code cannot be read: {e}") from None
        defs, top, calls = code_names(platform, code)
        if owner is None:
            core_calls |= calls
        else:
            problems = sh_top_level(code) if not ps else ps_top_level(code, declared)
            if problems:
                raise LayoutError(f"{show(path)}:{problems[0][0]}: {problems[0][1]}")
        for name, line in defs:
            if ps and owner is not None and ":" in name:
                raise LayoutError(f"{show(path)}:{line}: function {name} has a scope prefix; pack functions are defined without one")
            key = name.lower() if ps else name
            # the core defines a few functions twice on purpose (one definition per branch of a condition)
            if key in funcs and not (owner is None and funcs[key][0] is None):
                raise LayoutError(f"{show(path)}:{line}: function {name} is also defined by {who(funcs[key][0])} ({show(funcs[key][1])})")
            funcs[key] = (owner, path)
        for key, line in top.items():
            if key in variables and variables[key][0] != owner:
                o, where = variables[key]
                raise LayoutError(f"{show(path)}:{line}: top-level variable {key} is also assigned by {who(o)} ({where if isinstance(where, str) else show(where)})")
            variables.setdefault(key, (owner, path))
    for key, (owner, path) in funcs.items():
        if owner is not None and key in core_calls:
            raise LayoutError(f"{show(path)}: function {key} of pack {owner} replaces a command that the core calls")



class LayoutError(Exception):
    """A fragment, list or pack file is missing, duplicated, unlisted or malformed (exit 2)."""


def printable(text):
    """text with every non-printable character escaped, so that a name from a pack cannot start an output line."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))


def show(path):
    """Path for messages: relative to the posture directory when it is inside it (a symbolic link is named, not
    followed)."""
    try:
        return (path.parent.resolve() / path.name).relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def read_text(path, what="file"):
    """UTF-8 text of a regular file that is not a symbolic link, with LF line endings."""
    if path.is_symlink() or not path.is_file():
        raise LayoutError(f"{show(path)}: {what} not found")
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise LayoutError(f"{show(path)}: not UTF-8") from None
    if "\r" in text:
        raise LayoutError(f"{show(path)}: CR in line {text.count(chr(10), 0, text.index(chr(13))) + 1} (Windows line endings); use LF line endings")
    return text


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
    ids = {dict(zip(head, l.split("\t")))["control_id"] for l in lines[1:]}
    bad = next((i for i in sorted(ids) if not re.fullmatch(r"[A-Z][A-Z0-9-]{0,63}", i)), None)
    if bad:
        raise LayoutError(f"catalog/controls.tsv: control id {bad!r} must match [A-Z][A-Z0-9-]* (it reaches results.json and results.csv)")
    return ids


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
    elif r["title_en"][0] in CSV_FORMULA_START:
        bad = "title_en must not start with =, +, -, @, tab or CR (a spreadsheet reads such a results.csv field as a formula)"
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
        if not ids:
            # a platform directory adds its fragments to the checker only together with items, which give the pack
            # its row in PACKS (--list-packs, results.json tool.build.packs)
            raise LayoutError(f"{show(base / 'order.txt')}: lists no item; a platform directory needs at least one item")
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
        bad = next((v for v in self.variables if reserved_variable("windows", v)), None)
        if bad:
            raise LayoutError(f"{show(path)}: {bad} is an automatic or preference variable of PowerShell; a pack does not assign it")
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
        """[(path, text)] of this pack's fragments for platform, in order.txt order; each item fragment must define
        exactly its own check function."""
        cfg, base, texts = PLATFORMS[platform], self.dir / platform, []
        for entry in self.order.get(platform, []):
            kind, _, name = entry.partition("/")
            if kind == "lib":
                path = base / "lib" / name
                texts.append((path, read_fragment(path, False, self.info["license"])))
                continue
            path = base / "items" / name / f"check.{cfg['ext']}"
            text = read_fragment(path, False, self.info["license"])
            want, found = cfg["function"](name), cfg["defines"].findall(text)
            if found != [want]:
                got = ", ".join(found) or "no item function"
                raise LayoutError(f"{show(path)}: defines {got}, expected {want} (directory name {name})")
            texts.append((path, text))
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


def identity(platform, packs):
    """{key: value} of IDENTITY_KEYS[platform] from src/<platform>/identity.tsv: the value of the row of a selected
    pack, else the value of the row of pack "-", else "". Only official packs may have rows; a key has one row per
    pack; "\\n" in a value is a line break."""
    path, official = ROOT / "src" / platform / "identity.tsv", read_list(ROOT / "packs" / "official.txt")
    selected, found, default = {p.id for p in packs}, {}, {}
    for pack, key, value in read_tsv(path, ("pack", "key", "value")):
        value = value.replace("\\n", "\n")
        if key not in IDENTITY_KEYS[platform] or (pack != "-" and pack not in official):
            raise LayoutError(f"{show(path)}: row {pack} {key}: the key must be one of {', '.join(IDENTITY_KEYS[platform])} and the pack - or an official pack")
        if ("'" in value or (platform == "windows" and not value.isascii())
                or (key.startswith(("baseline", "extension")) and not IDENTITY_ID.fullmatch(value))):
            raise LayoutError(f"{show(path)}: row {pack} {key}: the value is malformed (ids [A-Za-z0-9._-], no ', ASCII for windows)")
        target = default if pack == "-" else found if pack in selected else None
        if target is None:
            continue
        if key in target:
            raise LayoutError(f"{show(path)}: key {key} is given twice for the selected packs")
        target[key] = value
    return {k: found.get(k, default.get(k, "")) for k in IDENTITY_KEYS[platform]}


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
    ident = identity(platform, packs)
    lines = lambda v: v.split("\n") if v else []
    if platform == "windows":
        text += cfg["value"]("BUILD_OFFICIAL", "$true" if official else "$false")
        text += cfg["value"]("PACK_VARIABLES", "@(" + ", ".join(f"'{v}'" for v in variables) + ")")
        text += cfg["value"]("BASELINE_IDS", f"@{{ server = '{ident['baseline-server']}'; pc = '{ident['baseline-pc']}' }}")
        text += cfg["block"]("NOTICE_EN", lines(ident["notice-en"])) + cfg["block"]("NOTICE_KO", lines(ident["notice-ko"]))
    else:
        text += cfg["value"]("BUILD_OFFICIAL", "1" if official else "0")
        text += "".join(cfg["block"](n, lines(ident[k])) for n, k in (("BASELINE_ID", "baseline"), ("EXTENSION_ID", "extension"), ("NOTICE", "notice")))
    return text, len(rows), ident


def assemble(platform, packs, official):
    """Checker text for platform (the core fragments of assembly.txt with the packs at @packs and the CATALOG block
    filled) and the number of items in it."""
    src = ROOT / "src" / platform
    entries = read_list(src / "assembly.txt")
    if entries.count(PACKS_MARK) != 1 or entries[0] == PACKS_MARK:
        raise LayoutError(f"{show(src / 'assembly.txt')}: needs one {PACKS_MARK} line after the first fragment")
    frags = []   # (pack id or None for the core, path, text, variables of the pack's vars.txt)
    for entry in entries:
        if entry == PACKS_MARK:
            for pack in packs:
                frags += [(pack.id, path, t, pack.variables) for path, t in pack.fragments(platform)]
        elif NAME.fullmatch(entry) and entry.endswith("." + PLATFORMS[platform]["ext"]):
            path = src / "parts" / entry
            frags.append((None, path, read_fragment(path, not frags), []))
        else:
            raise LayoutError(f"{show(src / 'assembly.txt')}: {entry} is not a fragment name")
    unlisted(src / "parts", set(entries), "fragment")
    check_code(platform, frags)
    body, count, ident = block(packs, platform, official)
    first, help_text = frags[0][2], ident["help"]
    if first.count(HELP_MARK) != 1:
        raise LayoutError(f"{show(frags[0][1])}: needs one line {HELP_MARK.strip()} (replaced by the help notice)")
    help_lines = "".join(("# " + l if l else "#") + "\n" for l in help_text.split("\n")) if help_text else ""
    first = first.replace(HELP_MARK, help_lines)
    for key in HELP_KEYS[platform]:
        mark = "{{" + key + "}}"
        if first.count(mark) != 1 or "\n" in ident[key]:
            raise LayoutError(f"{show(frags[0][1])}: needs {mark} once, and src/{platform}/identity.tsv a one-line value of {key}")
        first = first.replace(mark, ident[key])
    if PLACEHOLDER.search(first):
        raise LayoutError(f"{platform} checker: a {{{{...}}}} placeholder that is not one of {', '.join(HELP_KEYS[platform])} in the first core fragment")
    text = first + "".join(f[2] for f in frags[1:])
    blocks = list(BLOCK.finditer(text))
    if len(blocks) != 1 or blocks[0].group(2):
        raise LayoutError(f"{platform} checker: needs exactly one empty BEGIN/END CATALOG block in the core fragments")
    m = blocks[0]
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
    """Replace target with data (write_all of one file)."""
    write_all([(target, data)])


def write_all(items):
    """Replace each target of items [(target, data)] with its data: first every data goes to a temporary file in
    the target's directory, with the target's mode (0644 if new), then the temporary files are renamed over the
    targets. A target that exists but is not a regular file, or a temporary file that cannot be written, stops the
    run before any target changes (raises OSError)."""
    temps = []
    try:
        for target, data in items:
            if os.path.lexists(target) and (os.path.islink(target) or not os.path.isfile(target)):
                raise OSError(21, "exists and is not a regular file", str(target))
            target.parent.mkdir(parents=True, exist_ok=True)
            mode = target.stat().st_mode & 0o7777 if target.exists() else 0o644
            fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
            temps.append(tmp)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(tmp, mode)
        for (target, _), tmp in zip(items, temps):
            os.replace(tmp, target)
    except BaseException:
        for tmp in temps:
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
    # the same directory by device and inode, so that another path to it (a second mount, a symbolic link) counts
    in_place = out is None or out.resolve() == ROOT or (out.is_dir() and os.path.samefile(out, ROOT))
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
        stale, changed = 0, []
        for target, data, kind in files:
            current = target.read_bytes() if target.is_file() else None
            if current == data:
                continue
            if args.check:
                why = "not found" if current is None else f"differs from {SOURCES[kind]}"
                print(f"FAIL {show(target)}: {why} (run tools/build_posture.py)")
                stale += 1
            else:
                changed.append((target, data))
        # every generated file is assembled before the first one is written, and all are written together
        write_all(changed)
        for target, _ in changed:
            print(f"updated {show(target)}")
    except LayoutError as e:
        print(f"build_posture: {printable(e)}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"build_posture: {printable(e.filename or '')}: {e.strerror or e}", file=sys.stderr)
        return 2
    except UnicodeError as e:
        print(f"build_posture: a file is not UTF-8 text ({printable(e)})", file=sys.stderr)
        return 2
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
