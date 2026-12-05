#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
"""Manage the packs of the posture checkers on a build machine: list, add, remove, verify and lint packs, build a
checker from a pack selection, and create a new pack or item. Python 3 standard library and the git program (only
for "pack add" from a git URL). Never needed on a checked host: the checkers carry their packs inside.

Usage: python3 tools/posturectl.py pack list
       python3 tools/posturectl.py pack add SOURCE [--ref REF] [--path DIR] [--replace]
       python3 tools/posturectl.py pack remove ID
       python3 tools/posturectl.py pack verify
       python3 tools/posturectl.py pack lint DIR_OR_ID
       python3 tools/posturectl.py build [--packs ID,...] --out-dir DIR [--platform linux|windows]
       python3 tools/posturectl.py new pack ID --kind baseline|advisory --license SPDX [--publisher NAME] [--dir PARENT]
       python3 tools/posturectl.py new item PACK ID --platform linux|windows --control CONTROL --severity H|M|L
                                       --category CATEGORY --title "TITLE" [--profile NAME] [--risk L|M|H]
A pack is code that runs as root (Administrator) on the checked host. Packs are put into a checker at build time
only; a checker loads no file at run time. The packs listed in packs/official.txt are the official packs. Every
other pack below packs/ must be recorded in packs.lock (written by "pack add"); "pack verify" compares each recorded
pack with its digest and "build" stops when it does not match. The static checks of "pack lint" are a filter for
review, not a sandbox: a pack that passes them still runs with full rights.

packs.lock (posture/packs.lock, absent from the official repository): comment lines start with #, then the column
header "id version kind license source commit sha256" and one tab-separated row per added pack, in build order.
source is the absolute directory or the git URL the pack was added from; commit is the resolved git commit or "-";
sha256 is the pack digest of tools/build_posture.py.

A DIR_OR_ID or PACK argument that contains "/" (or is ".") is a directory; otherwise it is the id of a pack below
packs/. Exit: 0 done, 1 a check failed (verify, lint, a stale or failed build step), 2 usage or layout error (one
line on stderr).
"""
import argparse
import contextlib
import datetime
import importlib.util
import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True  # no __pycache__ in the source tree
TOOLS = pathlib.Path(__file__).resolve().parent


def _load(name, path):
    """Module object of the Python file at path (the tools are run with python3 -I, so no sys.path import)."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bp = _load("build_posture", TOOLS / "build_posture.py")
ROOT = bp.ROOT
PACKS = ROOT / "packs"
LOCK = ROOT / "packs.lock"
LOCK_COLUMNS = ("id", "version", "kind", "license", "source", "commit", "sha256")
EXT = {"linux": "sh", "windows": "ps1"}
MAX_FILE = 64 * 1024        # bytes per pack file
MAX_PACK = 4 * 1024 * 1024  # bytes per pack
SPDX_ID = re.compile(r"(LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.-]*\+?)")
# names of the CIS benchmarks are refused in every pack file: the project makes no reference to them
CIS = re.compile(r"\bCIS\s+Benchmarks?\b|cisecurity|\bCIS\s+Level\b", re.I)
# item and pack ids that look like the official ones are refused in other packs, so that a result of an added pack
# cannot be read as a result of an official item
RESERVED_ITEM = re.compile(r"(U|W|PC|X)-[0-9]+")
RESERVED_PACK = re.compile(r"(kisa|opsbom)[-_.].*")
# Exemption (wording-claim): the title_ko column of these packs holds the item names of the referenced guide as
# published (tests/wording_sweep.py makes the same exception); W-59 uses one of the swept words in its other sense.
GUIDE_TITLE_PACKS = {"kisa-2026"}


class Fail(Exception):
    """Usage or layout error: one line, exit 2."""


def official_ids():
    """Pack ids of packs/official.txt, in build order."""
    try:
        return bp.read_list(PACKS / "official.txt")
    except bp.LayoutError as e:
        raise Fail(str(e)) from None


# ---------------------------------------------------------------- shell code reader (pack lint, Linux)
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
                        j = self.match_paren(self.i)   # array assignment or extended glob: one literal
                        add("lit", s[self.i:j + 1])
                        self.adv(j + 1 - self.i)
                        continue
                if c == "(" and parts is None and self.at(1) == "(" and (not toks or toks[-1][0] == "op"):
                    j = self.match_paren(self.i)       # arithmetic command ((...))
                    add("arith", s[self.i + 2:j - 1])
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
            if "$(" in content or "`" in content:
                for sub in nested_cmds(BashLexer(content).tokens()):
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
        delim = raw.replace("'", "").replace('"', "").replace("\\", "")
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


class Cmd:
    """One simple command: words (after leading assignments), redirections [(op, Word)], line, the function it is
    in (None at the top level of the file) and whether it runs inside a command substitution (nested)."""
    __slots__ = ("words", "redirs", "line", "func", "nested")

    def __init__(self, line, func, nested=False):
        self.words, self.redirs, self.line, self.func, self.nested = [], [], line, func, nested

    def name(self):
        """Literal command name, None when it is an expansion, "" when there is no command word."""
        return self.words[0].static() if self.words else ""


ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?\+?=")
REDIRECT = re.compile(r"[0-9]*(<<<|<<-|<<|<&|<>|<|>>|>&|>\||>|&>>|&>)")
RESERVED_OPEN = {"if", "then", "elif", "else", "do", "while", "until", "!", "time", "{"}
RESERVED_CLOSE = {"fi", "done", "}"}
DECLARE = {"local", "declare", "typeset", "export", "readonly"}


class BashCode:
    """Commands, function definitions and assignments of a bash text.

    commands: [Cmd] (also those inside substitutions); functions: {name: line}; assigns: [(name, line, func,
    prefix)] for every assignment, including names given to local / declare / typeset / export / readonly, where
    prefix is the literal name of the command the assignment is a prefix of (NAME=value command ...), else None;
    calls: {function: set of literal command names called in its body}."""

    def __init__(self, text):
        self.commands, self.functions, self.assigns = [], {}, []
        self.walk(BashLexer(text).tokens(), None, False)
        self.calls = {}
        for c in self.commands:
            if c.func and c.name():
                self.calls.setdefault(c.func, set()).add(c.name())

    def walk(self, toks, func, nested):
        """Read one token list; func is the function the list is in, nested tells whether it is a substitution."""
        cur, mode, cases, braces, pending, fn, prefix = None, None, 0, [], None, func, []
        i = 0

        def finish():
            nonlocal cur
            for name, line, f in prefix:
                self.assigns.append((name, line, f, cur.name() if cur is not None and cur.words else None))
            prefix.clear()
            if cur is not None:
                self.commands.append(cur)
                for w in cur.words[1:] if cur.name() in DECLARE else []:
                    st = w.parts[0][1] if w.parts and w.parts[0][0] == "lit" else ""
                    m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", st)
                    if m and not st.startswith("-"):
                        self.assigns.append((m.group(0), cur.line, cur.func, None))
                cur = None
        while i < len(toks):
            kind, val, line = toks[i]
            if kind in ("word", "body"):
                for sub in [v for k, v in val.parts if k == "cmd"]:
                    self.walk(sub, fn, True)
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
                        braces.append(pending)
                        if pending:
                            fn, pending = pending, None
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
                    pending = toks[i + 1][1].static()
                    self.functions.setdefault(pending, toks[i + 1][2])
                    i += 2
                    if i + 1 < len(toks) and toks[i][1] == "(" and toks[i + 1][1] == ")":
                        i += 2
                    continue
                if (st and i + 2 < len(toks) and toks[i + 1][:2] == ("op", "(") and toks[i + 2][:2] == ("op", ")")):
                    pending = st
                    self.functions.setdefault(st, line)
                    i += 3
                    continue
                first = val.parts[0] if val.parts else ("", "")
                m = ASSIGN.match(first[1]) if first[0] == "lit" else None
                if m:
                    prefix.append((m.group(1), line, fn))
                    i += 1
                    continue
                cur = Cmd(line, fn, nested)
            cur.words.append(val)
            i += 1
        finish()


# ---------------------------------------------------------------- PowerShell code reader (pack lint, Windows)
HERE_STRING = re.compile(r"@['\"][ \t]*\r?\n")  # start of a here-string: @' or @" at the end of a line


class PsCode:
    """Tokens of a PowerShell text: (kind, text, line) with kind word, var, str (the value of a string literal),
    op or nl; comments are dropped. The code of $(...) inside an expandable string is read as tokens too and
    inserted after the string token, between ("op", "$(") and ("op", ")"). functions: {name: (line, index of the
    body's first token, index after its last)}; start: set of token indexes in command position."""
    OPS = ("2>&1", "::", "..", "+=", "-=", "*=", "/=", "%=", "++", "--", ">>", "&&", "||", "@(", "@{", "$(",
           "{", "}", "(", ")", "[", "]", ";", ",", "|", "&", "=", "+", "*", "/", "%", "!", "<", ">", ".", ":")
    WORD_END = set(" \t\r\n{}()[];,|&'\"=<>#")

    def __init__(self, text):
        self.s, self.toks = text, []
        self.lex(0, 1, None)
        self.mark()

    def fail(self, line, why):
        raise LexError(f"line {line}: {why}")

    def lex(self, i, line, stop):
        """Append the tokens from i to self.toks; with stop=')' end at the unmatched ')' (subexpression in a
        string). Returns (index after, line)."""
        s, toks, depth = self.s, self.toks, 0
        while i < len(s):
            c = s[i]
            if c == "<" and s.startswith("<#", i):
                j = s.find("#>", i + 2)
                if j < 0:
                    self.fail(line, "unterminated block comment")
                line += s.count("\n", i, j)
                i = j + 2
                continue
            if c == "#":
                j = s.find("\n", i)
                i = len(s) if j < 0 else j
                continue
            if c == "\n":
                toks.append(("nl", "\n", line))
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
                toks.append(("str", body, line))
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
                toks.append(("str", "".join(buf), line))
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
                toks.append(("str", body, line))
                self.inner(body, line)
                line += s.count("\n", i, j)
                i = j + 1
                continue
            if c == "$" and i + 1 < len(s) and s[i + 1] != "(":
                if s[i + 1] == "{":
                    j = s.find("}", i)
                    if j < 0:
                        self.fail(line, "unterminated ${")
                    toks.append(("var", s[i:j + 1], line))
                    i = j + 1
                    continue
                m = re.compile(r"\$([A-Za-z]+:)?[A-Za-z0-9_?^$]+|\$_").match(s, i)
                if m:
                    toks.append(("var", m.group(0), line))
                    i = m.end()
                    continue
            m = re.compile(r"([0-9*])(>>|>)").match(s, i) if c in "0123456789*" else None
            if m and not s.startswith("2>&1", i):
                toks.append(("op", m.group(0), line))
                i = m.end()
                continue
            op = next((o for o in self.OPS if s.startswith(o, i)), None)
            if op and not (op == "." and i + 1 < len(s) and s[i + 1].isdigit()):
                if op == ")" and stop == ")" and depth == 0:
                    return i + 1, line
                depth += 1 if op in ("(", "@(", "$(") else -1 if op == ")" else 0
                toks.append(("op", op, line))
                i += len(op)
                continue
            j = i
            while j < len(s) and s[j] not in self.WORD_END:
                j += 2 if s[j] == "`" else 1
            j = max(j, i + 1)
            toks.append(("word", s[i:j], line))   # member names are split off in mark()
            i = j
        if stop:
            self.fail(line, "unterminated subexpression")
        return i, line

    def close_sub(self, i, line):
        """Index of the ')' that closes the '(' at i inside an expandable string (quotes inside skipped)."""
        s, depth, j = self.s, 0, i
        while j < len(s):
            ch = s[j]
            if ch in "'\"":
                k = s.find(ch, j + 1)
                if k < 0:
                    break
                j = k + 1
                continue
            depth += 1 if ch == "(" else -1 if ch == ")" else 0
            if depth == 0:
                return j
            j += 1
        self.fail(line, "unterminated $( in a string")

    def inner(self, body, line):
        """Tokens of every $(...) inside the text of an expandable string."""
        j = 0
        while True:
            k = body.find("$(", j)
            if k < 0:
                return
            if k > 0 and body[k - 1] == "`":
                j = k + 2
                continue
            sub = PsCode.__new__(PsCode)
            sub.s, sub.toks = body, []
            end, _ = sub.lex(k + 2, line, ")")
            self.toks.append(("op", "$(", line))
            self.toks.extend(sub.toks)
            self.toks.append(("op", ")", line))
            j = end

    def mark(self):
        """Split a dotted member word after . or :: into one word per member ($x.A.B(), [T]::A.B()), record
        command positions and function bodies."""
        toks, out = self.toks, []
        for t in toks:
            if t[0] == "word" and "." in t[1] and out and out[-1][:2] in (("op", "."), ("op", "::")):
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
        self.functions = {}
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


# ---------------------------------------------------------------- lint rules
# Network access, dynamic code, installs and changes to the host. Shell names are matched on the command name of a
# simple command (its last path component), also behind command, env, nice, nohup, setsid, stdbuf, timeout and
# xargs and in find -exec; PowerShell names are matched as commands, cmdlet names (Verb-Noun) anywhere in code.
SH_NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "ftp", "tftp", "lftp",
              "rsync", "dig", "nslookup", "host", "drill", "ping", "ping6", "traceroute", "traceroute6", "tracepath",
              "nmap", "ssh-keyscan", "ntpdate", "rdate", "whois", "rndc", "ldapsearch", "smbclient", "showmount"}
SH_DYNAMIC = {"eval", "source", ".", "exec", "sh", "bash", "dash", "ash", "ksh", "mksh", "zsh", "busybox", "python",
              "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "lua", "tclsh", "expect", "sudo", "su",
              "doas", "runuser", "pkexec", "alias", "enable", "trap", "systemd-run", "nsenter", "unshare", "chroot",
              "runcon", "setpriv", "at", "batch"}
SH_INSTALL = {"apt", "apt-get", "aptitude", "yum", "dnf", "microdnf", "zypper", "snap", "flatpak", "apk", "pacman",
              "pip", "pip3", "pipx", "npm", "npx", "yarn", "pnpm", "gem", "cpan", "cpanm", "cargo", "go", "brew",
              "conda", "port", "pkg", "emerge"}
SH_CHANGE = {"rm", "rmdir", "mv", "cp", "ln", "install", "mkdir", "touch", "mkfifo", "mknod", "chmod", "chown", "chgrp",
             "chattr", "setfacl", "setfattr", "chcon", "restorecon", "truncate", "shred", "tee", "useradd", "usermod",
             "userdel", "groupadd", "groupmod", "groupdel", "adduser", "deluser", "addgroup", "delgroup", "chpasswd",
             "gpasswd", "newusers", "vipw", "vigr", "visudo", "kill", "pkill", "killall", "reboot", "shutdown", "halt",
             "poweroff", "init", "telinit", "umount", "losetup", "insmod", "rmmod", "update-rc.d", "iptables-restore",
             "ip6tables-restore", "nft-restore", "setenforce", "setsebool", "semodule", "augenrules", "logger", "wall",
             "write", "debconf-set-selections", "postmap", "postalias", "newaliases", "systemd-tmpfiles", "timedatectl",
             "localectl", "update-grub", "grub-mkconfig", "grub2-mkconfig", "dracut", "update-initramfs", "fsck",
             "mkfs", "tune2fs", "wipefs", "fdisk", "parted", "sfdisk", "dmsetup", "cryptsetup", "lvcreate", "lvremove",
             "vgchange", "swapoff", "patch", "git", "tar", "cpio", "unzip", "gunzip", "bunzip2", "unxz", "docker",
             "podman", "ctr", "crictl", "kubectl", "nerdctl", "lxc", "virsh"}
# the core writes its files relative to the working directory, with its file mode and its shell options
SH_CORE_STATE = {"cd", "pushd", "popd", "umask", "set", "shopt", "ulimit", "unset"}
# command -> (rule, pattern on the space-joined literal arguments that marks the use as forbidden); names not listed
# here or above are allowed
SH_ARGS = {
    "systemctl": ("host-change", r"^(?!.*\b(is-active|is-enabled|is-failed|status|show|cat|list-[a-z-]+|get-default|--version|is-system-running)\b)"),
    "service": ("host-change", r"\b(start|stop|restart|reload|force-reload|condrestart|try-restart|enable|disable)\b"),
    "chkconfig": ("host-change", r"(^|\s)(on|off|reset|resetpriorities|--add|--del|--level)(\s|$)"),
    "rc-update": ("host-change", r"\b(add|del|delete)\b"),
    "rc-service": ("host-change", r"\b(start|stop|restart|reload|zap)\b"),
    "initctl": ("host-change", r"\b(start|stop|restart|reload|emit)\b"),
    "crontab": ("host-change", r"^(?!(-u \S+ )?-l$|-l( -u \S+)?$)"),
    "atrm": ("host-change", r""),
    "sysctl": ("host-change", r"(^|\s)(-w|--write|-p|--load|--system)(\s|=|$)|="),
    "mount": ("host-change", r"^(?!(-l|--list)?$)"),
    "swapon": ("host-change", r"^(?!(--show|-s|--summary)\b)"),
    "modprobe": ("host-change", r"^(?!.*(^|\s)(-n|--dry-run|-c|--showconfig|-R|--resolve-alias)(\s|$))"),
    "passwd": ("host-change", r"^(?!(-S|--status)( |$))"),
    "chage": ("host-change", r"^(?!(-l|--list)( |$))"),
    "iptables": ("host-change", r"(^|\s)(-[AIDRFXNPZE]|--(append|insert|delete|replace|flush|delete-chain|new-chain|policy|zero|rename-chain))(\s|$)"),
    "ip6tables": ("host-change", r"(^|\s)(-[AIDRFXNPZE]|--(append|insert|delete|replace|flush|delete-chain|new-chain|policy|zero|rename-chain))(\s|$)"),
    "nft": ("host-change", r"^(?!(-[a-zA-Z]+ )*list\b)"),
    "firewall-cmd": ("host-change", r"--(add|remove|set|reload|complete-reload|runtime-to-permanent|new|delete|change|panic|lockdown|load|reset)"),
    "ufw": ("host-change", r"^(?!(status|show|version|--version)\b)"),
    "semanage": ("host-change", r"^(?!\S+ (-l|--list)\b)"),
    "auditctl": ("host-change", r"^(?!(-l|-s)$)"),
    "hostnamectl": ("host-change", r"\bset-"),
    "ip": ("host-change", r"(^|\s)(add|del|delete|set|flush|change|replace|append|prepend|exec|up|down)(\s|$)"),
    "ifconfig": ("host-change", r"\S+ \S"),
    "route": ("host-change", r"\b(add|del|delete|flush)\b"),
    "arp": ("host-change", r"(^|\s)(-d|-s|-f|--delete|--set|--file)(\s|$)"),
    "ldconfig": ("host-change", r"^(?!(-p|--print-cache)$)"),
    "update-alternatives": ("host-change", r"--(install|set|remove|remove-all|auto|config|all)\b"),
    "alternatives": ("host-change", r"--(install|set|remove|remove-all|auto|config|all)\b"),
    "dconf": ("host-change", r"^(write|reset|load|update|compile)\b"),
    "gsettings": ("host-change", r"^(set|reset|reset-recursively)\b"),
    "postconf": ("host-change", r"(^|\s)(-e|-X|-#|-M|-F|-P)(\s|$)|="),
    "exportfs": ("host-change", r"(^|\s)-[a-z]*[aruiof]"),
    "hwclock": ("host-change", r"--(systohc|hctosys|set|adjust|systz|setepoch)|(^|\s)-[wsa](\s|$)"),
    "date": ("host-change", r"(^|\s)(-s|--set)(\s|=|$)"),
    "dd": ("host-change", r"(^|\s)of="),
    "openssl": ("network", r"\b(s_client|s_server|s_time|ocsp)\b"),
    "getent": ("network", r"\b(hosts|ahosts|ahostsv4|ahostsv6|networks)\b"),
    "rpm": ("install", r"^(?!.*(^|\s)(-q[A-Za-z]*|--query|-V[A-Za-z]*|--verify|--eval|-E|--showrc|--version|--querytags)(\s|$)).*(^|\s)(-[A-Za-z]*[iUFe][A-Za-z]*|--(install|upgrade|freshen|erase|import|initdb|rebuilddb|setperms|setugids|restore|reinstall))(\s|$)"),
    "dpkg": ("install", r"(^|\s)(-[iruPAV]|--(install|unpack|configure|triggers-only|remove|purge|set-selections|clear-selections|update-avail|merge-avail|record-avail|add-architecture|remove-architecture|forget-old-unavail))(\s|$)"),
}
PREFIXES = {"command", "builtin", "env", "nice", "ionice", "nohup", "setsid", "stdbuf", "timeout", "xargs", "chrt", "taskset"}
# variables that pack code must not assign (besides the variables the core assigns at its top level)
SH_PROTECTED = {"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "BASH_ENV", "ENV", "CDPATH", "GLOBIGNORE",
                "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "HOME", "TMPDIR", "BASH_XTRACEFD", "FUNCNEST"}
SH_RESULT_VARS = {"R_STATUS", "R_SUMMARY", "EV_FILE", "EV_COUNT", "EV_MAX"}
# Exemption (core-state): these variables of the core may be set as the prefix of these commands only (the value
# then holds for that command alone): IFS for the read builtins, the locale for any command ("*").
PREFIX_ALLOWED = {"IFS": {"read", "mapfile", "readarray"}, "LC_ALL": {"*"}, "LANG": {"*"}}
SH_BUILTINS = {"alias", "bg", "bind", "break", "builtin", "caller", "cd", "command", "compgen", "complete", "compopt",
               "continue", "declare", "dirs", "disown", "echo", "enable", "eval", "exec", "exit", "export", "false",
               "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill", "let", "local", "logout", "mapfile",
               "popd", "printf", "pushd", "pwd", "read", "readarray", "readonly", "return", "set", "shift", "shopt",
               "source", "suspend", "test", "times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias",
               "unset", "wait", "[", "[[", ":", ".", "if", "then", "else", "elif", "fi", "case", "esac", "for",
               "select", "while", "until", "do", "done", "in", "function", "time", "coproc"}
# Exemption (host-change): items of the official packs keep intermediate lists in files directly below the
# checker's private work directory "$WORK_DIR" (mode 0700, removed when the run ends): written with > or >> and
# removed with rm -f. Only lower-case names with these extensions, so that no file of the core (<ID>.status,
# <ID>.summary, <ID>.evidence, procs.tsv, ports.txt, ...) can be written or removed.
WORK_FILE = re.compile(r"/[a-z][a-z0-9]*\.(tmp|list|cmd|unread)")

PS_NETWORK_CMD = {"invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "test-netconnection",
                  "test-connection", "resolve-dnsname", "send-mailmessage", "enter-pssession", "new-pssession",
                  "new-cimsession", "connect-wsman", "iwr", "irm", "curl", "wget", "ping", "nslookup", "tracert",
                  "certutil", "bitsadmin", "ftp", "tftp", "telnet", "ssh", "scp", "sftp", "curl.exe", "nltest"}
PS_NETWORK_TEXT = re.compile(r"\b(System\.)?Net\.(WebClient|WebRequest|HttpWebRequest|FtpWebRequest|Http\b|Http\.|Sockets|Dns\b|"
                             r"NetworkInformation\.Ping|Mail)|\b(HttpClient|TcpClient|UdpClient|TcpListener|WebClient)\b", re.I)
PS_NETWORK_PARAM = {"-computername", "-cimsession", "-session", "-connectionuri", "-uri", "-proxy"}
PS_DYNAMIC_CMD = {"invoke-expression", "iex", "add-type", "invoke-command", "icm", "start-job", "sajb", "start-threadjob",
                  "import-module", "ipmo", "new-module", "nmo", "set-alias", "sal", "new-alias", "nal", "set-variable",
                  "sv", "set", "new-variable", "nv", "remove-variable", "rv", "clear-variable", "clv", "invoke-item",
                  "ii", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe", "wscript", "cscript",
                  "mshta", "rundll32", "regsvr32", "start-process", "saps", "start", "runas", "schtasks"}
PS_DYNAMIC_TEXT = re.compile(r"\[\s*(System\.Management\.Automation\.)?ScriptBlock\s*\]\s*::\s*Create|"
                             r"\$ExecutionContext|\bNewScriptBlock\b|\[\s*(System\.)?Reflection\.Assembly\s*\]|"
                             r"\bAssembly\]::Load|\[\s*(System\.)?Activator\s*\]|GetTypeFromProgID|FromBase64String|"
                             r"\[\s*(System\.Management\.Automation\.)?PowerShell\s*\]\s*::\s*Create|\[\s*runspacefactory\s*\]|"
                             r"(^|[\s(])-(enc|encodedcommand|e|ec|comobject)\b|\b(function|variable|alias):", re.I | re.M)
PS_DYNAMIC_MEMBER = {"invoke", "invokereturnasis", "invokemember", "invokescript", "invokecommand", "getnewclosure"}
PS_INSTALL_CMD = {"install-module", "install-package", "install-script", "save-module", "save-script", "update-module",
                  "update-script", "install-packageprovider", "register-psrepository", "set-psrepository",
                  "register-packagesource", "install-windowsfeature", "add-windowsfeature", "uninstall-windowsfeature",
                  "remove-windowsfeature", "enable-windowsoptionalfeature", "disable-windowsoptionalfeature",
                  "add-windowscapability", "remove-windowscapability", "add-appxpackage", "remove-appxpackage",
                  "add-windowspackage", "remove-windowspackage", "msiexec", "msiexec.exe", "winget", "choco", "wusa",
                  "pip", "npm", "gem"}
# from the static write guard of tests/win/unit.ps1 (the guard checks the whole checker; these lists apply to packs)
PS_CHANGE_CMD = {c.lower() for c in (
    "Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|Rename-ItemProperty|Remove-Item|New-Item|Set-Item|Copy-Item|"
    "Move-Item|Rename-Item|Clear-Item|Set-Content|Add-Content|Clear-Content|Out-File|Export-Csv|Export-Clixml|"
    "Tee-Object|Set-Acl|Set-Service|Stop-Service|Start-Service|Restart-Service|Suspend-Service|New-Service|"
    "Remove-Service|Invoke-CimMethod|Set-CimInstance|New-CimInstance|Remove-CimInstance|Invoke-WmiMethod|"
    "Set-WmiInstance|Register-ScheduledTask|Set-ScheduledTask|Unregister-ScheduledTask|Disable-ScheduledTask|"
    "Enable-ScheduledTask|Set-NetFirewallProfile|Set-NetFirewallRule|New-SmbShare|Set-SmbShare|Remove-SmbShare|"
    "Grant-SmbShareAccess|Revoke-SmbShareAccess|Set-LocalUser|Disable-LocalUser|Enable-LocalUser|"
    "Add-LocalGroupMember|Remove-LocalGroupMember|Set-MpPreference|Update-MpSignature|Stop-Process|"
    "Restart-Computer|Stop-Computer|Set-ExecutionPolicy|Set-Location|Push-Location|Pop-Location|New-LocalUser|"
    "Remove-LocalUser|New-LocalGroup|Remove-LocalGroup|Set-Date|Rename-Computer|Add-Computer|Remove-Computer|"
    "Clear-EventLog|Write-EventLog|Limit-EventLog|Clear-RecycleBin|New-PSDrive|Set-TimeZone|Out-Printer|"
    "Set-NetIPAddress|New-NetFirewallRule|Remove-NetFirewallRule|Disable-NetAdapter|Enable-NetAdapter|"
    "Set-SmbServerConfiguration|Set-SmbClientConfiguration|Set-WinSystemLocale|Set-Culture|Expand-Archive|"
    "Compress-Archive|Start-Transcript|New-EventLog|Set-AuthenticodeSignature|Unblock-File").split("|")}
# aliases of the cmdlets above and native programs that change the host (command position only)
PS_CHANGE_NATIVE = {"ni", "ri", "rm", "del", "erase", "rd", "rmdir", "mi", "mv", "move", "cp", "copy", "cpi", "ren",
                    "rni", "si", "sp", "sc", "ac", "clc", "cli", "clp", "tee", "kill", "spps", "sasv", "spsv", "epcsv",
                    "md", "mkdir", "cd", "chdir", "sl", "pushd", "popd", "reg", "reg.exe", "icacls", "icacls.exe",
                    "takeown", "sc.exe", "netsh", "net", "net.exe", "wmic", "bcdedit", "w32tm", "wevtutil", "cacls",
                    "attrib", "powercfg", "dism", "fsutil", "shutdown", "gpupdate", "setx", "diskpart", "format",
                    "cipher", "manage-bde", "vssadmin", "wbadmin", "ntdsutil", "dsadd", "dsmod", "dsrm", "auditpol",
                    "secedit", "auditpol.exe", "secedit.exe"}
PS_CHANGE_MEMBER = {m.lower() for m in (
    "WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|CreateDirectory|SetAccessControl|Delete|"
    "DeleteValue|DeleteSubKey|DeleteSubKeyTree|SetValue|CreateSubKey|MoveTo|CopyTo|Encrypt|Decrypt|SetAttributes|"
    "SetOwner|Kill|Put|SetInfo|Commit|Create|Start|Stop|Pause|Continue|Move|Copy|WriteLine|Write|Flush|"
    "Save").split("|")}
PS_STATIC_READONLY = {"exists", "readalltext", "readallbytes", "readalllines", "getfullpath", "combine", "getfilename",
                      "getdirectoryname", "getextension", "gethostname", "getdrives", "getfilenamewithoutextension",
                      "getpathroot", "ispathrooted", "getinvalidpathchars", "getinvalidfilenamechars", "getfiles",
                      "getdirectories", "enumeratefiles", "enumeratedirectories", "getattributes",
                      "getlastwritetime", "getcreationtime", "openbasekey", "getlogicaldrives"}
# Exemption (dynamic-code): W-54 runs the comparison scriptblocks of the literal table in the same function with
# the call operator ("& $w[1]"); that form is allowed only there.
PS_CALL_ALLOWED = {("kisa-2026", "windows/items/W-54/check.ps1"): "$w[1]"}
PS_RESULT = re.compile(r"\$(global|script):R\b|Reset-Result|\.Evidence\b", re.I)
PS_REDIRECT_OK = {"$null"}
STATUSES = set(bp.STATUSES)


class Lint:
    """The static checks over one pack directory. findings: [(relative path, line, rule, message)]."""

    def __init__(self, directory, pack_id):
        self.dir, self.id, self.findings = pathlib.Path(directory), pack_id, []
        self.official = pack_id in official_ids()
        self.core = core_info()

    def add(self, rel, line, rule, msg):
        self.findings.append((rel, line, rule, msg))

    def run(self):
        """Run every check; returns the findings sorted by path and line."""
        files = self.files()
        info = self.manifest()
        license_id = info.get("license", "")
        texts = {}
        for rel, p in files:
            t = self.text(rel, p)
            if t is not None:
                texts[rel] = t
        for rel, t in texts.items():
            self.wording(rel, t)
        for platform, ext in EXT.items():
            frags = {rel: t for rel, t in texts.items()
                     if rel.startswith(platform + "/") and rel.endswith("." + ext)
                     and (re.fullmatch(rf"{platform}/lib/[^/]+\.{ext}", rel) or re.fullmatch(rf"{platform}/items/[^/]+/check\.{ext}", rel))}
            for rel, t in frags.items():
                if not bp.PACK_HEADER.match(t) or bp.PACK_HEADER.match(t).group(2) != license_id:
                    self.add(rel, 1, "file-header", f"the fragment must start with \"# Copyright <year> <holder>\" and \"# SPDX-License-Identifier: {license_id or '<license of pack.tsv>'}\"")
            if frags:
                (self.bash if platform == "linux" else self.ps)(frags)
        if not self.official:
            self.reserved(files)
        return sorted(self.findings, key=lambda f: (f[0], f[1], f[2]))

    def files(self):
        """[(relative path, path)] of the regular files below the pack; other entries are findings."""
        out, total = [], 0
        for dirpath, dirnames, filenames in os.walk(self.dir):
            for n in sorted(dirnames + filenames):
                p = pathlib.Path(dirpath) / n
                rel = p.relative_to(self.dir).as_posix()
                if p.is_symlink():
                    self.add(rel, 0, "file-type", "symbolic link")
                    if n in dirnames:
                        dirnames.remove(n)
                elif p.is_dir():
                    continue
                elif not p.is_file():
                    self.add(rel, 0, "file-type", "not a regular file (device, FIFO or socket)")
                else:
                    size = p.stat().st_size
                    total += size
                    if size > MAX_FILE:
                        self.add(rel, 0, "file-size", f"{size} bytes; the limit is {MAX_FILE} per file")
                    out.append((rel, p))
        if total > MAX_PACK:
            self.add(".", 0, "file-size", f"{total} bytes in the pack; the limit is {MAX_PACK}")
        return sorted(out)

    def text(self, rel, p):
        """UTF-8 text of a file, or None after a finding (binary, control characters, CR; .ps1: ASCII, no BOM)."""
        data = p.read_bytes()[:MAX_FILE + 1]
        if rel.endswith(".ps1"):
            bad = next((i for i, b in enumerate(data) if b > 127), None)
            if data.startswith(b"\xef\xbb\xbf"):
                self.add(rel, 1, "file-ps1", "byte order mark; .ps1 files are ASCII without BOM")
            elif bad is not None:
                self.add(rel, data.count(b"\n", 0, bad) + 1, "file-ps1", "non-ASCII byte; .ps1 files are ASCII only")
            if b"\r" in data:
                self.add(rel, data.count(b"\n", 0, data.index(b"\r")) + 1, "file-ps1", "CR; .ps1 files use LF line endings")
                return None
        try:
            t = data.decode("utf-8")
        except UnicodeDecodeError as e:
            self.add(rel, data.count(b"\n", 0, e.start) + 1, "file-text", "not UTF-8 text")
            return None
        m = re.search(r"[\x00-\x08\x0b-\x1f\x7f]", t)
        if m:
            what = "CR (use LF line endings)" if m.group(0) == "\r" else f"control character 0x{ord(m.group(0)):02x}"
            self.add(rel, t.count("\n", 0, m.start()) + 1, "file-text", what)
            return None
        return t

    def manifest(self):
        """pack.tsv as a dict (also when malformed), after the manifest checks."""
        p, info = self.dir / "pack.tsv", {}
        if p.is_symlink() or not p.is_file():
            self.add("pack.tsv", 0, "manifest-id", "pack.tsv not found")
            return info
        try:
            text = p.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            return info
        for line in text.split("\n"):
            if line.strip() and not line.startswith("#"):
                k, _, v = line.partition("\t")
                info.setdefault(k, v)
        pid = info.get("id", "")
        if not bp.PACK_ID.fullmatch(pid) or pid != self.id:
            self.add("pack.tsv", 0, "manifest-id", f"id {pid!r} must match [a-z0-9][a-z0-9._-]* and be the pack directory name {self.id}")
        if info.get("kind") not in bp.KINDS:
            self.add("pack.tsv", 0, "manifest-kind", f"kind {info.get('kind', '')!r} must be {' or '.join(bp.KINDS)}")
        lic = info.get("license", "")
        if not SPDX_ID.fullmatch(lic) or not bp.LICENSE.fullmatch(lic) or lic.upper() in ("NOASSERTION", "NONE"):
            self.add("pack.tsv", 0, "manifest-license", f"license {lic!r} is not one SPDX license identifier")
        if info.get("source", "").strip() in ("", "-"):
            self.add("pack.tsv", 0, "manifest-source", "source is empty; name where the checks come from")
        return info

    def wording(self, rel, text):
        """CIS wording and the words of tests/wording_sweep.py (guide titles of GUIDE_TITLE_PACKS excepted)."""
        pat = wording_pattern()
        titles = self.id in GUIDE_TITLE_PACKS and rel.endswith("/meta.tsv")
        for n, line in enumerate(text.split("\n"), 1):
            if CIS.search(line):
                self.add(rel, n, "wording-cis", f"CIS wording: {CIS.search(line).group(0)!r}")
            if titles and re.match(r"(U|W|PC)-\d\d\t", line):
                f = line.split("\t")
                f[7:8] = [""]
                line = "\t".join(f)
            if pat.search(line):
                self.add(rel, n, "wording-claim", f"word that claims or implies an official status: {pat.search(line).group(0)!r}")

    def reserved(self, files):
        """Ids that look like the official ones (packs other than those of packs/official.txt)."""
        if RESERVED_PACK.fullmatch(self.id):
            self.add("pack.tsv", 0, "reserved-id", f"pack id {self.id}: ids starting with kisa- or opsbom- are kept for the official packs")
        for rel, _ in files:
            m = re.fullmatch(r"(linux|windows)/items/([^/]+)/[^/]+", rel)
            if m and RESERVED_ITEM.fullmatch(m.group(2)):
                self.add(rel, 0, "reserved-id", f"item id {m.group(2)}: U-, W-, PC- and X- with a number are kept for the official packs")

    # ---- Linux
    def bash(self, frags):
        """Code checks over the shell fragments of the pack."""
        core = self.core["linux"]
        codes = {}
        for rel, t in frags.items():
            try:
                codes[rel] = BashCode(t)
            except LexError as e:
                self.add(rel, int(re.match(r"line (\d+)", str(e)).group(1)), "parse", f"the code cannot be read: {e}")
        lib_funcs, lib_calls = {}, {}
        for rel, code in codes.items():
            for f, line in code.functions.items():
                lib_funcs.setdefault(f, (rel, line))
            for f, calls in code.calls.items():
                lib_calls.setdefault(f, set()).update(calls)
        recording = recording_set({**core["calls"], **lib_calls})
        for rel, code in codes.items():
            item = re.fullmatch(r"linux/items/([^/]+)/check\.sh", rel)
            for f, line in code.functions.items():
                if f in core["functions"] or f in core["commands"] or f in SH_BUILTINS:
                    self.add(rel, line, "core-state", f"function {f} replaces a function or command that the core uses")
            for name, line, func, pre in code.assigns:
                allowed = PREFIX_ALLOWED.get(name, ())
                if pre is not None and (pre in allowed or "*" in allowed):
                    continue
                if name in SH_RESULT_VARS:
                    self.add(rel, line, "evidence", f"assigns {name}; record results with res and evidence with ev only")
                elif name in core["variables"] or name in SH_PROTECTED:
                    self.add(rel, line, "core-state", f"assigns {name}, a variable of the core or of the shell environment")
            for c in code.commands:
                if c.func is None:
                    self.add(rel, c.line, "load-time", f"command {(c.words[0].shown() if c.words else 'redirection')!r} at the top level runs when the checker loads; put code in functions")
                self.bash_command(rel, c)
                for w in c.words:
                    for k, v in w.parts:
                        if k == "var" and re.match(r"\$?\{?(R_STATUS|R_SUMMARY|EV_FILE|EV_COUNT)\b", v):
                            self.add(rel, c.line, "evidence", f"reads or writes {v}; use res and ev")
            if re.search(r"/dev/(tcp|udp)/", frags[rel]):
                n = frags[rel].count("\n", 0, re.search(r"/dev/(tcp|udp)/", frags[rel]).start()) + 1
                self.add(rel, n, "network", "/dev/tcp or /dev/udp opens a network connection")
            if item:
                fn = "c_" + item.group(1)
                if fn not in code.functions:
                    self.add(rel, 0, "result-helper", f"no function {fn}")
                    continue
                calls = code.calls.get(fn, set())
                if not calls & recording:
                    self.add(rel, code.functions[fn], "result-helper", f"{fn} never calls res (or a helper that calls it)")
                for c in code.commands:
                    if c.func == fn and c.name() == "exit" and not c.nested:
                        self.add(rel, c.line, "result-helper", "exit ends the checker process; return from the item instead")

    def bash_command(self, rel, c):
        """Checks of one simple command (and of the command it runs through a prefix or find -exec)."""
        for op, target in c.redirs:
            if ">" in op and not self.redirect_ok(op, target):
                self.add(rel, c.line, "host-change", f"output redirection {op} {target.shown() if target else ''} writes a file; only /dev/null, a file descriptor or $WORK_DIR/<name>.tmp|list|cmd|unread are allowed")
        if not c.words or c.words[0].parts[0][0] == "arith":
            return
        if c.name() == "res":
            args = [w.static() for w in c.words[1:]]
            if len(args) != 2 or args[0] not in STATUSES:
                self.add(rel, c.line, "result-helper", f"res needs a literal status ({', '.join(bp.STATUSES)}) and one summary argument")
        self.check_words(rel, c.line, c.words)

    def check_words(self, rel, line, words):
        """Rules for the command made of words; follows prefixes, xargs and find -exec."""
        while words:
            name = words[0].static()
            if name is None:
                self.add(rel, line, "dynamic-code", f"command name {words[0].shown()!r} is not a literal")
                return
            base = name.rsplit("/", 1)[-1]
            args = words[1:]
            lits = [w.static() if w.static() is not None else "\x00" for w in args]
            joined = " ".join(lits)
            if base in SH_NETWORK:
                self.add(rel, line, "network", f"{base} contacts another host")
            elif base in SH_CORE_STATE and not (base == "set" and lits[:1] == ["--"]):
                self.add(rel, line, "core-state", f"{base} changes the working directory, file mode or shell state the core relies on")
            elif base in SH_DYNAMIC:
                self.add(rel, line, "dynamic-code", f"{base} runs code that is not in the pack or changes how commands run")
            elif base in SH_INSTALL:
                self.add(rel, line, "install", f"{base} fetches, installs or removes packages")
            elif base in SH_CHANGE and not (base == "rm" and self.rm_ok(args)):
                self.add(rel, line, "host-change", f"{base} changes the host")
            elif base in SH_ARGS and re.search(SH_ARGS[base][1], joined):
                self.add(rel, line, SH_ARGS[base][0], f"{base} {joined[:60]}: this use changes the host, installs or contacts another host")
            if base in ("awk", "gawk", "mawk", "nawk"):
                self.awk(rel, line, args)
            elif base in ("sed", "gsed"):
                self.sed(rel, line, args)
            elif base == "find":
                for k, w in enumerate(lits):
                    if w in ("-delete", "-fprint", "-fprint0", "-fprintf", "-fls"):
                        self.add(rel, line, "host-change", f"find {w} changes or writes files")
                    if w in ("-exec", "-execdir", "-ok", "-okdir"):
                        sub = []
                        for x in args[k + 1:]:
                            if x.static() in (";", "+", "{}+"):
                                break
                            sub.append(x)
                        if sub:
                            self.check_words(rel, line, sub)
                return
            if base not in PREFIXES:
                return
            words = self.after_prefix(base, args)

    @staticmethod
    def after_prefix(base, args):
        """Words of the command that a prefix command runs, or [] when it runs none."""
        k, lits = 0, [a.static() or "" for a in args]
        with_value = {"env": {"-u", "-C", "-S"}, "nice": {"-n"}, "ionice": {"-c", "-n", "-p", "-P", "-u"},
                      "stdbuf": {"-i", "-o", "-e"}, "timeout": {"-s", "-k"}, "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"},
                      "chrt": set(), "taskset": set(), "setsid": set(), "nohup": set(), "command": set(), "builtin": set()}
        if base == "command" and any(x in ("-v", "-V") for x in lits[:2]):
            return []
        while k < len(lits):
            a = lits[k]
            if base == "env" and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", a):
                k += 1
                continue
            if a.startswith("-") and a != "-":
                k += 2 if a in with_value.get(base, set()) else 1
                if a == "--":
                    break
                continue
            break
        if base == "timeout" and k < len(lits):
            k += 1  # the duration
        if base in ("chrt", "taskset") and k < len(lits):
            k += 1  # priority or mask
        return args[k:]

    @staticmethod
    def redirect_ok(op, target):
        """Output redirection to /dev/null, /dev/stdout, /dev/stderr, a file descriptor or a work file (WORK_FILE)."""
        if target is None:
            return False
        st = target.static()
        if op.endswith(">&") and st is not None and re.fullmatch(r"[0-9]+-?|-", st):
            return True
        if st in ("/dev/null", "/dev/stderr", "/dev/stdout"):
            return True
        p = target.parts
        return len(p) == 2 and p[0] == ("var", "WORK_DIR") and p[1][0] in ("dq", "lit") and bool(WORK_FILE.fullmatch(p[1][1]))

    def rm_ok(self, args):
        """rm -f of work files only (see WORK_FILE)."""
        files = [a for a in args if a.static() != "-f"]
        return bool(files) and all(self.redirect_ok(">", a) and a.static() is None for a in files)

    def awk(self, rel, line, args):
        """The program of an awk command: system(), command pipes, coprocesses and output redirection are refused."""
        k, prog = 0, None
        while k < len(args):
            a = args[k].static()
            if a is None and not args[k].parts[0][1].startswith("-"):
                self.add(rel, line, "dynamic-code", "awk program is not a literal")
                return
            if a in ("-F", "-v"):
                k += 2
                continue
            if a in ("-f", "--file") or (a or "").startswith("--file="):
                self.add(rel, line, "dynamic-code", "awk -f runs a program from a file")
                return
            if a and a.startswith("-") and a != "-":
                k += 1
                if a == "--":
                    prog = args[k].static() if k < len(args) else None
                    break
                continue
            prog = a
            break
        if prog is None:
            return
        code = re.sub(r'"(\\.|[^"\\])*"', '""', prog)
        bad = None
        if re.search(r"\bsystem\s*\(", code):
            bad = "system()"
        elif re.search(r"\|\s*getline|\|&", code):
            bad = "a command pipe"
        else:
            for m in re.finditer(r"\bprintf?\b", code):
                depth, j = 0, m.end()
                while j < len(code) and not (depth == 0 and code[j] in ";}\n{"):
                    ch = code[j]
                    depth += 1 if ch == "(" else -1 if ch == ")" else 0
                    if depth == 0 and (ch == ">" or (ch == "|" and code[j + 1:j + 2] != "|" and code[j - 1:j] != "|")):
                        bad = "output redirection of print"
                        break
                    j += 1
                if bad:
                    break
        if bad:
            self.add(rel, line, "dynamic-code" if bad != "output redirection of print" else "host-change", f"awk program uses {bad}")

    def sed(self, rel, line, args):
        """Options and scripts of a sed command: in-place editing, script files and the w, W and e commands (and s
        flags) are refused."""
        scripts, k, explicit = [], 0, False
        while k < len(args):
            a = args[k].static()
            if a is None:
                if not explicit and not scripts:
                    self.add(rel, line, "dynamic-code", "sed script is not a literal")
                    return
                k += 1
                continue
            if a == "-i" or a.startswith("-i") or a.startswith("--in-place") or a == "-I" or (re.fullmatch(r"-[a-zA-Z]+", a) and "i" in a[1:] and not a.startswith("-e")):
                self.add(rel, line, "host-change", f"sed {a} edits files in place")
                return
            if a in ("-f", "--file") or a.startswith("--file="):
                self.add(rel, line, "dynamic-code", "sed -f runs a script from a file")
                return
            if a in ("-e", "--expression"):
                explicit = True
                if k + 1 < len(args):
                    s2 = args[k + 1].static()
                    if s2 is None:
                        self.add(rel, line, "dynamic-code", "sed script is not a literal")
                        return
                    scripts.append(s2)
                k += 2
                continue
            if a.startswith("--expression="):
                explicit = True
                scripts.append(a.split("=", 1)[1])
                k += 1
                continue
            if a.startswith("-") and a != "-":
                k += 1
                continue
            if not explicit and not scripts:
                scripts.append(a)
            k += 1
        for sc in scripts:
            why = sed_script_problem(sc)
            if why:
                self.add(rel, line, "host-change" if "write" in why else "dynamic-code", f"sed script {why}")

    # ---- Windows
    def ps(self, frags):
        """Code checks over the PowerShell fragments of the pack."""
        core = self.core["windows"]
        codes = {}
        for rel, t in frags.items():
            try:
                codes[rel] = PsCode(t)
            except LexError as e:
                self.add(rel, int(re.match(r"line (\d+)", str(e)).group(1)), "parse", f"the code cannot be read: {e}")
        lib_calls = {}
        for rel, code in codes.items():
            for f, calls in ps_calls(code).items():
                lib_calls.setdefault(f, set()).update(calls)
        recording = recording_set({**core["calls"], **lib_calls})
        for rel, code in codes.items():
            self.ps_file(rel, code, frags[rel], core, recording)

    def ps_file(self, rel, code, text, core, recording):
        """Checks of one PowerShell fragment."""
        toks, start = code.toks, code.start
        lower = {n: t[1].lower() for n, t in enumerate(toks) if t[0] == "word"}
        for f, (line, _, _) in code.functions.items():
            fl = f.lower()
            if fl in core["functions"] or fl in core["commands"] or "-" in f:
                self.add(rel, line, "core-state", f"function {f} replaces a function or command that the core uses (pack function names have no hyphen and are not core names)")
        for name, scope, line, n in code.assigned():
            nl = name.lower()
            if scope in ("global", "script") or scope == "env":
                self.add(rel, line, "core-state", f"assigns ${scope}:{name}; pack code assigns local variables only")
            elif nl in (core["variables"] if code.func_at(n) is None else core["runspace"]):
                self.add(rel, line, "core-state", f"assigns ${name}, a variable of the core")
        for pat, rule, why, strings in ((PS_NETWORK_TEXT, "network", "opens a network connection", True),
                                        (PS_DYNAMIC_TEXT, "dynamic-code", "creates or loads code at run time", False),
                                        (PS_RESULT, "evidence", "record results with res and evidence with ev only", False)):
            joined, starts = "", []
            for t in toks:
                if strings or t[0] != "str":
                    starts.append((len(joined), t[2]))
                    joined += t[1] + " "
            for m in pat.finditer(joined):
                line = next(ln for off, ln in reversed(starts) if off <= m.start()) if starts else 0
                self.add(rel, line, rule, f"{re.sub(r'\s+', '', m.group(0))}: {why}")
        for n, t in enumerate(toks):
            kind, val, line = t
            func = code.func_at(n)
            if func is None and not self.ps_top_ok(code, n):
                self.add(rel, line, "load-time", f"{val!r} at the top level runs when the checker loads; only functions and variables of literal values")
            if kind == "word":
                lv = lower[n]
                after_member = n > 0 and toks[n - 1][0] == "op" and toks[n - 1][1] in (".", "::")
                is_cmd = n in start and not after_member
                verb_noun = re.fullmatch(r"[a-z]+-[a-z][a-z0-9]*", lv) and not after_member and not lv.startswith("-")
                named = lv if (is_cmd or verb_noun) else None
                if named:
                    leaf = named.rsplit("\\", 1)[-1]
                    if leaf in PS_NETWORK_CMD:
                        self.add(rel, line, "network", f"{val} contacts another host")
                    elif leaf in PS_DYNAMIC_CMD:
                        self.add(rel, line, "dynamic-code", f"{val} runs or loads code that is not in the pack")
                    elif leaf in PS_INSTALL_CMD:
                        self.add(rel, line, "install", f"{val} installs or removes software")
                    elif leaf in PS_CHANGE_CMD or (is_cmd and leaf in PS_CHANGE_NATIVE):
                        self.add(rel, line, "host-change", f"{val} changes the host")
                if lv in PS_NETWORK_PARAM:
                    self.add(rel, line, "network", f"{val} works on another host")
                if is_cmd and lv == "exit" and func and func.lower().startswith("c_"):
                    self.add(rel, line, "result-helper", "exit ends the item runspace; return from the item instead")
                if is_cmd and lv == "res":
                    nxt = toks[n + 1] if n + 1 < len(toks) else ("nl", "", line)
                    if nxt[0] not in ("str", "word") or nxt[1] not in STATUSES:
                        self.add(rel, line, "result-helper", f"res needs a literal status ({', '.join(bp.STATUSES)}) and a summary")
                if after_member and n + 1 < len(toks) and toks[n + 1][:2] == ("op", "("):
                    self.ps_member(rel, code, n, lv, line)
            elif kind == "op":
                if val == "&" and n + 1 < len(toks) and toks[n + 1][:2] != ("op", "{"):
                    self.ps_call(rel, code, n, line)
                if val == "." and n in start and n + 1 < len(toks) and toks[n + 1][:2] != ("op", "{"):
                    self.add(rel, line, "dynamic-code", "dot-sourcing runs another script in this scope")
                if re.fullmatch(r"[0-9*]?>>?", val):
                    nxt = toks[n + 1] if n + 1 < len(toks) else ("nl", "", line)
                    if not (nxt[0] == "var" and nxt[1].lower() in PS_REDIRECT_OK):
                        self.add(rel, line, "host-change", f"redirection {val} {nxt[1]} writes a file; only $null is allowed")
                if val in ("=", "+=", "-=", "*=", "/=", "%=") and self.is_member_target(toks, n):
                    self.add(rel, line, "host-change", "property assignment can change a live object (registry, WMI, ADSI, service)")
        for f, (line, a, b) in code.functions.items():
            m = re.fullmatch(r"c_([A-Za-z0-9_]+)", f)
            if not m or not re.fullmatch(r"windows/items/[^/]+/check\.ps1", rel):
                continue
            calls = ps_calls(code).get(f.lower(), set())
            if not calls & recording:
                self.add(rel, line, "result-helper", f"{f} never calls res (or a helper that calls it)")
        item = re.fullmatch(r"windows/items/([^/]+)/check\.ps1", rel)
        if item and not any(f.lower() == ("c_" + item.group(1).replace("-", "_")).lower() for f in code.functions):
            self.add(rel, 0, "result-helper", f"no function c_{item.group(1).replace('-', '_')}")

    def ps_top_ok(self, code, n):
        """Token n at the top level is part of a function header, a variable assignment of literal values or a
        separator."""
        toks = code.toks
        kind, val, _ = toks[n]
        if kind in ("nl", "str", "var"):
            return True
        if kind == "op":
            return val not in ("&", "$(", "|", ".") or (val == "." and n not in code.start)
        lv = val.lower()
        if lv in ("function", "filter") or (n > 0 and toks[n - 1][0] == "word" and toks[n - 1][1].lower() in ("function", "filter")):
            return True
        if re.fullmatch(r"[0-9][0-9a-fA-FxX.]*|\$?(true|false|null)", lv) or lv.startswith("-"):
            return True
        # inside a type literal [...]
        depth = 0
        for k in range(n - 1, -1, -1):
            if toks[k][:2] == ("op", "]"):
                depth += 1
            elif toks[k][:2] == ("op", "["):
                if depth == 0:
                    return True
                depth -= 1
            elif toks[k][0] == "nl":
                break
        return False

    def ps_member(self, rel, code, n, lv, line):
        """Method call .Name(...) at token n."""
        toks = code.toks
        static = toks[n - 1][1] == "::"
        if lv in PS_DYNAMIC_MEMBER:
            self.add(rel, line, "dynamic-code", f".{toks[n][1]}() runs code at run time")
            return
        if static:
            k = n - 2
            if k >= 0 and toks[k][:2] == ("op", "]"):
                j = k
                while j >= 0 and toks[j][:2] != ("op", "["):
                    j -= 1
                type_name = "".join(t[1] for t in toks[j + 1:k]).lower()
                if re.match(r"(system\.)?(io\.|microsoft\.win32\.)", type_name) and lv not in PS_STATIC_READONLY:
                    self.add(rel, line, "host-change", f"[{type_name}]::{toks[n][1]}() is not a read-only file or registry call")
            return
        if lv in PS_CHANGE_MEMBER:
            self.add(rel, line, "host-change", f".{toks[n][1]}() can change the host or write a file")

    def ps_call(self, rel, code, n, line):
        """Call operator & at token n: a scriptblock literal or a literal command name only."""
        toks = code.toks
        nxt = toks[n + 1]
        if nxt[0] == "str":
            leaf = nxt[1].replace("/", "\\").rsplit("\\", 1)[-1].lower()
            for names, rule in ((PS_NETWORK_CMD, "network"), (PS_DYNAMIC_CMD, "dynamic-code"), (PS_INSTALL_CMD, "install"),
                                (PS_CHANGE_CMD | PS_CHANGE_NATIVE, "host-change")):
                if leaf in names or leaf.removesuffix(".exe") in names:
                    self.add(rel, line, rule, f"& '{nxt[1]}' runs a command of the {rule} list")
            if "$" in nxt[1]:
                self.add(rel, line, "dynamic-code", "& with an expanded string runs a command chosen at run time")
            return
        text = ""
        for t in toks[n + 1:n + 5]:
            if t[0] == "nl":
                break
            text += t[1]
        allowed = PS_CALL_ALLOWED.get((self.id, rel))
        if allowed and text.startswith(allowed):
            return
        self.add(rel, line, "dynamic-code", f"& {text[:30]} runs a command chosen at run time")

    @staticmethod
    def is_member_target(toks, n):
        """The tokens before the assignment operator at n end in a member access ($x.Name = ...)."""
        k = n - 1
        while k >= 0 and toks[k][:2] == ("op", "]"):
            depth = 0
            while k >= 0:
                if toks[k][:2] == ("op", "]"):
                    depth += 1
                elif toks[k][:2] == ("op", "["):
                    depth -= 1
                    if depth == 0:
                        break
                k -= 1
            k -= 1
        return k >= 1 and toks[k][0] == "word" and toks[k - 1][:2] == ("op", ".")


def sed_script_problem(script):
    """Why a sed script is refused (w, W or e commands, w or e flags of s), or None. Parses addresses, s and y
    commands with their delimiters, labels and text commands."""
    s, i, n = script, 0, len(script)

    def delimited(i, d):
        """Index after the text closed by delimiter d (backslash escapes and [...] honoured)."""
        while i < n:
            if s[i] == "\\":
                i += 2
                continue
            if s[i] == d:
                return i + 1
            if s[i] == "\n" and d != "\n":
                return None
            i += 1
        return None
    while i < n:
        while i < n and s[i] in " \t\n;":
            i += 1
        if i >= n:
            break
        for _ in range(2):
            if i < n and s[i] in "0123456789$":
                while i < n and (s[i].isdigit() or s[i] in "$~"):
                    i += 1
            elif i < n and s[i] == "/":
                i = delimited(i + 1, "/")
            elif i < n and s[i] == "\\" and i + 1 < n:
                i = delimited(i + 2, s[i + 1])
            if i is None:
                return "could not be read"
            while i < n and s[i] in "IM":
                i += 1
            if i < n and s[i] == ",":
                i += 1
                continue
            break
        while i < n and s[i] in " \t!":
            i += 1
        if i >= n:
            break
        c = s[i]
        i += 1
        if c in "{}=dDgGhHlnNpPxzFqQ":
            while i < n and s[i].isdigit():
                i += 1
            continue
        if c == "#" or c in ":btTaicrR":
            j = s.find("\n", i)
            i = n if j < 0 else j
            if c in "btT:":
                j = s.find(";", i)
            continue
        if c in "wW":
            return f"uses the {c} command (writes a file)"
        if c == "e":
            return "uses the e command (runs a command)"
        if c in "sy":
            if i >= n:
                return "could not be read"
            d = s[i]
            i = delimited(i + 1, d)
            if i is None:
                return "could not be read"
            i = delimited(i, d)
            if i is None:
                return "could not be read"
            if c == "s":
                j = i
                while j < n and s[j] not in ";\n}":
                    j += 1
                flags = s[i:j]
                if "w" in flags:
                    return "uses the w flag of s (writes a file)"
                if "e" in flags:
                    return "uses the e flag of s (runs a command)"
                i = j
            continue
        return f"could not be read at {c!r}"
    return None


def ps_calls(code):
    """{function name: set of lower-case command names called in its body} of a PsCode."""
    out = {}
    for f, (_, a, b) in code.functions.items():
        names = set()
        for n in range(a, b):
            t = code.toks[n]
            if t[0] == "word" and n in code.start and code.func_at(n) == f:
                names.add(t[1].lower())
        out[f.lower()] = names
    return out


def recording_set(calls):
    """Names of the functions that record a result: res, and every function that calls one of them."""
    rec, changed = {"res"}, True
    while changed:
        changed = False
        for f, called in calls.items():
            if f not in rec and called & rec:
                rec.add(f)
                changed = True
    return rec


_CORE = {}


def core_info():
    """Names the pack code is checked against, read from the core fragments under src/: per platform the
    functions, the commands they call, the variables assigned at the top level and {function: called names}."""
    if _CORE:
        return _CORE
    for platform, ext in EXT.items():
        parts = sorted((ROOT / "src" / platform / "parts").glob(f"*.{ext}"))
        functions, commands, variables, calls, runspace = set(), set(), set(), {}, set()
        for p in parts:
            text = bp.read_text(p, "fragment")
            if platform == "linux":
                code = BashCode(text)
                functions |= set(code.functions)
                commands |= {c.name() for c in code.commands if c.name()}
                variables |= {name for name, _, func, _ in code.assigns if func is None and re.fullmatch(r"[A-Z][A-Z0-9_]*", name)}
                for f, called in code.calls.items():
                    calls.setdefault(f, set()).update(called)
            else:
                code = PsCode(text)
                functions |= {f.lower() for f in code.functions}
                commands |= {t[1].lower() for n, t in enumerate(code.toks) if t[0] == "word" and n in code.start}
                variables |= {v.lower() for v in bp.ASSIGNED.findall(text) if re.fullmatch(r"[A-Z][A-Z0-9_]*", v)}
                m = re.search(r"foreach \(\$v in \(@\(([^)]*)\) \+ \$PACK_VARIABLES\)\)", text)
                if m:
                    runspace |= {v.strip(" '").lower() for v in m.group(1).split(",")}
                for f, called in ps_calls(code).items():
                    calls.setdefault(f, set()).update(called)
        commands -= {"res", "ev"} if platform == "windows" else set()
        if platform == "windows" and not runspace:
            raise Fail("src/windows/parts: the list of variables copied into the item runspace was not found")
        _CORE[platform] = {"functions": functions, "commands": commands - functions, "variables": variables | runspace,
                           "runspace": runspace, "calls": calls}
    return _CORE


_WORDING = []


def wording_pattern():
    """The pattern of tests/wording_sweep.py (loaded once, without running the sweep)."""
    if not _WORDING:
        path = ROOT / "tests" / "wording_sweep.py"
        if not path.is_file():
            raise Fail("tests/wording_sweep.py not found (pack lint uses its word list)")
        _WORDING.append(_load("wording_sweep", path).PAT)
    return _WORDING[0]


def lint_dir(directory, pack_id):
    """Findings of the static checks over a pack directory."""
    return Lint(directory, pack_id).run()


def print_findings(label, findings):
    """One "FAIL path:line: [rule] message" line per finding, then a summary line; returns 0 or 1."""
    for rel, line, rule, msg in findings:
        print(f"FAIL {label}/{rel}:{line}: [{rule}] {msg}")
    if findings:
        print(f"lint: {len(findings)} problems in {label}")
        return 1
    print(f"lint ok: {label}")
    return 0


# ---------------------------------------------------------------- packs.lock and pack directories
def read_lock():
    """Rows of packs.lock as dicts, in file order ([] when the file is absent)."""
    if not LOCK.exists():
        return []
    if LOCK.is_symlink() or not LOCK.is_file():
        raise Fail("packs.lock is not a regular file")
    try:
        rows = bp.read_tsv(LOCK, LOCK_COLUMNS)
    except bp.LayoutError as e:
        raise Fail(str(e)) from None
    out, seen = [], set()
    for r in rows:
        d = dict(zip(LOCK_COLUMNS, r))
        if not bp.PACK_ID.fullmatch(d["id"]) or d["id"] in seen or not re.fullmatch(r"[0-9a-f]{64}", d["sha256"]):
            raise Fail(f"packs.lock: row {d['id']!r} is malformed or repeated")
        seen.add(d["id"])
        out.append(d)
    return out


def write_lock(rows):
    """Write packs.lock (removed when rows is empty) through a temporary file in the same directory."""
    if not rows:
        if LOCK.exists():
            LOCK.unlink()
        return
    head = ("# Packs added with tools/posturectl.py pack add, in build order; written by posturectl, not by hand.\n"
            "# source: directory or git URL the pack was added from; commit: resolved git commit or -;\n"
            "# sha256: pack digest (tools/build_posture.py). The code of these packs runs as root on checked hosts.\n")
    body = "\t".join(LOCK_COLUMNS) + "\n" + "".join("\t".join(r[c] for c in LOCK_COLUMNS) + "\n" for r in rows)
    bp.write(LOCK, (head + body).encode("utf-8"))


def pack_dir_arg(arg):
    """(directory, pack id) of a DIR_OR_ID argument; the id of a directory is its name (pack.tsv must repeat it)."""
    if "/" in arg or arg == ".":
        d = pathlib.Path(arg)
        if d.is_symlink() or not d.is_dir():
            raise Fail(f"{arg}: directory not found")
        return d, d.resolve().name
    if not bp.PACK_ID.fullmatch(arg) or not (PACKS / arg).is_dir() or (PACKS / arg).is_symlink():
        raise Fail(f"pack {arg} not found under packs/")
    return PACKS / arg, arg


def manifest_id(directory):
    """The id line of directory/pack.tsv ("" when there is none)."""
    try:
        for line in (pathlib.Path(directory) / "pack.tsv").read_text(encoding="utf-8").split("\n"):
            k, _, v = line.partition("\t")
            if k == "id":
                return v
    except (OSError, UnicodeDecodeError):
        pass
    return ""


def present_ids():
    """Ids of the pack directories below packs/ (entries other than directories are ignored)."""
    return sorted(p.name for p in PACKS.iterdir() if p.is_dir() and not p.is_symlink() and not p.name.startswith("."))


def copy_tree(src, dst):
    """Copy the pack directory src to dst (which must not exist): directories and regular files only, a symbolic
    link or special file anywhere is refused (raise Fail)."""
    src = pathlib.Path(src)
    os.mkdir(dst, 0o755)
    for dirpath, dirnames, filenames in os.walk(src):
        rel = pathlib.Path(dirpath).relative_to(src)
        for n in sorted(dirnames):
            p = pathlib.Path(dirpath) / n
            if p.is_symlink():
                raise Fail(f"{show_src(src, p)}: symbolic link in the pack")
            os.mkdir(pathlib.Path(dst) / rel / n, 0o755)
        for n in sorted(filenames):
            p = pathlib.Path(dirpath) / n
            if p.is_symlink() or not p.is_file():
                raise Fail(f"{show_src(src, p)}: not a regular file")
            if p.stat().st_size > MAX_FILE:
                raise Fail(f"{show_src(src, p)}: larger than {MAX_FILE} bytes")
            target = pathlib.Path(dst) / rel / n
            with open(p, "rb") as fi, open(target, "xb") as fo:
                fo.write(fi.read(MAX_FILE + 1))
            os.chmod(target, 0o644)


def show_src(src, p):
    """Path p relative to the source directory src, for messages."""
    return pathlib.Path(p).relative_to(src).as_posix()


def validate(directory, pack_id):
    """Generator checks of a pack directory (bp.Pack and its fragments); raises Fail."""
    try:
        pack = bp.Pack(pack_id, bp.controls(), directory)
        for platform in pack.items:
            pack.fragments(platform)
        return pack
    except bp.LayoutError as e:
        raise Fail(str(e)) from None


def pack_functions(directory):
    """{function name: relative fragment path} of the shell and PowerShell fragments of a pack (lower-case names
    for PowerShell)."""
    out = {}
    for platform, ext in EXT.items():
        for p in sorted(pathlib.Path(directory, platform).rglob(f"*.{ext}")):
            text = p.read_text(encoding="utf-8")
            try:
                names = BashCode(text).functions if platform == "linux" else {f.lower(): 0 for f in PsCode(text).functions}
            except LexError:
                continue
            for f in names:
                out.setdefault((platform, f), p.relative_to(directory).as_posix())
    return out


# ---------------------------------------------------------------- git
def git(args, cwd=None):
    """Run the git program with hooks and interactive prompts disabled and only the https, ssh and file transports
    allowed; returns stdout or raises Fail with git's last error line."""
    env = {k: v for k, v in os.environ.items() if k in ("HOME", "PATH", "LANG", "LC_ALL", "SSH_AUTH_SOCK", "TMPDIR")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "https:ssh:file"})
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "protocol.ssh.allow=always", "-c", "protocol.file.allow=always", "-c", "core.symlinks=true"] + args
    try:
        r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=600)
    except FileNotFoundError:
        raise Fail("the git program is not installed") from None
    except subprocess.TimeoutExpired:
        raise Fail(f"git {args[0]} did not finish in 600 s") from None
    if r.returncode != 0:
        last = (r.stderr.strip().splitlines() or [f"exit {r.returncode}"])[-1]
        raise Fail(f"git {args[0]}: {last}")
    return r.stdout


GIT_URL = re.compile(r"(https://|ssh://|file://)[^\s@]*(@[^\s@]+)?|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^\s]+")


def fetch_git(url, ref, subdir, tmp):
    """Clone url into tmp, check out ref (a tag or a commit) detached and return (pack directory, commit)."""
    if not GIT_URL.fullmatch(url) or url.startswith("-") or re.match(r"https://[^/@]*:[^/@]*@", url):
        raise Fail("SOURCE must be an https://, ssh:// or file:// URL or user@host:path, without a password")
    if not ref or ref.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._/+-]{1,200}", ref):
        raise Fail("--ref must name a tag or a commit")
    repo = pathlib.Path(tmp) / "repo"
    git(["clone", "--quiet", "--no-checkout", "--", url, str(repo)])
    commit = None
    for candidate in (f"refs/tags/{ref}^{{commit}}",) + ((f"{ref}^{{commit}}",) if re.fullmatch(r"[0-9a-f]{7,64}", ref) else ()):
        try:
            commit = git(["rev-parse", "--verify", "--quiet", "--end-of-options", candidate], repo).strip()
            break
        except Fail:
            continue
    if not commit:
        raise Fail(f"--ref {ref} is neither a tag nor a commit of the repository")
    git(["-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", commit], repo)
    d = repo
    if subdir:
        if subdir.startswith("/") or ".." in pathlib.PurePosixPath(subdir).parts:
            raise Fail("--path must be a relative directory inside the repository")
        d = repo / subdir
    if d.is_symlink() or not d.is_dir():
        raise Fail(f"--path {subdir}: directory not found in the repository" if subdir else "repository root not found")
    if d == repo:
        shutil.rmtree(repo / ".git")
    return d, commit


# ---------------------------------------------------------------- commands
def cmd_pack_list(args):
    """pack list: one line per official and added pack (and per pack directory that is neither)."""
    official, lock = official_ids(), read_lock()
    locked = {r["id"]: r for r in lock}
    ids = official + [r["id"] for r in lock if r["id"] not in official]
    ids += [i for i in present_ids() if i not in ids]
    print("\t".join(("id", "version", "kind", "license", "linux", "windows", "sha256", "origin")))
    for pid in ids:
        if pid in official:
            origin = "official"
        elif pid in locked:
            r = locked[pid]
            origin = r["source"] + ("" if r["commit"] == "-" else "@" + r["commit"])
        else:
            origin = "not in packs.lock"
        if not (PACKS / pid).is_dir():
            print("\t".join((pid, "-", "-", "-", "-", "-", "-", origin + " (directory missing)")))
            continue
        pack = validate(PACKS / pid, pid)
        print("\t".join((pid, pack.info["version"], pack.info["kind"], pack.info["license"],
                         str(len(pack.items.get("linux", []))), str(len(pack.items.get("windows", []))), pack.sha256, origin)))
    return 0


def cmd_pack_add(args):
    """pack add: fetch or copy, validate and lint a pack, then copy it to packs/<id> and record it in packs.lock."""
    is_url = "://" in args.source or re.match(r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:", args.source)
    if is_url and not args.ref:
        raise Fail("pack add from a git URL needs --ref with a tag or a commit")
    if not is_url and (args.ref or args.path):
        raise Fail("--ref and --path are for a git URL; SOURCE is a directory")
    official, lock = official_ids(), read_lock()
    with tempfile.TemporaryDirectory(prefix="posturectl-") as tmp:
        if is_url:
            src, commit = fetch_git(args.source, args.ref, args.path, tmp)
            source = args.source
        else:
            src = pathlib.Path(args.source)
            if src.is_symlink() or not src.is_dir():
                raise Fail(f"{args.source}: directory not found")
            commit, source = "-", str(src.resolve())
        if re.search(r"[\t\n\r]", source):
            raise Fail("SOURCE contains a tab or line break")
        stage = pathlib.Path(tmp) / "stage"
        copy_tree(src, stage)
        if not (stage / "pack.tsv").is_file():
            raise Fail("SOURCE has no pack.tsv at its top (for a pack in a subdirectory of a git repository use --path)")
        pid = manifest_id(stage)
        if not bp.PACK_ID.fullmatch(pid):
            raise Fail(f"pack id {pid!r} in pack.tsv is malformed")
        if pid in official:
            raise Fail(f"pack {pid} is an official pack; it cannot be added or replaced")
        exists = (PACKS / pid).exists() or pid in {r["id"] for r in lock}
        if exists and not args.replace:
            raise Fail(f"pack {pid} is already present; use --replace to replace it")
        # the generator reads the pack by its id from a directory of that name
        named = pathlib.Path(tmp) / "named" / pid
        named.parent.mkdir()
        stage.rename(named)
        pack = validate(named, pid)
        findings = lint_dir(named, pid)
        if findings:
            print_findings(pid, findings)
            raise Fail(f"pack {pid} fails the static checks; nothing was added")
        others = pack_functions_all(exclude=pid)
        clash = next(((k, v) for k, v in pack_functions(named).items() if k in others), None)
        if clash:
            raise Fail(f"function {clash[0][1]} ({clash[0][0]}) of pack {pid} is also defined by pack {others[clash[0]]}")
        new = PACKS / f".{pid}.new"
        if new.exists():
            shutil.rmtree(new)
        copy_tree(named, new)
        old = PACKS / f".{pid}.old"
        if (PACKS / pid).exists():
            if old.exists():
                shutil.rmtree(old)
            (PACKS / pid).rename(old)
        new.rename(PACKS / pid)
        row = {"id": pid, "version": pack.info["version"], "kind": pack.info["kind"], "license": pack.info["license"],
               "source": source, "commit": commit, "sha256": pack.sha256}
        try:
            if validate(PACKS / pid, pid).sha256 != pack.sha256:
                raise Fail(f"pack {pid} changed while it was copied")
            locked = [r["id"] for r in lock]
            trial_build(official + (locked if pid in locked else locked + [pid]))
        except Fail:
            shutil.rmtree(PACKS / pid)
            if old.exists():
                old.rename(PACKS / pid)
            raise
        if old.exists():
            shutil.rmtree(old)
        rows = [row if r["id"] == pid else r for r in lock] if pid in {r["id"] for r in lock} else lock + [row]
        write_lock(rows)
    print(f"added {pid} {row['version']} ({row['kind']}, {row['license']}) from {source}"
          + ("" if commit == "-" else f" at commit {commit}") + f", sha256 {row['sha256']}")
    print(f"note: the code of pack {pid} runs as root (Administrator) on every host checked with a checker built from it;"
          " the static checks do not make it safe. Review the code before you build.")
    return 0


def pack_functions_all(exclude):
    """{(platform, function): pack id} of every pack below packs/ except exclude."""
    out = {}
    for pid in present_ids():
        if pid != exclude:
            for k in pack_functions(PACKS / pid):
                out.setdefault(k, pid)
    return out


def trial_build(ids):
    """Assemble the checkers of ids in memory (nothing is written); raises Fail on a generator error."""
    with tempfile.TemporaryDirectory(prefix="posturectl-build-") as out:
        ns = argparse.Namespace(packs=",".join(ids), out_dir=out, platform=None, check=True)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                bp.generate(ns)
        except bp.LayoutError as e:
            raise Fail(str(e)) from None


def cmd_pack_remove(args):
    """pack remove: delete packs/<id> and its packs.lock row."""
    pid = args.id
    if not bp.PACK_ID.fullmatch(pid):
        raise Fail(f"pack id {pid!r} is malformed")
    if pid in official_ids():
        raise Fail(f"pack {pid} is an official pack; it cannot be removed")
    lock = read_lock()
    d = PACKS / pid
    if d.is_symlink():
        raise Fail(f"packs/{pid} is a symbolic link; remove it by hand")
    if not d.exists() and pid not in {r["id"] for r in lock}:
        raise Fail(f"pack {pid} not found under packs/ or in packs.lock")
    if d.exists():
        shutil.rmtree(d)
    write_lock([r for r in lock if r["id"] != pid])
    print(f"removed {pid}")
    return 0


def verify():
    """Problems of the added packs: digest differs from packs.lock, directory missing, directory not recorded.
    Returns (lines, number of locked packs)."""
    official, lock = official_ids(), read_lock()
    problems = []
    for r in lock:
        d = PACKS / r["id"]
        if d.is_symlink() or not d.is_dir():
            problems.append(f"FAIL {r['id']}: directory packs/{r['id']} not found")
            continue
        try:
            digest = bp.Pack(r["id"], bp.controls(), d).sha256
        except bp.LayoutError as e:
            problems.append(f"FAIL {r['id']}: {e}")
            continue
        if digest != r["sha256"]:
            problems.append(f"FAIL {r['id']}: sha256 {digest} differs from packs.lock {r['sha256']}")
    locked = {r["id"] for r in lock}
    for p in sorted(PACKS.iterdir()):
        if p.name in ("official.txt", "README.md") or p.name in official or p.name in locked:
            continue
        problems.append(f"FAIL {p.name}: present under packs/ but neither official nor in packs.lock")
    return problems, len(lock)


def cmd_pack_verify(args):
    """pack verify: exit 1 when an added pack differs from packs.lock or an unrecorded entry is in packs/."""
    problems, n = verify()
    for line in problems:
        print(line)
    if problems:
        return 1
    print(f"packs ok: {n} added, all match packs.lock")
    return 0


def cmd_pack_lint(args):
    """pack lint: the static checks alone."""
    d, pid = pack_dir_arg(args.pack)
    return print_findings(pid, lint_dir(d, pid))


def cmd_build(args):
    """build: pack verify, then tools/build_posture.py with --out-dir (official packs and added packs by default)."""
    problems, _ = verify()
    if problems:
        for line in problems:
            print(line)
        print("build stopped: pack verify failed")
        return 1
    official, lock = official_ids(), read_lock()
    known = official + [r["id"] for r in lock]
    ids = known if args.packs is None else [p.strip() for p in args.packs.split(",")]
    for p in ids:
        if p not in known:
            raise Fail(f"pack {p} is neither official nor in packs.lock (posturectl pack add)")
    argv = ["--packs", ",".join(ids), "--out-dir", args.out_dir] + (["--platform", args.platform] if args.platform else [])
    return bp.main(argv)


def cmd_new_pack(args):
    """new pack: directory PARENT/ID with pack.tsv (the pack gets its first item with "new item")."""
    pid = args.id
    if not bp.PACK_ID.fullmatch(pid):
        raise Fail(f"pack id {pid!r} must match [a-z0-9][a-z0-9._-]{{0,63}}")
    if pid in official_ids() or RESERVED_PACK.fullmatch(pid):
        raise Fail(f"pack id {pid}: ids of official packs and ids starting with kisa- or opsbom- are reserved")
    if not SPDX_ID.fullmatch(args.license) or not bp.LICENSE.fullmatch(args.license):
        raise Fail(f"--license {args.license!r} is not one SPDX license identifier")
    if CONTROL_OR_TAB.search(args.publisher):
        raise Fail("--publisher contains a tab or a control character")
    d = pathlib.Path(args.dir) / pid
    if d.exists():
        raise Fail(f"{d}: already exists")
    d.mkdir(parents=True)
    text = ("# Pack description, one key<TAB>value line per key (tools/build_posture.py).\n"
            f"id\t{pid}\nname\t{pid}\nversion\t0.1.0\nkind\t{args.kind}\nlicense\t{args.license}\n"
            f"publisher\t{args.publisher}\nsource\tWritten by {args.publisher}\n"
            f"description\tChecks of pack {pid}.\n")
    bp.write(d / "pack.tsv", text.encode("utf-8"))
    print(f"created {d}/pack.tsv; add an item with: posturectl new item {d} ID --platform linux|windows ...")
    return 0


CONTROL_OR_TAB = re.compile(r"[\x00-\x1f\x7f]")


def cmd_new_item(args):
    """new item: item directory with a check fragment that records MANUAL, its meta row, its order.txt entry and
    its profile entry."""
    d, pid = pack_dir_arg(args.pack)
    if not bp.ITEM_ID.fullmatch(args.id):
        raise Fail(f"item id {args.id!r} must match [A-Z][A-Z0-9]*(-[A-Z0-9]+)+")
    if args.control not in bp.controls():
        raise Fail(f"--control {args.control} is not in catalog/controls.tsv")
    if not args.title.isascii() or any(c in args.title for c in "|'\t") or CONTROL_OR_TAB.search(args.title) or not args.title.strip():
        raise Fail("--title must be ASCII text without |, ' or tab")
    info = {}
    try:
        for line in (d / "pack.tsv").read_text(encoding="utf-8").split("\n"):
            k, _, v = line.partition("\t")
            info.setdefault(k, v)
    except OSError:
        raise Fail(f"{d}/pack.tsv not found") from None
    for platform in EXT:
        if (d / platform / "items" / args.id).exists():
            raise Fail(f"item {args.id} already exists in {platform}/items")
    profile = args.profile or pid
    prof_path = d / "profiles" / f"{profile}.tsv"
    if not bp.PACK_ID.fullmatch(profile):
        raise Fail(f"--profile {profile!r} is malformed")
    if args.profile is None and (d / "profiles").is_dir() and any((d / "profiles").iterdir()) and not prof_path.exists():
        names = ", ".join(sorted(p.stem for p in (d / "profiles").glob("*.tsv")))
        raise Fail(f"give --profile (profiles of pack {pid}: {names})")
    ext = EXT[args.platform]
    publisher, license_id = info.get("publisher", ""), info.get("license", "")
    header = (bp.HEADER if (publisher, license_id) == ("RoundBird Inc.", "Apache-2.0")
              else f"# Copyright {datetime.date.today().year} {publisher}\n# SPDX-License-Identifier: {license_id}\n")
    if ext == "ps1" and not header.isascii():
        raise Fail("the publisher in pack.tsv is not ASCII; .ps1 fragments are ASCII only")
    fn = "c_" + (args.id if args.platform == "linux" else args.id.replace("-", "_"))
    if args.platform == "linux":
        code = (f"{header}# {args.id}: {args.title}. Not implemented yet: records MANUAL until the check is written.\n"
                f"{fn}() {{\n  res MANUAL \"{args.id} is not implemented yet\"\n}}\n")
    else:
        code = (f"{header}# {args.id}: {args.title}. Not implemented yet: records MANUAL until the check is written.\n"
                f"function {fn} {{\n    res 'MANUAL' '{args.id} is not implemented yet'\n}}\n")
    meta = ("\t".join(bp.META_COLUMNS) + "\n"
            + "\t".join([args.id, args.severity, args.category, "0", args.control, args.risk, args.title, args.title,
                         "작성 필요", "", "작성 필요", "-"]) + "\n")
    item_dir = d / args.platform / "items" / args.id
    item_dir.mkdir(parents=True)
    bp.write(item_dir / f"check.{ext}", code.encode("ascii" if ext == "ps1" else "utf-8"))
    bp.write(item_dir / "meta.tsv", meta.encode("utf-8"))
    order = d / args.platform / "order.txt"
    head = f"# Fragments of pack {pid} for posture_check.{ext} in output order.\n"
    append_line(order, f"items/{args.id}", head)
    append_line(prof_path, args.id, f"# Profile {profile} of pack {pid}.\nitem\n")
    print(f"created {item_dir} ({fn} records MANUAL until the check is written); listed in {args.platform}/order.txt"
          f" and profiles/{profile}.tsv")
    return 0


def append_line(path, line, head):
    """Append line to the list file path (created with head when missing), through a temporary file."""
    old = path.read_text(encoding="utf-8") if path.exists() else head
    if old and not old.endswith("\n"):
        old += "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    bp.write(path, (old + line + "\n").encode("utf-8"))


class Parser(argparse.ArgumentParser):
    """Argument parser whose usage errors are one line with exit 2."""

    def error(self, message):
        print(f"posturectl: {message}", file=sys.stderr)
        sys.exit(2)


def parser():
    """The command line: pack list|add|remove|verify|lint, build, new pack|item."""
    ap = Parser(prog="posturectl", description="Manage the packs of the posture checkers on a build machine.")
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=Parser)
    pk = sub.add_parser("pack", help="list, add, remove, verify or lint packs").add_subparsers(dest="sub", required=True, parser_class=Parser)
    p = pk.add_parser("list", help="official and added packs with version, kind, license, items, sha256 and origin")
    p.set_defaults(func=cmd_pack_list)
    p = pk.add_parser("add", help="add a pack from a directory or a git URL (copied to packs/<id>, recorded in packs.lock)")
    p.add_argument("source", metavar="SOURCE", help="directory holding one pack, or a git URL (https://, ssh://, file://, user@host:path)")
    p.add_argument("--ref", help="tag or commit to check out (required for a git URL)")
    p.add_argument("--path", help="directory of the pack inside the git repository (default: the repository root)")
    p.add_argument("--replace", action="store_true", help="replace an added pack of the same id")
    p.set_defaults(func=cmd_pack_add)
    p = pk.add_parser("remove", help="delete packs/<id> and its packs.lock row (not for official packs)")
    p.add_argument("id", metavar="ID")
    p.set_defaults(func=cmd_pack_remove)
    p = pk.add_parser("verify", help="compare each added pack with the sha256 in packs.lock; report unrecorded packs")
    p.set_defaults(func=cmd_pack_verify)
    p = pk.add_parser("lint", help="run the static checks on a pack directory or a pack below packs/")
    p.add_argument("pack", metavar="DIR_OR_ID")
    p.set_defaults(func=cmd_pack_lint)
    p = sub.add_parser("build", help="pack verify, then build checkers into --out-dir")
    p.add_argument("--packs", help="comma separated pack ids in build order (default: official packs, then packs.lock order)")
    p.add_argument("--out-dir", required=True, help="directory for the checkers")
    p.add_argument("--platform", choices=sorted(EXT), help="build one checker only")
    p.set_defaults(func=cmd_build)
    nw = sub.add_parser("new", help="create a pack or an item from a template").add_subparsers(dest="sub", required=True, parser_class=Parser)
    p = nw.add_parser("pack", help="create PARENT/ID/pack.tsv")
    p.add_argument("id", metavar="ID")
    p.add_argument("--kind", required=True, choices=bp.KINDS)
    p.add_argument("--license", required=True, metavar="SPDX", help="SPDX license identifier of the pack")
    p.add_argument("--publisher", default="RoundBird Inc.", help="publisher and copyright holder (default: RoundBird Inc.)")
    p.add_argument("--dir", default=".", metavar="PARENT", help="directory in which the pack directory is created (default: .)")
    p.set_defaults(func=cmd_new_pack)
    p = nw.add_parser("item", help="create an item that records MANUAL until its check is written")
    p.add_argument("pack", metavar="PACK", help="pack directory, or id of a pack below packs/")
    p.add_argument("id", metavar="ID", help="item id, for example ACME-2026-0001")
    p.add_argument("--platform", required=True, choices=sorted(EXT))
    p.add_argument("--control", required=True, help="control id of catalog/controls.tsv")
    p.add_argument("--severity", required=True, choices=("H", "M", "L"))
    p.add_argument("--category", required=True, choices=bp.CATEGORIES)
    p.add_argument("--title", required=True, help="English title (ASCII)")
    p.add_argument("--risk", default="L", choices=("L", "M", "H"), help="apply risk (default: L)")
    p.add_argument("--profile", help="profile file to list the item in (default: the profile named like the pack)")
    p.set_defaults(func=cmd_new_item)
    return ap


def main(argv=None):
    """Run one subcommand; returns the exit code."""
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except Fail as e:
        print(f"posturectl: {e}", file=sys.stderr)
        return 2
    except bp.LayoutError as e:
        print(f"posturectl: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
