#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
"""Check catalog/summary.ko.tsv, the Korean verdict summaries of posture_report.py.

Usage: python3 tests/summary_ko_check.py [RESULTS...]
Without RESULTS: the table itself (fields, duplicates, every row reachable), and the verdict texts in the sources of
the checkers (packs/, src/) have a translation, with sample values in the place of the variables; a text with more than
three variables or with a command substitution has a row that starts, or ends, with the same words.
With RESULTS (results.json files, or directories searched for them): every summary of these results has a translation,
except one that the checker cut at its length limit.
Prints one line per problem; exit 1 when there is any, 0 otherwise.
"""
import itertools
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import posture_report  # noqa: E402

TABLE = ROOT / "catalog" / "summary.ko.tsv"
KO = posture_report.SummaryKo(TABLE)
HANGUL = re.compile("[\uac00-\ud7a3]")
SAMPLE = {"n": "7", "d": "2026-01-01", **dict.fromkeys("fkmgw", "/x/y"), "c": "PASS_MAX_DAYS unset", "r": "/x/y", "q": "Some error text here"}


def table():
    """Problems of the table."""
    seen = set()
    for row in posture_report.tsv_rows(TABLE):
        en, ko = row["summary_en"], row.get("summary_ko", "")
        fe, fk = sorted(KO.FIELD.findall(en)), sorted(KO.FIELD.findall(ko))
        if en in seen:
            yield f"two rows: {en}"
        seen.add(en)
        if fe != fk or len({f[:2] for f in fe}) != len(fe) or re.search(r"[{}]", KO.FIELD.sub("", en + ko)):
            yield f"fields differ: {en}"
            continue
        if en.startswith("~"):
            continue
        values = {f[0] + f[1]: SAMPLE.get(f[2]) or SAMPLE.get(f[0], "Sample") for f in fe}
        text = KO.FIELD.sub(lambda m: values[m[1] + m[2]], en)
        if KO.text(text) != KO.fill(ko, values):
            yield f"another row wins or the row does not match its own text: {en}"
        if KO.text(text + " and more words follow") != text + " and more words follow" and not en.endswith("}"):
            yield f"a longer text is translated in part: {en}"


def sources():
    """(file, text) of the verdict texts in the sources; a variable part of a text is written as \\0."""
    var = r"\$\(.*|\$\{[^}]*\}|\$\d|\$[A-Za-z_][\w.]*"
    for p in sorted([*ROOT.glob("packs/*/linux/**/*.sh"), *ROOT.glob("src/linux/parts/*.sh")]):
        for m in re.finditer(r'(?:\bres [A-Z]+|\bnone_found|\bnone_na) "(?!\$unsure)((?:[^"\\]|\\.)*)"', p.read_text(encoding="utf-8")):
            yield p, re.sub(var, "\0", m[1])
        # clauses that a check collects in a variable, except the lists of places ("$bad $f(mode)")
        for m in re.finditer(r'\b(?:fails|miss|sm|bad)="(?:\$(?:fails|miss|sm)[;,] )?((?!\$(?:bad|miss)\b)[^"]+)"', p.read_text(encoding="utf-8")):
            if re.search(r"[A-Za-z]{3}", re.sub(var, "", m[1])):
                yield p, re.sub(var, "\0", m[1])
        for m in re.finditer(r'\$\{unsure:-([A-Za-z][^}]+)\}"', p.read_text(encoding="utf-8")):  # U-62 adds the last clause
            yield p, re.sub(var, "\0", m[1]) + "; review the configuration"
    verdict = (r"\bres '[A-Z]+' \(?", r"\bUnreadable ", r"\$(?:f|fails|manual) \+= ", r"\$st\.Why = ", r"\bLsaFlag '\w+' \d \d ",
               r"\bLsaFlag '\w+' \d \d '[^']*' ")
    for p in sorted([*ROOT.glob("packs/*/windows/**/*.ps1"), *ROOT.glob("src/windows/parts/*.ps1")]):
        for m in re.finditer("(?:" + "|".join(verdict) + r""")(?:'((?:[^']|'')*)'|"([^"]*)")( \+)?""", p.read_text(encoding="utf-8")):
            text = m[1].replace("''", "'") if m[1] is not None else re.sub(var, "\0", m[2])
            yield p, text + ("\0" if m[3] else "")


def translated(text):
    """True when text, with sample values for its variables, has a translation."""
    samples = ("7", "/x/y", "2026-01-01", "PASS_MAX_DAYS unset", "(7)", "")
    for values in itertools.product(samples, repeat=text.count("\0")):
        full = re.sub("\0", lambda m, v=iter(values): next(v), text)
        if KO.text(full) != full:
            return True
    return False


def source_texts():
    """Verdict texts of the sources without a row."""
    rows = [KO.FIELD.sub("\0", en) for en in [*KO.exact, *(f[0] for f in KO.forms)]]
    n = 0
    for p, text in sources():
        n += 1
        head, tail = text.split("\0")[0], text.split("\0")[-1]
        if text.count("\0") <= 3 and translated(text) or text == "unreadable":
            ok = True
        elif "\0" not in text or text.count("\0") <= 3 and not text.endswith("\0"):
            ok = False
        else:
            ok = any(r.split("\0")[0].startswith(head) if head else r.endswith(tail) for r in rows)
        if not ok:
            yield f"{p.relative_to(ROOT)}: no row for: {text!r}"
    if n < 400:
        yield f"only {n} verdict texts found in the sources"


def results(paths):
    """Summaries of the results without a translation."""
    seen = set()
    for f in posture_report.find_results(paths):
        for x in json.loads(f.read_text(encoding="utf-8"))["results"]:
            s = x["summary"]
            if s in seen or len(s.encode()) >= 990:
                continue
            seen.add(s)
            if not HANGUL.search(KO.text(s)) and KO.text(s) == s and s not in KO.exact:
                yield f"{x['id']}: no translation: {s}"


def main():
    found = list(results(sys.argv[1:]) if len(sys.argv) > 1 else [*table(), *source_texts()])
    print("\n".join(found), end="\n" if found else "")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
