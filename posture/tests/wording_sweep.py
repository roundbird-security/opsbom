#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
"""Fail when a file under posture/ contains a word that claims or implies an official status.

Usage: python3 tests/wording_sweep.py [ROOT]
The words are built from code points and pieces so that this file does not match itself. One exception: the title_ko
column of the U-, W- and PC- rows in catalog/kisa-*.tsv and in the item metas (packs/*/*/items/*/meta.tsv, same
columns) holds the item names of the guide the checks refer to, kept as published; that column is not swept (W-59
uses one of the words in its other sense). The other exception: LICENSE in ROOT is not swept while its sha256 is
LICENSE_SHA256, the text of the GNU Affero General Public License version 3 as published, which uses some of the
words in their ordinary sense; any other content of that file is swept.
Every file below ROOT (default: the posture directory) is read as UTF-8; a file that is not UTF-8 counts
as a hit. Prints "file:line: text" per hit; exit 1 when there is any, 0 otherwise. tools/posturectl.py reuses PAT
(pack lint) and loads this file without running the sweep.
"""
import hashlib
import pathlib
import re
import sys

WORDS = [chr(0xCDA9) + chr(0xC871), chr(0xC778) + chr(0xC99D), "compli" + "an(t|ce)", "certi" + "fi(ed|cation)", r"\bmeets? " + "the",
         r"\bcon" + r"forms?\b", "satis" + "f(y|ies|ied)"]
PAT = re.compile("|".join(WORDS), re.I)
LICENSE_SHA256 = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"


def main():
    """Sweep ROOT (first argument, default the posture directory); return the exit code."""
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
    hits = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        if p.parent == root and p.name == "LICENSE" and hashlib.sha256(p.read_bytes()).hexdigest() == LICENSE_SHA256:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            print(f"{p.relative_to(root)}: not UTF-8 text"); hits += 1; continue
        guide_titles = (p.parent.name == "catalog" and re.fullmatch(r"kisa-.*\.tsv", p.name)) or (p.name == "meta.tsv" and "packs" in p.parts)
        for n, line in enumerate(text.splitlines(), 1):
            if guide_titles and re.match(r"(U|W|PC)-\d\d\t", line):
                f = line.split("\t"); f[7:8] = [""]; line = "\t".join(f)
            if PAT.search(line):
                print(f"{p.relative_to(root)}:{n}: {line[:160]}"); hits += 1
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
