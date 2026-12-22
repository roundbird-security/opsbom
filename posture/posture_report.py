#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
"""Combine posture_check.sh / posture_check.ps1 results from many hosts into one report.

Usage: python3 posture_report.py RESULTS... [-o OUT_DIR] [--title TEXT] [--cdx]
  RESULTS   results.json files or directories searched recursively for results.json
  -o        output directory (default ./posture-report-<UTC time>); must not exist
  --title   report title (default "보안 설정 점검 결과")
  --cdx     also write posture.cdx.json: CycloneDX 1.7 with the baseline as a standard and
            each host result as an attestation (declarations)

Writes report.html (Korean, self-contained), matrix.csv and findings.csv (UTF-8 with BOM so
spreadsheet programs open them directly). Standard library only; runs on Linux, macOS and Windows.
Evidence is copied as recorded; nothing is sent anywhere. Needs schema/posture-result.schema.json next to this file.
catalog/ next to this file is optional: without it the report shows the item titles and the verdict summaries recorded
in the results and no Korean item names, check criteria, notes or apply risk reasons, the category ids instead of
their Korean names, and posture.cdx.json has no standard of the common controls.

The newest run per host key wins; a warning on stderr and a line in report.html name the host keys that had more than
one result. The verdict summaries of catalog runs are shown in Korean (catalog/summary.ko.tsv); a summary that the
table does not cover in full stays in English, and the last column of findings.csv has every summary as recorded.
Item texts in Korean come from catalog/ next to this file and are used, together
with the KISA check sets of BASELINES, only for results of a catalog run (see catalog_run): a result of version
1.0.0, which has no tool.build, or of a checker that recorded tool.build.official true. Items are keyed by pack and
id, so an item of another pack or of another build that reuses an id gets a row of its own and shows its own title.
Fields that the checkers write since version 1.1.0 (profiles, the pack and refs of each result, tool.build)
are checked against the patterns of schema/posture-result.schema.json and shown when present: a profile column for
the hosts, pack and reference columns in findings.csv, a line per item (the pack only when it is not an official
pack of a catalog run) and a list of the packs of every build with tool.build.official false in report.html, and
hexamind:posture: properties and std:pack: standards in posture.cdx.json. For results of version 1.0.0, matrix.csv and
posture.cdx.json (apart from its serial number, time stamp and the version of the report tool) are identical to those
of the report tool of version 1.0.0.
The output directory is created with mode 700 and the files are owner-only (umask 077): they hold
host evidence. Text from result files is HTML-escaped, and CSV cells that a spreadsheet would read
as a formula are prefixed with an apostrophe.

Exit: 0 written; 1 with one line on stderr when an input cannot be read or is not an opsbom-posture/1
result, schema/posture-result.schema.json cannot be read, or the output directory exists (nothing is
written in these cases), or a file cannot be written; 2 usage error.
"""
import argparse
import csv
import datetime as dt
import html
import json
import os
import pathlib
import re
import sys
import uuid

TOOL_VERSION = "1.2.0"
HERE = pathlib.Path(__file__).resolve().parent
# labels follow the vocabulary of the guide the checks refer to; the footer states that they are automated check results
STATUS_KO = {"PASS": "양호", "FAIL": "취약", "MANUAL": "수동 확인", "NA": "해당 없음", "ERROR": "오류"}
# order of the summary cards and the per-host count columns
STATUS_ORDER = ["FAIL", "MANUAL", "ERROR", "PASS", "NA"]
SEVERITY_KO = {"H": "상", "M": "중", "L": "하"}
RISK_KO = {"L": "낮음", "M": "중간", "H": "높음"}
# suggested procedure shown above each apply-risk group of FAIL items
RISK_PROCEDURE = {
    "L": "그룹 단위로 사전 승인합니다. 설정 파일을 백업한 뒤 일괄 적용하고 다시 점검합니다.",
    "M": "대상별 사용 여부를 확인하고 원복 절차를 준비합니다. 대표 서버에 먼저 적용해 확인한 뒤 확대합니다.",
    "H": "영향을 분석하고 테스트 환경이나 대표 서버 1대에서 테스트합니다. 작업 시간대, 사전 공지, 원복 계획, 담당자 입회를 정한 뒤 단계적으로 적용합니다.",
}
# check sets: written by RoundBird; the KISA guide is the reference, cited as an external reference
GUIDE_REF = {"type": "documentation", "url": "https://www.kisa.or.kr/2060204/form?postSeq=22",
             "comment": "Reference: 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 "
                        "(과학기술정보통신부, 한국인터넷진흥원). Item codes, item names and grades follow this guide."}
GUIDE_NOTE = ("KISA 상세가이드를 참고한 자동 점검 스크립트의 점검 항목 목록입니다. KISA가 발행·검토·보증한 것이 아니며, "
              "판단 기준 문구는 RoundBird가 작성했습니다.")
# baseline ids written by the checkers -> CycloneDX standard (name, owner, the official pack and item id prefix of
# its items, guide reference); catalog/kisa-*.tsv describes the items of these packs and prefixes
BASELINES = {
    "OPSBOM-KISA-REF-UNIX-2026": {
        "name": "opsbom 자동 점검 항목 - Unix 서버 (KISA 상세가이드 2026 참고)",
        "version": "2026", "owner": "RoundBird Inc.", "pack": "kisa-2026", "prefix": "U-", "guide": True,
    },
    "OPSBOM-X-1": {
        "name": "opsbom 확장 점검 항목",
        "version": "1", "owner": "RoundBird Inc.", "pack": "opsbom-x", "prefix": "X-", "guide": False,
    },
    "OPSBOM-KISA-REF-WIN-2026": {
        "name": "opsbom 자동 점검 항목 - Windows 서버 (KISA 상세가이드 2026 참고)",
        "version": "2026", "owner": "RoundBird Inc.", "pack": "kisa-2026", "prefix": "W-", "guide": True,
    },
    "OPSBOM-KISA-REF-PC-2026": {
        "name": "opsbom 자동 점검 항목 - PC (KISA 상세가이드 2026 참고)",
        "version": "2026", "owner": "RoundBird Inc.", "pack": "kisa-2026", "prefix": "PC-", "guide": True,
    },
}
# the pack whose items refer to the KISA guide: the KISA notice is shown only when a result belongs to it
KISA_PACK = "kisa-2026"
# packs of BASELINES: report.html names the pack of an item only when it is another pack or a run outside the catalog
OFFICIAL_PACKS = {b["pack"] for b in BASELINES.values()}
# host.platform values as shown in report.html; matrix.csv, findings.csv and posture.cdx.json keep the recorded value
PLATFORM_KO = {"container": "컨테이너", "vm": "가상 머신", "ec2": "EC2", "physical": "물리 서버", "unknown": "미확인"}
NOTICE_KO = ("이 보고서는 KISA 상세가이드를 참고한 자동 점검 스크립트(opsbom-posture)의 실행 결과입니다. "
             "KISA를 비롯한 어떤 기관도 이 보고서를 발행, 검토, 보증하지 않았으며, 법령이나 제도에 따른 취약점 분석·평가 또는 심사의 결과가 아닙니다. "
             "양호와 취약은 자동 점검의 판정이므로, 담당자가 운영 정책과 환경에 비추어 확인해야 합니다.")
# notice of a report without a result of the KISA pack
NOTICE_PLAIN_KO = ("이 보고서는 자동 점검 스크립트(opsbom-posture)의 실행 결과입니다. "
                   "어떤 기관도 이 보고서를 발행, 검토, 보증하지 않았으며, 법령이나 제도에 따른 취약점 분석·평가 또는 심사의 결과가 아닙니다. "
                   "양호와 취약은 자동 점검의 판정이므로, 담당자가 운영 정책과 환경에 비추어 확인해야 합니다.")
CONFORMANCE_NOTE = "automated check result, not a determination under any law, regulation or evaluation scheme"
# item id prefixes in report order
ID_ORDER = ["U-", "X-", "W-", "PC-"]
ID_RE = re.compile(r"[A-Z][A-Z0-9]*(-[A-Z0-9]+)+")  # item ids are written into HTML attributes
SCHEMA = HERE / "schema" / "posture-result.schema.json"


def tsv_rows(path):
    """Rows of a catalog TSV file as dicts keyed by its header line; # lines are comments."""
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    head = lines[0].split("\t")
    return [dict(zip(head, l.split("\t"))) for l in lines[1:]]


def official_pack(iid):
    """The official pack (BASELINES) of an item id by its prefix, or '' for an id outside those prefixes."""
    return next((b["pack"] for b in BASELINES.values() if iid.startswith(b["prefix"])), "")


def load_catalog():
    """Item texts (catalog/kisa-*.tsv) keyed by (pack, id), categories and controls (catalog/controls.tsv)."""
    items, cats, controls = {}, {}, {}
    for p in sorted((HERE / "catalog").glob("kisa-*.tsv")):
        for r in tsv_rows(p):
            items[(official_pack(r["id"]), r["id"])] = {
                "title": r["title_ko"], "criterion": r["criterion_ko"], "note": r["note_ko"],
                "control": r["control"], "risk": r["risk"], "risk_reason": r["risk_reason_ko"]}
    p = HERE / "catalog" / "controls.tsv"
    if p.exists():
        for r in tsv_rows(p):
            controls[r["control_id"]] = r
    p = HERE / "catalog" / "categories.ko.tsv"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if "\t" in line:
                k, v = line.split("\t", 1)
                cats[k] = v
    return items, cats, controls


class SummaryKo:
    """Korean texts of the verdict summaries, from catalog/summary.ko.tsv (its head describes the format).

    text(s) is the Korean text of summary s, or s itself when the table is missing or does not cover all of s."""
    LIMIT = 2000  # characters; the checkers write 1000 bytes at most
    STEPS = 150  # calls of clauses() for one summary, about six times what a real one needs; bounds the time and the recursion
    FIELD = re.compile(r"\{([a-z])(\d?)(?:\|([cqr]))?\}")
    VALUE = {"n": r"[+-]?\d+", "d": r"\d{4}-\d\d-\d\d", **dict.fromkeys("fkmgw", r"\S+")}
    # three English words in a row that no phrase of the table covers
    LEFT = re.compile(r"(?<![\w/.-])[A-Za-z]+ [a-z]+ [a-z]+(?![\w/.(-])")

    def __init__(self, path):
        self.exact, self.forms, self.phrases, self.steps = {}, [], [], self.STEPS
        for row in tsv_rows(path) if path.exists() else []:
            en, ko = row["summary_en"], row["summary_ko"]
            if en.startswith("~"):
                word = [c.isalnum() or c in "{}" for c in (en[1], en[-1])]
                self.phrases.append((en, re.compile((r"(?<![\w/.-])" if word[0] else "")
                                                    + self.pattern(en[1:]).replace(r"\S+", r"[^\s(),;]+")
                                                    + (r"(?![\w/-])" if word[1] else "")), ko))
            elif self.FIELD.search(en):
                self.forms.append((en, re.compile(self.pattern(en)), ko))
            else:
                self.exact[en] = ko
        # the row with the most fixed text first
        for rows in (self.forms, self.phrases):
            rows.sort(key=lambda r: -len(self.FIELD.sub("", r[0])))

    def pattern(self, en):
        """Regular expression of the English text en, one named group per field."""
        out, at = "", 0
        for m in self.FIELD.finditer(en):
            out += re.escape(en[at:m.start()]) + f"(?P<{m[1]}{m[2]}>{self.VALUE.get(m[1], '.+?')})"
            at = m.end()
        return out + re.escape(en[at:])

    def fill(self, ko, values):
        """ko with its fields replaced by the values, or None when a value that needs a translation has none."""
        out, at = "", 0
        for m in self.FIELD.finditer(ko):
            v = values[m[1] + m[2]]
            if m[3] == "c":
                v = self.clauses(v)
            elif m[3] == "r":
                v = self.places(v)
            elif m[3] != "q" and (self.split(v, "; ") != [v] or v.count("(") != v.count(")") or self.LEFT.search(v)):
                v = None  # the value runs into the next clause or holds an English sentence
            if v is None:
                return None
            out += ko[at:m.start()] + v
            at = m.end()
        return out + ko[at:]

    @staticmethod
    def split(s, sep):
        """The parts of s between the separators sep that stand outside parentheses."""
        parts, depth, at = [], 0, 0
        for i, ch in enumerate(s):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and s.startswith(sep, i):
                parts.append(s[at:i])
                at = i + len(sep)
        return parts + [s[at:]]

    def places(self, s):
        """A list of places or reasons with its phrases in Korean, or None when English sentences remain."""
        for _, pat, ko in self.phrases:
            s = pat.sub(lambda m, ko=ko: self.fill(ko, m.groupdict()) or m[0], s)
        return None if self.LEFT.search(s) else s

    def one(self, s):
        """Korean text of one row that covers all of s, or None."""
        if s in self.exact:
            return self.exact[s]
        for _, pat, ko in self.forms:
            m = pat.fullmatch(s)
            out = self.fill(ko, m.groupdict()) if m else None
            if out is not None:
                return out
        return None

    def clauses(self, s):
        """Korean text of s, or of all its clauses, or None."""
        self.steps -= 1
        if self.steps < 0:
            return None
        out = self.one(s)
        for sep in ("; ", ", ") if out is None else ():
            parts = self.split(s, sep)
            done = [self.clauses(x) for x in parts] if len(parts) > 1 else [None]
            if None not in done:
                return sep.join(done)
        return out

    def text(self, s):
        self.steps = self.STEPS
        return (self.clauses(s) if len(s) <= self.LIMIT else None) or s


def find_results(paths):
    """results.json files named on the command line or found below the named directories, each file once."""
    found = []
    for raw in paths:
        p = pathlib.Path(raw)
        if p.is_file():
            found.append(p)
        elif p.is_dir():
            found.extend(sorted(p.rglob("results.json")))
        else:
            sys.exit(f"not found: {raw}")
    if not found:
        sys.exit("no results.json found")
    return list({p.resolve(): p for p in found}.values())


def load_patterns():
    """Patterns and the pack kinds of the fields added after version 1.0.0, read from schema/posture-result.schema.json
    next to this file, so that the values that reach bom-refs, property names and HTML follow the published contract.
    Exits with one line when the schema cannot be read or lacks one of them."""
    try:
        s = json.loads(SCHEMA.read_text(encoding="utf-8"))
        res = s["properties"]["results"]["items"]["properties"]
        pk = s["properties"]["tool"]["properties"]["build"]["properties"]["packs"]["items"]["properties"]
        pats = {"pack": res["pack"]["pattern"], "framework": res["refs"]["propertyNames"]["pattern"],
                "ref": res["refs"]["additionalProperties"]["items"]["pattern"],
                "profile": s["properties"]["profiles"]["items"]["pattern"],
                "pack_id": pk["id"]["pattern"], "version": pk["version"]["pattern"], "sha256": pk["sha256"]["pattern"]}
        out = {k: re.compile(v) for k, v in pats.items()}
        out["kinds"] = tuple(pk["kind"]["enum"])
        return out
    except (OSError, ValueError, KeyError, TypeError, re.error) as e:
        sys.exit(f"cannot read the result schema {SCHEMA}: {e!r}")


def check_run(d, f, pat):
    """Exit with one line when a result file lacks a field the report reads, or a field added after version 1.0.0
    does not match its schema pattern (pat, from load_patterns; matched against the whole value); summary counts
    become integers."""
    def bad(what):
        sys.exit(f"{f}: malformed opsbom-posture/1 result ({what})")

    def full(name, v):
        return isinstance(v, str) and pat[name].fullmatch(v) is not None
    if not isinstance(d, dict) or d.get("schema") != "opsbom-posture/1":
        sys.exit(f"{f}: not an opsbom-posture/1 result")
    host, run, summ, results = d.get("host"), d.get("run"), d.get("summary"), d.get("results")
    if not isinstance(host, dict) or not all(isinstance(host.get(k), str) for k in ("key", "osName", "osVersion", "osFamily", "platform")) \
            or not isinstance(host.get("root"), bool):
        bad("host")
    if not isinstance(run, dict) or not all(isinstance(run.get(k), str) for k in ("finished", "mode")):
        bad("run")
    if not isinstance(d.get("baseline", {}), dict):
        bad("baseline")
    try:
        d["summary"] = {s: int(summ.get(s, 0)) for s in STATUS_ORDER}
    except (AttributeError, TypeError, ValueError):
        bad("summary")
    if not isinstance(results, list):
        bad("results")
    for x in results:
        if not isinstance(x, dict) or not all(isinstance(x.get(k), str) for k in ("id", "severity", "category", "title", "status", "summary")) \
                or not all(isinstance(x.get(k, ""), str) for k in ("risk", "control")) \
                or not isinstance(x.get("evidence", []), list) or not all(isinstance(e, str) for e in x.get("evidence", [])):
            bad("results")
        if "pack" in x and not full("pack", x["pack"]):
            bad("results: pack")
        refs = x.get("refs", {})
        if "refs" in x and (not isinstance(refs, dict) or not refs or not all(
                full("framework", k) and isinstance(v, list) and v and all(full("ref", r) for r in v) for k, v in refs.items())):
            bad("results: refs")
    prof = d.get("profiles", [])
    if not isinstance(prof, list) or not all(full("profile", v) for v in prof):
        bad("profiles")
    tool = d.get("tool", {})
    if not isinstance(tool, dict):
        bad("tool")
    if "build" in tool:
        build = tool["build"]
        if not isinstance(build, dict) or not isinstance(build.get("official"), bool) or not isinstance(build.get("packs"), list) \
                or not all(isinstance(b, dict) and full("pack_id", b.get("id")) and full("version", b.get("version"))
                           and full("sha256", b.get("sha256")) and b.get("kind") in pat["kinds"] for b in build["packs"]):
            bad("tool.build")


def load_runs(files, pat):
    """(runs, counts): the parsed and checked runs, one per host key (the newest finished run), sorted by host key,
    and the number of results read for each host key."""
    runs, seen, counts = [], {}, {}
    for f in files:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            sys.exit(f"cannot read {f}: {e}")
        check_run(d, f, pat)
        bad = [x.get("id") for x in d.get("results", []) if not ID_RE.fullmatch(str(x.get("id", "")))]
        if bad:
            sys.exit(f"{f}: unexpected item id {bad[0]!r}")
        key = d["host"]["key"]
        counts[key] = counts.get(key, 0) + 1
        if key in seen:
            # the newest run of a host wins
            if d["run"]["finished"] <= runs[seen[key]]["run"]["finished"]:
                continue
            runs[seen[key]] = d
        else:
            seen[key] = len(runs)
            runs.append(d)
    return sorted(runs, key=lambda r: r["host"]["key"]), counts


def build_of(r):
    """tool.build of run r (checked by check_run), or None for a result of version 1.0.0, which has none."""
    return r.get("tool", {}).get("build")


def catalog_run(r):
    """True when the catalog texts and the KISA check sets of BASELINES apply to the results of run r: a result of
    version 1.0.0 (no tool.build) or of a checker that recorded tool.build.official true."""
    b = build_of(r)
    return b is None or b["official"] is True


def item_key(r, x):
    """Row key of result x of run r: (pack, item id, catalog_run(r)). A result without a pack field in a catalog run
    (version 1.0.0 had no such field) takes the official pack of its id prefix."""
    cat = catalog_run(r)
    pack = x.get("pack")
    if pack is None and cat:
        pack = official_pack(x["id"])
    return (pack or "", x["id"], cat)


def catalog_text(items, m):
    """Catalog texts of row m: those of its (pack, id) for a row of catalog runs, none for any other row."""
    return items.get((m["_pack"], m["id"]), {}) if m["_catalog"] else {}


def item_rows(runs, items):
    """One row per item key (item_key) in id order (U-, X-, W-, PC-), its metadata taken from the first run that has
    the key; rows of catalog runs come before other rows of the same id.

    risk and control come from the result, or from the catalog when the result has no such field. Each row also
    gets _pack, _catalog, _label (the id, or "id (pack)" when another row has the same id) and _anchor (the id, or
    "pack:id"; unique, used for HTML anchors and CycloneDX bom-refs).
    """
    meta = {}
    for r in runs:
        for x in r["results"]:
            k = item_key(r, x)
            if k not in meta:
                meta[k] = dict(x, _pack=k[0], _catalog=k[2])
    for m in meta.values():
        c = catalog_text(items, m)
        m.setdefault("risk", c.get("risk", ""))
        m.setdefault("control", c.get("control", ""))
    def order(k):
        return (next((n for n, pre in enumerate(ID_ORDER) if k[1].startswith(pre)), len(ID_ORDER)), k[1], not k[2], k[0])
    rows = [meta[k] for k in sorted(meta, key=order)]
    same = {}
    for m in rows:
        same.setdefault(m["id"], []).append(m)
    anchors = set()
    for m in rows:
        group = same[m["id"]]
        plain = len(group) == 1 or (m["_catalog"] and sum(1 for o in group if o["_catalog"]) == 1)
        label, anchor = (m["id"], m["id"]) if plain else (f'{m["id"]} ({m["_pack"] or "-"})', f'{m["_pack"] or "-"}:{m["id"]}')
        n, base = 1, (label, anchor)
        while anchor in anchors:
            n += 1
            label, anchor = f"{base[0]} [{n}]", f"{base[1]}:{n}"
        anchors.add(anchor)
        m["_label"], m["_anchor"] = label, anchor
    return rows


def refs_text(x):
    """References of a result as "framework: REF, REF; framework: REF" ('' when it has none)."""
    return "; ".join(f"{fw}: {', '.join(v)}" for fw, v in sorted(x.get("refs", {}).items()))


def cell(v):
    """CSV cell: text that a spreadsheet would read as a formula is prefixed with an apostrophe."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def row_of(rows):
    """Function (run, result) -> the row of rows that holds the result."""
    by_key = {(m["_pack"], m["id"], m["_catalog"]): m for m in rows}
    return lambda r, x: by_key[item_key(r, x)]


def result_index(runs, rows):
    """{(host key, row anchor): result} over every run."""
    row = row_of(rows)
    return {(r["host"]["key"], row(r, x)["_anchor"]): x for r in runs for x in r["results"]}


def summary_text(ko, r, x):
    """Summary of result x of run r as the report shows it: in Korean for a catalog run, else as recorded."""
    return ko.text(x["summary"]) if catalog_run(r) else x["summary"]


def write_csv(out, runs, rows, items, ko):
    """matrix.csv (one row per item, one column per host) and findings.csv (one row per host and item)."""
    hosts = [r["host"]["key"] for r in runs]
    idx, row = result_index(runs, rows), row_of(rows)
    with open(out / "matrix.csv", "w", encoding="utf-8-sig", errors="replace", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["항목", "중요도", "적용 위험", "점검 항목"] + [cell(h) for h in hosts])
        for m in rows:
            title = catalog_text(items, m).get("title") or m["title"]
            w.writerow([cell(m["_label"]), cell(SEVERITY_KO.get(m["severity"], m["severity"])), RISK_KO.get(m["risk"], ""), cell(title)]
                       + [STATUS_KO.get(idx.get((h, m["_anchor"]), {}).get("status"), "-") for h in hosts])
    # columns for fields added after version 1.0.0, only when some result has them
    extra = [("profiles", "프로필")] if any(r.get("profiles") for r in runs) else []
    extra += [(k, h) for k, h in (("pack", "점검 팩"), ("refs", "참조")) if any(k in x for r in runs for x in r["results"])]
    with open(out / "findings.csv", "w", encoding="utf-8-sig", errors="replace", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["서버", "항목", "중요도", "적용 위험", "공통 통제", "점검 항목", "상태", "판정 요약", "판단 기준",
                    "적용 시 유의", "적용 위험 근거"] + [h for _, h in extra] + ["판정 요약(원문)"])
        for r in runs:
            for x in r["results"]:
                c = catalog_text(items, row(r, x))
                risk = x.get("risk") or c.get("risk", "")
                more = {"profiles": ", ".join(r.get("profiles", [])), "pack": x.get("pack", ""), "refs": refs_text(x)}
                w.writerow([cell(v) for v in (
                    r["host"]["key"], x["id"], SEVERITY_KO.get(x["severity"], x["severity"]), RISK_KO.get(risk, ""),
                    x.get("control") or c.get("control", ""), c.get("title") or x["title"],
                    STATUS_KO.get(x["status"], x["status"]), summary_text(ko, r, x), c.get("criterion", ""), c.get("note", ""),
                    c.get("risk_reason", ""))] + [cell(more[k]) for k, _ in extra] + [cell(x["summary"])])


CSS = """
:root{--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--bg:#fff;--sub:#f6f8fa;
--fail:#cf222e;--manual:#9a6700;--pass:#1a7f37;--na:#818b98;--error:#8250df}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.6 "Pretendard","Apple SD Gothic Neo","Malgun Gothic",system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:40px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:24px 0 6px}.muted{color:var(--muted)}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:var(--sub);font-weight:600;white-space:nowrap}td:first-child{white-space:nowrap}.num{text-align:right}
.scroll{overflow-x:auto}.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{flex:1 1 140px;background:var(--sub);padding:12px 16px}.card b{display:block;font-size:24px}
.s{display:inline-block;min-width:64px;padding:1px 6px;color:#fff;font-size:12px;text-align:center}
.s-FAIL{background:var(--fail)}.s-MANUAL{background:var(--manual)}.s-PASS{background:var(--pass)}
.s-NA{background:var(--na)}.s-ERROR{background:var(--error)}
td.m{text-align:center;padding:4px}td.m .s{min-width:0;width:100%}
details{margin:4px 0}summary{cursor:pointer}pre{white-space:pre-wrap;word-break:break-all;background:var(--sub);
padding:8px 10px;margin:4px 0 8px;font:12px/1.5 ui-monospace,Consolas,monospace}
.item{padding:4px 0 12px;border-bottom:1px solid var(--line)}
@media print{details{display:block}details>summary{display:none}}
"""


def badge(status):
    """HTML label of a status; a status outside the known set is escaped and shown with the ERROR style."""
    status = str(status)
    cls = status if status in STATUS_KO else "ERROR"
    return f'<span class="s s-{cls}">{html.escape(STATUS_KO.get(status, status))}</span>'


def kisa_parts(runs, rows):
    """(KISA notice, sentence on the guide's item codes) for report.html: the notice when a run of version 1.0.0 is
    present or a result belongs to the KISA pack; the sentence when a run of version 1.0.0 is present or a row of
    catalog runs belongs to the KISA pack."""
    v100 = any(build_of(r) is None for r in runs)
    return (v100 or any(m["_pack"] == KISA_PACK for m in rows),
            v100 or any(m["_pack"] == KISA_PACK and m["_catalog"] for m in rows))


def host_count_text(runs):
    """Host count in the header of report.html; servers and PCs (runs whose results are all PC- items) are counted
    apart when both are present."""
    pc = sum(1 for r in runs if r["results"] and all(x["id"].startswith("PC-") for x in r["results"]))
    sv = len(runs) - pc
    if pc and sv:
        return f"점검 대상 {len(runs)}대(서버 {sv}대, PC {pc}대)"
    return f"PC {pc}대" if pc else f"서버 {sv}대"


def write_html(out, runs, rows, items, cats, title, ko, counts):
    """report.html: summary, FAIL items grouped by apply risk, hosts, matrix and evidence per item; the packs of every
    run with tool.build.official false."""
    e = html.escape
    hosts = [r["host"]["key"] for r in runs]
    idx = result_index(runs, rows)
    total = {s: sum(r["summary"].get(s, 0) for r in runs) for s in STATUS_ORDER}
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    kisa_notice, kisa_guide = kisa_parts(runs, rows)
    notice = NOTICE_KO if kisa_notice else NOTICE_PLAIN_KO
    p = [f'<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
         f'<title>{e(title)}</title><style>{CSS}</style></head><body><main>',
         f'<h1>{e(title)}</h1><p class="muted">{e(host_count_text(runs))} · 점검 항목 {len(rows)}개 · 작성 {now} · opsbom-posture {TOOL_VERSION}</p>',
         f'<p class="muted">{e(notice)}</p>']

    # builds with tool.build.official false: their packs as recorded in the result files
    custom = [r for r in runs if not catalog_run(r)]
    if custom:
        p.append('<h2>점검 스크립트 빌드 정보</h2><p>다음 대상의 결과 파일에는 <code>tool.build.official</code> 값이 false로 기록되어 있습니다. '
                 '점검 스크립트 생성 도구(<code>tools/build_posture.py</code>)는 <code>packs/official.txt</code>의 점검 팩 목록으로 '
                 'posture 디렉터리에 생성한 점검 스크립트에만 이 값을 true로 기록합니다. '
                 '해당 대상의 항목은 <code>catalog/</code>의 한국어 항목 이름과 판단 기준 대신 결과 파일에 기록된 항목 이름으로 표시합니다. '
                 '다음 표는 결과 파일에 기록된 점검 팩의 ID, 버전, SHA-256입니다.</p>'
                 '<div class="scroll"><table><tr><th>대상</th><th>점검 팩</th><th>버전</th><th>SHA-256</th></tr>')
        for r in custom:
            for b in build_of(r)["packs"] or [{"id": "-", "version": "-", "sha256": "-"}]:
                p.append(f'<tr><td>{e(r["host"]["key"])}</td><td>{e(b["id"])}</td><td>{e(b["version"])}</td><td>{e(b["sha256"])}</td></tr>')
        p.append('</table></div>')

    # summary
    p.append('<h2>요약</h2><div class="cards">')
    for s in STATUS_ORDER:
        p.append(f'<div class="card">{badge(s)}<b>{total[s]}</b></div>')
    p.append('</div>')
    worst = []
    for m in rows:
        n = sum(1 for h in hosts if idx.get((h, m["_anchor"]), {}).get("status") == "FAIL")
        if n:
            worst.append((-{"H": 3, "M": 2, "L": 1}.get(m["severity"], 0), -n, m["_anchor"], m, n))
    if worst:
        p.append('<h3>취약 판정 항목(중요도, 취약 대상 수 순)</h3><table><tr><th>항목</th><th>중요도</th><th>적용 위험</th><th>점검 항목</th><th class="num">취약 대상</th></tr>')
        for _, _, a, m, n in sorted(worst):
            t = catalog_text(items, m).get("title") or m["title"]
            p.append(f'<tr><td><a href="#{e(a)}">{e(m["_label"])}</a></td><td>{SEVERITY_KO.get(m["severity"], "")}</td><td>{RISK_KO.get(m["risk"], "")}</td><td>{e(t)}</td><td class="num">{n} / {len(hosts)}</td></tr>')
        p.append('</table>')

    # apply bundles: failing items grouped by the operational risk of their fix
    p.append('<h2>적용 위험별 조치</h2><p class="muted">취약 항목을 조치할 때 기존 응용프로그램과 서비스에 미치는 영향(적용 위험)에 따라 나눈 그룹입니다.</p>')
    for rk in ("L", "M", "H"):
        tier = [(-{"H": 3, "M": 2, "L": 1}.get(m["severity"], 0), m["_anchor"], m, n) for (_, _, _, m, n) in worst if m["risk"] == rk]
        p.append(f'<h3>적용 위험 {RISK_KO[rk]} ({len(tier)}개 항목)</h3><p>{RISK_PROCEDURE[rk]}</p>')
        if not tier:
            p.append('<p class="muted">해당 취약 항목이 없습니다.</p>')
            continue
        p.append('<table><tr><th>항목</th><th>중요도</th><th>점검 항목</th><th>적용 시 영향</th><th class="num">취약 대상</th></tr>')
        for _, a, m, n in sorted(tier):
            c = catalog_text(items, m)
            p.append(f'<tr><td><a href="#{e(a)}">{e(m["_label"])}</a></td><td>{SEVERITY_KO.get(m["severity"], "")}</td><td>{e(c.get("title") or m["title"])}</td>'
                     f'<td>{e(c.get("risk_reason", ""))}</td><td class="num">{n} / {len(hosts)}</td></tr>')
        p.append('</table>')

    # hosts
    # the profile column appears only when some run was restricted with --profile
    show_prof = any(r.get("profiles") for r in runs)
    p.append('<h2>점검 대상</h2><div class="scroll"><table><tr><th>대상</th><th>운영체제</th><th>환경</th><th>권한</th><th>범위</th><th>점검 시각(UTC)</th>'
             + ('<th>프로필</th>' if show_prof else '') + "".join(f"<th>{STATUS_KO[s]}</th>" for s in STATUS_ORDER) + '</tr>')
    for r in runs:
        h, run = r["host"], r["run"]
        p.append(f'<tr><td>{e(h["key"])}</td><td>{e(h["osName"])}</td><td>{e(PLATFORM_KO.get(h["platform"], h["platform"]))}</td>'
                 f'<td>{("관리자" if h["osFamily"] == "windows" else "root") if h["root"] else "일반 사용자"}</td><td>{"전체" if run["mode"] == "full" else "시스템 디렉터리"}</td>'
                 f'<td>{e(run["finished"])}</td>' + (f'<td>{e(", ".join(r.get("profiles", [])) or "-")}</td>' if show_prof else '')
                 + "".join(f'<td class="num">{r["summary"].get(s, 0)}</td>' for s in STATUS_ORDER) + '</tr>')
    p.append('</table></div>')
    merged = [f"{h}({counts[h]}개)" for h in hosts if counts[h] > 1]
    if merged:
        p.append(f'<p class="muted">자산 ID가 같은 결과는 최근 1개만 표시합니다: {e(", ".join(merged))}</p>')
    if any(not r["host"]["root"] for r in runs):
        p.append('<p class="muted">일반 사용자 권한으로 점검한 대상에서는 root(Windows는 관리자) 권한이 필요한 항목을 수동 확인으로 표시합니다.</p>')
    if any(r["host"].get("domainJoined") for r in runs):
        p.append('<p class="muted">도메인에 가입된 Windows 서버에서는 그룹 정책이 로컬 설정보다 우선하므로 조치를 그룹 정책에 적용해야 합니다.</p>')

    # matrix
    p.append('<h2>대상별 판정</h2><div class="scroll"><table><tr><th>항목</th><th>중요도</th><th>적용 위험</th><th>점검 항목</th>'
             + "".join(f"<th>{e(h)}</th>" for h in hosts) + '</tr>')
    for m in rows:
        t = catalog_text(items, m).get("title") or m["title"]
        a = m["_anchor"]
        p.append(f'<tr><td><a href="#{e(a)}">{e(m["_label"])}</a></td><td>{SEVERITY_KO.get(m["severity"], "")}</td><td>{RISK_KO.get(m["risk"], "")}</td><td>{e(t)}</td>'
                 + "".join(f'<td class="m">{badge(idx[(h, a)]["status"]) if (h, a) in idx else "-"}</td>' for h in hosts) + '</tr>')
    p.append('</table></div>')

    # details
    p.append('<h2>항목별 상세</h2>')
    current = None
    for m in rows:
        cat = cats.get(m["category"], m["category"])
        if cat != current:
            p.append(f'<h3>{e(cat)}</h3>')
            current = cat
        c = catalog_text(items, m)
        p.append(f'<div class="item" id="{e(m["_anchor"])}"><b>{e(m["_label"])} {e(c.get("title") or m["title"])}</b> '
                 f'<span class="muted">(중요도 {SEVERITY_KO.get(m["severity"], "")}, 적용 위험 {RISK_KO.get(m["risk"], "")})</span>')
        if not m["_catalog"]:
            p.append('<div class="muted">tool.build.official 값이 false로 기록된 결과입니다(점검 스크립트 빌드 정보 참고).</div>')
        if c.get("criterion"):
            p.append(f'<div>판단 기준: {e(c["criterion"])}</div>')
        if c.get("note"):
            p.append(f'<div class="muted">적용 시 유의: {e(c["note"])}</div>')
        if m.get("policy"):
            p.append('<div class="muted">운영 정책 면담 확인 필요</div>')
        show_pack = bool(m.get("pack")) and not (m["_catalog"] and m["pack"] in OFFICIAL_PACKS)
        if show_pack or m.get("refs"):
            p.append('<div class="muted">' + " · ".join(([f'점검 팩 {e(m["pack"])}'] if show_pack else [])
                                                        + ([f'참조 {e(refs_text(m))}'] if m.get("refs") else [])) + '</div>')
        for r in runs:
            h = r["host"]["key"]
            x = idx.get((h, m["_anchor"]))
            if not x:
                continue
            ev = "\n".join(x.get("evidence", []))
            p.append(f'<details><summary>{badge(x["status"])} {e(h)} · {e(summary_text(ko, r, x))}</summary>'
                     + (f'<pre>{e(ev)}</pre>' if ev else '') + '</details>')
        p.append('</div>')
    p.append('<p class="muted">표시 기준: 양호=점검 기준에 맞는 설정을 확인함, 취약=점검 기준과 다른 설정을 확인함, '
             '수동 확인=자동으로 판정하지 못했거나 담당자 확인이 필요함, 해당 없음=해당 서비스를 사용하지 않음. '
             + ('항목 U-01~U-67, W-01~W-64, PC-01~PC-18의 코드, 항목 이름, 중요도는 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」'
                '(과학기술정보통신부, 한국인터넷진흥원)를 따릅니다. 판단 기준과 적용 시 유의 문구는 주식회사 라운드버드가 작성했습니다. ' if kisa_guide else '')
             + '적용 위험(낮음, 중간, 높음)은 조치를 적용할 때의 운영 영향을 나눈 자체 분류'
             + ('이며, 가이드의 중요도와 별개입니다. ' if kisa_guide else '입니다. ')
             + '설정 강화 항목을 운영 영향에 따라 단계로 나누는 일반적인 관행과 '
             'NIST SP 800-128 §3.2.2, NIST SP 800-53 Rev.5의 CM-3(2), CM-4, SI-2를 참고해 정의했습니다.</p>')
    p.append('</main></body></html>')
    (out / "report.html").write_text("\n".join(p), encoding="utf-8", errors="replace")


def write_cdx(out, runs, rows, items, controls):
    """CycloneDX 1.7: baseline and common controls as definitions.standards, host results as declarations.

    A BASELINES standard holds the rows of catalog runs of its pack and prefix; it is written when it has such a row,
    or when a run of version 1.0.0 names it in baseline.id or baseline.extension (the 1.0.0 behaviour). Every other
    row goes into a standard std:pack:<pack> whose description lists each version and sha256 that the runs with
    results in it recorded for that pack in tool.build (version: the single version, when there is one)."""
    used = {v for r in runs if build_of(r) is None for v in (r.get("baseline", {}).get("id"), r.get("baseline", {}).get("extension"))}
    standards = []
    row = row_of(rows)

    def req(m):
        """Requirement of one item; pack and references (fields added after version 1.0.0) as properties when present."""
        props = [{"name": "hexamind:posture:control", "value": m["control"]},
                 {"name": "hexamind:posture:applyRisk", "value": m["risk"]}]
        if m.get("pack"):
            props.append({"name": "hexamind:posture:pack", "value": m["pack"]})
        for fw, refs in sorted(m.get("refs", {}).items()):
            props += [{"name": f"hexamind:posture:ref:{fw}", "value": ref} for ref in refs]
        c = catalog_text(items, m)
        return {"bom-ref": f"req:{m['_anchor']}", "identifier": m["id"], "title": c.get("title") or m["title"],
                **({"text": c["criterion"]} if c.get("criterion") else {}), "properties": props}

    covered = set()
    for sid, b in BASELINES.items():
        mine = [m for m in rows if m["_catalog"] and m["_pack"] == b["pack"] and m["id"].startswith(b["prefix"])]
        if not mine and sid not in used:
            continue
        covered |= {m["_anchor"] for m in mine}
        std = {"bom-ref": f"std:{sid}", "name": b["name"], "version": b["version"], "owner": b["owner"], "requirements": [req(m) for m in mine]}
        if b["guide"]:
            std["description"] = GUIDE_NOTE
            std["externalReferences"] = [GUIDE_REF]
        standards.append(std)
    # rows that no baseline above covers (other packs, other builds): one standard per pack
    others = {}
    for m in rows:
        if m["_anchor"] not in covered:
            others.setdefault(m.get("pack", "unknown"), []).append(m)
    for pack, ms in sorted(others.items()):
        mine = {m["_anchor"] for m in ms}
        seen = sorted({(b["version"], b["sha256"]) for r in runs if build_of(r) and any(row(r, x)["_anchor"] in mine for x in r["results"])
                       for b in build_of(r)["packs"] if b["id"] == pack})
        std = {"bom-ref": f"std:pack:{pack}", "name": f"opsbom-posture 점검 팩 {pack}", "requirements": [req(m) for m in ms]}
        if len({v for v, _ in seen}) == 1:
            std["version"] = seen[0][0]
        if seen:
            std["description"] = "결과 파일에 기록된 점검 팩의 버전과 SHA-256: " + ", ".join(f"{v} (sha256 {s})" for v, s in seen)
        standards.append(std)
    used_ctl = sorted({m["control"] for m in rows if m["control"] in controls})
    if used_ctl:
        standards.append({"bom-ref": "std:OPSBOM-CONTROLS-1", "name": "opsbom 공통 통제", "version": "1", "owner": "RoundBird Inc.",
                          "description": "플랫폼 공통 통제와 적용 위험 기본값(자체 분류). 각 점검 항목은 hexamind:posture:control 속성으로 연결됩니다.",
                          "requirements": [{"bom-ref": f"ctl:{c}", "identifier": c, "title": controls[c]["name_ko"],
                                            "text": controls[c]["risk_basis_ko"],
                                            "properties": [{"name": "hexamind:posture:defaultApplyRisk", "value": controls[c]["default_risk"]},
                                                           {"name": "hexamind:posture:nist80053", "value": controls[c]["nist_800_53"]}]}
                                           for c in used_ctl]})
    components, claims, evidence, attestations = [], [], [], []
    for r in runs:
        h = r["host"]
        href = f"host:{h['key']}"
        components.append({"type": "operating-system", "bom-ref": href, "name": h["osName"], "version": h["osVersion"],
                           "properties": [{"name": "hexamind:posture:hostKey", "value": h["key"]},
                                          {"name": "hexamind:posture:platform", "value": h["platform"]},
                                          {"name": "hexamind:posture:checkedAsRoot", "value": str(h["root"]).lower()},
                                          {"name": "hexamind:posture:scanMode", "value": r["run"]["mode"]}]
                           + ([{"name": "hexamind:posture:profiles", "value": ",".join(r["profiles"])}] if r.get("profiles") else [])
                           # build of the checker (absent in results of version 1.0.0): official flag, version@sha256 per pack
                           + ([{"name": "hexamind:posture:buildOfficial", "value": str(build_of(r)["official"]).lower()}]
                              + [{"name": f"hexamind:posture:pack:{b['id']}", "value": f"{b['version']}@{b['sha256']}"} for b in build_of(r)["packs"]]
                              if build_of(r) else [])})
        amap = []
        for x in r["results"]:
            cref, eref = f"claim:{h['key']}:{x['id']}", f"evidence:{h['key']}:{x['id']}"
            ev = {"bom-ref": eref, "description": f"opsbom-posture automated check {x['id']}", "created": r["run"]["finished"]}
            if x.get("evidence"):
                ev["data"] = [{"name": "evidence", "contents": {"attachment": {"contentType": "text/plain", "content": "\n".join(x["evidence"])}}}]
            evidence.append(ev)
            claims.append({"bom-ref": cref, "target": href, "predicate": x["summary"], "evidence": [eref]})
            entry = {"requirement": f"req:{row(r, x)['_anchor']}"}
            if x["status"] == "PASS":
                entry.update(claims=[cref], conformance={"score": 1, "rationale": f"PASS: {CONFORMANCE_NOTE}"}, confidence={"score": 1, "rationale": "automated check"})
            elif x["status"] == "FAIL":
                entry.update(counterClaims=[cref], conformance={"score": 0, "rationale": f"FAIL: {CONFORMANCE_NOTE}"}, confidence={"score": 1, "rationale": "automated check"})
            elif x["status"] == "NA":
                entry.update(claims=[cref], conformance={"rationale": "NA: not applicable"})
            else:
                entry.update(claims=[cref], conformance={"rationale": f"{x['status']}: needs manual review"}, confidence={"score": 0, "rationale": "not decided automatically"})
            amap.append(entry)
        attestations.append({"summary": f"opsbom-posture automated check run on {h['key']} at {r['run']['finished']}; {CONFORMANCE_NOTE}",
                             "assessor": "assessor:opsbom-posture", "map": amap})
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "lifecycles": [{"phase": "operations"}],
                     "tools": {"components": [{"type": "application", "name": "opsbom-posture", "version": TOOL_VERSION}]}},
        "components": components,
        "definitions": {"standards": standards},
        "declarations": {"assessors": [{"bom-ref": "assessor:opsbom-posture", "thirdParty": False}],
                         "attestations": attestations, "claims": claims, "evidence": evidence},
    }
    (out / "posture.cdx.json").write_text(json.dumps(bom, ensure_ascii=False, indent=1), encoding="utf-8", errors="replace")


def main():
    """Parse the arguments, read every result, then create the output directory and write the files."""
    ap = argparse.ArgumentParser(description="Combine opsbom-posture results into one report")
    ap.add_argument("results", nargs="+", help="results.json files, or directories searched for results.json")
    ap.add_argument("-o", "--out", help="output directory, must not exist (default: ./posture-report-<UTC time>)")
    ap.add_argument("--title", default="보안 설정 점검 결과", help="report title (default: %(default)s)")
    ap.add_argument("--cdx", action="store_true", help="also write posture.cdx.json (CycloneDX 1.7)")
    a = ap.parse_args()
    os.umask(0o077)  # report files hold host evidence: owner only
    out = pathlib.Path(a.out or f"posture-report-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
    if out.exists():
        sys.exit(f"output directory already exists: {out}")
    runs, counts = load_runs(find_results(a.results), load_patterns())
    items, cats, controls = load_catalog()
    ko = SummaryKo(HERE / "catalog" / "summary.ko.tsv")
    for r in runs:
        h = r["host"]["key"]
        if counts[h] > 1:
            print(f"warning: {counts[h]} results have the asset id {ascii(h)}; only the newest one is used "
                  f"(finished {ascii(r['run']['finished'])})", file=sys.stderr)
    rows = item_rows(runs, items)
    try:
        out.mkdir(parents=True, mode=0o700)
        write_csv(out, runs, rows, items, ko)
        write_html(out, runs, rows, items, cats, a.title, ko, counts)
        if a.cdx:
            write_cdx(out, runs, rows, items, controls)
    except OSError as e:
        sys.exit(f"cannot write the report to {out}: {e}")
    print(f"{len(runs)} host{'' if len(runs) == 1 else 's'}, {len(rows)} item{'' if len(rows) == 1 else 's'} -> {out}")


if __name__ == "__main__":
    main()
