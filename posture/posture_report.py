#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
"""Combine posture_check.sh / posture_check.ps1 results from many hosts into one report.

Usage: python3 posture_report.py RESULTS... [-o OUT_DIR] [--title TEXT] [--cdx]
  RESULTS   results.json files or directories searched recursively for results.json
  -o        output directory (default ./posture-report-<UTC time>); must not exist
  --title   report title (default "서버 보안 점검 결과")
  --cdx     also write posture.cdx.json: CycloneDX 1.7 with the baseline as a standard and
            each host result as an attestation (declarations)

Writes report.html (Korean, self-contained), matrix.csv and findings.csv (UTF-8 with BOM so
spreadsheet programs open them directly). Standard library only; runs on Linux, macOS and Windows.
Evidence is copied as recorded; nothing is sent anywhere.

The newest run per host key wins. Item texts in Korean come from catalog/ next to this file.
Fields that the checkers write since the first release (profiles, the pack and refs of each result, tool.build)
are shown when present: a profile column for the hosts, pack and reference columns in findings.csv, a line per
item in report.html and hexamind:posture: properties in posture.cdx.json. Without them the output is that of
release 1.0.0.
The output directory is created with mode 700 and the files are owner-only (umask 077): they hold
host evidence. Text from result files is HTML-escaped, and CSV cells that a spreadsheet would read
as a formula are prefixed with an apostrophe.

Exit: 0 written; 1 with one line on stderr when an input cannot be read or is not an opsbom-posture/1
result, or the output directory exists (nothing is written in these cases), or a file cannot be
written; 2 usage error.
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

TOOL_VERSION = "1.0.0"
HERE = pathlib.Path(__file__).resolve().parent
# labels follow the vocabulary of the guide the checks refer to; the footer states that they are automated check results
STATUS_KO = {"PASS": "양호", "FAIL": "취약", "MANUAL": "수동 확인", "NA": "해당 없음", "ERROR": "오류"}
# order of the summary cards and the per-host count columns
STATUS_ORDER = ["FAIL", "MANUAL", "ERROR", "PASS", "NA"]
SEVERITY_KO = {"H": "상", "M": "중", "L": "하"}
RISK_KO = {"L": "낮음", "M": "중간", "H": "높음"}
# suggested procedure shown above each apply-risk group of FAIL items
RISK_PROCEDURE = {
    "L": "묶음 단위로 사전 승인하고, 설정 파일을 백업한 뒤 일괄 적용하고 재점검합니다.",
    "M": "대상별 사용 여부를 확인하고 대표 서버에 먼저 적용해 확인한 뒤 확대합니다. 원복 절차를 준비합니다.",
    "H": "영향 분석과 시험(시험 환경 또는 대표 1대)을 거쳐 작업 시간대·공지·롤백 계획·담당자 입회 아래 단계적으로 적용합니다.",
}
# check sets: written by RoundBird; the KISA guide is the reference, cited as an external reference
GUIDE_REF = {"type": "documentation", "url": "https://www.kisa.or.kr/2060204/form?postSeq=22",
             "comment": "Reference: 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 "
                        "(과학기술정보통신부, 한국인터넷진흥원). Item codes, item names and grades follow this guide."}
GUIDE_NOTE = ("KISA 상세가이드를 참고한 자동 점검 스크립트의 점검 항목 묶음입니다. KISA가 발행·검토·보증한 것이 아니며, "
              "판단 기준 문구는 RoundBird가 작성했습니다.")
# baseline ids written by the checkers -> CycloneDX standard (name, owner, item id prefix, guide reference)
BASELINES = {
    "OPSBOM-KISA-REF-UNIX-2026": {
        "name": "opsbom 자동 점검 항목 - Unix 서버 (KISA 상세가이드 2026 참고)",
        "version": "2026", "owner": "RoundBird Inc.", "prefix": "U-", "guide": True,
    },
    "OPSBOM-X-1": {
        "name": "opsbom 확장 점검 항목",
        "version": "1", "owner": "RoundBird Inc.", "prefix": "X-", "guide": False,
    },
    "OPSBOM-KISA-REF-WIN-2026": {
        "name": "opsbom 자동 점검 항목 - Windows 서버 (KISA 상세가이드 2026 참고)",
        "version": "2026", "owner": "RoundBird Inc.", "prefix": "W-", "guide": True,
    },
    "OPSBOM-KISA-REF-PC-2026": {
        "name": "opsbom 자동 점검 항목 - PC (KISA 상세가이드 2026 참고)",
        "version": "2026", "owner": "RoundBird Inc.", "prefix": "PC-", "guide": True,
    },
}
NOTICE_KO = ("이 보고서는 KISA 상세가이드를 참고한 자동 점검 스크립트(opsbom-posture)의 실행 결과입니다. "
             "KISA 등 어느 기관이 발행·검토·보증한 것이 아니며, 법령·제도상의 취약점 분석·평가나 심사 결과가 아닙니다. "
             "양호·취약은 자동 점검 결과를 뜻하고, 최종 판단은 운영 정책과 환경을 아는 담당자가 내립니다.")
CONFORMANCE_NOTE = "automated check result, not a determination under any law, regulation or evaluation scheme"
# item id prefixes in report order
ID_ORDER = ["U-", "X-", "W-", "PC-"]
ID_RE = re.compile(r"[A-Z][A-Z0-9]*(-[A-Z0-9]+)+")  # item ids are written into HTML attributes
# packs that the BASELINES above describe; items of any other pack get a standard of their own in posture.cdx.json
OFFICIAL_PACKS = ("kisa-2026", "opsbom-x")


def tsv_rows(path):
    """Rows of a catalog TSV file as dicts keyed by its header line; # lines are comments."""
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    head = lines[0].split("\t")
    return [dict(zip(head, l.split("\t"))) for l in lines[1:]]


def load_catalog():
    """Item texts (catalog/kisa-*.tsv), categories and controls (catalog/controls.tsv)."""
    items, cats, controls = {}, {}, {}
    for p in sorted((HERE / "catalog").glob("kisa-*.tsv")):
        for r in tsv_rows(p):
            items[r["id"]] = {"title": r["title_ko"], "criterion": r["criterion_ko"], "note": r["note_ko"],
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


def find_results(paths):
    """results.json files named on the command line or found below the named directories."""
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
    return found


def check_run(d, f):
    """Exit with one line when a result file lacks a field the report reads; summary counts become integers."""
    def bad(what):
        sys.exit(f"{f}: malformed opsbom-posture/1 result ({what})")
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
                or not all(isinstance(x.get(k, ""), str) for k in ("risk", "control", "pack")) \
                or not isinstance(x.get("evidence", []), list) or not all(isinstance(e, str) for e in x.get("evidence", [])) \
                or not isinstance(x.get("refs", {}), dict) \
                or not all(isinstance(v, list) and all(isinstance(r, str) for r in v) for v in x.get("refs", {}).values()):
            bad("results")
    prof = d.get("profiles", [])
    if not isinstance(prof, list) or not all(isinstance(v, str) for v in prof):
        bad("profiles")
    build = d["tool"].get("build", {}) if isinstance(d.get("tool"), dict) else {}
    if not isinstance(build, dict) or not isinstance(build.get("packs", []), list) \
            or not all(isinstance(b, dict) and all(isinstance(b.get(k, ""), str) for k in ("id", "version")) for b in build.get("packs", [])):
        bad("tool")


def load_runs(files):
    """Parsed and checked runs, one per host key (the newest finished run), sorted by host key."""
    runs, seen = [], {}
    for f in files:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            sys.exit(f"cannot read {f}: {e}")
        check_run(d, f)
        bad = [x.get("id") for x in d.get("results", []) if not ID_RE.fullmatch(str(x.get("id", "")))]
        if bad:
            sys.exit(f"{f}: unexpected item id {bad[0]!r}")
        key = d["host"]["key"]
        if key in seen:
            # the newest run of a host wins
            if d["run"]["finished"] <= runs[seen[key]]["run"]["finished"]:
                continue
            runs[seen[key]] = d
        else:
            seen[key] = len(runs)
            runs.append(d)
    return sorted(runs, key=lambda r: r["host"]["key"])


def item_rows(runs, items):
    """Item metadata in id order (U-, X-, W-, PC-), taken from the first run that has each item.

    risk and control come from the result, or from the catalog when the result has no such field.
    """
    meta = {}
    for r in runs:
        for x in r["results"]:
            meta.setdefault(x["id"], dict(x))
    for i, m in meta.items():
        m.setdefault("risk", items.get(i, {}).get("risk", ""))
        m.setdefault("control", items.get(i, {}).get("control", ""))
    def order(s):
        return (next((n for n, pre in enumerate(ID_ORDER) if s.startswith(pre)), len(ID_ORDER)), s)
    return [meta[i] for i in sorted(meta, key=order)]


def refs_text(x):
    """References of a result as "framework: REF, REF; framework: REF" ('' when it has none)."""
    return "; ".join(f"{fw}: {', '.join(v)}" for fw, v in sorted(x.get("refs", {}).items()))


def cell(v):
    """CSV cell: text that a spreadsheet would read as a formula is prefixed with an apostrophe."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def write_csv(out, runs, rows, items):
    """matrix.csv (one row per item, one column per host) and findings.csv (one row per host and item)."""
    hosts = [r["host"]["key"] for r in runs]
    idx = {(r["host"]["key"], x["id"]): x for r in runs for x in r["results"]}
    with open(out / "matrix.csv", "w", encoding="utf-8-sig", errors="replace", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["항목", "중요도", "적용 위험", "점검 항목"] + [cell(h) for h in hosts])
        for m in rows:
            title = items.get(m["id"], {}).get("title") or m["title"]
            w.writerow([cell(m["id"]), cell(SEVERITY_KO.get(m["severity"], m["severity"])), RISK_KO.get(m["risk"], ""), cell(title)]
                       + [STATUS_KO.get(idx.get((h, m["id"]), {}).get("status"), "-") for h in hosts])
    # columns for fields added after release 1.0.0, only when some result has them
    extra = [("profiles", "프로필")] if any(r.get("profiles") for r in runs) else []
    extra += [(k, h) for k, h in (("pack", "점검 묶음"), ("refs", "참조")) if any(k in x for r in runs for x in r["results"])]
    with open(out / "findings.csv", "w", encoding="utf-8-sig", errors="replace", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["서버", "항목", "중요도", "적용 위험", "공통 통제", "점검 항목", "상태", "판정 요약", "판단 기준",
                    "적용 시 유의", "적용 위험 근거"] + [h for _, h in extra])
        for r in runs:
            for x in r["results"]:
                c = items.get(x["id"], {})
                risk = x.get("risk") or c.get("risk", "")
                more = {"profiles": ", ".join(r.get("profiles", [])), "pack": x.get("pack", ""), "refs": refs_text(x)}
                w.writerow([cell(v) for v in (
                    r["host"]["key"], x["id"], SEVERITY_KO.get(x["severity"], x["severity"]), RISK_KO.get(risk, ""),
                    x.get("control") or c.get("control", ""), c.get("title") or x["title"],
                    STATUS_KO.get(x["status"], x["status"]), x["summary"], c.get("criterion", ""), c.get("note", ""),
                    c.get("risk_reason", ""))] + [cell(more[k]) for k, _ in extra])


CSS = """
:root{--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--bg:#fff;--sub:#f6f8fa;
--fail:#cf222e;--manual:#9a6700;--pass:#1a7f37;--na:#818b98;--error:#8250df}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.6 "Pretendard","Apple SD Gothic Neo","Malgun Gothic",system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:40px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:24px 0 6px}.muted{color:var(--muted)}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:var(--sub);font-weight:600}.num{text-align:right}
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


def write_html(out, runs, rows, items, cats, title):
    """report.html: summary, FAIL items grouped by apply risk, hosts, matrix and evidence per item."""
    e = html.escape
    hosts = [r["host"]["key"] for r in runs]
    idx = {(r["host"]["key"], x["id"]): x for r in runs for x in r["results"]}
    total = {s: sum(r["summary"].get(s, 0) for r in runs) for s in STATUS_ORDER}
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    p = [f'<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
         f'<title>{e(title)}</title><style>{CSS}</style></head><body><main>',
         f'<h1>{e(title)}</h1><p class="muted">서버 {len(runs)}대 · 점검 항목 {len(rows)}개 · 작성 {now} · opsbom-posture {TOOL_VERSION}</p>',
         f'<p class="muted">{e(NOTICE_KO)}</p>']

    # summary
    p.append('<h2>요약</h2><div class="cards">')
    for s in STATUS_ORDER:
        p.append(f'<div class="card">{badge(s)}<b>{total[s]}</b></div>')
    p.append('</div>')
    worst = []
    for m in rows:
        n = sum(1 for h in hosts if idx.get((h, m["id"]), {}).get("status") == "FAIL")
        if n:
            worst.append((-{"H": 3, "M": 2, "L": 1}.get(m["severity"], 0), -n, m["id"], m, n))
    if worst:
        p.append('<h3>취약 판정 항목 (중요도, 해당 서버 수 순)</h3><table><tr><th>항목</th><th>중요도</th><th>적용 위험</th><th>점검 항목</th><th class="num">취약 서버</th></tr>')
        for _, _, iid, m, n in sorted(worst):
            t = items.get(iid, {}).get("title") or m["title"]
            p.append(f'<tr><td><a href="#{iid}">{iid}</a></td><td>{SEVERITY_KO.get(m["severity"], "")}</td><td>{RISK_KO.get(m["risk"], "")}</td><td>{e(t)}</td><td class="num">{n} / {len(hosts)}</td></tr>')
        p.append('</table>')

    # apply bundles: failing items grouped by the operational risk of their fix
    p.append('<h2>적용 묶음</h2><p class="muted">취약 항목을 조치 적용 시 기존 앱·서비스에 미칠 영향(적용 위험)으로 나눈 묶음입니다. '
             '적용 위험은 가이드의 중요도와 별개의 축이며, 설정 강화 항목을 운영 영향에 따라 단계로 나누는 일반적인 관행과 NIST SP 800-128 §3.2.2, '
             'NIST SP 800-53 Rev.5 CM-3(2)·CM-4·SI-2를 참고해 정의한 자체 분류입니다.</p>')
    for rk in ("L", "M", "H"):
        tier = [(-{"H": 3, "M": 2, "L": 1}.get(m["severity"], 0), m["id"], m, n) for (_, _, _, m, n) in worst if m["risk"] == rk]
        p.append(f'<h3>적용 위험 {RISK_KO[rk]} ({len(tier)}개 항목)</h3><p>{RISK_PROCEDURE[rk]}</p>')
        if not tier:
            p.append('<p class="muted">해당 취약 항목이 없습니다.</p>')
            continue
        p.append('<table><tr><th>항목</th><th>중요도</th><th>점검 항목</th><th>적용 시 영향</th><th class="num">취약 서버</th></tr>')
        for _, iid, m, n in sorted(tier):
            c = items.get(iid, {})
            p.append(f'<tr><td><a href="#{iid}">{iid}</a></td><td>{SEVERITY_KO.get(m["severity"], "")}</td><td>{e(c.get("title") or m["title"])}</td>'
                     f'<td>{e(c.get("risk_reason", ""))}</td><td class="num">{n} / {len(hosts)}</td></tr>')
        p.append('</table>')

    # hosts
    # the profile column appears only when some run was restricted with --profile
    show_prof = any(r.get("profiles") for r in runs)
    p.append('<h2>점검 대상</h2><div class="scroll"><table><tr><th>서버</th><th>운영체제</th><th>환경</th><th>권한</th><th>범위</th><th>점검 시각(UTC)</th>'
             + ('<th>프로필</th>' if show_prof else '') + "".join(f"<th>{STATUS_KO[s]}</th>" for s in STATUS_ORDER) + '</tr>')
    for r in runs:
        h, run = r["host"], r["run"]
        p.append(f'<tr><td>{e(h["key"])}</td><td>{e(h["osName"])}</td><td>{e(h["platform"])}</td>'
                 f'<td>{("관리자" if h["osFamily"] == "windows" else "root") if h["root"] else "일반 사용자"}</td><td>{"전체" if run["mode"] == "full" else "시스템 디렉터리"}</td>'
                 f'<td>{e(run["finished"])}</td>' + (f'<td>{e(", ".join(r.get("profiles", [])) or "-")}</td>' if show_prof else '')
                 + "".join(f'<td class="num">{r["summary"].get(s, 0)}</td>' for s in STATUS_ORDER) + '</tr>')
    p.append('</table></div>')
    if any(not r["host"]["root"] for r in runs):
        p.append('<p class="muted">일반 사용자 권한으로 점검한 서버는 root(Windows는 관리자) 권한이 필요한 항목이 수동 확인으로 표시됩니다.</p>')
    if any(r["host"].get("domainJoined") for r in runs):
        p.append('<p class="muted">도메인에 가입된 Windows 서버는 그룹 정책이 로컬 설정보다 우선하므로, 조치는 그룹 정책에서 해야 합니다.</p>')

    # matrix
    p.append('<h2>서버별 판정</h2><div class="scroll"><table><tr><th>항목</th><th>중요도</th><th>적용 위험</th><th>점검 항목</th>'
             + "".join(f"<th>{e(h)}</th>" for h in hosts) + '</tr>')
    for m in rows:
        t = items.get(m["id"], {}).get("title") or m["title"]
        p.append(f'<tr><td><a href="#{m["id"]}">{m["id"]}</a></td><td>{SEVERITY_KO.get(m["severity"], "")}</td><td>{RISK_KO.get(m["risk"], "")}</td><td>{e(t)}</td>'
                 + "".join(f'<td class="m">{badge(idx[(h, m["id"])]["status"]) if (h, m["id"]) in idx else "-"}</td>' for h in hosts) + '</tr>')
    p.append('</table></div>')

    # details
    p.append('<h2>항목별 상세</h2>')
    current = None
    for m in rows:
        cat = cats.get(m["category"], m["category"])
        if cat != current:
            p.append(f'<h3>{e(cat)}</h3>')
            current = cat
        c = items.get(m["id"], {})
        p.append(f'<div class="item" id="{m["id"]}"><b>{m["id"]} {e(c.get("title") or m["title"])}</b> '
                 f'<span class="muted">(중요도 {SEVERITY_KO.get(m["severity"], "")}, 적용 위험 {RISK_KO.get(m["risk"], "")}, 공통 통제 {e(m["control"])})</span>')
        if c.get("criterion"):
            p.append(f'<div>판단 기준: {e(c["criterion"])}</div>')
        if c.get("note"):
            p.append(f'<div class="muted">적용 시 유의: {e(c["note"])}</div>')
        if c.get("risk_reason"):
            p.append(f'<div class="muted">적용 시 영향: {e(c["risk_reason"])}</div>')
        if m.get("policy"):
            p.append('<div class="muted">기술 점검 결과와 함께 운영 정책 확인(인터뷰)이 필요한 항목입니다.</div>')
        if m.get("pack") or m.get("refs"):
            p.append('<div class="muted">' + " · ".join(([f'점검 묶음 {e(m["pack"])}'] if m.get("pack") else [])
                                                        + ([f'참조 {e(refs_text(m))}'] if m.get("refs") else [])) + '</div>')
        for h in hosts:
            x = idx.get((h, m["id"]))
            if not x:
                continue
            ev = "\n".join(x.get("evidence", []))
            p.append(f'<details><summary>{badge(x["status"])} {e(h)} · {e(x["summary"])}</summary>'
                     + (f'<pre>{e(ev)}</pre>' if ev else '') + '</details>')
        p.append('</div>')
    p.append('<p class="muted">표시 기준: 양호=점검 기준에 맞는 설정을 확인함, 취약=점검 기준과 다른 설정을 확인함, '
             '수동 확인=자동으로 정하지 못했거나 담당자 확인이 필요함, 해당 없음=해당 서비스를 쓰지 않음. '
             '항목 U-01~U-67, W-01~W-64, PC-01~PC-18의 코드·항목 이름·중요도는 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」'
             '(과학기술정보통신부·한국인터넷진흥원)를 따르고, 판단 기준과 유의 사항 문구는 RoundBird가 작성했습니다. '
             '적용 위험(낮음·중간·높음)은 조치 적용 시 운영 영향에 대한 자체 분류입니다.</p>')
    p.append(f'<p class="muted">{e(NOTICE_KO)}</p>')
    p.append('</main></body></html>')
    (out / "report.html").write_text("\n".join(p), encoding="utf-8", errors="replace")


def write_cdx(out, runs, rows, items, controls):
    """CycloneDX 1.7: baseline and common controls as definitions.standards, host results as declarations."""
    used = {x.get("baseline", {}).get("id") for x in runs} | {x.get("baseline", {}).get("extension") for x in runs}
    standards = []

    def req(m):
        """Requirement of one item; pack and references (fields added after release 1.0.0) as properties when present."""
        props = [{"name": "hexamind:posture:control", "value": m["control"]},
                 {"name": "hexamind:posture:applyRisk", "value": m["risk"]}]
        if m.get("pack"):
            props.append({"name": "hexamind:posture:pack", "value": m["pack"]})
        for fw, refs in sorted(m.get("refs", {}).items()):
            props += [{"name": f"hexamind:posture:ref:{fw}", "value": ref} for ref in refs]
        return {"bom-ref": f"req:{m['id']}", "identifier": m["id"], "title": items.get(m["id"], {}).get("title") or m["title"],
                **({"text": items[m["id"]]["criterion"]} if items.get(m["id"], {}).get("criterion") else {}), "properties": props}

    covered = set()
    for sid, b in BASELINES.items():
        if sid not in used:
            continue
        mine = [m for m in rows if m["id"].startswith(b["prefix"]) and m.get("pack", OFFICIAL_PACKS[0]) in OFFICIAL_PACKS]
        covered |= {m["id"] for m in mine}
        std = {"bom-ref": f"std:{sid}", "name": b["name"], "version": b["version"], "owner": b["owner"], "requirements": [req(m) for m in mine]}
        if b["guide"]:
            std["description"] = GUIDE_NOTE
            std["externalReferences"] = [GUIDE_REF]
        standards.append(std)
    # items that no baseline above covers (other packs): one standard per pack, version from tool.build when known
    versions = {b.get("id"): b.get("version") for r in runs if isinstance(r.get("tool"), dict)
                for b in r["tool"].get("build", {}).get("packs", [])}
    others = {}
    for m in rows:
        if m["id"] not in covered:
            others.setdefault(m.get("pack", "unknown"), []).append(m)
    for pack, ms in sorted(others.items()):
        std = {"bom-ref": f"std:pack:{pack}", "name": f"opsbom-posture 점검 묶음 {pack}", "requirements": [req(m) for m in ms]}
        if versions.get(pack):
            std["version"] = versions[pack]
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
                           + ([{"name": "hexamind:posture:profiles", "value": ",".join(r["profiles"])}] if r.get("profiles") else [])})
        amap = []
        for x in r["results"]:
            cref, eref = f"claim:{h['key']}:{x['id']}", f"evidence:{h['key']}:{x['id']}"
            ev = {"bom-ref": eref, "description": f"opsbom-posture automated check {x['id']}", "created": r["run"]["finished"]}
            if x.get("evidence"):
                ev["data"] = [{"name": "evidence", "contents": {"attachment": {"contentType": "text/plain", "content": "\n".join(x["evidence"])}}}]
            evidence.append(ev)
            claims.append({"bom-ref": cref, "target": href, "predicate": x["summary"], "evidence": [eref]})
            entry = {"requirement": f"req:{x['id']}"}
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
    ap.add_argument("results", nargs="+")
    ap.add_argument("-o", "--out")
    ap.add_argument("--title", default="서버 보안 점검 결과")
    ap.add_argument("--cdx", action="store_true")
    a = ap.parse_args()
    os.umask(0o077)  # report files hold host evidence: owner only
    out = pathlib.Path(a.out or f"posture-report-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
    if out.exists():
        sys.exit(f"output directory already exists: {out}")
    runs = load_runs(find_results(a.results))
    items, cats, controls = load_catalog()
    rows = item_rows(runs, items)
    try:
        out.mkdir(parents=True, mode=0o700)
        write_csv(out, runs, rows, items)
        write_html(out, runs, rows, items, cats, a.title)
        if a.cdx:
            write_cdx(out, runs, rows, items, controls)
    except OSError as e:
        sys.exit(f"cannot write the report to {out}: {e}")
    print(f"{len(runs)} hosts, {len(rows)} items -> {out}")


if __name__ == "__main__":
    main()
