#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
"""Validate one results.json of posture_check.sh or posture_check.ps1.

Checks: schema shape (schema/posture-result.schema.json contract, without a schema library),
every catalog item present exactly once, no ERROR status, expected statuses, and that planted
secrets or masked addresses do not appear anywhere in the output directory.

Usage: validate_results.py OUT_DIR --catalog IDS_FILE [--expect FILE --family TAG[,TAG...]]
                           [--forbid STRING ...] [--require STRING ...] [--require-json STRING ...] [--only IDS]
--catalog IDS_FILE: tab-separated lines with the item id first, such as the output of --list.
--only IDS: only these comma-separated items are expected, in the item set and in the expect file.
--expect FILE: lines "ID STATUS [TAG]"; a line with a TAG applies only when TAG is one of --family.
--forbid / --require STRING: STRING must not / must appear in the text of the files in OUT_DIR (results.json
as written, so with JSON escapes).
--require-json STRING: a decoded summary or evidence line of results.json starts with STRING.
Exit 0 when every check passes, 1 otherwise. Prints one line per failed check.
"""
import argparse
import json
import pathlib
import re
import sys

STATUSES = {"PASS", "FAIL", "MANUAL", "NA", "ERROR"}
ID_RE = re.compile(r"^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$")
PACK_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


def no_duplicates(pairs):
    """object_pairs_hook for json.loads that rejects an object with a repeated key."""
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError(f"duplicate key in an object: {keys}")
    return dict(pairs)


def shape_errors(d):
    """Differences of a parsed results.json from the result contract, as messages."""
    errs = []

    def need(obj, key, typ, where):
        if key not in obj:
            errs.append(f"{where}.{key} missing")
            return None
        if not isinstance(obj[key], typ):
            errs.append(f"{where}.{key} has type {type(obj[key]).__name__}")
            return None
        return obj[key]

    if d.get("schema") != "opsbom-posture/1":
        errs.append("schema is not opsbom-posture/1")
    tool = need(d, "tool", dict, "$") or {}
    need(tool, "name", str, "tool"); need(tool, "version", str, "tool")
    # fields added after release 1.0.0 are optional; when present they must have their type
    if "build" in tool:
        b = tool["build"] if isinstance(tool["build"], dict) else {}
        if not isinstance(b.get("official"), bool) or not isinstance(b.get("packs"), list) or not all(
                isinstance(x, dict) and PACK_RE.match(str(x.get("id", ""))) and re.fullmatch(r"[0-9a-f]{64}", str(x.get("sha256", "")))
                and x.get("kind") in ("baseline", "advisory") and isinstance(x.get("version"), str) for x in b.get("packs", [])):
            errs.append("tool.build malformed")
    if "profiles" in d and (not isinstance(d["profiles"], list) or not all(isinstance(p, str) and PACK_RE.match(p) for p in d["profiles"])):
        errs.append("profiles malformed")
    base = need(d, "baseline", dict, "$") or {}
    need(base, "id", str, "baseline")
    if base.get("id") not in ("OPSBOM-KISA-REF-UNIX-2026", "OPSBOM-KISA-REF-WIN-2026", "OPSBOM-KISA-REF-PC-2026"):
        errs.append(f"baseline.id unexpected: {base.get('id')}")
    host = need(d, "host", dict, "$") or {}
    for k in ("key", "osId", "osVersion", "osName", "osFamily", "kernel", "arch", "platform"):
        need(host, k, str, "host")
    for k in ("keyIsAssetId", "root"):
        need(host, k, bool, "host")
    if host.get("osFamily") not in ("debian", "rhel", "windows", "other"):
        errs.append("host.osFamily not in debian/rhel/windows/other")
    if "domainJoined" in host and not isinstance(host["domainJoined"], bool):
        errs.append("host.domainJoined not a boolean")
    if host.get("platform") not in ("container", "ec2", "vm", "physical", "unknown"):
        errs.append("host.platform not recognised")
    run = need(d, "run", dict, "$") or {}
    for k in ("started", "finished"):
        v = need(run, k, str, "run")
        if v is not None and not TS_RE.match(v):
            errs.append(f"run.{k} not a UTC timestamp")
    if run.get("mode") not in ("quick", "full"):
        errs.append("run.mode not quick/full")
    for k in ("severity", "risk"):
        if not isinstance(run.get(k), str):
            errs.append(f"run.{k} missing")
    summ = need(d, "summary", dict, "$") or {}
    if set(summ) != STATUSES:
        errs.append("summary keys are not the five statuses")
    results = need(d, "results", list, "$") or []
    counts = {s: 0 for s in STATUSES}
    for i, r in enumerate(results):
        w = f"results[{i}]"
        if not isinstance(r, dict):
            errs.append(f"{w} not an object"); continue
        for k in ("id", "severity", "category", "control", "risk", "title", "status", "summary"):
            need(r, k, str, w)
        need(r, "policy", bool, w); need(r, "durationMs", int, w)
        ev = need(r, "evidence", list, w) or []
        if any(not isinstance(e, str) for e in ev):
            errs.append(f"{w}.evidence has a non-string entry")
        # schema limits: 201 entries (200 lines and the omission marker), 300 characters each
        if len(ev) > 201:
            errs.append(f"{w}.evidence has {len(ev)} entries (more than 201)")
        if any(isinstance(e, str) and len(e) > 300 for e in ev):
            errs.append(f"{w}.evidence has an entry longer than 300 characters")
        if not ID_RE.match(r.get("id", "")):
            errs.append(f"{w}.id malformed")
        if "pack" in r and not (isinstance(r["pack"], str) and PACK_RE.match(r["pack"])):
            errs.append(f"{w}.pack malformed")
        if "refs" in r and not (isinstance(r["refs"], dict) and r["refs"] and all(
                PACK_RE.match(k) and isinstance(v, list) and v and all(isinstance(x, str) for x in v) for k, v in r["refs"].items())):
            errs.append(f"{w}.refs malformed")
        if r.get("severity") not in ("H", "M", "L"):
            errs.append(f"{w}.severity not H/M/L")
        if r.get("risk") not in ("L", "M", "H"):
            errs.append(f"{w}.risk not L/M/H")
        if r.get("status") not in STATUSES:
            errs.append(f"{w}.status invalid")
        else:
            counts[r["status"]] += 1
    if all(isinstance(summ.get(s), int) for s in STATUSES) and counts != {s: summ[s] for s in STATUSES}:
        errs.append(f"summary {summ} does not match results {counts}")
    return errs


def main():
    """Run every check on OUT_DIR; return 0 when all pass, 1 otherwise."""
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--catalog", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--expect")
    ap.add_argument("--family", default="debian")
    ap.add_argument("--forbid", action="append", default=[])
    ap.add_argument("--require", action="append", default=[])
    ap.add_argument("--require-json", action="append", default=[])
    a = ap.parse_args()

    out = pathlib.Path(a.out_dir)
    fails = []
    try:
        data = json.loads((out / "results.json").read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
    except Exception as e:  # noqa: BLE001 - report any parse failure as a test failure
        print(f"FAIL results.json unreadable: {e}")
        return 1
    fails += shape_errors(data)

    catalog = [l.split("\t")[0] for l in pathlib.Path(a.catalog).read_text().splitlines() if l.strip()]
    wanted = [i for i in catalog if not a.only or i in a.only.split(",")]
    got = [r.get("id") for r in data.get("results", [])]
    if sorted(got) != sorted(wanted):
        fails.append(f"item set differs: missing {sorted(set(wanted) - set(got))}, extra {sorted(set(got) - set(wanted))}")
    if len(got) != len(set(got)):
        fails.append("duplicate item ids")
    by_id = {r.get("id"): r for r in data.get("results", [])}
    for r in data.get("results", []):
        if r.get("status") == "ERROR":
            fails.append(f"{r['id']} ERROR: {r.get('summary')}")

    if a.expect:
        for line in pathlib.Path(a.expect).read_text().splitlines():
            line = line.split("#", 1)[0].split()
            if not line:
                continue
            iid, st = line[0], line[1]
            if len(line) > 2 and line[2] not in a.family.split(","):
                continue
            if a.only and iid not in a.only.split(","):
                continue
            r = by_id.get(iid)
            if r is None:
                fails.append(f"{iid} expected {st}, item missing")
            elif r["status"] != st:
                fails.append(f"{iid} expected {st}, got {r['status']}: {r['summary']}")

    blob = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in out.iterdir() if p.is_file())
    for s in a.forbid:
        if s in blob:
            fails.append(f"forbidden string present in output: {s!r}")
    for s in a.require:
        if s not in blob:
            fails.append(f"required string absent from output: {s!r}")
    decoded = "\n".join([str(r.get("summary", "")) for r in data.get("results", [])]
                        + [str(e) for r in data.get("results", []) for e in r.get("evidence", [])])
    for s in a.require_json:
        if s not in decoded.split("\n") and not any(line.startswith(s) for line in decoded.split("\n")):
            fails.append(f"required evidence line absent from results.json: {s!r}")

    for f in fails:
        print(f"FAIL {f}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
