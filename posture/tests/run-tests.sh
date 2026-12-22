#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Container test suite for posture_check.sh. Every scenario runs in a fresh throwaway container.
#   readonly-root   root run (quick and --full): container filesystem changes only under the output dirs
#   readonly-user   non-root run: same guarantee, items needing root fall back to MANUAL (no ERROR)
#   weak            fixtures/weak.sh then expect/weak.expect; planted secrets and addresses absent. weak also
#                   plants logging rules with a database password (absent from the output) and a path of
#                   multi-byte characters cut at the evidence limit (results.json stays valid UTF-8); credentials
#                   on continuation lines of a logging rule, a group password and FIFOs in a home are not recorded
#                   or opened; a file name with & and | is recorded as it is
#   keep-addresses  weak host with --keep-addresses: the planted address appears (masking is the only filter)
#   harden          fixtures/harden.sh then expect/harden.expect; then a non-root run of the items that need root
#                   to read other accounts' files, spools, the whole filesystem or a service configuration
#                   (expect/harden-user.expect: MANUAL where the root run gives PASS)
#   effective       per step of fixtures/effective.sh (order, forms, cond, pwq-dir, pwq-root, pwq-unknown, pwq-abort,
#                   pwq-junk, pwq-enforcing, pwq-cont, pwq-optional, pwq-bracket, crack, crack-root, crack-args, utmp-member, utmp-dup, utmp-acl, utmp-nss,
#                   home-links, home-dir-link, ssh-lport, ssh-idle, ssh-cmdport; upg on debian; pwq-mixed and crack-mixed
#                   on rhel), in a fresh container after
#                   fixtures/harden.sh: a value written in one place and overridden in another, or in a place that the
#                   installed library may not read, gives the status of expect/effective.expect for the items of the
#                   step (effective_ids), and the run changes nothing outside its output directory. pwq-dir, pwq-root,
#                   pwq-abort and pwq-enforcing also pass the tag <step>-read or <step>-unread (pwq_reads)
#   selection       --severity H --risk low runs exactly the 13 matching items and records the selection
#   no-time-limit   the script piped to bash (no file to re-execute, so no time limit): U-15 U-23 U-25 are MANUAL
#   guards          fixtures/guards.sh breaks an input or a tool (package lists, journald and its drop-in order, dockerd -H, PAM keyboard-interactive,
#                   exiqgrep, stat, unreadable /etc/passwd and /etc/group, find without -nouser, no find, hostile
#                   start-up, sshd and rsyslog files that end MANUAL within the time limit): expect/guards.expect;
#                   in a fresh container, shell options and variables of the caller's environment (SHELLOPTS, BASHOPTS,
#                   GLOBIGNORE, POSIXLY_CORRECT, BASH_ENV) change no result and BASH_ENV is not sourced by the items;
#                   in a fresh container, a home directory that root without CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH
#                   cannot enter or list (setpriv, as a network home that maps root to an unprivileged user) gives
#                   MANUAL in U-14, U-24, U-27 and X-04 where a root run gives FAIL
#   output-dir      as root a parent directory writable by another user is refused; an output directory renamed and
#                   replaced by a symbolic link during the run still receives the results (nothing written through the link)
#   mask-hostname   --mask-hostname makes no name lookup (hostname -f is not called) and masks names from /etc/hosts
# Unit: address masking, helper functions (tests/unit-helpers.sh), catalog consistency, checkers built from
# their fragments and packs, profiles, pack list, flags and the added result fields (tests/unit-build.sh), the
# pack tool and its static pack checks (tests/unit-posturectl.sh), selection and option parsing, report escaping
# and file modes, the report over the synthetic results of tests/data/ (builds, packs, schema patterns), the
# result validator self-test (tests/validate_results.py --self-test), wording sweep (tests/wording_sweep.py).
# Host isolation (skipped with SKIP_HOST=1): the checker runs on this machine as the current user (read-only,
# output in a temporary directory) to show that a service process inside a container is not a host service.
# Last, the report over every host collected above.
#
# Usage: bash tests/run-tests.sh [base-image ...]
#   default images: ubuntu:20.04 ubuntu:22.04 ubuntu:24.04 rockylinux:9 amazonlinux:2 amazonlinux:2023
#   (each name is built from a base pinned by digest, see pinned_ref; an image posture-test:<name> that
#   already exists is reused)
#   KEEP_FAILED=1 keeps the container of a failed scenario for inspection
#   SKIP_HOST=1   skips the host isolation scenario (the only one that runs the checker outside a container)
#   POSTURE_NODE_MODULES=DIR  node_modules with ajv, ajv-formats and @cyclonedx/cyclonedx-library; without it
#                   (or without node) the two schema checks are reported as SKIPPED and counted
#   POSTURE_CHECK_SH=FILE  checker file to test (default posture_check.sh; used to show that a test fails
#                   on an older copy)
#   REPORT_COPY=DIR  copy of the generated report
# Needs docker and python3. Builds images posture-test:<image> once (package install needs network).
# Containers are named pt-<time>-<random> and removed after each scenario.
# Output: one line per scenario, then "passed N, failed N, skipped N". Exit: 0 when nothing failed, 1 otherwise.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
CHECK="${POSTURE_CHECK_SH:-$ROOT/posture_check.sh}"
IMAGES=("$@"); [ ${#IMAGES[@]} -gt 0 ] || IMAGES=(ubuntu:20.04 ubuntu:22.04 ubuntu:24.04 rockylinux:9 amazonlinux:2 amazonlinux:2023)
WORK="$(mktemp -d -t posture-test.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
PASSED=0; FAILED=0; SKIPPED=0; FAILURES=""
CATALOG="$WORK/catalog.tsv"; bash "$CHECK" --list > "$CATALOG"
BASH42="bash:4.2@sha256:7390140b4332aba874476b726202722c28f14bf49cd6d8678ba258421aec5bd8"
FORBID=(--forbid 'PLANTED.MD5.HASH' --forbid 'PLANTEDSHADOWHASH' --forbid 'S3cretCommunity99!' --forbid 'PLANTEDKEYMATERIAL' --forbid 'PLANTEDRSYSLOGPW'
        --forbid 'PLANTEDGROUPHASH' --forbid 'PLANTEDBEARERTOKEN' --forbid 'PLANTEDURLPW')
HARDEN_USER_IDS="U-14,U-15,U-23,U-24,U-25,U-37,U-51,U-59,U-67,X-04"
MB_PATH=$'/opt/a\355\225\234\355\225\234\355\225\234'   # start of the multi-byte path planted by fixtures/weak.sh

# pinned_ref NAME - base image by digest; another name is used as given
pinned_ref() {
  case "$1" in
    ubuntu:20.04) echo "ubuntu@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214" ;;
    ubuntu:22.04) echo "ubuntu@sha256:829f6df217bcbae2b371026e81711d1a787c61b2967ad09d015063663ebafbf7" ;;
    ubuntu:24.04) echo "ubuntu@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55" ;;
    rockylinux:9) echo "rockylinux@sha256:d7be1c094cc5845ee815d4632fe377514ee6ebcf8efaed6892889657e5ddaaa6" ;;
    amazonlinux:2) echo "amazonlinux@sha256:293be9f3ba723747bc49dcc2b499b6ae5185400ca4bb150530ba1d821dca4b9f" ;;
    amazonlinux:2023) echo "amazonlinux@sha256:3ccfbe800f864982b0a4e124a614b2382518cbd04b3c1cd35202bd46f392675b" ;;
    *) echo "$1" ;;
  esac
}

# effective_ids STEP FAMILY - items that a step of fixtures/effective.sh changes on that family (postfix runs on debian)
effective_ids() {
  case "$1:$2" in
    order:debian) echo U-01,U-12,U-30,U-48,U-62,U-66 ;;
    order:*) echo U-01,U-12,U-30,U-62,U-66 ;;
    forms:debian) echo U-01,U-12,U-30,U-62,U-66 ;;
    forms:*) echo U-01,U-12,U-30,U-66 ;;
    cond:*) echo U-01,U-12,U-30,U-53,U-62,U-66 ;;
    upg:debian) echo U-12,U-30 ;;
    pwq-dir:*|pwq-root:*|pwq-unknown:*|pwq-abort:*|pwq-junk:*|pwq-enforcing:*|pwq-mixed:rhel|pwq-cont:*|pwq-optional:*|pwq-bracket:*|crack:*|crack-root:*|crack-args:*|crack-mixed:rhel) echo U-02 ;;
    utmp-member:*|utmp-dup:*|utmp-acl:*|utmp-nss:*) echo U-67 ;;
    home-links:*) echo U-24,X-04 ;;
    home-dir-link:*) echo X-04 ;;
    ssh-lport:*|ssh-idle:*|ssh-cmdport:*) echo X-03 ;;
  esac
}

# pwq_reads CONTAINER STEP - read when the libpwquality package of the container applies what the step writes
# (pwq-dir, pwq-abort: pwquality.conf.d, from 1.3.0 on; pwq-root: enforce_for_root in pwquality.conf, from 1.4.2 on;
# pwq-enforcing: the setting enforcing, from 1.4.0 on), unread when it does not, unknown when the version cannot be
# queried (the package database is read as uid 65534)
pwq_reads() {
  local v min=1.3.0
  [ "$2" = pwq-root ] && min=1.4.2
  [ "$2" = pwq-enforcing ] && min=1.4.0
  v="$(docker exec -u 65534 "$1" sh -c 'dpkg-query -W -f "\${Version}" libpwquality1 2>/dev/null || rpm -q --qf "%{VERSION}" libpwquality 2>/dev/null')"
  v="${v#*:}"; v="${v%%-*}"
  case "$v" in [0-9]*.[0-9]*) ;; *) echo unknown; return ;; esac
  if [ "$(printf '%s\n' "$min" "$v" | sort -V | head -n1)" = "$min" ]; then echo read; else echo unread; fi
}

# build_image BASE - prints the tag of the test image (built once with the services the items look at),
# or BUILD-FAILED
build_image() {
  local base="$1" tag="posture-test:${1//[:\/]/-}" d="$WORK/build-${1//[:\/]/-}"
  if docker image inspect "$tag" >/dev/null 2>&1; then echo "$tag"; return; fi
  mkdir -p "$d"
  case "$base" in
    ubuntu:*|debian:*) cat > "$d/Dockerfile" <<EOF
FROM $(pinned_ref "$base")
ENV DEBIAN_FRONTEND=noninteractive
RUN echo 'postfix postfix/main_mailer_type select Local only' | debconf-set-selections \\
 && echo 'postfix postfix/mailname string posture.test' | debconf-set-selections \\
 && apt-get update -q \\
 && apt-get install -y -q --no-install-recommends openssh-server vsftpd snmpd cron rsyslog sudo \\
      libpam-pwquality postfix bind9 netbase procps ssl-cert \\
 && (id -u tester >/dev/null 2>&1 || useradd -m -u 1500 -s /bin/bash tester)
EOF
    ;;
    *) cat > "$d/Dockerfile" <<EOF
FROM $(pinned_ref "$base")
RUN PM=\$(command -v dnf || command -v yum) \\
 && \$PM install -y -q openssh-server vsftpd net-snmp cronie rsyslog sudo procps-ng libpwquality \\
      passwd shadow-utils findutils util-linux tar \\
 && (\$PM install -y -q authselect >/dev/null 2>&1 && (authselect select minimal --force >/dev/null 2>&1 || authselect select sssd --force >/dev/null 2>&1) || true) \\
 && useradd -m -u 1500 -s /bin/bash tester && \$PM clean all
EOF
    ;;
  esac
  docker build -q -t "$tag" "$d" >/dev/null || { echo "BUILD-FAILED"; return; }
  echo "$tag"
}

new_ctr() { # image -> container name (sleeping, copy of the checker inside)
  local c; c="pt-$(date +%s%N | tail -c 9)-$RANDOM"
  docker run -d --name "$c" "$1" sleep 3600 >/dev/null || return 1
  docker cp "$CHECK" "$c:/opt/posture_check.sh" >/dev/null
  docker cp "$HERE/fixtures" "$c:/opt/fixtures" >/dev/null
  # docker cp keeps the host uid; make the copies root-owned so they are not "files without an owner"
  docker exec "$c" chown -R 0:0 /opt/posture_check.sh /opt/fixtures
  echo "$c"
}
finish() { # container scenario-ok
  if [ "$2" = 0 ] && [ "${KEEP_FAILED:-0}" = 1 ]; then echo "  kept container $1"; return; fi
  docker rm -f "$1" >/dev/null 2>&1
}
record() { # name rc details
  if [ "$2" = 0 ]; then PASSED=$((PASSED+1)); printf '  ok    %s\n' "$1"
  else FAILED=$((FAILED+1)); printf '  FAIL  %s\n%s\n' "$1" "$3" | sed '2,$s/^/        /'; FAILURES="$FAILURES $1"; fi
}
# fetch CONTAINER PATH - copy an output directory to $WORK/out; keep NAME - collect its results.json for the report
fetch() { rm -rf "$WORK/out"; docker cp "$1:$2" "$WORK/out" >/dev/null 2>&1; }
keep() { mkdir -p "$WORK/collected/$1"; cp "$WORK/out/results.json" "$WORK/collected/$1/" 2>/dev/null; }
# family CONTAINER - debian or rhel, the --family tag of the expect files
family() { docker exec "$1" sh -c 'command -v apt-get >/dev/null 2>&1 && echo debian || echo rhel'; }
# changes outside the allowed prefixes since the snapshot
diff_outside() { # container snapshot allowed-prefix...
  local c="$1" snap="$2"; shift 2
  docker diff "$c" | sort > "$WORK/after"
  comm -13 "$snap" "$WORK/after" | awk '{print $2}' | while read -r p; do
    ok=0
    for a in "$@"; do
      case "$p" in "$a"|"$a"/*) ok=1 ;; esac      # inside an output directory
      case "$a/" in "$p"/*) ok=1 ;; esac          # a parent directory of an output directory
    done
    [ "$p" = / ] && ok=1
    [ "$ok" = 1 ] || echo "$p"
  done
}

echo "== unit"
v="$(bash "$HERE/unit-mask.sh")"; record "address masking" $? "$v"
v="$(POSTURE_CHECK_SH="$CHECK" bash "$HERE/unit-helpers.sh")"; record "helper functions (cgroups, port owners, sshd Include, redaction, conf, firewall rules, evidence limit)" $? "$v"
# bash 4.2, the oldest supported version: an Include without a match, without an argument and of / leaves an empty array
docker pull -q "$BASH42" >/dev/null
v="$(docker run --rm --network none -v "$CHECK:/c.sh:ro" "$BASH42" bash -c '
  fn() { awk -v n="$1() {" "index(\$0, n) == 1 { print; if (\$0 ~ /}[[:space:]]*\$/) exit; p = 1; next } p { print; if (\$0 ~ /^}/) exit }" /c.sh; }
  set -u; for f in sys_path glob_list sshd_lines sshd_walk; do eval "$(fn $f)"; done
  printf "Include /etc/none/*.conf\nInclude\nInclude /\nUseDNS no\n" > /tmp/c
  glob_list "/etc/none/*.conf" 64 || echo "status $?"; sshd_lines /tmp/c | cut -f4 | tail -n 1' 2>&1)"
rc=1; [ "$v" = "UseDNS no" ] && rc=0; record "bash 4.2: patterns without a match" "$rc" "$v"
v="$(python3 -I "$ROOT/tools/build_catalog.py" --check)"; record "catalog consistency (TSV, controls, generated blocks)" $? "$v"
v="$(bash "$HERE/unit-build.sh" --keep "$WORK/unit-results")"; record "checkers built from packs (tools/build_posture.py), profiles, pack list, flags, result fields" $? "$v"
v="$(bash "$HERE/unit-posturectl.sh")"; record "pack tool (tools/posturectl.py): add, verify, build, remove, git source, new, static checks" $? "$v"
v=""; rc=0
n="$(bash "$CHECK" --list --severity H --risk low | wc -l)"; [ "$n" = 13 ] || { rc=1; v="$v severity H + risk low: $n items (want 13);"; }
n="$(bash "$CHECK" --list --risk low,medium | wc -l)"; [ "$n" = 59 ] || { rc=1; v="$v risk low,medium: $n (want 59);"; }
bash "$CHECK" --list --severity H --risk low | awk -F'\t' '$2!="H" || $6!="L" {bad=1} END{exit bad}' || { rc=1; v="$v a listed item does not match;"; }
bash "$CHECK" --list --risk bogus >/dev/null 2>&1; [ $? = 2 ] || { rc=1; v="$v invalid --risk accepted;"; }
bash "$CHECK" -o "$WORK/none" --severity L --risk high >/dev/null 2>&1; [ $? = 2 ] || { rc=1; v="$v empty selection not refused;"; }
# a value option as the last argument ends with a usage error
for o in --only -o --timeout --severity; do timeout 10 bash "$CHECK" --list "$o" >/dev/null 2>&1; [ $? = 2 ] || { rc=1; v="$v $o without a value not refused;"; }; done
bash "$CHECK" --list --timeout 123456 >/dev/null 2>&1; [ $? = 2 ] || { rc=1; v="$v --timeout of 6 digits accepted;"; }
bash "$CHECK" --list --only 'U-0.' >/dev/null 2>&1; [ $? = 2 ] || { rc=1; v="$v --only compared as a pattern;"; }
bash "$CHECK" --list --severity , >/dev/null 2>&1; [ $? = 2 ] || { rc=1; v="$v empty --severity list accepted;"; }
bash "$CHECK" --list --risk '' >/dev/null 2>&1; [ $? = 2 ] || { rc=1; v="$v empty --risk accepted;"; }
record "selection and option parsing (--severity, --risk, --list, --only, --timeout)" "$rc" "$v"
# report: an unknown status is escaped and styled as ERROR, a formula-like CSV cell is quoted, output is owner-only
v=""; rc=0; mkdir -p "$WORK/rep-unit/in"
python3 -I -c "
import json, sys
r = {'id': 'U-01', 'severity': '=1+2', 'category': 'account', 'policy': False, 'control': 'AUTH-PW', 'risk': 'L', 'title': 't',
     'status': '<img src=x onerror=alert(1)>', 'summary': 's', 'durationMs': 1, 'evidence': []}
d = {'schema': 'opsbom-posture/1', 'tool': {'name': 'opsbom-posture', 'version': '1'}, 'baseline': {'id': 'OPSBOM-KISA-REF-UNIX-2026', 'extension': 'OPSBOM-X-1'},
     'host': {'key': 'h1', 'keyIsAssetId': True, 'osId': 'x', 'osVersion': '1', 'osName': 'x', 'osFamily': 'other', 'kernel': 'k', 'arch': 'a', 'platform': 'vm', 'root': True},
     'run': {'started': '2026-01-01T00:00:00Z', 'finished': '2026-01-01T00:00:01Z', 'mode': 'quick', 'severity': '', 'risk': ''},
     'summary': {'PASS': 0, 'FAIL': 0, 'MANUAL': 0, 'NA': 0, 'ERROR': 0}, 'results': [r]}
json.dump(d, open(sys.argv[1], 'w'))" "$WORK/rep-unit/in/results.json"
python3 -I "$ROOT/posture_report.py" "$WORK/rep-unit/in" -o "$WORK/rep-unit/out" --cdx >/dev/null 2>"$WORK/rlog" || { rc=1; v="$v report aborted: $(tail -n1 "$WORK/rlog");"; }
grep -qF '<img src=x' "$WORK/rep-unit/out/report.html" 2>/dev/null && { rc=1; v="$v status not escaped;"; }
grep -qF 's s-ERROR">&lt;img' "$WORK/rep-unit/out/report.html" 2>/dev/null || { rc=1; v="$v unknown status not styled as ERROR;"; }
grep -qF "'=1+2" "$WORK/rep-unit/out/matrix.csv" 2>/dev/null || { rc=1; v="$v severity cell not quoted;"; }
[ "$(stat -c %a "$WORK/rep-unit/out" 2>/dev/null)" = 700 ] || { rc=1; v="$v output directory not 700;"; }
[ "$(stat -c %a "$WORK/rep-unit/out/report.html" 2>/dev/null)" = 600 ] || { rc=1; v="$v report.html not 600;"; }
record "report escaping and file modes" "$rc" "$v"
# report: a malformed result file ends with a one-line error and exit 1 (no traceback, no output directory)
v=""; rc=0; n=0
for bad in '{"schema": "opsbom-posture/1"}' '{"schema": "opsbom-posture/1", "host": {"key": "h"}, "run": {"finished": "x"}, "summary": {"PASS": "<b>1</b>"}, "results": []}' \
           '{"schema": "opsbom-posture/1", "host": {"key": ["h"]}, "run": {}, "summary": {}, "results": {}}' '{"schema": "opsbom-posture/1", "results": [{"id": "U-01"}]}' '[1, 2]'; do
  n=$((n+1)); mkdir -p "$WORK/rep-bad$n"; printf '%s' "$bad" > "$WORK/rep-bad$n/results.json"
  python3 -I "$ROOT/posture_report.py" "$WORK/rep-bad$n" -o "$WORK/rep-bad$n/out" >/dev/null 2>"$WORK/rlog"; r=$?
  { [ "$r" = 1 ] && [ "$(wc -l < "$WORK/rlog")" -le 1 ] && ! grep -q Traceback "$WORK/rlog" && [ ! -e "$WORK/rep-bad$n/out" ]; } || { rc=1; v="$v case $n: exit $r, $(head -c 200 "$WORK/rlog" | tr '\n' ' ');"; }
done
record "report rejects malformed result files with one line" "$rc" "$v"
# report over the synthetic results of tests/data (an official build, a build with a modified kisa-2026, a pack rogue
# that reuses U-01, the test pack): catalog texts and the KISA standard only for official builds, keyed by pack and
# id in either host order; the packs of the other builds listed in report.html and posture.cdx.json; no KISA notice,
# guide link or KISA standard without a kisa-2026 result (with the KISA baseline id, without a baseline, with an empty
# or another id); every version of a pack listed; values that do not match the schema patterns refused with one line
mkdir -p "$WORK/rep-packs"
v="$(python3 -I - "$ROOT/posture_report.py" "$HERE/data" "$WORK/rep-packs" <<'EOF'
import copy, csv, json, pathlib, subprocess, sys
report, data, work = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
fx = {n: json.loads((data / f"results-{n}.json").read_text(encoding="utf-8")) for n in ("official", "modified", "rogue", "custom")}
fails, n = [], [0]

def rep(*docs):
    """Report over the result documents docs with --cdx: (exit code, stderr, output directory)."""
    n[0] += 1; d = work / f"r{n[0]}"
    for i, doc in enumerate(docs):
        (d / "in" / str(i)).mkdir(parents=True)
        (d / "in" / str(i) / "results.json").write_text(json.dumps(doc), encoding="utf-8")
    p = subprocess.run([sys.executable, "-I", report, str(d / "in"), "-o", str(d / "out"), "--cdx"], capture_output=True, text=True)
    return p.returncode, p.stderr, d / "out"

def read(o):
    """report.html, the rows of findings.csv and posture.cdx.json of a report directory."""
    with open(o / "findings.csv", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh))
    return (o / "report.html").read_text(encoding="utf-8"), rows, json.loads((o / "posture.cdx.json").read_text(encoding="utf-8"))

def ok(cond, what):
    if not cond:
        fails.append(what)

def with_(doc, **kw):
    """Copy of doc with top-level fields replaced; key= replaces host.key."""
    d = copy.deepcopy(doc)
    for k, v in kw.items():
        if k == "key":
            d["host"]["key"] = v
        else:
            d[k] = v
    return d

std = lambda cdx: {s["bom-ref"]: s for s in cdx["definitions"]["standards"]}
props = lambda cdx, key: [(p["name"], p["value"]) for c in cdx["components"] if c["bom-ref"] == f"host:{key}" for p in c["properties"]]
texts = lambda rows, host, iid: next((r[5], r[8]) for r in rows if r[0] == host and r[1] == iid)

for tag, keys in (("", ("off1", "mod1", "rog1")), (" (reversed host order)", ("zz-off", "mm-mod", "aa-rog"))):
    rc, err, o = rep(with_(fx["official"], key=keys[0]), with_(fx["modified"], key=keys[1]), with_(fx["rogue"], key=keys[2]))
    if rc:
        fails.append(f"mixed builds{tag}: exit {rc}: {err.strip()}"); continue
    h, rows, cdx = read(o)
    s = std(cdx)
    ok(texts(rows, keys[0], "U-01") == ("root 계정 원격 접속 제한", "원격 터미널(SSH, Telnet)로 root가 직접 로그인할 수 없음"), f"mixed builds{tag}: U-01 of the official build lacks the catalog texts")
    ok(texts(rows, keys[1], "U-01") == ("Modified title of U-01", ""), f"mixed builds{tag}: U-01 of the modified build shows catalog texts")
    ok(texts(rows, keys[2], "U-01") == ("Rogue item reusing U-01", ""), f"mixed builds{tag}: U-01 of pack rogue shows catalog texts")
    kisa = [(q["bom-ref"], q["title"]) for q in s.get("std:OPSBOM-KISA-REF-UNIX-2026", {}).get("requirements", [])]
    ok(kisa == [("req:U-01", "root 계정 원격 접속 제한")], f"mixed builds{tag}: KISA standard holds {kisa}")
    ok([q["title"] for q in s.get("std:pack:rogue", {}).get("requirements", [])] == ["Rogue item reusing U-01"], f"mixed builds{tag}: no std:pack:rogue with the title of the result")
    ok([q["title"] for q in s.get("std:pack:kisa-2026", {}).get("requirements", [])] == ["Modified title of U-01"], f"mixed builds{tag}: no std:pack:kisa-2026 with the title of the result")
    refs = [q["bom-ref"] for x in s.values() for q in x["requirements"]]
    ok(len(refs) == len(set(refs)) and all(e["requirement"] in refs for a in cdx["declarations"]["attestations"] for e in a["map"]),
       f"mixed builds{tag}: a requirement bom-ref is repeated or an attestation names a missing requirement")
    ok(("hexamind:posture:buildOfficial", "false") in props(cdx, keys[1]) and ("hexamind:posture:pack:kisa-2026", "1.0.0@" + "3" * 64) in props(cdx, keys[1])
       and ("hexamind:posture:buildOfficial", "true") in props(cdx, keys[0]), f"mixed builds{tag}: build properties of the host components missing")
    notice = h.split("점검 스크립트 빌드 정보", 1)[-1].split("</table>", 1)[0] if "점검 스크립트 빌드 정보" in h else ""
    ok(f"<tr><td>{keys[1]}</td><td>kisa-2026</td><td>1.0.0</td><td>{'3' * 64}</td></tr>" in notice
       and f"<tr><td>{keys[2]}</td><td>rogue</td><td>0.1.0</td><td>{'4' * 64}</td></tr>" in notice and f"<td>{keys[0]}</td>" not in notice,
       f"mixed builds{tag}: report.html does not list the packs of the builds with tool.build.official false")

for tag, doc in (("KISA baseline id", fx["custom"]), ("no baseline", {k: v for k, v in fx["custom"].items() if k != "baseline"}),
                 ("empty baseline id", with_(fx["custom"], baseline={"id": ""})), ("other baseline id", with_(fx["custom"], baseline={"id": "OTHER-1"}))):
    rc, err, o = rep(doc)
    if rc:
        fails.append(f"no kisa-2026 result ({tag}): exit {rc}: {err.strip()}"); continue
    h, rows, cdx = read(o)
    ok("KISA" not in h and "상세가이드" not in h, f"no kisa-2026 result ({tag}): report.html names the KISA guide")
    ok(not any(k.startswith("std:OPSBOM-KISA") or k == "std:OPSBOM-X-1" for k in std(cdx)) and "kisa.or.kr" not in json.dumps(cdx),
       f"no kisa-2026 result ({tag}): posture.cdx.json has a KISA standard or the guide link")

for keys in (("cus1", "cus2"), ("cus2", "cus1")):
    v2 = with_(fx["custom"], key=keys[1], tool=dict(fx["custom"]["tool"], build={"official": False, "packs": [
        {"id": "tst-example", "version": "0.2.0", "kind": "advisory", "sha256": "6" * 64}]}))
    rc, err, o = rep(with_(fx["custom"], key=keys[0]), v2)
    if rc:
        fails.append(f"two versions of a pack: exit {rc}: {err.strip()}"); continue
    s = std(read(o)[2]).get("std:pack:tst-example", {})
    ok("version" not in s and f"0.1.0 (sha256 {'5' * 64})" in s.get("description", "") and f"0.2.0 (sha256 {'6' * 64})" in s.get("description", ""),
       f"two versions of a pack {keys}: std:pack:tst-example version {s.get('version')!r}, description {s.get('description')!r}")

c, r0 = fx["custom"], fx["custom"]["results"][0]
build = lambda **kw: dict(c["tool"], build={"official": kw.pop("official", False), "packs": [dict(c["tool"]["build"]["packs"][0], **kw)]})
for tag, doc in (("pack ending with a newline", with_(c, results=[dict(r0, pack="tst-example\n")])),
                 ("pack with a quote", with_(c, results=[dict(r0, pack='a"b')])),
                 ("framework with a space", with_(c, results=[dict(r0, refs={"ex ample": ["EX-1"]})])),
                 ("reference with a space", with_(c, results=[dict(r0, refs={"example": ["EX 1"]})])),
                 ("empty refs", with_(c, results=[dict(r0, refs={})])),
                 ("profile ending with a newline", with_(c, profiles=["tst-example\n"])),
                 ("build pack id", with_(c, tool=build(id="Tst"))),
                 ("build pack version", with_(c, tool=build(version="0.1.0\n"))),
                 ("build pack sha256", with_(c, tool=build(sha256="X" * 64))),
                 ("build pack kind", with_(c, tool=build(kind="other"))),
                 ("build official as text", with_(c, tool=build(official="false")))):
    rc, err, o = rep(doc)
    ok(rc == 1 and len(err.strip().splitlines()) == 1 and "Traceback" not in err and not o.exists(), f"{tag} accepted: exit {rc}, {err.strip()[:120]!r}")

print("".join(f" {f};" for f in fails), end="")
sys.exit(1 if fails else 0)
EOF
)"; record "report over builds and packs (catalog texts and KISA parts by build and pack, pack versions, schema patterns)" $? "$v"
v="$(python3 -I "$HERE/validate_results.py" --self-test)"; record "result validator rejects values outside the schema patterns" $? "$v"
v="$(python3 -I "$HERE/wording_sweep.py" "$ROOT")"; record "wording sweep (no word that claims an official status)" $? "$v"

for base in "${IMAGES[@]}"; do
  echo "== $base"
  img="$(build_image "$base")"
  [ "$img" = BUILD-FAILED ] && { record "$base build" 1 "docker build failed"; continue; }

  # readonly-root
  c="$(new_ctr "$img")"; fam="$(family "$c")"
  docker diff "$c" | sort > "$WORK/snap"
  docker exec "$c" bash /opt/posture_check.sh -o /posture-out >/dev/null 2>"$WORK/log"
  docker exec "$c" bash /opt/posture_check.sh -o /posture-out-full --full >/dev/null 2>>"$WORK/log"
  outside="$(diff_outside "$c" "$WORK/snap" /posture-out /posture-out-full)"
  rc=0; det=""
  [ -z "$outside" ] || { rc=1; det="changed outside output: $outside"; }
  fetch "$c" /posture-out; v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --family "$fam")" || { rc=1; det="$det$v"; }
  fetch "$c" /posture-out-full; v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --family "$fam")" || { rc=1; det="$det$v"; }
  record "$base readonly-root" "$rc" "$det"; finish "$c" "$rc"

  # readonly-user
  c="$(new_ctr "$img")"
  docker diff "$c" | sort > "$WORK/snap"
  docker exec -u tester -w /home/tester "$c" bash /opt/posture_check.sh -o /home/tester/pout >/dev/null 2>"$WORK/log"
  outside="$(diff_outside "$c" "$WORK/snap" /home/tester/pout)"
  rc=0; det=""
  [ -z "$outside" ] || { rc=1; det="changed outside output: $outside"; }
  fetch "$c" /home/tester/pout; v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --family "$fam")" || { rc=1; det="$det$v"; }
  grep -q '"root": false' "$WORK/out/results.json" 2>/dev/null || { rc=1; det="$det host.root not false"; }
  record "$base readonly-user" "$rc" "$det"; finish "$c" "$rc"

  # weak + keep-addresses
  c="$(new_ctr "$img")"
  docker exec "$c" bash /opt/fixtures/weak.sh >"$WORK/fixture.log" 2>&1 || { record "$base weak fixture" 1 "$(tail -5 "$WORK/fixture.log")"; finish "$c" 1; continue; }
  docker exec "$c" bash /opt/posture_check.sh -o /posture-out --asset-id "weak-${base//[:\/]/-}" >/dev/null 2>"$WORK/log"
  fetch "$c" /posture-out
  v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --family "$fam" --expect "$HERE/expect/weak.expect" "${FORBID[@]}" --forbid '10.20.30.40' --require '<ipv4>' --require "$MB_PATH" --require 'parameters not recorded' --require '/etc/systemd/timesyncd.conf.d/a&b|c.conf: NTP=ntp.posture.test' \
      --require-json '/etc/ww\back\slash.conf mode=666' --require-json '/etc/ww?INJECTED2.conf mode=666' --require-json '/tmp/.posture?INJECTEDLINE mode=')"; rc=$?
  keep "weak-${base//[:\/]/-}"
  record "$base weak" "$rc" "$v"
  docker exec "$c" bash /opt/posture_check.sh -o /posture-keep --keep-addresses --only U-40 >/dev/null 2>"$WORK/log"
  fetch "$c" /posture-keep
  v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --only U-40 --family "$fam" "${FORBID[@]}" --require '10.20.30.40')"; rc2=$?
  record "$base keep-addresses" "$rc2" "$v"; finish "$c" $(( rc | rc2 ))

  # selection: only the selected items run and the selection is recorded
  c="$(new_ctr "$img")"
  docker exec "$c" bash /opt/posture_check.sh -o /posture-sel --severity H --risk low --timeout 0120 >/dev/null 2>"$WORK/log"
  fetch "$c" /posture-sel
  sel="$(bash "$CHECK" --list --severity H --risk low | cut -f1 | paste -sd, -)"
  v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --only "$sel" --family "$fam")"; rc=$?
  grep -q '"severity": "H", "risk": "L"' "$WORK/out/results.json" 2>/dev/null || { rc=1; v="$v run selection not recorded"; }
  grep -q '"timeoutSeconds": 120}' "$WORK/out/results.json" 2>/dev/null || { rc=1; v="$v --timeout 0120 not recorded as 120"; }
  record "$base selection" "$rc" "$v"; finish "$c" "$rc"

  # no-time-limit: piped to bash there is no file to re-execute under timeout; the three scans must not run
  c="$(new_ctr "$img")"
  docker exec -i "$c" bash -s -- -o /posture-nt --only U-15,U-16,U-23,U-25 < "$CHECK" >/dev/null 2>"$WORK/log"
  fetch "$c" /posture-nt
  v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --only U-15,U-16,U-23,U-25 --family "$fam")"; rc=$?
  v="$v$(python3 -I -c "
import json, sys
r = {x['id']: x for x in json.load(open(sys.argv[1], encoding='utf-8'))['results']}
for i in ('U-15', 'U-23', 'U-25'):
    if r[i]['status'] != 'MANUAL' or 'no time limit' not in r[i]['summary']: print(' %s is %s (%s), want MANUAL without a time limit;' % (i, r[i]['status'], r[i]['summary']))
if r['U-16']['status'] not in ('PASS', 'FAIL'): print(' U-16 is %s, want a result;' % r['U-16']['status'])
" "$WORK/out/results.json" 2>&1)"
  [ "$v" = "" ] || rc=1
  record "$base no-time-limit" "$rc" "$v"; finish "$c" "$rc"

  # harden
  c="$(new_ctr "$img")"
  docker exec "$c" bash /opt/fixtures/harden.sh >"$WORK/fixture.log" 2>&1 || { record "$base harden fixture" 1 "$(tail -5 "$WORK/fixture.log")"; finish "$c" 1; continue; }
  docker exec "$c" bash /opt/posture_check.sh -o /posture-out --asset-id "harden-${base//[:\/]/-}" >/dev/null 2>"$WORK/log"
  fetch "$c" /posture-out
  v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --family "$fam" --expect "$HERE/expect/harden.expect")"; rc=$?
  keep "harden-${base//[:\/]/-}"
  record "$base harden" "$rc" "$v"
  docker exec -u tester -w /home/tester "$c" bash /opt/posture_check.sh -o /home/tester/pout-h --only "$HARDEN_USER_IDS" >/dev/null 2>"$WORK/log"
  fetch "$c" /home/tester/pout-h
  v="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --only "$HARDEN_USER_IDS" --family "$fam" --expect "$HERE/expect/harden-user.expect")"; rc2=$?
  record "$base harden non-root" "$rc2" "$v"; finish "$c" $(( rc | rc2 ))

  # effective: fixtures/harden.sh, then one step of fixtures/effective.sh, each step in a fresh container
  for step in order forms cond upg pwq-dir pwq-root pwq-unknown pwq-abort pwq-junk pwq-enforcing pwq-mixed pwq-cont pwq-optional pwq-bracket crack crack-root crack-args crack-mixed \
           utmp-member utmp-dup utmp-acl utmp-nss home-links home-dir-link ssh-lport ssh-idle ssh-cmdport; do
    ids="$(effective_ids "$step" "$fam")"; [ -n "$ids" ] || continue
    c="$(new_ctr "$img")"; rc=0; v=""; tags="$fam,$step"
    if docker exec "$c" bash /opt/fixtures/harden.sh >"$WORK/fixture.log" 2>&1 && docker exec "$c" bash /opt/fixtures/effective.sh "$step" >>"$WORK/fixture.log" 2>&1; then
      case "$step" in pwq-dir|pwq-root|pwq-abort|pwq-enforcing)
        t="$(pwq_reads "$c" "$step")"; tags="$tags,$step-$t"
        [ "$t" != unknown ] || { rc=1; v="libpwquality version not read in the container; "; } ;; esac
      docker diff "$c" | sort > "$WORK/snap"
      docker exec "$c" bash /opt/posture_check.sh -o /posture-eff --only "$ids" >/dev/null 2>"$WORK/log"
      outside="$(diff_outside "$c" "$WORK/snap" /posture-eff)"
      [ -z "$outside" ] || { rc=1; v="changed outside output: $outside"; }
      fetch "$c" /posture-eff
      # home-links: the owner and mode of a file behind a link (owned by root) are not recorded
      fb=(); [ "$step" = home-links ] && fb=(--forbid 'owner=root')
      v="$v$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --only "$ids" --family "$tags" --expect "$HERE/expect/effective.expect" ${fb[@]+"${fb[@]}"})" || rc=1
    else rc=1; v="fixture failed: $(tail -5 "$WORK/fixture.log")"; fi
    record "$base effective $step" "$rc" "$v"; finish "$c" "$rc"
  done

  # guards: an input that cannot be read or a tool that is missing gives MANUAL, never PASS
  c="$(new_ctr "$img")"; rc=0; v=""
  gx() { docker exec "$c" bash /opt/fixtures/guards.sh "$1" >"$WORK/fixture.log" 2>&1 || v="$v fixture $1 failed: $(tail -2 "$WORK/fixture.log");"; }
  grun() { # out user ids [tag [command ...]] - the command (such as env NAME=VALUE) starts the bash of the checker
    local out="$1" user="$2" ids="$3" tags="$fam${4:+,$4}" o; shift 3; [ $# -gt 0 ] && shift
    docker exec -u "$user" -w / "$c" "$@" bash /opt/posture_check.sh -o "$out" --only "$ids" >/dev/null 2>"$WORK/log"; fetch "$c" "$out"
    o="$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --only "$ids" --family "$tags" --expect "$HERE/expect/guards.expect")" || { rc=1; v="$v$o"$'\n'; }
  }
  gx services; grun /g-services root U-45,U-49,U-66,X-02,X-03
  gx journald; grun /g-journald root U-66
  gx exim; grun /g-exim root U-46,X-04 exim
  gx passwd-unreadable; grun /tmp/g-passwd tester U-05,U-06,U-09,U-10,U-11,U-31,U-32,X-01; gx passwd-restore
  gx find-unsupported; grun /g-find1 root U-15,U-23,U-25,U-26,U-67
  gx find-missing; grun /g-find2 root U-15,U-23,U-25,U-26,U-67
  # hostile start-up, sshd and rsyslog files: MANUAL, and not through the time limit
  gx hostile; grun /g-hostile root U-01,U-12,U-66
  grep -q 'time limit of' "$WORK/out/results.json" 2>/dev/null && { rc=1; v="$v hostile inputs reached the time limit;"; }
  [ -z "$v" ] || rc=1
  record "$base guards" "$rc" "$v"; finish "$c" "$rc"
  # shell options and variables of the caller's environment: one run each, the results stay those of a plain run, and
  # the bash of the items does not source BASH_ENV (only the bash that the caller starts does)
  c="$(new_ctr "$img")"; rc=0; v=""; n=0
  gx shell-options
  for e in SHELLOPTS=noglob BASHOPTS=failglob BASHOPTS=nullglob:dotglob GLOBIGNORE='id_*' POSIXLY_CORRECT=1 \
           SHELLOPTS=errexit:pipefail:xtrace BASH_ENV=/var/tmp/bash-env.sh; do
    n=$((n+1)); grun "/g-env$n" root U-14,X-04 shell-options env "$e"
  done
  m="$(docker exec "$c" sh -c 'wc -l < /var/tmp/bash-env-count' 2>/dev/null)"
  [ "$m" = 1 ] || { rc=1; v="$v BASH_ENV sourced ${m:-0} times (want 1, by the bash that the caller starts);"; }
  [ -z "$v" ] || rc=1
  record "$base guards shell-options" "$rc" "$v"; finish "$c" "$rc"
  # a home directory that cannot be entered or listed: not read (MANUAL), where a root run with every capability
  # reads it and gives FAIL; setpriv drops the capabilities from the bounding and inheritable sets of the checker
  c="$(new_ctr "$img")"; rc=0; v=""
  nocap=(setpriv '--inh-caps=-dac_override,-dac_read_search' '--bounding-set=-dac_override,-dac_read_search')
  gx home-closed
  grun /g-home-open root U-14,U-24,U-27,X-04 home-open
  grun /g-home-closed root U-14,U-24,U-27,X-04 home-closed "${nocap[@]}"
  gx home-unlisted; grun /g-home-unlisted root X-04 home-unlisted "${nocap[@]}"
  [ -z "$v" ] || rc=1
  record "$base guards home not entered" "$rc" "$v"; finish "$c" "$rc"

  # output-dir: refused parent; a swapped output directory does not redirect the writes
  c="$(new_ctr "$img")"; rc=0; v=""
  docker exec "$c" sh -c 'mkdir -p /home/tester/pd && chown tester /home/tester/pd && mkdir -p /srv/px /srv/evil'
  docker exec "$c" bash /opt/posture_check.sh -o /home/tester/pd/out --only U-05 >/dev/null 2>"$WORK/log"; r=$?
  [ "$r" = 3 ] || { rc=1; v="$v parent writable by tester: exit $r (want 3);"; }
  docker exec "$c" test -e /home/tester/pd/out && { rc=1; v="$v output directory created under a refused parent;"; }
  grep -q 'can be written to by a user other than root' "$WORK/log" || { rc=1; v="$v no refusal message;"; }
  docker exec "$c" bash -c 'bash /opt/posture_check.sh -o /srv/px/out --asset-id swap >/dev/null 2>&1 & p=$!
    while [ ! -d /srv/px/out/.work ]; do kill -0 $p 2>/dev/null || break; sleep 0.01; done
    mv /srv/px/out /srv/px/moved && ln -s /srv/evil /srv/px/out; wait $p' >/dev/null 2>&1
  docker exec "$c" test -s /srv/px/moved/results.json || { rc=1; v="$v results not in the output directory that was created;"; }
  docker exec "$c" sh -c 'ls -A /srv/evil | grep -q .' && { rc=1; v="$v written through the symbolic link: $(docker exec "$c" ls -A /srv/evil | tr '\n' ' ');"; }
  docker exec "$c" test -e /srv/px/moved/.work && { rc=1; v="$v work directory left behind;"; }
  record "$base output-dir" "$rc" "$v"; finish "$c" "$rc"

  # mask-hostname: no name lookup, host names from /etc/hosts masked in every output file
  c="$(new_ctr "$img")"; rc=0; v=""
  docker exec "$c" bash /opt/fixtures/guards.sh hostname >"$WORK/fixture.log" 2>&1 || v="$v fixture failed;"
  hn="$(docker exec "$c" cat /proc/sys/kernel/hostname)"
  docker exec "$c" bash /opt/posture_check.sh -o /posture-mh --asset-id mh --mask-hostname --only U-05,U-67 >/dev/null 2>"$WORK/log"
  fetch "$c" /posture-mh
  v="$v$(python3 -I "$HERE/validate_results.py" "$WORK/out" --catalog "$CATALOG" --only U-05,U-67 --family "$fam" --forbid "$hn" --require-json '/var/log/<host>/a.log mode=')" || rc=1
  docker exec "$c" grep -qx -- '-f.*' /var/tmp/hostname-calls 2>/dev/null && { rc=1; v="$v hostname -f called (a name lookup);"; }
  [ -z "$v" ] || rc=1
  record "$base mask-hostname" "$rc" "$v"; finish "$c" "$rc"
done

# host isolation: a service process inside a container on this machine is not a host service.
# Runs the checker on the test machine itself as the current user (read-only, output in the temp dir).
echo "== host isolation"
if [ "${SKIP_HOST:-0}" != 1 ]; then
  img="$(build_image "${IMAGES[0]}")"; c="$(new_ctr "$img")"
  docker exec "$c" sh -c 'cp "$(command -v sleep)" /usr/local/sbin/in.telnetd && cp "$(command -v sleep)" /usr/local/sbin/ypbind && (setsid /usr/local/sbin/in.telnetd 600 >/dev/null 2>&1 &) && (setsid /usr/local/sbin/ypbind 600 >/dev/null 2>&1 &)'
  sleep 1
  rc=0; det=""
  pgrep -x in.telnetd >/dev/null || { rc=1; det="fixture process not visible on the host (test cannot prove isolation)"; }
  bash "$CHECK" -o "$WORK/host-iso" --only U-43,U-52 >/dev/null 2>&1
  for i in U-43 U-52; do
    st="$(python3 -I -c "import json,sys; print({x['id']:x['status'] for x in json.load(open(sys.argv[1]))['results']}[sys.argv[2]])" "$WORK/host-iso/results.json" "$i" 2>/dev/null)"
    [ "$st" = FAIL ] && { rc=1; det="$det $i FAIL from a container process"; }
    [ -n "$st" ] || { rc=1; det="$det $i missing"; }
  done
  record "container processes are not host services" "$rc" "$det"; finish "$c" "$rc"
else
  echo "  skip  host isolation (SKIP_HOST=1)"
fi

# report over every collected host: HTML and CSV written, CycloneDX valid against the 1.7 schema
if [ -d "$WORK/collected" ]; then
  echo "== report"
  rep="$WORK/report"; rc=0; det=""
  python3 -I "$ROOT/posture_report.py" "$WORK/collected" -o "$rep" --cdx >/dev/null 2>"$WORK/rlog" || { rc=1; det="$(cat "$WORK/rlog")"; }
  for f in report.html matrix.csv findings.csv posture.cdx.json; do [ -s "$rep/$f" ] || { rc=1; det="$det missing $f"; }; done
  n="$(ls "$WORK/collected" | wc -l)"; grep -q "서버 $n대" "$rep/report.html" 2>/dev/null || { rc=1; det="$det host count not $n"; }
  for s in "${FORBID[@]}"; do [ "$s" = --forbid ] && continue; grep -rqF -- "$s" "$rep" && { rc=1; det="$det secret in report: $s"; }; done
  record "report html/csv" "$rc" "$det"
  v="$(python3 -I "$HERE/summary_ko_check.py" "$WORK/collected")"; record "every verdict summary has a Korean text" $? "$v"
  if [ -n "${POSTURE_NODE_MODULES:-}" ] && command -v node >/dev/null 2>&1; then
    v="$(node "$HERE/validate-cdx.cjs" "$rep/posture.cdx.json" "$POSTURE_NODE_MODULES")"; record "report cyclonedx 1.7 schema" $? "$v"
    # also the result of the test pack (refs, pack, unofficial build) and the result of version 1.0.0 (unit-build.sh)
    v="$(node "$HERE/validate-result-schema.cjs" "$POSTURE_NODE_MODULES" "$WORK"/collected/*/results.json "$WORK"/unit-results/*/results.json)"; record "results.json schema (with the test pack and 1.0.0 results)" $? "$v"
  else
    SKIPPED=$((SKIPPED+2))
    echo "  SKIPPED report cyclonedx 1.7 schema, results.json schema: NOT VERIFIED IN THIS RUN"
    echo "          (set POSTURE_NODE_MODULES to a node_modules directory with ajv, ajv-formats and @cyclonedx/cyclonedx-library; node is needed)"
  fi
  [ -n "${REPORT_COPY:-}" ] && cp -r "$rep" "$REPORT_COPY"
fi

echo
echo "passed $PASSED, failed $FAILED, skipped $SKIPPED${FAILURES:+ :$FAILURES}"
[ "$FAILED" = 0 ]
