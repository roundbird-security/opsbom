#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Unit cases for tools/build_posture.py (which assembles the two checkers from src/ and packs/ and generates the
# catalog and expect files) and for the pack features of the checkers (profiles, pack list, flags, result fields):
#   tree      --check of build_posture.py and build_catalog.py passes on this tree (fails when a checker, catalog or
#             expect file is edited by hand or not rebuilt after a pack change)
#   stale     one changed byte in a copy of a Linux item fragment makes --check fail for the Linux checker and,
#             through the pack digest only, the Windows checker; a changed meta row makes the catalog file and the
#             checker stale, a changed expect row the expect file, a hand edit the catalog file; a build makes the
#             copy current again (fails when --check ignores a source or a generated file)
#   packs     kisa-2026 alone and opsbom-x alone give Linux checkers that list only their items and run (results
#             valid, tool.build.official false); opsbom-x has no Windows checker; such builds without --out-dir, or
#             into the posture directory, are refused (fails when rows of unselected packs are kept, when a pack
#             depends on another, or when a custom build may replace the official files)
#   layout    a function name that does not match its item directory, an unlisted fragment, an entry listed twice,
#             a missing fragment, an unknown flag, a Windows variable not in vars.txt, an extra file or a symbolic
#             link in a pack and a profile with another pack's item each end with exit 2 and one line; so do a
#             top-level variable of another pack, of the CATALOG block or of the core (also indented), a function
#             defined twice (PowerShell without regard to case) or with a scope prefix, top-level code in a pack
#             fragment, a platform directory without items, a title_en that starts with = and CR line endings; so do
#             a bash function body that is not a brace group (case and subshell bodies), a top-level subscript that is
#             not an integer literal (NAME[x]= and an array literal element [x]=), an unquoted ~ in a top-level value
#             and * in an array literal, a reserved variable (TMOUT at the
#             top level, OFS in vars.txt), PowerShell code after 'a'#{ (a # after a string starts a comment) and a
#             first core fragment without its {{help-only}} placeholder
#   profiles  --profile kisa-2026-unix lists the 67 U items and no X item, --profile opsbom-x the 5 X items,
#             --profile AND --severity is the intersection, an unknown profile exits 2 before the output directory
#             is created; the list is split at commas only, ids are trimmed, white space inside one is an unknown
#             profile; control characters of an unknown profile are printed quoted (fails when --profile is
#             ignored, widens the selection or is checked late, or when the message prints the raw argument)
#   lists     --list-packs and --list-profiles print one line per pack and profile with the item counts, and the
#             pack digest equals the documented sha256sum pipeline (fails when the digest rule changes); the two
#             checkers and posture_report.py carry the same version
#   flags     fs-scan is carried by U-15 U-23 U-25 and W-22 W-43 W-58 only, win-pc by the PC items and win-server
#             by the W items (fails when a flag is lost or added in a meta)
#   official  a run of the official checker records tool.build.official true, both packs, the pack of each result,
#             no refs and an empty profiles list, each after the fields of version 1.0.0, a repeated profile once, and
#             the baseline ids and notice of version 1.0.0, and the --help examples of its packs (fails when a
#             field is missing or moved)
#   testpack  the throwaway pack tests/packs/tst-example (item TST-2026-0001, flagged fs-scan, mapped in
#             mappings/example.tsv) built alone with --out-dir: the item id of the general form runs, results carry
#             pack, refs and tool.build.official false; piped to bash the item is MANUAL without being run (fs-scan);
#             the report shows pack and refs in report.html, findings.csv and posture.cdx.json; its results, summary,
#             log and --help hold no KISA text and an empty baseline id, the checkers (Linux and Windows) hold the
#             string KISA nowhere, and their help names no item of the official packs;
#             builds of kisa-2026 alone and opsbom-x alone carry only their own ids; an fs-scan item runs under
#             timeout with 5x the time limit, another item with the limit (read from /proc/$PPID/cmdline)
#   packs     (also) an --out-dir that is a regular file or cannot be created is one line with exit 2, and a run
#             that cannot write one checker writes none
#   texts     facts that a wording change must keep: the U-40 risk reason (clients already mounted), the W-37 and
#             PC-08 notes (not visible is not none), the report basis (items divided by impact), U-62 on an unreadable
#             banner_file (not readable here)
#   v1.0.0    tests/data/results-1.0.0.json, written by the checker of version 1.0.0 (default run as root in the
#             ubuntu:22.04 test image, --asset-id v100-fixture --mask-hostname), still passes validate_results.py,
#             and the report over it has none of the added columns or properties (fails when a field that 1.0.0
#             lacks becomes required, or the report changes for 1.0.0 results)
# Usage: bash tests/unit-build.sh [--keep DIR]   (no docker; bash, python3 and coreutils). --keep DIR copies the
# results.json of the test pack and of the 1.0.0 fixture into DIR/tst-example/ and DIR/v1.0.0/ (tests/run-tests.sh
# validates them against the JSON schema). Cases other than "tree" work on copies of tools/, src/, packs/, catalog/,
# tests/expect/ and the two checkers in a temporary directory; the checkers run as the current user with output
# in that directory. Nothing in this tree is written.
# Prints one FAIL line per failed case; exit 0 when every case passes, 1 otherwise.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
KEEP=""; [ "${1:-}" = --keep ] && KEEP="${2:?--keep needs a directory}"
WORK="$(mktemp -d -t posture-build.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
fail=0
bad() { echo "FAIL $1"; fail=1; }

# copy NAME - fresh copy of the generator, its inputs and the generated files in $WORK/NAME/posture
copy() {
  rm -rf "${WORK:?}/$1"; mkdir -p "$WORK/$1/posture/tests"
  cp -R "$ROOT/tools" "$ROOT/src" "$ROOT/packs" "$ROOT/catalog" "$ROOT/posture_check.sh" "$ROOT/posture_check.ps1" "$WORK/$1/posture/"
  cp -R "$ROOT/tests/expect" "$WORK/$1/posture/tests/"
}
# build NAME ARGS... - run the generator of copy NAME
build() { local t="$1"; shift; python3 -I "$WORK/$t/posture/tools/build_posture.py" "$@"; }
# flip FILE TEXT - replace the first byte after TEXT in FILE with ';'
flip() { python3 -I -c 'import sys; p, t = sys.argv[1], sys.argv[2].encode(); b = bytearray(open(p, "rb").read()); b[b.index(t) + len(t)] = 59; open(p, "wb").write(b)' "$1" "$2"; }
# json FILE EXPR - print the Python expression EXPR over the parsed FILE (d); empty output when FILE is unreadable
json() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); print(eval(sys.argv[2]))' "$1" "$2" 2>/dev/null; }
# validate DIR CHECKER [ARGS...] - validate_results.py on DIR with the catalog that CHECKER --list prints
validate() { local d="$1" c="$2"; shift 2; bash "$c" --list > "$WORK/cat.tsv"; python3 -I "$HERE/validate_results.py" "$d" --catalog "$WORK/cat.tsv" "$@"; }
# digest DIR - pack digest by the rule documented in tools/build_posture.py, computed with coreutils
digest() { (cd "$1" && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1); }

# tree
out="$(python3 -I "$ROOT/tools/build_posture.py" --check 2>&1)" || bad "tree: build_posture --check failed: $out"
out="$(python3 -I "$ROOT/tools/build_catalog.py" --check 2>&1)"; rc=$?
[ "$rc" = 0 ] && case "$out" in "catalog ok: "*) true ;; *) false ;; esac || bad "tree: build_catalog --check: exit $rc, output [$out]"

# stale
copy stale
flip "$WORK/stale/posture/packs/kisa-2026/linux/items/U-01/check.sh" '# U-01'
out="$(build stale --check 2>&1)"; rc=$?
# both checkers are stale: the Linux one for the fragment, the Windows one for the digest of pack kisa-2026 only
[ "$rc" = 1 ] && [ "$out" = "FAIL posture_check.sh: differs from its fragments (run tools/build_posture.py)
FAIL posture_check.ps1: differs from its fragments (run tools/build_posture.py)" ] || bad "stale: Linux item byte: exit $rc, output [$out]"
cp "$WORK/stale/posture/posture_check.ps1" "$WORK/old.ps1"
build stale >/dev/null 2>&1 && build stale --check >/dev/null 2>&1 || bad "stale: a build does not make the copy current"
grep -q '^# U-01;' "$WORK/stale/posture/posture_check.sh" || bad "stale: the rebuilt checker lacks the changed fragment"
[ "$(diff "$WORK/old.ps1" "$WORK/stale/posture/posture_check.ps1" | grep -c '^[<>]')" = 2 ] &&
  diff "$WORK/old.ps1" "$WORK/stale/posture/posture_check.ps1" | grep -q '^> kisa-2026|1.0.0|baseline|AGPL-3.0-only|82|' ||
  bad "stale: a Linux fragment changed more of the Windows checker than the pack digest"
flip "$WORK/stale/posture/packs/kisa-2026/windows/items/W-01/check.ps1" '# W-01'
build stale --check 2>&1 | grep -q '^FAIL posture_check.ps1: ' || bad "stale: a Windows item byte does not make posture_check.ps1 stale"
build stale >/dev/null 2>&1
sed -i 's/Restrict direct root login over remote terminals/Restrict direct root login remotely/' "$WORK/stale/posture/packs/kisa-2026/linux/items/U-01/meta.tsv"
out="$(build stale --check 2>&1)"
for f in posture_check.sh catalog/kisa-unix-2026.tsv; do
  printf '%s\n' "$out" | grep -q "^FAIL $f: " || bad "stale: a changed meta row does not make $f stale [$out]"
done
printf '%s\n' "$out" | grep -q '^FAIL catalog/kisa-windows-2026.tsv' && bad "stale: a Linux meta change made the Windows catalog stale"
build stale >/dev/null 2>&1
sed -i 's/^weak\tFAIL/weak\tPASS/' "$WORK/stale/posture/packs/kisa-2026/linux/items/U-01/expect.tsv"
out="$(build stale --check 2>&1)"
printf '%s\n' "$out" | grep -q '^FAIL tests/expect/weak.expect: ' || bad "stale: a changed expect row does not make weak.expect stale [$out]"
build stale >/dev/null 2>&1
grep -qx 'U-01 PASS' "$WORK/stale/posture/tests/expect/weak.expect" || bad "stale: the rebuilt weak.expect lacks the changed line"
echo '# hand edit' >> "$WORK/stale/posture/catalog/kisa-pc-2026.tsv"
build stale --check 2>&1 | grep -q '^FAIL catalog/kisa-pc-2026.tsv: differs from the item metas' || bad "stale: a hand edit of a catalog file is not found"

# packs
copy packs
build packs --platform linux --packs kisa-2026 >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] || bad "packs: custom build without --out-dir: exit $rc (want 2)"
build packs --platform linux --packs kisa-2026 --out-dir "$WORK/packs/posture" >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] || bad "packs: custom build into the posture directory: exit $rc (want 2)"
cmp -s "$ROOT/posture_check.sh" "$WORK/packs/posture/posture_check.sh" || bad "packs: a refused build changed the official checker"
if build packs --platform linux --packs kisa-2026 --out-dir "$WORK/kisa" >/dev/null 2>&1; then
  want="$(bash "$ROOT/posture_check.sh" --list | grep -c '^U-')"
  list="$(bash "$WORK/kisa/posture_check.sh" --list)" || bad "packs: --list of the kisa-2026 build failed"
  nu="$(printf '%s\n' "$list" | grep -c '^U-')"; nx="$(printf '%s\n' "$list" | grep -c '^X-')"
  [ "$want" -gt 0 ] && [ "$nu" = "$want" ] && [ "$nx" = 0 ] || bad "packs: kisa-2026 build lists $nu U items (want $want) and $nx X items (want 0)"
  [ -e "$WORK/kisa/posture_check.ps1" ] && bad "packs: --platform linux also wrote the Windows checker"
  bash "$WORK/kisa/posture_check.sh" -o "$WORK/kisa-run" --asset-id kisa --only U-01,U-05,U-14 >/dev/null 2>&1 || bad "packs: run of the kisa-2026 build failed"
  v="$(validate "$WORK/kisa-run" "$WORK/kisa/posture_check.sh" --only U-01,U-05,U-14 --family debian,rhel)" || bad "packs: kisa-2026 build result: $v"
  [ "$(json "$WORK/kisa-run/results.json" '[d["tool"]["build"]["official"]] + [p["id"] for p in d["tool"]["build"]["packs"]]')" = "[False, 'kisa-2026']" ] ||
    bad "packs: kisa-2026 build: tool.build is not official false with pack kisa-2026"
else
  bad "packs: build of pack kisa-2026 into --out-dir failed"
fi
if build packs --packs opsbom-x --out-dir "$WORK/x" > "$WORK/x.log" 2>&1; then
  grep -qx 'skipped posture_check.ps1: no selected pack has windows items' "$WORK/x.log" || bad "packs: opsbom-x build did not skip the Windows checker [$(cat "$WORK/x.log")]"
  [ "$(bash "$WORK/x/posture_check.sh" --list | cut -f1 | paste -sd, -)" = "X-01,X-02,X-03,X-04,X-05" ] || bad "packs: opsbom-x build does not list exactly X-01..X-05"
  bash "$WORK/x/posture_check.sh" -o "$WORK/x-run" --asset-id x >/dev/null 2>&1 || bad "packs: run of the opsbom-x build failed"
  v="$(validate "$WORK/x-run" "$WORK/x/posture_check.sh" --family debian,rhel)" || bad "packs: opsbom-x build result: $v"
  [ "$(json "$WORK/x-run/results.json" 'sorted({r["pack"] for r in d["results"]})')" = "['opsbom-x']" ] || bad "packs: opsbom-x results do not carry pack opsbom-x"
else
  bad "packs: build of pack opsbom-x failed: $(cat "$WORK/x.log")"
fi
out="$(build packs --platform windows --packs opsbom-x --out-dir "$WORK/xw" 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ "$out" = "build_posture: no selected pack has windows items" ] && [ ! -e "$WORK/xw/posture_check.ps1" ] ||
  bad "packs: Windows build of opsbom-x: exit $rc, output [$out] (want exit 2 and no checker)"
# output errors are one line with exit 2, and a run writes all of its files or none
: > "$WORK/afile"; mkdir -p "$WORK/part/posture_check.ps1"
for o in "$WORK/afile" /proc/nope "$WORK/part"; do
  out="$(build packs --out-dir "$o" 2>&1)"; rc=$?
  [ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && case "$out" in build_posture:*) true ;; *) false ;; esac || bad "packs: --out-dir $o: exit $rc [$out]"
done
[ ! -e "$WORK/part/posture_check.sh" ] || bad "packs: the Linux checker was written although the Windows one could not be"
# the identifiers and the notice of a build come from its packs: kisa-2026 alone has no extension, opsbom-x alone no
# baseline id and no KISA notice
if [ -f "$WORK/kisa-run/results.json" ] && [ -f "$WORK/x-run/results.json" ]; then
  [ "$(json "$WORK/kisa-run/results.json" 'd["baseline"]')" = "{'id': 'OPSBOM-KISA-REF-UNIX-2026'}" ] &&
    [ "$(head -n 1 "$WORK/kisa-run/summary.txt")" = "opsbom-posture 1.2.0  baseline OPSBOM-KISA-REF-UNIX-2026" ] || bad "packs: kisa-2026 build baseline [$(json "$WORK/kisa-run/results.json" 'd["baseline"]')]"
  [ "$(json "$WORK/x-run/results.json" 'd["baseline"]')" = "{'id': '', 'extension': 'OPSBOM-X-1'}" ] &&
    [ "$(head -n 1 "$WORK/x-run/summary.txt")" = "opsbom-posture 1.2.0  baseline - + OPSBOM-X-1" ] && ! grep -q KISA "$WORK/x-run/summary.txt" ||
    bad "packs: opsbom-x build baseline [$(json "$WORK/x-run/results.json" 'd["baseline"]')] or a KISA notice"
else
  bad "packs: no results of the kisa-2026 and opsbom-x builds"
fi

# layout CASE WANT - run --check on copy CASE; want exit 2 and one output line that contains WANT
layout() {
  local out rc
  out="$(build "$1" --check 2>&1)"; rc=$?
  [ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && case "$out" in *"$2"*) true ;; *) false ;; esac ||
    bad "layout $1: exit $rc, output [$out] (want exit 2 and one line with [$2])"
}
P=posture/packs/kisa-2026
copy name; sed 's/^c_U-02()/c_U-99()/' "$ROOT/packs/kisa-2026/linux/items/U-02/check.sh" > "$WORK/name/$P/linux/items/U-02/check.sh"
layout name "defines c_U-99, expected c_U-02"
copy unlisted; cp "$ROOT/packs/kisa-2026/linux/lib/02-rservices-on.sh" "$WORK/unlisted/$P/linux/lib/99-extra.sh"
layout unlisted "lib/99-extra.sh: fragment not listed"
copy twice; echo 'items/U-01' >> "$WORK/twice/$P/linux/order.txt"
layout twice "items/U-01 is listed twice"
copy missing; rm "$WORK/missing/posture/src/windows/parts/07-json-csv.ps1"
layout missing "07-json-csv.ps1: fragment not found"
copy flag; sed -i '2s/\t-$/\twin-pc/' "$WORK/flag/$P/linux/items/U-01/meta.tsv"
layout flag "U-01/meta.tsv: flags 'win-pc'"
copy var; sed -i '/^MESSENGERS$/d' "$WORK/var/$P/windows/vars.txt"
layout var "variable MESSENGERS is assigned in a fragment but not listed in vars.txt"
copy extra; : > "$WORK/extra/$P/linux/items/U-01/notes.txt"
layout extra "U-01/notes.txt: file not listed"
copy link; ln -s ../U-02 "$WORK/link/$P/linux/items/U-01/other"
layout link "U-01/other: symbolic link in a pack"
copy foreign; echo 'X-01' >> "$WORK/foreign/$P/profiles/kisa-2026-unix.tsv"
layout foreign "X-01 is not an item of pack kisa-2026"
# what a selection of packs would change silently: a top-level variable of another pack, of the CATALOG block or of
# the core (also indented, also an unlisted Windows one), a function defined twice (PowerShell without regard to
# case), code at the top level of a pack fragment, a platform directory without items, a title that a spreadsheet
# reads as a formula, CR line endings
X=posture/packs/opsbom-x; XF="$X/linux/items/X-01/check.sh"; WL="$P/windows/lib/12-messengers.ps1"
copy topvar; echo '  EOS_TABLE=x' >> "$WORK/topvar/$XF"
layout topvar "top-level variable EOS_TABLE is also assigned by pack kisa-2026"
copy topblock; echo 'BUILD_OFFICIAL=1' >> "$WORK/topblock/$XF"
layout topblock "top-level variable BUILD_OFFICIAL is also assigned by the core (the CATALOG block)"
copy topcore; echo 'EV_MAX' >> "$WORK/topcore/$P/windows/vars.txt"; echo '$EV_MAX = 1' >> "$WORK/topcore/$WL"
layout topcore "top-level variable ev_max is also assigned by the core"
copy topindent; echo '    $NEWVAR = 1' >> "$WORK/topindent/$WL"
layout topindent "NEWVAR is assigned at the top level but is not listed in windows/vars.txt"
copy funcpack; echo 'rservices_on() { :; }' >> "$WORK/funcpack/$XF"
layout funcpack "function rservices_on is also defined by pack kisa-2026"
copy funccore; printf 'function mASK { $args }\n' >> "$WORK/funccore/$WL"
layout funccore "function mASK is also defined by the core"
copy funcscope; printf 'function script:NewHelper { $args }\n' >> "$WORK/funcscope/$WL"
layout funcscope "function script:NewHelper has a scope prefix"
copy topcode; echo 'uname -a' >> "$WORK/topcode/$XF"
layout topcode "command 'uname' at the top level runs when the checker loads"
copy topcodeps; echo 'Get-Date' >> "$WORK/topcodeps/$WL"
layout topcodeps "'Get-Date' at the top level runs when the checker loads"
# a function body that is not a brace group (the later top-level brace group was once taken as that body), a
# subscript that bash evaluates as arithmetic, reserved variables of the shell, and PowerShell code after a # that
# follows a string ('a'#{ once added a { to the function and hid the Get-Date after it)
copy fnbody; printf 'acme_f() case x in *) ;; esac\n{ uname -a; }\n' >> "$WORK/fnbody/$XF"
layout fnbody "function acme_f: the body is not a brace group"
copy fnsub; printf 'acme_g() ( uname -a )\n' >> "$WORK/fnsub/$XF"
layout fnsub "function acme_g: the body is not a brace group"
copy subscript; echo 'ACME_Z[ACME_Y]=1' >> "$WORK/subscript/$XF"
layout subscript "subscript [ACME_Y] of ACME_Z at the top level"
copy arrsub; echo 'ACME_A=( [0]=a [ACME_Y]=b )' >> "$WORK/arrsub/$XF"
layout arrsub "subscript [ACME_Y] of ACME_A at the top level"
copy tilde; echo 'ACME_H=~root' >> "$WORK/tilde/$XF"
layout tilde "unquoted ~ in the value of ACME_H at the top level"
copy glob; echo 'ACME_G=( /etc/* )' >> "$WORK/glob/$XF"
layout glob "unquoted * in the value of ACME_G at the top level"
copy reserved; echo 'TMOUT=1' >> "$WORK/reserved/$XF"
layout reserved "TMOUT at the top level changes how the shell or the programs it starts behave"
copy reservedps; echo 'OFS' >> "$WORK/reservedps/$P/windows/vars.txt"; echo "\$OFS = ','" >> "$WORK/reservedps/$WL"
layout reservedps "OFS is an automatic or preference variable of PowerShell"
copy pshash; printf 'function XHelper {\n    $a = %s#{\n}\nGet-Date\nWrite-Output %s#}\n' "'a'" "'b'" >> "$WORK/pshash/$WL"
layout pshash "'Get-Date' at the top level runs when the checker loads"
# the help placeholders of identity.tsv: each once in the first core fragment
copy helpmark; sed -i 's/{{help-only}}/(e.g. U-01)/' "$WORK/helpmark/posture/src/linux/parts/01-header.sh"
layout helpmark "needs {{help-only}} once"
copy libonly; mkdir -p "$WORK/libonly/$X/windows/lib"; printf 'lib/01-x.ps1\n' > "$WORK/libonly/$X/windows/order.txt"
head -n 2 "$WORK/libonly/$WL" > "$WORK/libonly/$X/windows/lib/01-x.ps1"; printf 'function XHelper { 1 }\n' >> "$WORK/libonly/$X/windows/lib/01-x.ps1"
layout libonly "windows/order.txt: lists no item"
copy formula; sed -i '2s/Restrict direct root login over remote terminals/=HYPERLINK(1)/' "$WORK/formula/$P/linux/items/U-01/meta.tsv"
layout formula "title_en must not start with =, +, -, @, tab or CR"
copy crlf; sed -i 's/$/\r/' "$WORK/crlf/$X/pack.tsv"
layout crlf "pack.tsv: CR in line 1 (Windows line endings); use LF line endings"

# profiles (official checker)
C="$ROOT/posture_check.sh"
list="$(bash "$C" --list --profile kisa-2026-unix)"
[ "$(printf '%s\n' "$list" | grep -c '^U-')" = 67 ] && [ "$(printf '%s\n' "$list" | grep -c '^X-')" = 0 ] ||
  bad "profiles: --profile kisa-2026-unix lists $(printf '%s\n' "$list" | grep -c '^U-') U and $(printf '%s\n' "$list" | grep -c '^X-') X items (want 67 and 0)"
[ "$(bash "$C" --list --profile opsbom-x | cut -f1 | paste -sd, -)" = "X-01,X-02,X-03,X-04,X-05" ] || bad "profiles: --profile opsbom-x does not list exactly X-01..X-05"
want="$(bash "$C" --list --severity H | grep -c '^U-')"
got="$(bash "$C" --list --profile kisa-2026-unix --severity H | wc -l)"
[ "$want" -gt 0 ] && [ "$got" = "$want" ] || bad "profiles: --profile kisa-2026-unix --severity H lists $got items (want $want)"
[ "$(bash "$C" --list --profile opsbom-x,kisa-2026-unix,opsbom-x | wc -l)" = 72 ] || bad "profiles: two profiles (one repeated) do not give 72 items"
out="$(bash "$C" -o "$WORK/prof-run" --profile kisa-2026-unix,nope 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ "$out" = "[-] unknown profile: nope (see --list-profiles)" ] && [ ! -e "$WORK/prof-run" ] ||
  bad "profiles: unknown profile: exit $rc, output [$out], output directory created: $([ -e "$WORK/prof-run" ] && echo yes || echo no)"
for v in '' ',' 'Kisa-2026-unix' '*'; do
  bash "$C" --list --profile "$v" >/dev/null 2>&1; rc=$?; [ "$rc" = 2 ] || bad "profiles: --profile [$v] accepted (exit $rc)"
done
# the list is split at commas only (as on Windows): white space around an id is trimmed, white space inside one is
# an unknown profile, found before the output directory is created
out="$(bash "$C" -o "$WORK/prof-ws" --profile 'opsbom-x kisa-2026-unix' 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ "$out" = "[-] unknown profile: opsbom-x kisa-2026-unix (see --list-profiles)" ] && [ ! -e "$WORK/prof-ws" ] ||
  bad "profiles: a profile list split at white space: exit $rc, output [$out]"
[ "$(bash "$C" --list --profile ' opsbom-x , kisa-2026-unix ' | wc -l)" = 72 ] || bad "profiles: white space around profile ids is not trimmed"
# control characters of an unknown profile id are printed quoted (printf %q), never raw
out="$(bash "$C" -o "$WORK/prof-esc" --profile "$(printf 'a\033[31mb\302\233')" 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ "$out" = "[-] unknown profile: \$'a\\E[31mb\\302\\233' (see --list-profiles)" ] && ! printf '%s' "$out" | LC_ALL=C grep -q '[^[:print:]]' ||
  bad "profiles: an unknown profile with control characters: exit $rc, output [$(printf '%s' "$out" | od -c | head -n 3)]"

# lists
want="$(printf 'kisa-2026\t1.0.0\tbaseline\tAGPL-3.0-only\t67\t%s\nopsbom-x\t1.0.0\tbaseline\tAGPL-3.0-only\t5\t%s' "$(digest "$ROOT/packs/kisa-2026")" "$(digest "$ROOT/packs/opsbom-x")")"
[ "$(bash "$C" --list-packs)" = "$want" ] || bad "lists: --list-packs [$(bash "$C" --list-packs)] (want [$want])"
[ "$(bash "$C" --list-profiles)" = "$(printf 'kisa-2026-unix\tkisa-2026\t67\nopsbom-x\topsbom-x\t5')" ] || bad "lists: --list-profiles [$(bash "$C" --list-profiles)]"
grep -qF "kisa-2026|1.0.0|baseline|AGPL-3.0-only|82|$(digest "$ROOT/packs/kisa-2026")" "$ROOT/posture_check.ps1" || bad "lists: the Windows checker lacks the kisa-2026 pack row with 82 items"
vs="$(bash "$ROOT/posture_check.sh" --version)"; vp="$(sed -n "s/^\$POSTURE_CHECK_VERSION = '\(.*\)'\$/\1/p" "$ROOT/posture_check.ps1")"
vr="$(sed -n 's/^TOOL_VERSION = "\(.*\)"$/\1/p' "$ROOT/posture_report.py")"
[ -n "$vp" ] && [ "$vs" = "opsbom-posture $vp" ] && [ "$vp" = "$vr" ] || bad "lists: versions differ: posture_check.sh [$vs], posture_check.ps1 [$vp], posture_report.py [$vr]"

# flags: ids of the CATALOG rows of a checker that carry FLAG (field 8)
flagged() { awk -v f="$2" '/^# BEGIN CATALOG/ { on = 1; next } /^# END CATALOG/ { on = 0 } on { sub(/^(CATALOG=.|\$CATALOG = @.)/, "") }
  on && /\|/ { n = split($0, a, "|"); if (n >= 9) { m = split(a[8], fl, ","); for (k = 1; k <= m; k++) if (fl[k] == f) print a[1] } }' "$1" | paste -sd, -; }
[ "$(flagged "$ROOT/posture_check.sh" fs-scan)" = "U-15,U-23,U-25" ] || bad "flags: fs-scan in posture_check.sh on [$(flagged "$ROOT/posture_check.sh" fs-scan)] (want U-15,U-23,U-25)"
[ "$(flagged "$ROOT/posture_check.ps1" fs-scan)" = "W-22,W-43,W-58" ] || bad "flags: fs-scan in posture_check.ps1 on [$(flagged "$ROOT/posture_check.ps1" fs-scan)] (want W-22,W-43,W-58)"
[ "$(flagged "$ROOT/posture_check.ps1" win-pc)" = "$(seq -f 'PC-%02g' 1 18 | paste -sd, -)" ] || bad "flags: win-pc is not exactly on PC-01..PC-18"
[ "$(flagged "$ROOT/posture_check.ps1" win-server)" = "$(seq -f 'W-%02g' 1 64 | paste -sd, -)" ] || bad "flags: win-server is not exactly on W-01..W-64"

# official: tool.build, pack per result, no refs, empty profiles; the added fields come after the 1.0.0 ones
bash "$C" -o "$WORK/off-run" --asset-id off --only U-05,X-03 >/dev/null 2>&1 || bad "official: run failed"
got="$(json "$WORK/off-run/results.json" '[d["tool"]["build"]["official"], [(p["id"], p["kind"]) for p in d["tool"]["build"]["packs"]], [(r["id"], r["pack"], "refs" in r) for r in d["results"]], d["profiles"], list(d)[-1], list(d["tool"])[-1], list(d["results"][0])[-2:]]')"
[ "$got" = "[True, [('kisa-2026', 'baseline'), ('opsbom-x', 'baseline')], [('U-05', 'kisa-2026', False), ('X-03', 'opsbom-x', False)], [], 'profiles', 'build', ['evidence', 'pack']]" ] ||
  bad "official: added fields [$got]"
bash "$C" -o "$WORK/off-prof" --asset-id off --profile opsbom-x --only X-03 >/dev/null 2>&1
[ "$(json "$WORK/off-prof/results.json" 'd["profiles"]')" = "['opsbom-x']" ] || bad "official: --profile opsbom-x not recorded in profiles"
grep -qx 'selection severity= risk= only=X-03 skip= profile=opsbom-x' "$WORK/off-prof/summary.txt" || bad "official: --profile not in the selection line of summary.txt"
bash "$C" -o "$WORK/off-dup" --asset-id off --profile ' opsbom-x,opsbom-x' --only X-03 >/dev/null 2>&1
[ "$(json "$WORK/off-dup/results.json" 'd["profiles"]')" = "['opsbom-x']" ] || bad "official: a repeated profile is recorded twice in profiles [$(json "$WORK/off-dup/results.json" 'd["profiles"]')]"
[ "$(json "$WORK/off-run/results.json" 'd["baseline"]')" = "{'id': 'OPSBOM-KISA-REF-UNIX-2026', 'extension': 'OPSBOM-X-1'}" ] &&
  [ "$(head -n 1 "$WORK/off-run/summary.txt")" = "opsbom-posture 1.2.0  baseline OPSBOM-KISA-REF-UNIX-2026 + OPSBOM-X-1" ] &&
  grep -q '^Not issued or endorsed by KISA\. ' "$WORK/off-run/summary.txt" || bad "official: baseline ids or notice of the official build"
# official report: no pack line for the official packs, no control id in the item titles, the notice once, the
# platform in Korean, the basis of the apply risk in the closing paragraph
if python3 -I "$ROOT/posture_report.py" "$WORK/off-run" -o "$WORK/off-rep" >/dev/null 2>"$WORK/rlog"; then
  H="$WORK/off-rep/report.html"
  grep -q '점검 팩 \(kisa-2026\|opsbom-x\)' "$H" && bad "official report: report.html shows the pack line of an official pack"
  grep -q ', 공통 통제 ' "$H" && bad "official report: report.html shows the control id in an item title"
  [ "$(grep -o '이 보고서는 KISA 상세가이드를 참고한' "$H" | wc -l)" = 1 ] || bad "official report: the notice is not shown exactly once"
  got="$(python3 -I -c 'import json, re, sys
p = json.load(open(sys.argv[1], encoding="utf-8"))["host"]["platform"]
ko = {"container": "컨테이너", "vm": "가상 머신", "ec2": "EC2", "physical": "물리 서버", "unknown": "미확인"}[p]
print(f"<td>{ko}</td>" in open(sys.argv[2], encoding="utf-8").read())' "$WORK/off-run/results.json" "$H")"
  [ "$got" = True ] || bad "official report: the platform is not shown in Korean"
  grep -q '<p class="muted">표시 기준: .*NIST SP 800-128' "$H" || bad "official report: the basis of the apply risk is not in the closing paragraph"
  grep -q '적용 시 영향: ' "$H" && bad "official report: the item details repeat the apply impact of the apply risk tables"
  grep -q '담당자가 운영 정책과 환경에 비추어 확인해야 합니다' "$H" || bad "official report: the notice lacks the check by the person in charge"
  grep -q '<h1>보안 설정 점검 결과</h1>' "$H" || bad "official report: default title"
else
  bad "official report: report failed: $(cat "$WORK/rlog")"
fi
# Korean verdict summaries: the table covers the verdict texts of the sources; report.html shows them, findings.csv
# also as recorded; a summary that the table does not cover in full, and the summaries of a build that is not
# official, stay in English
v="$(python3 -I "$HERE/summary_ko_check.py")" || bad "summary table: $v"
mkdir -p "$WORK/ko/in/a" "$WORK/ko/in/b"
python3 -I - "$WORK/off-run/results.json" "$WORK/ko" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
text = {"U-05": "Only root has UID 0", "X-03": "SSH requires key-based authentication; an unknown clause"}
for r in d["results"]:
    r["summary"] = text[r["id"]]
for n, end in (("a", "2026-01-02T00:00:00Z"), ("b", "2026-01-01T00:00:00Z")):
    d["run"]["finished"] = end
    json.dump(d, open(f"{sys.argv[2]}/in/{n}/results.json", "w", encoding="utf-8"))
d["tool"]["build"]["official"] = False
json.dump(d, open(f"{sys.argv[2]}/custom.json", "w", encoding="utf-8"))
EOF
if python3 -I "$ROOT/posture_report.py" "$WORK/ko/in" -o "$WORK/ko/rep" --cdx >/dev/null 2>"$WORK/rlog" &&
   python3 -I "$ROOT/posture_report.py" "$WORK/ko/custom.json" -o "$WORK/ko/rep2" >/dev/null 2>>"$WORK/rlog"; then
  grep -q ' off · UID 0 계정은 root뿐임</summary>' "$WORK/ko/rep/report.html" || bad "summary: report.html does not show the Korean summary"
  grep -q ' off · SSH requires key-based authentication; an unknown clause</summary>' "$WORK/ko/rep/report.html" || bad "summary: a summary with an unknown clause is not shown as recorded"
  grep -q ',UID 0 계정은 root뿐임,.*,Only root has UID 0.$' "$WORK/ko/rep/findings.csv" || bad "summary: findings.csv lacks the Korean or the recorded summary"
  grep -q '"predicate": "Only root has UID 0"' "$WORK/ko/rep/posture.cdx.json" || bad "summary: posture.cdx.json does not keep the recorded summary"
  grep -q ' off · Only root has UID 0</summary>' "$WORK/ko/rep2/report.html" || bad "summary: a build that is not official gets the Korean summary"
  # results with the same asset id: a warning, a line in the report, exit 0
  [ "$(cat "$WORK/rlog")" = "warning: 2 results have the asset id 'off'; only the newest one is used (finished '2026-01-02T00:00:00Z')" ] || bad "same asset id: stderr [$(cat "$WORK/rlog")]"
  grep -q '자산 ID가 같은 결과는 최근 1개만 표시합니다: off(2개)<' "$WORK/ko/rep/report.html" || bad "same asset id: report.html has no line"
  grep -q '자산 ID가 같은' "$WORK/ko/rep2/report.html" && bad "same asset id: report.html has the line for a single result"
else
  bad "summary: report failed: $(cat "$WORK/rlog")"
fi
# summaries that no checker writes end in time and without a traceback; one that a row covers only in part, or that is
# longer than the limit, is shown as recorded; a file named twice is one result
v="$(timeout 20 python3 -B -I - "$ROOT" 2>&1 <<'EOF'
import pathlib, sys
sys.path.insert(0, sys.argv[1])
import posture_report as r
ko = r.SummaryKo(pathlib.Path(sys.argv[1]) / "catalog" / "summary.ko.tsv")
long = "Password policy: " + "; ".join(["PASS_MAX_DAYS unset"] * 25)
for s in ("a:1: " * 400, "a:1: " * 140 + "zzz" + " (per-user files not read)" * 49, "a:1: b; c, " * 180, long + "; PASS_MAX_DAYS unset" * 80,
          "Firewall product X is not running and is enabled", "Firewall product X (Y is enabled"):
    if ko.text(s) != s:
        print("translated:", s[:60])
for s in (long, "Session timeout 600s, csh autologout 10 min (system start-up files; per-user files not read)"):
    if ko.text(s) == s:
        print("not translated:", s[:60])
EOF
)" && [ -z "$v" ] || bad "summary: unusual texts: ${v:-time limit}"
v="$(python3 -I "$ROOT/posture_report.py" "$WORK/ko/in/a/results.json" "$WORK/ko/in/a" -o "$WORK/ko/rep3" 2>&1 >/dev/null)"
[ -z "$v" ] || bad "same file twice: [$v]"
# the report archive of a release: the same bytes on every build, and the unpacked directory needs nothing else
if python3 -I "$ROOT/tools/build_report_zip.py" "$WORK/rep1.zip" && python3 -I "$ROOT/tools/build_report_zip.py" "$WORK/rep2.zip" &&
   cmp "$WORK/rep1.zip" "$WORK/rep2.zip" && mkdir "$WORK/zip" && (cd "$WORK/zip" && python3 -I -m zipfile -e "$WORK/rep1.zip" . &&
   python3 -I opsbom-posture-report/posture_report.py "$WORK/off-run" -o rep --cdx) >/dev/null 2>"$WORK/rlog"; then
  cmp "$WORK/zip/rep/findings.csv" "$WORK/off-rep/findings.csv" || bad "archive: findings.csv differs from the report of the repository"
else
  bad "archive: $(cat "$WORK/rlog")"
fi
# the offline guide has the same commands in both languages
D="$ROOT/../docs"; blocks() { awk '/^```/ { on = !on } on' "$1"; }
[ -n "$(blocks "$D/offline.md")" ] && [ "$(blocks "$D/offline.md")" = "$(blocks "$D/offline.ko.md")" ] || bad "texts: the commands of docs/offline.md and docs/offline.ko.md differ"
# host count of the report header: servers and PCs apart only when both are present
got="$(python3 -I -c 'import sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1])
import posture_report as r
run = lambda *ids: {"results": [{"id": i} for i in ids]}
print(r.host_count_text([run("U-01"), run("PC-01", "PC-02")]), r.host_count_text([run("U-01"), run("W-01")]), r.host_count_text([run("PC-01")]), sep="|")' "$ROOT")"
[ "$got" = "점검 대상 2대(서버 1대, PC 1대)|서버 2대|PC 1대" ] || bad "report: host count text [$got]"
# the --help of the official build keeps the examples of its packs (identity.tsv help-only, help-full)
bash "$C" --help | grep -qxF '  --only IDS         run only these items, comma separated (e.g. U-01,U-18)' &&
  bash "$C" --help | grep -qxF '  --full             filesystem scans (such as U-15 U-23 U-25) walk every local filesystem' ||
  bad "official: --help lacks the examples of the official packs"

# testpack
copy tp; cp -R "$HERE/packs/tst-example" "$WORK/tp/posture/packs/"
T="$WORK/tp-out/posture_check.sh"
if build tp --packs tst-example --platform linux --out-dir "$WORK/tp-out" >/dev/null 2>&1; then
  [ "$(bash "$T" --list | cut -f1)" = TST-2026-0001 ] || bad "testpack: --list does not show TST-2026-0001"
  [ "$(bash "$T" --list --profile tst-example | cut -f1)" = TST-2026-0001 ] || bad "testpack: --profile tst-example does not select TST-2026-0001"
  bash "$T" -o "$WORK/tp-run" --asset-id tst-example --only TST-2026-0001 >/dev/null 2>&1 || bad "testpack: run failed"
  v="$(validate "$WORK/tp-run" "$T" --family debian,rhel)" || bad "testpack: result: $v"
  got="$(json "$WORK/tp-run/results.json" '[d["tool"]["build"]["official"], [(p["id"], p["version"], p["kind"]) for p in d["tool"]["build"]["packs"]], [(r["id"], r["status"], r["pack"], r["refs"]) for r in d["results"]]]')"
  [ "$got" = "[False, [('tst-example', '0.1.0', 'advisory')], [('TST-2026-0001', 'PASS', 'tst-example', {'example': ['EX-1', 'EX-2(1)']})]]" ] ||
    bad "testpack: result fields [$got]"
  [ "$(json "$WORK/tp-run/results.json" 'd["tool"]["build"]["packs"][0]["sha256"]')" = "$(digest "$HERE/packs/tst-example")" ] || bad "testpack: pack digest differs from the sha256sum pipeline"
  bash -s -- -o "$WORK/tp-pipe" --asset-id tst-example < "$T" >/dev/null 2>&1
  [ "$(json "$WORK/tp-pipe/results.json" '[(r["status"], r["summary"][:23], r["evidence"]) for r in d["results"]]')" = "[('MANUAL', 'filesystem scan not run', [])]" ] ||
    bad "testpack: piped run does not report the fs-scan item MANUAL without running it"
  if python3 -I "$ROOT/posture_report.py" "$WORK/tp-run" -o "$WORK/tp-rep" --cdx >/dev/null 2>"$WORK/rlog"; then
    head -n 1 "$WORK/tp-rep/findings.csv" | grep -q ',점검 팩,참조' || bad "testpack: findings.csv has no pack and reference columns"
    grep -q ',tst-example,"example: EX-1, EX-2(1)"' "$WORK/tp-rep/findings.csv" || bad "testpack: findings.csv lacks the pack or references of the item"
    grep -q '점검 팩 tst-example · 참조 example: EX-1, EX-2(1)' "$WORK/tp-rep/report.html" || bad "testpack: report.html lacks the pack and references line"
    [ "$(json "$WORK/tp-rep/posture.cdx.json" '[(s["bom-ref"], s.get("version"), [(p["name"], p["value"]) for q in s["requirements"] for p in q["properties"] if p["name"].startswith(("hexamind:posture:pack", "hexamind:posture:ref:"))]) for s in d["definitions"]["standards"] if s["bom-ref"].startswith("std:pack:")]')" = \
      "[('std:pack:tst-example', '0.1.0', [('hexamind:posture:pack', 'tst-example'), ('hexamind:posture:ref:example', 'EX-1'), ('hexamind:posture:ref:example', 'EX-2(1)')])]" ] ||
      bad "testpack: posture.cdx.json lacks the pack standard or its properties"
  else
    bad "testpack: report failed: $(cat "$WORK/rlog")"
  fi
  [ -n "$KEEP" ] && mkdir -p "$KEEP/tst-example" && cp "$WORK/tp-run/results.json" "$KEEP/tst-example/"
  # a build without the official packs carries none of their identifiers and notices
  bash "$T" -o "$WORK/tp-run2" --asset-id tst-example > "$WORK/tp-run2.log" 2>&1; bash "$T" --help >> "$WORK/tp-run2.log" 2>&1
  [ "$(json "$WORK/tp-run/results.json" 'd["baseline"]')" = "{'id': ''}" ] && [ "$(head -n 1 "$WORK/tp-run/summary.txt")" = "opsbom-posture 1.2.0  baseline -" ] &&
    ! grep -l KISA "$WORK/tp-run2/results.json" "$WORK/tp-run2/results.csv" "$WORK/tp-run2/summary.txt" "$WORK/tp-run2.log" ||
    bad "testpack: a build of tst-example alone has a baseline id or the KISA notice in its output"
  # nor anywhere in the checker (comments included), and its --help names no item of the official packs
  [ "$(grep -c KISA "$T")" = 0 ] || bad "testpack: the checker of tst-example alone has KISA in $(grep -c KISA "$T") lines: $(grep -n KISA "$T" | head -n 3)"
  bash "$T" --help | grep -q '[UWX]-[0-9]' && bad "testpack: --help of tst-example alone names an item of the official packs: $(bash "$T" --help | grep '[UWX]-[0-9]')"
  # the 5x time limit of an fs-scan item: the item records the arguments of the timeout process that runs it
  copy tl; mkdir -p "$WORK/tl/posture/packs/tst-time"; cp -R "$HERE/packs/tst-example/." "$WORK/tl/posture/packs/tst-time/"
  TL="$WORK/tl/posture/packs/tst-time"; sed -i 's/^id\ttst-example$/id\ttst-time/' "$TL/pack.tsv"; rm -r "$TL/mappings"
  mv "$TL/profiles/tst-example.tsv" "$TL/profiles/tst-time.tsv"
  cp -R "$TL/linux/items/TST-2026-0001" "$TL/linux/items/TST-2026-0002"; echo 'items/TST-2026-0002' >> "$TL/linux/order.txt"
  sed -i 's/TST-2026-0001/TST-2026-0002/; s/\tfs-scan$/\t-/' "$TL/linux/items/TST-2026-0002/meta.tsv"
  for i in 0001 0002; do
    { head -n 2 "$HERE/packs/tst-example/linux/items/TST-2026-0001/check.sh"
      printf 'c_TST-2026-%s() {\n  ev "$(tr '"'"'\\000'"'"' '"'"' '"'"' < /proc/$PPID/cmdline | cut -d'"'"' '"'"' -f1-4)"\n  res PASS "ran"\n}\n' "$i"; } > "$TL/linux/items/TST-2026-$i/check.sh"
  done
  if build tl --packs tst-time --platform linux --out-dir "$WORK/tl-out" >/dev/null 2>&1; then
    bash "$WORK/tl-out/posture_check.sh" -o "$WORK/tl-run" --asset-id tl --timeout 7 >/dev/null 2>&1
    got="$(json "$WORK/tl-run/results.json" '[(r["id"], r["evidence"]) for r in d["results"]]')"
    [ "$got" = "[('TST-2026-0001', ['timeout -k 5 35']), ('TST-2026-0002', ['timeout -k 5 7'])]" ] || bad "testpack: time limits of an fs-scan item and another item [$got]"
  else
    bad "testpack: build of the time limit pack failed: $(build tl --packs tst-time --platform linux --out-dir "$WORK/tl-out" 2>&1)"
  fi
  # a Windows build without the official packs: no baseline id, no KISA notice and no KISA help text
  copy tw; cp -R "$HERE/packs/tst-example" "$WORK/tw/posture/packs/"; TW="$WORK/tw/posture/packs/tst-example"
  mkdir -p "$TW/windows/items/TST-2026-0002"; printf 'items/TST-2026-0002\n' > "$TW/windows/order.txt"; echo TST-2026-0002 >> "$TW/profiles/tst-example.tsv"
  { head -n 2 "$TW/linux/items/TST-2026-0001/check.sh"; printf 'function c_TST_2026_0002 {\n    res %s %s\n}\n' "'PASS'" "'ran'"; } > "$TW/windows/items/TST-2026-0002/check.ps1"
  sed 's/^TST-2026-0001/TST-2026-0002/; s/\tfs-scan$/\t-/' "$TW/linux/items/TST-2026-0001/meta.tsv" > "$TW/windows/items/TST-2026-0002/meta.tsv"
  if build tw --packs tst-example --platform windows --out-dir "$WORK/tw-out" >/dev/null 2>&1; then
    W="$WORK/tw-out/posture_check.ps1"
    [ "$(grep -c KISA "$W")" = 0 ] || bad "testpack: the Windows build of tst-example has KISA in $(grep -c KISA "$W") lines: $(grep -n KISA "$W" | head -n 3)"
    sed -n '1,/^# ---- end of help/p' "$W" | grep -q '\(U\|W\|X\|PC\)-[0-9x]' && bad "testpack: -Help of the Windows build of tst-example names an item of the official packs"
    grep -qx "\$BASELINE_IDS = @{ server = ''; pc = '' }" "$W" && [ "$(sed -n '/^\$NOTICE_KO = @/,/^.@$/p' "$W" | wc -l)" = 2 ] ||
      bad "testpack: the Windows build of tst-example has baseline ids or a Korean notice"
  else
    bad "testpack: Windows build of tst-example failed: $(build tw --packs tst-example --platform windows --out-dir "$WORK/tw-out" 2>&1)"
  fi
else
  bad "testpack: build of tests/packs/tst-example failed: $(build tp --packs tst-example --platform linux --out-dir "$WORK/tp-out" 2>&1)"
fi

# texts: facts of the catalog and the report that a wording change must keep (U-40: clients that already mounted lose
# access too; W-37 and PC-08: what is not visible, which is not "none"; the report basis: items divided by impact)
grep -q $'^U-40\t.*이미 마운트한 클라이언트도 접근이 거부됨' "$ROOT/catalog/kisa-unix-2026.tsv" || bad "texts: U-40 risk reason lacks the clients already mounted"
grep -q $'^W-37\t.*다른 사용자의 작업이 보이지 않으므로, 보이는 작업이 하나도 없어도 수동 확인' "$ROOT/catalog/kisa-windows-2026.tsv" || bad "texts: W-37 note lacks \"not visible\""
grep -q $'^PC-08\t.*다른 디스크의 펌웨어 부팅 항목은 이 메뉴에 보이지 않음' "$ROOT/catalog/kisa-pc-2026.tsv" || bad "texts: PC-08 note lacks \"not visible\""
grep -q '설정 강화 항목을 운영 영향에 따라 단계로 나누는 일반적인 관행' "$ROOT/posture_report.py" || bad "texts: the report basis does not divide items by impact"
grep -qF 'vsftpd banner_file $vf is not readable here; vsftpd refuses every connection while it cannot read that file' "$ROOT/posture_check.sh" || bad "texts: U-62 states the unreadable banner_file as a fact"

# v1.0.0: the released checker's result still passes the validator, and the report over it has none of the additions
F="$HERE/data/results-1.0.0.json"
v="$(python3 -I -c 'import json, sys; sys.dont_write_bytecode = True; sys.path.insert(0, sys.argv[1])
import validate_results as m; e = m.shape_errors(json.load(open(sys.argv[2], encoding="utf-8"))); print("; ".join(e)); sys.exit(1 if e else 0)' "$HERE" "$F")" ||
  bad "v1.0.0: validate_results: $v"
mkdir -p "$WORK/v100/in"; cp "$F" "$WORK/v100/in/results.json"
if python3 -I "$ROOT/posture_report.py" "$WORK/v100/in" -o "$WORK/v100/rep" --cdx >/dev/null 2>"$WORK/rlog"; then
  [ "$(head -n 1 "$WORK/v100/rep/findings.csv")" = $'\xef\xbb\xbf서버,항목,중요도,적용 위험,공통 통제,점검 항목,상태,판정 요약,판단 기준,적용 시 유의,적용 위험 근거,판정 요약(원문)\r' ] ||
    bad "v1.0.0: findings.csv header"
  grep -q '점검 팩\|<th>프로필' "$WORK/v100/rep/report.html" && bad "v1.0.0: report.html shows pack or profile parts for a 1.0.0 result"
  grep -q 'std:pack:\|hexamind:posture:pack\|hexamind:posture:profiles' "$WORK/v100/rep/posture.cdx.json" && bad "v1.0.0: posture.cdx.json has pack parts for a 1.0.0 result"
else
  bad "v1.0.0: report failed: $(cat "$WORK/rlog")"
fi
[ -n "$KEEP" ] && mkdir -p "$KEEP/v1.0.0" && cp "$F" "$KEEP/v1.0.0/results.json"

exit "$fail"
