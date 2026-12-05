#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# Unit cases for tools/build_posture.py, which assembles the two checkers from src/ and packs/:
#   tree      --check passes on this tree (fails when a checker or a fragment is edited without a rebuild)
#   stale     one changed byte in a copy of an item fragment makes --check fail for that checker only, and a
#             build makes it current again (fails when --check ignores pack fragments or a difference)
#   packs     the Linux checker built from pack kisa-2026 alone lists every U item and no X item (fails when
#             the catalog rows of packs that are not selected are kept); such a build without --out-dir, or
#             into the posture directory, is refused
#   layout    a function name that does not match its item directory, an unlisted fragment, an entry listed
#             twice and a missing fragment each end with exit 2 and one line
# Usage: bash tests/unit-build.sh   (no docker; bash and python3). Cases other than "tree" work on copies of
# tools/, src/, packs/ and the two checkers in a temporary directory; nothing in this tree is written.
# Prints one FAIL line per failed case; exit 0 when every case passes, 1 otherwise.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
WORK="$(mktemp -d -t posture-build.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
fail=0
bad() { echo "FAIL $1"; fail=1; }

# copy NAME - fresh copy of the generator, its inputs and the two checkers in $WORK/NAME/posture
copy() {
  rm -rf "${WORK:?}/$1"; mkdir -p "$WORK/$1/posture"
  cp -R "$ROOT/tools" "$ROOT/src" "$ROOT/packs" "$ROOT/posture_check.sh" "$ROOT/posture_check.ps1" "$WORK/$1/posture/"
}
# build NAME ARGS... - run the generator of copy NAME
build() { local t="$1"; shift; python3 -I "$WORK/$t/posture/tools/build_posture.py" "$@"; }
# flip FILE TEXT - replace the first byte after TEXT in FILE with ';'
flip() { python3 -I -c 'import sys; p, t = sys.argv[1], sys.argv[2].encode(); b = bytearray(open(p, "rb").read()); b[b.index(t) + len(t)] = 59; open(p, "wb").write(b)' "$1" "$2"; }

# tree
out="$(python3 -I "$ROOT/tools/build_posture.py" --check 2>&1)" || bad "tree: --check failed: $out"

# stale
copy stale
flip "$WORK/stale/posture/packs/kisa-2026/linux/items/U-01/check.sh" '# U-01'
out="$(build stale --check 2>&1)"; rc=$?
[ "$rc" = 1 ] && [ "$out" = "FAIL posture_check.sh: differs from its fragments (run tools/build_posture.py)" ] ||
  bad "stale: Linux item byte: exit $rc, output [$out]"
flip "$WORK/stale/posture/packs/kisa-2026/windows/items/W-01/check.ps1" '# W-01'
n="$(build stale --check 2>&1 | grep -c '^FAIL ')"; [ "$n" = 2 ] || bad "stale: Linux and Windows item bytes: $n FAIL lines (want 2)"
build stale >/dev/null 2>&1 && build stale --check >/dev/null 2>&1 || bad "stale: a build does not make the copy current"
grep -q '^# U-01;' "$WORK/stale/posture/posture_check.sh" || bad "stale: the rebuilt checker lacks the changed fragment"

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
else
  bad "packs: build of pack kisa-2026 into --out-dir failed"
fi

# layout CASE WANT - run --check on copy CASE; want exit 2 and one output line that contains WANT
layout() {
  local out rc
  out="$(build "$1" --check 2>&1)"; rc=$?
  [ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && case "$out" in *"$2"*) true ;; *) false ;; esac ||
    bad "layout $1: exit $rc, output [$out] (want exit 2 and one line with [$2])"
}
copy name; sed 's/^c_U-02()/c_U-99()/' "$ROOT/packs/kisa-2026/linux/items/U-02/check.sh" > "$WORK/name/posture/packs/kisa-2026/linux/items/U-02/check.sh"
layout name "defines c_U-99, expected c_U-02"
copy unlisted; cp "$ROOT/packs/kisa-2026/linux/lib/01-tmout-of.sh" "$WORK/unlisted/posture/packs/kisa-2026/linux/lib/99-extra.sh"
layout unlisted "lib/99-extra.sh: fragment not listed"
copy twice; echo 'items/U-01' >> "$WORK/twice/posture/packs/kisa-2026/linux/order.txt"
layout twice "items/U-01 is listed twice"
copy missing; rm "$WORK/missing/posture/src/windows/parts/07-json-csv.ps1"
layout missing "07-json-csv.ps1: fragment not found"

exit "$fail"
