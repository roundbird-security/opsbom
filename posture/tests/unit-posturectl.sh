#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# Unit cases for tools/posturectl.py (pack list, add, remove, verify, lint, build, new). Each case says what a
# change to the tool would make it fail:
#   guard     this tree has no packs.lock and no pack directory other than those of packs/official.txt (fails when
#             an added pack or a lock file is committed to the official repository)
#   official  pack lint passes on kisa-2026 and opsbom-x (fails when a rule is widened into a false finding on the
#             official items, or an exemption is dropped)
#   cycle     on a copy of the posture tree in a throwaway git repository: pack add of tests/packs/tst-example,
#             pack list shows it with its directory as origin, pack verify passes, build writes checkers whose
#             --list-packs, --list-profiles and --list show the pack (no run); one changed byte makes pack verify
#             and build fail and build writes nothing; pack remove leaves "git status --porcelain posture" empty
#             (fails when add does not record the digest, verify or build ignore a change, or remove leaves a file)
#   git       pack add from a local bare repository (file://) with a tag records the URL and the tag's commit; with
#             --path a pack in a subdirectory; without --ref, with an unknown ref and with a password in the URL it
#             is refused and nothing is added (fails when an unpinned or unknown ref is accepted)
#   refuse    pack add of an official id, a second add of the same id (and --replace of it), pack remove of an
#             official pack, a pack that fails lint, an unrecorded directory below packs/ (verify and build fail),
#             build --packs with an unrecorded id; each refusal leaves the tree as it was (fails when a refusal is
#             lifted or leaves a partial copy)
#   new       new pack and new item (Linux and Windows) give a pack that passes lint, is added and builds; the
#             publisher's copyright line stays in the built checker (fails when a template drifts from the
#             generator's rules)
#   lint-*    one throwaway pack per rule, a copy of a passing base pack with exactly one violation, is refused by
#             pack lint with exit 1 and only findings of that rule (fails when the rule is removed or matches less)
#   exempt    the exemptions stay narrow: the W-54 call operator form in another pack, a work file with a core file
#             name, a swept word in title_ko of a pack other than kisa-2026 are each refused
# Usage: bash tests/unit-posturectl.sh   (no docker; bash, python3, git and coreutils). Works on copies in a
# temporary directory; nothing in this tree is written and no git command runs in this repository.
# Prints one FAIL line per failed case; exit 0 when every case passes, 1 otherwise.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
WORK="$(mktemp -d -t posture-ctl.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
fail=0
bad() { echo "FAIL $1"; fail=1; }
TP="$HERE/packs/tst-example"
# git in throwaway repositories only: no global or system configuration, fixed identity
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
G=(git -c user.name=test -c user.email=test@example.invalid -c init.defaultBranch=main -c commit.gpgsign=false -c tag.gpgsign=false)

# copy NAME - fresh copy of the posture tree parts posturectl needs, in $WORK/NAME/posture (a git repository)
copy() {
  rm -rf "${WORK:?}/$1"; mkdir -p "$WORK/$1/posture/tests"
  cp -R "$ROOT/tools" "$ROOT/src" "$ROOT/packs" "$ROOT/catalog" "$ROOT/posture_check.sh" "$ROOT/posture_check.ps1" "$WORK/$1/posture/"
  cp -R "$ROOT/tests/expect" "$WORK/$1/posture/tests/"
  cp "$ROOT/tests/wording_sweep.py" "$WORK/$1/posture/tests/"
  rm -rf "$WORK/$1/posture/tools/__pycache__"
  (cd "$WORK/$1" && "${G[@]}" init -q && "${G[@]}" add -A && "${G[@]}" commit -qm base) >/dev/null 2>&1
}
# ctl NAME ARGS... - posturectl of copy NAME
ctl() { local t="$1"; shift; python3 -I "$WORK/$t/posture/tools/posturectl.py" "$@"; }
# clean NAME - the posture tree of copy NAME is as committed
clean() { [ -z "$(cd "$WORK/$1" && "${G[@]}" status --porcelain posture)" ]; }
# flip FILE - change the last byte of FILE
flip() { python3 -I -c 'import sys; p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[-1] ^= 1; open(p, "wb").write(b)' "$1"; }

# guard
[ ! -e "$ROOT/packs.lock" ] || bad "guard: packs.lock is present in this tree"
want="$(grep -v '^#' "$ROOT/packs/official.txt" | grep . | sort)"
got="$(find "$ROOT/packs" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort)"
[ "$got" = "$want" ] || bad "guard: pack directories [$(echo $got)] differ from packs/official.txt [$(echo $want)]"

# official
for p in kisa-2026 opsbom-x; do
  out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$p" 2>&1)" || bad "official: pack lint $p: $out"
done

# cycle
copy c
out="$(ctl c pack add "$TP" 2>&1)"; rc=$?
[ "$rc" = 0 ] && printf '%s\n' "$out" | grep -q '^added tst-example 0.1.0 (advisory, Apache-2.0)' && printf '%s\n' "$out" | grep -q 'runs as root' ||
  bad "cycle: pack add: exit $rc [$out]"
D="$WORK/c/posture/packs/tst-example"
digest="$(cd "$D" && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"
row="$(grep -v '^#' "$WORK/c/posture/packs.lock" | sed -n 2p)"
[ "$row" = "$(printf 'tst-example\t0.1.0\tadvisory\tApache-2.0\t%s\t-\t%s' "$TP" "$digest")" ] || bad "cycle: packs.lock row [$row]"
[ "$(ctl c pack list | awk -F'\t' '$1 == "tst-example" { print $5, $6, $7, $8 }')" = "1 0 $digest $TP" ] || bad "cycle: pack list [$(ctl c pack list)]"
[ "$(ctl c pack list | awk -F'\t' '$1 == "kisa-2026" { print $8 }')" = official ] || bad "cycle: pack list does not mark kisa-2026 official"
out="$(ctl c pack verify 2>&1)" || bad "cycle: pack verify after add: $out"
if ctl c build --out-dir "$WORK/c-out" >/dev/null 2>&1; then
  C="$WORK/c-out/posture_check.sh"
  bash "$C" --list-packs | grep -qx "$(printf 'tst-example\t0.1.0\tadvisory\tApache-2.0\t1\t%s' "$digest")" || bad "cycle: --list-packs lacks tst-example"
  [ "$(bash "$C" --list-packs | cut -f1 | paste -sd, -)" = "kisa-2026,opsbom-x,tst-example" ] || bad "cycle: default build packs are not official then added"
  bash "$C" --list-profiles | grep -qx "$(printf 'tst-example\ttst-example\t1')" || bad "cycle: --list-profiles lacks tst-example"
  bash "$C" --list | grep -q '^TST-2026-0001	' || bad "cycle: --list lacks TST-2026-0001"
  grep -q '^BUILD_OFFICIAL=0$' "$C" || bad "cycle: the build is not marked unofficial"
  grep -q '^\$BUILD_OFFICIAL = \$false$' "$WORK/c-out/posture_check.ps1" || bad "cycle: the Windows build is not marked unofficial"
else
  bad "cycle: build failed: $(ctl c build --out-dir "$WORK/c-out" 2>&1)"
fi
flip "$D/linux/items/TST-2026-0001/check.sh"
out="$(ctl c pack verify 2>&1)"; rc=$?
[ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '^FAIL tst-example: sha256 .* differs from packs.lock' || bad "cycle: verify after a changed byte: exit $rc [$out]"
out="$(ctl c build --out-dir "$WORK/c-out2" 2>&1)"; rc=$?
[ "$rc" = 1 ] && [ ! -e "$WORK/c-out2" ] && printf '%s\n' "$out" | grep -q 'build stopped' || bad "cycle: build after a changed byte: exit $rc [$out]"
out="$(ctl c pack remove tst-example 2>&1)" || bad "cycle: pack remove: $out"
clean c || bad "cycle: tree differs after remove: $(cd "$WORK/c" && "${G[@]}" status --porcelain posture)"

# git: a bare repository with the pack at its root (tag v0.1.0) and one with the pack in a subdirectory
mkdir -p "$WORK/src1" "$WORK/src2/pack"
cp -R "$TP/." "$WORK/src1/"; cp -R "$TP/." "$WORK/src2/pack/"; echo "Example pack repository" > "$WORK/src2/README.md"
for r in src1 src2; do
  (cd "$WORK/$r" && "${G[@]}" init -q && "${G[@]}" add -A && "${G[@]}" commit -qm pack && "${G[@]}" tag v0.1.0 &&
    "${G[@]}" clone -q --bare . "$WORK/$r.git") >/dev/null 2>&1 || bad "git: setup of $r failed"
done
commit="$(cd "$WORK/src1" && "${G[@]}" rev-parse HEAD)"
copy g
out="$(ctl g pack add "file://$WORK/src1.git" --ref v0.1.0 2>&1)"; rc=$?
[ "$rc" = 0 ] && printf '%s\n' "$out" | grep -q "at commit $commit" || bad "git: add with tag: exit $rc [$out]"
[ "$(grep -v '^#' "$WORK/g/posture/packs.lock" | sed -n 2p | cut -f5,6)" = "$(printf 'file://%s\t%s' "$WORK/src1.git" "$commit")" ] || bad "git: lock row lacks the URL and commit"
[ ! -e "$WORK/g/posture/packs/tst-example/.git" ] || bad "git: the .git directory was copied"
ctl g pack verify >/dev/null 2>&1 || bad "git: verify after add"
ctl g pack remove tst-example >/dev/null 2>&1
out="$(ctl g pack add "file://$WORK/src2.git" --ref v0.1.0 --path pack 2>&1)" || bad "git: add with --path: $out"
ctl g pack remove tst-example >/dev/null 2>&1
out="$(ctl g pack add "file://$WORK/src2.git" --ref v0.1.0 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in *"no pack.tsv at its top"*) true ;; *) false ;; esac || bad "git: repository root with other files: exit $rc [$out]"
for args in "file://$WORK/src1.git" "file://$WORK/src1.git --ref nosuch" "https://user:secret@example.invalid/p.git --ref v1" "file://$WORK/src1.git --ref -x"; do
  # shellcheck disable=SC2086
  out="$(ctl g pack add $args 2>&1)"; rc=$?
  [ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] || bad "git: [$args] accepted or not one line: exit $rc [$out]"
done
ctl g pack add "file://$WORK/src1.git" 2>&1 | grep -q 'needs --ref' || bad "git: missing --ref is not named"
clean g || bad "git: tree differs after the git cases: $(cd "$WORK/g" && "${G[@]}" status --porcelain posture)"

# refuse
copy r
mkdir -p "$WORK/off"; cp -R "$TP" "$WORK/off/kisa-2026"; sed -i 's/^id\ttst-example$/id\tkisa-2026/' "$WORK/off/kisa-2026/pack.tsv"
out="$(ctl r pack add "$WORK/off/kisa-2026" 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in *"is an official pack"*) true ;; *) false ;; esac || bad "refuse: official id: exit $rc [$out]"
ctl r pack add "$TP" >/dev/null 2>&1 || bad "refuse: first add failed"
cp "$WORK/r/posture/packs.lock" "$WORK/lock1"
out="$(ctl r pack add "$TP" 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in *"already present; use --replace"*) true ;; *) false ;; esac && cmp -s "$WORK/lock1" "$WORK/r/posture/packs.lock" || bad "refuse: duplicate id: exit $rc [$out]"
ctl r pack add "$TP" --replace >/dev/null 2>&1 && cmp -s "$WORK/lock1" "$WORK/r/posture/packs.lock" || bad "refuse: --replace of the same pack failed or changed the lock"
out="$(ctl r pack remove kisa-2026 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ -d "$WORK/r/posture/packs/kisa-2026" ] || bad "refuse: remove of an official pack: exit $rc [$out]"
out="$(ctl r build --packs kisa-2026,nosuch --out-dir "$WORK/r-out" 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ ! -e "$WORK/r-out" ] || bad "refuse: build with an unrecorded id: exit $rc [$out]"
ctl r pack remove tst-example >/dev/null 2>&1
mkdir -p "$WORK/lintbad"; cp -R "$TP" "$WORK/lintbad/"; sed -i 's/^  res MANUAL/  curl -s https:\/\/example.invalid >\/dev\/null\n  res MANUAL/' "$WORK/lintbad/tst-example/linux/items/TST-2026-0001/check.sh"
out="$(ctl r pack add "$WORK/lintbad/tst-example" 2>&1)"; rc=$?
[ "$rc" = 2 ] && printf '%s\n' "$out" | grep -q '\[network\]' && [ ! -e "$WORK/r/posture/packs/tst-example" ] && [ ! -e "$WORK/r/posture/packs.lock" ] ||
  bad "refuse: a pack that fails lint: exit $rc [$out]"
cp -R "$TP" "$WORK/r/posture/packs/stray"
out="$(ctl r pack verify 2>&1)"; rc=$?
[ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '^FAIL stray: present under packs/ but neither official nor in packs.lock' || bad "refuse: unrecorded directory: verify exit $rc [$out]"
ctl r build --out-dir "$WORK/r-out" >/dev/null 2>&1 && bad "refuse: build with an unrecorded directory below packs/ succeeded"
rm -rf "$WORK/r/posture/packs/stray"
clean r || bad "refuse: tree differs after the refusals: $(cd "$WORK/r" && "${G[@]}" status --porcelain posture)"

# new
copy n
N="$WORK/new"
ctl n new pack acme-demo --kind advisory --license MIT --publisher "Example Org" --dir "$N" >/dev/null 2>&1 || bad "new: new pack failed"
ctl n new item "$N/acme-demo" ACME-2026-0001 --platform linux --control FILE-SYSCONF --severity M --category file --title "Example check" >/dev/null 2>&1 || bad "new: new item linux failed"
ctl n new item "$N/acme-demo" ACME-2026-0002 --platform windows --control FILE-SYSCONF --severity L --category file --title "Example Windows check" >/dev/null 2>&1 || bad "new: new item windows failed"
out="$(ctl n pack lint "$N/acme-demo" 2>&1)" || bad "new: lint of the new pack: $out"
out="$(ctl n pack add "$N/acme-demo" 2>&1)" || bad "new: add of the new pack: $out"
if ctl n build --packs acme-demo --out-dir "$WORK/n-out" >/dev/null 2>&1; then
  [ "$(bash "$WORK/n-out/posture_check.sh" --list | cut -f1)" = ACME-2026-0001 ] || bad "new: built checker does not list ACME-2026-0001"
  grep -q '^# Copyright 20[0-9][0-9] Example Org$' "$WORK/n-out/posture_check.sh" || bad "new: the publisher's copyright line is not in the built checker"
  grep -q '^function c_ACME_2026_0002 {$' "$WORK/n-out/posture_check.ps1" || bad "new: the Windows item is not in the built checker"
else
  bad "new: build failed: $(ctl n build --packs acme-demo --out-dir "$WORK/n-out" 2>&1)"
fi
out="$(ctl n new item "$N/acme-demo" ACME-2026-0001 --platform linux --control FILE-SYSCONF --severity M --category file --title x 2>&1)"; rc=$?
[ "$rc" = 2 ] || bad "new: a second item with the same id was created: exit $rc"
out="$(ctl n new pack kisa-extra --kind baseline --license MIT --dir "$N" 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ ! -e "$N/kisa-extra" ] || bad "new: reserved pack id accepted: exit $rc"

# lint-*: base pack = tst-example plus a Windows item; every case copies it and makes one change
B="$WORK/lintbase/tst-example"
mkdir -p "$WORK/lintbase"; cp -R "$TP" "$B"; mkdir -p "$B/windows/items/TST-2026-0002"
printf '# Copyright 2026 RoundBird Inc.\n# SPDX-License-Identifier: Apache-2.0\n# Fragments of the lint base pack.\nitems/TST-2026-0002\n' > "$B/windows/order.txt"
cat > "$B/windows/items/TST-2026-0002/check.ps1" <<'EOF'
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# TST-2026-0002: test item of the lint base pack; reads one registry value.
function c_TST_2026_0002 {
    $v = RegGet 'HKLM:\SOFTWARE\Example' 'Value'
    ev "value: $v"
    if ($null -eq $v) { res 'MANUAL' 'The value is not set'; return }
    res 'PASS' 'The value is set'
}
EOF
sed 's/^TST-2026-0001/TST-2026-0002/; s/\tfs-scan$/\t-/' "$TP/linux/items/TST-2026-0001/meta.tsv" > "$B/windows/items/TST-2026-0002/meta.tsv"
echo TST-2026-0002 >> "$B/profiles/tst-example.tsv"
L=linux/items/TST-2026-0001/check.sh; W=windows/items/TST-2026-0002/check.ps1
out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$B" 2>&1)" || bad "lint-base: the base pack does not pass: $out"
k=0
# lint RULE FILE LINE [ID] - copy of the base pack with LINE inserted before the first res line of FILE (FILE "-":
# no insertion, the change is made by the commands that follow on stdin); lint must exit 1 with findings of RULE only
lint_case() {
  local rule="$1" file="$2" line="$3" id="${4:-tst-example}" d out rc rules
  k=$((k + 1)); d="$WORK/lint$k/$id"; mkdir -p "$WORK/lint$k"; cp -R "$B" "$d"
  [ "$id" = tst-example ] || sed -i "s/^id\ttst-example$/id\t$id/" "$d/pack.tsv"
  if [ "$file" != - ]; then
    python3 -I -c 'import sys; p, l = sys.argv[1], sys.argv[2]; t = open(p).read(); i = t.index("\n", t.index("{")) + 1; open(p, "w").write(t[:i] + l + "\n" + t[i:])' "$d/$file" "$line"
  fi
  (cd "$d" && eval "${LINT_EDIT:-:}")
  out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$d" 2>&1)"; rc=$?
  rules="$(printf '%s\n' "$out" | sed -n 's/^FAIL [^[]*\[\([a-z0-9-]*\)\].*/\1/p' | sort -u | paste -sd, -)"
  [ "$rc" = 1 ] && [ "$rules" = "$rule" ] || bad "lint-$rule ($line$LINT_EDIT): exit $rc, rules [$rules] (want exit 1 and [$rule]): $(printf '%s\n' "$out" | head -n 3)"
  LINT_EDIT=""
}
LINT_EDIT=""
lint_case network "$L" '  curl -s https://example.invalid >/dev/null'
lint_case network "$L" '  read -r x < /dev/tcp/192.0.2.1/80'
lint_case network "$L" '  v="$(dig +short example.invalid)"'
lint_case network "$L" '  getent hosts example.invalid >/dev/null'
lint_case network "$W" "    \$r = Invoke-WebRequest 'https://example.invalid'"
lint_case network "$W" '    $c = New-Object Net.WebClient'
lint_case network "$W" '    $x = Get-CimInstance Win32_OperatingSystem -ComputerName h1'
lint_case dynamic-code "$L" '  eval "$v"'
lint_case dynamic-code "$L" '  bash -c "$v"'
lint_case dynamic-code "$L" '  . /etc/profile'
lint_case dynamic-code "$L" '  $v --version'
lint_case dynamic-code "$L" "  awk 'BEGIN { system(\"id\") }'"
lint_case dynamic-code "$L" "  printf x | xargs -n1 sh -c 'echo'"
lint_case dynamic-code "$W" '    Invoke-Expression $v'
lint_case dynamic-code "$W" '    & $v'
lint_case dynamic-code "$W" '    $b = [ScriptBlock]::Create($v)'
lint_case dynamic-code "$W" "    . 'C:\\x.ps1'"
lint_case dynamic-code "$W" '    $t = "$(iex $v)"'
lint_case install "$L" '  apt-get install -y example'
lint_case install "$L" '  pip install example'
lint_case install "$L" '  rpm -ivh example.rpm'
lint_case install "$W" '    Install-Module Example'
lint_case host-change "$L" '  rm -rf /tmp/x'
lint_case host-change "$L" '  echo x > /etc/example'
lint_case host-change "$L" '  sed -i s/a/b/ /etc/example'
lint_case host-change "$L" "  sed -n 'w /tmp/x' /etc/os-release"
lint_case host-change "$L" '  systemctl restart sshd'
lint_case host-change "$L" '  sysctl -w net.ipv4.ip_forward=1'
lint_case host-change "$L" "  awk '{ print \$1 > \"/tmp/x\" }' /etc/os-release"
lint_case host-change "$L" '  find /tmp -name x -exec rm {} +'
lint_case host-change "$L" '  chmod 600 /etc/example'
lint_case host-change "$W" "    Remove-Item 'C:\\x'"
lint_case host-change "$W" "    ri 'C:\\x'"
lint_case host-change "$W" "    'x' > C:\\x.txt"
lint_case host-change "$W" "    \$v.Description = 'x'"
lint_case host-change "$W" '    reg add HKLM\Example /v Value /d 1 /f'
lint_case host-change "$W" "    \$k.DeleteValue('x')"
lint_case host-change "$W" "    [IO.File]::WriteAllText('C:\\x', 'y')"
lint_case core-state "$L" '  KEEP_ADDR=1'
lint_case core-state "$L" '  local MASK_HOST_RE=x'
lint_case core-state "$L" '  cd /'
lint_case core-state "$L" '  PATH=/tmp:$PATH'
lint_case core-state "$W" '    $KEEP_ADDR = $true'
lint_case core-state "$W" "    \$env:PATH = 'C:\\x'"
LINT_EDIT='sed -i "s/^c_TST-2026-0001() {/mask() { cat; }\nc_TST-2026-0001() {/" '"$L"; lint_case core-state - ''
LINT_EDIT='sed -i "s/^function c_TST_2026_0002 {/function Mask { \$args }\nfunction c_TST_2026_0002 {/" '"$W"; lint_case core-state - ''
lint_case evidence "$L" '  R_STATUS=PASS'
lint_case evidence "$W" "    \$global:R.Evidence.Add('x')"
LINT_EDIT='sed -i "s/^c_TST-2026-0001() {/uname -a\nc_TST-2026-0001() {/" '"$L"; lint_case load-time - ''
LINT_EDIT='sed -i "s/^function c_TST_2026_0002 {/Get-Date\nfunction c_TST_2026_0002 {/" '"$W"; lint_case load-time - ''
lint_case result-helper "$L" '  res OK "x"'
lint_case result-helper "$L" '  exit 0'
lint_case result-helper "$W" "    res 'OK' 'x'"
LINT_EDIT='sed -i "/res /d; s/^}$/  ev \"no result\"\n}/" '"$L"; lint_case result-helper - ''
lint_case parse "$L" "  echo 'x"
LINT_EDIT='printf "x\r\n" >> linux/order.txt'; lint_case file-text - ''
LINT_EDIT='printf "\000" >> profiles/tst-example.tsv'; lint_case file-text - ''
LINT_EDIT="printf '# caf\\303\\251\\n' >> $W"; lint_case file-ps1 - ''
LINT_EDIT="printf 'x\\r\\n' >> $W"; lint_case file-ps1 - ''
LINT_EDIT='ln -s ../order.txt linux/items/TST-2026-0001/link'; lint_case file-type - ''
LINT_EDIT='mkfifo linux/items/TST-2026-0001/fifo'; lint_case file-type - ''
LINT_EDIT='head -c 70000 /dev/zero | tr "\000" "#" > linux/items/TST-2026-0001/notes.txt'; lint_case file-size - ''
LINT_EDIT='sed -i "2s/Apache-2.0/MIT/" '"$L"; lint_case file-header - ''
LINT_EDIT='sed -i "s/^id\ttst-example$/id\tother-id/" pack.tsv'; lint_case manifest-id - ''
LINT_EDIT='sed -i "s/^kind\tadvisory$/kind\tscanner/" pack.tsv'; lint_case manifest-kind - ''
LINT_EDIT='sed -i "s/^license\tApache-2.0$/license\tNONE/; s/Identifier: Apache-2.0/Identifier: NONE/" pack.tsv '"$L $W"; lint_case manifest-license - ''
LINT_EDIT='sed -i "s/^source\t.*/source\t-/" pack.tsv'; lint_case manifest-source - ''
LINT_EDIT='sed -i "s/^description\t/description\tSee the CIS Benchmark. /" pack.tsv'; lint_case wording-cis - ''
LINT_EDIT='sed -i "s/^name\t.*/name\tchecks by cisecurity/" pack.tsv'; lint_case wording-cis - ''
# a word of tests/wording_sweep.py, written as \u escapes so that this file does not hold it
LINT_EDIT="python3 -I -c 'p = \"pack.tsv\"; t = open(p).read().replace(\"description\\t\", \"description\\t\\uCDA9\\uC871 \"); open(p, \"w\").write(t)'"
lint_case wording-claim - ''
lint_case reserved-id - '' opsbom-extra
LINT_EDIT='mv linux/items/TST-2026-0001 linux/items/X-99 && sed -i "s/c_TST-2026-0001/c_X-99/" linux/items/X-99/check.sh'; lint_case reserved-id - ''

# exempt: the exemptions stay narrow
lint_case dynamic-code "$W" '    $w = @(1, { $true }); $null = & $w[1]'
lint_case host-change "$L" '  echo x > "$WORK_DIR/U-01.status"'
lint_case host-change "$L" '  rm -f "$WORK_DIR/procs.tsv"'
# the title_ko exemption is for kisa-2026 only: a guide-style row (id W-59) with a swept word in title_ko is refused here
LINT_EDIT="python3 -I -c 'p = \"linux/items/TST-2026-0001/meta.tsv\"; l = open(p).read().split(\"\\n\"); f = l[1].split(\"\\t\"); f[0] = \"W-59\"; f[7] += \"\\uCDA9\\uC871\"; l[1] = \"\\t\".join(f); open(p, \"w\").write(\"\\n\".join(l))'"
lint_case wording-claim - ''
# the allowed forms pass: work files, IFS for read, the W-54 form inside kisa-2026 (checked by "official")
k=$((k + 1)); d="$WORK/lint$k/tst-example"; mkdir -p "$WORK/lint$k"; cp -R "$B" "$d"
python3 -I -c 'import sys; p = sys.argv[1]; t = open(p).read(); i = t.index("\n", t.index("{")) + 1
open(p, "w").write(t[:i] + "  : > \"$WORK_DIR/t1.tmp\"; printf \"a:b\\n\" >> \"$WORK_DIR/t1.tmp\"\n  while IFS=: read -r a b; do ev \"$a\"; done < \"$WORK_DIR/t1.tmp\"; rm -f \"$WORK_DIR/t1.tmp\"\n" + t[i:])' "$d/$L"
out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$d" 2>&1)" || bad "exempt: work file and IFS forms are refused: $out"

exit "$fail"
