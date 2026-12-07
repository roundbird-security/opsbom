#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Unit cases for tools/posturectl.py (pack list, add, remove, verify, lint, build, new). Each case says what a
# change to the tool would make it fail:
#   guard     this tree has no packs.lock and no pack directory other than those of packs/official.txt (fails in CI,
#             where CI=true, when an added pack or a lock file is committed; in a working clone that added packs on
#             purpose it prints a NOTE line instead)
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
#             (also: reserved id prefixes, here-document delimiters, substitutions in array literals, arithmetic and
#             ${...}, read / printf -v / declare -n / for targets, mapfile -C, openssl -out, top-level values, the
#             PowerShell comment start, quoted and run-time member names, scope prefixes, top-level statements, and
#             pack-clash: a function or top-level variable that another pack below packs/ also has; and what the
#             generator refuses: a bash function body that is not a brace group, a top-level subscript that is not
#             an integer literal, reserved variables of bash and PowerShell, a lower-case top-level variable of the
#             core, the arithmetic of a subscript inside a function, 'a'#{ before top-level code, a # whose meaning
#             the reader does not follow; $C = 1#c is accepted)
#   ps-comments  the PowerShell reader's comment decisions match tests/data/ps-comments.json, and with pwsh (or
#             docker and the PowerShell image of tests/win/unit.sh) the table matches the PowerShell tokenizer (fails
#             when the reader takes code for a comment or a comment for code)
#   exempt    the exemptions stay narrow: the W-54 call operator form in another pack, a work file with a core file
#             name (also one with a work file extension, such as ports.tmp), a swept word in title_ko of a pack other
#             than kisa-2026 are each refused
#   lint-io   a 3 GiB file is found by its size without being read; a file name with a line break is printed escaped;
#             a directory named like an official pack outside packs/ gets no official exemption
#   add-more  --replace updates the lock row; verify reports a missing directory; a failed trial build restores the
#             replaced pack and the lock; a leftover .ID.old stops pack add and is named by verify; a generator error
#             names the source directory, not the staging copy
#   ids       pack ids that name a file of packs/ (also by case), pack remove of such a file, new item with a pack.tsv
#             that is not UTF-8 or a title that starts with =, build into a regular file: one line, exit 2, no change
#   git-more  --path through a symbolic link of the repository, a full commit id that is also a tag name, an
#             abbreviated commit id (with its message), user information and a ? or # part in a URL are refused (the
#             URL is not echoed); an ssh user name is left out of the recorded URL; a filter of the user's git
#             configuration does not run; a git error is reported by its first fatal: line
#   git-limits  the limits per file, per pack and of the file count are applied to the listing before any file of
#             the repository is read (fails when a blob is read before a limit stops the add)
#   copy      copy_tree refuses a symbolic link or FIFO that a check by name did not see (descriptor checks)
# Usage: bash tests/unit-posturectl.sh   (bash, python3, git and coreutils; pwsh, or docker with the PowerShell
# image already present, only for the tokenizer part of ps-comments, which no image download or network use starts).
# Works on copies in a temporary directory; nothing in this tree is written and no git command runs in this
# repository.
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

# guard: strict where CI=true (GitHub Actions); in a working clone, which may have added packs on purpose, a
# visible NOTE line instead of a failure
guard() { if [ "${CI:-}" = true ]; then bad "guard: $1"; else echo "NOTE guard (a failure in CI only): $1"; fi; }
[ ! -e "$ROOT/packs.lock" ] || guard "packs.lock is present in this tree"
want="$(grep -v '^#' "$ROOT/packs/official.txt" | grep . | sort)"
got="$(find "$ROOT/packs" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort)"
[ "$got" = "$want" ] || guard "pack directories [$(echo $got)] differ from packs/official.txt [$(echo $want)]"

# official
for p in kisa-2026 opsbom-x; do
  out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$p" 2>&1)" || bad "official: pack lint $p: $out"
done

# cycle
copy c
out="$(ctl c pack add "$TP" 2>&1)"; rc=$?
[ "$rc" = 0 ] && printf '%s\n' "$out" | grep -q '^added tst-example 0.1.0 (advisory, AGPL-3.0-only)' && printf '%s\n' "$out" | grep -q 'runs as root' ||
  bad "cycle: pack add: exit $rc [$out]"
D="$WORK/c/posture/packs/tst-example"
digest="$(cd "$D" && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"
row="$(grep -v '^#' "$WORK/c/posture/packs.lock" | sed -n 2p)"
# the lock records the source directory with symbolic links resolved
TPR="$(cd "$TP" && pwd -P)"
[ "$row" = "$(printf 'tst-example\t0.1.0\tadvisory\tAGPL-3.0-only\t%s\t-\t%s' "$TPR" "$digest")" ] || bad "cycle: packs.lock row [$row]"
[ "$(ctl c pack list | awk -F'\t' '$1 == "tst-example" { print $5, $6, $7, $8 }')" = "1 0 $digest $TPR" ] || bad "cycle: pack list [$(ctl c pack list)]"
[ "$(ctl c pack list | awk -F'\t' '$1 == "kisa-2026" { print $8 }')" = official ] || bad "cycle: pack list does not mark kisa-2026 official"
out="$(ctl c pack verify 2>&1)" || bad "cycle: pack verify after add: $out"
if ctl c build --out-dir "$WORK/c-out" >/dev/null 2>&1; then
  C="$WORK/c-out/posture_check.sh"
  bash "$C" --list-packs | grep -qx "$(printf 'tst-example\t0.1.0\tadvisory\tAGPL-3.0-only\t1\t%s' "$digest")" || bad "cycle: --list-packs lacks tst-example"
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
printf '# Copyright 2026 RoundBird Inc.\n# SPDX-License-Identifier: AGPL-3.0-only\n# Fragments of the lint base pack.\nitems/TST-2026-0002\n' > "$B/windows/order.txt"
cat > "$B/windows/items/TST-2026-0002/check.ps1" <<'EOF'
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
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
LINT_EDIT='sed -i "2s/AGPL-3.0-only/MIT/" '"$L"; lint_case file-header - ''
LINT_EDIT='sed -i "s/^id\ttst-example$/id\tother-id/" pack.tsv'; lint_case manifest-id - ''
LINT_EDIT='sed -i "s/^kind\tadvisory$/kind\tscanner/" pack.tsv'; lint_case manifest-kind - ''
LINT_EDIT='sed -i "s/^license\tAGPL-3.0-only$/license\tNONE/; s/Identifier: AGPL-3.0-only/Identifier: NONE/" pack.tsv '"$L $W"; lint_case manifest-license - ''
LINT_EDIT='sed -i "s/^source\t.*/source\t-/" pack.tsv'; lint_case manifest-source - ''
LINT_EDIT='sed -i "s/^description\t/description\tSee the CIS Benchmark. /" pack.tsv'; lint_case wording-cis - ''
LINT_EDIT='sed -i "s/^name\t.*/name\tchecks by cisecurity/" pack.tsv'; lint_case wording-cis - ''
# a word of tests/wording_sweep.py, written as \u escapes so that this file does not hold it
LINT_EDIT="python3 -I -c 'p = \"pack.tsv\"; t = open(p).read().replace(\"description\\t\", \"description\\t\\uCDA9\\uC871 \"); open(p, \"w\").write(t)'"
lint_case wording-claim - ''
lint_case reserved-id - '' opsbom-extra
LINT_EDIT='mv linux/items/TST-2026-0001 linux/items/X-99 && sed -i "s/c_TST-2026-0001/c_X-99/" linux/items/X-99/check.sh'; lint_case reserved-id - ''
# reserved ids are prefixes: an item id U-1A, a pack id kisa or opsbom without a hyphen, a profile or framework id
LINT_EDIT='mv linux/items/TST-2026-0001 linux/items/U-1A && sed -i "s/c_TST-2026-0001/c_U-1A/" linux/items/U-1A/check.sh'; lint_case reserved-id - ''
lint_case reserved-id - '' kisax
LINT_EDIT='mv profiles/tst-example.tsv profiles/kisa-extra.tsv'; lint_case reserved-id - ''
LINT_EDIT='mv mappings/example.tsv mappings/opsbom.tsv'; lint_case reserved-id - ''

# readers: code that the readers once missed (each was a pass before)
# a here-document delimiter other than a plain or quoted word (bash ends <<E\\OF at E\OF, not at EOF)
cat > "$WORK/heredoc.ins" <<'INS'
  cat <<E\\OF >/dev/null
E\OF
  curl -s https://example.invalid >/dev/null
EOF
INS
LINT_EDIT='sed -i "/^c_TST-2026-0001() {/r '"$WORK/heredoc.ins"'" '"$L"; lint_case parse - ''
lint_case network "$L" '  a=( $(curl -s https://example.invalid) )'
lint_case host-change "$L" '  local -a a=( "$(chmod 600 /etc/example)" )'
lint_case network "$L" '  (( $(curl -s https://example.invalid) ))'
lint_case network "$L" '  v="${b:-`curl -s https://example.invalid`}"'
lint_case network "$L" '  v="${b:-"$(curl -s https://example.invalid)"}"'
lint_case core-state "$L" '  read -r KEEP_ADDR <<< 1'
lint_case core-state "$L" '  printf -v KEEP_ADDR %s 1'
lint_case core-state "$L" '  declare -n r=KEEP_ADDR'
lint_case core-state "$L" '  (( KEEP_ADDR = 1 ))'
lint_case evidence "$L" '  read -r R_STATUS <<< PASS'
lint_case evidence "$L" '  for R_STATUS in PASS; do :; done'
lint_case dynamic-code "$L" "  mapfile -C 'eval' -c 1 a <<< x"
lint_case host-change "$L" '  openssl enc -in /etc/hostname -out /etc/example'
LINT_EDIT='sed -i "s/^c_TST-2026-0001() {/LOADED=( \$(uname -a) )\nc_TST-2026-0001() {/" '"$L"; lint_case load-time - ''
lint_case dynamic-code "$W" '    Write-Output a#b; Invoke-Expression $v'
lint_case dynamic-code "$W" "    \$b = [scriptblock]::'Create'(\$v)"
lint_case dynamic-code "$W" "    \$null = \$v.'Invoke'()"
lint_case dynamic-code "$W" '    $null = $v.$m()'
lint_case host-change "$W" "    [IO.File]::'WriteAllText'('C:\\x', 'y')"
LINT_EDIT='sed -i "s/^function c_TST_2026_0002 {/function script:Mask { \$args }\nfunction c_TST_2026_0002 {/" '"$W"; lint_case core-state - ''
LINT_EDIT='sed -i "s/^function c_TST_2026_0002 {/\$p = \$env:USERPROFILE + \"x\"\nfunction c_TST_2026_0002 {/" '"$W"; lint_case load-time - ''
# top-level variables of another present pack (EOS_TABLE of kisa-2026, MESSENGERS of its Windows part), at any indentation
LINT_EDIT='sed -i "s/^c_TST-2026-0001() {/  EOS_TABLE=x\nc_TST-2026-0001() {/" '"$L"; lint_case pack-clash - ''
LINT_EDIT='printf "MESSENGERS\n" > windows/vars.txt && sed -i "s/^function c_TST_2026_0002 {/  \$MESSENGERS = '"'x'"'\nfunction c_TST_2026_0002 {/" '"$W"; lint_case pack-clash - ''
LINT_EDIT='sed -i "s/^c_TST-2026-0001() {/rservices_on() { :; }\nc_TST-2026-0001() {/" '"$L"; lint_case pack-clash - ''
# what the generator refuses (load-time), each appended to the fragment at its top level: a function body that is not
# a brace group (the brace group after it was once read as that body), a subscript that is not an integer literal
# (bash evaluates it as arithmetic), reserved variables of the shell; a lower-case top-level variable of the core
# (core-state, as the generator refuses it); inside a function, the arithmetic of a subscript assigns a core variable
printf 'acme_f() case x in *) ;; esac\n{ uname -a; }\n' > "$WORK/fnbody.ins"
printf 'ACME_Z[ACME_Y]=1\n' > "$WORK/sub.ins"; printf 'ACME_A=( [ACME_Y]=1 )\n' > "$WORK/arrsub.ins"; printf 'TMOUT=1\n' > "$WORK/tmout.ins"
printf 'child=x\n' > "$WORK/corelow.ins"
for f in fnbody sub arrsub tmout; do LINT_EDIT="cat '$WORK/$f.ins' >> $L"; lint_case load-time - ''; done
LINT_EDIT="cat '$WORK/corelow.ins' >> $L"; lint_case core-state - ''
lint_case core-state "$L" '  local -a z; z[KEEP_ADDR=1]=x'
# PowerShell: a # right after a string starts a comment (here the # of 'a'#{ and 'b'#} once made the function body
# swallow the Get-Date after it); an automatic or preference variable in vars.txt; a # whose meaning depends on more
# of the grammar than the reader follows (parse)
printf 'function XHelper {\n    $a = %s#{\n}\nGet-Date\nWrite-Output %s#}\n' "'a'" "'b'" > "$WORK/pshash.ins"
LINT_EDIT="cat '$WORK/pshash.ins' >> $W"; lint_case load-time - ''
printf '$OFS = %s\n' "','" > "$WORK/ofs.ins"
LINT_EDIT="printf 'OFS\n' > windows/vars.txt && cat '$WORK/ofs.ins' >> $W"; lint_case load-time - ''
lint_case parse "$W" "    Write-Output a'b'#; Invoke-Expression \$v"
# ... and accepts a number followed by a comment in a top-level value ($ACME_C = 1#c)
k=$((k + 1)); d="$WORK/lint$k/tst-example"; mkdir -p "$WORK/lint$k"; cp -R "$B" "$d"
printf 'ACME_C\n' > "$d/windows/vars.txt"; printf '$ACME_C = 1#c\n' >> "$d/$W"
out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$d" 2>&1)" || bad "lint: \$ACME_C = 1#c at the top level is refused: $out"

# ps-comments: the comment decisions of the PowerShell reader against tests/data/ps-comments.json, a table of texts
# with the comment start offsets that the PowerShell 7 tokenizer reports and the reader's expected decision ("same":
# the reader finds those comments; "refused": the reader refuses the text, because the decision depends on grammar it
# does not follow). With pwsh, or docker and the PowerShell image of tests/win/unit.sh already present, the offsets
# of the table are checked against the tokenizer too; otherwise a NOTE line says that the fixed table was used.
out="$(python3 -I -B - "$ROOT/tools/build_posture.py" "$HERE/data/ps-comments.json" 2>&1 <<'PY'
import importlib.util, json, sys
s = importlib.util.spec_from_file_location("bp", sys.argv[1]); bp = importlib.util.module_from_spec(s); s.loader.exec_module(bp)
for row in json.load(open(sys.argv[2], encoding="utf-8")):
    try:
        got = bp.PsCode(row["text"]).comments
    except bp.LexError:
        got = "refused"
    want = row["pwsh"] if row["reader"] == "same" else "refused"
    if got != want:
        print(f"{row['text']!r}: reader {got}, want {want}")
PY
)"
[ -z "$out" ] || bad "ps-comments: the reader differs from the table: $out"
IMG="${POSTURE_PWSH_IMAGE:-$(sed -n 's/^IMG="\${POSTURE_PWSH_IMAGE:-\(.*\)}"$/\1/p' "$HERE/win/unit.sh")}"
truth=""
if command -v pwsh >/dev/null 2>&1; then
  truth="$(pwsh -NoProfile -File "$HERE/ps-comments.ps1" "$HERE/data/ps-comments.json" 2>&1)" || bad "ps-comments: pwsh failed: $truth"
elif command -v docker >/dev/null 2>&1 && [ -n "$IMG" ] && docker image inspect "$IMG" >/dev/null 2>&1; then
  truth="$(docker run --rm --network none -v "$HERE:/t:ro" "$IMG" pwsh -NoProfile -File /t/ps-comments.ps1 /t/data/ps-comments.json 2>&1)" ||
    bad "ps-comments: pwsh in $IMG failed: $truth"
else
  echo "NOTE ps-comments: neither pwsh nor the image $IMG is available; the reader was checked against the fixed table only"
fi
if [ -n "$truth" ]; then
  printf '%s' "$truth" > "$WORK/ps-truth.json"
  out="$(python3 -I -B - "$HERE/data/ps-comments.json" "$WORK/ps-truth.json" 2>&1 <<'PY'
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8")); got = json.load(open(sys.argv[2], encoding="utf-8"))
if len(got) != len(rows):
    print(f"{len(got)} results for {len(rows)} texts")
for row, g in zip(rows, got):
    g = g if isinstance(g, list) else [g]
    if g != row["pwsh"]:
        print(f"{row['text']!r}: tokenizer {g}, table {row['pwsh']}")
PY
)"
  [ -z "$out" ] || bad "ps-comments: the table differs from the PowerShell tokenizer: $out"
fi

# exempt: the exemptions stay narrow
lint_case dynamic-code "$W" '    $w = @(1, { $true }); $null = & $w[1]'
lint_case host-change "$L" '  echo x > "$WORK_DIR/U-01.status"'
lint_case host-change "$L" '  rm -f "$WORK_DIR/procs.tsv"'
# ports.tmp has a work file name but is a file of the core (the names of the core are read from src/linux/parts)
lint_case host-change "$L" '  echo x > "$WORK_DIR/ports.tmp"'
# the title_ko exemption is for kisa-2026 only: a guide-style row (id W-59) with a swept word in title_ko is refused here
LINT_EDIT="python3 -I -c 'p = \"linux/items/TST-2026-0001/meta.tsv\"; l = open(p).read().split(\"\\n\"); f = l[1].split(\"\\t\"); f[0] = \"W-59\"; f[7] += \"\\uCDA9\\uC871\"; l[1] = \"\\t\".join(f); open(p, \"w\").write(\"\\n\".join(l))'"
lint_case wording-claim - ''
# the allowed forms pass: work files, IFS for read, the W-54 form inside kisa-2026 (checked by "official")
k=$((k + 1)); d="$WORK/lint$k/tst-example"; mkdir -p "$WORK/lint$k"; cp -R "$B" "$d"
python3 -I -c 'import sys; p = sys.argv[1]; t = open(p).read(); i = t.index("\n", t.index("{")) + 1
open(p, "w").write(t[:i] + "  : > \"$WORK_DIR/t1.tmp\"; printf \"a:b\\n\" >> \"$WORK_DIR/t1.tmp\"\n  while IFS=: read -r a b; do ev \"$a\"; done < \"$WORK_DIR/t1.tmp\"; rm -f \"$WORK_DIR/t1.tmp\"\n" + t[i:])' "$d/$L"
out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$d" 2>&1)" || bad "exempt: work file and IFS forms are refused: $out"

# lint-io: a file far over the size limit is not read (a run with 1.5 GB of address space finds it, no traceback); a
# file name with a line break is printed escaped and cannot forge a finding line; a directory that is merely named
# like an official pack gets no official exemption
k=$((k + 1)); d="$WORK/lint$k/tst-example"; mkdir -p "$WORK/lint$k"; cp -R "$B" "$d"
truncate -s 3G "$d/linux/items/TST-2026-0001/notes.txt"
out="$( (ulimit -v 1500000; python3 -I "$ROOT/tools/posturectl.py" pack lint "$d") 2>&1)"; rc=$?
[ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '\[file-size\] 3221225472 bytes' && ! printf '%s\n' "$out" | grep -q Traceback ||
  bad "lint-io: a 3 GiB file: exit $rc [$(printf '%s\n' "$out" | tail -n 2)]"
k=$((k + 1)); d="$WORK/lint$k/tst-example"; mkdir -p "$WORK/lint$k"; cp -R "$B" "$d"
printf 'x\r\n' > "$d/linux/items/TST-2026-0001/x
FAIL forged.txt"
out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$d" 2>&1)"; rc=$?
[ "$rc" = 1 ] && ! printf '%s\n' "$out" | grep -q '^FAIL forged' && printf '%s\n' "$out" | grep -qF 'x\nFAIL forged.txt:1: [file-text]' ||
  bad "lint-io: a file name with a line break: exit $rc [$out]"
k=$((k + 1)); d="$WORK/lint$k/kisa-2026"; mkdir -p "$WORK/lint$k"; cp -R "$B" "$d"; sed -i 's/^id\ttst-example$/id\tkisa-2026/' "$d/pack.tsv"
out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$d" 2>&1)"; rc=$?
[ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '\[reserved-id\] pack id kisa-2026' || bad "lint-io: a directory named kisa-2026 outside packs/ is treated as official: exit $rc [$out]"
out="$(python3 -I "$ROOT/tools/posturectl.py" pack lint "$ROOT/packs/kisa-2026" 2>&1)" || bad "lint-io: packs/kisa-2026 by path is not official: $out"

# add-more: --replace updates the lock row; verify finds a missing directory; a trial build that fails restores the
# replaced pack; a leftover .ID.old stops pack add; generator errors name the source, not the staging copy
copy m
ctl m pack add "$TP" >/dev/null 2>&1 || bad "add-more: first add failed"
mkdir -p "$WORK/v2"; cp -R "$TP" "$WORK/v2/"; sed -i 's/^version\t0.1.0$/version\t0.2.0/' "$WORK/v2/tst-example/pack.tsv"
out="$(ctl m pack add "$WORK/v2/tst-example" --replace 2>&1)"; rc=$?
d2="$(cd "$WORK/v2/tst-example" && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"
[ "$rc" = 0 ] && [ "$(grep -v '^#' "$WORK/m/posture/packs.lock" | sed -n 2p | cut -f1,2,5,7)" = "$(printf 'tst-example\t0.2.0\t%s\t%s' "$(cd "$WORK/v2/tst-example" && pwd -P)" "$d2")" ] ||
  bad "add-more: --replace did not update the lock row: exit $rc [$(grep -v '^#' "$WORK/m/posture/packs.lock")]"
mkdir -p "$WORK/two"; cp -R "$TP" "$WORK/two/tst-two"; sed -i 's/^id\ttst-example$/id\ttst-two/' "$WORK/two/tst-two/pack.tsv"
mv "$WORK/two/tst-two/profiles/tst-example.tsv" "$WORK/two/tst-two/profiles/tst-two.tsv"
mv "$WORK/two/tst-two/linux/items/TST-2026-0001" "$WORK/two/tst-two/linux/items/TST-2026-0002"
sed -i 's/TST-2026-0001/TST-2026-0002/' "$WORK/two/tst-two/linux/order.txt" "$WORK/two/tst-two/profiles/tst-two.tsv" "$WORK/two/tst-two/mappings/example.tsv" "$WORK/two/tst-two/linux/items/TST-2026-0002/"*
ctl m pack add "$WORK/two/tst-two" >/dev/null 2>&1 || bad "add-more: add of tst-two failed: $(ctl m pack add "$WORK/two/tst-two" 2>&1)"
cp "$WORK/m/posture/packs.lock" "$WORK/lock2"; old2="$(cd "$WORK/m/posture/packs/tst-two" && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)"
cp -R "$WORK/two/tst-two" "$WORK/two/tst-two-v2"; mv "$WORK/two/tst-two-v2/profiles/tst-two.tsv" "$WORK/two/tst-two-v2/profiles/tst-example.tsv"
mkdir -p "$WORK/two/v2"; mv "$WORK/two/tst-two-v2" "$WORK/two/v2/tst-two"
out="$(ctl m pack add "$WORK/two/v2/tst-two" --replace 2>&1)"; rc=$?
new2="$(cd "$WORK/m/posture/packs/tst-two" 2>/dev/null && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)"
[ "$rc" = 2 ] && case "$out" in *"profile tst-example is in packs"*) true ;; *) false ;; esac && [ "$new2" = "$old2" ] &&
  cmp -s "$WORK/lock2" "$WORK/m/posture/packs.lock" && [ -z "$(find "$WORK/m/posture/packs" -mindepth 1 -maxdepth 1 -name '.*')" ] ||
  bad "add-more: a failed trial build did not restore the replaced pack: exit $rc [$out]"
rm -rf "$WORK/m/posture/packs/tst-two"
out="$(ctl m pack verify 2>&1)"; rc=$?
[ "$rc" = 1 ] && printf '%s\n' "$out" | grep -qx 'FAIL tst-two: directory packs/tst-two not found' || bad "add-more: verify with a missing directory: exit $rc [$out]"
ctl m pack remove tst-two >/dev/null 2>&1
mkdir "$WORK/m/posture/packs/.tst-example.old"
out="$(ctl m pack add "$TP" --replace 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in *"packs/.tst-example.old"*) true ;; *) false ;; esac && [ -d "$WORK/m/posture/packs/.tst-example.old" ] ||
  bad "add-more: a leftover .tst-example.old: exit $rc [$out]"
out="$(ctl m pack verify 2>&1)"; rc=$?
[ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '^FAIL .tst-example.old: left by an interrupted pack add' || bad "add-more: verify does not name the leftover: exit $rc [$out]"
rmdir "$WORK/m/posture/packs/.tst-example.old"
mkdir -p "$WORK/badmeta"; cp -R "$TP" "$WORK/badmeta/"; sed -i '2s/^\(TST-2026-0001\t\)[HML]/\1X/' "$WORK/badmeta/tst-example/linux/items/TST-2026-0001/meta.tsv"
out="$(ctl m pack add "$WORK/badmeta/tst-example" --replace 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in *posturectl-*|*/named/*) false ;; *"$WORK/badmeta/tst-example/linux/items/TST-2026-0001/meta.tsv: severity X"*) true ;; *) false ;; esac ||
  bad "add-more: a generator error names the staging copy: exit $rc [$out]"

# ids and errors: pack ids that name a file of packs/ are refused (also by case), pack remove of a file, new item
# with a pack.tsv that is not UTF-8, build into a regular file; each is one line with exit 2 and changes nothing
mkdir -p "$WORK/fileid"; cp -R "$TP" "$WORK/fileid/official.txt"; sed -i 's/^id\ttst-example$/id\tofficial.txt/' "$WORK/fileid/official.txt/pack.tsv"
cp -R "$TP" "$WORK/fileid/readme.md"; sed -i 's/^id\ttst-example$/id\treadme.md/' "$WORK/fileid/readme.md/pack.tsv"
for args in "pack add $WORK/fileid/official.txt --replace" "pack add $WORK/fileid/readme.md" "pack remove official.txt" "pack remove readme.md"; do
  # shellcheck disable=SC2086
  out="$(ctl m $args 2>&1)"; rc=$?
  [ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && [ -f "$WORK/m/posture/packs/official.txt" ] && [ -f "$WORK/m/posture/packs/README.md" ] && [ ! -e "$WORK/m/posture/packs/readme.md" ] ||
    bad "ids: [$args]: exit $rc [$out]"
done
mkdir -p "$WORK/nu"; cp -R "$TP" "$WORK/nu/"; printf '\377\n' >> "$WORK/nu/tst-example/pack.tsv"
out="$(ctl m new item "$WORK/nu/tst-example" TST-2026-0009 --platform linux --control FILE-SYSCONF --severity L --category file --title x 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && [ ! -e "$WORK/nu/tst-example/linux/items/TST-2026-0009" ] || bad "ids: new item with a pack.tsv that is not UTF-8: exit $rc [$out]"
: > "$WORK/afile"
out="$(ctl m build --out-dir "$WORK/afile" 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] || bad "ids: build into a regular file: exit $rc [$out]"
out="$(ctl m new item "$WORK/nu/tst-example" TST-2026-0009 --platform linux --control FILE-SYSCONF --severity L --category file --title '=cmd' 2>&1)"; rc=$?
[ "$rc" = 2 ] || bad "ids: new item with a title that starts with = : exit $rc [$out]"
ctl m pack remove tst-example >/dev/null 2>&1
clean m || bad "add-more: tree differs after the cases: $(cd "$WORK/m" && "${G[@]}" status --porcelain posture)"

# git-more: a symbolic link in the repository is not followed (--path through it); a full hex ref that is also the
# name of a tag, and an abbreviated commit id, are refused; user information in a URL is refused before git runs;
# a filter of the user's git configuration does not run on the fetched files
copy h
mkdir -p "$WORK/outside/pack" "$WORK/src3"; cp -R "$TP/." "$WORK/outside/pack/"
(cd "$WORK/src3" && ln -s "$WORK/outside" sub && echo x > README.md && "${G[@]}" init -q && "${G[@]}" add -A && "${G[@]}" commit -qm link && "${G[@]}" tag v1 &&
  "${G[@]}" clone -q --bare . "$WORK/src3.git") >/dev/null 2>&1 || bad "git-more: setup of src3 failed"
out="$(ctl h pack add "file://$WORK/src3.git" --ref v1 --path sub/pack 2>&1)"; rc=$?
[ "$rc" = 2 ] && [ ! -e "$WORK/h/posture/packs/tst-example" ] || bad "git-more: --path through a symbolic link: exit $rc [$out]"
ctl h pack remove tst-example >/dev/null 2>&1   # (each case starts without the pack)
c1="$(cd "$WORK/src1" && "${G[@]}" rev-parse HEAD)"
(cd "$WORK/src1" && echo more > extra.txt && "${G[@]}" add -A && "${G[@]}" commit -qm second && "${G[@]}" tag "$c1" &&
  "${G[@]}" push -q "$WORK/src1.git" HEAD:refs/heads/main "refs/tags/$c1") >/dev/null 2>&1 || bad "git-more: setup of the hex tag failed"
out="$(ctl h pack add "file://$WORK/src1.git" --ref "$c1" 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in *"tag or branch"*) true ;; *) false ;; esac && [ ! -e "$WORK/h/posture/packs.lock" ] || bad "git-more: a full id that is also a tag name: exit $rc [$out]"
ctl h pack remove tst-example >/dev/null 2>&1
out="$(ctl h pack add "file://$WORK/src1.git" --ref "${c1:0:12}" 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in *"--ref ${c1:0:12}: an abbreviated commit id is not accepted"*) true ;; *) false ;; esac && [ ! -e "$WORK/h/posture/packs.lock" ] ||
  bad "git-more: an abbreviated commit id: exit $rc [$out]"
ctl h pack remove tst-example >/dev/null 2>&1
for url in "https://alice@example.invalid/p.git" "https://alice:s3cret@example.invalid/p.git" "ssh://alice:s3cret@example.invalid/p.git" "file://alice@localhost$WORK/src1.git"; do
  out="$(ctl h pack add "$url" --ref v0.1.0 2>&1)"; rc=$?
  [ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && case "$out" in *alice*|*s3cret*) false ;; *"user information"*) true ;; *) false ;; esac || bad "git-more: [$url]: exit $rc [$out]"
done
[ "$(python3 -I -B -c 'import importlib.util, sys; s = importlib.util.spec_from_file_location("c", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
print(m.public_url("ssh://git@example.invalid/p.git"), m.public_url("git@example.invalid:o/p.git"), m.public_url("https://example.invalid/p.git"))' "$ROOT/tools/posturectl.py" 2>&1)" = \
  "ssh://example.invalid/p.git example.invalid:o/p.git https://example.invalid/p.git" ] || bad "git-more: the ssh user name is not left out of the recorded URL"
mkdir -p "$WORK/src4" "$WORK/home"; cp -R "$TP/." "$WORK/src4/"; echo '* filter=probe' > "$WORK/src4/.gitattributes"
(cd "$WORK/src4" && "${G[@]}" init -q && "${G[@]}" add -A && "${G[@]}" commit -qm attrs && "${G[@]}" tag v1 && "${G[@]}" clone -q --bare . "$WORK/src4.git") >/dev/null 2>&1 || bad "git-more: setup of src4 failed"
printf '[filter "probe"]\n\tsmudge = touch %s/smudged; cat\n\tclean = cat\n' "$WORK" > "$WORK/home/.gitconfig"
out="$(HOME="$WORK/home" GIT_CONFIG_GLOBAL="$WORK/home/.gitconfig" ctl h pack add "file://$WORK/src4.git" --ref v1 2>&1)"; rc=$?
[ ! -e "$WORK/smudged" ] || bad "git-more: a filter of the git configuration ran on the fetched files: exit $rc [$out]"
ctl h pack remove tst-example >/dev/null 2>&1
# a query or fragment part of a URL may carry a token that packs.lock would record: refused before git runs, not echoed
for url in "https://example.invalid/p.git?private_token=s3cret" "https://example.invalid/p.git#s3cret" "git@example.invalid:o/p.git?s3cret" "file://$WORK/src1.git?x=s3cret"; do
  out="$(ctl h pack add "$url" --ref v0.1.0 2>&1)"; rc=$?
  [ "$rc" = 2 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] && case "$out" in *s3cret*) false ;; *"? or #"*) true ;; *) false ;; esac && [ ! -e "$WORK/h/posture/packs.lock" ] ||
    bad "git-more: [$url]: exit $rc [$out]"
done
# a git error is reported by its first fatal: line (the cause), not by the last line of git's advice
out="$(ctl h pack add "file://$WORK/nosuch.git" --ref v0.1.0 2>&1)"; rc=$?
[ "$rc" = 2 ] && case "$out" in "posturectl: git clone: fatal: '$WORK/nosuch.git' does not appear to be a git repository") true ;; *) false ;; esac ||
  bad "git-more: a missing repository: exit $rc [$out]"
clean h || bad "git-more: tree differs after the cases: $(cd "$WORK/h" && "${G[@]}" status --porcelain posture)"

# git-limits: the size of each file, the size of the pack and the number of files are checked in the listing before
# any file of the repository is read (git cat-file); the limits are lowered for the test
mkdir -p "$WORK/src5"; cp -R "$TP/." "$WORK/src5/"
(cd "$WORK/src5" && "${G[@]}" init -q && "${G[@]}" add -A && "${G[@]}" commit -qm pack) >/dev/null 2>&1 || bad "git-limits: setup failed"
out="$(python3 -I -B - "$ROOT/tools/posturectl.py" "$WORK/src5" "$WORK/limits" 2>&1 <<'PY'
import importlib.util, sys
s = importlib.util.spec_from_file_location("c", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
real, reads = m.git, []
def counting(args, *a, **k):
    if args[:1] == ["cat-file"]:
        reads.append(args)
    return real(args, *a, **k)
m.git = counting
commit = real(["rev-parse", "HEAD"], sys.argv[2]).strip()
for n, (limit, value) in enumerate((("MAX_FILE", 100), ("MAX_PACK", 600), ("MAX_FILES", 2))):
    saved = getattr(m, limit, None)
    setattr(m, limit, value)
    del reads[:]
    try:
        m.extract_tree(sys.argv[2], commit, "", f"{sys.argv[3]}-{n}")
        print(f"{limit}: accepted")
    except m.Fail as e:
        print(f"{limit}: refused after {len(reads)} reads ({e})")
    setattr(m, limit, saved)
PY
)"
for limit in MAX_FILE MAX_PACK MAX_FILES; do
  printf '%s\n' "$out" | grep -q "^$limit: refused after 0 reads" || bad "git-limits: $limit is not checked before the files are read [$out]"
done

# copy: copy_tree checks the file it opened (O_NOFOLLOW, O_NONBLOCK, fstat): a symbolic link or a FIFO that
# appears after the checks by name is not followed or waited on
mkdir -p "$WORK/race/link" "$WORK/race/fifo"; echo secret > "$WORK/race/target"
ln -s "$WORK/race/target" "$WORK/race/link/f"; mkfifo "$WORK/race/fifo/f"
for f in link fifo; do
  out="$(timeout 20 python3 -I -B -c 'import importlib.util, pathlib, sys; s = importlib.util.spec_from_file_location("c", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
pathlib.Path.is_symlink = lambda self: False   # the checks by name saw a regular file
pathlib.Path.is_file = lambda self: True
try:
    m.copy_tree(sys.argv[2], sys.argv[3]); print("copied", (pathlib.Path(sys.argv[3]) / "f").read_bytes())
except m.Fail as e:
    print("refused", e)' "$ROOT/tools/posturectl.py" "$WORK/race/$f" "$WORK/race/out-$f" 2>&1)"; rc=$?
  case "$out" in refused*) true ;; *) bad "copy: a $f behind a check by name: exit $rc [$out]" ;; esac
done

exit "$fail"
