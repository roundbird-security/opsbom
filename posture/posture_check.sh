#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# opsbom posture check for Linux (posture_check.sh)
# Read-only Linux configuration check, written with reference to the KISA guide
# (KISA 상세가이드를 참고한 자동 점검 스크립트). Not issued, reviewed or endorsed by KISA or any
# authority; a result is not a determination under any law, regulation or evaluation scheme.
#
# Usage: sudo bash posture_check.sh [options]
#   -o, --out DIR      output directory, must not exist (default ./posture-<host>-<UTC time>)
#   --asset-id ID      record this key instead of the host name ([A-Za-z0-9._-], up to 64)
#   --only IDS         run only these items, comma separated (e.g. U-01,U-18)
#   --skip IDS         skip these items
#   --severity LIST    run only items of these severities: H,M,L
#   --risk LIST        run only items whose fix has this operational risk: low,medium,high
#   --profile LIST     run only items of these profiles, comma separated (see --list-profiles)
#   --full             filesystem scans (such as U-15 U-23 U-25) walk every local filesystem
#                      (default: system directories)
#   --keep-addresses   keep IP addresses in evidence (masked by default)
#   --mask-hostname    replace this host's name with <host> in evidence; needs --asset-id
#   --timeout SEC      time limit per item (default 120)
#   --list             print the selected items and exit
#   --list-profiles    print the profiles (id, pack, number of items) and exit
#   --list-packs       print the built-in packs (id, version, kind, license, items, sha256) and exit
#   --version          print the version and exit
#
# Changes nothing on the host. Writes results.json, results.csv and summary.txt to the output directory.
# Exit: 0 finished (findings do not change the exit code), 2 usage error, 3 output error
# More: https://github.com/roundbird-security/opsbom/blob/main/posture/README.md
# ---- end of help
# --help does not print lines 1 to 4; keep the license header and the title line above at four lines.
#
# Items come from packs built into this file (tools/build_posture.py): --list-packs prints the packs, --list-profiles
# their profiles and --list their items.
# The selection is --profile AND --severity AND --risk AND --only, minus --skip. --risk also accepts L,M,H.
# An unknown profile is a usage error, found before anything is checked.
#
# Needs bash 4.2 or later, coreutils, grep, sed, awk and find. awk programs stay within what mawk
# supports (no gawk extensions). Optional: timeout (time limit per item), setpriv (rpm queries as
# root), iconv (keeps non-ASCII text), ionice. No jq, no Python.
#
# How a run works: the main process creates the output directory and its work directory .work, takes
# one snapshot of processes, listening ports and socket owners there, then runs each selected item by
# re-executing this file under timeout with the internal options --run-one ID --work DIR. The child
# writes ID.status, ID.summary and ID.evidence into the work directory; the main process assembles
# results.json, results.csv and summary.txt from them and removes the work directory. Filesystem scans
# (items flagged fs-scan in the catalog) get 5x the time limit. Without the timeout command,
# or when the script is not run from a file, items run in a subshell without a time limit and the
# filesystem scans are not run (MANUAL). Keep this file in a directory that only root can write to: each
# item re-executes it.
#
# Behaviour: writes only inside the output directory, whose parent must exist; runs no command
# that installs, starts, stops or reloads a package or service; package managers run only in
# simulation with cache writes disabled; asks for the lowest CPU and I/O priority. Does not
# record password hashes, SNMP community strings, or the content of credential files; database
# and password parameters in logging rules are replaced before they are recorded. Account and
# group names, share and export lines stay in the output, and so do host names unless
# --mask-hostname is given (see README, "What reaches the output").
#
# Results: each item records PASS, FAIL, MANUAL or NA with res (the first call wins). A value that could
# not be read, an undecided service and a missing tool give MANUAL, never PASS; an item that ends without
# calling res, or whose child fails, is ERROR; an item past its time limit is MANUAL.
#
# Output directory (mode 700, files 600): results.json (schema opsbom-posture/1, contract in
# schema/posture-result.schema.json), results.csv, summary.txt, and stderr.log when an item wrote to
# stderr.
# Exit: 0 finished (findings do not change the exit code), 2 usage error, 3 output error,
# 130 interrupted (INT, TERM or HUP)
# shellcheck disable=SC2046  # pam_files_* return file lists that are split on purpose
# shell options and variables that the caller's environment can set (SHELLOPTS, BASHOPTS, POSIXLY_CORRECT, GLOBIGNORE,
# BASH_ENV ...) are reset to the bash defaults this file is written for: they change how words are expanded, patterns
# matched, input read and commands found, and xtrace would copy values into stderr.log. BASH_ENV and ENV are removed
# before an item is started, so that the bash of the item sources no file. One shopt per option: bash 4.2 knows them all
set +o allexport +o errexit +o noglob +o keyword +o monitor +o noclobber +o errtrace +o functrace +o physical \
  +o pipefail +o posix +o verbose +o xtrace -o braceexpand -o hashall 2>/dev/null
for _o in dotglob expand_aliases extglob failglob globstar lastpipe nocaseglob nocasematch nullglob xpg_echo; do
  shopt -u "$_o" 2>/dev/null
done
unset BASH_COMPAT BASH_ENV CDPATH ENV EXECIGNORE FUNCNEST GLOBIGNORE GLOBSORT POSIXLY_CORRECT TMOUT 2>/dev/null
set -u
# byte-wise text handling (cut -c and tr count bytes), owner-only new files, and system directories
# ahead of the inherited PATH
export LC_ALL=C
umask 077
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

POSTURE_CHECK_VERSION="1.2.0"
SCHEMA_ID="opsbom-posture/1"

# die MESSAGE [CODE] - message on stderr, exit CODE (default 2, usage error); log - progress line on stderr
die()  { printf '[-] %s\n' "$1" >&2; exit "${2:-2}"; }
log()  { printf '[*] %s\n' "$*" >&2; }

# ---------------------------------------------------------------- catalog
# CATALOG: id|severity(H/M/L)|category|policy(1 = needs interview beyond the technical check)|control|risk(L/M/H)|
#          pack|flags|title
# severity: importance grade given by the pack. risk: operational impact of applying the fix
# (catalog/README.md). flags: comma separated; fs-scan = filesystem walk (5x the time limit, MANUAL without one).
# PACKS: id|version|kind|license|items|sha256   PROFILES: profile|pack|ID,ID,...   MAPPINGS: ID|framework|REF,REF,...
# BUILD_OFFICIAL: 1 when built from packs/official.txt in place. BASELINE_ID, EXTENSION_ID, NOTICE: the baseline ids
# of results.json and the notice of summary.txt, from src/linux/identity.tsv for the packs of the build (empty or the
# general notice without them). Format details: tools/build_posture.py.
# BEGIN CATALOG (generated by tools/build_posture.py from the selected packs; do not edit)
CATALOG='U-01|H|account|0|AUTH-REMOTE-ADMIN|M|kisa-2026||Restrict direct root login over remote terminals
U-02|H|account|0|AUTH-PW|M|kisa-2026||Password policy (complexity, age, history)
U-03|H|account|0|AUTH-LOCKOUT|M|kisa-2026||Account lockout threshold
U-04|H|account|0|AUTH-PW|L|kisa-2026||Protect password file (shadow passwords)
U-05|H|account|0|ACCT-UNIQUE|M|kisa-2026||No UID 0 account other than root
U-06|H|account|0|PRIV-ADMIN|M|kisa-2026||Restrict su to a designated group
U-07|L|account|1|ACCT-LIFECYCLE|M|kisa-2026||Remove unnecessary accounts
U-08|M|account|1|PRIV-ADMIN|M|kisa-2026||Minimal members in administrator groups
U-09|L|account|1|ACCT-LIFECYCLE|L|kisa-2026||No unnecessary groups
U-10|M|account|0|ACCT-UNIQUE|M|kisa-2026||No duplicate UIDs
U-11|L|account|0|ACCT-LIFECYCLE|M|kisa-2026||Non-login shell for accounts that do not log in
U-12|L|account|0|AUTH-SESSION|M|kisa-2026||Session timeout
U-13|M|account|0|AUTH-PW|L|kisa-2026||Secure password hashing algorithm
U-14|H|file|0|FILE-SYSCONF|L|kisa-2026||root PATH does not include the current directory
U-15|H|file|0|FILE-HYGIENE|M|kisa-2026|fs-scan|No files without an owner
U-16|H|file|0|FILE-SYSCONF|L|kisa-2026||/etc/passwd owner and permissions
U-17|H|file|0|FILE-SYSCONF|M|kisa-2026||System start-up script owner and permissions
U-18|H|file|0|FILE-SYSCONF|M|kisa-2026||/etc/shadow owner and permissions
U-19|H|file|0|FILE-SYSCONF|L|kisa-2026||/etc/hosts owner and permissions
U-20|H|file|0|FILE-SYSCONF|L|kisa-2026||(x)inetd and systemd configuration owner and permissions
U-21|H|file|0|LOG-PROTECT|L|kisa-2026||(r)syslog configuration owner and permissions
U-22|H|file|0|FILE-SYSCONF|L|kisa-2026||/etc/services owner and permissions
U-23|H|file|0|PRIV-EXEC|M|kisa-2026|fs-scan|SUID and SGID files
U-24|H|file|0|FILE-SYSCONF|L|kisa-2026||User environment file owner and permissions
U-25|H|file|1|FILE-HYGIENE|M|kisa-2026|fs-scan|World-writable files
U-26|H|file|0|FILE-HYGIENE|L|kisa-2026||Non-device files in /dev
U-27|H|file|0|CRED-PROTECT|M|kisa-2026||.rhosts and hosts.equiv
U-28|H|file|0|NET-ACCESS|H|kisa-2026||Host access restriction by address and port
U-29|L|file|0|FILE-SYSCONF|L|kisa-2026||hosts.lpd owner and permissions
U-30|M|file|0|FILE-DEFAULT-PERM|M|kisa-2026||UMASK
U-31|M|file|0|FILE-SYSCONF|L|kisa-2026||Home directory owner and permissions
U-32|M|file|0|ACCT-LIFECYCLE|L|kisa-2026||Home directories exist
U-33|L|file|1|FILE-HYGIENE|M|kisa-2026||Hidden files and directories
U-34|H|service|0|SVC-LEGACY|L|kisa-2026||Finger service disabled
U-35|H|service|0|SVC-SHARED-INFRA|H|kisa-2026||No anonymous access to shared services
U-36|H|service|0|SVC-LEGACY|M|kisa-2026||r-services disabled
U-37|H|service|0|PRIV-EXEC|M|kisa-2026||cron and at permissions
U-38|H|service|0|SVC-LEGACY|L|kisa-2026||DoS-prone simple services disabled
U-39|H|service|1|SVC-SHARED-INFRA|H|kisa-2026||Unnecessary NFS services disabled
U-40|H|service|0|SVC-SHARED-INFRA|H|kisa-2026||NFS access control
U-41|H|service|0|SVC-LEGACY|M|kisa-2026||automount disabled
U-42|H|service|0|SVC-LEGACY|M|kisa-2026||Unnecessary RPC services disabled
U-43|H|service|0|SVC-SHARED-INFRA|H|kisa-2026||NIS disabled
U-44|H|service|0|SVC-LEGACY|M|kisa-2026||tftp and talk disabled
U-45|H|service|1|PATCH|M|kisa-2026||Mail service version
U-46|H|service|0|PRIV-ADMIN|L|kisa-2026||Prevent normal users from running the mail queue
U-47|H|service|0|SVC-CONFIG|H|kisa-2026||Mail relay restriction
U-48|M|service|0|SVC-CONFIG|L|kisa-2026||EXPN and VRFY restriction
U-49|H|service|1|PATCH|M|kisa-2026||DNS service patch level
U-50|H|service|0|SVC-CONFIG|M|kisa-2026||DNS zone transfer restriction
U-51|M|service|0|SVC-CONFIG|M|kisa-2026||DNS dynamic update restriction
U-52|M|service|0|SVC-LEGACY|M|kisa-2026||Telnet disabled
U-53|L|service|0|SVC-CONFIG|L|kisa-2026||FTP banner information
U-54|M|service|0|NET-CRYPTO|H|kisa-2026||Unencrypted FTP disabled
U-55|M|service|0|ACCT-LIFECYCLE|M|kisa-2026||FTP account shell
U-56|L|service|0|SVC-CONFIG|M|kisa-2026||FTP access control
U-57|M|service|0|PRIV-ADMIN|M|kisa-2026||FTP root login blocked
U-58|M|service|0|SVC-SHARED-INFRA|H|kisa-2026||SNMP service not running
U-59|H|service|0|SVC-SHARED-INFRA|H|kisa-2026||SNMP version 3
U-60|M|service|0|SVC-SHARED-INFRA|M|kisa-2026||SNMP community string strength
U-61|H|service|0|SVC-SHARED-INFRA|M|kisa-2026||SNMP access control
U-62|L|service|0|NOTICE|L|kisa-2026||Login warning banners
U-63|M|service|0|PRIV-ADMIN|L|kisa-2026||sudoers owner and permissions
U-64|H|patch|1|PATCH|H|kisa-2026||Security patches and supported OS
U-65|M|log|0|LOG-TIME|L|kisa-2026||Time synchronization
U-66|M|log|1|LOG-POLICY|L|kisa-2026||System logging
U-67|M|log|0|LOG-PROTECT|M|kisa-2026||Log file owner and permissions
X-01|M|ext|1|PRIV-ADMIN|M|opsbom-x||Members of container runtime groups (root equivalent)
X-02|H|ext|0|NET-ACCESS|H|opsbom-x||Container runtime API not exposed without TLS
X-03|M|ext|0|AUTH-REMOTE-METHOD|H|opsbom-x||SSH password and empty-password authentication
X-04|H|ext|0|CRED-PROTECT|L|opsbom-x||Private keys and credential files not readable by others
X-05|M|ext|1|NET-ACCESS|H|opsbom-x||Services listening on all interfaces'
PACKS='kisa-2026|1.0.0|baseline|AGPL-3.0-only|67|e247a553ead9a6dba6c7cdd76d6b5956eb9513985e7bc1e49ccd1a3cfccc3fc3
opsbom-x|1.0.0|baseline|AGPL-3.0-only|5|81d1bcd2c30a635a83d05fa5e9b7f5090ac38f373ce30f7b1cc5b6f31979d203'
PROFILES='kisa-2026-unix|kisa-2026|U-01,U-02,U-03,U-04,U-05,U-06,U-07,U-08,U-09,U-10,U-11,U-12,U-13,U-14,U-15,U-16,U-17,U-18,U-19,U-20,U-21,U-22,U-23,U-24,U-25,U-26,U-27,U-28,U-29,U-30,U-31,U-32,U-33,U-34,U-35,U-36,U-37,U-38,U-39,U-40,U-41,U-42,U-43,U-44,U-45,U-46,U-47,U-48,U-49,U-50,U-51,U-52,U-53,U-54,U-55,U-56,U-57,U-58,U-59,U-60,U-61,U-62,U-63,U-64,U-65,U-66,U-67
opsbom-x|opsbom-x|X-01,X-02,X-03,X-04,X-05'
MAPPINGS=''
BUILD_OFFICIAL=1
BASELINE_ID='OPSBOM-KISA-REF-UNIX-2026'
EXTENSION_ID='OPSBOM-X-1'
NOTICE='Automated checks written with reference to the KISA guide (KISA 상세가이드를 참고한 자동 점검 스크립트).
Not issued or endorsed by KISA. A result is the outcome of an automated check, not a determination under any law, regulation or evaluation scheme.'
# END CATALOG

# catalog_ids - item ids of the built-in catalog, one per line
catalog_ids() { printf '%s\n' "$CATALOG" | cut -d'|' -f1; }

# norm_list KIND VALUE - normalize a --severity / --risk list to ",H,M," form; empty output means invalid
norm_list() {
  local out="" v
  for v in $(printf '%s' "$2" | tr ',' ' '); do
    v="$(printf '%s' "$v" | tr 'a-z' 'A-Z')"
    case "$1:$v" in
      severity:H|severity:HIGH) v=H ;; severity:M|severity:MEDIUM) v=M ;; severity:L|severity:LOW) v=L ;;
      risk:L|risk:LOW) v=L ;; risk:M|risk:MEDIUM) v=M ;; risk:H|risk:HIGH) v=H ;;
      *) return 1 ;;
    esac
    case "$out" in *",$v,"*) ;; *) out="${out:-,}$v," ;; esac
  done
  printf '%s' "$out"
}
# selected ID SEVERITY RISK - item is in the --profile, --severity, --risk and --only selection and not skipped
selected() {
  if [ -n "$PROFILE_IDS" ]; then case "$PROFILE_IDS" in *",$1,"*) ;; *) return 1 ;; esac; fi
  if [ -n "$SEV_SEL" ]; then case "$SEV_SEL" in *",$2,"*) ;; *) return 1 ;; esac; fi
  if [ -n "$RISK_SEL" ]; then case "$RISK_SEL" in *",$3,"*) ;; *) return 1 ;; esac; fi
  if [ -n "$ONLY" ]; then case ",$ONLY," in *",$1,"*) ;; *) return 1 ;; esac; fi
  if [ -n "$SKIP" ]; then case ",$SKIP," in *",$1,"*) return 1 ;; esac; fi
  return 0
}
# selected_catalog - catalog lines of the selected items without pack and flags (the --list columns), in catalog order
selected_catalog() { printf '%s\n' "$CATALOG" | while IFS='|' read -r id sev cat pol ctl risk _pack _flags title; do selected "$id" "$sev" "$risk" && printf '%s\n' "$id|$sev|$cat|$pol|$ctl|$risk|$title"; done; }
# has_flag ID FLAG - the catalog row of ID carries FLAG in its flags field
has_flag() { printf '%s\n' "$CATALOG" | awk -F'|' -v i="$1" -v f="$2" '$1 == i { n = split($8, a, ","); for (k = 1; k <= n; k++) if (a[k] == f) found = 1 } END { exit !found }'; }
# flagged_text FLAG - ids of the catalog items with FLAG as "A, B and C" (empty when there is none)
flagged_text() { printf '%s\n' "$CATALOG" | awk -F'|' -v f="$1" '{ n = split($8, a, ","); for (k = 1; k <= n; k++) if (a[k] == f) ids[++c] = $1 }
    END { for (k = 1; k <= c; k++) printf "%s%s", (k == 1 ? "" : (k == c ? " and " : ", ")), ids[k] }'; }
# profile_items PROFILE - comma separated item ids of PROFILE in this checker; fails for a profile it does not have
profile_items() { printf '%s\n' "$PROFILES" | awk -F'|' -v p="$1" '$1 == p { print $3; found = 1 } END { exit !found }'; }
# list_profiles / list_packs - the --list-profiles (id, pack, items) and --list-packs (id, version, kind, license,
# items, sha256) lines, tab separated
list_profiles() { printf '%s\n' "$PROFILES" | awk -F'|' 'NF { print $1 "\t" $2 "\t" split($3, a, ",") }'; }
list_packs() { printf '%s\n' "$PACKS" | awk -F'|' 'NF { print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 }'; }

# ---------------------------------------------------------------- arguments
OUT_DIR=""; ASSET_ID=""; ONLY=""; SKIP=""; FULL=0; KEEP_ADDR=0; MASK_HOST=0; TIMEOUT=120; SEVERITY=""; RISK=""; LIST=0
RUN_ONE=""; WORK_DIR=""; SEV_SET=0; RISK_SET=0; PROFILE=""; PROFILE_SET=0; LIST_PROFILES=0; LIST_PACKS=0
while [ $# -gt 0 ]; do
  # an option that takes a value must not be the last argument (shift 2 would fail and loop forever)
  case "$1" in -o|--out|--asset-id|--only|--skip|--severity|--risk|--profile|--timeout|--run-one|--work) [ $# -ge 2 ] || die "$1 needs a value" ;; esac
  case "$1" in
    -o|--out) OUT_DIR="${2:-}"; shift 2 ;;
    --asset-id) ASSET_ID="${2:-}"; shift 2 ;;
    --only) ONLY="${2:-}"; shift 2 ;;
    --skip) SKIP="${2:-}"; shift 2 ;;
    --severity) SEVERITY="${2:-}"; SEV_SET=1; shift 2 ;;
    --risk) RISK="${2:-}"; RISK_SET=1; shift 2 ;;
    --profile) PROFILE="${2:-}"; PROFILE_SET=1; shift 2 ;;
    --full) FULL=1; shift ;;
    --keep-addresses) KEEP_ADDR=1; shift ;;
    --mask-hostname) MASK_HOST=1; shift ;;
    --timeout) TIMEOUT="${2:-}"; shift 2 ;;
    --list) LIST=1; shift ;;
    --list-profiles) LIST_PROFILES=1; shift ;;
    --list-packs) LIST_PACKS=1; shift ;;
    --version) printf 'opsbom-posture %s\n' "$POSTURE_CHECK_VERSION"; exit 0 ;;
    --run-one) RUN_ONE="${2:-}"; shift 2 ;;          # internal: run one item in a child
    --work) WORK_DIR="${2:-}"; shift 2 ;;            # internal: shared work directory
    # --help prints this file's header from line 5 up to the "---- end of help" marker
    -h|--help) awk 'NR<5 {next} /^# ---- end of help/ {exit} {sub(/^# ?/, ""); print}' "$0"; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done
case "$TIMEOUT" in ''|*[!0-9]*) die "--timeout needs a number of seconds" ;; esac
[ "${#TIMEOUT}" -le 5 ] || die "--timeout: use at most 5 digits"
TIMEOUT=$((10#$TIMEOUT))   # leading zeros would be read as octal later
[ "$TIMEOUT" -ge 5 ] || die "--timeout must be at least 5 seconds"
if [ -n "$ASSET_ID" ]; then
  printf '%s' "$ASSET_ID" | grep -Eq '^[A-Za-z0-9._-]{1,64}$' || die "--asset-id: use [A-Za-z0-9._-], up to 64 characters"
fi
# --mask-hostname: this host's names (the host name, its first label and fully qualified names from local
# files) as one alternation for mask(); a child (--run-one) takes it from the parent in PC_MASK_HOST_RE
MASK_HOST_RE=""
if [ "$MASK_HOST" = 1 ]; then
  [ -n "$RUN_ONE" ] || [ -n "$ASSET_ID" ] || die "--mask-hostname needs --asset-id; without it the result is keyed by the host name"
  if [ -n "$RUN_ONE" ]; then MASK_HOST_RE="${PC_MASK_HOST_RE:-}"; else
  _hn="$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n)"
  # fully qualified names from local files only (no name lookup): /etc/hostname and /etc/hosts entries of this host
  _hf="$(head -n 1 /etc/hostname 2>/dev/null; awk -v s="$(printf '%s' "${_hn%%.*}" | tr 'A-Z' 'a-z')" '{ sub(/#.*/, ""); f = 0
      for (i = 2; i <= NF; i++) { n = tolower($i); if (n == s || index(n, s ".") == 1) f = 1 }
      if (f) for (i = 2; i <= NF; i++) if (index(tolower($i), s ".") == 1) print $i }' /etc/hosts 2>/dev/null)"
  _seen="|"
  # the names are split on whitespace, never expanded as globs
  set -f
  for _n in $_hf "$_hn" "${_hn%%.*}"; do
    _n="$(printf '%s' "$_n" | tr -d '\000-\037\177 ')"
    [ "${#_n}" -ge 2 ] || continue
    case "$_n" in localhost|localhost.*) continue ;; esac
    case "$_seen" in *"|$_n|"*) continue ;; esac
    _seen="$_seen$_n|"
    # the name becomes part of a sed -E expression: regular expression characters and / are escaped
    _e="$(printf '%s' "$_n" | sed 's/[][\\.*^$()+?{}|/]/\\&/g')"
    MASK_HOST_RE="${MASK_HOST_RE:+$MASK_HOST_RE|}$_e"
  done
  set +f
  [ -n "$MASK_HOST_RE" ] || die "--mask-hostname: the host name is too short to mask (one character, or localhost)"
  fi
fi
# --only and --skip ids must be catalog ids, compared as fixed strings (not as patterns)
for _l in "$ONLY" "$SKIP"; do
  [ -z "$_l" ] && continue
  for _i in $(printf '%s' "$_l" | tr ',' ' '); do
    catalog_ids | grep -qxF -- "$_i" || die "unknown item id: $_i"
  done
done
# --profile: known profile ids only (checked before anything runs); PROFILE_LIST is the list without repeats
# for results.json, PROFILE_IDS the items of those profiles in ",ID,ID," form for selected(). The list is split at
# commas only and each id is trimmed, as -Profile on Windows: white space inside an id makes it unknown.
PROFILE_LIST=""; PROFILE_IDS=""
if [ "$PROFILE_SET" = 1 ]; then
  _rest="$PROFILE,"
  while [ -n "$_rest" ]; do
    _p="${_rest%%,*}"; _rest="${_rest#*,}"
    _p="${_p#"${_p%%[![:space:]]*}"}"; _p="${_p%"${_p##*[![:space:]]}"}"
    [ -n "$_p" ] || continue
    # the id is printed with %q quoting when it holds a byte outside printable ASCII, so that a control character of
    # the argument cannot reach the terminal
    case "$_p" in *[![:print:]]*) _p="$(printf '%q' "$_p")"; die "unknown profile: $_p (see --list-profiles)" ;; esac
    case "$_p" in *[!a-z0-9._-]*) die "unknown profile: $_p (see --list-profiles)" ;; esac
    _items="$(profile_items "$_p")" || die "unknown profile: $_p (see --list-profiles)"
    case ",$PROFILE_LIST," in *",$_p,"*) continue ;; esac
    PROFILE_LIST="${PROFILE_LIST:+$PROFILE_LIST,}$_p"; PROFILE_IDS="${PROFILE_IDS:-,}$_items,"
  done
  [ -n "$PROFILE_LIST" ] || die "--profile needs a comma separated list of profile ids"
fi
SEV_SEL=""; RISK_SEL=""
if [ "$SEV_SET" = 1 ]; then SEV_SEL="$(norm_list severity "$SEVERITY")" && [ -n "$SEV_SEL" ] || die "--severity: use H,M,L"; fi
if [ "$RISK_SET" = 1 ]; then RISK_SEL="$(norm_list risk "$RISK")" && [ -n "$RISK_SEL" ] || die "--risk: use low,medium,high or L,M,H"; fi
if [ "$LIST_PACKS" = 1 ]; then list_packs; exit 0; fi
if [ "$LIST_PROFILES" = 1 ]; then list_profiles; exit 0; fi
if [ "$LIST" = 1 ]; then selected_catalog | tr '|' '\t'; exit 0; fi
if [ -z "$RUN_ONE" ] && [ -z "$(selected_catalog)" ]; then die "the selection contains no item"; fi

# ---------------------------------------------------------------- host facts
IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
HAS_SYSTEMD=0; [ -d /run/systemd/system ] && HAS_SYSTEMD=1
OS_ID=unknown; OS_VERSION=unknown; OS_NAME=unknown; OS_LIKE=""
if [ -r /etc/os-release ]; then
  # KEY=value lines are parsed, not sourced: the file is never executed
  osr() { awk -v k="$1" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2); sub(/[ \t\r]+$/, "", v)
      if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2); gsub(/\\(["$`\\])/, "", v); print v; exit }' /etc/os-release 2>/dev/null; }
  OS_ID="$(osr ID)"; OS_ID="${OS_ID:-unknown}"
  OS_VERSION="$(osr VERSION_ID)"; OS_VERSION="${OS_VERSION:-unknown}"
  OS_NAME="$(osr PRETTY_NAME)"; [ -n "$OS_NAME" ] || OS_NAME="$(osr NAME)"; OS_NAME="${OS_NAME:-unknown}"
  OS_LIKE="$(osr ID_LIKE)"
fi
# OS_FAMILY selects the PAM file names and the package tools: debian, rhel or other
case " $OS_ID $OS_LIKE " in
  *" debian "*|*" ubuntu "*) OS_FAMILY=debian ;;
  *" rhel "*|*" fedora "*|*" centos "*|*" amzn "*) OS_FAMILY=rhel ;;
  *) OS_FAMILY=other ;;
esac
# first id of regular accounts: UID_MIN in /etc/login.defs, default 1000
UID_MIN=1000
if [ -r /etc/login.defs ]; then
  _u="$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs | tail -n1)"
  case "$_u" in ''|*[!0-9]*) ;; *) UID_MIN="$_u" ;; esac
fi

# detect_platform - where the host runs: container, ec2, vm, physical or unknown, from container marker
# files and /proc/1/cgroup, DMI vendor data, the Xen hypervisor UUID and the CPU hypervisor flag
detect_platform() {
  if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qaE '(docker|containerd|kubepods|lxc)' /proc/1/cgroup 2>/dev/null; then
    echo container; return
  fi
  local v; v="$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)$(cat /sys/class/dmi/id/board_asset_tag 2>/dev/null)"
  case "$v" in *Amazon*|*i-[0-9a-f]*) echo ec2; return ;; esac
  case "$(cat /sys/hypervisor/uuid 2>/dev/null)" in ec2*) echo ec2; return ;; esac
  if grep -q '^flags.* hypervisor' /proc/cpuinfo 2>/dev/null; then echo vm; return; fi
  [ -r /sys/class/dmi/id/sys_vendor ] && { echo physical; return; }
  echo unknown
}

# ---------------------------------------------------------------- result helpers (child)
# result of the item that runs in this process; evidence lines go to EV_FILE, EV_MAX of them at most
R_STATUS=""; R_SUMMARY=""; EV_FILE=/dev/null; EV_COUNT=0; EV_MAX=200

# res STATUS SUMMARY - the first call wins
res() { [ -n "$R_STATUS" ] && return 0; R_STATUS="$1"; R_SUMMARY="$2"; }

# mask - stdin: IPv4 and IPv6 addresses replaced by <ipv4> and <ipv6> unless --keep-addresses, and with
# --mask-hostname this host's names replaced by <host> in any letter case (sed -E and the s///I flag)
mask() {
  # the host name stands alone: not joined to letters, digits, underscores or hyphens
  local h=""
  if [ -n "${MASK_HOST_RE:-}" ]; then h="s/(^|[^A-Za-z0-9_<-])(${MASK_HOST_RE})([^A-Za-z0-9_-]|\$)/\\1<host>\\3/gI"; fi
  if [ "$KEEP_ADDR" = 1 ]; then if [ -n "$h" ]; then sed -E -e "$h" -e "$h"; else cat; fi; return; fi
  # an address is not joined to letters, digits or dots, and has a hyphen or underscore on one side at most
  # (keeps versions like pkg-4.1.5.1-24; a trailing dot ends it); each rule runs twice because a match consumes a delimiter
  local v4='s/(^|[^A-Za-z0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}(\/[0-9]{1,2})?(\.?)([^A-Za-z0-9._-]|$)/\1<ipv4>\4\5/g'
  local v4b='s/(^|[^A-Za-z0-9._-])([0-9]{1,3}\.){3}[0-9]{1,3}(\/[0-9]{1,2})?([_-])/\1<ipv4>\4/g'
  sed -E ${h:+-e "$h" -e "$h"} -e "$v4" -e "$v4" -e "$v4b" -e "$v4b" -e "$v4" \
         -e 's/([0-9A-Fa-f]{1,4}:){6}<ipv4>/<ipv6>/g' \
         -e 's/([0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}/<ipv6>/g' \
         -e 's/[0-9A-Fa-f:]*[0-9A-Fa-f]::[0-9A-Fa-f:]*|::[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4})*/<ipv6>/g'
}

# u8 - stdin to valid UTF-8: LC_ALL=C cuts bytes, so a cut may split a character and file names may
# hold other encodings; such bytes are dropped (without iconv every non-ASCII byte is dropped)
if command -v iconv >/dev/null 2>&1 && [ "$(printf 'ok' | iconv -c -f UTF-8 -t UTF-8 2>/dev/null)" = ok ]; then
  u8() { iconv -c -f UTF-8 -t UTF-8 2>/dev/null; return 0; }
else
  u8() { tr -d '\200-\377'; }
fi
# redact - stdin: logging rules with database and credential parameters, URL user info and bearer tokens replaced
redact() {
  sed -E -e 's/(:om[a-z0-9_]+:).*/\1<parameters not recorded>/' \
         -e 's/(action|module|input|destination|source)[[:space:]]*\(.*/\1(<parameters not recorded>)/I' \
         -e 's#([a-z][a-z0-9+.-]*://)[^/@[:space:]"]+@#\1<not recorded>@#Ig' \
         -e 's/(bearer|basic)[[:space:]]+[^[:space:]"]+/\1 <not recorded>/Ig' \
         -e 's/(password|passwd|pwd|secret|token|apikey|api_key|uid|user(name)?|httpheadervalue|authorization)[[:space:]]*[=(:][[:space:]]*("[^"]*"?|[^[:space:]);]*)/\1=<not recorded>/Ig'
}
# join_stmts [-n] - stdin: lines of one statement joined until its parentheses balance (quoted text ignored), 100 lines
# at most; with -n each statement is printed as LINE<TAB>STATEMENT (LINE its first line) and blank lines between
# statements are left out
join_stmts() {
  awk -v nr="${1:-}" '
       nr != "" && buf == "" && $0 ~ /^[ \t]*$/ { next }
       { if (buf == "") start = NR
         buf = (buf == "") ? $0 : buf " " $0; n++
         if (q || $0 ~ /[()"]/) for (i = 1; i <= length($0); i++) { c = substr($0, i, 1)
           if (c == "\\" && q) { i++; continue }
           if (c == "\"") q = !q; else if (!q && c == "(") d++; else if (!q && c == ")") d-- }
         if (d <= 0 || n >= 100) { print (nr != "" ? start "\t" : "") buf; buf = ""; d = 0; q = 0; n = 0 } }
       END { if (buf != "") print (nr != "" ? start "\t" : "") buf }'
}

# ev LINE... - add evidence lines (addresses masked, control characters removed, 300 bytes max, valid UTF-8);
# a call inside a pipeline runs in a subshell and does not advance EV_COUNT, so ev_json applies the limit again
ev() {
  local line
  for line in "$@"; do
    [ "$EV_COUNT" -ge "$EV_MAX" ] && { [ "$EV_COUNT" -eq "$EV_MAX" ] && printf '%s\n' "... (more lines omitted)" >> "$EV_FILE"; EV_COUNT=$((EV_COUNT+1)); return 0; }
    printf '%s\n' "$line" | tr -d '\000-\010\013-\037\177' | mask | cut -c1-300 | u8 >> "$EV_FILE"
    EV_COUNT=$((EV_COUNT+1))
  done
}
# mask_prefix - stdin: address prefixes such as 192.168.1. (hosts.allow, exports) replaced unless --keep-addresses
mask_prefix() {
  local p='s/(^|[^A-Za-z0-9._-])([0-9]{1,3}\.){1,3}([^A-Za-z0-9._-]|$)/\1<ipv4>\3/g'
  if [ "$KEEP_ADDR" = 1 ]; then cat; else sed -E -e "$p" -e "$p"; fi
}
# ev_lines - evidence from stdin
ev_lines() { local l; while IFS= read -r l; do ev "$l"; done; }

# esc_name PATH - the path with control characters shown as ?, so that one name stays on one evidence line
esc_name() { printf '%s' "$1" | tr '\001-\037\177' '?'; }
# meta PATH - "PATH mode=... owner=... group=..." of PATH (a symbolic link is followed); fails when stat fails
meta() { local s; s="$(stat -Lc 'mode=%a owner=%U group=%G' "$1" 2>/dev/null)" && [ -n "$s" ] || return 1; printf '%s %s\n' "$(esc_name "$1")" "$s"; }
# nl_safe - NUL-separated paths to one path per line, a newline inside a name carried as \037 (restore with ${p//$'\037'/$'\n'})
nl_safe() { tr '\037\n\000' '?\037\n'; }
# need_file FILE - MANUAL when an account database cannot be read (an empty read is never a PASS)
need_file() { [ -r "$1" ] && return 0; res MANUAL "$1 is not readable"; return 1; }
# mode_of / owner_of / group_of PATH - octal mode, owner name and group name (a symbolic link is followed)
mode_of() { stat -Lc '%a' "$1" 2>/dev/null; }
owner_of() { stat -Lc '%U' "$1" 2>/dev/null; }
group_of() { stat -Lc '%G' "$1" 2>/dev/null; }
# lmode_of / lowner_of / lmeta PATH - as mode_of, owner_of and meta for the path itself (a symbolic link is not
# followed). For paths that another account controls: following its link would report a file that it cannot read
lmode_of() { stat -c '%a' -- "$1" 2>/dev/null; }
lowner_of() { stat -c '%U' -- "$1" 2>/dev/null; }
lmeta() { local s; s="$(stat -c 'mode=%a owner=%U group=%G' -- "$1" 2>/dev/null)" && [ -n "$s" ] || return 1; printf '%s %s\n' "$(esc_name "$1")" "$s"; }
# pin_dir PATH - enter the directory PATH without following PATH itself when it is a symbolic link: lstat of PATH gives
# a directory, cd -P enters it, and the working directory must then have the device and inode of that lstat. Lookups
# relative to the working directory do not resolve PATH again, so an account that swaps PATH for a link afterwards
# cannot redirect them. Status 0 entered; 1 missing or not a directory; 3 a symbolic link (not entered); 4 a directory
# that cannot be entered (no search permission); 5 a path that exists but whose lstat fails; 2 changed between the
# lstat and the cd (the working directory is then unspecified: callers run it in a subshell). A relative PATH is given
# as ./NAME, so that CDPATH is not searched
pin_dir() {
  local s c
  if ! s="$(stat -c '%d:%i:%F' -- "$1" 2>/dev/null)"; then { [ -e "$1" ] || [ -L "$1" ]; } && return 5; return 1; fi
  case "$s" in *:directory) ;; *:"symbolic link") return 3 ;; *) return 1 ;; esac
  if ! cd -P -- "$1" 2>/dev/null; then [ "$(stat -c '%d:%i:%F' -- "$1" 2>/dev/null)" = "$s" ] && return 4; return 2; fi
  c="$(stat -c '%d:%i:%F' . 2>/dev/null)"
  [ "$c" = "$s" ] || return 2
}
# enter_home DIR - make DIR (a home directory of /etc/passwd, resolved once by cd -P, CDPATH not searched) the working
# directory, for a caller that runs in a subshell and reads the files of the home relative to it (pin_dir). The work
# directory is a path relative to the output directory, so it is first opened on a descriptor and WORK_DIR becomes
# /proc/PID/fd/N of this shell. Status 1 when DIR is not entered
enter_home() {
  local w
  exec {w}<"$WORK_DIR" 2>/dev/null || return 1
  WORK_DIR="/proc/$BASHPID/fd/$w"
  CDPATH="" cd -P -- "$1" 2>/dev/null || return 1
}
# home_closed DIR - DIR is a directory that this process cannot enter (no search permission, as for the home of another
# account on a network file system that maps root to an unprivileged user). Its files cannot be checked, so items
# record it as not read. The test is a cd in a subshell: test -x would report a directory as searchable to root
home_closed() { [ -d "$1" ] && ! ( CDPATH="" cd -P -- "$1" ) 2>/dev/null; }
# mode_within FILE MAX: no permission bit outside octal MAX (special bits count)
mode_within() { local m; m="$(mode_of "$1")" || return 2; [ -n "$m" ] || return 2; [ $(( 8#$m & ~8#$2 & 8#7777 )) -eq 0 ]; }
# other_writable / group_writable PATH - the write bit for others / for the group is set (false when unreadable)
other_writable() { local m; m="$(mode_of "$1")" || return 1; [ $(( 8#$m & 8#002 )) -ne 0 ]; }
group_writable() { local m; m="$(mode_of "$1")" || return 1; [ $(( 8#$m & 8#020 )) -ne 0 ]; }

# check_file FILE MAXMODE OWNERS(regex) -> 0 ok, 1 bad, 2 missing; adds evidence
check_file() {
  local f="$1" max="$2" owners="${3:-root}" o
  [ -e "$f" ] || return 2
  ev "$(meta "$f")"
  o="$(owner_of "$f")"
  printf '%s' "$o" | grep -Eqx "$owners" || return 1
  mode_within "$f" "$max" || return 1
  return 0
}

# conf FILE - FILE without comments and blank lines; regular readable files only, first 1 MiB (a FIFO or
# device must not block or grow); prints nothing and fails otherwise
conf() { [ -f "$1" ] && [ -r "$1" ] && head -c 1048576 "$1" 2>/dev/null | sed -e 's/[[:space:]]*#.*$//' -e '/^[[:space:]]*$/d'; }
# home_file PATH - a regular file that is not a symbolic link (files under home directories)
home_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
# proc_start PID - "PPID START" of process PID (fields 4 and 22 of /proc/PID/stat: parent and start time in clock
# ticks after boot; the name before them may hold blanks and parentheses); nothing when it is not read
proc_start() {
  local s; local -a f
  { IFS= read -r s < "/proc/$1/stat"; } 2>/dev/null || return 0
  read -r -a f <<< "${s##*) }"
  [ "${#f[@]}" -ge 20 ] && printf '%s %s\n' "${f[1]}" "${f[19]}"
}
# read_own FILE MAX OWNERS OUT - copy FILE into OUT (at most MAX + 1 bytes) when FILE is a regular file owned by one
# of the uids OWNERS (separated by spaces). The file is opened once, by dd with iflag=nofollow,nonblock: a symbolic
# link is not followed and a FIFO does not block. dd opens its input, then blocks opening its output FIFO, and reads
# only after this function opens that FIFO; before that, the opened object (/proc/PID/fd/0 of dd) must have the device,
# inode, type and owner that the path had when it was checked. Otherwise dd is killed before it reads anything. A
# FIFO swapped in between the check and the open is still opened (for reading, without blocking, so a writer waiting
# on it is released) but not read: bash and coreutils have no open that refuses a FIFO before it opens it. The kill
# goes only to the dd started here: its parent and start time (proc_start) are recorded when it starts and compared
# again right before the kill, so a pid that the system gave to another process after dd ended is not signalled
# (where /proc/self/stat is not readable, dd is killed without that comparison, so that it does not stay blocked).
# Status 0 read, 1 larger than MAX, 2 not read (another type or owner, a link, replaced between the check and the
# open, no dd or /proc). Used for files in directories that another account controls: that account can swap a
# checked path for a link or a FIFO
read_own() {
  local p="$1" max="$2" owners=" $3 " out="$4" pre post fifo pid st i rc
  : > "$out" || return 2
  pre="$(stat -c '%d:%i:%F:%u' -- "$p" 2>/dev/null)" || return 2
  case "$pre" in *":regular file:"*|*":regular empty file:"*) ;; *) return 2 ;; esac
  case "$owners" in *" ${pre##*:} "*) ;; *) return 2 ;; esac
  fifo="$WORK_DIR/rd.$BASHPID.$RANDOM"
  mkfifo -m 600 "$fifo" 2>/dev/null || return 2
  # dd opens its input on fd 0 (closed here), then blocks opening the FIFO until it is read below
  dd if="$p" of="$fifo" iflag=nofollow,nonblock,fullblock bs="$((max + 1))" count=1 0<&- 1>&- 2>/dev/null &
  pid=$!
  # the dd of this shell: the recorded parent is this shell; empty when dd already ended (nothing is killed then)
  st="$(proc_start "$pid")"; case "$st" in "$BASHPID "*) ;; *) st="" ;; esac
  for i in $(seq 1 250); do [ -e "/proc/$pid/fd/0" ] && break; kill -0 "$pid" 2>/dev/null || break; sleep 0.02; done
  post="$(stat -L -c '%d:%i:%F:%u' "/proc/$pid/fd/0" 2>/dev/null)"
  if [ -z "$post" ] || [ "$post" != "$pre" ]; then
    if [ -n "$st" ]; then [ "$(proc_start "$pid")" = "$st" ] && kill "$pid" 2>/dev/null
    elif ! [ -r /proc/self/stat ]; then kill "$pid" 2>/dev/null; fi
    wait "$pid" 2>/dev/null; rm -f "$fifo"; return 2
  fi
  cat "$fifo" > "$out" 2>/dev/null; wait "$pid"; rc=$?; rm -f "$fifo"
  [ "$rc" = 0 ] || return 2
  [ "$(wc -c < "$out")" -le "$max" ] || return 1
}
# conf_kv FILE KEY - value of "KEY value" or "KEY=value" (last one wins), case-insensitive key
conf_kv() {
  [ -r "$1" ] || return 1
  awk -v k="$2" 'BEGIN{k=tolower(k)} { sub(/#.*/,""); line=$0; gsub(/=/," = ",line); n=split(line,a," ");
    if (n>=2 && tolower(a[1])==k) { v=(a[2]=="=")?a[3]:a[2]; for(i=(a[2]=="=")?4:3;i<=n;i++) v=v" "a[i]; val=v; found=1 } }
    END{ if(found){print val} else exit 1 }' "$1"
}

# is_login_shell SHELL - false for nologin, false, true, sync, shutdown and halt (any directory); an empty
# shell field counts as a login shell, because login then starts /bin/sh
is_login_shell() { case "${1##*/}" in nologin|false|true|sync|shutdown|halt|"") [ -z "$1" ] && return 0; return 1 ;; *) return 0 ;; esac; }

# passwd rows as "user:uid:gid:home:shell" (read with IFS=: so that an empty home keeps its place)
passwd_rows() { awk -F: '{print $1":"$3":"$4":"$6":"$7}' /etc/passwd 2>/dev/null; }

# ---------------------------------------------------------------- service detection
# Snapshots taken once per run in the work directory, so every item sees the same state and
# /proc is walked once. Processes of containers on this host are left out: their cgroup names a
# container scope and differs from ours, and a service inside a container is not a host service.
# container_cgroup CGROUP - a container scope; the runtime's own services (docker.service, containerd.service) are not
container_cgroup() { [[ "$1" =~ (/docker/[0-9a-f]{64}|docker-[0-9a-f]+\.scope|libpod-|kubepods|cri-containerd|/lxc/|/lxc\.payload|machine\.slice) ]]; }
build_proc_snapshot() { # "pid<TAB>comm<TAB>cmdline"; arguments are kept for dockerd only (X-02 reads its -H option)
  local self_cg="" p c cg cmd args=""
  IFS= read -r -d '' self_cg < /proc/self/cgroup 2>/dev/null
  for p in /proc/[0-9]*; do
    { read -r c < "$p/comm"; } 2>/dev/null || continue
    cg=""; { IFS= read -r -d '' cg < "$p/cgroup"; } 2>/dev/null
    if [ "$cg" != "$self_cg" ] && container_cgroup "$cg"; then continue; fi
    # cmdline is NUL-separated; read it with builtins only (bash 4.2 on Amazon Linux 2 has no mapfile -d)
    cmd=""; [ "$c" = dockerd ] && { while IFS= read -r -d '' args; do cmd="$cmd $args"; done < "$p/cmdline"; } 2>/dev/null
    c="${c//$'\t'/ }"; cmd="${cmd# }"; cmd="${cmd//$'\t'/ }"
    printf '%s\t%s\t%s\n' "${p#/proc/}" "$c" "${cmd:0:400}"
  done
}
build_socket_owners() { # "inode pid" of listening sockets (root only: other users' fds are unreadable)
  [ "$IS_ROOT" = 1 ] || return 0
  # GNU find -printf; where find lacks it the list stays empty and port owners are unknown (MANUAL)
  find /proc/[0-9]*/fd -maxdepth 1 -lname 'socket:\[*' -printf '%h %l\n' 2>/dev/null |
    sed -nE 's#^/proc/([0-9]+)/fd socket:\[([0-9]+)\]$#\2 \1#p' | sort -u -k1,1
}
procs() { # "comm<TAB>cmdline"
  if [ -f "$WORK_DIR/procs.tsv" ]; then cut -f2- "$WORK_DIR/procs.tsv"; else build_proc_snapshot | cut -f2-; fi
}
# proc_running NAME... - a host process whose comm is one of NAME (comm holds 15 characters at most)
proc_running() { local n; for n in "$@"; do procs | cut -f1 | grep -qx -- "$n" && return 0; done; return 1; }

unit_state() { # prints active / enabled / "" for a unit name (with suffix)
  local u="$1" s
  if [ "$HAS_SYSTEMD" = 1 ] && command -v systemctl >/dev/null 2>&1; then
    [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && { echo active; return; }
    s="$(systemctl is-enabled "$u" 2>/dev/null)"
    case "$s" in enabled|enabled-runtime|alias) echo enabled; return ;; esac
    return
  fi
  # No running systemd (container, chroot): enablement symlinks
  if ls /etc/systemd/system/*.wants/"$u" >/dev/null 2>&1; then echo enabled; return; fi
  local base="${u%.*}"
  if ls /etc/rc[2345].d/S[0-9][0-9]"$base" >/dev/null 2>&1; then echo enabled; return; fi
}
# inetd_active / xinetd_active - the super-server process runs or its unit is active or enabled
inetd_active() { proc_running inetd openbsd-inetd inetutils-inetd || [ -n "$(unit_state inetd.service)$(unit_state openbsd-inetd.service)$(unit_state inetutils-inetd.service)" ]; }
xinetd_active() { proc_running xinetd || [ -n "$(unit_state xinetd.service)" ]; }
# inetd_on NAME... - enabled in /etc/inetd.conf or /etc/xinetd.d while that super-server runs or is enabled
inetd_on() {
  local n f ia=1 xa=1
  inetd_active || ia=0; xinetd_active || xa=0
  [ "$ia" = 1 ] || [ "$xa" = 1 ] || return 1
  for n in "$@"; do
    if [ "$ia" = 1 ] && [ -r /etc/inetd.conf ] && conf /etc/inetd.conf | awk -v n="$n" '$1==n{f=1} END{exit !f}'; then ev "inetd: $n enabled"; return 0; fi
    [ "$xa" = 1 ] || continue
    for f in /etc/xinetd.d/*; do
      [ -r "$f" ] || continue
      if awk -v n="$n" '
        { sub(/#.*/,"") }
        $1=="service" { svc=$2; dis="no"; next }
        $1=="disable" { v=$0; sub(/.*=[ \t]*/,"",v); dis=v }
        $1=="}" { if (svc==n && dis!="yes") on=1; svc="" }
        END { exit !on }' "$f"; then ev "xinetd: $n enabled ($f)"; return 0; fi
    done
  done
  return 1
}

PORTS_CACHE=""
listen_ports() { # "tcp PORT any|local|addr INODE" from /proc/net (snapshot file when present)
  [ -f "$WORK_DIR/ports.txt" ] && { cat "$WORK_DIR/ports.txt"; return; }
  # tcp state 0A is LISTEN, an unconnected udp socket has state 07; the hex port is converted in bash
  # (mawk has no strtonum); "local" is 127.0.0.1 and ::1 only
  if [ -z "$PORTS_CACHE" ]; then
    local proto f pr addr hex inode scope
    PORTS_CACHE="$(for proto in tcp udp; do for f in /proc/net/$proto /proc/net/${proto}6; do [ -r "$f" ] || continue
        awk -v p="$proto" 'NR>1 { st=$4; if ((p=="tcp" && st=="0A") || (p=="udp" && st=="07")) { split($2,a,":"); print p" "a[1]" "a[2]" "$10 } }' "$f"; done; done |
      while read -r pr addr hex inode; do
        scope=addr
        case "$addr" in 00000000|00000000000000000000000000000000) scope=any ;;
          0100007F|00000000000000000000000001000000) scope=local ;; esac
        printf '%s %d %s %s\n' "$pr" "$((16#$hex))" "$scope" "$inode"
      done | sort -u)"
    [ -n "$PORTS_CACHE" ] || PORTS_CACHE="none"
  fi
  [ "$PORTS_CACHE" = none ] || printf '%s\n' "$PORTS_CACHE"
}
# port_open PROTO PORT - a socket listens on PROTO/PORT, on any address
port_open() { listen_ports | awk -v p="$1" -v n="$2" '$1==p && $2==n {f=1} END{exit !f}'; }
# port_owner PROTO PORT - comm of the process holding the socket; "container" when it belongs to a
# container process; empty when it cannot be identified (not root)
port_owner() {
  local inode pid c
  [ -s "$WORK_DIR/sockowners.txt" ] || return 0
  for inode in $(listen_ports | awk -v p="$1" -v n="$2" '$1==p && $2==n {print $4}'); do
    pid="$(awk -v i="$inode" '$1==i {print $2; exit}' "$WORK_DIR/sockowners.txt")"
    [ -n "$pid" ] || continue
    c="$(awk -F'\t' -v p="$pid" '$1==p {print $2; exit}' "$WORK_DIR/procs.tsv" 2>/dev/null)"
    # port forwarders of container runtimes run in the runtime's service cgroup
    case "$c" in docker-proxy|rootlessport|rootlesskit|slirp4netns) c=container ;; esac
    echo "${c:-container}"; return
  done
}

# svc_on "units" "processes" "ports" - true when any unit is active/enabled, process runs or port listens
# A port only counts when its owning process is one of the named processes (or any process when
# none are named); an open port whose owner cannot be identified sets SVC_UNCERTAIN, and one held by
# a process not named for the service sets SVC_OTHER (both lead to MANUAL instead of "no service").
SVC_UNCERTAIN=0; SVC_OTHER=0
# benign_owner PROTO/PORT PROCESS - a known other service on a port that an item checks (tcp/514: syslog over TCP)
benign_owner() { case "$1:$2" in tcp/514:rsyslogd|tcp/514:syslog-ng) return 0 ;; esac; return 1; }
svc_on() {
  local u p s o pr n hit=1 unc=0 oth=0
  for u in $1; do s="$(unit_state "$u")"; [ -n "$s" ] && { ev "unit $u: $s"; hit=0; }; done
  for p in $2; do proc_running "$p" && { ev "process $p running"; hit=0; }; done
  for p in $3; do
    pr="${p%/*}"; n="${p#*/}"
    port_open "$pr" "$n" || continue
    o="$(port_owner "$pr" "$n")"
    if [ -z "$o" ]; then ev "listening $pr/$n (process not identified; run as root)"; unc=1
    elif [ "$o" = container ]; then ev "listening $pr/$n (container process)"
    elif [ -z "$2" ] || printf '%s\n' $2 | grep -qx -- "$o"; then ev "listening $pr/$n ($o)"; hit=0
    elif [ "$hit" = 0 ] && [ "$o" = systemd ]; then ev "listening $pr/$n (systemd socket of an enabled unit)"
    elif benign_owner "$pr/$n" "$o"; then ev "listening $pr/$n by $o (not this service)"
    else ev "listening $pr/$n by $o (not a process known for this service; confirm what it serves)"; oth=1; fi
  done
  # the flags matter only when the service itself was not found
  [ "$hit" = 1 ] && { [ "$unc" = 1 ] && SVC_UNCERTAIN=1; [ "$oth" = 1 ] && SVC_OTHER=1; }
  return $hit
}
# svc_unsure - MANUAL when a checked port was open but its service could not be decided; false when decided
svc_unsure() {
  if [ "$SVC_OTHER" = 1 ]; then res MANUAL "A port of this service is open by another process; confirm which service listens on it"
  elif [ "$SVC_UNCERTAIN" = 1 ]; then res MANUAL "A matching port is open but its process is not identified; run as root"
  else return 1; fi
}
# none_found SUMMARY - PASS, or MANUAL when a matching port was open but its service was not decided
none_found() { svc_unsure || res PASS "$1"; }
# none_na SUMMARY - NA, or MANUAL when a matching port was open but its service was not decided
none_na() { svc_unsure || res NA "$1"; }

# ---------------------------------------------------------------- PAM and config helpers
# pam_files_password / pam_files_auth - PAM files that hold the password / auth stack of OS_FAMILY
pam_files_password() { if [ "$OS_FAMILY" = rhel ]; then echo /etc/pam.d/system-auth /etc/pam.d/password-auth; else echo /etc/pam.d/common-password; fi; }
pam_files_auth() { if [ "$OS_FAMILY" = rhel ]; then echo /etc/pam.d/system-auth /etc/pam.d/password-auth; else echo /etc/pam.d/common-auth; fi; }
# pam_lines FILE - "LINE<TAB>TEXT" for each line of the PAM file FILE as Linux-PAM before 1.6.0 assembles it
# (_pam_assemble_line): text from the first # on is dropped, a line that holds nothing else is skipped, and a line
# whose last character other than blanks is a backslash goes on with the next line that is not skipped, the backslash
# read as a space; LINE is the first physical line. A line still open at the end of the file is not printed (Linux-PAM
# stops reading the file with an error there). From 1.6.0 a skipped line ends a continued line instead. Regular
# readable files only, the first MiB (as conf); status 2 otherwise
pam_lines() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  head -c 1048576 "$1" 2>/dev/null | awk '
    { t = $0; sub(/^[ \t]+/, "", t)
      if (t == "" || substr(t, 1, 1) == "#") next
      if (!open) { start = NR; buf = ""; open = 1 }
      i = index(t, "#"); if (i) { print start "\t" buf substr(t, 1, i - 1); open = 0; next }
      sub(/[ \t]+$/, "", t)
      if (substr(t, length(t), 1) == "\\") { buf = buf substr(t, 1, length(t) - 1) " "; next }
      print start "\t" buf t; open = 0 }'
}
# pam_mod_lines TYPE MODULE FILES... - lines of TYPE (a leading - dropped) using MODULE, as pam_lines assembles them
pam_mod_lines() {
  local t="$1" m="$2" f; shift 2
  for f in "$@"; do pam_lines "$f" | cut -f2- | awk -v t="$t" -v m="$m" '{ ty=$1; sub(/^-/,"",ty); if (ty==t && index($0,m)) print }'; done
}
# arg_val LINE KEY - value of KEY=value in a PAM line
arg_val() { printf '%s\n' "$1" | tr ' \t' '\n\n' | awk -F= -v k="$2" '$1==k {v=$2} END{if(v!="")print v; else exit 1}'; }
# kv_file FILE KEY - "key = value" style file (pwquality.conf, faillock.conf)
kv_file() { [ -r "$1" ] && sed -e 's/#.*//' "$1" | awk -F= -v k="$2" '{gsub(/[ \t]/,"",$1); gsub(/^[ \t]+|[ \t]+$/,"",$2)} $1==k {v=$2; f=1} END{if(f)print v; else exit 1}'; }
# login_defs KEY - value of KEY in /etc/login.defs (last one wins); fails when it is not set
login_defs() { [ -r /etc/login.defs ] && awk -v k="$1" '$1==k {v=$2} END{if(v!="")print v; else exit 1}' /etc/login.defs; }

# SSHD_T caches the output of sshd -T ("-" when it could not be run)
SSHD_T=""
# sshd_present - an sshd binary is installed
sshd_present() { command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; }
# ssh_in_use - sshd is in use; tcp/22 is checked even without an sshd binary (another server there sets SVC_OTHER)
ssh_in_use() { if sshd_present; then svc_on "ssh.service ssh.socket sshd.service" "sshd" "tcp/22"; else svc_on "" "sshd" "tcp/22"; fi; }
# sshd_opt KEY - effective value from sshd -T (root only), else the first value in /etc/ssh/sshd_config and
# its Include files; empty when KEY is not set
sshd_opt() {
  local k; k="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  if [ -z "$SSHD_T" ]; then
    if [ "$IS_ROOT" = 1 ] && sshd_present && SSHD_T="$(sshd -T 2>/dev/null)" && [ -n "$SSHD_T" ]; then :
    else SSHD_T="-"; fi
  fi
  if [ "$SSHD_T" != "-" ]; then printf '%s\n' "$SSHD_T" | awk -v k="$k" '$1==k {print $2; exit}'; return; fi
  sshd_conf_value /etc/ssh/sshd_config "$k"
}
# sys_path PATH - PATH is /proc, /sys or /dev or below, as written or after its symbolic links are followed. Files
# there are not read as configuration: a read can block (/proc/kmsg, a terminal) or never end (/dev/zero).
sys_path() {
  local r; r="$(readlink -f -- "$1" 2>/dev/null)"
  case "$1" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 0 ;; esac
  case "$r" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 0 ;; esac
  return 1
}
# glob_list PATTERN MAX - the existing paths that the absolute PATTERN names, as glob(3) and bash expand it (*, ? and
# [...] within one component, sorted, a leading dot matched only by a dot), one per line. Each component is matched
# in the directories that the components before it matched, and at most MAX paths are kept at any level, so the work
# is bounded by MAX and the size of the directories listed, not by the number of matches. Status 0, 1 for a relative
# PATTERN, 2 when more than MAX paths match at a level, 3 when the pattern or a path is under /proc, /sys or /dev
# (sys_path); nothing is printed with 1, 2 or 3.
# ${a[@]+"${a[@]}"}: bash before 4.4 stops at "${a[@]}" of an empty array under set -u.
glob_list() {
  local pat="$1" max="$2" comp d g
  local -a cur=("") nxt comps
  case "$pat" in /*) ;; *) return 1 ;; esac
  case "$pat" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 3 ;; esac
  IFS=/ read -r -a comps <<< "${pat#/}"
  for comp in ${comps[@]+"${comps[@]}"}; do
    [ -n "$comp" ] || continue
    nxt=()
    for d in "${cur[@]}"; do
      case "$comp" in
        # only the component is a pattern: the directory part is quoted, so a matched name is never matched again
        *[*?[]*) for g in "$d"/$comp; do
                   [ -e "$g" ] || [ -L "$g" ] || continue
                   nxt+=("$g"); [ "${#nxt[@]}" -le "$max" ] || return 2
                 done ;;
        *) nxt+=("$d/$comp") ;;
      esac
    done
    cur=(${nxt[@]+"${nxt[@]}"})
    [ "${#cur[@]}" -gt 0 ] || return 0
  done
  for g in "${cur[@]}"; do [ -e "$g" ] || [ -L "$g" ] || continue; sys_path "$g" && return 3; done
  for g in "${cur[@]}"; do [ -e "$g" ] || [ -L "$g" ] && printf '%s\n' "$g"; done
  return 0
}
# sshd_conf_value FILE KEY - first value of KEY in sshd order (sshd keeps the first value it reads)
sshd_conf_value() { sshd_conf_lines "$1" | awk -v k="$2" 'tolower($1)==k {print $2; exit}'; }
# sshd_conf_lines FILE - the lines outside Match blocks in the order sshd reads them (sshd_lines)
sshd_conf_lines() { sshd_lines "$1" | awk -F'\t' '$3 == "" { print $4 }'; }
# sshd_match_lines FILE - FILE<TAB>LINE<TAB>CRITERIA<TAB>TEXT for each line that stands in a Match block (CRITERIA are
# the arguments of that Match line), and the records of Include statements that were not read (sshd_lines)
sshd_match_lines() { sshd_lines "$1" | awk -F'\t' '$3 != ""'; }
# sshd_lines FILE - FILE<TAB>LINE<TAB>CRITERIA<TAB>TEXT for each line of FILE and of its Include files in the order sshd
# reads them: an Include is read where it stands (relative to /etc/ssh, glob_list order). CRITERIA are the arguments of
# the Match line that the line stands in, empty outside Match blocks; a Match block of an included file ends with that
# file, and a file included inside a Match block belongs to that block. CRITERIA "!" marks an Include that was not read
# (TEXT says why): more than 64 files, a path under /proc, /sys or /dev, or depth over 8. A file is read once per Match
# block and 64 files at most, so that repeated and circular Include statements end; regular files only, the first MiB.
sshd_lines() { local sw_seen="" sw_n=0; sshd_walk "$1" 0 ""; }
# sshd_walk FILE DEPTH CRITERIA - one file of sshd_lines (uses sw_seen and sw_n of sshd_lines)
sshd_walk() {
  local f="$1" d="$2" crit="$3" key n l w a g rc gl
  local -a args
  key="${crit//[[:space:]]/_}|$f"
  case "$sw_seen" in *$'\n'"$key"$'\n'*) return 0 ;; esac
  [ -f "$f" ] && [ -r "$f" ] || return 0
  sw_seen="${sw_seen:-$'\n'}$key"$'\n'; sw_n=$((sw_n + 1))
  while IFS=$'\t' read -r n l; do
    w="${l%%[[:space:]=]*}"
    case "${w,,}" in
      match) crit="${l#*[[:space:]]}"; [ "$crit" = "$l" ] && crit="" ;;
      include) read -r -a args <<< "${l#*[Ii][Nn][Cc][Ll][Uu][Dd][Ee]}"
        for a in ${args[@]+"${args[@]}"}; do
          a="${a#=}"; [ -n "$a" ] || continue
          case "$a" in /*) ;; *) a="/etc/ssh/$a" ;; esac
          if [ "$d" -ge 8 ]; then printf '%s\t%s\t!\tInclude nests deeper than 8 files\n' "$f" "$n"; continue; fi
          gl="$(glob_list "$a" 64)"; rc=$?
          case "$rc" in
            2) printf '%s\t%s\t!\tInclude names more than 64 files\n' "$f" "$n"; continue ;;
            3) printf '%s\t%s\t!\tInclude names a path under /proc, /sys or /dev\n' "$f" "$n"; continue ;;
          esac
          while IFS= read -r g; do
            [ -n "$g" ] || continue
            if [ "$sw_n" -ge 64 ]; then printf '%s\t%s\t!\tmore than 64 files are included\n' "$f" "$n"; break; fi
            sshd_walk "$g" $((d + 1)) "$crit"
          done <<< "$gl"
        done ;;
      *) printf '%s\t%s\t%s\t%s\n' "$f" "$n" "$crit" "$l" ;;
    esac
  done < <(head -c 1048576 "$f" 2>/dev/null | awk '{ gsub(/\t/, " "); sub(/^ +/, ""); sub(/ *#.*$/, "") } $0 != "" { print NR "\t" $0 }')
}
# sshd_plist NAME LIST - sshd pattern-list match of NAME against the comma separated LIST: in a pattern * stands for
# any text and ? for one character, every other character stands for itself, and a leading ! negates the pattern.
# Prints 1 (a pattern matches), -1 (a negated pattern matches) or 0. The patterns are compared in awk with the
# iterative wildcard match (time bounded by the product of the lengths), not as shell patterns: bash would read
# [...] and extended patterns, which sshd takes literally.
sshd_plist() {
  printf '%s\n%s\n' "$1" "$2" | awk '
    function wm(s, p,   i, j, si, pj, ls, lp, c) {
      i = 1; j = 1; si = 0; pj = 0; ls = length(s); lp = length(p)
      while (i <= ls) {
        c = substr(p, j, 1)
        if (j <= lp && (c == "?" || c == substr(s, i, 1))) { i++; j++ }
        else if (j <= lp && c == "*") { pj = j; si = i; j++ }
        else if (pj) { j = pj + 1; si++; i = si }
        else return 0
      }
      while (j <= lp && substr(p, j, 1) == "*") j++
      return j > lp
    }
    NR == 1 { s = $0; next }
    NR == 2 {
      n = split($0, a, ","); r = 0
      for (k = 1; k <= n; k++) {
        p = a[k]; neg = (substr(p, 1, 1) == "!"); if (neg) p = substr(p, 2)
        if (wm(s, p)) { if (neg) { r = -1; break } r = 1 }
      }
      print r
    }'
}
# sshd_match_root CRITERIA - whether a Match line applies to a login as root: yes (always), some (for some
# connections: a criterion on the address, host, port or routing domain), no, or unknown (a criterion that is not
# read here, or root's groups cannot be read)
sshd_match_root() {
  local k v r=yes gr g m
  set -f; set -- $1; set +f
  while [ $# -gt 0 ]; do
    k="${1,,}"; v="${2:-}"
    case "$k" in
      all) shift; continue ;;
      user) [ "$(sshd_plist root "$v")" = 1 ] || { echo no; return; } ;;
      group) [ -r /etc/group ] || { echo unknown; return; }
        gr="$(awk -F: '$3 == 0 { print $1 } { n = split($4, a, ","); for (i = 1; i <= n; i++) if (a[i] == "root") print $1 }' /etc/group)"
        m=0; for g in $gr; do case "$(sshd_plist "$g" "$v")" in -1) m=0; break ;; 1) m=1 ;; esac; done
        [ "$m" = 1 ] || { echo no; return; } ;;
      address|host|localaddress|localport|rdomain)
        case ",$v" in *,[!!]*) r=some ;; *) echo no; return ;; esac ;;
      *) echo unknown; return ;;
    esac
    shift 2 || { echo unknown; return; }
  done
  echo "$r"
}
# sshd_ports FILE - the ports sshd listens on, one per line: the Port lines and the ports of ListenAddress host:port
# lines outside Match blocks (sshd_conf_lines); 22 when no Port line is set
sshd_ports() {
  sshd_conf_lines "$1" | awk '{ k = tolower($1) }
    k == "port" { for (i = 2; i <= NF; i++) if ($i ~ /^[0-9]+$/) p[$i + 0] = 1; n = 1 }
    k == "listenaddress" && $2 ~ /(^\[.*\]|^[^:]*):[0-9]+$/ { a = $2; sub(/.*:/, "", a); p[a + 0] = 1 }
    END { if (!n) p[22] = 1; for (x in p) print x }'
}
# sshd_lports - the TCP ports on which sshd may accept connections besides those that its configuration names (sshd -p,
# a ListenStream= of ssh.socket, inetd): each listening TCP port whose socket belongs to sshd, systemd, inetd or
# xinetd, or to a process that is not identified (port_owner); "*" (any port) when /proc/net/tcp and tcp6 are not
# readable, so that a port is never taken as closed unread
sshd_lports() {
  local n
  [ -r /proc/net/tcp ] || [ -r /proc/net/tcp6 ] || { echo '*'; return; }
  for n in $(listen_ports | awk '$1 == "tcp" { print $2 }' | sort -un); do
    case "$(port_owner tcp "$n")" in ''|sshd|systemd|inetd|xinetd|openbsd-inetd|inetutils-inetd) echo "$n" ;; esac
  done
}
# sshd_match_any CRITERIA PORTS - whether a Match line applies to some connection: yes (All), some (each criterion can
# match: a pattern list with a pattern that is not negated, LocalPort one of PORTS, separated by spaces, or any port
# when PORTS holds *), no (a list of negated patterns only, or LocalPort not among PORTS), or unknown (a criterion
# that is not read here)
sshd_match_any() {
  local k v r=yes ports=" $2 "
  set -f; set -- $1; set +f
  while [ $# -gt 0 ]; do
    k="${1,,}"; v="${2:-}"
    case "$k" in
      all) shift; continue ;;
      user|group|address|host|localaddress|rdomain)
        case ",$v" in *,[!!]*) r=some ;; *) echo no; return ;; esac ;;
      localport)
        case "$v" in ''|*[!0-9]*) echo unknown; return ;; esac
        [ "${#v}" -le 5 ] || { echo no; return; }
        case "$ports" in *" $((10#$v)) "*|*" * "*) r=some ;; *) echo no; return ;; esac ;;
      *) echo unknown; return ;;
    esac
    shift 2 || { echo unknown; return; }
  done
  echo "$r"
}

# ---------------------------------------------------------------- package helpers
# apt_sim runs once per run: each item runs in its own child, so the output is kept in the work directory
APT_SIM=""
apt_sim() { # simulated upgrade output; empty when unavailable
  if [ -z "$APT_SIM" ]; then
    local cache="$WORK_DIR/apt-sim.txt"
    if [ -f "$cache" ]; then APT_SIM="$(cat "$cache")"
    elif [ "$OS_FAMILY" = debian ] && command -v apt-get >/dev/null 2>&1; then
      # No lock files, no binary cache files, no planner log (apt writes /var/log/apt/eipp.log.xz as root)
      APT_SIM="$(apt-get -s -q -o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Dir::Log::Planner=/dev/null dist-upgrade 2>/dev/null)" || APT_SIM=""
      [ -n "$APT_SIM" ] || APT_SIM="-"
      printf '%s\n' "$APT_SIM" > "$cache"
    else APT_SIM="-"; fi
  fi
  [ "$APT_SIM" = "-" ] || printf '%s\n' "$APT_SIM"
}
# apt_lists_age - days since the package lists were refreshed; fails when there are none
apt_lists_age() { local l; l="$(ls -t /var/lib/apt/lists/*_InRelease /var/lib/apt/lists/*_Release 2>/dev/null | head -n1)"; [ -n "$l" ] || return 1; echo $(( ( $(date +%s) - $(stat -c %Y "$l") ) / 86400 )); }
# apt_lists_current - package lists exist and are at most 30 days old (adds evidence)
apt_lists_current() { local a; if a="$(apt_lists_age)"; then ev "package lists refreshed $a days ago"; [ "$a" -le 30 ]; else ev "package lists never refreshed"; return 1; fi; }
# security_pending [PKG_REGEX] - simulated upgrades that come from a security pocket
security_pending() { apt_sim | awk -v r="${1:-.}" '$1=="Inst" && $2 ~ r && /(-security|esm-|ESM)/ {print $2" "$3" -> "$4}' | tr -d '[]()'; }
# rpm_ro ARGS - rpm query that leaves the database files untouched: as root rpm opens the sqlite
# database read-write (its -shm file changes), so queries drop to an unprivileged user first; as root
# without setpriv it fails
rpm_ro() {
  command -v rpm >/dev/null 2>&1 || return 1
  if [ "$IS_ROOT" = 1 ]; then command -v setpriv >/dev/null 2>&1 || return 1; setpriv --reuid=65534 --regid=65534 --clear-groups rpm "$@"
  else rpm "$@"; fi
}
# pkg_version PACKAGE - installed version from dpkg-query or rpm; empty when it is not installed
pkg_version() {
  if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f '${Version}' "$1" 2>/dev/null
  else rpm_ro -q --qf '%{VERSION}-%{RELEASE}' "$1" 2>/dev/null; fi
}
pkg_owner() { # package that owns a path; NONE when no package does, UNKNOWN when it cannot be checked
  local o=""
  if command -v dpkg-query >/dev/null 2>&1; then
    o="$(dpkg-query -S "$1" 2>/dev/null | head -n1 | cut -d: -f1)"
    # merged /usr: older dpkg databases record /bin, /sbin and /lib paths
    case "$1" in /usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib32/*|/usr/lib64/*|/usr/libx32/*)
      [ -n "$o" ] || o="$(dpkg-query -S "${1#/usr}" 2>/dev/null | head -n1 | cut -d: -f1)" ;; esac
    echo "${o:-NONE}"
  elif command -v rpm >/dev/null 2>&1; then
    o="$(rpm_ro -qf "$1" 2>/dev/null)" || { case "$o" in *"not owned"*) echo NONE ;; *) echo UNKNOWN ;; esac; return; }
    printf '%s\n' "$o" | head -n1
  else echo UNKNOWN; fi
}

# ---------------------------------------------------------------- filesystem scans
# scan_roots - directories to walk: system directories (default) or every local filesystem (--full)
scan_roots() {
  if [ "$FULL" = 1 ]; then
    awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs)$/ {print $2}' /proc/mounts | sort -u
  else
    local d; for d in /bin /sbin /usr /lib /lib32 /lib64 /libx32 /opt /etc /var /root /boot /tmp /var/tmp /dev/shm; do
      [ -d "$d" ] && [ ! -L "$d" ] && echo "$d"; done
  fi
}
# PRUNE_EXPR - paths that are never walked: pseudo filesystems, container, snap and VM image storage
# (expanded unquoted into the find arguments)
PRUNE_EXPR='( -path /proc -o -path /sys -o -path /run -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers -o -path /var/lib/kubelet -o -path /var/lib/lxd -o -path /var/lib/snapd -o -path /snap -o -path /var/snap -o -path /var/lib/libvirt/images )'
# find_usable - find exists and supports every predicate the scans use (busybox find has no -nouser)
find_usable() { find / -maxdepth 0 -xdev \( -path /proc -o -nouser -o -nogroup -o -perm /6000 -o -perm -0002 \) -prune -o -type f -print0 >/dev/null 2>&1; }
# fs_find FIND-TESTS... - matching paths under scan_roots, one per line (see nl_safe); a failed walk is noted for fs_find_failed
fs_find() {
  local r
  rm -f "$WORK_DIR/fs_find.fail"
  # shellcheck disable=SC2086
  scan_roots | while IFS= read -r r; do find "$r" -xdev $PRUNE_EXPR -prune -o "$@" -print0 2>/dev/null || echo "$r" >> "$WORK_DIR/fs_find.fail"; done | nl_safe | sort -u
}
# fs_find_failed - the last fs_find had a walk that ended with an error
fs_find_failed() { [ -s "$WORK_DIR/fs_find.fail" ]; }
# scan_unusable / scan_failed_empty LIST - MANUAL when find cannot run the scan, or a walk failed and LIST is empty
scan_unusable() { find_usable || { res MANUAL "find is missing or does not support the tests this scan needs; check manually"; return 0; }; return 1; }
scan_failed_empty() { [ -z "$1" ] && fs_find_failed && { res MANUAL "The filesystem walk ended with an error and found nothing; check manually"; return 0; }; return 1; }
# scan_scope - evidence line that names the walked scope
scan_scope() { if [ "$FULL" = 1 ]; then echo "scope: all local filesystems"; else echo "scope: system directories (use --full for all local filesystems)"; fi; }

# ---------------------------------------------------------------- items
# One function c_<ID> per catalog item, in the item fragments of the packs (tools/build_posture.py checks that each
# exists). It runs in a child, reads with read-only commands, adds evidence with ev and records its result with
# res. The comment above each function names what it reads; the check criterion is in the item's meta.tsv.
# U-01: sshd PermitRootLogin (sshd_opt) and in Match blocks that can apply to root (sshd_match_lines,
# sshd_match_root); Telnet state, /etc/securetty and pam_securetty in /etc/pam.d/login
c_U-01() {
  local remote=0
  if ssh_in_use; then
    remote=1
    local v; v="$(sshd_opt PermitRootLogin)"; v="${v:-prohibit-password (default)}"
    ev "sshd PermitRootLogin: $v"
    case "$(printf '%s' "$v" | tr 'A-Z' 'a-z')" in
      no) ;;
      *) res FAIL "SSH allows root login (PermitRootLogin $v)"; return ;;
    esac
    # Match blocks: for a connection, the first matching block that sets the keyword wins over the global value
    local file ln crit txt pv m seen="" unsure=""
    while IFS=$'\t' read -r file ln crit txt; do
      # an Include that was not read: a Match block in it could apply to root
      [ "$crit" = "!" ] && { ev "$file:$ln: $txt"; unsure="${unsure:-$file:$ln ($txt)}"; continue; }
      case "${txt%%[[:space:]=]*}" in [Pp][Ee][Rr][Mm][Ii][Tt][Rr][Oo][Oo][Tt][Ll][Oo][Gg][Ii][Nn]) ;; *) continue ;; esac
      case " $seen " in *" $file:$crit "*) continue ;; esac; seen="$seen $file:$crit"
      # the value as sshd reads it: quotes removed, letter case ignored
      pv="$(printf '%s' "${txt#*[[:space:]=]}" | tr -d ' ="'"'"'\t' | tr 'A-Z' 'a-z')"
      m="$(sshd_match_root "$crit")"
      ev "$file:$ln: Match $crit: PermitRootLogin $pv (applies to root: $m)"
      case "$m" in
        no) continue ;;
        unknown) [ "$pv" = no ] || unsure="${unsure:-$file:$ln (Match $crit)}"; continue ;;
      esac
      [ "$pv" = no ] || { res FAIL "SSH allows root login in a Match block ($file:$ln, Match $crit: PermitRootLogin $pv)"; return; }
      [ "$m" = yes ] && break
    done < <(sshd_match_lines /etc/ssh/sshd_config)
    [ -n "$unsure" ] && { res MANUAL "PermitRootLogin may be set for root in a Match block that is not decided here: $unsure"; return; }
  fi
  if svc_on "telnet.socket" "in.telnetd telnetd" "tcp/23" || inetd_on telnet; then
    remote=1
    if [ -r /etc/securetty ] && conf /etc/securetty | grep -q '^pts/'; then
      res FAIL "Telnet is enabled and /etc/securetty allows root on pts"; return
    fi
    if ! pam_lines /etc/pam.d/login | grep -q pam_securetty; then
      res FAIL "Telnet is enabled without pam_securetty in /etc/pam.d/login"; return
    fi
  fi
  [ "$remote" = 0 ] && { svc_unsure || res PASS "No remote terminal service is enabled"; return; }
  res PASS "Remote terminal services block direct root login"
}

# pwq_version - installed version of libpwquality from the package database (dpkg-query, or rpm through rpm_ro);
# prints nothing when it cannot be read
pwq_version() {
  local v
  if command -v dpkg-query >/dev/null 2>&1; then
    v="$(dpkg-query -W -f '${db:Status-Abbrev} ${Version}\n' libpwquality1 2>/dev/null | awk '$1 ~ /^.i/ { print $2; exit }')"
  else v="$(rpm_ro -q --qf '%{VERSION}\n' libpwquality 2>/dev/null | head -n1)"; fi
  v="${v#*:}"
  printf '%s' "${v%%-*}"
}
# pwq_vnum VERSION - VERSION as one number (1.4.2 -> 1004002); nothing when VERSION is empty or not a version
pwq_vnum() {
  local re='^([0-9]{1,4})\.([0-9]{1,4})(\.([0-9]{1,4}))?'
  [[ "$1" =~ $re ]] || return 0
  echo $(( 10#${BASH_REMATCH[1]} * 1000000 + 10#${BASH_REMATCH[2]} * 1000 + 10#${BASH_REMATCH[4]:-0} ))
}
# pwq_files VNUM MAIN - the pwquality files in the order libpwquality VNUM reads them, as records for pwq_model:
# "H<TAB>F<TAB>FILE<TAB>confd|main" and the file's lines each after "L", or "H<TAB>U<TAB>FILE" for a file that is not
# read here (not a readable regular file, under /proc, /sys or /dev, over 1 MiB, more than 64 files). MAIN.d is read
# from 1.3.0 on (and when VNUM is empty): every entry whose name ends at its first ".conf", dot files included, in
# byte order, before MAIN. A missing file and a directory are skipped, as libpwquality skips them
pwq_files() {
  local vn="$1" main="$2" d="$2.d" f names
  if [ -z "$vn" ] || [ "$vn" -ge 1003000 ]; then
    if [ -e "$d" ] || [ -L "$d" ]; then
      if [ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ] && ! sys_path "$d"; then
        names="$(find "$d" -mindepth 1 -maxdepth 1 -printf '%f\0' 2>/dev/null | tr '\n\0' '?\n' | sort | awk '{ i = index($0, ".conf"); if (i && i + 4 == length($0)) print }')"
        if [ "$(printf '%s\n' "$names" | sed '/^$/d' | wc -l)" -gt 64 ]; then printf 'H\tU\t%s\n' "$d"
        else while IFS= read -r f; do [ -n "$f" ] && pwq_file "$d/$f" confd; done <<< "$names"; fi
      else printf 'H\tU\t%s\n' "$d"; fi
    fi
  fi
  pwq_file "$main" main
}
# pwq_file FILE KIND - one file for pwq_files
pwq_file() {
  [ -e "$1" ] || return 0
  [ -d "$1" ] && return 0
  if [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" && [ "$(head -c 1048577 "$1" 2>/dev/null | wc -c)" -le 1048576 ]; then
    printf 'H\tF\t%s\t%s\n' "$1" "$2"; head -c 1048576 "$1" 2>/dev/null | awk '{ print "L" $0 }'
  else printf 'H\tU\t%s\n' "$1"; fi
}
# pwq_model VNUM [MAIN] - the settings that libpwquality VNUM (empty: not known) takes from MAIN (default
# /etc/security/pwquality.conf) and MAIN.d, read as settings.c reads them: text from # on dropped, the name up to
# white space or =, names compared without case, an integer the whole value (strtol); the first unknown name, bad
# integer or line of 1023 characters or more ends the file, and in MAIN.d also ends the reading before MAIN. Prints
# "V<TAB>KEY<TAB>VALUE<TAB>FILE:LINE<TAB>CERTAIN" for minlen, the four credits, enforce_for_root and enforcing (VALUE
# empty when not set; CERTAIN 0 when a file that was not read, a name that only some versions know, or MAIN.d of an
# unknown version could change it), "S<TAB>FILE:LINE<TAB>REASON" where reading ends, "U<TAB>REASON" for the first
# uncertainty
pwq_model() {
  local vn="$1" main="${2:-/etc/security/pwquality.conf}" ks ms newer=0
  local k0="difok:i minlen:i dcredit:i ucredit:i lcredit:i ocredit:i minclass:i maxrepeat:i maxclassrepeat:i maxsequence:i gecoscheck:i badwords:s dictpath:s"
  local k130="dictcheck:i" k140="usercheck:i enforcing:i" k141="retry:i enforce_for_root:f local_users_only:f" k143="usersubstr:i"
  ks="$k0"; ms=""
  if [ -z "$vn" ] || [ "$vn" -lt 1002002 ]; then vn=""; ms="$k130 $k140 $k141 $k143"
  else
    [ "$vn" -ge 1003000 ] && ks="$ks $k130"
    [ "$vn" -ge 1004000 ] && ks="$ks $k140"
    if [ "$vn" -ge 1004002 ]; then ks="$ks $k141"; elif [ "$vn" -eq 1004001 ]; then ms="$k141"; fi
    [ "$vn" -ge 1004003 ] && ks="$ks $k143"
    [ "$vn" -gt 1004005 ] && newer=1
  fi
  pwq_files "$vn" "$main" | awk -F'\t' -v ks="$ks" -v ms="$ms" -v newer="$newer" -v vn="$vn" '
    function why(s) { if (ur == "") ur = s }
    function stop(r) {
      if (u || cdu) { why(at " (" r "; it may end the reading)"); u = 1; fstop = 1; if (kind == "confd") cdstop = 1; return }
      if (S == "") S = at "\t" r
      fstop = 1; if (kind == "confd") stopped = 1
    }
    BEGIN { n = split(ks, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, ":"); T[b[1]] = b[2] }
            n = split(ms, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, ":"); M[b[1]] = b[2] }
            split("minlen dcredit ucredit lcredit ocredit enforce_for_root enforcing", a, " ")
            for (i in a) { W[a[i]] = 1; C[a[i]] = 1 } }
    $1 == "H" {
      if (stopped) next
      if ($2 == "U") { why($3 " is not read here"); u = 1; for (k in W) C[k] = 0; next }
      file = $3; kind = $4; nr = 0; fstop = 0
      if (kind == "confd" && cdstop) fstop = 1
      cdu = (vn == "" && kind == "confd")
      if (cdu) why(file " (pwquality.conf.d is read from libpwquality 1.3.0 on; the version is not known)")
      next }
    { if (stopped || fstop) next
      nr++; line = substr($0, 2); at = file ":" nr
      if (length(line) >= 1023) { stop("a line of 1023 characters or more"); next }
      sub(/#.*/, "", line); sub(/[ \t\r\f\v]+$/, "", line); sub(/^[ \t\r\f\v]+/, "", line)
      if (line == "") next
      p = match(line, /[ \t\r\f\v=]/); name = p ? substr(line, 1, p - 1) : line; v = ""
      if (p) { eq = (substr(line, p, 1) == "="); v = substr(line, p + 1)
        while (v != "") { c = substr(v, 1, 1)
          if (c != "=" || eq) { if (c ~ /[ \t\r\f\v]/) { v = substr(v, 2); continue } else break }
          eq = 1; v = substr(v, 2) } }
      k = tolower(name); t = (k in T) ? T[k] : ""
      if (t == "") {
        if ((k in M) || newer) {
          if (vn == 1004001) why(at " (libpwquality 1.4.1 reads " name " with a defect: it sets the value and ends the reading)")
          else if (newer) why(at " (" name " is not known to libpwquality 1.4.5, the newest version modelled here)")
          else why(at " (" name " is known to some libpwquality versions only; the installed version is not known)")
          u = 1
          if (k in W) { V[k] = v; WH[k] = at; C[k] = 0 }
          next }
        stop("unknown setting " name); next }
      if (t == "i" && (v !~ /^[+-]?[0-9]+$/ || v + 0 >= 2147483647 || v + 0 <= -2147483648)) { stop("not an integer: " name); next }
      if (k in W) { V[k] = v; WH[k] = at; C[k] = !(u || cdu) } }
    END { for (k in W) print "V\t" k "\t" V[k] "\t" WH[k] "\t" C[k]
          if (S != "") print "S\t" S
          if (ur != "") print "U\t" ur }'
}
# pam_pw_stack FILE - the password lines of FILE (pam_lines; the type without case and without a leading -) as
# "LINE<TAB>CONTROL<TAB>MODULE<TAB>ARGUMENTS", and the @include lines of Debian as "LINE<TAB>@include<TAB>FILE<TAB>".
# The words are split as Linux-PAM splits them (_pam_tokenize): blanks separate words, and a word that starts with [
# runs to the first ] (\] in it stands for ]); such a word is written back as [TEXT] with ] in TEXT as \]. The
# arguments are separated by \037. Status 2 when FILE is not read (pam_lines)
pam_pw_stack() {
  local l; l="$(pam_lines "$1")" || return 2
  printf '%s\n' "$l" | awk '
    function words(s,   n, i, L, c, t) {
      n = 0; i = 1; L = length(s)
      while (1) {
        while (i <= L && index(" \t", substr(s, i, 1))) i++
        if (i > L) break
        t = ""
        if (substr(s, i, 1) == "[") {
          for (i++; i <= L && substr(s, i, 1) != "]"; i++) {
            if (substr(s, i, 2) == "\\]") i++
            c = substr(s, i, 1); t = t (c == "]" ? "\\]" : c)
          }
          i++; t = "[" t "]"
        } else for (; i <= L && !index(" \t", substr(s, i, 1)); i++) t = t substr(s, i, 1)
        W[++n] = t
      }
      return n
    }
    { p = index($0, "\t"); n = words(substr($0, p + 1)); ty = W[1]
      if (ty == "@include") { print substr($0, 1, p - 1) "\t@include\t" W[2] "\t"; next }
      sub(/^-/, "", ty); if (tolower(ty) != "password") next
      a = ""; for (j = 4; j <= n; j++) a = a (j > 4 ? "\037" : "") W[j]
      print substr($0, 1, p - 1) "\t" W[2] "\t" W[3] "\t" a }'
}
# pam_cx_line FILE - "LINE<TAB>pwquality|cracklib<TAB>CONTROL<TAB>ARGUMENTS" (pam_pw_stack) of the complexity module
# of the password stack of FILE: the first pam_pwquality line, else the first pam_cracklib line; status 2 when FILE is
# not read
pam_cx_line() {
  local l; l="$(pam_pw_stack "$1")" || return 2
  printf '%s\n' "$l" | awk -F'\t' '$3 ~ /(^|\/)pam_pwquality\.so$/ { if (!q) q = $1 "\tpwquality\t" $2 "\t" $4 }
    $3 ~ /(^|\/)pam_cracklib\.so$/ { if (!c) c = $1 "\tcracklib\t" $2 "\t" $4 } END { if (q) print q; else if (c) print c }'
}
# pam_cx_stick FILE LINE CONTROL - whether a new password that the complexity module at LINE of FILE rejects stays
# rejected. "yes" when CONTROL is requisite, or a bracketed control whose action for maxtries and for authtok_err (the
# returns of a rejection, after retries and without them; each else default, else bad) is die. Otherwise the stack goes
# on, and a later module that asks for the new password itself sets the rejected one: "no<TAB>LINE<TAB>MODULE" for a
# later pam_unix, pam_pwhistory, pam_pwquality or pam_cracklib without use_authtok or use_first_pass;
# "unknown<TAB>LINE<TAB>REASON" for a later include, substack or @include, or another module without those arguments
# (pam_deny, pam_permit, pam_warn and pam_echo read no password); "unknown" too when CONTROL is not read here and such
# a module follows; else "yes"
pam_cx_stick() {
  local l; l="$(pam_pw_stack "$1")" || { printf 'unknown\t%s\t%s is not read\n' "$2" "$1"; return; }
  printf '%s\n' "$l" | awk -F'\t' -v at="$2" -v ctl="$3" '
    function act(v) { return (v in A) ? A[v] : (("default" in A) ? A["default"] : "bad") }
    BEGIN {
      c = tolower(ctl); stick = 0; cu = 0
      if (c == "requisite") stick = 1
      else if (c == "required" || c == "optional" || c == "sufficient") stick = 0
      else if (ctl ~ /^\[.*\]$/) {
        n = split(substr(ctl, 2, length(ctl) - 2), P, /[ \t]+/)
        rv = "success open_err symbol_err service_err system_err buf_err perm_denied auth_err cred_insufficient authinfo_unavail user_unknown maxtries new_authtok_reqd acct_expired session_err cred_unavail cred_expired cred_err no_module_data conv_err authtok_err authtok_recover_err authtok_lock_busy authtok_disable_aging try_again ignore abort authtok_expired module_unknown bad_item conv_again incomplete default"
        split(rv, R, " "); for (i in R) RV[R[i]] = 1
        for (i = 1; i <= n; i++) { if (P[i] == "") continue; e = index(P[i], "=")
          v = e ? substr(P[i], 1, e - 1) : ""; x = e ? substr(P[i], e + 1) : ""
          if (!(v in RV) || x !~ /^(ignore|ok|done|bad|die|reset)$/) { cu = 1; break }
          A[v] = x }
        if (!cu && act("maxtries") == "die" && act("authtok_err") == "die") stick = 1
      } else cu = 1
    }
    stick || $1 + 0 <= at + 0 { next }
    { m = $3; sub(/.*\//, "", m); sub(/\.so$/, "", m)
      if ($2 == "@include" || tolower($2) == "include" || tolower($2) == "substack") { if (u == "") u = $1 "\t" ($2 == "@include" ? "@include " : $2 " ") $3 " is not read here"; next }
      if (m ~ /^pam_(deny|permit|warn|echo)$/) next
      n = split($4, G, "\037"); t = 0
      for (i = 1; i <= n; i++) if (G[i] == "use_authtok" || G[i] == "use_first_pass") t = 1
      if (t) next
      if (m ~ /^pam_(unix|pwhistory|pwquality|cracklib)$/) { if (no == "") no = $1 "\t" m; next }
      if (u == "") u = $1 "\t" m " may ask for the new password itself" }
    END { if (stick) print "yes"
          else if (no != "") print (cu ? "unknown\t" no " asks for the new password itself and the control " ctl " is not read here" : "no\t" no)
          else if (u != "") print "unknown\t" u
          else print "yes" }'
}
# pam_cx_args MODULE VNUM ARGUMENTS - the settings that ARGUMENTS (separated by \037, as pam_pw_stack writes them)
# give: "KEY=VALUE" lines for minlen, the four credits and enforcing, and "enforce_for_root=1". A bracketed argument
# counts as its text, as Linux-PAM passes it; one whose text holds a blank and names one of these settings is not read
# here: "?=ARGUMENT". pam_pwquality sets each NAME=VALUE through libpwquality (names without case, an integer the
# whole value, a bad one ignored, the last one wins); enforce_for_root is a prefix match before 1.4.1 and a name from
# 1.4.1 on (VNUM empty: the exact word only). pam_cracklib takes exact names (KEY=VALUE)
pam_cx_args() {
  printf '%s\n' "$3" | tr '\037' '\n' | awk -v m="$1" -v vn="$2" '
    { w = $0; if (w == "") next
      if (w ~ /^\[.*\]$/) { w = substr(w, 2, length(w) - 2); gsub(/\\]/, "]", w)
        if (w ~ /[ \t]/ && tolower(w) ~ /^(minlen|dcredit|ucredit|lcredit|ocredit|enforcing|enforce_for_root)/) { print "?=[" w "]"; next } }
      i = index(w, "="); name = i ? substr(w, 1, i - 1) : w; v = i ? substr(w, i + 1) : ""
      k = (m == "pwquality") ? tolower(name) : name
      if (m == "pwquality" && vn == "" && (w == "enforce_for_root" || index(w, "enforce_for_root=") == 1)) E = 1
      else if (m == "pwquality" && vn != "" && vn < 1004001 && index(w, "enforce_for_root") == 1) E = 1
      else if (m == "pwquality" && vn != "" && vn >= 1004001 && k == "enforce_for_root") E = 1
      else if (m == "cracklib" && w == "enforce_for_root") E = 1
      if (k == "enforcing" && m == "pwquality" && vn != "" && vn < 1004000) next
      if (k ~ /^(minlen|dcredit|ucredit|lcredit|ocredit|enforcing)$/ && v ~ /^[+-]?[0-9]+$/ && v + 0 < 2147483647 && v + 0 > -2147483648) A[k] = v }
    END { for (k in A) print k "=" A[k]; if (E) print "enforce_for_root=1" }'
}
# U-02: password stack of each PAM file, its lines assembled as Linux-PAM assembles them (pam_lines: a backslash at
# the end continues a line) and split into words as Linux-PAM splits them (pam_pw_stack: bracketed words); pam_pwquality
# or pam_cracklib, judged per file, with its control and the later modules that could set a password it rejects
# (pam_cx_stick); pwhistory or pam_unix remember; the settings that the installed libpwquality reads from
# pwquality.conf and pwquality.conf.d (pwq_model), pwhistory.conf, PASS_MAX_DAYS and PASS_MIN_DAYS in login.defs,
# /etc/shadow ages (root)
c_U-02() {
  local miss="" unsure="" f cx r ln mod ctl args sets k val src cert bad e es ec pv="" vn="" model="" mrd="" fl sm st q
  # complexity: the pam_pwquality or pam_cracklib line of each password stack file, judged on its own and the worst
  # result kept. pam_pwquality takes its arguments over the settings libpwquality reads from the pwquality files;
  # pam_cracklib reads only its arguments and applies to root only with enforce_for_root among them. A setting that
  # a file not read here, a name only some versions know or pwquality.conf.d of an unknown version could change gives
  # MANUAL with its file and line
  for f in $(pam_files_password); do [ -e "$f" ] && ev "$(meta "$f")"; done
  cx=""; for f in $(pam_files_password); do r="$(pam_cx_line "$f")" && [ -n "$r" ] && cx="$cx$f"$'\t'"$r"$'\n'; done
  if [ -z "$cx" ]; then
    miss="$miss; complexity module (pam_pwquality) not in the password stack"
  else
    # the complexity module must run before pam_unix sets the password
    local order
    for f in $(pam_files_password); do
      [ -r "$f" ] || continue
      order="$(pam_lines "$f" | cut -f2- | awk '{ ty=$1; sub(/^-/,"",ty) } ty!="password" {next}
        /pam_(pwquality|cracklib)\.so/ {q=1} /pam_unix\.so/ && !q {u=1}
        END { if (!q) print "missing"; else if (u) print "after" }')"
      case "$order" in
        missing) ev "$f: no complexity module"; miss="$miss; complexity module missing in $f" ;;
        after) ev "$f: pam_unix comes before the complexity module"; miss="$miss; complexity module after pam_unix in $f" ;;
      esac
    done
    while IFS=$'\t' read -r f ln mod ctl args; do
      [ -n "$f" ] || continue
      fl="$f:$ln"; sm=""; ev "$fl: pam_$mod $ctl ${args//$'\037'/ }"
      # a password that the module rejects is set anyway when the stack goes on to a module that asks for it again
      st="$(pam_cx_stick "$f" "$ln" "$ctl")"
      case "$st" in
        yes) ;;
        no*) IFS=$'\t' read -r q q r <<< "$st"; ev "$fl: $r at $f:$q asks for the new password itself (no use_authtok) after pam_$mod ($ctl)"
             sm="$sm, a password that pam_$mod rejects is set by $r at line $q (control $ctl, no use_authtok)" ;;
        *) IFS=$'\t' read -r q q r <<< "$st"; ev "$fl: not decided whether a rejected password stays rejected: $r"
           unsure="$unsure, whether a password that pam_$mod rejects stays rejected ($f:$q: $r)" ;;
      esac
      if [ "$mod" = pwquality ] && [ -z "$mrd" ]; then
        mrd=1; pv="$(pwq_version)"; vn="$(pwq_vnum "$pv")"; ev "libpwquality version: ${pv:-not read}"
        model="$(pwq_model "$vn")"
        printf '%s\n' "$model" | awk -F'\t' '$1 == "S" { print "pwquality files: reading ends at " $2 " (" $3 ")" } $1 == "U" { print "pwquality files: not certain: " $2 }' | ev_lines
      fi
      sets="$(pam_cx_args "$mod" "$vn" "$args")"
      while IFS= read -r q; do [ -n "$q" ] && unsure="$unsure, argument $q at $fl"; done <<< "$(printf '%s\n' "$sets" | sed -n 's/^?=//p')"
      for k in minlen dcredit ucredit lcredit ocredit; do
        val="$(printf '%s\n' "$sets" | awk -F= -v k="$k" '$1 == k { print $2 }')"; src=""; cert=1
        if [ -n "$val" ]; then src="argument"
        elif [ "$mod" = pwquality ]; then
          IFS=$'\037' read -r val src cert <<< "$(printf '%s\n' "$model" | awk -F'\t' -v k="$k" '$1 == "V" && $2 == k { printf "%s\037%s\037%s\n", $3, $4, $5 }')"
        fi
        ev "$fl: $k=${val:-unset}${src:+ ($src)}$([ "$cert" = 0 ] && echo ', not certain')"
        bad=""
        case "$k" in
          minlen) case "$val" in ''|*[!0-9]*) bad="minlen unset" ;; *) [ "$val" -ge 8 ] || bad="minlen $val < 8" ;; esac ;;
          *) case "$val" in -[1-9]*) ;; *) bad="$k not -1 or lower" ;; esac ;;
        esac
        if [ "$cert" = 0 ]; then unsure="$unsure, $k${src:+ at $src} ($f)"
        elif [ -n "$bad" ]; then sm="$sm, $bad"; fi
      done
      e=""; es=""; ec=1
      if printf '%s\n' "$sets" | grep -qx 'enforce_for_root=1'; then e=1; es=argument
      elif [ "$mod" = pwquality ]; then
        IFS=$'\037' read -r val es ec <<< "$(printf '%s\n' "$model" | awk -F'\t' '$1 == "V" && $2 == "enforce_for_root" { printf "%s\037%s\037%s\n", $3, $4, $5 }')"
        [ -n "$es" ] && e=1
      fi
      ev "$fl: enforce_for_root $([ -n "$e" ] && echo set || echo 'not set')${es:+ ($es)}$([ "$ec" = 0 ] && echo ', not certain')"
      if [ "$ec" = 0 ]; then unsure="$unsure, enforce_for_root${es:+ at $es} ($f)"
      elif [ -z "$e" ]; then sm="$sm, enforce_for_root not set (root may set weak passwords)"; fi
      # enforcing = 0 (libpwquality 1.4.0 on): pam_pwquality only warns about a weak password and accepts it
      if [ "$mod" = pwquality ]; then
        val="$(printf '%s\n' "$sets" | sed -n 's/^enforcing=//p')"; src="argument"; cert=1
        [ -n "$val" ] && [ -z "$vn" ] && cert=0
        [ -n "$val" ] || IFS=$'\037' read -r val src cert <<< "$(printf '%s\n' "$model" | awk -F'\t' '$1 == "V" && $2 == "enforcing" { printf "%s\037%s\037%s\n", $3, $4, $5 }')"
        if [ -n "$val" ] && [ "$((10#${val#[+-]}))" -eq 0 ]; then
          ev "$fl: enforcing=$val (${src:-not set}): weak passwords are only warned about"
          if [ "$cert" = 0 ]; then unsure="$unsure, enforcing=0${src:+ at $src} ($f)"; else sm="$sm, enforcing=0 (weak passwords are accepted)"; fi
        fi
      fi
      [ -z "$sm" ] || miss="$miss; $fl: ${sm#, }"
    done <<< "$cx"
  fi
  # history
  local hist hl
  hl="$(pam_mod_lines password pam_pwhistory.so $(pam_files_password) | head -n1)"
  if [ -n "$hl" ]; then
    hist="$(arg_val "$hl" remember || kv_file /etc/security/pwhistory.conf remember || echo 10)"
  else
    hl="$(pam_mod_lines password pam_unix.so $(pam_files_password) | head -n1)"
    hist="$(arg_val "$hl" remember || true)"
  fi
  ev "password history remember=${hist:-unset}"
  case "$hist" in ''|*[!0-9]*) miss="$miss; password history not kept" ;; *) [ "$hist" -ge 4 ] || miss="$miss; history $hist < 4" ;; esac
  # age
  local maxd mind
  maxd="$(login_defs PASS_MAX_DAYS || true)"; mind="$(login_defs PASS_MIN_DAYS || true)"
  ev "login.defs PASS_MAX_DAYS=${maxd:-unset} PASS_MIN_DAYS=${mind:-unset}"
  case "$maxd" in ''|*[!0-9]*) miss="$miss; PASS_MAX_DAYS unset" ;; *) [ "$maxd" -le 90 ] || miss="$miss; PASS_MAX_DAYS $maxd > 90" ;; esac
  case "$mind" in ''|*[!0-9]*) miss="$miss; PASS_MIN_DAYS unset" ;; *) [ "$mind" -ge 1 ] || miss="$miss; PASS_MIN_DAYS $mind < 1" ;; esac
  # existing accounts keep the age they were created with
  if [ "$IS_ROOT" = 1 ] && [ -r /etc/shadow ]; then
    local n; n="$(awk -F: '$2 !~ /^[!*]/ && $2!="" && ($5=="" || $5>90) {c++} END{print c+0}' /etc/shadow)"
    ev "accounts with a usable password and maximum age over 90 days (or none): $n"
  fi
  if [ -n "$miss" ]; then res FAIL "Password policy incomplete: ${miss#; }"
  elif [ -n "$unsure" ]; then res MANUAL "Password policy depends on settings that may not apply: ${unsure#, }$(printf '%s\n' "$model" | awk -F'\t' '$1 == "U" { print "; " $2 }'); review the configuration"
  else res PASS "Complexity, age and history settings match the check criterion"; fi
}

# U-03: deny= of pam_faillock, pam_tally2 or pam_tally in the auth stack, else faillock.conf
c_U-03() {
  local l deny="" f
  for f in $(pam_files_auth); do [ -e "$f" ] && ev "$(meta "$f")"; done
  l="$(pam_mod_lines auth pam_faillock.so $(pam_files_auth) | head -n1)"
  if [ -n "$l" ]; then
    ev "pam: $l"
    deny="$(arg_val "$l" deny || kv_file /etc/security/faillock.conf deny || echo 3)"
  else
    l="$(pam_mod_lines auth pam_tally2.so $(pam_files_auth) | head -n1)"
    [ -n "$l" ] || l="$(pam_mod_lines auth pam_tally.so $(pam_files_auth) | head -n1)"
    if [ -n "$l" ]; then ev "pam: $l"; deny="$(arg_val "$l" deny || echo 0)"; fi
  fi
  ev "deny=${deny:-not configured}"
  case "$deny" in
    ''|*[!0-9]*) res FAIL "No account lockout module in the authentication stack" ;;
    0) res FAIL "Lockout module present but deny=0 (no lockout)" ;;
    *) if [ "$deny" -le 10 ]; then res PASS "Account locks after $deny failed attempts"; else res FAIL "Lockout threshold $deny exceeds 10"; fi ;;
  esac
}

# U-04: password field of /etc/passwd; presence of /etc/shadow
c_U-04() {
  [ -r /etc/passwd ] || { res MANUAL "/etc/passwd not readable"; return; }
  local bad empty
  bad="$(awk -F: '$2!="x" && $2!="*" && $2!="!" && $2!="" {print $1}' /etc/passwd)"
  empty="$(awk -F: '$2=="" {print $1}' /etc/passwd)"
  ev "$(meta /etc/passwd)"; [ -e /etc/shadow ] && ev "$(meta /etc/shadow)"
  if [ ! -e /etc/shadow ]; then res FAIL "/etc/shadow does not exist"; return; fi
  if [ -n "$bad" ]; then ev "accounts with a password field in /etc/passwd: $(echo $bad)"; res FAIL "Password data stored in /etc/passwd"; return; fi
  if [ -n "$empty" ]; then ev "accounts with an empty password field in /etc/passwd (no password): $(echo $empty)"; res FAIL "Accounts with an empty password field in /etc/passwd"; return; fi
  res PASS "Shadow passwords are used"
}

# U-05: UID field of /etc/passwd
c_U-05() {
  need_file /etc/passwd || return
  local u; u="$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd)"
  if [ -n "$u" ]; then ev "UID 0 accounts: $(echo $u)"; res FAIL "Accounts other than root have UID 0"; else res PASS "Only root has UID 0"; fi
}

# U-06: pam_wheel in /etc/pam.d/su (pam_lines); mode and group of the su binary; regular login accounts in /etc/passwd
c_U-06() {
  local su; su="$(command -v su || echo /bin/su)"
  ev "$(meta "$su")"
  local users; users="$(passwd_rows | while IFS=: read -r n uid g h s; do [ "$uid" -ge "$UID_MIN" ] && [ "$uid" != 65534 ] && is_login_shell "$s" && echo "$n"; done)"
  if pam_lines /etc/pam.d/su | cut -f2- | grep -Eq '^auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so'; then
    ev "pam.d/su: $(pam_lines /etc/pam.d/su | cut -f2- | grep pam_wheel | head -n1)"
    res PASS "su is limited to a group by pam_wheel"; return
  fi
  local m; m="$(mode_of "$su")"
  if [ -n "$m" ] && [ $(( 8#$m & 8#001 )) -eq 0 ] && [ "$(group_of "$su")" != root ]; then
    res PASS "su is executable only by group $(group_of "$su")"; return
  fi
  need_file /etc/passwd || return
  if [ -z "$users" ]; then res PASS "No regular login accounts (su restriction not required)"; return; fi
  ev "regular login accounts: $(echo $users)"
  res FAIL "Any user can run su (no pam_wheel, su executable by others)"
}

# U-07: login accounts in /etc/passwd; lastlog output
c_U-07() {
  local legacy="" n uid g h s
  while IFS=: read -r n uid g h s; do
    case "$n" in lp|uucp|nuucp|games|gopher|news|listen|smtp) is_login_shell "$s" && legacy="$legacy $n" ;; esac
  done < <(passwd_rows)
  ev "login accounts (review against current staff and services):"
  passwd_rows | while IFS=: read -r n uid g h s; do is_login_shell "$s" && echo "  $n uid=$uid shell=$s"; done | ev_lines
  if command -v lastlog >/dev/null 2>&1; then lastlog 2>/dev/null | awk 'NR>1 && !/Never logged in/ {print "  last login: "$0}' | head -n 50 | ev_lines; fi
  if [ -n "$legacy" ]; then res FAIL "Legacy accounts have a login shell:$legacy"; return; fi
  res MANUAL "Review the login account list for accounts no longer needed"
}

# U-08: name, GID and members of administrator groups in /etc/group
c_U-08() {
  local g line
  for g in root sudo wheel admin adm docker lxd; do
    line="$(awk -F: -v g="$g" '$1==g {print $1":"$3":"$4}' /etc/group)"   # name:gid:members (no password field)
    [ -n "$line" ] && ev "group $line"
  done
  res MANUAL "Review administrator group members"
}

# U-09: groups in /etc/group without members that are no account's primary group (/etc/passwd); GID_MIN
c_U-09() {
  need_file /etc/passwd && need_file /etc/group || return
  local gid_min; gid_min="$(login_defs GID_MIN || echo 1000)"
  local unused; unused="$(awk -F: -v m="$gid_min" 'NR==FNR {prim[$4]=1; next} $3>=m && $3!=65534 && $4=="" && !($3 in prim) {print $1"("$3")"}' /etc/passwd /etc/group)"
  if [ -z "$unused" ]; then res PASS "Every regular group has members or is a primary group"; return; fi
  ev "groups without members and not used as a primary group: $(echo $unused)"
  res MANUAL "Review groups without members"
}

# U-10: UID field of /etc/passwd
c_U-10() {
  need_file /etc/passwd || return
  local d; d="$(awk -F: '{c[$3]++; n[$3]=n[$3]" "$1} END{for(u in c) if(c[u]>1) print "uid "u":"n[u]}' /etc/passwd)"
  if [ -n "$d" ]; then printf '%s\n' "$d" | ev_lines; res FAIL "Duplicate UIDs exist"; else res PASS "UIDs are unique"; fi
}

# U-11: shell field of system accounts in /etc/passwd
c_U-11() {
  need_file /etc/passwd || return
  local bad="" other=""
  while IFS=: read -r n uid g h s; do
    [ "$n" = root ] && continue
    is_login_shell "$s" || continue
    case "$n" in
      daemon|deamon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher) bad="$bad $n($s)" ;;
      *) { [ "$uid" -lt "$UID_MIN" ] || [ "$uid" = 65534 ]; } && other="$other $n($s)" ;;
    esac
  done < <(passwd_rows)
  [ -n "$bad" ] && ev "guide-listed system accounts with a login shell:$bad"
  [ -n "$other" ] && ev "other system accounts with a login shell:$other"
  if [ -n "$bad" ]; then res FAIL "Guide-listed system accounts have a login shell"
  elif [ -n "$other" ]; then res MANUAL "System accounts have a login shell; confirm the service needs it"
  else res PASS "System accounts use a non-login shell"; fi
}

# Statements of the system-wide bash start-up files in the order bash reads them (U-12 TMOUT, U-30 umask). The files
# are read as text; nothing is sourced or run.
#
# sh_stmts - reads standard input (one file) and prints the statements that U-12 and U-30 evaluate, one per line:
# KIND<TAB>LINE<TAB>APPLY<TAB>TEXT.
#   KIND  umask; tmout (a command that names TMOUT); src (the argument of . or source, or the word list of a for loop
#         over /etc/profile.d); dyn (eval, an indirect command, a process substitution, read, let, mapfile, printf -v
#         or (( )) in a statement that names umask or TMOUT: its effect is not read); cut (the rest of the file is not
#         read, TEXT says why).
#   APPLY when the statement runs in an interactive bash shell: all (always, also under the usual start-up guards
#         such as PS1, BASH, BASHRCSOURCED or a test of a start-up file), some (under a condition on the uid or on a
#         user-private group, or in its else branch: it runs for some accounts), maybe (under any other condition, in
#         a loop, a case or a function body); followed by /L when it runs in login shells only and /N when it runs in
#         non-login shells only (shopt -q login_shell, with or without !). A statement that runs in no interactive
#         shell (under [ -z "$PS1" ], in the else branch of a PS1 test, in a subshell or a pipeline) is not printed.
# The reading is a simplified reading of bash: quotes, $( ), comments, here-documents, line continuations, if/elif/
# else, loops, case, functions, braces, subshells, && || chains and ! before a test. An unconditional return at the
# top level ends the file. Bounds: a logical line (continued lines, open quotes and $( )) of 65536 bytes or 1000
# lines and 4096 statements per file; past a bound it prints a cut record and stops, so that the work stays linear
# in the size of the input.
sh_stmts() {
  awk -v sq="'" -v maxl=65536 -v maxn=1000 -v maxs=4096 '
  function rank(a) { return a == "all" ? 0 : (a == "some" ? 1 : (a == "maybe" ? 2 : 3)) }
  function worse(a, b) { return rank(a) >= rank(b) ? a : b }
  function trim(s) { sub(/^[ \t\n]+/, "", s); sub(/[ \t\n]+$/, "", s); return s }
  # shells in which a statement runs, as a string of L (login) and N (non-login): mand both, mnot the others
  function mand(a, b,   r) { r = ""; if (index(a, "L") && index(b, "L")) r = "L"; if (index(a, "N") && index(b, "N")) r = r "N"; return r }
  function mnot(a,   r) { r = ""; if (!index(a, "L")) r = "L"; if (!index(a, "N")) r = r "N"; return r }
  function cm(c) { return substr(c, 1, index(c, ":") - 1) }
  function ck(c) { return substr(c, index(c, ":") + 1) }
  # a class is MODES:CERT: g a test that is certainly true in the shells MODES and false in the others, t a test that
  # is taken as true (a start-up file exists, first reading) but not as false, k a test on the account, u another test
  function pbase(p) {
    if (p == "") return "LN:g"
    if (p ~ /\$\{?E?UID([}" \t]|$)/ || p ~ /id[ \t]+-r?u([`)" \t]|$)/) return "LN:k"
    if (index(p, "id -gn") && index(p, "id -un")) return "LN:k"
    if (p ~ /^shopt[ \t]+-q[ \t]+login_shell$/) return "L:g"
    if (p ~ /^-z[ \t]+"?\$\{?BASHRCSOURCED\}?"?$/) return "LN:t"
    if (p ~ /^(-n[ \t]+)?"?\$\{?(PS1|BASH|BASH_VERSION)(-?\})?"?$/) return "LN:g"
    if (p ~ /^-z[ \t]+"?\$\{?(PS1|BASH|BASH_VERSION)(-?\})?"?$/) return ":g"
    if (p ~ /^"?\$\{?BASH\}?"?[ \t]*!=[ \t]*"?\/bin\/sh"?$/) return "LN:g"
    if (p ~ /^-[defr][ \t]+"?(\/etc\/(profile|profile\.d|bashrc|bash\.bashrc)(\/[^ "]*)?|\$\{?[a-z]\}?)"?$/) return "LN:t"
    return "LN:u"
  }
  # pcls - class of one test; ! before the test or inside [ ] negates it
  function pcls(p,   ng, c) {
    p = trim(p); ng = 0
    while (substr(p, 1, 1) == "!") { ng = !ng; p = trim(substr(p, 2)) }
    sub(/^(\[\[|\[|test)[ \t]+/, "", p); sub(/[ \t]*(\]\]|\])$/, "", p); p = trim(p)
    while (p ~ /^![ \t]/) { ng = !ng; p = trim(substr(p, 2)) }
    c = pbase(p)
    if (ng) c = (ck(c) == "g") ? mnot(cm(c)) ":g" : (ck(c) == "t" ? "LN:u" : c)
    return c
  }
  function cworst(a, b) { return (a == "u" || b == "u") ? "u" : ((a == "k" || b == "k") ? "k" : ((a == "t" || b == "t") ? "t" : "g")) }
  # cand / cor - class of two tests joined with && / ||
  function cand(a, b,   m) { m = mand(cm(a), cm(b)); return m == "" ? ":g" : m ":" cworst(ck(a), ck(b)) }
  function cor(a, b) {
    if (a == ":g") return b; if (b == ":g") return a
    return (a == "LN:g" || b == "LN:g") ? "LN:g" : "LN:u"
  }
  # capply - APPLY:MODES of the branch b (t then, e else) of a test of class c
  function capply(c, b,   m, k) {
    m = cm(c); k = ck(c)
    if (b == "e") { if (k == "g") m = mnot(m); else { m = "LN"; if (k == "t") k = "u" } }
    return (k == "g" || k == "t" ? "all" : (k == "k" ? "some" : "maybe")) ":" m
  }
  # applyof - APPLY of a statement at the current nesting (with the class of its && || chain), "none" when no
  # interactive shell runs it
  function applyof(extra,   i, a, m) {
    a = "all"; m = "LN"
    for (i = 1; i <= d; i++) {
      if (fk[i] == "s") return "none"
      if (fk[i] == "l" || fk[i] == "f" || fk[i] == "case") a = worse(a, "maybe")
      else if (fk[i] == "c") { a = worse(a, cm(fa[i])); m = mand(m, ck(fa[i])) }
    }
    if (extra != "") { a = worse(a, cm(extra)); m = mand(m, ck(extra)) }
    if (m == "") return "none"
    return a (m == "LN" ? "" : "/" m)
  }
  # an if frame keeps the class of its tests so far (fc, fr: the shells in which no branch ran yet) and the
  # APPLY:MODES of the branch being read (fa)
  function push(k, c) {
    d++; fk[d] = k
    if (k == "c") { fc[d] = ck(c); fr[d] = (ck(c) == "g") ? mnot(cm(c)) : "LN"; fa[d] = capply(c, "t") }
  }
  function pop() { if (d > 0) d-- }
  function elif(c,   k) {
    if (d == 0 || fk[d] != "c") return
    k = cworst(fc[d], ck(c)); if (k == "t") k = "u"
    if (k == "g") { fa[d] = "all:" mand(fr[d], cm(c)); fr[d] = mand(fr[d], mnot(cm(c))) }
    else fa[d] = (k == "k" ? "some" : "maybe") ":LN"
    fc[d] = k
  }
  function els() {
    if (d == 0 || fk[d] != "c") return
    fa[d] = (fc[d] == "g") ? "all:" fr[d] : ((fc[d] == "k" ? "some" : "maybe") ":LN")
  }
  function emit(kind, text) {
    if (++ns > maxs) { ap = "maybe"; cut("more than " maxs " statements") }
    gsub(/[\t\n]/, " ", text); printf "%s\t%d\t%s\t%s\n", kind, start, ap, trim(text)
  }
  function cut(why) { printf "cut\t%d\tmaybe\t%s\n", start, why; exit }
  function word(w) { gsub(/[\\"]/, "", w); gsub(sq, "", w); return w }
  function flush(s, i) { if (i > ss) cur = cur substr(s, ss, i - ss); ss = i }
  function addseg(t) { if (trim(t) == "" && n > 0) return; n++; seg[n] = t; nxt[n] = ";" }
  # scan - one physical line s of a logical line: the segments between ; & && || | and ( ) go to seg[1..n] with the
  # separator after each in nxt[]; the open quote (q), $( ) depth (par) and the text of the current segment (cur)
  # carry over to the next physical line. Text is copied in runs (flush), never one character at a time.
  function scan(s,   i, c, c2, t, k, L, w) {
    L = length(s); ss = 1
    if (q == "" && par == 0 && !index(s, sq) && s !~ /[\\"`$#;&|()<]/) { cur = cur s; if (L) ws = (substr(s, L, 1) ~ /[ \t]/); return }
    for (i = 1; i <= L; i++) {
      c = substr(s, i, 1)
      if (q != "") {
        if (c == "\\" && q != sq) { i++; continue }
        if (c == q) q = ""
        continue
      }
      if (c == "\\") { i++; ws = 0; continue }
      if (c == sq || c == "\"" || c == "`") { q = c; ws = 0; continue }
      if (c == "$" && substr(s, i + 1, 1) == "(") { par++; i++; ws = 0; continue }
      if (par > 0) { if (c == "(") par++; else if (c == ")") par--; continue }
      if (c == "#" && ws) { flush(s, i); ss = L + 1; break }
      if (c == " " || c == "\t") { ws = 1; continue }
      if (c == "<" && substr(s, i + 1, 1) == "<" && substr(s, i + 2, 1) != "<") {
        w = substr(s, i + 2, 80); phdtab = (substr(w, 1, 1) == "-"); sub(/^-?[ \t]*/, "", w)
        if (match(w, "^[\"" sq "]?[A-Za-z0-9_]+")) { phd = substr(w, 1, RLENGTH); gsub("[\"" sq "]", "", phd) }
        i++; ws = 0; continue
      }
      if (c == ";" || c == "&" || c == "|") {
        c2 = substr(s, i + 1, 1); t = c; k = 1
        if (c == "&" && (c2 == ">" || substr(s, i - 1, 1) == ">" || substr(s, i - 1, 1) == "<")) { ws = 0; continue }
        if (c == ";" && c2 == ";") { t = ";"; k = 2 }
        else if (c == "&" && c2 == "&") { t = "&&"; k = 2 }
        else if (c == "|" && c2 == "|") { t = "||"; k = 2 }
        else if (c == "|" && c2 == "&") { t = "|"; k = 2 }
        else if (c == "&") t = ";"
        flush(s, i); addseg(cur); nxt[n] = t; cur = ""; ss = i + k; i += k - 1; ws = 1; continue
      }
      if (c == "(" && ws && substr(s, i + 1, 1) == "(") { lit += 2; i++; ws = 0; continue }
      if (c == "(") { if (ws) { flush(s, i); addseg(cur); addseg("("); cur = ""; ss = i + 1 } else lit++; continue }
      if (c == ")") {
        if (lit > 0) { lit--; ws = 0; continue }
        flush(s, i); addseg(cur); addseg(")"); cur = ""; ss = i + 1; ws = 1; continue
      }
      ws = 0
    }
    flush(s, L + 1)
  }
  # head - case patterns, case headers and function headers at the start of a logical line
  function head(s) {
    if (d > 0 && fk[d] == "case" && match(s, pat)) s = substr(s, RLENGTH + 1)
    if (match(s, /^[ \t]*case[ \t]/)) {
      push("case", "")
      if (match(s, /[ \t]in([ \t]|$)/)) { s = substr(s, RSTART + RLENGTH); if (match(s, pat)) s = substr(s, RLENGTH + 1) } else s = ""
    }
    if (match(s, /^[ \t]*(function[ \t]+[A-Za-z_][^ \t(){}]*[ \t]*(\([ \t]*\))?|[A-Za-z_][A-Za-z0-9_:.-]*[ \t]*\([ \t]*\))/)) {
      s = substr(s, RLENGTH + 1); pfunc = 1
    }
    return s
  }
  # stmts - the segments of one logical line: keywords, conditions, && || chains, then the statement itself
  function stmts(   i, t, w, rest, sp, pipe, cc, nw, a, j, k, cmd, args, x) {
    for (i = 1; i <= n; i++) {
      t = trim(seg[i]); sp = (i > 1) ? nxt[i - 1] : ";"; pipe = (nxt[i] == "|" || sp == "|")
      if (sp == ";") { chc = "LN:g"; chor = 0 }
      while (t != "") {
        w = t; sub(/[ \t\n].*$/, "", w); rest = trim(substr(t, length(w) + 1))
        if (incond != "") {
          if (w == "then" || w == "do") {
            if (incond == "if") push("c", ccls)
            else if (incond == "elif") elif(ccls)
            else push("l", "")
            incond = ""; t = rest; continue
          }
          ccls = (sp == "||") ? cor(ccls, pcls(t)) : cand(ccls, pcls(t)); t = ""; break
        }
        if (t == "(") { push("s", ""); t = ""; break }
        if (t == ")") { if (d > 0 && fk[d] == "s") pop(); t = ""; break }
        if (w == "if" || w == "while" || w == "until" || w == "elif") { incond = w; ccls = pcls(rest); t = ""; break }
        if (w == "then" || w == "do" || w == "!") { t = rest; continue }
        if (w == "else") { els(); t = rest; continue }
        if (w == "fi" || w == "done" || w == "esac" || w == "}") { pop(); t = rest; continue }
        if (w == "{") { push(pfunc ? "f" : "b", ""); pfunc = 0; t = rest; continue }
        if (w == "for" || w == "select") {
          if (index(rest, "/etc/profile.d/")) {
            x = chor ? (chc == "LN:g" ? chc : "LN:u") : chc
            cc = (sp == "&&") ? capply(x, "t") : (sp == "||" ? capply(x, "e") : "")
            ap = applyof(cc); args = rest; sub(/^[^ \t]+[ \t]+in[ \t]+/, "", args)
            if (ap != "none") emit("src", args)
          }
          push("l", ""); t = ""; break
        }
        break
      }
      if (t == "") continue
      x = chor ? (chc == "LN:g" ? chc : "LN:u") : chc
      cc = (sp == "&&") ? capply(x, "t") : (sp == "||" ? capply(x, "e") : "")
      ap = pipe ? "none" : applyof(cc)
      chc = cand(chc, pcls(t)); if (sp == "||") chor = 1
      if (ap == "none") continue
      nw = split(t, a, /[ \t\n]+/); j = 1; k = 0
      while (j <= nw && a[j] ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { if (a[j] ~ /^TMOUT=/) k = j; j++ }
      if (j > nw) { if (k) emit("tmout", a[k]); continue }
      cmd = word(a[j])
      while (j < nw && (cmd == "builtin" || cmd == "command")) { j++; while (j < nw && a[j] ~ /^-/) j++; cmd = word(a[j]) }
      if (cmd ~ /^(umask|export|readonly|declare|typeset|local|unset)$/) { args = ""; for (k = j + 1; k <= nw; k++) args = args " " a[k] }
      if (cmd == "umask") emit("umask", args)
      else if (cmd == "." || cmd == "source") {
        if (a[j + 1] ~ /^<\(|[$`]/ && t ~ /umask|TMOUT/) emit("dyn", t)
        emit("src", a[j + 1])
      }
      else if (cmd ~ /^(export|readonly|declare|typeset|local|unset)$/ && args ~ /(^|[ \t])TMOUT(=|[ \t]|$)/) emit("tmout", cmd args)
      else if (cmd == "return" && d == 0 && cc == "") exit
      else if (cmd ~ /^(eval|exec)$|^\(\(|[$`]/ && t ~ /umask|TMOUT/) emit("dyn", t)
      else if (cmd ~ /^(let|read|readarray|mapfile)$/ && t ~ /TMOUT/) emit("dyn", t)
      else if (cmd == "printf" && t ~ /[ \t]-v/ && t ~ /TMOUT/) emit("dyn", t)
    }
  }
  BEGIN { d = 0; hd = ""; incond = ""; pfunc = 0; cont = 0; ns = 0; pat = "^[ \t]*\\(?[^()\"" sq ";]*\\)" }
  {
    if (hd != "") { t = $0; if (hdtab) sub(/^\t+/, "", t); if (t == hd) hd = ""; next }
    s = $0
    if (!cont) start = NR
    if (length(s) > maxl) cut("a line longer than " maxl " bytes")
    if (!cont) { n = 0; cur = ""; q = ""; par = 0; lit = 0; ws = 1; nl = 0; tot = 0; phd = ""; s = head(s) }
    nl++; tot += length(s)
    if (nl > maxn || tot > maxl) cut("a logical line longer than " maxl " bytes or " maxn " lines")
    bs = (q != sq && s ~ /(^|[^\\])(\\\\)*\\$/)
    if (bs) s = substr(s, 1, length(s) - 1)
    scan(s)
    if (bs) { cont = 1; next }
    if (q != "" || par > 0) { cur = cur "\n"; cont = 1; next }
    if (trim(cur) == "" && n > 0 && (nxt[n] == "&&" || nxt[n] == "||" || nxt[n] == "|")) { cont = 1; next }
    addseg(cur); cur = ""; cont = 0
    stmts(); hd = phd; hdtab = phdtab
  }
  '
}

# sh_read FILE - the statements of FILE (sh_stmts, the first MiB), or one line "!REASON" when FILE is not read as text:
# a path under /proc, /sys or /dev (sys_path), not a regular file, not readable, or a file with a NUL byte
sh_read() {
  local f="$1"
  if sys_path "$f"; then echo '!a path under /proc, /sys or /dev'
  elif [ ! -f "$f" ]; then echo '!not a regular file'
  elif [ ! -r "$f" ]; then echo '!not readable'
  elif [ "$(head -c 1048576 "$f" 2>/dev/null | tr -dc '\000' | head -c 1 | wc -c)" -gt 0 ]; then echo '!not a text file'
  else head -c 1048576 "$f" 2>/dev/null | sh_stmts; fi
}

# sh_comb BASE APPLY - sets sh_ap to the APPLY of a statement read under BASE (the APPLY of the line that sources its
# file): the less certain of the two, and the shells that both allow ("none" when they allow none)
sh_comb() {
  local a="${1%/*}" b="${2%/*}" ma=LN mb=LN m=""
  case "$1" in */*) ma="${1#*/}" ;; esac
  case "$2" in */*) mb="${2#*/}" ;; esac
  case "$ma" in *L*) case "$mb" in *L*) m=L ;; esac ;; esac
  case "$ma" in *N*) case "$mb" in *N*) m="${m}N" ;; esac ;; esac
  [ -n "$m" ] || { sh_ap=none; return 0; }
  case "$a $b" in *maybe*) a=maybe ;; *some*) a=some ;; *) a=all ;; esac
  sh_ap="$a"; [ "$m" = LN ] || sh_ap="$a/$m"
}

# sh_cut FILE:LINE APPLY REASON - a cut record: from FILE:LINE on, what a shell reads is not known
sh_cut() { printf '%s\tcut\t%s\t%s\t%s\n' "${1%:*}" "${1##*:}" "$2" "$3"; }

# sh_walk FILE BASE DEPTH FROM - FILE<TAB>KIND<TAB>LINE<TAB>APPLY<TAB>TEXT for the statements of FILE under BASE and,
# where FILE sources another file, for the statements of that file at that place, each time it is sourced. Sourced
# paths: absolute, without $ or backquotes, globs by glob_list (64 files per word). FROM is FILE:LINE of the
# sourcing line. "FILE<TAB>file" marks each file read. A file that is not read as text (sh_read), a glob over 64
# files or under /proc, /sys or /dev, depth over 4, over 64 files or over 256 sourcing steps give a cut record at the
# sourcing line. The statements of a file are read once and kept in sh_cv, its name in sh_cf, and the paths of a
# sourced word in sh_gv, the word in sh_gw (sh_startup holds them, sh_nv and sh_ap).
sh_walk() {
  local f="$1" b="$2" dp="$3" from="$4" kind ln ap tx w g gl rc sa i j k=-1
  local -a wl
  if [ "$dp" -gt 4 ]; then sh_cut "$from" "$b" "sources nest deeper than 4 files"; return 0; fi
  sh_nv=$((sh_nv + 1))
  if [ "$sh_nv" -gt 256 ]; then sh_cut "$from" "$b" "more than 256 files are sourced"; return 0; fi
  [ -e "$f" ] || return 0
  for i in "${!sh_cf[@]}"; do [ "${sh_cf[$i]}" = "$f" ] && { k=$i; break; }; done
  if [ "$k" -lt 0 ]; then
    if [ "${#sh_cf[@]}" -ge 64 ]; then sh_cut "$from" "$b" "more than 64 start-up files"; return 0; fi
    tx="$(sh_read "$f")"; sh_cf+=("$f"); sh_cv+=("$tx"); k=$((${#sh_cf[@]} - 1))
  fi
  case "${sh_cv[$k]}" in '!'*) sh_cut "$from" "$b" "$f: ${sh_cv[$k]#!}"; return 0 ;; esac
  printf '%s\tfile\n' "$f"
  while IFS=$'\t' read -r kind ln ap tx; do
    [ -n "$kind" ] || continue
    sh_comb "$b" "$ap"; [ "$sh_ap" != none ] || continue
    if [ "$kind" != src ]; then printf '%s\t%s\t%s\t%s\t%s\n' "$f" "$kind" "$ln" "$sh_ap" "$tx"; continue; fi
    sa="$sh_ap"; read -r -a wl <<< "$tx"
    for w in "${wl[@]}"; do
      w="${w//\"/}"; w="${w//\'/}"
      case "$w" in /*) ;; *) continue ;; esac
      case "$w" in *'$'*|*'`'*) continue ;; esac
      # a word is expanded once per run (sh_gw, sh_gv); sourcing it again uses the same list
      j=-1; for i in "${!sh_gw[@]}"; do [ "${sh_gw[$i]}" = "$w" ] && { j=$i; break; }; done
      if [ "$j" -lt 0 ]; then gl="$(glob_list "$w" 64)"; rc=$?; sh_gw+=("$w"); sh_gv+=("$rc:$gl")
      else gl="${sh_gv[$j]#*:}"; rc="${sh_gv[$j]%%:*}"; fi
      case "$rc" in
        2) sh_cut "$f:$ln" "$sa" "$w names more than 64 files"; continue ;;
        3) sh_cut "$f:$ln" "$sa" "$w is under /proc, /sys or /dev"; continue ;;
      esac
      while IFS= read -r g; do [ -n "$g" ] && sh_walk "$g" "$sa" $((dp + 1)) "$f:$ln"; done <<< "$gl"
    done
  done <<< "${sh_cv[$k]}"
}

# sh_startup - the statements of interactive bash shells in reading order: /etc/profile with the files it sources
# (login shells), a line "-<TAB>phase", then the system bashrc: /etc/bashrc, which the per-user ~/.bashrc of the
# account skeleton sources in login and non-login shells (RHEL), and /etc/bash.bashrc, which bash reads by itself in
# interactive non-login shells only (Debian; a login shell reads it where /etc/profile sources it). After the phase
# line, a non-login shell starts from what the login shell that started it had. Per-user files are not read.
sh_startup() {
  local -a sh_cf=() sh_cv=() sh_gw=() sh_gv=()
  local sh_nv=0 sh_ap=""
  sh_walk /etc/profile all 0 /etc/profile:0
  printf -- '-\tphase\n'
  sh_walk /etc/bashrc all 0 /etc/bashrc:0
  sh_walk /etc/bash.bashrc all/N 0 /etc/bash.bashrc:0
}

# sh_finish OUT WHAT KIND - the common end of U-12 and U-30. OUT is the output of the evaluation of the item
# (files<TAB>..., ev<TAB>..., one STATUS<TAB>SUMMARY). Records the files read and the ev lines, and sets st and sm of
# the caller (MANUAL "WHAT could not be evaluated" when OUT has no status). A file among /etc/profile.d/*.sh,
# /etc/bash.bashrc and /etc/bashrc that no file read sources and that has a KIND statement (tmout or umask) turns a
# result other than FAIL into MANUAL: its place in the reading order is not known.
sh_finish() {
  local out="$1" what="$2" kind="$3" files f gl
  files=" $(printf '%s\n' "$out" | sed -n 's/^files\t//p') "
  ev "start-up files read:${files% }"
  printf '%s\n' "$out" | sed -n 's/^ev\t//p' | ev_lines
  st="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $1; exit }')"
  sm="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $2; exit }')"
  [ -n "$st" ] && [ -n "$sm" ] || { st=MANUAL; sm="$what could not be evaluated"; }
  gl="$(glob_list '/etc/profile.d/*.sh' 256)" || { [ "$st" = FAIL ] || { st=MANUAL; sm="/etc/profile.d holds more than 256 files"; }; }
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    case "$files" in *" $f "*) continue ;; esac
    sh_read "$f" | grep -q "^$kind" || continue
    ev "$f sets $what but is not sourced by the files read"
    [ "$st" = FAIL ] || { st=MANUAL; sm="$what is set in $f, which the start-up files read here do not source"; }
  done <<< "$gl"$'\n/etc/bash.bashrc\n/etc/bashrc'
}
# U-12: TMOUT that an interactive bash login shell ends with: /etc/environment (pam_env), then /etc/profile and the
# files it sources, then /etc/bashrc (sh_startup); readonly honoured; root's own files as evidence. Statements that
# only interactive non-login shells run are evidence, not counted: the item is the idle timeout of the login session.
# csh autologout in /etc/csh.cshrc and /etc/csh.login, used when csh or tcsh is installed
c_U-12() {
  local f v csh="" al="" st sm out
  # per-user files are evidence only: they do not cover other accounts and are out of the reading order
  for f in /root/.bashrc /root/.profile /root/.bash_profile; do
    [ -r "$f" ] || continue
    v="$(conf "$f" | sed -nE 's/^(export[[:space:]]+|readonly[[:space:]]+|declare[[:space:]]+-[a-zA-Z]+[[:space:]]+|typeset[[:space:]]+-[a-zA-Z]+[[:space:]]+)?TMOUT=([0-9]+).*/\2/p' | tail -n1)"
    [ -n "$v" ] && ev "$f: TMOUT=$v (personal file, not counted)"
  done
  # the statements in reading order; /etc/environment first, as pam_env sets it before the shell starts
  out="$( {
      v="$(conf /etc/environment 2>/dev/null | sed -nE 's/^[[:space:]]*(export[[:space:]]+)?TMOUT=(.*)$/\2/p' | tail -n1)"
      [ -n "$v" ] && printf '/etc/environment\ttmout\t0\tall\tTMOUT=%s\n' "$v"
      sh_startup
    } | awk -F'\t' '
  function addv(v, c, s, k) { n++; V[n] = v; C[n] = c; S[n] = s; K[n] = k }
  function bad(v) { return v == "unset" || v + 0 < 1 || v + 0 > 600 }
  # put - a list of places without repeats; show - its first three and the number of the others
  function put(l, x) { return index(SUBSEP l SUBSEP, SUBSEP x SUBSEP) ? l : (l == "" ? x : l SUBSEP x) }
  function show(l,   n, a, i, r) { n = split(l, a, SUBSEP); r = a[1]; for (i = 2; i <= n && i <= 3; i++) r = r ", " a[i]; return r (n > 3 ? " and " (n - 3) " more" : "") }
  BEGIN { n = 0; addv("unset", 1, "not set", 0); ro = 0; rom = 0 }
  $2 == "file" { files = files " " $1; next }
  $2 != "tmout" && $2 != "cut" && !($2 == "dyn" && $5 ~ /TMOUT/) { next }
  {
    where = $1 ":" $3; ap = $4; md = "LN"
    if (index(ap, "/")) { md = substr(ap, index(ap, "/") + 1); ap = substr(ap, 1, index(ap, "/") - 1) }
    if (md == "N") { print "ev\t" where ": " $5 " (interactive non-login shells only, not counted)"; next }
    r = 0; hv = 0; val = ""; why = ""
    if ($2 == "cut") { hv = 1; val = "?"; why = $5 }
    else if ($2 == "dyn") { hv = 1; val = "?"; why = "eval or another indirect form" }
    else {
      nw = split($5, w, /[ \t]+/); cmd = w[1]
      if (cmd == "readonly") r = 1
      if (cmd == "declare" || cmd == "typeset") for (i = 2; i <= nw; i++) if (w[i] ~ /^-[a-zA-Z]*r/) r = 1
      for (i = 1; i <= nw; i++) if (substr(w[i], 1, 6) == "TMOUT=") { hv = 1; val = substr(w[i], 7) }
      if (cmd == "unset") { hv = 1; val = "unset" }
      gsub(/^["\047]|["\047]$/, "", val)
      if (hv && val != "unset" && val !~ /^[0-9]+$/) { val = "?"; why = "not a number" }
    }
    sw = (val == "?") ? where " (" why ")" : where
    if (ro && (hv || r)) { print "ev\t" where ": " $5 " (no effect: TMOUT is read-only here)"; next }
    print "ev\t" where ": " $5 (ap == "all" ? "" : " (conditional: " (ap == "some" ? "some accounts" : "condition not decided") ")")
    if (ap == "all") {
      if (hv) { if (rom) { for (i = 1; i <= n; i++) C[i] = 0; addv(val, 0, sw, 0) } else { n = 0; addv(val, 1, sw, 0) } }
      if (r) ro = 1
    } else {
      if (hv) { if (ap == "maybe") for (i = 1; i <= n; i++) C[i] = 0; addv(val, ap == "some", sw, ap == "some") }
      if (r) rom = 1
    }
  }
  END {
    for (i = 1; i <= n; i++) {
      t = (V[i] == "unset" && S[i] == "not set") ? "not set" : ((V[i] == "unset" ? "unset" : V[i]) " (" S[i] ")")
      if (V[i] == "?") unk = put(unk, S[i])
      else if (bad(V[i])) { if (C[i]) badc = put(badc, t); else badu = put(badu, S[i]) }
      else { if (good !~ (" " V[i] "s")) good = good " " V[i] "s"; if (C[i] && K[i]) some = put(some, V[i] " at " S[i]) }
    }
    print "files\t" files
    if (badc == "not set" && some != "") { print "FAIL\tTMOUT is set only for some accounts (" show(some) ", under a condition on the account); it is not set for the others"; exit }
    if (badc == "not set") { print "FAIL\tTMOUT is not set"; exit }
    if (badc != "") { print "FAIL\tTMOUT is not 1 to 600 seconds: " show(badc); exit }
    if (unk != "") { print "MANUAL\tTMOUT cannot be read at " show(unk); exit }
    if (badu != "") { print "MANUAL\tTMOUT depends on a condition at " show(badu); exit }
    print "PASS\tSession timeout" good
  }')"
  sh_finish "$out" TMOUT tmout
  { command -v csh >/dev/null 2>&1 || command -v tcsh >/dev/null 2>&1; } && csh=1
  for f in /etc/csh.cshrc /etc/csh.login; do
    [ -r "$f" ] || continue
    v="$(conf "$f" | sed -nE 's/^set[[:space:]]+autologout[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' | tail -n1)"
    [ -n "$v" ] && { ev "$f: autologout=$v (minutes)"; al="$v"; }
  done
  case "$st" in PASS) ;; FAIL) res FAIL "$sm (system start-up files; per-user files not read)"; return ;;
    *) res MANUAL "$sm (system start-up files; per-user files not read)"; return ;; esac
  if [ -n "$csh" ]; then
    ev "csh is installed"
    case "$al" in ''|*[!0-9]*) res FAIL "csh is installed but autologout is not set"; return ;; esac
    { [ "$al" -ge 1 ] && [ "$al" -le 10 ]; } || { res FAIL "csh autologout $al is 0 or above 10 minutes"; return; }
    sm="$sm, csh autologout $al min"
  fi
  res PASS "$sm (system start-up files; per-user files not read)"
}
# U-13: ENCRYPT_METHOD in login.defs; hash option of pam_unix; hash prefixes in /etc/shadow, counted per
# algorithm (root)
c_U-13() {
  local em weak="" l
  em="$(login_defs ENCRYPT_METHOD || echo unset)"
  ev "login.defs ENCRYPT_METHOD=$em"
  case "$(printf '%s' "$em" | tr 'a-z' 'A-Z')" in SHA256|SHA512|YESCRYPT|GOST_YESCRYPT) ;; *) weak="ENCRYPT_METHOD $em" ;; esac
  l="$(pam_mod_lines password pam_unix.so $(pam_files_password) | head -n1)"
  [ -n "$l" ] && ev "pam: $l"
  case " $l " in *" md5 "*|*" bigcrypt "*|*" des "*) weak="$weak; pam_unix weak algorithm" ;; esac
  if [ "$IS_ROOT" = 1 ] && [ -r /etc/shadow ]; then
    awk -F: '$2 ~ /^[!*]/ || $2=="" {next} { if ($2 ~ /^\$1\$/) a="md5"; else if ($2 ~ /^\$2[abxy]?\$/) a="bcrypt"; else if ($2 ~ /^\$5\$/) a="sha256";
      else if ($2 ~ /^\$6\$/) a="sha512"; else if ($2 ~ /^\$y\$/) a="yescrypt"; else if ($2 ~ /^\$gy\$/) a="gost-yescrypt"; else if (length($2)==13) a="des"; else a="other"; c[a]++ }
      END { for (k in c) print "hash algorithm "k": "c[k]" accounts" }' /etc/shadow | sort | ev_lines
    if awk -F: '$2 ~ /^\$1\$/ || ($2 !~ /^[!*$]/ && length($2)==13) {f=1} END{exit !f}' /etc/shadow; then weak="$weak; accounts hashed with MD5 or DES"; fi
  else
    ev "stored hashes not checked (needs root)"
  fi
  if [ -n "$weak" ]; then res FAIL "Weak password hashing: ${weak#; }"; return; fi
  [ "$IS_ROOT" = 1 ] || { res MANUAL "SHA-2 or stronger hashing is configured; stored hashes need root to check"; return; }
  res PASS "SHA-2 or stronger hashing is configured and used"
}

# U-14: PATH, setenv PATH and set path in system-wide start-up files and in the start-up files of root and
# regular login accounts (read with read_own: a file of root or the account only, no link followed). A home directory
# that cannot be entered (home_closed) is not read
c_U-14() {
  need_file /etc/passwd || return
  local f bad="" home own src rc
  local files="/etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login"
  local hfiles="/root/.profile:0 /root/.bashrc:0 /root/.bash_profile:0 /root/.cshrc:0 /root/.login:0 /root/.kshrc:0"
  : > "$WORK_DIR/u14.unread"
  home_closed /root && echo "/root: home directory not entered, not read" >> "$WORK_DIR/u14.unread"
  while IFS=: read -r n uid g home s; do
    [ "$uid" -ge "$UID_MIN" ] && is_login_shell "$s" || continue
    home_closed "$home" && { echo "$home: home directory not entered, not read" >> "$WORK_DIR/u14.unread"; continue; }
    hfiles="$hfiles $home/.profile:$uid $home/.bashrc:$uid $home/.bash_profile:$uid $home/.cshrc:$uid $home/.login:$uid $home/.kshrc:$uid"
  done < <(passwd_rows)
  for f in $files $hfiles; do
    # files under home directories (PATH:UID): regular files only, a symbolic link is not followed
    own=""; case "$f" in *:*) case "${f##*:}" in ''|*[!0-9]*) ;; *) own="${f##*:}"; f="${f%:*}" ;; esac ;; esac
    if [ -n "$own" ] && { [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; }; then echo "$f: not a regular file, not read" >> "$WORK_DIR/u14.unread"; continue; fi
    [ -e "$f" ] || continue
    [ -r "$f" ] || { echo "$f: not readable" >> "$WORK_DIR/u14.unread"; continue; }
    src="$f"
    if [ -n "$own" ]; then
      read_own "$f" 1048576 "0 $own" "$WORK_DIR/u14r.tmp"; rc=$?
      [ "$rc" = 2 ] && { echo "$f: not read (changed, or not a file of root or the account)" >> "$WORK_DIR/u14.unread"; continue; }
      src="$WORK_DIR/u14r.tmp"
    fi
    conf "$src" | grep -E '(^|[[:space:];])PATH=' | while IFS= read -r l; do
      v="${l#*PATH=}"; v="${v%%[;[:space:]]*}"; v="$(printf '%s' "$v" | tr -d '"'"'")"
      printf '%s' "$v" | awk -F: '{ for (i=1;i<NF;i++) if ($i=="." || $i=="") bad=1 } END{exit !bad}' && echo "$f: PATH=$v"
    done
    # csh: setenv PATH a:b and set path = ( a b ) - "." anywhere but the last entry
    conf "$src" | grep -E '^[[:space:]]*setenv[[:space:]]+PATH[[:space:]]' | while IFS= read -r l; do
      v="$(printf '%s' "$l" | awk '{print $3}' | tr -d '"'"'")"
      printf '%s' "$v" | awk -F: '{ for (i=1;i<NF;i++) if ($i=="." || $i=="") bad=1 } END{exit !bad}' && echo "$f: setenv PATH $v"
    done
    conf "$src" | grep -E '^[[:space:]]*set[[:space:]]+path[[:space:]]*=' | while IFS= read -r l; do
      v="$(printf '%s' "$l" | sed -E 's/.*\((.*)\).*/\1/')"
      printf '%s\n' "$v" | awk '{ for (i=1;i<NF;i++) if ($i==".") bad=1 } END{exit !bad}' && echo "$f: set path=($v)"
    done
  done > "$WORK_DIR/u14.tmp"
  [ -r /root ] && ev "$(meta /root)"
  head -n 50 "$WORK_DIR/u14.unread" | ev_lines
  if [ -s "$WORK_DIR/u14.tmp" ]; then ev_lines < "$WORK_DIR/u14.tmp"; rm -f "$WORK_DIR/u14.tmp" "$WORK_DIR/u14.unread"; res FAIL "PATH puts the current directory before the end"; return; fi
  rm -f "$WORK_DIR/u14.tmp" "$WORK_DIR/u14r.tmp"
  case ":$PATH:" in *:.:*|*::*) ev "current PATH=$PATH" ;; esac
  [ -s "$WORK_DIR/u14.unread" ] && { rm -f "$WORK_DIR/u14.unread"; res MANUAL "No PATH problem in the files read; some environment files or home directories are not readable"; return; }
  rm -f "$WORK_DIR/u14.unread"
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No PATH problem in the files read; other accounts' files need root to read"; return; }
  res PASS "No PATH setting has '.' or an empty entry before the end"
}

# U-15: filesystem walk for files without an owner or group (find -nouser -nogroup)
c_U-15() {
  ev "$(scan_scope)"
  scan_unusable && return
  local list; list="$(fs_find \( -nouser -o -nogroup \))"
  if [ -n "$list" ]; then
    ev "files without an owner or group: $(printf '%s\n' "$list" | wc -l)"
    printf '%s\n' "$list" | head -n 100 | while IFS= read -r p; do p="${p//$'\037'/$'\n'}"; s="$(stat -c 'uid=%u gid=%g' "$p" 2>/dev/null)" && echo "$(esc_name "$p") $s"; done | ev_lines
    res FAIL "Files without an owner or group exist"; return
  fi
  [ "$IS_ROOT" = 1 ] || { res MANUAL "None found in the directories readable without root; run as root to walk every directory"; return; }
  scan_failed_empty "$list" && return
  res PASS "No files without an owner or group"
}

# U-16: owner and mode of /etc/passwd
c_U-16() { check_file /etc/passwd 644 root; case $? in 0) res PASS "/etc/passwd root-owned, 644 or less" ;; 2) res MANUAL "/etc/passwd missing" ;; *) res FAIL "/etc/passwd owner or mode exceeds root/644" ;; esac; }

# U-17: owner and mode of the targets of /etc/init.d, /etc/rc.d/init.d, rc.local and /etc/systemd/system entries
c_U-17() {
  local bad="" f t
  for f in /etc/init.d/* /etc/rc.d/init.d/* /etc/rc.local /etc/rc.d/rc.local /etc/systemd/system/* /etc/systemd/system/*/*; do
    [ -e "$f" ] || continue
    t="$(readlink -f "$f" 2>/dev/null)" || continue
    [ -f "$t" ] || continue
    if [ "$(owner_of "$t")" != root ] || other_writable "$t" || { group_writable "$t" && [ "$(group_of "$t")" != root ]; }; then
      bad="$bad
$(meta "$t")"
    fi
  done
  if [ -n "$bad" ]; then printf '%s\n' "$bad" | sed '/^$/d' | sort -u | ev_lines; res FAIL "Start-up scripts writable by non-root users"; return; fi
  res PASS "Start-up scripts are root-owned and not writable by others"
}

# U-18: owner and mode of /etc/shadow
c_U-18() { check_file /etc/shadow 400 root; case $? in 0) res PASS "/etc/shadow root-owned, 400 or less" ;; 2) res FAIL "/etc/shadow missing" ;; *) res FAIL "/etc/shadow owner or mode exceeds root/400" ;; esac; }
# U-19: owner and mode of /etc/hosts
c_U-19() { check_file /etc/hosts 644 root; case $? in 0) res PASS "/etc/hosts root-owned, 644 or less" ;; 2) res NA "/etc/hosts missing" ;; *) res FAIL "/etc/hosts owner or mode exceeds root/644" ;; esac; }

# U-20: owner and mode of /etc/inetd.conf, /etc/xinetd.conf, /etc/xinetd.d/* and /etc/systemd/system.conf
c_U-20() {
  local bad=0 seen=0 f
  for f in /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/* /etc/systemd/system.conf; do
    [ -e "$f" ] || continue
    seen=1
    check_file "$f" 600 root || bad=1
  done
  [ "$seen" = 0 ] && { res NA "No inetd, xinetd or systemd configuration file"; return; }
  [ "$bad" = 1 ] && { res FAIL "Service manager configuration exceeds root/600; change the files, not their directories"; return; }
  res PASS "Service manager configuration is root-owned, 600 or less"
}

# U-21: owner and mode of the rsyslog, syslog and syslog-ng configuration files
c_U-21() {
  local bad=0 seen=0 f
  for f in /etc/rsyslog.conf /etc/syslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf; do
    [ -e "$f" ] || continue
    seen=1; check_file "$f" 640 'root|bin|sys' || bad=1
  done
  [ "$seen" = 0 ] && { res NA "No syslog configuration file (journald only)"; return; }
  [ "$bad" = 1 ] && { res FAIL "syslog configuration exceeds root/640"; return; }
  res PASS "syslog configuration is root-owned, 640 or less"
}

# U-22: owner and mode of /etc/services
c_U-22() { check_file /etc/services 644 'root|bin|sys'; case $? in 0) res PASS "/etc/services root-owned, 644 or less" ;; 2) res NA "/etc/services missing" ;; *) res FAIL "/etc/services owner or mode exceeds root/644" ;; esac; }

# U-23: filesystem walk for SUID and SGID files; owning package of the first 150 (dpkg-query or rpm)
c_U-23() {
  ev "$(scan_scope)"
  scan_unusable && return
  local all n unknown unchecked odd
  all="$(fs_find -type f -perm /6000)"
  n="$(printf '%s\n' "$all" | sed '/^$/d' | wc -l)"
  ev "SUID/SGID files found: $n"
  printf '%s\n' "$all" | sed '/^$/d' | head -n 150 | while IFS= read -r p; do
    p="${p//$'\037'/$'\n'}"; printf '%s package=%s\n' "$(meta "$p")" "$(pkg_owner "$p")"
  done > "$WORK_DIR/u23.tmp"
  ev_lines < "$WORK_DIR/u23.tmp"
  unknown="$(grep -c 'package=NONE' "$WORK_DIR/u23.tmp" 2>/dev/null)"; unchecked="$(grep -c 'package=UNKNOWN' "$WORK_DIR/u23.tmp" 2>/dev/null)"; rm -f "$WORK_DIR/u23.tmp"
  odd="$(printf '%s\n' "$all" | grep -E '^(/tmp|/var/tmp|/dev/shm|/home|/root)/' | head -n 20)"
  [ -n "$odd" ] && ev "in user-writable or home locations: $(echo $odd)"
  [ "$n" -gt 150 ] && ev "package ownership checked for the first 150 files only"
  if [ -n "$odd" ]; then res MANUAL "SUID/SGID files in user-writable or home locations; confirm their origin"; return; fi
  if [ "${unknown:-0}" -gt 0 ]; then res MANUAL "$unknown SUID/SGID files are not owned by any package; confirm their origin"; return; fi
  if [ "${unchecked:-0}" -gt 0 ]; then res MANUAL "Package ownership of $unchecked SUID/SGID files could not be checked"; return; fi
  [ "$n" -gt 150 ] && { res MANUAL "More than 150 SUID/SGID files; review the list"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "Files found in the directories readable without root belong to packages; run as root to walk every directory"; return; }
  [ "$n" = 0 ] && scan_failed_empty "" && return
  res PASS "All $n SUID/SGID files belong to installed packages; review the list for files not needed"
}

# U-24: owner and mode of environment files (.profile, .bashrc, .netrc and others) in each home directory of
# /etc/passwd. A symbolic link is not followed and not judged: root would report a file that the account cannot read. A
# home directory that cannot be entered (home_closed) is not read
c_U-24() {
  need_file /etc/passwd || return
  local bad="" links="" closed="" n uid g h s f o m
  while IFS=: read -r n uid g h s; do
    [ -d "$h" ] && [ "$h" != / ] || continue
    home_closed "$h" && { closed="$closed
$(esc_name "$h"): home directory not entered, its files not read"; continue; }
    for f in .profile .bashrc .bash_profile .bash_login .bash_logout .kshrc .cshrc .login .exrc .netrc .zshrc .zprofile; do
      [ -L "$h/$f" ] && { links="$links
$(esc_name "$h/$f"): symbolic link, not followed"; continue; }
      [ -f "$h/$f" ] || continue
      o="$(lowner_of "$h/$f")"; m="$(lmode_of "$h/$f")"
      if { [ "$o" != root ] && [ "$o" != "$n" ]; } || { [ -n "$m" ] && [ $(( 8#$m & 8#022 )) -ne 0 ]; }; then bad="$bad
$(lmeta "$h/$f")"; fi
    done
  done < <(passwd_rows)
  printf '%s\n%s\n%s\n' "$bad" "$links" "$closed" | sed '/^$/d' | ev_lines
  [ -n "$bad" ] && { res FAIL "Environment files writable by others or owned by another account"; return; }
  [ -n "$links" ] && { res MANUAL "Some environment files are symbolic links, which are not followed"; return; }
  [ -n "$closed" ] && { res MANUAL "Some home directories cannot be entered; their environment files were not checked"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the readable home directories; other accounts' files need root to check"; return; }
  res PASS "Environment files are owned by root or the account and not writable by others"
}

# U-25: filesystem walk for world-writable regular files
c_U-25() {
  ev "$(scan_scope)"
  scan_unusable && return
  local list; list="$(fs_find -type f -perm -0002)"
  if [ -n "$list" ]; then
    ev "world-writable files: $(printf '%s\n' "$list" | wc -l)"
    printf '%s\n' "$list" | head -n 150 | while IFS= read -r p; do p="${p//$'\037'/$'\n'}"; meta "$p"; done | ev_lines
    res MANUAL "World-writable files exist; confirm each one is intended"; return
  fi
  [ "$IS_ROOT" = 1 ] || { res MANUAL "None found in the directories readable without root; run as root to walk every directory"; return; }
  scan_failed_empty "$list" && return
  res PASS "No world-writable regular files"
}

# U-26: walk of /dev for regular files (shm, mqueue, hugepages and pts are not walked)
c_U-26() {
  scan_unusable && return
  local list rc; list="$(find /dev \( -path /dev/shm -o -path /dev/mqueue -o -path /dev/hugepages -o -path /dev/pts \) -prune -o -type f -print0 2>/dev/null | nl_safe; exit "${PIPESTATUS[0]}")"; rc=$?
  if [ -n "$list" ]; then printf '%s\n' "$list" | head -n 50 | while IFS= read -r p; do p="${p//$'\037'/$'\n'}"; meta "$p"; done | ev_lines; res MANUAL "Regular files exist in /dev; confirm they are expected"; return; fi
  [ "$rc" = 0 ] || { res MANUAL "The walk of /dev ended with an error and found nothing; check manually"; return; }
  res PASS "No regular files in /dev"
}

# rservices_on - rlogin, rsh or rexec enabled: units, processes, tcp/512-514 or inetd entries
rservices_on() { svc_on "rlogin.socket rsh.socket rexec.socket" "in.rlogind in.rshd in.rexecd rlogind rshd rexecd" "tcp/512 tcp/513 tcp/514" || inetd_on login shell exec rlogin rsh rexec; }

# U-27: owner, mode and '+' entries of /etc/hosts.equiv and each account's .rhosts (read with read_own: a file of root
# or the account only, no link followed; owner and mode of a .rhosts are read from the path itself, so that a link
# swapped in after the check reports the link, not its target); r-service state. A home directory that cannot be entered
# (home_closed) is not read
c_U-27() {
  need_file /etc/passwd || return
  local files="" bad="" unread="" f n uid g h s p who o m
  [ -e /etc/hosts.equiv ] && files="/etc/hosts.equiv:0:root"
  while IFS=: read -r n uid g h s; do
    if home_closed "$h"; then ev "$h: home directory not entered, .rhosts not read"; unread="$unread $h(home not entered)"; continue; fi
    { [ -e "$h/.rhosts" ] || [ -L "$h/.rhosts" ]; } && files="$files $h/.rhosts:$uid:$n"
  done < <(passwd_rows)
  for f in $files; do
    who="${f##*:}"; p="${f%:*}"; uid="${p##*:}"; p="${p%:*}"
    # .rhosts in a home: a regular file only, a symbolic link is not followed
    if [ "$p" != /etc/hosts.equiv ] && ! home_file "$p"; then ev "$p: not a regular file, not read"; unread="$unread $p"; continue; fi
    if [ "$p" = /etc/hosts.equiv ]; then ev "$(meta "$p")"; o="$(owner_of "$p")"; m="$(mode_of "$p")"
    else ev "$(lmeta "$p")"; o="$(lowner_of "$p")"; m="$(lmode_of "$p")"; fi
    { [ "$o" = root ] || [ "$o" = "$who" ]; } || bad="$bad $p(owner)"
    { [ -n "$m" ] && [ $(( 8#$m & ~8#600 & 8#7777 )) -eq 0 ]; } || bad="$bad $p(mode)"
    [ -r "$p" ] || { unread="$unread $p"; continue; }
    if [ "$p" = /etc/hosts.equiv ]; then conf "$p" > "$WORK_DIR/u27.tmp"
    else read_own "$p" 1048576 "0 $uid" "$WORK_DIR/u27.tmp" || { ev "$p: not read (changed, or not a file of root or the account)"; unread="$unread $p"; continue; }; fi
    conf "$WORK_DIR/u27.tmp" | awk '{ for (i=1;i<=NF;i++) if ($i=="+") f=1 } END{exit !f}' && bad="$bad $p(+ entry)"
  done
  rm -f "$WORK_DIR/u27.tmp"
  if ! rservices_on; then svc_unsure || res PASS "r-services are not enabled"; [ -n "$bad" ] && ev "unsafe trust files remain:$bad"; return; fi
  if [ -n "$bad" ]; then res FAIL "r-services enabled with unsafe trust files:$bad"; return; fi
  [ -n "$unread" ] && { res MANUAL "r-services enabled; trust files not readable:$unread"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "r-services enabled; .rhosts files of other accounts need root to check"; return; }
  res PASS "Trust files are restricted"
}

# src_restricted - stdin: firewall source tokens one per line; true when one names a specific address
src_restricted() { grep -Evq '^(0\.0\.0\.0/0|::/0|any|anywhere|)$'; }
# ipt_input_eval - stdin: iptables-save -t filter; prints "POLICY RULES DEFAULT-DROP ACCEPT-FROM-SOURCE" for INPUT
# (ACCEPT rules with a specific -s in INPUT or ufw user-input chains; drop: DROP policy or a final unconditional DROP/REJECT)
ipt_input_eval() {
  awk '$1==":INPUT" {pol=$2}
    $1=="-A" && ($2=="INPUT" || $2 ~ /^ufw6?-user-input$/) {
      if ($2=="INPUT") { n++; last=$0 }
      a=0; s=""; for (i=3;i<=NF;i++) { if (($i=="-s" || $i=="--source") && $(i-1)!="!") s=$(i+1); if (($i=="-j" || $i=="--jump") && $(i+1)=="ACCEPT") a=1 }
      if (a && s!="" && s!="0.0.0.0/0" && s!="::/0") as=1 }
    END { d=(pol=="DROP"); if (last ~ /^-A INPUT -j (DROP|REJECT)( |$)/) d=1; print (pol==""?"?":pol), n+0, d+0, as+0 }'
}
# nft_input_eval - stdin: nft list ruleset; prints "DEFAULT-DROP ACCEPT-FROM-SOURCE RULES" for input-hook chains
# (saddr ... accept rules also count in ufw user-input chains; drop: policy drop or an unconditional drop/reject rule)
nft_input_eval() {
  awk '/^[[:space:]]*chain / {h=($2 ~ /^ufw6?-user-input$/); u=h; next}
    /^[[:space:]]*}/ {h=0; next}
    /hook input/ {h=1; u=0; if (/policy drop/) d=1; next}
    h { r++
      if ($0 ~ /saddr/ && $0 ~ /(^|[[:space:]])accept([[:space:]]|$)/ && $0 !~ /saddr !=/) { t=$0; sub(/.*saddr[[:space:]]+/, "", t); split(t, x, " "); if (x[1]!="0.0.0.0/0" && x[1]!="::/0") as=1 }
      if (!u && $0 ~ /^[[:space:]]*(counter packets [0-9]+ bytes [0-9]+[[:space:]]+)?(drop|reject)([[:space:]]|$)/) d=1 }
    END { print d+0, as+0, r+0 }'
}
# fw_zone_accept_src - stdin: firewalld zone XML; true when a rich rule accepts a specific source, or the zone binds
# specific sources and does not drop or reject them
fw_zone_accept_src() {
  tr '\n\t' '  ' | sed 's#</rule>#</rule>\n#g; s#<rule#\n<rule#g' | awk '
    function srcok(l,  v) { if (!match(l, /<source[^>]*(address|ipset)="[^"]*"/)) return 0
      v = substr(l, RSTART, RLENGTH); sub(/.*="/, "", v); sub(/"$/, "", v)
      return (v != "0.0.0.0/0" && v != "::/0" && l !~ /<source[^>]*invert="(true|yes|True)"/) }
    /^<rule/ { if ($0 ~ /<accept/ && srcok($0)) f=1; next }
    { if ($0 ~ /<zone[^>]*target="(DROP|%%REJECT%%|REJECT)"/) b=1; if (srcok($0)) z=1 }
    END { exit !(f || (z && !b)) }'
}
# U-28: loaded nftables and iptables rulesets (root, only when the kernel module is already loaded: listing
# the rules otherwise loads it), ufw.conf, firewalld default zone and zone files, hosts.deny and hosts.allow,
# libwrap in the sshd binary
c_U-28() {
  local fw="" src="" f rs="" ip=""
  if [ "$IS_ROOT" = 1 ] && command -v nft >/dev/null 2>&1 && [ -d /sys/module/nf_tables ]; then
    rs="$(nft list ruleset 2>/dev/null)"
    set -- $(printf '%s\n' "$rs" | nft_input_eval)
    ev "nftables input chains: default drop $1, accept rules with a source address $2, rules $3"
    { [ "$1" = 1 ] || [ "$3" -gt 0 ]; } && fw="${fw:+$fw, }nftables"
    if [ "$2" = 1 ] && [ "$1" = 1 ]; then src="${src:+$src, }nftables saddr"; elif [ "$2" = 1 ]; then ev "nftables: source rules, but inbound is not dropped by default"; fi
  fi
  if [ "$IS_ROOT" = 1 ] && command -v iptables-save >/dev/null 2>&1 && [ -r /proc/net/ip_tables_names ] && grep -qx filter /proc/net/ip_tables_names; then
    ip="$(iptables-save -t filter 2>/dev/null)"
    set -- $(printf '%s\n' "$ip" | ipt_input_eval)
    ev "iptables INPUT policy $1, rules $2, default drop $3, accept rules with a source address $4"
    { [ "$1" = DROP ] || [ "$2" -gt 0 ]; } && fw="${fw:+$fw, }iptables"
    if [ "$4" = 1 ] && [ "$3" = 1 ]; then src="${src:+$src, }iptables -s"; elif [ "$4" = 1 ]; then ev "iptables: source rules, but inbound is not dropped by default"; fi
  fi
  # ufw: its configuration alone does not show a loaded ruleset; the loaded rules are read above (root)
  if [ -r /etc/ufw/ufw.conf ] && grep -q '^ENABLED=yes' /etc/ufw/ufw.conf; then
    if [ "$IS_ROOT" != 1 ]; then ev "ufw: ENABLED=yes (the loaded ruleset needs root to read)"; fw="${fw:+$fw, }ufw"
    elif printf '%s\n%s\n' "$rs" "$ip" | grep -q 'ufw6\{0,1\}-user-input'; then ev "ufw: ENABLED=yes, ruleset loaded"; fw="${fw:+$fw, }ufw"
    else ev "ufw: ENABLED=yes in ufw.conf, but no loaded ufw ruleset was found"; fw="${fw:+$fw, }ufw (no loaded ruleset found)"; fi
  fi
  if proc_running firewalld; then
    local dz zf zt=""
    fw="${fw:+$fw, }firewalld"; ev "firewalld running"
    dz="$(conf /etc/firewalld/firewalld.conf | sed -n 's/^DefaultZone=//p' | tail -n1)"; dz="${dz:-public}"
    zf="/etc/firewalld/zones/$dz.xml"; [ -f "$zf" ] || zf="/usr/lib/firewalld/zones/$dz.xml"
    [ -r "$zf" ] && zt="$(head -c 1048576 "$zf" | tr '\n' ' ' | grep -Eo '<zone[^>]*target="[^"]*"' | sed -E 's/.*target="([^"]*)"/\1/')"
    ev "firewalld default zone $dz, target ${zt:-default}"
    for f in /etc/firewalld/zones/*.xml; do
      [ -f "$f" ] && [ -r "$f" ] || continue
      head -c 1048576 "$f" | fw_zone_accept_src || continue
      if [ -r "$zf" ] && [ "$zt" != ACCEPT ]; then src="${src:+$src, }firewalld source"; ev "$f: accepts specific source addresses"
      else ev "$f: source rules, but the default zone is not known to drop or reject"; fi
    done
  fi
  if [ -r /etc/hosts.deny ] && conf /etc/hosts.deny | grep -Eiq '^ALL[[:space:]]*:[[:space:]]*ALL'; then
    ev "hosts.deny: ALL:ALL"
    if [ -r /etc/hosts.allow ] && conf /etc/hosts.allow | awk -F: 'NF>=2 { c=$2; gsub(/[ \t]/,"",c); if (c!="" && toupper(c)!="ALL") f=1 } END{exit !f}'; then
      conf /etc/hosts.allow | head -n 20 | mask_prefix | ev_lines
      # TCP Wrapper only covers programs linked with libwrap; current OpenSSH builds are not
      if sshd_present && ! grep -aq 'libwrap' "$(command -v sshd || echo /usr/sbin/sshd)" 2>/dev/null; then
        ev "sshd is not built with TCP Wrapper (libwrap): hosts.allow does not restrict SSH"
        fw="${fw:+$fw, }TCP Wrapper (not applied to sshd)"
      else
        src="${src:+$src, }TCP Wrapper allow list"
      fi
    else
      fw="${fw:+$fw, }TCP Wrapper deny-all without allow entries"
    fi
  fi
  if [ -n "$src" ]; then res PASS "Access limited by source address: $src"; return; fi
  if [ "$IS_ROOT" != 1 ]; then res MANUAL "Firewall rules need root to read${fw:+ (found: $fw)}"; return; fi
  if [ -n "$fw" ]; then res MANUAL "Firewall present ($fw) but no source address restriction found; confirm allowed hosts"; return; fi
  case "$(detect_platform)" in
    ec2) res MANUAL "No host firewall; confirm the EC2 security group restricts addresses and ports" ;;
    container) res MANUAL "Container: restriction is applied by the host or orchestrator" ;;
    *) res FAIL "No host firewall or TCP Wrapper restriction found" ;;
  esac
}

# U-29: owner and mode of /etc/hosts.lpd
c_U-29() { check_file /etc/hosts.lpd 600 root; case $? in 0) res PASS "/etc/hosts.lpd root-owned, 600 or less" ;; 2) res PASS "/etc/hosts.lpd does not exist" ;; *) res FAIL "/etc/hosts.lpd exceeds root/600" ;; esac; }

# U-30: the umask that sessions start with (UMASK and USERGROUPS_ENAB in login.defs, pam_umask in the session stacks
# read with pam_lines, and whether its module applies USERGROUPS_ENAB), the umask that an interactive bash login shell ends with and the
# one that an interactive non-login shell started from it ends with (sh_startup: /etc/profile and the files it
# sources, then the system bashrc; conditions, octal and symbolic modes), and the umask lines of /etc/csh.cshrc and
# /etc/csh.login when csh or tcsh is installed
c_U-30() {
  local f v l ug pf pl="" pam="" pmask="" pug=0 pwhy=defs out st sm pv csh=""
  l="$(login_defs UMASK || true)"; ug="$(login_defs USERGROUPS_ENAB || true)"
  [ -n "$l" ] && ev "login.defs UMASK=$l"; [ -n "$ug" ] && ev "login.defs USERGROUPS_ENAB=$ug"
  # pam_umask in a session stack of the login services (sshd, login, su, cron through the common stacks)
  for pf in /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive /etc/pam.d/system-auth \
            /etc/pam.d/password-auth /etc/pam.d/postlogin /etc/pam.d/sshd /etc/pam.d/login /etc/pam.d/su /etc/pam.d/su-l; do
    pl="$(pam_lines "$pf" | cut -f2- | awk '{ t = $1; sub(/^-/, "", t) } t == "session" && /pam_umask\.so/' | head -n1)"
    [ -n "$pl" ] && { pam="$pf"; break; }
  done
  if [ -n "$pam" ]; then
    ev "$pam: $pl"
    pmask="$(arg_val "$pl" umask || true)"
    # pam_umask gives an account whose primary group is its user-private group the group bits of the owner (pug 1;
    # 2 when it is not known). The usergroups option does so in every build. A build that reads USERGROUPS_ENAB
    # (Debian and Ubuntu; the module file names it) also does so when it is yes, and its nousergroups option does
    # not turn that off; with umask= given, Linux-PAM 1.4 and older do not read USERGROUPS_ENAB, 1.5.3 does.
    case " $pl " in *" usergroups "*) pug=1; pwhy=option ;; esac
    if [ "$pug" = 0 ] && [ "$(printf '%s' "$ug" | tr 'A-Z' 'a-z')" = yes ]; then
      pug=2
      for f in /lib/security/pam_umask.so /lib/*/security/pam_umask.so /lib64/security/pam_umask.so \
               /usr/lib/security/pam_umask.so /usr/lib/*/security/pam_umask.so /usr/lib64/security/pam_umask.so; do
        [ -f "$f" ] || continue
        if grep -q USERGROUPS_ENAB "$f" 2>/dev/null; then pug=1; ev "$f reads USERGROUPS_ENAB"
        else pug=0; ev "$f does not read USERGROUPS_ENAB"; fi
        break
      done
      if [ "$pug" = 1 ] && [ -n "$pmask" ]; then
        pv="$(pkg_version libpam-modules)"; ev "libpam-modules ${pv:-version not known}"
        case "$pv" in 0.*|1.[0-4].*|1.[0-4]) pug=0 ;; 1.5.[3-9]*|1.5.[1-9][0-9]*|1.[6-9]*|[2-9]*) pug=1 ;; *) pug=2 ;; esac
      fi
    fi
  fi
  { command -v csh >/dev/null 2>&1 || command -v tcsh >/dev/null 2>&1; } && csh=1
  out="$( {
      if [ -n "$csh" ]; then
        for f in /etc/csh.cshrc /etc/csh.login; do
          [ -r "$f" ] || continue
          conf "$f" | sed -nE 's/^[[:space:]]*umask[[:space:]]+([0-7]{1,4})([[:space:]].*)?$/\1/p' | while IFS= read -r v; do
            printf 'csh\t%s\t%s\n' "$f" "$v"
          done
        done
      fi
      sh_startup
    } | awk -F'\t' -v l="$l" -v pam="$pam" -v pmask="$pmask" -v pug="$pug" -v pwhy="$pwhy" '
  function o3(s) { s = "000" s; return substr(s, length(s) - 2) }
  function ok(m) { return int(substr(m, 2, 1) / 2) % 2 == 1 && int(substr(m, 3, 1) / 2) % 2 == 1 }
  function bit(a, k) { return int(a / k) % 2 }
  # sym - mask m after the symbolic mode spec (who [ugoa], op [-+=], perms [rwx]); "?" when it cannot be read
  function sym(spec, m,   n, cl, i, j, k, w, op, p, a, need, r) {
    for (j = 1; j <= 3; j++) { a[j] = (m == "?") ? 0 : 7 - substr(m, j, 1); need[j] = 1 }
    n = split(spec, cl, ",")
    for (i = 1; i <= n; i++) {
      if (cl[i] !~ /^[ugoa]*[-+=][rwx]*$/) return "?"
      match(cl[i], /[-+=]/); w = substr(cl[i], 1, RSTART - 1); op = substr(cl[i], RSTART, 1); r = substr(cl[i], RSTART + 1)
      p = (index(r, "r") ? 4 : 0) + (index(r, "w") ? 2 : 0) + (index(r, "x") ? 1 : 0)
      if (w == "" || index(w, "a")) w = "ugo"
      for (j = 1; j <= 3; j++) {
        if (!index(w, substr("ugo", j, 1))) continue
        if (op == "=") { a[j] = p; need[j] = 0 }
        else for (k = 4; k >= 1; k = k / 2) if (bit(p, k)) a[j] += (op == "+") ? (bit(a[j], k) ? 0 : k) : (bit(a[j], k) ? -k : 0)
      }
    }
    if (m == "?" && need[1] + need[2] + need[3] > 0) return "?"
    return (7 - a[1]) "" (7 - a[2]) "" (7 - a[3])
  }
  # newv - mask that the umask arguments t give from mask m; "" when they only print it
  function newv(t, m,   nw, w, i) {
    nw = split(t, w, /[ \t]+/)
    for (i = 1; i <= nw; i++) {
      gsub(/^["\047]|["\047]$/, "", w[i])
      if (w[i] == "" || w[i] ~ /^-[Sp]+$/) continue
      if (w[i] ~ /^[0-7]+$/ && length(w[i]) <= 4) return o3(w[i])
      return m == "inherit" ? sym(w[i], "?") : sym(w[i], m)
    }
    return ""
  }
  function fixed(v, s, c) { nf++; XV[nf] = v; XS[nf] = s; XC[nf] = c }
  # the values of a shell: m is L (login) or N (non-login); NL marks a value that only non-login shells set
  function addv(m, v, c, s, nl,   k) { k = ++n[m]; V[m, k] = v; C[m, k] = c; S[m, k] = s; NL[m, k] = nl }
  function lbl(s) { return s == "@upg" ? us : "(" s ")" }
  function name(s, c) { return s (c == "some" ? ", some accounts" : "") }
  # put - a list of places without repeats; show - its first three and the number of the others
  function put(l, x) { return index(SUBSEP l SUBSEP, SUBSEP x SUBSEP) ? l : (l == "" ? x : l SUBSEP x) }
  function show(l,   n, a, i, r) { n = split(l, a, SUBSEP); r = a[1]; for (i = 2; i <= n && i <= 3; i++) r = r ", " a[i]; return r (n > 3 ? " and " (n - 3) " more" : "") }
  # stmt - one umask statement (t its arguments; "?" for a value that is not read) applied to the values of shell m
  function stmt(m, t, ap, where, nl,   a0, i, j) {
    a0 = (t == "?") ? "?" : newv(t, "inherit")
    if (a0 == "") return
    if (ap == "all") {
      if (m == "L" && a0 != "?") shl = 1
      if (a0 ~ /^[0-7]+$/ || a0 == "?") { n[m] = 0; addv(m, a0, 1, where, nl) }
      else for (i = 1; i <= n[m]; i++) { V[m, i] = newv(t, V[m, i]); S[m, i] = where; NL[m, i] = nl }
      return
    }
    if (ap == "maybe") for (i = 1; i <= n[m]; i++) C[m, i] = 0
    if (a0 ~ /^[0-7]+$/ || a0 == "?") addv(m, a0, ap == "some", name(where, ap), nl)
    else { j = n[m]; for (i = 1; i <= j; i++) addv(m, newv(t, V[m, i]), ap == "some", name(where, ap), nl) }
  }
  BEGIN {
    n["L"] = 0; n["N"] = 0; nf = 0; any = 0; ph = 0; shl = 0
    if (l ~ /^[0-7]+$/) { fixed(o3(l), "login.defs", 1); addv("L", o3(l), 1, "login.defs", 0); any = 1 } else addv("L", "inherit", 1, "-", 0)
    if (pam != "") {
      b = (pmask ~ /^[0-7]+$/) ? o3(pmask) : ((l ~ /^[0-7]+$/) ? o3(l) : "")
      if (pmask ~ /^[0-7]+$/) { fixed(b, "pam_umask umask= in " pam, 1); addv("L", b, 1, "pam_umask umask= in " pam, 0); any = 1 }
      if (pug > 0 && b != "") {
        u = substr(b, 1, 1) substr(b, 1, 1) substr(b, 3, 1)
        fixed(u, "@upg", pug == 1); addv("L", u, pug == 1, "@upg", 0); any = 1
      }
    }
  }
  $1 == "csh" { any = 1; fixed(o3($3), $2, 1); print "ev\t" $2 ": umask " $3; next }
  $2 == "file" { files = files " " $1; next }
  $2 == "phase" {
    # a non-login shell starts with the umask of the login shell that started it
    ph = 1; n["N"] = n["L"]
    for (i = 1; i <= n["L"]; i++) { V["N", i] = V["L", i]; C["N", i] = C["L", i]; S["N", i] = S["L", i]; NL["N", i] = 0 }
    next
  }
  $2 != "umask" && $2 != "cut" && !($2 == "dyn" && $5 ~ /umask/) { next }
  {
    where = $1 ":" $3; ap = $4; md = "LN"; any = 1
    if (index(ap, "/")) { md = substr(ap, index(ap, "/") + 1); ap = substr(ap, 1, index(ap, "/") - 1) }
    t = $5
    if ($2 == "cut") { t = "?"; where = where " (" $5 ")" }
    else if ($2 == "dyn") { t = "?"; where = where " (eval or another indirect form)" }
    nlo = (md == "N")
    print "ev\t" where ": umask " ($2 == "umask" ? $5 : "not read") (ap == "all" ? "" : " (conditional: " (ap == "some" ? "some accounts" : "condition not decided") ")") (nlo ? " (interactive non-login shells)" : "")
    if (!ph) { if (md != "N") stmt("L", t, ap, where, 0); next }
    if (md != "N") stmt("L", t, ap, where, 0)
    if (md != "L") stmt("N", t, ap, where, nlo)
  }
  END {
    print "files\t" files
    if (!any) { print "FAIL\tNo UMASK setting found"; exit }
    # the sessions that get the mask of pam_umask: also login shells unless a start-up file of the shell sets one
    us = "(for accounts with a user-private group in " (shl ? "sessions through PAM that read no shell start-up file: su without -, sftp, cron jobs, remote commands" : "every session through PAM, login shells included") "; pam_umask in " pam
    us = us (pwhy == "option" ? " with the usergroups option; remedy: remove that option)" : " with USERGROUPS_ENAB yes; remedy: USERGROUPS_ENAB no in /etc/login.defs)")
    if (pug == 2) us = substr(us, 1, length(us) - 1) ", if the module applies USERGROUPS_ENAB)"
    for (i = 1; i <= nf; i++) if (!ok(XV[i])) { if (XC[i]) badc = put(badc, XV[i] " " lbl(XS[i])); else badu = put(badu, XV[i] " " lbl(XS[i])) }
    for (i = 1; i <= n["L"]; i++) {
      v = V["L", i]
      if (v == "inherit" || S["L", i] == "@upg") continue
      if (v == "?") unk = put(unk, S["L", i])
      else if (!ok(v)) { if (C["L", i]) badc = put(badc, v " " lbl(S["L", i])); else badu = put(badu, v " " lbl(S["L", i])) }
      else if (index(good, " " v) == 0) good = good " " v
    }
    # a non-login shell adds only what the statements that run in non-login shells only set
    for (i = 1; i <= n["N"]; i++) {
      if (!NL["N", i]) continue
      v = V["N", i]
      if (v == "?") { if (!index(SUBSEP unk SUBSEP, SUBSEP S["N", i] SUBSEP)) nunk = put(nunk, S["N", i] " in interactive non-login shells") }
      else if (!ok(v)) { if (C["N", i]) nbadc = put(nbadc, v " " lbl(S["N", i])); else nbadu = put(nbadu, v " " lbl(S["N", i])) }
    }
    for (i = 1; i <= nf; i++) if (ok(XV[i]) && index(good, " " XV[i]) == 0) good = good " " XV[i]
    nl = "interactive non-login shells: "
    if (badc != "" || nbadc != "") {
      if (badc != "") m = "UMASK weaker than 022: " show(badc) (nbadc != "" ? "; " nl show(nbadc) : "")
      else m = "UMASK weaker than 022 in " nl show(nbadc)
      print "FAIL\t" m; exit
    }
    if (unk != "" || nunk != "") { print "MANUAL\tumask cannot be read at " show(unk (unk != "" && nunk != "" ? SUBSEP : "") nunk); exit }
    if (badu != "" || nbadu != "") {
      print "MANUAL\tumask depends on a condition: " show(badu) (badu != "" && nbadu != "" ? "; " : "") (nbadu != "" ? nl show(nbadu) : ""); exit
    }
    print "PASS\tUMASK settings are 022 or stricter:" good
  }')"
  sh_finish "$out" umask umask
  case "$sm" in *"some accounts"*|*"user-private group"*) ev "note: a weaker umask for accounts with a user-private group is a distribution convention; the check criterion is 022 for every account" ;; esac
  sm="$sm (per-user files not read)"
  case "$st" in PASS) res PASS "$sm" ;; FAIL) res FAIL "$sm" ;; *) res MANUAL "$sm" ;; esac
}
# U-31: owner and mode of the home directories of root and regular login accounts
c_U-31() {
  need_file /etc/passwd || return
  local bad="" n uid g h s
  while IFS=: read -r n uid g h s; do
    { [ "$uid" -ge "$UID_MIN" ] && [ "$uid" != 65534 ]; } || [ "$n" = root ] || continue
    is_login_shell "$s" || continue
    [ -d "$h" ] || continue
    ev "$(meta "$h")"
    [ "$(owner_of "$h")" = "$n" ] || bad="$bad $n:$h(owner)"
    other_writable "$h" && bad="$bad $n:$h(writable by others)"
  done < <(passwd_rows)
  [ -n "$bad" ] && { res FAIL "Home directory issues:$bad"; return; }
  res PASS "Home directories are owned by their account and not writable by others"
}

# U-32: home directory of each login account in /etc/passwd
c_U-32() {
  need_file /etc/passwd || return
  local bad="" n uid g h s
  while IFS=: read -r n uid g h s; do
    is_login_shell "$s" || continue
    [ -d "$h" ] || bad="$bad $n($h)"
  done < <(passwd_rows)
  [ -n "$bad" ] && { ev "login accounts without a home directory:$bad"; res FAIL "Login accounts point to a missing home directory"; return; }
  res PASS "Every login account has an existing home directory"
}

# U-33: hidden entries directly under system directories, apart from a list of known entries
c_U-33() {
  local d e list=""
  for d in / /tmp /var/tmp /dev/shm /dev /usr /bin /sbin /lib /etc /var; do
    [ -d "$d" ] || continue
    for e in "$d"/.[!.]* "$d"/..?*; do
      [ -e "$e" ] || continue
      case "$e" in
        /tmp/.X11-unix|/tmp/.ICE-unix|/tmp/.XIM-unix|/tmp/.font-unix|/tmp/.Test-unix|/tmp/.X[0-9]*-lock|/etc/.pwd.lock|/etc/.updated|/var/.updated|/etc/.java|/etc/.git|/etc/.gitignore|/etc/.etckeeper|/.dockerenv|/dev/.lxc|/dev/.udev|/dev/.mdadm|//.dockerenv|/.autorelabel|/etc/.resolv.conf.systemd-resolved.bak) continue ;;
      esac
      list="$list
$(meta "$e")"
    done
  done
  if [ -n "$list" ]; then printf '%s\n' "$list" | sed '/^$/d' | ev_lines; res MANUAL "Hidden entries in system locations; confirm each one"; return; fi
  res PASS "No unexpected hidden entries in system locations"
}

# U-34: finger units, processes, tcp/79 and inetd entries
c_U-34() { if svc_on "finger.socket cfingerd.service efingerd.service" "fingerd in.fingerd cfingerd efingerd" "tcp/79" || inetd_on finger; then res FAIL "Finger service is enabled"; else none_found "Finger service is not enabled"; fi; }

# ftp_conf_vsftpd / ftp_conf_proftpd - path of the first readable configuration file
ftp_conf_vsftpd() { for f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do [ -r "$f" ] && { echo "$f"; return; }; done; }
ftp_conf_proftpd() { for f in /etc/proftpd/proftpd.conf /etc/proftpd.conf; do [ -r "$f" ] && { echo "$f"; return; }; done; }
# vsftpd_on / proftpd_on - the server binary is installed and its unit or process is found
vsftpd_on() { [ -x /usr/sbin/vsftpd ] && svc_on "vsftpd.service" "vsftpd" ""; }
proftpd_on() { { [ -x /usr/sbin/proftpd ] || [ -x /usr/sbin/in.proftpd ]; } && svc_on "proftpd.service" "proftpd" ""; }
# ftp_on - any FTP server: vsftpd, proftpd, pure-ftpd (also tcp/21) or an inetd ftp entry
ftp_on() { vsftpd_on || proftpd_on || svc_on "pure-ftpd.service" "pure-ftpd" "tcp/21" || inetd_on ftp; }
# vs_opt KEY - vsftpd value of KEY in upper case (comments stripped)
vs_opt() { local f; f="$(ftp_conf_vsftpd)"; [ -n "$f" ] && conf "$f" | awk -F= -v k="$1" '$1==k {v=$2} END{print v}' | tr 'a-z' 'A-Z'; }
vs_conf_raw() { local f; f="$(ftp_conf_vsftpd)"; [ -n "$f" ] && grep -E "^$1=" "$f" | tail -n1 | cut -d= -f2-; }  # value as written (no comment stripping: banners may hold #)
# pro_conf - proftpd configuration and its conf.d files, comments stripped
pro_conf() { local f; f="$(ftp_conf_proftpd)"; [ -n "$f" ] || return; conf "$f"; for g in /etc/proftpd/conf.d/*.conf; do [ -r "$g" ] && conf "$g"; done; }

# U-35: vsftpd anonymous_enable, proftpd <Anonymous>, anonymous and ftp accounts in /etc/passwd, Samba guest
# settings in smb.conf, anonuid and anongid in /etc/exports
c_U-35() {
  local used=0 bad="" pwu=""
  if vsftpd_on; then used=1; v="$(vs_opt anonymous_enable)"; ev "vsftpd anonymous_enable=${v:-unset (default YES)}"; [ "$v" = NO ] || bad="$bad vsftpd-anonymous"; fi
  if ftp_on; then
    used=1
    # an "anonymous" account always opens anonymous FTP; the default (inetd) FTP server also uses "ftp"
    [ -r /etc/passwd ] || pwu=1
    awk -F: '$1=="anonymous" {f=1} END{exit !f}' /etc/passwd && bad="$bad account-anonymous"
    inetd_on ftp && awk -F: '$1=="ftp" {f=1} END{exit !f}' /etc/passwd && bad="$bad account-ftp(default FTP)"
  fi
  if proftpd_on; then used=1; pro_conf | grep -qi '^[[:space:]]*<Anonymous' && bad="$bad proftpd-<Anonymous>"; fi
  if [ -x /usr/sbin/smbd ] && svc_on "smbd.service smb.service" "smbd" ""; then
    used=1
    if conf /etc/samba/smb.conf 2>/dev/null | grep -Eiq '^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*yes'; then bad="$bad samba-guest"; fi
    conf /etc/samba/smb.conf 2>/dev/null | grep -Ei '^[[:space:]]*(\[|guest ok|public|map to guest)' | ev_lines
  fi
  if nfs_server_on; then used=1; conf /etc/exports 2>/dev/null | grep -Eq 'anon(uid|gid)' && bad="$bad nfs-anonuid"; fi
  [ "$used" = 0 ] && { none_na "No FTP, Samba or NFS sharing service"; return; }
  [ -n "$bad" ] && { res FAIL "Anonymous access allowed:$bad"; return; }
  [ -n "$pwu" ] && { res MANUAL "FTP runs but /etc/passwd is not readable (anonymous accounts not checked)"; return; }
  res PASS "Sharing services do not allow anonymous access"
}

# U-36: r-service state (rservices_on)
c_U-36() { if rservices_on; then res FAIL "r-services (rlogin, rsh, rexec) are enabled"; else none_found "r-services are not enabled"; fi; }

# U-37: owner and mode of the crontab and at commands, the cron and at configuration files and the spool files
c_U-37() {
  local bad="" f m o u
  for f in /usr/bin/crontab /usr/bin/at; do
    [ -e "$f" ] || continue
    ev "$(meta "$f")"
    [ "$(owner_of "$f")" = root ] || bad="$bad $f(owner)"
    mode_within "$f" 750 || bad="$bad $f(mode above 750 or SUID/SGID)"
  done
  for f in /etc/crontab /etc/cron.d/* /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny; do
    [ -f "$f" ] || continue
    ev "$(meta "$f")"
    [ "$(owner_of "$f")" = root ] || bad="$bad $f(owner)"
    mode_within "$f" 640 || bad="$bad $f(mode)"
  done
  # user crontabs (Debian crontabs/<user>, RHEL cron/<user>): owner root or that user
  for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
    [ -f "$f" ] || continue   # crontabs/, atjobs/ and atspool/ are directories
    ev "$(meta "$f")"; o="$(owner_of "$f")"; u="${f##*/}"
    { [ "$o" = root ] || [ "$o" = "$u" ]; } || bad="$bad $f(owner)"
    mode_within "$f" 640 || bad="$bad $f(mode)"
  done
  # at jobs belong to the submitting user; only the mode is checked
  for f in /var/spool/at/* /var/spool/cron/atjobs/*; do
    [ -f "$f" ] || continue
    ev "$(meta "$f")"; mode_within "$f" 750 || bad="$bad $f(mode)"
  done
  [ -n "$bad" ] && { res FAIL "cron/at permissions exceed the baseline:$bad"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "Commands and system files are restricted; user crontabs and at jobs need root to read"; return; }
  res PASS "cron and at commands and files are restricted"
}

# U-38: echo, discard, daytime and chargen units, ports and inetd entries
c_U-38() {
  if svc_on "echo.socket discard.socket daytime.socket chargen.socket" "" "tcp/7 udp/7 tcp/9 udp/9 tcp/13 udp/13 tcp/19 udp/19" || inetd_on echo discard daytime chargen; then
    res FAIL "echo, discard, daytime or chargen is enabled"; else none_found "DoS-prone simple services are not enabled"; fi
}

# nfs_server_on - NFS server unit, nfsd or rpc.mountd process, or tcp/2049
nfs_server_on() { svc_on "nfs-server.service nfs-kernel-server.service nfs.service" "nfsd rpc.mountd" "tcp/2049"; }
# U-39: NFS server state; /etc/exports lines as evidence
c_U-39() {
  if nfs_server_on; then conf /etc/exports 2>/dev/null | head -n 30 | mask_prefix | ev_lines; res MANUAL "NFS server is running; confirm it is needed"; return; fi
  none_found "NFS server is not running"
}

# U-40: owner, mode and export lines of /etc/exports
c_U-40() {
  if ! nfs_server_on && [ -z "$(conf /etc/exports 2>/dev/null)" ]; then none_na "NFS server is not in use"; return; fi
  local bad=""
  check_file /etc/exports 644 root || bad="$bad /etc/exports(owner or mode)"
  conf /etc/exports 2>/dev/null | mask_prefix | ev_lines
  if conf /etc/exports 2>/dev/null | awk '{ for (i=2;i<=NF;i++) if ($i ~ /^\*/ || $i ~ /^\(/) f=1; if (NF==1) f=1 } END{exit !f}'; then bad="$bad export open to every host"; fi
  conf /etc/exports 2>/dev/null | grep -q no_root_squash && bad="$bad no_root_squash"
  [ -n "$bad" ] && { res FAIL "NFS access control weak:$bad"; return; }
  res PASS "NFS exports are limited to named hosts"
}

# U-41: autofs unit and automount process
c_U-41() { if svc_on "autofs.service" "automount" ""; then res FAIL "automount (autofs) is enabled"; else res PASS "automount is not enabled"; fi; }

# U-42: legacy RPC daemons, rpcbind and rpc.statd; NFS server state and NFS mounts in /proc/mounts
c_U-42() {
  local legacy="rpc.cmsd rpc.ttdbserverd sadmind rpc.rusersd rpc.walld rpc.sprayd rpc.rstatd rpc.nisd rpc.rexd rpc.pcnfsd rpc.ypupdated rpc.rquotad kcms_server cachefsd"
  if svc_on "" "$legacy" "" || inetd_on rusersd walld sprayd rstatd rexd ttdbserverd cmsd; then res FAIL "Legacy RPC services are running"; return; fi
  local nfs=""; { nfs_server_on || grep -q nfs /proc/mounts 2>/dev/null; } && nfs=1
  # rpcbind and rpc.statd (NFS locking) are needed while NFS is in use
  if svc_on "rpcbind.service rpcbind.socket rpc-statd.service" "rpcbind rpc.statd" "tcp/111"; then
    if [ -n "$nfs" ]; then res MANUAL "rpcbind or rpc.statd runs with NFS in use; confirm they are required"; return; fi
    res FAIL "rpcbind or rpc.statd is running without NFS"; return
  fi
  none_found "No unnecessary RPC service"
}

# U-43: NIS units and processes
c_U-43() { if svc_on "ypserv.service ypbind.service ypxfrd.service yppasswdd.service" "ypserv ypbind ypxfrd rpc.yppasswdd rpc.ypupdated" ""; then res FAIL "NIS is enabled"; else res PASS "NIS is not enabled"; fi; }

# U-44: tftp, talk and ntalk units, processes, ports and inetd entries
c_U-44() {
  if svc_on "tftp.socket tftpd-hpa.service tftp.service talk.socket ntalk.socket" "in.tftpd tftpd talkd in.talkd in.ntalkd" "udp/69 udp/517 udp/518" || inetd_on tftp talk ntalk; then
    res FAIL "tftp, talk or ntalk is enabled"; else none_found "tftp and talk are not enabled"; fi
}

mta() { # prints postfix / sendmail / exim when running or enabled, unknown when only tcp/25 listens
  if svc_on "postfix.service" "master" "" && command -v postconf >/dev/null 2>&1; then echo postfix; return; fi
  if svc_on "sendmail.service" "sendmail" ""; then echo sendmail; return; fi
  if svc_on "exim4.service exim.service" "exim4 exim" ""; then echo exim; return; fi
  port_open tcp 25 && { echo unknown; return; }
}
# pf_smtpd PARAM - SERVICE<TAB>VALUE for each smtpd service of master.cf (a postscreen front end runs smtpd as a pass
# service): the value of the last -o PARAM=VALUE or -o { PARAM = VALUE } of that service, as written, or else the
# main.cf value (postconf -h); "main.cf<TAB>VALUE" when master.cf cannot be read or lists no smtpd service. master.cf is
# read as text from config_directory; postconf is only queried.
pf_smtpd() {
  local main dir out
  main="$(postconf -h "$1" 2>/dev/null)"; dir="$(postconf -h config_directory 2>/dev/null)"
  out="$(conf "${dir:-/etc/postfix}/master.cf" | awk -v p="$1" '
    function entry(e,   n, w, i, j, o, nm, v, f) {
      n = split(e, w, /[ \t]+/); if (w[8] != "smtpd") return; f = 0
      for (i = 9; i <= n; i++) {
        if (w[i] == "-o") { i++; o = w[i] } else if (substr(w[i], 1, 2) == "-o") o = substr(w[i], 3); else continue
        if (substr(o, 1, 1) == "{") { for (j = i + 1; j <= n && o !~ /\}$/; j++) o = o " " w[j]; i = j - 1; sub(/^\{[ ]*/, "", o); sub(/[ ]*\}$/, "", o) }
        nm = o; sub(/[ ]*=.*$/, "", nm); v = o; sub(/^[^=]*=[ ]*/, "", v)
        if (nm == p && index(o, "=")) { val = v; f = 1 }
      }
      print w[1] "/" w[2] "\t" (f ? "o" : "m") "\t" val
    }
    /^[ \t]/ { cur = cur " " $0; next }
    { if (cur != "") entry(cur); cur = $0 }
    END { if (cur != "") entry(cur) }')"
  [ -n "$out" ] || { printf 'main.cf\t%s\n' "$main"; return; }
  printf '%s\n' "$out" | while IFS=$'\t' read -r s k v; do if [ "$k" = o ]; then printf '%s\t%s\n' "$s" "$v"; else printf '%s\t%s\n' "$s" "$main"; fi; done
}
# U-45: mail service package version; pending security updates in the apt simulation (Debian family)
c_U-45() {
  local m; m="$(mta)"
  [ -z "$m" ] && { res NA "No mail service"; return; }
  local pkg; case "$m" in postfix) pkg=postfix ;; sendmail) pkg=sendmail-bin ;; exim) pkg=exim4-daemon-light ;; *) pkg="" ;; esac
  ev "mail service: $m ${pkg:+version $(pkg_version "$pkg" || pkg_version "$m")}"
  # without a known package the pending-update match would be empty (and match every package)
  [ -n "$pkg" ] || { res MANUAL "Mail service on port 25 could not be identified; compare its version with the vendor's release"; return; }
  if [ "$OS_FAMILY" = debian ] && [ -n "$(apt_sim)" ]; then
    local p; p="$(security_pending "^($m|$pkg)([:=]|$)")"
    [ -n "$p" ] && { ev "$p"; res FAIL "Security update pending for the mail service"; return; }
    apt_lists_current || { res MANUAL "No mail service update pending in the package lists, but the lists are missing or older than 30 days; check with the package manager"; return; }
    res PASS "No security update pending for the mail service"; return
  fi
  res MANUAL "Compare the mail service version with the vendor's current release"
}

# U-46: sendmail PrivacyOptions restrictqrun in sendmail.cf; mode of postsuper or exiqgrep
c_U-46() {
  local m; m="$(mta)"
  case "$m" in
    "") res NA "No mail service" ;;
    sendmail) if grep -Eq '^O PrivacyOptions=.*restrictqrun' /etc/mail/sendmail.cf 2>/dev/null; then res PASS "sendmail restrictqrun is set"; else res FAIL "sendmail PrivacyOptions lacks restrictqrun"; fi ;;
    postfix) ev "$(meta /usr/sbin/postsuper)"; m="$(mode_of /usr/sbin/postsuper)"
      if [ -n "$m" ] && [ $(( 8#$m & 8#001 )) -eq 0 ]; then res PASS "postsuper is not executable by others"; else res FAIL "postsuper is executable by others"; fi ;;
    exim) ev "$(meta /usr/sbin/exiqgrep)"; m="$(mode_of /usr/sbin/exiqgrep)"
      if [ -z "$m" ]; then res MANUAL "exiqgrep was not found; check who can run the mail queue"
      elif [ $(( 8#$m & 8#001 )) -eq 0 ]; then res PASS "exiqgrep is not executable by others"; else res FAIL "exiqgrep is executable by others"; fi ;;
    *) res MANUAL "Unrecognized mail service on port 25" ;;
  esac
}

# U-47: postfix relay restrictions and mynetworks (postconf); sendmail promiscuous_relay in sendmail.mc or .cf
c_U-47() {
  local m; m="$(mta)"
  case "$m" in
    "") res NA "No mail service" ;;
    postfix) local r; r="$(postconf -h smtpd_relay_restrictions smtpd_recipient_restrictions 2>/dev/null | tr '\n' ' ')"
      ev "smtpd restrictions: $r"; ev "mynetworks: $(postconf -h mynetworks 2>/dev/null)"
      if postconf -h mynetworks 2>/dev/null | grep -Eq '(^|[ ,])0\.0\.0\.0/0'; then res FAIL "mynetworks allows every address"
      elif printf '%s' "$r" | grep -Eq '(reject|defer)_unauth_destination'; then res PASS "Relay limited by reject_unauth_destination"
      else res FAIL "No unauthorized relay restriction"; fi ;;
    sendmail) if grep -Ev '^[[:space:]]*dnl' /etc/mail/sendmail.mc 2>/dev/null | grep -q promiscuous_relay || grep -Ev '^[[:space:]]*#' /etc/mail/sendmail.cf 2>/dev/null | grep -q promiscuous_relay; then
        res FAIL "sendmail promiscuous_relay is set"; else res MANUAL "Review /etc/mail/access relay rules"; fi ;;
    *) res MANUAL "Review relay restrictions of the mail service" ;;
  esac
}

# U-48: postfix disable_vrfy_command of every smtpd service, master.cf -o overrides included (pf_smtpd); sendmail
# PrivacyOptions in sendmail.cf
c_U-48() {
  local m; m="$(mta)"
  case "$m" in
    "") res NA "No mail service" ;;
    postfix) local s v bad=""
      while IFS=$'\t' read -r s v; do ev "$s: disable_vrfy_command=$v"; [ "$v" = yes ] || bad="$bad $s"; done < <(pf_smtpd disable_vrfy_command)
      if [ -z "$bad" ]; then res PASS "VRFY disabled for every smtpd service (postfix has no EXPN)"; else res FAIL "VRFY is enabled:$bad"; fi ;;
    sendmail) local p; p="$(grep -E '^O PrivacyOptions=' /etc/mail/sendmail.cf 2>/dev/null)"; ev "${p:-PrivacyOptions unset}"
      if printf '%s' "$p" | grep -q goaway || { printf '%s' "$p" | grep -q noexpn && printf '%s' "$p" | grep -q novrfy; }; then res PASS "noexpn and novrfy are set"; else res FAIL "noexpn or novrfy missing"; fi ;;
    *) res MANUAL "Review EXPN and VRFY settings of the mail service" ;;
  esac
}

# dns_on - BIND unit or named process
dns_on() { svc_on "named.service bind9.service" "named" ""; }
# named_conf - BIND configuration with include files followed (depth 3); comments removed
named_conf() {
  local seen="" queue="/etc/named.conf /etc/bind/named.conf" next f i d=0
  while [ -n "$queue" ] && [ "$d" -le 3 ]; do
    next=""
    for f in $queue; do
      case " $seen " in *" $f "*) continue ;; esac; seen="$seen $f"
      [ -r "$f" ] || continue
      conf "$f" | sed 's://.*$::'
      for i in $(conf "$f" | sed -nE 's/^[[:space:]]*include[[:space:]]+"([^"]+)".*/\1/p'); do next="$next $i"; done
    done
    queue="$next"; d=$((d+1))
  done
}
# U-49: BIND package version; pending security updates in the apt simulation (Debian family)
c_U-49() {
  dns_on || { res NA "No DNS service"; return; }
  ev "bind version: $(pkg_version bind9 || pkg_version bind)"
  if [ "$OS_FAMILY" = debian ] && [ -n "$(apt_sim)" ]; then
    local p; p="$(security_pending '^bind9')"
    [ -n "$p" ] && { ev "$p"; res FAIL "Security update pending for BIND"; return; }
    apt_lists_current || { res MANUAL "No BIND update pending in the package lists, but the lists are missing or older than 30 days; check with the package manager"; return; }
    res PASS "No security update pending for BIND"; return
  fi
  res MANUAL "Compare the BIND version with the ISC security matrix"
}
# U-50: allow-transfer in the BIND configuration (named_conf)
c_U-50() {
  dns_on || { res NA "No DNS service"; return; }
  local t; t="$(named_conf | tr '\n' ' ' | grep -oE 'allow-transfer[[:space:]]*\{[^}]*\}' )"
  ev "${t:-allow-transfer not set}"
  [ -z "$t" ] && { res FAIL "allow-transfer is not set"; return; }
  printf '%s' "$t" | grep -Eq '(^|[^A-Za-z0-9_-])any([^A-Za-z0-9_-]|$)' && { res FAIL "Zone transfer allowed to any host"; return; }
  res PASS "Zone transfer limited to named hosts"
}
# U-51: allow-update in the BIND configuration (named_conf)
c_U-51() {
  dns_on || { res NA "No DNS service"; return; }
  local u nc f; nc="$(named_conf)"; u="$(printf '%s\n' "$nc" | tr '\n' ' ' | grep -oE 'allow-update[[:space:]]*\{[^}]*\}')"
  ev "${u:-allow-update not set (default none)}"
  printf '%s' "$u" | grep -Eq '(^|[^A-Za-z0-9_-])any([^A-Za-z0-9_-]|$)' && { res FAIL "Dynamic update allowed from any host"; return; }
  for f in /etc/named.conf /etc/bind/named.conf; do [ -e "$f" ] && [ ! -r "$f" ] && { ev "$f: not readable"; nc=""; }; done
  [ -n "$nc" ] || { res MANUAL "DNS service runs but its configuration is not readable"; return; }
  res PASS "Dynamic update disabled or restricted"
}

# U-52: Telnet units, processes, tcp/23 and inetd entries
c_U-52() { if svc_on "telnet.socket telnetd.service" "in.telnetd telnetd" "tcp/23" || inetd_on telnet; then res FAIL "Telnet is enabled"; else none_found "Telnet is not enabled"; fi; }

# U-53: vsftpd banner: the file of banner_file when it is set (it replaces ftpd_banner), else ftpd_banner; proftpd
# ServerIdent
c_U-53() {
  if vsftpd_on; then
    local b bf txt; b="$(vs_conf_raw ftpd_banner)"; bf="$(vs_conf_raw banner_file)"
    ev "vsftpd ftpd_banner: ${b:-unset}"; ev "vsftpd banner_file: ${bf:-unset}"
    if [ -n "$bf" ]; then
      [ -n "$b" ] && ev "banner_file is set: vsftpd shows that file, not ftpd_banner"
      # vsftpd refuses every connection (500 OOPS) when it cannot read banner_file: the same MANUAL as U-62
      if [ -f "$bf" ] && [ -r "$bf" ] && ! sys_path "$bf"; then txt="$(head -c 2000 "$bf")"
      else res MANUAL "vsftpd banner_file $bf is not readable here; vsftpd refuses every connection while it cannot read that file; review the configuration"; return; fi
    elif [ -n "$b" ]; then txt="$b"
    else res FAIL "vsftpd shows its default banner"; return; fi
    if printf '%s' "$txt" | grep -Eiq 'vsftpd|ftpd|version|[0-9]+\.[0-9]+'; then res FAIL "vsftpd banner shows a service name or version${bf:+ (banner_file $bf)}"
    else res PASS "vsftpd banner does not show the service name or version${bf:+ (banner_file $bf)}"; fi; return; fi
  if proftpd_on; then local s; s="$(pro_conf | grep -i '^[[:space:]]*ServerIdent' | tail -n1)"; ev "${s:-ServerIdent unset}"
    if printf '%s' "$s" | grep -Eiq 'ServerIdent[[:space:]]+(off|on[[:space:]]+".+")'; then res PASS "proftpd banner does not show the version"; else res FAIL "proftpd shows its default banner"; fi; return; fi
  if ftp_on; then res MANUAL "Review the banner of the running FTP service"; return; fi
  none_na "No FTP service"
}

# U-54: vsftpd ssl_enable; proftpd TLSEngine and TLSRequired
c_U-54() {
  if vsftpd_on; then local s; s="$(vs_opt ssl_enable)"; ev "vsftpd ssl_enable=${s:-NO}"
    if [ "$s" = YES ]; then res PASS "vsftpd requires TLS (FTPS)"; else res FAIL "vsftpd runs without TLS"; fi; return; fi
  if proftpd_on; then
    if pro_conf | grep -Eiq '^[[:space:]]*TLSEngine[[:space:]]+on' && pro_conf | grep -Eiq '^[[:space:]]*TLSRequired[[:space:]]+on'; then res PASS "proftpd requires TLS"; else res FAIL "proftpd runs without required TLS"; fi; return; fi
  if ftp_on; then res FAIL "Unencrypted FTP service is enabled"; return; fi
  none_found "No FTP service"
}

# U-55: shell of the ftp, ftpuser and anonymous accounts in /etc/passwd
c_U-55() {
  ftp_on || { none_na "No FTP service"; return; }
  need_file /etc/passwd || return
  local bad=""
  while IFS=: read -r n uid g h s; do case "$n" in ftp|ftpuser|anonymous) is_login_shell "$s" && bad="$bad $n($s)" ;; esac; done < <(passwd_rows)
  [ -n "$bad" ] && { ev "FTP accounts with a login shell:$bad"; res FAIL "FTP accounts have a login shell"; return; }
  res PASS "FTP accounts use a non-login shell"
}

# U-56: owner and mode of the ftpusers and user_list files; vsftpd tcp_wrappers and userlist options with
# hosts.allow; proftpd Allow and Deny rules
c_U-56() {
  local f perm=""
  for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers /etc/vsftpd.user_list /etc/vsftpd/user_list; do
    [ -e "$f" ] || continue
    check_file "$f" 640 root || perm="$perm $f"
  done
  if vsftpd_on; then
    local tw ul ud; tw="$(vs_opt tcp_wrappers)"; ul="$(vs_opt userlist_enable)"; ud="$(vs_opt userlist_deny)"
    ev "vsftpd tcp_wrappers=${tw:-NO} userlist_enable=${ul:-NO} userlist_deny=${ud:-YES}"
    [ -n "$perm" ] && { res FAIL "FTP user list files exceed root/640:$perm"; return; }
    if [ "$tw" = YES ] && conf /etc/hosts.allow 2>/dev/null | grep -qi vsftpd; then res PASS "vsftpd access limited by TCP Wrapper"; return; fi
    if [ "$ul" = YES ] && [ "$ud" = NO ]; then res PASS "vsftpd allows only listed users"; return; fi
    if [ "$ul" = YES ]; then res PASS "vsftpd denies the users in its user list"; return; fi
    res FAIL "vsftpd has no address or user access control"; return
  fi
  if proftpd_on; then
    [ -n "$perm" ] && { res FAIL "FTP user list files exceed root/640:$perm"; return; }
    if pro_conf | grep -Eiq '^[[:space:]]*(Allow|Deny)[[:space:]]+from'; then res PASS "proftpd uses Allow/Deny rules"; else res FAIL "proftpd has no Allow/Deny rules"; fi; return; fi
  if ftp_on; then res MANUAL "Review access control of the running FTP service"; return; fi
  none_na "No FTP service"
}

# U-57: root in the ftpusers and vsftpd user_list files; proftpd RootLogin
c_U-57() {
  if vsftpd_on; then
    local f ok=""
    for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers; do [ -r "$f" ] && { ev "$(meta "$f")"; conf "$f" | grep -qx root && ok="$f"; }; done
    if [ "$(vs_opt userlist_enable)" = YES ] && [ "$(vs_opt userlist_deny)" != NO ]; then for f in /etc/vsftpd.user_list /etc/vsftpd/user_list; do [ -r "$f" ] && conf "$f" | grep -qx root && ok="$f"; done; fi
    if [ -n "$ok" ]; then res PASS "root is denied in $ok"; else res FAIL "root is not listed as denied for FTP"; fi; return
  fi
  if proftpd_on; then if pro_conf | grep -Eiq '^[[:space:]]*RootLogin[[:space:]]+on'; then res FAIL "proftpd RootLogin on"; else res PASS "proftpd denies root (RootLogin off by default)"; fi; return; fi
  if ftp_on; then res MANUAL "Review root login on the running FTP service"; return; fi
  none_na "No FTP service"
}

# snmp_on - snmpd unit, process or udp/161; snmp_lines - snmpd.conf and snmpd.conf.d, comments stripped
snmp_on() { svc_on "snmpd.service" "snmpd" "udp/161"; }
snmp_lines() { local f; for f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf; do [ -r "$f" ] && conf "$f"; done; }
# U-58: snmpd unit, process and udp/161
c_U-58() { if snmp_on; then res FAIL "SNMP service is running; if it is needed, see U-59 to U-61"; else none_found "SNMP service is not running"; fi; }
# U-59: community and v3 user lines of the snmpd configuration
c_U-59() {
  snmp_on || { none_na "No SNMP service"; return; }
  local v12; v12="$(snmp_lines | grep -Eic '^[[:space:]]*(rocommunity6?|rwcommunity6?|com2sec6?)[[:space:]]')"
  ev "v1/v2c community lines: $v12"; ev "v3 user lines: $(snmp_lines | grep -Eic '^[[:space:]]*(rouser|rwuser|createUser)')"
  [ "$v12" -gt 0 ] && { res FAIL "SNMP v1/v2c communities are configured"; return; }
  local f unread=""; for f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf; do [ -e "$f" ] && [ ! -r "$f" ] && unread="$unread $f"; done
  [ -n "$unread" ] && { ev "not readable:$unread"; res MANUAL "SNMP service runs but its configuration is not readable"; return; }
  [ -n "$(snmp_lines)" ] || { res MANUAL "SNMP service runs but no configuration lines were read"; return; }
  res PASS "Only SNMP v3 users are configured"
}
# U-60: community strings of the snmpd configuration (the evidence holds counts only, never a value)
c_U-60() {
  snmp_on || { none_na "No SNMP service"; return; }
  local weak=0 i=0 dflt=0 c
  for c in $(snmp_lines | awk 'tolower($1) ~ /^r[ow]community6?$/ {print $2} tolower($1) ~ /^com2sec6?$/ {print $4}'); do
    i=$((i+1))
    case "$c" in public|private) weak=1; dflt=$((dflt+1)); continue ;; esac
    if printf '%s' "$c" | grep -q '[^A-Za-z0-9]'; then [ ${#c} -ge 8 ] && printf '%s' "$c" | grep -q '[A-Za-z]' && printf '%s' "$c" | grep -q '[0-9]' || weak=1
    else [ ${#c} -ge 10 ] && printf '%s' "$c" | grep -q '[A-Za-z]' && printf '%s' "$c" | grep -q '[0-9]' || weak=1; fi
  done
  ev "community strings configured: $i (values not recorded); default names (public/private): $dflt"
  [ "$i" = 0 ] && { res MANUAL "SNMP v3 only: confirm that the v3 passwords match the complexity rule (not collected)"; return; }
  [ "$weak" = 1 ] && { res FAIL "Weak or default SNMP community string"; return; }
  res PASS "Community strings match the complexity rule"
}
# U-61: source field of the community lines of the snmpd configuration
c_U-61() {
  snmp_on || { none_na "No SNMP service"; return; }
  local open; open="$(snmp_lines | awk 'tolower($1) ~ /^r[ow]community6?$/ && (NF<3 || $3=="default") {c++} tolower($1) ~ /^com2sec6?$/ && $3=="default" {c++} END{print c+0}')"
  local total; total="$(snmp_lines | grep -Eic '^[[:space:]]*(rocommunity6?|rwcommunity6?|com2sec6?)[[:space:]]')"
  ev "community entries without a source restriction: $open of $total"
  [ "$total" = 0 ] && { res MANUAL "SNMP v3 only: review view-based access control"; return; }
  [ "$open" -gt 0 ] && { res FAIL "SNMP communities accept every source address"; return; }
  res PASS "SNMP communities are limited to source addresses"
}

# warning_text FILE - status 0 when FILE holds a warning word (English or Korean), 1 when it does not, 2 when FILE is
# not read: not a readable regular file, or a path under /proc, /sys or /dev (sys_path), where a read can block
warning_text() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  head -c 1048576 "$1" 2>/dev/null | grep -Eiq '(authori[sz]ed|unauthori[sz]ed|warning|prohibited|monitor|legal|허가|경고|금지)'
}
# U-62: /etc/issue, /etc/issue.net and /etc/motd; sshd Banner, also in Match blocks (sshd_match_lines); vsftpd banner
# (banner_file replaces ftpd_banner); postfix smtpd_banner of every smtpd service (pf_smtpd); SMTP and DNS banner
# settings
c_U-62() {
  local miss="" f ok="" unsure="" rc
  for f in /etc/issue /etc/issue.net /etc/motd; do [ -s "$f" ] && { ev "$(meta "$f")"; warning_text "$f" && ok=1; }; done
  [ -n "$ok" ] || miss="$miss server(issue/motd)"
  if ssh_in_use; then local b; b="$(sshd_opt Banner)"; ev "sshd Banner=${b:-none}"
    case "$b" in ''|none) miss="$miss ssh" ;;
      *) warning_text "$b"; rc=$?
         case "$rc" in 0) ;; 2) unsure="${unsure:-sshd Banner $b is not read}" ;; *) miss="$miss ssh(banner text)" ;; esac ;;
    esac
    # a Match block that sets Banner replaces it for the connections it applies to
    local file ln crit txt mb
    while IFS=$'\t' read -r file ln crit txt; do
      # an Include that was not read: a Match block in it could set Banner
      [ "$crit" = "!" ] && { ev "$file:$ln: $txt"; unsure="${unsure:-sshd Include at $file:$ln is not read ($txt)}"; continue; }
      case "${txt%%[[:space:]=]*}" in [Bb][Aa][Nn][Nn][Ee][Rr]) ;; *) continue ;; esac
      mb="$(printf '%s' "${txt#*[[:space:]=]}" | sed 's/^[[:space:]=]*//; s/[[:space:]]*$//')"; ev "$file:$ln: Match $crit: Banner $mb"
      case "$mb" in ''|[Nn][Oo][Nn][Ee]) miss="$miss ssh(Match $file:$ln)" ;;
        *) warning_text "$mb"; rc=$?
           case "$rc" in 0) ;; 2) unsure="${unsure:-sshd Banner $mb at $file:$ln is not read}" ;; *) miss="$miss ssh(Match $file:$ln banner text)" ;; esac ;;
      esac
    done < <(sshd_match_lines /etc/ssh/sshd_config)
  fi
  if svc_on "telnet.socket" "in.telnetd telnetd" "tcp/23" || inetd_on telnet; then
    { [ -s /etc/issue.net ] && warning_text /etc/issue.net; } || miss="$miss telnet(issue.net)"
  fi
  if vsftpd_on; then
    local vb vf; vb="$(vs_conf_raw ftpd_banner)"; vf="$(vs_conf_raw banner_file)"
    # vsftpd refuses every connection (500 OOPS) when it cannot read banner_file: the same MANUAL as U-53
    if [ -n "$vf" ]; then ev "vsftpd banner_file=$vf (replaces ftpd_banner)"
      if [ -f "$vf" ] && [ -r "$vf" ] && ! sys_path "$vf"; then [ -s "$vf" ] || miss="$miss ftp(banner_file)"
      else unsure="${unsure:-vsftpd banner_file $vf is not readable here; vsftpd refuses every connection while it cannot read that file}"; fi
    else [ -n "$vb" ] || miss="$miss ftp"; fi
  fi
  if proftpd_on; then pro_conf | grep -Eiq '^[[:space:]]*(DisplayLogin|DisplayConnect|ServerIdent[[:space:]]+on[[:space:]]+")' || miss="$miss ftp(proftpd)"; fi
  case "$(mta)" in
    postfix) local ps sb; while IFS=$'\t' read -r ps sb; do ev "postfix $ps: smtpd_banner=$sb"; printf '%s' "$sb" | grep -q 'mail_name' && miss="$miss smtp($ps)"; done < <(pf_smtpd smtpd_banner) ;;
    sendmail) grep -Eq '^O SmtpGreetingMessage=' /etc/mail/sendmail.cf 2>/dev/null && ! grep -E '^O SmtpGreetingMessage=' /etc/mail/sendmail.cf | grep -q '\$v' || miss="$miss smtp(sendmail)" ;;
    exim) grep -rEq '^[[:space:]]*smtp_banner[[:space:]]*=' /etc/exim4 /etc/exim 2>/dev/null || miss="$miss smtp(exim)" ;;
  esac
  if dns_on; then named_conf | grep -q 'version[[:space:]]*"' || miss="$miss dns(version string)"; fi
  [ -n "$miss" ] && { res FAIL "Login warning missing:$miss"; return; }
  [ -n "$unsure" ] && { res MANUAL "$unsure; review the configuration"; return; }
  svc_unsure && return
  res PASS "Login warnings are set for the server and running services"
}

# U-63: owner and mode of /etc/sudoers and /etc/sudoers.d entries; count of NOPASSWD lines (root)
c_U-63() {
  [ -e /etc/sudoers ] || { res NA "sudo is not installed"; return; }
  local rc; check_file /etc/sudoers 640 root; rc=$?
  for f in /etc/sudoers.d/*; do [ -f "$f" ] && ev "$(meta "$f")"; done
  if [ "$IS_ROOT" = 1 ]; then ev "NOPASSWD entries: $(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | sed 's/#.*//' | grep -c NOPASSWD)"; fi
  [ "$rc" = 0 ] && { res PASS "/etc/sudoers root-owned, 640 or less"; return; }
  res FAIL "/etc/sudoers owner or mode exceeds root/640"
}

# last day of security updates available without a paid subscription: os_id version YYYY-MM-DD (as of 2026-10)
# Ubuntu standard support (ESM needs Ubuntu Pro), Debian LTS (same archive, no subscription),
# RHEL and rebuilds maintenance support (ELS excluded), Amazon Linux end of support
EOS_TABLE='ubuntu 14.04 2019-04-30
ubuntu 16.04 2021-04-30
ubuntu 18.04 2023-05-31
ubuntu 20.04 2025-05-31
ubuntu 22.04 2027-05-31
ubuntu 24.04 2029-05-31
debian 9 2022-06-30
debian 10 2024-06-30
debian 11 2026-08-31
debian 12 2028-06-30
debian 13 2030-06-30
rhel 7 2024-06-30
rhel 8 2029-05-31
rhel 9 2032-05-31
rhel 10 2035-05-31
centos 7 2024-06-30
centos 8 2021-12-31
rocky 8 2029-05-31
rocky 9 2032-05-31
almalinux 8 2029-05-31
almalinux 9 2032-05-31
amzn 2 2026-06-30
amzn 2023 2029-06-30'

# U-64: /etc/os-release against EOS_TABLE, Ubuntu Pro status, kernels in /boot, the reboot-required flag;
# Debian family: package list age, apt history, unattended-upgrades and the apt simulation; rpm: last install
c_U-64() {
  local fails="" today eos key
  today="$(date -u +%Y-%m-%d)"
  key="$OS_VERSION"; case "$OS_ID" in rhel|centos|rocky|almalinux) key="${OS_VERSION%%.*}" ;; debian) key="${OS_VERSION%%.*}" ;; esac
  eos="$(printf '%s\n' "$EOS_TABLE" | awk -v i="$OS_ID" -v v="$key" '$1==i && $2==v {print $3}')"
  ev "OS: $OS_NAME (kernel $(uname -r))"
  if [ -n "$eos" ]; then
    ev "standard security support ends: $eos"
    if [[ "$eos" < "$today" ]]; then
      local esm=""
      if [ "$OS_ID" = ubuntu ] && [ -r /var/lib/ubuntu-advantage/status.json ] && grep -q '"attached": *true' /var/lib/ubuntu-advantage/status.json; then esm=1; ev "Ubuntu Pro attached (expanded security maintenance)"; fi
      [ -z "$esm" ] && fails="$fails; OS past end of standard support ($eos) without extended support"
    fi
  else
    ev "end of support date not in the built-in table for $OS_ID $OS_VERSION"
  fi
  # kernel newer than the running one is installed (reboot pending)
  local newest; newest="$(ls /boot/vmlinuz-* 2>/dev/null | sed 's:/boot/vmlinuz-::' | sort -V | tail -n1)"
  [ -n "$newest" ] && ev "newest installed kernel: $newest"
  if [ -e /var/run/reboot-required ] || [ -e /run/reboot-required ]; then ev "reboot-required flag present"; fails="$fails; reboot pending to load installed updates"
  elif [ -n "$newest" ] && [ "$newest" != "$(uname -r)" ] && [ "$(detect_platform)" != container ]; then
    [ "$(printf '%s\n%s\n' "$newest" "$(uname -r)" | sort -V | tail -n1)" = "$newest" ] && { ev "running kernel is older than the newest installed kernel"; fails="$fails; running kernel older than installed kernel"; }
  fi
  if [ "$OS_FAMILY" = debian ]; then
    local lists="" age=""
    if age="$(apt_lists_age)"; then lists=1; ev "package lists refreshed $age days ago"; else age=""; ev "package lists never refreshed"; fi
    [ -r /var/log/apt/history.log ] && ev "last package change: $(grep '^Start-Date' /var/log/apt/history.log | tail -n1 | cut -d' ' -f2-)"
    local auto; auto="$(cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null | grep -o 'Unattended-Upgrade "[0-9]*"' | grep -o '[0-9]*')"; ev "unattended-upgrades: ${auto:-not configured}"
    if [ -n "$(apt_sim)" ]; then
      local sp; sp="$(security_pending)"
      local n; n="$(printf '%s\n' "$sp" | sed '/^$/d' | wc -l)"
      if [ -n "$lists" ]; then ev "security updates pending: $n"; else ev "security updates pending: unknown (no package lists)"; fi
      printf '%s\n' "$sp" | sed '/^$/d' | head -n 60 | ev_lines
      [ "$n" -gt 0 ] && fails="$fails; $n security updates pending"
    else
      ev "pending updates unknown (simulation unavailable)"
    fi
    [ -n "$fails" ] && { res FAIL "${fails#; }"; return; }
    [ -n "$eos" ] || { res MANUAL "End of support date of $OS_ID $OS_VERSION is not in the built-in table; confirm the OS is supported"; return; }
    [ -n "$(apt_sim)" ] || { res MANUAL "Pending updates could not be simulated; check them with the package manager"; return; }
    [ -z "$age" ] && { res MANUAL "Package lists were never refreshed; pending updates are unknown"; return; }
    [ "$age" -gt 30 ] && { res MANUAL "Package lists are $age days old; pending updates may be missed"; return; }
    res PASS "Supported OS and no pending security update; confirm the patch policy"; return
  fi
  if command -v rpm >/dev/null 2>&1; then ev "last package install: $(rpm_ro -qa --last 2>/dev/null | head -n1)"; fi
  [ -n "$fails" ] && { res FAIL "${fails#; }"; return; }
  [ -n "$eos" ] || { res MANUAL "End of support date of $OS_ID $OS_VERSION is not in the built-in table; confirm the OS is supported"; return; }
  res MANUAL "Supported OS; check pending security errata with the package manager"
}

# U-65: time synchronization processes and units, server lines of chrony, ntp and timesyncd configuration,
# the timesyncd synchronized marker
c_U-65() {
  local d="" running="" servers="" sync="" f u l
  proc_running chronyd && running=chrony; proc_running ntpd && running="${running:+$running }ntpd"; proc_running systemd-timesyn && running="${running:+$running }timesyncd"
  for u in chrony.service chronyd.service ntp.service ntpd.service ntpsec.service systemd-timesyncd.service; do [ -n "$(unit_state "$u")" ] && d="${d:+$d }$u"; done
  ev "time sync daemon running: ${running:-none}; units active or enabled: ${d:-none}"
  for f in /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony/conf.d/*.conf /etc/chrony/sources.d/*.sources /etc/ntp.conf /etc/ntpsec/ntp.conf; do
    [ -r "$f" ] || continue
    conf "$f" | grep -E '^(server|pool|peer)[[:space:]]' | while IFS= read -r l; do printf '%s: %s\n' "$f" "$l"; done > "$WORK_DIR/u65.tmp"
    [ -s "$WORK_DIR/u65.tmp" ] && { servers=1; ev_lines < "$WORK_DIR/u65.tmp"; }
  done
  rm -f "$WORK_DIR/u65.tmp"
  for f in /etc/systemd/timesyncd.conf /etc/systemd/timesyncd.conf.d/*.conf; do
    [ -r "$f" ] || continue
    conf "$f" | grep -E '^NTP=.' | while IFS= read -r l; do printf '%s: %s\n' "$f" "$l"; done | ev_lines
    conf "$f" | grep -Eq '^NTP=.' && servers=1
  done
  # the marker file of systemd-timesyncd; timedatectl is not called (it would start systemd-timedated over D-Bus)
  case " $running " in *" timesyncd "*) if [ -e /run/systemd/timesync/synchronized ]; then sync=yes; fi; ev "timesyncd synchronized marker: ${sync:-absent}" ;; esac
  if [ -n "$running" ]; then
    [ "$sync" = yes ] && { res PASS "Clock synchronized ($running)"; return; }
    [ -n "$servers" ] && { res PASS "Time synchronization running ($running) with configured servers"; return; }
    res MANUAL "Time synchronization runs ($running), but neither its sync state nor its servers are known"; return
  fi
  [ -n "$d" ] && { res MANUAL "Time synchronization is enabled ($d) but not running"; return; }
  [ "$(detect_platform)" = container ] && { res MANUAL "Container: the host clock applies"; return; }
  res FAIL "No time synchronization service"
}

# Configuration of rsyslog and syslog-ng as the daemons read it (U-66): only the files that the main file includes.

# rs_stream FILE - the statements of FILE and of the files that its $IncludeConfig and include(file=...) statements
# name, in the order rsyslog reads them (an included file where the include stands; globs by glob_list, a directory
# as all files in it; comments removed, a statement continued over several lines inside parentheses joined). Prints
# "F<TAB>FILE" for each file read, "L<TAB>FILE<TAB>LINE<TAB>STATEMENT" for each statement and "M<TAB>FILE:LINE<TAB>WHY"
# for an include that is not read (a relative path, more than 64 files, a path under /proc, /sys or /dev, depth over
# 4). Each file is read once and 64 files at most; regular files only, the first MiB.
rs_stream() { local rs_seen="" rs_n=0; rs_walk "$1" 0; }
# rs_walk FILE DEPTH - one file of rs_stream (uses rs_seen and rs_n of rs_stream)
rs_walk() {
  local f="$1" d="$2" ln st p g h gl rc
  local re1='^[[:space:]]*\$[Ii][Nn][Cc][Ll][Uu][Dd][Ee][Cc][Oo][Nn][Ff][Ii][Gg][[:space:]]+([^[:space:]]+)'
  local re2='^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]*\(.*[[:space:](]?[Ff][Ii][Ll][Ee][[:space:]]*=[[:space:]]*"([^"]+)"'
  case "$rs_seen" in *$'\n'"$f"$'\n'*) return 0 ;; esac
  [ -f "$f" ] && [ -r "$f" ] || return 0
  rs_seen="${rs_seen:-$'\n'}$f"$'\n'; rs_n=$((rs_n + 1))
  printf 'F\t%s\n' "$f"
  while IFS=$'\t' read -r ln st; do
    printf 'L\t%s\t%s\t%s\n' "$f" "$ln" "$st"
    if [[ $st =~ $re1 ]] || [[ $st =~ $re2 ]]; then p="${BASH_REMATCH[1]}"; else continue; fi
    case "$p" in */) p="${p}*" ;; esac
    if [ "$d" -ge 4 ]; then printf 'M\t%s:%s\tincludes nest deeper than 4 files\n' "$f" "$ln"; continue; fi
    gl="$(glob_list "$p" 64)"; rc=$?
    case "$rc" in
      1) printf 'M\t%s:%s\t%s is a relative path\n' "$f" "$ln" "$p"; continue ;;
      2) printf 'M\t%s:%s\t%s names more than 64 files\n' "$f" "$ln" "$p"; continue ;;
      3) printf 'M\t%s:%s\t%s is under /proc, /sys or /dev\n' "$f" "$ln" "$p"; continue ;;
    esac
    while IFS= read -r g; do
      [ -n "$g" ] || continue
      if [ -d "$g" ]; then
        h="$(glob_list "$g/*" 64)" || { printf 'M\t%s:%s\tthe directory %s holds more than 64 files\n' "$f" "$ln" "$g"; continue; }
      else h="$g"; fi
      while IFS= read -r g; do
        [ -n "$g" ] || continue
        if [ "$rs_n" -ge 64 ]; then printf 'M\t%s:%s\tmore than 64 files are included\n' "$f" "$ln"; break 2; fi
        rs_walk "$g" $((d + 1))
      done <<< "$h"
    done <<< "$gl"
  done < <(head -c 1048576 "$f" 2>/dev/null | tr '\t' ' ' | sed 's/[[:space:]]*#.*$//' | join_stmts -n)
}

# rs_auth - reads the L records of rs_stream (FILE<TAB>LINE<TAB>STATEMENT after the record type) in reading order.
# Prints "log<TAB>FILE:LINE" for a rule of the main rule set whose selector, read as rsyslog reads a selector list from
# left to right, leaves facility authpriv (by name or *) or auth (named) at priority info (login records are info
# messages), with an action other than discard, when no earlier unconditional rule discards those messages; and
# "filter<TAB>FILE:LINE" for what is not decided here: a script or property filter that names auth, authpriv or sshd,
# a rule inside an if block or after a conditional discard of those messages, and a rule in a rule set that an input
# or a call names. A rule in a rule set that nothing names never receives messages and does not count. Selector
# semantics: fac.pri adds pri and every higher priority, fac.=pri adds pri, fac.!pri removes pri and every higher
# priority, fac.!=pri removes pri, fac.none removes all; a later positive selector adds and never removes.
rs_auth() {
  awk -F'\t' '
    function pnum(p) {
      if (p == "*") return 8; if (p == "debug") return 7; if (p == "info") return 6; if (p == "notice") return 5
      if (p == "warning" || p == "warn") return 4; if (p == "err" || p == "error") return 3; if (p == "crit") return 2
      if (p == "alert") return 1; if (p == "emerg" || p == "panic") return 0; if (p == "none") return -1
      return -2
    }
    # sel - reads the selector list s into the info bits IA (authpriv) and IU (auth) and NU (auth named); 0 when it is
    # not a selector list
    function sel(s,   n, part, i, fl, pr, ign, one, v, m, fa, j, nb) {
      IA = 0; IU = 0; NU = 0
      n = split(s, part, ";")
      for (i = 1; i <= n; i++) {
        if (part[i] !~ /^[a-z0-9*,]+\.(!=|=!|!|=)?[a-z*]+$/) return 0
        fl = part[i]; sub(/\..*$/, "", fl); pr = part[i]; sub(/^[^.]*\./, "", pr)
        ign = index(pr, "!") > 0; one = index(pr, "=") > 0; gsub(/[!=]/, "", pr); v = pnum(pr)
        if (v == -2) return 0
        if (v == -1) nb = 0; else if (one) nb = (v == 6) ? !ign : -1; else nb = (v >= 6) ? !ign : -1
        m = split(fl, fa, ",")
        for (j = 1; j <= m; j++) {
          if (nb < 0) continue
          if (fa[j] == "authpriv" || fa[j] == "*") IA = nb
          if (fa[j] == "auth" || fa[j] == "security" || fa[j] == "*") IU = nb
          if ((fa[j] == "auth" || fa[j] == "security") && nb) NU = 1
        }
      }
      return 1
    }
    function quote(t,   i, c, q, o) {
      o = ""; q = 0
      for (i = 1; i <= length(t); i++) { c = substr(t, i, 1); if (c == "\\" && q) { i++; continue } if (c == "\"") q = !q; else if (!q && (c == "{" || c == "}")) o = o c }
      return o
    }
    function inrs(   i) { if (rsleg != "") return 1; for (i = 1; i <= sd; i++) if (stk[i] ~ /^R/) return 1; return 0 }
    function rsname(   i) { if (rsleg != "") return rsleg; for (i = sd; i >= 1; i--) if (stk[i] ~ /^R/) return substr(stk[i], 2); return "" }
    function inif(   i) { for (i = 1; i <= sd; i++) if (stk[i] == "I") return 1; return 0 }
    { nr++; W[nr] = $1 ":" $2; T[nr] = $3 }
    END {
      # rule sets that an input, a call or a legacy binding names
      for (r = 1; r <= nr; r++) {
        low = tolower(T[r])
        while (match(low, /ruleset[ \t]*=[ \t]*"[^"]*"/)) { x = substr(low, RSTART, RLENGTH); sub(/^[^"]*"/, "", x); sub(/"$/, "", x); if (low !~ /^[ \t]*ruleset[ \t]*\(/) used[x] = 1; low = substr(low, RSTART + RLENGTH) }
        low = tolower(T[r])
        if (match(low, /^[ \t]*call[ \t]+[^ \t]+/)) { x = substr(low, RSTART, RLENGTH); sub(/^[ \t]*call[ \t]+/, "", x); used[x] = 1 }
        if (match(low, /^[ \t]*\$[a-z]*(bindruleset|defaultruleset)[ \t]+[^ \t]+/)) { x = low; sub(/^[ \t]*\$[a-z]+[ \t]+/, "", x); sub(/[ \t].*$/, "", x); used[x] = 1 }
      }
      sd = 0; rsleg = ""; sa = 0; su = 0; cs = 0; lia = 0; liu = 0; lnu = 0
      for (r = 1; r <= nr; r++) {
        t = T[r]; sub(/^[ \t]+/, "", t); low = tolower(t); w = W[r]
        if (match(low, /^\$ruleset[ \t]+[^ \t]+/)) { x = low; sub(/^\$ruleset[ \t]+/, "", x); sub(/[ \t].*$/, "", x); rsleg = (x == "rsyslog_defaultruleset") ? "" : x; continue }
        # blocks: ruleset(...) { }, if ... then { }, other { }
        br = quote(t); kind = (low ~ /^ruleset[ \t]*\(/) ? "R" : ((low ~ /^(if[ \t(]|else|\})/) ? "I" : "B")
        if (kind == "R") { x = low; if (match(x, /name[ \t]*=[ \t]*"[^"]*"/)) { x = substr(x, RSTART, RLENGTH); sub(/^[^"]*"/, "", x); sub(/"$/, "", x) } else x = "?"; kind = "R" x }
        # a { on its own line opens the block of the ruleset( ) or if statement before it
        if (low ~ /^\{/ && pend != "") kind = pend
        pend = (index(br, "{") == 0 && kind != "B" && low !~ /^\}/) ? kind : ""
        for (i = 1; i <= length(br); i++) { if (substr(br, i, 1) == "{") stk[++sd] = kind; else if (sd > 0) sd-- }
        if (low ~ /^(\$|module|input|global|template|include|main_queue|ruleset|parser|timezone|lookup_table|set[ \t]|unset[ \t]|call[ \t]|reset[ \t]|stop|\}|\{)/) continue
        if (low ~ /^(if[ \t(]|:)/ || low ~ /prifilt[ \t]*\(|\$syslogfacility/) {
          if (low ~ /auth|sshd/) { print "filter\t" w; if (low ~ /(stop|~|omdiscard)/) cs = 1 }
          continue
        }
        # a rule: SELECTOR ACTION, or & ACTION with the selector of the rule before it
        if (substr(low, 1, 1) == "&") { act = substr(low, 2); ok = lok; ia = lia; iu = liu; nu = lnu }
        else { s = low; sub(/[ \t].*$/, "", s); act = substr(low, length(s) + 1); ok = sel(s); ia = IA; iu = IU; nu = NU; lok = ok; lia = ia; liu = iu; lnu = nu }
        sub(/^[ \t]+/, "", act)
        if (!ok || act == "") continue
        disc = (act == "~" || act == "stop" || act ~ /omdiscard/)
        if (disc) {
          if (inrs()) continue
          if (inif()) { if (ia || iu) cs = 1; continue }
          if (ia) sa = 1; if (iu) su = 1
          continue
        }
        hit = (ia && !sa) || (iu && nu && !su)
        if (!hit) continue
        if (inrs()) { x = rsname(); if (x in used) print "filter\t" w; continue }
        if (inif() || cs) { print "filter\t" w; continue }
        print "log\t" w
      }
    }'
}

# ng_files - "F<TAB>FILE" for /etc/syslog-ng/syslog-ng.conf and the files that its @include lines name (relative to
# /etc/syslog-ng, globs by glob_list, a directory as all files in it), and "M<TAB>FILE<TAB>WHY" for an include that is
# not read (more than 64 files, a path under /proc, /sys or /dev, more than 64 include lines)
ng_files() {
  local f=/etc/syslog-ng/syslog-ng.conf p g gl h rc n=0
  [ -f "$f" ] && [ -r "$f" ] || return 0
  printf 'F\t%s\n' "$f"
  while IFS= read -r p; do
    n=$((n + 1)); [ "$n" -le 64 ] || { printf 'M\t%s\tmore than 64 include lines\n' "$f"; break; }
    case "$p" in /*) ;; *) p="/etc/syslog-ng/$p" ;; esac
    gl="$(glob_list "$p" 64)"; rc=$?
    case "$rc" in
      2) printf 'M\t%s\t%s names more than 64 files\n' "$f" "$p"; continue ;;
      3) printf 'M\t%s\t%s is under /proc, /sys or /dev\n' "$f" "$p"; continue ;;
    esac
    while IFS= read -r g; do
      [ -n "$g" ] || continue
      if [ -d "$g" ]; then h="$(glob_list "$g/*" 64)" || { printf 'M\t%s\tthe directory %s holds more than 64 files\n' "$f" "$g"; continue; }
      else h="$g"; fi
      while IFS= read -r g; do [ -f "$g" ] && printf 'F\t%s\n' "$g"; done <<< "$h"
    done <<< "$gl"
  done < <(conf "$f" | sed -nE 's/^[[:space:]]*@include[[:space:]]+"([^"]+)".*/\1/p')
}

# ng_auth - reads syslog-ng configuration as FILE:LINE<TAB>TEXT lines; prints "log" when a log path takes the messages
# of facility auth or authpriv at priority info from a local source: a source with system(), unix-dgram(),
# unix-stream() or systemd-journal(), and either no filter, a filter whose facility() names auth or authpriv (not after
# "not"), or an inline filter of that kind, and no level() or priority() in that filter that leaves out info. Prints
# "manual<TAB>FILE:LINE" when that cannot be decided here: a source that is not defined in the text read, a log path
# without a source, a level() or priority() that is not read, a negated one, or more text than is read (1 MiB, 1024
# blocks). A log path with network sources only does not count.
ng_auth() {
  awk -F'\t' '
    length(txt) > 1048576 || np >= 65536 { trunc = 1; next }
    { x = substr($0, length($1) + 2); gsub(/\t/, " ", x); np++; off[np] = length(txt) + 1; at[np] = $1; txt = txt " " x }
    function where(o,   i) { for (i = np; i >= 1; i--) if (off[i] <= o) return at[i]; return at[1] }
    function lnum(x) {
      if (x == "emerg" || x == "panic") return 0; if (x == "alert") return 1; if (x == "crit") return 2
      if (x == "err" || x == "error") return 3; if (x == "warning" || x == "warn") return 4; if (x == "notice") return 5
      if (x == "info") return 6; if (x == "debug") return 7; return -1
    }
    # info_in - 1 when the level() or priority() lists of b include info, 0 when they do not, -1 when not read here
    function info_in(b,   r, a, n, i, x, y, lo, hi, got) {
      got = -2
      while (match(b, /(level|priority)[ ]*\([^)]*\)/)) {
        r = substr(b, 1, RSTART - 1); x = substr(b, RSTART, RLENGTH); b = substr(b, RSTART + RLENGTH)
        if (r ~ /not[ ]*\(?[ ]*$/) return -1
        sub(/^[^(]*\(/, "", x); sub(/\)$/, "", x); gsub(/,/, " ", x); n = split(x, a, /[ ]+/); hit = 0
        for (i = 1; i <= n; i++) {
          if (a[i] == "") continue
          if (index(a[i], "..")) { y = a[i]; sub(/\.\..*$/, "", y); lo = lnum(y); y = a[i]; sub(/^.*\.\./, "", y); hi = lnum(y)
            if (lo < 0 || hi < 0) return -1; if ((lo <= 6 && 6 <= hi) || (hi <= 6 && 6 <= lo)) hit = 1 }
          else { lo = lnum(a[i]); if (lo < 0) return -1; if (lo == 6) hit = 1 }
        }
        if (got == -2 || hit == 0) got = hit
      }
      return got == -2 ? 1 : got
    }
    function posfac(b,   r) {
      while (match(b, /facility[ ]*\([^)]*\)/)) {
        r = substr(b, 1, RSTART - 1)
        if (substr(b, RSTART, RLENGTH) ~ /auth/ && r !~ /not[ ]*$/ && r !~ /not[ ]*\([ ]*$/) return 1
        b = substr(b, RSTART + RLENGTH)
      }
      return 0
    }
    # body - the text between the brace at offset o and its closing brace
    function body(s, o,   i, dep, c) {
      dep = 1
      for (i = o + 1; i <= length(s) && dep > 0; i++) { c = substr(s, i, 1); if (c == "{") dep++; else if (c == "}") dep-- }
      bend = i; return substr(s, o + 1, i - o - 2)
    }
    END {
      s = txt; nb = 0
      while (match(s, /(^|[^A-Za-z0-9_])(filter|source)[ ]+[A-Za-z0-9_]+[ ]*\{/) && ++nb <= 1024) {
        o = RSTART + RLENGTH - 1; h = substr(s, RSTART, RLENGTH); b = body(s, o); s = substr(s, bend)
        nm = h; sub(/^[^A-Za-z]*(filter|source)[ ]+/, "", nm); sub(/[ {].*$/, "", nm)
        if (h ~ /filter[ ]+[A-Za-z0-9_]+[ ]*\{$/) { fb[nm] = b; if (posfac(b)) pos[nm] = 1 }
        else { src[nm] = 1; if (b ~ /(system|unix-dgram|unix-stream|systemd-journal|systemd_journal)[ ]*\(/) loc[nm] = 1 }
      }
      s = txt; base = 0; man = ""; nb = 0
      while (match(s, /(^|[^A-Za-z0-9_])log[ ]*\{/) && ++nb <= 1024) {
        o = RSTART + RLENGTH - 1; w = where(base + o); b = body(s, o); base += bend - 1; s = substr(s, bend)
        # sources: named, or inline
        lo = 0; un = 0; ns = 0; x = b
        while (match(x, /source[ ]*\([ ]*[A-Za-z0-9_]+[ ]*\)/)) { y = substr(x, RSTART, RLENGTH); x = substr(x, RSTART + RLENGTH); sub(/^source[ ]*\([ ]*/, "", y); sub(/[ )].*$/, "", y); ns++; if (!(y in src)) un = 1; else if (y in loc) lo = 1 }
        if (b ~ /source[ ]*\{/) { ns++; if (b ~ /(system|unix-dgram|unix-stream|systemd-journal|systemd_journal)[ ]*\(/) lo = 1; else un = 1 }
        if (!lo) { if ((un || ns == 0) && man == "") man = w; continue }
        # filters: none (every message), a named filter, or an inline filter
        if (b !~ /filter/) { print "log"; exit }
        fl = ""; ok = 0
        if (match(b, /filter[ ]*\{/)) { y = substr(b, RSTART); if (posfac(y)) { ok = 1; fl = y } }
        x = b
        while (!ok && match(x, /filter[ ]*\([ ]*[A-Za-z0-9_]+[ ]*\)/)) {
          y = substr(x, RSTART, RLENGTH); x = substr(x, RSTART + RLENGTH); sub(/^filter[ ]*\([ ]*/, "", y); sub(/[ )].*$/, "", y)
          if (y in pos) { ok = 1; fl = fb[y] }
        }
        if (!ok) continue
        r = info_in(fl " " b)
        if (r == 1) { print "log"; exit }
        if (r < 0 && man == "") man = w
      }
      if (man == "" && (trunc || nb > 1024)) man = at[np] " (more text than is read here)"
      if (man != "") print "manual\t" man
    }'
}
# U-66: syslog processes and units; rsyslog and syslog-ng rules (redacted) of the files that the main file includes
# (rs_stream, ng_files) and whether a rule logs authentication messages (rs_auth, ng_auth); journald Storage=
c_U-66() {
  local active="" rules
  proc_running rsyslogd && active=rsyslog; proc_running syslog-ng && active="${active:+$active }syslog-ng"
  [ -n "$active" ] || { [ -n "$(unit_state rsyslog.service)" ] && active="rsyslog(enabled)"; }
  # statements continued over several lines are joined first, so that their parameters are filtered and redacted whole
  # only the files that rsyslog.conf includes are read; a file under /etc/rsyslog.d that no include names is not
  local rss rsf="" rsm="" f lines; rss="$(rs_stream /etc/rsyslog.conf)"
  rsf="$(printf '%s\n' "$rss" | sed -n 's/^F\t//p')"; rsm="$(printf '%s\n' "$rss" | sed -n 's/^M\t//p' | head -n1)"
  [ -n "$rsf" ] && ev "rsyslog files read: $(printf '%s\n' "$rsf" | tr '\n' ' ')"
  [ -n "$rsm" ] && ev "rsyslog include not read: ${rsm/$'\t'/: }"
  for f in /etc/rsyslog.d/*.conf; do [ -f "$f" ] && ! printf '%s\n' "$rsf" | grep -qxF -- "$f" && ev "$f: not included by rsyslog.conf, not counted"; done
  lines="$(printf '%s\n' "$rss" | sed -n 's/^L\t//p')"
  rules="$(printf '%s\n' "$lines" | cut -f3- | grep -Ev '^[[:space:]]*(\$|module|input|global|template|include)' )"
  printf '%s\n' "$rules" | sed '/^$/d' | head -n 30 | redact | ev_lines
  local ng="" ngf="" ngm="" nga=""
  if [ -r /etc/syslog-ng/syslog-ng.conf ]; then
    ngf="$(ng_files)"; ngm="$(printf '%s\n' "$ngf" | sed -n 's/^M\t//p' | head -n1)"
    [ -n "$ngm" ] && ev "syslog-ng include not read: ${ngm/$'\t'/: }"
    # FILE:LINE<TAB>TEXT, comments and blank lines removed
    ng="$(printf '%s\n' "$ngf" | sed -n 's/^F\t//p' | while IFS= read -r f; do
      [ -f "$f" ] && [ -r "$f" ] && head -c 1048576 "$f" 2>/dev/null | awk -v f="$f" '{ sub(/[ \t]*#.*$/, "") } /[^ \t]/ { print f ":" NR "\t" $0 }'
    done)"
    printf '%s\n' "$ng" | cut -f2- | grep -E 'facility\(|filter|log[[:space:]]*\{' | head -n 20 | redact | ev_lines
  fi
  # journald Storage= from journald.conf, then the drop-ins in file name order over /etc, /run and /usr/lib (a name in
  # an earlier directory hides the same name in a later one), as systemd reads them; the last value wins. auto keeps
  # logs when /var/log/journal exists
  local jp="" js d g jn="" jl=""
  for d in /etc/systemd/journald.conf.d /run/systemd/journald.conf.d /usr/local/lib/systemd/journald.conf.d /usr/lib/systemd/journald.conf.d /lib/systemd/journald.conf.d; do
    for g in "$d"/*.conf; do
      [ -f "$g" ] || continue
      case " $jn " in *" ${g##*/} "*) continue ;; esac
      jn="$jn ${g##*/}"; jl="$jl${g##*/}"$'\t'"$g"$'\n'
    done
  done
  js="$( { conf /etc/systemd/journald.conf; printf '%s' "$jl" | sort -t "$(printf '\t')" -k1,1 | cut -f2 | while IFS= read -r f; do conf "$f"; done; } 2>/dev/null | sed -n 's/^[[:space:]]*Storage[[:space:]]*=[[:space:]]*//p' | tail -n1)"
  case "$js" in persistent) jp=1 ;; ''|auto) [ -d /var/log/journal ] && jp=1 ;; esac
  ev "journald Storage=${js:-auto (default)}, persistent: ${jp:-no}"
  if [ -n "$active" ]; then
    local authlog="" au fl
    au="$(printf '%s\n' "$lines" | rs_auth)"
    case "$active" in *rsyslog*) printf '%s\n' "$au" | grep -q '^log' && { authlog=1; ev "rule that logs authentication messages: $(printf '%s\n' "$au" | sed -n 's/^log\t//p' | head -n1)"; } ;; esac
    case "$active" in *syslog-ng*) nga="$(printf '%s\n' "$ng" | ng_auth)"; [ "$nga" = log ] && authlog=1 ;; esac
    if [ -z "$authlog" ]; then
      fl="$(printf '%s\n' "$au" | sed -n 's/^filter\t//p' | head -n1)"
      case "$active" in *rsyslog*)
        [ -n "$fl" ] && { res MANUAL "Authentication logging depends on a filter, an if block or a rule set at $fl; review it"; return; }
        [ -n "$rsm" ] && { res MANUAL "An rsyslog include is not read (${rsm/$'\t'/: }); review the rules it names"; return; } ;;
      esac
      case "$active" in *syslog-ng*)
        case "$nga" in manual*) res MANUAL "syslog-ng authentication logging depends on a source or level filter at ${nga#manual$'\t'}; review it"; return ;; esac
        [ -n "$ngm" ] && { res MANUAL "A syslog-ng include is not read (${ngm/$'\t'/: }); review the rules it names"; return; } ;;
      esac
      res FAIL "syslog runs but no rule logs authentication messages (authpriv, or auth by name)"; return
    fi
    res PASS "System logging is active ($active) with authentication logging; confirm the logging policy"; return
  fi
  [ -n "$jp" ] && { res PASS "journald keeps persistent logs; confirm the logging policy"; return; }
  [ "$(detect_platform)" = container ] && { res MANUAL "Container: logging is collected by the runtime"; return; }
  res FAIL "No active system logging"
}

# acl_state PATH - "acl" when PATH (a symbolic link is followed) has access ACL entries beyond the owner, group and
# other entries of its mode, "none" when it has none, "unknown" when this is not read. getfacl when installed (a named
# user or group entry, or a mask), else the character that ls -lLd prints after the mode ("+" for an ACL or another
# alternate access method); GNU ls reports an ACL read error only on stderr, so any stderr output is "unknown"
acl_state() {
  local o
  if command -v getfacl >/dev/null 2>&1; then
    o="$(getfacl -c -a -- "$1" 2>/dev/null)" && [ -n "$o" ] || { echo unknown; return; }
    if printf '%s\n' "$o" | grep -Eq '^(user|group):[^:]+:|^mask:'; then echo acl; else echo none; fi
    return
  fi
  o="$(LC_ALL=C ls -lLd -- "$1" 2>&1)" || { echo unknown; return; }
  case "$o" in *$'\n'*) echo unknown; return ;; esac
  case "${o:10:1}" in +) echo acl ;; ' '|.) echo none ;; *) echo unknown ;; esac
}
# nss_module NAME - the glibc NSS module of source NAME (libnss_NAME.so.2) is in a library directory or in the ld.so
# cache; also true when the cache is not read (ldconfig missing), so that a module is never taken as absent unread
nss_module() {
  local f
  for f in /lib/libnss_"$1".so.2 /lib64/libnss_"$1".so.2 /usr/lib/libnss_"$1".so.2 /usr/lib64/libnss_"$1".so.2 \
           /lib/*/libnss_"$1".so.2 /usr/lib/*/libnss_"$1".so.2; do [ -e "$f" ] && return 0; done
  command -v ldconfig >/dev/null 2>&1 || return 0
  ldconfig -p 2>/dev/null | grep -q "libnss_$1\.so\.2 "
}
# nss_unlisted [FILE] - the first source of the passwd, group and initgroups lines of FILE (default /etc/nsswitch.conf)
# whose accounts and groups getent may not list, as "DATABASE: SOURCE"; nothing when every source is files, systemd
# (local records: getent lists its accounts and groups, and a group looked up by name carries the members it merges)
# or a source whose module is not installed (nss_module; glibc skips such a source). Action items in brackets are not
# sources. "FILE is not readable" or "DATABASE: no line in FILE" when the file or its passwd or group line is missing
nss_unlisted() {
  local f="${1:-/etc/nsswitch.conf}" db s
  local -a srcs
  [ -f "$f" ] && [ -r "$f" ] || { echo "$f is not readable"; return; }
  for db in passwd group initgroups; do
    s="$(head -c 1048576 "$f" 2>/dev/null | awk -v d="$db" '{ sub(/#.*/, ""); sub(/^[ \t]+/, "") }
      match($0, "^" d "[ \t]*:") { l = substr($0, RLENGTH + 1); gsub(/\[[^]]*\]/, " ", l); printf "%s ", l; n++ }
      END { if (!n) print "\001" }')"
    if [ "$s" = $'\001' ]; then [ "$db" = initgroups ] || { echo "$db: no line in $f"; return; }; continue; fi
    read -r -a srcs <<< "$s"
    for s in ${srcs[@]+"${srcs[@]}"}; do
      case "$s" in files|systemd) continue ;; *[!A-Za-z0-9_]*) echo "$db: $s"; return ;; esac
      nss_module "$s" && { echo "$db: $s"; return; }
    done
  done
}
# U-67: owner and mode of the files in /var/log, two levels deep. /var/log/wtmp, btmp and lastlog, and the rotated
# copies of wtmp and btmp there (.N or -YYYYMMDD, optionally .gz, .xz, .bz2 or .zst), may also be writable by the
# group when that group is utmp (login programs write them through that group); 664 at most and without an access ACL
# (acl_state: an ACL entry can give write access to anyone, and an ACL that is not read is not accepted). The group
# counts only when the gid of the file is the gid of the name utmp (getent), no other group entry has that gid, and
# the group has no members (listed, or carried by the lookup by name) and is no account's primary group: else nobody
# but those programs could write through it. When nsswitch.conf names a source whose accounts and groups getent may
# not list (nss_unlisted), the exemption is not decided: MANUAL when it is what keeps the result from FAIL
c_U-67() {
  local bad n=0 nu total rc u m a ug="" uw="" un="" gl gm gb pa rot='^/var/log/(wtmp|btmp)(\.[0-9]+|-[0-9]{8})(\.(gz|xz|bz2|zst))?$'
  scan_unusable && return
  gl="$(getent group utmp 2>/dev/null | head -n1)"; ug="$(printf '%s' "$gl" | cut -d: -f3)"
  case "$ug" in
    ''|*[!0-9]*) ug=""; uw="the group utmp was not found" ;;
    *) gm="$(getent group 2>/dev/null | awk -F: -v g="$ug" '$3 == g { n++; if ($4 != "") m = m (m == "" ? "" : ",") $4 } END { print n + 0 ":" m }')"
       # members of the lookup by name too: glibc merges the members of later sources there ([SUCCESS=merge]), and
       # the enumeration of getent group does not
       gb="$(printf '%s,%s' "${gm#*:}" "$(printf '%s' "$gl" | cut -d: -f4)" | tr ',' '\n' | sed '/^$/d' | sort -u | paste -sd, -)"
       pa="$(getent passwd 2>/dev/null | awk -F: -v g="$ug" '$4 == g { print $1 }' | head -n 5 | paste -sd, -)"
       if [ "${gm%%:*}" != 1 ]; then uw="gid $ug of utmp has ${gm%%:*} group entries"
       elif [ -n "$gb" ]; then uw="the group utmp has members ($gb)"
       elif [ -n "$pa" ]; then uw="the group utmp is the primary group of $pa"; fi
       [ -z "$uw" ] || ug=""
       [ -z "$ug" ] || un="$(nss_unlisted)" ;;
  esac
  find /var/log -maxdepth 2 -type f -print0 2>/dev/null | nl_safe > "$WORK_DIR/u67.list"; rc="${PIPESTATUS[0]}"
  total="$(wc -l < "$WORK_DIR/u67.list")"
  # B<TAB>EVIDENCE: counted; U<TAB>EVIDENCE: accepted only if the group utmp is as listed (un)
  bad="$(while IFS= read -r f; do f="${f//$'\037'/$'\n'}"
      o="$(owner_of "$f")"; [ "$o" = root ] && mode_within "$f" 644 && continue
      case "$f" in /var/log/wtmp|/var/log/btmp|/var/log/lastlog) u=1 ;; *) u=""; [[ "$f" =~ $rot ]] && u=1 ;; esac
      a=""; [ -n "$u" ] && a="$(acl_state "$f")"
      if [ -n "$u" ] && [ -n "$ug" ] && [ "$o" = root ] && [ "$(stat -Lc %g "$f" 2>/dev/null)" = "$ug" ] && [ "$(group_of "$f")" = utmp ] && mode_within "$f" 664 && [ "$a" = none ]; then
        [ -n "$un" ] || continue
        m="$(meta "$f")" && printf 'U\t%s gid=%s acl=%s\n' "$m" "$ug" "$a"; continue
      fi
      if [ -n "$u" ]; then m="$(meta "$f")" && printf 'B\t%s gid=%s acl=%s\n' "$m" "$(stat -Lc %g "$f" 2>/dev/null)" "$a"; else m="$(meta "$f")" && printf 'B\t%s\n' "$m"; fi; done < "$WORK_DIR/u67.list")"
  rm -f "$WORK_DIR/u67.list"
  n="$(printf '%s\n' "$bad" | grep -c '^B')"; nu="$(printf '%s\n' "$bad" | grep -c '^U')"
  ev "log files checked: $total, not root-owned or above 644: $n (wtmp, btmp, their rotated copies and lastlog: 664 at most with group utmp and no ACL)"
  printf '%s\n' "$bad" | sed -n 's/^B\t//p' | head -n 80 | ev_lines
  if [ -n "$uw" ]; then ev "write by the group utmp not accepted for wtmp, btmp and lastlog: $uw"
  elif [ -n "$un" ]; then ev "group utmp: gid $ug, no members and no account's primary group as getent lists them; a source that getent may not list is in nsswitch.conf ($un)"
  else ev "group utmp: gid $ug, no members, no account's primary group"; fi
  [ "$n" -gt 0 ] && { res FAIL "Log files are not root-owned or exceed 644; the logging daemon must keep write access"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the log files readable without root; run as root to check every log directory"; return; }
  { [ "$rc" = 0 ] || [ "$total" -gt 0 ]; } || { res MANUAL "The walk of /var/log ended with an error and found nothing; check manually"; return; }
  if [ "$nu" -gt 0 ]; then
    printf '%s\n' "$bad" | sed -n 's/^U\t//p' | head -n 20 | ev_lines
    res MANUAL "$nu log files are writable by the group utmp; whether only login programs write through it is not decided (nsswitch.conf, $un)"; return
  fi
  res PASS "Log files are root-owned, 644 or less (wtmp, btmp, their rotated copies and lastlog 664 or less with group utmp)"
}

# X-01: members of the docker, podman, lxd, incus and libvirt groups in /etc/group
c_X-01() {
  need_file /etc/group || return
  local g line members=""
  for g in docker podman lxd incus libvirt; do
    line="$(awk -F: -v g="$g" '$1==g {print $1":"$3":"$4}' /etc/group)"   # name:gid:members, members last
    [ -n "$line" ] || continue
    ev "group $line"; [ -n "${line##*:}" ] && members="$members ${line##*:}"
  done
  [ -z "$members" ] && { res PASS "No members in container or VM runtime groups"; return; }
  res MANUAL "Runtime group members have root-equivalent rights: $(echo "$members" | tr ', ' '\n\n' | sed '/^$/d' | sort -u | tr '\n' ' ' | sed 's/ $//')"
}

# X-02: dockerd command line from the process snapshot, hosts and tlsverify in /etc/docker/daemon.json, tcp/2375
c_X-02() {
  local exposed="" unread="" tls="" dj=/etc/docker/daemon.json h
  command -v dockerd >/dev/null 2>&1 || command -v podman >/dev/null 2>&1 || command -v containerd >/dev/null 2>&1 || { res NA "No container runtime"; return; }
  # dockerd options: command line from the process snapshot ("-" when it could not be read) and daemon.json
  procs | awk -F'\t' '$1=="dockerd" {print ($2=="" ? "-" : $2)}' > "$WORK_DIR/x02.cmd"
  grep -qx -- '-' "$WORK_DIR/x02.cmd" && unread="$unread dockerd command line"
  # -H / --host values other than unix://, fd:// and npipe:// listen on TCP (host:port without a scheme as well)
  sed 's/^/ /' "$WORK_DIR/x02.cmd" | grep -Eo -- ' (-H|--host)[= ]?[^ ]+' | sed -E 's/^ (-H|--host)[= ]?//' | grep -Ev '^(unix|fd|npipe)://' |
    while IFS= read -r h; do echo "dockerd -H $h"; done > "$WORK_DIR/x02.tmp"
  grep -Eq -- '--tlsverify(=true)?( |$)' "$WORK_DIR/x02.cmd" && tls=1
  if [ -e "$dj" ]; then
    if [ -f "$dj" ] && [ -r "$dj" ]; then
      # "hosts" may span several lines: the file is read as one line
      head -c 1048576 "$dj" | tr '\n\r\t' '   ' | grep -Eo '"hosts"[[:space:]]*:[[:space:]]*\[[^]]*\]' | sed 's/^"hosts"//' | grep -Eo '"[^"]*"' | tr -d '"' | grep -Ev '^(unix|fd|npipe)://' |
        while IFS= read -r h; do echo "daemon.json hosts $h"; done >> "$WORK_DIR/x02.tmp"
      head -c 1048576 "$dj" | tr '\n\r\t' '   ' | grep -Eq '"tlsverify"[[:space:]]*:[[:space:]]*true' && tls=1
    else unread="$unread $dj"; fi
  fi
  rm -f "$WORK_DIR/x02.cmd"
  # a TCP listener without client certificate verification is exposed on any port; 2375 is the plain API port
  [ -s "$WORK_DIR/x02.tmp" ] && { ev_lines < "$WORK_DIR/x02.tmp"; ev "TLS client verification (tlsverify): ${tls:-not set}"; [ -n "$tls" ] || exposed=1; }
  port_open tcp 2375 && { ev "listening tcp/2375 (plain Docker API port)"; exposed=1; }
  rm -f "$WORK_DIR/x02.tmp"
  [ -n "$exposed" ] && { res FAIL "Container API is reachable over TCP without TLS verification"; return; }
  [ -n "$unread" ] && { ev "not readable:$unread"; res MANUAL "Container runtime options are not readable; confirm the API is not exposed over TCP"; return; }
  res PASS "Container API is not exposed over plain TCP"
}

# X-03: sshd PasswordAuthentication, PermitEmptyPasswords, KbdInteractiveAuthentication (or
# ChallengeResponseAuthentication) and UsePAM (sshd_opt), and the Match blocks that set the first three for some
# connection (sshd_match_lines, sshd_match_any): sshd -T without a connection reads no Match block, and fails on a
# Match LocalPort block, where the global values are read from the files. A LocalPort applies when a Port or
# ListenAddress line names it or a listening socket of sshd may be on it (sshd_lports: sshd -p, ssh.socket)
c_X-03() {
  ssh_in_use || { none_na "SSH is not in use"; return; }
  local pa pe; pa="$(sshd_opt PasswordAuthentication)"; pe="$(sshd_opt PermitEmptyPasswords)"
  ev "PasswordAuthentication=${pa:-yes (default)} PermitEmptyPasswords=${pe:-no (default)}"
  [ "$(printf '%s' "$pe" | tr A-Z a-z)" = yes ] && { res FAIL "SSH permits empty passwords"; return; }
  case "$(printf '%s' "${pa:-yes}" | tr A-Z a-z)" in yes) res FAIL "SSH accepts password authentication (key-based login recommended)"; return ;; esac
  # Match blocks: the first value a block sets for a keyword; a block that turns password login on for some
  # connection is FAIL, one whose criteria are not read here is MANUAL
  local file ln crit txt key val m seen="" unsure="" kbm="" ports
  ports="$({ sshd_ports /etc/ssh/sshd_config; sshd_lports; } | sort -u | tr '\n' ' ')"
  while IFS=$'\t' read -r file ln crit txt; do
    [ "$crit" = "!" ] && { ev "$file:$ln: $txt"; unsure="${unsure:-$file:$ln ($txt)}"; continue; }
    key="$(printf '%s' "${txt%%[[:space:]=]*}" | tr 'A-Z' 'a-z')"
    case "$key" in passwordauthentication|permitemptypasswords|kbdinteractiveauthentication|challengeresponseauthentication) ;; *) continue ;; esac
    case " $seen " in *" $file:$crit:$key "*) continue ;; esac; seen="$seen $file:$crit:$key"
    val="$(printf '%s' "${txt#*[[:space:]=]}" | tr -d ' ="'"'"'\t' | tr 'A-Z' 'a-z')"
    [ "$val" = yes ] || continue
    m="$(sshd_match_any "$crit" "$ports")"
    ev "$file:$ln: Match $crit: $key $val (applies to some connection: $m$(case "${crit,,}" in *localport*) printf '; ports sshd may listen on: %s' "${ports% }" ;; esac))"
    case "$m" in no) continue ;; unknown) unsure="${unsure:-$file:$ln (Match $crit)}"; continue ;; esac
    case "$key" in
      passwordauthentication) res FAIL "SSH accepts password authentication in a Match block ($file:$ln, Match $crit)"; return ;;
      permitemptypasswords) res FAIL "SSH permits empty passwords in a Match block ($file:$ln, Match $crit)"; return ;;
      *) kbm="${kbm:-$file:$ln (Match $crit)}" ;;
    esac
  done < <(sshd_match_lines /etc/ssh/sshd_config)
  local kb up; kb="$(sshd_opt KbdInteractiveAuthentication)"; [ -n "$kb" ] || kb="$(sshd_opt ChallengeResponseAuthentication)"; up="$(sshd_opt UsePAM)"
  ev "KbdInteractiveAuthentication=${kb:-yes (default)} UsePAM=${up:-no (default)}"
  if [ "$(printf '%s' "${kb:-yes}" | tr A-Z a-z)" = yes ] && [ "$(printf '%s' "$up" | tr A-Z a-z)" = yes ]; then
    res MANUAL "SSH keyboard-interactive login through PAM is enabled and accepts passwords unless the PAM stack asks for another method"; return
  fi
  if [ -n "$kbm" ] && [ "$(printf '%s' "$up" | tr A-Z a-z)" = yes ]; then
    res MANUAL "SSH keyboard-interactive login through PAM is enabled in a Match block ($kbm) and accepts passwords unless the PAM stack asks for another method"; return
  fi
  [ -n "$unsure" ] && { res MANUAL "Password login may be enabled in a Match block that is not decided here: $unsure"; return; }
  res PASS "SSH requires key-based authentication"
}

# pem_certs_only FILE UID - status 0 when FILE holds PEM blocks only and every block is a CERTIFICATE or TRUSTED
# CERTIFICATE (public data); 1 when it holds another block (a private key), no block, a NUL byte, a broken or
# unterminated block, or a line outside the blocks that is not blank (PuTTY, RFC 4716 and other key formats are not
# classified); 2 when FILE is not read: read_own with the owner UID refuses it (not a regular file of that account,
# a link, replaced while opened) or it is larger than 1 MiB. The file is read once, as read_own reads it
pem_certs_only() {
  local rc
  read_own "$1" 1048576 "$2" "$WORK_DIR/pem.tmp"; rc=$?
  [ "$rc" = 0 ] || { rm -f "$WORK_DIR/pem.tmp"; return 2; }
  if [ "$(tr -dc '\000' < "$WORK_DIR/pem.tmp" | head -c 1 | wc -c)" -ne 0 ]; then rm -f "$WORK_DIR/pem.tmp"; return 1; fi
  awk '{ sub(/\r$/, ""); sub(/[ \t]+$/, "") }
    !inb { if ($0 == "") next
           if ($0 == "-----BEGIN CERTIFICATE-----" || $0 == "-----BEGIN TRUSTED CERTIFICATE-----") { inb = 1; lab = substr($0, 12, length($0) - 16); n++; next }
           bad = 1; exit }
    { if ($0 == "-----END " lab "-----") { inb = 0; next }; if (index($0, "-----")) { bad = 1; exit } }
    END { exit !(n > 0 && !bad && !inb) }' "$WORK_DIR/pem.tmp"; rc=$?
  rm -f "$WORK_DIR/pem.tmp"
  return "$rc"
}
# x04_file DIR NAME UID - one X-04 record for the file NAME of the working directory (DIR names it in the evidence),
# from one lstat (stat without -L: a link is reported as a link, never followed): "B<TAB>EVIDENCE" readable by group or
# others, "U<TAB>EVIDENCE" mode not read, "L<TAB>EVIDENCE" a symbolic link, "C<TAB>PATH" a .pem readable by others that
# holds certificates only (pem_certs_only, read as a file of UID); nothing for a .pub file, a missing file, another
# type or a private mode. A file that exists but whose lstat fails is "U" (the guard of a failing stat)
x04_file() {
  local s t m o g
  case "$2" in *.pub) return 0 ;; esac
  # a path that exists but whose lstat fails (an error of stat) is "mode not read", never a missing file
  if ! s="$(stat -c '%F|%a|%U|%G' -- "./$2" 2>/dev/null)"; then
    { [ -e "./$2" ] || [ -L "./$2" ]; } && printf 'U\t%s: mode not readable\n' "$(esc_name "$1/$2")"
    return 0
  fi
  IFS='|' read -r t m o g <<< "$s"
  case "$t" in
    "symbolic link") printf 'L\t%s: symbolic link, not followed\n' "$(esc_name "$1/$2")"; return 0 ;;
    "regular file"|"regular empty file") ;;
    *) return 0 ;;
  esac
  case "$m" in ''|*[!0-7]*) printf 'U\t%s: mode not readable\n' "$(esc_name "$1/$2")"; return 0 ;; esac
  [ $(( 8#$m & 8#044 )) -ne 0 ] || return 0
  case "$2" in *.pem) if pem_certs_only "./$2" "$3"; then printf 'C\t%s\n' "$(esc_name "$1/$2")"; return 0; fi ;; esac
  printf 'B\t%s mode=%s owner=%s group=%s\n' "$(esc_name "$1/$2")" "$m" "$o" "$g"
}
# x04_home HOME UID - the X-04 records (x04_file) of the home directory HOME of the account UID, entered once: the files
# in it, then each of .ssh, .aws, .docker and .kube entered with pin_dir and its files read relative to it, so that a
# directory swapped for a link during the check is not followed. A linked directory gives "L<TAB>EVIDENCE"; one that
# changed between its lstat and the entry gives "M<TAB>EVIDENCE" (changed during the check). A home or credential
# directory that exists but cannot be entered, and a .ssh whose entries cannot be listed (its files are found by
# pattern), give "U<TAB>EVIDENCE" (not read). Runs in a subshell: the home is entered with enter_home
x04_home() {
  local h="$1" uid="$2" d f rc
  enter_home "$h" || { printf 'U\t%s: home directory not entered, not read\n' "$(esc_name "$h")"; return 0; }
  for f in .netrc .git-credentials .pgpass; do x04_file "$h" "$f" "$uid"; done
  for d in .ssh .aws .docker .kube; do
    (
      pin_dir "./$d"; rc=$?
      case "$rc" in
        0) ;;
        1) exit 0 ;;
        3) printf 'L\t%s: symbolic link, not followed\n' "$(esc_name "$h/$d")"; exit 0 ;;
        2) printf 'M\t%s: changed during the check, not read\n' "$(esc_name "$h/$d")"; exit 0 ;;
        4) printf 'U\t%s: directory not entered, not read\n' "$(esc_name "$h/$d")"; exit 0 ;;
        *) printf 'U\t%s: not readable\n' "$(esc_name "$h/$d")"; exit 0 ;;
      esac
      # the patterns of .ssh match nothing when the directory cannot be listed
      [ "$d" != .ssh ] || ls -f . >/dev/null 2>&1 || { printf 'U\t%s: entries not listed, not read\n' "$(esc_name "$h/$d")"; exit 0; }
      case "$d" in .ssh) set -- id_* *.pem ;; .aws) set -- credentials ;; .docker) set -- config.json ;; *) set -- config ;; esac
      for f in "$@"; do x04_file "$h/$d" "$f" "$uid"; done
    )
  done
}
# X-04: mode of private keys and credential files in the home directories of /etc/passwd (x04_home: each home entered
# once, each credential directory entered with pin_dir, one lstat per file); a .pem file readable by others that holds
# certificates only (pem_certs_only, read as the account's own file) is public and not counted. A symbolic link in a
# home directory (the file or one of the directories .ssh, .aws, .docker, .kube) is not followed and not judged: root
# would report a file that the account cannot read; a directory that changed during the check, or that cannot be
# entered (or, for .ssh, listed), is not read.
# Evidence: the files counted first, then the files whose mode was not read, the directories that changed and the
# links, then one line for the certificate files
c_X-04() {
  need_file /etc/passwd || return
  local n uid g h s recs bad unread changed links certs nc
  recs="$(while IFS=: read -r n uid g h s; do
      [ -d "$h" ] && [ "$h" != / ] || continue
      ( x04_home "$h" "$uid" )
    done < <(passwd_rows))"
  bad="$(printf '%s\n' "$recs" | sed -n 's/^B\t//p')"
  unread="$(printf '%s\n' "$recs" | sed -n 's/^U\t//p')"
  changed="$(printf '%s\n' "$recs" | sed -n 's/^M\t//p')"
  links="$(printf '%s\n' "$recs" | sed -n 's/^L\t//p')"
  certs="$(printf '%s\n' "$recs" | sed -n 's/^C\t//p')"
  nc="$(printf '%s\n' "$certs" | sed '/^$/d' | wc -l)"
  printf '%s\n' "$bad" | sed '/^$/d' | ev_lines
  printf '%s\n%s\n%s\n' "$unread" "$changed" "$links" | sed '/^$/d' | head -n 20 | ev_lines
  [ "$nc" -gt 0 ] && ev "certificate-only .pem files readable by others, not counted: $nc ($(printf '%s\n' "$certs" | head -n 3 | paste -sd, - | sed 's/,/, /g')$([ "$nc" -gt 3 ] && echo ', ...'))"
  [ "$IS_ROOT" = 1 ] || ev "only readable home directories were checked; run as root to check all"
  [ -n "$bad" ] && { res FAIL "Private keys or credential files are readable by group or others"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the readable home directories; other accounts' files need root to check"; return; }
  [ -n "$unread" ] && { res MANUAL "Some private key or credential files, or the directories that hold them, could not be read"; return; }
  [ -n "$changed" ] && { res MANUAL "Some credential directories changed during the check and were not read; run the check again"; return; }
  [ -n "$links" ] && { res MANUAL "Some private key or credential paths are symbolic links, which are not followed"; return; }
  res PASS "Private keys and credential files are private to their owner"
}
# X-05: sockets listening on all interfaces and their owning processes (port snapshot)
c_X-05() {
  local inv=""
  inv="$(listen_ports | awk '$3=="any" {print $1" "$2" "$4}' | while read -r pr port inode; do
      who="$(port_owner "$pr" "$port")"
      echo "$pr/$port ${who:-?}"; done | sort -u)"
  [ -z "$inv" ] && { res PASS "No service listens on all interfaces"; return; }
  printf '%s\n' "$inv" | ev_lines
  [ "$IS_ROOT" = 1 ] || ev "process names need root (shown as ?)"
  res MANUAL "$(printf '%s\n' "$inv" | wc -l) ports listen on all interfaces; confirm each needs to be reachable"
}

# ---------------------------------------------------------------- runner
# an item without a function, or one that ends without calling res, is ERROR; the summary is masked and cut
# at 1000 bytes
run_item() { # run in a child: writes <work>/<id>.status .summary .evidence
  local id="$1" fn="c_$1"
  EV_FILE="$WORK_DIR/$id.evidence"; : > "$EV_FILE"
  declare -F "$fn" >/dev/null || { printf 'ERROR\n' > "$WORK_DIR/$id.status"; echo "item not implemented" > "$WORK_DIR/$id.summary"; return; }
  "$fn"
  [ -n "$R_STATUS" ] || { R_STATUS=ERROR; R_SUMMARY="item finished without a result"; }
  printf '%s\n' "$R_STATUS" > "$WORK_DIR/$id.status"
  printf '%s\n' "$R_SUMMARY" | tr -d '\000-\010\013-\037' | mask | cut -c1-1000 | u8 > "$WORK_DIR/$id.summary"
}

# child mode (--run-one, started by the loop below): --full, --keep-addresses and the host name pattern come
# from the PC_* variables the parent exports; the result goes to the work directory, never to stdout
if [ -n "$RUN_ONE" ]; then
  [ -d "$WORK_DIR" ] || die "--work directory missing"
  FULL="${PC_FULL:-$FULL}"; KEEP_ADDR="${PC_KEEP_ADDR:-$KEEP_ADDR}"
  run_item "$RUN_ONE"
  exit 0
fi

# ---------------------------------------------------------------- main
# host name without a name lookup (no hostname -f); control characters removed before the value reaches JSON
HOSTNAME_RAW="$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n)"
HOSTNAME_RAW="$(printf '%s' "$HOSTNAME_RAW" | tr -d '\000-\037\177' | u8)"
HOST_KEY="${ASSET_ID:-$HOSTNAME_RAW}"
OS_NAME="$(printf '%s' "$OS_NAME" | tr -d '\000-\037\177' | u8)"
OS_ID="$(printf '%s' "$OS_ID" | tr -d '\000-\037\177' | u8)"; OS_VERSION="$(printf '%s' "$OS_VERSION" | tr -d '\000-\037\177' | u8)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
[ -n "$OUT_DIR" ] || OUT_DIR="./posture-$(printf '%s' "$HOST_KEY" | tr -c 'A-Za-z0-9._-' '_')-$STAMP"
# a relative name gets a ./ prefix, so that a name beginning with - is never read as an option
case "$OUT_DIR" in /*|./*|../*) ;; *) OUT_DIR="./$OUT_DIR" ;; esac
[ -e "$OUT_DIR" ] && die "output directory already exists: $OUT_DIR" 3
PARENT_DIR="$(dirname "$OUT_DIR")"
[ -d "$PARENT_DIR" ] || die "the parent directory of the output directory does not exist: $PARENT_DIR" 3
# as root: refuse a parent directory that a user other than root can write to, unless it is root's and sticky (/tmp);
# such a user could replace the output directory with a link between its creation and the writes
if [ "$IS_ROOT" = 1 ]; then
  _pm="$(stat -Lc '%u %a' "$PARENT_DIR" 2>/dev/null)" || die "cannot read the parent directory: $PARENT_DIR" 3
  if [ "${_pm% *}" != 0 ] || { [ $(( 8#${_pm#* } & 8#022 )) -ne 0 ] && [ $(( 8#${_pm#* } & 8#1000 )) -eq 0 ]; }; then
    die "the parent directory $(cd -P -- "$PARENT_DIR" 2>/dev/null && pwd) can be written to by a user other than root; use a directory that only root can write to" 3
  fi
fi
SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"
mkdir -m 700 "$OUT_DIR" 2>/dev/null || die "cannot create $OUT_DIR" 3
# everything below is written relative to the output directory, which stays the working directory: a path
# renamed or replaced after this point does not redirect the writes
cd -P -- "$OUT_DIR" 2>/dev/null || die "cannot enter $OUT_DIR" 3
# the directory entered is the one created above: owned by this user and empty
{ [ -O . ] && [ -z "$(ls -A . 2>/dev/null)" ]; } || die "the output directory $OUT_DIR was replaced while it was created" 3
OUT_DIR="$(pwd)"
WORK_DIR=.work; mkdir -m 700 "$WORK_DIR" || die "cannot create the work directory" 3
# the work directory (process and port snapshots) is removed on exit and on INT, TERM and HUP; only SIGKILL leaves it
trap 'rm -rf "$WORK_DIR"' EXIT
trap 'exit 130' INT TERM HUP

# Lowest priority for this process and its children
renice -n 19 -p $$ >/dev/null 2>&1 || true
command -v ionice >/dev/null 2>&1 && ionice -c 3 -p $$ >/dev/null 2>&1 || true

# items run in a child under timeout only when this script is a file and timeout exists
CAN_FORK=0; [ -f "$SELF" ] && command -v timeout >/dev/null 2>&1 && CAN_FORK=1
PLATFORM="$(detect_platform)"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "opsbom-posture $POSTURE_CHECK_VERSION on $OS_NAME (platform $PLATFORM, root=$IS_ROOT, mode $([ "$FULL" = 1 ] && echo full || echo quick))"
[ "$IS_ROOT" = 1 ] || log "not running as root: items that need root are reported as MANUAL"
# items flagged fs-scan in the catalog walk the filesystem: they get 5x the time limit, and are not run without one
FS_SCAN_TEXT="$(flagged_text fs-scan)"; _verb=are; case "$FS_SCAN_TEXT" in *" "*) ;; *) _verb=is ;; esac
[ "$CAN_FORK" = 1 ] || log "no time limit can be enforced (timeout missing or not started from a file)${FS_SCAN_TEXT:+: $FS_SCAN_TEXT $_verb reported as MANUAL}"
export PC_FULL="$FULL" PC_KEEP_ADDR="$KEEP_ADDR" PC_MASK_HOST_RE="$MASK_HOST_RE"
# one snapshot for every item; listen_ports reads ports.txt once it exists, so it is written under another name
build_proc_snapshot > "$WORK_DIR/procs.tsv"
listen_ports > "$WORK_DIR/ports.tmp" && mv "$WORK_DIR/ports.tmp" "$WORK_DIR/ports.txt"
build_socket_owners > "$WORK_DIR/sockowners.txt"

# each selected item in catalog order: timeout sends TERM at the limit and KILL 5 seconds later (exit 124 or
# 137, recorded as MANUAL); a child that leaves no status file is ERROR; durations in milliseconds
for id in $(selected_catalog | cut -d'|' -f1); do
  fs_scan=0; has_flag "$id" fs-scan && fs_scan=1
  t="$TIMEOUT"; [ "$fs_scan" = 1 ] && t=$((TIMEOUT * 5))
  s0="$(date +%s%N)"
  if [ "$CAN_FORK" = 1 ]; then
    child=(--run-one "$id" --work "$WORK_DIR"); [ "$FULL" = 1 ] && child+=(--full); [ "$KEEP_ADDR" = 1 ] && child+=(--keep-addresses); [ "$MASK_HOST" = 1 ] && child+=(--mask-hostname)
    timeout -k 5 "$t" "$BASH" "$SELF" "${child[@]}" </dev/null 2>>"$WORK_DIR/stderr.log"
    rc=$?
    if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then echo MANUAL > "$WORK_DIR/$id.status"; echo "time limit of ${t}s reached; check manually or rerun with a larger --timeout" > "$WORK_DIR/$id.summary"; fi
  else
    if [ "$fs_scan" = 1 ]; then
      : > "$WORK_DIR/$id.evidence"; echo MANUAL > "$WORK_DIR/$id.status"
      echo "filesystem scan not run: no time limit can be enforced (timeout command missing or the script was not started from a file)" > "$WORK_DIR/$id.summary"
    else
      ( run_item "$id" ) </dev/null 2>>"$WORK_DIR/stderr.log"
    fi
  fi
  s1="$(date +%s%N)"
  echo $(( (s1 - s0) / 1000000 )) > "$WORK_DIR/$id.ms"
  [ -f "$WORK_DIR/$id.status" ] || { echo ERROR > "$WORK_DIR/$id.status"; echo "item process failed" > "$WORK_DIR/$id.summary"; }
  printf '[*] %-5s %-6s %s\n' "$id" "$(cat "$WORK_DIR/$id.status")" "$(cat "$WORK_DIR/$id.summary")" >&2
done
FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# ---------------------------------------------------------------- output
# jstr escapes backslash, quote, tab and newline only; ev, run_item and the main section remove the other
# control characters from the values they pass
jstr() { # JSON string from argument
  printf '%s' "$1" | tr -d '\r' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$(printf '\t')/\\\\t/g" | awk 'BEGIN{ORS=""} { if (NR>1) print "\\n"; print }' | sed 's/^/"/; s/$/"/'
  [ -n "$1" ] || printf '""'
}
# jbool VALUE - true for 1, false otherwise
jbool() { [ "$1" = 1 ] && printf true || printf false; }
# ev_json FILE - evidence lines as JSON strings: the first EV_MAX lines and the omission marker (lines appended
# from pipeline subshells are not counted by ev, so the limit is applied here)
ev_json() {
  local line efirst=1 n
  n="$(wc -l < "$1" 2>/dev/null)"; n="${n:-0}"
  { head -n "$EV_MAX" "$1"; [ "$n" -gt "$EV_MAX" ] && printf '%s\n' "... (more lines omitted)"; } 2>/dev/null |
    while IFS= read -r line; do [ "$efirst" = 1 ] || printf ', '; efirst=0; jstr "$line"; done
}
sel_str() { local s="${1#,}"; printf '%s' "${s%,}"; }  # ",H,M," -> "H,M"
# build_json - tool.build from BUILD_OFFICIAL and PACKS: {"official": BOOL, "packs": [{"id", "version", "kind", "sha256"}]}
# (the generator writes only values that need no JSON escaping)
build_json() {
  printf '{"official": %s, "packs": [' "$(jbool "$BUILD_OFFICIAL")"
  printf '%s\n' "$PACKS" | awk -F'|' 'NF { printf "%s{\"id\": \"%s\", \"version\": \"%s\", \"kind\": \"%s\", \"sha256\": \"%s\"}", (n++ ? ", " : ""), $1, $2, $3, $6 }'
  printf ']}'
}
# refs_json ID - ', "refs": {"FRAMEWORK": ["REF", ...], ...}' from MAPPINGS for an item with references, nothing otherwise
refs_json() {
  printf '%s\n' "$MAPPINGS" | awk -F'|' -v i="$1" '$1 == i { m = split($3, a, ","); s = ""
      for (k = 1; k <= m; k++) s = s (k > 1 ? ", " : "") "\"" a[k] "\""
      out = out (out == "" ? "" : ", ") "\"" $2 "\": [" s "]" }
    END { if (out != "") printf ", \"refs\": {%s}", out }'
}
# profiles_json - the --profile ids as JSON strings, comma separated (nothing without --profile)
profiles_json() { [ -z "$PROFILE_LIST" ] || printf '"%s"' "$PROFILE_LIST" | sed 's/,/", "/g'; }
csvq() { printf '%s' "${1//\"/\"\"}"; }               # CSV field content: quotes doubled
set -C   # the result files are new files: an existing file or symbolic link is never written through

# results.json (opsbom-posture/1): items in catalog order, only those that ran; tool.build, the pack and refs of each
# item and the top-level profiles are added after the fields of the first release, which keep their place
{
  printf '{\n  "schema": "%s",\n' "$SCHEMA_ID"
  printf '  "tool": {"name": "opsbom-posture", "version": "%s", "build": %s},\n' "$POSTURE_CHECK_VERSION" "$(build_json)"
  # baseline.extension only when the build has one (BASELINE_ID and EXTENSION_ID come from the CATALOG block)
  printf '  "baseline": {"id": "%s"%s},\n' "$BASELINE_ID" "${EXTENSION_ID:+, \"extension\": \"$EXTENSION_ID\"}"
  printf '  "host": {"key": %s, "keyIsAssetId": %s, "osId": %s, "osVersion": %s, "osName": %s, "osFamily": "%s", "kernel": %s, "arch": %s, "platform": "%s", "root": %s},\n' \
    "$(jstr "$HOST_KEY")" "$(jbool "$([ -n "$ASSET_ID" ] && echo 1)")" "$(jstr "$OS_ID")" "$(jstr "$OS_VERSION")" "$(jstr "$OS_NAME")" "$OS_FAMILY" \
    "$(jstr "$(uname -r)")" "$(jstr "$(uname -m)")" "$PLATFORM" "$(jbool "$IS_ROOT")"
  printf '  "run": {"started": "%s", "finished": "%s", "mode": "%s", "severity": "%s", "risk": "%s", "only": %s, "skip": %s, "keepAddresses": %s, "maskHostname": %s, "timeoutSeconds": %s},\n' \
    "$STARTED" "$FINISHED" "$([ "$FULL" = 1 ] && echo full || echo quick)" "$(sel_str "$SEV_SEL")" "$(sel_str "$RISK_SEL")" "$(jstr "$ONLY")" "$(jstr "$SKIP")" "$(jbool "$KEEP_ADDR")" "$(jbool "$MASK_HOST")" "$TIMEOUT"
  printf '  "summary": {'
  first=1
  for st in PASS FAIL MANUAL NA ERROR; do
    c=$(cat "$WORK_DIR"/*.status 2>/dev/null | grep -cx "$st")
    [ "$first" = 1 ] || printf ', '; first=0; printf '"%s": %s' "$st" "$c"
  done
  printf '},\n  "results": [\n'
  first=1
  printf '%s\n' "$CATALOG" | while IFS='|' read -r id sev cat pol ctl risk pack _flags title; do
    [ -f "$WORK_DIR/$id.status" ] || continue
    [ "$first" = 1 ] || printf ',\n'; first=0
    printf '    {"id": "%s", "severity": "%s", "category": "%s", "policy": %s, "control": "%s", "risk": "%s", "title": %s, "status": "%s", "summary": %s, "durationMs": %s, "evidence": [' \
      "$id" "$sev" "$cat" "$(jbool "$pol")" "$ctl" "$risk" "$(jstr "$title")" "$(cat "$WORK_DIR/$id.status")" "$(jstr "$(cat "$WORK_DIR/$id.summary")")" "$(cat "$WORK_DIR/$id.ms" 2>/dev/null || echo 0)"
    ev_json "$WORK_DIR/$id.evidence"
    printf '], "pack": "%s"%s}' "$pack" "$(refs_json "$id")"
  done
  printf '\n  ],\n  "profiles": [%s]\n}\n' "$(profiles_json)"
} > results.json || die "cannot write results.json" 3

# results.csv: one row per item, every field quoted
{
  printf 'host,id,severity,category,status,title,summary,risk,control\n'
  printf '%s\n' "$CATALOG" | while IFS='|' read -r id sev cat pol ctl risk _pack _flags title; do
    [ -f "$WORK_DIR/$id.status" ] || continue
    printf '"%s","%s","%s","%s","%s","%s","%s","%s","%s"\n' "$(csvq "$HOST_KEY")" "$id" "$sev" "$cat" "$(cat "$WORK_DIR/$id.status")" "$(csvq "$title")" "$(sed 's/"/""/g' "$WORK_DIR/$id.summary")" "$risk" "$ctl"
  done
} > results.csv || die "cannot write results.csv" 3

# summary.txt: counts per status, FAIL items by severity, the notice of the build (NOTICE, from the CATALOG block)
{
  printf 'opsbom-posture %s  baseline %s%s\n' "$POSTURE_CHECK_VERSION" "${BASELINE_ID:--}" "${EXTENSION_ID:+ + $EXTENSION_ID}"
  printf 'host %s  %s  platform %s  root %s  mode %s\n' "$HOST_KEY" "$OS_NAME" "$PLATFORM" "$IS_ROOT" "$([ "$FULL" = 1 ] && echo full || echo quick)"
  printf 'started %s  finished %s\n' "$STARTED" "$FINISHED"
  [ -n "$SEV_SEL$RISK_SEL$ONLY$SKIP$PROFILE_LIST" ] && printf 'selection severity=%s risk=%s only=%s skip=%s%s\n' "$(sel_str "$SEV_SEL")" "$(sel_str "$RISK_SEL")" "$ONLY" "$SKIP" "${PROFILE_LIST:+ profile=$PROFILE_LIST}"
  printf '\n' 
  for st in FAIL MANUAL ERROR PASS NA; do printf '%-6s %s\n' "$st" "$(cat "$WORK_DIR"/*.status 2>/dev/null | grep -cx "$st")"; done
  printf '\nFAIL items (severity H first; risk = operational impact of the fix)\n'
  for sv in H M L; do
    printf '%s\n' "$CATALOG" | while IFS='|' read -r id sev cat pol ctl risk _pack _flags title; do
      [ "$sev" = "$sv" ] && [ "$(cat "$WORK_DIR/$id.status" 2>/dev/null)" = FAIL ] && printf '  %s [%s risk %s] %s - %s\n' "$id" "$sev" "$risk" "$title" "$(cat "$WORK_DIR/$id.summary")"
    done
  done
  printf '\n%s\n' "$NOTICE"
} > summary.txt || die "cannot write summary.txt" 3

# stderr.log: what the items wrote to stderr, control characters removed and addresses masked
if [ -s "$WORK_DIR/stderr.log" ]; then tr -d '\000-\010\013-\037\177' < "$WORK_DIR/stderr.log" | mask | u8 > stderr.log; fi
cat summary.txt >&2
log "results: $OUT_DIR"
exit 0
