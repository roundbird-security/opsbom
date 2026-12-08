# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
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

