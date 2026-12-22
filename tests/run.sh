#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Fixture tests for rsbom_builder.sh and obom/obom-convert.sh. Needs bash and jq only.
# The builder's main body is not run here; tests/e2e.sh does that inside a throwaway container.
# Usage: bash tests/run.sh [--builder FILE] [--converter FILE]
#   Functions are read from the builder's text and run against stub commands; nothing is collected from this host.
#   The converter runs in full on the fixture logs in tests/fixtures; its upload cases use a stub curl.
# Each case runs in its own bash under a temporary directory that is removed at exit.
# Exit codes: 0 all cases passed, 1 a case failed, 2 usage error, jq missing or the function extract failed.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
BUILDER="$ROOT/rsbom_builder.sh"
CONVERTER="$ROOT/obom/obom-convert.sh"
while [ $# -gt 0 ]; do
  case "$1" in
    --builder) BUILDER="$2"; shift 2 ;;
    --converter) CONVERTER="$2"; shift 2 ;;
    *) echo "usage: run.sh [--builder FILE] [--converter FILE]" >&2; exit 2 ;;
  esac
done
FX="$HERE/fixtures"
command -v jq >/dev/null 2>&1 || { echo "jq not found" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
LIB="$WORK/lib.sh"
PASS=0; FAIL=0; N=0

# Function definitions and top-level state variables of the builder. This extract relies on the
# builder's layout: a function starts with "name() {" and ends with "}" at the start of a line,
# state variables are "_UPPER=..." or "*_PROBED=..." lines.
awk '
  /^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/ { print; if ($0 !~ /\}[ \t]*$/) infn = 1; next }
  infn { print; if ($0 ~ /^\}/) infn = 0; next }
  /^_[A-Z][A-Z0-9_]*=/ { print }
  /^(PKGS|PORTS|HW|SVC)_PROBED=/ { print }
' "$BUILDER" > "$LIB"
# The extract must hold definitions only: stop if the builder's main body came along
if grep -qE '^(collect_packages$|log "collection started|TMPDIR=)' "$LIB"; then echo "function extract failed (awk)" >&2; exit 2; fi

# Common head of every case: same shell options as the builder, stub commands as functions
cat > "$WORK/prelude.sh" <<'EOF'
set -euo pipefail
export LC_ALL=C
SBX="$(mktemp -d "$WORK/case.XXXXXX")"
TMPDIR="$SBX"; TOOL_CACHE="$SBX/cache"; mkdir -p "$TOOL_CACHE"
PKG_LINES="$SBX/pkg.ndjson"; EXTRA_LINES="$SBX/extra.ndjson"; PORT_LINES="$SBX/port.ndjson"; SVC_LINES="$SBX/svc.tsv"
JQ_BIN="jq"; SUDO_BIN=""; SS_BIN=""; NETSTAT_BIN=""; PIP_BIN=""; PIP_BINS=()
SUDO_PORTS=0; HX_COLLECT_SERVICES=0
OS_ID="ubuntu"; RPM_NS="redhat"; PURL_DISTRO="ubuntu-24.04"
HAS_LIST=""; FAKE_UID=0; CASE="$SBX"
. "$LIB"
has() { case " $HAS_LIST " in *" $1 "*) return 0 ;; esac; return 1; }
id() { if [ "${1:-}" = "-u" ]; then echo "$FAKE_UID"; else command id "$@"; fi; }
log() { :; }
warn() { :; }
_APK_DB="/nonexistent"
_PROC_NET="$FX/proc/v6"
# A builder without the _PROC_NET constant (an earlier release given with --builder) reads the same
# fixture table lists through this override
if ! grep -q '_PROC_NET' "$LIB"; then _ipt_loaded() { [ -e "$_PROC_NET/$1" ] && grep -qx -- "$2" "$_PROC_NET/$1"; }; fi
# usecase NAME [PROC]: firewall case directory (files nft ufw ipt ipt6 iptl ipt6l nat natl fwdzones fwdlist iptkind fail) and /proc/net fixture
usecase() {
  CASE="$FX/fw/$1"; _PROC_NET="$FX/proc/${2:-v6}"; HAS_LIST=""
  if [ -e "$CASE/nft" ]; then HAS_LIST="$HAS_LIST nft"; fi
  if [ -e "$CASE/ufw" ]; then HAS_LIST="$HAS_LIST ufw"; fi
  if [ -e "$CASE/ipt" ]; then HAS_LIST="$HAS_LIST iptables"; fi
  if [ -e "$CASE/ipt6" ]; then HAS_LIST="$HAS_LIST ip6tables"; fi
  if [ -e "$CASE/iptl" ]; then HAS_LIST="$HAS_LIST iptables-legacy"; fi
  if [ -e "$CASE/ipt6l" ]; then HAS_LIST="$HAS_LIST ip6tables-legacy"; fi
  if [ -e "$CASE/fwdlist" ]; then HAS_LIST="$HAS_LIST firewall-cmd"; fi
}
_fails() { case " $(cat "$CASE/fail" 2>/dev/null || true) " in *" $1 "*) return 0 ;; esac; return 1; }
_ipt_stub() {
  local cmd="$1" f="$2" nf="$3" kind="$4"; shift 4
  echo "$*" >> "$SBX/calls.$cmd"
  case " $* " in *" -V "*) echo "$cmd v1.8.10 ($kind)"; return 0 ;; esac
  if _fails "$cmd"; then return 1; fi
  case " $* " in
    *" nat "*) if [ -e "$CASE/$nf" ]; then cat "$CASE/$nf"; fi ;;
    *) cat "$CASE/$f" ;;
  esac
}
iptables() { _ipt_stub iptables ipt nat "$(cat "$CASE/iptkind" 2>/dev/null || echo nf_tables)" "$@"; }
ip6tables() { _ipt_stub ip6tables ipt6 nat6 "$(cat "$CASE/iptkind" 2>/dev/null || echo nf_tables)" "$@"; }
iptables-legacy() { _ipt_stub iptables-legacy iptl natl legacy "$@"; }
ip6tables-legacy() { _ipt_stub ip6tables-legacy ipt6l nat6l legacy "$@"; }
nft() { if _fails nft; then return 1; fi; cat "$CASE/nft"; }
ufw() { cat "$CASE/ufw"; }
firewall-cmd() {
  case " $* " in
    *" --state "*) echo running ;;
    *" --get-active-zones "*) cat "$CASE/fwdzones" ;;
    *) cat "$CASE/fwdlist" ;;
  esac
}
# alw PORT [FAMILIES]: allowance of one TCP port; alwr: allowance and reason; fws: firewall state
alw() { local v; v="$(_alw_port "$1" tcp ${2:-})"; printf '%s' "${v%% *}"; }
alwr() { _alw_port "$1" tcp ${2:-}; }
fws() { detect_firewall; }
# alws PORT...: allowances joined by spaces
alws() { local p o=""; for p in "$@"; do o="$o${o:+ }$(alw "$p")"; done; printf '%s' "$o"; }
EOF

# check NAME EXPECTED <<'EOF' body EOF : the body runs in its own bash after the prelude; its stdout must
# equal EXPECTED. A non-zero exit status is appended to the output as "[exit N]".
check() {
  local name="$1" want="$2" got rc
  N=$((N + 1))
  { cat "$WORK/prelude.sh"; cat; } > "$WORK/case.sh"
  # shellcheck disable=SC2097,SC2098  # the path is passed on to the case shell and used in its argument
  got="$(WORK="$WORK" LIB="$LIB" FX="$FX" BUILDER="$BUILDER" CONVERTER="$CONVERTER" bash "$WORK/case.sh" 2>"$WORK/case.err")"; rc=$?
  if [ "$rc" != "0" ]; then got="${got:+$got }[exit $rc]"; fi
  if [ "$got" = "$want" ]; then PASS=$((PASS + 1)); printf 'ok    %s\n' "$name"
  else FAIL=$((FAIL + 1)); printf 'FAIL  %s\n      want: %s\n      got:  %s\n' "$name" "$want" "$got"; fi
}

# --- firewall: iptables -S text (iptables and ip6tables carry the same rules unless the case name says otherwise) ---
check "iptables: icmp accept under DROP policy does not open TCP ports" "blocked open-any true" <<'EOF'
usecase ipt-drop-icmp; echo "$(alws 3306 22) $(fws)"
EOF
check "iptables: OUTPUT and FORWARD rules are not inbound" "blocked blocked open-any" <<'EOF'
usecase ipt-output-chain; alws 443 8080 22
EOF
check "iptables: ACCEPT policy with a final catch-all REJECT is a default deny" "blocked open-any true" <<'EOF'
usecase ipt-final-reject; echo "$(alws 3306 22) $(fws)"
EOF
check "iptables: single DROP rule under ACCEPT policy is not measured" "unknown null" <<'EOF'
usecase ipt-partial-deny; echo "$(alws 3306) $(fws)"
EOF
check "iptables: clean DROP policy on both families blocks everything" "blocked true" <<'EOF'
usecase ipt-clean-drop; echo "$(alws 22) $(fws)"
EOF
check "iptables: happy path (22 open, 443 source-restricted, 8005 and 9090 open, 3306 blocked, udp-only 53 blocked)" "open-any restricted open-any open-any blocked blocked" <<'EOF'
usecase ipt-happy; alws 22 443 8005 9090 3306 53
EOF
check "iptables: empty ruleset with ACCEPT policy is open" "open-any no-deny-policy false" <<'EOF'
usecase ipt-open; echo "$(alwr 22) $(fws)"
EOF
check "iptables: a jump to a chain that is not read gives unknown" "unknown null" <<'EOF'
usecase ipt-jump; echo "$(alws 22) $(fws)"
EOF
check "iptables: negated state match in an accept rule gives unknown" "unknown unknown" <<'EOF'
usecase ipt-negated-state; alws 22 80
EOF
check "iptables: --ports accept makes every port unknown" "unknown unknown unknown unknown" <<'EOF'
usecase ipt-ports-dst-iface; alws 5432 22 6000 3306
EOF
check "iptables: destination-restricted and interface-only accepts are unknown, other ports blocked" "unknown unknown blocked" <<'EOF'
usecase ipt-dst-iface; alws 5432 22 3306
EOF

# --- firewall: address families ---
check "families: IPv4-only DROP leaves dual-stack listeners unknown; an IPv4-only listener is blocked" "unknown open-any blocked null" <<'EOF'
usecase v4-drop-v6-open; echo "$(alws 80 22) $(alw 80 4) $(fws)"
EOF
check "families: IPv4-only DROP is complete on a host without IPv6 addresses" "blocked true" <<'EOF'
usecase v4-drop-v6-open v4only; echo "$(alws 80) $(fws)"
EOF
check "families: IPv6-only DROP does not block IPv4" "unknown null" <<'EOF'
usecase v6-drop-v4-open; echo "$(alws 22) $(fws)"
EOF
check "families: nft table ip6 alone does not block IPv4" "unknown null" <<'EOF'
usecase nft-ip6-only-drop; echo "$(alws 22) $(fws)"
EOF
check "families: nft table ip alone does not block IPv6" "unknown open-any null" <<'EOF'
usecase nft-ip-only-drop; echo "$(alws 80 22) $(fws)"
EOF

# --- firewall: nft list ruleset text (table inet) ---
check "nft: icmp accept under drop policy does not open TCP ports" "blocked open-any true" <<'EOF'
usecase nft-drop-icmp; echo "$(alws 3306 22) $(fws)"
EOF
check "nft: output and forward chains are not inbound" "blocked blocked open-any" <<'EOF'
usecase nft-output-chain; alws 5432 8080 22
EOF
check "nft: accept policy with a final catch-all reject is a default deny" "blocked open-any true" <<'EOF'
usecase nft-final-reject; echo "$(alws 3306 22) $(fws)"
EOF
check "nft: single drop rule under accept policy is not measured" "unknown null" <<'EOF'
usecase nft-partial-deny; echo "$(alws 3306) $(fws)"
EOF
check "nft: clean drop policy blocks everything" "blocked true" <<'EOF'
usecase nft-clean-drop; echo "$(alws 22) $(fws)"
EOF
check "nft: happy path (22 open, 443 source-restricted, 8005 and 9090 open, 3306 blocked, udp-only 53 blocked)" "open-any restricted open-any open-any blocked blocked" <<'EOF'
usecase nft-happy; alws 22 443 8005 9090 3306 53
EOF
check "nft: catch-all drop behind a log statement" "open-any blocked" <<'EOF'
usecase nft-log-drop; alws 22 80
EOF
check "nft: negated state match gives unknown" "unknown unknown" <<'EOF'
usecase nft-negated-state; alws 22 80
EOF
check "nft: negated source, negated interface and interface-only accepts are unknown, other ports blocked" "unknown unknown unknown blocked" <<'EOF'
usecase nft-negation-iface; alws 443 8080 22 3306
EOF
check "nft: a port set with service names gives unknown" "unknown unknown" <<'EOF'
usecase nft-named-set; alws 22 3306
EOF
check "nft: a concatenation match gives unknown" "unknown unknown" <<'EOF'
usecase nft-concat; alws 22 80
EOF
check "nft: two input chains with TCP rules give unknown" "unknown unknown unknown" <<'EOF'
usecase nft-two-chains; a="$(alws 8080 22)"; usecase nft-two-tables; echo "$a $(alws 22)"
EOF
check "nft: a verdict map on ports makes the chain undecidable" "unknown unknown unknown" <<'EOF'
usecase nft-vmap; alws 22 80 3306
EOF
check "nft: a ruleset larger than a pipe buffer is still read" "true" <<'EOF'
{ printf 'table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n'
  i=0; while [ "$i" -lt 6000 ]; do printf '\t\tip saddr 10.%d.%d.0/24 tcp dport 22 accept\n' $((i / 250)) $((i % 250)); i=$((i + 1)); done
  printf '\t}\n}\n'; } > "$SBX/nft"
HAS_LIST="nft"; detect_firewall
EOF

# --- firewall: several engines, unreadable listings, privilege ---
check "merge: legacy iptables and nft both have rules (agree on 22, differ on 80)" "open-any unknown" <<'EOF'
usecase merge-legacy-nft; alws 22 80
EOF
check "legacy: rules are read through the kernel table list (iptables and ip6tables)" "blocked open-any true" <<'EOF'
usecase legacy-drop; echo "$(alws 3306 22) $(fws)"
EOF
check "legacy: a table the kernel has not loaded is not listed and counts as no rules" "0 open-any no-deny-policy false" <<'EOF'
usecase legacy-drop notables; v="$(alwr 22)"; f="$(fws)"
echo "$({ grep -c -e '-S' "$SBX/calls.iptables" 2>/dev/null || true; } | head -n1) $v $f"
EOF
check "unreadable: failed nft and iptables reads are not replaced by the empty legacy table" "unknown not-evaluated null" <<'EOF'
usecase unreadable notables; echo "$(alwr 22) $(fws)"
EOF
check "unreadable: a failed nft read with a readable legacy table" "unknown not-evaluated null" <<'EOF'
usecase nft-unreadable-only; echo "$(alwr 22) $(fws)"
EOF
check "unreadable: no firewall tool at all" "unknown not-evaluated null" <<'EOF'
HAS_LIST=""; echo "$(alwr 22) $(fws)"
EOF
check "privilege: not root and no sudo" "unknown no-privilege null" <<'EOF'
usecase ipt-clean-drop; FAKE_UID=1000; echo "$(alwr 22) $(fws)"
EOF
check "sudo is probed once per run" "1" <<'EOF'
fake_sudo() { echo x >> "$SBX/sudo.calls"; return 1; }
SUDO_BIN="fake_sudo"
_can_sudo || true; _can_sudo || true; _can_sudo || true
wc -l < "$SBX/sudo.calls" | tr -d ' '
EOF

# --- firewall: NAT ---
check "nat: nft dnat port overrides a blocked verdict" "unknown nat-forwarded|open-any rule-accept-any|blocked policy-drop-no-accept" <<'EOF'
usecase nft-inet-dnat; echo "$(alwr 8080)|$(alwr 22)|$(alwr 3306)"
EOF
check "nat: a dnat rule without a port list overrides every blocked verdict" "unknown nat-forwarded|open-any rule-accept-any" <<'EOF'
usecase nft-dnat-all; echo "$(alwr 3306)|$(alwr 22)"
EOF
check "nat: iptables-nft DNAT shown by nft as an xt target" "unknown nat-forwarded|open-any rule-accept-any" <<'EOF'
usecase nft-xt-dnat v4only; echo "$(alwr 8080)|$(alwr 22)"
EOF
check "nat: legacy iptables nat is read even when nft is readable" "unknown nat-forwarded|open-any rule-accept-any|blocked policy-drop-no-accept" <<'EOF'
usecase legacy-nat-with-nft v4only; echo "$(alwr 8080)|$(alwr 22)|$(alwr 3306)"
EOF

# --- firewall: ufw and firewalld ---
check "ufw: default allow without deny rows" "open-any ufw-default-allow" <<'EOF'
usecase ufw-default-allow; alwr 22
EOF
check "ufw: default allow with a deny row is unknown" "unknown unknown" <<'EOF'
usecase ufw-allow-with-deny; alws 3306 22
EOF
check "ufw: default deny (22 open, udp-only 53 no rule, 443 source-restricted, 8080 interface-only, 3306 no rule)" "open-any ufw-allow-any|blocked ufw-no-rule|restricted ufw-allow-scoped|unknown unparsable-rule|blocked ufw-no-rule" <<'EOF'
usecase ufw-deny-clean; echo "$(alwr 22)|$(alwr 53)|$(alwr 443)|$(alwr 8080)|$(alwr 3306)"
EOF
check "ufw: an allow after a deny covering the port is unknown" "unknown blocked" <<'EOF'
usecase ufw-deny-before-allow; alws 8443 22
EOF
check "ufw: raw INPUT rules next to the ufw jumps make every port unknown" "unknown unknown unknown" <<'EOF'
usecase ufw-raw-accept; alws 22 9200 3306
EOF
check "firewalld: only /tcp port entries count for TCP listeners" "blocked firewalld-no-port|open-any firewalld-port-open|blocked firewalld-no-port" <<'EOF'
usecase firewalld-ports; echo "$(alwr 8080)|$(alwr 9005)|$(alwr 22)"
EOF
check "firewalld: rich rules or forward-ports listed on following lines are not ignored" "unknown|unknown" <<'EOF'
usecase firewalld-rich-multiline; a="$(alwr 8080)"; b="$(alwr 22)"; echo "${a%% *}|${b%% *}"
EOF

# --- public address ---
# Case prelude: one private interface address, a DMI directory and metadata address in the sandbox,
# and a curl stub that answers with C_BODY, C_CODE and exit status C_RC
PUBIP='_host_addresses() { echo "eth0 v4 10.0.0.5/24"; }
_DMI_DIR="$SBX/dmi"; mkdir -p "$_DMI_DIR"; _IMDS_BASE="http://imds.test"
curl() { echo "$*" >> "$SBX/curl.calls"; printf "%s\n%s" "$C_BODY" "$C_CODE"; return "$C_RC"; }
# pubip VENDOR CURL_EXIT HTTP_STATUS BODY
pubip() {
  rm -f "$_DMI_DIR"/*
  case "$1" in aws) echo "Amazon EC2" > "$_DMI_DIR/sys_vendor" ;; azure) echo "7783-7084-3265-9085-8269-3286-77" > "$_DMI_DIR/chassis_asset_tag" ;; gcp) echo "Google Compute Engine" > "$_DMI_DIR/product_name" ;; *) echo "Dell Inc." > "$_DMI_DIR/sys_vendor" ;; esac
  C_RC=$2; C_CODE=$3; C_BODY=$4; detect_public_ip
}
HAS_LIST="curl"'
check "public address: a failed cloud metadata request is unknown (connection error, 403, 500, Azure 404, no curl)" "null null null null null null" <<EOF
$PUBIP
echo "\$(pubip aws 7 000 "") \$(pubip aws 0 403 "") \$(pubip gcp 0 500 "") \$(pubip gcp 28 000 "") \$(pubip azure 0 404 "") \$(HAS_LIST=""; pubip aws 0 200 54.1.2.3)"
EOF
check "public address: AWS and GCP 404 and an empty 2xx reply are no, a public reply is yes, no cloud is no" "false false false true false" <<EOF
$PUBIP
echo "\$(pubip aws 0 404 "") \$(pubip gcp 0 404 "") \$(pubip azure 0 200 "") \$(pubip aws 0 200 54.1.2.3) \$(pubip none 7 000 "")"
EOF
check "public address: metadata URL and DMI directory are not taken from the environment" "http://169.254.169.254 /sys/class/dmi/id" <<'EOF'
_IMDS_BASE="http://evil.example"; _DMI_DIR="/tmp/evil"; . "$LIB"
echo "$_IMDS_BASE $_DMI_DIR"
EOF

# --- ownership hint ---
check "ownership hint: only for a file still on disk, written by root through sudo" "hint|||" <<'EOF'
log() { printf '%s|' "$*"; }
OUTPUT_FILE="$SBX/out.json"; : > "$OUTPUT_FILE"; FAKE_UID=0
a="$(SUDO_USER=alice _OUT_WRITTEN=1 _owner_hint)"
b="$(SUDO_USER=alice _OUT_WRITTEN=0 _owner_hint)"
c="$(SUDO_USER=root _OUT_WRITTEN=1 _owner_hint)"
rm -f "$OUTPUT_FILE"; d="$(SUDO_USER=alice _OUT_WRITTEN=1 _owner_hint)"
[ "$a" = "$OUTPUT_FILE is owned by root; to read it as alice, run: sudo chown alice $OUTPUT_FILE|" ] && a=hint
echo "$a|$b|$c|$d"
EOF

# --- upload settings ---
check "upload: http:// is refused except loopback or HX_ALLOW_HTTP=1" "no yes yes no yes" <<'EOF'
t() { if _upload_endpoint_ok "$1"; then printf yes; else printf no; fi; }
echo "$(t http://example.com) $(t https://example.com) $(t http://127.0.0.1:8080) $(t http://127.0.0.1@example.com) $(HX_ALLOW_HTTP=1; t http://example.com)"
EOF
check "upload key: un-exported before the first external command in both scripts" "ok ok" <<'EOF'
chk() { awk '/export -n HX_API_KEY/ && !e { e = NR } /\$\(/ && !/^[ \t]*#/ && !c { c = NR } END { print (e && e < c) ? "ok" : "late" }' "$1"; }
echo "$(chk "$BUILDER") $(chk "$CONVERTER")"
EOF

# --- JSON assembly ---
check "json_escape: control characters, quote and backslash round-trip through jq" "true" <<'EOF'
s=$'a\x01b\x1b[31m"q\\\tz'
printf '{"n":"%s"}' "$(json_escape "$s")" | jq --arg s "$s" '.n == $s'
EOF
check "packages: odd pip entries neither stop the run nor break a line (2 valid lines)" "2" <<'EOF'
PIP_BIN="pip"; PIP_BINS=(pip)
pip() { printf '%s' '[{"name":"we\u0001ird","version":"1.0"},{"name":"zz","version":"2 beta"}]'; }
collect_packages
jq -c 'select(.packageManager == "pip")' "$PKG_LINES" | wc -l | tr -d ' '
EOF

# --- package sources ---
check "gem list: default gems, several versions, platform suffix, header" "bundler@2.3.0 bundler@2.4.10 json@2.6.3 nokogiri@1.15.4 rake@13.0.6" <<'EOF'
HAS_LIST="gem"
gem() { cat "$FX/gem-list.txt"; }
collect_packages
jq -r '.name + "@" + .version' "$PKG_LINES" | sort | tr '\n' ' ' | sed 's/ $//'
EOF
check "packages.measured: a failing rpm query is not measured" "0" <<'EOF'
HAS_LIST="rpm"
rpm() { return 1; }
collect_packages
echo "$PKGS_PROBED"
EOF
check "rpm: the purl carries the epoch and the source package, under the os-release ID" "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm|pkg:rpm/rocky/gpg-pubkey@350d275d-6279464b?distro=rocky-9.3" <<'EOF'
HAS_LIST="rpm"; OS_ID="rocky"; RPM_NS="rocky"; PURL_DISTRO="rocky-9.3"
rpm() { printf '%s\n' 'openssl-libs 3.0.7-24.el9 x86_64 1 openssl-3.0.7-24.el9.src.rpm' 'gpg-pubkey 350d275d-6279464b (none) (none) (none)'; }
collect_packages
jq -r '.purl' "$PKG_LINES" | tr '\n' '|' | sed 's/|$//'
EOF
check "rpm: Rocky Linux gets the namespace and distro qualifier of its os-release ID" "1 0" <<'EOF'
echo "$(grep -c 'opensuse\*) RPM_NS="opensuse"' "$BUILDER") $(grep -c 'rocky-linux' "$BUILDER" "$CONVERTER" | awk -F: '{s+=$2} END {print s}')"
EOF
check "packages.measured: pip alone is not an OS package inventory" "0" <<'EOF'
PIP_BIN="pip"; PIP_BINS=(pip)
pip() { printf '%s' '[{"name":"requests","version":"2.31.0"}]'; }
collect_packages
echo "$PKGS_PROBED"
EOF
check "packages.measured: dpkg rows are measured, removed packages skipped" "1 2" <<'EOF'
HAS_LIST="dpkg-query"
dpkg-query() { printf 'ii \tbash\t5.2-1\tamd64\tbash\nrc \told\t1.0\tamd64\told\nii \tlibc6\t2.39-0ubuntu8\tamd64\tglibc\n'; }
collect_packages
echo "$PKGS_PROBED $(wc -l < "$PKG_LINES" | tr -d ' ')"
EOF
check "dpkg: the source package name and version are recorded; the purl names the source only when it differs" "bash bash 5.2-1 -|libc6 glibc 2.39-0ubuntu8 glibc|libgcc-s1 gcc-14 14-20240412-0ubuntu1 gcc-14" <<'EOF'
HAS_LIST="dpkg-query"
dpkg-query() { printf 'ii \tbash\t5.2-1\tamd64\tbash\t5.2-1\nii \tlibc6\t2.39-0ubuntu8\tamd64\tglibc\t2.39-0ubuntu8\nii \tlibgcc-s1\t14-20240412-0ubuntu1+b1\tamd64\tgcc-14\t14-20240412-0ubuntu1\n'; }
collect_packages
jq -r '[.name, .srcName, .srcVersion, ((.purl | capture("upstream=(?<u>[^&]+)") | .u) // "-")] | join(" ")' "$PKG_LINES" | tr '\n' '|' | sed 's/|$//'
EOF
check "dpkg: without a source version no source package is recorded, the purl keeps the source name" "false glibc" <<'EOF'
HAS_LIST="dpkg-query"
dpkg-query() { printf 'ii \tlibc6\t2.39-0ubuntu8\tamd64\tglibc\t\n'; }
collect_packages
jq -r '[(has("srcName") | tostring), (.purl | capture("upstream=(?<u>[^&]+)") | .u)] | join(" ")' "$PKG_LINES"
EOF
check "apk: the origin becomes the purl upstream when it differs, and the source package" "busybox busybox 1.36.1-r29 pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64&distro=alpine-3.20|libcrypto3 openssl 3.3.2-r0 pkg:apk/alpine/libcrypto3@3.3.2-r0?arch=x86_64&distro=alpine-3.20&upstream=openssl|noorigin - - pkg:apk/alpine/noorigin@1-r0?distro=alpine-3.20" <<'EOF'
PURL_DISTRO="alpine-3.20"; _APK_DB="$SBX/apk"
printf 'P:busybox\nV:1.36.1-r29\nA:x86_64\no:busybox\n\nP:libcrypto3\nV:3.3.2-r0\nA:x86_64\no:openssl\n\nP:noorigin\nV:1-r0\n' > "$_APK_DB"
collect_packages
jq -r '[.name, .srcName, .srcVersion, .purl] | map(. // "-") | join(" ")' "$PKG_LINES" | tr '\n' '|' | sed 's/|$//'
EOF
check "extras: a java without a version line adds no component" "0" <<'EOF'
HAS_LIST="java"
java() { echo "no version here" >&2; }
detect_extras
wc -l < "$EXTRA_LINES" | tr -d ' '
EOF

# --- listening ports ---
check "ports: a failing ss falls back to netstat" "1 4" <<'EOF'
SS_BIN="ss"; NETSTAT_BIN="netstat"
ss() { return 1; }
netstat() { cat "$FX/netstat-tulpen.txt"; }
collect_open_ports
echo "$PORTS_PROBED $(wc -l < "$PORT_LINES" | tr -d ' ')"
EOF
check "ports: a failing ss without netstat is not measured" "0" <<'EOF'
SS_BIN="ss"
ss() { return 1; }
collect_open_ports
echo "$PORTS_PROBED"
EOF
check "ports: netstat tcp6/udp6 rows are recorded as tcp/udp" "tcp udp" <<'EOF'
NETSTAT_BIN="netstat"
netstat() { cat "$FX/netstat-tulpen.txt"; }
collect_open_ports
jq -r '.protocol' "$PORT_LINES" | sort -u | tr '\n' ' ' | sed 's/ $//'
EOF
check "ports: netstat UDP rows keep their process (SUDO_PORTS=1)" "systemd-resolve avahi-daemon sshd" <<'EOF'
NETSTAT_BIN="netstat"; SUDO_PORTS=1
netstat() { cat "$FX/netstat-tulpen.txt"; }
collect_open_ports
printf '%s %s %s' "$(jq -r 'select(.port == 53) | .service' "$PORT_LINES")" "$(jq -r 'select(.port == 5353) | .service' "$PORT_LINES")" "$(jq -r 'select(.port == 22) | .service' "$PORT_LINES" | sort -u)"
EOF
check "ports: busybox netstat rows (no User and Inode columns) keep their process" "8022 nc 12" <<'EOF'
NETSTAT_BIN="netstat"; SUDO_PORTS=1
netstat() { printf '%s\n' 'Active Internet connections (only servers)' 'Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name' 'tcp        0      0 :::8022                 :::*                    LISTEN      12/nc'; }
collect_open_ports
jq -r '[(.port|tostring), .service, .pid] | join(" ")' "$PORT_LINES"
EOF
check "ports: ss process column with a space in the name" "22 tcp sshd 812|631 tcp Web Content 99" <<'EOF'
SS_BIN="ss"; SUDO_PORTS=1
ss() { printf '%s\n' 'tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=3))' 'tcp   LISTEN 0      5          127.0.0.1:631       0.0.0.0:*    users:(("Web Content",pid=99,fd=7))'; }
collect_open_ports
jq -r '[(.port|tostring), .protocol, .service, .pid] | join(" ")' "$PORT_LINES" | tr '\n' '|' | sed 's/|$//'
EOF

# --- running services ---
# svc EXECSTART [NO_VALUE]: collect_services against one running unit with this ExecStart value; prints
# the recorded executable. With NO_VALUE=1 the systemctl stub rejects --value, as systemd before 230 does.
SVC='svc() {
  HX_COLLECT_SERVICES=1; HAS_LIST="systemctl"; SVC_EXEC="$1"; SVC_NO_VALUE="${2:-0}"
  systemctl() {
    local a value=0
    for a in "$@"; do if [ "$a" = "--value" ]; then value=1; fi; done
    case "$1" in
      list-units) echo "demo.service loaded active running Demo" ;;
      show)
        if [ "$value" = "1" ] && [ "$SVC_NO_VALUE" = "1" ]; then echo "systemctl: unrecognized option --value" >&2; return 1; fi
        if [ "$value" = "1" ]; then echo "$SVC_EXEC"; else echo "ExecStart=$SVC_EXEC"; fi ;;
    esac
  }
  _owner_pkg() { printf "pkg"; }
  collect_services || true
  cut -f2 "$SVC_LINES"
}'
check "services: path= inside an argument is not taken as the executable" "/usr/bin/prometheus" <<EOF
$SVC
svc '{ path=/usr/bin/prometheus ; argv[]=/usr/bin/prometheus --storage.tsdb.path=/var/lib/prometheus/data ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }'
EOF
check "services: systemctl without --value (systemd before 230)" "/usr/sbin/sshd" <<EOF
$SVC
svc '{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }' 1
EOF
check "services: interpreter-launched unit resolves to the script" "/opt/app/run.py" <<EOF
$SVC
svc '{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 /opt/app/run.py --port 8000 ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }'
EOF

# --- converter ---
# mklog HOST: the fixture snapshot log with HOST as its host name; conv: the converter on that log,
# without upload settings from the environment. HOSTN is this host's name in lower case.
CONV='HOSTN="$( (hostname 2>/dev/null || cat /proc/sys/kernel/hostname) | tr "[:upper:]" "[:lower:]")"
mklog() { sed "s/@HOST@/$1/g" "$FX/osquery-snapshot.log" > "$SBX/snap.log"; }
conv() { env -u HX_API_KEY -u HX_ENDPOINT -u ENV_NAME -u ASSET_ID bash "$CONVERTER" --input "$SBX/snap.log" "$@" 2>"$SBX/conv.err"; }'
check "converter: multi-arch packages get distinct bom-refs" "3 3" <<EOF
$CONV
mklog "\$HOSTN"; conv > "\$SBX/out.json"
jq -r '[.components[] | select(.type == "library") | ."bom-ref"] | "\(length) \(unique | length)"' "\$SBX/out.json"
EOF
check "converter: a truncated last line is skipped" "CycloneDX" <<EOF
$CONV
mklog "\$HOSTN"; printf '{"name":"pack_obom_obom_kernel_info","action":"snap' >> "\$SBX/snap.log"
conv | jq -r '.bomFormat'
EOF
check "converter: a log from another host is refused" "refused" <<EOF
$CONV
mklog "other-host.example"
if conv > "\$SBX/out.json"; then echo converted; else echo refused; fi
EOF
check "converter: --allow-foreign-host converts without fingerprint and patch date" "0" <<EOF
$CONV
mklog "other-host.example"; conv --allow-foreign-host > "\$SBX/out.json"
jq '[.metadata.component.properties[] | select(.name | test("asset.fingerprint|os.lastPatchDate"))] | length' "\$SBX/out.json"
EOF
check "converter: two qualified names are compared in full; a short name is compared by first label" "refused converted converted" <<EOF
$CONV
hostname() { echo WEB-01.corp.example; }; export -f hostname
mklog "web-01.other.example"; if conv >/dev/null; then a=converted; else a=refused; fi
mklog "web-01.corp.example"; if conv >/dev/null; then b=converted; else b=refused; fi
mklog "web-01"; if conv >/dev/null; then c=converted; else c=refused; fi
echo "\$a \$b \$c"
EOF
check "converter: lines from two hosts are refused; with the flag every query comes from the host of the newest system_info" "refused other-host 1 0 0" <<EOF
$CONV
mklog "\$HOSTN"; cat "\$FX/osquery-snapshot-second-host.log" >> "\$SBX/snap.log"
if conv >/dev/null; then a=converted; else a=refused; fi
conv --allow-foreign-host > "\$SBX/out.json"
echo "\$a \$(jq -r '.metadata.component.name' "\$SBX/out.json") \$(jq '[.components[] | select(.name == "other-only-pkg")] | length' "\$SBX/out.json") \$(jq '[.components[] | select(.name == "openssl")] | length' "\$SBX/out.json") \$(jq '[.metadata.component.properties[] | select(.name | test("asset.fingerprint"))] | length' "\$SBX/out.json")"
EOF
check "converter: REJECT rule under ACCEPT policy is unknown, not false" "unknown" <<EOF
$CONV
mklog "\$HOSTN"; conv | jq -r '.metadata.component.properties[] | select(.name == "hexamind:obom:network.firewallEnabled") | .value'
EOF
check "converter: the root is a platform, the OS name is the scanner identifier and the log name is kept" "platform ubuntu Ubuntu os:ubuntu@" <<EOF
$CONV
mklog "\$HOSTN"; conv | jq -r '(.components[] | select(.type == "operating-system")) as \$o | [.metadata.component.type, \$o.name, (\$o.properties[] | select(.name == "hexamind:obom:os.name") | .value), (\$o."bom-ref" | sub("@.*"; "@"))] | join(" ")'
EOF
check "converter: an OS outside the scanner list keeps its name and gets no os.name" "Arch Linux 0" <<EOF
$CONV
mklog "\$HOSTN"; sed -i 's/"platform":"ubuntu"/"platform":"arch"/; s/"name":"Ubuntu"/"name":"Arch Linux"/' "\$SBX/snap.log"
conv | jq -r '(.components[] | select(.type == "operating-system")) as \$o | [\$o.name, ([\$o.properties[]? | select(.name == "hexamind:obom:os.name")] | length | tostring)] | join(" ")'
EOF
check "converter: dpkg source package from the source column, with its own version when given" "glibc 2.38-1 openssl 3.0.13-0ubuntu3" <<EOF
$CONV
mklog "\$HOSTN"; sed -i 's/"arch":"amd64","source":"glibc"/"arch":"amd64","source":"glibc (2.38-1)"/' "\$SBX/snap.log"
conv | jq -r '[.components[] | select(."bom-ref" | test("^dpkg:.*:amd64\$")) | (.properties[] | select(.name | startswith("aquasecurity:trivy:")) | .value)] | join(" ")'
EOF
check "converter: rpm purls carry the source package when the log has it" "a?arch=x86_64&upstream=src-1-2.src.rpm b?arch=x86_64" <<EOF
$CONV
mklog "\$HOSTN"
printf '{"name":"pack_obom_obom_rpm_packages","hostIdentifier":"%s","unixTime":1700000600,"action":"snapshot","snapshot":[{"name":"a","version":"1","release":"2","epoch":"","arch":"x86_64","source":"src-1-2.src.rpm"},{"name":"b","version":"1","release":"2","epoch":"","arch":"x86_64"}]}\n' "\$HOSTN" >> "\$SBX/snap.log"
conv | jq -r '[.components[] | select(.purl // "" | test("^pkg:rpm/.*@1-2")) | .purl | sub("&distro=[^&]*"; "") | sub("^.*/(?<n>[^/]*)@1-2"; .n)] | join(" ")'
EOF
check "pack: the rpm query reads the source package" "1" <<EOF
grep -c 'arch, source FROM rpm_packages' "\$FX/../../obom/osquery-obom.pack.conf"
EOF
check "converter: distributions that osquery reports as rhel are told apart" "rocky/rocky/Rocky Linux AlmaLinux/almalinux/ CentOS Stream/centos/ oracle/oracle/Oracle Linux Server redhat/redhat/Red Hat Enterprise Linux" <<EOF
$CONV
for x in "Rocky Linux|a" "AlmaLinux|a" "CentOS Stream|a" "Red Hat Enterprise Linux|oraclelinux-release" "Red Hat Enterprise Linux|redhat-release"; do
  mklog "\$HOSTN"
  jq -c --arg n "\${x%%|*}" --arg p "\${x#*|}" 'if (.name | endswith("obom_os_version")) then .snapshot |= map(.name = \$n | .platform = "rhel" | .version = (\$n + " release 9.3 (X)"))
    elif (.name | endswith("obom_deb_packages")) then .name |= sub("deb_packages"; "rpm_packages") | .snapshot = [{name: \$p, version: "1", release: "2", arch: "x86_64"}] else . end' "\$SBX/snap.log" > "\$SBX/x" && mv "\$SBX/x" "\$SBX/snap.log"
  conv | jq -j '(.components[] | select(.type == "operating-system")) as \$o | \$o.name, "/", ([.components[] | .purl // "" | select(test("^pkg:rpm/[^/]*/(a|[a-z]*-release)@")) | split("/")[1]] | first), "/", ([\$o.properties[]? | select(.name == "hexamind:obom:os.name") | .value] | first // ""), " "'
done | sed 's/ $//'
EOF
check "converter: unmeasured values are left out, not written as empty strings" "0" <<EOF
$CONV
mklog "\$HOSTN"; conv | jq '[.. | objects | select(has("name") and has("value") and .value == "")] | length'
EOF
check "converter: document timestamp is the newest snapshot time" "2023-11-14T22:23:20Z" <<EOF
$CONV
mklog "\$HOSTN"; conv | jq -r '.metadata.timestamp'
EOF
check "converter: an option without its value exits 2" "[exit 2]" <<EOF
bash "\$CONVERTER" --input 2>/dev/null
EOF
check "converter: file sink replaces a symlink instead of writing through it, mode 600" "keep 600" <<EOF
$CONV
mklog "\$HOSTN"; echo keep > "\$SBX/target"; ln -s "\$SBX/target" "\$SBX/link.json"
conv --sink file --output "\$SBX/link.json"
printf '%s %s' "\$(head -c 4 "\$SBX/target")" "\$(stat -c %a "\$SBX/link.json")"
EOF
check "converter: --no-hostname records the placeholder, or the asset ID, and the hostname is nowhere in the document" "unnamed-host srv-01 0" <<EOF
$CONV
mklog "\$HOSTN"
a="\$(conv --no-hostname --no-fingerprint | tee "\$SBX/nh.json" | jq -r '.metadata.component.name')"
b="\$(conv --no-hostname --asset-id srv-01 | jq -r '.metadata.component.name')"
printf '%s %s %s' "\$a" "\$b" "\$(grep -c -i -F -- "\$HOSTN" "\$SBX/nh.json")"
EOF
check "converter: HX_NO_HOSTNAME=1 and HX_NO_HARDWARE=1 equal the options" "unnamed-host false" <<EOF
$CONV
mklog "\$HOSTN"
HX_NO_HOSTNAME=1 HX_NO_HARDWARE=1 HX_NO_FINGERPRINT=1 bash "\$CONVERTER" --input "\$SBX/snap.log" 2>/dev/null | jq -r '[.metadata.component.name, (.metadata.component.properties[] | select(.name == "hexamind:obom:hardware.measured") | .value)] | join(" ")'
EOF
check "converter: no hostname, no fingerprint, no asset ID is not uploaded (exit 1)" "1 [exit 1]" <<EOF
$CONV
mklog "\$HOSTN"
rc=0; HX_API_KEY=k HX_ENDPOINT=https://192.0.2.1 bash "\$CONVERTER" --input "\$SBX/snap.log" --sink hexamind --no-hostname --no-fingerprint 2>"\$SBX/g.err" || rc=\$?
grep -c 'not uploaded: no host name' "\$SBX/g.err"; exit \$rc
EOF
check "converter: a log without system_info (no host name) is not uploaded (exit 1)" "1 [exit 1]" <<EOF
grep -v obom_system_info "\$FX/osquery-snapshot.log" > "\$SBX/snap.log"
curl() { echo 000; }; export -f curl
rc=0; HX_API_KEY=k HX_ENDPOINT=https://192.0.2.1 bash "\$CONVERTER" --input "\$SBX/snap.log" --sink hexamind 2>"\$SBX/g.err" || rc=\$?
grep -c 'not uploaded: no host name' "\$SBX/g.err"; exit \$rc
EOF
check "converter: the same log with --env-name is uploaded" "1 0" <<EOF
grep -v obom_system_info "\$FX/osquery-snapshot.log" > "\$SBX/snap.log"
curl() { case "\$1" in --version) echo "curl 8.5.0 (x86_64-pc-linux-gnu)" ;; *) echo 200 ;; esac; }; export -f curl
rc=0; HX_API_KEY=k HX_ENDPOINT=https://192.0.2.1 bash "\$CONVERTER" --input "\$SBX/snap.log" --sink hexamind --env-name web-01 2>"\$SBX/g.err" || rc=\$?
echo "\$(grep -c 'uploaded (HTTP 200)' "\$SBX/g.err") \$rc"
EOF
check "converter: curl older than 7.55 is refused before the upload" "1 [exit 1]" <<EOF
$CONV
mklog "\$HOSTN"
curl() { case "\$1" in --version) echo "curl 7.29.0 (x86_64-redhat-linux-gnu)" ;; *) echo 200 ;; esac; }; export -f curl
rc=0; HX_API_KEY=k HX_ENDPOINT=https://192.0.2.1 bash "\$CONVERTER" --input "\$SBX/snap.log" --sink hexamind --env-name web-01 2>"\$SBX/g.err" || rc=\$?
grep -c 'curl 7.55 or later' "\$SBX/g.err"; exit \$rc
EOF
check "converter: an invalid --asset-id exits 2" "[exit 2]" <<EOF
$CONV
mklog "\$HOSTN"; conv --asset-id 'bad id'
EOF
check "converter: a failing jq step stops the run (checksum update, host selection)" "[exit 1]|[exit 1]" <<EOF
$CONV
printf '#!/bin/sh\ncase "\$*" in *"\$JQ_FAIL_ON"*) exit 5 ;; esac\nexec jq "\$@"\n' > "\$SBX/jqw"; chmod +x "\$SBX/jqw"
mklog "\$HOSTN"; a="\$(JQ_BIN="\$SBX/jqw" JQ_FAIL_ON='= \$cs' conv | head -c 1; echo " [exit \${PIPESTATUS[0]}]")"
cat "\$FX/osquery-snapshot-second-host.log" >> "\$SBX/snap.log"
b="\$(JQ_BIN="\$SBX/jqw" JQ_FAIL_ON='== \$h)' conv --allow-foreign-host | head -c 1; echo " [exit \${PIPESTATUS[0]}]")"
echo "\${a# }|\${b# }"
EOF
check "converter: --no-hardware leaves hardware out and marks it not measured" "1 true 0 false" <<EOF
$CONV
mklog "\$HOSTN"
hw='[.components[] | select(.type == "device" or .type == "firmware")] | length'
hm='.metadata.component.properties[] | select(.name == "hexamind:obom:hardware.measured") | .value'
printf '%s %s ' "\$(conv | jq "\$hw")" "\$(conv | jq -r "\$hm")"
printf '%s %s' "\$(conv --no-hardware | jq "\$hw")" "\$(conv --no-hardware | jq -r "\$hm")"
EOF

# --- builder command line: these exit before anything is collected ---
check "builder: --help prints the usage and writes no file" "Usage: 0" <<'EOF'
cd "$WORK" && rm -f opsbom.cdx.json
printf '%s ' "$(bash "$BUILDER" --help | head -n 1 | cut -c1-6)"; if [ -e opsbom.cdx.json ]; then echo 1; else echo 0; fi
EOF
check "builder: --help lists every option the parser accepts" "" <<'EOF'
help="$(bash "$BUILDER" --help)"
for o in $(sed -n '/^while \[ \$# -gt 0 \]/,/^done/p' "$BUILDER" | grep -oE '^ +[-a-z|]+\)' | tr -d ' )' | tr '|' '\n'); do
  printf '%s\n' "$help" | grep -qE -- "(^|[ ,])$o([ ,]|\$)" || printf '%s ' "$o"
done
EOF
check "builder: --version prints the version" "rsbom_builder.sh 1.2.0" <<'EOF'
bash "$BUILDER" --version
EOF
# the receiver is the server that HX_ENDPOINT names, which need not be the hosted service: no message names it
check "collectors and converter: no message outside comments names Hexamind Platform" "" <<'EOF'
for f in "$BUILDER" "$CONVERTER" "$FX/../../rsbom_builder.ps1"; do
  { grep -n 'Hexamind Platform' "$f" || true; } | { grep -vE '^[0-9]+:[[:space:]]*#' || true; } | sed "s|^|${f##*/}:|"
done
EOF
check "builder: an unknown option exits 2 and writes no file" "0 [exit 2]" <<'EOF'
cd "$WORK" && rm -f opsbom.cdx.json
rc=0; bash "$BUILDER" --no-such-option 2>/dev/null || rc=$?
if [ -e opsbom.cdx.json ]; then echo 1; else echo 0; fi; exit $rc
EOF
check "builder: an option without its value exits 2" "[exit 2]" <<'EOF'
bash "$BUILDER" --output 2>/dev/null
EOF
check "builder: a bad on/off value exits 2" "[exit 2]" <<'EOF'
HX_NO_HARDWARE=yes bash "$BUILDER" 2>/dev/null
EOF
check "builder: --help says the local file is removed after an upload and documents -o -" "1 1" <<'EOF'
h="$(bash "$BUILDER" --help)"
printf '%s %s' "$(grep -c '^After a successful upload the local file is removed\.$' <<< "$h")" "$(grep -c -e '-o, --output FILE .*- for standard output' <<< "$h")"
EOF
check "builder: an invalid --asset-id exits 2 before anything is collected" "1 [exit 2]" <<'EOF'
rc=0; HX_NO_HARDWARE=yes bash "$BUILDER" --asset-id 'bad id' 2>"$SBX/e" || rc=$?
grep -c -e '--asset-id: start with a letter or digit' "$SBX/e"; exit $rc
EOF
check "builder: an output path that is a directory exits 2 before anything is collected" "1 [exit 2]" <<'EOF'
rc=0; HX_NO_HARDWARE=yes bash "$BUILDER" -o "$SBX" 2>"$SBX/e" || rc=$?
grep -c 'output path is a directory' "$SBX/e"; exit $rc
EOF
check "builder: an option value starting with - is refused; -o - is accepted" "1 0" <<'EOF'
a="$(HX_NO_HARDWARE=yes bash "$BUILDER" --env-name --no-hostname 2>&1 | grep -c 'needs a value')" || true
b="$(HX_NO_HARDWARE=yes bash "$BUILDER" -o - 2>&1 | grep -c 'needs a value')" || true
echo "$a $b"
EOF
# --- further cases: PATH, ss rows, portability, key file, output directory, converter options ---
# p SCRIPT PATH: runs the PATH lines of SCRIPT (from _inh="" to export PATH=) with that PATH and prints the result
check "PATH: no empty or . entries; the builder puts system directories first, the converter keeps the caller's order" "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/x:/usr/bin /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin|/opt/x:/usr/bin /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" <<'EOF'
p() { local code; code="$(sed -n '/^_inh=""/,/^export PATH=/p' "$1")"; ( PATH="$2"; eval "$code"; printf '%s' "$PATH" ); }
a="$(p "$BUILDER" ':.:/opt/x::/usr/bin:') $(p "$BUILDER" '')"
b="$(p "$CONVERTER" ':.:/opt/x::/usr/bin:') $(p "$CONVERTER" '')"
if [ "$a" = "$b" ]; then echo "$a|same same"; else echo "$a|$b"; fi
EOF
check "PATH: relative entries are dropped by the builder and the converter" "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/x|/opt/x" <<'EOF'
p() { local code; code="$(sed -n '/^_inh=""/,/^export PATH=/p' "$1")"; ( PATH="$2"; eval "$code"; printf '%s' "$PATH" ); }
echo "$(p "$BUILDER" 'bin:/opt/x:../y:./z')|$(p "$CONVERTER" 'bin:/opt/x:../y:./z')"
EOF
check "ports: an ss line that is not a LISTEN or UNCONN row is not read as a port" "8080" <<'EOF'
SS_BIN="ss"; SUDO_PORTS=1
ss() { printf '%s\n' 'tcp   LISTEN 0      128          0.0.0.0:8080        0.0.0.0:*    users:(("a' 'tcp L 0 0 :22 ",pid=31,fd=3))'; }
collect_open_ports
jq -r '.port|tostring' "$PORT_LINES" | tr '\n' ' ' | sed 's/ $//'
EOF
check "portability: no tr class that busybox lacks" "0 0" <<'EOF'
echo "$(grep -c '\[:print:\]' "$BUILDER") $(grep -c '\[:print:\]' "$CONVERTER")"
EOF
check "upload: a key file writable by group or others is refused, nothing is sent" "1 [exit 1]" <<'EOF'
echo hx_env_dummy > "$SBX/k"; chmod 620 "$SBX/k"; rc=0
HX_NO_HARDWARE=1 HX_API_KEY_FILE="$SBX/k" HX_ENDPOINT=https://127.0.0.1:9 bash "$BUILDER" -o "$SBX/o.json" >/dev/null 2>"$SBX/e" || rc=$?
grep -c 'HX_API_KEY_FILE must be owned' "$SBX/e"; exit $rc
EOF
check "builder: an output path in a missing directory exits 2 before anything is collected" "1 [exit 2]" <<'EOF'
rc=0; HX_NO_HARDWARE=yes bash "$BUILDER" -o "$SBX/none/out.json" 2>"$SBX/e" || rc=$?
grep -c 'directory is missing or not writable' "$SBX/e"; exit $rc
EOF
check "converter: --output without --sink writes the file; -o is accepted" "1.7 1.7" <<'EOF'
bash "$CONVERTER" --input "$FX/osquery-snapshot.log" --allow-foreign-host --output "$SBX/a.json" >/dev/null 2>&1
bash "$CONVERTER" --input "$FX/osquery-snapshot.log" --allow-foreign-host -o "$SBX/b.json" >/dev/null 2>&1
echo "$(jq -r .specVersion "$SBX/a.json") $(jq -r .specVersion "$SBX/b.json")"
EOF
check "converter: --version prints the version" "obom-convert.sh 1.2.0" <<'EOF'
bash "$CONVERTER" --version
EOF
check "converter: a bad on/off value exits 2" "[exit 2]" <<'EOF'
HX_NO_HOSTNAME=yes bash "$CONVERTER" --input /dev/null 2>/dev/null
EOF

echo "----"
echo "passed $PASS / $N, failed $FAIL (builder: $BUILDER, converter: $CONVERTER)"
[ "$FAIL" = "0" ]
