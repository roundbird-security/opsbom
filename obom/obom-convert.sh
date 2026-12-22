#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Converts osquery snapshot logs (osquery-obom.pack.conf) into a CycloneDX 1.7 OBOM.
#
# Usage: bash obom-convert.sh [options]
#   --input LOG       snapshot log (default: /var/log/osquery/osqueryd.snapshots.log)
#   --sink KIND       stdout (default), file, or hexamind (upload)
#   -o, --output FILE output path; selects the file sink when --sink is not given (default: obom.json)
#   --env-name NAME   name recorded for the host (default: the host name in the log) env ENV_NAME
#   --asset-id ID     asset ID: [A-Za-z0-9._-], up to 64 chars               env ASSET_ID
#   --no-hostname     do not record the host name                            env HX_NO_HOSTNAME=1
#   --no-fingerprint  do not record the machine fingerprint                  env HX_NO_FINGERPRINT=1
#   --no-hardware     do not record CPU and firmware details                 env HX_NO_HARDWARE=1
#   --allow-foreign-host  convert a log written on another host
#   -h, --help        print this text and exit
#   --version         print the version and exit
#
# The hexamind sink needs HX_ENDPOINT and a collection key (HX_API_KEY or HX_API_KEY_FILE).
# More: https://github.com/roundbird-security/opsbom/blob/main/docs/reference.md#osquery
#
# Not printed by --help:
#   --input defaults to $OSQUERY_SNAPSHOT_LOG when it is set.
#   --no-hostname records --env-name, else the asset ID, else "unnamed-host". --no-hardware also leaves
#   out the system product name and manufacturer.
#   --allow-foreign-host converts a log from another host, or from several hosts (then the host of the
#   newest system_info line), and leaves out the machine fingerprint and the last patch date unless the
#   log is from this host.
#   With no host name, no fingerprint and no asset ID, the hexamind sink does not upload (exit 1).
#
# Environment only:
#   HX_ASSET_IMPORTANCE   optional asset importance 1-4 (1=low 2=medium 3=high 4=critical; 0 or unset = not set)
#   HX_COLLECT_PUBLIC_IP=1  also report whether the host holds a public address (yes/no only, never the address;
#                           container bridges and virtual interfaces are ignored). Read from the log, no network request.
#   JQ_BIN                path of the jq program (default: jq in PATH)
#   HX_API_KEY, HX_API_KEY_FILE or a systemd credential named hx_api_key: the key for the hexamind sink.
#     The key file must be owned by root or the current user and not writable by group or others.
#   HX_ENDPOINT must be https://. HX_ALLOW_HTTP=1 permits http:// for test servers (loopback hosts are always allowed)
#
# Needs bash and jq; the hexamind sink also needs OpenSSL 1.1.1 and curl 7.55.
# Reads the snapshot log and, when the log is from this host, the machine ID and the last patch date
# sources. Writes the OBOM to standard output, or with the file sink to the output path (mode 600,
# replaced by rename). Messages go to standard error.
# Listening ports are reported with a bind scope (loopback / any / interface), never the bound address.
#
# Exit codes: 0 converted (and, with the hexamind sink, sent); 1 any other failure, including a log
# from another host without --allow-foreign-host, a rejected key file and an upload that was not
# sent; 2 usage error (unknown option, missing value, invalid asset ID or on/off value).
set -euo pipefail
umask 077
# --- Environment: inherited settings are not trusted ---
# The key is un-exported before the first child process, so no child inherits it
HX_API_KEY="${HX_API_KEY:-}"
export -n HX_API_KEY
export LC_ALL=C
# PATH: the absolute entries of the caller's PATH, in the caller's order (the system directories when
# none is left). Empty, "." and relative entries are dropped, so no command is looked up in the
# current directory.
_inh=""; IFS=: read -r -a _pp <<< "${PATH:-}" || true
for _d in ${_pp[@]+"${_pp[@]}"}; do case "$_d" in /*) _inh="${_inh:+$_inh:}$_d" ;; esac; done
export PATH="${_inh:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
# Variables that change how bash, curl and openssl load code or settings are not passed on
unset BASH_ENV ENV CDPATH CURL_HOME XDG_CONFIG_HOME OPENSSL_CONF 2>/dev/null || true
# Returns 0 when key file $1 (symlinks followed) is owned by root or the current user and not
# writable by group or others; another user could otherwise replace the key
_key_file_ok() {
  local o m
  o="$(stat -L -c %u "$1" 2>/dev/null)" && m="$(stat -L -c %a "$1" 2>/dev/null)" || return 1
  [ "$o" = "0" ] || [ "$o" = "$(id -u)" ] || return 1
  case "$m" in *[2367]?|*[2367]) return 1 ;; esac
  return 0
}

# --- Settings and command line ---
CONVERTER_VERSION="1.2.1"
SPEC_VERSION="1.7"
INPUT="${OSQUERY_SNAPSHOT_LOG:-/var/log/osquery/osqueryd.snapshots.log}"
SINK="stdout"; SINK_SET=0; OUT_SET=0
OUTPUT_FILE="obom.json"
ENV_NAME="${ENV_NAME:-}"
ASSET_ID="${ASSET_ID:-}"
# Trailing slashes are removed; the ingest path is appended at upload time
HX_ENDPOINT="${HX_ENDPOINT:-}"
while [ "${HX_ENDPOINT%/}" != "$HX_ENDPOINT" ]; do HX_ENDPOINT="${HX_ENDPOINT%/}"; done
HX_ASSET_IMPORTANCE="${HX_ASSET_IMPORTANCE:-}"
HX_COLLECT_PUBLIC_IP="${HX_COLLECT_PUBLIC_IP:-0}"
# On/off variables that leave identifying values out accept only 1 or 0 (empty counts as 0)
for _v in HX_NO_HOSTNAME HX_NO_FINGERPRINT HX_NO_HARDWARE; do
  case "${!_v:-}" in ""|0|1) ;; *) echo "$_v: use 1 or 0" >&2; exit 2 ;; esac
done
WANT_FINGERPRINT=1; [ "${HX_NO_FINGERPRINT:-0}" = "1" ] && WANT_FINGERPRINT=0
NO_HOSTNAME="${HX_NO_HOSTNAME:-0}"; [ -n "$NO_HOSTNAME" ] || NO_HOSTNAME=0
NO_HARDWARE="${HX_NO_HARDWARE:-0}"; [ -n "$NO_HARDWARE" ] || NO_HARDWARE=0
ALLOW_FOREIGN=0
JQ_BIN="${JQ_BIN:-jq}"

# Help text: the header lines from "# Converts osquery" to "# More:"
usage() { sed -n '/^# Converts osquery/,/^# More:/p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --input|--sink|--output|-o|--env-name|--asset-id)
      if [ $# -lt 2 ]; then echo "option $1 needs a value" >&2; usage >&2; exit 2; fi ;;
  esac
  case "$1" in
    --input) INPUT="$2"; shift 2 ;;
    --sink) SINK="$2"; SINK_SET=1; shift 2 ;;
    --output|-o) OUTPUT_FILE="$2"; OUT_SET=1; shift 2 ;;
    --env-name) ENV_NAME="$2"; shift 2 ;;
    --asset-id) ASSET_ID="$2"; shift 2 ;;
    --no-fingerprint) WANT_FINGERPRINT=0; shift ;;
    --no-hostname) NO_HOSTNAME=1; shift ;;
    --no-hardware) NO_HARDWARE=1; shift ;;
    --allow-foreign-host) ALLOW_FOREIGN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --version) echo "obom-convert.sh $CONVERTER_VERSION"; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# --output without --sink writes the file
if [ "$OUT_SET" = "1" ] && [ "$SINK_SET" = "0" ]; then SINK="file"; fi
# Asset ID format, checked before the log is read
if [ -n "$ASSET_ID" ] && ! printf '%s' "$ASSET_ID" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'; then
  echo "--asset-id: start with a letter or digit, then use [A-Za-z0-9._-], up to 64 characters" >&2; exit 2
fi
ENV_NAME_GIVEN="$ENV_NAME"

# Name without the hostname: the asset ID, or a fixed placeholder
if [ "$NO_HOSTNAME" = "1" ] && [ -z "$ENV_NAME" ]; then
  if printf '%s' "$ASSET_ID" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'; then ENV_NAME="$ASSET_ID"; else ENV_NAME="unnamed-host"; fi
fi

log()  { echo "[*] $*" >&2; }
warn() { echo "[!] $*" >&2; }
die()  { echo "[x] $*" >&2; exit 1; }
has()  { command -v "$1" >/dev/null 2>&1; }

has "$JQ_BIN" || die "jq not found; install jq or set JQ_BIN"
[ -r "$INPUT" ] || die "snapshot log not readable: $INPUT (run osqueryd with osquery-obom.pack.conf, or pass --input)"
case "$SINK" in stdout|file|hexamind) ;; *) die "--sink: use stdout, file or hexamind" ;; esac
[ "$SINK" != "hexamind" ] || [ -n "$HX_ENDPOINT" ] || die "hexamind sink needs HX_ENDPOINT"
# Returns 0 when upload address $1 may be used: https only, except a loopback host or HX_ALLOW_HTTP=1
# (test servers). The host is taken after any user@ part, so http://127.0.0.1@example.com is refused.
_upload_endpoint_ok() {
  local e="$1" auth host
  case "$e" in
    [Hh][Tt][Tt][Pp][Ss]://?*) return 0 ;;
    [Hh][Tt][Tt][Pp]://?*) ;;
    *) return 1 ;;
  esac
  [ "${HX_ALLOW_HTTP:-}" = "1" ] && return 0
  auth="${e#*://}"; auth="${auth%%[/?#]*}"; auth="${auth##*@}"
  case "$auth" in "[::1]"|"[::1]:"*) return 0 ;; esac
  host="${auth%:[0-9]*}"
  [[ "$host" =~ ^([Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt]|127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})$ ]]
}
[ "$SINK" != "hexamind" ] || _upload_endpoint_ok "$HX_ENDPOINT" || die "HX_ENDPOINT must start with https:// (HX_ALLOW_HTTP=1 allows http:// for test servers)"
# curl --proto value: the scheme that was checked above is the only one curl may use
case "$HX_ENDPOINT" in [Hh][Tt][Tt][Pp][Ss]://*) UPLOAD_PROTO="=https" ;; *) UPLOAD_PROTO="=http" ;; esac

# Work directory (mode 700, removed at exit). As root, an inherited TMPDIR is not used: it could be
# a directory that another user can write to.
[ "$(id -u)" != "0" ] || unset TMPDIR
TMPDIR_CONV="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_CONV"' EXIT

# --- Values read from this host ---
_sha256_hex() {
  if has sha256sum; then sha256sum | awk '{print $1}'
  elif has shasum; then shasum -a 256 | awk '{print $1}'
  else openssl dgst -sha256 | awk '{print $NF}'; fi
}

# Machine fingerprint, computed as in the collector: SHA-256 of a fixed, public prefix and the machine ID;
# the raw IDs are not written. Prints "<fingerprint>", or "<fingerprint> <full fingerprint>" when the
# DMI product_uuid is readable, or nothing when no valid machine ID (32 hex digits) is found.
FP_SALT="hx-asset-fp-v1"
compute_machine_fingerprint() {
  local _mid="" _f=""
  for _f in /etc/machine-id /var/lib/dbus/machine-id; do
    if [ -r "$_f" ]; then _mid=$(tr -d '[:space:]' < "$_f" | tr 'A-F' 'a-f'); [ -n "$_mid" ] && break; fi
  done
  if ! printf '%s' "$_mid" | grep -qE '^[0-9a-f]{32}$'; then printf ''; return; fi
  local _fp="" _sec=""
  _fp=$(printf '%s' "${FP_SALT}|${_mid}|" | _sha256_hex)
  [ -r /sys/class/dmi/id/product_uuid ] && _sec=$(tr -d '[:space:]' < /sys/class/dmi/id/product_uuid | tr 'A-F' 'a-f')
  if [ -n "$_sec" ]; then printf '%s %s' "$_fp" "$(printf '%s' "${FP_SALT}|${_mid}|${_sec}" | _sha256_hex)"; else printf '%s' "$_fp"; fi
}

# Prints the last patch date (YYYY-MM-DD) or nothing: the last install or upgrade line of the dpkg log
# (else the dpkg status file time); without a dpkg log, the time of the rpm or apk database
detect_last_patch_date() {
  local _d=""
  if [ -r /var/log/dpkg.log ]; then
    _d=$(grep -hE ' (install|upgrade) ' /var/log/dpkg.log 2>/dev/null | tail -1 | awk '{print $1}' || true)
    [ -z "$_d" ] && [ -r /var/lib/dpkg/status ] && _d=$(date -u -r /var/lib/dpkg/status +%Y-%m-%d 2>/dev/null || echo "")
  else
    for _f in /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages /var/lib/rpm/Packages.db /lib/apk/db/installed; do
      if [ -r "$_f" ]; then _d=$(date -u -r "$_f" +%Y-%m-%d 2>/dev/null || echo ""); break; fi
    done
  fi
  if printf '%s' "$_d" | grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'; then printf '%s' "$_d"; else printf ''; fi
}

# serialNumber: uuidgen, else the kernel UUID source, else a version 4 UUID built from /dev/urandom;
# when none is available the document has no serialNumber
if has uuidgen; then UUID=$(uuidgen | tr '[:upper:]' '[:lower:]')
elif [ -r /proc/sys/kernel/random/uuid ]; then UUID=$(cat /proc/sys/kernel/random/uuid)
elif [ -r /dev/urandom ] && has od; then
  UUID=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | awk '{printf "%s-%s-4%s-%s%s-%s", substr($0,1,8), substr($0,9,4), substr($0,14,3), "a", substr($0,18,3), substr($0,21,12)}')
else UUID=""; fi
TIMESTAMP_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# --- Snapshot log ---
SNAP="$TMPDIR_CONV/snap.json"
SNAP_LINES="$TMPDIR_CONV/lines.ndjson"
# Snapshot lines only. Lines that are not complete JSON (a line still being written) are skipped.
"$JQ_BIN" -R -c '(try fromjson catch null) | select(type == "object" and .action == "snapshot" and (.name|type) == "string")' "$INPUT" > "$SNAP_LINES" 2>/dev/null \
  || die "snapshot log parse failed: $INPUT"

# One host per document: lines are taken from the hostIdentifier of the newest system_info line
HOST_IDS="$("$JQ_BIN" -s -r '[.[] | (.hostIdentifier // "") | tostring] | unique | length' "$SNAP_LINES")"
if [ "$HOST_IDS" -gt 1 ]; then
  [ "$ALLOW_FOREIGN" = "1" ] || die "snapshot log holds lines from $HOST_IDS hosts (hostIdentifier); pass --allow-foreign-host to convert the host of the newest system_info line"
  "$JQ_BIN" -s -e 'map(select(.name | test("obom_system_info$"))) | length > 0' "$SNAP_LINES" >/dev/null \
    || die "snapshot log holds lines from $HOST_IDS hosts and no system_info line to choose one"
  "$JQ_BIN" -s -c '(map(select(.name | test("obom_system_info$"))) | max_by((.unixTime | tonumber?) // 0) | (.hostIdentifier // "") | tostring) as $h
    | .[] | select(((.hostIdentifier // "") | tostring) == $h)' "$SNAP_LINES" > "$SNAP_LINES.one" || die "snapshot log parse failed: $INPUT"
  mv -f "$SNAP_LINES.one" "$SNAP_LINES"
fi
# Newest snapshot of each pack query, keyed by query name without the pack prefix
"$JQ_BIN" -s 'map(.name |= ((capture("(?<q>obom_(os_version|kernel_info|system_info|platform_info|listening_ports|interface_addresses|iptables|firewall_units|security_processes|security_units|deb_packages|rpm_packages))$") .q) // .)) | group_by(.name) | map(max_by(.unixTime // 0)) | map({key: .name, value: (.snapshot // [])}) | from_entries' "$SNAP_LINES" > "$SNAP" \
  || die "snapshot log parse failed: $INPUT"
[ "$("$JQ_BIN" 'length' "$SNAP")" != "0" ] || die "no snapshot lines in $INPUT (check that the pack is scheduled, or wait one interval)"
log "queries present: $("$JQ_BIN" -r 'keys | join(",")' "$SNAP")"

# Document timestamp: newest unixTime among the snapshot lines, else the current time
SNAP_TS="$("$JQ_BIN" -s -r '[.[] | .unixTime | tonumber? | select(. > 0)] | max // empty | todate' "$SNAP_LINES" 2>/dev/null || true)"
case "$SNAP_TS" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*Z) TIMESTAMP_UTC="$SNAP_TS" ;; esac

# Host check: system_info.hostname of the log against this host's name (full names when both are qualified, else first labels)
LOG_HOST="$("$JQ_BIN" -r '(.obom_system_info // [])[0].hostname // "" | ascii_downcase' "$SNAP")"
LOCAL_HOST="$( (hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n) | tr '[:upper:]' '[:lower:]')"
SAME_HOST=0
if [ -n "$LOG_HOST" ]; then
  case "$LOG_HOST|$LOCAL_HOST" in
    *.*"|"*.*) if [ "$LOG_HOST" = "$LOCAL_HOST" ]; then SAME_HOST=1; fi ;;
    *) if [ "${LOG_HOST%%.*}" = "${LOCAL_HOST%%.*}" ]; then SAME_HOST=1; fi ;;
  esac
fi
if [ "$SAME_HOST" != "1" ]; then
  if [ -n "$LOG_HOST" ] && [ "$ALLOW_FOREIGN" != "1" ]; then
    die "snapshot log is from host '$LOG_HOST', not this host ('$LOCAL_HOST'); pass --allow-foreign-host to convert it without the machine fingerprint and last patch date"
  fi
  warn "log host not confirmed as this host; machine fingerprint and last patch date left out"
fi

# The machine fingerprint and last patch date describe this host, so they are read only for its own log
FP_PAIR=""
LAST_PATCH_DATE=""
if [ "$SAME_HOST" = "1" ]; then
  if [ "$WANT_FINGERPRINT" = "1" ]; then FP_PAIR="$(compute_machine_fingerprint)"; fi
  LAST_PATCH_DATE="$(detect_last_patch_date)"
fi
MACHINE_FP="${FP_PAIR%% *}"; MACHINE_FP_FULL=""
case "$FP_PAIR" in *" "*) MACHINE_FP_FULL="${FP_PAIR#* }";; esac
ASSET_IMPORTANCE=""
case "$HX_ASSET_IMPORTANCE" in
  ""|0) ;;
  1) ASSET_IMPORTANCE="low" ;;
  2) ASSET_IMPORTANCE="medium" ;;
  3) ASSET_IMPORTANCE="high" ;;
  4) ASSET_IMPORTANCE="critical" ;;
  *) warn "HX_ASSET_IMPORTANCE ignored: use 1-4 (1=low 2=medium 3=high 4=critical) or 0 for not set" ;;
esac
PUBLIC_IP_CHECKED=false
case "$HX_COLLECT_PUBLIC_IP" in ""|0|1) ;; *) warn "HX_COLLECT_PUBLIC_IP ignored: use 1 to record whether the host has a public address (default off)" ;; esac
[ "$HX_COLLECT_PUBLIC_IP" = "1" ] && PUBLIC_IP_CHECKED=true

# --- Document assembly ---
# The OBOM from the newest snapshot of each query. A query missing from the log is recorded as not
# measured: *.measured false, host values unknown or left out.
OUT_TMP="$TMPDIR_CONV/obom.json"
"$JQ_BIN" \
  --arg serial "$( [ -n "$UUID" ] && printf 'urn:uuid:%s' "$UUID" )" \
  --arg spec "$SPEC_VERSION" \
  --arg conv_ver "$CONVERTER_VERSION" \
  --arg ts "$TIMESTAMP_UTC" \
  --arg env_name "$ENV_NAME" \
  --argjson no_hw "$NO_HARDWARE" \
  --arg asset_id "$ASSET_ID" \
  --arg machine_fp "$MACHINE_FP" \
  --arg machine_fp_full "$MACHINE_FP_FULL" \
  --arg last_patch "$LAST_PATCH_DATE" \
  --arg importance "$ASSET_IMPORTANCE" \
  --argjson public_ip_checked "$PUBLIC_IP_CHECKED" '
def nz(s): (s // "") | tostring;
def nonempty(s): (nz(s) | length) > 0;
def tri(v): (if v == true then "true" elif v == false then "false" else "unknown" end);
def measured(name): has(name);
def rows(name): (.[name] // []);

# Public address tests, the same ranges as _is_public_ipv4 and _is_public_ipv6 in the collector
def public_v4:
  (split(".") | map(tonumber? // 999)) as $o
  | if ($o|length) != 4 or ($o|map(select(. > 255))|length) > 0 then false
    else ($o[0]) as $a | ($o[1]) as $b | ($o[2]) as $c
      | (( $a == 0 or $a == 10 or $a == 127
            or ($a == 100 and $b >= 64 and $b <= 127)
            or ($a == 169 and $b == 254)
            or ($a == 172 and $b >= 16 and $b <= 31)
            or ($a == 192 and $b == 0 and ($c == 0 or $c == 2))
            or ($a == 192 and $b == 168)
            or ($a == 198 and ($b == 18 or $b == 19))
            or ($a == 198 and $b == 51 and $c == 100)
            or ($a == 203 and $b == 0 and $c == 113)
            or $a >= 224 ) | not)
    end;
def public_v6: (ascii_downcase | split("%")[0]) as $ip | ($ip | test("^[23][0-9a-f]{3}:")) and ($ip | test("^2001:0*db8:") | not);
def is_public: (if contains(":") then public_v6 else public_v4 end);

# OS identity; package URL and CPE by OS ID (the osquery platform value). osquery reports the platform rhel
# for every distribution with a redhat-release file: Rocky Linux, AlmaLinux and CentOS are told apart by
# name, Oracle Linux, which also gets the Red Hat name, by its release package.
(rows("obom_os_version")[0] // {}) as $osrow |
(nz($osrow.platform) | ascii_downcase) as $os_platform |
(($os_platform == "rhel") and any(rows("obom_rpm_packages")[]; nz(.name) == "oraclelinux-release")) as $is_oracle |
(if $is_oracle then "Oracle Linux Server" else nz($osrow.name) end) as $os_name |
(if $os_platform != "rhel" then $os_platform
 elif $is_oracle then "ol"
 elif ($os_name | startswith("Rocky")) then "rocky"
 elif ($os_name | startswith("AlmaLinux")) then "almalinux"
 elif ($os_name | startswith("CentOS")) then "centos"
 else "rhel" end) as $os_id |
((nz($osrow.version) | capture("^(?<v>[0-9]+(\\.[0-9]+)?)") | .v) // (if nonempty($osrow.major) then (nz($osrow.major) + (if nonempty($osrow.minor) then "." + nz($osrow.minor) else "" end)) else "unknown" end)) as $os_version |
($os_version | split(".")) as $os_parts | ($os_parts[0]) as $os_major | (if ($os_parts | length) > 1 then $os_parts[1] else "" end) as $os_minor |
(if $os_id == "ubuntu" then {purl: ("pkg:deb/ubuntu/Ubuntu@" + $os_version), cpe: ("cpe:2.3:o:canonical:ubuntu_linux:" + $os_version + ":*:*:*:*:*:*:*")}
 elif $os_id == "debian" then {purl: ("pkg:deb/debian/debian@" + $os_version), cpe: ("cpe:2.3:o:debian:debian_linux:" + $os_version + ":*:*:*:*:*:*:*")}
 elif ($os_id == "rhel" or $os_id == "redhat") then {purl: ("pkg:rpm/redhat/redhat-enterprise-linux@" + $os_version), cpe: ("cpe:2.3:o:redhat:enterprise_linux:" + ($os_version|split(".")[0]) + ":*:*:*:*:*:*:*")}
 elif $os_id == "centos" then {purl: ("pkg:rpm/centos/centos@" + $os_version), cpe: ("cpe:2.3:o:centos:centos:" + $os_version + ":*:*:*:*:*:*:*")}
 elif $os_id == "rocky" then {purl: ("pkg:rpm/rocky/rocky@" + $os_version), cpe: ("cpe:2.3:o:rockylinux:rocky_linux:" + $os_version + ":*:*:*:*:*:*:*")}
 elif $os_id == "almalinux" then {purl: ("pkg:rpm/almalinux/almalinux@" + $os_version), cpe: ("cpe:2.3:o:almalinux:almalinux:" + $os_version + ":*:*:*:*:*:*:*")}
 elif $os_id == "fedora" then {purl: ("pkg:rpm/fedora/fedora@" + $os_version), cpe: ("cpe:2.3:o:fedoraproject:fedora:" + $os_version + ":*:*:*:*:*:*:*")}
 elif ($os_id == "amzn" or $os_id == "amazon") then {purl: ("pkg:rpm/amazonlinux/amazonlinux@" + $os_version), cpe: ("cpe:2.3:o:amazon:amazon_linux:" + $os_version + ":*:*:*:*:*:*:*")}
 elif $os_id == "alpine" then {purl: ("pkg:apk/alpine/alpine@" + $os_version), cpe: ("cpe:2.3:o:alpinelinux:alpine_linux:" + $os_version + ":*:*:*:*:*:*:*")}
 elif $os_id == "arch" then {purl: ("pkg:generic/archlinux@" + $os_version), cpe: ("cpe:2.3:o:archlinux:arch_linux:" + $os_version + ":*:*:*:*:*:*:*")}
 elif ($os_id == "ol" or $os_id == "oracle" or $os_id == "oraclelinux") then {purl: ("pkg:rpm/oracle/oracle_linux@" + $os_version), cpe: ("cpe:2.3:o:oracle:linux:" + $os_major + ":" + (if $os_minor == "" then "*" else $os_minor end) + ":*:*:*:*:*:*")}
 elif ($os_id == "sles" or $os_id == "suse") then {purl: ("pkg:rpm/suse/opensuse@" + $os_version), cpe: ("cpe:2.3:o:suse:linux_enterprise_server:" + $os_major + ":" + (if $os_minor == "" then "*" else "sp" + $os_minor end) + ":*:*:*:*:*:*")}
 elif $os_id == "opensuse-tumbleweed" then {purl: ("pkg:rpm/suse/opensuse@" + $os_version), cpe: "cpe:2.3:o:opensuse:tumbleweed:-:*:*:*:*:*:*:*"}
 elif ($os_id | startswith("opensuse")) then {purl: ("pkg:rpm/suse/opensuse@" + $os_version), cpe: ("cpe:2.3:o:opensuse:leap:" + $os_version + ":*:*:*:*:*:*:*")}
 elif $os_id == "photon" then {purl: ("pkg:generic/photon@" + $os_version), cpe: ("cpe:2.3:o:vmware:photon_os:" + $os_version + ":*:*:*:*:*:*:*")}
 else {purl: ("pkg:generic/" + (if $os_id == "" then "linux" else $os_id end) + "@" + $os_version), cpe: ""} end) as $os_ids |
# Package purl namespace (rpm) and distro qualifier (os-release ID and version)
(if ($os_id | startswith("opensuse")) then "opensuse"
 elif ($os_ids.purl | startswith("pkg:rpm/")) then ($os_ids.purl | split("/")[1]) else "redhat" end) as $rpm_ns |
(if $os_version == "unknown" then ""
 elif ($os_id == "rhel" or $os_id == "redhat") then ("redhat-" + $os_major)
 elif ($os_id == "alpine" and $os_minor != "") then ("alpine-" + $os_major + "." + $os_minor)
 else ((if $os_id == "" then "linux" else $os_id end) + "-" + $os_version | ascii_downcase) end) as $purl_distro |
(nz(rows("obom_kernel_info")[0].version)) as $kernel |
(nz(rows("obom_system_info")[0].hostname)) as $hostname |
(if nonempty($env_name) then $env_name elif nonempty($hostname) then $hostname else "unknown-host" end) as $host_label |

# Firewall state from the firewalld unit and the INPUT chain policy and rule targets of the filter table
(rows("obom_iptables") | map(select((.chain // "INPUT") == "INPUT" and ((.filter_name // "filter") == "filter"))) ) as $ipt |
(rows("obom_firewall_units") | map(select(.id == "firewalld.service" and .active_state == "active")) | length > 0) as $fw_unit_active |
(if $fw_unit_active then true
 elif ($ipt | length) == 0 then null
 elif ($ipt | map(select(.policy == "DROP")) | length) > 0 then true
 elif ($ipt | map(select(has("target") | not)) | length) > 0 then null
 elif ($ipt | map(select(nz(.target) | test("^(DROP|REJECT)"))) | length) > 0 then null
 elif ($ipt | map(select(nz(.target) | test("^(|ACCEPT|LOG|NFLOG)$") | not)) | length) > 0 then null
 else false end) as $fw |
# Security agents: running process names and active unit names from the pack, matched against these lists
(rows("obom_security_processes") | map(.name)) as $procs |
(rows("obom_security_units") | map(select(.active_state == "active") | .id)) as $units |
(measured("obom_security_processes") or measured("obom_security_units")) as $agents_measured |
(["suricata","Suricata-Main","snort","zeek","bro","crowdsec","fail2ban-server","psad","ossec-analysisd","ossec-syscheckd","wazuh-agentd"]) as $ips_procs |
(["suricata.service","snort.service","snort3.service","zeek.service","crowdsec.service","fail2ban.service","psad.service","ossec.service","wazuh-agent.service"]) as $ips_units |
(["falcon-sensor","sentinelone-agent","sentinelone-watchdog","wdavdaemon","mdatp","cbagentd","ds_agent","sophos_managementagent","wazuh-agentd","elastic-agent","elastic-endpoint","falco","cybereason-sensor","traps_pmd"]) as $edr_procs |
(["falcon-sensor.service","sentinelone.service","mdatp.service","cbagentd.service","ds_agent.service","sophos-spl.service","wazuh-agent.service","elastic-agent.service","falco.service","cybereason-sensor.service","traps_pmd.service"]) as $edr_units |
(if $agents_measured then (($procs | map(select(. as $p | $ips_procs | index($p))) | length) > 0 or ($units | map(select(. as $u | $ips_units | index($u))) | length) > 0) else null end) as $ips |
(if $agents_measured then (($procs | map(select(. as $p | $edr_procs | index($p))) | length) > 0 or ($units | map(select(. as $u | $edr_units | index($u))) | length) > 0) else null end) as $edr |
# Interfaces skipped by the public address check: container NAT bridges, overlays, guest-side virtual interfaces
def virtual_iface: (nz(.) | sub("@.*$"; "")) | test("^(docker.*|br-[0-9a-f]{12}|veth.*|virbr.*|vnet.*|cni.*|flannel.*|cali.*|cilium.*|podman.*|vxlan.*|tunl.*|weave.*|lxcbr.*|lxdbr.*|incusbr.*)$");
(rows("obom_interface_addresses") | map(select((.interface | virtual_iface) | not))) as $host_addrs |
(rows("obom_interface_addresses") | map(select(.interface | virtual_iface)) | map(nz(.address)) | map(select(length > 0)) | map(is_public) | any) as $skipped_public |
(if (measured("obom_interface_addresses") | not) or ($host_addrs | length) == 0 then null
 else ($host_addrs | map(nz(.address)) | map(select(length > 0)) | map(is_public) | any)
      | (if . == false and $skipped_public then null else . end) end) as $public_ip |

# Listening ports: one service per protocol and port with the widest bind scope (rank 3 any,
# 2 interface, 1 loopback). The bound address is not copied; endpoints carry only the placeholder.
def bindnorm: (nz(.) | (split("%")[0] // "") | ltrimstr("[") | rtrimstr("]") | (if . == "*" then "0.0.0.0" else . end));
def bindrank: (if . == "" or . == "0.0.0.0" or . == "::" then 3 elif (startswith("127.") or . == "::1" or startswith("::ffff:127.")) then 1 else 2 end);
(measured("obom_listening_ports")) as $ports_measured |
(rows("obom_listening_ports")
  | map(select((.port|tonumber? // 0) > 0))
  | map({
      port: (.port|tonumber),
      protocol: (if (.protocol|tostring) == "6" then "tcp" elif (.protocol|tostring) == "17" then "udp" else "" end),
      bind: (.address | bindnorm),
      process: (if nonempty(.process) then nz(.process) elif nonempty(.path) then (nz(.path) | split("/") | last) else "" end)
    })
  | map(select(.protocol != ""))
  | sort_by([.protocol, .port, (0 - (.bind|bindrank)), (if (.bind|contains(":")) then 1 else 0 end), (if .process == "" then 1 else 0 end)])
  | unique_by(.protocol + ":" + (.port|tostring))
  | map(
      (.bind | bindrank | if . == 3 then "any" elif . == 1 then "loopback" else "interface" end) as $scope
      | {
          "bom-ref": ("svc:" + .protocol + ":" + (.port|tostring)),
          name: .process,
          properties: [
            {name:"hexamind:obom:port", value:(.port|tostring)},
            {name:"hexamind:obom:protocol", value:.protocol},
            (if .process == "" then empty else {name:"hexamind:obom:process", value:.process} end),
            {name:"hexamind:obom:bindScope", value:$scope}
          ]
        }
        + (if $scope == "loopback" then {endpoints: [ (.protocol + "://127.0.0.1:" + (.port|tostring)) ]}
           elif $scope == "any" then {endpoints: [ (.protocol + "://0.0.0.0:" + (.port|tostring)) ]}
           else {} end))
) as $services |

# Name of the OS component: the identifier that Trivy selects its data by, for the distributions whose
# identifier equals the purl namespace of their packages, which Trivy also requires (keep in step with
# the collector); the name in the log for any other
(if $os_name == "" then "UnknownOS" else $os_name end) as $os_label |
(if ($os_id == "ubuntu" or $os_id == "debian" or $os_id == "alpine" or $os_id == "rocky") then $os_id
 elif ($os_id == "rhel" or $os_id == "redhat") then "redhat"
 elif ($os_id == "ol" or $os_id == "oracle" or $os_id == "oraclelinux") then "oracle"
 else $os_label end) as $os_scan_name |

# dpkg and rpm packages, with purls built as in the collector. The aquasecurity:trivy: properties name
# the source package; Trivy matches dpkg packages by it. The source column of a dpkg row is empty when
# the source has the name of the package, and ends in "(version)" when its version differs. A log of the
# pack before 1.2.0 has no source column for rpm; its purls carry no upstream.
(measured("obom_deb_packages") or measured("obom_rpm_packages")) as $pkgs_measured |
(
  (rows("obom_deb_packages") | map((nz(.source) | sub(" .*$"; "")) as $sn | {src: (if $sn == "" then nz(.name) else $sn end), srcver: ((nz(.source) | capture("\\((?<v>[^()]+)\\)$") | .v) // nz(.version)), name: nz(.name), version: nz(.version), mgr: "dpkg", arch: nz(.arch), base: ("pkg:deb/" + (if $os_id == "" then "linux" else $os_id end) + "/" + nz(.name) + "@" + nz(.version)), q: [["arch", nz(.arch)], ["distro", $purl_distro], ["upstream", (if $sn == nz(.name) then "" else $sn end)]]}))
  + (rows("obom_rpm_packages") | map({name: nz(.name), version: (nz(.version) + (if nonempty(.release) then "-" + nz(.release) else "" end)), mgr: "rpm", arch: nz(.arch), epoch: (nz(.epoch) | if . == "(none)" then "" else . end), up: (nz(.source) | if . == "(none)" then "" else . end)} | . + {base: ("pkg:rpm/" + $rpm_ns + "/" + .name + "@" + .version), q: [["arch", .arch], ["distro", $purl_distro], ["epoch", .epoch], ["upstream", .up]]}))
  | map(. + {purl: (.base + ((.q | map(select(.[1] != "")) | map(.[0] + "=" + .[1]) | join("&")) as $qs | if $qs == "" then "" else "?" + $qs end))})
  | map(select(.name != ""))
  | map({
      type: "library",
      "bom-ref": (.mgr + ":" + .name + "@" + .version + (if .arch == "" then "" else ":" + .arch end)),
      name: .name, version: .version, purl: .purl,
      properties: ([ {name:"hexamind:obom:manager", value:.mgr}, {name:"hexamind:obom:bucket", value:"system"} ]
        + (if nonempty(.src) and nonempty(.srcver) then [ {name:"aquasecurity:trivy:SrcName", value:.src}, {name:"aquasecurity:trivy:SrcVersion", value:.srcver} ] else [] end))
    })
  | unique_by(."bom-ref")
) as $pkg_components |

# Hardware: CPU brand from system_info, system firmware from platform_info
(rows("obom_system_info")[0] // {}) as $sysrow |
(rows("obom_platform_info")[0] // {}) as $fwrow |
(nonempty($sysrow.cpu_brand) and $no_hw == 0) as $hw_measured |
([ (if $hw_measured then {type: "device", "bom-ref": "hw:cpu", name: nz($sysrow.cpu_brand),
       properties: [ {name:"hexamind:obom:hw.class", value:"cpu"} ]} else empty end),
   (if nonempty($fwrow.version) and $no_hw == 0 then
      ({type: "firmware", "bom-ref": "hw:firmware", name: (if nonempty($sysrow.hardware_model) then nz($sysrow.hardware_model) else "system firmware" end), version: nz($fwrow.version)}
       + (if nonempty($sysrow.hardware_vendor) then {publisher: nz($sysrow.hardware_vendor)} else {} end)
       + {properties: ([ {name:"hexamind:obom:hw.class", value:"firmware"} ]
           + (if nonempty($fwrow.vendor) then [ {name:"hexamind:obom:firmware.vendor", value:nz($fwrow.vendor)} ] else [] end)
           + (if nonempty($fwrow.date) then [ {name:"hexamind:obom:firmware.date", value:nz($fwrow.date)} ] else [] end))})
    else empty end) ]) as $hw_components |

({
  type: "operating-system",
  "bom-ref": ("os:" + ($os_label | gsub(" "; "-") | ascii_downcase) + "@" + $os_version),
  name: $os_scan_name,
  version: $os_version,
  purl: $os_ids.purl
} + (if $os_ids.cpe == "" then {} else {cpe: $os_ids.cpe} end)
  + (((if $kernel == "" then [] else [ {name:"hexamind:obom:kernelVersion", value:$kernel} ] end)
      + (if $os_scan_name == $os_label then [] else [ {name:"hexamind:obom:os.name", value:$os_label} ] end)) as $op
     | if ($op | length) == 0 then {} else {properties: $op} end)) as $os_component |

{
  "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
  bomFormat: "CycloneDX",
  specVersion: $spec,
  version: 1,
  metadata: {
    timestamp: $ts,
    lifecycles: [ { phase: "operations" } ],
    tools: { components: [ { type: "application", name: "obom-convert", version: $conv_ver, manufacturer: { name: "RoundBird" } } ] },
    component: {
      type: "platform",
      "bom-ref": "host",
      name: $host_label,
      description: ("Runtime environment snapshot (osquery) generated at " + $ts),
      properties: ([
        (if nonempty($asset_id) then {name:"hexamind:obom:asset.id", value:$asset_id} else empty end),
        (if nonempty($machine_fp) then {name:"hexamind:obom:asset.fingerprint", value:$machine_fp} else empty end),
        (if nonempty($machine_fp_full) then {name:"hexamind:obom:asset.fingerprintFull", value:$machine_fp_full} else empty end),
        (if nonempty($importance) then {name:"hexamind:obom:asset.importance", value:$importance} else empty end),
        {name:"hexamind:obom:network.firewallEnabled", value:tri($fw)},
        {name:"hexamind:obom:network.ipsIdsEnabled", value:tri($ips)},
        {name:"hexamind:obom:network.edrXdrEnabled", value:tri($edr)},
        (if $public_ip_checked then {name:"hexamind:obom:network.publicIpPresent", value:tri($public_ip)} else empty end),
        {name:"hexamind:obom:os.autoUpdateEnabled", value:"unknown"},
        {name:"hexamind:obom:packages.measured", value:($pkgs_measured|tostring)},
        {name:"hexamind:obom:ports.measured", value:($ports_measured|tostring)},
        {name:"hexamind:obom:hardware.measured", value:($hw_measured|tostring)}
      ] + (if nonempty($last_patch) then [ {name:"hexamind:obom:os.lastPatchDate", value:$last_patch} ] else [] end))
    },
    properties: [
      {name:"hexamind:obom:profile", value:"obom"},
      {name:"hexamind:obom:profileVersion", value:"1"},
      {name:"hexamind:obom:bomType", value:"deployed"},
      {name:"hexamind:obom:checksum", value:""},
      {name:"hexamind:obom:collector.source", value:"osquery"}
    ]
  },
  components: ([$os_component] + (if $pkgs_measured then $pkg_components else [] end) + $hw_components)
}
| (if nonempty($serial) and ($serial | test("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")) then . + { serialNumber: $serial } else . end)
| (if $ports_measured then . + { services: $services } else . end)
' "$SNAP" > "$OUT_TMP"

# --- Output ---
# hexamind:obom:checksum is the SHA-256 of the document while that value is still empty
CS=""
if has sha256sum; then CS="$(sha256sum "$OUT_TMP" | cut -d' ' -f1)"
elif has shasum; then CS="$(shasum -a 256 "$OUT_TMP" | cut -d' ' -f1)"
elif has openssl; then CS="$(openssl dgst -sha256 "$OUT_TMP" | awk '{print $NF}')"; fi
if [ -n "$CS" ]; then
  "$JQ_BIN" --arg cs "$CS" '(.metadata.properties[] | select(.name == "hexamind:obom:checksum") | .value) = $cs' "$OUT_TMP" > "$OUT_TMP.cs" || die "checksum update failed"
  mv -f "$OUT_TMP.cs" "$OUT_TMP"
else
  warn "no SHA-256 tool found (sha256sum, shasum or openssl); checksum left empty"
fi
log "components=$("$JQ_BIN" '.components|length' "$OUT_TMP") services=$("$JQ_BIN" -r 'if has("services") then (.services|length|tostring) else "not-measured" end' "$OUT_TMP") firewall=$("$JQ_BIN" -r '.metadata.component.properties[]|select(.name=="hexamind:obom:network.firewallEnabled").value' "$OUT_TMP") publicIp=$("$JQ_BIN" -r '[.metadata.component.properties[]|select(.name=="hexamind:obom:network.publicIpPresent").value] | first // "not-collected"' "$OUT_TMP")"

# Prints the HMAC-SHA256 of file $2 under key $1, base64. The key stays in shell memory: it is turned into
# the RFC 2104 pads with builtins and only the padded bytes reach openssl through stdin, so it never
# appears in a command line. A key longer than 64 bytes is hashed first, as RFC 2104 requires.
_hmac_sha256_b64() {
  local LC_ALL=C key="$1" file="$2" i c b kh="" ipad="" opad=""
  if [ "${#key}" -gt 64 ]; then
    kh=$(printf '%s' "$key" | openssl dgst -sha256 -binary | od -An -tx1 -v | tr -d ' \n')
  else
    for ((i = 0; i < ${#key}; i++)); do printf -v c '%02x' "'${key:i:1}"; kh+="$c"; done
  fi
  while [ "${#kh}" -lt 128 ]; do kh+="00"; done
  for ((i = 0; i < 128; i += 2)); do
    b=$((16#${kh:i:2}))
    printf -v c '\\x%02x' $((b ^ 0x36)); ipad+="$c"
    printf -v c '\\x%02x' $((b ^ 0x5c)); opad+="$c"
  done
  { printf "$opad"; { printf "$ipad"; cat "$file"; } | openssl dgst -sha256 -binary; } \
    | openssl dgst -sha256 -binary | openssl base64 -A
}

case "$SINK" in
  stdout) cat "$OUT_TMP" ;;
  file)
    # Written next to the target with mode 600, then renamed over it (a symlink at the target is
    # replaced, not followed)
    OUT_DIR="$(dirname -- "$OUTPUT_FILE")"
    OUT_STAGE="$(mktemp "$OUT_DIR/.obom.XXXXXXXX")" || die "cannot write in $OUT_DIR"
    cat "$OUT_TMP" > "$OUT_STAGE" && chmod 600 "$OUT_STAGE" && mv -f "$OUT_STAGE" "$OUTPUT_FILE" || { rm -f "$OUT_STAGE"; die "cannot write $OUTPUT_FILE"; }
    log "written: $OUTPUT_FILE" ;;
  # Optional upload: HMAC-signed, AES-256 encrypted, to $HX_ENDPOINT/api/environments/ingest.
  # Key: HX_API_KEY, else HX_API_KEY_FILE (a rejected file stops the run), else the systemd credential
  # hx_api_key from $CREDENTIALS_DIRECTORY (LoadCredential= in the unit).
  hexamind)
    if [ -z "$HX_API_KEY" ] && [ -n "${HX_API_KEY_FILE:-}" ] && [ -f "$HX_API_KEY_FILE" ] && [ -r "$HX_API_KEY_FILE" ]; then
      _key_file_ok "$HX_API_KEY_FILE" || die "HX_API_KEY_FILE must be owned by root or the current user and not writable by group or others"
      HX_API_KEY="$(tr -d '\r\n' < "$HX_API_KEY_FILE")"
    fi
    if [ -z "$HX_API_KEY" ] && [ -n "${CREDENTIALS_DIRECTORY:-}" ] && [ -r "$CREDENTIALS_DIRECTORY/hx_api_key" ]; then HX_API_KEY="$(tr -d '\r\n' < "$CREDENTIALS_DIRECTORY/hx_api_key")"; fi
    [ -n "$HX_API_KEY" ] || die "hexamind sink needs a collection key: HX_API_KEY, HX_API_KEY_FILE or a systemd credential named hx_api_key"
    # No host name (none given, none in the log, or suppressed), no fingerprint and no asset ID: nothing is sent
    HOST_LABEL="$("$JQ_BIN" -r '.metadata.component.name' "$OUT_TMP")"
    if [ -z "$ENV_NAME_GIVEN" ] && { [ "$HOST_LABEL" = "unknown-host" ] || [ "$HOST_LABEL" = "unnamed-host" ]; } && [ -z "$MACHINE_FP" ] && [ -z "$ASSET_ID" ]; then
      die "not uploaded: no host name, no machine fingerprint and no asset ID (set --env-name or --asset-id so that the receiving server can tell hosts apart)"
    fi
    has openssl || die "not uploaded: openssl not found (the payload is encrypted with it)"
    has curl || die "not uploaded: curl not found"
    # curl -H @file needs curl 7.55
    CURL_VER="$(curl --version 2>/dev/null | sed -n '1s/^curl \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
    CURL_MAJOR="${CURL_VER%% *}"; CURL_MINOR="${CURL_VER##* }"
    if [ -n "$CURL_VER" ] && { [ "$CURL_MAJOR" -lt 7 ] || { [ "$CURL_MAJOR" -eq 7 ] && [ "$CURL_MINOR" -lt 55 ]; }; }; then
      die "not uploaded: the upload needs curl 7.55 or later"
    fi
    openssl enc -help 2>&1 | grep -q -- '-pbkdf2' || die "not uploaded: the upload needs OpenSSL 1.1.1 or later"
    SIG_B64=$(_hmac_sha256_b64 "$HX_API_KEY" "$OUT_TMP")
    # The key reaches openssl through the environment of this one command, and curl through a mode 600
    # header file (-H @file); it is on neither command line
    HX_API_KEY="$HX_API_KEY" openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -pass env:HX_API_KEY -in "$OUT_TMP" -out "$TMPDIR_CONV/enc.bin" \
      || die "not uploaded: payload encryption failed"
    openssl base64 -A -in "$TMPDIR_CONV/enc.bin" > "$TMPDIR_CONV/enc.b64"
    : > "$TMPDIR_CONV/resp.txt"
    ( umask 077; printf 'Authorization: Bearer %s\n' "$HX_API_KEY" > "$TMPDIR_CONV/auth_header" )
    HTTP_STATUS=$(curl -q -sS --globoff --max-filesize 1048576 -w "%{http_code}" -X POST "$HX_ENDPOINT/api/environments/ingest" \
      --proto "$UPLOAD_PROTO" --connect-timeout 10 --max-time 120 \
      -H @"$TMPDIR_CONV/auth_header" -H "Content-Type: application/octet-stream" \
      -H "X-Hexamind-Signature: sha256=$SIG_B64" -H "X-Hexamind-Algo: AES-256-CBC-PBKDF2-SHA256-600000" \
      --data-binary "@$TMPDIR_CONV/enc.b64" -o "$TMPDIR_CONV/resp.txt") || HTTP_STATUS="000"
    unset HX_API_KEY
    # Server text: printable ASCII only, so no terminal control sequence gets through; first 300 characters
    RESP_TEXT="$(tr -cd '\040-\176' < "$TMPDIR_CONV/resp.txt" | cut -c1-300 || true)"
    if [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]; then
      log "uploaded (HTTP $HTTP_STATUS): $RESP_TEXT"
    else
      warn "upload failed (HTTP $HTTP_STATUS): $RESP_TEXT"; exit 1
    fi ;;
esac
