#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# opsbom collector for Linux. Writes a CycloneDX 1.7 OBOM (lifecycle: operations) that describes
# this host: OS, installed packages, hardware, listening ports and network posture.
# Runs once and exits. Read-only: changes no system setting, writes only the output file and a
# private work directory that is removed at exit, and makes no network request unless an upload
# or the public address check is set up.
#
# Usage: bash rsbom_builder.sh [options]        (run as root for complete firewall data)
#   -o, --output FILE   output path (default: opsbom.cdx.json; - for standard output) env OUTPUT_FILE
#   --env-name NAME     name recorded for this host (default: the host name)   env ENV_NAME
#   --asset-id ID       asset ID: [A-Za-z0-9._-], up to 64 chars               env ASSET_ID
#   --no-hostname       do not record the host name                            env HX_NO_HOSTNAME=1
#   --no-fingerprint    do not record the machine fingerprint                  env HX_NO_FINGERPRINT=1
#   --no-hardware       do not record CPU and firmware details                 env HX_NO_HARDWARE=1
#   --ports-process     record the process name behind each port               env SUDO_PORTS=1
#   --services          also record running systemd services                   env HX_COLLECT_SERVICES=1
#   --public-ip         also record whether the host has a public address (yes/no only) env HX_COLLECT_PUBLIC_IP=1
#   -h, --help          print this text and exit
#   --version           print the version and exit
#
# Nothing is uploaded unless HX_ENDPOINT and a collection key (HX_API_KEY or HX_API_KEY_FILE) are both set.
# After a successful upload the local file is removed.
# More: upload settings and exit codes: https://github.com/roundbird-security/opsbom/blob/main/docs/reference.md
#
# Not printed by --help. Each option has an environment variable: OUTPUT_FILE, ENV_NAME, ASSET_ID,
# HX_NO_HOSTNAME=1, HX_NO_FINGERPRINT=1, HX_NO_HARDWARE=1, SUDO_PORTS=1, HX_COLLECT_SERVICES=1,
# HX_COLLECT_PUBLIC_IP=1. An option overrides its variable. An unknown option stops the run (exit 2).
# --no-hostname records --env-name, else the asset ID, else "unnamed-host". --public-ip ignores
# container bridges and virtual interfaces and may query the cloud metadata service.
#
# Environment only:
#   HX_ASSET_IMPORTANCE  optional asset importance 1-4 (1=low 2=medium 3=high 4=critical; 0 or unset = not set)
#   ENV_UPDATE_POLICY    optional update policy: Auto = automatic updates on, any other value = off, unset = unknown
#   OS_PURL_OVERRIDE, OS_CPE_OVERRIDE  replace the detected OS package URL or CPE
#   LAST_PATCH_DATE      replace the detected last patch date (YYYY-MM-DD)
#   JQ_BIN               path of the jq program (default: jq in PATH)
#   HX_API_KEY and HX_ENDPOINT  upload the result; without both, output stays local
#   HX_API_KEY_FILE  read the key from a file instead (scheduled runs); used when HX_API_KEY is empty.
#                    The file must be owned by root or the current user and not writable by group or others.
#   HX_ENDPOINT must be https://. HX_ALLOW_HTTP=1 permits http:// for test servers (loopback hosts are always allowed)
#   The key is not accepted as an option: a command line is visible to other users of the host.
#
# Needs bash 4.2, jq 1.5, coreutils or busybox, and ss or netstat for listening ports. The upload
# also needs OpenSSL 1.1.1 and curl 7.55.
#
# Writes the output file with mode 600, replacing an existing file, or the document to standard
# output with -o -. Messages go to standard error, except the closing "[+]" line, which goes to
# standard output when the document is written to a file.
#
# Exit codes:
#   0  the OBOM was written and, when any upload setting is present, sent
#   1  jq not found; or an upload setting is present but nothing was sent (address or key missing,
#      key file rejected, address not https://, openssl or curl missing or too old, encryption
#      failed, server answer not 200 or 201, or no host name, no fingerprint and no asset ID).
#      The written file is kept.
#   2  usage error, before anything is collected
#
# Always recorded: OS name and version, kernel version, installed packages, listening ports with a
# bind scope (loopback / any / interface, never the bound address), firewall state, last patch date.
# With no host name, no fingerprint and no asset ID, the result is not uploaded (exit 1): the receiver
# could not tell two hosts apart.
set -euo pipefail

# --- Environment: inherited settings are not trusted (the script usually runs as root) ---
# The key is un-exported before the first child process, so no child inherits it
HX_API_KEY="${HX_API_KEY:-}"
export -n HX_API_KEY
export LC_ALL=C
umask 077
# PATH: system directories first, then the absolute entries of the caller's PATH. Empty, "." and
# relative entries are dropped, so no command is looked up in the current directory.
_inh=""; IFS=: read -r -a _pp <<< "${PATH:-}" || true
for _d in ${_pp[@]+"${_pp[@]}"}; do case "$_d" in /*) _inh="${_inh:+$_inh:}$_d" ;; esac; done
PATH="$_inh"
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
# Variables that change how child tools load code or settings are not passed on
unset BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE RUBYOPT RUBYLIB GEM_HOME GEM_PATH \
  NODE_OPTIONS NODE_PATH NPM_CONFIG_USERCONFIG npm_config_userconfig CURL_HOME XDG_CONFIG_HOME \
  JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS OPENSSL_CONF PERL5OPT PERL5LIB 2>/dev/null || true
# HOME of the account running the script from /etc/passwd, so child tools read no settings from an
# inherited HOME
_h="$(awk -F: -v u="$(id -u)" '$3 == u { print $6; exit }' /etc/passwd 2>/dev/null || true)"
if [ -n "$_h" ]; then export HOME="$_h"; fi
trap 'echo "[-] error at line $LINENO: $BASH_COMMAND" >&2' ERR
log()  { printf '[*] %s\n' "$*" >&2; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[-] %s\n' "$*" >&2; exit 1; }

OUTPUT_FILE="${OUTPUT_FILE:-opsbom.cdx.json}"
SPEC_VERSION="1.7"
ENV_NAME="${ENV_NAME:-}"
ENV_UPDATE_POLICY="${ENV_UPDATE_POLICY:-}"
SUDO_PORTS="${SUDO_PORTS:-0}"
ASSET_ID="${ASSET_ID:-}"
HX_ASSET_IMPORTANCE="${HX_ASSET_IMPORTANCE:-}"
HX_COLLECT_PUBLIC_IP="${HX_COLLECT_PUBLIC_IP:-0}"
HX_COLLECT_SERVICES="${HX_COLLECT_SERVICES:-0}"
HX_NO_HOSTNAME="${HX_NO_HOSTNAME:-0}"
HX_NO_FINGERPRINT="${HX_NO_FINGERPRINT:-0}"
HX_NO_HARDWARE="${HX_NO_HARDWARE:-0}"
RSBOM_BUILDER_VERSION="1.2.1"

# --- Command line ---
# Help text: the header lines from "# Usage:" to "# More:". When the script is read from standard
# input ($0 is not a file), only a short line is printed.
usage() {
  if [ -f "$0" ]; then sed -n '/^# Usage:/,/^# More:/p' "$0" | sed 's/^# \{0,1\}//'
  else echo "Usage: bash rsbom_builder.sh [options]  (save the script to a file and run it with --help for the option list)"; fi
}
# Exits 2 unless option $1 is followed by a value $2
_optval() {
  [ $# -ge 2 ] && [ -n "$2" ] || { printf '[-] %s needs a value\n' "$1" >&2; exit 2; }
  # A value starting with "-" is taken as a missing value; "-" alone is standard output for -o
  case "$1|$2" in -o\|-|--output\|-) ;; *\|-*) printf '[-] %s needs a value, not %s\n' "$1" "$2" >&2; exit 2 ;; esac
}
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)        usage; exit 0 ;;
    --version)        printf 'rsbom_builder.sh %s\n' "$RSBOM_BUILDER_VERSION"; exit 0 ;;
    -o|--output)      _optval "$@"; OUTPUT_FILE="$2"; shift 2 ;;
    --env-name)       _optval "$@"; ENV_NAME="$2"; shift 2 ;;
    --asset-id)       _optval "$@"; ASSET_ID="$2"; shift 2 ;;
    --no-hostname)    HX_NO_HOSTNAME=1; shift ;;
    --no-fingerprint) HX_NO_FINGERPRINT=1; shift ;;
    --no-hardware)    HX_NO_HARDWARE=1; shift ;;
    --ports-process)  SUDO_PORTS=1; shift ;;
    --services)       HX_COLLECT_SERVICES=1; shift ;;
    --public-ip)      HX_COLLECT_PUBLIC_IP=1; shift ;;
    *) printf '[-] unknown option: %s (see --help)\n' "$1" >&2; exit 2 ;;
  esac
done
# Asset ID format and output path, checked before anything is collected
if [ -n "$ASSET_ID" ] && ! printf '%s' "$ASSET_ID" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'; then
  printf '[-] --asset-id: start with a letter or digit, then use [A-Za-z0-9._-], up to 64 characters\n' >&2; exit 2
fi
if [ "$OUTPUT_FILE" != "-" ] && [ -d "$OUTPUT_FILE" ]; then
  printf '[-] output path is a directory: %s (give a file name)\n' "$OUTPUT_FILE" >&2; exit 2
fi
if [ "$OUTPUT_FILE" != "-" ]; then
  _od="$(dirname -- "$OUTPUT_FILE")"
  if [ ! -d "$_od" ] || [ ! -w "$_od" ]; then
    printf '[-] cannot write %s: the directory is missing or not writable (see -o)\n' "$OUTPUT_FILE" >&2; exit 2
  fi
fi
# On/off variables that leave identifying values out accept only 1 or 0 (empty counts as 0)
for _v in HX_NO_HOSTNAME HX_NO_FINGERPRINT HX_NO_HARDWARE; do
  case "${!_v}" in ""|0|1) ;; *) printf '[-] %s: use 1 or 0\n' "$_v" >&2; exit 2 ;; esac
done
# Host name: an explicit name wins; otherwise the hostname, unless --no-hostname
if [ -z "$ENV_NAME" ] && [ "$HX_NO_HOSTNAME" != "1" ]; then
  ENV_NAME="$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n)"
fi

# --- Upload key ---
# Returns 0 when key file $1 (symlinks followed) is owned by root or the current user and not
# writable by group or others; another user could otherwise replace the key
_key_file_ok() {
  local o m
  o="$(stat -L -c %u "$1" 2>/dev/null)" && m="$(stat -L -c %a "$1" 2>/dev/null)" || return 1
  [ "$o" = "0" ] || [ "$o" = "$(id -u)" ] || return 1
  case "$m" in *[2367]?|*[2367]) return 1 ;; esac
  return 0
}
# Key from HX_API_KEY_FILE (scheduled runs) when HX_API_KEY is empty. A rejected, unreadable or
# empty file sets HX_KEY_FILE_ERR=1; the run still writes the OBOM and then exits 1 without sending.
HX_KEY_FILE_ERR=0
if [ -z "$HX_API_KEY" ] && [ -n "${HX_API_KEY_FILE:-}" ]; then
  if [ -f "$HX_API_KEY_FILE" ] && [ -r "$HX_API_KEY_FILE" ] && ! _key_file_ok "$HX_API_KEY_FILE"; then
    HX_KEY_FILE_ERR=1; warn "HX_API_KEY_FILE must be owned by root or the current user and not writable by group or others"
  elif [ -f "$HX_API_KEY_FILE" ] && [ -r "$HX_API_KEY_FILE" ]; then HX_API_KEY="$(tr -d '\r\n' < "$HX_API_KEY_FILE")"; fi
  if [ -z "$HX_API_KEY" ] && [ "$HX_KEY_FILE_ERR" = "0" ]; then HX_KEY_FILE_ERR=1; warn "HX_API_KEY_FILE is not readable or is empty"; fi
fi
# Trailing slashes are removed; the ingest path is appended at upload time
HX_ENDPOINT="${HX_ENDPOINT:-}"
while [ "${HX_ENDPOINT%/}" != "$HX_ENDPOINT" ]; do HX_ENDPOINT="${HX_ENDPOINT%/}"; done

# --- Tools and work directory ---
JQ_BIN="${JQ_BIN:-jq}"
SUDO_BIN="$(command -v sudo || true)"
SS_BIN="$(command -v ss || true)"
NETSTAT_BIN="$(command -v netstat || true)"
if [ -z "$SS_BIN" ] && [ -z "$NETSTAT_BIN" ]; then warn "neither ss nor netstat found; listening ports recorded as not measured (install iproute2 or net-tools)"; fi

# pip and pip3, once each when they are different files
PIP_BINS=()
_PIP_SEEN=""
for _cand in pip pip3; do
  _p="$(command -v "$_cand" 2>/dev/null || true)"
  if [ -z "$_p" ]; then continue; fi
  _r="$(readlink -f "$_p" 2>/dev/null || printf '%s' "$_p")"
  case "|$_PIP_SEEN|" in *"|$_r|"*) continue ;; esac
  _PIP_SEEN="$_PIP_SEEN|$_r"
  PIP_BINS+=("$_p")
done

# jq: JQ_BIN, else the first of the usual install paths that is executable
for _cand in "${JQ_BIN:-}" jq /usr/bin/jq /usr/local/bin/jq /snap/bin/jq; do
  if [ -n "$_cand" ] && [ -x "$_cand" ]; then JQ_BIN="$_cand"; break; fi
done
command -v "$JQ_BIN" >/dev/null 2>&1 || die "jq not found; install jq or set JQ_BIN to the path of a jq program (static builds: https://github.com/jqlang/jq/releases)"

# Run through sudo: at exit, a hint with the chown command when the written file is still on disk
# (owned by root). _OUT_WRITTEN is set to 1 once the output file is written.
_OUT_WRITTEN=0
_owner_hint() {
  if [ "$_OUT_WRITTEN" = "1" ] && [ -e "$OUTPUT_FILE" ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && [ "$(id -u 2>/dev/null)" = "0" ]; then
    log "$OUTPUT_FILE is owned by root; to read it as $SUDO_USER, run: sudo chown $SUDO_USER $OUTPUT_FILE"
  fi
  return 0
}
# Work directory (mode 700, removed at exit). As root, an inherited TMPDIR is not used: it could be
# a directory that another user can write to.
[ "$(id -u)" != "0" ] || unset TMPDIR
TMPDIR="$(mktemp -d -t rsbomcdx.XXXXXXXX)"
trap '_owner_hint; rm -rf "$TMPDIR"' EXIT
# Intermediate files, all inside the work directory
PKG_LINES="$TMPDIR/pkg_lines.ndjson"
EXTRA_LINES="$TMPDIR/extra_lines.ndjson"
PORT_LINES="$TMPDIR/port_lines.ndjson"
HW_VULN_LINES="$TMPDIR/hw_vuln_lines.tsv"
HBOM_JSON="$TMPDIR/hbom.json"
SVC_LINES="$TMPDIR/svc_lines.tsv"
echo '[]' > "$HBOM_JSON"; : > "$SVC_LINES"; : > "$HW_VULN_LINES"
REST_COMPONENTS="$TMPDIR/components.json"
SERVICES_JSON="$TMPDIR/services.json"
OS_JSON="$TMPDIR/os.json"
COMPONENTS_FULL="$TMPDIR/components_full.json"
TMP_OUTPUT="$TMPDIR/cdx.json"
# Cache directory handed to npm so it writes nothing under the home directory
TOOL_CACHE="$TMPDIR/cache"
mkdir -p "$TOOL_CACHE"

# serialNumber: uuidgen, else the kernel UUID source, else a version 4 UUID built from /dev/urandom;
# when none is available the document has no serialNumber
if command -v uuidgen >/dev/null 2>&1; then
  UUID=$(uuidgen)
elif [ -r /proc/sys/kernel/random/uuid ]; then
  UUID=$(cat /proc/sys/kernel/random/uuid)
elif [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
  UUID=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | awk '{printf "%s-%s-4%s-%s%s-%s", substr($0,1,8), substr($0,9,4), substr($0,14,3), "a", substr($0,18,3), substr($0,21,12)}')
else
  UUID=""
fi
TIMESTAMP_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

log "collection started (CycloneDX $SPEC_VERSION, output $OUTPUT_FILE)"

# --- OS identity ---
# /etc/os-release (shell-compatible by its specification), else lsb_release; kernel from uname
if [ -r /etc/os-release ]; then
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_NAME="${NAME:-UnknownOS}"
  OS_VERSION="${VERSION_ID:-unknown}"
else
  OS_NAME=$(lsb_release -si 2>/dev/null || echo "UnknownOS")
  OS_VERSION=$(lsb_release -sr 2>/dev/null || echo "unknown")
  OS_ID=$(echo "$OS_NAME" | tr '[:upper:]' '[:lower:]')
fi
KERNEL_VERSION=$(uname -r)

# Package URL and CPE of the OS, by os-release ID; OS_PURL_OVERRIDE and OS_CPE_OVERRIDE replace them
OS_MAJOR="${OS_VERSION%%.*}"
case "$OS_VERSION" in *.*) OS_MINOR="${OS_VERSION#*.}"; OS_MINOR="${OS_MINOR%%.*}" ;; *) OS_MINOR="" ;; esac
case "$OS_ID" in
  ubuntu)    OS_PURL="pkg:deb/ubuntu/Ubuntu@${OS_VERSION}"; OS_CPE="cpe:2.3:o:canonical:ubuntu_linux:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  debian)    OS_PURL="pkg:deb/debian/debian@${OS_VERSION}";  OS_CPE="cpe:2.3:o:debian:debian_linux:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  rhel|redhat|redhatenterpriseserver)
             OS_PURL="pkg:rpm/redhat/redhat-enterprise-linux@${OS_VERSION}"; OS_CPE="cpe:2.3:o:redhat:enterprise_linux:${OS_VERSION%%.*}:*:*:*:*:*:*:*" ;;
  centos)    OS_PURL="pkg:rpm/centos/centos@${OS_VERSION}";  OS_CPE="cpe:2.3:o:centos:centos:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  rocky)     OS_PURL="pkg:rpm/rocky/rocky@${OS_VERSION}";    OS_CPE="cpe:2.3:o:rockylinux:rocky_linux:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  almalinux) OS_PURL="pkg:rpm/almalinux/almalinux@${OS_VERSION}"; OS_CPE="cpe:2.3:o:almalinux:almalinux:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  fedora)    OS_PURL="pkg:rpm/fedora/fedora@${OS_VERSION}";  OS_CPE="cpe:2.3:o:fedoraproject:fedora:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  amzn|amazon)
             OS_PURL="pkg:rpm/amazonlinux/amazonlinux@${OS_VERSION}"; OS_CPE="cpe:2.3:o:amazon:amazon_linux:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  ol|oracle|oraclelinux)
             OS_PURL="pkg:rpm/oracle/oracle_linux@${OS_VERSION}"; OS_CPE="cpe:2.3:o:oracle:linux:${OS_MAJOR}:${OS_MINOR:-*}:*:*:*:*:*:*" ;;
  alpine)    OS_PURL="pkg:apk/alpine/alpine@${OS_VERSION}";  OS_CPE="cpe:2.3:o:alpinelinux:alpine_linux:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  sles|suse) OS_PURL="pkg:rpm/suse/opensuse@${OS_VERSION}";  OS_CPE="cpe:2.3:o:suse:linux_enterprise_server:${OS_MAJOR}:${OS_MINOR:+sp${OS_MINOR}}:*:*:*:*:*:*"
             [ -n "$OS_MINOR" ] || OS_CPE="cpe:2.3:o:suse:linux_enterprise_server:${OS_MAJOR}:*:*:*:*:*:*:*" ;;
  opensuse-tumbleweed)
             OS_PURL="pkg:rpm/suse/opensuse@${OS_VERSION}";  OS_CPE="cpe:2.3:o:opensuse:tumbleweed:-:*:*:*:*:*:*:*" ;;
  opensuse*) OS_PURL="pkg:rpm/suse/opensuse@${OS_VERSION}";  OS_CPE="cpe:2.3:o:opensuse:leap:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  photon)    OS_PURL="pkg:generic/photon@${OS_VERSION}";     OS_CPE="cpe:2.3:o:vmware:photon_os:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  arch)      OS_PURL="pkg:generic/archlinux@${OS_VERSION}";  OS_CPE="cpe:2.3:o:archlinux:arch_linux:${OS_VERSION}:*:*:*:*:*:*:*" ;;
  *)         OS_PURL="pkg:generic/${OS_ID:-linux}@${OS_VERSION}"; OS_CPE="" ;;
esac
OS_PURL="${OS_PURL_OVERRIDE:-$OS_PURL}"
OS_CPE="${OS_CPE_OVERRIDE:-$OS_CPE}"
# Package purl namespace (rpm) and distro qualifier (os-release ID and version)
case "$OS_PURL" in pkg:rpm/*/*) RPM_NS="${OS_PURL#pkg:rpm/}"; RPM_NS="${RPM_NS%%/*}" ;; *) RPM_NS="redhat" ;; esac
case "$OS_ID" in opensuse*) RPM_NS="opensuse" ;; esac
PURL_DISTRO=""
[ "$OS_VERSION" = "unknown" ] || PURL_DISTRO=$(printf '%s-%s' "$OS_ID" "$OS_VERSION" | tr '[:upper:]' '[:lower:]')
case "$OS_ID" in
  rhel|redhat|redhatenterpriseserver) [ "$OS_VERSION" = "unknown" ] || PURL_DISTRO="redhat-${OS_MAJOR}" ;;
  alpine) [ -z "$OS_MINOR" ] || PURL_DISTRO="alpine-${OS_MAJOR}.${OS_MINOR}" ;;
esac
# Name of the OS component: the identifier that Trivy selects its data by, for the distributions whose
# identifier equals the purl namespace of their packages, which Trivy also requires (keep in step with
# the converter; tests/scanners.sh compares the results); the os-release NAME for any other
case "$OS_ID" in
  ubuntu|debian|alpine|rocky) OS_SCAN_NAME="$OS_ID" ;;
  rhel|redhat|redhatenterpriseserver) OS_SCAN_NAME="redhat" ;;
  ol|oracle|oraclelinux)      OS_SCAN_NAME="oracle" ;;
  *)                          OS_SCAN_NAME="$OS_NAME" ;;
esac

# --- Helpers ---
has() { command -v "$1" >/dev/null 2>&1; }
# Prints $1 escaped for a JSON string: backslash, quote, tab, CR and LF, and any other control
# character as \u00XX (that slower per-character pass runs only when one is present)
json_escape() {
  local s=${1-} c i out
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\t'/\\t}
  s=${s//$'\r'/\\r}
  s=${s//$'\n'/\\n}
  case "$s" in
    *[$'\001'-$'\037']*)
      out=""
      for ((i = 0; i < ${#s}; i++)); do
        c=${s:i:1}
        case "$c" in [$'\001'-$'\037']) printf -v c '\\u%04x' "'$c" ;; esac
        out+=$c
      done
      s=$out ;;
  esac
  printf '%s' "$s"
}
# purl qualifiers from key/value pairs, skipping empty values (keys passed in sorted order)
_purl_q() {
  local out="" k v
  while [ $# -ge 2 ]; do k=$1; v=$2; shift 2; [ -n "$v" ] && out="${out:+$out&}$k=$v"; done
  printf '%s' "$out"
}
# Prints the purl of one package: $1 manager, $2 name, $3 version, $4 qualifier string (optional).
# pip names are normalized as in PEP 503, an npm scope "@" becomes %40. Empty for an unknown manager.
gen_purl() {
  local manager=$1 name=$2 version=$3 qual=${4-} distro p
  distro=$(echo "${OS_ID:-linux}" | tr '[:upper:]' '[:lower:]')
  case "$manager" in
    dpkg|apt) p="pkg:deb/${distro}/${name}@${version}" ;;
    rpm|yum|dnf) p="pkg:rpm/${RPM_NS:-redhat}/${name}@${version}" ;;
    apk) p="pkg:apk/alpine/${name}@${version}" ;;
    pip) p="pkg:pypi/$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | sed -E 's/[-_.]+/-/g')@${version}" ;;
    npm) p="pkg:npm/${name/#@/%40}@${version}" ;;
    gem) p="pkg:gem/${name}@${version}" ;;
    pacman|binary) p="pkg:generic/${name}@${version}" ;;
    *) echo ""; return 0 ;;
  esac
  [ -n "$qual" ] && p="$p?$qual"
  echo "$p"
}
# Returns 0 when passwordless sudo works. sudo -n is probed at most once per run.
_SUDO_OK=""
_can_sudo() {
  if [ -z "$_SUDO_OK" ]; then
    if [ -n "$SUDO_BIN" ] && $SUDO_BIN -n true >/dev/null 2>&1; then _SUDO_OK=1; else _SUDO_OK=0; fi
  fi
  [ "$_SUDO_OK" = "1" ]
}

# --- Firewall listings ---
# Fixed paths and addresses, never taken from the environment
_PROC_NET="/proc/net"
# Cloud metadata service and DMI directory read by the public address check
_IMDS_BASE="http://169.254.169.254"
_DMI_DIR="/sys/class/dmi/id"
# State filled once by _fw_load: _FW_PRIV=0 without root or passwordless sudo, _FW_RUN is the sudo
# prefix, _FW_V6=1 when IPv6 is in use, _FW_ANY=1 when some rule listing was read. Per listing: its
# text and its status (absent, read, failed); _FW_IPT*_NFT=1 when that iptables uses nf_tables.
_FW_LOADED=0; _FW_PRIV=1; _FW_RUN=""; _FW_ANY=0; _FW_V6=1
_FW_UFW=""; _FW_UFW_ACTIVE=0; _FW_FWD_RUNNING=0
_FW_NFT=""; _FW_NFT_ST="absent"
_FW_IPT4=""; _FW_IPT4_ST="absent"; _FW_IPT4_NFT=0
_FW_IPT6=""; _FW_IPT6_ST="absent"; _FW_IPT6_NFT=0
_FW_IPTL4=""; _FW_IPTL4_ST="absent"
_FW_IPTL6=""; _FW_IPTL6_ST="absent"
_FW_NAT=""

# Is legacy iptables table $2 registered in the kernel? $1 is ip_tables_names or ip6_tables_names
# under /proc/net. Returns 0 listed, 1 not listed (or no such file), 2 unreadable.
_ipt_loaded() {
  local t
  [ -e "$_PROC_NET/$1" ] || return 1
  t=$($_FW_RUN cat "$_PROC_NET/$1" 2>/dev/null) || return 2
  grep -qx -- "$2" <<< "$t"
}

# Returns 0 when iptables program $1 uses the nf_tables backend (from its -V output)
_ipt_is_nft() {
  local v
  v=$("$1" -V 2>/dev/null || true)
  case "$v" in *nf_tables*) return 0 ;; esac
  return 1
}

# Prints "$1 -t $3 -S" ($1 iptables program, $2 its /proc/net table list, $3 table). A legacy table is
# listed only when the kernel already has it, because listing it would load its kernel module; a table
# that is not loaded has no rules and prints nothing. Returns 1 when the table list is unreadable.
_ipt_list() {
  local cmd="$1" names="$2" table="$3" rc=0
  if ! _ipt_is_nft "$cmd"; then
    _ipt_loaded "$names" "$table" || rc=$?
    if [ "$rc" = "2" ]; then return 1; fi
    if [ "$rc" = "1" ]; then return 0; fi
  fi
  $_FW_RUN "$cmd" -t "$table" -S 2>/dev/null
}

# Reads each firewall listing once, as root or through sudo -n: ufw status verbose, firewall-cmd --state,
# nft list ruleset, iptables / ip6tables -S (also the -legacy programs), /proc/net/if_inet6. Sets the _FW_* state.
_fw_load() {
  _FW_LOADED=1
  local _a _b _c _t
  # IPv6 in use: an address on an interface other than lo
  _FW_V6=0
  if [ -r "$_PROC_NET/if_inet6" ]; then
    while read -r _a _a _a _a _a _b _c; do
      if [ -n "${_b:-}" ] && [ "$_b" != "lo" ]; then _FW_V6=1; fi
    done < "$_PROC_NET/if_inet6"
  fi
  if [ "$(id -u 2>/dev/null)" = "0" ]; then _FW_RUN=""
  elif _can_sudo; then _FW_RUN="$SUDO_BIN -n"
  else _FW_PRIV=0; return 0; fi
  if has ufw; then
    _FW_UFW=$($_FW_RUN ufw status verbose 2>/dev/null || true)
    if grep -qi 'Status: active' <<< "$_FW_UFW"; then _FW_UFW_ACTIVE=1; fi
  fi
  if has firewall-cmd; then
    if grep -qix 'running' <<< "$($_FW_RUN firewall-cmd --state 2>/dev/null || true)"; then _FW_FWD_RUNNING=1; fi
  fi
  if has nft; then
    if _FW_NFT=$($_FW_RUN nft list ruleset 2>/dev/null); then _FW_NFT_ST="read"; _FW_ANY=1; else _FW_NFT_ST="failed"; fi
  fi
  if has iptables; then
    if _ipt_is_nft iptables; then _FW_IPT4_NFT=1; fi
    if _FW_IPT4=$(_ipt_list iptables ip_tables_names filter); then _FW_IPT4_ST="read"; _FW_ANY=1; else _FW_IPT4_ST="failed"; fi
  fi
  if has ip6tables; then
    if _ipt_is_nft ip6tables; then _FW_IPT6_NFT=1; fi
    if _FW_IPT6=$(_ipt_list ip6tables ip6_tables_names filter); then _FW_IPT6_ST="read"; _FW_ANY=1; else _FW_IPT6_ST="failed"; fi
  fi
  if has iptables-legacy; then
    if _FW_IPTL4=$(_ipt_list iptables-legacy ip_tables_names filter); then _FW_IPTL4_ST="read"; _FW_ANY=1; else _FW_IPTL4_ST="failed"; fi
  fi
  if has ip6tables-legacy; then
    if _FW_IPTL6=$(_ipt_list ip6tables-legacy ip6_tables_names filter); then _FW_IPTL6_ST="read"; _FW_ANY=1; else _FW_IPTL6_ST="failed"; fi
  fi
  # NAT rules: nft ruleset, iptables -t nat of the nft backend when nft is not read, and legacy iptables -t nat in every case.
  # An unreadable nat listing adds the line UNREADABLE, which _alw_nat_pre turns into "every port".
  if [ "$_FW_NFT_ST" = "read" ]; then _FW_NAT="$_FW_NFT"; fi
  if has iptables; then
    if [ "$_FW_IPT4_NFT" != "1" ] || [ "$_FW_NFT_ST" != "read" ]; then
      if _t=$(_ipt_list iptables ip_tables_names nat); then _FW_NAT="$_FW_NAT
$_t"; else _FW_NAT="$_FW_NAT
UNREADABLE"; fi
    fi
  fi
  if has iptables-legacy; then
    if _t=$(_ipt_list iptables-legacy ip_tables_names nat); then _FW_NAT="$_FW_NAT
$_t"; else _FW_NAT="$_FW_NAT
UNREADABLE"; fi
  fi
  return 0
}

# --- Inbound allowance ---
# Summary of the INPUT chain in iptables -S text on stdin: line 1 state (none / deny / partial / unknown),
# then TCP accept rules "class ports" (class O any source, S source-restricted, U not decidable;
# ports "*" or lo:hi,...)
_alw_ipt_pre() {
  awk '
    { gsub(/-m comment --comment ("[^"]*"|[^ ]+)/, "") }
    /^-P INPUT / { pol = $3 }
    /^-A INPUT( |$)/ && !done {
      tgt = ""; proto = ""; neg = 0; negp = 0; odd = 0; spec = "*"; scoped = 0; sp = 0
      for (i = 1; i <= NF; i++) {
        if ($i == "-j") tgt = $(i + 1)
        if ($i == "-g") tgt = "JUMP"
        if ($i == "-p") { proto = $(i + 1); if (i > 1 && $(i - 1) == "!") negp = 1 }
        if ($i == "!") neg = 1
        if ($i == "-m" && $(i + 1) !~ /^(tcp|udp|multiport|conntrack|state)$/) odd = 1
        if ($i == "--dport" || $i == "--dports" || $i == "--destination-port" || $i == "--destination-ports") spec = $(i + 1)
        if ($i == "--ports" || $i == "--sports" || $i == "--sport" || $i == "--source-port" || $i == "--source-ports") sp = 1
        if ($i == "-s" || $i == "--source") { if ($(i + 1) != "0.0.0.0/0" && $(i + 1) != "::/0") scoped = 1 }
        if ($i == "-d" || $i == "--destination") { if ($(i + 1) != "0.0.0.0/0" && $(i + 1) != "::/0") odd = 1 }
        if ($i == "-i" || $i == "--in-interface") { if ($(i + 1) != "lo") odd = 1 }
      }
      if ($0 ~ /^-A INPUT +-j (DROP|REJECT( --reject-with [a-z0-9-]+)?) *$/) { pol = "DROP"; done = 1; next }
      if (!negp && proto != "" && proto != "tcp" && proto != "all" && proto != "6") next
      if (tgt == "ACCEPT") {
        if (!neg) {
          if ($0 ~ /(^| )-i lo( |$)/) next
          if ($0 ~ /--ctstate/ && $0 !~ /NEW/ && $0 !~ /UNTRACKED/) next
          if ($0 ~ /--state/ && $0 !~ /NEW/) next
        }
        if (spec != "*" && spec !~ /^[0-9]+(:[0-9]+)?(,[0-9]+(:[0-9]+)?)*$/) { spec = "*"; odd = 1 }
        if (sp) { cls = "U"; spec = "*" }
        else if (neg || odd || fdeny) cls = "U"
        else if (scoped) cls = "S"
        else cls = "O"
        out[++n] = cls " " spec
      } else if (tgt == "DROP" || tgt == "REJECT") {
        if (!neg && $0 ~ /--(ct)?state INVALID( |$)/) next
        fdeny = 1
      } else if (tgt == "" || tgt == "LOG" || tgt == "NFLOG" || tgt == "AUDIT") {
      } else fjump = 1
    }
    END {
      if (fjump) print "unknown"
      else if (pol == "DROP" || pol == "REJECT") print "deny"
      else if (fdeny) print "partial"
      else print "none"
      for (i = 1; i <= n; i++) print out[i]
    }'
}

# Summary of the filter chains with an input hook in nft list ruleset text on stdin, for one address
# family ($1 = 4 or 6; tables ip, ip6, inet): same output as _alw_ipt_pre
_alw_nft_pre() {
  awk -v F="$1" '
    function nontcp(l) {
      return (l ~ /(^|[ ,{])(udp|udplite|icmp|icmpv6|ipv6-icmp|sctp|dccp|esp|ah|gre|igmp)([ ,}]|$)/ && l !~ /(^|[ ,{])tcp([ ,}]|$)/)
    }
    function endchain() {
      if (inp && (cdeny || crel > 0 || cjump)) {
        nch++
        if (cjump) gjump = 1
        if (cdeny) gdeny = 1
        else if (cfdeny) gpart = 1
      }
      inp = 0
    }
    /^table / { endchain(); fam = $2; next }
    /^[ \t]*chain[ \t]/ { endchain(); done = 0; cdeny = 0; cfdeny = 0; crel = 0; cjump = 0; next }
    /type[ \t]+filter[ \t]+hook[ \t]+input/ {
      if (fam == "inet" || (fam == "ip" && F == 4) || (fam == "ip6" && F == 6)) { inp = 1; if ($0 ~ /policy[ \t]+drop/) cdeny = 1 }
      next
    }
    /[ \t]hook[ \t]/ { inp = 0; next }
    !inp { next }
    {
      w = $0
      gsub(/comment "[^"]*"/, "", w); gsub(/log prefix "[^"]*"/, "log", w)
      gsub(/counter packets [0-9]+ bytes [0-9]+/, "", w); gsub(/(^|[ \t])counter([ \t]|$)/, " ", w)
      gsub(/(^|[ \t])log( level [a-z]+)?( flags [a-z ]+)?([ \t]|$)/, " ", w)
      gsub(/meta nfproto ipv[46]/, "&;", w)
      gsub(/[ \t]+/, " ", w); gsub(/^ | $/, "", w)
      if (w == "}") { endchain(); next }
      if (w == "" || done) next
      no = gsub(/\{/, "{", w); nc = gsub(/\}/, "}", w)
      if (no != nc) { cjump = 1; next }
      if (F == 6 && (w ~ /(^| )ip [a-z]/ || w ~ /nfproto ipv4;/)) next
      if (F == 4 && (w ~ /(^| )ip6 [a-z]/ || w ~ /nfproto ipv6;/)) next
      gsub(/meta nfproto ipv[46]; ?/, "", w); gsub(/^ | $/, "", w)
      if (w ~ /(^| )(jump|goto) /) { cjump = 1; next }
      if (w ~ /ct state vmap/) { if (w ~ /new *:/ || w ~ /!=/) cjump = 1; next }
      if (w ~ / vmap /) { cjump = 1; next }
      isacc = (w ~ /(^| )accept$/); isden = (w ~ /(^| )(drop|reject( with .*)?)$/)
      if (isden) {
        if (w ~ /^(drop|reject( with .*)?)$/) { cdeny = 1; done = 1; next }
        if (w == "ct state invalid drop") next
        if (nontcp(w)) next
        cfdeny = 1; crel++; next
      }
      if (!isacc) { if (w ~ /(^| )(return|queue|continue)( |$)/) cjump = 1; next }
      if (w ~ /^(meta )?iif(name)? "?lo"? accept$/) next
      if (w ~ /^ct state (\{ ?)?[a-z, ]+( ?\})? accept$/ && w !~ /(^|[ ,{])new([ ,}]|$)/) next
      if (nontcp(w)) next
      r = w; sub(/ ?accept$/, "", r); spec = "*"; scoped = 0; unk = 0
      if (r ~ /!=/) unk = 1
      gsub(/meta l4proto tcp|ip protocol tcp|ip6 nexthdr tcp/, "", r)
      gsub(/ct state [a-z,]+/, "", r)
      if (match(r, /tcp dport (\{[^}]*\}|[^ ]+)/)) {
        s = substr(r, RSTART + 10, RLENGTH - 10); r = substr(r, 1, RSTART - 1) substr(r, RSTART + RLENGTH)
        gsub(/[{} ]/, "", s)
        if (s ~ /^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/) { gsub(/-/, ":", s); spec = s } else unk = 1
      }
      if (match(r, /ip6? saddr (\{[^}]*\}|[^ ]+)/)) {
        s = substr(r, RSTART, RLENGTH); r = substr(r, 1, RSTART - 1) substr(r, RSTART + RLENGTH)
        sub(/ip6? saddr /, "", s)
        if (s !~ /^[0-9a-fA-F.:\/{}, -]+$/) unk = 1
        else if (s != "0.0.0.0/0" && s != "::/0") scoped = 1
      }
      gsub(/ /, "", r)
      if (r != "") unk = 1
      out[++n] = ((unk || cfdeny) ? "U" : (scoped ? "S" : "O")) " " spec; crel++
    }
    END {
      endchain()
      if (nch == 0) print "none"
      else if (nch > 1 || gjump) print "unknown"
      else if (gdeny) print "deny"
      else if (gpart) print "partial"
      else print "none"
      for (i = 1; i <= n; i++) print out[i]
    }'
}

# One engine, one family, one port ($1 = pre output or "unread", $2 = port): unread / none / open / restricted / blocked / unknown
_alw_eval() {
  local st
  st=$(sed -n '1p' <<< "$1")
  case "$st" in
    unread|none) echo "$st"; return 0 ;;
    deny) ;;
    *) echo "unknown"; return 0 ;;
  esac
  sed -n '2,$p' <<< "$1" | awk -v p="$2" '
    NF == 2 {
      hit = 0
      if ($2 == "*") hit = 1
      else { n = split($2, it, ","); for (i = 1; i <= n; i++) { split(it[i], r, ":"); lo = r[1] + 0; hi = (r[2] == "" ? lo : r[2] + 0); if (p + 0 >= lo && p + 0 <= hi) hit = 1 } }
      if (!hit) next
      if ($1 == "O") o = 1; else if ($1 == "S") s = 1; else u = 1
    }
    END { print (o ? "open" : (u ? "unknown" : (s ? "restricted" : "blocked"))) }'
}

# Two engines of one family (nf_tables view, legacy view): a definite result needs every engine that has rules to agree
_alw_family() {
  local a b
  a=$(_alw_eval "$1" "$3"); b=$(_alw_eval "$2" "$3")
  if [ "$a" = "unread" ] || [ "$b" = "unread" ]; then echo "unread"
  elif [ "$a" = "none" ]; then echo "$b"
  elif [ "$b" = "none" ] || [ "$a" = "$b" ]; then echo "$a"
  else echo "unknown"; fi
}

# Default-deny state of one family from its two engines: deny, unsure, none
_fw_family_state() {
  local a b
  a=$(sed -n '1p' <<< "$1"); b=$(sed -n '1p' <<< "$2")
  if [ "$a" = "unread" ] || [ "$b" = "unread" ]; then echo "unsure"
  elif [ "$a" = "deny" ] || [ "$b" = "deny" ]; then echo "deny"
  elif [ "$a" = "none" ] && [ "$b" = "none" ]; then echo "none"
  else echo "unsure"; fi
}

# Allowance state filled once by _alw_prepare: the deciding engine, parsed ufw and firewalld rules,
# per-family summaries (_ALW_N4/_ALW_N6 nf_tables view, _ALW_L4/_ALW_L6 legacy view) and NAT ports
_ALW_READY=0; _ALW_PRIV=1
_ALW_ENGINE="none"
_ALW_UFW=""; _ALW_UFW_RAW=1
_ALW_FWD_TARGET=""; _ALW_FWD_PORTS=""; _ALW_FWD_OK=1
_ALW_N4="none"; _ALW_N6="none"; _ALW_L4="none"; _ALW_L6="none"
_ALW_NAT_PORTS=""; _ALW_NAT_ALL=0

# Per-family engine summaries from the listings: nf_tables view (nft, else iptables of the nft backend), legacy view
_fw_summaries() {
  if [ "$_FW_NFT_ST" = "read" ]; then
    _ALW_N4=$(printf '%s\n' "$_FW_NFT" | _alw_nft_pre 4); _ALW_N6=$(printf '%s\n' "$_FW_NFT" | _alw_nft_pre 6)
  elif [ "$_FW_NFT_ST" = "failed" ]; then _ALW_N4="unread"; _ALW_N6="unread"
  else
    if [ "$_FW_IPT4_NFT" = "1" ]; then
      if [ "$_FW_IPT4_ST" = "read" ]; then _ALW_N4=$(printf '%s\n' "$_FW_IPT4" | _alw_ipt_pre); else _ALW_N4="unread"; fi
    fi
    if [ "$_FW_IPT6_NFT" = "1" ]; then
      if [ "$_FW_IPT6_ST" = "read" ]; then _ALW_N6=$(printf '%s\n' "$_FW_IPT6" | _alw_ipt_pre); else _ALW_N6="unread"; fi
    fi
  fi
  if [ "$_FW_IPT4_NFT" != "1" ] && [ "$_FW_IPT4_ST" != "absent" ]; then
    if [ "$_FW_IPT4_ST" = "read" ]; then _ALW_L4=$(printf '%s\n' "$_FW_IPT4" | _alw_ipt_pre); else _ALW_L4="unread"; fi
  elif [ "$_FW_IPTL4_ST" != "absent" ]; then
    if [ "$_FW_IPTL4_ST" = "read" ]; then _ALW_L4=$(printf '%s\n' "$_FW_IPTL4" | _alw_ipt_pre); else _ALW_L4="unread"; fi
  fi
  if [ "$_FW_IPT6_NFT" != "1" ] && [ "$_FW_IPT6_ST" != "absent" ]; then
    if [ "$_FW_IPT6_ST" = "read" ]; then _ALW_L6=$(printf '%s\n' "$_FW_IPT6" | _alw_ipt_pre); else _ALW_L6="unread"; fi
  elif [ "$_FW_IPTL6_ST" != "absent" ]; then
    if [ "$_FW_IPTL6_ST" = "read" ]; then _ALW_L6=$(printf '%s\n' "$_FW_IPTL6" | _alw_ipt_pre); else _ALW_L6="unread"; fi
  fi
  return 0
}

# Firewall state (inbound): prints true, false or null (unknown). Sources: ufw service with ufw.conf
# ENABLED=yes (the ufw unit stays active while ufw is disabled) / firewalld service, then ufw /
# firewall-cmd / nft / iptables. From the rule listings, true needs a default deny on IPv4 and, when
# IPv6 is in use, on IPv6.
detect_firewall() {
  if has systemctl; then
    if [ "$(systemctl is-active ufw 2>/dev/null)" = "active" ] && grep -qsE '^ENABLED=["'"'"']?yes' /etc/ufw/ufw.conf; then echo "true"; return; fi
    if [ "$(systemctl is-active firewalld 2>/dev/null)" = "active" ]; then echo "true"; return; fi
  fi
  [ "$_FW_LOADED" = "1" ] || _fw_load
  if [ "$_FW_PRIV" != "1" ]; then echo "null"; return; fi
  if [ "$_FW_UFW_ACTIVE" = "1" ] || [ "$_FW_FWD_RUNNING" = "1" ]; then echo "true"; return; fi
  if [ "$_FW_ANY" != "1" ]; then echo "null"; return; fi
  [ "$_ALW_READY" = "1" ] || _fw_summaries
  local s4 s6
  s4=$(_fw_family_state "$_ALW_N4" "$_ALW_L4")
  if [ "$_FW_V6" = "1" ]; then s6=$(_fw_family_state "$_ALW_N6" "$_ALW_L6"); else s6="$s4"; fi
  if [ "$s4" = "deny" ] && [ "$s6" = "deny" ]; then echo "true"
  elif [ "$s4" = "none" ] && [ "$s6" = "none" ]; then echo "false"
  else echo "null"; fi
}

# NAT-forwarded ports from NAT listings on stdin, one "lo:hi" or port per line: --dport in iptables nat
# rules, dport in nft dnat/redirect rules ("ALL" when a rule has no single port or the listing is unreadable)
_alw_nat_pre() {
  awk '
    /^UNREADABLE$/ { print "ALL"; next }
    /^-A / && /--dport/ {
      s = $0; sub(/.*--dport[ \t]+/, "", s); sub(/[ \t].*/, "", s)
      print (s ~ /^[0-9]+(:[0-9]+)?$/ ? s : "ALL"); next
    }
    /^-A / && /-j (DNAT|REDIRECT)/ { print "ALL"; next }
    /(^|[ \t"])(dnat|redirect|DNAT|REDIRECT)([ \t"]|$)/ {
      s = $0
      if (s ~ /dport[ \t]+[0-9]+(-[0-9]+)?([ \t]|$)/) { sub(/.*dport[ \t]+/, "", s); sub(/[ \t].*/, "", s); gsub(/-/, ":", s); print s }
      else print "ALL"
    }'
}

# Summary of ufw status verbose text on stdin: line 1 default (deny / allow / unknown), "BAD" for a row
# outside the grammar, then TCP rows "family action class ports" (action A allow or D deny; class and
# ports as in _alw_ipt_pre)
_alw_ufw_pre() {
  awk -F'\n' '
    /^Default:/ { def = ($0 ~ /(deny|reject) \(incoming\)/) ? "deny" : (($0 ~ /allow \(incoming\)/) ? "allow" : "unknown"); next }
    /^(To[ \t]|--[ \t])/ { inrules = 1; next }
    inrules && NF > 0 {
      line = $0
      fam = (line ~ /\(v6\)/) ? 6 : 4
      gsub(/\(v6\)/, "", line)
      if (line !~ /(ALLOW|LIMIT|DENY|REJECT)[ \t]+IN/) {
        if (line ~ /(ALLOW|LIMIT|DENY|REJECT)[ \t]+(OUT|FWD)/) next
        bad = 1; next
      }
      act = (line ~ /(ALLOW|LIMIT)[ \t]+IN/) ? "A" : "D"
      to = line; sub(/[ \t]+(ALLOW|LIMIT|DENY|REJECT)[ \t]+IN.*/, "", to)
      from = line; sub(/.*(ALLOW|LIMIT|DENY|REJECT)[ \t]+IN[ \t]*/, "", from)
      gsub(/^[ \t]+|[ \t]+$/, "", to); gsub(/^[ \t]+|[ \t]+$/, "", from)
      sub(/[ \t]*#.*/, "", from)
      sub(/[ \t]*\([a-z-]+(,[ \t]*[a-z-]+)*\)[ \t]*$/, "", from)
      gsub(/^[ \t]+|[ \t]+$/, "", from)
      cls = (from == "" || from ~ /^Anywhere$/) ? "O" : "S"
      if (from ~ /[ \t]/) cls = "U"
      if (to ~ /(^|[ \t])on[ \t]/) { cls = "U"; sub(/[ \t]+on[ \t]+.*/, "", to) }
      nf = split(to, t, /[ \t]+/)
      if (nf > 1) cls = "U"
      spec = t[nf]
      if (spec ~ /\/[a-z0-9]+$/) { if (spec !~ /\/tcp$/) next; sub(/\/tcp$/, "", spec) }
      if (spec == "Anywhere") spec = "*"
      else if (spec !~ /^[0-9]+(:[0-9]+)?(,[0-9]+(:[0-9]+)?)*$/) { bad = 1; next }
      out[++n] = fam " " act " " cls " " spec
    }
    END { print (def == "" ? "unknown" : def); if (bad) print "BAD"; for (i = 1; i <= n; i++) print out[i] }'
}

# Returns 0 when the INPUT chain holds only jumps into ufw chains ($1 = iptables -S text, $2 = chain
# prefix ufw or ufw6)
_ufw_raw_ok() {
  awk -v pre="$2" '
    /^-A INPUT( |$)/ { if ($0 ~ ("^-A INPUT -j " pre "-[a-z0-9-]+ *$")) ok++; else bad = 1 }
    END { exit (ok > 0 && !bad) ? 0 : 1 }' <<< "$1"
}

# Picks the engine whose rules decide the allowance (active ufw, else running firewalld, else the raw
# nft and iptables rules) and parses its listing once, with the NAT ports. Sets the _ALW_* state.
_alw_prepare() {
  _ALW_READY=1
  [ "$_FW_LOADED" = "1" ] || _fw_load
  if [ "$_FW_PRIV" != "1" ]; then _ALW_PRIV=0; return 0; fi
  local _t
  _t=$(printf '%s\n' "$_FW_NAT" | _alw_nat_pre || true)
  if grep -qx ALL <<< "$_t"; then _ALW_NAT_ALL=1; fi
  _ALW_NAT_PORTS=$(grep -vx ALL <<< "$_t" || true)
  _fw_summaries

  if [ "$_FW_UFW_ACTIVE" = "1" ]; then
    _ALW_ENGINE="ufw"
    _ALW_UFW=$(printf '%s\n' "$_FW_UFW" | _alw_ufw_pre || true)
    # ufw verdicts hold only while the raw INPUT chains contain nothing but the ufw jumps
    if [ "$_FW_IPT4_ST" != "read" ] || ! _ufw_raw_ok "$_FW_IPT4" ufw; then _ALW_UFW_RAW=0; fi
    if [ "$_FW_V6" = "1" ]; then
      if [ "$_FW_IPT6_ST" != "read" ] || ! _ufw_raw_ok "$_FW_IPT6" ufw6; then _ALW_UFW_RAW=0; fi
    fi
    return 0
  fi
  if [ "$_FW_FWD_RUNNING" = "1" ]; then
    _ALW_ENGINE="firewalld"
    # Exactly one active zone is evaluated; none or several leave every port unknown
    local _zones _zone
    _zones=$($_FW_RUN firewall-cmd --get-active-zones 2>/dev/null | grep -E '^[^[:space:]]' || true)
    _zone=$(sed -n '1p' <<< "$_zones")
    if [ -z "$_zone" ] || [ "$(grep -c . <<< "$_zones" || true)" != "1" ]; then
      _ALW_FWD_OK=0; return 0
    fi
    _zone="${_zone%% *}"
    _t=$($_FW_RUN firewall-cmd --zone="$_zone" --list-all 2>/dev/null || true)
    _ALW_FWD_TARGET=$(sed -n 's/^[[:space:]]*target:[[:space:]]*\([^[:space:]]*\).*/\1/p' <<< "$_t")
    _ALW_FWD_PORTS=$(sed -n 's/^[[:space:]]*ports:[[:space:]]*//p' <<< "$_t")
    if grep -qE '^[[:space:]]*(rich rules|sources|services|protocols|forward-ports):[[:space:]]*[^[:space:]]' <<< "$_t"; then _ALW_FWD_OK=0; fi
    # continuation lines under a key (rich rules, forward ports printed one per line)
    if grep -qE '^[[:space:]]+(rule[[:space:]]|port=[0-9])' <<< "$_t"; then _ALW_FWD_OK=0; fi
    return 0
  fi

  _ALW_ENGINE="raw"
  return 0
}

# ufw rows of one family for one TCP port ($1 = 4 or 6, $2 = port): open / restricted / blocked / unknown
_alw_ufw_family() {
  sed -n '2,$p' <<< "$_ALW_UFW" | awk -v f="$1" -v p="$2" '
    NF == 4 && $1 == f {
      hit = 0
      if ($4 == "*") hit = 1
      else { n = split($4, it, ","); for (i = 1; i <= n; i++) { split(it[i], r, ":"); lo = r[1] + 0; hi = (r[2] == "" ? lo : r[2] + 0); if (p + 0 >= lo && p + 0 <= hi) hit = 1 } }
      if (!hit) next
      if ($2 == "D") { den = 1; next }
      if (den || $3 == "U") u = 1; else if ($3 == "O") o = 1; else s = 1
    }
    END { print (o ? "open" : (u ? "unknown" : (s ? "restricted" : "blocked"))) }'
}

# Prints "allowance reason" from the ufw rules for TCP port $1 ($2 = families the listener needs, 4 or 46)
_alw_ufw_verdict() {
  local def a b
  def=$(sed -n '1p' <<< "$_ALW_UFW")
  if [ "$_ALW_UFW_RAW" != "1" ]; then echo "unknown unparsable-rule"; return 0; fi
  if grep -qx 'BAD' <<< "$_ALW_UFW"; then echo "unknown ufw-out-of-grammar"; return 0; fi
  case "$def" in
    allow)
      if grep -qE '^[46] D ' <<< "$_ALW_UFW"; then echo "unknown unparsable-rule"; else echo "open-any ufw-default-allow"; fi
      return 0 ;;
    deny) ;;
    *) echo "unknown ufw-out-of-grammar"; return 0 ;;
  esac
  a=$(_alw_ufw_family 4 "$1"); b="$a"
  case "$2" in *6*) b=$(_alw_ufw_family 6 "$1") ;; esac
  case "$a $b" in
    *unknown*) echo "unknown unparsable-rule" ;;
    *open*) echo "open-any ufw-allow-any" ;;
    *restricted*) echo "restricted ufw-allow-scoped" ;;
    *) echo "blocked ufw-no-rule" ;;
  esac
  return 0
}

# Prints "allowance reason" from the firewalld zone target and port list for TCP port $1
_alw_fwd_verdict() {
  [ "$_ALW_FWD_OK" = "1" ] || { echo "unknown unparsable-rule"; return 0; }
  case "$_ALW_FWD_TARGET" in
    ACCEPT) echo "open-any firewalld-target-accept"; return 0 ;;
    default|DROP|%%REJECT%%|REJECT) ;;
    *) echo "unknown firewalld-target-unknown"; return 0 ;;
  esac
  local m
  m=$(printf '%s\n' "$_ALW_FWD_PORTS" | tr ' ' '\n' | awk -v p="$1" '
    NF > 0 { spec = $1; if (spec !~ /\/tcp$/) next; sub(/\/tcp$/, "", spec)
      if (split(spec, r, "-") == 2) { if (p + 0 >= r[1] + 0 && p + 0 <= r[2] + 0) hit = 1 }
      else if (spec ~ /^[0-9]+$/ && spec + 0 == p + 0) hit = 1 }
    END { print (hit ? "open" : "none") }')
  if [ "$m" = "open" ]; then echo "open-any firewalld-port-open"; else echo "blocked firewalld-no-port"; fi
  return 0
}

# Prints "allowance reason" from the raw nft and iptables rules for TCP port $1 over the families its
# listener needs ($2 = 4 or 46)
_alw_raw_verdict() {
  local a b
  if [ "$_FW_ANY" != "1" ]; then echo "unknown not-evaluated"; return 0; fi
  a=$(_alw_family "$_ALW_N4" "$_ALW_L4" "$1"); b="$a"
  case "$2" in *6*) b=$(_alw_family "$_ALW_N6" "$_ALW_L6" "$1") ;; esac
  case "$a $b" in
    *unread*) echo "unknown not-evaluated" ;;
    *unknown*) echo "unknown unparsable-rule" ;;
    *open*) echo "open-any rule-accept-any" ;;
    "none none") echo "open-any no-deny-policy" ;;
    *none*) echo "unknown not-evaluated" ;;
    *restricted*) echo "restricted rule-accept-scoped" ;;
    *) echo "blocked policy-drop-no-accept" ;;
  esac
  return 0
}

# Prints "allowance reason" for one listening port: $1 = port, $2 = protocol, $3 = address families of
# its listeners (4, or 46 by default); IPv6 counts only when the host has an IPv6 address. UDP is not
# evaluated, and a port named in a NAT rule is unknown instead of blocked or restricted.
_alw_port() {
  local port="$1" proto="$2" fam="${3:-46}" best s
  [ "$_ALW_READY" = "1" ] || _alw_prepare
  case "$proto" in
    tcp|tcp6) ;;
    udp|udp6) echo "unknown udp-not-evaluated"; return 0 ;;
    *) echo "unknown proto-not-evaluated"; return 0 ;;
  esac
  [ "$_ALW_PRIV" = "1" ] || { echo "unknown no-privilege"; return 0; }
  if [ "$_FW_V6" != "1" ]; then fam="4"; fi
  case "$_ALW_ENGINE" in
    ufw) best=$(_alw_ufw_verdict "$port" "$fam") ;;
    firewalld) best=$(_alw_fwd_verdict "$port") ;;
    *) best=$(_alw_raw_verdict "$port" "$fam") ;;
  esac
  # Ports listed in NAT rules (_ALW_NAT_PORTS / _ALW_NAT_ALL)
  case "${best%% *}" in
    blocked|restricted)
      if [ "${_ALW_NAT_ALL:-0}" = "1" ]; then best="unknown nat-forwarded"
      else
        while read -r s; do
          [ -n "$s" ] || continue
          if [ "${s%%:*}" -le "$port" ] && [ "$port" -le "${s##*:}" ]; then best="unknown nat-forwarded"; break; fi
        done <<< "${_ALW_NAT_PORTS:-}"
      fi ;;
  esac
  echo "$best"
  return 0
}

# Adds the inbound allowance, its reason, source and vantage to each line of PORT_LINES. A port bound
# only to IPv4 addresses is judged on IPv4 rules alone. If the port list cannot be parsed, the lines
# are left without an allowance.
annotate_port_allowance() {
  [ -s "$PORT_LINES" ] || return 0
  _alw_prepare
  local map port proto fam v
  map="{}"
  while IFS='|' read -r port proto fam; do
    [ -n "$port" ] || continue
    v=$(_alw_port "$port" "$proto" "$fam")
    map=$(printf '%s' "$map" | "$JQ_BIN" -c --arg k "${port}/${proto}" --arg a "${v%% *}" --arg r "${v#* }" \
      '. + {($k): {allowance:$a, allowanceReason:$r}}')
  done < <("$JQ_BIN" -s -r 'group_by([.port, .protocol])[] | "\(.[0].port)|\(.[0].protocol)|\(if all(.[]; (.bindAddress // "") | test("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+(%.*)?$")) then "4" else "46" end)"' "$PORT_LINES")
  if "$JQ_BIN" -c --argjson m "$map" \
    '. + ($m[((.port|tostring) + "/" + (.protocol|tostring))] // {allowance:"unknown", allowanceReason:"not-evaluated"}) + {source:"collector", vantage:"host"}' \
    "$PORT_LINES" > "${PORT_LINES}.ann"; then
    mv "${PORT_LINES}.ann" "$PORT_LINES"
  else
    rm -f "${PORT_LINES}.ann"
    log "inbound allowance not evaluated (port list not parsable); recorded as not measured"
  fi
  return 0
}

# --- Public address (--public-ip) ---
# Interface addresses, then the cloud instance metadata service. Only yes or no is recorded, never
# an address.

# Returns 0 for a public IPv4 address: not private, shared, loopback, link-local, documentation,
# benchmarking, multicast or reserved. 10# keeps octets with leading zeros decimal.
_is_public_ipv4() {
  local a b c d
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  a=$((10#${BASH_REMATCH[1]})); b=$((10#${BASH_REMATCH[2]})); c=$((10#${BASH_REMATCH[3]})); d=$((10#${BASH_REMATCH[4]}))
  (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
  (( a == 0 || a == 10 || a == 127 )) && return 1
  (( a == 100 && b >= 64 && b <= 127 )) && return 1
  (( a == 169 && b == 254 )) && return 1
  (( a == 172 && b >= 16 && b <= 31 )) && return 1
  (( a == 192 && b == 0 && (c == 0 || c == 2) )) && return 1
  (( a == 192 && b == 168 )) && return 1
  (( a == 198 && (b == 18 || b == 19) )) && return 1
  (( a == 198 && b == 51 && c == 100 )) && return 1
  (( a == 203 && b == 0 && c == 113 )) && return 1
  (( a >= 224 )) && return 1
  return 0
}

# Returns 0 for a global unicast IPv6 address (2000::/3) outside the documentation prefix 2001:db8::/32
_is_public_ipv6() {
  local ip
  ip=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  ip="${ip%%\%*}"
  [[ "$ip" =~ ^[23][0-9a-f]{3}: ]] || return 1
  [[ "$ip" =~ ^2001:0*db8: ]] && return 1
  return 0
}

# Cloud provider from DMI values: prints aws, gcp, azure or none, or nothing when no DMI value is
# readable. The Azure value is the fixed chassis asset tag of Azure virtual machines.
_cloud_vendor_hint() {
  local dmi="$_DMI_DIR"
  local sys_vendor="" product="" asset_tag="" bios="" probed=0 f v
  for f in sys_vendor product_name chassis_asset_tag bios_version; do
    v=""
    if [ -r "$dmi/$f" ]; then
      { read -r v < "$dmi/$f"; } 2>/dev/null || v=""
      probed=1
    fi
    case "$f" in
      sys_vendor)        sys_vendor="$v" ;;
      product_name)      product="$v" ;;
      chassis_asset_tag) asset_tag="$v" ;;
      bios_version)      bios="$v" ;;
    esac
  done
  if [ "$probed" != "1" ]; then echo ""; return 0; fi
  case "$sys_vendor" in *"Amazon EC2"*) echo "aws"; return 0 ;; esac
  case "$bios" in *[Aa]mazon*) echo "aws"; return 0 ;; esac
  case "$product" in *"Google Compute Engine"*) echo "gcp"; return 0 ;; esac
  case "$sys_vendor" in *Google*) echo "gcp"; return 0 ;; esac
  case "$asset_tag" in 7783-7084-3265-9085-8269-3286-77) echo "azure"; return 0 ;; esac
  echo "none"
}

# Prints the reply body of metadata request $1 (method) $2 (URL) with headers $3...; returns 2 on HTTP 404,
# 1 when curl is missing, the request fails or the status is not 2xx. Proxy settings are ignored so the
# request stays on the link-local address, and curl -q skips ~/.curlrc.
_metadata_get() {
  local method="$1" url="$2"
  shift 2
  has curl || return 1
  local -a hdr=()
  local h out code
  for h in "$@"; do hdr+=(-H "$h"); done
  out="$( unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
    curl -q -s --noproxy '*' --connect-timeout 1 --max-time 2 -w '\n%{http_code}' \
      -X "$method" ${hdr[@]+"${hdr[@]}"} "$url" 2>/dev/null )" || return 1
  code="${out##*$'\n'}"
  case "$code" in 2[0-9][0-9]) ;; 404) return 2 ;; *) return 1 ;; esac
  case "$out" in *$'\n'*) printf '%s' "${out%$'\n'*}" ;; esac
}

# Prints "true" (public address), "null" (metadata request failed) or nothing (no public address, or not a known cloud).
# AWS: an IMDSv2 token is requested first; without one the request is sent without a token.
_probe_cloud_public_ip() {
  local base="$_IMDS_BASE"
  local vendor body="" token="" rc=0
  vendor="$(_cloud_vendor_hint)"
  case "$vendor" in aws|gcp|azure) ;; *) return 0 ;; esac
  if [ "$vendor" = "aws" ]; then
    token="$(_metadata_get PUT "$base/latest/api/token" "X-aws-ec2-metadata-token-ttl-seconds: 60")" || token=""
    token="${token%%$'\n'*}"; token="${token//[$' \t\r']/}"
    if [ -n "$token" ]; then
      body="$(_metadata_get GET "$base/latest/meta-data/public-ipv4" "X-aws-ec2-metadata-token: $token")" || rc=$?
    else
      body="$(_metadata_get GET "$base/latest/meta-data/public-ipv4")" || rc=$?
    fi
  elif [ "$vendor" = "gcp" ]; then
    body="$(_metadata_get GET "$base/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip" "Metadata-Flavor: Google")" || rc=$?
  else
    body="$(_metadata_get GET "$base/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text" "Metadata: true")" || rc=$?
  fi
  # AWS and GCP answer 404 when the instance has no public address
  if [ "$rc" = "2" ] && [ "$vendor" != "azure" ]; then return 0; fi
  if [ "$rc" != "0" ]; then echo "null"; return 0; fi
  body="${body%%$'\n'*}"; body="${body//[$' \t\r']/}"
  [ -n "$body" ] || return 0
  if _is_public_ipv4 "$body" || _is_public_ipv6 "$body"; then echo "true"; fi
  return 0
}

# Interfaces skipped by the public address check: container NAT bridges, overlays, guest-side virtual interfaces
# (Docker user bridges are br- followed by 12 hex digits)
_is_virtual_iface() {
  case "${1%%@*}" in
    docker*|br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]|veth*|virbr*|vnet*|cni*|flannel*|cali*|cilium*|podman*|vxlan*|tunl*|weave*|lxcbr*|lxdbr*|incusbr*) return 0 ;;
  esac
  return 1
}

# Prints "<interface> <family> <address>" for each address (family v4 or v6; IPv6 global scope only
# with ip). Returns 1 when neither ip nor ifconfig is installed.
_host_addresses() {
  if has ip; then
    { ip -4 -o addr show 2>/dev/null || true; } | awk '{print $2, "v4", $4}'
    { ip -6 -o addr show scope global 2>/dev/null || true; } | awk '{print $2, "v6", $4}'
  elif has ifconfig; then
    { ifconfig 2>/dev/null || true; } | awk '
      /^[^ \t]/ { iface=$1; sub(/:$/, "", iface) }
      /inet6 / { print iface, "v6", ($2=="addr:" ? $3 : $2); next }
      /inet /  { a=$2; sub(/^addr:/, "", a); print iface, "v4", a }'
  else
    return 1
  fi
}

# Prints true, false or null. true when an interface or the cloud metadata shows a public address;
# null when no address on a non-virtual interface could be listed, a metadata request failed, or the
# only public addresses are on skipped virtual interfaces.
detect_public_ip() {
  local -a addrs=()
  local probed=0 iface fam addr entry result="false" skipped_public=0
  local listing
  if listing="$(_host_addresses)"; then
    probed=1
    while read -r iface fam addr; do
      [ -n "$addr" ] || continue
      if _is_virtual_iface "$iface"; then
        if { [ "$fam" = "v4" ] && _is_public_ipv4 "${addr%%/*}"; } || { [ "$fam" = "v6" ] && _is_public_ipv6 "${addr%%/*}"; }; then skipped_public=1; fi
        continue
      fi
      addrs+=("$fam ${addr%%/*}")
    done <<<"$listing"
  fi
  if [ "$probed" != "1" ] || [ "${#addrs[@]}" = "0" ]; then
    result="null"
  else
    for entry in "${addrs[@]}"; do
      fam="${entry%% *}"; addr="${entry#* }"
      if [ "$fam" = "v4" ]; then _is_public_ipv4 "$addr" && { result="true"; break; }
      else _is_public_ipv6 "$addr" && { result="true"; break; }
      fi
    done
  fi
  if [ "$result" != "true" ]; then
    case "$(_probe_cloud_public_ip)" in
      true) result="true" ;;
      null) result="null" ;;
    esac
  fi
  if [ "$result" = "false" ] && [ "$skipped_public" = "1" ]; then result="null"; fi
  echo "$result"
}

# --- Security agents (IDS/IPS, EDR): systemd unit state and running process names ---
# Prints the unique process names: the base name of argv[0] and the kernel command name
_list_process_names() {
  has ps || return 1
  { ps -eo args= 2>/dev/null | awk '{n=split($1,a,"/"); if (n>0) print a[n]}'; ps -eo comm= 2>/dev/null; } | sort -u || true
}

# $1 unit names, $2 process names. Prints true when one unit is active or one process runs, false when
# units or processes could be listed and none matched, null when neither could be listed.
_detect_agent() {
  local units="$1" procs="$2" u p probed=0 names="" state=""
  if has systemctl; then
    for u in $units; do
      state=$(systemctl is-active "$u" 2>/dev/null || true)
      [ -n "$state" ] && probed=1
      [ "$state" = "active" ] && { echo "true"; return; }
    done
  fi
  if names=$(_list_process_names) && [ -n "$names" ]; then
    probed=1
    for p in $procs; do
      grep -qxF -- "$p" <<<"$names" && { echo "true"; return; }
    done
  fi
  if [ "$probed" = "1" ]; then echo "false"; else echo "null"; fi
}

detect_ips_ids() {
  _detect_agent \
    "suricata snort snort3 zeek bro crowdsec fail2ban psad ossec ossec-hids wazuh-agent" \
    "suricata Suricata-Main snort zeek bro crowdsec fail2ban-server psad ossec-analysisd ossec-syscheckd wazuh-agentd"
}

detect_edr_xdr() {
  _detect_agent \
    "falcon-sensor sentinelone mdatp cbagentd ds_agent sophos-spl wazuh-agent elastic-agent falco cybereason-sensor traps_pmd" \
    "falcon-sensor sentinelone-agent sentinelone-watchdog wdavdaemon mdatp cbagentd ds_agent sophos_managementagent wazuh-agentd elastic-agent elastic-endpoint falco cybereason-sensor traps_pmd cortex-agent clamonacc"
}

# --- Last patch date and machine fingerprint ---
# Prints the last patch date (YYYY-MM-DD) or nothing: the last install or upgrade line of the dpkg log,
# else the modification time of the dpkg status file or of the rpm or apk database
detect_last_patch_date() {
  local _d=""
  if has dpkg; then
    _d=$(grep -hE ' (install|upgrade) ' /var/log/dpkg.log 2>/dev/null | tail -1 | awk '{print $1}' || true)
    if [ -z "$_d" ] && [ -r /var/lib/dpkg/status ]; then
      _d=$(date -u -r /var/lib/dpkg/status +%Y-%m-%d 2>/dev/null || echo "")
    fi
  elif has rpm; then
    for _f in /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages /var/lib/rpm/Packages.db; do
      if [ -r "$_f" ]; then _d=$(date -u -r "$_f" +%Y-%m-%d 2>/dev/null || echo ""); break; fi
    done
  elif has apk; then
    [ -r /lib/apk/db/installed ] && _d=$(date -u -r /lib/apk/db/installed +%Y-%m-%d 2>/dev/null || echo "")
  fi
  if printf '%s' "$_d" | grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'; then printf '%s' "$_d"; else printf ''; fi
}

# Machine fingerprint: SHA-256 of a fixed, public prefix and the machine ID; the raw IDs are not written
FP_SALT="hx-asset-fp-v1"
_sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum | awk '{print $1}'
  else openssl dgst -sha256 | awk '{print $NF}'; fi
}
# Prints "<fingerprint>", or "<fingerprint> <full fingerprint>" when the DMI product_uuid is readable
# (the second hash also covers it). Prints nothing when no valid machine ID (32 hex digits) is found.
compute_machine_fingerprint() {
  local _mid="" _f=""
  for _f in /etc/machine-id /var/lib/dbus/machine-id; do
    if [ -r "$_f" ]; then
      _mid=$(tr -d '[:space:]' < "$_f" | tr 'A-F' 'a-f')
      [ -n "$_mid" ] && break
    fi
  done
  if ! printf '%s' "$_mid" | grep -qE '^[0-9a-f]{32}$'; then printf ''; return; fi
  local _fp=""
  _fp=$(printf '%s' "${FP_SALT}|${_mid}|" | _sha256_hex)
  local _sec=""
  if [ -r /sys/class/dmi/id/product_uuid ]; then
    _sec=$(tr -d '[:space:]' < /sys/class/dmi/id/product_uuid | tr 'A-F' 'a-f')
  fi
  if [ -n "$_sec" ]; then
    printf '%s %s' "$_fp" "$(printf '%s' "${FP_SALT}|${_mid}|${_sec}" | _sha256_hex)"
  else
    printf '%s' "$_fp"
  fi
}

# --- Packages ---
# *_PROBED=1 once a source was read; 0 is recorded as not measured, never as "nothing found"
PKGS_PROBED=0
PORTS_PROBED=0
_APK_DB="/lib/apk/db/installed"

# Prints one package as an NDJSON line: $1 name, $2 version, $3 manager, $4 purl, and for dpkg and apk
# the source package: $5 name, $6 version (left out when either is empty)
_pkg_line() {
  local src=""
  if [ -n "${5-}" ] && [ -n "${6-}" ]; then src=",\"srcName\":\"$(json_escape "$5")\",\"srcVersion\":\"$(json_escape "$6")\""; fi
  printf '{"name":"%s","version":"%s","packageManager":"%s","purl":"%s"%s}\n' "$(json_escape "$1")" "$(json_escape "$2")" "$(json_escape "$3")" "$(json_escape "$4")" "$src"
}

# Installed packages into PKG_LINES: dpkg-query / rpm / apk database / pacman, plus pip / global npm /
# gem listings. PKGS_PROBED=1 only when an OS package manager returned packages.
collect_packages() {
  : > "$PKG_LINES"
  local _out _n0 _pip name ver arch src srcver up epoch purl

  if has dpkg-query; then
    if _out=$(dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' 2>/dev/null); then
      _n0=$(wc -l < "$PKG_LINES")
      # Status-Abbrev with "i" as its second letter: installed; purl upstream only when the source name differs
      awk -F'\t' 'substr($1,2,1) == "i" {print $2" "$3" "$4" "$5" "$6}' <<< "$_out" \
        | while read -r name ver arch src srcver; do
            if [ -z "$name" ] || [ -z "$ver" ]; then continue; fi
            if [ "$src" = "$name" ]; then up=""; else up="$src"; fi
            purl=$(gen_purl dpkg "$name" "$ver" "$(_purl_q arch "$arch" distro "$PURL_DISTRO" upstream "$up")")
            if [ -n "$purl" ]; then _pkg_line "$name" "$ver" dpkg "$purl" "$src" "$srcver" >> "$PKG_LINES"; fi
          done
      if [ "$(wc -l < "$PKG_LINES")" -gt "$_n0" ]; then PKGS_PROBED=1; fi
    fi
  fi

  if has rpm; then
    if _out=$(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH} %{EPOCH} %{SOURCERPM}\n' 2>/dev/null); then
      _n0=$(wc -l < "$PKG_LINES")
      while read -r name ver arch epoch src; do
        if [ -z "$name" ] || [ -z "$ver" ]; then continue; fi
        if [ "$arch" = "(none)" ]; then arch=""; fi
        if [ "$epoch" = "(none)" ]; then epoch=""; fi
        if [ "$src" = "(none)" ]; then src=""; fi
        purl=$(gen_purl rpm "$name" "$ver" "$(_purl_q arch "$arch" distro "$PURL_DISTRO" epoch "$epoch" upstream "$src")")
        if [ -n "$purl" ]; then _pkg_line "$name" "$ver" rpm "$purl" >> "$PKG_LINES"; fi
      done <<< "$_out"
      if [ "$(wc -l < "$PKG_LINES")" -gt "$_n0" ]; then PKGS_PROBED=1; fi
    fi
  fi

  if [ -r "$_APK_DB" ]; then
    _n0=$(wc -l < "$PKG_LINES")
    # o: is the source (origin) package; it is built at the version of the package itself. "-" = no value
    awk 'function row() {if (p != "" && v != "") print p" "v" "(a == "" ? "-" : a)" "(o == "" ? "-" : o); p = v = a = o = ""}
         /^P:/ {p = substr($0, 3)} /^V:/ {v = substr($0, 3)} /^A:/ {a = substr($0, 3)} /^o:/ {o = substr($0, 3)}
         /^$/ {row()} END {row()}' "$_APK_DB" \
      | while read -r name ver arch src; do
          if [ "$arch" = "-" ]; then arch=""; fi
          if [ "$src" = "-" ]; then src=""; fi
          if [ "$src" = "$name" ]; then up=""; else up="$src"; fi
          purl=$(gen_purl apk "$name" "$ver" "$(_purl_q arch "$arch" distro "$PURL_DISTRO" upstream "$up")")
          if [ -n "$purl" ]; then _pkg_line "$name" "$ver" apk "$purl" "$src" "$ver" >> "$PKG_LINES"; fi
        done
    if [ "$(wc -l < "$PKG_LINES")" -gt "$_n0" ]; then PKGS_PROBED=1; fi
  fi

  if has pacman; then
    if _out=$(pacman -Q 2>/dev/null); then
      _n0=$(wc -l < "$PKG_LINES")
      while read -r name ver _; do
        if [ -z "$name" ] || [ -z "$ver" ]; then continue; fi
        purl=$(gen_purl pacman "$name" "$ver")
        if [ -n "$purl" ]; then _pkg_line "$name" "$ver" pacman "$purl" >> "$PKG_LINES"; fi
      done <<< "$_out"
      if [ "$(wc -l < "$PKG_LINES")" -gt "$_n0" ]; then PKGS_PROBED=1; fi
    fi
  fi

  # pip list of each pip program, without cache, version check or bytecode files; duplicates dropped
  : > "$TMPDIR/pip_lines.ndjson"
  for _pip in ${PIP_BINS[@]+"${PIP_BINS[@]}"}; do
    { PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 "$_pip" list --format=json 2>/dev/null || true; } \
      | { "$JQ_BIN" -r '.[]? | [(.name // ""), (.version // "")] | @tsv' 2>/dev/null || true; } \
      | while IFS=$'\t' read -r name ver; do
          if [ -z "$name" ] || [ -z "$ver" ]; then continue; fi
          purl=$(gen_purl pip "$name" "$ver")
          if [ -n "$purl" ]; then _pkg_line "$name" "$ver" pip "$purl" >> "$TMPDIR/pip_lines.ndjson"; fi
        done
  done
  sort -u "$TMPDIR/pip_lines.ndjson" >> "$PKG_LINES"

  # Global npm packages, with the npm cache in the work directory and no update check
  if has npm; then
    { npm_config_cache="$TOOL_CACHE/npm" npm_config_update_notifier=false npm list -g --json --depth=0 --no-update-notifier 2>/dev/null || true; } \
      | { "$JQ_BIN" -r '(.dependencies // {}) | to_entries[] | [.key, (.value.version // "unknown")] | @tsv' 2>/dev/null || true; } \
      | while IFS=$'\t' read -r name ver; do
          if [ -z "$name" ] || [ -z "$ver" ]; then continue; fi
          purl=$(gen_purl npm "$name" "$ver")
          if [ -n "$purl" ]; then _pkg_line "$name" "$ver" npm "$purl" >> "$PKG_LINES"; fi
        done
  fi

  # gem list lines "name (default: 1.2.3, 1.0.0 platform)": one entry per version
  if has gem; then
    { gem list --local 2>/dev/null || true; } \
      | awk '/^[A-Za-z0-9_.-]+ \(.*\)$/ {
          name = $1; v = $0; sub(/^[^(]*\(/, "", v); sub(/\)$/, "", v); gsub(/default: /, "", v)
          n = split(v, a, /, */)
          for (i = 1; i <= n; i++) { split(a[i], b, " "); if (b[1] != "") print name "\t" b[1] }
        }' \
      | while IFS=$'\t' read -r name ver; do
          if [ -z "$name" ] || [ -z "$ver" ]; then continue; fi
          purl=$(gen_purl gem "$name" "$ver")
          if [ -n "$purl" ]; then _pkg_line "$name" "$ver" gem "$purl" >> "$PKG_LINES"; fi
        done
  fi
  return 0
}

# --- Listening ports ---
# Appends one listening socket to PORT_LINES: $1 protocol, $2 local address:port, $3 process name,
# $4 pid. tcp6/udp6 are recorded as tcp/udp; other protocols and non-numeric ports are skipped.
_port_line() {
  local proto="${1,,}" addr="$2" svc="${3:-}" pid="${4:-}" port bind
  case "$proto" in tcp6) proto="tcp" ;; udp6) proto="udp" ;; esac
  case "$proto" in tcp|udp) ;; *) return 0 ;; esac
  port="${addr##*:}"; bind="${addr%:*}"
  case "$port" in ''|*[!0-9]*) return 0 ;; esac
  case "$pid" in *[!0-9]*) pid="" ;; esac
  printf '{"port":%s,"protocol":"%s","service":"%s","pid":"%s","bindAddress":"%s","version":"unknown"}\n' \
    "$((10#$port))" "$proto" "$(json_escape "${svc:-unknown}")" "$pid" "$(json_escape "$bind")" >> "$PORT_LINES"
}

# Listening ports into PORT_LINES: ss, or netstat when ss is missing or fails. PORTS_PROBED=1 when one
# of them was read.
collect_open_ports() {
  : > "$PORT_LINES"

  # Port owners only with SUDO_PORTS=1: directly as root, otherwise through passwordless sudo
  local _own=0 _own_run="" _out="" _ok=0 proto addr proc svc pid i
  local -a f
  if [ "$SUDO_PORTS" = "1" ]; then
    if [ "$(id -u 2>/dev/null)" = "0" ]; then _own=1
    elif _can_sudo; then _own=1; _own_run="$SUDO_BIN -n"; fi
  fi

  # Older ss has no -H (no header); the retry without it relies on the row check below to skip the header
  if [ -n "$SS_BIN" ]; then
    if [ "$_own" = "1" ]; then
      if _out=$($_own_run "$SS_BIN" -tulnpH 2>/dev/null) || _out=$($_own_run "$SS_BIN" -tulnp 2>/dev/null); then _ok=1; fi
    else
      if _out=$("$SS_BIN" -tulnH 2>/dev/null) || _out=$("$SS_BIN" -tuln 2>/dev/null); then _ok=1; fi
    fi
    if [ "$_ok" = "1" ]; then
      PORTS_PROBED=1
      while read -r proto state rq sq addr _ proc; do
        case "${state:-}" in LISTEN|UNCONN) ;; *) continue ;; esac
        [[ "${rq:-}${sq:-}" =~ ^[0-9]+$ ]] || continue
        svc=""; pid=""
        if [[ "${proc:-}" =~ users:\(\(\"([^\"]+)\",pid=([0-9]+) ]]; then svc="${BASH_REMATCH[1]}"; pid="${BASH_REMATCH[2]}"; fi
        _port_line "${proto:-}" "${addr:-}" "$svc" "$pid"
      done <<< "$_out"
      return 0
    fi
  fi

  if [ -n "$NETSTAT_BIN" ]; then
    if [ "$_own" = "1" ]; then
      if _out=$($_own_run "$NETSTAT_BIN" -tulpen 2>/dev/null); then _ok=1; fi
    else
      if _out=$("$NETSTAT_BIN" -tuln 2>/dev/null); then _ok=1; fi
    fi
    if [ "$_ok" = "1" ]; then
      PORTS_PROBED=1
      # netstat rows: protocol in field 1, local address in field 4, PID/Program in the first later field shaped "digits/name"
      while read -r -a f; do
        svc=""; pid=""
        if [ "${#f[@]}" -lt 4 ]; then continue; fi
        if [ "$_own" = "1" ]; then
          for ((i = 5; i < ${#f[@]}; i++)); do
            if [[ "${f[i]}" =~ ^([0-9]+)/(.+)$ ]]; then pid="${BASH_REMATCH[1]}"; svc="${BASH_REMATCH[2]}"; break; fi
          done
        fi
        _port_line "${f[0]}" "${f[3]}" "$svc" "$pid"
      done <<< "$_out"
    fi
  fi
  return 0
}

# --- Other runtimes, hardware, running services ---
# Runtimes not tracked by a package manager, into EXTRA_LINES: docker / java binaries.
# java runs with -XX:-UsePerfData first, so the JVM writes no hsperfdata file under /tmp.
detect_extras() {
  : > "$EXTRA_LINES"
  local ver
  if has docker; then
    ver=$(docker --version 2>/dev/null | awk '{print $3}' | sed 's/,//' || true)
    if [ -n "$ver" ]; then _pkg_line "Docker" "$ver" binary "$(gen_purl binary docker "$ver")" >> "$EXTRA_LINES"; fi
  fi
  if has java; then
    ver=$(java -XX:-UsePerfData -version 2>&1 | awk -F '"' '/version/ {print $2; exit}' || true)
    if [ -z "$ver" ]; then ver=$(java -version 2>&1 | awk -F '"' '/version/ {print $2; exit}' || true); fi
    if [ -n "$ver" ]; then _pkg_line "OpenJDK" "$ver" binary "$(gen_purl binary openjdk "$ver")" >> "$EXTRA_LINES"; fi
  fi
  return 0
}

HW_PROBED=0
# Hardware: CPU from /proc/cpuinfo (lscpu as fallback), CPU vulnerability status from
# /sys/devices/system/cpu/vulnerabilities, system firmware from /sys/class/dmi/id.
# Values are cut to printable ASCII with an octal range, because busybox tr lacks the printable class.
_cpuinfo_field() { awk -F':[ \t]*' -v k="$1" '$1 ~ ("^" k "[ \t]*$") { print $2; exit }' /proc/cpuinfo 2>/dev/null | tr -cd '\040-\176' | cut -c1-128; }
_dmi_field() { [ -r "/sys/class/dmi/id/$1" ] && head -n1 "/sys/class/dmi/id/$1" 2>/dev/null | tr -cd '\040-\176' | sed 's/^ *//; s/ *$//' | cut -c1-128; }
# Writes the CPU and firmware components to HBOM_JSON; HW_PROBED=1 when a CPU vendor or model was read
collect_hardware() {
  local vendor="" model="" family="" cmodel="" stepping="" microcode="" f v
  : > "$HW_VULN_LINES"
  if [ -r /proc/cpuinfo ]; then
    vendor=$(_cpuinfo_field vendor_id); model=$(_cpuinfo_field "model name"); family=$(_cpuinfo_field "cpu family")
    cmodel=$(_cpuinfo_field model); stepping=$(_cpuinfo_field stepping); microcode=$(_cpuinfo_field microcode)
  fi
  if [ -z "$model" ] && has lscpu; then
    model=$(LC_ALL=C lscpu 2>/dev/null | awk -F':[ \t]*' '/^Model name/ { print $2; exit }' | tr -cd '\040-\176' | cut -c1-128)
    [ -n "$vendor" ] || vendor=$(LC_ALL=C lscpu 2>/dev/null | awk -F':[ \t]*' '/^Vendor ID/ { print $2; exit }' | tr -cd '\040-\176' | cut -c1-128)
  fi
  if [ -d /sys/devices/system/cpu/vulnerabilities ]; then
    for f in /sys/devices/system/cpu/vulnerabilities/*; do
      [ -r "$f" ] || continue
      # The file name becomes part of a property name, so only [a-z0-9_] names are kept
      case "${f##*/}" in *[!a-z0-9_]*) continue ;; esac
      v=$(head -n1 "$f" 2>/dev/null | tr -cd '\040-\176' | cut -c1-200)
      [ -n "$v" ] && printf '%s\t%s\n' "${f##*/}" "$v" >> "$HW_VULN_LINES"
    done
  fi
  [ -n "$vendor$model" ] && HW_PROBED=1
  "$JQ_BIN" -n --arg vendor "$vendor" --arg model "$model" --arg family "$family" --arg cmodel "$cmodel" \
    --arg stepping "$stepping" --arg microcode "$microcode" \
    --arg bvendor "$(_dmi_field bios_vendor)" --arg bver "$(_dmi_field bios_version)" --arg bdate "$(_dmi_field bios_date)" \
    --arg svendor "$(_dmi_field sys_vendor)" --arg sprod "$(_dmi_field product_name)" \
    --arg vulns "$(cat "$HW_VULN_LINES")" '
    def p(n; v): if v == "" then empty else {name: ("hexamind:obom:" + n), value: v} end;
    [ (if ($vendor + $model) == "" then empty else
        { type: "device", "bom-ref": "hw:cpu", name: (if $model == "" then $vendor else $model end) }
        + (if $vendor == "" then {} else {publisher: $vendor} end)
        + { properties: ([ p("hw.class"; "cpu"), p("cpu.family"; $family), p("cpu.model"; $cmodel), p("cpu.stepping"; $stepping), p("cpu.microcode"; $microcode) ]
            + ($vulns | split("\n") | map(select(length > 0) | split("\t") | {name: ("hexamind:obom:cpu.vuln." + .[0]), value: .[1]}))) }
      end),
      (if $bver == "" then empty else
        { type: "firmware", "bom-ref": "hw:firmware", name: (if $sprod == "" then "system firmware" else $sprod end), version: $bver }
        + (if $svendor == "" then {} else {publisher: $svendor} end)
        + { properties: [ p("hw.class"; "firmware"), p("firmware.vendor"; $bvendor), p("firmware.date"; $bdate) ] }
      end) ]' > "$HBOM_JSON"
}

SVC_PROBED=0
# Running services (HX_COLLECT_SERVICES=1): systemctl running units, main binary from ExecStart,
# owning package from dpkg-query -S / rpm -qf

# Prints the name of the package that owns file $1, or nothing
_owner_pkg() {
  local path="$1" o=""
  if has dpkg-query; then
    o=$(dpkg-query -S "$path" 2>/dev/null | grep -v '^diversion' | head -n1 | cut -d: -f1 | cut -d, -f1) || o=""
  elif has rpm; then
    o=$(rpm -qf --qf '%{NAME}\n' "$path" 2>/dev/null | head -n1) || o=""
  fi
  printf '%s' "$o"
}
# Writes "unit<TAB>executable<TAB>package" lines to SVC_LINES (empty fields when not found);
# SVC_PROBED=1 when the unit list was read. systemctl show is read without --value, which systemd
# before 230 lacks.
collect_services() {
  : > "$SVC_LINES"
  case "$HX_COLLECT_SERVICES" in ""|0|1) ;; *) warn "HX_COLLECT_SERVICES ignored: use 1 to record running services (default off)" ;; esac
  [ "$HX_COLLECT_SERVICES" = "1" ] && has systemctl || return 0
  local _units unit line exe pkg real
  _units=$(systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null) || return 0
  SVC_PROBED=1
  while read -r unit _; do
    case "$unit" in *.service) ;; *) continue ;; esac
    line=$(systemctl show -p ExecStart "$unit" 2>/dev/null | sed -n '1p' || true)
    exe=$(sed -n 's/^ExecStart={ path=\([^ ;]*\).*/\1/p' <<< "$line")
    # Interpreter-launched units: use the script path (first argv after the interpreter)
    case "${exe##*/}" in
      sh|bash|dash|zsh|env|python|python[0-9]*|perl|ruby|node|java)
        exe=$(sed -n 's/^ExecStart={ path=[^ ;]* ; argv\[\]=[^ ;]* \(\/[^ ;]*\).*/\1/p' <<< "$line") ;;
    esac
    if [ -z "$exe" ]; then printf '%s\t\t\n' "$unit" >> "$SVC_LINES"; continue; fi
    pkg=$(_owner_pkg "$exe")
    if [ -z "$pkg" ]; then
      real=$(readlink -f "$exe" 2>/dev/null || true)
      if [ -n "$real" ] && [ "$real" != "$exe" ]; then pkg=$(_owner_pkg "$real"); fi
    fi
    printf '%s\t%s\t%s\n' "$unit" "$exe" "$pkg" >> "$SVC_LINES"
  done <<< "$_units"
  return 0
}

# --- Collection ---
collect_packages
detect_extras
collect_open_ports
annotate_port_allowance
if [ "$HX_NO_HARDWARE" = "1" ]; then HW_PROBED=0; echo '[]' > "$HBOM_JSON"; log "hardware details not recorded (--no-hardware)"
else collect_hardware || { HW_PROBED=0; echo '[]' > "$HBOM_JSON"; warn "hardware details not read"; }; fi
collect_services || { SVC_PROBED=0; : > "$SVC_LINES"; warn "running services not read"; }

FIREWALL_ENABLED=$(detect_firewall)
case "$HX_COLLECT_PUBLIC_IP" in ""|0|1) ;; *) warn "HX_COLLECT_PUBLIC_IP ignored: use 1 to record whether the host has a public address (default off)" ;; esac
if [ "$HX_COLLECT_PUBLIC_IP" = "1" ]; then
  PUBLIC_IP_CHECKED=true
  PUBLIC_IP_PRESENT=$(detect_public_ip)
else
  PUBLIC_IP_CHECKED=false
  PUBLIC_IP_PRESENT=null
fi
ASSET_IMPORTANCE=""
case "$HX_ASSET_IMPORTANCE" in
  ""|0) ;;
  1) ASSET_IMPORTANCE="low" ;;
  2) ASSET_IMPORTANCE="medium" ;;
  3) ASSET_IMPORTANCE="high" ;;
  4) ASSET_IMPORTANCE="critical" ;;
  *) warn "HX_ASSET_IMPORTANCE ignored: use 1-4 (1=low 2=medium 3=high 4=critical) or 0 for not set" ;;
esac
IPS_IDS_ENABLED=$(detect_ips_ids)
EDR_XDR_ENABLED=$(detect_edr_xdr)
LAST_PATCH_DATE="${LAST_PATCH_DATE:-$(detect_last_patch_date)}"
log "firewall=$FIREWALL_ENABLED, publicIp=$( [ "$PUBLIC_IP_CHECKED" = true ] && echo "$PUBLIC_IP_PRESENT" || echo not-collected ), importance=${ASSET_IMPORTANCE:-not-set}, ipsIds=$IPS_IDS_ENABLED, edrXdr=$EDR_XDR_ENABLED, lastPatchDate=${LAST_PATCH_DATE:-<none>}"

# --- Document assembly ---
# Package name -> running units that it owns; marks dpkg and rpm components with runtime.running
SVC_MAP=$("$JQ_BIN" -R -s -c 'split("\n") | map(select(length > 0) | split("\t") | select((.[2] // "") != ""))
  | reduce .[] as $r ({}; .[$r[2]] += [$r[0]])' "$SVC_LINES")
# Package components: bucket "system" for package manager entries, "extra" for the other runtimes.
# The aquasecurity:trivy: properties name the source package; Trivy matches dpkg and apk packages by it.
cat "$PKG_LINES" "$EXTRA_LINES" | sed '/^\s*$/d' \
| "$JQ_BIN" -s -rc --argjson svc "$SVC_MAP" '
  map(select(type=="object"))
  | map({
      type: (if (.packageManager|tostring|test("^(dpkg|apt|rpm|yum|dnf|apk|pip|npm|gem|pacman)$"))
             then "library" else "application" end),
      name, version, purl,
      properties: ([
        {name:"hexamind:obom:manager", value:(.packageManager|tostring)},
        {name:"hexamind:obom:bucket", value:(if (.packageManager|tostring|test("^(dpkg|apt|rpm|yum|dnf|apk|pip|npm|gem|pacman)$")) then "system" else "extra" end)}
      ] + (if (.packageManager|tostring|test("^(dpkg|rpm)$")) and ($svc[.name|tostring] // null) != null
           then [ {name:"hexamind:obom:runtime.running", value:"true"} ] else [] end)
        + (if (.srcName // "") != "" then [ {name:"aquasecurity:trivy:SrcName", value:.srcName}, {name:"aquasecurity:trivy:SrcVersion", value:.srcVersion} ] else [] end))
    })
' > "$REST_COMPONENTS"

# Listening ports as CycloneDX services, one per protocol and port with the widest bind scope of its
# sockets. The bound address is dropped; endpoints carry only the placeholder for scope any or loopback.
cat "$PORT_LINES" | sed '/^\s*$/d' \
| "$JQ_BIN" -s -c '
  def scope_of(b):
    (b // "" | tostring | ascii_downcase | (split("%")[0] // "") | ltrimstr("[") | rtrimstr("]")) as $a
    | if ($a == "" or $a == "*" or $a == "0.0.0.0" or $a == "::") then "any"
      elif ($a | test("^127\\.") or $a == "::1" or ($a | test("^::ffff:127\\."))) then "loopback"
      else "interface" end;
  def scope_rank(s): if s == "any" then 2 elif s == "interface" then 1 else 0 end;
  map(select(type=="object" and .port and .protocol) | . + {bindScope: scope_of(.bindAddress)} | del(.bindAddress))
  | group_by( (.protocol|ascii_downcase) + ":" + (.port|tostring) )
  | map(
      (map(scope_rank(.bindScope)) | max) as $rank
      | (sort_by([
          (0 - scope_rank(.bindScope)),
          ((.service // "" | ascii_downcase) == "unknown"),
          ((has("pid") and (.pid|tostring|length>0)) | not)
        ]) | .[0])
      + {bindScope: (if $rank == 2 then "any" elif $rank == 1 then "interface" else "loopback" end)}
    )
  | map(
      (if .bindScope == "loopback" then "127.0.0.1" elif .bindScope == "any" then "0.0.0.0" else "" end) as $host
      | {
      name: (if ((.service // "" | ascii_downcase) == "unknown") then "" else (.service // "") end),
      "bom-ref": ("svc:" + (.protocol|ascii_downcase) + ":" + (.port|tostring)),
      properties: (
        [
          (if ((.service // "" | ascii_downcase) == "unknown") then empty else {name:"hexamind:obom:process", value:(.service // "")} end),
          {name:"hexamind:obom:port",     value:(.port|tostring)},
          {name:"hexamind:obom:protocol", value:(.protocol|ascii_downcase)},
          {name:"hexamind:obom:bindScope", value:.bindScope}
        ]
        + (if .version and .version != "unknown" then [ {name:"hexamind:obom:detected.version", value:(.version)} ] else [] end)
        + (if .allowance then [
             {name:"hexamind:obom:allowance", value:(.allowance|tostring)},
             {name:"hexamind:obom:allowanceReason", value:(.allowanceReason // "" | tostring)},
             {name:"hexamind:obom:observationSource", value:(.source // "collector")},
             {name:"hexamind:obom:observationVantage", value:(.vantage // "host")}
           ] else [] end)
      )
    }
    + (if $host == "" then {} else { endpoints: [ ((.protocol|ascii_downcase) + "://" + $host + ":" + (.port|tostring)) ] } end) )
  | unique_by(."bom-ref")
' > "$SERVICES_JSON"

# OS component, first in the components list. When its name is a scanner identifier, the os-release NAME
# is kept in hexamind:obom:os.name; the bom-ref always follows the os-release NAME.
"$JQ_BIN" -n --arg n "$OS_NAME" --arg s "$OS_SCAN_NAME" --arg v "$OS_VERSION" --arg p "$OS_PURL" --arg c "$OS_CPE" --arg k "$KERNEL_VERSION" '
{ "type":"operating-system", "name": $s, "version": $v, "purl": $p }
+ (if $c == "" then {} else { "cpe": $c } end)
+ { "bom-ref": ("os:" + ($n|gsub(" "; "-")|ascii_downcase) + "@" + $v),
    "properties": ([ { "name":"hexamind:obom:kernelVersion", "value": $k } ]
      + (if $s == $n then [] else [ { "name":"hexamind:obom:os.name", "value": $n } ] end)) }' > "$OS_JSON"

"$JQ_BIN" -s '[.[0]] + (.[1] // [])' "$OS_JSON" "$REST_COMPONENTS" > "$COMPONENTS_FULL"

# Name without the hostname: the asset ID, or a fixed placeholder
if [ -z "$ENV_NAME" ]; then ENV_NAME="${ASSET_ID:-unnamed-host}"; fi
MACHINE_FP=""; MACHINE_FP_FULL=""
if [ "$HX_NO_FINGERPRINT" = "1" ]; then
  log "machine fingerprint not recorded (--no-fingerprint)"
else
  MACHINE_FP_PAIR="$(compute_machine_fingerprint)"
  MACHINE_FP="${MACHINE_FP_PAIR%% *}"
  case "$MACHINE_FP_PAIR" in *" "*) MACHINE_FP_FULL="${MACHINE_FP_PAIR#* }";; esac
  [ -z "$MACHINE_FP" ] && log "machine fingerprint not available; matching falls back to the environment name" || log "machine fingerprint recorded"
fi

# The OBOM. Package components are included only when an OS package manager was read, services only
# when listening ports were read; the *.measured properties say which. Host values that could not be
# read are recorded as unknown or left out.
"$JQ_BIN" -n \
  --arg serial "$( [ -n "$UUID" ] && printf 'urn:uuid:%s' "$UUID" | tr '[:upper:]' '[:lower:]' )" \
  --arg spec "$SPEC_VERSION" \
  --arg builder_ver "$RSBOM_BUILDER_VERSION" \
  --arg asset_id "$ASSET_ID" \
  --arg machine_fp "$MACHINE_FP" \
  --arg machine_fp_full "$MACHINE_FP_FULL" \
  --arg ts "$TIMESTAMP_UTC" \
  --arg env_name "$ENV_NAME" \
  --arg env_upd "$ENV_UPDATE_POLICY" \
  --arg last_patch "$LAST_PATCH_DATE" \
  --argjson fw_enabled "$FIREWALL_ENABLED" \
  --argjson public_ip "$PUBLIC_IP_PRESENT" \
  --argjson public_ip_checked "$PUBLIC_IP_CHECKED" \
  --arg importance "$ASSET_IMPORTANCE" \
  --argjson ips_ids "$IPS_IDS_ENABLED" \
  --argjson edr_xdr "$EDR_XDR_ENABLED" \
  --argjson pkgs_probed "$PKGS_PROBED" \
  --argjson ports_probed "$PORTS_PROBED" \
  --argjson hw_probed "$HW_PROBED" \
  --argjson svc_probed "$SVC_PROBED" \
  --arg svc_running "$(wc -l < "$SVC_LINES" | tr -d ' ')" \
  --arg svc_unmapped "$(grep -c "$(printf '\t')\$" "$SVC_LINES" || true)" \
  --slurpfile hbom "$HBOM_JSON" \
  --slurpfile os_component "$OS_JSON" \
  --slurpfile rest_components "$REST_COMPONENTS" \
  --slurpfile services "$SERVICES_JSON" '
def nz(s): (s // "") | tostring;
def nonempty(s): (nz(s) | length) > 0;
def tri(v): (if v == true then "true" elif v == false then "false" else "unknown" end);

($rest_components[0] // []) as $all_components |
($services[0] // []) as $all_services |
($os_component[0]) as $os |

{
  "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
  bomFormat: "CycloneDX",
  specVersion: $spec,
  version: 1,
  metadata: {
    timestamp: $ts,
    lifecycles: [ { phase: "operations" } ],
    tools: { components: [ { type: "application", name: "rsbom-builder", version: $builder_ver, manufacturer: { name: "RoundBird" } } ] },
    component: {
      type: "platform",
      "bom-ref": "host",
      name: $env_name,
      description: ("Runtime environment snapshot generated at " + $ts),
      properties: ([
        (if nonempty($asset_id) then {name:"hexamind:obom:asset.id", value:$asset_id} else empty end),
        (if nonempty($machine_fp) then {name:"hexamind:obom:asset.fingerprint", value:$machine_fp} else empty end),
        (if nonempty($machine_fp_full) then {name:"hexamind:obom:asset.fingerprintFull", value:$machine_fp_full} else empty end),
        (if nonempty($importance) then {name:"hexamind:obom:asset.importance", value:$importance} else empty end),
        {name:"hexamind:obom:network.firewallEnabled", value:tri($fw_enabled)},
        {name:"hexamind:obom:network.ipsIdsEnabled", value:tri($ips_ids)},
        {name:"hexamind:obom:network.edrXdrEnabled", value:tri($edr_xdr)},
        (if $public_ip_checked then {name:"hexamind:obom:network.publicIpPresent", value:tri($public_ip)} else empty end),
        {name:"hexamind:obom:os.autoUpdateEnabled", value:(if $env_upd == "" then "unknown" else (($env_upd == "Auto")|tostring) end)},
        {name:"hexamind:obom:packages.measured", value:(($pkgs_probed == 1)|tostring)},
        {name:"hexamind:obom:ports.measured", value:(($ports_probed == 1)|tostring)},
        {name:"hexamind:obom:hardware.measured", value:(($hw_probed == 1)|tostring)}
      ] + (if $svc_probed == 1 then [ {name:"hexamind:obom:services.measured", value:"true"},
             {name:"hexamind:obom:services.running", value:$svc_running}, {name:"hexamind:obom:services.unmapped", value:$svc_unmapped} ] else [] end)
        + (if nonempty($last_patch) then [ {name:"hexamind:obom:os.lastPatchDate", value:$last_patch} ] else [] end))
    },
    properties: [
      {name:"hexamind:obom:profile", value:"obom"},
      {name:"hexamind:obom:profileVersion", value:"1"},
      {name:"hexamind:obom:bomType", value:"deployed"},
      {name:"hexamind:obom:checksum", value:""}
    ]
  },
  components: ([$os] + (if $pkgs_probed == 1 then $all_components else [] end) + ($hbom[0] // []))
}
| (if nonempty($serial) and ($serial | test("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))
   then . + { serialNumber: $serial } else . end)
| (if $ports_probed == 1 then . + { services: $all_services } else . end)
' > "$TMP_OUTPUT"

# --- Output ---
# Checksum, counts and the upload read the private copy in $TMPDIR; the output path is written once, by mv.
# hexamind:obom:checksum is the SHA-256 of the document while that value is still empty.
RSBOM_CHECKSUM=""
if command -v sha256sum >/dev/null 2>&1; then
  RSBOM_CHECKSUM="$(sha256sum "$TMP_OUTPUT" | cut -d' ' -f1)"
elif command -v shasum >/dev/null 2>&1; then
  RSBOM_CHECKSUM="$(shasum -a 256 "$TMP_OUTPUT" | cut -d' ' -f1)"
elif command -v openssl >/dev/null 2>&1; then
  RSBOM_CHECKSUM="$(openssl dgst -sha256 "$TMP_OUTPUT" | awk '{print $NF}')"
fi

if [ -n "$RSBOM_CHECKSUM" ]; then
  "$JQ_BIN" --arg cs "$RSBOM_CHECKSUM" '(.metadata.properties[] | select(.name == "hexamind:obom:checksum") | .value) = $cs' "$TMP_OUTPUT" > "$TMPDIR/cdx.cs.json"
  mv -f "$TMPDIR/cdx.cs.json" "$TMP_OUTPUT"
else
  warn "no SHA-256 tool found (sha256sum, shasum or openssl); checksum left empty"
fi

sys_n=$("$JQ_BIN" -r '[.components[] | select(.type != "operating-system") | select(((.properties // []) | map(select(.name == "hexamind:obom:bucket" and .value == "system")) | length) > 0)] | length' "$TMP_OUTPUT")
extra_n=$("$JQ_BIN" -r '[.components[] | select(.type != "operating-system") | select(((.properties // []) | map(select(.name == "hexamind:obom:bucket" and .value == "extra")) | length) > 0)] | length' "$TMP_OUTPUT")
[ "$PKGS_PROBED" = "1" ] || sys_n="not-measured"
port_n=$("$JQ_BIN" -r 'if has("services") then (.services|length|tostring) else "not-measured" end' "$TMP_OUTPUT")
log "components(system)=$sys_n, components(extra)=$extra_n, services=$port_n"
# Upload payload: a copy kept in $TMPDIR, so the upload does not read the output path again
RSBOM_PAYLOAD="$TMPDIR/payload.json"
cp "$TMP_OUTPUT" "$RSBOM_PAYLOAD"
if [ "$OUTPUT_FILE" = "-" ]; then
  OUT_DESC="standard output"
  cat "$TMP_OUTPUT"
  echo "[+] CycloneDX $SPEC_VERSION OBOM written to standard output" >&2
else
  OUT_DESC="$OUTPUT_FILE"
  mv -f "$TMP_OUTPUT" "$OUTPUT_FILE"
  _OUT_WRITTEN=1
  echo "[+] CycloneDX $SPEC_VERSION OBOM written to $OUTPUT_FILE"
fi

# --- Upload ---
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

# Endpoint for log lines: scheme, host and path only (no userinfo, no query)
_endpoint_for_log() {
  local e="$1" scheme rest auth path
  scheme="${e%%://*}"; rest="${e#*://}"
  auth="${rest%%[/?#]*}"; path="${rest#"$auth"}"; path="${path%%[?#]*}"
  printf '%s://%s%s' "$scheme" "${auth##*@}" "$path"
}

# Server text for log lines: printable ASCII only, so no terminal control sequence gets through; first 300 characters
_printable() { tr -cd '\040-\176' | cut -c1-300; }

# Optional upload: HMAC-signed, AES-256 encrypted, to $HX_ENDPOINT/api/environments/ingest.
# Every refusal below keeps the written file; the exit codes are listed in the header.
if [ "$HX_KEY_FILE_ERR" = "1" ]; then
  warn "not uploaded: HX_API_KEY_FILE was rejected or not read; OBOM saved to $OUT_DESC"
  exit 1
fi

if [ -n "${HX_API_KEY:-}" ] && [ -z "${HX_ENDPOINT:-}" ]; then
  warn "not uploaded: HX_ENDPOINT is not set; OBOM saved to $OUT_DESC"
  unset HX_API_KEY
  exit 1
fi

if [ -n "${HX_API_KEY:-}" ] && ! _upload_endpoint_ok "$HX_ENDPOINT"; then
  warn "not uploaded: HX_ENDPOINT must start with https:// (HX_ALLOW_HTTP=1 allows http:// for test servers); OBOM saved to $OUT_DESC"
  unset HX_API_KEY
  exit 1
fi
# curl --proto value: the scheme that was checked above is the only one curl may use
case "$HX_ENDPOINT" in [Hh][Tt][Tt][Pp][Ss]://*) UPLOAD_PROTO="=https" ;; *) UPLOAD_PROTO="=http" ;; esac

# No hostname, no fingerprint and no asset ID: the receiver cannot tell hosts apart, so nothing is sent
if [ -n "${HX_API_KEY:-}" ] && [ "$ENV_NAME" = "unnamed-host" ] && [ -z "$MACHINE_FP" ] && [ -z "$ASSET_ID" ]; then
  warn "not uploaded: no host name, no machine fingerprint and no asset ID (set --asset-id so that the receiving server can tell hosts apart); OBOM saved to $OUT_DESC"
  exit 1
fi
if [ -z "${HX_API_KEY:-}" ] && [ -n "${HX_ENDPOINT:-}" ] && [ "$HX_KEY_FILE_ERR" = "0" ]; then
  warn "not uploaded: HX_ENDPOINT is set but no collection key (HX_API_KEY or HX_API_KEY_FILE); OBOM saved to $OUT_DESC"
  exit 1
fi
case "$ENV_NAME" in localhost|localhost.localdomain)
  if [ -z "$ASSET_ID" ]; then warn "host name is $ENV_NAME and --asset-id is not set; hosts with this name are hard to tell apart"; fi ;;
esac
if [ -n "${HX_API_KEY:-}" ]; then
  ENDPOINT_LOG="$(_endpoint_for_log "$HX_ENDPOINT")"
  log "uploading to the receiving server ($ENDPOINT_LOG)"

  if ! command -v openssl >/dev/null 2>&1; then
    warn "not uploaded: openssl not found (apt-get install openssl or yum install openssl); OBOM saved to $OUT_DESC"
    exit 1
  fi

  if ! command -v curl >/dev/null 2>&1; then
    warn "not uploaded: curl not found; OBOM saved to $OUT_DESC"
    exit 1
  fi

  # Tool versions the upload needs: openssl enc -pbkdf2 (OpenSSL 1.1.1), curl -H @file (curl 7.55)
  if ! openssl enc -help 2>&1 | grep -q -- '-pbkdf2'; then
    warn "not uploaded: the upload needs OpenSSL 1.1.1 or later; OBOM saved to $OUT_DESC"
    exit 1
  fi
  CURL_VER="$(curl --version 2>/dev/null | sed -n '1s/^curl \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
  CURL_MAJOR="${CURL_VER%% *}"; CURL_MINOR="${CURL_VER##* }"
  if [ -n "$CURL_VER" ] && { [ "$CURL_MAJOR" -lt 7 ] || { [ "$CURL_MAJOR" -eq 7 ] && [ "$CURL_MINOR" -lt 55 ]; }; }; then
    warn "not uploaded: the upload needs curl 7.55 or later; OBOM saved to $OUT_DESC"
    exit 1
  fi

  log "signing the payload"
  SIGNATURE_B64=$(_hmac_sha256_b64 "$HX_API_KEY" "$RSBOM_PAYLOAD")

  log "encrypting the payload"
  ENCRYPTED_TMP="$TMPDIR/hx_encrypted.bin"
  ENCRYPTED_B64_TMP="$TMPDIR/hx_encrypted.b64"

  # The key reaches openssl through the environment of this one command, not its command line
  if ! HX_API_KEY="$HX_API_KEY" openssl enc -aes-256-cbc -pbkdf2 -iter 600000 \
       -pass env:HX_API_KEY \
       -in "$RSBOM_PAYLOAD" \
       -out "$ENCRYPTED_TMP" \
     || ! openssl base64 -A -in "$ENCRYPTED_TMP" > "$ENCRYPTED_B64_TMP"; then
    warn "not uploaded: payload encryption failed; OBOM saved to $OUT_DESC"
    exit 1
  fi

  log "POST $ENDPOINT_LOG/api/environments/ingest"
  HTTP_RESPONSE_TMP="$TMPDIR/hx_response.txt"
  HX_HDR_TMP="$TMPDIR/hx_auth_header"
  : > "$HTTP_RESPONSE_TMP"
  # The Authorization header goes to curl as a mode 600 file (-H @file), not on its command line.
  # --globoff: no URL globbing; --max-filesize caps the response that is read back.
  ( umask 077; printf 'Authorization: Bearer %s\n' "$HX_API_KEY" > "$HX_HDR_TMP" )
  HTTP_STATUS=$(curl -q -sS --globoff --max-filesize 1048576 \
    -w "%{http_code}" \
    -X POST "$HX_ENDPOINT/api/environments/ingest" \
    --proto "$UPLOAD_PROTO" \
    -H @"$HX_HDR_TMP" \
    -H "Content-Type: application/octet-stream" \
    -H "X-Hexamind-Signature: sha256=$SIGNATURE_B64" \
    -H "X-Hexamind-Algo: AES-256-CBC-PBKDF2-SHA256-600000" \
    --data-binary "@$ENCRYPTED_B64_TMP" \
    -o "$HTTP_RESPONSE_TMP" \
    --connect-timeout 30 \
    --max-time 120) || HTTP_STATUS="000"
  unset HX_API_KEY

  if [ "$HTTP_STATUS" = "200" ] || [ "$HTTP_STATUS" = "201" ]; then
    log "Environment registered (HTTP $HTTP_STATUS)"
    RESP_NAME=$("$JQ_BIN" -r '.name // empty' "$HTTP_RESPONSE_TMP" 2>/dev/null | _printable || true)
    RESP_ACTION=$("$JQ_BIN" -r '.action // "registered"' "$HTTP_RESPONSE_TMP" 2>/dev/null | _printable || true)
    RESP_ID=$("$JQ_BIN" -r '.environmentId // empty' "$HTTP_RESPONSE_TMP" 2>/dev/null | _printable || true)
    KEY_CONFLICT=$("$JQ_BIN" -r '.keyConflict // empty' "$HTTP_RESPONSE_TMP" 2>/dev/null | _printable || true)
    if [ -n "$RESP_NAME" ]; then log "Environment: '${RESP_NAME}' (${RESP_ACTION:-registered})"; fi
    if [ -n "$RESP_ID" ]; then log "Environment ID: ${RESP_ID}"; fi
    if [ "$RESP_ACTION" = "updated" ] && [ -n "$RESP_NAME" ] && [ -z "$ASSET_ID" ] && [ "$RESP_NAME" != "$ENV_NAME" ]; then
      warn "the receiving server matched this host to the existing environment '${RESP_NAME}' (this host reported '$(printf '%s' "$ENV_NAME" | _printable)'); if these are two machines, such as a cloned image, give each its own --asset-id"
    fi
    if [ -n "$KEY_CONFLICT" ]; then
      warn "asset key conflict (${KEY_CONFLICT}); see the warning in the environment list"
      warn "the same asset ID may be set on another machine, or the hardware was replaced or cloned (VM)"
    fi
    [ "$OUTPUT_FILE" = "-" ] || rm -f "$OUTPUT_FILE"
  else
    warn "upload failed (HTTP $HTTP_STATUS); OBOM saved to $OUT_DESC"
    RESP_TEXT=$(_printable < "$HTTP_RESPONSE_TMP" || true)
    warn "server response: ${RESP_TEXT:-(none)}"
    warn "to upload the file manually, use the web interface of the receiving server"
    exit 1
  fi
fi
