#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# End-to-end checks of rsbom_builder.sh: runs the real collector. For a throwaway container only (root, no host mounts to keep).
# Usage: bash tests/e2e.sh [BUILDER]   - needs bash, jq, and a writable /usr/local/sbin for the stub commands
#   The upload cases also need openssl 1.1.1 or later (curl is a stub); without it they are skipped.
# Changes the container: installs stub ss and gem in /usr/local/sbin (and a stub curl, removed after the
# upload cases), writes /etc/machine-id when it is empty, and leaves /tmp/e2e.child_env behind.
# Exit codes: 0 all checks passed, 1 a check failed, 2 not run as root inside a container.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILDER="${1:-$(dirname "$HERE")/rsbom_builder.sh}"
if [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; then echo "e2e.sh runs the collector and installs stub commands: use a throwaway container" >&2; exit 2; fi
if [ "$(id -u)" != "0" ]; then echo "e2e.sh needs root inside the container" >&2; exit 2; fi
W="$(mktemp -d)"; PASS=0; FAIL=0
# ok NAME WANT GOT: counts and prints one check
ok() { if [ "$2" = "$3" ]; then PASS=$((PASS + 1)); echo "ok    $1"; else FAIL=$((FAIL + 1)); printf 'FAIL  %s\n      want: %s\n      got:  %s\n' "$1" "$2" "$3"; fi; }

# Stub ss (fixed listeners) and stub gem (records whether the key reached a child environment)
mkdir -p /usr/local/sbin
cat > /usr/local/sbin/ss <<'S'
#!/bin/sh
printf 'tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*\n'
printf 'tcp   LISTEN 0      128             [::]:22           [::]:*\n'
printf 'tcp   LISTEN 0      128        127.0.0.1:5432      0.0.0.0:*\n'
printf 'udp   UNCONN 0      0            0.0.0.0:68        0.0.0.0:*\n'
S
printf '#!/bin/sh\nenv | grep -c "^HX_API_KEY=" > /tmp/e2e.child_env\nexit 0\n' > /usr/local/sbin/gem
chmod 755 /usr/local/sbin/ss /usr/local/sbin/gem

cd "$W" || exit 2
umask 022; : > "$W/pre.json"; chmod 644 "$W/pre.json"
OUTPUT_FILE="$W/pre.json" bash "$BUILDER" 2>"$W/a.err"; rc=$?
ok "plain run exits 0" "0" "$rc"
ok "output replaces a 0644 file and is mode 600" "600" "$(stat -c %a "$W/pre.json")"
ok "the root component is a platform" "platform" "$(jq -r '.metadata.component.type' "$W/pre.json")"
# Scanners read the OS family from the name of the OS component; the os-release NAME is kept beside it
want_os="$(. /etc/os-release; case "$ID" in rhel) echo redhat ;; ol) echo oracle ;; ubuntu|debian|alpine|rocky) echo "$ID" ;; *) echo "$NAME" ;; esac; echo "$NAME")"
ok "the OS component has the scanner identifier, os.name the os-release NAME" "$want_os" "$(jq -r '.components[] | select(.type == "operating-system") | .name, (([.properties[] | select(.name == "hexamind:obom:os.name") | .value] | first) // .name)' "$W/pre.json")"
ok "every dpkg and apk package names its source package and version, no other package does" "0 0" "$(jq -r 'def src: [.properties[] | select(.name == "aquasecurity:trivy:SrcName" or .name == "aquasecurity:trivy:SrcVersion")] | length;
  def os: any(.properties[]?; .name == "hexamind:obom:manager" and (.value == "dpkg" or .value == "apk"));
  "\([.components[] | select(os) | select(src != 2)] | length) \([.components[] | select(os | not) | select((.properties // []) != []) | select(src != 0)] | length)"' "$W/pre.json")"
ok "document is CycloneDX 1.7" "CycloneDX 1.7" "$(jq -r '.bomFormat + " " + .specVersion' "$W/pre.json")"
ok "three services, one per protocol and port" "svc:tcp:22 svc:tcp:5432 svc:udp:68" "$(jq -r '[.services[]."bom-ref"] | sort | join(" ")' "$W/pre.json")"
ok "no empty property values" "0" "$(jq '[.. | objects | select(has("name") and has("value") and .value == "")] | length' "$W/pre.json")"
ok "bom-refs are unique" "0" "$(jq '[.. | objects | ."bom-ref"? // empty] | length - (unique | length)' "$W/pre.json")"
ok "every tcp service has an allowance, udp is not evaluated" "true udp-not-evaluated" "$(jq -r '([.services[] | select(."bom-ref" | test("tcp")) | [.properties[] | select(.name == "hexamind:obom:allowance")] | length == 1] | all | tostring) + " " + (.services[] | select(."bom-ref" == "svc:udp:68") | .properties[] | select(.name == "hexamind:obom:allowanceReason") | .value)' "$W/pre.json")"
ok "no temp directory left" "0" "$(ls -d "${TMPDIR:-/tmp}"/rsbomcdx.* 2>/dev/null | wc -l | tr -d ' ')"

rm -f /tmp/e2e.child_env
HX_API_KEY=e2e-key OUTPUT_FILE="$W/b.json" bash "$BUILDER" 2>"$W/b.err"; rc=$?
ok "key without endpoint: exit 1, file kept" "1 yes" "$rc $([ -f "$W/b.json" ] && echo yes || echo no)"
ok "key is not in the environment of child processes" "0" "$(cat /tmp/e2e.child_env 2>/dev/null || echo missing)"

HX_ENDPOINT=https://192.0.2.1 OUTPUT_FILE="$W/b2.json" bash "$BUILDER" 2>"$W/b2.err"; rc=$?
ok "endpoint without key: exit 1, file kept, message" "1 yes 1" "$rc $([ -f "$W/b2.json" ] && echo yes || echo no) $(grep -c 'no collection key' "$W/b2.err")"

mkdir "$W/def"; cd "$W/def" || exit 2
bash "$BUILDER" >/dev/null 2>&1; rc=$?
ok "default output name" "0 opsbom.cdx.json" "$rc $(ls -A "$W/def" | tr '\n' ' ' | sed 's/ $//')"
cd "$W" || exit 2

# A tool that the upload needs is missing: a copy of the collector whose PATH is a directory of links
# without that tool; the other of the two tools is a stub, so the missing one decides the result
for miss in openssl curl; do
  mkdir "$W/bin-$miss"
  for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    ln -s "$d"/* "$W/bin-$miss/" 2>/dev/null
  done
  for o in openssl curl; do
    rm -f "$W/bin-$miss/$o"
    [ "$o" = "$miss" ] || { printf '#!/bin/sh\nexit 0\n' > "$W/bin-$miss/$o"; chmod 755 "$W/bin-$miss/$o"; }
  done
  sed "s|^export PATH=.*|export PATH=\"$W/bin-$miss\"|" "$BUILDER" > "$W/no-$miss.sh"
  HX_API_KEY=e2e-key HX_ENDPOINT=https://192.0.2.1 bash "$W/no-$miss.sh" -o "$W/no-$miss.json" 2>"$W/no-$miss.err"; rc=$?
  ok "$miss missing: exit 1, file kept, message" "1 yes 1" "$rc $([ -f "$W/no-$miss.json" ] && echo yes || echo no) $(grep -c "not uploaded: $miss not found" "$W/no-$miss.err")"
done

HX_API_KEY=e2e-key HX_ENDPOINT=http://192.0.2.1 OUTPUT_FILE="$W/c.json" bash "$BUILDER" 2>"$W/c.err"; rc=$?
ok "http:// endpoint off loopback: exit 1, file kept, refusal message" "1 yes 1" "$rc $([ -f "$W/c.json" ] && echo yes || echo no) $(grep -c 'must start with https://' "$W/c.err")"

HX_API_KEY_FILE="$W/nokey" HX_ENDPOINT=https://192.0.2.1 OUTPUT_FILE="$W/d.json" bash "$BUILDER" 2>"$W/d.err"; rc=$?
ok "unreadable key file: exit 1, file kept" "1 yes" "$rc $([ -f "$W/d.json" ] && echo yes || echo no)"

# Options that leave identifying values out
# hp FILE NAME: values of the host property hexamind:obom:NAME in FILE, comma-joined
hp() { jq -r --arg n "hexamind:obom:$2" '[.metadata.component.properties[] | select(.name == $n) | .value] | join(",")' "$1"; }
HN="$(hostname)"
[ -s /etc/machine-id ] || echo 0123456789abcdef0123456789abcdef > /etc/machine-id
bash "$BUILDER" -o "$W/p.json" 2>/dev/null
ok "plain run records the hostname, a fingerprint and hardware.measured" "$HN yes true" "$(jq -r '.metadata.component.name' "$W/p.json") $([ -n "$(hp "$W/p.json" asset.fingerprint)" ] && echo yes || echo no) $(hp "$W/p.json" hardware.measured)"
bash "$BUILDER" -o "$W/e.json" --no-hostname --no-fingerprint --no-hardware 2>"$W/e.err"; rc=$?
ok "--no-hostname --no-fingerprint --no-hardware: exit 0" "0" "$rc"
ok "name is the placeholder, no fingerprint, hardware not measured" "unnamed-host [] false" "$(jq -r '.metadata.component.name' "$W/e.json") [$(hp "$W/e.json" asset.fingerprint)$(hp "$W/e.json" asset.fingerprintFull)] $(hp "$W/e.json" hardware.measured)"
ok "no hardware components" "0" "$(jq '[.components[] | select(.type == "device" or .type == "firmware")] | length' "$W/e.json")"
ok "the hostname is nowhere in the document" "0" "$(grep -c -i -F -- "$HN" "$W/e.json")"
bash "$BUILDER" -o "$W/f.json" --no-hostname --asset-id srv-01 2>/dev/null
ok "--no-hostname with an asset ID records the asset ID as the name" "srv-01 srv-01" "$(jq -r '.metadata.component.name' "$W/f.json") $(hp "$W/f.json" asset.id)"
ENV_NAME=from-env bash "$BUILDER" -o "$W/g.json" --env-name from-arg 2>/dev/null
ok "an option overrides its environment variable" "from-arg" "$(jq -r '.metadata.component.name' "$W/g.json")"
HX_NO_FINGERPRINT=1 OUTPUT_FILE="$W/h.json" bash "$BUILDER" 2>/dev/null
ok "HX_NO_FINGERPRINT=1 equals --no-fingerprint" "[]" "[$(hp "$W/h.json" asset.fingerprint)]"
HX_API_KEY=e2e-key HX_ENDPOINT=https://192.0.2.1 bash "$BUILDER" -o "$W/i.json" --no-hostname --no-fingerprint 2>"$W/i.err"; rc=$?
ok "no hostname, no fingerprint, no asset ID: not uploaded, exit 1, file kept" "1 yes 1" "$rc $([ -f "$W/i.json" ] && echo yes || echo no) $(grep -c '^\[!\] not uploaded: no host name' "$W/i.err")"

SUDO_USER=alice HX_API_KEY=e2e-key HX_ENDPOINT=https://192.0.2.1 bash "$BUILDER" -o "$W/j.json" --env-name unnamed-host --no-fingerprint 2>"$W/j.err"; rc=$?
ok "placeholder name without --no-hostname, no fingerprint, no asset ID: not uploaded, exit 1, file kept, ownership hint last" "1 yes 1 1" "$rc $([ -f "$W/j.json" ] && echo yes || echo no) $(grep -c '^\[!\] not uploaded: no host name' "$W/j.err") $(tail -n 1 "$W/j.err" | grep -c 'owned by root')"

# Run through sudo: a hint line for the invoking user; none on a plain run
SUDO_USER=alice bash "$BUILDER" -o "$W/o.json" 2>"$W/o.err"
ok "run through sudo: one ownership hint naming the user and the file" "1 0" "$(grep -cxF "[*] $W/o.json is owned by root; to read it as alice, run: sudo chown alice $W/o.json" "$W/o.err") $(grep -c 'owned by root' "$W/a.err")"

# Standard output: the document goes to stdout and nothing is written to disk
mkdir "$W/so"; cd "$W/so" || exit 2
SUDO_USER=alice bash "$BUILDER" -o - > "$W/so.out" 2>"$W/so.err"; rc=$?
ok "-o -: exit 0, valid JSON on stdout, no file written" "0 CycloneDX 0" "$rc $(jq -r '.bomFormat' "$W/so.out" 2>/dev/null) $(ls -A "$W/so" | wc -l | tr -d ' ')"
ok "-o -: the written-to line is on stderr and names standard output; no ownership hint" "1 0 0" "$(grep -c 'written to standard output' "$W/so.err") $(grep -c '^\[+\]' "$W/so.out") $(grep -c 'owned by root' "$W/so.err")"
cd "$W" || exit 2

# Upload with a stub curl that keeps the request body; the body is decrypted with the key
if command -v openssl >/dev/null 2>&1 && openssl enc -help 2>&1 | grep -q -- '-pbkdf2'; then
  cat > /usr/local/sbin/curl <<'C'
#!/bin/sh
[ "$1" = "--version" ] && { echo "curl 8.5.0 (x86_64-pc-linux-gnu)"; exit 0; }
out=""
while [ $# -gt 0 ]; do case "$1" in --data-binary) cp "${2#@}" /tmp/e2e.upload.b64; shift ;; -o) out="$2"; shift ;; esac; shift; done
[ -n "$out" ] && echo '{"name":"e2e","action":"registered"}' > "$out"
printf 200
C
  chmod 755 /usr/local/sbin/curl
  # dec: the last captured upload body, decrypted with the test key
  dec() { openssl base64 -d -A -in /tmp/e2e.upload.b64 | HX_API_KEY=e2e-key openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:HX_API_KEY; }
  rm -f /tmp/e2e.upload.b64
  SUDO_USER=alice HX_API_KEY=e2e-key HX_ENDPOINT=https://192.0.2.1 bash "$BUILDER" -o "$W/u.json" 2>"$W/u.err"; rc=$?
  ok "upload succeeds: exit 0, local file removed, uploaded document carries its checksum, no ownership hint" "0 no 64 0" "$rc $([ -e "$W/u.json" ] && echo yes || echo no) $(dec | jq -r '.metadata.properties[] | select(.name == "hexamind:obom:checksum") | .value | length') $(grep -c 'owned by root' "$W/u.err")"
  echo keep > "$W/so/-"; cd "$W/so" || exit 2
  rm -f /tmp/e2e.upload.b64
  HX_API_KEY=e2e-key HX_ENDPOINT=https://192.0.2.1 bash "$BUILDER" -o - > "$W/su.out" 2>"$W/su.err"; rc=$?
  ok "-o - with an upload: exit 0, uploaded document equals stdout, a file named - is left alone" "0 same keep 1" "$rc $([ "$(dec | sha256sum)" = "$(sha256sum < "$W/su.out")" ] && echo same || echo differ) $(cat "$W/so/-") $(ls -A "$W/so" | wc -l | tr -d ' ')"
  cd "$W" || exit 2
  rm -f /usr/local/sbin/curl /tmp/e2e.upload.b64
else
  echo "skip  upload cases (openssl 1.1.1 or later not installed)"
fi

echo "----"; echo "passed $PASS / $((PASS + FAIL)), failed $FAIL (builder: $BUILDER)"
rm -rf "$W"
[ "$FAIL" = "0" ]
