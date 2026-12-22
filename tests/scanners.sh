#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Compares vulnerability scanners on a container image and on the OBOM collected inside that image:
# the scan of the document must find what the direct scan finds. Counts are compared with each other,
# never with fixed numbers, because the vulnerability databases change every day.
#
# Usage: bash tests/scanners.sh [DISTRO ...]     (default: every distribution in the table below)
#   SCAN_WORK   work directory, kept after the run (default: a new temporary directory, removed at exit)
#
# Passes for a distribution when
#   Trivy        reads the document, and no finding of the direct scan is missing (package and ID);
#                not compared for AlmaLinux and Amazon Linux, whose purl namespace Trivy does not accept
#   grype        finds at least 95% of the direct scan (OS packages; --add-cpes-if-none on Alpine)
#   osv-scanner  reads the document under the default file name (debian only)
# A direct scan without a finding fails the case: it would prove nothing. The images are old on purpose.
#
# Needs docker and jq, and network: package repositories, scanner databases and the OSV API. It is not
# part of the pull request checks, because a failed download would fail them.
# Exit codes: 0 all passed, 1 a comparison failed or a scan could not run, 2 usage error.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
TRIVY="aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
GRYPE="anchore/grype:v0.119.0@sha256:8c2c9234a345577a6d321a4753aa3ee1276d8975c8452d2344a56b57733ecad3"
OSV="ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde"
APT='apt-get update -qq && apt-get install -y -qq --no-install-recommends jq'
DNF='dnf install -y -q jq'

# image_of DISTRO: prints "base image|command that installs jq (and bash)"; returns 1 for an unknown name
image_of() {
  case "$1" in
    ubuntu) echo "ubuntu:noble-20240605@sha256:2e863c44b718727c860746568e1d54afd13b2fa71b160f5cd9058fc436217b30|$APT" ;;
    debian) echo "debian:12.5@sha256:a92ed51e0996d8e9de041ca05ce623d2c491444df6a535a566dabd5cb8336946|$APT" ;;
    alpine) echo "alpine:3.18.4@sha256:eece025e432126ce23f223450a0326fbebde39cdf496a85d8c016293fc851978|apk add -q bash jq" ;;
    rocky)  echo "rockylinux/rockylinux:9.3@sha256:c74b95bcd567200b72892cfb6533a24dab72c4642f688d675a51121b3fdee35f|$DNF" ;;
    alma)   echo "almalinux:9.3@sha256:3f0cc7f99b0739908a8d6e4adec37ef47908991dc838dac43d52effe90fec747|$DNF" ;;
    amazon) echo "amazonlinux:2023.3.20240108.0@sha256:8a147d2ace111975a5fa56bc873e2f55d4a78a661a9c47127cb8c2729937a7a8|$DNF" ;;
    redhat) echo "registry.access.redhat.com/ubi9/ubi:9.3@sha256:66233eebd72bb5baa25190d4f55e1dc3fff3a9b77186c1f91a0abdb274452072|$DNF" ;;
    oracle) echo "oraclelinux:9@sha256:fe6f2a591face1a085f6523975410619b81252043e4c8310e76d69335b33ff1a|$DNF" ;;
    *) return 1 ;;
  esac
}
[ $# -gt 0 ] || set -- ubuntu debian alpine rocky alma amazon redhat oracle
for d in "$@"; do image_of "$d" >/dev/null || { echo "unknown distribution: $d" >&2; exit 2; }; done
for t in docker jq; do command -v "$t" >/dev/null 2>&1 || { echo "$t not found" >&2; exit 2; }; done

if [ -n "${SCAN_WORK:-}" ]; then mkdir -p "$SCAN_WORK"; W="$(cd "$SCAN_WORK" && pwd)"
else W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; fi
mkdir -p "$W/trivy-db" "$W/grype-db"
ME=(--user "$(id -u):$(id -g)")
trivy() { docker run --rm "${ME[@]}" --tmpfs /tmp:mode=1777 -v "$W/trivy-db:/cache" -v "$W:/w:ro" "$TRIVY" --cache-dir /cache -q "$@"; }
grype() { docker run --rm "${ME[@]}" -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_CHECK_FOR_APP_UPDATE=false -e GRYPE_DB_AUTO_UPDATE=false --tmpfs /tmp:mode=1777 -v "$W/grype-db:/db" -v "$W:/w:ro" -w /tmp "$GRYPE" "$@"; }

# Databases once, before the scans that share them
trivy image --download-db-only & p1=$!
grype db update >/dev/null & p2=$!
wait "$p1" || { echo "Trivy database download failed" >&2; exit 1; }
wait "$p2" || { echo "grype database download failed" >&2; exit 1; }

# scan DISTRO: builds the image with jq, collects inside it, scans both, prints one result line per scanner
scan() {
  local d="$1" spec base inst o="$W/$1" t="opsbom-scan-test:$1" a b miss opt="" nopt=()
  spec="$(image_of "$d")"; base="${spec%%|*}"; inst="${spec#*|}"
  mkdir -p "$o"; chmod 755 "$o"
  printf 'FROM %s\nRUN %s\n' "$base" "$inst" | docker build -q -t "$t" - >/dev/null 2>"$o/build.err" || { echo "FAIL  $d: image build (see $o/build.err)"; return 1; }
  docker save "$t" -o "$o/image.tar" && chmod 644 "$o/image.tar"
  docker run --rm -v "$ROOT:/src:ro" "$t" bash /src/rsbom_builder.sh -o - > "$o/opsbom.cdx.json" 2>"$o/collect.err" || { echo "FAIL  $d: collector (see $o/collect.err)"; return 1; }
  chmod 644 "$o/opsbom.cdx.json"

  # Trivy: --pkg-types os, because the direct scan would also read language packages of the image
  trivy image --input "/w/$d/image.tar" --skip-db-update --scanners vuln --pkg-types os --cache-backend memory -f json > "$o/trivy-image.json" 2>"$o/trivy-image.err" || { echo "FAIL  $d: trivy image"; return 1; }
  if trivy sbom "/w/$d/opsbom.cdx.json" --skip-db-update --pkg-types os --cache-backend memory -f json > "$o/trivy-obom.json" 2>"$o/trivy-obom.err"; then
    for a in image obom; do jq -r '.Results[]? | .Vulnerabilities[]? | .PkgName + " " + .VulnerabilityID' "$o/trivy-$a.json" | sort -u > "$o/trivy-$a.txt"; done
    a=$(wc -l < "$o/trivy-image.txt"); b=$(wc -l < "$o/trivy-obom.txt"); miss=$(comm -23 "$o/trivy-image.txt" "$o/trivy-obom.txt" | wc -l)
    if [ "$d" = alma ] || [ "$d" = amazon ]; then echo "ok    $d: trivy reads the document (direct $a, OBOM $b: not compared, see the header)"
    elif [ "$a" -gt 0 ] && [ "$miss" = 0 ]; then echo "ok    $d: trivy direct $a, OBOM $b, missing 0"; else echo "FAIL  $d: trivy direct $a, OBOM $b, missing $miss"; fi
  else echo "FAIL  $d: trivy does not read the document: $(tail -n 1 "$o/trivy-obom.err" | cut -c1-200)"; fi

  [ "$d" != alpine ] || nopt=(--add-cpes-if-none)
  opt="${nopt[*]-}"
  grype "docker-archive:/w/$d/image.tar" -o json > "$o/grype-image.json" 2>"$o/grype-image.err" || { echo "FAIL  $d: grype image"; return 1; }
  grype "sbom:/w/$d/opsbom.cdx.json" ${nopt[@]+"${nopt[@]}"} -o json > "$o/grype-obom.json" 2>"$o/grype-obom.err" || { echo "FAIL  $d: grype does not read the document"; return 1; }
  for a in image obom; do jq -r '.matches[] | select(.artifact.type | IN("deb", "rpm", "apk")) | .artifact.name + " " + .vulnerability.id' "$o/grype-$a.json" | sort -u > "$o/grype-$a.txt"; done
  a=$(wc -l < "$o/grype-image.txt"); b=$(comm -12 "$o/grype-image.txt" "$o/grype-obom.txt" | wc -l)
  if [ "$a" -gt 0 ] && [ $((b * 100)) -ge $((a * 95)) ]; then echo "ok    $d: grype${opt:+ $opt} direct $a, of these in the OBOM scan $b"; else echo "FAIL  $d: grype${opt:+ $opt} direct $a, of these in the OBOM scan $b"; fi

  if [ "$d" = debian ]; then
    # exit code 1 = vulnerabilities found; 127 and 128 = the file was not read or held no package
    docker run --rm "${ME[@]}" -v "$W:/w:ro" "$OSV" scan source -L "/w/$d/opsbom.cdx.json" --format json > "$o/osv.json" 2>"$o/osv.err"
    a=$(jq '[.results[]?.packages[]?.vulnerabilities[]?.id] | unique | length' "$o/osv.json" 2>/dev/null || echo 0)
    if [ "${a:-0}" -gt 0 ]; then echo "ok    $d: osv-scanner reads opsbom.cdx.json, $a findings"; else echo "FAIL  $d: osv-scanner found nothing: $(tail -n 1 "$o/osv.err" | cut -c1-200)"; fi
  fi
}
for d in "$@"; do scan "$d" > "$W/$d.result" 2>&1 & done
wait
for d in "$@"; do docker image rm "opsbom-scan-test:$d" >/dev/null 2>&1; done
fail=0
for d in "$@"; do cat "$W/$d.result"; grep -q '^ok' "$W/$d.result" && ! grep -qv '^ok' "$W/$d.result" || fail=1; done
exit "$fail"
