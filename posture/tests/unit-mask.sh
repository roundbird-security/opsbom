#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Unit cases for address masking in posture_check.sh: addresses are masked, versions and times are kept;
# --mask-hostname masks this host's names only where they stand alone.
# Usage: bash tests/unit-mask.sh   (no docker). mask() and mask_prefix() are taken from the checker by their
# definition lines. Prints one FAIL line per failed case; exit 0 when every case passes, 1 otherwise.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
eval "$(sed -n '/^mask() {/,/^}/p' "$HERE/../posture_check.sh")"
KEEP_ADDR=0; fail=0
while IFS='|' read -r in want; do
  got="$(printf '%s\n' "$in" | mask)"
  [ "$got" = "$want" ] || { echo "FAIL mask: [$in] -> [$got], want [$want]"; fail=1; }
done <<'CASES'
pkg=shadow-utils-4.1.5.1-24.amzn2|pkg=shadow-utils-4.1.5.1-24.amzn2
ver 3.0.2-0ubuntu1.10|ver 3.0.2-0ubuntu1.10
time 12:30:45|time 12:30:45
/srv/two 10.20.30.40(rw)|/srv/two <ipv4>(rw)
mynetworks = 127.0.0.0/8 192.168.1.0/24, 10.0.0.1|mynetworks = <ipv4> <ipv4>, <ipv4>
server 1.2.3.4 iburst|server <ipv4> iburst
sshd : 192.0.2.129, 198.51.100.180|sshd : <ipv4>, <ipv4>
server 203.0.113.7.|server <ipv4>.
range 192.0.2.1-192.0.2.254 ok|range <ipv4>-<ipv4> ok
names net_198.51.100.66 host-203.0.113.47|names net_<ipv4> host-<ipv4>
relay @192.0.2.5-relay|relay @<ipv4>-relay
three 192.0.2.1 198.51.100.2 203.0.113.3|three <ipv4> <ipv4> <ipv4>
nat64 64:ff9b:1:2:3:4:192.0.2.33|nat64 <ipv6>
mapped ::ffff:192.0.2.44|mapped <ipv6>:<ipv4>
url http://[2001:db8::1]:8080/x|url http://[<ipv6>]:8080/x
version 1.2.3.4.5 and libfoo-4.1.5.1-24|version 1.2.3.4.5 and libfoo-4.1.5.1-24
addr fe80::1 and 2001:db8::5|addr <ipv6> and <ipv6>
full 2001:0db8:0000:0000:0000:ff00:0042:8329|full <ipv6>
CASES
# shellcheck disable=SC2034  # KEEP_ADDR is read by mask(), which is taken from the checker
KEEP_ADDR=1; [ "$(printf '1.2.3.4\n' | mask)" = 1.2.3.4 ] || { echo "FAIL keep-addresses still masks"; fail=1; }
# --mask-hostname: the name alone is replaced, in any letter case; longer names that contain it are kept
# shellcheck disable=SC2034  # MASK_HOST_RE is read by mask()
MASK_HOST_RE='web01\.corp\.example|web01'
for KEEP_ADDR in 0 1; do
  while IFS='|' read -r in want; do
    got="$(printf '%s\n' "$in" | mask)"
    [ "$got" = "$want" ] || { echo "FAIL mask host (keep=$KEEP_ADDR): [$in] -> [$got], want [$want]"; fail=1; }
  done <<'CASES'
hosts: web01.corp.example web01|hosts: <host> <host>
Host WEB01 is up|Host <host> is up
user@web01:/srv|user@<host>:/srv
web011 myweb01 web01-b web01_x|web011 myweb01 web01-b web01_x
CASES
done
# shellcheck disable=SC2034
MASK_HOST_RE=''; KEEP_ADDR=0
[ "$(printf 'web01 up\n' | mask)" = 'web01 up' ] || { echo "FAIL host masked without --mask-hostname"; fail=1; }
# hosts.allow and exports lines: address prefixes ending in a dot
eval "$(sed -n '/^mask_prefix() {/,/^}/p' "$HERE/../posture_check.sh")"
got="$(printf 'sshd: 192.0.2. , 10. , 198.51.100.7. , .example.com\n' | mask_prefix | mask)"
[ "$got" = 'sshd: <ipv4> , <ipv4> , <ipv4>. , .example.com' ] || { echo "FAIL mask prefix: [$got]"; fail=1; }
[ "$fail" = 0 ] && echo "mask unit cases ok"
exit "$fail"
