#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Opt-in test: run posture_check.sh as root in one container booted with systemd and show that the run
# changes no unit state and writes nothing outside its output directory (also not under /run or /tmp).
# The container tests of run-tests.sh have no systemd, so the systemctl paths are exercised only here.
#
# Usage: bash tests/systemd-test.sh        (needs docker; builds posture-test:systemd-ubuntu-24.04 once)
#   POSTURE_CHECK_SH=FILE  checker file to test (default posture_check.sh)
# The container is not privileged, but systemd needs a writable cgroup tree: the host cgroup tree is
# mounted read-write into it (--cgroupns=host). Run this only on a test machine.
# Exit: 0 passed, 1 failed, 2 base image missing, 3 SKIPPED (systemd did not reach the running state, or the
# container did not become quiet).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
CHECK="${POSTURE_CHECK_SH:-$ROOT/posture_check.sh}"
BASE="posture-test:ubuntu-24.04"; IMG="posture-test:systemd-ubuntu-24.04"; C="pt-systemd-$$"
WORK="$(mktemp -d -t posture-systemd.XXXXXX)"
cleanup() { docker stop -t 20 "$C" >/dev/null 2>&1; docker container rm "$C" >/dev/null 2>&1; rm -rf "$WORK"; }
trap cleanup EXIT
docker image inspect "$BASE" >/dev/null 2>&1 || { echo "build $BASE first: bash tests/run-tests.sh ubuntu:24.04"; exit 2; }
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  printf 'FROM %s\nENV DEBIAN_FRONTEND=noninteractive\nRUN apt-get update -q && apt-get install -y -q --no-install-recommends systemd systemd-sysv dbus systemd-timesyncd\nSTOPSIGNAL SIGRTMIN+3\n' "$BASE" > "$WORK/Dockerfile"
  docker build -q -t "$IMG" "$WORK" >/dev/null || { echo "FAIL image build"; exit 1; }
fi
docker run -d --name "$C" --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$IMG" /sbin/init >/dev/null || { echo "FAIL container start"; exit 1; }
for _ in $(seq 1 30); do [ "$(docker exec "$C" systemctl is-system-running 2>/dev/null)" = running ] && break; sleep 2; done
[ "$(docker exec "$C" systemctl is-system-running 2>/dev/null)" = running ] || { echo "SKIPPED systemd did not reach the running state in this environment"; exit 3; }
# let boot-time activity settle: services write their own state for a while after start (named, for
# example, rewrites its managed-keys file); wait until the container filesystem is unchanged for 60 seconds
prev=""; quiet=0
for _ in $(seq 1 30); do
  cur="$(docker diff "$C" | sort; docker exec "$C" find /var /etc -xdev -newermt '-20 seconds' -type f 2>/dev/null | sort)"
  if [ "$cur" = "$prev" ]; then quiet=$((quiet+1)); else quiet=0; fi
  [ "$quiet" -ge 3 ] && break
  prev="$cur"; sleep 20
done
[ "$quiet" -ge 3 ] || { echo "SKIPPED the container did not become quiet (services keep writing); result would not be attributable"; exit 3; }
docker cp "$CHECK" "$C:/opt/posture_check.sh" >/dev/null && docker exec "$C" chown 0:0 /opt/posture_check.sh
# unit state: one line per loaded unit with its state and the time it last left the inactive state
units() { docker exec "$C" systemctl show '*' -p Id -p ActiveState -p SubState -p InactiveExitTimestampMonotonic -p ActiveEnterTimestampMonotonic -p NRestarts --no-pager | paste -sd' ' - | sed 's/  /\n/g' | sort; }
docker exec "$C" touch /opt/marker; sleep 1
units > "$WORK/units-before"; docker diff "$C" | sort > "$WORK/diff-before"
docker exec "$C" bash /opt/posture_check.sh -o /posture-out >/dev/null 2>"$WORK/log"; rc=$?
units > "$WORK/units-after"; docker diff "$C" | sort > "$WORK/diff-after"
fail=0
[ "$rc" = 0 ] || { echo "FAIL checker exit $rc"; fail=1; }
u="$(diff "$WORK/units-before" "$WORK/units-after")"; [ -z "$u" ] || { echo "FAIL unit state changed:"; printf '%s\n' "$u" | head -20; fail=1; }
f="$(comm -13 "$WORK/diff-before" "$WORK/diff-after" | awk '{print $2}' | grep -v -E '^/posture-out(/|$)')"; [ -z "$f" ] || { echo "FAIL changed outside the output directory: $f"; fail=1; }
t="$(docker exec "$C" find /run /tmp -xdev -newer /opt/marker 2>/dev/null)"; [ -z "$t" ] || { echo "FAIL written under /run or /tmp: $t"; fail=1; }
n="$(wc -l < "$WORK/units-before")"
[ "$fail" = 0 ] && echo "ok    systemd container: $n loaded units unchanged, nothing written outside the output directory"
exit "$fail"
