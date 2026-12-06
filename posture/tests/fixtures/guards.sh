#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# Test fixture: break an input or a tool on purpose so that the affected items end MANUAL (or FAIL), never PASS
# (expect/guards.expect). Runs only inside a test container (refuses to run elsewhere: /.dockerenv missing).
# Usage: guards.sh services|journald|exim|passwd-unreadable|passwd-restore|find-unsupported|find-missing|hostname
#   (run as root by tests/run-tests.sh with docker exec; each case is followed by a checker run of its items)
# Exit: 0 applied, 1 refused, 2 unknown case.
set -u
[ -f /.dockerenv ] || { echo "refusing: not a test container" >&2; exit 1; }
case "${1:-}" in
  services)
    # U-45 U-49: package lists missing (debian test image)
    rm -rf /var/lib/apt/lists/*
    # U-66: journald keeps nothing although /var/log/journal exists, no syslog daemon enabled
    rm -f /etc/systemd/system/*.wants/rsyslog.service /etc/systemd/system/syslog.service /etc/rc[2345].d/S[0-9][0-9]rsyslog
    mkdir -p /var/log/journal /etc/systemd && printf '[Journal]\nStorage=none\n' > /etc/systemd/journald.conf
    # X-02: a dockerd whose -H value has no scheme (host:port listens on TCP)
    cp "$(command -v cat)" /usr/local/sbin/dockerd
    (sleep 3600 | setsid /usr/local/sbin/dockerd -- - -H 0.0.0.0:4243 >/dev/null 2>&1 &)
    # X-03: password authentication off, keyboard-interactive through PAM on
    ssh-keygen -A >/dev/null 2>&1
    sed -i '1i PasswordAuthentication no\nChallengeResponseAuthentication yes\nUsePAM yes' /etc/ssh/sshd_config
    mkdir -p /run/sshd && /usr/sbin/sshd ;;
  journald)
    # U-66 (after services): systemd reads journald drop-ins in file name order over /etc, /run and /usr/lib, so the
    # vendor drop-in 99 with Storage=volatile comes after the drop-in 00 of /etc with Storage=persistent
    mkdir -p /etc/systemd/journald.conf.d /usr/lib/systemd/journald.conf.d
    printf '[Journal]\nStorage=persistent\n' > /etc/systemd/journald.conf.d/00-keep.conf
    printf '[Journal]\nStorage=volatile\n' > /usr/lib/systemd/journald.conf.d/99-vendor.conf ;;
  exim)
    # U-46: exim runs but exiqgrep is not installed
    postfix stop >/dev/null 2>&1
    rm -f /etc/systemd/system/*.wants/postfix.service /etc/rc[2345].d/S[0-9][0-9]postfix /usr/sbin/exiqgrep
    cp "$(command -v sleep)" /usr/local/sbin/exim4 && (setsid /usr/local/sbin/exim4 3600 </dev/null >/dev/null 2>&1 &)
    # X-04: the mode of a private key cannot be read (stat fails for it)
    printf '#!/bin/sh\ncase "$*" in *id_rsa*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v stat)" > /usr/local/bin/stat
    chmod 755 /usr/local/bin/stat
    mkdir -p /home/tester/.ssh && echo key > /home/tester/.ssh/id_rsa && chmod 600 /home/tester/.ssh/id_rsa ;;
  passwd-unreadable) chmod 600 /etc/passwd /etc/group ;;
  passwd-restore) chmod 644 /etc/passwd /etc/group ;;
  find-unsupported)
    # a find without -nouser, as busybox find
    printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = -nouser ] && { echo "find: unrecognized: -nouser" >&2; exit 1; }; done\nexec %s "$@"\n' \
      "$(command -v find)" > /usr/local/bin/find
    chmod 755 /usr/local/bin/find ;;
  find-missing)
    rm -f /usr/local/bin/find
    for f in /usr/bin/find /bin/find; do [ -e "$f" ] && mv "$f" "$f.off"; done; true ;;
  hostname)
    # --mask-hostname: a hostname command that records its arguments, an /etc/hosts alias and a log directory named after the host
    hn="$(cat /proc/sys/kernel/hostname)"
    printf '#!/bin/sh\necho "$*" >> /var/tmp/hostname-calls\n[ "$1" = -f ] && exit 1\ncat /proc/sys/kernel/hostname\n' > /usr/local/bin/hostname
    chmod 755 /usr/local/bin/hostname
    printf '127.0.1.1 %s.posture.test %s\n' "$hn" "$hn" >> /etc/hosts
    mkdir -p "/var/log/$hn.posture.test" && touch "/var/log/$hn.posture.test/a.log" && chown 1500 "/var/log/$hn.posture.test/a.log" ;;
  *) echo "usage: guards.sh services|journald|exim|passwd-unreadable|passwd-restore|find-unsupported|find-missing|hostname" >&2; exit 2 ;;
esac
exit 0
