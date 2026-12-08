#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Test fixture: break an input or a tool on purpose so that the affected items end MANUAL (or FAIL), never PASS
# (expect/guards.expect). Runs only inside a test container (refuses to run elsewhere: /.dockerenv missing).
# Usage: guards.sh services|journald|exim|passwd-unreadable|passwd-restore|find-unsupported|find-missing|hostile|
#   hostname|shell-options|home-closed|home-unlisted (run as root by tests/run-tests.sh with docker exec; each case is followed by a checker run of its items)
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
  hostile)
    # U-12: start-up files that source each other, a FIFO, a binary, paths under /proc, a 1 MiB line and a quote left
    # open over 100000 lines; U-01: an sshd Include of 70 files with Match blocks; U-66: an rsyslog include of 70
    # files and no other authentication rule. Each item ends MANUAL well within its time limit.
    printf '. /etc/profile.d/zz-h2.sh\n' > /etc/profile.d/zz-h1.sh
    printf '. /etc/profile.d/zz-h1.sh\n. /etc/profile\n' > /etc/profile.d/zz-h2.sh
    mkfifo /tmp/posture-fifo
    printf '. /tmp/posture-fifo\n. /bin/sh\n. /proc/*/task/*/*\n. /etc/profile.d/zz-h*.sh\n' > /etc/profile.d/zz-h3.sh
    { printf 'X='; head -c 1048570 /dev/zero | tr '\0' 'a'; printf '\n'; } > /etc/profile.d/zz-h4.sh
    { printf "X='\n"; yes 'TMOUT=600' | head -n 100000; } > /etc/profile.d/zz-h5.sh
    mkdir -p /etc/ssh/posture-many
    for i in $(seq 1 70); do printf 'Match User u%s\n  PermitRootLogin yes\n' "$i" > "/etc/ssh/posture-many/$i.conf"; done
    sed -i '1i PermitRootLogin no\nInclude /etc/ssh/posture-many/*.conf' /etc/ssh/sshd_config
    mkdir -p /etc/posture-rs
    for i in $(seq 1 70); do printf '$IncludeConfig /etc/posture-rs/*.conf\nauthpriv.* /var/log/posture-%s\n' "$i" > "/etc/posture-rs/$i.conf"; done
    rsyslogd >/dev/null 2>&1
    printf '$IncludeConfig /etc/posture-rs/*.conf\n*.info;authpriv.none /var/log/messages\n' > /etc/rsyslog.conf ;;
  hostname)
    # --mask-hostname: a hostname command that records its arguments, an /etc/hosts alias and a log directory named after the host
    hn="$(cat /proc/sys/kernel/hostname)"
    printf '#!/bin/sh\necho "$*" >> /var/tmp/hostname-calls\n[ "$1" = -f ] && exit 1\ncat /proc/sys/kernel/hostname\n' > /usr/local/bin/hostname
    chmod 755 /usr/local/bin/hostname
    printf '127.0.1.1 %s.posture.test %s\n' "$hn" "$hn" >> /etc/hosts
    mkdir -p "/var/log/$hn.posture.test" && touch "/var/log/$hn.posture.test/a.log" && chown 1500 "/var/log/$hn.posture.test/a.log" ;;
  shell-options)
    # U-14 and X-04 under shell options and variables inherited from the caller (one checker run each): a PATH with '.'
    # in a file that the glob /etc/profile.d/*.sh names, a private key readable by others that the glob ~/.ssh/id_*
    # names, and a file for BASH_ENV that counts how often a bash sources it
    printf 'PATH=.:$PATH\n' > /etc/profile.d/zz-dot.sh
    mkdir -p /home/tester/.ssh && echo key > /home/tester/.ssh/id_ed25519 && chmod 644 /home/tester/.ssh/id_ed25519
    chown -R tester: /home/tester/.ssh
    printf 'echo sourced >> /var/tmp/bash-env-count\n' > /var/tmp/bash-env.sh ;;
  home-closed)
    # U-14 U-24 U-27 X-04: a home directory of mode 700 that root without CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH
    # cannot enter (as a network home that maps root to an unprivileged user), holding files that give FAIL: a PATH
    # with '.', a start-up file writable by others, a .rhosts with '+' (r-services on: a process named in.rlogind) and
    # a private key readable by others
    h=/home/tester
    printf 'PATH=.:$PATH\n' > "$h/.profile"; printf '# test\n' > "$h/.bashrc"; chmod 666 "$h/.bashrc"
    printf '+ +\n' > "$h/.rhosts"; chmod 600 "$h/.rhosts"
    mkdir -p "$h/.ssh" && echo key > "$h/.ssh/id_rsa" && chmod 644 "$h/.ssh/id_rsa"
    chown -R tester: "$h" && chmod 700 "$h" "$h/.ssh"
    cp "$(command -v sleep)" /usr/local/sbin/in.rlogind && (setsid /usr/local/sbin/in.rlogind 3600 </dev/null >/dev/null 2>&1 &) ;;
  home-unlisted)
    # X-04 (after home-closed): the home and its .ssh may be entered (mode 711) but .ssh not listed without those
    # capabilities, so the patterns id_* and *.pem match nothing
    chmod 711 /home/tester /home/tester/.ssh ;;
  *) echo "usage: guards.sh services|journald|exim|passwd-unreadable|passwd-restore|find-unsupported|find-missing|hostile|hostname|shell-options|home-closed|home-unlisted" >&2; exit 2 ;;
esac
exit 0
