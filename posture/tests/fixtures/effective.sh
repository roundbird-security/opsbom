#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# Test fixture: after fixtures/harden.sh, write a value in one place that another place overrides or narrows, so that
# the effective setting no longer matches the item while the place the checker used to read still does
# (expect/effective.expect). Runs only inside a test container (refuses to run elsewhere: /.dockerenv missing).
# Usage: effective.sh order|forms|cond|upg   (run as root by tests/run-tests.sh with docker exec, in a fresh container
#   after fixtures/harden.sh; tests/run-tests.sh selects the items of each step per family)
#   order  a file read later wins: TMOUT=0 after TMOUT=600 (U-12); umask 002 for uid > 199 in an && list (U-30);
#          rsyslog rules that only exclude authpriv (U-66); Match User root with PermitRootLogin yes (U-01); a Match
#          block with Banner none (U-62); master.cf -o disable_vrfy_command=no (U-48, debian)
#   forms  readonly TMOUT=3600 in /etc/profile (U-12); a symbolic umask (U-30); the authentication rule in a file
#          that rsyslog.conf does not include (U-66); a Match Address block in an included file (U-01; in
#          sshd_config where sshd has no Include); master.cf
#          -o smtpd_banner with $mail_name (U-62, debian)
#   cond   TMOUT and umask under a condition that is not decided (U-12, U-30: MANUAL); an rsyslog script filter on
#          authpriv in place of the selector rules (U-66: MANUAL); vsftpd banner_file that does not exist (U-53
#          MANUAL, U-62 FAIL); Match User alice and Match User [r]oot with PermitRootLogin yes, Match User root
#          with PermitRootLogin "no" (U-01 stays PASS)
#   upg    USERGROUPS_ENAB yes with pam_umask (U-30, debian); TMOUT=0 in /etc/bash.bashrc, which /etc/profile reads
#          before the read-only TMOUT=600 of /etc/profile.d (U-12 stays PASS, debian)
# Exit: 0 applied, 1 refused or the sshd configuration is invalid, 2 unknown step.
set -u
[ -f /.dockerenv ] || { echo "refusing: not a test container" >&2; exit 1; }
FAM=rhel; command -v apt-get >/dev/null 2>&1 && FAM=debian
# LATE - the system file that an interactive login shell reads after /etc/profile.d
LATE=/etc/profile; [ "$FAM" = rhel ] && LATE=/etc/bashrc
VS=/etc/vsftpd.conf; [ "$FAM" = rhel ] && VS=/etc/vsftpd/vsftpd.conf
sshd_ok() { mkdir -p /run/sshd && /usr/sbin/sshd -t; }
case "${1:-}" in
  order)
    echo 'TMOUT=600; export TMOUT' > /etc/profile.d/tmout.sh
    echo 'TMOUT=0' >> "$LATE"
    echo '[ $UID -gt 199 ] && umask 002' >> /etc/profile
    sed -i -E '/^(auth,authpriv|authpriv)\.\*/d' /etc/rsyslog.conf /etc/rsyslog.d/*.conf
    printf 'Match Address 192.0.2.0/24\n    Banner none\nMatch User root\n    PermitRootLogin yes\n' >> /etc/ssh/sshd_config
    sshd_ok || exit 1
    if [ "$FAM" = debian ]; then printf 'submission inet n - y - - smtpd\n  -o disable_vrfy_command=no\n' >> /etc/postfix/master.cf; fi ;;
  forms)
    sed -i '1i readonly TMOUT=3600' /etc/profile
    echo 'umask u=rwx,g=rwx,o=rx' >> /etc/profile
    if [ "$FAM" = rhel ]; then sed -i '/^authpriv\.\*/d' /etc/rsyslog.conf; echo 'authpriv.* /var/log/secure' > /etc/rsyslog.d/10-auth.conf; fi
    sed -i -E '/^\$IncludeConfig|^include\(/d' /etc/rsyslog.conf
    # in an included file where sshd reads Include (OpenSSH 8.2 and later), else in sshd_config itself
    printf 'Match Address 192.0.2.0/24\n    PermitRootLogin yes\n' > /etc/ssh/posture-match.conf
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.orig
    echo 'Include /etc/ssh/posture-match.conf' >> /etc/ssh/sshd_config
    sshd_ok >/dev/null 2>&1 || { cp /etc/ssh/sshd_config.orig /etc/ssh/sshd_config; cat /etc/ssh/posture-match.conf >> /etc/ssh/sshd_config; }
    sshd_ok || exit 1
    if [ "$FAM" = debian ]; then printf 'submission inet n - y - - smtpd\n  -o { smtpd_banner = $myhostname ESMTP $mail_name }\n' >> /etc/postfix/master.cf; fi ;;
  cond)
    echo 'TMOUT=600; export TMOUT' > /etc/profile.d/tmout.sh
    echo 'if [ -n "$SSH_CONNECTION" ]; then TMOUT=0; fi' >> "$LATE"
    echo 'if [ -n "$SSH_CONNECTION" ]; then umask 007; fi' >> /etc/profile
    sed -i -E '/^(auth,authpriv|authpriv)\.\*/d' /etc/rsyslog.conf /etc/rsyslog.d/*.conf
    echo "if \$syslogfacility-text == 'authpriv' then /var/log/secure" > /etc/rsyslog.d/05-filter.conf
    echo 'banner_file=/etc/vsftpd-missing.banner' >> "$VS"
    # sshd takes [ ] literally and removes quotes: neither block allows root
    printf 'Match User alice\n    PermitRootLogin yes\nMatch User [r]oot\n    PermitRootLogin yes\nMatch User root\n    PermitRootLogin "no"\n' >> /etc/ssh/sshd_config
    sshd_ok || exit 1 ;;
  upg)
    sed -i 's/^USERGROUPS_ENAB.*/USERGROUPS_ENAB yes/' /etc/login.defs
    echo 'TMOUT=0' >> /etc/bash.bashrc ;;
  *) echo "usage: effective.sh order|forms|cond|upg" >&2; exit 2 ;;
esac
exit 0
