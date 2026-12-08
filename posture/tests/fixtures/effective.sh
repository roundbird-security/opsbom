#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Test fixture: after fixtures/harden.sh, write a value in one place that another place overrides or narrows, or in a
# place that the installed library may not read, so that the effective setting no longer matches the item while the
# place the checker used to read still does (expect/effective.expect). Runs only inside a test container (refuses to
# run elsewhere: /.dockerenv missing).
# Usage: effective.sh order|forms|cond|upg|pwq-dir|pwq-root|pwq-unknown|crack|crack-root|crack-args|crack-mixed|
#   utmp-member|utmp-dup|utmp-acl|utmp-nss|pwq-abort|pwq-junk|pwq-enforcing|pwq-mixed|pwq-cont|pwq-optional|pwq-bracket|
#   home-links|home-dir-link|ssh-lport|ssh-idle|ssh-cmdport
#   (run as root by tests/run-tests.sh with docker exec, in a fresh container after fixtures/harden.sh;
#   tests/run-tests.sh selects the items of each step per family)
#   order  a file read later wins: TMOUT=0 after TMOUT=600 (U-12); umask 002 for uid > 199 in an && list (U-30);
#          rsyslog rules that only exclude authpriv (U-66); Match User root with PermitRootLogin yes (U-01); a Match
#          block with Banner none (U-62); master.cf -o disable_vrfy_command=no (U-48, debian)
#   forms  readonly TMOUT=3600 in /etc/profile (U-12); a symbolic umask (U-30); the authentication rule in a file
#          that rsyslog.conf does not include (U-66); a Match Address block in an included file (U-01; in
#          sshd_config where sshd has no Include); master.cf
#          -o smtpd_banner with $mail_name (U-62, debian)
#   cond   TMOUT and umask under a condition that is not decided (U-12, U-30: MANUAL); an rsyslog script filter on
#          authpriv in place of the selector rules (U-66: MANUAL); vsftpd banner_file that does not exist (U-53 and
#          U-62 MANUAL); Match User alice and Match User [r]oot with PermitRootLogin yes, Match User root with
#          PermitRootLogin "no" (U-01 stays PASS)
#   upg    USERGROUPS_ENAB yes with pam_umask (U-30, debian); TMOUT=0 in /etc/bash.bashrc, which /etc/profile reads
#          before the read-only TMOUT=600 of /etc/profile.d (U-12 stays PASS, debian)
#   pwq-dir      the complexity values only in /etc/security/pwquality.conf.d, which libpwquality reads from 1.3.0 on
#                (U-02: PASS where it is read, FAIL where it is not)
#   pwq-root     enforce_for_root only in /etc/security/pwquality.conf, not as an argument of pam_pwquality;
#                libpwquality applies it from 1.4.2 on (U-02: PASS where it is applied, FAIL where it is not)
#   pwq-unknown  as pwq-dir, and the package queries for libpwquality fail, so that its version cannot be read
#                (U-02: MANUAL)
#   pwq-abort    a setting no libpwquality knows in a file of pwquality.conf.d: reading ends there and
#                pwquality.conf is not read (U-02: FAIL where pwquality.conf.d is read, PASS where it is not)
#   pwq-junk     dcredit = -1x in pwquality.conf: reading ends there (U-02: FAIL)
#   pwq-enforcing  enforcing = 0 at the end of pwquality.conf (U-02: FAIL from libpwquality 1.4.0 on; before, the
#                reading ends at enforce_for_root above it)
#   pwq-mixed    weak values as arguments of pam_pwquality in password-auth only (U-02: FAIL, rhel)
#   pwq-cont     the pam_pwquality line of each password stack continued with a backslash onto a line of weak
#                arguments; Linux-PAM joins the two lines (U-02: FAIL)
#   pwq-optional pam_pwquality optional and pam_unix without use_authtok: pam_unix asks again for a password that
#                pam_pwquality rejects and sets it (U-02: FAIL)
#   pwq-bracket  weak bracketed arguments [minlen=4] [dcredit=0] of pam_pwquality, which Linux-PAM passes without the
#                brackets (U-02: FAIL)
#   crack        pam_cracklib in place of pam_pwquality in every password stack, the values only in pwquality.conf,
#                which pam_cracklib does not read (U-02: FAIL)
#   crack-root   pam_cracklib with the values as arguments but without enforce_for_root, which pwquality.conf still
#                sets (U-02: FAIL, pam_cracklib lets root set any password)
#   crack-args   pam_cracklib with the values and enforce_for_root as arguments (U-02: PASS)
#   crack-mixed  pam_cracklib in place of pam_pwquality in password-auth only, the values in pwquality.conf (U-02:
#                FAIL, rhel: each stack is judged, and the pam_cracklib stack has no values)
#   utmp-member  the account tester becomes a member of the group utmp (U-67: FAIL, wtmp and btmp stay 664 and 660)
#   utmp-dup     a second group named utmp with the member tester, and wtmp given its gid (U-67: FAIL)
#   utmp-acl     an access ACL entry lets tester write wtmp, whose mode stays 664 (U-67: FAIL)
#   utmp-nss     nsswitch.conf names, for group, a source with an installed module whose groups getent may not list
#                (hesiod on debian, myhostname on rhel; U-67: MANUAL, the exemption of the group utmp is not decided)
#   home-links   links in tester's home to files that only root can reach (a directory of mode 700): ~/.ssh/probe.pem
#                to a certificate file of mode 644, ~/.bashrc to a file of mode 644 owned by root; the checker does
#                not follow them (X-04 and U-24: MANUAL, and no owner or mode of a target in the output)
#   home-dir-link  tester's ~/.kube as a link to a directory that only root can reach, with a config of mode 600
#                (X-04: MANUAL, not PASS)
#   ssh-lport    sshd listens on 22 and 2222, and Match LocalPort 2222 turns PasswordAuthentication on; plain sshd -T
#                fails on such a block (X-03: FAIL)
#   ssh-idle     the same block for port 2223, where sshd does not listen (X-03 stays PASS)
#   ssh-cmdport  no Port line, Match LocalPort 2222 turns PasswordAuthentication on, and a second sshd started with
#                -p 2222 listens there, as OPTIONS of /etc/sysconfig/sshd or a ListenStream= of ssh.socket do (X-03: FAIL)
# The PAM files name pam_cracklib.so whether or not the image has the module: the checker reads the configuration.
# Exit: 0 applied, 1 refused or the sshd configuration is invalid, 2 unknown step.
set -u
[ -f /.dockerenv ] || { echo "refusing: not a test container" >&2; exit 1; }
FAM=rhel; command -v apt-get >/dev/null 2>&1 && FAM=debian
# LATE - the system file that an interactive login shell reads after /etc/profile.d
LATE=/etc/profile; [ "$FAM" = rhel ] && LATE=/etc/bashrc
VS=/etc/vsftpd.conf; [ "$FAM" = rhel ] && VS=/etc/vsftpd/vsftpd.conf
PWF=/etc/pam.d/common-password; [ "$FAM" = rhel ] && PWF="$(readlink -f /etc/pam.d/system-auth)"
# PWS - every PAM file with a password stack that the checker reads
PWS="$PWF"; [ "$FAM" = rhel ] && PWS="$PWF $(readlink -f /etc/pam.d/password-auth)"
# crack_args ARGS - pam_cracklib with ARGS in place of each pam_pwquality line of every password stack
crack_args() { for f in $PWS; do sed -i -E "s/^(password[[:space:]].*)pam_pwquality\.so.*/\1pam_cracklib.so $1/" "$f"; done; }
# pwq_dir - the complexity values of pwquality.conf (fixtures/harden.sh) moved into pwquality.conf.d
pwq_dir() {
  mkdir -p /etc/security/pwquality.conf.d
  grep -v enforce_for_root /etc/security/pwquality.conf > /etc/security/pwquality.conf.d/50-posture.conf
  echo '# settings in pwquality.conf.d' > /etc/security/pwquality.conf
}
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
  pwq-dir) pwq_dir ;;
  pwq-root) for f in $PWS; do sed -i -E '/pam_pwquality\.so/ s/[[:space:]]+enforce_for_root//' "$f"; done ;;
  pwq-unknown)
    pwq_dir
    for t in rpm dpkg-query; do
      p="$(command -v "$t")" || continue
      printf '#!/bin/sh\ncase "$*" in *libpwquality*) exit 1 ;; esac\nexec %s "$@"\n' "$p" > "/usr/local/bin/$t"; chmod 755 "/usr/local/bin/$t"
    done ;;
  pwq-abort) mkdir -p /etc/security/pwquality.conf.d; echo 'palindrome = 1' > /etc/security/pwquality.conf.d/00-legacy.conf ;;
  pwq-junk) sed -i 's/^dcredit.*/dcredit = -1x/' /etc/security/pwquality.conf ;;
  pwq-enforcing) echo 'enforcing = 0' >> /etc/security/pwquality.conf ;;
  pwq-mixed) [ "$FAM" = rhel ] || exit 2
    sed -i -E 's/^(password[[:space:]].*pam_pwquality\.so).*/\1 minlen=6 dcredit=0 ucredit=0 lcredit=0 ocredit=0 enforce_for_root/' "$(readlink -f /etc/pam.d/password-auth)" ;;
  pwq-cont) for f in $PWS; do sed -i -E '/^password[[:space:]].*pam_pwquality\.so/ s/$/ \\\n    minlen=6 dcredit=0 ucredit=0 lcredit=0 ocredit=0/' "$f"; done ;;
  pwq-optional) for f in $PWS; do sed -i -E '/^password[[:space:]].*pam_pwquality\.so/ s/requisite/optional/; /^password[[:space:]].*pam_unix\.so/ s/[[:space:]]use_authtok//' "$f"; grep -q '^password[[:space:]]*optional[[:space:]]*pam_pwquality' "$f" || exit 1; done ;;
  pwq-bracket) for f in $PWS; do sed -i -E '/^password[[:space:]].*pam_pwquality\.so/ s/$/ [minlen=4] [dcredit=0]/' "$f"; done ;;
  crack) for f in $PWS; do sed -i 's/pam_pwquality\.so/pam_cracklib.so/' "$f"; done ;;
  crack-root) crack_args 'retry=3 minlen=8 dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1' ;;
  crack-args) crack_args 'retry=3 minlen=8 dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1 enforce_for_root' ;;
  crack-mixed) [ "$FAM" = rhel ] || exit 2; sed -i 's/pam_pwquality\.so/pam_cracklib.so/' "$(readlink -f /etc/pam.d/password-auth)" ;;
  utmp-member) sed -i -E 's/^(utmp:[^:]*:[0-9]+:)$/\1tester/' /etc/group; grep -q '^utmp:.*:tester$' /etc/group || exit 1 ;;
  utmp-dup) echo 'utmp:x:4243:tester' >> /etc/group; chgrp 4243 /var/log/wtmp ;;
  utmp-acl)
    if command -v setfacl >/dev/null 2>&1; then setfacl -m u:tester:rw /var/log/wtmp || exit 1
    else
      # setxattr(2) (188 on x86_64) of system.posix_acl_access: version 2, then user::rw-, user:tester:rw-,
      # group::rw-, mask::rw-, other::r-- (tag, permissions, id; -1 for the entries without an id)
      [ "$(uname -m)" = x86_64 ] || exit 1
      perl -e 'my $u = getpwnam("tester"); defined $u or exit 1; my $n = 0xffffffff;
        my $v = pack("V", 2) . pack("vvV", 1, 6, $n) . pack("vvV", 2, 6, $u) . pack("vvV", 4, 6, $n) . pack("vvV", 16, 6, $n) . pack("vvV", 32, 4, $n);
        my ($p, $x) = ("/var/log/wtmp", "system.posix_acl_access"); syscall(188, $p, $x, $v, length($v), 0) == 0 or exit 1' || exit 1
    fi ;;
  utmp-nss) s=hesiod; [ "$FAM" = rhel ] && s=myhostname; sed -i -E "s/^(group:.*)\$/\\1 $s/" /etc/nsswitch.conf; grep -q "^group:.* $s\$" /etc/nsswitch.conf || exit 1 ;;
  ssh-lport|ssh-idle)
    p=2222; [ "$1" = ssh-idle ] && p=2223
    sed -i '1i Port 22\nPort 2222' /etc/ssh/sshd_config
    printf 'Match LocalPort %s\n    PasswordAuthentication yes\n' "$p" >> /etc/ssh/sshd_config
    sshd_ok || exit 1 ;;
  ssh-cmdport)
    sed -i '/^[[:space:]]*[Pp]ort[[:space:]]/d' /etc/ssh/sshd_config
    printf 'Match LocalPort 2222\n    PasswordAuthentication yes\n' >> /etc/ssh/sshd_config
    sshd_ok || exit 1; /usr/sbin/sshd -p 2222 || exit 1 ;;
  home-links)
    mkdir -p /root/posture-private && chmod 700 /root/posture-private
    printf -- '-----%s CERTIFICATE-----\nQUJD\n-----%s CERTIFICATE-----\n' BEGIN END > /root/posture-private/only.pem
    chmod 644 /root/posture-private/only.pem
    ln -sfn /root/posture-private/only.pem /home/tester/.ssh/probe.pem && chown -h tester:tester /home/tester/.ssh/probe.pem
    echo 'umask 027' > /root/posture-private/env.sh && chmod 644 /root/posture-private/env.sh
    rm -f /home/tester/.bashrc && ln -s /root/posture-private/env.sh /home/tester/.bashrc && chown -h tester:tester /home/tester/.bashrc ;;
  home-dir-link)
    mkdir -p /root/posture-private/kube && chmod 700 /root/posture-private /root/posture-private/kube
    echo 'apiVersion: v1' > /root/posture-private/kube/config && chmod 600 /root/posture-private/kube/config
    rm -rf /home/tester/.kube && ln -s /root/posture-private/kube /home/tester/.kube && chown -h tester:tester /home/tester/.kube ;;
  *) echo "usage: effective.sh order|forms|cond|upg|pwq-dir|pwq-root|pwq-unknown|crack|crack-root|crack-args|crack-mixed|utmp-member|utmp-dup|utmp-acl|utmp-nss|pwq-abort|pwq-junk|pwq-enforcing|pwq-mixed|pwq-cont|pwq-optional|pwq-bracket|home-links|home-dir-link|ssh-lport|ssh-idle|ssh-cmdport" >&2; exit 2 ;;
esac
exit 0
