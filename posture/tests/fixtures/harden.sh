#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Test fixture: configure a throwaway container so that the targeted items turn PASS.
# Runs only inside a test container (refuses to run elsewhere: /.dockerenv missing). Not a hardening guide for
# real hosts. Run as root by tests/run-tests.sh with docker exec; the comment of each block names the items it
# targets and expect/harden.expect holds the expected results. Exit: 0 applied, 1 refused.
set -u
[ -f /.dockerenv ] || { echo "refusing: not a test container" >&2; exit 1; }
FAM=rhel; command -v apt-get >/dev/null 2>&1 && FAM=debian
WARN='Authorized users only. All activity is monitored and unauthorized access is prohibited.'

# login banners and SSH (U-01 U-62 X-03)
for f in /etc/issue /etc/issue.net /etc/motd; do echo "$WARN" > "$f"; done
ssh-keygen -A >/dev/null 2>&1
sed -i '1i PermitRootLogin no\nPasswordAuthentication no\nBanner /etc/issue.net' /etc/ssh/sshd_config
mkdir -p /run/sshd && /usr/sbin/sshd

# password policy, lockout, hashing (U-02 U-03 U-13)
mkdir -p /etc/security
printf 'minlen = 8\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\nenforce_for_root\n' > /etc/security/pwquality.conf
sed -i -e 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' -e 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/' -e 's/^ENCRYPT_METHOD.*/ENCRYPT_METHOD SHA512/' /etc/login.defs
grep -q '^ENCRYPT_METHOD' /etc/login.defs || echo 'ENCRYPT_METHOD SHA512' >> /etc/login.defs
if [ "$FAM" = debian ]; then
  PW=/etc/pam.d/common-password; AU=/etc/pam.d/common-auth
  grep -q pam_pwquality "$PW" || sed -i '1i password requisite pam_pwquality.so retry=3' "$PW"
else
  PW=/etc/pam.d/system-auth; AU=/etc/pam.d/system-auth
  PW="$(readlink -f "$PW")"; AU="$PW"
  grep -q pam_pwquality "$PW" || sed -i '1i password requisite pam_pwquality.so retry=3' "$PW"
fi
sed -i '1i password required pam_pwhistory.so remember=4 use_authtok' "$PW"
# enforce_for_root also as an argument of every password stack: libpwquality before 1.4.2 does not apply it from
# pwquality.conf (fixtures/effective.sh pwq-root removes the argument)
sed -i -E '/^password[[:space:]].*pam_pwquality\.so/ s/$/ enforce_for_root/' "$PW"
[ "$FAM" = rhel ] && sed -i -E '/^password[[:space:]].*pam_pwquality\.so/ s/$/ enforce_for_root/' "$(readlink -f /etc/pam.d/password-auth)"
sed -i '1i auth required pam_faillock.so preauth silent deny=5 unlock_time=120' "$AU"

# su, session timeout, umask (U-06 U-12 U-30)
sed -i 's/^#[[:space:]]*\(auth[[:space:]]\+required[[:space:]]\+pam_wheel.so\).*/\1 use_uid/' /etc/pam.d/su
grep -q '^auth[[:space:]]\+required[[:space:]]\+pam_wheel.so' /etc/pam.d/su || sed -i '1a auth required pam_wheel.so use_uid' /etc/pam.d/su
echo 'TMOUT=600; readonly TMOUT; export TMOUT' > /etc/profile.d/tmout.sh
for f in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/csh.cshrc /etc/csh.login; do [ -f "$f" ] && sed -i 's/umask[[:space:]]\+00[0-2]/umask 027/' "$f"; done
echo 'umask 027' >> /etc/profile
sed -i 's/^UMASK.*/UMASK 027/' /etc/login.defs
# pam_umask of Debian and Ubuntu reads USERGROUPS_ENAB: yes would give accounts with a user-private group the group bits
# of the owner (027 -> 007) in every session, also in those that do not read /etc/profile. USERGROUPS_ENAB no removes
# that on Ubuntu 20.04, 22.04 and 24.04; the umask= option of pam_umask does so on 20.04 and 22.04 only, and the
# nousergroups option does not (U-30 remedy note)
sed -i 's/^USERGROUPS_ENAB.*/USERGROUPS_ENAB no/' /etc/login.defs

# files (U-18 U-21 U-37 U-67); U-23 stays PASS because every SUID/SGID file belongs to a package
chmod 400 /etc/shadow
for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do [ -f "$f" ] && chmod 640 "$f"; done
for f in /usr/bin/crontab /usr/bin/at; do [ -f "$f" ] && chmod 750 "$f"; done
for f in /etc/crontab /etc/cron.d/* /etc/cron.allow /etc/cron.deny; do [ -f "$f" ] && chmod 640 "$f"; done

# ufw configuration with a source address rule but no loaded ruleset (U-28 MANUAL: configuration files alone are not enough)
mkdir -p /etc/ufw && echo 'ENABLED=yes' > /etc/ufw/ufw.conf
printf '*filter\n-A ufw-user-input -p tcp --dport 22 -s 10.0.0.0/8 -j ACCEPT\nCOMMIT\n' > /etc/ufw/user.rules && chmod 640 /etc/ufw/user.rules

# ftp (U-35 U-53 U-54 U-56 U-57)
VS=/etc/vsftpd.conf; [ "$FAM" = rhel ] && VS=/etc/vsftpd/vsftpd.conf
sed -i '/^anonymous_enable/d;/^ftpd_banner/d;/^ssl_enable/d;/^userlist_enable/d;/^userlist_deny/d' "$VS"
printf 'anonymous_enable=NO\nftpd_banner=%s\nssl_enable=YES\nuserlist_enable=YES\nuserlist_deny=NO\n' "$WARN" >> "$VS"
for f in /etc/ftpusers /etc/vsftpd/ftpusers; do [ -f "$f" ] && { grep -qx root "$f" || echo root >> "$f"; }; done
[ -e /etc/ftpusers ] || [ -e /etc/vsftpd/ftpusers ] || echo root > /etc/ftpusers
for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd/user_list /etc/vsftpd.user_list; do [ -f "$f" ] && chmod 640 "$f"; done
id ftp >/dev/null 2>&1 && usermod -s /sbin/nologin ftp
# enabled the way systemctl enable would (rpm presets leave vsftpd disabled)
for u in /lib/systemd/system/vsftpd.service /usr/lib/systemd/system/vsftpd.service; do
  [ -f "$u" ] && { mkdir -p /etc/systemd/system/multi-user.target.wants; ln -sf "$u" /etc/systemd/system/multi-user.target.wants/vsftpd.service; break; }
done

# snmp v3 only (U-59; U-58 stays FAIL while it runs; U-60 and U-61 MANUAL)
mkdir -p /etc/snmp
printf 'rouser hxreader authpriv\n' > /etc/snmp/snmpd.conf && chmod 600 /etc/snmp/snmpd.conf   # unreadable for the non-root run
/usr/sbin/snmpd -LS0-6d -c /etc/snmp/snmpd.conf -p /run/snmpd.pid >/dev/null 2>&1 || true

# mail and DNS (debian test image only; U-46 U-47 U-48 U-50 U-51 U-62)
if [ "$FAM" = debian ] && command -v postconf >/dev/null 2>&1; then
  postconf -e disable_vrfy_command=yes 'smtpd_banner=$myhostname ESMTP Authorized use only'
  chmod o-x /usr/sbin/postsuper
  postfix start >/dev/null 2>&1 || true
fi
if [ "$FAM" = debian ] && [ -x /usr/sbin/named ]; then
  cat > /etc/bind/named.conf.options <<'EOF'
options {
  directory "/var/cache/bind";
  allow-transfer { none; };
  allow-update { none; };
  version "Authorized use only";
  listen-on-v6 { any; };
};
EOF
  chmod 640 /etc/bind/named.conf   # root:bind, unreadable for the non-root run
  mkdir -p /run/named && chown bind /run/named; /usr/sbin/named -u bind >/dev/null 2>&1 || true
fi

# container runtime API on TCP with client verification, "hosts" over several lines (X-02)
cp "$(command -v sleep)" /usr/local/sbin/dockerd && (setsid /usr/local/sbin/dockerd 3600 </dev/null >/dev/null 2>&1 &)
mkdir -p /etc/docker && printf '{\n  "hosts": [\n    "unix:///var/run/docker.sock",\n    "tcp://0.0.0.0:2376"\n  ],\n  "tlsverify": true\n}\n' > /etc/docker/daemon.json
# a system account with an empty home field and no login shell (U-11 U-32: the fields must not shift)
echo "pthome:x:850:850:::$(command -v nologin)" >> /etc/passwd

command -v rsyslogd >/dev/null 2>&1 && { rsyslogd >/dev/null 2>&1 || true; }
sleep 2
# after the daemons have created their log files
find /var/log -maxdepth 2 -type f -exec chown root {} \; -exec chmod u-x,go-wx {} \;
# wtmp, btmp and lastlog as Ubuntu and RHEL ship them, and rotated copies as logrotate leaves them: writable by the
# group utmp (U-67)
for f in wtmp:664 btmp:660 lastlog:664 wtmp.1:664 btmp-20261101.gz:660; do touch "/var/log/${f%:*}" && chgrp utmp "/var/log/${f%:*}" && chmod "${f#*:}" "/var/log/${f%:*}"; done
# a certificate file in a home directory, readable by others: public, not a private key (X-04)
mkdir -p /home/tester/.ssh && printf -- '-----%s CERTIFICATE-----\nQUJD\n-----%s CERTIFICATE-----\n' BEGIN END > /home/tester/.ssh/ca.pem
chmod 700 /home/tester/.ssh && chmod 644 /home/tester/.ssh/ca.pem && chown -R tester:tester /home/tester/.ssh
exit 0
