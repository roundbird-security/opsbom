#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Test fixture: make a throwaway container insecure so that each targeted item turns FAIL/MANUAL.
# Runs only inside a test container (refuses to run elsewhere). Planted secrets must never
# appear in checker output: PLANTED.MD5.HASH, PLANTEDSHADOWHASH, S3cretCommunity99!, PLANTEDKEYMATERIAL,
# PLANTEDRSYSLOGPW, PLANTEDGROUPHASH, PLANTEDBEARERTOKEN, PLANTEDURLPW (the FORBID list of tests/run-tests.sh).
# Run as root by tests/run-tests.sh with docker exec; the comment of each block names the items it targets and
# expect/weak.expect holds the expected results. Exit: 0 applied, 1 refused.
set -u
[ -f /.dockerenv ] || { echo "refusing: not a test container" >&2; exit 1; }
FAM=rhel; command -v apt-get >/dev/null 2>&1 && FAM=debian
# fake NAME - a copy of sleep started as NAME, so that a process of that name runs
fake() { cp "$(command -v sleep)" "/usr/local/sbin/$1"; setsid "/usr/local/sbin/$1" 3600 </dev/null >/dev/null 2>&1 & }

# accounts (U-04 U-05 U-07 U-10 U-11 U-13 U-32 X-01)
useradd -o -u 0 -g 0 -M -s /bin/bash toor
useradd -m -s /bin/bash alice
useradd -M -s /bin/bash -o -u "$(id -u alice)" alice2
usermod -s /bin/bash daemon
usermod -s /bin/sh lp 2>/dev/null || useradd -M -s /bin/sh lp
useradd -M -d /home/ghost -s /bin/bash ghost
useradd -M -s /sbin/nologin legacy
sed -i 's/^legacy:x:/legacy:$1$ab$PLANTED.MD5.HASH:/' /etc/passwd
usermod -p '$1$salt$PLANTEDSHADOWHASH0000000' alice
groupadd docker && usermod -aG docker alice
# a group password in /etc/group (U-08 X-01 record name, gid and members only)
sed -i 's/^docker:x:/docker:PLANTEDGROUPHASH:/' /etc/group
sed -i 's/^ENCRYPT_METHOD.*/ENCRYPT_METHOD MD5/' /etc/login.defs
grep -q '^ENCRYPT_METHOD' /etc/login.defs || echo 'ENCRYPT_METHOD MD5' >> /etc/login.defs

# environment (U-14 U-30)
echo 'PATH=.:$PATH' >> /etc/profile
echo 'umask 002' >> /etc/profile

# files (U-15 U-16 U-17 U-18 U-19 U-22 U-23 U-24 U-25 U-26 U-27 U-29 U-31 U-33 X-04)
chmod 666 /etc/passwd /etc/hosts
[ -e /etc/services ] || echo 'ssh 22/tcp' > /etc/services
chmod 666 /etc/services
chmod 644 /etc/shadow
touch /opt/orphan && chown 4242:4242 /opt/orphan
# a path of 3-byte characters placed so that the 300-byte evidence limit falls inside one character (U-15)
K="$(printf '\355\225\234%.0s' $(seq 1 79))"
mkdir -p "/opt/a$K" && touch "/opt/a$K/${K}x" && chown -R 4242:4242 "/opt/a$K"
echo x > /etc/ww.conf && chmod 666 /etc/ww.conf
# a name with backslashes (JSON escaping, U-25) and names with a newline (one evidence line per name, U-25 U-33)
touch '/etc/ww\back\slash.conf' && chmod 666 '/etc/ww\back\slash.conf'
touch "/etc/ww"$'\n'"INJECTED2.conf" && chmod 666 "/etc/ww"$'\n'"INJECTED2.conf"
touch "/tmp/.posture"$'\n'"INJECTEDLINE"
echo '+' > /etc/hosts.equiv && chmod 644 /etc/hosts.equiv
echo 'host' > /etc/hosts.lpd && chmod 644 /etc/hosts.lpd
touch /tmp/.hidden_payload
touch /dev/notadevice
cp "$(command -v sleep)" /usr/local/bin/posture-suid && chmod 4755 /usr/local/bin/posture-suid
mkdir -p /etc/init.d && printf '#!/bin/sh\n' > /etc/init.d/weakinit && chmod 777 /etc/init.d/weakinit
chmod o+w /home/alice/.bashrc /home/alice
mkdir -p /home/alice/.ssh && echo 'PLANTEDKEYMATERIAL' > /home/alice/.ssh/id_rsa && chmod 644 /home/alice/.ssh/id_rsa
chmod 644 /etc/sudoers
# FIFOs in a home directory are not opened (U-14 U-27 would block on them)
mkfifo /home/alice/.kshrc /home/alice/.rhosts

# ssh (U-01 X-03 X-05)
ssh-keygen -A >/dev/null 2>&1
sed -i '1i PermitRootLogin yes\nPasswordAuthentication yes' /etc/ssh/sshd_config
mkdir -p /run/sshd && /usr/sbin/sshd

# ftp (U-35 U-53 U-54 U-55 U-56 U-57)
VS=/etc/vsftpd.conf; [ "$FAM" = rhel ] && VS=/etc/vsftpd/vsftpd.conf
sed -i '/^anonymous_enable/d;/^ftpd_banner/d;/^ssl_enable/d;/^userlist_enable/d;/^tcp_wrappers/d' "$VS"
echo 'anonymous_enable=YES' >> "$VS"
for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd/user_list; do [ -f "$f" ] && sed -i '/^root$/d' "$f"; done
id ftp >/dev/null 2>&1 && usermod -s /bin/bash ftp || useradd -M -s /bin/bash ftp
mkdir -p /var/run/vsftpd/empty; (setsid /usr/sbin/vsftpd "$VS" </dev/null >/dev/null 2>&1 &)

# snmp (U-58 U-59 U-60 U-61)
mkdir -p /etc/snmp
printf 'rocommunity public\nrwcommunity S3cretCommunity99!\n' > /etc/snmp/snmpd.conf
/usr/sbin/snmpd -LS0-6d -c /etc/snmp/snmpd.conf -p /run/snmpd.pid >/dev/null 2>&1 || true

# NFS without a server process (U-39 U-40) and legacy services (U-34 U-36 U-38 U-41 U-42 U-43 U-44 U-52)
printf '/srv/share *(rw,no_root_squash,anonuid=1000)\n/srv/two 10.20.30.40(rw)\n' > /etc/exports
fake nfsd; fake in.telnetd; fake fingerd; fake in.rshd; fake rpc.rstatd; fake ypbind; fake in.tftpd; fake automount; fake xinetd
mkdir -p /etc/xinetd.d && printf 'service echo\n{\n  disable = no\n}\n' > /etc/xinetd.d/echo

# mail and DNS (debian test image only)
if [ "$FAM" = debian ] && command -v postconf >/dev/null 2>&1; then
  postconf -e disable_vrfy_command=no; postfix start >/dev/null 2>&1 || true
fi
if [ "$FAM" = debian ] && [ -x /usr/sbin/named ]; then mkdir -p /run/named && chown bind /run/named; /usr/sbin/named -u bind >/dev/null 2>&1 || true; fi

# logging: rules that carry database credentials (U-66 must not record them), also on continuation lines
mkdir -p /etc/rsyslog.d
printf '%s\n' 'auth.* action(type="omelasticsearch" server="dbhost"' '  uid="rsyslog" pwd="two PLANTEDRSYSLOGPW"' \
  '  httpheadervalue="Bearer PLANTEDBEARERTOKEN")' 'local1.* action(type="omfwd"' '  target="https://svcacct:PLANTEDURLPW@logs.posture.test")' \
  > /etc/rsyslog.d/00-posture-multiline.conf
printf '%s\n' '*.* :ommysql:dbhost,Syslog,rsyslog,PLANTEDRSYSLOGPW' \
  'auth.* action(type="ompgsql" server="dbhost" db="Syslog" uid="rsyslog" pwd="PLANTEDRSYSLOGPW")' > /etc/rsyslog.d/90-posture-test.conf
command -v rsyslogd >/dev/null 2>&1 && { rsyslogd >/dev/null 2>&1 || true; }

# container runtime API on TCP without TLS, "hosts" written over several lines (X-02)
fake dockerd
mkdir -p /etc/docker && printf '{\n  "hosts": [\n    "unix:///var/run/docker.sock",\n    "tcp://0.0.0.0:2376"\n  ]\n}\n' > /etc/docker/daemon.json
# a configuration file name with & and | is recorded as it is (U-65)
mkdir -p /etc/systemd/timesyncd.conf.d && echo 'NTP=ntp.posture.test' > '/etc/systemd/timesyncd.conf.d/a&b|c.conf'
# OS version with a control character, not in the support table; update simulation unavailable, fresh lists (U-64)
sed -i 's/^VERSION_ID="\{0,1\}\([^"]*\)"\{0,1\}$/VERSION_ID="\1\x1b"/' "$(readlink -f /etc/os-release)"
if [ "$FAM" = debian ]; then printf '#!/bin/sh\nexit 0\n' > /usr/local/sbin/apt-get && chmod 755 /usr/local/sbin/apt-get; touch /var/lib/apt/lists/*Release 2>/dev/null; fi
sleep 2
exit 0
