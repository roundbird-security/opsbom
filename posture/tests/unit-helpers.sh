#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Unit cases for helper functions of posture_check.sh, taken from the checker and run here on sample input:
# container cgroups, port owners and unlisted owners, bounded glob expansion, sshd Include order and its bounds, sshd
# Match blocks and their criteria for root (sshd patterns), redaction of logging rules, conf() on FIFOs and large
# files, firewall rule parsing (U-28), the reading of bash start-up statements and files (U-12, U-30: conditions,
# negation, repeated sourcing, bounds on hostile input), rsyslog includes and selector lists and syslog-ng log paths
# (U-66), the evidence limit of results.json, PAM lines joined and split as Linux-PAM does and the controls that keep a
# rejected password rejected (U-02), the reading of pwquality files and the libpwquality versions that apply them
# (U-02), the modes of /var/log files with the group utmp, their ACLs and the NSS sources (U-67), PEM files with
# certificates only (X-04), the single checked open of files in home directories (read_own) and the kill of its own dd
# only, credential directories entered once (pin_dir, X-04), a .rhosts replaced by a link after its check (U-27), home
# and .ssh directories that cannot be entered or listed (X-04, U-24).
# Usage: bash tests/unit-helpers.sh   (POSTURE_CHECK_SH=FILE tests another copy of the checker; needs bash, awk,
# mkfifo and timeout, no docker). Prints one FAIL line per failed case; exit 0 when every case passes, 1 otherwise.
# shellcheck disable=SC2034  # variables are read by the functions taken from the checker
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${POSTURE_CHECK_SH:-$HERE/../posture_check.sh}"
T="$(mktemp -d -t posture-unit.XXXXXX)"; trap 'rm -rf "$T"' EXIT
# fn NAME - definition of NAME from the checker (one-line or up to the closing brace at column 0)
fn() { awk -v n="$1() {" 'index($0, n) == 1 { print; if ($0 ~ /}[[:space:]]*$/) exit; p = 1; next } p { print; if ($0 ~ /^}/) exit }' "$SRC"; }
for f in container_cgroup port_owner listen_ports port_open procs proc_running unit_state benign_owner svc_on svc_unsure \
         none_found none_na res redact join_stmts conf sshd_conf_lines sshd_conf_value ipt_input_eval nft_input_eval \
         fw_zone_accept_src jstr ev_json sshd_match_lines sshd_plist sshd_match_root sh_stmts rs_auth ng_auth \
         sys_path glob_list sshd_lines sshd_walk sh_read sh_comb sh_cut sh_walk rs_stream rs_walk; do
  d="$(fn "$f")"; [ -n "$d" ] || { echo "FAIL function $f not found in the checker"; exit 1; }
  eval "$d"
done
fail=0
ok() { [ "$2" = "$3" ] || { echo "FAIL $1: got [$2], want [$3]"; fail=1; }; }

# container_cgroup: container scopes are left out of the process snapshot, the runtime's own services are not
while IFS='|' read -r cg want; do
  if container_cgroup "$cg"; then got=container; else got=host; fi
  ok "cgroup $cg" "$got" "$want"
done <<'CASES'
0::/system.slice/docker.service|host
0::/system.slice/containerd.service|host
0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope|container
12:pids:/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|container
0::/machine.slice/libpod-0123abcd.scope/container|container
0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-0123.scope|container
0::/system.slice/cri-containerd-abcd.scope|container
0::/lxc/web1|container
0::/lxc.payload.web1|container
0::/user.slice/user-1000.slice/session-3.scope|host
0::/init.scope|host
CASES

# port_owner and svc_on: docker-proxy counts as a container process; an unlisted owner leaves the service undecided
WORK_DIR="$T"; HAS_SYSTEMD=0; EV_FILE="$T/ev"; : > "$EV_FILE"
ev() { printf '%s\n' "$@" >> "$EV_FILE"; }
printf 'tcp 8080 any 101\ntcp 22 any 102\ntcp 514 any 103\ntcp 23 any 104\n' > "$T/ports.txt"
printf '101 41\n102 42\n103 43\n104 44\n' > "$T/sockowners.txt"
printf '41\tdocker-proxy\t\n42\tdropbear\t\n43\trsyslogd\t\n44\tin.telnetd\t\n' > "$T/procs.tsv"
ok "port_owner docker-proxy" "$(port_owner tcp 8080)" container
ok "port_owner dropbear" "$(port_owner tcp 22)" dropbear
SVC_OTHER=0; SVC_UNCERTAIN=0; R_STATUS=""
svc_on "" "" "tcp/8080"; ok "svc_on any process, container port" "$?" 1
svc_on "" "sshd" "tcp/22"; ok "svc_on sshd, dropbear on 22" "$?/$SVC_OTHER" "1/1"
none_found "No SSH"; ok "none_found with an unlisted owner" "$R_STATUS" MANUAL
grep -q 'listening tcp/22 by dropbear' "$EV_FILE" || { echo "FAIL evidence names port and owner"; fail=1; }
SVC_OTHER=0; R_STATUS=""
svc_on "" "in.rshd" "tcp/514"; ok "svc_on rsyslogd on tcp/514" "$?/$SVC_OTHER" "1/0"
none_found "No rsh"; ok "none_found with a benign owner" "$R_STATUS" PASS
SVC_OTHER=0; R_STATUS=""
svc_on "" "in.telnetd telnetd" "tcp/23"; ok "svc_on listed owner" "$?/$SVC_OTHER" "0/0"
none_na "No FTP"; ok "none_na without an open port" "$R_STATUS" NA

# sshd fallback parser: an Include at the top is read where it stands, so its first value wins
mkdir -p "$T/ssh/d"
printf 'PasswordAuthentication yes\nPermitRootLogin no\n' > "$T/ssh/d/10-top.conf"
printf 'Include %s/ssh/d/*.conf\nPasswordAuthentication no\nPermitEmptyPasswords no\nMatch User x\nPermitEmptyPasswords yes\n' "$T" > "$T/ssh/sshd_config"
ok "sshd Include at the top" "$(sshd_conf_value "$T/ssh/sshd_config" passwordauthentication)" yes
ok "sshd main file value" "$(sshd_conf_value "$T/ssh/sshd_config" permitemptypasswords)" no
printf 'PasswordAuthentication no\nInclude %s/ssh/d/*.conf\n' "$T" > "$T/ssh/sshd_config2"
ok "sshd Include after the value" "$(sshd_conf_value "$T/ssh/sshd_config2" passwordauthentication)" no
printf 'Include %s/ssh/loop.conf\nUseDNS no\n' "$T" > "$T/ssh/loop.conf"
ok "sshd Include loop is bounded" "$(timeout 20 bash -c "$(fn sys_path); $(fn glob_list); $(fn sshd_lines); $(fn sshd_walk); $(fn sshd_conf_lines); $(fn sshd_conf_value); sshd_conf_value '$T/ssh/loop.conf' usedns")" no
# a fan-out of Include lines that name each other ends: each file is read once per Match block, 64 files at most
mkdir -p "$T/ssh/fan"
for i in 1 2 3 4 5; do printf 'Include %s/ssh/fan/*.conf\nMatch User u%s\n  Banner none\n' "$T" "$i" > "$T/ssh/fan/$i.conf"; done
printf 'Include %s/ssh/fan/*.conf\n' "$T" > "$T/ssh/fan_config"
got="$(timeout 20 bash -c "$(fn sys_path); $(fn glob_list); $(fn sshd_lines); $(fn sshd_walk); sshd_lines '$T/ssh/fan_config' | wc -l")"
ok "sshd Include fan-out is read once per Match block" "$got" 5
# more than 64 files, or a path under /proc, give a record that the Include was not read
mkdir -p "$T/ssh/many"; for i in $(seq 1 70); do printf 'Match User u%s\nPermitRootLogin yes\n' "$i" > "$T/ssh/many/$i.conf"; done
printf 'PermitRootLogin no\nInclude %s/ssh/many/*.conf\nInclude /proc/self/environ\n' "$T" > "$T/ssh/many_config"
ok "sshd Include of 70 files and of /proc" "$(sshd_match_lines "$T/ssh/many_config" | cut -f2- | tr '\t\n' '|;')" \
  "2|!|Include names more than 64 files;3|!|Include names a path under /proc, /sys or /dev;"

# sshd Match blocks: lines inside a Match block with its criteria, also from a file included inside the block; a Match
# block of an included file ends with that file
printf 'PermitRootLogin no\nMatch Address 192.0.2.0/24\nInclude %s/ssh/m1.conf\n' "$T" > "$T/ssh/match_config"
printf 'PermitRootLogin yes\nMatch User alice\nBanner none\n' > "$T/ssh/m1.conf"
ok "sshd Match lines" "$(sshd_match_lines "$T/ssh/match_config" | cut -f2-4 | tr '\t\n' '|;')" "1|Address 192.0.2.0/24|PermitRootLogin yes;3|User alice|Banner none;"
printf 'Include %s/ssh/m2.conf\nBanner /etc/issue.net\n' "$T" > "$T/ssh/match_config2"
printf 'Match User bob\nBanner none\n' > "$T/ssh/m2.conf"
ok "sshd Match block ends with its included file" "$(sshd_match_lines "$T/ssh/match_config2" | cut -f3,4 | tr '\t\n' '|;')" "User bob|Banner none;"
while IFS='|' read -r crit want; do ok "sshd Match for root: $crit" "$(sshd_match_root "$crit")" "$want"; done <<'CASES'
User [r]oot|no
User r*o?t|yes
User *t,!alice|yes
User root|yes
User alice|no
User *|yes
User !root,*|no
User r?ot|yes
all|yes
Address 192.0.2.0/24|some
Address !192.0.2.1|no
User root Address 192.0.2.1|some
User alice Address 192.0.2.1|no
LocalPort 2222|some
Exec /bin/true|unknown
CASES
ok "sshd Match for root: extended pattern" "$(sshd_match_root 'User @(root|x)')" no
ok "sshd Match for root: Group of gid 0" "$(sshd_match_root "Group $(awk -F: '$3 == 0 { print $1; exit }' /etc/group)")" yes
ok "sshd Match for root: Group without root" "$(sshd_match_root "Group posture-none-xyz")" no

# sh_stmts: statements of bash start-up files with the condition under which they run
while IFS='@' read -r name src want; do
  ok "start-up statements: $name" "$(printf '%b' "$src" | sh_stmts all | cut -f1,3,4 | tr '\t\n' ' ;')" "$want"
done <<'CASES'
plain and readonly@TMOUT=600; readonly TMOUT; export TMOUT\n@tmout all TMOUT=600;tmout all readonly TMOUT;tmout all export TMOUT;
uid condition in an && list@[ $UID -gt 199 ] && umask 002\n@umask some 002;
user-private group if and else@if [ $UID -gt 199 ] && [ "`id -gn`" = "`id -un`" ]; then\n  umask 002\nelse\n  umask 022\nfi\n@umask some 002;umask some 022;
condition not decided on one line@if [ -n "$SSH_CONNECTION" ]; then umask 007; fi\n@umask maybe 007;
start-up guard@if [ "${PS1-}" ]; then\n  if [ -n "${BASH_VERSION-}" ]; then TMOUT=300; fi\nfi\n@tmout all TMOUT=300;
function body@f() { umask 002; }\nfunction g {\n  umask 002\n}\n@umask maybe 002;umask maybe 002;
subshell and pipeline@( umask 002 )\necho x | umask 002\n@
here-document and quotes@cat <<-EOF\n\tumask 002\n\tEOF\necho "umask 002" # umask 002\numask 027\n@umask all 027;
case branch@case $TERM in\n  xterm*|vte*) umask 002 ;;\nesac\n@umask maybe 002;
conditional and plain return@[ -z "$PS1" ] && return\numask 027\nreturn\numask 002\n@umask all 027;
profile.d loop and source@for i in /etc/profile.d/*.sh /etc/profile.d/sh.local ; do\n  if [ -r "$i" ]; then . "$i"; fi\ndone\n. /etc/bash.bashrc\n@src all /etc/profile.d/*.sh /etc/profile.d/sh.local;src maybe "$i";src all /etc/bash.bashrc;
line continuation and symbolic mode@TMOUT=\\\n600\numask u=rwx,g=rwx,o=rx\n@tmout all TMOUT=600;umask all u=rwx,g=rwx,o=rx;
negated login shell guard and its else branch@TMOUT=0\nif ! shopt -q login_shell; then TMOUT=300; else umask 027; fi\n@tmout all TMOUT=0;tmout all/N TMOUT=300;umask all/L 027;
negated PS1 test and else of a PS1 test@[ -z "$PS1" ] && umask 002\nif [ -n "$PS1" ]; then :; else umask 003; fi\n[ ! -n "$PS1" ] && umask 004\n@
uid test else branch stays for some accounts@if ! [ $UID -gt 199 ]; then umask 022; else umask 002; fi\n@umask some 022;umask some 002;
escaped and wrapped umask@\\umask 002\ncommand umask 003\nbuiltin umask 004\ncommand -p umask 005\n"umask" 006\n@umask all 002;umask all 003;umask all 004;umask all 005;umask all 006;
eval and indirect forms@eval "umask 002"\nsource <(echo TMOUT=0)\n(( TMOUT = 0 ))\nprintf -v TMOUT 0\necho "umask 002"\n@dyn all eval "umask 002";dyn all source <(echo TMOUT=0);src all <(echo;dyn all (( TMOUT = 0 ));dyn all printf -v TMOUT 0;
CASES
ok "start-up statements: base of the sourcing line" "$(sh_comb some/N maybe; printf '%s' "$sh_ap")" maybe/N
ok "start-up statements: login and non-login give none" "$(sh_comb all/L all/N; printf '%s' "$sh_ap")" none
# bounds: a 1 MiB line, a quote left open over 100000 lines and 200000 statements each end with a cut record in
# little time (linear reading)
for c in 'long line@{ printf "X="; head -c 1048570 /dev/zero | tr "\\0" a; echo; }' \
         "open quote@{ printf \"X='\\n\"; yes 'umask 002' | head -n 100000; }" \
         'many statements@yes "umask 002" | head -n 200000'; do
  got="$(timeout 10 bash -c "$(fn sh_stmts); ${c#*@} | sh_stmts | tail -n 1 | cut -f1")"
  ok "start-up statements bounded: ${c%%@*}" "$got" cut
done

# sh_walk: a file sourced again contributes again where it is sourced; cycles, a FIFO, a binary file, a path under
# /proc and a glob over 64 files end in cut records (the files read by sh_walk are named by absolute paths under $T)
mkdir -p "$T/sh/d"; S="$T/sh"
printf 'TMOUT=600\n' > "$S/t.sh"; printf '. %s/t.sh\nTMOUT=0\n. %s/t.sh\n' "$S" "$S" > "$S/p"
walk() { local -a sh_cf=() sh_cv=() sh_gw=() sh_gv=(); local sh_nv=0 sh_ap=""; sh_walk "$1" all 0 "$1:0"; }
ok "sourced again contributes again" "$(walk "$S/p" | awk -F'\t' '$2 == "tmout" { printf "%s ", $5 }')" "TMOUT=600 TMOUT=0 TMOUT=600 "
printf '. %s/b.sh\n' "$S" > "$S/a.sh"; printf '. %s/a.sh\n' "$S" > "$S/b.sh"
ok "a cycle ends with a cut record" "$(timeout 20 bash -c "$(declare -f walk sh_walk sh_read sh_stmts sh_comb sh_cut sys_path glob_list); walk '$S/a.sh'" | awk -F'\t' '$2 == "cut" { print $5 }' | sort -u)" "sources nest deeper than 4 files"
mkfifo "$S/fifo"; printf '. %s/fifo\n. /bin/sh\n. /proc/self/environ\n. %s/d/*.sh\n' "$S" "$S" > "$S/h"
for i in $(seq 1 70); do : > "$S/d/$i.sh"; done
got="$(timeout 20 bash -c "$(declare -f walk sh_walk sh_read sh_stmts sh_comb sh_cut sys_path glob_list); walk '$S/h'" | awk -F'\t' '$2 == "cut" { sub(/^.*: /, "", $5); printf "%s;", $5 }')"
ok "FIFO, binary, /proc and a glob over 64 files" "$got" "not a regular file;not a text file;/proc/self/environ is under /proc, /sys or /dev;$S/d/*.sh names more than 64 files;"

# glob_list: matched one component at a time, sorted, at most MAX paths, nothing under /proc, /sys or /dev
mkdir -p "$T/gl/a1" "$T/gl/a2" "$T/gl/b1"; : > "$T/gl/a1/x.conf"; : > "$T/gl/a2/x.conf"; : > "$T/gl/a2/.h.conf"; : > "$T/gl/b1/x.conf"
ok "glob_list per component" "$(glob_list "$T/gl/a*/*.conf" 8 | sed "s#$T##" | tr '\n' ';')" "/gl/a1/x.conf;/gl/a2/x.conf;"
glob_list "$T/gl/*/*.conf" 2 >/dev/null; ok "glob_list over MAX" "$?" 2
glob_list "/proc/*/task/*/*" 64 >/dev/null; ok "glob_list under /proc" "$?" 3
ln -s /proc/self/environ "$T/gl/env"; glob_list "$T/gl/env" 64 >/dev/null; ok "glob_list through a link to /proc" "$?" 3
glob_list "gl/*" 64 >/dev/null; ok "glob_list relative" "$?" 1
ok "glob_list no match" "$(glob_list "$T/gl/none*" 64; echo "rc=$?")" "rc=0"

# rs_stream: included files where the include stands, each once; an include over 64 files is a record
mkdir -p "$T/rs/d"; R="$T/rs"
printf '$IncludeConfig %s/d/*.conf\nauthpriv.* /var/log/secure\n' "$R" > "$R/main.conf"
printf '$IncludeConfig %s/d/*.conf\nauthpriv.* stop\n' "$R" > "$R/d/1.conf"; cp "$R/d/1.conf" "$R/d/2.conf"
ok "rsyslog include order" "$(rs_stream "$R/main.conf" | awk -F'\t' '$1 == "L" { sub(/^.*\//, "", $2); printf "%s:%s ", $2, $3 }')" "main.conf:1 1.conf:1 2.conf:1 2.conf:2 1.conf:2 main.conf:2 "
ok "rsyslog stop before the rule" "$(rs_stream "$R/main.conf" | sed -n 's/^L\t//p' | rs_auth | cut -f1)" ""
mkdir -p "$R/many"; for i in $(seq 1 70); do : > "$R/many/$i.conf"; done
printf 'include(file="%s/many/*.conf" mode="optional")\n' "$R" > "$R/m.conf"
ok "rsyslog include over 64 files" "$(rs_stream "$R/m.conf" | awk -F'\t' '$1 == "M" { print $3 }')" "$R/many/*.conf names more than 64 files"

# rs_auth: a rule logs authentication messages only with authpriv (or *) or auth by name at info, not when excluded
while IFS='|' read -r rule want; do
  ok "rsyslog rule: $rule" "$(printf 'f\t1\t%s\n' "$rule" | rs_auth | cut -f1)" "$want"
done <<'CASES'
authpriv.*;authpriv.notice /var/log/secure|log
authpriv.debug;authpriv.!notice /var/log/secure|log
*.*;authpriv.none;authpriv.info /var/log/secure|log
authpriv.=notice;authpriv.!=info /var/log/secure|
authpriv.!info /var/log/secure|
auth,authpriv.* /var/log/auth.log|log
*.*;auth,authpriv.none -/var/log/syslog|
*.info;mail.none;authpriv.none;cron.none /var/log/messages|
*.emerg :omusrmsg:*|
authpriv.* action(type="omfile" file="/var/log/secure")|log
auth.info /var/log/auth.log|log
authpriv.warn /var/log/secure|
authpriv.* ~|
authpriv.* stop|
*.* /var/log/all.log|log
if $syslogfacility-text == 'authpriv' then /var/log/secure|filter
:programname, isequal, "sshd" /var/log/sshd.log|filter
CASES
# rs_auth in reading order: a stop before the rule, rule sets that nothing or an input names, an if block
rsa() { printf '%b' "$1" | awk '{ print "f\t" NR "\t" $0 }' | rs_auth | tr '\t\n' ':;'; }
ok "rsyslog stop, then the rule" "$(rsa 'authpriv.* stop\nauthpriv.* /var/log/secure\n')" ""
ok "rsyslog the rule, then & stop" "$(rsa 'authpriv.* /var/log/secure\n& stop\n')" "log:f:1;"
ok "rsyslog rule set without an input" "$(rsa 'ruleset(name="x") {\nauthpriv.* /var/log/secure\n}\n')" ""
ok "rsyslog rule set of an input" "$(rsa 'input(type="imuxsock" ruleset="x")\nruleset(name="x")\n{\nauthpriv.* /var/log/secure\n}\n')" "filter:f:4;"
ok "rsyslog rule in an if block" "$(rsa 'if $programname == "x" then {\nauthpriv.* /var/log/secure\n}\n')" "filter:f:2;"
ok "rsyslog legacy rule set" "$(rsa '$RuleSet remote\nauthpriv.* /var/log/secure\n$RuleSet RSYSLOG_DefaultRuleset\n')" ""

# ng_auth: FILE:LINE<TAB>TEXT input; local sources, facility filters, level filters
ng() { printf '%s\n' "$@" | awk '{ print "c:" NR "\t" $0 }' | ng_auth | tr '\t' ' '; }
ng_s='source s_src { system(); internal(); };'
ng_d='filter f_auth { facility(auth, authpriv); };
filter f_syslog3 { not facility(auth, authpriv, mail) and not filter(f_debug); };
log { source(s_src); filter(f_syslog3); destination(d_syslog); };'
ok "syslog-ng log path with an authpriv filter" "$(ng "$ng_s" "$ng_d" 'log { source(s_src); filter(f_auth); destination(d_auth); };')" log
ok "syslog-ng only a negated facility filter in use" "$(ng "$ng_s" "$ng_d")" ""
ok "syslog-ng inline filter" "$(ng "$ng_s" 'log { source(s_src); filter { facility(authpriv); }; destination(d); };')" log
ok "syslog-ng network source only" "$(ng 'source s_net { network(port(514)); };' 'log { source(s_net); destination(d); };')" ""
ok "syslog-ng source not defined" "$(ng 'log { source(s_x); destination(d); };')" "manual c:1"
ok "syslog-ng level without info" "$(ng "$ng_s" 'filter f_a { facility(authpriv) and level(warn..emerg); };' 'log { source(s_src); filter(f_a); destination(d); };')" ""
ok "syslog-ng level with info" "$(ng "$ng_s" 'filter f_a { facility(authpriv) and level(info..emerg); };' 'log { source(s_src); filter(f_a); destination(d); };')" log
ok "syslog-ng negated level" "$(ng "$ng_s" 'filter f_a { facility(authpriv) and not level(debug); };' 'log { source(s_src); filter(f_a); destination(d); };')" "manual c:3"

# conf: a FIFO is not opened, a large file is cut at 1 MiB
mkfifo "$T/fifo"
ok "conf on a FIFO" "$(timeout 5 bash -c "$(fn conf); conf '$T/fifo'; echo \$?")" 1
head -c 3000000 /dev/zero | tr '\0' 'a' > "$T/big"
n="$(conf "$T/big" | wc -c)"; [ "$n" -le 1048577 ] || { echo "FAIL conf read $n bytes of a 3 MB file"; fail=1; }

# redact after join_stmts: parameters on continuation lines are replaced; URL user info and bearer tokens too
got="$(printf '%s\n' 'auth.* action(type="omelasticsearch" server="h"' '  uid="u" pwd="two SECRETWORD"' '  httpheadervalue="Bearer SECRETTOKEN")' 'local0.* /var/log/x' | join_stmts | redact)"
case "$got" in *SECRET*) echo "FAIL redact multi-line action: $got"; fail=1 ;; esac
ok "join_stmts line count" "$(printf '%s\n' "$got" | wc -l)" 2
got="$(printf '%s\n' 'target "https://loguser:SECRETPW@logs.example/in" pwd="two SECRETWORDS" Authorization: Bearer SECRETTOKEN' | redact)"
case "$got" in *SECRET*) echo "FAIL redact: $got"; fail=1 ;; esac
case "$got" in *"https://<not recorded>@logs.example/in"*) ;; *) echo "FAIL redact URL user info: $got"; fail=1 ;; esac
ok "join_stmts quoted parenthesis" "$(printf '%s\n' 'a action(x=")"' 'y="1")' | join_stmts | wc -l)" 1

# U-28 parsing: accept rules with a source address count only while inbound is dropped by default
ok "iptables accept from source, policy DROP" "$(printf '%s\n' '*filter' ':INPUT DROP [0:0]' '-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT' 'COMMIT' | ipt_input_eval)" "DROP 1 1 1"
ok "iptables accept from source, policy ACCEPT" "$(printf '%s\n' ':INPUT ACCEPT [0:0]' '-A INPUT -s 10.0.0.0/8 -j ACCEPT' | ipt_input_eval)" "ACCEPT 1 0 1"
ok "iptables drop from source only" "$(printf '%s\n' ':INPUT DROP [0:0]' '-A INPUT -s 10.9.9.9/32 -j DROP' | ipt_input_eval)" "DROP 1 1 0"
ok "iptables negated source" "$(printf '%s\n' ':INPUT DROP [0:0]' '-A INPUT ! -s 10.0.0.0/8 -j ACCEPT' | ipt_input_eval)" "DROP 1 1 0"
ok "iptables final reject rule, ufw chain" "$(printf '%s\n' ':INPUT ACCEPT [0:0]' '-A INPUT -j ufw-before-input' '-A ufw-user-input -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT' '-A INPUT -j REJECT --reject-with icmp-host-prohibited' | ipt_input_eval)" "ACCEPT 2 1 1"
nft_rs() { printf '%s\n' 'table inet filter {' '	chain input {' "		type filter hook input priority filter; policy $1;" "		$2" '	}' '}'; }
ok "nft accept from source, policy drop" "$(nft_rs drop 'ip saddr 10.0.0.0/8 tcp dport 22 accept' | nft_input_eval)" "1 1 1"
ok "nft accept from source, policy accept" "$(nft_rs accept 'ip saddr 10.0.0.0/8 tcp dport 22 accept' | nft_input_eval)" "0 1 1"
ok "nft drop from source only" "$(nft_rs drop 'ip saddr 10.9.9.9 drop' | nft_input_eval)" "1 0 1"
zone() { printf '<?xml version="1.0" encoding="utf-8"?>\n<zone%s>\n  <short>z</short>\n%s\n</zone>\n' "$1" "$2"; }
fz() { if zone "$1" "$2" | fw_zone_accept_src; then echo yes; else echo no; fi; }
ok "firewalld rich rule accept" "$(fz '' '  <rule family="ipv4">
    <source address="10.0.0.0/8"/>
    <service name="ssh"/>
    <accept/>
  </rule>')" yes
ok "firewalld rich rule drop" "$(fz '' '  <rule family="ipv4"><source address="10.9.9.9"/><drop/></rule>')" no
ok "firewalld zone sources" "$(fz '' '  <source address="10.0.0.0/8"/>')" yes
ok "firewalld drop zone sources" "$(fz ' target="DROP"' '  <source address="10.9.9.9"/>')" no

# ev_json: at most EV_MAX lines and the marker, whatever the evidence file holds
EV_MAX=200; seq 1 450 | sed 's/^/line /' > "$T/evid"
got="$(ev_json "$T/evid")"
ok "ev_json entries" "$(printf '%s' "$got" | grep -o '"[^"]*"' | wc -l)" 201
case "$got" in *'"... (more lines omitted)"') ;; *) echo "FAIL ev_json marker missing"; fail=1 ;; esac
seq 1 3 > "$T/evid"; ok "ev_json short" "$(ev_json "$T/evid")" '"1", "2", "3"'

# functions of items and pack libraries below: a missing one fails its cases and the other cases still run
have() { local f d r=0; for f in "$@"; do d="$(fn "$f")"; if [ -n "$d" ]; then eval "$d"; else echo "FAIL function $f not found in the checker"; fail=1; r=1; fi; done; return "$r"; }

# U-67 (c_U-67 with find and stat answered from a table "path mode owner group [gid]" and getent from GRP and PWDS):
# wtmp, btmp and lastlog of /var/log and the rotated copies of wtmp and btmp may be writable by the group utmp (664
# at most) when its gid is the file's, it is the only entry of that gid, without members and nobody's primary group;
# another file, group, owner or mode bit still counts
GRP_STD='root:x:0:
adm:x:4:syslog
utmp:x:43:'
PWDS_STD='root:x:0:0:root:/root:/bin/bash
tester:x:1500:1500::/home/tester:/bin/bash'
u67() {
  local rows; rows="$(cat)"
  ( find() { printf '%s\n' "$rows" | awk '{ printf "%s%c", $1, 0 }'; }
    stat() { local fmt="$2" r p m o g i; r="$(printf '%s\n' "$rows" | awk -v p="$3" '$1 == p')"; [ -n "$r" ] || return 1
             read -r p m o g i <<< "$r"; [ -n "$i" ] || { i=4; [ "$g" = utmp ] && i=43; }
             fmt="${fmt//%a/$m}"; fmt="${fmt//%U/$o}"; fmt="${fmt//%g/$i}"; printf '%s\n' "${fmt//%G/$g}"; }
    getent() { case "$1:${2-}" in group:) printf '%s\n' "${GRP-$GRP_STD}" ;; passwd:) printf '%s\n' "${PWDS-$PWDS_STD}" ;;
               group:*) printf '%s\n' "${GRPN-${GRP-$GRP_STD}}" | awk -F: -v n="$2" '$1 == n' | head -n1 ;; esac; }
    acl_state() { case " ${ACLS-} " in *" $1 "*) echo acl ;; *) echo "${ACLDEF-none}" ;; esac; }
    nss_unlisted() { printf '%s' "${NSSU-}"; }
    scan_unusable() { return 1; }
    R_STATUS=""; IS_ROOT=1; WORK_DIR="$T"; c_U-67; echo "$R_STATUS" )
}
if have mode_of owner_of group_of mode_within meta esc_name nl_safe ev_lines c_U-67; then
  LOGS='/var/log/dpkg.log 644 root root
/var/log/apt/history.log 640 root root'
  while IFS='|' read -r name row want; do
    ok "U-67 $name" "$(printf '%s\n%s\n' "$LOGS" "$row" | u67)" "$want"
  done <<'CASES'
wtmp 664 group utmp|/var/log/wtmp 664 root utmp|PASS
btmp 660 group utmp|/var/log/btmp 660 root utmp|PASS
lastlog 664 group utmp|/var/log/lastlog 664 root utmp|PASS
btmp 600 group utmp|/var/log/btmp 600 root utmp|PASS
wtmp 664 group adm|/var/log/wtmp 664 root adm|FAIL
wtmp 664 group of no name|/var/log/wtmp 664 root UNKNOWN|FAIL
btmp 666 group utmp|/var/log/btmp 666 root utmp|FAIL
lastlog 674 group utmp|/var/log/lastlog 674 root utmp|FAIL
wtmp 2664 group utmp|/var/log/wtmp 2664 root utmp|FAIL
wtmp 664 owner syslog|/var/log/wtmp 664 syslog utmp|FAIL
another file 664 group utmp|/var/log/auth.log 664 root utmp|FAIL
rotated wtmp.1 664 group utmp|/var/log/wtmp.1 664 root utmp|PASS
rotated btmp.12 660 group utmp|/var/log/btmp.12 660 root utmp|PASS
rotated wtmp-20261101 664 group utmp|/var/log/wtmp-20261101 664 root utmp|PASS
rotated btmp-20261101.gz 660 group utmp|/var/log/btmp-20261101.gz 660 root utmp|PASS
rotated wtmp.1.xz 664 group utmp|/var/log/wtmp.1.xz 664 root utmp|PASS
rotated wtmp.2.bz2 664 group utmp|/var/log/wtmp.2.bz2 664 root utmp|PASS
rotated btmp.3.zst 660 group utmp|/var/log/btmp.3.zst 660 root utmp|PASS
rotated wtmp.1 664 group adm|/var/log/wtmp.1 664 root adm|FAIL
rotated btmp.1 666 group utmp|/var/log/btmp.1 666 root utmp|FAIL
rotated wtmp.1 owner syslog|/var/log/wtmp.1 664 syslog utmp|FAIL
rotated wtmp-2026110 (7 digits)|/var/log/wtmp-2026110 664 root utmp|FAIL
rotated wtmp.old|/var/log/wtmp.old 664 root utmp|FAIL
rotated wtmp.1.bak|/var/log/wtmp.1.bak 664 root utmp|FAIL
rotated wtmp.1.gz.1|/var/log/wtmp.1.gz.1 664 root utmp|FAIL
rotated wtmp. without digits|/var/log/wtmp. 664 root utmp|FAIL
rotated lastlog.1|/var/log/lastlog.1 664 root utmp|FAIL
rotated utmp.1|/var/log/utmp.1 664 root utmp|FAIL
rotated xwtmp.1|/var/log/xwtmp.1 664 root utmp|FAIL
rotated wtmp.1 one level down|/var/log/sub/wtmp.1 664 root utmp|FAIL
wtmp one level down|/var/log/sub/wtmp 664 root utmp|FAIL
CASES
  W='/var/log/wtmp 664 root utmp'
  ok "U-67 utmp with a member" "$(printf '%s\n%s\n' "$LOGS" "$W" | GRP="${GRP_STD/utmp:x:43:/utmp:x:43:tester}" u67)" FAIL
  ok "U-67 utmp gid shared with another group" "$(printf '%s\n%s\n' "$LOGS" "$W" | GRP="$GRP_STD
games:x:43:" u67)" FAIL
  ok "U-67 utmp the primary group of an account" "$(printf '%s\n%s\n' "$LOGS" "$W" | PWDS="$PWDS_STD
logger:x:1600:43::/:/bin/sh" u67)" FAIL
  ok "U-67 file gid of a second group named utmp" "$(printf '%s\n%s\n' "$LOGS" '/var/log/wtmp 664 root utmp 4243' | GRP="$GRP_STD
utmp:x:4243:tester" u67)" FAIL
  ok "U-67 no group utmp" "$(printf '%s\n%s\n' "$LOGS" "$W" | GRP='root:x:0:' u67)" FAIL
  ok "U-67 another group utmp entry later, file of the first" "$(printf '%s\n%s\n' "$LOGS" "$W" | GRP="$GRP_STD
utmp:x:4243:tester" u67)" PASS
  # an access ACL on an exempted file (any named entry can write while the mask has w), or an ACL not read
  ok "U-67 wtmp 664 group utmp with an access ACL" "$(printf '%s\n%s\n' "$LOGS" "$W" | ACLS=/var/log/wtmp u67)" FAIL
  ok "U-67 wtmp 664 group utmp, ACL not read" "$(printf '%s\n%s\n' "$LOGS" "$W" | ACLDEF=unknown u67)" FAIL
  ok "U-67 ACL on a 644 file is not read" "$(printf '%s\n%s\n' "$LOGS" "$W" | ACLS=/var/log/dpkg.log u67)" PASS
  # a member that only the lookup by name shows (a merged source), and a source that getent may not list
  ok "U-67 member of utmp in the lookup by name only" "$(printf '%s\n%s\n' "$LOGS" "$W" | GRPN="${GRP_STD/utmp:x:43:/utmp:x:43:tester}" u67)" FAIL
  ok "U-67 exemption with an unlisted source" "$(printf '%s\n%s\n' "$LOGS" "$W" | NSSU='group: sss' u67)" MANUAL
  ok "U-67 unlisted source, no exempted file" "$(printf '%s\n' "$LOGS" | NSSU='group: sss' u67)" PASS
  ok "U-67 unlisted source, another file counted" "$(printf '%s\n%s\n%s\n' "$LOGS" "$W" '/var/log/x.log 666 root root' | NSSU='group: sss' u67)" FAIL
fi

# U-67: acl_state - getfacl (named entry or mask: acl), else the character after the mode in ls -lLd; an ls message
# on stderr or a failed getfacl is unknown. nss_unlisted - sources other than files and systemd whose module is installed
if have acl_state nss_module nss_unlisted; then
  as() ( command() { [ "$1 $2" = "-v getfacl" ] && [ -n "${GF-}" ]; }
         getfacl() { [ "$GF" = fail ] && return 1; printf '%s\n' "$GF"; }
         ls() { printf '%s\n' "$LSOUT"; [ -z "${LSERR-}" ] || printf '%s\n' "$LSERR" >&2; }
         acl_state /var/log/wtmp )
  ok "acl_state getfacl named user" "$(GF=$'user::rw-\nuser:tester:rw-\ngroup::rw-\nmask::rw-\nother::r--' as)" acl
  ok "acl_state getfacl base entries only" "$(GF=$'user::rw-\ngroup::rw-\nother::r--' as)" none
  ok "acl_state getfacl named group" "$(GF=$'user::rw-\ngroup::rw-\ngroup:adm:rw-\nmask::rw-\nother::r--' as)" acl
  ok "acl_state getfacl fails" "$(GF=fail as)" unknown
  ok "acl_state ls plus" "$(LSOUT='-rw-rw-r--+ 1 root utmp 0 Jan  1 00:00 /var/log/wtmp' as)" acl
  ok "acl_state ls dot (SELinux context only)" "$(LSOUT='-rw-rw-r--. 1 root utmp 0 Jan  1 00:00 /var/log/wtmp' as)" none
  ok "acl_state ls plain" "$(LSOUT='-rw-rw-r-- 1 root utmp 0 Jan  1 00:00 /var/log/wtmp' as)" none
  ok "acl_state ls ACL read error on stderr" "$(LSOUT='-rw-rw-r-- 1 root utmp 0 Jan  1 00:00 /var/log/wtmp' LSERR='ls: /var/log/wtmp: Permission denied' as)" unknown
  ns() { printf "$1" > "$T/nsswitch"; ( nss_module() { case " $NSMOD " in *" $1 "*) return 0 ;; esac; return 1; }; nss_unlisted "$T/nsswitch" ); }
  NSMOD="sss ldap compat systemd"
  ok "nss_unlisted files only" "$(ns 'passwd: files\ngroup: files\n')" ""
  ok "nss_unlisted systemd and merge" "$(ns 'passwd:     files systemd\ngroup:      files [SUCCESS=merge] systemd\ninitgroups: files\n')" ""
  ok "nss_unlisted sss installed" "$(ns 'passwd: sss files\ngroup: sss files\n')" "passwd: sss"
  ok "nss_unlisted sss not installed" "$(NSMOD=ldap ns 'passwd: sss files\ngroup: sss files\n')" ""
  ok "nss_unlisted ldap in group" "$(ns 'passwd: files\ngroup: files ldap # comment\n')" "group: ldap"
  ok "nss_unlisted ldap in a comment" "$(ns 'passwd: files\ngroup: files # ldap\n')" ""
  ok "nss_unlisted initgroups" "$(ns 'passwd: files\ngroup: files\ninitgroups: files compat\n')" "initgroups: compat"
  ok "nss_unlisted no group line" "$(ns 'passwd: files\n')" "group: no line in $T/nsswitch"
  ok "nss_unlisted missing file" "$(nss_unlisted "$T/none")" "$T/none is not readable"
fi

# read_own: a regular file of one of the given owners, opened once without following a link and without blocking (0),
# larger than MAX (1), or not read (2): a link, a FIFO, another owner, a missing file, a directory
if have read_own proc_start; then
  ro() { local r; r="$(timeout 10 bash -c "$(fn read_own); $(fn proc_start); WORK_DIR='$T'; read_own \"\$1\" \"\$2\" \"\$3\" '$T/ro.out'; echo \$?" _ "$@")"; printf '%s' "$r"; }
  me="$(id -u)"; mkdir -p "$T/ro"; printf 'abc\n' > "$T/ro/f"; : > "$T/ro/e"; ln -s "$T/ro/f" "$T/ro/l"; mkfifo "$T/ro/p"
  ok "read_own regular file" "$(ro "$T/ro/f" 100 "$me")/$(cat "$T/ro.out")" "0/abc"
  ok "read_own empty file" "$(ro "$T/ro/e" 100 "$me")" 0
  ok "read_own larger than MAX" "$(ro "$T/ro/f" 2 "$me")" 1
  ok "read_own symbolic link" "$(ro "$T/ro/l" 100 "$me")" 2
  ok "read_own FIFO does not block" "$(ro "$T/ro/p" 100 "$me")" 2
  ok "read_own another owner" "$(ro "$T/ro/f" 100 "$((me + 1))")" 2
  ok "read_own one of several owners" "$(ro "$T/ro/f" 100 "0 $me")" 0
  ok "read_own directory" "$(ro "$T/ro" 100 "$me")" 2
  ok "read_own missing file" "$(ro "$T/ro/none" 100 "$me")" 2
  ok "read_own leaves no FIFO in the work directory" "$(find "$T" -maxdepth 1 -name 'rd.*' | wc -l)" 0
  ok "proc_start of this shell's child" "$(sleep 2 & p=$!; s="$(proc_start "$p")"; kill "$p"; [ "${s%% *}" = "$BASHPID" ] && echo parent)" parent
  ok "proc_start of no process" "$(proc_start 0)" ""
  # the opened object differs (stat -L answers another inode), and dd ends and its pid is given to another process
  # before the kill decision (the second proc_start ends dd and answers another parent and start time): no kill
  rk() { : > "$T/kills"; : > "$T/psn"; timeout 10 bash -c "$(fn read_own); $(fn proc_start | sed 's/^proc_start()/ps_real()/'); WORK_DIR='$T'
    stat() { if [ \"\$1\" = -L ]; then echo 0:0:other:0; else command stat \"\$@\"; fi; }
    kill() { case \"\$1\" in -0) builtin kill \"\$@\" ;; *) echo \"kill \$*\" >> '$T/kills'; builtin kill \"\$@\" ;; esac; }
    proc_start() { if [ -s '$T/psn' ]; then builtin kill -9 \"\$1\" 2>/dev/null; sleep 0.2; echo '1 999999'; else echo 1 > '$T/psn'; ps_real \"\$1\"; fi; }
    read_own \"\$1\" 100 \"\$2\" '$T/ro.out'; echo \$?" _ "$@"; }
  ok "read_own no kill after the pid of dd is reused" "$(rk "$T/ro/f" "$me")/$(wc -l < "$T/kills")" "2/0"
fi

# X-04: pem_certs_only - a .pem that holds certificate blocks only (0); a private key or another block, no block, a NUL
# byte, a broken header, a line outside the blocks (1); a file that is not read: FIFO, link, another owner, /proc,
# over 1 MiB (2)
if have read_own pem_certs_only; then
  hdr() { printf -- '-----%s %s-----\n' "$1" "$2"; }   # a header line, written so that no key header is in this file
  cert() { hdr BEGIN CERTIFICATE; echo QUJD; hdr END CERTIFICATE; }
  pc() { timeout 10 bash -c "$(fn read_own); $(fn proc_start); $(fn pem_certs_only); WORK_DIR='$T'; pem_certs_only \"\$1\" \"\${2:-$(id -u)}\"; echo \$?" _ "$@"; }
  mkdir -p "$T/pem"
  cert > "$T/pem/one.pem"; ok "pem one certificate" "$(pc "$T/pem/one.pem")" 0
  { cert; echo; cert; } > "$T/pem/chain.pem"; ok "pem certificate chain" "$(pc "$T/pem/chain.pem")" 0
  { hdr BEGIN 'TRUSTED CERTIFICATE'; echo QUJD; hdr END 'TRUSTED CERTIFICATE'; } > "$T/pem/trusted.pem"
  ok "pem trusted certificate" "$(pc "$T/pem/trusted.pem")" 0
  { echo 'subject=CN = posture.test'; cert; } > "$T/pem/text.pem"; ok "pem text before a certificate" "$(pc "$T/pem/text.pem")" 1
  cert | sed 's/$/\r/' > "$T/pem/crlf.pem"; ok "pem certificate with CRLF" "$(pc "$T/pem/crlf.pem")" 0
  { cert; hdr BEGIN 'PRIVATE KEY'; echo QUJD; hdr END 'PRIVATE KEY'; } > "$T/pem/key.pem"; ok "pem certificate and private key" "$(pc "$T/pem/key.pem")" 1
  { hdr BEGIN 'RSA PRIVATE KEY'; echo QUJD; } > "$T/pem/rsa.pem"; ok "pem private key only" "$(pc "$T/pem/rsa.pem")" 1
  { hdr BEGIN 'OPENSSH PRIVATE KEY'; cert; } > "$T/pem/ossh.pem"; ok "pem OpenSSH key before a certificate" "$(pc "$T/pem/ossh.pem")" 1
  printf 'x %s y %s\n' "$(hdr BEGIN CERTIFICATE)" "$(hdr BEGIN 'EC PRIVATE KEY')" > "$T/pem/oneline.pem"; ok "pem two headers on one line" "$(pc "$T/pem/oneline.pem")" 1
  { hdr BEGIN 'CERTIFICATE REQUEST'; echo QUJD; hdr END 'CERTIFICATE REQUEST'; } > "$T/pem/csr.pem"; ok "pem another block" "$(pc "$T/pem/csr.pem")" 1
  { hdr BEGIN certificate; echo QUJD; hdr END certificate; } > "$T/pem/lower.pem"; ok "pem header in lower case" "$(pc "$T/pem/lower.pem")" 1
  { cert; printf -- '-----BEGIN CERTIFICATE\n'; } > "$T/pem/broken.pem"; ok "pem broken header" "$(pc "$T/pem/broken.pem")" 1
  { hdr BEGIN CERTIFICATE; echo QUJD; } > "$T/pem/open.pem"; ok "pem block without its end" "$(pc "$T/pem/open.pem")" 1
  { hdr BEGIN CERTIFICATE; hdr BEGIN 'PRIVATE KEY'; echo QUJD; hdr END CERTIFICATE; } > "$T/pem/nested.pem"; ok "pem header inside a block" "$(pc "$T/pem/nested.pem")" 1
  { cert; printf '   \t'; hdr BEGIN 'PRIVATE KEY'; } > "$T/pem/indent.pem"; ok "pem indented key header" "$(pc "$T/pem/indent.pem")" 1
  { cert | tr '\n' '\r'; hdr BEGIN 'EC PRIVATE KEY'; } > "$T/pem/cr.pem"; ok "pem CR line ends" "$(pc "$T/pem/cr.pem")" 1
  { printf '\357\273\277'; cert; } > "$T/pem/bom.pem"; ok "pem byte order mark" "$(pc "$T/pem/bom.pem")" 1
  { cert; echo MIIEvQIBADANBgkqhkiG9w0BAQEFAASC; } > "$T/pem/b64.pem"; ok "pem base64 outside a block" "$(pc "$T/pem/b64.pem")" 1
  { cert; echo 'PuTTY-User-Key-File-3: ssh-ed25519'; } > "$T/pem/ppk.pem"; ok "pem PuTTY key text" "$(pc "$T/pem/ppk.pem")" 1
  { cert; printf -- '---- %s SSH2 ENCRYPTED PRIVATE KEY ----\nQUJD\n' BEGIN; } > "$T/pem/ssh2.pem"; ok "pem RFC 4716 key" "$(pc "$T/pem/ssh2.pem")" 1
  printf 'QUJD\n' > "$T/pem/none.pem"; ok "pem without a block" "$(pc "$T/pem/none.pem")" 1
  { cert; printf 'a\000b\n'; } > "$T/pem/nul.pem"; ok "pem with a NUL byte" "$(pc "$T/pem/nul.pem")" 1
  : > "$T/pem/empty.pem"; ok "pem empty" "$(pc "$T/pem/empty.pem")" 1
  mkfifo "$T/pem/fifo.pem"; ok "pem FIFO is not opened" "$(pc "$T/pem/fifo.pem")" 2
  ln -s "$T/pem/one.pem" "$T/pem/link.pem"; ok "pem link to a certificate" "$(pc "$T/pem/link.pem")" 2
  ok "pem of another owner" "$(pc "$T/pem/one.pem" "$(( $(id -u) + 1 ))")" 2
  ok "pem under /proc" "$(pc /proc/self/status)" 2
  ln -s /proc/self/status "$T/pem/proc.pem"; ok "pem link to /proc" "$(pc "$T/pem/proc.pem")" 2
  { cert; head -c 1048576 /dev/zero | tr '\0' 'A'; } > "$T/pem/big.pem"; ok "pem over 1 MiB" "$(pc "$T/pem/big.pem")" 2
  if [ "$(id -u)" != 0 ]; then cert > "$T/pem/closed.pem"; chmod 000 "$T/pem/closed.pem"; ok "pem not readable" "$(pc "$T/pem/closed.pem")" 2; fi
fi

# U-02: pwq_model reads the pwquality files as libpwquality of a version reads them (pwquality.conf.d first in byte
# order, dot files included, a name ending at its first ".conf"; the first unknown name, bad integer or overlong line
# ends the file, and in pwquality.conf.d the whole reading); values that something unread could change are not
# certain. pwq_vnum turns a version into a number
if have sys_path pwq_vnum pwq_files pwq_file pwq_model; then
  ok "pwq_vnum 1.4.2" "$(pwq_vnum 1.4.2)" 1004002
  ok "pwq_vnum 1.10" "$(pwq_vnum 1.10)" 1010000
  ok "pwq_vnum not a version" "$(pwq_vnum x.y)" ""
  M="$T/pwq/pwquality.conf"; D="$M.d"
  pw() { rm -rf "$T/pwq"; mkdir -p "$D"; }
  # mv VNUM KEY - VALUE|FILE:LINE|CERTAIN of KEY, the file named relative to $T/pwq/; ms VNUM - where reading ends
  mv() { LC_ALL=C timeout 10 bash -c "$(fn sys_path); $(fn pwq_files); $(fn pwq_file); $(fn pwq_model); pwq_model \"\$1\" '$M'" _ "$1" |
         awk -F'\t' -v k="$2" -v b="$T/pwq/" '$1 == "V" && $2 == k { w = $4; sub(b, "", w); print $3 "|" w "|" $5 }'; }
  ms() { LC_ALL=C timeout 10 bash -c "$(fn sys_path); $(fn pwq_files); $(fn pwq_file); $(fn pwq_model); pwq_model \"\$1\" '$M'" _ "$1" |
         awk -F'\t' -v b="$T/pwq/" '$1 == "S" { w = $2; sub(b, "", w); print w " " $3 }'; }
  pw; printf 'minlen = 8\nMinLen 9\ndcredit=-1\n' > "$M"
  ok "pwq_model last value, any case, white space" "$(mv 1004005 minlen)" "9|pwquality.conf:2|1"
  ok "pwq_model value after =" "$(mv 1004005 dcredit)" "-1|pwquality.conf:3|1"
  ok "pwq_model not set" "$(mv 1004005 ucredit)" "||1"
  pw; printf 'palindrome = 1\n' > "$D/00-legacy.conf"; printf 'minlen = 8\n' > "$M"
  ok "pwq_model unknown name in conf.d: pwquality.conf not read" "$(mv 1004005 minlen)" "||1"
  ok "pwq_model unknown name in conf.d: where" "$(ms 1004005)" "pwquality.conf.d/00-legacy.conf:1 unknown setting palindrome"
  pw; printf 'usersubstr = 4\n' > "$D/50-site.conf"; printf 'minlen = 8\n' > "$M"
  ok "pwq_model usersubstr on 1.4.2 ends the reading" "$(mv 1004002 minlen)" "||1"
  ok "pwq_model usersubstr on 1.4.3 is known" "$(mv 1004003 minlen)" "8|pwquality.conf:1|1"
  pw; printf 'minlen = 8\ndcredit = -1x\nucredit = -1\n' > "$M"
  ok "pwq_model bad integer: value before it" "$(mv 1004005 minlen)" "8|pwquality.conf:1|1"
  ok "pwq_model bad integer: the value itself" "$(mv 1004005 dcredit)" "||1"
  ok "pwq_model bad integer: value after it" "$(mv 1004005 ucredit)" "||1"
  ok "pwq_model bad integer: where" "$(ms 1004005)" "pwquality.conf:2 not an integer: dcredit"
  pw; printf 'minlen = 2147483647\n' > "$M"; ok "pwq_model integer out of range" "$(ms 1004005)" "pwquality.conf:1 not an integer: minlen"
  pw; { printf 'minlen = 8 # '; head -c 1020 /dev/zero | tr '\0' x; printf '\n'; } > "$M"; ok "pwq_model line of 1023 characters" "$(mv 1004005 minlen)" "||1"
  pw; printf 'minlen = 12\n' > "$D/50-a.conf"; printf 'minlen = 6\n' > "$M"
  ok "pwq_model pwquality.conf read last" "$(mv 1004005 minlen)" "6|pwquality.conf:1|1"
  pw; printf 'minlen = 10\n' > "$D/B.conf"; printf 'minlen = 11\n' > "$D/a.conf"; printf 'minlen = 12\n' > "$D/a.conf.bak"
  printf 'minlen = 13\n' > "$D/a.conf.conf"; printf 'minlen = 14\n' > "$D/x.CONF"; : > "$M"
  ok "pwq_model conf.d in byte order, names ending at the first .conf" "$(mv 1004005 minlen)" "11|pwquality.conf.d/a.conf:1|1"
  printf 'minlen = 15\n' > "$D/.z.conf"; ok "pwq_model conf.d dot file" "$(mv 1004005 minlen)" "11|pwquality.conf.d/a.conf:1|1"
  printf 'minlen = 16\n' > "$D/c.conf"; ok "pwq_model conf.d dot file read first" "$(mv 1004005 minlen | cut -d'|' -f1)" 16
  pw; printf 'minlen = 12\n' > "$D/50-a.conf"; printf 'minlen = 8\nenforce_for_root\nucredit = -1\n' > "$M"
  ok "pwq_model 1.2.3 ignores conf.d" "$(mv 1002003 minlen)" "8|pwquality.conf:1|1"
  ok "pwq_model 1.2.3 stops at enforce_for_root" "$(mv 1002003 ucredit)" "||1"
  ok "pwq_model 1.4.2 sets enforce_for_root" "$(mv 1004002 enforce_for_root)" "|pwquality.conf:2|1"
  ok "pwq_model 1.4.1 enforce_for_root not certain" "$(mv 1004001 enforce_for_root)" "|pwquality.conf:2|0"
  printf 'dcredit = -1\n' > "$M"; ok "pwq_model unknown version: conf.d value not certain" "$(mv '' minlen)" "12|pwquality.conf.d/50-a.conf:1|0"
  pw; printf 'minlen = 8\nusercheck = 0\ndcredit = -1\n' > "$M"
  ok "pwq_model unknown version: a name of newer versions" "$(mv '' minlen)|$(mv '' dcredit)" "8|pwquality.conf:1|1|-1|pwquality.conf:3|0"
  pw; printf 'enforcing = 0\n' > "$M"
  ok "pwq_model enforcing on 1.4.0" "$(mv 1004000 enforcing)" "0|pwquality.conf:1|1"
  ok "pwq_model enforcing unknown to 1.3.0" "$(ms 1003000)" "pwquality.conf:1 unknown setting enforcing"
  pw; printf 'minlen = 8\nfoo = 1\ndcredit = -1\n' > "$M"
  ok "pwq_model a name unknown to 1.4.5 on a newer version" "$(mv 1006000 dcredit)" "-1|pwquality.conf:3|0"
  pw; mkfifo "$M"; ok "pwq_model FIFO not read, values not certain" "$(mv 1004005 minlen)" "||0"
  if [ "$(id -u)" != 0 ]; then pw; printf 'minlen = 4\n' > "$M"; printf 'minlen = 12\n' > "$D/50.conf"; chmod 000 "$M"
    ok "pwq_model unreadable pwquality.conf" "$(mv 1004005 minlen)" "12|pwquality.conf.d/50.conf:1|0"; chmod 600 "$M"; fi
fi

# U-02: pam_lines - lines assembled as Linux-PAM before 1.6.0 assembles them; pam_pw_stack - password lines split
# into words as Linux-PAM splits them; pam_cx_line - the first pam_pwquality line of the password stack, else the first
# pam_cracklib line; pam_cx_args - the settings of the arguments as each module and version reads them; pam_cx_stick -
# whether a password that the complexity module rejects stays rejected
if have sys_path pam_lines pam_pw_stack pam_cx_line pam_cx_args pam_cx_stick; then
  pl() { pam_lines "$1" | tr '\t' '|'; }
  printf 'auth required pam_env.so \\\n  debug\npassword requisite pam_pwquality.so \\  \n# a comment line goes on\n\n    minlen=4 \\\ndcredit=0\n# done\npassword x \\ # no continuation after #\nsession y\\\nz\nlast \\\n' > "$T/pam-l"
  ok "pam_lines continuation" "$(pl "$T/pam-l" | paste -sd'/' -)" "1|auth required pam_env.so  debug/3|password requisite pam_pwquality.so  minlen=4  dcredit=0/9|password x \\ /10|session y z"
  mkfifo "$T/pam-lf"; ok "pam_lines FIFO" "$(timeout 5 bash -c "$(fn sys_path); $(fn pam_lines); pam_lines '$T/pam-lf'; echo /\$?")" "/2"
  printf 'password [success=1 default=ignore] pam_unix.so [a b\\]c] x\t[y]z [open\n-PASSWORD optional pam_x.so\n@include common-x\nauth required pam_y.so\n' > "$T/pam-w"
  ok "pam_pw_stack words" "$(pam_pw_stack "$T/pam-w" | tr '\t\037' '|,' | paste -sd'/' -)" "1|[success=1 default=ignore]|pam_unix.so|[a b\\]c],x,[y],z,[open]/2|optional|pam_x.so|/3|@include|common-x|"
  cl() { timeout 5 bash -c "$(fn sys_path); $(fn pam_lines); $(fn pam_pw_stack); $(fn pam_cx_line); pam_cx_line \"\$1\"" _ "$1" | tr '\t\037' '| '; }
  printf 'auth required pam_env.so\n# password requisite pam_pwquality.so\npassword requisite /lib/security/pam_cracklib.so retry=3\n-password [success=1 default=ignore] pam_pwquality.so retry=3 minlen=9\n' > "$T/pam-x"
  ok "pam_cx_line pam_pwquality wins" "$(cl "$T/pam-x")" "4|pwquality|[success=1 default=ignore]|retry=3 minlen=9"
  printf 'password requisite pam_cracklib.so minlen=8\npassword sufficient pam_unix.so # pam_pwquality.so\n' > "$T/pam-c"
  ok "pam_cx_line pam_cracklib only" "$(cl "$T/pam-c")" "1|cracklib|requisite|minlen=8"
  printf 'password requisite pam_pwquality.so retry=3 \\\n    minlen=6 dcredit=0\npassword sufficient pam_unix.so use_authtok\n' > "$T/pam-k"
  ok "pam_cx_line continued arguments" "$(cl "$T/pam-k")" "1|pwquality|requisite|retry=3 minlen=6 dcredit=0"
  mkfifo "$T/pam-f"; ok "pam_cx_line FIFO" "$(timeout 5 bash -c "$(fn sys_path); $(fn pam_lines); $(fn pam_pw_stack); $(fn pam_cx_line); pam_cx_line '$T/pam-f'; echo /\$?")" "/2"
  ca() { pam_cx_args "$1" "$2" "$(printf '%s' "$3" | tr ' ' '\037')" | sort | paste -sd' ' -; }
  ok "pam_cx_args bracketed argument" "$(ca pwquality 1004005 '[minlen=4] [dcredit=0]')" "dcredit=0 minlen=4"
  ok "pam_cx_args bracketed argument with a blank" "$(pam_cx_args pwquality 1004005 $'retry=3\037[minlen=4 x]' | paste -sd' ' -)" "?=[minlen=4 x]"
  ok "pam_cx_args bracketed other argument with a blank" "$(pam_cx_args pwquality 1004005 $'[retry=3 x]\037minlen=9' | paste -sd' ' -)" "minlen=9"
  # pam_cx_stick FILE LINE CONTROL over a stack whose complexity module is at line 1
  cs() { printf "$1" > "$T/pam-s"; pam_cx_stick "$T/pam-s" 1 "$2" | tr '\t' '|'; }
  U='password %s pam_pwquality.so retry=3\npassword [success=1 default=ignore] pam_unix.so obscure %s yescrypt\npassword requisite pam_deny.so\npassword required pam_permit.so\n'
  while IFS='|' read -r ctl unixargs want; do
    ok "pam_cx_stick $ctl, pam_unix ${unixargs:-without use_authtok}" "$(cs "$(printf "$U" "$ctl" "$unixargs")" "$ctl")" "$want"
  done <<'CASES'
requisite||yes
REQUISITE||yes
required|use_authtok|yes
required||no|2|pam_unix
optional|use_authtok try_first_pass|yes
optional|use_first_pass|yes
optional|try_first_pass|no|2|pam_unix
sufficient||no|2|pam_unix
[success=ok default=die]||yes
[success=ok maxtries=die authtok_err=die default=ignore]||yes
[success=ok maxtries=die default=ignore]||no|2|pam_unix
[success=ok default=bad]||no|2|pam_unix
[success=ok default=ignore]|use_authtok|yes
[success=1 default=2]||unknown|2|pam_unix asks for the new password itself and the control [success=1 default=2] is not read here
[success=1 default=2]|use_authtok|yes
CASES
  ok "pam_cx_stick pam_pwhistory after, without use_authtok" "$(cs 'password optional pam_pwquality.so\npassword required pam_pwhistory.so remember=4\npassword sufficient pam_unix.so use_authtok\n' optional)" "no|2|pam_pwhistory"
  printf 'password required pam_pwhistory.so remember=4\npassword optional pam_pwquality.so\npassword sufficient pam_unix.so use_authtok\n' > "$T/pam-s"
  ok "pam_cx_stick a module before is not counted" "$(pam_cx_stick "$T/pam-s" 2 optional)" yes
  ok "pam_cx_stick include after" "$(cs 'password optional pam_pwquality.so\npassword include other-stack\n' optional)" "unknown|2|include other-stack is not read here"
  ok "pam_cx_stick @include after" "$(cs 'password optional pam_pwquality.so\n@include common-x\n' optional)" "unknown|2|@include common-x is not read here"
  ok "pam_cx_stick another module after" "$(cs 'password optional pam_pwquality.so\npassword sufficient pam_sss.so\n' optional)" "unknown|2|pam_sss may ask for the new password itself"
  ok "pam_cx_stick a later module with a bracketed use_authtok" "$(cs 'password optional pam_pwquality.so\npassword sufficient pam_unix.so [use_authtok]\n' optional)" "no|2|pam_unix"
  ok "pam_cx_stick unknown control, every later module takes the stack's password" "$(cs 'password bogus pam_pwquality.so\npassword sufficient pam_unix.so use_authtok\n' bogus)" "yes"
  ok "pam_cx_args pwquality: names without case, bad integers ignored" "$(ca pwquality 1004005 'retry=3 MINLEN=9 dcredit=-1x ucredit=-1 minlen=10 enforce_for_root')" "enforce_for_root=1 minlen=10 ucredit=-1"
  ok "pam_cx_args pwquality 1.3.0: prefix enforce_for_root, no enforcing" "$(ca pwquality 1003000 'enforce_for_rootX enforcing=0')" "enforce_for_root=1"
  ok "pam_cx_args pwquality 1.4.5: enforce_for_root by name" "$(ca pwquality 1004005 'enforce_for_rootX ENFORCE_FOR_ROOT enforcing=0')" "enforce_for_root=1 enforcing=0"
  ok "pam_cx_args pwquality unknown version: exact word only" "$(ca pwquality '' 'ENFORCE_FOR_ROOT enforce_for_rootX')" ""
  ok "pam_cx_args cracklib: exact names" "$(ca cracklib '' 'MINLEN=9 minlen=8 enforce_for_root')" "enforce_for_root=1 minlen=8"
fi

# X-03: sshd_ports - the listening ports of the configuration outside Match blocks; sshd_match_any - whether a Match
# line applies to some connection (LocalPort only for a port that sshd may listen on)
if have sshd_ports sshd_match_any; then
  mkdir -p "$T/sshp"
  printf 'Port 22\nPort 2222\nListenAddress 192.0.2.1:2200\nListenAddress [2001:db8::1]:2201\nListenAddress 192.0.2.2\nMatch User x\n    Port 9\n' > "$T/sshp/a"
  ok "sshd_ports Port and ListenAddress lines" "$(sshd_ports "$T/sshp/a" | sort -n | paste -sd' ' -)" "22 2200 2201 2222"
  printf 'PasswordAuthentication no\n' > "$T/sshp/b"; ok "sshd_ports default" "$(sshd_ports "$T/sshp/b")" 22
  while IFS='|' read -r crit want; do ok "sshd_match_any $crit" "$(sshd_match_any "$crit" "22 2222")" "$want"; done <<'CASES'
All|yes
LocalPort 2222|some
LocalPort 02222|some
LocalPort 2223|no
LocalPort x|unknown
Address 192.0.2.0/24|some
LocalAddress 127.0.0.1|some
User !root|no
User alice LocalPort 2223|no
User alice LocalPort 22|some
Foo bar|unknown
CASES
  ok "sshd_match_any LocalPort with any port possible" "$(sshd_match_any 'LocalPort 2223' '22 *')" some
fi

# X-03: sshd_lports - listening TCP ports of sshd, systemd, inetd or an unidentified process; not those of another
# known process or a container; "*" when the socket tables are not readable
if have sshd_lports; then
  printf 'tcp 22 any 201\ntcp 2222 any 202\ntcp 2223 any 203\ntcp 8080 any 204\ntcp 9000 local 205\nudp 2224 any 206\ntcp 2225 any 207\n' > "$T/ports.txt"
  printf '201 51\n202 51\n203 52\n204 53\n205 54\n206 51\n' > "$T/sockowners.txt"
  printf '51\tsshd\t\n52\tsystemd\t\n53\tnginx\t\n54\tdocker-proxy\t\n' > "$T/procs.tsv"
  ok "sshd_lports" "$(sshd_lports | paste -sd' ' -)" "22 2222 2223 2225"
  : > "$T/sockowners.txt"
  ok "sshd_lports owners not read (not root)" "$(sshd_lports | paste -sd' ' -)" "22 2222 2223 2225 8080 9000"
  rm -f "$T/ports.txt" "$T/sockowners.txt" "$T/procs.tsv"
fi

# summaries that state a condition, not a fact: U-53 when banner_file is not readable here (vsftpd may run with other
# rights), U-45 and U-49 when no update is pending in package lists that are missing or old
if have c_U-53 c_U-45 c_U-49 sys_path; then
  sm() ( : > "$EV_FILE"; R_STATUS=""; R_SUMMARY=""; OS_FAMILY=debian
         vsftpd_on() { return 0; }; vs_conf_raw() { [ "$1" = banner_file ] && echo "$T/no-banner"; return 0; }
         mta() { echo postfix; }; dns_on() { return 0; }; pkg_version() { echo 1; }; apt_sim() { echo sim; }; security_pending() { :; }; apt_lists_current() { return 1; }
         "$1"; echo "$R_STATUS $R_SUMMARY" )
  ok "U-53 banner_file not readable here" "$(sm c_U-53)" "MANUAL vsftpd banner_file $T/no-banner is not readable here; vsftpd refuses every connection while it cannot read that file; review the configuration"
  ok "U-45 package lists missing or old" "$(sm c_U-45)" "MANUAL No mail service update pending in the package lists, but the lists are missing or older than 30 days; check with the package manager"
  ok "U-49 package lists missing or old" "$(sm c_U-49)" "MANUAL No BIND update pending in the package lists, but the lists are missing or older than 30 days; check with the package manager"
fi

# pin_dir: a directory is entered (0); a link (3), a file or a missing path (1) are not; a working directory that is
# not the directory of the lstat (here cd lands elsewhere) is 2
if have pin_dir; then
  mkdir -p "$T/pd/d" "$T/pd/o"; ln -s "$T/pd/d" "$T/pd/l"; : > "$T/pd/f"
  pd() ( cd "$T/pd" || exit 9; [ -z "${2-}" ] || cd() { builtin cd "$T/pd/o" || return; }; pin_dir "$1"; r=$?; [ "$r" = 0 ] && r="$r ${PWD##*/}"; echo "$r" )
  ok "pin_dir directory" "$(pd ./d)" "0 d"
  ok "pin_dir link" "$(pd ./l)" 3
  ok "pin_dir file" "$(pd ./f)" 1
  ok "pin_dir missing" "$(pd ./none)" 1
  ok "pin_dir changed between lstat and cd" "$(pd ./d swap)" 2
  ok "pin_dir lstat fails on an existing path" "$(stat() { return 1; }; pd ./d)" 5
fi

# X-04: each credential directory is entered once (x04_home, pin_dir). Here ~/.ssh is swapped for a link to another
# directory right after it is entered: the files are still read from the directory entered (id_a mode 600: PASS), and
# the file of the link target (mode 640) is not reported. The work directory is a relative path of the starting
# directory, reached through a descriptor after the home is entered (a certificate .pem is read with read_own)
if have c_X-04 x04_home x04_file enter_home pin_dir pem_certs_only read_own proc_start esc_name need_file ev_lines; then
  mkdir -p "$T/x4/h/.ssh" "$T/x4/v" "$T/x4/wk"
  : > "$T/x4/h/.ssh/id_a"; chmod 600 "$T/x4/h/.ssh/id_a"; : > "$T/x4/v/id_a"; chmod 640 "$T/x4/v/id_a"
  hdr() { printf -- '-----%s %s-----\n' "$1" "$2"; }
  { hdr BEGIN CERTIFICATE; echo QUJD; hdr END CERTIFICATE; } > "$T/x4/h/.ssh/c.pem"; chmod 644 "$T/x4/h/.ssh/c.pem"
  x4() ( cd "$T/x4" || exit 9; : > "$EV_FILE"; WORK_DIR=wk; IS_ROOT=1; R_STATUS=""
         eval "$(fn pin_dir | sed 's/^pin_dir()/pin_real()/')"
         pin_dir() { pin_real "$@" || return $?; [ "$1" = ./.ssh ] && command mv "$T/x4/h/.ssh" "$T/x4/h/.ssh.real" && ln -s "$T/x4/v" "$T/x4/h/.ssh"; return 0; }
         passwd_rows() { printf 'u:%s:%s:%s:/bin/bash\n' "$(id -u)" "$(id -g)" "$T/x4/h"; }
         c_X-04; echo "$R_STATUS $(grep -c 'mode=640' "$EV_FILE") $(grep -c 'certificate-only' "$EV_FILE")" )
  ok "X-04 ~/.ssh swapped for a link after it is entered (status, lines with the target's mode, certificate line)" "$(x4)" "PASS 0 1"
  # stat fails for an existing key (guards: a stat that fails): MANUAL, never PASS
  mkdir -p "$T/x5/.ssh"; : > "$T/x5/.ssh/id_b"; chmod 600 "$T/x5/.ssh/id_b"
  x5() ( : > "$EV_FILE"; WORK_DIR="$T/x4/wk"; IS_ROOT=1; R_STATUS=""
         stat() { case "$*" in *id_b*) return 1 ;; esac; command stat "$@"; }
         passwd_rows() { printf 'u:%s:%s:%s:/bin/bash\n' "$(id -u)" "$(id -g)" "$T/x5"; }
         c_X-04; echo "$R_STATUS" )
  ok "X-04 stat fails for an existing key" "$(x5)" MANUAL
fi

# X-04, U-24: a home directory that the test user cannot enter (mode 000), and a .ssh that it can enter but not list
# (mode 311), each holding a key or start-up file that gives FAIL once read: not read, MANUAL, never PASS. Skipped as
# root, who enters and lists both
if [ "$(id -u)" != 0 ] && have c_X-04 c_U-24 x04_home x04_file enter_home pin_dir lowner_of lmode_of lmeta esc_name need_file ev_lines; then
  d="$(fn home_closed)"; [ -n "$d" ] && eval "$d"
  mkdir -p "$T/hc/closed/.ssh" "$T/hc/unlisted/.ssh" "$T/hc/wk"
  : > "$T/hc/closed/.ssh/id_c"; chmod 644 "$T/hc/closed/.ssh/id_c"; : > "$T/hc/closed/.bashrc"; chmod 666 "$T/hc/closed/.bashrc"
  : > "$T/hc/unlisted/.ssh/id_c"; chmod 644 "$T/hc/unlisted/.ssh/id_c"
  chmod 000 "$T/hc/closed"; chmod 311 "$T/hc/unlisted/.ssh"
  hc() ( : > "$EV_FILE"; WORK_DIR="$T/hc/wk"; IS_ROOT=1; R_STATUS=""; hd="$T/hc/$2"
         passwd_rows() { printf 'u:%s:%s:%s:/bin/bash\n' "$(id -u)" "$(id -g)" "$hd"; }
         "$1"; echo "$R_STATUS" )
  ok "X-04 home directory not entered" "$(hc c_X-04 closed)" MANUAL
  ok "X-04 .ssh not listed" "$(hc c_X-04 unlisted)" MANUAL
  ok "U-24 home directory not entered" "$(hc c_U-24 closed)" MANUAL
  chmod 755 "$T/hc/closed" "$T/hc/unlisted/.ssh"
  ok "X-04 the same homes entered and listed" "$(hc c_X-04 closed) $(hc c_X-04 unlisted)" "FAIL FAIL"
  ok "U-24 the same home entered" "$(hc c_U-24 closed)" FAIL
fi

# U-27: a .rhosts that passes the regular-file check and is then replaced by a link (home_file answers yes, as if the
# swap came right after it). The evidence holds the owner and mode of the link, not of its target (here a file of mode
# 600 owned by the account that runs this test), and the link's mode gives FAIL
if have c_U-27 home_file meta owner_of mode_of mode_within esc_name conf read_own proc_start need_file; then
  for f in lmeta lowner_of lmode_of home_closed; do d="$(fn "$f")"; [ -n "$d" ] && eval "$d"; done
  mkdir -p "$T/u27home" && echo '+ +' > "$T/u27target" && chmod 600 "$T/u27target" && ln -s "$T/u27target" "$T/u27home/.rhosts"
  u27() ( : > "$EV_FILE"; home_file() { return 0; }; rservices_on() { return 0; }; svc_unsure() { return 1; }
          passwd_rows() { printf '%s:%s:%s:%s:/bin/bash\n' "$(id -un)" "$(id -u)" "$(id -g)" "$T/u27home"; }
          R_STATUS=""; IS_ROOT=1; WORK_DIR="$T"; c_U-27 >/dev/null; echo "$R_STATUS $(grep -c 'mode=600' "$EV_FILE")" )
  ok "U-27 .rhosts swapped for a link (status, evidence lines with the target's mode)" "$(u27)" "FAIL 0"
fi

[ "$fail" = 0 ] && echo "helper unit cases ok"
exit "$fail"
