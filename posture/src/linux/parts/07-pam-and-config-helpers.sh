# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# ---------------------------------------------------------------- PAM and config helpers
# pam_files_password / pam_files_auth - PAM files that hold the password / auth stack of OS_FAMILY
pam_files_password() { if [ "$OS_FAMILY" = rhel ]; then echo /etc/pam.d/system-auth /etc/pam.d/password-auth; else echo /etc/pam.d/common-password; fi; }
pam_files_auth() { if [ "$OS_FAMILY" = rhel ]; then echo /etc/pam.d/system-auth /etc/pam.d/password-auth; else echo /etc/pam.d/common-auth; fi; }
# pam_mod_lines TYPE MODULE FILES... - active lines of TYPE using MODULE
pam_mod_lines() {
  local t="$1" m="$2" f; shift 2
  for f in "$@"; do conf "$f" | awk -v t="$t" -v m="$m" '{ ty=$1; sub(/^-/,"",ty); if (ty==t && index($0,m)) print }'; done
}
# arg_val LINE KEY - value of KEY=value in a PAM line
arg_val() { printf '%s\n' "$1" | tr ' \t' '\n\n' | awk -F= -v k="$2" '$1==k {v=$2} END{if(v!="")print v; else exit 1}'; }
# kv_file FILE KEY - "key = value" style file (pwquality.conf, faillock.conf)
kv_file() { [ -r "$1" ] && sed -e 's/#.*//' "$1" | awk -F= -v k="$2" '{gsub(/[ \t]/,"",$1); gsub(/^[ \t]+|[ \t]+$/,"",$2)} $1==k {v=$2; f=1} END{if(f)print v; else exit 1}'; }
# login_defs KEY - value of KEY in /etc/login.defs (last one wins); fails when it is not set
login_defs() { [ -r /etc/login.defs ] && awk -v k="$1" '$1==k {v=$2} END{if(v!="")print v; else exit 1}' /etc/login.defs; }

# SSHD_T caches the output of sshd -T ("-" when it could not be run)
SSHD_T=""
# sshd_present - an sshd binary is installed
sshd_present() { command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; }
# ssh_in_use - sshd is in use; tcp/22 is checked even without an sshd binary (another server there sets SVC_OTHER)
ssh_in_use() { if sshd_present; then svc_on "ssh.service ssh.socket sshd.service" "sshd" "tcp/22"; else svc_on "" "sshd" "tcp/22"; fi; }
# sshd_opt KEY - effective value from sshd -T (root only), else the first value in /etc/ssh/sshd_config and
# its Include files; empty when KEY is not set
sshd_opt() {
  local k; k="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  if [ -z "$SSHD_T" ]; then
    if [ "$IS_ROOT" = 1 ] && sshd_present && SSHD_T="$(sshd -T 2>/dev/null)" && [ -n "$SSHD_T" ]; then :
    else SSHD_T="-"; fi
  fi
  if [ "$SSHD_T" != "-" ]; then printf '%s\n' "$SSHD_T" | awk -v k="$k" '$1==k {print $2; exit}'; return; fi
  sshd_conf_value /etc/ssh/sshd_config "$k"
}
# sshd_conf_value FILE KEY - first value of KEY in sshd order (sshd keeps the first value it reads)
sshd_conf_value() { sshd_conf_lines "$1" | awk -v k="$2" 'tolower($1)==k {print $2; exit}'; }
# sshd_conf_lines FILE [DEPTH] - lines in the order sshd reads them: each Include expanded where it stands
# (sorted glob, relative to /etc/ssh, depth 8 at most); each file ends at its first Match block
sshd_conf_lines() {
  local f="$1" d="${2:-0}" l w inc g
  [ "$d" -le 8 ] || return 0
  conf "$f" | while IFS= read -r l; do
    w="${l#"${l%%[![:space:]]*}"}"; w="${w%%[[:space:]=]*}"
    case "${w,,}" in
      match) break ;;
      include) set -f; set -- ${l#*[Ii][Nn][Cc][Ll][Uu][Dd][Ee]}; set +f   # split the arguments without globbing here
        for inc in "$@"; do
          case "$inc" in /*) ;; *) inc="/etc/ssh/$inc" ;; esac
          for g in $inc; do sshd_conf_lines "$g" $((d+1)); done
        done ;;
      *) printf '%s\n' "$l" ;;
    esac
  done
}

