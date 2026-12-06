# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# pwq_kv FILE KEY - "LINE<TAB>VALUE" of the last line of FILE that sets KEY, parsed as libpwquality parses its
# configuration files: text from # on is dropped, the name ends at white space or =, names compare without case, a
# flag such as enforce_for_root has an empty value. Status 1 when KEY is not set, 2 when FILE is not read: not a
# readable regular file or a path under /proc, /sys or /dev (sys_path); only the first 1 MiB is read
pwq_kv() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  head -c 1048576 "$1" 2>/dev/null | awk -v k="$2" 'BEGIN { k = tolower(k) }
    { sub(/#.*/, ""); sub(/^[ \t]+/, ""); sub(/[ \t\r]+$/, ""); if ($0 == "") next
      n = match($0, /[ \t=]/); name = n ? substr($0, 1, n - 1) : $0; v = n ? substr($0, n) : ""
      sub(/^[ \t]*=?[ \t]*/, "", v)
      if (tolower(name) == k) { line = NR; val = v } }
    END { if (line) print line "\t" val; else exit 1 }'
}
# pwq_conf KEY - "FILE:LINE<TAB>VALUE" of KEY where libpwquality takes it from: it reads the *.conf files of
# /etc/security/pwquality.conf.d in name order and /etc/security/pwquality.conf last, and the last value read wins
pwq_conf() {
  local f r hit=""
  r="$(pwq_kv /etc/security/pwquality.conf "$1")" && { printf '/etc/security/pwquality.conf:%s\n' "$r"; return 0; }
  for f in /etc/security/pwquality.conf.d/*.conf; do r="$(pwq_kv "$f" "$1")" && hit="$f:$r"; done
  [ -n "$hit" ] && printf '%s\n' "$hit"
}
# pwq_version - installed version of libpwquality from the package database (dpkg-query, or rpm through rpm_ro);
# prints nothing when it cannot be read
pwq_version() {
  local v
  if command -v dpkg-query >/dev/null 2>&1; then
    v="$(dpkg-query -W -f '${db:Status-Abbrev} ${Version}\n' libpwquality1 2>/dev/null | awk '$1 ~ /^.i/ { print $2; exit }')"
  else v="$(rpm_ro -q --qf '%{VERSION}\n' libpwquality 2>/dev/null | head -n1)"; fi
  v="${v#*:}"
  printf '%s' "${v%%-*}"
}
# pwq_applies KEY FILE VERSION - whether libpwquality VERSION applies KEY read from FILE: yes, no or unknown (VERSION
# empty or not a version). The directory /etc/security/pwquality.conf.d is read from 1.3.0 on; enforce_for_root in a
# configuration file is applied from 1.4.2 on, and 1.4.1 reads it with a defect (unknown)
pwq_applies() {
  local need=0 n re='^([0-9]{1,4})\.([0-9]{1,4})(\.([0-9]{1,4}))?'
  case "$2" in /etc/security/pwquality.conf.d/*) need=1003000 ;; esac
  [ "$1" = enforce_for_root ] && need=1004002
  [ "$need" -gt 0 ] || { echo yes; return; }
  [[ "$3" =~ $re ]] || { echo unknown; return; }
  n=$(( 10#${BASH_REMATCH[1]} * 1000000 + 10#${BASH_REMATCH[2]} * 1000 + 10#${BASH_REMATCH[4]:-0} ))
  if [ "$1" = enforce_for_root ] && [ "$n" -eq 1004001 ]; then echo unknown
  elif [ "$n" -ge "$need" ]; then echo yes
  else echo no; fi
}
# pam_cx_module FILE - the complexity module of the password stack of FILE: pwquality when a pam_pwquality line is
# there, else "cracklib LINE" with the line number of the first pam_cracklib line, else nothing. Lines are read as
# pam_mod_lines reads them (text from # on dropped); status 2 when FILE is not read (as pwq_kv)
pam_cx_module() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  head -c 1048576 "$1" 2>/dev/null | awk '{ sub(/[ \t]*#.*$/, ""); ty = $1; sub(/^-/, "", ty) } ty != "password" { next }
    index($0, "pam_pwquality.so") { q = 1 } index($0, "pam_cracklib.so") && !c { c = NR }
    END { if (q) print "pwquality"; else if (c) print "cracklib " c }'
}
