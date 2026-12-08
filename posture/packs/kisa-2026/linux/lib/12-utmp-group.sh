# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# acl_state PATH - "acl" when PATH (a symbolic link is followed) has access ACL entries beyond the owner, group and
# other entries of its mode, "none" when it has none, "unknown" when this is not read. getfacl when installed (a named
# user or group entry, or a mask), else the character that ls -lLd prints after the mode ("+" for an ACL or another
# alternate access method); GNU ls reports an ACL read error only on stderr, so any stderr output is "unknown"
acl_state() {
  local o
  if command -v getfacl >/dev/null 2>&1; then
    o="$(getfacl -c -a -- "$1" 2>/dev/null)" && [ -n "$o" ] || { echo unknown; return; }
    if printf '%s\n' "$o" | grep -Eq '^(user|group):[^:]+:|^mask:'; then echo acl; else echo none; fi
    return
  fi
  o="$(LC_ALL=C ls -lLd -- "$1" 2>&1)" || { echo unknown; return; }
  case "$o" in *$'\n'*) echo unknown; return ;; esac
  case "${o:10:1}" in +) echo acl ;; ' '|.) echo none ;; *) echo unknown ;; esac
}
# nss_module NAME - the glibc NSS module of source NAME (libnss_NAME.so.2) is in a library directory or in the ld.so
# cache; also true when the cache is not read (ldconfig missing), so that a module is never taken as absent unread
nss_module() {
  local f
  for f in /lib/libnss_"$1".so.2 /lib64/libnss_"$1".so.2 /usr/lib/libnss_"$1".so.2 /usr/lib64/libnss_"$1".so.2 \
           /lib/*/libnss_"$1".so.2 /usr/lib/*/libnss_"$1".so.2; do [ -e "$f" ] && return 0; done
  command -v ldconfig >/dev/null 2>&1 || return 0
  ldconfig -p 2>/dev/null | grep -q "libnss_$1\.so\.2 "
}
# nss_unlisted [FILE] - the first source of the passwd, group and initgroups lines of FILE (default /etc/nsswitch.conf)
# whose accounts and groups getent may not list, as "DATABASE: SOURCE"; nothing when every source is files, systemd
# (local records: getent lists its accounts and groups, and a group looked up by name carries the members it merges)
# or a source whose module is not installed (nss_module; glibc skips such a source). Action items in brackets are not
# sources. "FILE is not readable" or "DATABASE: no line in FILE" when the file or its passwd or group line is missing
nss_unlisted() {
  local f="${1:-/etc/nsswitch.conf}" db s
  local -a srcs
  [ -f "$f" ] && [ -r "$f" ] || { echo "$f is not readable"; return; }
  for db in passwd group initgroups; do
    s="$(head -c 1048576 "$f" 2>/dev/null | awk -v d="$db" '{ sub(/#.*/, ""); sub(/^[ \t]+/, "") }
      match($0, "^" d "[ \t]*:") { l = substr($0, RLENGTH + 1); gsub(/\[[^]]*\]/, " ", l); printf "%s ", l; n++ }
      END { if (!n) print "\001" }')"
    if [ "$s" = $'\001' ]; then [ "$db" = initgroups ] || { echo "$db: no line in $f"; return; }; continue; fi
    read -r -a srcs <<< "$s"
    for s in ${srcs[@]+"${srcs[@]}"}; do
      case "$s" in files|systemd) continue ;; *[!A-Za-z0-9_]*) echo "$db: $s"; return ;; esac
      nss_module "$s" && { echo "$db: $s"; return; }
    done
  done
}
