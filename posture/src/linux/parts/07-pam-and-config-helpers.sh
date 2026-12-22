# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- PAM and config helpers
# pam_files_password / pam_files_auth - PAM files that hold the password / auth stack of OS_FAMILY
pam_files_password() { if [ "$OS_FAMILY" = rhel ]; then echo /etc/pam.d/system-auth /etc/pam.d/password-auth; else echo /etc/pam.d/common-password; fi; }
pam_files_auth() { if [ "$OS_FAMILY" = rhel ]; then echo /etc/pam.d/system-auth /etc/pam.d/password-auth; else echo /etc/pam.d/common-auth; fi; }
# pam_lines FILE - "LINE<TAB>TEXT" for each line of the PAM file FILE as Linux-PAM before 1.6.0 assembles it
# (_pam_assemble_line): text from the first # on is dropped, a line that holds nothing else is skipped, and a line
# whose last character other than blanks is a backslash goes on with the next line that is not skipped, the backslash
# read as a space; LINE is the first physical line. A line still open at the end of the file is not printed (Linux-PAM
# stops reading the file with an error there). From 1.6.0 a skipped line ends a continued line instead. Regular
# readable files only, the first MiB (as conf); status 2 otherwise
pam_lines() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  head -c 1048576 "$1" 2>/dev/null | awk '
    { t = $0; sub(/^[ \t]+/, "", t)
      if (t == "" || substr(t, 1, 1) == "#") next
      if (!open) { start = NR; buf = ""; open = 1 }
      i = index(t, "#"); if (i) { print start "\t" buf substr(t, 1, i - 1); open = 0; next }
      sub(/[ \t]+$/, "", t)
      if (substr(t, length(t), 1) == "\\") { buf = buf substr(t, 1, length(t) - 1) " "; next }
      print start "\t" buf t; open = 0 }'
}
# pam_mod_lines TYPE MODULE FILES... - lines of TYPE (a leading - dropped) using MODULE, as pam_lines assembles them
pam_mod_lines() {
  local t="$1" m="$2" f; shift 2
  for f in "$@"; do pam_lines "$f" | cut -f2- | awk -v t="$t" -v m="$m" '{ ty=$1; sub(/^-/,"",ty); if (ty==t && index($0,m)) print }'; done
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
# sys_path PATH - PATH is /proc, /sys or /dev or below, as written or after its symbolic links are followed. Files
# there are not read as configuration: a read can block (/proc/kmsg, a terminal) or never end (/dev/zero).
sys_path() {
  local r; r="$(readlink -f -- "$1" 2>/dev/null)"
  case "$1" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 0 ;; esac
  case "$r" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 0 ;; esac
  return 1
}
# glob_list PATTERN MAX - the existing paths that the absolute PATTERN names, as glob(3) and bash expand it (*, ? and
# [...] within one component, sorted, a leading dot matched only by a dot), one per line. Each component is matched
# in the directories that the components before it matched, and at most MAX paths are kept at any level, so the work
# is bounded by MAX and the size of the directories listed, not by the number of matches. Status 0, 1 for a relative
# PATTERN, 2 when more than MAX paths match at a level, 3 when the pattern or a path is under /proc, /sys or /dev
# (sys_path); nothing is printed with 1, 2 or 3.
# ${a[@]+"${a[@]}"}: bash before 4.4 stops at "${a[@]}" of an empty array under set -u.
glob_list() {
  local pat="$1" max="$2" comp d g
  local -a cur=("") nxt comps
  case "$pat" in /*) ;; *) return 1 ;; esac
  case "$pat" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*) return 3 ;; esac
  IFS=/ read -r -a comps <<< "${pat#/}"
  for comp in ${comps[@]+"${comps[@]}"}; do
    [ -n "$comp" ] || continue
    nxt=()
    for d in "${cur[@]}"; do
      case "$comp" in
        # only the component is a pattern: the directory part is quoted, so a matched name is never matched again
        *[*?[]*) for g in "$d"/$comp; do
                   [ -e "$g" ] || [ -L "$g" ] || continue
                   nxt+=("$g"); [ "${#nxt[@]}" -le "$max" ] || return 2
                 done ;;
        *) nxt+=("$d/$comp") ;;
      esac
    done
    cur=(${nxt[@]+"${nxt[@]}"})
    [ "${#cur[@]}" -gt 0 ] || return 0
  done
  for g in "${cur[@]}"; do [ -e "$g" ] || [ -L "$g" ] || continue; sys_path "$g" && return 3; done
  for g in "${cur[@]}"; do [ -e "$g" ] || [ -L "$g" ] && printf '%s\n' "$g"; done
  return 0
}
# sshd_conf_value FILE KEY - first value of KEY in sshd order (sshd keeps the first value it reads)
sshd_conf_value() { sshd_conf_lines "$1" | awk -v k="$2" 'tolower($1)==k {print $2; exit}'; }
# sshd_conf_lines FILE - the lines outside Match blocks in the order sshd reads them (sshd_lines)
sshd_conf_lines() { sshd_lines "$1" | awk -F'\t' '$3 == "" { print $4 }'; }
# sshd_match_lines FILE - FILE<TAB>LINE<TAB>CRITERIA<TAB>TEXT for each line that stands in a Match block (CRITERIA are
# the arguments of that Match line), and the records of Include statements that were not read (sshd_lines)
sshd_match_lines() { sshd_lines "$1" | awk -F'\t' '$3 != ""'; }
# sshd_lines FILE - FILE<TAB>LINE<TAB>CRITERIA<TAB>TEXT for each line of FILE and of its Include files in the order sshd
# reads them: an Include is read where it stands (relative to /etc/ssh, glob_list order). CRITERIA are the arguments of
# the Match line that the line stands in, empty outside Match blocks; a Match block of an included file ends with that
# file, and a file included inside a Match block belongs to that block. CRITERIA "!" marks an Include that was not read
# (TEXT says why): more than 64 files, a path under /proc, /sys or /dev, or depth over 8. A file is read once per Match
# block and 64 files at most, so that repeated and circular Include statements end; regular files only, the first MiB.
sshd_lines() { local sw_seen="" sw_n=0; sshd_walk "$1" 0 ""; }
# sshd_walk FILE DEPTH CRITERIA - one file of sshd_lines (uses sw_seen and sw_n of sshd_lines)
sshd_walk() {
  local f="$1" d="$2" crit="$3" key n l w a g rc gl
  local -a args
  key="${crit//[[:space:]]/_}|$f"
  case "$sw_seen" in *$'\n'"$key"$'\n'*) return 0 ;; esac
  [ -f "$f" ] && [ -r "$f" ] || return 0
  sw_seen="${sw_seen:-$'\n'}$key"$'\n'; sw_n=$((sw_n + 1))
  while IFS=$'\t' read -r n l; do
    w="${l%%[[:space:]=]*}"
    case "${w,,}" in
      match) crit="${l#*[[:space:]]}"; [ "$crit" = "$l" ] && crit="" ;;
      include) read -r -a args <<< "${l#*[Ii][Nn][Cc][Ll][Uu][Dd][Ee]}"
        for a in ${args[@]+"${args[@]}"}; do
          a="${a#=}"; [ -n "$a" ] || continue
          case "$a" in /*) ;; *) a="/etc/ssh/$a" ;; esac
          if [ "$d" -ge 8 ]; then printf '%s\t%s\t!\tInclude nests deeper than 8 files\n' "$f" "$n"; continue; fi
          gl="$(glob_list "$a" 64)"; rc=$?
          case "$rc" in
            2) printf '%s\t%s\t!\tInclude names more than 64 files\n' "$f" "$n"; continue ;;
            3) printf '%s\t%s\t!\tInclude names a path under /proc, /sys or /dev\n' "$f" "$n"; continue ;;
          esac
          while IFS= read -r g; do
            [ -n "$g" ] || continue
            if [ "$sw_n" -ge 64 ]; then printf '%s\t%s\t!\tmore than 64 files are included\n' "$f" "$n"; break; fi
            sshd_walk "$g" $((d + 1)) "$crit"
          done <<< "$gl"
        done ;;
      *) printf '%s\t%s\t%s\t%s\n' "$f" "$n" "$crit" "$l" ;;
    esac
  done < <(head -c 1048576 "$f" 2>/dev/null | awk '{ gsub(/\t/, " "); sub(/^ +/, ""); sub(/ *#.*$/, "") } $0 != "" { print NR "\t" $0 }')
}
# sshd_plist NAME LIST - sshd pattern-list match of NAME against the comma separated LIST: in a pattern * stands for
# any text and ? for one character, every other character stands for itself, and a leading ! negates the pattern.
# Prints 1 (a pattern matches), -1 (a negated pattern matches) or 0. The patterns are compared in awk with the
# iterative wildcard match (time bounded by the product of the lengths), not as shell patterns: bash would read
# [...] and extended patterns, which sshd takes literally.
sshd_plist() {
  printf '%s\n%s\n' "$1" "$2" | awk '
    function wm(s, p,   i, j, si, pj, ls, lp, c) {
      i = 1; j = 1; si = 0; pj = 0; ls = length(s); lp = length(p)
      while (i <= ls) {
        c = substr(p, j, 1)
        if (j <= lp && (c == "?" || c == substr(s, i, 1))) { i++; j++ }
        else if (j <= lp && c == "*") { pj = j; si = i; j++ }
        else if (pj) { j = pj + 1; si++; i = si }
        else return 0
      }
      while (j <= lp && substr(p, j, 1) == "*") j++
      return j > lp
    }
    NR == 1 { s = $0; next }
    NR == 2 {
      n = split($0, a, ","); r = 0
      for (k = 1; k <= n; k++) {
        p = a[k]; neg = (substr(p, 1, 1) == "!"); if (neg) p = substr(p, 2)
        if (wm(s, p)) { if (neg) { r = -1; break } r = 1 }
      }
      print r
    }'
}
# sshd_match_root CRITERIA - whether a Match line applies to a login as root: yes (always), some (for some
# connections: a criterion on the address, host, port or routing domain), no, or unknown (a criterion that is not
# read here, or root's groups cannot be read)
sshd_match_root() {
  local k v r=yes gr g m
  set -f; set -- $1; set +f
  while [ $# -gt 0 ]; do
    k="${1,,}"; v="${2:-}"
    case "$k" in
      all) shift; continue ;;
      user) [ "$(sshd_plist root "$v")" = 1 ] || { echo no; return; } ;;
      group) [ -r /etc/group ] || { echo unknown; return; }
        gr="$(awk -F: '$3 == 0 { print $1 } { n = split($4, a, ","); for (i = 1; i <= n; i++) if (a[i] == "root") print $1 }' /etc/group)"
        m=0; for g in $gr; do case "$(sshd_plist "$g" "$v")" in -1) m=0; break ;; 1) m=1 ;; esac; done
        [ "$m" = 1 ] || { echo no; return; } ;;
      address|host|localaddress|localport|rdomain)
        case ",$v" in *,[!!]*) r=some ;; *) echo no; return ;; esac ;;
      *) echo unknown; return ;;
    esac
    shift 2 || { echo unknown; return; }
  done
  echo "$r"
}
# sshd_ports FILE - the ports sshd listens on, one per line: the Port lines and the ports of ListenAddress host:port
# lines outside Match blocks (sshd_conf_lines); 22 when no Port line is set
sshd_ports() {
  sshd_conf_lines "$1" | awk '{ k = tolower($1) }
    k == "port" { for (i = 2; i <= NF; i++) if ($i ~ /^[0-9]+$/) p[$i + 0] = 1; n = 1 }
    k == "listenaddress" && $2 ~ /(^\[.*\]|^[^:]*):[0-9]+$/ { a = $2; sub(/.*:/, "", a); p[a + 0] = 1 }
    END { if (!n) p[22] = 1; for (x in p) print x }'
}
# sshd_lports - the TCP ports on which sshd may accept connections besides those that its configuration names (sshd -p,
# a ListenStream= of ssh.socket, inetd): each listening TCP port whose socket belongs to sshd, systemd, inetd or
# xinetd, or to a process that is not identified (port_owner); "*" (any port) when /proc/net/tcp and tcp6 are not
# readable, so that a port is never taken as closed unread
sshd_lports() {
  local n
  [ -r /proc/net/tcp ] || [ -r /proc/net/tcp6 ] || { echo '*'; return; }
  for n in $(listen_ports | awk '$1 == "tcp" { print $2 }' | sort -un); do
    case "$(port_owner tcp "$n")" in ''|sshd|systemd|inetd|xinetd|openbsd-inetd|inetutils-inetd) echo "$n" ;; esac
  done
}
# sshd_match_any CRITERIA PORTS - whether a Match line applies to some connection: yes (All), some (each criterion can
# match: a pattern list with a pattern that is not negated, LocalPort one of PORTS, separated by spaces, or any port
# when PORTS holds *), no (a list of negated patterns only, or LocalPort not among PORTS), or unknown (a criterion
# that is not read here)
sshd_match_any() {
  local k v r=yes ports=" $2 "
  set -f; set -- $1; set +f
  while [ $# -gt 0 ]; do
    k="${1,,}"; v="${2:-}"
    case "$k" in
      all) shift; continue ;;
      user|group|address|host|localaddress|rdomain)
        case ",$v" in *,[!!]*) r=some ;; *) echo no; return ;; esac ;;
      localport)
        case "$v" in ''|*[!0-9]*) echo unknown; return ;; esac
        [ "${#v}" -le 5 ] || { echo no; return; }
        case "$ports" in *" $((10#$v)) "*|*" * "*) r=some ;; *) echo no; return ;; esac ;;
      *) echo unknown; return ;;
    esac
    shift 2 || { echo unknown; return; }
  done
  echo "$r"
}

