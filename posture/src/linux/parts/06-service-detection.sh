# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# ---------------------------------------------------------------- service detection
# Snapshots taken once per run in the work directory, so every item sees the same state and
# /proc is walked once. Processes of containers on this host are left out: their cgroup names a
# container scope and differs from ours, and a service inside a container is not a host service.
# container_cgroup CGROUP - a container scope; the runtime's own services (docker.service, containerd.service) are not
container_cgroup() { [[ "$1" =~ (/docker/[0-9a-f]{64}|docker-[0-9a-f]+\.scope|libpod-|kubepods|cri-containerd|/lxc/|/lxc\.payload|machine\.slice) ]]; }
build_proc_snapshot() { # "pid<TAB>comm<TAB>cmdline"; arguments are kept for dockerd only (X-02 reads its -H option)
  local self_cg="" p c cg cmd args=""
  IFS= read -r -d '' self_cg < /proc/self/cgroup 2>/dev/null
  for p in /proc/[0-9]*; do
    { read -r c < "$p/comm"; } 2>/dev/null || continue
    cg=""; { IFS= read -r -d '' cg < "$p/cgroup"; } 2>/dev/null
    if [ "$cg" != "$self_cg" ] && container_cgroup "$cg"; then continue; fi
    # cmdline is NUL-separated; read it with builtins only (bash 4.2 on Amazon Linux 2 has no mapfile -d)
    cmd=""; [ "$c" = dockerd ] && { while IFS= read -r -d '' args; do cmd="$cmd $args"; done < "$p/cmdline"; } 2>/dev/null
    c="${c//$'\t'/ }"; cmd="${cmd# }"; cmd="${cmd//$'\t'/ }"
    printf '%s\t%s\t%s\n' "${p#/proc/}" "$c" "${cmd:0:400}"
  done
}
build_socket_owners() { # "inode pid" of listening sockets (root only: other users' fds are unreadable)
  [ "$IS_ROOT" = 1 ] || return 0
  # GNU find -printf; where find lacks it the list stays empty and port owners are unknown (MANUAL)
  find /proc/[0-9]*/fd -maxdepth 1 -lname 'socket:\[*' -printf '%h %l\n' 2>/dev/null |
    sed -nE 's#^/proc/([0-9]+)/fd socket:\[([0-9]+)\]$#\2 \1#p' | sort -u -k1,1
}
procs() { # "comm<TAB>cmdline"
  if [ -f "$WORK_DIR/procs.tsv" ]; then cut -f2- "$WORK_DIR/procs.tsv"; else build_proc_snapshot | cut -f2-; fi
}
# proc_running NAME... - a host process whose comm is one of NAME (comm holds 15 characters at most)
proc_running() { local n; for n in "$@"; do procs | cut -f1 | grep -qx -- "$n" && return 0; done; return 1; }

unit_state() { # prints active / enabled / "" for a unit name (with suffix)
  local u="$1" s
  if [ "$HAS_SYSTEMD" = 1 ] && command -v systemctl >/dev/null 2>&1; then
    [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && { echo active; return; }
    s="$(systemctl is-enabled "$u" 2>/dev/null)"
    case "$s" in enabled|enabled-runtime|alias) echo enabled; return ;; esac
    return
  fi
  # No running systemd (container, chroot): enablement symlinks
  if ls /etc/systemd/system/*.wants/"$u" >/dev/null 2>&1; then echo enabled; return; fi
  local base="${u%.*}"
  if ls /etc/rc[2345].d/S[0-9][0-9]"$base" >/dev/null 2>&1; then echo enabled; return; fi
}
# inetd_active / xinetd_active - the super-server process runs or its unit is active or enabled
inetd_active() { proc_running inetd openbsd-inetd inetutils-inetd || [ -n "$(unit_state inetd.service)$(unit_state openbsd-inetd.service)$(unit_state inetutils-inetd.service)" ]; }
xinetd_active() { proc_running xinetd || [ -n "$(unit_state xinetd.service)" ]; }
# inetd_on NAME... - enabled in /etc/inetd.conf or /etc/xinetd.d while that super-server runs or is enabled
inetd_on() {
  local n f ia=1 xa=1
  inetd_active || ia=0; xinetd_active || xa=0
  [ "$ia" = 1 ] || [ "$xa" = 1 ] || return 1
  for n in "$@"; do
    if [ "$ia" = 1 ] && [ -r /etc/inetd.conf ] && conf /etc/inetd.conf | awk -v n="$n" '$1==n{f=1} END{exit !f}'; then ev "inetd: $n enabled"; return 0; fi
    [ "$xa" = 1 ] || continue
    for f in /etc/xinetd.d/*; do
      [ -r "$f" ] || continue
      if awk -v n="$n" '
        { sub(/#.*/,"") }
        $1=="service" { svc=$2; dis="no"; next }
        $1=="disable" { v=$0; sub(/.*=[ \t]*/,"",v); dis=v }
        $1=="}" { if (svc==n && dis!="yes") on=1; svc="" }
        END { exit !on }' "$f"; then ev "xinetd: $n enabled ($f)"; return 0; fi
    done
  done
  return 1
}

PORTS_CACHE=""
listen_ports() { # "tcp PORT any|local|addr INODE" from /proc/net (snapshot file when present)
  [ -f "$WORK_DIR/ports.txt" ] && { cat "$WORK_DIR/ports.txt"; return; }
  # tcp state 0A is LISTEN, an unconnected udp socket has state 07; the hex port is converted in bash
  # (mawk has no strtonum); "local" is 127.0.0.1 and ::1 only
  if [ -z "$PORTS_CACHE" ]; then
    local proto f pr addr hex inode scope
    PORTS_CACHE="$(for proto in tcp udp; do for f in /proc/net/$proto /proc/net/${proto}6; do [ -r "$f" ] || continue
        awk -v p="$proto" 'NR>1 { st=$4; if ((p=="tcp" && st=="0A") || (p=="udp" && st=="07")) { split($2,a,":"); print p" "a[1]" "a[2]" "$10 } }' "$f"; done; done |
      while read -r pr addr hex inode; do
        scope=addr
        case "$addr" in 00000000|00000000000000000000000000000000) scope=any ;;
          0100007F|00000000000000000000000001000000) scope=local ;; esac
        printf '%s %d %s %s\n' "$pr" "$((16#$hex))" "$scope" "$inode"
      done | sort -u)"
    [ -n "$PORTS_CACHE" ] || PORTS_CACHE="none"
  fi
  [ "$PORTS_CACHE" = none ] || printf '%s\n' "$PORTS_CACHE"
}
# port_open PROTO PORT - a socket listens on PROTO/PORT, on any address
port_open() { listen_ports | awk -v p="$1" -v n="$2" '$1==p && $2==n {f=1} END{exit !f}'; }
# port_owner PROTO PORT - comm of the process holding the socket; "container" when it belongs to a
# container process; empty when it cannot be identified (not root)
port_owner() {
  local inode pid c
  [ -s "$WORK_DIR/sockowners.txt" ] || return 0
  for inode in $(listen_ports | awk -v p="$1" -v n="$2" '$1==p && $2==n {print $4}'); do
    pid="$(awk -v i="$inode" '$1==i {print $2; exit}' "$WORK_DIR/sockowners.txt")"
    [ -n "$pid" ] || continue
    c="$(awk -F'\t' -v p="$pid" '$1==p {print $2; exit}' "$WORK_DIR/procs.tsv" 2>/dev/null)"
    # port forwarders of container runtimes run in the runtime's service cgroup
    case "$c" in docker-proxy|rootlessport|rootlesskit|slirp4netns) c=container ;; esac
    echo "${c:-container}"; return
  done
}

# svc_on "units" "processes" "ports" - true when any unit is active/enabled, process runs or port listens
# A port only counts when its owning process is one of the named processes (or any process when
# none are named); an open port whose owner cannot be identified sets SVC_UNCERTAIN, and one held by
# a process not named for the service sets SVC_OTHER (both lead to MANUAL instead of "no service").
SVC_UNCERTAIN=0; SVC_OTHER=0
# benign_owner PROTO/PORT PROCESS - a known other service on a port that an item checks (tcp/514: syslog over TCP)
benign_owner() { case "$1:$2" in tcp/514:rsyslogd|tcp/514:syslog-ng) return 0 ;; esac; return 1; }
svc_on() {
  local u p s o pr n hit=1 unc=0 oth=0
  for u in $1; do s="$(unit_state "$u")"; [ -n "$s" ] && { ev "unit $u: $s"; hit=0; }; done
  for p in $2; do proc_running "$p" && { ev "process $p running"; hit=0; }; done
  for p in $3; do
    pr="${p%/*}"; n="${p#*/}"
    port_open "$pr" "$n" || continue
    o="$(port_owner "$pr" "$n")"
    if [ -z "$o" ]; then ev "listening $pr/$n (process not identified; run as root)"; unc=1
    elif [ "$o" = container ]; then ev "listening $pr/$n (container process)"
    elif [ -z "$2" ] || printf '%s\n' $2 | grep -qx -- "$o"; then ev "listening $pr/$n ($o)"; hit=0
    elif [ "$hit" = 0 ] && [ "$o" = systemd ]; then ev "listening $pr/$n (systemd socket of an enabled unit)"
    elif benign_owner "$pr/$n" "$o"; then ev "listening $pr/$n by $o (not this service)"
    else ev "listening $pr/$n by $o (not a process known for this service; confirm what it serves)"; oth=1; fi
  done
  # the flags matter only when the service itself was not found
  [ "$hit" = 1 ] && { [ "$unc" = 1 ] && SVC_UNCERTAIN=1; [ "$oth" = 1 ] && SVC_OTHER=1; }
  return $hit
}
# svc_unsure - MANUAL when a checked port was open but its service could not be decided; false when decided
svc_unsure() {
  if [ "$SVC_OTHER" = 1 ]; then res MANUAL "A port of this service is open by another process; confirm which service listens on it"
  elif [ "$SVC_UNCERTAIN" = 1 ]; then res MANUAL "A matching port is open but its process could not be identified (run as root)"
  else return 1; fi
}
# none_found SUMMARY - PASS, or MANUAL when a matching port was open but its service was not decided
none_found() { svc_unsure || res PASS "$1"; }
# none_na SUMMARY - NA, or MANUAL when a matching port was open but its service was not decided
none_na() { svc_unsure || res NA "$1"; }

