# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# X-02: dockerd command line from the process snapshot, hosts and tlsverify in /etc/docker/daemon.json, tcp/2375
c_X-02() {
  local exposed="" unread="" tls="" dj=/etc/docker/daemon.json h
  command -v dockerd >/dev/null 2>&1 || command -v podman >/dev/null 2>&1 || command -v containerd >/dev/null 2>&1 || { res NA "No container runtime"; return; }
  # dockerd options: command line from the process snapshot ("-" when it could not be read) and daemon.json
  procs | awk -F'\t' '$1=="dockerd" {print ($2=="" ? "-" : $2)}' > "$WORK_DIR/x02.cmd"
  grep -qx -- '-' "$WORK_DIR/x02.cmd" && unread="$unread dockerd command line"
  # -H / --host values other than unix://, fd:// and npipe:// listen on TCP (host:port without a scheme as well)
  sed 's/^/ /' "$WORK_DIR/x02.cmd" | grep -Eo -- ' (-H|--host)[= ]?[^ ]+' | sed -E 's/^ (-H|--host)[= ]?//' | grep -Ev '^(unix|fd|npipe)://' |
    while IFS= read -r h; do echo "dockerd -H $h"; done > "$WORK_DIR/x02.tmp"
  grep -Eq -- '--tlsverify(=true)?( |$)' "$WORK_DIR/x02.cmd" && tls=1
  if [ -e "$dj" ]; then
    if [ -f "$dj" ] && [ -r "$dj" ]; then
      # "hosts" may span several lines: the file is read as one line
      head -c 1048576 "$dj" | tr '\n\r\t' '   ' | grep -Eo '"hosts"[[:space:]]*:[[:space:]]*\[[^]]*\]' | sed 's/^"hosts"//' | grep -Eo '"[^"]*"' | tr -d '"' | grep -Ev '^(unix|fd|npipe)://' |
        while IFS= read -r h; do echo "daemon.json hosts $h"; done >> "$WORK_DIR/x02.tmp"
      head -c 1048576 "$dj" | tr '\n\r\t' '   ' | grep -Eq '"tlsverify"[[:space:]]*:[[:space:]]*true' && tls=1
    else unread="$unread $dj"; fi
  fi
  rm -f "$WORK_DIR/x02.cmd"
  # a TCP listener without client certificate verification is exposed on any port; 2375 is the plain API port
  [ -s "$WORK_DIR/x02.tmp" ] && { ev_lines < "$WORK_DIR/x02.tmp"; ev "TLS client verification (tlsverify): ${tls:-not set}"; [ -n "$tls" ] || exposed=1; }
  port_open tcp 2375 && { ev "listening tcp/2375 (plain Docker API port)"; exposed=1; }
  rm -f "$WORK_DIR/x02.tmp"
  [ -n "$exposed" ] && { res FAIL "Container API is reachable over TCP without TLS verification"; return; }
  [ -n "$unread" ] && { ev "not readable:$unread"; res MANUAL "Container runtime options are not readable; confirm the API is not exposed over TCP"; return; }
  res PASS "Container API is not exposed over plain TCP"
}

