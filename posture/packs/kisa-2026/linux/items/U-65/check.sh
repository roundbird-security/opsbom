# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-65: time synchronization processes and units, server lines of chrony, ntp and timesyncd configuration,
# the timesyncd synchronized marker
c_U-65() {
  local d="" running="" servers="" sync="" f u l
  proc_running chronyd && running=chrony; proc_running ntpd && running="${running:+$running }ntpd"; proc_running systemd-timesyn && running="${running:+$running }timesyncd"
  for u in chrony.service chronyd.service ntp.service ntpd.service ntpsec.service systemd-timesyncd.service; do [ -n "$(unit_state "$u")" ] && d="${d:+$d }$u"; done
  ev "time sync daemon running: ${running:-none}; units active or enabled: ${d:-none}"
  for f in /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony/conf.d/*.conf /etc/chrony/sources.d/*.sources /etc/ntp.conf /etc/ntpsec/ntp.conf; do
    [ -r "$f" ] || continue
    conf "$f" | grep -E '^(server|pool|peer)[[:space:]]' | while IFS= read -r l; do printf '%s: %s\n' "$f" "$l"; done > "$WORK_DIR/u65.tmp"
    [ -s "$WORK_DIR/u65.tmp" ] && { servers=1; ev_lines < "$WORK_DIR/u65.tmp"; }
  done
  rm -f "$WORK_DIR/u65.tmp"
  for f in /etc/systemd/timesyncd.conf /etc/systemd/timesyncd.conf.d/*.conf; do
    [ -r "$f" ] || continue
    conf "$f" | grep -E '^NTP=.' | while IFS= read -r l; do printf '%s: %s\n' "$f" "$l"; done | ev_lines
    conf "$f" | grep -Eq '^NTP=.' && servers=1
  done
  # the marker file of systemd-timesyncd; timedatectl is not called (it would start systemd-timedated over D-Bus)
  case " $running " in *" timesyncd "*) if [ -e /run/systemd/timesync/synchronized ]; then sync=yes; fi; ev "timesyncd synchronized marker: ${sync:-absent}" ;; esac
  if [ -n "$running" ]; then
    [ "$sync" = yes ] && { res PASS "Clock synchronized ($running)"; return; }
    [ -n "$servers" ] && { res PASS "Time synchronization running ($running) with configured servers"; return; }
    res MANUAL "Time synchronization runs ($running) but neither its sync state nor servers could be confirmed"; return
  fi
  [ -n "$d" ] && { res MANUAL "Time synchronization is enabled ($d) but not running"; return; }
  [ "$(detect_platform)" = container ] && { res MANUAL "Container: the host clock applies"; return; }
  res FAIL "No time synchronization service"
}

