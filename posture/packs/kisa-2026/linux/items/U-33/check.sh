# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-33: hidden entries directly under system directories, apart from a list of known entries
c_U-33() {
  local d e list=""
  for d in / /tmp /var/tmp /dev/shm /dev /usr /bin /sbin /lib /etc /var; do
    [ -d "$d" ] || continue
    for e in "$d"/.[!.]* "$d"/..?*; do
      [ -e "$e" ] || continue
      case "$e" in
        /tmp/.X11-unix|/tmp/.ICE-unix|/tmp/.XIM-unix|/tmp/.font-unix|/tmp/.Test-unix|/tmp/.X[0-9]*-lock|/etc/.pwd.lock|/etc/.updated|/var/.updated|/etc/.java|/etc/.git|/etc/.gitignore|/etc/.etckeeper|/.dockerenv|/dev/.lxc|/dev/.udev|/dev/.mdadm|//.dockerenv|/.autorelabel|/etc/.resolv.conf.systemd-resolved.bak) continue ;;
      esac
      list="$list
$(meta "$e")"
    done
  done
  if [ -n "$list" ]; then printf '%s\n' "$list" | sed '/^$/d' | ev_lines; res MANUAL "Hidden entries in system locations; confirm each one"; return; fi
  res PASS "No unexpected hidden entries in system locations"
}

