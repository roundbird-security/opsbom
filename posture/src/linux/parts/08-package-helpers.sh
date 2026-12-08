# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- package helpers
# apt_sim runs once per run: each item runs in its own child, so the output is kept in the work directory
APT_SIM=""
apt_sim() { # simulated upgrade output; empty when unavailable
  if [ -z "$APT_SIM" ]; then
    local cache="$WORK_DIR/apt-sim.txt"
    if [ -f "$cache" ]; then APT_SIM="$(cat "$cache")"
    elif [ "$OS_FAMILY" = debian ] && command -v apt-get >/dev/null 2>&1; then
      # No lock files, no binary cache files, no planner log (apt writes /var/log/apt/eipp.log.xz as root)
      APT_SIM="$(apt-get -s -q -o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Dir::Log::Planner=/dev/null dist-upgrade 2>/dev/null)" || APT_SIM=""
      [ -n "$APT_SIM" ] || APT_SIM="-"
      printf '%s\n' "$APT_SIM" > "$cache"
    else APT_SIM="-"; fi
  fi
  [ "$APT_SIM" = "-" ] || printf '%s\n' "$APT_SIM"
}
# apt_lists_age - days since the package lists were refreshed; fails when there are none
apt_lists_age() { local l; l="$(ls -t /var/lib/apt/lists/*_InRelease /var/lib/apt/lists/*_Release 2>/dev/null | head -n1)"; [ -n "$l" ] || return 1; echo $(( ( $(date +%s) - $(stat -c %Y "$l") ) / 86400 )); }
# apt_lists_current - package lists exist and are at most 30 days old (adds evidence)
apt_lists_current() { local a; if a="$(apt_lists_age)"; then ev "package lists refreshed $a days ago"; [ "$a" -le 30 ]; else ev "package lists never refreshed"; return 1; fi; }
# security_pending [PKG_REGEX] - simulated upgrades that come from a security pocket
security_pending() { apt_sim | awk -v r="${1:-.}" '$1=="Inst" && $2 ~ r && /(-security|esm-|ESM)/ {print $2" "$3" -> "$4}' | tr -d '[]()'; }
# rpm_ro ARGS - rpm query that leaves the database files untouched: as root rpm opens the sqlite
# database read-write (its -shm file changes), so queries drop to an unprivileged user first; as root
# without setpriv it fails
rpm_ro() {
  command -v rpm >/dev/null 2>&1 || return 1
  if [ "$IS_ROOT" = 1 ]; then command -v setpriv >/dev/null 2>&1 || return 1; setpriv --reuid=65534 --regid=65534 --clear-groups rpm "$@"
  else rpm "$@"; fi
}
# pkg_version PACKAGE - installed version from dpkg-query or rpm; empty when it is not installed
pkg_version() {
  if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f '${Version}' "$1" 2>/dev/null
  else rpm_ro -q --qf '%{VERSION}-%{RELEASE}' "$1" 2>/dev/null; fi
}
pkg_owner() { # package that owns a path; NONE when no package does, UNKNOWN when it cannot be checked
  local o=""
  if command -v dpkg-query >/dev/null 2>&1; then
    o="$(dpkg-query -S "$1" 2>/dev/null | head -n1 | cut -d: -f1)"
    # merged /usr: older dpkg databases record /bin, /sbin and /lib paths
    case "$1" in /usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/lib32/*|/usr/lib64/*|/usr/libx32/*)
      [ -n "$o" ] || o="$(dpkg-query -S "${1#/usr}" 2>/dev/null | head -n1 | cut -d: -f1)" ;; esac
    echo "${o:-NONE}"
  elif command -v rpm >/dev/null 2>&1; then
    o="$(rpm_ro -qf "$1" 2>/dev/null)" || { case "$o" in *"not owned"*) echo NONE ;; *) echo UNKNOWN ;; esac; return; }
    printf '%s\n' "$o" | head -n1
  else echo UNKNOWN; fi
}

