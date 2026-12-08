# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-64: /etc/os-release against EOS_TABLE, Ubuntu Pro status, kernels in /boot, the reboot-required flag;
# Debian family: package list age, apt history, unattended-upgrades and the apt simulation; rpm: last install
c_U-64() {
  local fails="" today eos key
  today="$(date -u +%Y-%m-%d)"
  key="$OS_VERSION"; case "$OS_ID" in rhel|centos|rocky|almalinux) key="${OS_VERSION%%.*}" ;; debian) key="${OS_VERSION%%.*}" ;; esac
  eos="$(printf '%s\n' "$EOS_TABLE" | awk -v i="$OS_ID" -v v="$key" '$1==i && $2==v {print $3}')"
  ev "OS: $OS_NAME (kernel $(uname -r))"
  if [ -n "$eos" ]; then
    ev "standard security support ends: $eos"
    if [[ "$eos" < "$today" ]]; then
      local esm=""
      if [ "$OS_ID" = ubuntu ] && [ -r /var/lib/ubuntu-advantage/status.json ] && grep -q '"attached": *true' /var/lib/ubuntu-advantage/status.json; then esm=1; ev "Ubuntu Pro attached (expanded security maintenance)"; fi
      [ -z "$esm" ] && fails="$fails; OS past end of standard support ($eos) without extended support"
    fi
  else
    ev "end of support date not in the built-in table for $OS_ID $OS_VERSION"
  fi
  # kernel newer than the running one is installed (reboot pending)
  local newest; newest="$(ls /boot/vmlinuz-* 2>/dev/null | sed 's:/boot/vmlinuz-::' | sort -V | tail -n1)"
  [ -n "$newest" ] && ev "newest installed kernel: $newest"
  if [ -e /var/run/reboot-required ] || [ -e /run/reboot-required ]; then ev "reboot-required flag present"; fails="$fails; reboot pending to load installed updates"
  elif [ -n "$newest" ] && [ "$newest" != "$(uname -r)" ] && [ "$(detect_platform)" != container ]; then
    [ "$(printf '%s\n%s\n' "$newest" "$(uname -r)" | sort -V | tail -n1)" = "$newest" ] && { ev "running kernel is older than the newest installed kernel"; fails="$fails; running kernel older than installed kernel"; }
  fi
  if [ "$OS_FAMILY" = debian ]; then
    local lists="" age=""
    if age="$(apt_lists_age)"; then lists=1; ev "package lists refreshed $age days ago"; else age=""; ev "package lists never refreshed"; fi
    [ -r /var/log/apt/history.log ] && ev "last package change: $(grep '^Start-Date' /var/log/apt/history.log | tail -n1 | cut -d' ' -f2-)"
    local auto; auto="$(cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null | grep -o 'Unattended-Upgrade "[0-9]*"' | grep -o '[0-9]*')"; ev "unattended-upgrades: ${auto:-not configured}"
    if [ -n "$(apt_sim)" ]; then
      local sp; sp="$(security_pending)"
      local n; n="$(printf '%s\n' "$sp" | sed '/^$/d' | wc -l)"
      if [ -n "$lists" ]; then ev "security updates pending: $n"; else ev "security updates pending: unknown (no package lists)"; fi
      printf '%s\n' "$sp" | sed '/^$/d' | head -n 60 | ev_lines
      [ "$n" -gt 0 ] && fails="$fails; $n security updates pending"
    else
      ev "pending updates unknown (simulation unavailable)"
    fi
    [ -n "$fails" ] && { res FAIL "${fails#; }"; return; }
    [ -n "$eos" ] || { res MANUAL "End of support date of $OS_ID $OS_VERSION is not in the built-in table; confirm the OS is supported"; return; }
    [ -n "$(apt_sim)" ] || { res MANUAL "Pending updates could not be simulated; check them with the package manager"; return; }
    [ -z "$age" ] && { res MANUAL "Package lists were never refreshed; pending updates are unknown"; return; }
    [ "$age" -gt 30 ] && { res MANUAL "Package lists are $age days old; pending updates may be missed"; return; }
    res PASS "Supported OS and no pending security update; confirm the patch policy"; return
  fi
  if command -v rpm >/dev/null 2>&1; then ev "last package install: $(rpm_ro -qa --last 2>/dev/null | head -n1)"; fi
  [ -n "$fails" ] && { res FAIL "${fails#; }"; return; }
  [ -n "$eos" ] || { res MANUAL "End of support date of $OS_ID $OS_VERSION is not in the built-in table; confirm the OS is supported"; return; }
  res MANUAL "Supported OS; check pending security errata with the package manager"
}

