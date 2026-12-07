# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-28: loaded nftables and iptables rulesets (root, only when the kernel module is already loaded: listing
# the rules otherwise loads it), ufw.conf, firewalld default zone and zone files, hosts.deny and hosts.allow,
# libwrap in the sshd binary
c_U-28() {
  local fw="" src="" f rs="" ip=""
  if [ "$IS_ROOT" = 1 ] && command -v nft >/dev/null 2>&1 && [ -d /sys/module/nf_tables ]; then
    rs="$(nft list ruleset 2>/dev/null)"
    set -- $(printf '%s\n' "$rs" | nft_input_eval)
    ev "nftables input chains: default drop $1, accept rules with a source address $2, rules $3"
    { [ "$1" = 1 ] || [ "$3" -gt 0 ]; } && fw="${fw:+$fw, }nftables"
    if [ "$2" = 1 ] && [ "$1" = 1 ]; then src="${src:+$src, }nftables saddr"; elif [ "$2" = 1 ]; then ev "nftables: source rules, but inbound is not dropped by default"; fi
  fi
  if [ "$IS_ROOT" = 1 ] && command -v iptables-save >/dev/null 2>&1 && [ -r /proc/net/ip_tables_names ] && grep -qx filter /proc/net/ip_tables_names; then
    ip="$(iptables-save -t filter 2>/dev/null)"
    set -- $(printf '%s\n' "$ip" | ipt_input_eval)
    ev "iptables INPUT policy $1, rules $2, default drop $3, accept rules with a source address $4"
    { [ "$1" = DROP ] || [ "$2" -gt 0 ]; } && fw="${fw:+$fw, }iptables"
    if [ "$4" = 1 ] && [ "$3" = 1 ]; then src="${src:+$src, }iptables -s"; elif [ "$4" = 1 ]; then ev "iptables: source rules, but inbound is not dropped by default"; fi
  fi
  # ufw: its configuration alone does not show a loaded ruleset; the loaded rules are read above (root)
  if [ -r /etc/ufw/ufw.conf ] && grep -q '^ENABLED=yes' /etc/ufw/ufw.conf; then
    if [ "$IS_ROOT" != 1 ]; then ev "ufw: ENABLED=yes (the loaded ruleset needs root to read)"; fw="${fw:+$fw, }ufw"
    elif printf '%s\n%s\n' "$rs" "$ip" | grep -q 'ufw6\{0,1\}-user-input'; then ev "ufw: ENABLED=yes, ruleset loaded"; fw="${fw:+$fw, }ufw"
    else ev "ufw: ENABLED=yes in ufw.conf, but no loaded ufw ruleset was found"; fw="${fw:+$fw, }ufw (no loaded ruleset found)"; fi
  fi
  if proc_running firewalld; then
    local dz zf zt=""
    fw="${fw:+$fw, }firewalld"; ev "firewalld running"
    dz="$(conf /etc/firewalld/firewalld.conf | sed -n 's/^DefaultZone=//p' | tail -n1)"; dz="${dz:-public}"
    zf="/etc/firewalld/zones/$dz.xml"; [ -f "$zf" ] || zf="/usr/lib/firewalld/zones/$dz.xml"
    [ -r "$zf" ] && zt="$(head -c 1048576 "$zf" | tr '\n' ' ' | grep -Eo '<zone[^>]*target="[^"]*"' | sed -E 's/.*target="([^"]*)"/\1/')"
    ev "firewalld default zone $dz, target ${zt:-default}"
    for f in /etc/firewalld/zones/*.xml; do
      [ -f "$f" ] && [ -r "$f" ] || continue
      head -c 1048576 "$f" | fw_zone_accept_src || continue
      if [ -r "$zf" ] && [ "$zt" != ACCEPT ]; then src="${src:+$src, }firewalld source"; ev "$f: accepts specific source addresses"
      else ev "$f: source rules, but the default zone is not known to drop or reject"; fi
    done
  fi
  if [ -r /etc/hosts.deny ] && conf /etc/hosts.deny | grep -Eiq '^ALL[[:space:]]*:[[:space:]]*ALL'; then
    ev "hosts.deny: ALL:ALL"
    if [ -r /etc/hosts.allow ] && conf /etc/hosts.allow | awk -F: 'NF>=2 { c=$2; gsub(/[ \t]/,"",c); if (c!="" && toupper(c)!="ALL") f=1 } END{exit !f}'; then
      conf /etc/hosts.allow | head -n 20 | mask_prefix | ev_lines
      # TCP Wrapper only covers programs linked with libwrap; current OpenSSH builds are not
      if sshd_present && ! grep -aq 'libwrap' "$(command -v sshd || echo /usr/sbin/sshd)" 2>/dev/null; then
        ev "sshd is not built with TCP Wrapper (libwrap): hosts.allow does not restrict SSH"
        fw="${fw:+$fw, }TCP Wrapper (not applied to sshd)"
      else
        src="${src:+$src, }TCP Wrapper allow list"
      fi
    else
      fw="${fw:+$fw, }TCP Wrapper deny-all without allow entries"
    fi
  fi
  if [ -n "$src" ]; then res PASS "Access limited by source address: $src"; return; fi
  if [ "$IS_ROOT" != 1 ]; then res MANUAL "Firewall rules need root to read${fw:+ (found: $fw)}"; return; fi
  if [ -n "$fw" ]; then res MANUAL "Firewall present ($fw) but no source address restriction found; confirm allowed hosts"; return; fi
  case "$(detect_platform)" in
    ec2) res MANUAL "No host firewall; confirm the EC2 security group restricts addresses and ports" ;;
    container) res MANUAL "Container: restriction is applied by the host or orchestrator" ;;
    *) res FAIL "No host firewall or TCP Wrapper restriction found" ;;
  esac
}

