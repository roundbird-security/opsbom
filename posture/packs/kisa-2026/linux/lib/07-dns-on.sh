# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# dns_on - BIND unit or named process
dns_on() { svc_on "named.service bind9.service" "named" ""; }
# named_conf - BIND configuration with include files followed (depth 3); comments removed
named_conf() {
  local seen="" queue="/etc/named.conf /etc/bind/named.conf" next f i d=0
  while [ -n "$queue" ] && [ "$d" -le 3 ]; do
    next=""
    for f in $queue; do
      case " $seen " in *" $f "*) continue ;; esac; seen="$seen $f"
      [ -r "$f" ] || continue
      conf "$f" | sed 's://.*$::'
      for i in $(conf "$f" | sed -nE 's/^[[:space:]]*include[[:space:]]+"([^"]+)".*/\1/p'); do next="$next $i"; done
    done
    queue="$next"; d=$((d+1))
  done
}
