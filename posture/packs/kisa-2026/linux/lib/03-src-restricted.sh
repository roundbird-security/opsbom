# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# src_restricted - stdin: firewall source tokens one per line; true when one names a specific address
src_restricted() { grep -Evq '^(0\.0\.0\.0/0|::/0|any|anywhere|)$'; }
# ipt_input_eval - stdin: iptables-save -t filter; prints "POLICY RULES DEFAULT-DROP ACCEPT-FROM-SOURCE" for INPUT
# (ACCEPT rules with a specific -s in INPUT or ufw user-input chains; drop: DROP policy or a final unconditional DROP/REJECT)
ipt_input_eval() {
  awk '$1==":INPUT" {pol=$2}
    $1=="-A" && ($2=="INPUT" || $2 ~ /^ufw6?-user-input$/) {
      if ($2=="INPUT") { n++; last=$0 }
      a=0; s=""; for (i=3;i<=NF;i++) { if (($i=="-s" || $i=="--source") && $(i-1)!="!") s=$(i+1); if (($i=="-j" || $i=="--jump") && $(i+1)=="ACCEPT") a=1 }
      if (a && s!="" && s!="0.0.0.0/0" && s!="::/0") as=1 }
    END { d=(pol=="DROP"); if (last ~ /^-A INPUT -j (DROP|REJECT)( |$)/) d=1; print (pol==""?"?":pol), n+0, d+0, as+0 }'
}
# nft_input_eval - stdin: nft list ruleset; prints "DEFAULT-DROP ACCEPT-FROM-SOURCE RULES" for input-hook chains
# (saddr ... accept rules also count in ufw user-input chains; drop: policy drop or an unconditional drop/reject rule)
nft_input_eval() {
  awk '/^[[:space:]]*chain / {h=($2 ~ /^ufw6?-user-input$/); u=h; next}
    /^[[:space:]]*}/ {h=0; next}
    /hook input/ {h=1; u=0; if (/policy drop/) d=1; next}
    h { r++
      if ($0 ~ /saddr/ && $0 ~ /(^|[[:space:]])accept([[:space:]]|$)/ && $0 !~ /saddr !=/) { t=$0; sub(/.*saddr[[:space:]]+/, "", t); split(t, x, " "); if (x[1]!="0.0.0.0/0" && x[1]!="::/0") as=1 }
      if (!u && $0 ~ /^[[:space:]]*(counter packets [0-9]+ bytes [0-9]+[[:space:]]+)?(drop|reject)([[:space:]]|$)/) d=1 }
    END { print d+0, as+0, r+0 }'
}
# fw_zone_accept_src - stdin: firewalld zone XML; true when a rich rule accepts a specific source, or the zone binds
# specific sources and does not drop or reject them
fw_zone_accept_src() {
  tr '\n\t' '  ' | sed 's#</rule>#</rule>\n#g; s#<rule#\n<rule#g' | awk '
    function srcok(l,  v) { if (!match(l, /<source[^>]*(address|ipset)="[^"]*"/)) return 0
      v = substr(l, RSTART, RLENGTH); sub(/.*="/, "", v); sub(/"$/, "", v)
      return (v != "0.0.0.0/0" && v != "::/0" && l !~ /<source[^>]*invert="(true|yes|True)"/) }
    /^<rule/ { if ($0 ~ /<accept/ && srcok($0)) f=1; next }
    { if ($0 ~ /<zone[^>]*target="(DROP|%%REJECT%%|REJECT)"/) b=1; if (srcok($0)) z=1 }
    END { exit !(f || (z && !b)) }'
}
