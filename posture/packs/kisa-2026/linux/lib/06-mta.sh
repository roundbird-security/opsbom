# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
mta() { # prints postfix / sendmail / exim when running or enabled, unknown when only tcp/25 listens
  if svc_on "postfix.service" "master" "" && command -v postconf >/dev/null 2>&1; then echo postfix; return; fi
  if svc_on "sendmail.service" "sendmail" ""; then echo sendmail; return; fi
  if svc_on "exim4.service exim.service" "exim4 exim" ""; then echo exim; return; fi
  port_open tcp 25 && { echo unknown; return; }
}
# pf_smtpd PARAM - SERVICE<TAB>VALUE for each smtpd service of master.cf (a postscreen front end runs smtpd as a pass
# service): the value of the last -o PARAM=VALUE or -o { PARAM = VALUE } of that service, as written, or else the
# main.cf value (postconf -h); "main.cf<TAB>VALUE" when master.cf cannot be read or lists no smtpd service. master.cf is
# read as text from config_directory; postconf is only queried.
pf_smtpd() {
  local main dir out
  main="$(postconf -h "$1" 2>/dev/null)"; dir="$(postconf -h config_directory 2>/dev/null)"
  out="$(conf "${dir:-/etc/postfix}/master.cf" | awk -v p="$1" '
    function entry(e,   n, w, i, j, o, nm, v, f) {
      n = split(e, w, /[ \t]+/); if (w[8] != "smtpd") return; f = 0
      for (i = 9; i <= n; i++) {
        if (w[i] == "-o") { i++; o = w[i] } else if (substr(w[i], 1, 2) == "-o") o = substr(w[i], 3); else continue
        if (substr(o, 1, 1) == "{") { for (j = i + 1; j <= n && o !~ /\}$/; j++) o = o " " w[j]; i = j - 1; sub(/^\{[ ]*/, "", o); sub(/[ ]*\}$/, "", o) }
        nm = o; sub(/[ ]*=.*$/, "", nm); v = o; sub(/^[^=]*=[ ]*/, "", v)
        if (nm == p && index(o, "=")) { val = v; f = 1 }
      }
      print w[1] "/" w[2] "\t" (f ? "o" : "m") "\t" val
    }
    /^[ \t]/ { cur = cur " " $0; next }
    { if (cur != "") entry(cur); cur = $0 }
    END { if (cur != "") entry(cur) }')"
  [ -n "$out" ] || { printf 'main.cf\t%s\n' "$main"; return; }
  printf '%s\n' "$out" | while IFS=$'\t' read -r s k v; do if [ "$k" = o ]; then printf '%s\t%s\n' "$s" "$v"; else printf '%s\t%s\n' "$s" "$main"; fi; done
}
