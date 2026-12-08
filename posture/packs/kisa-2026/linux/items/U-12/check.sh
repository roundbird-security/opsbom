# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-12: TMOUT that an interactive bash login shell ends with: /etc/environment (pam_env), then /etc/profile and the
# files it sources, then /etc/bashrc (sh_startup); readonly honoured; root's own files as evidence. Statements that
# only interactive non-login shells run are evidence, not counted: the item is the idle timeout of the login session.
# csh autologout in /etc/csh.cshrc and /etc/csh.login, used when csh or tcsh is installed
c_U-12() {
  local f v csh="" al="" st sm out
  # per-user files are evidence only: they do not cover other accounts and are out of the reading order
  for f in /root/.bashrc /root/.profile /root/.bash_profile; do
    [ -r "$f" ] || continue
    v="$(conf "$f" | sed -nE 's/^(export[[:space:]]+|readonly[[:space:]]+|declare[[:space:]]+-[a-zA-Z]+[[:space:]]+|typeset[[:space:]]+-[a-zA-Z]+[[:space:]]+)?TMOUT=([0-9]+).*/\2/p' | tail -n1)"
    [ -n "$v" ] && ev "$f: TMOUT=$v (personal file, not counted)"
  done
  # the statements in reading order; /etc/environment first, as pam_env sets it before the shell starts
  out="$( {
      v="$(conf /etc/environment 2>/dev/null | sed -nE 's/^[[:space:]]*(export[[:space:]]+)?TMOUT=(.*)$/\2/p' | tail -n1)"
      [ -n "$v" ] && printf '/etc/environment\ttmout\t0\tall\tTMOUT=%s\n' "$v"
      sh_startup
    } | awk -F'\t' '
  function addv(v, c, s, k) { n++; V[n] = v; C[n] = c; S[n] = s; K[n] = k }
  function bad(v) { return v == "unset" || v + 0 < 1 || v + 0 > 600 }
  # put - a list of places without repeats; show - its first three and the number of the others
  function put(l, x) { return index(SUBSEP l SUBSEP, SUBSEP x SUBSEP) ? l : (l == "" ? x : l SUBSEP x) }
  function show(l,   n, a, i, r) { n = split(l, a, SUBSEP); r = a[1]; for (i = 2; i <= n && i <= 3; i++) r = r ", " a[i]; return r (n > 3 ? " and " (n - 3) " more" : "") }
  BEGIN { n = 0; addv("unset", 1, "not set", 0); ro = 0; rom = 0 }
  $2 == "file" { files = files " " $1; next }
  $2 != "tmout" && $2 != "cut" && !($2 == "dyn" && $5 ~ /TMOUT/) { next }
  {
    where = $1 ":" $3; ap = $4; md = "LN"
    if (index(ap, "/")) { md = substr(ap, index(ap, "/") + 1); ap = substr(ap, 1, index(ap, "/") - 1) }
    if (md == "N") { print "ev\t" where ": " $5 " (interactive non-login shells only, not counted)"; next }
    r = 0; hv = 0; val = ""; why = ""
    if ($2 == "cut") { hv = 1; val = "?"; why = $5 }
    else if ($2 == "dyn") { hv = 1; val = "?"; why = "eval or another indirect form" }
    else {
      nw = split($5, w, /[ \t]+/); cmd = w[1]
      if (cmd == "readonly") r = 1
      if (cmd == "declare" || cmd == "typeset") for (i = 2; i <= nw; i++) if (w[i] ~ /^-[a-zA-Z]*r/) r = 1
      for (i = 1; i <= nw; i++) if (substr(w[i], 1, 6) == "TMOUT=") { hv = 1; val = substr(w[i], 7) }
      if (cmd == "unset") { hv = 1; val = "unset" }
      gsub(/^["\047]|["\047]$/, "", val)
      if (hv && val != "unset" && val !~ /^[0-9]+$/) { val = "?"; why = "not a number" }
    }
    sw = (val == "?") ? where " (" why ")" : where
    if (ro && (hv || r)) { print "ev\t" where ": " $5 " (no effect: TMOUT is read-only here)"; next }
    print "ev\t" where ": " $5 (ap == "all" ? "" : " (conditional: " (ap == "some" ? "some accounts" : "condition not decided") ")")
    if (ap == "all") {
      if (hv) { if (rom) { for (i = 1; i <= n; i++) C[i] = 0; addv(val, 0, sw, 0) } else { n = 0; addv(val, 1, sw, 0) } }
      if (r) ro = 1
    } else {
      if (hv) { if (ap == "maybe") for (i = 1; i <= n; i++) C[i] = 0; addv(val, ap == "some", sw, ap == "some") }
      if (r) rom = 1
    }
  }
  END {
    for (i = 1; i <= n; i++) {
      t = (V[i] == "unset" && S[i] == "not set") ? "not set" : ((V[i] == "unset" ? "unset" : V[i]) " (" S[i] ")")
      if (V[i] == "?") unk = put(unk, S[i])
      else if (bad(V[i])) { if (C[i]) badc = put(badc, t); else badu = put(badu, S[i]) }
      else { if (good !~ (" " V[i] "s")) good = good " " V[i] "s"; if (C[i] && K[i]) some = put(some, V[i] " at " S[i]) }
    }
    print "files\t" files
    if (badc == "not set" && some != "") { print "FAIL\tTMOUT is set only for some accounts (" show(some) ", under a condition on the account); it is not set for the others"; exit }
    if (badc == "not set") { print "FAIL\tTMOUT is not set"; exit }
    if (badc != "") { print "FAIL\tTMOUT is not 1 to 600 seconds: " show(badc); exit }
    if (unk != "") { print "MANUAL\tTMOUT cannot be read at " show(unk); exit }
    if (badu != "") { print "MANUAL\tTMOUT depends on a condition at " show(badu); exit }
    print "PASS\tSession timeout" good
  }')"
  sh_finish "$out" TMOUT tmout
  { command -v csh >/dev/null 2>&1 || command -v tcsh >/dev/null 2>&1; } && csh=1
  for f in /etc/csh.cshrc /etc/csh.login; do
    [ -r "$f" ] || continue
    v="$(conf "$f" | sed -nE 's/^set[[:space:]]+autologout[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' | tail -n1)"
    [ -n "$v" ] && { ev "$f: autologout=$v (minutes)"; al="$v"; }
  done
  case "$st" in PASS) ;; FAIL) res FAIL "$sm (system start-up files; per-user files not read)"; return ;;
    *) res MANUAL "$sm (system start-up files; per-user files not read)"; return ;; esac
  if [ -n "$csh" ]; then
    ev "csh is installed"
    case "$al" in ''|*[!0-9]*) res FAIL "csh is installed but autologout is not set"; return ;; esac
    { [ "$al" -ge 1 ] && [ "$al" -le 10 ]; } || { res FAIL "csh autologout $al is 0 or above 10 minutes"; return; }
    sm="$sm, csh autologout $al min"
  fi
  res PASS "$sm (system start-up files; per-user files not read)"
}
