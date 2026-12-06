# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-12: TMOUT that an interactive bash login shell ends with: /etc/environment (pam_env), then /etc/profile and the
# files it sources, then the system bashrc (sh_startup); readonly honoured; root's own files as evidence. csh
# autologout in /etc/csh.cshrc and /etc/csh.login, used when csh or tcsh is installed
c_U-12() {
  local f v csh="" al="" st sm
  # per-user files are evidence only: they do not cover other accounts and are out of the reading order
  for f in /root/.bashrc /root/.profile /root/.bash_profile; do
    [ -r "$f" ] || continue
    v="$(conf "$f" | sed -nE 's/^(export[[:space:]]+|readonly[[:space:]]+|declare[[:space:]]+-[a-zA-Z]+[[:space:]]+|typeset[[:space:]]+-[a-zA-Z]+[[:space:]]+)?TMOUT=([0-9]+).*/\2/p' | tail -n1)"
    [ -n "$v" ] && ev "$f: TMOUT=$v (personal file, not counted)"
  done
  # the statements in reading order; /etc/environment first, as pam_env sets it before the shell starts
  local out; out="$( {
      v="$(conf /etc/environment 2>/dev/null | sed -nE 's/^[[:space:]]*(export[[:space:]]+)?TMOUT=(.*)$/\2/p' | tail -n1)"
      [ -n "$v" ] && printf '/etc/environment\ttmout\t0\tall\tTMOUT=%s\n' "$v"
      sh_startup
    } | awk -F'\t' '
  function addv(v, c, s) { n++; V[n] = v; C[n] = c; S[n] = s }
  function bad(v) { return v == "unset" || v == "?" || v + 0 < 1 || v + 0 > 600 }
  BEGIN { n = 0; addv("unset", 1, "not set"); ro = 0; rom = 0 }
  $2 == "file" { files = files " " $1; next }
  $2 != "tmout" { next }
  {
    where = $1 ":" $3; ap = $4; nw = split($5, w, /[ \t]+/); cmd = w[1]; r = 0; hv = 0; val = ""
    if (cmd == "readonly") r = 1
    if (cmd == "declare" || cmd == "typeset") for (i = 2; i <= nw; i++) if (w[i] ~ /^-[a-zA-Z]*r/) r = 1
    for (i = 1; i <= nw; i++) if (substr(w[i], 1, 6) == "TMOUT=") { hv = 1; val = substr(w[i], 7) }
    if (cmd == "unset") { hv = 1; val = "unset" }
    gsub(/^["\047]|["\047]$/, "", val)
    if (hv && val != "unset" && val !~ /^[0-9]+$/) val = "?"
    if (ro && (hv || r)) { print "ev\t" where ": " $5 " (no effect: TMOUT is read-only here)"; next }
    print "ev\t" where ": " $5 (ap == "all" ? "" : " (conditional: " (ap == "some" ? "some accounts" : "condition not decided") ")")
    if (ap == "all") {
      if (hv) { if (rom) { for (i = 1; i <= n; i++) C[i] = 0; addv(val, 0, where) } else { n = 0; addv(val, 1, where) } }
      if (r) ro = 1
    } else {
      if (hv) { if (ap == "maybe") for (i = 1; i <= n; i++) C[i] = 0; addv(val, ap == "some", where) }
      if (r) rom = 1
    }
  }
  END {
    for (i = 1; i <= n; i++) {
      t = (V[i] == "unset" && S[i] == "not set") ? "not set" : ((V[i] == "unset" ? "unset" : V[i]) " (" S[i] ")")
      if (V[i] == "?") unk = unk " " S[i]
      else if (bad(V[i])) { if (C[i]) badc = badc ", " t; else badu = badu " " S[i] }
      else { if (good !~ (" " V[i] "s")) good = good " " V[i] "s" }
    }
    print "files\t" files
    if (badc == ", not set") { print "FAIL\tTMOUT is not set"; exit }
    if (badc != "") { print "FAIL\tTMOUT is not 1 to 600 seconds: " substr(badc, 3); exit }
    if (unk != "") { print "MANUAL\tTMOUT is not a number at" unk; exit }
    if (badu != "") { print "MANUAL\tTMOUT depends on a condition at" badu; exit }
    print "PASS\tSession timeout" good
  }')"
  ev "start-up files read (interactive bash login shell):$(printf '%s\n' "$out" | sed -n 's/^files\t//p')"
  printf '%s\n' "$out" | sed -n 's/^ev\t//p' | ev_lines
  st="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $1 }')"
  sm="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $2 }') (system start-up files; per-user files not read)"
  # a start-up file that sets TMOUT but is not reached from /etc/profile: the reading order is not known
  for f in /etc/profile.d/*.sh /etc/bash.bashrc /etc/bashrc; do
    [ -r "$f" ] || continue
    case " $(printf '%s\n' "$out" | sed -n 's/^files\t//p') " in *" $f "*) continue ;; esac
    head -c 1048576 "$f" 2>/dev/null | sh_stmts all | grep -q '^tmout' || continue
    ev "$f sets TMOUT but is not sourced by the files read"
    st=MANUAL; sm="TMOUT is set in $f, which the start-up files read here do not source (per-user files not read)"
  done
  { command -v csh >/dev/null 2>&1 || command -v tcsh >/dev/null 2>&1; } && csh=1
  for f in /etc/csh.cshrc /etc/csh.login; do
    [ -r "$f" ] || continue
    v="$(conf "$f" | sed -nE 's/^set[[:space:]]+autologout[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' | tail -n1)"
    [ -n "$v" ] && { ev "$f: autologout=$v (minutes)"; al="$v"; }
  done
  case "$st" in PASS) ;; FAIL) res FAIL "$sm"; return ;; *) res MANUAL "$sm"; return ;; esac
  if [ -n "$csh" ]; then
    ev "csh is installed"
    case "$al" in ''|*[!0-9]*) res FAIL "csh is installed but autologout is not set"; return ;; esac
    { [ "$al" -ge 1 ] && [ "$al" -le 10 ]; } || { res FAIL "csh autologout $al is 0 or above 10 minutes"; return; }
    sm="${sm% (system*}${csh:+, csh autologout ${al} min} (system start-up files; per-user files not read)"
  fi
  res PASS "$sm"
}
