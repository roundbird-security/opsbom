# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-30: the umask that sessions start with (UMASK and USERGROUPS_ENAB in login.defs, pam_umask in the session stacks
# read with pam_lines, and whether its module applies USERGROUPS_ENAB), the umask that an interactive bash login shell ends with and the
# one that an interactive non-login shell started from it ends with (sh_startup: /etc/profile and the files it
# sources, then the system bashrc; conditions, octal and symbolic modes), and the umask lines of /etc/csh.cshrc and
# /etc/csh.login when csh or tcsh is installed
c_U-30() {
  local f v l ug pf pl="" pam="" pmask="" pug=0 pwhy=defs out st sm pv csh=""
  l="$(login_defs UMASK || true)"; ug="$(login_defs USERGROUPS_ENAB || true)"
  [ -n "$l" ] && ev "login.defs UMASK=$l"; [ -n "$ug" ] && ev "login.defs USERGROUPS_ENAB=$ug"
  # pam_umask in a session stack of the login services (sshd, login, su, cron through the common stacks)
  for pf in /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive /etc/pam.d/system-auth \
            /etc/pam.d/password-auth /etc/pam.d/postlogin /etc/pam.d/sshd /etc/pam.d/login /etc/pam.d/su /etc/pam.d/su-l; do
    pl="$(pam_lines "$pf" | cut -f2- | awk '{ t = $1; sub(/^-/, "", t) } t == "session" && /pam_umask\.so/' | head -n1)"
    [ -n "$pl" ] && { pam="$pf"; break; }
  done
  if [ -n "$pam" ]; then
    ev "$pam: $pl"
    pmask="$(arg_val "$pl" umask || true)"
    # pam_umask gives an account whose primary group is its user-private group the group bits of the owner (pug 1;
    # 2 when it is not known). The usergroups option does so in every build. A build that reads USERGROUPS_ENAB
    # (Debian and Ubuntu; the module file names it) also does so when it is yes, and its nousergroups option does
    # not turn that off; with umask= given, Linux-PAM 1.4 and older do not read USERGROUPS_ENAB, 1.5.3 does.
    case " $pl " in *" usergroups "*) pug=1; pwhy=option ;; esac
    if [ "$pug" = 0 ] && [ "$(printf '%s' "$ug" | tr 'A-Z' 'a-z')" = yes ]; then
      pug=2
      for f in /lib/security/pam_umask.so /lib/*/security/pam_umask.so /lib64/security/pam_umask.so \
               /usr/lib/security/pam_umask.so /usr/lib/*/security/pam_umask.so /usr/lib64/security/pam_umask.so; do
        [ -f "$f" ] || continue
        if grep -q USERGROUPS_ENAB "$f" 2>/dev/null; then pug=1; ev "$f reads USERGROUPS_ENAB"
        else pug=0; ev "$f does not read USERGROUPS_ENAB"; fi
        break
      done
      if [ "$pug" = 1 ] && [ -n "$pmask" ]; then
        pv="$(pkg_version libpam-modules)"; ev "libpam-modules ${pv:-version not known}"
        case "$pv" in 0.*|1.[0-4].*|1.[0-4]) pug=0 ;; 1.5.[3-9]*|1.5.[1-9][0-9]*|1.[6-9]*|[2-9]*) pug=1 ;; *) pug=2 ;; esac
      fi
    fi
  fi
  { command -v csh >/dev/null 2>&1 || command -v tcsh >/dev/null 2>&1; } && csh=1
  out="$( {
      if [ -n "$csh" ]; then
        for f in /etc/csh.cshrc /etc/csh.login; do
          [ -r "$f" ] || continue
          conf "$f" | sed -nE 's/^[[:space:]]*umask[[:space:]]+([0-7]{1,4})([[:space:]].*)?$/\1/p' | while IFS= read -r v; do
            printf 'csh\t%s\t%s\n' "$f" "$v"
          done
        done
      fi
      sh_startup
    } | awk -F'\t' -v l="$l" -v pam="$pam" -v pmask="$pmask" -v pug="$pug" -v pwhy="$pwhy" '
  function o3(s) { s = "000" s; return substr(s, length(s) - 2) }
  function ok(m) { return int(substr(m, 2, 1) / 2) % 2 == 1 && int(substr(m, 3, 1) / 2) % 2 == 1 }
  function bit(a, k) { return int(a / k) % 2 }
  # sym - mask m after the symbolic mode spec (who [ugoa], op [-+=], perms [rwx]); "?" when it cannot be read
  function sym(spec, m,   n, cl, i, j, k, w, op, p, a, need, r) {
    for (j = 1; j <= 3; j++) { a[j] = (m == "?") ? 0 : 7 - substr(m, j, 1); need[j] = 1 }
    n = split(spec, cl, ",")
    for (i = 1; i <= n; i++) {
      if (cl[i] !~ /^[ugoa]*[-+=][rwx]*$/) return "?"
      match(cl[i], /[-+=]/); w = substr(cl[i], 1, RSTART - 1); op = substr(cl[i], RSTART, 1); r = substr(cl[i], RSTART + 1)
      p = (index(r, "r") ? 4 : 0) + (index(r, "w") ? 2 : 0) + (index(r, "x") ? 1 : 0)
      if (w == "" || index(w, "a")) w = "ugo"
      for (j = 1; j <= 3; j++) {
        if (!index(w, substr("ugo", j, 1))) continue
        if (op == "=") { a[j] = p; need[j] = 0 }
        else for (k = 4; k >= 1; k = k / 2) if (bit(p, k)) a[j] += (op == "+") ? (bit(a[j], k) ? 0 : k) : (bit(a[j], k) ? -k : 0)
      }
    }
    if (m == "?" && need[1] + need[2] + need[3] > 0) return "?"
    return (7 - a[1]) "" (7 - a[2]) "" (7 - a[3])
  }
  # newv - mask that the umask arguments t give from mask m; "" when they only print it
  function newv(t, m,   nw, w, i) {
    nw = split(t, w, /[ \t]+/)
    for (i = 1; i <= nw; i++) {
      gsub(/^["\047]|["\047]$/, "", w[i])
      if (w[i] == "" || w[i] ~ /^-[Sp]+$/) continue
      if (w[i] ~ /^[0-7]+$/ && length(w[i]) <= 4) return o3(w[i])
      return m == "inherit" ? sym(w[i], "?") : sym(w[i], m)
    }
    return ""
  }
  function fixed(v, s, c) { nf++; XV[nf] = v; XS[nf] = s; XC[nf] = c }
  # the values of a shell: m is L (login) or N (non-login); NL marks a value that only non-login shells set
  function addv(m, v, c, s, nl,   k) { k = ++n[m]; V[m, k] = v; C[m, k] = c; S[m, k] = s; NL[m, k] = nl }
  function lbl(s) { return s == "@upg" ? us : "(" s ")" }
  function name(s, c) { return s (c == "some" ? ", some accounts" : "") }
  # put - a list of places without repeats; show - its first three and the number of the others
  function put(l, x) { return index(SUBSEP l SUBSEP, SUBSEP x SUBSEP) ? l : (l == "" ? x : l SUBSEP x) }
  function show(l,   n, a, i, r) { n = split(l, a, SUBSEP); r = a[1]; for (i = 2; i <= n && i <= 3; i++) r = r ", " a[i]; return r (n > 3 ? " and " (n - 3) " more" : "") }
  # stmt - one umask statement (t its arguments; "?" for a value that is not read) applied to the values of shell m
  function stmt(m, t, ap, where, nl,   a0, i, j) {
    a0 = (t == "?") ? "?" : newv(t, "inherit")
    if (a0 == "") return
    if (ap == "all") {
      if (m == "L" && a0 != "?") shl = 1
      if (a0 ~ /^[0-7]+$/ || a0 == "?") { n[m] = 0; addv(m, a0, 1, where, nl) }
      else for (i = 1; i <= n[m]; i++) { V[m, i] = newv(t, V[m, i]); S[m, i] = where; NL[m, i] = nl }
      return
    }
    if (ap == "maybe") for (i = 1; i <= n[m]; i++) C[m, i] = 0
    if (a0 ~ /^[0-7]+$/ || a0 == "?") addv(m, a0, ap == "some", name(where, ap), nl)
    else { j = n[m]; for (i = 1; i <= j; i++) addv(m, newv(t, V[m, i]), ap == "some", name(where, ap), nl) }
  }
  BEGIN {
    n["L"] = 0; n["N"] = 0; nf = 0; any = 0; ph = 0; shl = 0
    if (l ~ /^[0-7]+$/) { fixed(o3(l), "login.defs", 1); addv("L", o3(l), 1, "login.defs", 0); any = 1 } else addv("L", "inherit", 1, "-", 0)
    if (pam != "") {
      b = (pmask ~ /^[0-7]+$/) ? o3(pmask) : ((l ~ /^[0-7]+$/) ? o3(l) : "")
      if (pmask ~ /^[0-7]+$/) { fixed(b, "pam_umask umask= in " pam, 1); addv("L", b, 1, "pam_umask umask= in " pam, 0); any = 1 }
      if (pug > 0 && b != "") {
        u = substr(b, 1, 1) substr(b, 1, 1) substr(b, 3, 1)
        fixed(u, "@upg", pug == 1); addv("L", u, pug == 1, "@upg", 0); any = 1
      }
    }
  }
  $1 == "csh" { any = 1; fixed(o3($3), $2, 1); print "ev\t" $2 ": umask " $3; next }
  $2 == "file" { files = files " " $1; next }
  $2 == "phase" {
    # a non-login shell starts with the umask of the login shell that started it
    ph = 1; n["N"] = n["L"]
    for (i = 1; i <= n["L"]; i++) { V["N", i] = V["L", i]; C["N", i] = C["L", i]; S["N", i] = S["L", i]; NL["N", i] = 0 }
    next
  }
  $2 != "umask" && $2 != "cut" && !($2 == "dyn" && $5 ~ /umask/) { next }
  {
    where = $1 ":" $3; ap = $4; md = "LN"; any = 1
    if (index(ap, "/")) { md = substr(ap, index(ap, "/") + 1); ap = substr(ap, 1, index(ap, "/") - 1) }
    t = $5
    if ($2 == "cut") { t = "?"; where = where " (" $5 ")" }
    else if ($2 == "dyn") { t = "?"; where = where " (eval or another indirect form)" }
    nlo = (md == "N")
    print "ev\t" where ": umask " ($2 == "umask" ? $5 : "not read") (ap == "all" ? "" : " (conditional: " (ap == "some" ? "some accounts" : "condition not decided") ")") (nlo ? " (interactive non-login shells)" : "")
    if (!ph) { if (md != "N") stmt("L", t, ap, where, 0); next }
    if (md != "N") stmt("L", t, ap, where, 0)
    if (md != "L") stmt("N", t, ap, where, nlo)
  }
  END {
    print "files\t" files
    if (!any) { print "FAIL\tNo UMASK setting found"; exit }
    # the sessions that get the mask of pam_umask: also login shells unless a start-up file of the shell sets one
    us = "(for accounts with a user-private group in " (shl ? "sessions through PAM that read no shell start-up file: su without -, sftp, cron jobs, remote commands" : "every session through PAM, login shells included") "; pam_umask in " pam
    us = us (pwhy == "option" ? " with the usergroups option; remedy: remove that option)" : " with USERGROUPS_ENAB yes; remedy: USERGROUPS_ENAB no in /etc/login.defs)")
    if (pug == 2) us = substr(us, 1, length(us) - 1) ", if the module applies USERGROUPS_ENAB)"
    for (i = 1; i <= nf; i++) if (!ok(XV[i])) { if (XC[i]) badc = put(badc, XV[i] " " lbl(XS[i])); else badu = put(badu, XV[i] " " lbl(XS[i])) }
    for (i = 1; i <= n["L"]; i++) {
      v = V["L", i]
      if (v == "inherit" || S["L", i] == "@upg") continue
      if (v == "?") unk = put(unk, S["L", i])
      else if (!ok(v)) { if (C["L", i]) badc = put(badc, v " " lbl(S["L", i])); else badu = put(badu, v " " lbl(S["L", i])) }
      else if (index(good, " " v) == 0) good = good " " v
    }
    # a non-login shell adds only what the statements that run in non-login shells only set
    for (i = 1; i <= n["N"]; i++) {
      if (!NL["N", i]) continue
      v = V["N", i]
      if (v == "?") { if (!index(SUBSEP unk SUBSEP, SUBSEP S["N", i] SUBSEP)) nunk = put(nunk, S["N", i] " in interactive non-login shells") }
      else if (!ok(v)) { if (C["N", i]) nbadc = put(nbadc, v " " lbl(S["N", i])); else nbadu = put(nbadu, v " " lbl(S["N", i])) }
    }
    for (i = 1; i <= nf; i++) if (ok(XV[i]) && index(good, " " XV[i]) == 0) good = good " " XV[i]
    nl = "interactive non-login shells: "
    if (badc != "" || nbadc != "") {
      if (badc != "") m = "UMASK weaker than 022: " show(badc) (nbadc != "" ? "; " nl show(nbadc) : "")
      else m = "UMASK weaker than 022 in " nl show(nbadc)
      print "FAIL\t" m; exit
    }
    if (unk != "" || nunk != "") { print "MANUAL\tumask cannot be read at " show(unk (unk != "" && nunk != "" ? SUBSEP : "") nunk); exit }
    if (badu != "" || nbadu != "") {
      print "MANUAL\tumask depends on a condition: " show(badu) (badu != "" && nbadu != "" ? "; " : "") (nbadu != "" ? nl show(nbadu) : ""); exit
    }
    print "PASS\tUMASK settings are 022 or stricter:" good
  }')"
  sh_finish "$out" umask umask
  case "$sm" in *"some accounts"*|*"user-private group"*) ev "note: a weaker umask for accounts with a user-private group is a distribution convention; the check criterion is 022 for every account" ;; esac
  sm="$sm (per-user files not read)"
  case "$st" in PASS) res PASS "$sm" ;; FAIL) res FAIL "$sm" ;; *) res MANUAL "$sm" ;; esac
}
