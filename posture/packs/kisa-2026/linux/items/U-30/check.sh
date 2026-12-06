# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-30: the umask that sessions start with (UMASK and USERGROUPS_ENAB in login.defs, pam_umask in the session
# stacks and whether its module reads USERGROUPS_ENAB), the umask that an interactive bash login shell ends with (sh_startup: /etc/profile, the files it
# sources, the system bashrc; conditions, octal and symbolic modes) and umask lines in /etc/csh.cshrc and
# /etc/csh.login
c_U-30() {
  local f v l ug pf pl="" pam="" pmask="" pug=0 out st sm
  l="$(login_defs UMASK || true)"; ug="$(login_defs USERGROUPS_ENAB || true)"
  [ -n "$l" ] && ev "login.defs UMASK=$l"; [ -n "$ug" ] && ev "login.defs USERGROUPS_ENAB=$ug"
  # pam_umask in a session stack of the login services (sshd, login, su, cron through the common stacks)
  for pf in /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive /etc/pam.d/system-auth \
            /etc/pam.d/password-auth /etc/pam.d/postlogin /etc/pam.d/sshd /etc/pam.d/login /etc/pam.d/su /etc/pam.d/su-l; do
    pl="$(conf "$pf" | awk '{ t = $1; sub(/^-/, "", t) } t == "session" && /pam_umask\.so/' | head -n1)"
    [ -n "$pl" ] && { pam="$pf"; break; }
  done
  if [ -n "$pam" ]; then
    ev "$pam: $pl"
    pmask="$(arg_val "$pl" umask || true)"
    # pam_umask gives the group bits of the owner to an account whose primary group is its user-private group with
    # the usergroups option; builds that read USERGROUPS_ENAB from login.defs (the module file names it) also do
    # so when it is yes and no umask= option is given. pug: 1 applies, 2 the module file was not found
    case " $pl " in
      *" nousergroups "*) ;;
      *" usergroups "*) pug=1 ;;
      *) if [ -z "$pmask" ] && [ "$(printf '%s' "$ug" | tr 'A-Z' 'a-z')" = yes ]; then
           pug=2
           for f in /lib/security/pam_umask.so /lib/*/security/pam_umask.so /lib64/security/pam_umask.so \
                    /usr/lib/security/pam_umask.so /usr/lib/*/security/pam_umask.so /usr/lib64/security/pam_umask.so; do
             [ -f "$f" ] || continue
             if grep -q USERGROUPS_ENAB "$f" 2>/dev/null; then pug=1; ev "$f reads USERGROUPS_ENAB"; else pug=0; ev "$f does not read USERGROUPS_ENAB"; fi
             break
           done
         fi ;;
    esac
  fi
  out="$( {
      for f in /etc/csh.cshrc /etc/csh.login; do
        [ -r "$f" ] || continue
        for v in $(conf "$f" | sed -nE 's/^[[:space:]]*umask[[:space:]]+([0-7]{1,4})([[:space:]].*)?$/\1/p'); do printf 'csh\t%s\t%s\n' "$f" "$v"; done
      done
      sh_startup
    } | awk -F'\t' -v l="$l" -v pam="$pam" -v pmask="$pmask" -v pug="$pug" '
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
  function addv(v, c, s) { n++; V[n] = v; C[n] = c; S[n] = s }
  function name(s, c) { return s (c == "some" ? ", some accounts" : "") }
  function put(lst, x) { return index(lst ", ", ", " x ", ") ? lst : lst ", " x }
  BEGIN {
    n = 0; nf = 0; any = 0
    if (l ~ /^[0-7]+$/) { fixed(o3(l), "login.defs", 1); addv(o3(l), 1, "login.defs"); any = 1 } else addv("inherit", 1, "-")
    if (pam != "") {
      b = (pmask ~ /^[0-7]+$/) ? o3(pmask) : ((l ~ /^[0-7]+$/) ? o3(l) : "")
      if (pmask ~ /^[0-7]+$/) { fixed(b, "pam_umask umask= in " pam, 1); addv(b, 1, "pam_umask umask= in " pam); any = 1 }
      if (pug > 0 && b != "") {
        u = substr(b, 1, 1) substr(b, 1, 1) substr(b, 3, 1)
        t = "pam_umask in " pam ", accounts with a user-private group" (pug == 2 ? ", if the module reads USERGROUPS_ENAB" : "")
        fixed(u, t, pug == 1); addv(u, pug == 1, t); any = 1
      }
    }
  }
  $1 == "csh" { any = 1; fixed(o3($3), $2, 1); print "ev\t" $2 ": umask " $3; next }
  $2 == "file" { files = files " " $1; next }
  $2 != "umask" { next }
  {
    where = $1 ":" $3; ap = $4; any = 1
    print "ev\t" where ": umask " $5 (ap == "all" ? "" : " (conditional: " (ap == "some" ? "some accounts" : "condition not decided") ")")
    a0 = newv($5, "inherit")
    if (a0 == "") next
    if (ap == "all") {
      if (a0 ~ /^[0-7]+$/) { n = 0; addv(a0, 1, where) } else for (i = 1; i <= n; i++) { V[i] = newv($5, V[i]); S[i] = where }
      next
    }
    if (ap == "maybe") for (i = 1; i <= n; i++) C[i] = 0
    if (a0 ~ /^[0-7]+$/) addv(a0, ap == "some", name(where, ap))
    else { m = n; for (i = 1; i <= m; i++) addv(newv($5, V[i]), ap == "some", name(where, ap)) }
  }
  END {
    print "files\t" files
    if (!any) { print "FAIL\tNo UMASK setting found"; exit }
    for (i = 1; i <= nf; i++) if (!ok(XV[i])) { if (XC[i]) badc = put(badc, XV[i] " (" XS[i] ")"); else badu = put(badu, XV[i] " (" XS[i] ")") }
    for (i = 1; i <= n; i++) {
      if (V[i] == "inherit") continue
      if (V[i] == "?") unk = put(unk, S[i])
      else if (!ok(V[i])) { if (C[i]) badc = put(badc, V[i] " (" S[i] ")"); else badu = put(badu, V[i] " (" S[i] ")") }
      else if (index(good, " " V[i]) == 0) good = good " " V[i]
    }
    for (i = 1; i <= nf; i++) if (ok(XV[i]) && index(good, " " XV[i]) == 0) good = good " " XV[i]
    if (badc != "") { print "FAIL\tUMASK weaker than 022: " substr(badc, 3); exit }
    if (unk != "") { print "MANUAL\tumask mode not read at " substr(unk, 3); exit }
    if (badu != "") { print "MANUAL\tumask depends on a condition: " substr(badu, 3); exit }
    print "PASS\tUMASK settings are 022 or stricter:" good
  }')"
  ev "start-up files read (interactive bash login shell):$(printf '%s\n' "$out" | sed -n 's/^files\t//p')"
  printf '%s\n' "$out" | sed -n 's/^ev\t//p' | ev_lines
  st="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $1 }')"
  sm="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $2 }')"
  case "$sm" in *"some accounts"*|*"user-private group"*) ev "note: a weaker umask for accounts with a user-private group is a distribution convention; the check criterion is 022 for every account" ;; esac
  # a start-up file that sets a umask but is not reached from /etc/profile: the reading order is not known
  for f in /etc/profile.d/*.sh /etc/bash.bashrc /etc/bashrc; do
    [ -r "$f" ] || continue
    case " $(printf '%s\n' "$out" | sed -n 's/^files\t//p') " in *" $f "*) continue ;; esac
    head -c 1048576 "$f" 2>/dev/null | sh_stmts all | grep -q '^umask' || continue
    ev "$f sets a umask but is not sourced by the files read"
    [ "$st" = FAIL ] || { st=MANUAL; sm="umask is set in $f, which the start-up files read here do not source"; }
  done
  sm="${sm:-umask could not be evaluated} (per-user files not read)"
  case "$st" in PASS) res PASS "$sm" ;; FAIL) res FAIL "$sm" ;; *) res MANUAL "$sm" ;; esac
}
