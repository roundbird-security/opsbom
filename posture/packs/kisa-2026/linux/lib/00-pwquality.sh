# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# pwq_version - installed version of libpwquality from the package database (dpkg-query, or rpm through rpm_ro);
# prints nothing when it cannot be read
pwq_version() {
  local v
  if command -v dpkg-query >/dev/null 2>&1; then
    v="$(dpkg-query -W -f '${db:Status-Abbrev} ${Version}\n' libpwquality1 2>/dev/null | awk '$1 ~ /^.i/ { print $2; exit }')"
  else v="$(rpm_ro -q --qf '%{VERSION}\n' libpwquality 2>/dev/null | head -n1)"; fi
  v="${v#*:}"
  printf '%s' "${v%%-*}"
}
# pwq_vnum VERSION - VERSION as one number (1.4.2 -> 1004002); nothing when VERSION is empty or not a version
pwq_vnum() {
  local re='^([0-9]{1,4})\.([0-9]{1,4})(\.([0-9]{1,4}))?'
  [[ "$1" =~ $re ]] || return 0
  echo $(( 10#${BASH_REMATCH[1]} * 1000000 + 10#${BASH_REMATCH[2]} * 1000 + 10#${BASH_REMATCH[4]:-0} ))
}
# pwq_files VNUM MAIN - the pwquality files in the order libpwquality VNUM reads them, as records for pwq_model:
# "H<TAB>F<TAB>FILE<TAB>confd|main" and the file's lines each after "L", or "H<TAB>U<TAB>FILE" for a file that is not
# read here (not a readable regular file, under /proc, /sys or /dev, over 1 MiB, more than 64 files). MAIN.d is read
# from 1.3.0 on (and when VNUM is empty): every entry whose name ends at its first ".conf", dot files included, in
# byte order, before MAIN. A missing file and a directory are skipped, as libpwquality skips them
pwq_files() {
  local vn="$1" main="$2" d="$2.d" f names
  if [ -z "$vn" ] || [ "$vn" -ge 1003000 ]; then
    if [ -e "$d" ] || [ -L "$d" ]; then
      if [ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ] && ! sys_path "$d"; then
        names="$(find "$d" -mindepth 1 -maxdepth 1 -printf '%f\0' 2>/dev/null | tr '\n\0' '?\n' | sort | awk '{ i = index($0, ".conf"); if (i && i + 4 == length($0)) print }')"
        if [ "$(printf '%s\n' "$names" | sed '/^$/d' | wc -l)" -gt 64 ]; then printf 'H\tU\t%s\n' "$d"
        else while IFS= read -r f; do [ -n "$f" ] && pwq_file "$d/$f" confd; done <<< "$names"; fi
      else printf 'H\tU\t%s\n' "$d"; fi
    fi
  fi
  pwq_file "$main" main
}
# pwq_file FILE KIND - one file for pwq_files
pwq_file() {
  [ -e "$1" ] || return 0
  [ -d "$1" ] && return 0
  if [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" && [ "$(head -c 1048577 "$1" 2>/dev/null | wc -c)" -le 1048576 ]; then
    printf 'H\tF\t%s\t%s\n' "$1" "$2"; head -c 1048576 "$1" 2>/dev/null | awk '{ print "L" $0 }'
  else printf 'H\tU\t%s\n' "$1"; fi
}
# pwq_model VNUM [MAIN] - the settings that libpwquality VNUM (empty: not known) takes from MAIN (default
# /etc/security/pwquality.conf) and MAIN.d, read as settings.c reads them: text from # on dropped, the name up to
# white space or =, names compared without case, an integer the whole value (strtol); the first unknown name, bad
# integer or line of 1023 characters or more ends the file, and in MAIN.d also ends the reading before MAIN. Prints
# "V<TAB>KEY<TAB>VALUE<TAB>FILE:LINE<TAB>CERTAIN" for minlen, the four credits, enforce_for_root and enforcing (VALUE
# empty when not set; CERTAIN 0 when a file that was not read, a name that only some versions know, or MAIN.d of an
# unknown version could change it), "S<TAB>FILE:LINE<TAB>REASON" where reading ends, "U<TAB>REASON" for the first
# uncertainty
pwq_model() {
  local vn="$1" main="${2:-/etc/security/pwquality.conf}" ks ms newer=0
  local k0="difok:i minlen:i dcredit:i ucredit:i lcredit:i ocredit:i minclass:i maxrepeat:i maxclassrepeat:i maxsequence:i gecoscheck:i badwords:s dictpath:s"
  local k130="dictcheck:i" k140="usercheck:i enforcing:i" k141="retry:i enforce_for_root:f local_users_only:f" k143="usersubstr:i"
  ks="$k0"; ms=""
  if [ -z "$vn" ] || [ "$vn" -lt 1002002 ]; then vn=""; ms="$k130 $k140 $k141 $k143"
  else
    [ "$vn" -ge 1003000 ] && ks="$ks $k130"
    [ "$vn" -ge 1004000 ] && ks="$ks $k140"
    if [ "$vn" -ge 1004002 ]; then ks="$ks $k141"; elif [ "$vn" -eq 1004001 ]; then ms="$k141"; fi
    [ "$vn" -ge 1004003 ] && ks="$ks $k143"
    [ "$vn" -gt 1004005 ] && newer=1
  fi
  pwq_files "$vn" "$main" | awk -F'\t' -v ks="$ks" -v ms="$ms" -v newer="$newer" -v vn="$vn" '
    function why(s) { if (ur == "") ur = s }
    function stop(r) {
      if (u || cdu) { why(at " (" r "; it may end the reading)"); u = 1; fstop = 1; if (kind == "confd") cdstop = 1; return }
      if (S == "") S = at "\t" r
      fstop = 1; if (kind == "confd") stopped = 1
    }
    BEGIN { n = split(ks, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, ":"); T[b[1]] = b[2] }
            n = split(ms, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, ":"); M[b[1]] = b[2] }
            split("minlen dcredit ucredit lcredit ocredit enforce_for_root enforcing", a, " ")
            for (i in a) { W[a[i]] = 1; C[a[i]] = 1 } }
    $1 == "H" {
      if (stopped) next
      if ($2 == "U") { why($3 " is not read here"); u = 1; for (k in W) C[k] = 0; next }
      file = $3; kind = $4; nr = 0; fstop = 0
      if (kind == "confd" && cdstop) fstop = 1
      cdu = (vn == "" && kind == "confd")
      if (cdu) why(file " (pwquality.conf.d is read from libpwquality 1.3.0 on; the version is not known)")
      next }
    { if (stopped || fstop) next
      nr++; line = substr($0, 2); at = file ":" nr
      if (length(line) >= 1023) { stop("a line of 1023 characters or more"); next }
      sub(/#.*/, "", line); sub(/[ \t\r\f\v]+$/, "", line); sub(/^[ \t\r\f\v]+/, "", line)
      if (line == "") next
      p = match(line, /[ \t\r\f\v=]/); name = p ? substr(line, 1, p - 1) : line; v = ""
      if (p) { eq = (substr(line, p, 1) == "="); v = substr(line, p + 1)
        while (v != "") { c = substr(v, 1, 1)
          if (c != "=" || eq) { if (c ~ /[ \t\r\f\v]/) { v = substr(v, 2); continue } else break }
          eq = 1; v = substr(v, 2) } }
      k = tolower(name); t = (k in T) ? T[k] : ""
      if (t == "") {
        if ((k in M) || newer) {
          if (vn == 1004001) why(at " (libpwquality 1.4.1 reads " name " with a defect: it sets the value and ends the reading)")
          else if (newer) why(at " (" name " is not known to libpwquality 1.4.5, the newest version modelled here)")
          else why(at " (" name " is known to some libpwquality versions only; the installed version is not known)")
          u = 1
          if (k in W) { V[k] = v; WH[k] = at; C[k] = 0 }
          next }
        stop("unknown setting " name); next }
      if (t == "i" && (v !~ /^[+-]?[0-9]+$/ || v + 0 >= 2147483647 || v + 0 <= -2147483648)) { stop("not an integer: " name); next }
      if (k in W) { V[k] = v; WH[k] = at; C[k] = !(u || cdu) } }
    END { for (k in W) print "V\t" k "\t" V[k] "\t" WH[k] "\t" C[k]
          if (S != "") print "S\t" S
          if (ur != "") print "U\t" ur }'
}
# pam_pw_stack FILE - the password lines of FILE (pam_lines; the type without case and without a leading -) as
# "LINE<TAB>CONTROL<TAB>MODULE<TAB>ARGUMENTS", and the @include lines of Debian as "LINE<TAB>@include<TAB>FILE<TAB>".
# The words are split as Linux-PAM splits them (_pam_tokenize): blanks separate words, and a word that starts with [
# runs to the first ] (\] in it stands for ]); such a word is written back as [TEXT] with ] in TEXT as \]. The
# arguments are separated by \037. Status 2 when FILE is not read (pam_lines)
pam_pw_stack() {
  local l; l="$(pam_lines "$1")" || return 2
  printf '%s\n' "$l" | awk '
    function words(s,   n, i, L, c, t) {
      n = 0; i = 1; L = length(s)
      while (1) {
        while (i <= L && index(" \t", substr(s, i, 1))) i++
        if (i > L) break
        t = ""
        if (substr(s, i, 1) == "[") {
          for (i++; i <= L && substr(s, i, 1) != "]"; i++) {
            if (substr(s, i, 2) == "\\]") i++
            c = substr(s, i, 1); t = t (c == "]" ? "\\]" : c)
          }
          i++; t = "[" t "]"
        } else for (; i <= L && !index(" \t", substr(s, i, 1)); i++) t = t substr(s, i, 1)
        W[++n] = t
      }
      return n
    }
    { p = index($0, "\t"); n = words(substr($0, p + 1)); ty = W[1]
      if (ty == "@include") { print substr($0, 1, p - 1) "\t@include\t" W[2] "\t"; next }
      sub(/^-/, "", ty); if (tolower(ty) != "password") next
      a = ""; for (j = 4; j <= n; j++) a = a (j > 4 ? "\037" : "") W[j]
      print substr($0, 1, p - 1) "\t" W[2] "\t" W[3] "\t" a }'
}
# pam_cx_line FILE - "LINE<TAB>pwquality|cracklib<TAB>CONTROL<TAB>ARGUMENTS" (pam_pw_stack) of the complexity module
# of the password stack of FILE: the first pam_pwquality line, else the first pam_cracklib line; status 2 when FILE is
# not read
pam_cx_line() {
  local l; l="$(pam_pw_stack "$1")" || return 2
  printf '%s\n' "$l" | awk -F'\t' '$3 ~ /(^|\/)pam_pwquality\.so$/ { if (!q) q = $1 "\tpwquality\t" $2 "\t" $4 }
    $3 ~ /(^|\/)pam_cracklib\.so$/ { if (!c) c = $1 "\tcracklib\t" $2 "\t" $4 } END { if (q) print q; else if (c) print c }'
}
# pam_cx_stick FILE LINE CONTROL - whether a new password that the complexity module at LINE of FILE rejects stays
# rejected. "yes" when CONTROL is requisite, or a bracketed control whose action for maxtries and for authtok_err (the
# returns of a rejection, after retries and without them; each else default, else bad) is die. Otherwise the stack goes
# on, and a later module that asks for the new password itself sets the rejected one: "no<TAB>LINE<TAB>MODULE" for a
# later pam_unix, pam_pwhistory, pam_pwquality or pam_cracklib without use_authtok or use_first_pass;
# "unknown<TAB>LINE<TAB>REASON" for a later include, substack or @include, or another module without those arguments
# (pam_deny, pam_permit, pam_warn and pam_echo read no password); "unknown" too when CONTROL is not read here and such
# a module follows; else "yes"
pam_cx_stick() {
  local l; l="$(pam_pw_stack "$1")" || { printf 'unknown\t%s\t%s is not read\n' "$2" "$1"; return; }
  printf '%s\n' "$l" | awk -F'\t' -v at="$2" -v ctl="$3" '
    function act(v) { return (v in A) ? A[v] : (("default" in A) ? A["default"] : "bad") }
    BEGIN {
      c = tolower(ctl); stick = 0; cu = 0
      if (c == "requisite") stick = 1
      else if (c == "required" || c == "optional" || c == "sufficient") stick = 0
      else if (ctl ~ /^\[.*\]$/) {
        n = split(substr(ctl, 2, length(ctl) - 2), P, /[ \t]+/)
        rv = "success open_err symbol_err service_err system_err buf_err perm_denied auth_err cred_insufficient authinfo_unavail user_unknown maxtries new_authtok_reqd acct_expired session_err cred_unavail cred_expired cred_err no_module_data conv_err authtok_err authtok_recover_err authtok_lock_busy authtok_disable_aging try_again ignore abort authtok_expired module_unknown bad_item conv_again incomplete default"
        split(rv, R, " "); for (i in R) RV[R[i]] = 1
        for (i = 1; i <= n; i++) { if (P[i] == "") continue; e = index(P[i], "=")
          v = e ? substr(P[i], 1, e - 1) : ""; x = e ? substr(P[i], e + 1) : ""
          if (!(v in RV) || x !~ /^(ignore|ok|done|bad|die|reset)$/) { cu = 1; break }
          A[v] = x }
        if (!cu && act("maxtries") == "die" && act("authtok_err") == "die") stick = 1
      } else cu = 1
    }
    stick || $1 + 0 <= at + 0 { next }
    { m = $3; sub(/.*\//, "", m); sub(/\.so$/, "", m)
      if ($2 == "@include" || tolower($2) == "include" || tolower($2) == "substack") { if (u == "") u = $1 "\t" ($2 == "@include" ? "@include " : $2 " ") $3 " is not read here"; next }
      if (m ~ /^pam_(deny|permit|warn|echo)$/) next
      n = split($4, G, "\037"); t = 0
      for (i = 1; i <= n; i++) if (G[i] == "use_authtok" || G[i] == "use_first_pass") t = 1
      if (t) next
      if (m ~ /^pam_(unix|pwhistory|pwquality|cracklib)$/) { if (no == "") no = $1 "\t" m; next }
      if (u == "") u = $1 "\t" m " may ask for the new password itself" }
    END { if (stick) print "yes"
          else if (no != "") print (cu ? "unknown\t" no " asks for the new password itself and the control " ctl " is not read here" : "no\t" no)
          else if (u != "") print "unknown\t" u
          else print "yes" }'
}
# pam_cx_args MODULE VNUM ARGUMENTS - the settings that ARGUMENTS (separated by \037, as pam_pw_stack writes them)
# give: "KEY=VALUE" lines for minlen, the four credits and enforcing, and "enforce_for_root=1". A bracketed argument
# counts as its text, as Linux-PAM passes it; one whose text holds a blank and names one of these settings is not read
# here: "?=ARGUMENT". pam_pwquality sets each NAME=VALUE through libpwquality (names without case, an integer the
# whole value, a bad one ignored, the last one wins); enforce_for_root is a prefix match before 1.4.1 and a name from
# 1.4.1 on (VNUM empty: the exact word only). pam_cracklib takes exact names (KEY=VALUE)
pam_cx_args() {
  printf '%s\n' "$3" | tr '\037' '\n' | awk -v m="$1" -v vn="$2" '
    { w = $0; if (w == "") next
      if (w ~ /^\[.*\]$/) { w = substr(w, 2, length(w) - 2); gsub(/\\]/, "]", w)
        if (w ~ /[ \t]/ && tolower(w) ~ /^(minlen|dcredit|ucredit|lcredit|ocredit|enforcing|enforce_for_root)/) { print "?=[" w "]"; next } }
      i = index(w, "="); name = i ? substr(w, 1, i - 1) : w; v = i ? substr(w, i + 1) : ""
      k = (m == "pwquality") ? tolower(name) : name
      if (m == "pwquality" && vn == "" && (w == "enforce_for_root" || index(w, "enforce_for_root=") == 1)) E = 1
      else if (m == "pwquality" && vn != "" && vn < 1004001 && index(w, "enforce_for_root") == 1) E = 1
      else if (m == "pwquality" && vn != "" && vn >= 1004001 && k == "enforce_for_root") E = 1
      else if (m == "cracklib" && w == "enforce_for_root") E = 1
      if (k == "enforcing" && m == "pwquality" && vn != "" && vn < 1004000) next
      if (k ~ /^(minlen|dcredit|ucredit|lcredit|ocredit|enforcing)$/ && v ~ /^[+-]?[0-9]+$/ && v + 0 < 2147483647 && v + 0 > -2147483648) A[k] = v }
    END { for (k in A) print k "=" A[k]; if (E) print "enforce_for_root=1" }'
}
