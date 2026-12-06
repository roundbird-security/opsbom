# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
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
# pam_cx_line FILE - "LINE<TAB>pwquality|cracklib<TAB>ARGUMENTS" of the complexity module of the password stack of
# FILE: the first pam_pwquality line, else the first pam_cracklib line (text from # on dropped); status 2 when FILE is
# not a readable regular file (as conf reads it)
pam_cx_line() {
  [ -f "$1" ] && [ -r "$1" ] && ! sys_path "$1" || return 2
  head -c 1048576 "$1" 2>/dev/null | awk '{ sub(/#.*/, ""); ty = $1; sub(/^-/, "", ty) } ty != "password" { next }
    { for (i = 2; i <= NF; i++) if ($i ~ /(^|\/)pam_(pwquality|cracklib)\.so$/) break
      if (i > NF) next
      a = ""; for (j = i + 1; j <= NF; j++) a = a (a == "" ? "" : " ") $j
      if ($i ~ /pam_pwquality/) { if (!q) { q = NR "\tpwquality\t" a } } else if (!c) c = NR "\tcracklib\t" a }
    END { if (q) print q; else if (c) print c }'
}
# pam_cx_args MODULE VNUM ARGUMENTS - the settings that ARGUMENTS give: "KEY=VALUE" lines for minlen, the four credits
# and enforcing, and "enforce_for_root=1". pam_pwquality sets each NAME=VALUE through libpwquality (names without
# case, an integer the whole value, a bad one ignored, the last one wins); enforce_for_root is a prefix match before
# 1.4.1 and a name from 1.4.1 on (VNUM empty: the exact word only). pam_cracklib takes exact names (KEY=VALUE)
pam_cx_args() {
  printf '%s\n' "$3" | tr ' \t' '\n\n' | awk -v m="$1" -v vn="$2" '
    { w = $0; if (w == "") next; i = index(w, "="); name = i ? substr(w, 1, i - 1) : w; v = i ? substr(w, i + 1) : ""
      k = (m == "pwquality") ? tolower(name) : name
      if (m == "pwquality" && vn == "" && (w == "enforce_for_root" || index(w, "enforce_for_root=") == 1)) E = 1
      else if (m == "pwquality" && vn != "" && vn < 1004001 && index(w, "enforce_for_root") == 1) E = 1
      else if (m == "pwquality" && vn != "" && vn >= 1004001 && k == "enforce_for_root") E = 1
      else if (m == "cracklib" && w == "enforce_for_root") E = 1
      if (k == "enforcing" && m == "pwquality" && vn != "" && vn < 1004000) next
      if (k ~ /^(minlen|dcredit|ucredit|lcredit|ocredit|enforcing)$/ && v ~ /^[+-]?[0-9]+$/ && v + 0 < 2147483647 && v + 0 > -2147483648) A[k] = v }
    END { for (k in A) print k "=" A[k]; if (E) print "enforce_for_root=1" }'
}
