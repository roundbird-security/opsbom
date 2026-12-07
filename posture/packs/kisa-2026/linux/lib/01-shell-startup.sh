# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Statements of the system-wide bash start-up files in the order bash reads them (U-12 TMOUT, U-30 umask). The files
# are read as text; nothing is sourced or run.
#
# sh_stmts - reads standard input (one file) and prints the statements that U-12 and U-30 evaluate, one per line:
# KIND<TAB>LINE<TAB>APPLY<TAB>TEXT.
#   KIND  umask; tmout (a command that names TMOUT); src (the argument of . or source, or the word list of a for loop
#         over /etc/profile.d); dyn (eval, an indirect command, a process substitution, read, let, mapfile, printf -v
#         or (( )) in a statement that names umask or TMOUT: its effect is not read); cut (the rest of the file is not
#         read, TEXT says why).
#   APPLY when the statement runs in an interactive bash shell: all (always, also under the usual start-up guards
#         such as PS1, BASH, BASHRCSOURCED or a test of a start-up file), some (under a condition on the uid or on a
#         user-private group, or in its else branch: it runs for some accounts), maybe (under any other condition, in
#         a loop, a case or a function body); followed by /L when it runs in login shells only and /N when it runs in
#         non-login shells only (shopt -q login_shell, with or without !). A statement that runs in no interactive
#         shell (under [ -z "$PS1" ], in the else branch of a PS1 test, in a subshell or a pipeline) is not printed.
# The reading is a simplified reading of bash: quotes, $( ), comments, here-documents, line continuations, if/elif/
# else, loops, case, functions, braces, subshells, && || chains and ! before a test. An unconditional return at the
# top level ends the file. Bounds: a logical line (continued lines, open quotes and $( )) of 65536 bytes or 1000
# lines and 4096 statements per file; past a bound it prints a cut record and stops, so that the work stays linear
# in the size of the input.
sh_stmts() {
  awk -v sq="'" -v maxl=65536 -v maxn=1000 -v maxs=4096 '
  function rank(a) { return a == "all" ? 0 : (a == "some" ? 1 : (a == "maybe" ? 2 : 3)) }
  function worse(a, b) { return rank(a) >= rank(b) ? a : b }
  function trim(s) { sub(/^[ \t\n]+/, "", s); sub(/[ \t\n]+$/, "", s); return s }
  # shells in which a statement runs, as a string of L (login) and N (non-login): mand both, mnot the others
  function mand(a, b,   r) { r = ""; if (index(a, "L") && index(b, "L")) r = "L"; if (index(a, "N") && index(b, "N")) r = r "N"; return r }
  function mnot(a,   r) { r = ""; if (!index(a, "L")) r = "L"; if (!index(a, "N")) r = r "N"; return r }
  function cm(c) { return substr(c, 1, index(c, ":") - 1) }
  function ck(c) { return substr(c, index(c, ":") + 1) }
  # a class is MODES:CERT: g a test that is certainly true in the shells MODES and false in the others, t a test that
  # is taken as true (a start-up file exists, first reading) but not as false, k a test on the account, u another test
  function pbase(p) {
    if (p == "") return "LN:g"
    if (p ~ /\$\{?E?UID([}" \t]|$)/ || p ~ /id[ \t]+-r?u([`)" \t]|$)/) return "LN:k"
    if (index(p, "id -gn") && index(p, "id -un")) return "LN:k"
    if (p ~ /^shopt[ \t]+-q[ \t]+login_shell$/) return "L:g"
    if (p ~ /^-z[ \t]+"?\$\{?BASHRCSOURCED\}?"?$/) return "LN:t"
    if (p ~ /^(-n[ \t]+)?"?\$\{?(PS1|BASH|BASH_VERSION)(-?\})?"?$/) return "LN:g"
    if (p ~ /^-z[ \t]+"?\$\{?(PS1|BASH|BASH_VERSION)(-?\})?"?$/) return ":g"
    if (p ~ /^"?\$\{?BASH\}?"?[ \t]*!=[ \t]*"?\/bin\/sh"?$/) return "LN:g"
    if (p ~ /^-[defr][ \t]+"?(\/etc\/(profile|profile\.d|bashrc|bash\.bashrc)(\/[^ "]*)?|\$\{?[a-z]\}?)"?$/) return "LN:t"
    return "LN:u"
  }
  # pcls - class of one test; ! before the test or inside [ ] negates it
  function pcls(p,   ng, c) {
    p = trim(p); ng = 0
    while (substr(p, 1, 1) == "!") { ng = !ng; p = trim(substr(p, 2)) }
    sub(/^(\[\[|\[|test)[ \t]+/, "", p); sub(/[ \t]*(\]\]|\])$/, "", p); p = trim(p)
    while (p ~ /^![ \t]/) { ng = !ng; p = trim(substr(p, 2)) }
    c = pbase(p)
    if (ng) c = (ck(c) == "g") ? mnot(cm(c)) ":g" : (ck(c) == "t" ? "LN:u" : c)
    return c
  }
  function cworst(a, b) { return (a == "u" || b == "u") ? "u" : ((a == "k" || b == "k") ? "k" : ((a == "t" || b == "t") ? "t" : "g")) }
  # cand / cor - class of two tests joined with && / ||
  function cand(a, b,   m) { m = mand(cm(a), cm(b)); return m == "" ? ":g" : m ":" cworst(ck(a), ck(b)) }
  function cor(a, b) {
    if (a == ":g") return b; if (b == ":g") return a
    return (a == "LN:g" || b == "LN:g") ? "LN:g" : "LN:u"
  }
  # capply - APPLY:MODES of the branch b (t then, e else) of a test of class c
  function capply(c, b,   m, k) {
    m = cm(c); k = ck(c)
    if (b == "e") { if (k == "g") m = mnot(m); else { m = "LN"; if (k == "t") k = "u" } }
    return (k == "g" || k == "t" ? "all" : (k == "k" ? "some" : "maybe")) ":" m
  }
  # applyof - APPLY of a statement at the current nesting (with the class of its && || chain), "none" when no
  # interactive shell runs it
  function applyof(extra,   i, a, m) {
    a = "all"; m = "LN"
    for (i = 1; i <= d; i++) {
      if (fk[i] == "s") return "none"
      if (fk[i] == "l" || fk[i] == "f" || fk[i] == "case") a = worse(a, "maybe")
      else if (fk[i] == "c") { a = worse(a, cm(fa[i])); m = mand(m, ck(fa[i])) }
    }
    if (extra != "") { a = worse(a, cm(extra)); m = mand(m, ck(extra)) }
    if (m == "") return "none"
    return a (m == "LN" ? "" : "/" m)
  }
  # an if frame keeps the class of its tests so far (fc, fr: the shells in which no branch ran yet) and the
  # APPLY:MODES of the branch being read (fa)
  function push(k, c) {
    d++; fk[d] = k
    if (k == "c") { fc[d] = ck(c); fr[d] = (ck(c) == "g") ? mnot(cm(c)) : "LN"; fa[d] = capply(c, "t") }
  }
  function pop() { if (d > 0) d-- }
  function elif(c,   k) {
    if (d == 0 || fk[d] != "c") return
    k = cworst(fc[d], ck(c)); if (k == "t") k = "u"
    if (k == "g") { fa[d] = "all:" mand(fr[d], cm(c)); fr[d] = mand(fr[d], mnot(cm(c))) }
    else fa[d] = (k == "k" ? "some" : "maybe") ":LN"
    fc[d] = k
  }
  function els() {
    if (d == 0 || fk[d] != "c") return
    fa[d] = (fc[d] == "g") ? "all:" fr[d] : ((fc[d] == "k" ? "some" : "maybe") ":LN")
  }
  function emit(kind, text) {
    if (++ns > maxs) { ap = "maybe"; cut("more than " maxs " statements") }
    gsub(/[\t\n]/, " ", text); printf "%s\t%d\t%s\t%s\n", kind, start, ap, trim(text)
  }
  function cut(why) { printf "cut\t%d\tmaybe\t%s\n", start, why; exit }
  function word(w) { gsub(/[\\"]/, "", w); gsub(sq, "", w); return w }
  function flush(s, i) { if (i > ss) cur = cur substr(s, ss, i - ss); ss = i }
  function addseg(t) { if (trim(t) == "" && n > 0) return; n++; seg[n] = t; nxt[n] = ";" }
  # scan - one physical line s of a logical line: the segments between ; & && || | and ( ) go to seg[1..n] with the
  # separator after each in nxt[]; the open quote (q), $( ) depth (par) and the text of the current segment (cur)
  # carry over to the next physical line. Text is copied in runs (flush), never one character at a time.
  function scan(s,   i, c, c2, t, k, L, w) {
    L = length(s); ss = 1
    if (q == "" && par == 0 && !index(s, sq) && s !~ /[\\"`$#;&|()<]/) { cur = cur s; if (L) ws = (substr(s, L, 1) ~ /[ \t]/); return }
    for (i = 1; i <= L; i++) {
      c = substr(s, i, 1)
      if (q != "") {
        if (c == "\\" && q != sq) { i++; continue }
        if (c == q) q = ""
        continue
      }
      if (c == "\\") { i++; ws = 0; continue }
      if (c == sq || c == "\"" || c == "`") { q = c; ws = 0; continue }
      if (c == "$" && substr(s, i + 1, 1) == "(") { par++; i++; ws = 0; continue }
      if (par > 0) { if (c == "(") par++; else if (c == ")") par--; continue }
      if (c == "#" && ws) { flush(s, i); ss = L + 1; break }
      if (c == " " || c == "\t") { ws = 1; continue }
      if (c == "<" && substr(s, i + 1, 1) == "<" && substr(s, i + 2, 1) != "<") {
        w = substr(s, i + 2, 80); phdtab = (substr(w, 1, 1) == "-"); sub(/^-?[ \t]*/, "", w)
        if (match(w, "^[\"" sq "]?[A-Za-z0-9_]+")) { phd = substr(w, 1, RLENGTH); gsub("[\"" sq "]", "", phd) }
        i++; ws = 0; continue
      }
      if (c == ";" || c == "&" || c == "|") {
        c2 = substr(s, i + 1, 1); t = c; k = 1
        if (c == "&" && (c2 == ">" || substr(s, i - 1, 1) == ">" || substr(s, i - 1, 1) == "<")) { ws = 0; continue }
        if (c == ";" && c2 == ";") { t = ";"; k = 2 }
        else if (c == "&" && c2 == "&") { t = "&&"; k = 2 }
        else if (c == "|" && c2 == "|") { t = "||"; k = 2 }
        else if (c == "|" && c2 == "&") { t = "|"; k = 2 }
        else if (c == "&") t = ";"
        flush(s, i); addseg(cur); nxt[n] = t; cur = ""; ss = i + k; i += k - 1; ws = 1; continue
      }
      if (c == "(" && ws && substr(s, i + 1, 1) == "(") { lit += 2; i++; ws = 0; continue }
      if (c == "(") { if (ws) { flush(s, i); addseg(cur); addseg("("); cur = ""; ss = i + 1 } else lit++; continue }
      if (c == ")") {
        if (lit > 0) { lit--; ws = 0; continue }
        flush(s, i); addseg(cur); addseg(")"); cur = ""; ss = i + 1; ws = 1; continue
      }
      ws = 0
    }
    flush(s, L + 1)
  }
  # head - case patterns, case headers and function headers at the start of a logical line
  function head(s) {
    if (d > 0 && fk[d] == "case" && match(s, pat)) s = substr(s, RLENGTH + 1)
    if (match(s, /^[ \t]*case[ \t]/)) {
      push("case", "")
      if (match(s, /[ \t]in([ \t]|$)/)) { s = substr(s, RSTART + RLENGTH); if (match(s, pat)) s = substr(s, RLENGTH + 1) } else s = ""
    }
    if (match(s, /^[ \t]*(function[ \t]+[A-Za-z_][^ \t(){}]*[ \t]*(\([ \t]*\))?|[A-Za-z_][A-Za-z0-9_:.-]*[ \t]*\([ \t]*\))/)) {
      s = substr(s, RLENGTH + 1); pfunc = 1
    }
    return s
  }
  # stmts - the segments of one logical line: keywords, conditions, && || chains, then the statement itself
  function stmts(   i, t, w, rest, sp, pipe, cc, nw, a, j, k, cmd, args, x) {
    for (i = 1; i <= n; i++) {
      t = trim(seg[i]); sp = (i > 1) ? nxt[i - 1] : ";"; pipe = (nxt[i] == "|" || sp == "|")
      if (sp == ";") { chc = "LN:g"; chor = 0 }
      while (t != "") {
        w = t; sub(/[ \t\n].*$/, "", w); rest = trim(substr(t, length(w) + 1))
        if (incond != "") {
          if (w == "then" || w == "do") {
            if (incond == "if") push("c", ccls)
            else if (incond == "elif") elif(ccls)
            else push("l", "")
            incond = ""; t = rest; continue
          }
          ccls = (sp == "||") ? cor(ccls, pcls(t)) : cand(ccls, pcls(t)); t = ""; break
        }
        if (t == "(") { push("s", ""); t = ""; break }
        if (t == ")") { if (d > 0 && fk[d] == "s") pop(); t = ""; break }
        if (w == "if" || w == "while" || w == "until" || w == "elif") { incond = w; ccls = pcls(rest); t = ""; break }
        if (w == "then" || w == "do" || w == "!") { t = rest; continue }
        if (w == "else") { els(); t = rest; continue }
        if (w == "fi" || w == "done" || w == "esac" || w == "}") { pop(); t = rest; continue }
        if (w == "{") { push(pfunc ? "f" : "b", ""); pfunc = 0; t = rest; continue }
        if (w == "for" || w == "select") {
          if (index(rest, "/etc/profile.d/")) {
            x = chor ? (chc == "LN:g" ? chc : "LN:u") : chc
            cc = (sp == "&&") ? capply(x, "t") : (sp == "||" ? capply(x, "e") : "")
            ap = applyof(cc); args = rest; sub(/^[^ \t]+[ \t]+in[ \t]+/, "", args)
            if (ap != "none") emit("src", args)
          }
          push("l", ""); t = ""; break
        }
        break
      }
      if (t == "") continue
      x = chor ? (chc == "LN:g" ? chc : "LN:u") : chc
      cc = (sp == "&&") ? capply(x, "t") : (sp == "||" ? capply(x, "e") : "")
      ap = pipe ? "none" : applyof(cc)
      chc = cand(chc, pcls(t)); if (sp == "||") chor = 1
      if (ap == "none") continue
      nw = split(t, a, /[ \t\n]+/); j = 1; k = 0
      while (j <= nw && a[j] ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { if (a[j] ~ /^TMOUT=/) k = j; j++ }
      if (j > nw) { if (k) emit("tmout", a[k]); continue }
      cmd = word(a[j])
      while (j < nw && (cmd == "builtin" || cmd == "command")) { j++; while (j < nw && a[j] ~ /^-/) j++; cmd = word(a[j]) }
      if (cmd ~ /^(umask|export|readonly|declare|typeset|local|unset)$/) { args = ""; for (k = j + 1; k <= nw; k++) args = args " " a[k] }
      if (cmd == "umask") emit("umask", args)
      else if (cmd == "." || cmd == "source") {
        if (a[j + 1] ~ /^<\(|[$`]/ && t ~ /umask|TMOUT/) emit("dyn", t)
        emit("src", a[j + 1])
      }
      else if (cmd ~ /^(export|readonly|declare|typeset|local|unset)$/ && args ~ /(^|[ \t])TMOUT(=|[ \t]|$)/) emit("tmout", cmd args)
      else if (cmd == "return" && d == 0 && cc == "") exit
      else if (cmd ~ /^(eval|exec)$|^\(\(|[$`]/ && t ~ /umask|TMOUT/) emit("dyn", t)
      else if (cmd ~ /^(let|read|readarray|mapfile)$/ && t ~ /TMOUT/) emit("dyn", t)
      else if (cmd == "printf" && t ~ /[ \t]-v/ && t ~ /TMOUT/) emit("dyn", t)
    }
  }
  BEGIN { d = 0; hd = ""; incond = ""; pfunc = 0; cont = 0; ns = 0; pat = "^[ \t]*\\(?[^()\"" sq ";]*\\)" }
  {
    if (hd != "") { t = $0; if (hdtab) sub(/^\t+/, "", t); if (t == hd) hd = ""; next }
    s = $0
    if (!cont) start = NR
    if (length(s) > maxl) cut("a line longer than " maxl " bytes")
    if (!cont) { n = 0; cur = ""; q = ""; par = 0; lit = 0; ws = 1; nl = 0; tot = 0; phd = ""; s = head(s) }
    nl++; tot += length(s)
    if (nl > maxn || tot > maxl) cut("a logical line longer than " maxl " bytes or " maxn " lines")
    bs = (q != sq && s ~ /(^|[^\\])(\\\\)*\\$/)
    if (bs) s = substr(s, 1, length(s) - 1)
    scan(s)
    if (bs) { cont = 1; next }
    if (q != "" || par > 0) { cur = cur "\n"; cont = 1; next }
    if (trim(cur) == "" && n > 0 && (nxt[n] == "&&" || nxt[n] == "||" || nxt[n] == "|")) { cont = 1; next }
    addseg(cur); cur = ""; cont = 0
    stmts(); hd = phd; hdtab = phdtab
  }
  '
}

# sh_read FILE - the statements of FILE (sh_stmts, the first MiB), or one line "!REASON" when FILE is not read as text:
# a path under /proc, /sys or /dev (sys_path), not a regular file, not readable, or a file with a NUL byte
sh_read() {
  local f="$1"
  if sys_path "$f"; then echo '!a path under /proc, /sys or /dev'
  elif [ ! -f "$f" ]; then echo '!not a regular file'
  elif [ ! -r "$f" ]; then echo '!not readable'
  elif [ "$(head -c 1048576 "$f" 2>/dev/null | tr -dc '\000' | head -c 1 | wc -c)" -gt 0 ]; then echo '!not a text file'
  else head -c 1048576 "$f" 2>/dev/null | sh_stmts; fi
}

# sh_comb BASE APPLY - sets sh_ap to the APPLY of a statement read under BASE (the APPLY of the line that sources its
# file): the less certain of the two, and the shells that both allow ("none" when they allow none)
sh_comb() {
  local a="${1%/*}" b="${2%/*}" ma=LN mb=LN m=""
  case "$1" in */*) ma="${1#*/}" ;; esac
  case "$2" in */*) mb="${2#*/}" ;; esac
  case "$ma" in *L*) case "$mb" in *L*) m=L ;; esac ;; esac
  case "$ma" in *N*) case "$mb" in *N*) m="${m}N" ;; esac ;; esac
  [ -n "$m" ] || { sh_ap=none; return 0; }
  case "$a $b" in *maybe*) a=maybe ;; *some*) a=some ;; *) a=all ;; esac
  sh_ap="$a"; [ "$m" = LN ] || sh_ap="$a/$m"
}

# sh_cut FILE:LINE APPLY REASON - a cut record: from FILE:LINE on, what a shell reads is not known
sh_cut() { printf '%s\tcut\t%s\t%s\t%s\n' "${1%:*}" "${1##*:}" "$2" "$3"; }

# sh_walk FILE BASE DEPTH FROM - FILE<TAB>KIND<TAB>LINE<TAB>APPLY<TAB>TEXT for the statements of FILE under BASE and,
# where FILE sources another file, for the statements of that file at that place, each time it is sourced. Sourced
# paths: absolute, without $ or backquotes, globs by glob_list (64 files per word). FROM is FILE:LINE of the
# sourcing line. "FILE<TAB>file" marks each file read. A file that is not read as text (sh_read), a glob over 64
# files or under /proc, /sys or /dev, depth over 4, over 64 files or over 256 sourcing steps give a cut record at the
# sourcing line. The statements of a file are read once and kept in sh_cv, its name in sh_cf, and the paths of a
# sourced word in sh_gv, the word in sh_gw (sh_startup holds them, sh_nv and sh_ap).
sh_walk() {
  local f="$1" b="$2" dp="$3" from="$4" kind ln ap tx w g gl rc sa i j k=-1
  local -a wl
  if [ "$dp" -gt 4 ]; then sh_cut "$from" "$b" "sources nest deeper than 4 files"; return 0; fi
  sh_nv=$((sh_nv + 1))
  if [ "$sh_nv" -gt 256 ]; then sh_cut "$from" "$b" "more than 256 files are sourced"; return 0; fi
  [ -e "$f" ] || return 0
  for i in "${!sh_cf[@]}"; do [ "${sh_cf[$i]}" = "$f" ] && { k=$i; break; }; done
  if [ "$k" -lt 0 ]; then
    if [ "${#sh_cf[@]}" -ge 64 ]; then sh_cut "$from" "$b" "more than 64 start-up files"; return 0; fi
    tx="$(sh_read "$f")"; sh_cf+=("$f"); sh_cv+=("$tx"); k=$((${#sh_cf[@]} - 1))
  fi
  case "${sh_cv[$k]}" in '!'*) sh_cut "$from" "$b" "$f: ${sh_cv[$k]#!}"; return 0 ;; esac
  printf '%s\tfile\n' "$f"
  while IFS=$'\t' read -r kind ln ap tx; do
    [ -n "$kind" ] || continue
    sh_comb "$b" "$ap"; [ "$sh_ap" != none ] || continue
    if [ "$kind" != src ]; then printf '%s\t%s\t%s\t%s\t%s\n' "$f" "$kind" "$ln" "$sh_ap" "$tx"; continue; fi
    sa="$sh_ap"; read -r -a wl <<< "$tx"
    for w in "${wl[@]}"; do
      w="${w//\"/}"; w="${w//\'/}"
      case "$w" in /*) ;; *) continue ;; esac
      case "$w" in *'$'*|*'`'*) continue ;; esac
      # a word is expanded once per run (sh_gw, sh_gv); sourcing it again uses the same list
      j=-1; for i in "${!sh_gw[@]}"; do [ "${sh_gw[$i]}" = "$w" ] && { j=$i; break; }; done
      if [ "$j" -lt 0 ]; then gl="$(glob_list "$w" 64)"; rc=$?; sh_gw+=("$w"); sh_gv+=("$rc:$gl")
      else gl="${sh_gv[$j]#*:}"; rc="${sh_gv[$j]%%:*}"; fi
      case "$rc" in
        2) sh_cut "$f:$ln" "$sa" "$w names more than 64 files"; continue ;;
        3) sh_cut "$f:$ln" "$sa" "$w is under /proc, /sys or /dev"; continue ;;
      esac
      while IFS= read -r g; do [ -n "$g" ] && sh_walk "$g" "$sa" $((dp + 1)) "$f:$ln"; done <<< "$gl"
    done
  done <<< "${sh_cv[$k]}"
}

# sh_startup - the statements of interactive bash shells in reading order: /etc/profile with the files it sources
# (login shells), a line "-<TAB>phase", then the system bashrc: /etc/bashrc, which the per-user ~/.bashrc of the
# account skeleton sources in login and non-login shells (RHEL), and /etc/bash.bashrc, which bash reads by itself in
# interactive non-login shells only (Debian; a login shell reads it where /etc/profile sources it). After the phase
# line, a non-login shell starts from what the login shell that started it had. Per-user files are not read.
sh_startup() {
  local -a sh_cf=() sh_cv=() sh_gw=() sh_gv=()
  local sh_nv=0 sh_ap=""
  sh_walk /etc/profile all 0 /etc/profile:0
  printf -- '-\tphase\n'
  sh_walk /etc/bashrc all 0 /etc/bashrc:0
  sh_walk /etc/bash.bashrc all/N 0 /etc/bash.bashrc:0
}

# sh_finish OUT WHAT KIND - the common end of U-12 and U-30. OUT is the output of the evaluation of the item
# (files<TAB>..., ev<TAB>..., one STATUS<TAB>SUMMARY). Records the files read and the ev lines, and sets st and sm of
# the caller (MANUAL "WHAT could not be evaluated" when OUT has no status). A file among /etc/profile.d/*.sh,
# /etc/bash.bashrc and /etc/bashrc that no file read sources and that has a KIND statement (tmout or umask) turns a
# result other than FAIL into MANUAL: its place in the reading order is not known.
sh_finish() {
  local out="$1" what="$2" kind="$3" files f gl
  files=" $(printf '%s\n' "$out" | sed -n 's/^files\t//p') "
  ev "start-up files read:${files% }"
  printf '%s\n' "$out" | sed -n 's/^ev\t//p' | ev_lines
  st="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $1; exit }')"
  sm="$(printf '%s\n' "$out" | awk -F'\t' '$1 ~ /^(PASS|FAIL|MANUAL)$/ { print $2; exit }')"
  [ -n "$st" ] && [ -n "$sm" ] || { st=MANUAL; sm="$what could not be evaluated"; }
  gl="$(glob_list '/etc/profile.d/*.sh' 256)" || { [ "$st" = FAIL ] || { st=MANUAL; sm="/etc/profile.d holds more than 256 files"; }; }
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    case "$files" in *" $f "*) continue ;; esac
    sh_read "$f" | grep -q "^$kind" || continue
    ev "$f sets $what but is not sourced by the files read"
    [ "$st" = FAIL ] || { st=MANUAL; sm="$what is set in $f, which the start-up files read here do not source"; }
  done <<< "$gl"$'\n/etc/bash.bashrc\n/etc/bashrc'
}
