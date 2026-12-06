# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# Statements of the system-wide bash start-up files in the order an interactive login shell reads them
# (U-12 TMOUT, U-30 umask). The files are read as text; nothing is sourced or run.
#
# sh_stmts BASE - reads standard input (one file) and prints the statements that U-12 and U-30 evaluate, one per
# line: KIND<TAB>LINE<TAB>APPLY<TAB>TEXT. KIND is umask, tmout (a command that names TMOUT) or src (files that the
# file sources: the argument of . or source, or the word list of a for loop over /etc/profile.d). APPLY says when the statement runs in an interactive bash login shell: all (always, also
# under the usual start-up guards such as PS1, BASH, BASHRCSOURCED, login_shell or a test of a start-up file),
# some (under a condition on the uid or on a user-private group, or in its else branch: it runs for some
# accounts), maybe (under any other condition, in a loop, a case or a function body). A statement in a subshell or
# a pipeline changes nothing and is not printed. BASE (the APPLY of the line that sources the file) is the least
# APPLY of every statement. The reading is a simplified reading of bash: quotes, $( ), comments, here-documents,
# line continuations, if/elif/else, loops, case, functions, braces, subshells and && || chains. An unconditional
# return at the top level ends the file.
sh_stmts() {
  awk -v base="$1" -v sq="'" '
  function rank(a) { return a == "all" ? 0 : (a == "some" ? 1 : (a == "maybe" ? 2 : 3)) }
  function worse(a, b) { return rank(a) >= rank(b) ? a : b }
  function trim(s) { sub(/^[ \t\n]+/, "", s); sub(/[ \t\n]+$/, "", s); return s }
  # pcls - class of one test: k (depends on the account), g (true in an interactive bash login shell), u (other)
  function pcls(p) {
    p = trim(p); sub(/^!+[ \t]*/, "", p)
    sub(/^(\[\[|\[|test)[ \t]+/, "", p); sub(/[ \t]*(\]\]|\])$/, "", p); p = trim(p)
    if (p == "") return "g"
    if (p ~ /\$\{?E?UID([}" \t]|$)/ || p ~ /id[ \t]+-r?u([`)" \t]|$)/) return "k"
    if (index(p, "id -gn") && index(p, "id -un")) return "k"
    if (p ~ /^shopt[ \t]+-q[ \t]+login_shell$/ || p ~ /^-z[ \t]+"?\$\{?BASHRCSOURCED\}?"?$/) return "g"
    if (p ~ /^(-n[ \t]+)?"?\$\{?(PS1|BASH|BASH_VERSION)(-?\})?"?$/) return "g"
    if (p ~ /^"?\$\{?BASH\}?"?[ \t]*!=[ \t]*"?\/bin\/sh"?$/) return "g"
    if (p ~ /^-[defr][ \t]+"?(\/etc\/(profile|profile\.d|bashrc|bash\.bashrc)(\/[^ "]*)?|\$\{?[a-z]\}?)"?$/) return "g"
    return "u"
  }
  # cls - class of a condition list: u when a test is u, else k when a test is k, else g
  function cls(t,   n, i, a, c, r) {
    gsub(/&&|\|\||;/, "\001", t); n = split(t, a, "\001"); r = "g"
    for (i = 1; i <= n; i++) { c = pcls(a[i]); if (c == "u") return "u"; if (c == "k") r = "k" }
    return r
  }
  # capply - APPLY of a branch of a condition of class c (b: t then, e else)
  function capply(c, b) { if (b == "e") c = (c == "k") ? "k" : "u"; return c == "g" ? "all" : (c == "k" ? "some" : "maybe") }
  function applyof(extra,   i, a) {
    a = base
    for (i = 1; i <= d; i++) {
      if (fk[i] == "s") return "none"
      if (fk[i] == "l" || fk[i] == "f" || fk[i] == "case") a = worse(a, "maybe")
      else if (fk[i] == "c") a = worse(a, capply(fc[i], fb[i]))
    }
    return extra == "" ? a : worse(a, extra)
  }
  function push(k, c) { d++; fk[d] = k; fc[d] = c; fb[d] = "t" }
  function pop() { if (d > 0) d-- }
  function emit(kind, text) { gsub(/[\t\n]/, " ", text); printf "%s\t%d\t%s\t%s\n", kind, start, ap, trim(text) }
  function addseg(t) { if (trim(t) == "" && n > 0) return 0; n++; seg[n] = t; nxt[n] = ";"; return 1 }
  # scan - split the logical line s into segments seg[1..n] with the separator after each in nxt[]; sets more when
  # a quote or $( ) is still open, and phd/phdtab for a here-document that starts on the line
  function scan(s,   i, c, c2, q, cur, ws, par, lit, t, L, w) {
    n = 0; cur = ""; q = ""; par = 0; lit = 0; more = 0; ws = 1; L = length(s)
    for (i = 1; i <= L; i++) {
      c = substr(s, i, 1)
      if (q != "") {
        cur = cur c
        if (c == "\\" && q != sq) { i++; cur = cur substr(s, i, 1); continue }
        if (c == q) q = ""
        continue
      }
      if (c == "\\") { cur = cur c substr(s, i + 1, 1); i++; ws = 0; continue }
      if (c == sq || c == "\"" || c == "`") { q = c; cur = cur c; ws = 0; continue }
      if (c == "$" && substr(s, i + 1, 1) == "(") { par++; cur = cur "$("; i++; ws = 0; continue }
      if (par > 0) { if (c == "(") par++; else if (c == ")") par--; cur = cur c; continue }
      if (c == "#" && ws) { while (i <= L && substr(s, i, 1) != "\n") i++; cur = cur "\n"; continue }
      if (c == " " || c == "\t" || c == "\n") { cur = cur c; ws = 1; continue }
      if (c == "<" && substr(s, i + 1, 1) == "<" && substr(s, i + 2, 1) != "<") {
        w = substr(s, i + 2); phdtab = (substr(w, 1, 1) == "-"); sub(/^-?[ \t]*/, "", w)
        if (match(w, "^[\"" sq "]?[A-Za-z0-9_]+")) { phd = substr(w, 1, RLENGTH); gsub("[\"" sq "]", "", phd) }
        cur = cur "<<"; i++; ws = 0; continue
      }
      if (c == ";" || c == "&" || c == "|") {
        c2 = substr(s, i + 1, 1); t = c
        if (c == "&" && (c2 == ">" || substr(s, i - 1, 1) == ">" || substr(s, i - 1, 1) == "<")) { cur = cur c; ws = 0; continue }
        if (c == ";" && c2 == ";") { t = ";"; i++ }
        else if (c == "&" && c2 == "&") { t = "&&"; i++ }
        else if (c == "|" && c2 == "|") { t = "||"; i++ }
        else if (c == "|" && c2 == "&") { t = "|"; i++ }
        else if (c == "&") t = ";"
        if (addseg(cur)) nxt[n] = t; else nxt[n] = t
        cur = ""; ws = 1; continue
      }
      if (c == "(") { if (ws) { addseg(cur); addseg("("); cur = "" } else { lit++; cur = cur c } continue }
      if (c == ")") { if (lit > 0) { lit--; cur = cur c; ws = 0; continue } addseg(cur); addseg(")"); cur = ""; ws = 1; continue }
      cur = cur c; ws = 0
    }
    addseg(cur)
    if (q != "" || par > 0) more = 1
  }
  # line - one logical line: case patterns, case headers and function headers, then the segments
  function line(s,   i, t, w, rest, sp, pipe, chain, cc, nw, a, j, k, cmd, args) {
    if (d > 0 && fk[d] == "case" && match(s, pat)) s = substr(s, RLENGTH + 1)
    if (match(s, /^[ \t]*case[ \t]/)) {
      push("case", "")
      if (match(s, /[ \t]in([ \t]|$)/)) { s = substr(s, RSTART + RLENGTH); if (match(s, pat)) s = substr(s, RLENGTH + 1) } else s = ""
    }
    if (match(s, /^[ \t]*(function[ \t]+[A-Za-z_][^ \t(){}]*[ \t]*(\([ \t]*\))?|[A-Za-z_][A-Za-z0-9_:.-]*[ \t]*\([ \t]*\))/)) {
      s = substr(s, RLENGTH + 1); pfunc = 1
    }
    phd = ""; scan(s); chain = ""
    for (i = 1; i <= n; i++) {
      t = trim(seg[i]); sp = (i > 1) ? nxt[i - 1] : ";"; pipe = (nxt[i] == "|" || sp == "|")
      if (sp == ";") chain = ""
      while (t != "") {
        w = t; sub(/[ \t\n].*$/, "", w); rest = trim(substr(t, length(w) + 1))
        if (incond != "") {
          if (w == "then" || w == "do") {
            if (incond == "if") push("c", cls(ctext))
            else if (incond == "elif") { if (d > 0) { fc[d] = (cls(ctext) == "k" && fc[d] != "u") ? "k" : "u"; fb[d] = "t" } }
            else push("l", "")
            incond = ""; t = rest; continue
          }
          ctext = ctext " ; " t; t = ""; break
        }
        if (t == "(") { push("s", ""); t = ""; break }
        if (t == ")") { if (d > 0 && fk[d] == "s") pop(); t = ""; break }
        if (w == "if" || w == "while" || w == "until" || w == "elif") { incond = w; ctext = rest; t = ""; break }
        if (w == "then" || w == "do" || w == "!") { t = rest; continue }
        if (w == "else") { if (d > 0) fb[d] = "e"; t = rest; continue }
        if (w == "fi" || w == "done" || w == "esac" || w == "}") { pop(); t = rest; continue }
        if (w == "{") { push(pfunc ? "f" : "b", ""); pfunc = 0; t = rest; continue }
        if (w == "for" || w == "select") {
          if (index(rest, "/etc/profile.d/")) {
            cc = (sp == "&&") ? capply(cls(chain), "t") : (sp == "||" ? capply(cls(chain), "e") : "")
            ap = applyof(cc); args = rest; sub(/^[^ \t]+[ \t]+in[ \t]+/, "", args)
            if (ap != "none") emit("src", args)
          }
          push("l", ""); t = ""; break
        }
        break
      }
      if (t == "") continue
      cc = (sp == "&&") ? capply(cls(chain), "t") : (sp == "||" ? capply(cls(chain), "e") : "")
      ap = pipe ? "none" : applyof(cc)
      chain = chain " ; " t
      if (ap == "none") continue
      nw = split(t, a, /[ \t\n]+/); j = 1; k = 0
      while (j <= nw && a[j] ~ /^[A-Za-z_][A-Za-z0-9_]*=/) { if (a[j] ~ /^TMOUT=/) k = j; j++ }
      if (j > nw) { if (k) emit("tmout", a[k]); continue }
      while (j < nw && (a[j] == "builtin" || a[j] == "command")) j++
      cmd = a[j]; args = ""; for (k = j + 1; k <= nw; k++) args = args " " a[k]
      if (cmd == "umask") emit("umask", args)
      else if (cmd == "." || cmd == "source") emit("src", a[j + 1])
      else if (cmd ~ /^(export|readonly|declare|typeset|local|unset)$/ && args ~ /(^|[ \t])TMOUT(=|[ \t]|$)/) emit("tmout", cmd args)
      else if (cmd == "return" && d == 0 && cc == "") exit
    }
  }
  BEGIN { d = 0; hd = ""; acc = ""; incond = ""; pfunc = 0; if (base == "") base = "all"; pat = "^[ \t]*\\(?[^()\"" sq ";]*\\)" }
  {
    if (hd != "") { t = $0; if (hdtab) sub(/^\t+/, "", t); if (t == hd) hd = ""; next }
    if (acc == "") start = NR
    if ($0 ~ /(^|[^\\])(\\\\)*\\$/) { acc = acc substr($0, 1, length($0) - 1); next }
    acc = acc $0
    scan(acc)
    if (more || (n > 0 && (nxt[n] == "&&" || nxt[n] == "||" || nxt[n] == "|"))) { acc = acc "\n"; next }
    s = acc; acc = ""; line(s); hd = phd; hdtab = phdtab
  }'
}

# sh_walk FILE BASE DEPTH - prints FILE<TAB>KIND<TAB>LINE<TAB>APPLY<TAB>TEXT for FILE and, where FILE sources another
# file, for that file at that place (absolute paths without $ or backquotes, glob words expanded in sorted order;
# depth 4, each file once as the guards of the distribution files do, 64 files at most, regular files only, the
# first MiB). A line "FILE<TAB>file" marks each file read. Records the files read in sh_seen.
sh_walk() {
  local f="$1" b="$2" dp="$3" kind ln ap tx w g
  [ "$dp" -le 4 ] || return 0
  case " $sh_seen " in *" $f "*) return 0 ;; esac
  [ -f "$f" ] && [ -r "$f" ] || return 0
  sh_nseen=$(( ${sh_nseen:-0} + 1 )); [ "$sh_nseen" -le 64 ] || return 0
  sh_seen="$sh_seen $f"; printf '%s\tfile\n' "$f"
  while IFS=$'\t' read -r kind ln ap tx; do
    if [ "$kind" = src ]; then
      for w in $tx; do
        w="${w//\"/}"; w="${w//\'/}"
        case "$w" in /*) ;; *) continue ;; esac
        case "$w" in *'$'*|*'`'*) continue ;; esac
        for g in $w; do sh_walk "$g" "$ap" $((dp + 1)); done
      done
    else
      printf '%s\t%s\t%s\t%s\t%s\n' "$f" "$kind" "$ln" "$ap" "$tx"
    fi
  done < <(head -c 1048576 "$f" 2>/dev/null | sh_stmts "$b")
}

# sh_startup - the statements of an interactive bash login shell: /etc/profile with the files it sources where it
# sources them, then the system bashrc of the distribution (/etc/bash.bashrc, /etc/bashrc) when /etc/profile does
# not source it (bash reads /etc/bash.bashrc for interactive shells on Debian; the per-user ~/.bashrc of the
# account skeleton sources /etc/bashrc on RHEL). Per-user files are not read.
sh_startup() {
  local sh_seen="" sh_nseen=0 f
  sh_walk /etc/profile all 0
  for f in /etc/bash.bashrc /etc/bashrc; do sh_walk "$f" all 0; done
}
