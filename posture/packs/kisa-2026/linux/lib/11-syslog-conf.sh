# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# Configuration of rsyslog and syslog-ng as the daemons read it (U-66): only the files that the main file includes.

# rs_files FILE [DEPTH] - FILE, then the files that its $IncludeConfig and include(file=...) statements name (globs
# in sorted order, a directory as all files in it; depth 4); regular files only
rs_files() {
  local f="$1" d="${2:-0}" p g h
  [ "$d" -le 4 ] && [ -f "$f" ] && [ -r "$f" ] || return 0
  printf '%s\n' "$f"
  for p in $(conf "$f" | join_stmts | sed -nE -e 's/^[[:space:]]*\$IncludeConfig[[:space:]]+([^[:space:]]+).*/\1/p' \
                                              -e 's/^[[:space:]]*include[[:space:]]*\(.*[[:space:]("]?file[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p'); do
    case "$p" in */) p="${p}*" ;; esac
    for g in $p; do
      if [ -d "$g" ]; then for h in "$g"/*; do rs_files "$h" $((d + 1)); done; else rs_files "$g" $((d + 1)); fi
    done
  done
}

# rs_lines FILE... - FILE<TAB>LINE<TAB>STATEMENT for each statement (comments removed, a statement continued over
# several lines inside parentheses joined, LINE its first line)
rs_lines() {
  local f
  for f in "$@"; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    head -c 1048576 "$f" 2>/dev/null | awk -v f="$f" '
      { s = $0; gsub(/\t/, " ", s); sub(/[ ]*#.*$/, "", s); if (buf == "" && s ~ /^[ \t]*$/) next
        if (buf == "") { start = NR; buf = s } else buf = buf " " s; n++
        for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
          if (c == "\\" && q) { i++; continue }
          if (c == "\"") q = !q; else if (!q && c == "(") d++; else if (!q && c == ")") d-- }
        if (d <= 0 || n >= 100) { print f "\t" start "\t" buf; buf = ""; d = 0; q = 0; n = 0 } }
      END { if (buf != "") print f "\t" start "\t" buf }'
  done
}

# rs_auth - reads rs_lines output; prints "log<TAB>FILE:LINE" for a rule whose selector logs facility authpriv (by
# name or with *) or names facility auth, at a priority that includes info (*, debug, info, =info; login records are
# info messages), with an action other than discard (a later selector of the same rule with .none, .! or a priority
# above info removes it), and "filter<TAB>FILE:LINE" for a script or property filter that names auth, authpriv or
# sshd (these are not evaluated)
rs_auth() {
  awk -F'\t' '
    { t = $3; sub(/^[ \t]+/, "", t); low = tolower(t) }
    low ~ /^(\$|module|input|global|template|include|main_queue|ruleset|parser|timezone|lookup_table|set[ \t]|unset[ \t]|call[ \t]|reset[ \t]|stop|\}|\{)/ { next }
    low ~ /^(if[ \t(]|:)/ || low ~ /prifilt[ \t]*\(|\$syslogfacility/ { if (low ~ /auth|sshd/) print "filter\t" $1 ":" $2; next }
    {
      sel = low; sub(/[ \t].*$/, "", sel); act = substr(low, length(sel) + 1); sub(/^[ \t]+/, "", act)
      n = split(sel, part, ";"); ap = 0; au = 0
      for (i = 1; i <= n; i++) {
        if (part[i] !~ /^[a-z0-9*,]+\.(!=|!|=)?[a-z*]+$/) next
        fl = part[i]; sub(/\..*$/, "", fl); pr = part[i]; sub(/^[^.]*\./, "", pr)
        neg = (pr !~ /^(\*|debug|info|=info)$/)
        m = split(fl, fa, ",")
        for (j = 1; j <= m; j++) {
          if (fa[j] == "authpriv" || fa[j] == "*") ap = !neg
          if (fa[j] == "auth" || (fa[j] == "*" && neg)) au = !neg
        }
      }
      if (act == "" || act == "~" || act == "stop" || act ~ /omdiscard/) next
      if (ap || au) print "log\t" $1 ":" $2
    }'
}

# ng_files - /etc/syslog-ng/syslog-ng.conf, then the files that its @include lines name (relative to
# /etc/syslog-ng, globs in sorted order, a directory as all files in it)
ng_files() {
  local f=/etc/syslog-ng/syslog-ng.conf p g h
  [ -f "$f" ] && [ -r "$f" ] || return 0
  printf '%s\n' "$f"
  for p in $(conf "$f" | sed -nE 's/^[[:space:]]*@include[[:space:]]+"([^"]+)".*/\1/p'); do
    case "$p" in /*) ;; *) p="/etc/syslog-ng/$p" ;; esac
    for g in $p; do
      if [ -d "$g" ]; then for h in "$g"/*; do [ -f "$h" ] && printf '%s\n' "$h"; done; elif [ -f "$g" ]; then printf '%s\n' "$g"; fi
    done
  done
}

# ng_auth - reads syslog-ng configuration text; prints "log" when a log path selects facility auth or authpriv: a
# log statement that uses a filter whose facility() names one of them (not after "not"), an inline filter of that
# kind, or a log statement without any filter (it takes every message)
ng_auth() {
  awk '
    { gsub(/\t/, " "); txt = txt " " $0 }
    function posfac(b,   r) {
      while (match(b, /facility[ ]*\([^)]*\)/)) {
        r = substr(b, 1, RSTART - 1)
        if (substr(b, RSTART, RLENGTH) ~ /auth/ && r !~ /not[ ]*$/ && r !~ /not[ ]*\([ ]*$/) return 1
        b = substr(b, RSTART + RLENGTH)
      }
      return 0
    }
    END {
      s = txt
      while (match(s, /filter[ ]+[A-Za-z0-9_]+[ ]*\{[^}]*\}/)) {
        f = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        nm = f; sub(/^filter[ ]+/, "", nm); sub(/[ {].*$/, "", nm)
        if (posfac(f)) pos[nm] = 1
      }
      s = txt
      while (match(s, /(^|[^A-Za-z0-9_])log[ ]*\{/)) {
        s = substr(s, RSTART + RLENGTH); dep = 1; body = ""
        for (i = 1; i <= length(s) && dep > 0; i++) { c = substr(s, i, 1); if (c == "{") dep++; else if (c == "}") dep--; if (dep > 0) body = body c }
        s = substr(s, i)
        if (body !~ /filter/) { print "log"; exit }
        if (posfac(body)) { print "log"; exit }
        b = body
        while (match(b, /filter[ ]*\([ ]*[A-Za-z0-9_]+[ ]*\)/)) {
          nm = substr(b, RSTART, RLENGTH); b = substr(b, RSTART + RLENGTH); sub(/^filter[ ]*\([ ]*/, "", nm); sub(/[ )].*$/, "", nm)
          if (nm in pos) { print "log"; exit }
        }
      }
    }'
}
