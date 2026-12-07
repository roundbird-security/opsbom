# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Configuration of rsyslog and syslog-ng as the daemons read it (U-66): only the files that the main file includes.

# rs_stream FILE - the statements of FILE and of the files that its $IncludeConfig and include(file=...) statements
# name, in the order rsyslog reads them (an included file where the include stands; globs by glob_list, a directory
# as all files in it; comments removed, a statement continued over several lines inside parentheses joined). Prints
# "F<TAB>FILE" for each file read, "L<TAB>FILE<TAB>LINE<TAB>STATEMENT" for each statement and "M<TAB>FILE:LINE<TAB>WHY"
# for an include that is not read (a relative path, more than 64 files, a path under /proc, /sys or /dev, depth over
# 4). Each file is read once and 64 files at most; regular files only, the first MiB.
rs_stream() { local rs_seen="" rs_n=0; rs_walk "$1" 0; }
# rs_walk FILE DEPTH - one file of rs_stream (uses rs_seen and rs_n of rs_stream)
rs_walk() {
  local f="$1" d="$2" ln st p g h gl rc
  local re1='^[[:space:]]*\$[Ii][Nn][Cc][Ll][Uu][Dd][Ee][Cc][Oo][Nn][Ff][Ii][Gg][[:space:]]+([^[:space:]]+)'
  local re2='^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]*\(.*[[:space:](]?[Ff][Ii][Ll][Ee][[:space:]]*=[[:space:]]*"([^"]+)"'
  case "$rs_seen" in *$'\n'"$f"$'\n'*) return 0 ;; esac
  [ -f "$f" ] && [ -r "$f" ] || return 0
  rs_seen="${rs_seen:-$'\n'}$f"$'\n'; rs_n=$((rs_n + 1))
  printf 'F\t%s\n' "$f"
  while IFS=$'\t' read -r ln st; do
    printf 'L\t%s\t%s\t%s\n' "$f" "$ln" "$st"
    if [[ $st =~ $re1 ]] || [[ $st =~ $re2 ]]; then p="${BASH_REMATCH[1]}"; else continue; fi
    case "$p" in */) p="${p}*" ;; esac
    if [ "$d" -ge 4 ]; then printf 'M\t%s:%s\tincludes nest deeper than 4 files\n' "$f" "$ln"; continue; fi
    gl="$(glob_list "$p" 64)"; rc=$?
    case "$rc" in
      1) printf 'M\t%s:%s\t%s is a relative path\n' "$f" "$ln" "$p"; continue ;;
      2) printf 'M\t%s:%s\t%s names more than 64 files\n' "$f" "$ln" "$p"; continue ;;
      3) printf 'M\t%s:%s\t%s is under /proc, /sys or /dev\n' "$f" "$ln" "$p"; continue ;;
    esac
    while IFS= read -r g; do
      [ -n "$g" ] || continue
      if [ -d "$g" ]; then
        h="$(glob_list "$g/*" 64)" || { printf 'M\t%s:%s\tthe directory %s holds more than 64 files\n' "$f" "$ln" "$g"; continue; }
      else h="$g"; fi
      while IFS= read -r g; do
        [ -n "$g" ] || continue
        if [ "$rs_n" -ge 64 ]; then printf 'M\t%s:%s\tmore than 64 files are included\n' "$f" "$ln"; break 2; fi
        rs_walk "$g" $((d + 1))
      done <<< "$h"
    done <<< "$gl"
  done < <(head -c 1048576 "$f" 2>/dev/null | tr '\t' ' ' | sed 's/[[:space:]]*#.*$//' | join_stmts -n)
}

# rs_auth - reads the L records of rs_stream (FILE<TAB>LINE<TAB>STATEMENT after the record type) in reading order.
# Prints "log<TAB>FILE:LINE" for a rule of the main rule set whose selector, read as rsyslog reads a selector list from
# left to right, leaves facility authpriv (by name or *) or auth (named) at priority info (login records are info
# messages), with an action other than discard, when no earlier unconditional rule discards those messages; and
# "filter<TAB>FILE:LINE" for what is not decided here: a script or property filter that names auth, authpriv or sshd,
# a rule inside an if block or after a conditional discard of those messages, and a rule in a rule set that an input
# or a call names. A rule in a rule set that nothing names never receives messages and does not count. Selector
# semantics: fac.pri adds pri and every higher priority, fac.=pri adds pri, fac.!pri removes pri and every higher
# priority, fac.!=pri removes pri, fac.none removes all; a later positive selector adds and never removes.
rs_auth() {
  awk -F'\t' '
    function pnum(p) {
      if (p == "*") return 8; if (p == "debug") return 7; if (p == "info") return 6; if (p == "notice") return 5
      if (p == "warning" || p == "warn") return 4; if (p == "err" || p == "error") return 3; if (p == "crit") return 2
      if (p == "alert") return 1; if (p == "emerg" || p == "panic") return 0; if (p == "none") return -1
      return -2
    }
    # sel - reads the selector list s into the info bits IA (authpriv) and IU (auth) and NU (auth named); 0 when it is
    # not a selector list
    function sel(s,   n, part, i, fl, pr, ign, one, v, m, fa, j, nb) {
      IA = 0; IU = 0; NU = 0
      n = split(s, part, ";")
      for (i = 1; i <= n; i++) {
        if (part[i] !~ /^[a-z0-9*,]+\.(!=|=!|!|=)?[a-z*]+$/) return 0
        fl = part[i]; sub(/\..*$/, "", fl); pr = part[i]; sub(/^[^.]*\./, "", pr)
        ign = index(pr, "!") > 0; one = index(pr, "=") > 0; gsub(/[!=]/, "", pr); v = pnum(pr)
        if (v == -2) return 0
        if (v == -1) nb = 0; else if (one) nb = (v == 6) ? !ign : -1; else nb = (v >= 6) ? !ign : -1
        m = split(fl, fa, ",")
        for (j = 1; j <= m; j++) {
          if (nb < 0) continue
          if (fa[j] == "authpriv" || fa[j] == "*") IA = nb
          if (fa[j] == "auth" || fa[j] == "security" || fa[j] == "*") IU = nb
          if ((fa[j] == "auth" || fa[j] == "security") && nb) NU = 1
        }
      }
      return 1
    }
    function quote(t,   i, c, q, o) {
      o = ""; q = 0
      for (i = 1; i <= length(t); i++) { c = substr(t, i, 1); if (c == "\\" && q) { i++; continue } if (c == "\"") q = !q; else if (!q && (c == "{" || c == "}")) o = o c }
      return o
    }
    function inrs(   i) { if (rsleg != "") return 1; for (i = 1; i <= sd; i++) if (stk[i] ~ /^R/) return 1; return 0 }
    function rsname(   i) { if (rsleg != "") return rsleg; for (i = sd; i >= 1; i--) if (stk[i] ~ /^R/) return substr(stk[i], 2); return "" }
    function inif(   i) { for (i = 1; i <= sd; i++) if (stk[i] == "I") return 1; return 0 }
    { nr++; W[nr] = $1 ":" $2; T[nr] = $3 }
    END {
      # rule sets that an input, a call or a legacy binding names
      for (r = 1; r <= nr; r++) {
        low = tolower(T[r])
        while (match(low, /ruleset[ \t]*=[ \t]*"[^"]*"/)) { x = substr(low, RSTART, RLENGTH); sub(/^[^"]*"/, "", x); sub(/"$/, "", x); if (low !~ /^[ \t]*ruleset[ \t]*\(/) used[x] = 1; low = substr(low, RSTART + RLENGTH) }
        low = tolower(T[r])
        if (match(low, /^[ \t]*call[ \t]+[^ \t]+/)) { x = substr(low, RSTART, RLENGTH); sub(/^[ \t]*call[ \t]+/, "", x); used[x] = 1 }
        if (match(low, /^[ \t]*\$[a-z]*(bindruleset|defaultruleset)[ \t]+[^ \t]+/)) { x = low; sub(/^[ \t]*\$[a-z]+[ \t]+/, "", x); sub(/[ \t].*$/, "", x); used[x] = 1 }
      }
      sd = 0; rsleg = ""; sa = 0; su = 0; cs = 0; lia = 0; liu = 0; lnu = 0
      for (r = 1; r <= nr; r++) {
        t = T[r]; sub(/^[ \t]+/, "", t); low = tolower(t); w = W[r]
        if (match(low, /^\$ruleset[ \t]+[^ \t]+/)) { x = low; sub(/^\$ruleset[ \t]+/, "", x); sub(/[ \t].*$/, "", x); rsleg = (x == "rsyslog_defaultruleset") ? "" : x; continue }
        # blocks: ruleset(...) { }, if ... then { }, other { }
        br = quote(t); kind = (low ~ /^ruleset[ \t]*\(/) ? "R" : ((low ~ /^(if[ \t(]|else|\})/) ? "I" : "B")
        if (kind == "R") { x = low; if (match(x, /name[ \t]*=[ \t]*"[^"]*"/)) { x = substr(x, RSTART, RLENGTH); sub(/^[^"]*"/, "", x); sub(/"$/, "", x) } else x = "?"; kind = "R" x }
        # a { on its own line opens the block of the ruleset( ) or if statement before it
        if (low ~ /^\{/ && pend != "") kind = pend
        pend = (index(br, "{") == 0 && kind != "B" && low !~ /^\}/) ? kind : ""
        for (i = 1; i <= length(br); i++) { if (substr(br, i, 1) == "{") stk[++sd] = kind; else if (sd > 0) sd-- }
        if (low ~ /^(\$|module|input|global|template|include|main_queue|ruleset|parser|timezone|lookup_table|set[ \t]|unset[ \t]|call[ \t]|reset[ \t]|stop|\}|\{)/) continue
        if (low ~ /^(if[ \t(]|:)/ || low ~ /prifilt[ \t]*\(|\$syslogfacility/) {
          if (low ~ /auth|sshd/) { print "filter\t" w; if (low ~ /(stop|~|omdiscard)/) cs = 1 }
          continue
        }
        # a rule: SELECTOR ACTION, or & ACTION with the selector of the rule before it
        if (substr(low, 1, 1) == "&") { act = substr(low, 2); ok = lok; ia = lia; iu = liu; nu = lnu }
        else { s = low; sub(/[ \t].*$/, "", s); act = substr(low, length(s) + 1); ok = sel(s); ia = IA; iu = IU; nu = NU; lok = ok; lia = ia; liu = iu; lnu = nu }
        sub(/^[ \t]+/, "", act)
        if (!ok || act == "") continue
        disc = (act == "~" || act == "stop" || act ~ /omdiscard/)
        if (disc) {
          if (inrs()) continue
          if (inif()) { if (ia || iu) cs = 1; continue }
          if (ia) sa = 1; if (iu) su = 1
          continue
        }
        hit = (ia && !sa) || (iu && nu && !su)
        if (!hit) continue
        if (inrs()) { x = rsname(); if (x in used) print "filter\t" w; continue }
        if (inif() || cs) { print "filter\t" w; continue }
        print "log\t" w
      }
    }'
}

# ng_files - "F<TAB>FILE" for /etc/syslog-ng/syslog-ng.conf and the files that its @include lines name (relative to
# /etc/syslog-ng, globs by glob_list, a directory as all files in it), and "M<TAB>FILE<TAB>WHY" for an include that is
# not read (more than 64 files, a path under /proc, /sys or /dev, more than 64 include lines)
ng_files() {
  local f=/etc/syslog-ng/syslog-ng.conf p g gl h rc n=0
  [ -f "$f" ] && [ -r "$f" ] || return 0
  printf 'F\t%s\n' "$f"
  while IFS= read -r p; do
    n=$((n + 1)); [ "$n" -le 64 ] || { printf 'M\t%s\tmore than 64 include lines\n' "$f"; break; }
    case "$p" in /*) ;; *) p="/etc/syslog-ng/$p" ;; esac
    gl="$(glob_list "$p" 64)"; rc=$?
    case "$rc" in
      2) printf 'M\t%s\t%s names more than 64 files\n' "$f" "$p"; continue ;;
      3) printf 'M\t%s\t%s is under /proc, /sys or /dev\n' "$f" "$p"; continue ;;
    esac
    while IFS= read -r g; do
      [ -n "$g" ] || continue
      if [ -d "$g" ]; then h="$(glob_list "$g/*" 64)" || { printf 'M\t%s\tthe directory %s holds more than 64 files\n' "$f" "$g"; continue; }
      else h="$g"; fi
      while IFS= read -r g; do [ -f "$g" ] && printf 'F\t%s\n' "$g"; done <<< "$h"
    done <<< "$gl"
  done < <(conf "$f" | sed -nE 's/^[[:space:]]*@include[[:space:]]+"([^"]+)".*/\1/p')
}

# ng_auth - reads syslog-ng configuration as FILE:LINE<TAB>TEXT lines; prints "log" when a log path takes the messages
# of facility auth or authpriv at priority info from a local source: a source with system(), unix-dgram(),
# unix-stream() or systemd-journal(), and either no filter, a filter whose facility() names auth or authpriv (not after
# "not"), or an inline filter of that kind, and no level() or priority() in that filter that leaves out info. Prints
# "manual<TAB>FILE:LINE" when that cannot be decided here: a source that is not defined in the text read, a log path
# without a source, a level() or priority() that is not read, a negated one, or more text than is read (1 MiB, 1024
# blocks). A log path with network sources only does not count.
ng_auth() {
  awk -F'\t' '
    length(txt) > 1048576 || np >= 65536 { trunc = 1; next }
    { x = substr($0, length($1) + 2); gsub(/\t/, " ", x); np++; off[np] = length(txt) + 1; at[np] = $1; txt = txt " " x }
    function where(o,   i) { for (i = np; i >= 1; i--) if (off[i] <= o) return at[i]; return at[1] }
    function lnum(x) {
      if (x == "emerg" || x == "panic") return 0; if (x == "alert") return 1; if (x == "crit") return 2
      if (x == "err" || x == "error") return 3; if (x == "warning" || x == "warn") return 4; if (x == "notice") return 5
      if (x == "info") return 6; if (x == "debug") return 7; return -1
    }
    # info_in - 1 when the level() or priority() lists of b include info, 0 when they do not, -1 when not read here
    function info_in(b,   r, a, n, i, x, y, lo, hi, got) {
      got = -2
      while (match(b, /(level|priority)[ ]*\([^)]*\)/)) {
        r = substr(b, 1, RSTART - 1); x = substr(b, RSTART, RLENGTH); b = substr(b, RSTART + RLENGTH)
        if (r ~ /not[ ]*\(?[ ]*$/) return -1
        sub(/^[^(]*\(/, "", x); sub(/\)$/, "", x); gsub(/,/, " ", x); n = split(x, a, /[ ]+/); hit = 0
        for (i = 1; i <= n; i++) {
          if (a[i] == "") continue
          if (index(a[i], "..")) { y = a[i]; sub(/\.\..*$/, "", y); lo = lnum(y); y = a[i]; sub(/^.*\.\./, "", y); hi = lnum(y)
            if (lo < 0 || hi < 0) return -1; if ((lo <= 6 && 6 <= hi) || (hi <= 6 && 6 <= lo)) hit = 1 }
          else { lo = lnum(a[i]); if (lo < 0) return -1; if (lo == 6) hit = 1 }
        }
        if (got == -2 || hit == 0) got = hit
      }
      return got == -2 ? 1 : got
    }
    function posfac(b,   r) {
      while (match(b, /facility[ ]*\([^)]*\)/)) {
        r = substr(b, 1, RSTART - 1)
        if (substr(b, RSTART, RLENGTH) ~ /auth/ && r !~ /not[ ]*$/ && r !~ /not[ ]*\([ ]*$/) return 1
        b = substr(b, RSTART + RLENGTH)
      }
      return 0
    }
    # body - the text between the brace at offset o and its closing brace
    function body(s, o,   i, dep, c) {
      dep = 1
      for (i = o + 1; i <= length(s) && dep > 0; i++) { c = substr(s, i, 1); if (c == "{") dep++; else if (c == "}") dep-- }
      bend = i; return substr(s, o + 1, i - o - 2)
    }
    END {
      s = txt; nb = 0
      while (match(s, /(^|[^A-Za-z0-9_])(filter|source)[ ]+[A-Za-z0-9_]+[ ]*\{/) && ++nb <= 1024) {
        o = RSTART + RLENGTH - 1; h = substr(s, RSTART, RLENGTH); b = body(s, o); s = substr(s, bend)
        nm = h; sub(/^[^A-Za-z]*(filter|source)[ ]+/, "", nm); sub(/[ {].*$/, "", nm)
        if (h ~ /filter[ ]+[A-Za-z0-9_]+[ ]*\{$/) { fb[nm] = b; if (posfac(b)) pos[nm] = 1 }
        else { src[nm] = 1; if (b ~ /(system|unix-dgram|unix-stream|systemd-journal|systemd_journal)[ ]*\(/) loc[nm] = 1 }
      }
      s = txt; base = 0; man = ""; nb = 0
      while (match(s, /(^|[^A-Za-z0-9_])log[ ]*\{/) && ++nb <= 1024) {
        o = RSTART + RLENGTH - 1; w = where(base + o); b = body(s, o); base += bend - 1; s = substr(s, bend)
        # sources: named, or inline
        lo = 0; un = 0; ns = 0; x = b
        while (match(x, /source[ ]*\([ ]*[A-Za-z0-9_]+[ ]*\)/)) { y = substr(x, RSTART, RLENGTH); x = substr(x, RSTART + RLENGTH); sub(/^source[ ]*\([ ]*/, "", y); sub(/[ )].*$/, "", y); ns++; if (!(y in src)) un = 1; else if (y in loc) lo = 1 }
        if (b ~ /source[ ]*\{/) { ns++; if (b ~ /(system|unix-dgram|unix-stream|systemd-journal|systemd_journal)[ ]*\(/) lo = 1; else un = 1 }
        if (!lo) { if ((un || ns == 0) && man == "") man = w; continue }
        # filters: none (every message), a named filter, or an inline filter
        if (b !~ /filter/) { print "log"; exit }
        fl = ""; ok = 0
        if (match(b, /filter[ ]*\{/)) { y = substr(b, RSTART); if (posfac(y)) { ok = 1; fl = y } }
        x = b
        while (!ok && match(x, /filter[ ]*\([ ]*[A-Za-z0-9_]+[ ]*\)/)) {
          y = substr(x, RSTART, RLENGTH); x = substr(x, RSTART + RLENGTH); sub(/^filter[ ]*\([ ]*/, "", y); sub(/[ )].*$/, "", y)
          if (y in pos) { ok = 1; fl = fb[y] }
        }
        if (!ok) continue
        r = info_in(fl " " b)
        if (r == 1) { print "log"; exit }
        if (r < 0 && man == "") man = w
      }
      if (man == "" && (trunc || nb > 1024)) man = at[np] " (more text than is read here)"
      if (man != "") print "manual\t" man
    }'
}
