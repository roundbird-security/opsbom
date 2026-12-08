# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-66: syslog processes and units; rsyslog and syslog-ng rules (redacted) of the files that the main file includes
# (rs_stream, ng_files) and whether a rule logs authentication messages (rs_auth, ng_auth); journald Storage=
c_U-66() {
  local active="" rules
  proc_running rsyslogd && active=rsyslog; proc_running syslog-ng && active="${active:+$active }syslog-ng"
  [ -n "$active" ] || { [ -n "$(unit_state rsyslog.service)" ] && active="rsyslog(enabled)"; }
  # statements continued over several lines are joined first, so that their parameters are filtered and redacted whole
  # only the files that rsyslog.conf includes are read; a file under /etc/rsyslog.d that no include names is not
  local rss rsf="" rsm="" f lines; rss="$(rs_stream /etc/rsyslog.conf)"
  rsf="$(printf '%s\n' "$rss" | sed -n 's/^F\t//p')"; rsm="$(printf '%s\n' "$rss" | sed -n 's/^M\t//p' | head -n1)"
  [ -n "$rsf" ] && ev "rsyslog files read: $(printf '%s\n' "$rsf" | tr '\n' ' ')"
  [ -n "$rsm" ] && ev "rsyslog include not read: ${rsm/$'\t'/: }"
  for f in /etc/rsyslog.d/*.conf; do [ -f "$f" ] && ! printf '%s\n' "$rsf" | grep -qxF -- "$f" && ev "$f: not included by rsyslog.conf, not counted"; done
  lines="$(printf '%s\n' "$rss" | sed -n 's/^L\t//p')"
  rules="$(printf '%s\n' "$lines" | cut -f3- | grep -Ev '^[[:space:]]*(\$|module|input|global|template|include)' )"
  printf '%s\n' "$rules" | sed '/^$/d' | head -n 30 | redact | ev_lines
  local ng="" ngf="" ngm="" nga=""
  if [ -r /etc/syslog-ng/syslog-ng.conf ]; then
    ngf="$(ng_files)"; ngm="$(printf '%s\n' "$ngf" | sed -n 's/^M\t//p' | head -n1)"
    [ -n "$ngm" ] && ev "syslog-ng include not read: ${ngm/$'\t'/: }"
    # FILE:LINE<TAB>TEXT, comments and blank lines removed
    ng="$(printf '%s\n' "$ngf" | sed -n 's/^F\t//p' | while IFS= read -r f; do
      [ -f "$f" ] && [ -r "$f" ] && head -c 1048576 "$f" 2>/dev/null | awk -v f="$f" '{ sub(/[ \t]*#.*$/, "") } /[^ \t]/ { print f ":" NR "\t" $0 }'
    done)"
    printf '%s\n' "$ng" | cut -f2- | grep -E 'facility\(|filter|log[[:space:]]*\{' | head -n 20 | redact | ev_lines
  fi
  # journald Storage= from journald.conf, then the drop-ins in file name order over /etc, /run and /usr/lib (a name in
  # an earlier directory hides the same name in a later one), as systemd reads them; the last value wins. auto keeps
  # logs when /var/log/journal exists
  local jp="" js d g jn="" jl=""
  for d in /etc/systemd/journald.conf.d /run/systemd/journald.conf.d /usr/local/lib/systemd/journald.conf.d /usr/lib/systemd/journald.conf.d /lib/systemd/journald.conf.d; do
    for g in "$d"/*.conf; do
      [ -f "$g" ] || continue
      case " $jn " in *" ${g##*/} "*) continue ;; esac
      jn="$jn ${g##*/}"; jl="$jl${g##*/}"$'\t'"$g"$'\n'
    done
  done
  js="$( { conf /etc/systemd/journald.conf; printf '%s' "$jl" | sort -t "$(printf '\t')" -k1,1 | cut -f2 | while IFS= read -r f; do conf "$f"; done; } 2>/dev/null | sed -n 's/^[[:space:]]*Storage[[:space:]]*=[[:space:]]*//p' | tail -n1)"
  case "$js" in persistent) jp=1 ;; ''|auto) [ -d /var/log/journal ] && jp=1 ;; esac
  ev "journald Storage=${js:-auto (default)}, persistent: ${jp:-no}"
  if [ -n "$active" ]; then
    local authlog="" au fl
    au="$(printf '%s\n' "$lines" | rs_auth)"
    case "$active" in *rsyslog*) printf '%s\n' "$au" | grep -q '^log' && { authlog=1; ev "rule that logs authentication messages: $(printf '%s\n' "$au" | sed -n 's/^log\t//p' | head -n1)"; } ;; esac
    case "$active" in *syslog-ng*) nga="$(printf '%s\n' "$ng" | ng_auth)"; [ "$nga" = log ] && authlog=1 ;; esac
    if [ -z "$authlog" ]; then
      fl="$(printf '%s\n' "$au" | sed -n 's/^filter\t//p' | head -n1)"
      case "$active" in *rsyslog*)
        [ -n "$fl" ] && { res MANUAL "Authentication logging depends on a filter, an if block or a rule set at $fl; review it"; return; }
        [ -n "$rsm" ] && { res MANUAL "An rsyslog include is not read (${rsm/$'\t'/: }); review the rules it names"; return; } ;;
      esac
      case "$active" in *syslog-ng*)
        case "$nga" in manual*) res MANUAL "syslog-ng authentication logging depends on a source or level filter at ${nga#manual$'\t'}; review it"; return ;; esac
        [ -n "$ngm" ] && { res MANUAL "A syslog-ng include is not read (${ngm/$'\t'/: }); review the rules it names"; return; } ;;
      esac
      res FAIL "syslog runs but no rule logs authentication messages (authpriv, or auth by name)"; return
    fi
    res PASS "System logging is active ($active) with authentication logging; confirm the logging policy"; return
  fi
  [ -n "$jp" ] && { res PASS "journald keeps persistent logs; confirm the logging policy"; return; }
  [ "$(detect_platform)" = container ] && { res MANUAL "Container: logging is collected by the runtime"; return; }
  res FAIL "No active system logging"
}

