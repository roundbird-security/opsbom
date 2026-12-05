# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-66: syslog processes and units, rsyslog and syslog-ng rules (redacted), journald Storage=
c_U-66() {
  local active="" rules
  proc_running rsyslogd && active=rsyslog; proc_running syslog-ng && active="${active:+$active }syslog-ng"
  [ -n "$active" ] || { [ -n "$(unit_state rsyslog.service)" ] && active="rsyslog(enabled)"; }
  # statements continued over several lines are joined first, so that their parameters are filtered and redacted whole
  rules="$( { conf /etc/rsyslog.conf; for f in /etc/rsyslog.d/*.conf; do conf "$f"; done; } 2>/dev/null | join_stmts | grep -Ev '^[[:space:]]*(\$|module|input|global|template|include)' )"
  printf '%s\n' "$rules" | sed '/^$/d' | head -n 30 | redact | ev_lines
  local ng=""
  if [ -r /etc/syslog-ng/syslog-ng.conf ]; then
    ng="$( { conf /etc/syslog-ng/syslog-ng.conf; for f in /etc/syslog-ng/conf.d/*.conf; do conf "$f"; done; } 2>/dev/null )"
    printf '%s\n' "$ng" | grep -E 'facility\(|filter|log[[:space:]]*\{' | head -n 20 | redact | ev_lines
  fi
  # journald Storage= from journald.conf and its drop-ins (the last one wins); auto keeps logs when /var/log/journal exists
  local jp="" js; js="$( { conf /etc/systemd/journald.conf; for f in /usr/lib/systemd/journald.conf.d/*.conf /etc/systemd/journald.conf.d/*.conf; do conf "$f"; done; } 2>/dev/null | sed -n 's/^[[:space:]]*Storage[[:space:]]*=[[:space:]]*//p' | tail -n1)"
  case "$js" in persistent) jp=1 ;; ''|auto) [ -d /var/log/journal ] && jp=1 ;; esac
  ev "journald Storage=${js:-auto (default)}, persistent: ${jp:-no}"
  if [ -n "$active" ]; then
    local authlog=""
    printf '%s\n' "$rules" | grep -Eq '(auth|authpriv)[.,]' && authlog=1
    case "$active" in *syslog-ng*) printf '%s\n' "$ng" | grep -Eq 'facility\([^)]*auth' && authlog=1 ;; esac
    [ -n "$authlog" ] || { res FAIL "syslog runs but authentication events are not logged"; return; }
    res PASS "System logging is active ($active) with authentication logging; confirm the logging policy"; return
  fi
  [ -n "$jp" ] && { res PASS "journald keeps persistent logs; confirm the logging policy"; return; }
  [ "$(detect_platform)" = container ] && { res MANUAL "Container: logging is collected by the runtime"; return; }
  res FAIL "No active system logging"
}

