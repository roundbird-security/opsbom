# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-37: owner and mode of the crontab and at commands, the cron and at configuration files and the spool files
c_U-37() {
  local bad="" f m o u
  for f in /usr/bin/crontab /usr/bin/at; do
    [ -e "$f" ] || continue
    ev "$(meta "$f")"
    [ "$(owner_of "$f")" = root ] || bad="$bad $f(owner)"
    mode_within "$f" 750 || bad="$bad $f(mode above 750 or SUID/SGID)"
  done
  for f in /etc/crontab /etc/cron.d/* /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny; do
    [ -f "$f" ] || continue
    ev "$(meta "$f")"
    [ "$(owner_of "$f")" = root ] || bad="$bad $f(owner)"
    mode_within "$f" 640 || bad="$bad $f(mode)"
  done
  # user crontabs (Debian crontabs/<user>, RHEL cron/<user>): owner root or that user
  for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
    [ -f "$f" ] || continue   # crontabs/, atjobs/ and atspool/ are directories
    ev "$(meta "$f")"; o="$(owner_of "$f")"; u="${f##*/}"
    { [ "$o" = root ] || [ "$o" = "$u" ]; } || bad="$bad $f(owner)"
    mode_within "$f" 640 || bad="$bad $f(mode)"
  done
  # at jobs belong to the submitting user; only the mode is checked
  for f in /var/spool/at/* /var/spool/cron/atjobs/*; do
    [ -f "$f" ] || continue
    ev "$(meta "$f")"; mode_within "$f" 750 || bad="$bad $f(mode)"
  done
  [ -n "$bad" ] && { res FAIL "cron/at permissions exceed the baseline:$bad"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "Commands and system files are restricted; user crontabs and at jobs need root to read"; return; }
  res PASS "cron and at commands and files are restricted"
}

