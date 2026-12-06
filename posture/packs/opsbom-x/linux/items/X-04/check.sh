# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# X-04: mode of private keys and credential files in the home directories of /etc/passwd; a .pem file that holds
# certificates only (pem_certs_only) is public and not counted
c_X-04() {
  need_file /etc/passwd || return
  local bad="" n uid g h s f m unread=""
  while IFS=: read -r n uid g h s; do
    [ -d "$h" ] && [ "$h" != / ] || continue
    for f in "$h"/.ssh/id_* "$h"/.ssh/*.pem "$h"/.aws/credentials "$h"/.docker/config.json "$h"/.netrc "$h"/.git-credentials "$h"/.pgpass "$h"/.kube/config; do
      [ -f "$f" ] || continue
      case "$f" in *.pub) continue ;; esac
      case "$f" in *.pem) pem_certs_only "$f" && { ev "$(esc_name "$f"): certificates only, not counted"; continue; } ;; esac
      m="$(mode_of "$f")"; [ -n "$m" ] || { ev "$(esc_name "$f"): mode not readable"; unread=1; continue; }
      [ $(( 8#$m & 8#044 )) -ne 0 ] && bad="$bad
$(meta "$f")"
    done
  done < <(passwd_rows)
  [ "$IS_ROOT" = 1 ] || ev "only readable home directories were checked (run as root for all)"
  [ -n "$bad" ] && { printf '%s\n' "$bad" | sed '/^$/d' | ev_lines; res FAIL "Private keys or credential files are readable by group or others"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the readable home directories; other accounts' files need root to check"; return; }
  [ -n "$unread" ] && { res MANUAL "The mode of some private key or credential files could not be read"; return; }
  res PASS "Private keys and credential files are private to their owner"
}

