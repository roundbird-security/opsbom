# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# X-04: mode of private keys and credential files in the home directories of /etc/passwd; a .pem file readable by
# others that holds certificates only (pem_certs_only, read as the account's own file) is public and not counted.
# Evidence: the files counted first, then the files whose mode was not read, then one line for the certificate files
c_X-04() {
  need_file /etc/passwd || return
  local bad="" n uid g h s f m unread="" certs="" nc=0
  while IFS=: read -r n uid g h s; do
    [ -d "$h" ] && [ "$h" != / ] || continue
    for f in "$h"/.ssh/id_* "$h"/.ssh/*.pem "$h"/.aws/credentials "$h"/.docker/config.json "$h"/.netrc "$h"/.git-credentials "$h"/.pgpass "$h"/.kube/config; do
      [ -f "$f" ] || continue
      case "$f" in *.pub) continue ;; esac
      m="$(mode_of "$f")"; [ -n "$m" ] || { unread="$unread
$(esc_name "$f"): mode not readable"; continue; }
      [ $(( 8#$m & 8#044 )) -ne 0 ] || continue
      case "$f" in *.pem) if pem_certs_only "$f" "$uid"; then nc=$((nc + 1)); [ "$nc" -le 3 ] && certs="$certs, $(esc_name "$f")"; continue; fi ;; esac
      bad="$bad
$(meta "$f")"
    done
  done < <(passwd_rows)
  printf '%s\n' "$bad" | sed '/^$/d' | ev_lines
  printf '%s\n' "$unread" | sed '/^$/d' | head -n 20 | ev_lines
  [ "$nc" -gt 0 ] && ev "certificate-only .pem files readable by others, not counted: $nc (${certs#, }$([ "$nc" -gt 3 ] && echo ', ...'))"
  [ "$IS_ROOT" = 1 ] || ev "only readable home directories were checked (run as root for all)"
  [ -n "$bad" ] && { res FAIL "Private keys or credential files are readable by group or others"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the readable home directories; other accounts' files need root to check"; return; }
  [ -n "$unread" ] && { res MANUAL "The mode of some private key or credential files could not be read"; return; }
  res PASS "Private keys and credential files are private to their owner"
}
