# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# X-04: mode of private keys and credential files in the home directories of /etc/passwd (x04_home: each home entered
# once, each credential directory entered with pin_dir, one lstat per file); a .pem file readable by others that holds
# certificates only (pem_certs_only, read as the account's own file) is public and not counted. A symbolic link in a
# home directory (the file or one of the directories .ssh, .aws, .docker, .kube) is not followed and not judged: root
# would report a file that the account cannot read; a directory that changed during the check, or that cannot be
# entered (or, for .ssh, listed), is not read.
# Evidence: the files counted first, then the files whose mode was not read, the directories that changed and the
# links, then one line for the certificate files
c_X-04() {
  need_file /etc/passwd || return
  local n uid g h s recs bad unread changed links certs nc
  recs="$(while IFS=: read -r n uid g h s; do
      [ -d "$h" ] && [ "$h" != / ] || continue
      ( x04_home "$h" "$uid" )
    done < <(passwd_rows))"
  bad="$(printf '%s\n' "$recs" | sed -n 's/^B\t//p')"
  unread="$(printf '%s\n' "$recs" | sed -n 's/^U\t//p')"
  changed="$(printf '%s\n' "$recs" | sed -n 's/^M\t//p')"
  links="$(printf '%s\n' "$recs" | sed -n 's/^L\t//p')"
  certs="$(printf '%s\n' "$recs" | sed -n 's/^C\t//p')"
  nc="$(printf '%s\n' "$certs" | sed '/^$/d' | wc -l)"
  printf '%s\n' "$bad" | sed '/^$/d' | ev_lines
  printf '%s\n%s\n%s\n' "$unread" "$changed" "$links" | sed '/^$/d' | head -n 20 | ev_lines
  [ "$nc" -gt 0 ] && ev "certificate-only .pem files readable by others, not counted: $nc ($(printf '%s\n' "$certs" | head -n 3 | paste -sd, - | sed 's/,/, /g')$([ "$nc" -gt 3 ] && echo ', ...'))"
  [ "$IS_ROOT" = 1 ] || ev "only readable home directories were checked; run as root to check all"
  [ -n "$bad" ] && { res FAIL "Private keys or credential files are readable by group or others"; return; }
  [ "$IS_ROOT" = 1 ] || { res MANUAL "No problem in the readable home directories; other accounts' files need root to check"; return; }
  [ -n "$unread" ] && { res MANUAL "Some private key or credential files, or the directories that hold them, could not be read"; return; }
  [ -n "$changed" ] && { res MANUAL "Some credential directories changed during the check and were not read; run the check again"; return; }
  [ -n "$links" ] && { res MANUAL "Some private key or credential paths are symbolic links, which are not followed"; return; }
  res PASS "Private keys and credential files are private to their owner"
}
