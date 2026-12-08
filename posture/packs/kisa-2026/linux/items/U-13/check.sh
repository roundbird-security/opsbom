# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-13: ENCRYPT_METHOD in login.defs; hash option of pam_unix; hash prefixes in /etc/shadow, counted per
# algorithm (root)
c_U-13() {
  local em weak="" l
  em="$(login_defs ENCRYPT_METHOD || echo unset)"
  ev "login.defs ENCRYPT_METHOD=$em"
  case "$(printf '%s' "$em" | tr 'a-z' 'A-Z')" in SHA256|SHA512|YESCRYPT|GOST_YESCRYPT) ;; *) weak="ENCRYPT_METHOD $em" ;; esac
  l="$(pam_mod_lines password pam_unix.so $(pam_files_password) | head -n1)"
  [ -n "$l" ] && ev "pam: $l"
  case " $l " in *" md5 "*|*" bigcrypt "*|*" des "*) weak="$weak; pam_unix weak algorithm" ;; esac
  if [ "$IS_ROOT" = 1 ] && [ -r /etc/shadow ]; then
    awk -F: '$2 ~ /^[!*]/ || $2=="" {next} { if ($2 ~ /^\$1\$/) a="md5"; else if ($2 ~ /^\$2[abxy]?\$/) a="bcrypt"; else if ($2 ~ /^\$5\$/) a="sha256";
      else if ($2 ~ /^\$6\$/) a="sha512"; else if ($2 ~ /^\$y\$/) a="yescrypt"; else if ($2 ~ /^\$gy\$/) a="gost-yescrypt"; else if (length($2)==13) a="des"; else a="other"; c[a]++ }
      END { for (k in c) print "hash algorithm "k": "c[k]" accounts" }' /etc/shadow | sort | ev_lines
    if awk -F: '$2 ~ /^\$1\$/ || ($2 !~ /^[!*$]/ && length($2)==13) {f=1} END{exit !f}' /etc/shadow; then weak="$weak; accounts hashed with MD5 or DES"; fi
  else
    ev "stored hashes not checked (needs root)"
  fi
  if [ -n "$weak" ]; then res FAIL "Weak password hashing: ${weak#; }"; return; fi
  [ "$IS_ROOT" = 1 ] || { res MANUAL "SHA-2 or stronger hashing is configured; stored hashes need root to check"; return; }
  res PASS "SHA-2 or stronger hashing is configured and used"
}

