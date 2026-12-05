# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-02: password stack of the PAM files (pwquality or cracklib, pwhistory or pam_unix remember), pwquality.conf
# and pwquality.conf.d, pwhistory.conf, PASS_MAX_DAYS and PASS_MIN_DAYS in login.defs, /etc/shadow ages (root)
c_U-02() {
  local miss="" f lines pwq_line v
  # complexity: pam_pwquality / pam_cracklib in the password stack, arguments override pwquality.conf
  lines="$(pam_mod_lines password pam_pwquality.so $(pam_files_password); pam_mod_lines password pam_cracklib.so $(pam_files_password))"
  pwq_line="$(printf '%s\n' "$lines" | head -n1)"
  for f in $(pam_files_password); do [ -e "$f" ] && ev "$(meta "$f")"; done
  if [ -z "$pwq_line" ]; then
    miss="$miss; complexity module (pam_pwquality) not in the password stack"
  else
    ev "pam: $pwq_line"
    # the complexity module must run before pam_unix sets the password, and apply to root as well
    local order
    for f in $(pam_files_password); do
      [ -r "$f" ] || continue
      order="$(conf "$f" | awk '{ ty=$1; sub(/^-/,"",ty) } ty!="password" {next}
        /pam_(pwquality|cracklib)\.so/ {q=1} /pam_unix\.so/ && !q {u=1}
        END { if (!q) print "missing"; else if (u) print "after" }')"
      case "$order" in
        missing) ev "$f: no complexity module"; miss="$miss; complexity module missing in $f" ;;
        after) ev "$f: pam_unix comes before the complexity module"; miss="$miss; complexity module after pam_unix in $f" ;;
      esac
    done
    local efr=""
    printf '%s\n' "$pwq_line" | tr ' \t' '\n\n' | grep -qx enforce_for_root && efr=1
    for f in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf; do
      [ -r "$f" ] && conf "$f" | grep -Eq '^[[:space:]]*enforce_for_root[[:space:]]*$' && efr=1
    done
    case "$pwq_line" in *pam_cracklib*) efr=1 ;; esac   # cracklib applies to root unless told otherwise
    ev "enforce_for_root: ${efr:-not set}"
    [ -n "$efr" ] || miss="$miss; enforce_for_root not set (root may set weak passwords)"
    local key val
    for key in minlen dcredit ucredit lcredit ocredit; do
      val="$(arg_val "$pwq_line" "$key" || true)"
      [ -n "$val" ] || val="$(kv_file /etc/security/pwquality.conf "$key" || true)"
      if [ -z "$val" ]; then for f in /etc/security/pwquality.conf.d/*.conf; do [ -r "$f" ] && v="$(kv_file "$f" "$key")" && val="$v"; done; fi
      ev "$key=${val:-unset}"
      case "$key" in
        minlen) case "$val" in ''|*[!0-9]*) miss="$miss; minlen unset" ;; *) [ "$val" -ge 8 ] || miss="$miss; minlen $val < 8" ;; esac ;;
        *) case "$val" in -[1-9]*) ;; *) miss="$miss; $key not -1 or lower" ;; esac ;;
      esac
    done
  fi
  # history
  local hist hl
  hl="$(pam_mod_lines password pam_pwhistory.so $(pam_files_password) | head -n1)"
  if [ -n "$hl" ]; then
    hist="$(arg_val "$hl" remember || kv_file /etc/security/pwhistory.conf remember || echo 10)"
  else
    hl="$(pam_mod_lines password pam_unix.so $(pam_files_password) | head -n1)"
    hist="$(arg_val "$hl" remember || true)"
  fi
  ev "password history remember=${hist:-unset}"
  case "$hist" in ''|*[!0-9]*) miss="$miss; password history not kept" ;; *) [ "$hist" -ge 4 ] || miss="$miss; history $hist < 4" ;; esac
  # age
  local maxd mind
  maxd="$(login_defs PASS_MAX_DAYS || true)"; mind="$(login_defs PASS_MIN_DAYS || true)"
  ev "login.defs PASS_MAX_DAYS=${maxd:-unset} PASS_MIN_DAYS=${mind:-unset}"
  case "$maxd" in ''|*[!0-9]*) miss="$miss; PASS_MAX_DAYS unset" ;; *) [ "$maxd" -le 90 ] || miss="$miss; PASS_MAX_DAYS $maxd > 90" ;; esac
  case "$mind" in ''|*[!0-9]*) miss="$miss; PASS_MIN_DAYS unset" ;; *) [ "$mind" -ge 1 ] || miss="$miss; PASS_MIN_DAYS $mind < 1" ;; esac
  # existing accounts keep the age they were created with
  if [ "$IS_ROOT" = 1 ] && [ -r /etc/shadow ]; then
    local n; n="$(awk -F: '$2 !~ /^[!*]/ && $2!="" && ($5=="" || $5>90) {c++} END{print c+0}' /etc/shadow)"
    ev "accounts with a usable password and maximum age over 90 days (or none): $n"
  fi
  if [ -n "$miss" ]; then res FAIL "Password policy incomplete: ${miss#; }"; else res PASS "Complexity, age and history settings match the check criterion"; fi
}

