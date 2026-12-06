# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-02: password stack of the PAM files (pwquality or cracklib, pwhistory or pam_unix remember), pwquality.conf
# and pwquality.conf.d where the installed libpwquality applies them (pwq_conf, pwq_applies) and pam_pwquality is the
# complexity module (pam_cracklib reads only its arguments), pwhistory.conf, PASS_MAX_DAYS and PASS_MIN_DAYS in
# login.defs, /etc/shadow ages (root)
c_U-02() {
  local miss="" unsure="" crk="" conf_used="" f lines pwq_line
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
    # a value of pwquality.conf or pwquality.conf.d counts only where the installed libpwquality applies it
    # (pwq_applies); where its version cannot be read, such a value alone gives MANUAL with its file and line.
    # pam_cracklib reads only its own arguments and applies to root only with enforce_for_root among them; a file
    # whose stack has pam_cracklib and no pam_pwquality makes a value of those files MANUAL with its file and line
    local efr="" hit at pv="" cx=pwquality r
    case "$pwq_line" in *pam_cracklib*) cx=cracklib ;; esac
    if [ "$cx" = cracklib ]; then ev "pam_cracklib reads only its arguments: pwquality.conf and pwquality.conf.d do not apply"
    else
      pv="$(pwq_version)"; ev "libpwquality version: ${pv:-not read}"
      for f in $(pam_files_password); do
        r="$(pam_cx_module "$f")"; case "$r" in cracklib*) crk="$crk, $f:${r#cracklib }"; ev "$f:${r#cracklib }: pam_cracklib without pam_pwquality" ;; esac
      done
    fi
    printf '%s\n' "$pwq_line" | tr ' \t' '\n\n' | grep -qx enforce_for_root && efr="pam argument"
    if [ -z "$efr" ] && [ "$cx" = pwquality ] && hit="$(pwq_conf enforce_for_root)"; then
      at="${hit%%$'\t'*}"
      case "$(pwq_applies enforce_for_root "$at" "$pv")" in
        yes) efr="$at"; conf_used="$conf_used, enforce_for_root at $at" ;;
        no) ev "enforce_for_root at $at has no effect: libpwquality applies it from a configuration file from 1.4.2 on" ;;
        *) unsure="$unsure, enforce_for_root at $at" ;;
      esac
    fi
    ev "enforce_for_root: ${efr:-not set}"
    [ -n "$efr" ] || case "$unsure" in *enforce_for_root*) ;; *) miss="$miss; enforce_for_root not set (root may set weak passwords)" ;; esac
    local key val bad
    for key in minlen dcredit ucredit lcredit ocredit; do
      at=""; val="$(arg_val "$pwq_line" "$key" || true)"
      if [ -z "$val" ] && [ "$cx" = pwquality ] && hit="$(pwq_conf "$key")"; then
        at="${hit%%$'\t'*}"; val="${hit#*$'\t'}"
        case "$(pwq_applies "$key" "$at" "$pv")" in
          yes|unknown) ;;
          *) ev "$key=$val at $at has no effect: libpwquality reads pwquality.conf.d from 1.3.0 on"; val=""; at="" ;;
        esac
      fi
      ev "$key=${val:-unset}${at:+ ($at)}"
      bad=""
      case "$key" in
        minlen) case "$val" in ''|*[!0-9]*) bad="minlen unset" ;; *) [ "$val" -ge 8 ] || bad="minlen $val < 8" ;; esac ;;
        *) case "$val" in -[1-9]*) ;; *) bad="$key not -1 or lower" ;; esac ;;
      esac
      if [ -n "$bad" ]; then miss="$miss; $bad"
      elif [ -n "$at" ] && [ "$(pwq_applies "$key" "$at" "$pv")" = unknown ]; then unsure="$unsure, $key at $at"
      elif [ -n "$at" ]; then conf_used="$conf_used, $key at $at"; fi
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
  if [ -n "$miss" ]; then res FAIL "Password policy incomplete: ${miss#; }"
  elif [ -n "$unsure" ]; then res MANUAL "Password policy depends on ${unsure#, }, and the libpwquality version that decides whether it applies could not be read; review the configuration"
  elif [ -n "$crk" ] && [ -n "$conf_used" ]; then res MANUAL "Password policy depends on ${conf_used#, }, which pam_cracklib at ${crk#, } does not read (no pam_pwquality in that stack); review the configuration"
  else res PASS "Complexity, age and history settings match the check criterion"; fi
}

