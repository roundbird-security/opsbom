# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-02: password stack of each PAM file, its lines assembled as Linux-PAM assembles them (pam_lines: a backslash at
# the end continues a line) and split into words as Linux-PAM splits them (pam_pw_stack: bracketed words); pam_pwquality
# or pam_cracklib, judged per file, with its control and the later modules that could set a password it rejects
# (pam_cx_stick); pwhistory or pam_unix remember; the settings that the installed libpwquality reads from
# pwquality.conf and pwquality.conf.d (pwq_model), pwhistory.conf, PASS_MAX_DAYS and PASS_MIN_DAYS in login.defs,
# /etc/shadow ages (root)
c_U-02() {
  local miss="" unsure="" f cx r ln mod ctl args sets k val src cert bad e es ec pv="" vn="" model="" mrd="" fl sm st q
  # complexity: the pam_pwquality or pam_cracklib line of each password stack file, judged on its own and the worst
  # result kept. pam_pwquality takes its arguments over the settings libpwquality reads from the pwquality files;
  # pam_cracklib reads only its arguments and applies to root only with enforce_for_root among them. A setting that
  # a file not read here, a name only some versions know or pwquality.conf.d of an unknown version could change gives
  # MANUAL with its file and line
  for f in $(pam_files_password); do [ -e "$f" ] && ev "$(meta "$f")"; done
  cx=""; for f in $(pam_files_password); do r="$(pam_cx_line "$f")" && [ -n "$r" ] && cx="$cx$f"$'\t'"$r"$'\n'; done
  if [ -z "$cx" ]; then
    miss="$miss; complexity module (pam_pwquality) not in the password stack"
  else
    # the complexity module must run before pam_unix sets the password
    local order
    for f in $(pam_files_password); do
      [ -r "$f" ] || continue
      order="$(pam_lines "$f" | cut -f2- | awk '{ ty=$1; sub(/^-/,"",ty) } ty!="password" {next}
        /pam_(pwquality|cracklib)\.so/ {q=1} /pam_unix\.so/ && !q {u=1}
        END { if (!q) print "missing"; else if (u) print "after" }')"
      case "$order" in
        missing) ev "$f: no complexity module"; miss="$miss; complexity module missing in $f" ;;
        after) ev "$f: pam_unix comes before the complexity module"; miss="$miss; complexity module after pam_unix in $f" ;;
      esac
    done
    while IFS=$'\t' read -r f ln mod ctl args; do
      [ -n "$f" ] || continue
      fl="$f:$ln"; sm=""; ev "$fl: pam_$mod $ctl ${args//$'\037'/ }"
      # a password that the module rejects is set anyway when the stack goes on to a module that asks for it again
      st="$(pam_cx_stick "$f" "$ln" "$ctl")"
      case "$st" in
        yes) ;;
        no*) IFS=$'\t' read -r q q r <<< "$st"; ev "$fl: $r at $f:$q asks for the new password itself (no use_authtok) after pam_$mod ($ctl)"
             sm="$sm, a password that pam_$mod rejects is set by $r at line $q (control $ctl, no use_authtok)" ;;
        *) IFS=$'\t' read -r q q r <<< "$st"; ev "$fl: not decided whether a rejected password stays rejected: $r"
           unsure="$unsure, whether a password that pam_$mod rejects stays rejected ($f:$q: $r)" ;;
      esac
      if [ "$mod" = pwquality ] && [ -z "$mrd" ]; then
        mrd=1; pv="$(pwq_version)"; vn="$(pwq_vnum "$pv")"; ev "libpwquality version: ${pv:-not read}"
        model="$(pwq_model "$vn")"
        printf '%s\n' "$model" | awk -F'\t' '$1 == "S" { print "pwquality files: reading ends at " $2 " (" $3 ")" } $1 == "U" { print "pwquality files: not certain: " $2 }' | ev_lines
      fi
      sets="$(pam_cx_args "$mod" "$vn" "$args")"
      while IFS= read -r q; do [ -n "$q" ] && unsure="$unsure, argument $q at $fl"; done <<< "$(printf '%s\n' "$sets" | sed -n 's/^?=//p')"
      for k in minlen dcredit ucredit lcredit ocredit; do
        val="$(printf '%s\n' "$sets" | awk -F= -v k="$k" '$1 == k { print $2 }')"; src=""; cert=1
        if [ -n "$val" ]; then src="argument"
        elif [ "$mod" = pwquality ]; then
          IFS=$'\037' read -r val src cert <<< "$(printf '%s\n' "$model" | awk -F'\t' -v k="$k" '$1 == "V" && $2 == k { printf "%s\037%s\037%s\n", $3, $4, $5 }')"
        fi
        ev "$fl: $k=${val:-unset}${src:+ ($src)}$([ "$cert" = 0 ] && echo ', not certain')"
        bad=""
        case "$k" in
          minlen) case "$val" in ''|*[!0-9]*) bad="minlen unset" ;; *) [ "$val" -ge 8 ] || bad="minlen $val < 8" ;; esac ;;
          *) case "$val" in -[1-9]*) ;; *) bad="$k not -1 or lower" ;; esac ;;
        esac
        if [ "$cert" = 0 ]; then unsure="$unsure, $k${src:+ at $src} ($f)"
        elif [ -n "$bad" ]; then sm="$sm, $bad"; fi
      done
      e=""; es=""; ec=1
      if printf '%s\n' "$sets" | grep -qx 'enforce_for_root=1'; then e=1; es=argument
      elif [ "$mod" = pwquality ]; then
        IFS=$'\037' read -r val es ec <<< "$(printf '%s\n' "$model" | awk -F'\t' '$1 == "V" && $2 == "enforce_for_root" { printf "%s\037%s\037%s\n", $3, $4, $5 }')"
        [ -n "$es" ] && e=1
      fi
      ev "$fl: enforce_for_root $([ -n "$e" ] && echo set || echo 'not set')${es:+ ($es)}$([ "$ec" = 0 ] && echo ', not certain')"
      if [ "$ec" = 0 ]; then unsure="$unsure, enforce_for_root${es:+ at $es} ($f)"
      elif [ -z "$e" ]; then sm="$sm, enforce_for_root not set (root may set weak passwords)"; fi
      # enforcing = 0 (libpwquality 1.4.0 on): pam_pwquality only warns about a weak password and accepts it
      if [ "$mod" = pwquality ]; then
        val="$(printf '%s\n' "$sets" | sed -n 's/^enforcing=//p')"; src="argument"; cert=1
        [ -n "$val" ] && [ -z "$vn" ] && cert=0
        [ -n "$val" ] || IFS=$'\037' read -r val src cert <<< "$(printf '%s\n' "$model" | awk -F'\t' '$1 == "V" && $2 == "enforcing" { printf "%s\037%s\037%s\n", $3, $4, $5 }')"
        if [ -n "$val" ] && [ "$((10#${val#[+-]}))" -eq 0 ]; then
          ev "$fl: enforcing=$val (${src:-not set}): weak passwords are only warned about"
          if [ "$cert" = 0 ]; then unsure="$unsure, enforcing=0${src:+ at $src} ($f)"; else sm="$sm, enforcing=0 (weak passwords are accepted)"; fi
        fi
      fi
      [ -z "$sm" ] || miss="$miss; $fl: ${sm#, }"
    done <<< "$cx"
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
  elif [ -n "$unsure" ]; then res MANUAL "Password policy depends on settings that may not apply: ${unsure#, }$(printf '%s\n' "$model" | awk -F'\t' '$1 == "U" { print "; " $2 }'); review the configuration"
  else res PASS "Complexity, age and history settings match the check criterion"; fi
}

