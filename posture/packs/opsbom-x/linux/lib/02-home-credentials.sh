# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# x04_file DIR NAME UID - one X-04 record for the file NAME of the working directory (DIR names it in the evidence),
# from one lstat (stat without -L: a link is reported as a link, never followed): "B<TAB>EVIDENCE" readable by group or
# others, "U<TAB>EVIDENCE" mode not read, "L<TAB>EVIDENCE" a symbolic link, "C<TAB>PATH" a .pem readable by others that
# holds certificates only (pem_certs_only, read as a file of UID); nothing for a .pub file, a missing file, another
# type or a private mode. A file that exists but whose lstat fails is "U" (the guard of a failing stat)
x04_file() {
  local s t m o g
  case "$2" in *.pub) return 0 ;; esac
  # a path that exists but whose lstat fails (an error of stat) is "mode not read", never a missing file
  if ! s="$(stat -c '%F|%a|%U|%G' -- "./$2" 2>/dev/null)"; then
    { [ -e "./$2" ] || [ -L "./$2" ]; } && printf 'U\t%s: mode not readable\n' "$(esc_name "$1/$2")"
    return 0
  fi
  IFS='|' read -r t m o g <<< "$s"
  case "$t" in
    "symbolic link") printf 'L\t%s: symbolic link, not followed\n' "$(esc_name "$1/$2")"; return 0 ;;
    "regular file"|"regular empty file") ;;
    *) return 0 ;;
  esac
  case "$m" in ''|*[!0-7]*) printf 'U\t%s: mode not readable\n' "$(esc_name "$1/$2")"; return 0 ;; esac
  [ $(( 8#$m & 8#044 )) -ne 0 ] || return 0
  case "$2" in *.pem) if pem_certs_only "./$2" "$3"; then printf 'C\t%s\n' "$(esc_name "$1/$2")"; return 0; fi ;; esac
  printf 'B\t%s mode=%s owner=%s group=%s\n' "$(esc_name "$1/$2")" "$m" "$o" "$g"
}
# x04_home HOME UID - the X-04 records (x04_file) of the home directory HOME of the account UID, entered once: the files
# in it, then each of .ssh, .aws, .docker and .kube entered with pin_dir and its files read relative to it, so that a
# directory swapped for a link during the check is not followed. A linked directory gives "L<TAB>EVIDENCE"; one that
# changed between its lstat and the entry gives "M<TAB>EVIDENCE" (changed during the check). A home or credential
# directory that exists but cannot be entered, and a .ssh whose entries cannot be listed (its files are found by
# pattern), give "U<TAB>EVIDENCE" (not read). Runs in a subshell: the home is entered with enter_home
x04_home() {
  local h="$1" uid="$2" d f rc
  enter_home "$h" || { printf 'U\t%s: home directory not entered, not read\n' "$(esc_name "$h")"; return 0; }
  for f in .netrc .git-credentials .pgpass; do x04_file "$h" "$f" "$uid"; done
  for d in .ssh .aws .docker .kube; do
    (
      pin_dir "./$d"; rc=$?
      case "$rc" in
        0) ;;
        1) exit 0 ;;
        3) printf 'L\t%s: symbolic link, not followed\n' "$(esc_name "$h/$d")"; exit 0 ;;
        2) printf 'M\t%s: changed during the check, not read\n' "$(esc_name "$h/$d")"; exit 0 ;;
        4) printf 'U\t%s: directory not entered, not read\n' "$(esc_name "$h/$d")"; exit 0 ;;
        *) printf 'U\t%s: not readable\n' "$(esc_name "$h/$d")"; exit 0 ;;
      esac
      # the patterns of .ssh match nothing when the directory cannot be listed
      [ "$d" != .ssh ] || ls -f . >/dev/null 2>&1 || { printf 'U\t%s: entries not listed, not read\n' "$(esc_name "$h/$d")"; exit 0; }
      case "$d" in .ssh) set -- id_* *.pem ;; .aws) set -- credentials ;; .docker) set -- config.json ;; *) set -- config ;; esac
      for f in "$@"; do x04_file "$h/$d" "$f" "$uid"; done
    )
  done
}
