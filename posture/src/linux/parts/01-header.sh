#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# opsbom posture check for Linux (posture_check.sh)
# @help-notice
#
# Usage: sudo bash posture_check.sh [options]
#   -o, --out DIR      output directory, must not exist (default ./posture-<host>-<UTC time>)
#   --asset-id ID      record this key instead of the host name ([A-Za-z0-9._-], up to 64)
#   --only IDS         run only these items, comma separated {{help-only}}
#   --skip IDS         skip these items
#   --severity LIST    run only items of these severities: H,M,L
#   --risk LIST        run only items whose fix has this operational risk: low,medium,high
#   --profile LIST     run only items of these profiles, comma separated (see --list-profiles)
#   --full             {{help-full}}
#                      (default: system directories)
#   --keep-addresses   keep IP addresses in evidence (masked by default)
#   --mask-hostname    replace this host's name with <host> in evidence; needs --asset-id
#   --timeout SEC      time limit per item (default 120)
#   --list             print the selected items and exit
#   --list-profiles    print the profiles (id, pack, number of items) and exit
#   --list-packs       print the built-in packs (id, version, kind, license, items, sha256) and exit
#   --version          print the version and exit
#
# Changes nothing on the host. Writes results.json, results.csv and summary.txt to the output directory.
# Exit: 0 finished (findings do not change the exit code), 2 usage error, 3 output error
# More: https://github.com/roundbird-security/opsbom/blob/main/posture/README.md
# ---- end of help
# --help does not print lines 1 to 4; keep the license header and the title line above at four lines.
#
# Items come from packs built into this file (tools/build_posture.py): --list-packs prints the packs, --list-profiles
# their profiles and --list their items.
# The selection is --profile AND --severity AND --risk AND --only, minus --skip. --risk also accepts L,M,H.
# An unknown profile is a usage error, found before anything is checked.
#
# Needs bash 4.2 or later, coreutils, grep, sed, awk and find. awk programs stay within what mawk
# supports (no gawk extensions). Optional: timeout (time limit per item), setpriv (rpm queries as
# root), iconv (keeps non-ASCII text), ionice. No jq, no Python.
#
# How a run works: the main process creates the output directory and its work directory .work, takes
# one snapshot of processes, listening ports and socket owners there, then runs each selected item by
# re-executing this file under timeout with the internal options --run-one ID --work DIR. The child
# writes ID.status, ID.summary and ID.evidence into the work directory; the main process assembles
# results.json, results.csv and summary.txt from them and removes the work directory. Filesystem scans
# (items flagged fs-scan in the catalog) get 5x the time limit. Without the timeout command,
# or when the script is not run from a file, items run in a subshell without a time limit and the
# filesystem scans are not run (MANUAL). Keep this file in a directory that only root can write to: each
# item re-executes it.
#
# Behaviour: writes only inside the output directory, whose parent must exist; runs no command
# that installs, starts, stops or reloads a package or service; package managers run only in
# simulation with cache writes disabled; asks for the lowest CPU and I/O priority. Does not
# record password hashes, SNMP community strings, or the content of credential files; database
# and password parameters in logging rules are replaced before they are recorded. Account and
# group names, share and export lines stay in the output, and so do host names unless
# --mask-hostname is given (see README, "What reaches the output").
#
# Results: each item records PASS, FAIL, MANUAL or NA with res (the first call wins). A value that could
# not be read, an undecided service and a missing tool give MANUAL, never PASS; an item that ends without
# calling res, or whose child fails, is ERROR; an item past its time limit is MANUAL.
#
# Output directory (mode 700, files 600): results.json (schema opsbom-posture/1, contract in
# schema/posture-result.schema.json), results.csv, summary.txt, and stderr.log when an item wrote to
# stderr.
# Exit: 0 finished (findings do not change the exit code), 2 usage error, 3 output error,
# 130 interrupted (INT, TERM or HUP)
# shellcheck disable=SC2046  # pam_files_* return file lists that are split on purpose
# shell options and variables that the caller's environment can set (SHELLOPTS, BASHOPTS, POSIXLY_CORRECT, GLOBIGNORE,
# BASH_ENV ...) are reset to the bash defaults this file is written for: they change how words are expanded, patterns
# matched, input read and commands found, and xtrace would copy values into stderr.log. BASH_ENV and ENV are removed
# before an item is started, so that the bash of the item sources no file. One shopt per option: bash 4.2 knows them all
set +o allexport +o errexit +o noglob +o keyword +o monitor +o noclobber +o errtrace +o functrace +o physical \
  +o pipefail +o posix +o verbose +o xtrace -o braceexpand -o hashall 2>/dev/null
for _o in dotglob expand_aliases extglob failglob globstar lastpipe nocaseglob nocasematch nullglob xpg_echo; do
  shopt -u "$_o" 2>/dev/null
done
unset BASH_COMPAT BASH_ENV CDPATH ENV EXECIGNORE FUNCNEST GLOBIGNORE GLOBSORT POSIXLY_CORRECT TMOUT 2>/dev/null
set -u
# byte-wise text handling (cut -c and tr count bytes), owner-only new files, and system directories
# ahead of the inherited PATH
export LC_ALL=C
umask 077
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

POSTURE_CHECK_VERSION="1.1.2"
SCHEMA_ID="opsbom-posture/1"

# die MESSAGE [CODE] - message on stderr, exit CODE (default 2, usage error); log - progress line on stderr
die()  { printf '[-] %s\n' "$1" >&2; exit "${2:-2}"; }
log()  { printf '[*] %s\n' "$*" >&2; }

