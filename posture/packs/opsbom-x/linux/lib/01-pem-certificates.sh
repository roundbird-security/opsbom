# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# pem_certs_only FILE UID - status 0 when FILE holds PEM blocks only and every block is a CERTIFICATE or TRUSTED
# CERTIFICATE (public data); 1 when it holds another block (a private key), no block, a NUL byte, a broken or
# unterminated block, or a line outside the blocks that is not blank (PuTTY, RFC 4716 and other key formats are not
# classified); 2 when FILE is not read: read_own with the owner UID refuses it (not a regular file of that account,
# a link, replaced while opened) or it is larger than 1 MiB. The file is read once, as read_own reads it
pem_certs_only() {
  local rc
  read_own "$1" 1048576 "$2" "$WORK_DIR/pem.tmp"; rc=$?
  [ "$rc" = 0 ] || { rm -f "$WORK_DIR/pem.tmp"; return 2; }
  if [ "$(tr -dc '\000' < "$WORK_DIR/pem.tmp" | head -c 1 | wc -c)" -ne 0 ]; then rm -f "$WORK_DIR/pem.tmp"; return 1; fi
  awk '{ sub(/\r$/, ""); sub(/[ \t]+$/, "") }
    !inb { if ($0 == "") next
           if ($0 == "-----BEGIN CERTIFICATE-----" || $0 == "-----BEGIN TRUSTED CERTIFICATE-----") { inb = 1; lab = substr($0, 12, length($0) - 16); n++; next }
           bad = 1; exit }
    { if ($0 == "-----END " lab "-----") { inb = 0; next }; if (index($0, "-----")) { bad = 1; exit } }
    END { exit !(n > 0 && !bad && !inb) }' "$WORK_DIR/pem.tmp"; rc=$?
  rm -f "$WORK_DIR/pem.tmp"
  return "$rc"
}
