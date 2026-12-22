#!/usr/bin/env python3
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
"""Write opsbom-posture-report.zip: the report tool with the files it reads, for a computer without the repository.

Usage: python3 tools/build_report_zip.py OUT_FILE
The archive holds one directory, opsbom-posture-report/. The same source gives the same bytes: the entries are sorted,
stored without compression and carry a fixed time and mode. Exit 0 written, 1 a file cannot be read or written.
"""
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAME = "opsbom-posture-report"


def main():
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    files = [ROOT / "LICENSE", ROOT / "posture_report.py", ROOT / "schema" / "posture-result.schema.json",
             *(p for p in (ROOT / "catalog").iterdir() if p.suffix == ".tsv")]
    try:
        with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_STORED) as z:
            for p in sorted(files):
                info = zipfile.ZipInfo(f"{NAME}/{p.relative_to(ROOT).as_posix()}", (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                z.writestr(info, p.read_bytes())
    except OSError as e:
        sys.exit(f"cannot write {sys.argv[1]}: {e}")


if __name__ == "__main__":
    main()
