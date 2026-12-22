# Catalog

| File | Content |
|---|---|
| `kisa-unix-2026.tsv` | Unix items U-01..U-67 and extension items X-01..X-05 (generated) |
| `kisa-windows-2026.tsv` | Windows server items W-01..W-64 (guide target up to Windows Server 2022; 2025 is checked with the same criteria; generated) |
| `kisa-pc-2026.tsv` | Windows PC items PC-01..PC-18 (guide target Windows 10 and 11; generated) |
| `aggregates.txt` | Which profiles go into which of the three files above, and their head comments |
| `controls.tsv` | Platform-neutral controls with a default apply risk and NIST SP 800-53 Rev.5 references, shared by all catalogs |
| `categories.ko.tsv` | Korean category names for the report |
| `summary.ko.tsv` | Korean texts of the verdict summaries for the report; edited by hand, format in its head comment. A new or changed verdict text of an official pack needs a row here (`tests/summary_ko_check.py`) |

The rows of the three `kisa-*.tsv` files live in the item metas of the packs
(`packs/<pack>/<platform>/items/<ID>/meta.tsv`). Each generated file has the head comments of `aggregates.txt`,
then the column header of `meta.tsv` (`id`, `severity`, `category`, `policy`, `control`, `risk`, `title_en`,
`title_ko`, `criterion_ko`, `note_ko`, `risk_reason_ko`, `flags`) and one row per item, with `-` for empty flags.
The files are aggregates for the report. Do not edit them by hand. The report tool uses their texts only for
results of the official packs `kisa-2026` and `opsbom-x` from a checker that recorded `tool.build.official: true`,
and for results of version 1.0.0.

## Source and attribution

The U-, W- and PC- items are automated checks written with reference to the 2026 edition of the KISA
critical information infrastructure technical vulnerability analysis and evaluation guide
(「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」, Ministry of Science and ICT and KISA).
Item codes, the Korean item names (`title_ko`) and the importance grades (`severity`) follow that guide.
Every other column (`title_en`, `criterion_ko`, `note_ko`, `risk`, `risk_reason_ko`, `control`) is written
by RoundBird and describes what the script checks; it is not the guide's wording and does not replace it.
The catalog is not issued, reviewed or endorsed by KISA.

`python3 tools/build_posture.py` (or `tools/build_catalog.py`) writes these files from the item metas. It also
writes the `CATALOG` blocks of the checkers from the item metas, the pack descriptions, profiles and mappings, and
the result identifiers and notices of `src/linux/identity.tsv` and `src/windows/identity.tsv`. `--check` (run by
the test suites and by CI) fails when a generated file is stale, a row is malformed or a check function is missing.

## Two independent axes

- **severity** (H/M/L): the importance grade the KISA guide gives the item (상/중/하).
- **risk** (L/M/H): the operational impact of applying the fix to existing applications and services.

## Apply risk rule

Take the first tier whose question is answered yes:

| Tier | Question |
|---|---|
| High | Does the fix change network reach or the access and authentication path (who connects from where, how)? Does it replace the kernel or OS, or need a reboot? Does it stop a service other systems rely on (sharing, authentication, monitoring)? |
| Medium | Does it change what particular accounts, groups, privileges, scheduled jobs or clients can do? Must use be confirmed before applying? Does it need a package update or a service restart? Does it delete data? |
| Low | Does it apply from the next event (next password change, next login), or change only permissions, wording or records of administrative files, and can it be undone at once by restoring the file? |

An item's risk is the default of its control unless the item row sets another value.
`risk_reason_ko` explains the impact for every item. The tier describes a typical host where the item
fails and the standard fix is applied. Adjust it per asset in the apply plan (for example NFS on a NAS).
A fix that takes effect at a later event (the next password change or login, the end of a password age) is
medium, not low, when from then on it stops particular accounts, scheduled jobs, scripts or clients (U-02, U-12,
U-55). Narrowing which particular accounts or hosts one service admits or trusts (root login U-01 and U-57, the FTP
user list U-56, `+` entries in trust files U-27) is medium; the high question covers the listening addresses and
host-wide access lists (U-28, X-05), the method every user authenticates with (X-03) and services other systems rely
on (U-40).

Procedure per tier, for the hardening plan:

| Tier | Procedure | Reference |
|---|---|---|
| Low | approve as a bundle, back up the files, apply, check again | NIST SP 800-128 §3.3.2 (pre-approved changes) |
| Medium | confirm use per host, apply to a representative host first, then widen; rollback ready | NIST SP 800-53 Rev.5 CM-3(2), CM-4 |
| High | impact analysis, test (test host or one representative), window, notice, rollback plan, staged rollout | NIST SP 800-53 Rev.5 CM-4(1), SI-2; NIST SP 800-40 Rev.4; NIST SP 800-41 Rev.1 |

The checker only reports the tier (`risk` in each result, `--risk` to select); it changes nothing on the host.

## How to cite it

No primary standard defines a three-tier operational-impact classification. This classification is
defined by this project. Cite it as "an operational-impact classification defined with reference to NIST SP 800-128
§3.2.2 (testing secure configurations for their functional impact before production) and §3.3.2 (pre-approved
changes), and NIST SP 800-53 Rev.5 CM-3(2), CM-4 and SI-2". Do not equate a tier with a level or profile of a published
hardening benchmark, and do not write "NIST high" or equate a tier with a severity category of a weakness (such a
category rates the severity of a weakness, not the impact of its fix).
NIST SP 800-70 Rev.4 was withdrawn on 2026-05-08; cite Rev.5.
