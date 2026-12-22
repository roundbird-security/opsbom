# opsbom posture

Read-only configuration check for Linux and Windows hosts, with a report over many hosts. [한국어](README.ko.md)

한국어 요약: opsbom posture는 Linux, Windows Server, Windows 10과 11의 보안 설정을 읽기 전용으로 점검하는 서버 보안 설정 자동 점검 스크립트입니다.
U, W, PC 항목은 KISA 상세가이드를 참고한 자동 점검이며, 참고한 가이드는 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」입니다.
결과 상태는 PASS, FAIL, MANUAL, NA, ERROR이며, 읽지 못한 값은 PASS로 판정하지 않고 MANUAL로 기록합니다.
스크립트가 직접 여는 네트워크 연결은 없으며, KISA나 그 밖의 기관이 발행, 검토, 보증한 도구가 아닙니다.

> **Notice.** Automated checks written with reference to the KISA guide
> (KISA 상세가이드를 참고한 자동 점검 스크립트). opsbom posture is not issued, reviewed or endorsed by
> KISA or any other authority. A result is the outcome of an automated check on one host at one time.
> It is not a determination under any law, regulation or evaluation scheme, and a `PASS` on every item
> does not establish anything beyond the settings that were read.

| File | Role | Writes |
|---|---|---|
| `posture_check.sh` | Linux: check one host, write `results.json` | its output directory |
| `posture_check.ps1` | Windows: check one host, write `results.json` (same contract) | its output directory |
| `posture_report.py` | combine the results of one or more hosts into HTML, CSV and CycloneDX (runs anywhere); in each release as `opsbom-posture-report.zip` with `schema/` and `catalog/` | its output directory |
| `catalog/` | control catalog, generated item catalogs, apply risk rule (`catalog/README.md`) | |
| `src/` | core fragments of the two checkers (`src/linux/parts/`, `src/windows/parts/`, `assembly.txt`) and the result identifiers and notices of the official packs (`src/linux/identity.tsv`, `src/windows/identity.tsv`) | |
| `packs/` | check packs: the items, their catalog rows and profiles ([packs/README.md](packs/README.md)) | |
| `tools/build_posture.py` | generator: builds the two checkers, the catalog files and the test expect files from `src/` and `packs/` | the generated files |
| `tools/build_catalog.py` | runs `tools/build_posture.py`; `--check` also prints the item and control counts when every generated file is current | the generated files |
| `tools/posturectl.py` | build-machine tool: list, add, remove, verify and lint packs, build a checker from a pack selection, create a pack or an item | `packs/`, `packs.lock`, its output directory |
| `schema/posture-result.schema.json` | contract of `results.json` | |

opsbom posture only reads and reports. It contains no tool that changes a host. The opsbom collector
(`rsbom_builder.sh`, `rsbom_builder.ps1`) does not call it. The tools under `tools/` run on a build machine. A
checked host needs only the checker file.

## What is checked

- **Linux**: items U-01..U-67 and extension items X-01..X-05 (container runtime groups and API, SSH
  password login, credential file permissions, services listening on all interfaces).
- **Windows Server**: items W-01..W-64. **Windows 10 and 11**: items PC-01..PC-18. The set is chosen by
  the OS product type.
- **Source of the items**: the U-, W- and PC- items are written with reference to the 2026 edition of the
  KISA critical information infrastructure technical vulnerability analysis and evaluation guide
  (「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」, Ministry of Science and ICT and
  KISA, posted on the KISA website on 2025-12-24). Item codes, Korean item names and importance grades follow that guide. The check logic, the
  English titles and every criterion text are written by RoundBird; they are not the guide's wording.
- **Unknown stays unknown**: anything that could not be read or decided is `MANUAL`, never `PASS`.
- **Host services only** (Linux): processes of containers running on the host are not counted as host
  services. An open port counts for a service only when its owning process is that service. Without
  root the owner is not readable, and the item is `MANUAL`.

## Behaviour on the host

- The scripts write only inside the output directory. Its parent directory must exist. On Linux, a run as root
  refuses a parent directory that a user other than root can write to (a sticky directory owned by root, such
  as `/tmp`, is accepted), and writes every file relative to the directory it created.
- They run no command that installs, starts, stops, reloads or changes a package, service or setting.
  Linux: package managers run in simulation with cache, lock and planner-log writes disabled; rpm
  queries run as an unprivileged user; firewall rules are read only when the kernel module is already
  loaded; `timedatectl` is not called (it would start a service over D-Bus).
- They make no network connection of their own. The operating system may still use the network:
  - Windows domain member: translating a SID to a name may reach a domain controller. A path on a network share
    (for example a redirected AppData folder or an FTP home directory given as a UNC path) is read over the network.
  - Linux: owner and account lookups go through the name service of the host (for example SSSD or LDAP). A home
    directory on an automounted network file system is mounted when it is checked.
- They ask for the lowest CPU priority (Linux: also the lowest I/O priority).
- Linux: shell options and variables of the caller's environment that change how bash expands words, matches
  patterns, reads input or finds commands (`SHELLOPTS`, `BASHOPTS`, `POSIXLY_CORRECT`, `GLOBIGNORE`, `TMOUT` and
  others) are reset when the script starts, and the bash that runs each item does not read `BASH_ENV`.
- **What the tests show**: in containers of the six Linux images of `tests/run-tests.sh`, `docker diff` shows no
  change outside the output directory (root, `--full`, and a normal user). In one container booted with
  systemd, no unit changed state and no file appeared under `/run` or `/tmp` during a run
  (`tests/systemd-test.sh`). On Windows VMs, a digest of security settings is identical before and after a run.
  The NTFS change journal shows no file written outside the output directory, apart from writes that Windows and
  the PowerShell host make on their own: caches in the user profile and event logs (`tests/win/usn-diff.ps1`).
  A production host has more moving parts than these tests.

## What reaches the output

`results.json`, `results.csv` and `summary.txt` describe the host. Treat them as sensitive.

| Recorded | Not recorded |
|---|---|
| host name (or `--asset-id`), OS name and version, kernel, platform | IP addresses (replaced by `<ipv4>` / `<ipv6>` unless `--keep-addresses`) |
| account and group names, group members, last-login lines, account dates (Windows) | password hashes (only counts per hash algorithm) |
| file paths with mode, owner and group | content of private keys and credential files (metadata only) |
| NFS export lines, `hosts.allow` lines, share names and paths, NTP server names | SNMP community strings (only how many, and how many are a default name) |
| listening ports and the name of the owning process | command-line arguments of processes (Linux keeps them for `dockerd` only, to read its `-H` option) |
| PAM lines, `PATH` values, sshd option values, firewall rule counts | database and password parameters of logging rules (replaced by `<parameters not recorded>`) |
| names of scheduled tasks and start-up programs, the program path of a task action as registered (Windows) | the arguments field of scheduled tasks, stored autologon password, logon banner text (Windows) |
| `stderr.log`, when an item wrote to stderr (addresses masked) | |

Host names inside evidence lines are kept unless `--mask-hostname` is given. That option replaces
this host's name with `<host>` and records `maskHostname: true` in `results.json`. It needs
`--asset-id`, because the result is otherwise keyed by the host name. The names replaced are the
host name, its first label and the fully qualified name, in any letter case and only where they stand alone.
Linux takes them from `/etc/hostname` and the `/etc/hosts` entries of this host, without a name lookup. Windows
takes the DNS host name and domain. A common word used as the host name is replaced
everywhere: on a host named `ubuntu`, `Ubuntu 22.04` becomes `<host> 22.04`. Another host whose
name begins with the same label keeps only the rest of its name (`<host>.other.example`). Names of
other hosts, such as NFS clients or NTP servers, are kept. Machine and domain SIDs (Windows) are not masked.

Every evidence line is cut at 300 bytes (Linux) or 300 characters (Windows). Bytes that are not valid UTF-8 are
dropped; without `iconv`, Linux drops every non-ASCII byte. Control characters in a file name are shown as `?`, so
that one name stays one evidence line.

The Linux work directory `<out>/.work` holds process names, listening ports and socket owners while the run
lasts. It is removed on exit and on INT, TERM and HUP, after the running item ends (a filesystem scan may take up
to its time limit). Only SIGKILL leaves it behind. The Windows work directory is removed on every exit of the
script.

## Run on Linux

```sh
sudo bash posture_check.sh -o /root/posture-H01 --asset-id H01
```

Keep the script in a directory that only root can write to: each item re-executes the file.

| Option | Meaning |
|---|---|
| `-o DIR`, `--out DIR` | output directory (must not exist, its parent must; as root the parent must not be writable by another user; default `./posture-<host>-<UTC time>`) |
| `--asset-id ID` | record this key instead of the host name (`[A-Za-z0-9._-]`, up to 64 characters) |
| `--severity H,M,L` | only items with these importance grades (상/중/하 in the guide) |
| `--risk low,medium,high` | only items whose fix has this apply risk (`L,M,H` also accepted; see `catalog/README.md`) |
| `--only IDS` / `--skip IDS` | comma separated item ids; the selection is profile AND severity AND risk AND only, minus skip |
| `--profile LIST` | only items of these profiles, comma separated; white space around an id is ignored, and an id with white space inside is unknown; an unknown profile is a usage error (exit 2), found before anything is checked |
| `--full` | U-15, U-23, U-25 walk every local filesystem (default: system directories only) |
| `--keep-addresses` | keep IP addresses in evidence |
| `--mask-hostname` | replace this host's name with `<host>` in evidence; needs `--asset-id` |
| `--timeout SEC` | time limit per item (default 120, filesystem scans 5x); a timed-out item is `MANUAL` |
| `--list` / `--version` | print the selected items (id, severity, category, policy, control, risk, title) / version |
| `--list-profiles` | print the profiles of this checker (id, pack, number of items) |
| `--list-packs` | print the packs built into this checker (id, version, kind, license, items, sha256) |
| `-h`, `--help` | print the usage text |

The list options, `--help` and `--version` exit before the checker reaches the code of its packs.

Exit code: `0` finished (findings never change it), `2` usage error, `3` output error. Read `results.json`,
not the exit code, to learn what was checked. Without root the run still finishes, and items that need root
are `MANUAL`.

Time limit: each item runs under `timeout` in a child of the script file. When `timeout` is missing,
or the script is not started from a file (for example piped into `bash`), no limit is enforced. The
three filesystem scans U-15, U-23 and U-25 are then not run and are reported as `MANUAL`.

Output directory (mode 700, files 600):

| File | Content |
|---|---|
| `results.json` | `opsbom-posture/1` result, contract in `schema/posture-result.schema.json` |
| `results.csv` | one row per item |
| `summary.txt` | baseline ids, counts, FAIL items (high severity first) and the notice of the build |
| `stderr.log` | only when an item wrote to stderr |

Statuses: `PASS` the setting matches the check criterion, `FAIL` it does not, `MANUAL` a person has to
decide (judgement, root, time limit), `NA` the service is not in use, `ERROR` the item itself failed.
Items with `policy: true` also need an interview (patch policy, account review). Each result carries
`risk` (apply risk) and `control` (platform-neutral control id).

The baseline ids and the notice depend on the packs built into the checker (`src/linux/identity.tsv`):

| Value | With the pack | Without the pack |
|---|---|---|
| `baseline.id` (pack `kisa-2026`) | `OPSBOM-KISA-REF-UNIX-2026` | empty; the first line of `summary.txt` shows `-` |
| `baseline.extension` (pack `opsbom-x`) | `OPSBOM-X-1` | absent |
| last lines of `summary.txt` (pack `kisa-2026`) | the notice that names the KISA guide | "A result is the outcome of an automated check, not a determination under any law, regulation or evaluation scheme." |
| `--help` text above the usage (pack `kisa-2026`) | names the KISA guide | carries the general notice of the row above |
| `--help` examples of `--only` and `--full` (pack `kisa-2026`) | name items of the pack | name no item |

A checker built without pack `kisa-2026` writes no KISA text into `results.json`, `results.csv`, `summary.txt`,
the log on stderr or the `--help` text, and its file holds the string `KISA` nowhere.

Checkers built from the packs layout of this directory write the fields below. Results of version 1.0.0 do not
have them. The schema file of version 1.0.0 forbids fields that it does not define, so it rejects a
result that contains them. Validate a result with `schema/posture-result.schema.json` of the same revision as the
checker that wrote it.

| Field | Content |
|---|---|
| `profiles` | the `--profile` ids of the run; empty without the option |
| `tool.build.official` | `true` only for a checker built in place from `packs/official.txt` (see "Packs and profiles": the value does not prove where a checker comes from) |
| `tool.build.packs` | id, version, kind and sha256 of each pack built into the checker |
| `results[].pack` | id of the pack the item comes from |
| `results[].refs` | reference ids of the item per framework (`{"<framework>": ["<ref>", ...]}`), only for an item that its pack maps |

With `--profile`, the selection line of `summary.txt` ends with `profile=<ids>`.

## Run on Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

The checker needs Windows PowerShell 5.1, which Windows Server 2016 and later and Windows 10 and 11 include.
Run it from an elevated prompt for complete results. As a standard user the run still finishes, and items that
need elevation are `MANUAL`. Run the script from a file. Options, exit codes, output files and statuses are the
Linux ones:

| Linux | Windows |
|---|---|
| `-o DIR` | `-o DIR` / `-OutputDir DIR` |
| `--asset-id ID` | `-AssetId ID` |
| `--severity H,M,L` | `-Severity H,M,L` |
| `--risk low,medium,high` | `-Risk low,medium,high` |
| `--only IDS` / `--skip IDS` | `-Only IDS` / `-Skip IDS` |
| `--full` | `-Full` (W-22, W-43, W-58 also check up to 5,000 entries below the FTP, log and home directories) |
| `--keep-addresses` | `-KeepAddresses` |
| `--mask-hostname` | `-MaskHostname` |
| `--timeout SEC` | `-Timeout SEC` (at most 86400; the items run one after another in one runspace; an item past its limit is abandoned and may still finish in the background, and the runspace is replaced) |
| `--profile LIST` | `-Profile LIST` (applied after `-Baseline`; split at commas and trimmed as on Linux) |
| `--list` / `--version` | `-List` / `-Version` |
| `--list-profiles` / `--list-packs` | `-ListProfiles` / `-ListPacks` |
| `-h`, `--help` | `-h`, `-Help`, `-?` |
| | `-Baseline auto\|server\|pc` (default `auto`: server items on Windows Server, PC items otherwise) |

The Windows checker runs its file from top to bottom, and the code of its packs comes before the handling of the
options. `tools/build_posture.py` allows only function definitions and literal assignments of the variables in
`windows/vars.txt` at the top level of a Windows pack fragment, and no automatic or preference variable of
PowerShell among them. `-List`, `-ListPacks`, `-ListProfiles`, `-Help` and
`-Version` therefore define the functions of the packs and assign the literal values of those variables before
they print and exit.

- Local security policy and audit policy are exported into the output directory, read and deleted there.
  Settings are read by SID, GUID and registry value, not by localized names.
- With pack `kisa-2026`, `baseline.id` is `OPSBOM-KISA-REF-WIN-2026` for `-Baseline server` and
  `OPSBOM-KISA-REF-PC-2026` for `-Baseline pc`. Without it, `baseline.id` is empty and the first line of
  `summary.txt` shows `-` (`src/windows/identity.tsv`). The Windows checker writes no `baseline.extension`.
- With pack `kisa-2026`, `summary.txt` ends with the notice that names the KISA guide and a Korean line in
  parentheses. Without it, `summary.txt` ends with the general notice of the Linux checker, `-Help` carries no
  KISA text and names no item of the pack, and the file holds the string `KISA` nowhere.
- `host.osFamily` is `windows`, and `host.domainJoined` tells whether Group Policy may override local settings.
- The script parses its arguments itself (no `param()` block), is ASCII only, uses LF line endings and
  has no BOM.

## Report over one or more hosts

```sh
python3 posture_report.py results/ -o report --title "Server check" --cdx
```

The tool reads every `results.json` under the given paths. The newest run per host key wins, so give every host
its own `--asset-id`; a warning on stderr and a line in `report.html` name the host keys with more than one
result. It writes `report.html` (Korean, self-contained, with a notice described below),
`matrix.csv` and `findings.csv` (UTF-8 with BOM), and with `--cdx` also `posture.cdx.json`. It uses the Python 3
standard library only. It needs `schema/posture-result.schema.json` next to it; without that file it stops
with one line on stderr. It takes the Korean item texts from the `catalog/` directory next to it; without that
directory every result shows the title and the verdict summary recorded in it. A result whose `pack`, `refs`,
`profiles` or `tool.build` values do not match the patterns of `schema/posture-result.schema.json` is refused
with one line on stderr, and nothing is written.

The Korean item titles, criteria and notes of `catalog/` and the KISA check sets apply only to results of a
checker that recorded `tool.build.official: true` and to results of version 1.0.0. They are looked up by pack and
item id. Any other result shows the title recorded in it (English) and has no criterion, caution or apply impact
text. An item of another pack or of another build that has the id of an official item gets a row of its own. When
an id appears in more than one row, the row of the official build keeps the plain id and the other rows are
labelled `<id> (<pack>)`.

`report.html` and `findings.csv` show the verdict summaries of the same results in Korean (`catalog/summary.ko.tsv`). A
summary that the table does not cover in full is shown in English as recorded, and the last column of `findings.csv`,
「판정 요약(원문)」, holds every summary as recorded. Evidence lines are not translated.

What the report shows for packs and builds:

- `report.html`: when any result has `tool.build.official: false`, a section 「점검 스크립트 빌드 정보」 lists
  each such host with the id, version and sha256 of every pack recorded in its result. Each item of such a result
  carries a line that says so. The item details show 「점검 팩 <pack>」 and 「참조 <framework>: <ref>, ...」
  when the result has `pack` or `refs`. The host table has a column 「프로필」 when a run was restricted with
  `--profile`.
- `findings.csv`: the columns 「프로필」, 「점검 팩」 and 「참조」 are added when some result has `profiles` (not
  empty), `pack` or `refs`.
- `report.html` carries the KISA notice when a result belongs to pack `kisa-2026` or comes from version 1.0.0.
  Otherwise it carries a notice without the guide.
- The sentence on the guide's item codes in `report.html` and the guide reference in `posture.cdx.json` appear
  only when the report has a result of pack `kisa-2026` from a checker that recorded `tool.build.official: true`
  or a result of version 1.0.0.

`posture.cdx.json` is CycloneDX 1.7. Each check set of the official packs is a `definitions.standards` entry owned
by RoundBird. It holds the items of results from a checker that recorded `tool.build.official: true` and of
results of version 1.0.0. The KISA check sets cite the guide as an external reference. Items of other packs, and
items of builds with `tool.build.official: false`, go into one standard `std:pack:<id>` per pack. Its description
lists each version and sha256 recorded for that pack, and its `version` field is set when there is one version.
Each host run is an attestation in `declarations`: PASS is a claim with conformance score 1, FAIL a counter-claim
with score 0, MANUAL and ERROR have confidence 0, and NA has a rationale only. The conformance rationale of PASS
and FAIL and the summary of each attestation say that the result is an automated check result and not a
determination under any law, regulation or evaluation scheme. Properties use the
`hexamind:posture:` namespace: `control`, `applyRisk`, `pack`, `ref:<framework>` (requirements); `defaultApplyRisk`,
`nist80053` (common controls); `hostKey`, `platform`, `checkedAsRoot`, `scanMode`, `profiles`, `buildOfficial`,
`pack:<id>` with the value `<version>@<sha256>` (host components). The claim target is a component `host:<key>` of
this document.

## Packs and profiles

- **Pack**: a directory below `packs/` with check code for Linux, Windows or both, the catalog row of each item,
  and profiles. The format is in [packs/README.md](packs/README.md).
- **Kinds**: a `baseline` pack checks settings against a criterion; an `advisory` pack checks the host for a
  known weakness. An advisory check must only inspect the host, must not run exploit code and must not contact
  another host. The kind is a label; the checker does not enforce it. `pack lint` refuses the constructs it lists
  and can miss others.
- **Generator checks**: `tools/build_posture.py` checks the layout of every selected pack. It refuses top-level code
  other than function definitions and literal assignments, a bash function body other than a brace group, a
  top-level subscript other than an integer literal, a top-level assignment of a variable that changes how the shell
  behaves, a function defined twice, a pack function named like a command that the core calls, and a top-level
  variable that two packs, or a pack and the core, assign ([packs/README.md](packs/README.md)). It does not run the
  rules of `pack lint` on network access, dynamic code, installs, host changes and wording.
- **Official packs**: `kisa-2026` (U-, W- and PC- items) and `opsbom-x` (X- items), listed in
  `packs/official.txt`. The released checkers are built from these packs only.
- **Profile**: a named list of items of one pack, selected with `--profile` (Windows `-Profile`) and a comma
  separated list of profile ids. The official build has `kisa-2026-unix`, `kisa-2026-windows`, `kisa-2026-pc` and
  `opsbom-x`; `--list-profiles` prints the profiles of the checker at hand. A pack may have no profile.
- **Built in**: `tools/build_posture.py` writes the code of the selected packs into the checker file.
  The checker reads no pack file and loads no code at run time.
- **Rights**: a pack is code that runs as root (Administrator on Windows) on the checked host. Read the code of
  every pack before you build a checker with it.
- **Added packs**: `tools/posturectl.py pack add` copies a pack from a directory or from a git URL at a tag or a
  full commit id into `packs/<id>` and records its source, commit and sha256 in `packs.lock`. `posturectl build`
  runs `pack verify` first and stops when `pack verify` reports a problem, such as a pack that differs from its
  recorded sha256. A build from any pack set other than `packs/official.txt` goes to `--out-dir`. It records
  `tool.build.official: false` and every pack with its sha256 in each `results.json`, and `--list-packs` prints
  the same packs.
- **`tool.build.official`** is a value that the build writes into the checker: `true` when the pack list equals
  `packs/official.txt` and the checker is built in place. It does not prove where a checker comes from: a pack
  edited in a clone and built in place also gives `true`. A released checker is identified by its signature and
  by `SHA256SUMS` of its release. The `tool.build.packs[].sha256` values of a result can be compared with the
  values that `--list-packs` prints for the released checker. The report tool lists the packs of every result
  with `tool.build.official: false` ("Report over many hosts").
- **Static checks** (`posturectl pack lint`) refuse network access, dynamic code, installs, changes to the host,
  some wording, and names that another pack below `packs/` also defines. They are a list of refused constructs over
  a simplified reading of bash and PowerShell and can be evaded; they do not replace reading the code of a pack. A
  pack that passes them still runs with full rights.
- **Not part of opsbom posture**: a mapping of the official items to other standards (a pack may carry its own
  `mappings/`, shown as `refs`), signatures of packs, a pack registry, and loading of packs at run time.

```sh
python3 tools/posturectl.py pack list                                   # official and added packs
python3 tools/posturectl.py pack add ../acme-web                        # from a directory
python3 tools/posturectl.py pack add https://example.org/acme-web.git --ref v0.1.0
python3 tools/posturectl.py build --out-dir /tmp/custom                 # official packs, then added packs
python3 tools/posturectl.py pack remove acme-web
```

| Command | Effect |
|---|---|
| `pack list` | id, version, kind, license, items per platform, sha256 and origin (`official` or the recorded source) of each pack |
| `pack add SOURCE [--ref REF] [--path DIR] [--replace]` | validate and lint a pack, build the official and recorded packs with it in memory, copy it to `packs/<id>`, record it in `packs.lock`; an official id or an id already present is refused unless `--replace` is given for an added pack; see below for a git URL |
| `pack remove ID` | delete `packs/<ID>` and its row; official packs are refused |
| `pack verify` | compare each added pack with its sha256 in `packs.lock`; report directories that are neither official nor recorded, and `packs/.<id>.old` or `packs/.<id>.new` left by an interrupted `pack add` |
| `pack lint DIR_OR_ID` | the static checks alone (an argument with `/` is a directory) |
| `build [--packs LIST] --out-dir DIR [--platform linux\|windows]` | `pack verify`, then the generator; default LIST: official packs, then added packs in `packs.lock` order |
| `new pack ID --kind K --license SPDX [--publisher NAME] [--dir PARENT]` | create `PARENT/ID/pack.tsv` |
| `new item PACK ID --platform P --control C --severity S --category C --title T [--profile NAME] [--risk R]` | create an item that records `MANUAL` until its check is written, with its meta row, its `order.txt` line and its profile line |

`pack add` from a git URL:

- `--ref` is a tag or a full commit id. An abbreviated commit id is refused. A full commit id that is also the name of
  a tag or a branch is refused.
- The URL carries no user information and no query or fragment part (`?`, `#`). An ssh user name is accepted
  and is not recorded in `packs.lock`.
- The files of the pack are written from the objects of that commit, without a checkout. No filter of the
  repository or of the git configuration takes effect. A symbolic link or a submodule in the pack, or on the way
  to it, is refused. The size of each file (64 KiB), of the pack (4 MiB) and the number of files (2000) are checked
  in the listing of the commit before any file is read.
- `--path` names the pack directory inside the repository.

When an interrupted run left `packs/.<id>.old` or `packs/.<id>.new`, `pack add` of that id stops and `pack verify`
fails; both print a line that names the directory.

Exit codes of `posturectl`: `0` done, `1` a check failed (`pack verify`, `pack lint`, a build stopped by
`pack verify`), `2` usage or layout error (one line on stderr). `packs.lock` is not part of the official
repository; a test fails when it or a pack directory that is not official is committed there.

## Output contract and versioning

- `results.json` carries `"schema": "opsbom-posture/1"`; the contract is `schema/posture-result.schema.json`.
- The tool version (`tool.version`, `--version`) is the version of opsbom posture. `posture_check.sh`,
  `posture_check.ps1` and `posture_report.py` carry the same number. It is not the version of the collectors: a
  change of the result contract changes it, and a change of the collectors does not. A fix is a patch version, an
  addition to the contract (a field, a wider pattern) a minor version, and a change that needs a new contract id a
  major version.
- Version 1.1.0 adds `tool.build`, `profiles`, `results[].pack` and `results[].refs`. `results[].id` takes the item
  ids of any pack (`[A-Z][A-Z0-9]*(-[A-Z0-9]+)+`; 1.0.0: one capital letter or `PC`, a hyphen and two digits).
  `baseline.id` is empty without pack `kisa-2026`, and `baseline.extension` is absent without pack `opsbom-x`. A
  result of version 1.0.0 is valid under the schema of 1.1.0. The apply risk (`risk`) of U-02, U-12, U-17, U-27,
  U-55 and U-57 is `M` (1.0.0: `L`), so `--risk low` no longer selects them.
- Version 1.1.1 changes no field: the PC-17 evidence names each signed-in user by account (1.1.0: by SID), and
  report.html leaves out the pack line of the official packs, the control ids and the apply impact in the item details.
- Version 1.1.2 changes no field: on Windows the checker stops (exit code 3) when another user created the output
  directory after the run started.
- Version 1.2.0 changes no field of the results: the report tool shows the verdict summaries in Korean, adds the column
  「판정 요약(원문)」 to `findings.csv` and warns about results with the same host key. On bash before 4.4 the Linux
  checker no longer prints an `unbound variable` message when an include pattern matches no file.
- Within `opsbom-posture/1`, existing fields keep their name, type and meaning, and the item ids of the official
  packs are not reused for another check. The schema is closed (`additionalProperties: false`): a revision that
  adds a field also changes the schema, and a result is validated with the schema of the revision of the checker
  that wrote it.
- Removing or renaming a field, changing a type, or changing what a status means needs a new id
  (`opsbom-posture/2`).
- New items, changed criteria and new evidence lines do not change the id.

## Requirements

| | Needs |
|---|---|
| `posture_check.sh` | bash 4.2+, coreutils, grep, sed, awk (mawk is enough), find. Optional: `timeout` (time limits), `setpriv` (rpm queries as root), `iconv` (keeps non-ASCII text), `ionice`. No jq, no Python |
| `posture_check.ps1` | Windows PowerShell 5.1, 64-bit on 64-bit Windows (the 32-bit host is refused) |
| `posture_report.py` | Python 3, standard library |
| `tools/*.py` | Python 3.9 or later, standard library (CI compiles them under Python 3.9 and runs the generator, `pack list` and `pack lint` there); `tools/posturectl.py pack add` from a git URL also needs the `git` program |

## Known limitations

- **Domain members and Group Policy** were not part of the tests. The values read are the effective
  values on the host, and the report marks domain members. Shares that a domain controller always has may
  show as FAIL.
- **Support end dates are a built-in table** with an as-of date (Linux: 2026-10; Windows: 2026-10-22).
  A build that is not in the table is `MANUAL`. Windows 11 26H1 and 26H2 are not in the table.
- **Hosts with endpoint protection** (EDR, Defender blocking rules) and a restrictive PowerShell
  ExecutionPolicy were not tested.
- **Large hosts**: the filesystem scans are bounded by the time limit, not by a size estimate; no timing
  data for large filesystems is published.
- **Configuration read as text** (Linux U-01, U-12, U-30, U-48, U-53, U-62, U-66): shell start-up files and service
  configurations are read in the order the program reads them; nothing is sourced or run, and files under `/proc`,
  `/sys` and `/dev` are not read as configuration. U-12 follows an interactive bash login shell (`/etc/profile` and
  the files it sources, each time it sources them, then `/etc/bashrc`); statements that only interactive non-login
  shells run are recorded as evidence. U-30 also follows an interactive non-login shell started from a login shell
  (the system bashrc; the summary names those values "interactive non-login shells"), and judges the umask that
  `pam_umask` gives to sessions that read no shell start-up file (`su` without `-`, sftp, cron jobs, remote
  commands). Per-user files such as `~/.bashrc` are not read. The result is `MANUAL`, with the file and line in the
  summary, for a value that depends on something the script does not decide (a shell condition other than the usual
  start-up guards and tests of the account, an sshd `Match` criterion it does not read, an rsyslog filter, `if` block
  or rule set that an input names, a syslog-ng source or level filter it does not read), for `eval` and other
  indirect forms that name `umask` or `TMOUT`, and for input past the reading bounds: a sourced file that is not a
  text file (a binary, a FIFO, a path under `/proc`), sourcing nested deeper than 4 files or over 64 files, a glob
  over 64 files, a line over 64 KiB or a quote left open over 1000 lines, an sshd or rsyslog include over 64 files.
  A vsftpd `banner_file` that cannot be read is `MANUAL` in U-53 and U-62: vsftpd refuses every connection while it
  cannot read that file.
- **PAM files** (Linux U-01, U-02, U-03, U-06, U-13, U-30): the lines are joined as Linux-PAM before 1.6.0 joins
  them: a line that ends with a backslash goes on with the next line that is not blank or a comment (from 1.6.0 such
  a line ends it). Files included into a stack are not followed.
- **Password quality settings** (Linux U-02): each PAM file of the password stack (`system-auth` and
  `password-auth`, or `common-password`) is judged on its own, and the worst result counts. `pam_pwquality` takes its
  arguments over the settings that the installed libpwquality reads from `/etc/security/pwquality.conf` and
  `/etc/security/pwquality.conf.d`, and the files are read as that version reads them (by its package version): the
  directory from 1.3.0 on (not by 1.2.3 of Amazon Linux 2 and CentOS 7), `enforce_for_root` and `enforcing` only
  where the version knows them, and the first unknown setting, bad integer or overlong line ends the file and, in the
  directory, the whole reading, so that `pwquality.conf` is not read. `enforcing = 0` is `FAIL`. Where something
  that is not read here could change a setting (the version is not known, a file is not readable, a setting only
  some versions know), the result is `MANUAL` with the file and line. `pam_cracklib` counts only its own arguments
  and applies to root only with `enforce_for_root` among them. A bracketed argument such as `[minlen=4]` counts
  without its brackets, as Linux-PAM passes it; one that holds a blank and names a setting judged here is `MANUAL`. A
  password that the complexity module rejects stays rejected when its control is `requisite` (or a bracketed control
  whose action for `maxtries` and `authtok_err` is `die`), or when every later module of the stack takes the new
  password from the stack (`use_authtok` or `use_first_pass`). Otherwise a later `pam_unix`, `pam_pwhistory`,
  `pam_pwquality` or `pam_cracklib` without them asks for the password again and sets it (`FAIL`); another later
  module, or an included file after the complexity module, is `MANUAL`.
- **Log files** (Linux U-67): `/var/log/wtmp`, `btmp` and `lastlog` may also be writable by their group when that
  group is `utmp` (up to 664), as Ubuntu and RHEL ship them. The same holds for the rotated copies of `wtmp` and
  `btmp` in `/var/log` that logrotate leaves with that mode: `.N` or `-YYYYMMDD`, optionally with `.gz`, `.xz`,
  `.bz2` or `.zst`. Other rotated files are judged like any other log file, and so is a file with an access ACL or
  whose ACL cannot be read (`getfacl` when installed, else the `+` that `ls -l` prints after the mode). The group
  counts only when the gid of the file is the gid that `getent group utmp` gives, no other group entry has that gid,
  and the group has no members (listed by `getent group`, or merged into `getent group utmp`) and is no account's
  primary group; otherwise the evidence names the reason. When `/etc/nsswitch.conf` names for `passwd`, `group` or
  `initgroups` a source other than `files` and `systemd` whose module is installed (for example `sss` or `ldap`),
  `getent` may not list its accounts and groups: the result is then `MANUAL` where the exemption is what keeps it
  from `FAIL`.
- **Credential files** (Linux X-04): a `.pem` file in `~/.ssh` readable by others that holds only `CERTIFICATE` or
  `TRUSTED CERTIFICATE` blocks and blank lines is not counted. Any other text outside the blocks (for example a
  PuTTY or RFC 4716 key) keeps the file counted. The file is read only when it is a regular file of the account
  itself, at most 1 MiB, and its content is not recorded. A larger file, or a file of another owner or type, is
  counted.
- **Files in home directories** (Linux U-14, U-27, X-04): start-up files, `.rhosts` and `.pem` files are read only
  when they are regular files of root or the account (X-04: the account). Each is opened once, without following a
  symbolic link and without waiting on a FIFO. It is read only when the object opened is the file checked before. A
  file replaced in between is not read (U-14 and U-27: `MANUAL`, X-04: counted). A FIFO that the account puts in
  place of the file between the check and the open is still opened, for reading and without blocking, which releases
  a writer waiting on that FIFO; nothing is read from it and the reading process is stopped. bash and coreutils
  cannot refuse a FIFO before opening it. This needs `dd` and `/proc`.
- **Links in home directories** (Linux U-24, X-04): the owner and mode are read from the path itself, and a
  symbolic link is not followed. A link at a checked path is recorded in the evidence and gives `MANUAL`, unless
  another file gives `FAIL`. For X-04 the same holds for a linked `.ssh`, `.aws`, `.docker` or `.kube` directory:
  the files below it are not read. X-04 enters each home directory and each of these directories once and reads the
  files relative to the directory entered, so a directory swapped for a link during the check is not followed; a
  directory that changed between its check and the entry is not read (`MANUAL`).
- **Home directories that cannot be entered** (Linux U-14, U-24, U-27, X-04): a home directory that exists but that
  the checker cannot enter, such as the home of another account on a network file system that maps root to an
  unprivileged user (NFS `root_squash`), is recorded in the evidence as not read, and the item is `MANUAL` unless
  another file gives `FAIL`. X-04 does the same for a `.ssh`, `.aws`, `.docker` or `.kube` directory that it cannot
  enter and for a `.ssh` that it cannot list. U-31 reads only the owner and mode of each home directory, which needs
  no entry. A home directory whose parent cannot be searched is not seen as a directory and is skipped.
- **SSH Match blocks** (Linux U-01, U-62, X-03): `sshd -T` without a connection reads no `Match` block and fails
  on a `Match LocalPort` block (then the global values are read from the files). The items read the `Match` blocks
  of the files themselves: a block that can apply to some connection and weakens the setting is `FAIL`; a block
  whose criteria are not read here is `MANUAL`. A `LocalPort` applies to a port that a `Port` or `ListenAddress` line
  names, and to a port with a listening socket of sshd, systemd (socket activation) or inetd, or of a process that is
  not identified (sshd also listens on ports from its command line, such as `-p` in `/etc/sysconfig/sshd`); when the
  listening sockets are not readable, it applies to any port.
- **Time synchronization** (Linux U-65): the kernel's synchronized flag is not read. chrony or ntpd
  without readable server lines is `MANUAL`.
- **Linux families**: Debian/Ubuntu and RHEL-like systems. Others run, with more `MANUAL` results (for example
  the filesystem scans are `MANUAL` where `find` lacks `-nouser`, as busybox `find` does).
- **Signed-in users only** (Windows): per-user settings and programs installed per user are read from the
  profiles that are loaded, that is, of users who are signed in.

## Tests

```sh
bash tests/run-tests.sh                                   # six images, needs docker and python3
bash tests/run-tests.sh ubuntu:24.04                      # one image
POSTURE_NODE_MODULES=/path/to/node_modules bash tests/run-tests.sh   # also validate both schemas
bash tests/win/unit.sh                                    # Windows checker unit tests in a PowerShell container
bash tests/unit-mask.sh && bash tests/unit-helpers.sh     # masking and helper functions, no docker
bash tests/unit-build.sh && bash tests/unit-posturectl.sh  # generator, packs, pack tool and static checks, no docker
python3 tests/validate_results.py --self-test             # result validator against the schema patterns, no docker
```

`tests/run-tests.sh`: unit checks (address masking, catalog consistency, checkers built from packs, the pack
tool and its static checks, selection options, the report over the synthetic results of `tests/data/` (official,
modified and other builds, values outside the schema patterns), `tests/validate_results.py --self-test`, wording
sweep), then per image in fresh containers: read-only as root (quick and `--full`) and as a normal
user, an insecure fixture against `tests/expect/weak.expect` (planted secrets, a planted database
password in a logging rule and a planted address never reach the output; a multi-byte path cut at the
evidence limit still gives valid JSON), `--keep-addresses`, a `--severity H --risk low` run, a run
without an enforceable time limit, a hardened fixture against `tests/expect/harden.expect`, values written in
one place and overridden in another after the hardened fixture (`tests/fixtures/effective.sh` against
`tests/expect/effective.expect`, one fresh container per step, nothing changed outside the output directory;
the steps also place symbolic links in a home directory), broken
inputs and tools (`tests/fixtures/guards.sh` against `tests/expect/guards.expect`: none of them may give
`PASS`; in a fresh container, shell options and variables of the caller's environment change no result), the output directory rules (a refused parent, a directory replaced by a symbolic link during the
run) and `--mask-hostname` without a name lookup. Then, unless `SKIP_HOST=1` is set, the checker runs on the test
machine itself as the current user (items U-43 and U-52, output in a temporary directory) to show that a service
process inside a container is not a host service. Last, the report over all collected hosts. With
`POSTURE_NODE_MODULES` pointing at a `node_modules` directory
that has `ajv`, `ajv-formats` and `@cyclonedx/cyclonedx-library`, `results.json` and the CycloneDX output
are validated against their schemas. Without it, both checks are printed as `SKIPPED` and counted in the
last line. Base images are pinned by digest in `tests/run-tests.sh`.

`tests/systemd-test.sh` (opt-in) boots one container with systemd and checks that a run changes no unit
state. It mounts the host cgroup tree into that container; read its header before running it.

`tests/win/unit.sh`: parse, ASCII and line endings, options, masking, a static check that every write
is inside an output helper, and PSScriptAnalyzer, in a PowerShell container pinned by digest.

The fixtures (`tests/fixtures/*.sh`, `tests/win/fixtures/*.ps1`) weaken or change system settings on
purpose. They refuse to run outside a test container or the test VM. Do not run them on a real host.

`tests/win/run-win-tests.sh` runs the checker in Windows VMs (libvirt `qemu:///system`, OVMF with Secure
Boot, swtpm, xorriso). `POSTURE_VM_ROOT` (base images, SSH key, generated passwords) and, for
`tests/win/build-base.sh`, `POSTURE_ISO_DIR` (Microsoft evaluation media that the tester downloads) must
be set; neither has a default. Keys and passwords stay outside the repository. Before the read-only
measurement the runner removes the default route inside the guest and waits until two state digests are
equal. Without this, a freshly booted, online Windows (Defender, Edge, Store and Windows Update) changes
services and files of its own during the measurement, and a change cannot be attributed to the checker.

## Adding or changing an item

Items live in packs; the item contract and the file formats are in [packs/README.md](packs/README.md).

1. A new item: `python3 tools/posturectl.py new item <pack> <ID> --platform linux|windows --control <control>
   --severity H|M|L --category <category> --title "<English title>"` (`--profile` when the pack has profiles and
   none of them is named like the pack). It creates `packs/<pack>/<platform>/items/<ID>/` with a check function that
   records `MANUAL`, the `meta.tsv` row, the `order.txt` line and the profile line.
2. Edit `check.sh` or `check.ps1`: the function `c_<ID>` (Windows `c_<ID with - as _>`) calls `res STATUS
   "summary"` once and adds evidence with `ev`. Read-only commands only.
3. Edit `meta.tsv` (severity, category, policy flag, control, apply risk, English and Korean titles, criterion,
   caution, apply impact, flags) and, for an official pack, `expect.tsv` with the statuses that the fixture
   changes of `tests/fixtures/` give (the build checks the `expect.tsv` rows of every pack; it turns only those of
   the official packs into `tests/expect/*.expect`).
4. `python3 tools/build_posture.py` writes the generated files; `python3 tools/build_posture.py --check` fails
   when one of them is stale. `python3 tools/posturectl.py pack lint <pack>` runs the static checks.
5. Wording: describe a result as matching or not matching a check criterion. `tests/wording_sweep.py`
   lists the words that must not appear.

Generated files are never edited by hand: `posture_check.sh`, `posture_check.ps1`, `catalog/kisa-unix-2026.tsv`,
`catalog/kisa-windows-2026.tsv`, `catalog/kisa-pc-2026.tsv` and `tests/expect/*.expect` (the files named in
`catalog/aggregates.txt` and `tests/expect/layout.txt`). A build with `--out-dir` or `--platform` writes only the
checkers. The checkers also take the result identifiers and notices of `src/linux/identity.tsv` and
`src/windows/identity.tsv`.

## License

The files of this directory are licensed under the GNU Affero General Public License version 3 only
(`AGPL-3.0-only`, [LICENSE](LICENSE)). The rest of the opsbom repository, including the collectors, is licensed
under the Apache License 2.0 ([../LICENSE](../LICENSE)). A checker built with `tools/build_posture.py` or
`tools/posturectl.py build` contains the core and the code of every selected pack, so the checker as a whole is
under AGPL-3.0-only. A pack keeps its own license for its own files, and that license must allow this ("Licenses
and sources" in [packs/README.md](packs/README.md)). [NOTICE](../NOTICE) names the guide that the KISA items refer
to.
