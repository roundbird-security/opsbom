# opsbom posture

Read-only configuration check for Linux and Windows hosts, with a report over many hosts. [한국어](README.ko.md)

> **Notice.** Automated checks written with reference to the KISA guide
> (KISA 상세가이드를 참고한 자동 점검 스크립트). opsbom posture is not issued, reviewed or endorsed by
> KISA or any other authority. A result is the outcome of an automated check on one host at one time.
> It is not a determination under any law, regulation or evaluation scheme, and a `PASS` on every item
> does not establish anything beyond the settings that were read.

| File | Role | Writes |
|---|---|---|
| `posture_check.sh` | Linux: check one host, write `results.json` | its output directory |
| `posture_check.ps1` | Windows: check one host, write `results.json` (same contract) | its output directory |
| `posture_report.py` | combine many hosts into HTML, CSV and CycloneDX (runs anywhere) | its output directory |
| `catalog/` | item and control catalog, apply risk rule (`catalog/README.md`) | |
| `tools/build_catalog.py` | generate the `CATALOG` block of the two checkers from the catalog | the two checkers |
| `schema/posture-result.schema.json` | contract of `results.json` | |

This version only reads and reports. It contains no tool that changes a host, and the opsbom collector
(`rsbom_builder.sh`, `rsbom_builder.ps1`) does not call it.

## What is checked

- **Linux**: items U-01..U-67 and extension items X-01..X-05 (container runtime groups and API, SSH
  password login, credential file permissions, services listening on all interfaces).
- **Windows Server**: items W-01..W-64. **Windows 10 and 11**: items PC-01..PC-18. The set is chosen by
  the OS product type.
- **Source of the items**: the U-, W- and PC- items are written with reference to the 2026 edition of the
  KISA critical information infrastructure technical vulnerability analysis and evaluation guide
  (「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」, Ministry of Science and ICT and
  KISA). Item codes, Korean item names and importance grades follow that guide. The check logic, the
  English titles and every criterion text are written by RoundBird; they are not the guide's wording.
- **Unknown stays unknown**: anything that could not be read or decided is `MANUAL`, never `PASS`.
- **Host services only** (Linux): processes of containers running on the host are not counted as host
  services. An open port counts for a service only when its owning process is that service; without
  root the owner cannot be read and the item is `MANUAL`.

## Behaviour on the host

- The scripts write only inside the output directory. Its parent directory must exist. On Linux, a run as root
  refuses a parent directory that a user other than root can write to (a sticky directory owned by root, such
  as `/tmp`, is accepted), and writes every file relative to the directory it created.
- They run no command that installs, starts, stops, reloads or changes a package, service or setting.
  Linux: package managers run in simulation with cache, lock and planner-log writes disabled; rpm
  queries run as an unprivileged user; firewall rules are read only when the kernel module is already
  loaded; `timedatectl` is not called (it would start a service over D-Bus).
- They make no network connection of their own. On a Windows domain member, translating a SID to a name may
  reach a domain controller, and a path on a network share (for example a redirected AppData folder or an
  FTP home directory given as a UNC path) is read over the network; on Linux, owner and account lookups go
  through the name service the host uses (for example SSSD or LDAP), and a home directory on an automounted
  network file system is mounted when it is checked.
- They ask for the lowest CPU priority (Linux: also the lowest I/O priority).
- **What the tests show**: in containers of the six Linux images below, `docker diff` shows no change
  outside the output directory (root, `--full`, and a normal user). In one container booted with
  systemd, no unit changed state and no file appeared under `/run` or `/tmp` during a run
  (`tests/systemd-test.sh`). On Windows VMs, a digest of security settings is identical before and after
  and the NTFS change journal shows no file written outside the output directory, apart from a list of
  writes that Windows and the PowerShell host make on their own (caches in the user profile, event logs;
  `tests/win/usn-diff.ps1`). A real production host has more moving parts than these tests.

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
this host's name with `<host>` and records `maskHostname: true` in `results.json`; it needs
`--asset-id`, because the result is otherwise keyed by the host name. The names replaced are the
host name, its first label and the fully qualified name (Linux: as written in `/etc/hostname` or in the
`/etc/hosts` entries of this host, without a name lookup; Windows: the DNS host name and domain), in any
letter case and only where they stand alone. A common word used as the host name is replaced
everywhere: on a host named `ubuntu`, `Ubuntu 22.04` becomes `<host> 22.04`. Another host whose
name begins with the same label keeps only the rest of its name (`<host>.other.example`). Names of
other hosts, such as NFS clients or NTP servers, are kept. Every evidence line is cut at 300 bytes (Linux) or
300 characters (Windows), and bytes that are not valid UTF-8 are dropped (without `iconv`, Linux drops
every non-ASCII byte). The Linux work directory `<out>/.work` holds process names, listening ports and
socket owners while the run lasts; it is removed on exit and on INT, TERM and HUP, after the item that is
running ends (a filesystem scan may take up to its time limit). Only SIGKILL leaves it. The Windows work
directory is removed on every exit of the script. Control characters in a file name are shown as `?`, so that
one name stays one evidence line. Machine and domain SIDs (Windows) are not masked by `--mask-hostname`.

## Run on Linux

```sh
sudo bash posture_check.sh -o /root/posture-H01 --asset-id H01
```

Keep the script in a directory that only root can write to: each item re-executes the file.

| Option | Meaning |
|---|---|
| `-o DIR`, `--out DIR` | output directory (must not exist, its parent must; as root the parent must not be writable by another user; default `./posture-<host>-<UTC time>`) |
| `--asset-id ID` | record this key instead of the hostname (`[A-Za-z0-9._-]`, up to 64) |
| `--severity H,M,L` | only items with these importance grades (상/중/하 in the guide) |
| `--risk low,medium,high` | only items whose fix has this apply risk (`L,M,H` also accepted; see `catalog/README.md`) |
| `--only IDS` / `--skip IDS` | comma separated item ids; the selection is severity AND risk AND only, minus skip |
| `--full` | U-15, U-23, U-25 walk every local filesystem (default: system directories only) |
| `--keep-addresses` | keep IP addresses in evidence |
| `--mask-hostname` | replace this host's name with `<host>` in evidence; needs `--asset-id` |
| `--timeout SEC` | time limit per item (default 120, filesystem scans 5x); a timed-out item is `MANUAL` |
| `--list` / `--version` | print the selected items (id, severity, category, policy, control, risk, title) / version |

Exit code: `0` finished (findings never change it), `2` usage error, `3` output error. A caller should
read `results.json`, not the exit code, to learn what was checked. Without root the run still finishes;
items that need root are `MANUAL`.

**Time limit.** Each item runs under `timeout` in a child of the script file. When `timeout` is missing,
or the script is not started from a file (for example piped into `bash`), no limit can be enforced: the
three filesystem scans U-15, U-23 and U-25 are then not run and are reported as `MANUAL`.

Output directory (mode 700, files 600):

| File | Content |
|---|---|
| `results.json` | `opsbom-posture/1` result, contract in `schema/posture-result.schema.json` |
| `results.csv` | one row per item |
| `summary.txt` | counts, FAIL items (high severity first) and the notice above |
| `stderr.log` | only when an item wrote to stderr |

Statuses: `PASS` the setting matches the check criterion, `FAIL` it does not, `MANUAL` a person has to
decide (judgement, root, time limit), `NA` the service is not in use, `ERROR` the item itself failed.
Items with `policy: true` also need an interview (patch policy, account review). Each result carries
`risk` (apply risk) and `control` (platform-neutral control id).

## Run on Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

Windows PowerShell 5.1 (built into Windows Server 2016 and later, Windows 10 and 11); nothing to
install. Run from an elevated prompt for complete results; as a standard user the run still finishes
and items that need elevation are `MANUAL`. The script must be run from a file. Options, exit codes,
output files and statuses are the Linux ones:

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
| `--timeout SEC` | `-Timeout SEC` (each item runs in its own runspace; an item past its limit is abandoned and may still finish in the background) |
| `--list` / `--version` | `-List` / `-Version` |
| | `-Baseline auto|server|pc` (default `auto`: server items on Windows Server, PC items otherwise) |

- Local security policy and audit policy are exported into the output directory, read and deleted there.
  Settings are read by SID, GUID and registry value, not by localized names.
- `baseline.id` is `OPSBOM-KISA-REF-WIN-2026` (W-xx) or `OPSBOM-KISA-REF-PC-2026` (PC-xx); `host.osFamily`
  is `windows` and `host.domainJoined` tells whether Group Policy may override local settings.
- The script parses its arguments itself (no `param()` block), is ASCII only, uses LF line endings and
  has no BOM.

## Report over many hosts

```sh
python3 posture_report.py results/ -o report --title "Server check" --cdx
```

Reads every `results.json` under the given paths (the newest run per host key wins, so give every host
its own `--asset-id`) and writes `report.html` (Korean, self-contained, with the notice above),
`matrix.csv` and `findings.csv` (UTF-8 with BOM), and with `--cdx` `posture.cdx.json`. Python 3
standard library only; needs the `catalog/` directory next to it.

`posture.cdx.json` is CycloneDX 1.7. Each check set is a `definitions.standards` entry owned by RoundBird
that cites the guide as an external reference; each host run is an attestation in `declarations`
(PASS = claim with conformance score 1, FAIL = counter-claim with score 0, MANUAL = confidence 0,
NA = rationale only). Every conformance rationale says that the score is an automated check result and
not a determination under any law, regulation or evaluation scheme. Properties use the
`hexamind:posture:` namespace (`control`, `applyRisk`, `defaultApplyRisk`, `nist80053`, `hostKey`,
`platform`, `checkedAsRoot`, `scanMode`). The claim target is a component `host:<key>` of this document.

## Output contract and versioning

- `results.json` carries `"schema": "opsbom-posture/1"`; the contract is `schema/posture-result.schema.json`.
- The tool version (`tool.version`, `--version`) is the opsbom release version. `posture_check.sh`,
  `posture_check.ps1` and `posture_report.py` carry the same number.
- Within `opsbom-posture/1`, existing fields keep their name, type and meaning, and item ids are never
  reused. The schema is closed (`additionalProperties: false`): a release that adds a field also
  publishes the schema with that field, and readers should validate against the schema of the release
  they run.
- Removing or renaming a field, changing a type, or changing what a status means needs a new id
  (`opsbom-posture/2`).
- New items, changed criteria and new evidence lines do not change the id.

## Requirements

| | Needs |
|---|---|
| `posture_check.sh` | bash 4.2+, coreutils, grep, sed, awk (mawk is enough), find. Optional: `timeout` (time limits), `setpriv` (rpm queries as root), `iconv` (keeps non-ASCII text), `ionice`. No jq, no Python |
| `posture_check.ps1` | Windows PowerShell 5.1, 64-bit on 64-bit Windows (the 32-bit host is refused) |
| `posture_report.py`, `tools/build_catalog.py` | Python 3, standard library |

## Known limitations

- **Domain members and Group Policy** were not part of the tests. The values read are the effective
  values on the host; the report marks domain members. Shares that a domain controller always has may
  show as FAIL.
- **Support end dates are a built-in table** with an as-of date (Linux: 2026-10; Windows: 2026-10-22).
  A build that is not in the table is `MANUAL`. Windows 11 26H1 and 26H2 are not in the table.
- **Hosts with endpoint protection** (EDR, Defender blocking rules) and a restrictive PowerShell
  ExecutionPolicy were not tested.
- **Large hosts**: the filesystem scans are bounded by the time limit, not by a size estimate; no timing
  data for large filesystems is published with this version.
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
```

`tests/run-tests.sh`: unit checks (address masking, catalog consistency, selection options, wording
sweep), then per image in fresh containers: read-only as root (quick and `--full`) and as a normal
user, an insecure fixture against `tests/expect/weak.expect` (planted secrets, a planted database
password in a logging rule and a planted address never reach the output; a multi-byte path cut at the
evidence limit still gives valid JSON), `--keep-addresses`, a `--severity H --risk low` run, a run
without an enforceable time limit, a hardened fixture against `tests/expect/harden.expect`, broken
inputs and tools (`tests/fixtures/guards.sh` against `tests/expect/guards.expect`: none of them may give
`PASS`), the output directory rules (a refused parent, a directory replaced by a symbolic link during the
run) and `--mask-hostname` without a name lookup. Then
the report over all collected hosts. With `POSTURE_NODE_MODULES` pointing at a `node_modules` directory
that has `ajv`, `ajv-formats` and `@cyclonedx/cyclonedx-library`, `results.json` and the CycloneDX output
are validated against their schemas; without it both checks are printed as `SKIPPED` and counted in the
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
equal: a freshly booted, online Windows (Defender, Edge, Store and Windows Update) otherwise changes
services and files of its own during the measurement, and the result cannot be attributed.

## Adding or changing an item

1. Row in `catalog/kisa-unix-2026.tsv`, `kisa-windows-2026.tsv` or `kisa-pc-2026.tsv` (severity,
   category, policy flag, control, apply risk, English and Korean titles, criterion, caution, apply
   impact), then `python3 tools/build_catalog.py`. `--check` fails when a block is stale.
2. Function `c_<ID>` in `posture_check.sh` (or `c_W_xx` / `c_PC_xx` in `posture_check.ps1`) that calls
   `res STATUS "summary"` once and adds evidence with `ev`. Read-only commands only.
3. Lines in the matching `tests/expect/*.expect` files with fixture changes that turn the item FAIL and PASS.
4. Wording: describe a result as matching or not matching a check criterion. `tests/wording_sweep.py`
   lists the words that must not appear.
