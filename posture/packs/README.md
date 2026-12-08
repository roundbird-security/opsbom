# Packs

A pack is a directory of check code and descriptions. `tools/build_posture.py` builds the two checkers
(`posture_check.sh`, `posture_check.ps1`) from the core fragments under `src/` and the selected packs.
`tools/posturectl.py` lists, adds, removes, verifies and checks packs and creates new packs and items.
The official packs are listed in `official.txt`: `kisa-2026` and `opsbom-x`.

## Trust model

- A pack is code. It runs as root on a Linux host and as Administrator on a Windows host when the checker runs
  there.
- Packs are put into a checker when it is built. A checker reads no pack file at run time and loads no code from
  another place.
- The official release contains the official packs only.
- Anyone may add another pack to their own clone and build their own single-file checker. Such a build records
  `tool.build.official: false` and each of its packs (id, version, kind, sha256) in every `results.json`.
  `--list-packs` (Windows: `-ListPacks`) prints the same packs.
- `tool.build.official` is a value that the build writes into the checker. `tools/build_posture.py` writes `true`
  when the pack list is that of `official.txt` and the checkers are written in place (in the posture directory).
  The value does not prove where a checker comes from: a pack edited in a clone and built in place also gives
  `true`. A released checker is identified by its signature and by `SHA256SUMS` of its release. The
  `tool.build.packs[].sha256` values of a result can be compared with the values that `--list-packs` prints for
  the released checker.
- The report tool (`posture_report.py`) uses the Korean catalog texts and the KISA check sets only for results with
  `tool.build.official: true` and for results of version 1.0.0. For every other result it shows the title recorded
  in the result, and `report.html` lists the host, pack ids, versions and sha256 values of that build.
- The static checks of `posturectl pack lint` are a filter for review, not a sandbox. A pack that passes them still
  runs with full rights. Read the code of every pack you build.
- Packs carry no signature. There is no pack registry. Pack code is not isolated from the core.

## Layout

```
packs/<pack>/
  pack.tsv                          pack description
  profiles/<profile>.tsv            optional: named item selections (--profile)
  mappings/<framework>.tsv          optional: reference ids of items in another framework
  linux/order.txt                   fragments of posture_check.sh in output order
  linux/lib/<name>.sh               helper functions of the pack
  linux/items/<ID>/check.sh         the check function c_<ID>
  linux/items/<ID>/meta.tsv         catalog row of the item
  linux/items/<ID>/expect.tsv       optional: expected statuses in the test scenarios
  windows/...                       the same with .ps1 fragments and the function c_<ID with - as _>
  windows/vars.txt                  optional: script-level variables of the pack that items read
```

A pack without a `linux` or `windows` directory adds nothing to that checker. No other file may be in a pack
directory, and no entry may be a symbolic link. An item id belongs to one platform of one pack. Every file has LF
line endings; `tools/build_posture.py` refuses a file with a CR.

`pack.tsv` is required. Each platform directory needs its `order.txt`, and that file lists at least one item. A
pack without `profiles/` builds; no `--profile` value then selects its items. In the official packs
every item is in a profile that `catalog/aggregates.txt` names, because the catalog files are built from those
profiles.

Identifiers, as `tools/build_posture.py` checks them (the whole value must match):

| Identifier | Pattern |
|---|---|
| pack id, profile id, framework id | `[a-z0-9][a-z0-9._-]{0,63}` (`PACK_ID`) |
| item id | `[A-Z][A-Z0-9]*(-[A-Z0-9]+)+` (`ITEM_ID`) |
| reference id (`mappings/`) | `[A-Za-z0-9][A-Za-z0-9._:()/+-]{0,63}` (`REF_ID`) |
| pack version | `[0-9A-Za-z][0-9A-Za-z.+-]{0,31}` (`VERSION`) |

## Files

**`pack.tsv`**: one `key<TAB>value` line per key. Every key is required.

```
id	acme-web
name	Web server checks of Example Org
version	0.1.0
kind	advisory
license	MIT
publisher	Example Org
source	Written by Example Org; no external reference material
description	Read-only checks of the web server configuration.
```

- `id`: `[a-z0-9][a-z0-9._-]{0,63}`, the name of the pack directory.
- `kind`: `baseline` (settings checked against a criterion) or `advisory` (a check of the host for a known
  weakness). The kind is a label; the checker does not enforce it ("Advisory packs" below).
- `version`: written into `tool.build.packs[].version` of each result and printed by `--list-packs`.
- `license`: one SPDX license identifier, such as `MIT` or `AGPL-3.0-only`. A checker built with the pack is
  under AGPL-3.0-only as a whole, so the license must allow that ("Licenses and sources").
- `source`: where the checks come from (a document with its publisher and date, or "Written by ...").

**`order.txt`**: `lib/<name>.<ext>` and `items/<ID>` lines in the order the fragments go into the checker. Lines
that start with `#` are comments.

**`check.sh` / `check.ps1`**: two header lines, comment lines, then the item function.

```sh
# Copyright 2026 Example Org
# SPDX-License-Identifier: MIT
# ACME-2026-0001: ServerTokens of Apache httpd (apache_conf)
c_ACME-2026-0001() {
  local v; v="$(apache_conf | awk '$1 == "ServerTokens" { v = $2 } END { print v }')"
  ev "ServerTokens: ${v:-not set}"
  [ -n "$v" ] || { res MANUAL "ServerTokens is not set; check the configuration that applies"; return; }
  case "$v" in Prod|ProductOnly) res PASS "ServerTokens is $v" ;; *) res FAIL "ServerTokens is $v" ;; esac
}
```

`apache_conf` stands for a helper function in `linux/lib/` of the same pack. The header is the copyright line and
the SPDX line of the pack license. The header `# Copyright 2026 RoundBird Inc.` /
`# SPDX-License-Identifier: AGPL-3.0-only` is dropped from the built checker, because the checker starts with it. Any
other header stays in the built checker above the code it covers.

**`meta.tsv`**: the column header and one row.

| Column | Value |
|---|---|
| `id` | the item id, `[A-Z][A-Z0-9]*(-[A-Z0-9]+)+`, the directory name |
| `severity` | `H`, `M` or `L` |
| `category` | `account`, `file`, `service`, `patch`, `log`, `security` or `ext` |
| `policy` | `1` when the item also needs an interview, else `0` |
| `control` | a control id of `catalog/controls.tsv` |
| `risk` | apply risk `L`, `M` or `H` (`catalog/README.md`) |
| `title_en` | English title, ASCII, without `\|` or `'`, not starting with `=`, `+`, `-`, `@`, tab or CR (a spreadsheet would read such a `results.csv` field as a formula) |
| `title_ko`, `criterion_ko`, `risk_reason_ko` | Korean title, check criterion and reason for the apply risk (not empty) |
| `note_ko` | Korean caution for applying the fix (may be empty) |
| `flags` | `-`, or a sorted comma separated list of `fs-scan` (a filesystem walk), `win-pc`, `win-server` (Windows) |

**`expect.tsv`**: `scenario status family note` rows for the container and fixture tests of this repository.
The rows are checked in every pack (column header, scenario name, status, family, a note that is not empty); a
malformed row stops the build. Only the build of the official packs turns them into `tests/expect/*.expect`.

**`profiles/<profile>.tsv`**: the column header `item`, then one item id of this pack per line. The file name
without `.tsv` is the profile id; a profile id is unique among the packs of a build.

**`mappings/<framework>.tsv`**: the column header `item<TAB>ref`, then an item id and a reference id per line.
Results show them as `refs` (`{"<framework>": ["<ref>", ...]}`). The official packs carry no mappings.

**`windows/vars.txt`**: names of the script-level variables (`$NAME = ...` at column 0 in a fragment of the pack)
that items read. Every name in it is assigned at column 0 in a fragment of the pack, and every such assignment is
listed. A name listed by two selected packs stops the build, and so does a reserved name ("Reserved variables").
The items run one after another in one runspace. After an item exceeds its time limit, the runspace is replaced.
The runspace receives the variables of the core and the variables named in the `vars.txt` files of the built packs.
Any other script-level variable is `$null` there.

## Item contract

- **Read only.** An item reads files, settings and command output. It does not write, start, stop, install or
  change anything, and it opens no network connection.
- **One result.** The item records its result with `res STATUS "summary"` (Windows: `res 'STATUS' 'summary'`),
  directly or through a helper of the core or the pack that calls `res`. The first call wins. `STATUS` is
  `PASS`, `FAIL`, `MANUAL`, `NA` or `ERROR`. The function returns after it; it never calls `exit`.
- **Unknown stays unknown.** A value that cannot be read or decided gives `MANUAL`, never `PASS`. Core helpers do
  this for common cases: `need_file`, `svc_unsure`, `none_na` (Linux); `Unreadable`, `NeedElevated`,
  `NeedSecPol` (Windows). `NA` means the service the item is about is not in use.
- **Evidence through `ev` only.** `ev "line"` adds an evidence line; the core masks IP addresses (and the host
  name with `--mask-hostname`), removes control characters and cuts each line at 300 bytes (Windows: characters).
  Do not record secrets, password hashes, key material or command-line arguments.
- **Only definitions and literals at the top level.** A fragment holds at its top level only function
  definitions and assignments of literal values, in the forms listed under "Top level of a fragment".
  `tools/build_posture.py` refuses any other code at the top level of a pack fragment. The Linux checker handles
  `--list`, `--list-packs`, `--list-profiles`, `--help` and `--version` and exits before it reaches the pack code.
  The Windows checker runs its file from top to bottom, and the pack code comes before the handling of the options.
  `-List`, `-ListPacks`, `-ListProfiles`, `-Help` and `-Version` therefore define the functions of the packs and
  assign the variables of their `vars.txt` before they print and exit.
- **Names are not shared.** `tools/build_posture.py` refuses a function that is defined twice in the core and the
  selected packs; only the core may define a function twice. It refuses a pack function named like a command that
  the core calls. It refuses a top-level variable of a pack that another selected pack, the core or the generated
  CATALOG block also assigns. PowerShell names compare without case, and a PowerShell pack function has no scope
  prefix (such as `script:`).
- **Core state stays the core's.** The variables of the core are the variables that its fragments under `src/`
  assign at their top level, as `tools/build_posture.py` finds them, and those of the CATALOG block. In a bash
  fragment, `pack lint` refuses an assignment of any of them at the top level, an assignment of an upper-case one
  (such as `KEEP_ADDR`, `MASK_HOST_RE`, `WORK_DIR`) inside a function, also through the arithmetic of a subscript
  (`Z[KEEP_ADDR=1]=x`), and an assignment of a variable of the shell environment (such as `PATH`, `IFS`) anywhere.
  In a PowerShell fragment, it refuses `$global:`, `$script:` and `$env:` assignments, an assignment of a variable
  of the core at the top level, and an assignment of a variable that the core copies into the item runspace inside
  a function. It refuses a Windows pack function name with a hyphen.

## Top level of a fragment

`tools/build_posture.py` reads each pack fragment and refuses the build when the top level of a fragment holds
anything but the forms below. `pack lint` reports the same problems under the rule `load-time`.

**bash.** At the top level of a fragment, outside the function bodies, only:

- a function definition `NAME() { ...; }`, `NAME () { ...; }`, `function NAME { ...; }` or `function NAME() { ...; }`.
  The body is a brace group: the `{` follows the name or the `()` on the same line or after line breaks only. A
  function body of another form is refused, also inside a function;
- an assignment word without a command: `NAME=VALUE`, `NAME+=VALUE`, `NAME[N]=VALUE`, `NAME[N]+=VALUE`,
  `NAME=( ELEMENT ... )` or `NAME+=( ELEMENT ... )`, where an element is `VALUE` or `[N]=VALUE`. `N` is a
  non-negative integer literal. `VALUE` is literal text: unquoted, in `'...'`, in `"..."` or in `$'...'`, without
  `$NAME`, `${...}`, `$(...)`, backquotes or `$((...))`, and without an unquoted `~`; an element of an array literal
  also has no unquoted `*`, `?` or `[`. Several assignment words may stand on one line;
- comments and blank lines.

**PowerShell.** At the top level of a fragment, outside the function bodies, only:

- a function definition `function NAME { ... }`, `function NAME(PARAMETERS) { ... }` or `filter NAME { ... }`
  (keywords in any case; line breaks may stand before the `{`). `NAME` has no scope prefix (`pack lint` also refuses
  a hyphen in it);
- a statement `$NAME = VALUE` for a `NAME` listed in `windows/vars.txt`, where `VALUE` is made of strings (`'...'`,
  `"..."`, `@'...'@`, `@"..."@`) without a subexpression `$( )`, numbers, `$true`, `$false`, `$null`, `@( ... )`,
  `@{ KEY = VALUE; ... }` (a key is a word or a string), `( ... )`, commas and line breaks inside the brackets;
- comments and blank lines.

PowerShell starts a comment with `#` only where a token starts, and where a token starts depends on the mode of its
tokenizer. In a command argument the `#` continues the text before it (`Write-Output $a#b` and `a=#b` are one
argument each); in an expression, `#` starts a comment after a variable, a number, a member name, an operator or a
closing bracket (`$C = 1#c`). After white space, a string, `;`, `,`, `|`, `&`, `(`, `)`, `{`, `}`, `@(`, `@{`, `$(`
and a redirection it starts a comment in both modes. The reader of the generator follows these rules. Where its
decision would depend on more of the grammar than it follows, it refuses the fragment (rule `parse`).

**Refused constructs and what to write instead.** These are valid bash or PowerShell, but the generator or the
readers refuse them in a pack fragment:

| Refused | Reason | Accepted form |
|---|---|---|
| a here-document delimiter other than a plain or quoted word of letters, digits and `_`, such as `<<\WORD` | the reader cannot tell where bash ends the document | `<<'WORD'` (no expansion in the document) or `<<WORD` |
| `declare -A`, `declare`, `typeset`, `readonly`, `export` or `local` at the top level | a command at the top level runs when the checker loads | a plain assignment (`NAME=VALUE`, `NAME=( ... )`); an associative array is declared with `local -A` inside the function that uses it |
| a function body that is not a brace group, such as `f() ( ... )`, `f() if ...; fi` or `f() [[ ... ]]` | the reader delimits function bodies by their braces | `f() { ( ... ); }`, `f() { if ...; fi; }` |
| a top-level subscript other than an integer literal, such as `A[key]=v` or `A=( [key]=v )` | bash evaluates the subscript of an indexed array as arithmetic when the checker loads | integer subscripts, an array literal `A=( v1 v2 )`, or an array built inside a function |
| an unquoted `~` in a top-level value, an unquoted `*`, `?` or `[` in a top-level array literal | bash expands them when the checker loads (home directory, file names) | the same text in quotes |
| PowerShell `[ordered]@{ ... }`, a typed value such as `[int]1` or `[string[]]@( ... )`, or any other expression at the top level | only literal values stand at the top level | `@{ ... }` and `@( ... )`; an ordered or typed value is built inside a function |
| PowerShell `#` directly after other text where its meaning depends on the tokenizer mode (`Write-Output a'b'#c`, `Write-Output a[0]#c`, `a<#c#>`), and `#` inside the `$( )` of an expandable string | the reader does not follow that part of the grammar | white space before a comment, a `#` that belongs to a word in quotes, code outside the string |

**Reserved variables.** A fragment does not assign these at its top level (bash), and `windows/vars.txt` does not
list them (PowerShell, names compared without case); `tools/build_posture.py` holds the lists:

- bash (`SH_RESERVED`, `SH_RESERVED_PREFIX`): every name that starts with `BASH`, `LC_` or `LD_`, and `CDPATH`, `ENV`,
  `EUID`, `EXECIGNORE`, `FUNCNEST`, `GLOBIGNORE`, `GLOBSORT`, `GROUPS`, `HOME`, `HOSTNAME`, `IFS`, `LANG`, `OLDPWD`,
  `OPTARG`, `OPTERR`, `OPTIND`, `PATH`, `POSIXLY_CORRECT`, `PPID`, `PROMPT_COMMAND`, `PS4`, `PWD`, `RANDOM`, `SECONDS`,
  `SHELL`, `SHELLOPTS`, `SRANDOM`, `TERM`, `TIMEFORMAT`, `TMOUT`, `TMPDIR`, `UID`. They change how the shell parses,
  expands, finds and runs commands, reads input, times and traces, or what it passes to the programs it starts.
  `pack lint` also refuses an assignment of `SH_PROTECTED` (`PATH`, `IFS`, `HOME`, `TMPDIR`, `BASH_ENV` and others)
  inside functions, apart from the exemptions of `PREFIX_ALLOWED` ("Static checks").
- PowerShell (`PS_RESERVED`): every name that ends in `Preference`, and the automatic and preference variables of
  PowerShell, such as `_`, `args`, `Error`, `ErrorView`, `ExecutionContext`, `false`, `FormatEnumerationLimit`,
  `HOME`, `Host`, `input`, `LASTEXITCODE`, `Matches`, `MyInvocation`, `null`, `OFS`, `OutputEncoding`, `PID`,
  `PROFILE`, `PSBoundParameters`, `PSCmdlet`, `PSDefaultParameterValues`, `PSItem`, `PSScriptRoot`, `PWD`,
  `ShellId`, `StackTrace`, `this` and `true`. A `$script:` or `$global:` assignment of one of them is refused
  anywhere in a fragment.

## Static checks

`python3 tools/posturectl.py pack lint DIR_OR_ID` runs these checks; `pack add` runs them too and adds nothing when
one fails. Each finding is one line `FAIL <path>:<line>: [<rule>] <message>`. The code rules read the fragments as
tokens without comments and do not run them. The wording rules read every line of every file. CI runs the checks
over the official packs. `tools/build_posture.py` does not run them. In the code of a pack, the generator checks the
header lines, the item function names, the top level ("Top level of a fragment") and the shared names described
under "Item contract", and nothing else; `load-time`, `core-state` and `pack-clash` report the same kinds of
problems before a build, and `pack lint` takes the variables of the core from the generator, so that both refuse
the same names.

The checks are a list of refused constructs, matched against a simplified reading of bash and PowerShell. Code
can reach the same effect in a form that the lists do not hold, so a pack can pass the checks and still do what
they refuse. Passing them does not replace reading the code of the pack.

| Rule | Refused |
|---|---|
| `manifest-id` | a missing `pack.tsv`; an id that does not match `[a-z0-9][a-z0-9._-]*` or is not the name of the pack directory |
| `manifest-kind` | a kind other than `baseline` or `advisory` |
| `manifest-license` | a license that is not one SPDX license identifier; `NONE`; `NOASSERTION` |
| `manifest-source` | an empty `source` or `-` |
| `reserved-id` | in a pack other than the official packs of this repository: a pack id, profile id or framework id that starts with `kisa` or `opsbom`; an item id that starts with `U-`, `W-`, `PC-` or `X-` and a digit |
| `file-type` | a symbolic link; a device, FIFO or socket |
| `file-size` | a file over 64 KiB; a pack over 4 MiB |
| `file-text` | a file that is not UTF-8 text, or has a control character other than tab and LF (a CR included) |
| `file-ps1` | a `.ps1` file with a byte order mark, a non-ASCII byte or a CR |
| `file-header` | a fragment that does not start with a copyright line and the SPDX line of the license of `pack.tsv` |
| `result-helper` | an item fragment without its function `c_<ID>`; an item function that never calls `res` (or a helper that calls it); `res` without a literal status and a summary; `exit` in an item function |
| `evidence` | an assignment of `R_STATUS`, `R_SUMMARY`, `EV_FILE`, `EV_COUNT` or `EV_MAX`, and a use of the first four; Windows `$global:R`, `$script:R`, `Reset-Result`, `.Evidence` |
| `network` | commands such as `curl`, `wget`, `nc`, `socat`, `ssh`, `scp`, `ftp`, `rsync`, `dig`, `nslookup`, `host`, `ping`, `nmap`, `ldapsearch`, `smbclient` (`SH_NETWORK`), `/dev/tcp`, `/dev/udp`, `getent` with a host or network database, `openssl s_client`, `s_server`, `s_time` and `ocsp`; Windows commands such as `Invoke-WebRequest`, `Invoke-RestMethod`, `Start-BitsTransfer`, `Test-NetConnection`, `Test-Connection`, `Resolve-DnsName`, `New-PSSession`, `certutil`, `bitsadmin`, `nltest` (`PS_NETWORK_CMD`), .NET network types (`Net.WebClient`, `Net.Sockets`, `Net.Dns`, `HttpClient`, `TcpClient` ...) and the parameters `-ComputerName`, `-CimSession`, `-Session`, `-ConnectionUri`, `-Uri`, `-Proxy` |
| `dynamic-code` | `eval`, `source` and `.`, `exec`, shells, `busybox` and other interpreters (`python`, `perl`, `node` ...), `sudo`, `su`, `doas`, `runuser`, `pkexec`, `alias`, `enable`, `trap`, `systemd-run`, `nsenter`, `unshare`, `chroot`, `setpriv`, `at`, `batch` (`SH_DYNAMIC`); a command name that is not a literal; `mapfile -C`; an `awk` program that is not a literal or uses `system()` or a command pipe, `awk -f`; a `sed` script that is not a literal or cannot be read, `sed -f` and the `e` command and flag; Windows commands such as `Invoke-Expression`, `iex`, `Add-Type`, `Invoke-Command`, `Start-Job`, `Import-Module`, `New-Module`, `Set-Alias`, `Set-Variable`, `Invoke-Item`, `Start-Process`, `powershell`, `cmd`, `wscript`, `rundll32`, `schtasks` (`PS_DYNAMIC_CMD`); `[ScriptBlock]::Create`, `$ExecutionContext`, `[Reflection.Assembly]`, `[Activator]`, `FromBase64String`, `[PowerShell]::Create`, `[runspacefactory]`, encoded commands, `-ComObject`, the `function:`, `variable:` and `alias:` drives; the methods `.Invoke()`, `.InvokeReturnAsIs()`, `.InvokeMember()`, `.InvokeScript()`, `.InvokeCommand()`, `.GetNewClosure()`; a member name chosen at run time (`$x.$m`, `$x.(...)`); dot-sourcing; the call operator `&` with anything but a script block or a literal name |
| `install` | package managers such as `apt`, `apt-get`, `yum`, `dnf`, `zypper`, `snap`, `apk`, `pip`, `npm`, `gem`, `cargo`, `go` (`SH_INSTALL`), `rpm` and `dpkg` with install or remove options; Windows commands such as `Install-Module`, `Install-Package`, `Save-Module`, `Register-PSRepository`, `Install-WindowsFeature`, `Enable-WindowsOptionalFeature`, `Add-AppxPackage`, `msiexec`, `winget`, `choco`, `wusa` (`PS_INSTALL_CMD`) |
| `host-change` | commands such as `rm`, `mv`, `cp`, `ln`, `mkdir`, `touch`, `chmod`, `chown`, `chattr`, `setfacl`, `truncate`, `tee`, `useradd`, `usermod`, `kill`, `reboot`, `umount`, `insmod`, `setenforce`, `logger`, `timedatectl`, `mkfs`, `patch`, `git`, `tar`, `unzip`, `docker`, `kubectl` (`SH_CHANGE`); commands with arguments that change the host, such as `systemctl`, `service` and `chkconfig` actions, `crontab` other than `-l`, `sysctl -w`, `mount` with arguments, `iptables`, `nft`, `firewall-cmd` and `ufw` changes, `ip` changes, `date -s`, `dd of=` (`SH_ARGS`); `openssl` output options; output redirection to anything but `/dev/null`, `/dev/stdout`, `/dev/stderr` or a file descriptor; `find -delete`, `-fprint`, `-fls` and `-exec` of such a command; `sed -i` and the `w` command and flag; `print` with `>` or `\|` in `awk`; the cmdlets of the static write guard of `tests/win/unit.ps1` (`Set-ItemProperty`, `New-Item`, `Remove-Item`, `Copy-Item`, `Set-Content`, `Out-File`, `Set-Service`, `Stop-Service`, `Invoke-CimMethod`, `Register-ScheduledTask`, `Set-Location` ...) (`PS_CHANGE_CMD`); their aliases and native programs such as `reg`, `sc.exe`, `net`, `netsh`, `icacls`, `wmic`, `bcdedit`, `auditpol`, `secedit` in command position (`PS_CHANGE_NATIVE`); methods that write, such as `.Delete()`, `.SetValue()`, `.CreateSubKey()`, `.Kill()`, `.Put()`, `.Save()` (`PS_CHANGE_MEMBER`); a static method of an `[IO.*]` or `[Microsoft.Win32.*]` type that is not in the read-only list (`PS_STATIC_READONLY`); a property assignment; redirection to anything but `$null` |
| `core-state` | a function named like a function or command of the core, or (bash) like a builtin or keyword; an assignment of a variable of the core (any at the top level of a fragment, an upper-case one in a function, also through the arithmetic of a subscript) or of `PATH`, `LD_PRELOAD`, `BASH_ENV`, `HOME`, `TMPDIR`, `IFS` and similar anywhere (`SH_PROTECTED` of `tools/build_posture.py`); `cd`, `pushd`, `popd`, `umask`, `set` (except `set --`), `shopt`, `ulimit`, `unset`; Windows: a function name with a scope prefix or a hyphen, `$global:`, `$script:` and `$env:` assignments, an assignment of a variable of the core at the top level, and an assignment of a variable that the core copies into the item runspace inside a function |
| `load-time` | what `tools/build_posture.py` refuses ("Top level of a fragment"): in bash a function body that is not a brace group, and at the top level a command (also inside a substitution), an assignment whose value is not literal text, a subscript that is not an integer literal, an unquoted `~` (in an array literal also `*`, `?`, `[`) and a reserved variable; in PowerShell anything but function definitions and `$NAME = value` with a literal value for a `NAME` listed in `windows/vars.txt`, and a reserved variable at the top level, with a scope or in `windows/vars.txt` |
| `pack-clash` | a function or a top-level variable that another pack directory below `packs/` also defines (a pack with the same id, which `pack add --replace` replaces, is not compared) |
| `wording-cis` | the names of one series of published hardening benchmarks that this project does not refer to (the strings are in `tools/posturectl.py`) |
| `wording-claim` | the words of `tests/wording_sweep.py`, which claim or imply an official status |
| `parse` | code that the checks cannot split into tokens (an unterminated quote, string, here-document, here-string, comment or substitution, an unbalanced bracket, a here-document delimiter other than a plain or quoted word), and in PowerShell a `#` or `<#` directly after other text where the reader cannot tell whether it starts a comment, and a `#` inside the `$( )` of an expandable string |

The exemptions are named in `tools/posturectl.py`, each with its reason:

- `WORK_FILE` (`host-change`, every pack): the checks accept writing with `>` or `>>` and removing with `rm -f`
  files directly below the checker's private work directory, `"$WORK_DIR/<name>.tmp|list|cmd|unread"` with a
  lower-case name. A name that the core fragments use below `$WORK_DIR` (`CORE_WORK_FILE`) is not accepted.
- `PREFIX_ALLOWED` (`core-state`, every pack): `IFS` as the prefix of `read`, `mapfile` and `readarray`, and
  `LC_ALL` or `LANG` as the prefix of any command.
- `PS_CALL_ALLOWED` (`dynamic-code`): in item W-54 of this repository's own `packs/kisa-2026` directory only,
  `& $w[1]` runs the comparison script blocks of a literal table in the same function.
- `GUIDE_TITLE_PACKS` (`wording-claim`): in this repository's own `packs/kisa-2026` directory only, the `title_ko`
  column keeps the item names of the guide as published.

What the checks do not find: commands reached through a name the lists do not hold, code that changes the host
through a program that is not in the lists, a command that a read-only program runs on its own, and data that an
item leaks into its evidence. A reviewer reads the code.

## Testing a pack

From the `posture` directory:

```sh
python3 tools/posturectl.py pack lint ../my-pack                   # static checks
python3 tools/posturectl.py pack add ../my-pack                    # copy to packs/<id>, record in packs.lock
python3 tools/posturectl.py build --packs my-pack --out-dir /tmp/my-build
bash /tmp/my-build/posture_check.sh --list && bash /tmp/my-build/posture_check.sh --list-packs
```

Run the built checker in a throwaway container or virtual machine that has the configuration the item looks at,
once with a setting that should give `FAIL` and once with one that should give `PASS`, and once without root
(Linux) or without elevation (Windows): an item that needs rights it does not have must give `MANUAL`.
`tests/validate_results.py` checks the shape of a result against the item list of the checker that wrote it:

```sh
bash /tmp/my-build/posture_check.sh --list > /tmp/my-build/items.tsv
python3 tests/validate_results.py <output directory> --catalog /tmp/my-build/items.tsv
```

After a change, `python3 tools/posturectl.py pack add ../my-pack --replace` replaces the added copy and its row in
`packs.lock`.

## Advisory packs

An `advisory` pack follows the same rules and contract. An advisory check must only inspect the host (package
versions, files, settings and running services), must not run exploit code and must not contact another host.
The kind is a label in `pack.tsv`; the checker does not enforce it. `pack lint` refuses the constructs listed under
"Static checks" and can miss others. `tools/build_posture.py` does not run these checks. The
`pack.tsv` of an advisory pack names the license and the source of every weakness it checks (for example the
advisory of the vendor).
A reviewer of an advisory pack checks the commit pinned in `packs.lock` (`pack add` from a git URL needs `--ref`
with a tag or a full commit id and records the resolved commit), reads every fragment, and runs the pack in a
throwaway host before building a checker for real hosts.

## Licenses and sources

- `license` in `pack.tsv` is the license of the whole pack; every fragment carries its SPDX line.
- Packs in this repository are licensed under AGPL-3.0-only, like the rest of `posture/` (`../LICENSE`,
  `CONTRIBUTING.md`). A pack in another repository may have another license.
- A checker built with a pack contains the core and the code of every selected pack, and the checker as a whole is
  under AGPL-3.0-only. The license of a pack must therefore allow its code to be combined into, and distributed as
  part of, a work under AGPL-3.0-only: for example Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, GPL-3.0-or-later,
  AGPL-3.0-only or AGPL-3.0-or-later. A pack under a license that does not allow this, such as GPL-2.0-only, cannot
  be built into a checker that is distributed. Check the license of a pack before you distribute a checker built
  from it.
- Do not copy text, item names or identifiers from a guide or benchmark unless its terms allow it, and name the
  document in `source`. The official pack `kisa-2026` uses the item codes, Korean item names and importance
  grades of the KISA guide, and its own check logic and texts (`NOTICE`, `catalog/README.md`).
- Excluded: the names, identifiers and text of the benchmark series refused by `wording-cis`, exploit code, and
  code or data whose license does not allow redistribution under the license of the pack.
