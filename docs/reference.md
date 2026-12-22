# opsbom reference

Details of the OBOM collectors (`rsbom_builder.sh`, `rsbom_builder.ps1`) and the osquery converter.
The overview is in the [README](../README.md); the posture checks are described in
[posture/README.md](../posture/README.md). [한국어](reference.ko.md)

## Options

Each collector runs once, writes one file and exits. `--help` (Linux) and `-Help` (Windows) print
the command-line options. Settings that exist only as environment variables are listed in the
table below and in the script header. An option overrides its environment variable. An unknown
option stops the run before anything is collected.

| Purpose | Linux option | Windows option | Environment variable | Default |
|---|---|---|---|---|
| Output path | `-o`, `--output` | `-OutputFile` | `OUTPUT_FILE` (Linux) | `opsbom.cdx.json` |
| Name recorded for the host | `--env-name` | `-EnvName` | `ENV_NAME` | host name |
| Asset ID, `[A-Za-z0-9._-]`, up to 64 characters | `--asset-id` | `-AssetId` | `ASSET_ID` | none |
| Leave the host name out | `--no-hostname` | `-NoHostname` | `HX_NO_HOSTNAME=1` | recorded |
| Leave the machine fingerprint out | `--no-fingerprint` | `-NoFingerprint` | `HX_NO_FINGERPRINT=1` | recorded |
| Leave hardware details out | `--no-hardware` | `-NoHardware` | `HX_NO_HARDWARE=1` | recorded |
| Process name behind each port | `--ports-process` turns it on | `-NoProcessNames` turns it off | `SUDO_PORTS=1`, `HX_NO_PROCESS_NAMES=1` | Linux off, Windows on |
| Running services | `--services` | `-CollectServices` | `HX_COLLECT_SERVICES=1` | off |
| Public address present (yes or no; on Linux `unknown` when a cloud metadata request fails) | `--public-ip` | `-CollectPublicIp` | `HX_COLLECT_PUBLIC_IP=1` | off |
| Asset importance `1`-`4` (low, medium, high, critical) | | `-AssetImportance` | `HX_ASSET_IMPORTANCE` | none |
| Update policy: `Auto` is recorded as on, any other value as off | | | `ENV_UPDATE_POLICY` (Linux) | `unknown` |
| Replace the OS package URL or CPE | | | `OS_PURL_OVERRIDE`, `OS_CPE_OVERRIDE` (Linux) | detected |
| Replace the last patch date (`YYYY-MM-DD`) | | | `LAST_PATCH_DATE` (Linux) | detected |
| Path of the jq program | | | `JQ_BIN` (Linux, converter) | `jq` in `PATH` |
| Help, version | `-h`, `--help`, `--version` | `-Help`, `-Version` | | |

Notes:

- A value given without an option name stops the run, like an unknown option. So does an asset ID
  that does not match the format.
- `-o -` (Linux) writes the document to standard output instead of a file.
- `--env-name`: set it on hosts whose name contains an address (`ip-10-0-0-5`).
- `--no-hostname` records `--env-name` if it is given, else the asset ID, else `unnamed-host`.
- `--no-hardware` leaves out the CPU, firmware, system product name and manufacturer, and records
  `hardware.measured=false`.
- Process names need `--ports-process`, even when the collector runs as root. Without root, the
  collector uses passwordless sudo for this when it is available.
- `HX_NO_HOSTNAME`, `HX_NO_FINGERPRINT` and `HX_NO_HARDWARE` accept `1` or `0`; any other value
  stops the run. On Linux `HX_COLLECT_SERVICES` and `HX_COLLECT_PUBLIC_IP` ignore any other value with
  a warning; on Windows any other value stops the run (exit code 2). `SUDO_PORTS` is on only when
  it is `1`.
- On Linux, usage errors exit with `2` before anything is collected: an unknown option, a value without an
  option name, an invalid asset ID or on/off value, an output path that is a directory, and an
  output directory that does not exist or is not writable. On Windows, an invalid asset ID, asset importance or
  on/off variable exits with `2`, and an unknown option or a value without an option name with `1`.
- The last patch date is the date of the most recent package install or upgrade: the last
  `install` or `upgrade` line of the dpkg log, else the modification time of the dpkg status file
  or of the rpm or apk database. Installing any package changes it.
- The OS name and version, kernel version, installed packages, listening ports, firewall state
  and last patch date are always recorded. Package names and versions can still point to the
  organization that built them.
- A result with no host name, no fingerprint and no asset ID is not uploaded: Hexamind Platform
  could not tell two such hosts apart. The file is still written and the exit code is `1`.

The options work without Hexamind Platform. Only the settings in
[Upload to Hexamind Platform](#upload-to-hexamind-platform) need it. The Linux collector and the
converter read the collection key from the environment or a file, never from an option. The
Windows collector has `-ApiKey`, which puts the key on the command line. Use the environment
variable instead.

## Privileges on Linux

Run as root for complete firewall data. A run that is not root calls
`sudo -n true` once. If that succeeds without a password, the firewall is read through `sudo -n`
with the read-only listing commands below, for the tools that are installed, and nothing else:

- `ufw status verbose`
- `firewall-cmd --state`, `firewall-cmd --get-active-zones`, `firewall-cmd --zone=<zone> --list-all`
- `nft list ruleset`
- `iptables -t filter -S`, `iptables -t nat -S`, the same two with `iptables-legacy`, `ip6tables -t filter -S`, `ip6tables-legacy -t filter -S`
- `cat /proc/net/ip_tables_names`, `cat /proc/net/ip6_tables_names`
- only with `--ports-process`: `ss -tulnp`, or `netstat -tulpen` when `ss` is missing or fails

Without root and without passwordless sudo, every per-port allowance is `unknown`, and the
firewall state is `unknown` unless an active ufw or firewalld service already shows it.

## What is and is not recorded

- The host's own IP addresses and raw machine identifiers are never written to the OBOM.
- Each port carries its bind scope. `endpoints` holds only the placeholder that mirrors it:
  `0.0.0.0` for scope `any`, `127.0.0.1` for `loopback`, nothing for `interface`.
- Without an upload target the collectors make no network requests, except the opt-in public
  address check.
- The output still describes the host. Treat it as sensitive.
- Packages inside container images are out of scope.
- The machine fingerprint is the SHA-256 of the machine ID (`/etc/machine-id` or
  `/var/lib/dbus/machine-id`; `MachineGuid` on Windows) with a fixed prefix, plus a second hash
  that includes the DMI or SMBIOS system UUID when it is readable. The prefix is public, so anyone
  who knows the machine ID can compute the same value.
- On Linux, pip, npm and gem are looked up in the system directories first (`/usr/local/sbin`,
  `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`), then in the absolute entries of the
  `PATH` of the user who runs the script.
- Child tools do not inherit settings that change how they load code: `HOME` is reset to the
  account's home directory from `/etc/passwd`, loader variables such as `PYTHONPATH`, `RUBYOPT`,
  `NODE_OPTIONS`, `CURL_HOME` and `BASH_ENV` are removed, curl ignores `~/.curlrc`, and a run as
  root ignores an inherited `TMPDIR`.

## Inbound allowance

Each listening port gets a bind scope (`loopback`, `any`, `interface`) and an inbound
allowance with a short reason code:

| Allowance | Meaning |
|---|---|
| `blocked` | A default deny is in force on every address family the listener uses, and no accept rule covers the port |
| `restricted` | The same, and the only accept rules covering the port match on a source address (on Windows also on a local address, an interface or some of the profiles) |
| `open-any` | An accept rule for any source covers the port, or there is no default deny |
| `unknown` | Everything the collector cannot decide |

A verdict describes the host firewall rules the collector could read. It says nothing about
reachability through cloud security groups, upstream firewalls or NAT. Hosts with complex rulesets
get many `unknown` values: a rule outside what the collector evaluates gives `unknown`. UDP ports
are always `unknown`.

On Linux, `unknown` includes: no privilege, or a root process that cannot read the ruleset (no
`CAP_NET_ADMIN`); rules for only one of IPv4 and IPv6 while the host has a non-loopback IPv6
address; rules with interface, destination, negated or unparsed matches; service-name sets;
several input chains; nft and legacy iptables rules that disagree; ufw combined with raw rules, or
with deny rows under a default allow; ufw application profiles; firewalld zones that list
services; and ports named in NAT rules. `network.firewallEnabled` is `true` while ufw or firewalld is
active; otherwise it is `unknown` when the collector cannot decide whether a default deny is in force.

On Windows, the allowance is computed from the Windows Firewall rules of the active profiles, and
only when a rule's conditions can be matched to the listener. Ports owned by System (for example
139, 445, 5985), by protected processes, or covered by rules with unresolved conditions are
`unknown`. A registered third-party firewall product, or more than 5,000 enabled inbound rules,
makes every verdict `unknown`. Verdicts say nothing about other filtering providers such as VPN
or overlay clients. Third-party firewall products are looked up through `HNetCfg.FwProducts` and
Security Center; a product registered with neither is not noticed, and the verdicts then describe
the Windows Firewall rules alone.

## Security agent state

The state is a name match, not a product inventory. `network.edrXdrEnabled` and
`network.ipsIdsEnabled` are `true`, `false` or `unknown`. The product name is not recorded.

- Linux, `edrXdrEnabled`: systemd units and process names of CrowdStrike Falcon, SentinelOne,
  Microsoft Defender for Endpoint, Carbon Black, Trend Micro Deep Security, Sophos, Wazuh, Elastic
  Agent, Falco, Cybereason, Cortex XDR, and ClamAV on-access scanning (`clamonacc`; `clamd` alone
  does not count).
- Linux, `ipsIdsEnabled`: Suricata, Snort, Zeek, CrowdSec, fail2ban, psad, OSSEC and Wazuh.
- Windows, `edrXdrEnabled`: Microsoft Defender Antivirus enabled; or, on Windows 10 and 11, an
  antivirus product that Security Center reports with real-time protection on; or a running
  service of Defender for Endpoint, CrowdStrike Falcon, SentinelOne, Carbon Black, Cylance, Cortex
  XDR, Wazuh or ESET. Windows Server has no Security Center, so another product there gives
  `unknown`.
- Windows, `ipsIdsEnabled`: always `unknown`.

On Linux a product outside these lists is recorded as `false`. Read `false` as "none of the listed
products was found", not as "no protection". Only Microsoft Defender and ClamAV have been tested on a
real installation; the other names have not.

## Output format

Standard CycloneDX fields carry the host (`metadata.component`, type `platform`; `device` before 1.2.0), packages and
hardware (`components`; the CPU as `device`, system firmware as `firmware`) and listening ports (`services`). Collector-specific values are properties in
the `hexamind:obom:` namespace, named after [Hexamind Platform](#upload-to-hexamind-platform).
Host values are `true`, `false` or `unknown`.

`hexamind:obom:packages.measured` tells whether the package list was read. On Linux it is `true`
when at least one OS package manager (dpkg, rpm, apk, pacman) returned packages; on Windows it
is `true` when the registry Uninstall keys could be read. When it is not `true`, `components`
holds no packages, and that means "not measured", not "nothing installed".

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "metadata": {
    "lifecycles": [{ "phase": "operations" }],
    "component": {
      "type": "platform",
      "name": "web-01",
      "properties": [
        { "name": "hexamind:obom:network.firewallEnabled", "value": "true" },
        { "name": "hexamind:obom:ports.measured", "value": "true" }
      ]
    }
  },
  "components": [
    { "type": "library", "name": "libssl3t64", "version": "3.0.13-0ubuntu3.4",
      "purl": "pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3.4?arch=amd64&distro=ubuntu-24.04&upstream=openssl" }
  ],
  "services": [
    { "name": "sshd", "endpoints": ["tcp://0.0.0.0:22"],
      "properties": [
        { "name": "hexamind:obom:bindScope", "value": "any" },
        { "name": "hexamind:obom:allowance", "value": "restricted" }
      ] }
  ]
}
```

### Reading the output with other tools

Observed on 2026-12-05 with output from containers of 15 Linux distributions. Other versions of
these tools may behave differently.

- Every output validated against the official CycloneDX 1.7 JSON schema. The 30 outputs also
  checked with `cyclonedx-cli` 0.33.1 passed.
- grype 0.119.0 matched vulnerabilities in Debian and Ubuntu output in about the same number as a
  direct scan of the same image.
- The same held for Rocky Linux 9 and AlmaLinux 9 output (1188 and 768 matches, against 1173 and
  753 for a direct scan of the image; the collector's output also lists the `jq` package installed
  for the run). RPM purls carry the os-release ID as namespace, `distro=<ID>-<VERSION_ID>`,
  `epoch` and `upstream=<source RPM>`.
- osv-scanner 2.7.1 read the documents only under a file name ending in `.cdx.json`, as the default
  name does since 1.2.0; it matched Debian, Ubuntu, Alpine, PyPI, npm and RubyGems packages and
  skipped the RPM packages.

Observed on 2026-12-22 with version 1.2.0, on older images of eight distributions. Each image was
scanned directly, and the OBOM collected in it was scanned by the same scanner with the same
database. `tests/scanners.sh` repeats the comparison.

| Image | Trivy 0.77.0: image, OBOM | grype 0.119.0: image, of these in the OBOM scan |
|---|---|---|
| Ubuntu 24.04 | 319, 319 | 347, 340 |
| Debian 12 | 372, 372 | 351, 347 |
| Alpine 3.18 | 38, 38 | 53, 51 with `--add-cpes-if-none` |
| Rocky Linux 9 | 690, 690 | 1287, 1287 |
| RHEL 9 (UBI) | 1231, 1231 | 1248, 1248 |
| Oracle Linux 9 | 2, 2 | 23, 23 |
| AlmaLinux 9 | 659, 0 | 1289, 1289 |
| Amazon Linux 2023 | 593, 0 | 244, 244 |

- Trivy requires the package URL namespace to be its own name of the distribution. For AlmaLinux
  and Amazon Linux it is not, so Trivy reports no OS package findings there, even when there are
  some. Distributions outside the table were not measured. Use grype for all of these.
- grype matches some Alpine packages only by CPE. The collector records none, so add
  `--add-cpes-if-none`.
- For the six distributions that Trivy reads, the OS component is named by Trivy's identifier
  (`ubuntu`, `debian`, `alpine`, `rocky`, `redhat`, `oracle`), and the property
  `hexamind:obom:os.name` holds the name from os-release. Other systems keep the os-release name in
  `name` and have no such property.
- apk purls carry `upstream=<origin>` since version 1.2.0 when the origin package has another name, so
  a tool that identifies components by purl sees those packages as new.
- dpkg and apk packages carry their source package in the properties `aquasecurity:trivy:SrcName`
  and `aquasecurity:trivy:SrcVersion`, which Trivy needs for them.
- Windows output is not useful to these scanners: Trivy and grype read a Windows Server 2022 document
  without an error and found nothing, because neither identifies the OS or its programs from it.

## osquery

On hosts that already run osquery 5.0.0 or later, register `obom/osquery-obom.pack.conf` under
`packs` in `osquery.conf`, then turn the snapshot log into an OBOM with
`bash obom/obom-convert.sh --output host01.cdx.json` (see `--help`). `--output` (or `-o`) writes a file;
without it the document goes to standard output. The converter takes
`--env-name`, `--asset-id`, `--no-hostname`, `--no-fingerprint` and `--no-hardware` with the same
meaning and the same three `HX_NO_` variables, and its upload sink applies the same rule about a
result with no host name, fingerprint or asset ID. The result has the
same structure as the collector's but holds less:

- Packages come from dpkg and rpm only.
- Ports carry the bind scope and, when osquery could read it, the process name. There is no
  per-port inbound allowance.
- The CPU is recorded by brand name only: no family, model, stepping, microcode or vulnerability
  status. Firmware vendor, version and date are recorded.
- Running services are not marked, and the update policy is always `unknown`.
- The document timestamp is the newest snapshot time in the log.
- The converter refuses a log whose host name is not this host's (full names are compared when
  both are fully qualified, otherwise the first label) and a log that holds lines from more than
  one `hostIdentifier`. With `--allow-foreign-host` it converts the host of the newest
  `system_info` line and, for another host's log, leaves out the machine fingerprint and the last
  patch date.
- The public address check (`HX_COLLECT_PUBLIC_IP=1`) reads the interface addresses in the log;
  the converter does not query cloud metadata.
- The converter reads `/var/log/osquery/osqueryd.snapshots.log`, or the file in
  `OSQUERY_SNAPSHOT_LOG` or `--input`. Its upload sink also reads the key from a systemd credential
  named `hx_api_key`.

RPM purls carry `upstream` since version 1.2.0 of the pack. Replace the pack file together with the
converter; a log written by an earlier pack converts without it.

osquery reports Rocky Linux, AlmaLinux, CentOS and Oracle Linux as platform `rhel`. Since version 1.2.0
the converter tells them apart by the OS name, and Oracle Linux by its `oraclelinux-release` package, and
builds the purls with the namespace of the distribution. Before, these hosts had `pkg:rpm/redhat/` purls.

The pack's `version` field requires osquery 5.0.0; osquery 4.9 skipped the pack without an error
message in a test. Each query first runs when its interval has elapsed: 10 minutes for ports,
interface addresses, firewall and security agents, 1 hour for platform information, 24 hours for
the OS version, kernel, system information and packages. A complete log therefore exists only
24 hours after osqueryd starts.

The pack reads the OS name and version, kernel version, host name, hardware vendor and model, CPU
brand, firmware, listening ports, interface addresses, the INPUT chain policy and rule targets,
the firewalld state, security agent processes and units, and deb and rpm packages. The bind
address of each listening port and the interface addresses are written to osquery's own snapshot
log; the converter does not copy them into the OBOM. Remove the `obom_interface_addresses` query
from the pack if you do not use the public address check.

The pack was run on osquery 5.24.1 in an Ubuntu 24.04 container: all 12 queries wrote snapshot
lines, and the converted document listed the same packages as the collector on that host. The
pack was also run on osquery 5.12.1, and the converter output from that run was uploaded to
Hexamind Platform. The converter's automated tests use fixture logs.

## Upload to Hexamind Platform

| Linux | Windows | Purpose |
|---|---|---|
| `HX_ENDPOINT` | `$env:HX_ENDPOINT` or `-Endpoint` | Upload address. A trailing `/` is removed and `/api/environments/ingest` is appended |
| `HX_API_KEY` | `$env:HX_API_KEY` | Collection key. Avoid `-ApiKey`: it puts the key on the command line |
| `HX_API_KEY_FILE` | `$env:HX_API_KEY_FILE` | Read the key from a file (scheduled runs). Linux: a regular file owned by root or the current user, not writable by group or others. Windows: a file only Administrators can read |
| `HX_ALLOW_HTTP` | `$env:HX_ALLOW_HTTP` | `1` permits `http://` for test servers. Otherwise uploads use HTTPS (loopback excepted) |
| | `-SkipSend` | Never upload |

Uploads happen only when both the address and the key are set. The payload is signed and
encrypted with the key, and the local output file is deleted after a successful upload. The
osquery converter uploads with `--sink hexamind`. Revoke a key in Hexamind Platform as soon as
it is exposed.

Exit codes of the Linux collector:

- `0`: the OBOM was written and, if any upload setting is present, uploaded.
- `1`, nothing collected: jq is not found.
- `1`, local file kept: only one of the key and the address is set; `openssl` or `curl` is not
  installed (before 1.2.0 these cases ended with `0`); `HX_API_KEY_FILE` is not readable, empty, not a regular file, owned by a
  user other than root or the current user, or writable by group or others; the address is not
  `https://`; OpenSSL or curl is older than the upload needs; encryption fails; the server does
  not answer 200 or 201; or the result has no host name, no fingerprint and no asset ID.

The converter's `--sink hexamind` stops with an error and uploads nothing when the key file fails
the same checks.

Exit codes of the Windows collector, when it is run from a file: `1` when only one of the key and
the address is set or the key file cannot be read (before 1.2.0 these cases ended with `0`), when
the address is not valid for upload, .NET is too old for the upload, the upload fails, the result
has no host name, no fingerprint and no asset ID, the output file cannot be written, or an option is
unknown or a value has no option name; `2` when an asset ID, asset importance or on/off variable is not valid. With
`-SkipSend` the upload settings are ignored. Unless the output file cannot be written, the result
is saved locally.

The output file is readable only by the user who ran the collector on Linux (mode 600). Run
through `sudo`, that user is root. The collector then prints the `chown` command that gives the
file to your account. `sudo bash rsbom_builder.sh -o - > opsbom.cdx.json` writes it as your own file. On
Windows it is restricted to the current user, Administrators and SYSTEM on local drives; on a UNC
or network path the folder's access control applies and an existing file is overwritten in place.
Otherwise an existing file at the output path is replaced by a new one. On Windows the run ends with `1` when another program keeps that file
open in a way that prevents its removal.

## Running on many hosts

opsbom has no agent and no scheduler. Run it with the tools you already use, for example SSH,
cron or a systemd timer.

**Identify every host.** Give every host a stable, unique `--asset-id`, for example the CMDB or
cloud instance ID. Host names are not unique: on hosts named `localhost` the collector warns when
no asset ID is set. Machine fingerprints are not unique on hosts cloned from one image with the same
machine ID. A container usually has no machine ID, and then no fingerprint is recorded.

**One file per host.** Every run writes a new document with a new `serialNumber`, and overwrites
the output file. Name the file after the host, for example `-o /var/lib/opsbom/host01.cdx.json`.
Apart from the time stamp, the serial number and the checksum, two runs on an unchanged host give
the same document.

**Over SSH**, run your verified local copy without copying it to the host. jq must be installed on
the host, and sudo must not ask for a password:

```sh
ssh host01 'sudo bash -s -- -o - --asset-id host01' < rsbom_builder.sh > host01.cdx.json
```

This form was run with `docker exec -i` in place of `ssh`.

**Scheduled uploads.** Keep the key in a root-owned file with mode 600 and set `HX_API_KEY_FILE`
in the cron entry or systemd unit. A line in `/etc/cron.d/opsbom`:

```sh
0 3 * * * root HX_API_KEY_FILE=/etc/opsbom/key HX_ENDPOINT=https://<Hexamind address> bash /usr/local/sbin/rsbom_builder.sh --asset-id host01 -o /var/lib/opsbom/host01.cdx.json
```

Do not put `HX_API_KEY` on an SSH command line: the remote shell shows its command line to other
users of that host.

**How Hexamind Platform handles uploads from many hosts** (observed on 2026-12-05):

- One reusable collection key works on many hosts.
- With `--asset-id`, Hexamind Platform updates the environment that has that asset ID.
  Pre-registered assets are matched by it.
- Without an asset ID, Hexamind Platform matches by machine fingerprint, then by name.
- Two machines with the same fingerprint (cloned images) update one environment.
- The same asset ID on a second machine with a different fingerprint still updates that
  environment, and the collector prints an asset key conflict warning.
- When Hexamind Platform matched an existing environment whose name differs from this host's
  name, the collector prints a warning.
- Hexamind Platform limits uploads per source address per minute and may limit the number of
  environments per plan. A refused upload prints the server's message, exits with `1`, keeps the
  local file and is not retried. Stagger runs of hosts that leave through one NAT address.
- A revoked or expired key gives HTTP 401.

## Releases

Every release marked latest carries the collector files under their current names
(`rsbom_builder.sh`, `rsbom_builder.ps1`, `obom-convert.sh`, `osquery-obom.pack.conf`, with their
`.sig` files, `SHA256SUMS` and `rsbom-dist-pubkey.pem`), so the `releases/latest/download`
addresses in the README keep working. A release that does not carry them is not marked latest.
The posture check scripts (`posture_check.sh`, `posture_check.ps1`) are published in the same
release with their signatures.

## Requirements

| Script | Required | For upload |
|---|---|---|
| Linux collector | bash 4.2, jq 1.5; for listening ports `ss` (iproute2) or `netstat` (net-tools) | OpenSSL 1.1.1, curl 7.55 |
| Windows collector | PowerShell 5.1 | .NET Framework 4.7.2 |
| osquery converter | osquery, bash, jq | OpenSSL 1.1.1, curl 7.55 |

Versions are minimums. Without `ss` and `netstat`, the collector warns and records listening ports
as not measured. Every host that runs the Linux collector needs jq. On CentOS 7, jq is available
only from EPEL. The release check in the README Quick start needs OpenSSL and curl, which minimal
container images do not include. The posture checker and the report tool upload nothing; their
requirements are in [posture/README.md](../posture/README.md#requirements).

## Tested platforms

Tests ran in containers and virtual machines, not on production, domain-joined or EDR-protected
hosts.

Linux collector, in containers: Ubuntu 18.04 to 24.04, Rocky Linux 9, Amazon
Linux 2 and 2023, Alpine 3.20, openSUSE Leap 15.6. Windows collector, with Windows PowerShell 5.1:
Windows Server 2019, 2022 and 2025, Windows 10 and 11. Windows Server 2016 is untested.

Upload to Hexamind Platform was run from the Linux collector on Ubuntu 24.04, Rocky Linux 9,
Alpine 3.20 and Debian 12, and from the Windows collector on Windows Server 2022.

The Linux collector collects on Amazon Linux 2 and CentOS 7, but their OpenSSL 1.0.2 cannot do
the upload: copy the output file off the host instead.
