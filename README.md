<p align="center">
  <img src="docs/assets/opsbom-logo.svg" alt="opsbom" width="260">
</p>

<p align="center">
  <b>Operations bill of materials (OBOM) collector for Linux and Windows hosts.</b><br>
  One script, one run, one <a href="https://cyclonedx.org/">CycloneDX</a> 1.7 file:
  installed packages, listening ports and host firewall state.
</p>

<p align="center">
  <img alt="CycloneDX 1.7" src="https://img.shields.io/badge/CycloneDX-1.7-0969da">
  <img alt="Linux and Windows" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-24292f">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-1a7f37">
  <img alt="Version" src="https://img.shields.io/badge/version-1.2.0-0969da">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-collects">What it collects</a> ·
  <a href="#options">Options</a> ·
  <a href="#posture-checks">Posture checks</a> ·
  <a href="docs/reference.md">Reference</a> ·
  <a href="README.ko.md">한국어</a>
</p>

<p align="center">
  한국어 안내: 서버 운영 명세서(OBOM) 수집기와 KISA 상세가이드를 참고한 Linux·Windows 서버 보안 설정 자동 점검 스크립트 ·
  <a href="#한국어-요약">요약</a> · <a href="README.ko.md">README.ko.md</a> · <a href="posture/README.ko.md">점검 스크립트 안내</a>
</p>

<p align="center">
  <img src="docs/assets/demo.svg" width="860"
       alt="opsbom in three steps: collect the host, check whether a package is installed, list listening ports with bind scope and inbound allowance">
</p>

An SBOM describes what went into a build. An OBOM describes what a host runs. When a vulnerability
is disclosed, the OBOM shows which hosts have the package installed and which ports those hosts
listen on.

- No agent. The script runs once, writes one file and exits. It installs nothing.
- Nothing is sent by default. There is no telemetry and no default server.
- No IP addresses in the output. The host's IP addresses and raw machine identifiers are not written to the OBOM.
- A value that could not be read is recorded as `unknown` or marked as not measured, never as `0` or an empty list.
  Security agent detection is a name match. The [reference](docs/reference.md#security-agent-state) explains what `false` means there.

RoundBird maintains opsbom and also sells Hexamind Platform. Uploading to Hexamind Platform is optional and off by default.
The collector keeps its earlier file name, `rsbom_builder`. `hexamind:obom:` is the namespace of its output properties.

## 한국어 요약

opsbom은 Linux와 Windows 서버의 운영 명세서(OBOM)를 수집하는 오픈소스 스크립트입니다.
수집기를 한 번 실행하면 설치 패키지, 열린 포트, 방화벽 상태를 CycloneDX 1.7 파일 하나에 기록합니다.
취약점이 공개되면 수집한 OBOM 파일에서 해당 패키지가 설치된 서버와 각 서버의 열린 포트를 조회해 영향 서버를 확인합니다.
`posture/` 디렉터리의 서버 보안 설정 자동 점검 스크립트는 Linux, Windows Server, Windows 10과 11의 설정을 변경하지 않고 점검합니다.
점검 스크립트는 KISA 상세가이드를 참고한 자동 점검 스크립트이며, 참고한 가이드는 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」입니다.
opsbom은 KISA나 그 밖의 기관이 검토하거나 보증한 소프트웨어가 아니며, 점검 결과는 법령이나 평가 제도에 따른 판정이 아닙니다.

[README.ko.md](README.ko.md) · [점검 스크립트 안내](posture/README.ko.md)

## Quick start

**Linux.** The script runs only if the key fingerprint and the signature both match.

```sh
BASE=https://github.com/roundbird-security/opsbom/releases/latest/download
curl -fsSLO $BASE/rsbom_builder.sh
curl -fsSLO $BASE/rsbom_builder.sh.sig
curl -fsSLO $BASE/rsbom-dist-pubkey.pem
[ "$(openssl pkey -pubin -in rsbom-dist-pubkey.pem -outform DER | openssl dgst -sha256 | awk '{print $NF}')" = \
  5c15c16abd3482d8a184f2fd26819092e21a0d143a55e9a4f79ad9c4e43600ae ] \
  && openssl dgst -sha256 -verify rsbom-dist-pubkey.pem -signature rsbom_builder.sh.sig rsbom_builder.sh \
  && sudo bash rsbom_builder.sh
```

The result is `opsbom.cdx.json` (`cdx.json` before 1.2.0), owned by root when run through `sudo`. Without root, firewall values are mostly `unknown`
([details](docs/reference.md#privileges-on-linux)). The Linux collector needs jq (on CentOS 7, only from EPEL).

**Windows** (Windows PowerShell 5.1 or PowerShell 7, elevated console). The script runs only if its SHA-256 hash
matches the `SHA256SUMS` of the same release.

```powershell
$base = 'https://github.com/roundbird-security/opsbom/releases/latest/download'
Invoke-WebRequest "$base/rsbom_builder.ps1" -OutFile rsbom_builder.ps1
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$want = ((Select-String -Path SHA256SUMS -Pattern ' rsbom_builder\.ps1$').Line -split '\s+')[0]
if ((Get-FileHash rsbom_builder.ps1 -Algorithm SHA256).Hash -eq $want) {
    powershell -ExecutionPolicy Bypass -File .\rsbom_builder.ps1
} else { Write-Error 'SHA-256 mismatch: do not run this file' }
```

The result is `opsbom.cdx.json` (`obom_windows.json` before 1.2.0). This checks the hash, not the signature. To verify the
signature, see [Verifying a release](#verifying-a-release).

Read the result with `jq`:

```sh
# Which OpenSSL packages are installed here, and which builds?
jq -r '.components[] | select(.name | test("^(openssl|libssl)")) | .purl' opsbom.cdx.json

# Listening ports, bind scope and inbound allowance (the table in the image above)
jq -r 'if .services == null then "ports=not-measured" else
  (["PORT", "PROCESS", "BIND", "INBOUND"], (.services[] | [(.["bom-ref"] | sub("^svc:"; "") | sub(":"; "/")),
  (if .name == "" then "-" else .name end),
  (.properties[] | select(.name == "hexamind:obom:bindScope") | .value),
  (.properties[] | select(.name == "hexamind:obom:allowance") | .value)]) | @tsv) end' opsbom.cdx.json | column -t
```

The OpenSSL library has its own package name: `libssl3t64` on Ubuntu 24.04, `libssl3` on Alpine,
`openssl-libs` on RHEL-like systems. `column` is part of util-linux (bsdextrautils on Debian and
Ubuntu); without it, leave out `| column -t` and the output is tab-separated. Process names appear
only with `--ports-process`. `ports=not-measured` means that the listening ports could not be read,
for example because neither `ss` nor `netstat` is installed.

### Scan the result for vulnerabilities

Vulnerability scanners read the Linux output of version 1.2.0 or later as it is, so a collected file can be scanned
on another machine:

```sh
grype sbom:opsbom.cdx.json      # on Alpine, add --add-cpes-if-none
trivy sbom opsbom.cdx.json      # Ubuntu, Debian, Alpine, Rocky Linux, RHEL and Oracle Linux
```

On container images of these six distributions, Trivy found in the OBOM everything it found in the image, and grype
at least 96% of it. On AlmaLinux and Amazon Linux Trivy reports no OS package findings, even when there are
some, and other distributions were not measured: use grype there. For Windows output both scanners report nothing. Counts, versions and limits: [Reading the output with other tools](docs/reference.md#reading-the-output-with-other-tools).

The scripts were tested in containers and virtual machines, not on production, domain-joined or EDR-protected hosts ([Tested platforms](docs/reference.md#tested-platforms)).

## What it collects

| Item | Linux | Windows |
|---|---|---|
| OS name and version, kernel | `/etc/os-release`, `uname` | registry |
| Installed packages | dpkg, rpm, apk, pacman, pip, npm (global), gem | registry Uninstall keys, Store apps |
| Listening ports and bind scope | `ss` or `netstat` | `Get-NetTCPConnection`, `Get-NetUDPEndpoint` |
| Inbound allowance per port | iptables, nftables, ufw, firewalld | Windows Firewall rules |
| Firewall and security agent state | services, process names | firewall profiles, Defender, services |
| Last patch date | date of the last package install or upgrade (dpkg log, rpm or apk database) | installed hotfixes |
| Hardware | CPU, microcode, firmware | CPU, microcode, firmware |
| Machine fingerprint | SHA-256 of `/etc/machine-id` with a fixed prefix | SHA-256 of `MachineGuid` with a fixed prefix |

Running services and a "has a public address" flag are opt-in. Packages inside container images
are out of scope.

Each port gets an inbound allowance: `blocked`, `restricted`, `open-any` or `unknown`. The value
describes the host firewall rules the collector could read. It says nothing about cloud security
groups, upstream firewalls or NAT. Rulesets the collector cannot evaluate give `unknown`.
Security agent state is a match against a fixed list of product names, not a product inventory.
The rules and their limits are in the [reference](docs/reference.md#inbound-allowance).

The output describes the host. Treat it as sensitive.

## Options

`--help` (Linux) and `-Help` (Windows) print the command-line options and collect nothing. An
unknown option stops the run before anything is collected.

```sh
sudo bash rsbom_builder.sh -o web01.json
sudo bash rsbom_builder.sh -o srv.json --asset-id srv-01 --no-hostname --no-fingerprint --no-hardware
```

| Purpose | Linux | Windows |
|---|---|---|
| Output path | `-o`, `--output` | `-OutputFile` |
| Name recorded for the host | `--env-name` | `-EnvName` |
| Asset ID | `--asset-id` | `-AssetId` |
| Leave the host name out | `--no-hostname` | `-NoHostname` |
| Leave the machine fingerprint out | `--no-fingerprint` | `-NoFingerprint` |
| Leave hardware details out | `--no-hardware` | `-NoHardware` |
| Process name behind each port | off; `--ports-process` turns it on | on; `-NoProcessNames` turns it off |

The OS version, kernel version, packages, ports, firewall state and last patch date cannot be
turned off. Each is recorded when the host provides it. All options, their environment variables
and exit codes are in the [reference](docs/reference.md#options). For scheduled runs and fleets, see
[Running on many hosts](docs/reference.md#running-on-many-hosts).

Hosts that already run osquery can use the pack and converter in `obom/` instead of the collector
([reference](docs/reference.md#osquery)).

## Posture checks

`posture/` is a separate, read-only configuration checker for Linux, Windows Server and
Windows 10 and 11. Its items are written with reference to the KISA (Korea Internet & Security
Agency) guide (KISA 상세가이드를 참고한 자동 점검 스크립트). It runs without the collectors, makes no
network connection of its own and writes its results to a directory on the host. The two check
scripts are published with each release. The report tool and the catalog are in the source archive
of the release tag and in a clone of the repository.

```sh
sudo bash posture/posture_check.sh -o /root/posture-H01 --asset-id H01
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File posture\posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

- Statuses are `PASS`, `FAIL`, `MANUAL`, `NA` and `ERROR`. Anything that could not be read or
  decided is `MANUAL`, never `PASS`.
- The output is more detailed than the OBOM: account and group names, file paths, share names.
  IP addresses are masked by default; `--mask-hostname` (`-MaskHostname`) together with `--asset-id`
  also masks the host name.
- A result is the outcome of an automated check on one host at one time. It is not a
  determination under any law, regulation or evaluation scheme, and opsbom is not issued,
  reviewed or endorsed by KISA or any other authority ([NOTICE](NOTICE)).

Items, output, report tool and known limitations: [posture/README.md](posture/README.md).

## Send results to Hexamind Platform

Uploading is optional. With an upload address and a collection key, the collector uploads the
OBOM to [Hexamind Platform](https://roundbird.io/en/product/hexamind-ai) by RoundBird, which uses
it to prioritize vulnerabilities for the environment the host belongs to.

```sh
HX_API_KEY_FILE=/etc/opsbom/key HX_ENDPOINT=https://<Hexamind address> bash rsbom_builder.sh
```

The key file holds only the collection key. It must be a regular file owned by root or by the user
who runs the collector, and not writable by group or others (for example mode 600). A key typed on
the command line stays in the shell history. The collector uploads only when both values are set.
A result with no host name, no fingerprint and no asset ID is not uploaded. Settings and exit
codes are in the [reference](docs/reference.md#upload-to-hexamind-platform).

## Verifying a release

Each [release](https://github.com/roundbird-security/opsbom/releases) ships the files with `.sig`
signatures, `SHA256SUMS`, the public key and a Rekor transparency log record (`rekor.json`). The
key fingerprint (SHA-256 of the DER public key) is
`5c15c16abd3482d8a184f2fd26819092e21a0d143a55e9a4f79ad9c4e43600ae`.

```sh
openssl pkey -pubin -in rsbom-dist-pubkey.pem -outform DER | openssl dgst -sha256   # must print the fingerprint above
openssl dgst -sha256 -verify rsbom-dist-pubkey.pem -signature <file>.sig <file>
```

## Contributing and security

Issues and pull requests are welcome. Commits need a DCO sign-off
([CONTRIBUTING.md](CONTRIBUTING.md)). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md). The [code of conduct](CODE_OF_CONDUCT.md) applies to issues and pull
requests.

## License

[Apache License 2.0](LICENSE), with two exceptions:

- `posture/` (the posture checkers, their sources, packs, tools and tests) is licensed under the
  GNU Affero General Public License version 3 only (`AGPL-3.0-only`, [posture/LICENSE](posture/LICENSE)).
- `CODE_OF_CONDUCT.md` is the Contributor Covenant 2.1 (CC BY 4.0).

The collectors (`rsbom_builder.sh`, `rsbom_builder.ps1`) and the OBOM converter (`obom/`) are licensed under
the Apache License 2.0. [NOTICE](NOTICE) names the guide the posture checks refer to and states what
the licenses do not cover.

---

<p align="center">
  opsbom is developed by <a href="https://roundbird.io/en">RoundBird Inc.</a>
</p>
