<p align="center">
  <b>English</b> · <a href="README.ko.md">한국어</a>
</p>

<p align="center">
  <img src="docs/assets/opsbom-logo.svg" alt="opsbom" width="260">
</p>

<p align="center">
  <b>Host SBOM (OBOM) collector and security configuration checks for Linux and Windows.</b><br>
  Agentless scripts that write installed packages, listening ports and host firewall state<br>
  to one <a href="https://cyclonedx.org/">CycloneDX</a> 1.7 file, and check host security settings read-only.
</p>

<p align="center">
  <img alt="CycloneDX 1.7" src="https://img.shields.io/badge/CycloneDX-1.7-0969da">
  <img alt="Linux and Windows" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-24292f">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-1a7f37">
  <img alt="Version" src="https://img.shields.io/badge/version-1.2.1-0969da">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0%20%7C%20AGPL--3.0-555">
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-collects">What it collects</a> ·
  <a href="#options">Options</a> ·
  <a href="#posture-checks">Posture checks</a> ·
  <a href="docs/offline.md">Isolated networks</a> ·
  <a href="docs/reference.md">Reference</a>
</p>

<p align="center">
  한국어 문서: Linux·Windows SBOM(CycloneDX) 수집기 및 KISA 상세가이드 참고 보안 설정 점검 ·
  <a href="README.ko.md">README.ko.md</a> ·
  <a href="posture/README.ko.md">점검 스크립트 안내</a> ·
  <a href="docs/offline.ko.md">폐쇄망 사용</a>
</p>

<p align="center">
  <img src="docs/assets/demo.svg" width="860"
       alt="opsbom workflow: collect host OBOM, query installed packages, inspect listening ports with bind scope and inbound allowance">
</p>

---

An SBOM records what went into a build. An **OBOM (Operations Bill of Materials)** records what a host runs. When a CVE is disclosed, query the collected files to find the hosts that have the package installed, the ports those hosts listen on, and whether the host firewall allows inbound traffic to them.

## Features

- Single-run scripts with no agent; they install nothing on the host
- No telemetry and no default upload endpoint
- No host IP addresses or raw machine identifiers in the output
- Unreadable values recorded as `unknown` or not measured, never as `0` or an empty list

## Quick start

### Linux

The script runs only if the key fingerprint and the signature both match.

- Requires `jq`
- Requires root to read all firewall rules ([details](docs/reference.md#privileges-on-linux))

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

### Windows

The script runs only if its SHA-256 hash matches `SHA256SUMS`.

- Elevated console, Windows PowerShell 5.1 or PowerShell 7
- Does not verify the signature ([how to verify it](#verifying-a-release))

```powershell
$base = 'https://github.com/roundbird-security/opsbom/releases/latest/download'
Invoke-WebRequest "$base/rsbom_builder.ps1" -OutFile rsbom_builder.ps1
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$want = ((Select-String -Path SHA256SUMS -Pattern ' rsbom_builder\.ps1$').Line -split '\s+')[0]
if ((Get-FileHash rsbom_builder.ps1 -Algorithm SHA256).Hash -eq $want) {
    powershell -ExecutionPolicy Bypass -File .\rsbom_builder.ps1
} else { Write-Error 'SHA-256 mismatch: do not run this file' }
```

### Output

- `opsbom.cdx.json` in the current directory (CycloneDX 1.7 JSON)
- `cdx.json` on Linux and `obom_windows.json` on Windows before 1.2.0
- Describes the host, so treat it as sensitive

### Inspect with `jq`

```sh
# Query installed OpenSSL packages and their PURLs
jq -r '.components[] | select(.name | test("^(openssl|libssl)")) | .purl' opsbom.cdx.json

# List listening ports, bind scope, and inbound allowance (process names appear with --ports-process)
jq -r 'if .services == null then "ports=not-measured" else
  (["PORT", "PROCESS", "BIND", "INBOUND"], (.services[] | [(.["bom-ref"] | sub("^svc:"; "") | sub(":"; "/")),
  (if .name == "" then "-" else .name end),
  (.properties[] | select(.name == "hexamind:obom:bindScope") | .value),
  (.properties[] | select(.name == "hexamind:obom:allowance") | .value)]) | @tsv) end' opsbom.cdx.json | column -t
```

Without the `column` command, leave out `| column -t`.

### Scan for vulnerabilities

Vulnerability scanners read Linux output from opsbom 1.2.0 or later without conversion. You can copy the file to another machine and scan it there.

```sh
grype sbom:opsbom.cdx.json      # add --add-cpes-if-none on Alpine
trivy sbom opsbom.cdx.json      # Ubuntu, Debian, Alpine, Rocky Linux, RHEL, Oracle Linux
```

- Use `grype` for AlmaLinux and Amazon Linux, where Trivy reports no OS package vulnerabilities
- Neither scanner finds vulnerabilities in Windows output
- [Scan comparison by distribution](docs/reference.md#reading-the-output-with-other-tools)

## What it collects

| Category | Linux | Windows |
|---|---|---|
| OS & kernel | `/etc/os-release`, `uname` | Registry |
| Installed packages | dpkg, rpm, apk, pacman, pip, npm (global), gem | Registry Uninstall keys, Store apps |
| Listening ports & bind scope | `ss` or `netstat` | `Get-NetTCPConnection`, `Get-NetUDPEndpoint` |
| Inbound allowance per port | iptables, nftables, ufw, firewalld | Windows Firewall rules |
| Firewall & security agent state | Services, process names | Firewall profiles, Defender, services |
| Last patch date | Package install/upgrade history (dpkg, rpm, apk) | Installed hotfixes |
| Hardware | CPU, microcode, firmware | CPU, microcode, firmware |
| Machine fingerprint | SHA-256 of `/etc/machine-id` with a fixed public prefix | SHA-256 of `MachineGuid` with a fixed public prefix |

**Inbound allowance**

- One of `blocked`, `restricted`, `open-any` or `unknown`
- Based on host firewall rules only, not on cloud security groups, upstream firewalls or NAT
- [Rules and limits](docs/reference.md#inbound-allowance)

**Scope**

- Security agent state is a match against a [fixed product list](docs/reference.md#security-agent-state)
- Running services and public address detection are opt-in (public address detection may query the cloud metadata service)
- Packages inside container images are not collected

## Options

```sh
sudo bash rsbom_builder.sh -o web01.cdx.json
sudo bash rsbom_builder.sh -o srv.cdx.json --asset-id srv-01 --no-hostname --no-fingerprint --no-hardware
```

| Purpose | Linux | Windows |
|---|---|---|
| Output path | `-o`, `--output` | `-OutputFile` |
| Override recorded host name | `--env-name` | `-EnvName` |
| Asset ID | `--asset-id` | `-AssetId` |
| Omit host name | `--no-hostname` | `-NoHostname` |
| Omit machine fingerprint | `--no-fingerprint` | `-NoFingerprint` |
| Omit hardware details | `--no-hardware` | `-NoHardware` |
| Process name per port | Off by default (`--ports-process`) | On by default (`-NoProcessNames`) |

**More**

- [All options and environment variables](docs/reference.md#options)
- [Running on many hosts](docs/reference.md#running-on-many-hosts)
- [osquery pack and converter](docs/reference.md#osquery)
- [Tested platforms](docs/reference.md#tested-platforms) (containers and virtual machines, not production servers)

## Posture checks

[`posture/`](posture/README.md) contains standalone, read-only configuration checks, written with reference to the 2026 KISA guide for assessing technical vulnerabilities in critical information infrastructure.

**Scope**

- Linux U-01 to U-67, extended items X-01 to X-05
- Windows Server W-01 to W-64
- Windows 10 and 11 PC-01 to PC-18

**Behavior**

- Changes no host settings
- Opens no network connections of its own
- Reports `PASS`, `FAIL`, `MANUAL`, `NA` or `ERROR`
- Records unreadable items as `MANUAL`, never as `PASS`

**Reports**

- `opsbom-posture-report.zip` combines results from many hosts
- HTML report (Korean), CSV tables and CycloneDX 1.7 output

```sh
sudo bash posture/posture_check.sh -o /root/posture-H01 --asset-id H01
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File posture\posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

> A result is the output of an automated check of one host at one point in time, not a determination under any law, regulation or evaluation scheme. opsbom is not issued, reviewed or endorsed by KISA or any other authority ([NOTICE](NOTICE)).

**More**

- [Posture check guide](posture/README.md)
- [Use on an isolated network](docs/offline.md)

## Hexamind Platform integration (optional)

You can upload the collected file to [Hexamind Platform](https://roundbird.io/en/product/hexamind-ai) by RoundBird, which prioritizes vulnerabilities by operating environment. Upload is off by default and runs only when both the endpoint and the key are set.

```sh
HX_API_KEY_FILE=/etc/opsbom/key HX_ENDPOINT=https://<Hexamind endpoint> bash rsbom_builder.sh
```

See [Upload to Hexamind Platform](docs/reference.md#upload-to-hexamind-platform) for key file requirements, encryption details, and exit codes.

## Verifying a release

Files in each [release](https://github.com/roundbird-security/opsbom/releases)

- `.sig` signatures
- `SHA256SUMS`
- Public key `rsbom-dist-pubkey.pem`
- Rekor transparency log entry `rekor.json`

Key fingerprint (SHA-256 of the DER public key)

- `5c15c16abd3482d8a184f2fd26819092e21a0d143a55e9a4f79ad9c4e43600ae`

```sh
openssl pkey -pubin -in rsbom-dist-pubkey.pem -outform DER | openssl dgst -sha256   # must print the fingerprint above
openssl dgst -sha256 -verify rsbom-dist-pubkey.pem -signature <file>.sig <file>
```

## 한국어 요약

**opsbom**은 Linux·Windows 서버와 PC에 설치된 소프트웨어를 SBOM(CycloneDX 1.7)으로 수집하고 보안 설정을 점검하는 오픈소스 도구입니다.

- 설치된 패키지, 열린 포트, 호스트 방화벽 상태 수집
- 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026년판)를 참고한 자동 점검
- 한국어 보고서 생성, 폐쇄망 사용 지원

KISA나 그 밖의 기관이 검토하거나 보증한 도구가 아니며, 점검 결과는 법령이나 평가 제도에 따른 판정이 아닙니다.

[한국어 README](README.ko.md) · [점검 스크립트 안내](posture/README.ko.md) · [폐쇄망 사용](docs/offline.ko.md) · [참조 문서](docs/reference.ko.md)

## Contributing & security

- Issues and pull requests are welcome. Commits require a DCO sign-off ([CONTRIBUTING.md](CONTRIBUTING.md)).
- Report security vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

- Collectors, osquery converter and docs under the [Apache License 2.0](LICENSE)
- `posture/` under the [GNU AGPL v3](posture/LICENSE) (`AGPL-3.0-only`)
- `CODE_OF_CONDUCT.md` is Contributor Covenant 2.1 (CC BY 4.0)
- Guide attributions and license boundaries in [NOTICE](NOTICE)

---

<p align="center">
  Maintained by <a href="https://roundbird.io/en">RoundBird Inc.</a>
</p>
