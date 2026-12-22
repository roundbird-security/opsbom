<p align="center">
  <a href="README.md">English</a> · <b>한국어</b>
</p>

<p align="center">
  <img src="docs/assets/opsbom-logo.svg" alt="opsbom" width="260">
</p>

<p align="center">
  <b>Linux·Windows 서버·PC용 SBOM 수집 및 보안 설정 점검 도구</b><br>
  상주 에이전트 없이 스크립트를 한 번 실행해 설치된 패키지, 열린 포트, 호스트 방화벽 상태를<br>
  <a href="https://cyclonedx.org/">CycloneDX</a> 1.7 SBOM(OBOM)으로 기록하고, 보안 설정을 읽기 전용으로 점검합니다.
</p>

<p align="center">
  <img alt="CycloneDX 1.7" src="https://img.shields.io/badge/CycloneDX-1.7-0969da">
  <img alt="Linux and Windows" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-24292f">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-1a7f37">
  <img alt="Version" src="https://img.shields.io/badge/version-1.2.1-0969da">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0%20%7C%20AGPL--3.0-555">
</p>

<p align="center">
  <a href="#특징">특징</a> ·
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#수집-항목">수집 항목</a> ·
  <a href="#주요-옵션">주요 옵션</a> ·
  <a href="#보안-설정-점검">보안 설정 점검</a> ·
  <a href="docs/offline.ko.md">폐쇄망 사용</a> ·
  <a href="docs/reference.ko.md">참조 문서</a>
</p>

<p align="center">
  <img src="docs/assets/demo.svg" width="860"
       alt="opsbom 실행 예시: 호스트 SBOM 수집, 패키지 설치 여부 조회, 열린 포트별 바인드 범위와 인바운드 허용 여부 확인">
</p>

---

**opsbom**은 서버와 PC에 설치된 소프트웨어를 SBOM(소프트웨어 자재명세서)으로 기록하는 오픈소스 도구입니다. 취약점이 공개되면 수집한 SBOM에서 해당 패키지가 설치된 호스트를 찾고, 그 호스트의 열린 포트와 호스트 방화벽의 허용 여부를 조회할 수 있습니다. CycloneDX 표준에서는 운영 환경을 기록한 명세서를 OBOM(Operations Bill of Materials)이라고 합니다.

## 특징

- 에이전트를 설치하지 않고 한 번 실행하는 단일 스크립트
- 원격 측정(telemetry)과 기본 전송 서버 없음
- 호스트 IP 주소와 기기 식별자 원문은 기록하지 않음
- 읽지 못한 값은 `0`이나 빈 목록 대신 `unknown` 또는 미측정으로 기록

## 빠른 시작

### Linux

공개키 지문과 서명이 모두 일치할 때만 실행됩니다.

`jq`가 필요하며, 방화벽 규칙을 모두 읽으려면 [root 권한](docs/reference.ko.md#linux-실행-권한)으로 실행해야 합니다.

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

SHA-256 해시가 `SHA256SUMS`와 일치할 때만 실행됩니다.

관리자 권한 PowerShell(5.1 또는 7)에서 실행합니다. 이 명령은 서명을 검증하지 않으며, 서명은 [배포본 검증](#배포본-검증)의 명령으로 검증합니다.

```powershell
$base = 'https://github.com/roundbird-security/opsbom/releases/latest/download'
Invoke-WebRequest "$base/rsbom_builder.ps1" -OutFile rsbom_builder.ps1
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$want = ((Select-String -Path SHA256SUMS -Pattern ' rsbom_builder\.ps1$').Line -split '\s+')[0]
if ((Get-FileHash rsbom_builder.ps1 -Algorithm SHA256).Hash -eq $want) {
    powershell -ExecutionPolicy Bypass -File .\rsbom_builder.ps1
} else { Write-Error 'SHA-256 mismatch: do not run this file' }
```

### 출력 파일

현재 디렉터리에 `opsbom.cdx.json`(CycloneDX 1.7 JSON)이 생성됩니다. 1.2.0 이전 버전의 파일 이름은 Linux `cdx.json`, Windows `obom_windows.json`입니다.

SBOM에는 호스트 구성 정보가 포함되어 있으므로 외부에 공개되지 않도록 관리해야 합니다.

### 결과 조회

```sh
# 설치된 OpenSSL 패키지와 PURL 조회
jq -r '.components[] | select(.name | test("^(openssl|libssl)")) | .purl' opsbom.cdx.json

# 열린 포트, 바인드 범위, 인바운드 허용 여부 조회 (프로세스 이름은 --ports-process 지정 시 표시)
jq -r 'if .services == null then "ports=not-measured" else
  (["PORT", "PROCESS", "BIND", "INBOUND"], (.services[] | [(.["bom-ref"] | sub("^svc:"; "") | sub(":"; "/")),
  (if .name == "" then "-" else .name end),
  (.properties[] | select(.name == "hexamind:obom:bindScope") | .value),
  (.properties[] | select(.name == "hexamind:obom:allowance") | .value)]) | @tsv) end' opsbom.cdx.json | column -t
```

`column` 명령이 없으면 `| column -t`를 빼고 실행합니다.

### 취약점 스캔

opsbom 1.2.0 이상으로 Linux에서 수집한 SBOM은 변환 없이 취약점 스캐너로 스캔할 수 있습니다. 폐쇄망에서 수집한 파일은 분석용 PC로 옮겨 스캔합니다.

```sh
grype sbom:opsbom.cdx.json      # Alpine은 --add-cpes-if-none 추가
trivy sbom opsbom.cdx.json      # Ubuntu, Debian, Alpine, Rocky Linux, RHEL, Oracle Linux
```

AlmaLinux와 Amazon Linux에서는 `grype`를 사용합니다. Trivy는 이 두 배포판의 OS 패키지 취약점을 표시하지 않습니다. Windows에서 수집한 SBOM은 두 스캐너 모두 취약점을 찾지 못합니다.

배포판별 비교 결과는 [참조 문서](docs/reference.ko.md#다른-도구로-sbom-읽기)에 있습니다.

## 수집 항목

| 항목 | Linux | Windows |
|---|---|---|
| OS 버전·커널 | `/etc/os-release`, `uname` | 레지스트리 |
| 설치된 패키지 | dpkg, rpm, apk, pacman, pip, npm(전역), gem | 레지스트리 Uninstall 키, Store 앱 |
| 열린 포트·바인드 범위 | `ss` 또는 `netstat` | `Get-NetTCPConnection`, `Get-NetUDPEndpoint` |
| 포트별 인바운드 허용 여부 | iptables, nftables, ufw, firewalld | Windows 방화벽 규칙 |
| 방화벽·보안 에이전트 상태 | 서비스, 프로세스 이름 | 방화벽 프로필, Defender, 서비스 |
| 마지막 패치 날짜 | 패키지 설치·업그레이드 기록(dpkg·rpm·apk) | 설치된 핫픽스 |
| 하드웨어 | CPU, 마이크로코드, 펌웨어 | CPU, 마이크로코드, 펌웨어 |
| 기기 지문 | `/etc/machine-id` 기반 SHA-256 | `MachineGuid` 기반 SHA-256 |

**인바운드 허용 여부**

- `blocked`, `restricted`, `open-any`, `unknown` 중 하나로 기록
- 호스트 방화벽 규칙만 반영(클라우드 보안 그룹, 상위 방화벽, NAT 제외)

판정 규칙과 한계는 [참조 문서](docs/reference.ko.md#인바운드-허용-여부)에 있습니다.

**수집 범위**

- 보안 에이전트 상태는 [정해진 제품 목록](docs/reference.ko.md#보안-에이전트-동작-여부)과 대조한 결과
- 실행 중 서비스와 공인 IP 보유 여부는 옵션을 지정할 때만 수집
- 컨테이너 이미지 내부 패키지는 제외

## 주요 옵션

```sh
sudo bash rsbom_builder.sh -o web01.cdx.json
sudo bash rsbom_builder.sh -o srv.cdx.json --asset-id srv-01 --no-hostname --no-fingerprint --no-hardware
```

| 용도 | Linux | Windows |
|---|---|---|
| 출력 파일 경로 | `-o`, `--output` | `-OutputFile` |
| 호스트 표시 이름 (호스트 이름에 IP 주소가 있을 때 지정) | `--env-name` | `-EnvName` |
| 자산 ID | `--asset-id` | `-AssetId` |
| 호스트 이름 제외 | `--no-hostname` | `-NoHostname` |
| 기기 지문 제외 | `--no-fingerprint` | `-NoFingerprint` |
| 하드웨어 정보 제외 | `--no-hardware` | `-NoHardware` |
| 포트별 프로세스 이름 | 기본으로 기록하지 않음 (`--ports-process`로 기록) | 기본으로 기록 (`-NoProcessNames`로 제외) |

**관련 문서**

- [전체 옵션, 환경변수](docs/reference.ko.md#옵션)
- [여러 호스트에서 실행](docs/reference.ko.md#여러-호스트에서-실행)
- [osquery 연동](docs/reference.ko.md#osquery)
- [테스트한 플랫폼](docs/reference.ko.md#테스트한-플랫폼)

컨테이너와 가상 머신에서 테스트했으며, 실제 운영 서버에서는 테스트하지 않았습니다.

## 보안 설정 점검

[`posture/`](posture/README.ko.md)는 SBOM 수집기와 독립적으로 동작하는 읽기 전용 점검 스크립트입니다. 과학기술정보통신부와 한국인터넷진흥원(KISA)의 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026년판)를 참고한 자동 점검을 제공합니다.

**점검 범위**

- Linux U-01 ~ U-67, 확장 항목 X-01 ~ X-05
- Windows Server W-01 ~ W-64
- Windows 10, 11 PC-01 ~ PC-18

**동작**

- 호스트 설정을 변경하지 않음
- 스크립트가 직접 여는 네트워크 연결 없음
- 판정 상태는 `PASS`, `FAIL`, `MANUAL`, `NA`, `ERROR`
- 읽지 못한 항목은 `PASS`가 아닌 `MANUAL`로 기록

**보고서**

- `opsbom-posture-report.zip`으로 여러 호스트의 결과 취합
- 한국어 HTML 보고서, CSV, CycloneDX 1.7 파일 생성

```sh
# Linux (저장소 복제 기준, 릴리스 단독 실행은 posture/README.ko.md 참고)
sudo bash posture/posture_check.sh -o /root/posture-H01 --asset-id H01
```

```powershell
# Windows (관리자 권한 PowerShell)
powershell -NoProfile -ExecutionPolicy Bypass -File posture\posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

> 점검 결과는 한 시점에 한 호스트를 자동으로 점검한 결과이며 법령, 규정, 평가 제도에 따른 판정이 아닙니다. opsbom은 KISA나 그 밖의 기관이 발행, 검토, 보증한 도구가 아닙니다([NOTICE](NOTICE)).

**관련 문서**

- [점검 스크립트 안내](posture/README.ko.md)
- [폐쇄망 사용](docs/offline.ko.md)

## Hexamind Platform 연동 (선택)

수집한 SBOM을 라운드버드의 [Hexamind Platform](https://roundbird.io/product/hexamind-ai)으로 전송하면 운영환경을 반영한 취약점 조치 우선순위를 확인할 수 있습니다. 전송 주소와 수집 키를 모두 설정한 경우에만 전송합니다.

```sh
HX_API_KEY_FILE=/etc/opsbom/key HX_ENDPOINT=https://<Hexamind 주소> bash rsbom_builder.sh
```

키 파일 권한과 종료 코드는 [참조 문서](docs/reference.ko.md#hexamind-platform으로-전송)에 있습니다.

## 배포본 검증

[릴리스](https://github.com/roundbird-security/opsbom/releases)에는 다음 검증 파일이 포함됩니다.

- `.sig` 서명
- `SHA256SUMS`
- 공개키 `rsbom-dist-pubkey.pem`
- Rekor 투명성 로그 기록 `rekor.json`

공개키 지문(DER 공개키의 SHA-256)은 다음과 같습니다.

- `5c15c16abd3482d8a184f2fd26819092e21a0d143a55e9a4f79ad9c4e43600ae`

```sh
openssl pkey -pubin -in rsbom-dist-pubkey.pem -outform DER | openssl dgst -sha256   # 위 지문이 출력돼야 합니다
openssl dgst -sha256 -verify rsbom-dist-pubkey.pem -signature <파일>.sig <파일>
```

## 기여와 보안 신고

이슈와 풀 리퀘스트를 환영합니다. 커밋에는 DCO 서명(sign-off)이 필요합니다.

- [기여 방법](CONTRIBUTING.md)
- [보안 취약점 비공개 신고](SECURITY.md)
- [행동 강령](CODE_OF_CONDUCT.md)

## 라이선스

- 수집기, osquery 변환기, 문서는 [Apache License 2.0](LICENSE)
- `posture/`는 [GNU AGPL v3](posture/LICENSE)(`AGPL-3.0-only`)
- `CODE_OF_CONDUCT.md`는 Contributor Covenant 2.1(CC BY 4.0)

참고 가이드와 출처 고지는 [NOTICE](NOTICE)에서 확인할 수 있습니다.

---

<p align="center">
  Maintained by <a href="https://roundbird.io">RoundBird Inc.</a>
</p>
