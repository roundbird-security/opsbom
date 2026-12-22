<p align="center">
  <img src="docs/assets/opsbom-logo.svg" alt="opsbom" width="260">
</p>

<p align="center">
  <b>Linux·Windows 호스트용 운영 명세서(OBOM) 수집기와 서버 보안 설정 자동 점검 스크립트</b><br>
  수집기를 한 번 실행하면 설치된 패키지, 열린 포트, 호스트 방화벽 상태를<br>
  <a href="https://cyclonedx.org/">CycloneDX</a> 1.7 파일 하나로 기록합니다.
</p>

<p align="center">
  <img alt="CycloneDX 1.7" src="https://img.shields.io/badge/CycloneDX-1.7-0969da">
  <img alt="Linux and Windows" src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-24292f">
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-1a7f37">
  <img alt="Version" src="https://img.shields.io/badge/version-1.2.0-0969da">
</p>

<p align="center">
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#수집-항목">수집 항목</a> ·
  <a href="#옵션">옵션</a> ·
  <a href="#보안-설정-점검">보안 설정 점검</a> ·
  <a href="docs/reference.ko.md">참조 문서</a> ·
  <a href="README.md">English</a>
</p>

<p align="center">
  <img src="docs/assets/demo.svg" width="860"
       alt="opsbom 사용 3단계: 호스트 수집, 패키지 설치 여부 확인, 열린 포트별 바인드 범위와 인바운드 허용 여부 조회">
</p>

소프트웨어 명세서(SBOM)는 빌드에 포함된 구성요소를 기록하고, 운영 명세서(OBOM)는 호스트에서 실제로 동작하는 구성요소를 기록합니다. 취약점이 공개되면 OBOM으로 해당 패키지가 설치된 호스트와 그 호스트가 열고 있는 포트를 확인합니다.

- 상주 프로그램이 없습니다. 스크립트는 한 번 실행되어 파일 하나를 저장하고 종료하며, 호스트에 프로그램을 설치하지 않습니다.
- 기본 설정에서는 아무것도 전송하지 않습니다. 원격 측정(telemetry)과 기본 전송 주소가 없습니다.
- 산출물에 IP 주소가 없습니다. 호스트의 IP 주소와 기기 식별자 원문은 OBOM에 기록하지 않습니다.
- 읽지 못한 값은 `unknown` 또는 미측정으로 기록하며, `0`이나 빈 목록으로 기록하지 않습니다.
  보안 에이전트 동작 여부는 제품 이름을 대조한 결과이며, 이때 `false`의 뜻은 [참조 문서](docs/reference.ko.md#보안-에이전트-동작-여부)에 있습니다.

opsbom은 Hexamind Platform을 판매하는 라운드버드가 관리합니다. Hexamind Platform으로 전송하는 기능은 선택 사항이며, 기본 설정에서는 전송하지 않습니다.
수집기 파일 이름은 이전 이름인 `rsbom_builder`를 그대로 사용하며, `hexamind:obom:`은 산출물 속성의 네임스페이스입니다.

## 빠른 시작

**Linux.** 공개키 지문과 서명이 모두 일치할 때만 실행됩니다.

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

결과는 `opsbom.cdx.json`에 저장됩니다(1.2.0 이전은 `cdx.json`). `sudo`로 실행하면 파일 소유자는 root입니다. root 권한이 없으면 방화벽 값은 대부분 `unknown`으로 기록됩니다([상세](docs/reference.ko.md#linux-실행-권한)). Linux 수집기에는 jq가 필요하며, CentOS 7에서는 jq를 EPEL에서만 설치할 수 있습니다.

**Windows**(Windows PowerShell 5.1 또는 PowerShell 7, 관리자 권한 콘솔). 스크립트의 SHA-256 해시가 같은 릴리스의 `SHA256SUMS`와 일치할 때만 실행됩니다.

```powershell
$base = 'https://github.com/roundbird-security/opsbom/releases/latest/download'
Invoke-WebRequest "$base/rsbom_builder.ps1" -OutFile rsbom_builder.ps1
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$want = ((Select-String -Path SHA256SUMS -Pattern ' rsbom_builder\.ps1$').Line -split '\s+')[0]
if ((Get-FileHash rsbom_builder.ps1 -Algorithm SHA256).Hash -eq $want) {
    powershell -ExecutionPolicy Bypass -File .\rsbom_builder.ps1
} else { Write-Error 'SHA-256 mismatch: do not run this file' }
```

결과는 `opsbom.cdx.json`에 저장됩니다(1.2.0 이전은 `obom_windows.json`). Windows 절차는 해시만 확인하며 서명은 검증하지 않습니다. 서명까지 확인하는 방법은 [배포본 검증](#배포본-검증)에 있습니다.

결과는 `jq`로 조회합니다.

```sh
# 이 호스트에 설치된 OpenSSL 패키지와 빌드
jq -r '.components[] | select(.name | test("^(openssl|libssl)")) | .purl' opsbom.cdx.json

# 열린 포트, 바인드 범위, 인바운드 허용 여부(위 이미지의 표)
jq -r 'if .services == null then "ports=not-measured" else
  (["PORT", "PROCESS", "BIND", "INBOUND"], (.services[] | [(.["bom-ref"] | sub("^svc:"; "") | sub(":"; "/")),
  (if .name == "" then "-" else .name end),
  (.properties[] | select(.name == "hexamind:obom:bindScope") | .value),
  (.properties[] | select(.name == "hexamind:obom:allowance") | .value)]) | @tsv) end' opsbom.cdx.json | column -t
```

OpenSSL 라이브러리는 별도의 패키지 이름으로 배포됩니다. Ubuntu 24.04에서는 `libssl3t64`, Alpine에서는
`libssl3`, RHEL 계열에서는 `openssl-libs`입니다. `column`은 util-linux(Debian과 Ubuntu에서는
bsdextrautils)에 포함되어 있습니다. `column`이 없으면 `| column -t`를 제외하고 실행하며, 이때 결과는 탭으로
구분됩니다. 프로세스 이름은 `--ports-process`를 지정했을 때만 표시됩니다. `ports=not-measured`는
열린 포트를 읽지 못했다는 뜻이며, 예를 들어 `ss`와 `netstat`이 모두 설치되어 있지 않을 때 표시됩니다.

### 취약점 스캔

1.2.0 이상의 Linux 산출물은 취약점 스캐너가 그대로 읽습니다. 수집한 파일을 다른 컴퓨터로 옮겨 스캔할 수 있습니다.

```sh
grype sbom:opsbom.cdx.json      # Alpine은 --add-cpes-if-none 추가
trivy sbom opsbom.cdx.json      # Ubuntu, Debian, Alpine, Rocky Linux, RHEL, Oracle Linux
```

이 6종의 컨테이너 이미지로 시험했을 때 Trivy는 이미지를 직접 스캔한 결과와 같은 취약점을 OBOM에서 찾았고, grype는 직접 스캔 결과의 96% 이상을 찾았습니다. AlmaLinux와 Amazon Linux에서는 취약점이 있어도 Trivy가 운영체제 패키지의 취약점을 표시하지 않으며, 그 밖의 배포판은 측정하지 않았습니다. 이런 배포판에서는 grype를 사용해 주세요. Windows 산출물에서는 두 스캐너 모두 취약점을 찾지 못합니다. 건수, 버전, 한계는 [참조 문서](docs/reference.ko.md#다른-도구로-산출물-읽기)에 있습니다.

스크립트는 컨테이너와 가상 머신에서 시험했으며, 실제 운영 서버, 도메인 가입 서버, EDR이 동작하는 서버에서는 시험하지 않았습니다([시험한 플랫폼](docs/reference.ko.md#시험한-플랫폼)).

## 수집 항목

| 항목 | Linux | Windows |
|---|---|---|
| 운영체제 이름·버전, 커널 | `/etc/os-release`, `uname` | 레지스트리 |
| 설치된 패키지 | dpkg, rpm, apk, pacman, pip, npm(전역), gem | 레지스트리 Uninstall 키, Store 앱 |
| 열린 포트와 바인드 범위 | `ss` 또는 `netstat` | `Get-NetTCPConnection`, `Get-NetUDPEndpoint` |
| 포트별 인바운드 허용 여부 | iptables, nftables, ufw, firewalld | Windows 방화벽 규칙 |
| 방화벽·보안 에이전트 동작 여부 | 서비스, 프로세스 이름 | 방화벽 프로필, Defender, 서비스 |
| 마지막 패치 날짜 | 마지막 패키지 설치·업그레이드 날짜(dpkg 로그, rpm·apk 데이터베이스) | 설치된 핫픽스 |
| 하드웨어 | CPU, 마이크로코드, 펌웨어 | CPU, 마이크로코드, 펌웨어 |
| 기기 지문 | 고정 접두어를 붙인 `/etc/machine-id`의 SHA-256 | 고정 접두어를 붙인 `MachineGuid`의 SHA-256 |

실행 중 서비스와 공인 주소 보유 여부는 옵션으로 지정할 때만 수집합니다. 컨테이너 이미지 안의 패키지는 수집 범위가 아닙니다.

포트마다 인바운드 허용 여부를 `blocked`, `restricted`, `open-any`, `unknown` 중 하나로 기록합니다. 인바운드 허용 여부는 수집기가 읽은 호스트 방화벽 규칙만으로 판정한 값입니다. 클라우드 보안 그룹, 상위 방화벽, NAT는 반영하지 않으며, 수집기가 평가할 수 없는 규칙은 `unknown`으로 기록합니다. 보안 에이전트 동작 여부는 정해진 제품 이름 목록과 대조한 결과이며 설치된 제품의 목록이 아닙니다. 판정 규칙과 한계는 [참조 문서](docs/reference.ko.md#인바운드-허용-여부)에 있습니다.

산출물에는 호스트 구성 정보가 포함되어 있으므로 외부에 공개되지 않도록 관리해 주세요.

## 옵션

`--help`(Linux)와 `-Help`(Windows)는 명령줄 옵션을 출력하며 수집하지 않습니다. 알 수 없는 옵션을 지정하면 수집을 시작하지 않고 중단합니다.

```sh
sudo bash rsbom_builder.sh -o web01.json
sudo bash rsbom_builder.sh -o srv.json --asset-id srv-01 --no-hostname --no-fingerprint --no-hardware
```

| 용도 | Linux | Windows |
|---|---|---|
| 산출물 경로 | `-o`, `--output` | `-OutputFile` |
| 산출물에 기록할 호스트 이름 | `--env-name` | `-EnvName` |
| 자산 ID | `--asset-id` | `-AssetId` |
| 호스트 이름을 기록하지 않음 | `--no-hostname` | `-NoHostname` |
| 기기 지문을 기록하지 않음 | `--no-fingerprint` | `-NoFingerprint` |
| 하드웨어 정보를 기록하지 않음 | `--no-hardware` | `-NoHardware` |
| 포트를 사용하는 프로세스 이름 | 기본 미기록. `--ports-process`로 기록 | 기본 기록. `-NoProcessNames`로 제외 |

운영체제 버전, 커널 버전, 패키지, 포트, 방화벽 상태, 마지막 패치 날짜는 기록에서 제외할 수 없습니다. 각 값은 호스트에서 읽을 수 있을 때 기록합니다. 전체 옵션과 환경변수, 종료 코드는 [참조 문서](docs/reference.ko.md#옵션)에 있습니다. 여러 호스트에서 실행하는 방법은 [여러 호스트에서 실행](docs/reference.ko.md#여러-호스트에서-실행)에 있습니다.

osquery를 운영하는 호스트에서는 수집기 대신 `obom/`의 팩과 변환기를 사용할 수 있습니다([참조 문서](docs/reference.ko.md#osquery)).

## 보안 설정 점검

`posture/`는 수집기와 분리된 읽기 전용 설정 점검 도구이며, Linux, Windows Server, Windows 10·11을 대상으로 합니다. KISA 상세가이드를 참고한 자동 점검 스크립트이며, 참고한 가이드는 과학기술정보통신부와 한국인터넷진흥원(KISA)의 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 2026년판입니다. Linux는 U-01 ~ U-67과 확장 항목 X-01 ~ X-05, Windows Server는 W-01 ~ W-64, Windows 10·11은 PC-01 ~ PC-18을 점검합니다. 수집기 없이 동작하고, 스크립트가 직접 여는 네트워크 연결이 없으며, 결과를 호스트의 디렉터리에 기록합니다. 점검 스크립트 2개는 릴리스에 서명과 함께 게시되고, 보고서 도구와 카탈로그는 릴리스 태그의 소스 압축 파일과 저장소 복제본에 들어 있습니다.

다음은 저장소를 복제한 경우의 실행 예입니다. 릴리스에서 스크립트만 내려받아 검증하고 실행하는 방법과 실행 위치 조건은 [점검 스크립트 안내](posture/README.ko.md#내려받기와-검증)에 있습니다.

```sh
sudo bash posture/posture_check.sh -o /root/posture-H01 --asset-id H01
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File posture\posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

- 상태 값은 `PASS`, `FAIL`, `MANUAL`, `NA`, `ERROR`입니다. 읽지 못했거나 판단할 수 없는 항목은 `PASS`가 아니라 `MANUAL`입니다.
- 점검 결과는 OBOM보다 자세합니다. 계정과 그룹 이름, 파일 경로, 공유 이름을 기록합니다. IP 주소는 기본으로 마스킹하며, `--asset-id`와 함께 `--mask-hostname`(`-MaskHostname`)을 지정하면 호스트 이름도 마스킹합니다.
- 점검 결과는 한 시점에 한 호스트를 자동으로 점검한 결과입니다. 법령, 규정, 평가 제도에 따른 판정이 아니며, opsbom은 KISA나 그 밖의 기관이 발행, 검토, 보증한 것이 아닙니다([NOTICE](NOTICE)).

점검 항목, 옵션, 결과에 기록되는 내용, 보고서 도구, 알려진 한계는 [점검 스크립트 안내](posture/README.ko.md)에 있습니다. 시험 방법과 항목 추가 방법은 [posture/README.md](posture/README.md)(영문)에 있습니다.

## Hexamind Platform으로 결과 보내기

전송은 선택 사항입니다. 전송 주소와 수집용 자격증명을 지정하면 수집기가 OBOM을 라운드버드의 [Hexamind Platform](https://roundbird.io/product/hexamind-ai)으로 전송하고, Hexamind Platform은 이를 호스트가 속한 운영환경의 취약점 조치 우선순위 평가에 사용합니다.

```sh
HX_API_KEY_FILE=/etc/opsbom/key HX_ENDPOINT=https://<Hexamind 주소> bash rsbom_builder.sh
```

키 파일에는 수집용 자격증명만 기록합니다. 키 파일은 root 또는 수집기를 실행하는 사용자가 소유한 일반 파일이어야 하며, 그룹과 다른 사용자에게 쓰기 권한이 없어야 합니다(예: 권한 600). 명령줄에 입력한 키는 셸 기록에 남습니다. 전송 주소와 키가 모두 지정됐을 때만 전송합니다. 호스트 이름, 기기 지문, 자산 ID가 모두 없는 결과는 전송하지 않습니다. 전송 설정과 종료 코드는 [참조 문서](docs/reference.ko.md#hexamind-platform으로-전송)에 있습니다.

## 배포본 검증

[릴리스](https://github.com/roundbird-security/opsbom/releases)마다 파일과 함께 `.sig` 서명, `SHA256SUMS`, 공개키, Rekor 투명성 로그 기록(`rekor.json`)을 제공합니다. 공개키 지문(DER 공개키의 SHA-256)은 `5c15c16abd3482d8a184f2fd26819092e21a0d143a55e9a4f79ad9c4e43600ae`입니다.

```sh
openssl pkey -pubin -in rsbom-dist-pubkey.pem -outform DER | openssl dgst -sha256   # 위 지문이 출력돼야 합니다
openssl dgst -sha256 -verify rsbom-dist-pubkey.pem -signature <파일>.sig <파일>
```

## 기여와 보안 신고

[이슈](https://github.com/roundbird-security/opsbom/issues)와 풀 리퀘스트를 받습니다. 커밋에는 DCO 서명(sign-off)이 필요합니다([CONTRIBUTING.md](CONTRIBUTING.md)). 취약점은 [SECURITY.md](SECURITY.md)에 안내된 방법으로 비공개 신고해 주세요. 이슈와 풀 리퀘스트에는 [행동 강령](CODE_OF_CONDUCT.md)이 적용됩니다.

## 라이선스

opsbom은 [Apache License 2.0](LICENSE)으로 배포합니다. 다음 두 가지는 예외입니다.

- `posture/`(점검 스크립트와 그 원천 파일, 점검 묶음, 도구, 시험)는 GNU Affero General Public License 3판(`AGPL-3.0-only`, [posture/LICENSE](posture/LICENSE))으로 배포합니다.
- `CODE_OF_CONDUCT.md`는 Contributor Covenant 2.1 원문이며 CC BY 4.0을 따릅니다.

수집기(`rsbom_builder.sh`, `rsbom_builder.ps1`)와 OBOM 변환기(`obom/`)는 Apache License 2.0으로 배포합니다. 설정 점검이 참고한 가이드의 출처와 라이선스가 적용되지 않는 범위는 [NOTICE](NOTICE)에 있습니다.

---

<p align="center">
  opsbom은 <a href="https://roundbird.io">주식회사 라운드버드</a>가 개발합니다
</p>
