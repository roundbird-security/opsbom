# opsbom posture: 서버 보안 설정 자동 점검 스크립트

Linux와 Windows 서버의 보안 설정을 읽기 전용으로 점검하고, 여러 서버의 결과를 하나의 보고서로 모으는 도구입니다. [English](README.md)

> **고지.** KISA 상세가이드를 참고한 자동 점검 스크립트입니다. 참고한 가이드는 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(과학기술정보통신부·한국인터넷진흥원, 2026년판)이며, 이 문서에서는 KISA 상세가이드로 표기합니다. opsbom posture는 KISA나 그 밖의 기관이 발행, 검토, 보증한 것이 아닙니다. 점검 결과는 한 시점에 한 호스트를 자동으로 점검한 결과이며, 법령, 규정, 평가 제도에 따른 판정이 아닙니다. 모든 항목이 `PASS`여도 스크립트가 읽은 설정이 판정 기준과 일치한다는 뜻일 뿐이며, 그 밖의 보안 상태를 보장하지 않습니다.

| 파일 | 역할 | 기록 위치 |
|---|---|---|
| `posture_check.sh` | Linux 호스트 1대를 점검해 `results.json`을 저장 | 지정한 결과 디렉터리 |
| `posture_check.ps1` | Windows 호스트 1대를 점검해 `results.json`을 저장(같은 형식) | 지정한 결과 디렉터리 |
| `posture_report.py` | 여러 호스트의 결과를 HTML, CSV, CycloneDX로 취합. 실행하는 현재 디렉터리와 무관하며, 이 파일과 같은 디렉터리에 `catalog/`가 있어야 합니다 | 지정한 출력 디렉터리 |
| `catalog/` | 점검 항목 목록, 통제 목록, 조치 위험도 규칙(`catalog/README.md`) | |
| `schema/posture-result.schema.json` | `results.json`의 형식 정의 | |

- **통제**: 여러 운영체제의 점검 항목을 공통 주제로 묶은 분류입니다(예: 비밀번호 정책, 계정 잠금).
- **조치 위험도**: 해당 항목을 조치(설정 변경)할 때 운영 중인 서비스에 영향을 줄 가능성입니다(`low`, `medium`, `high`). 취약점의 위험도가 아닙니다. 판정 규칙은 `catalog/README.md`에 있습니다.

현재 판은 설정을 읽고 보고하는 기능만 제공합니다. 호스트의 설정을 변경하는 도구는 포함하지 않습니다. 같은 저장소의 운영 명세서 수집기(`rsbom_builder.sh`, `rsbom_builder.ps1`, [상위 README](../README.ko.md) 참고)와는 별개이며, 수집기가 점검 스크립트를 호출하지 않습니다.

## 점검 항목

| 대상 | 항목 | 비고 |
|---|---|---|
| Linux | U-01 ~ U-67 | KISA 상세가이드의 「Unix 서버」 항목을 Linux에 적용. 계정 관리, 파일 및 디렉터리 관리, 서비스 관리, 패치 관리, 로그 관리, 보안 관리 |
| Linux 확장 항목 | X-01 ~ X-05 | 컨테이너 런타임 그룹과 API, SSH 비밀번호 로그인, 자격증명 파일 권한, 모든 인터페이스에서 수신하는 서비스 |
| Windows Server | W-01 ~ W-64 | |
| Windows 10, 11 | PC-01 ~ PC-18 | |

- **대상 운영체제**: Linux와 Windows만 대상입니다. AIX, HP-UX, Solaris 같은 다른 Unix에서는 시험하지 않았습니다.
- **항목의 출처**: U, W, PC 항목은 KISA 상세가이드 2026년판을 참고해 작성했습니다. 항목 코드, 항목 이름, 중요도(상, 중, 하)는 가이드를 따릅니다. 점검 로직과 판정 기준 문구는 opsbom의 개발사인 주식회사 라운드버드가 작성했으며 가이드의 문구가 아닙니다. X 항목은 가이드에 없는 확장 항목입니다.
- **Windows 항목 선택**: 운영체제 제품 유형에 따라 서버 항목 또는 PC 항목을 자동으로 선택합니다.
- **읽지 못한 값은 `PASS`로 판정하지 않습니다.** 읽지 못했거나 자동으로 판단할 수 없는 항목은 `MANUAL`입니다.
- **호스트 서비스만 대상입니다(Linux).** 호스트에서 실행 중인 컨테이너 안의 프로세스는 점검 대상에 포함하지 않습니다.

## 내려받기와 검증

점검 스크립트는 파일 하나로 동작합니다. 점검 항목 목록이 스크립트 안에 들어 있어 `catalog/` 디렉터리가 필요하지 않습니다. 두 스크립트는 [릴리스](https://github.com/roundbird-security/opsbom/releases)에 서명과 함께 게시됩니다.

**Linux.** root 셸에서 진행합니다. 공개키 지문과 서명이 모두 일치할 때만 실행됩니다.

```sh
sudo -i
cd /root
BASE=https://github.com/roundbird-security/opsbom/releases/latest/download
curl -fsSLO $BASE/posture_check.sh
curl -fsSLO $BASE/posture_check.sh.sig
curl -fsSLO $BASE/rsbom-dist-pubkey.pem
[ "$(openssl pkey -pubin -in rsbom-dist-pubkey.pem -outform DER | openssl dgst -sha256 | awk '{print $NF}')" = \
  5c15c16abd3482d8a184f2fd26819092e21a0d143a55e9a4f79ad9c4e43600ae ] \
  && openssl dgst -sha256 -verify rsbom-dist-pubkey.pem -signature posture_check.sh.sig posture_check.sh \
  && bash posture_check.sh -o /root/posture-H01 --asset-id H01
```

**Windows**(관리자 권한 PowerShell 콘솔). 스크립트의 SHA-256 해시가 같은 릴리스의 `SHA256SUMS`와 일치할 때만 실행됩니다. Windows 절차는 해시만 확인하며 서명은 검증하지 않습니다. 서명까지 확인하려면 OpenSSL이 설치된 환경에서 Linux 절차의 검증 명령을 `posture_check.ps1`에 적용합니다.

```powershell
$base = 'https://github.com/roundbird-security/opsbom/releases/latest/download'
Invoke-WebRequest "$base/posture_check.ps1" -OutFile posture_check.ps1
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$want = ((Select-String -Path SHA256SUMS -Pattern ' posture_check\.ps1$').Line -split '\s+')[0]
if ((Get-FileHash posture_check.ps1 -Algorithm SHA256).Hash -eq $want) {
    powershell -NoProfile -ExecutionPolicy Bypass -File .\posture_check.ps1 -o C:\posture-H01 -AssetId H01
} else { Write-Error 'SHA-256 mismatch: do not run this file' }
```

보고서 도구(`posture_report.py`)와 `catalog/`는 릴리스 태그의 소스 압축 파일이나 저장소 복제본에 들어 있습니다.

## 호스트에서의 동작

- 결과 디렉터리 안에만 파일을 기록합니다. 결과 디렉터리의 상위 디렉터리는 미리 존재해야 합니다.
- 패키지, 서비스, 설정을 설치, 시작, 중지, 변경하는 명령을 실행하지 않습니다. Linux에서는 패키지 관리자를 모의 실행으로만 호출하고, 방화벽 규칙은 커널 모듈이 이미 로드돼 있을 때만 읽습니다.
- 스크립트가 직접 여는 네트워크 연결이 없습니다. 다만 다음 경우에는 운영체제가 네트워크에 접근합니다.
  - Windows 도메인 가입 호스트에서 SID를 이름으로 변환할 때, 네트워크 공유 경로를 읽을 때
  - Linux에서 SSSD, LDAP 같은 이름 서비스를 조회할 때, 자동 마운트되는 홈 디렉터리를 확인할 때
- 가장 낮은 CPU 우선순위로 실행합니다(Linux는 입출력 우선순위도 가장 낮게 요청).
- **시험으로 확인한 범위**: Linux 이미지 6종의 컨테이너에서 결과 디렉터리 밖의 변경이 없음을 확인했습니다. Windows 가상 머신에서는 점검 전후의 보안 설정 요약이 같고, NTFS 변경 기록에 결과 디렉터리 밖의 쓰기가 없음을 확인했습니다(Windows와 PowerShell이 스스로 기록하는 캐시와 이벤트 로그는 제외). 실제 운영 서버는 시험 환경보다 변수가 많습니다.

## 결과에 기록되는 내용

점검 결과 파일(`results.json`, `results.csv`, `summary.txt`)과 이를 취합한 보고서 파일(`report.html`, `matrix.csv`, `findings.csv`, `posture.cdx.json`)에는 호스트의 구성 정보가 들어 있으므로 모두 민감 정보로 취급해 주세요.

| 기록함 | 기록하지 않음 |
|---|---|
| 호스트 이름(또는 `--asset-id`), 운영체제 이름과 버전, 커널 | IP 주소(`<ipv4>`, `<ipv6>`로 대체. `--keep-addresses`를 지정하면 유지) |
| 계정과 그룹 이름, 그룹 구성원, 마지막 로그인 | 비밀번호 해시(해시 알고리즘별 개수만 기록) |
| 파일 경로와 권한, 소유자, 그룹 | 개인키와 자격증명 파일의 내용(권한과 소유자만 기록) |
| NFS 공유 설정, 공유 이름과 경로, NTP 서버 이름 | SNMP 커뮤니티 문자열(개수와 기본 이름 사용 여부만 기록) |
| 수신 포트와 그 포트를 사용하는 프로세스 이름 | 프로세스의 명령줄 인자 |
| 예약 작업과 시작 프로그램의 이름(Windows) | 예약 작업의 인자, 저장된 자동 로그온 비밀번호, 로그온 배너 문구(Windows) |

- **증적**: 항목마다 판정 근거로 기록하는 설정 원문입니다(예: 설정 파일의 해당 줄, 파일 권한).
- `--asset-id`는 결과에서 호스트를 식별하는 값을 호스트 이름 대신 지정한 ID로 기록합니다. 증적 안에 나타나는 호스트 이름까지 `<host>`로 대체하려면 `--mask-hostname`(Windows는 `-MaskHostname`)을 `--asset-id`와 함께 지정합니다.

## Linux에서 실행

```sh
sudo bash posture_check.sh -o /root/posture-H01 --asset-id H01
```

스크립트는 항목마다 자기 자신을 새 프로세스로 다시 실행합니다. 실행 중에 다른 사용자가 파일을 바꾸지 못하도록, 스크립트 파일을 root에게만 쓰기 권한이 있는 디렉터리(예: `/root`)에 두고 실행해 주세요.

| 옵션 | 의미 |
|---|---|
| `-o DIR`, `--out DIR` | 결과 디렉터리. 존재하지 않아야 하며 상위 디렉터리는 존재해야 합니다. root로 실행할 때는 다른 사용자에게 쓰기 권한이 있는 상위 디렉터리를 거부합니다 |
| `--asset-id ID` | 호스트 이름 대신 기록할 자산 ID(`[A-Za-z0-9._-]`, 64자 이하) |
| `--severity H,M,L` | 지정한 중요도(가이드의 상, 중, 하)의 항목만 점검 |
| `--risk low,medium,high` | 조치 위험도가 지정한 값인 항목만 점검 |
| `--only IDS`, `--skip IDS` | 점검하거나 제외할 항목 ID(쉼표로 구분) |
| `--full` | U-15, U-23, U-25가 모든 로컬 파일시스템을 검사(기본은 시스템 디렉터리만. 검사한 범위는 해당 항목의 증적에 기록) |
| `--keep-addresses` | 증적의 IP 주소를 유지 |
| `--mask-hostname` | 증적의 호스트 이름을 `<host>`로 대체(`--asset-id` 필요) |
| `--timeout SEC` | 항목별 제한 시간(기본 120초, 파일시스템 검사는 5배). 제한 시간을 넘긴 항목은 `MANUAL` |
| `--list`, `--version` | 선택된 항목 목록 출력, 버전 출력 |

종료 코드는 `0`(완료. 점검 결과와 무관), `2`(사용법 오류), `3`(결과 기록 오류)입니다. 점검 결과는 종료 코드가 아니라 `results.json`에서 확인합니다. root 권한이 없어도 실행은 완료되며, root가 필요한 항목은 `MANUAL`로 기록됩니다.

결과 디렉터리(권한 700, 파일 600)에는 다음 파일이 생성됩니다.

| 파일 | 내용 |
|---|---|
| `results.json` | 점검 결과(`opsbom-posture/1` 형식) |
| `results.csv` | 항목별 한 행 |
| `summary.txt` | 상태별 개수, `FAIL` 항목(중요도 상부터), 문서 첫머리의 고지와 같은 문구 |
| `stderr.log` | 항목이 표준 오류로 출력한 내용이 있을 때만 생성 |

상태 값은 다섯 가지입니다.

| 상태 | 의미 |
|---|---|
| `PASS` | 설정이 판정 기준과 일치 |
| `FAIL` | 설정이 판정 기준과 불일치 |
| `MANUAL` | 담당자가 직접 확인해야 하는 경우(가이드에서 담당자가 판단하도록 한 항목, 값을 읽지 못함, root 권한 부족, 제한 시간 초과) |
| `NA` | 해당 서비스를 사용하지 않음 |
| `ERROR` | 항목의 점검 실행이 비정상 종료 |

## Windows에서 실행

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

- Windows PowerShell 5.1에서 실행합니다. Windows Server 2016 이상과 Windows 10, 11에는 5.1이 기본으로 들어 있어 추가 설치가 필요하지 않습니다. 그 이전 버전의 Windows에서는 시험하지 않았습니다.
- 관리자 권한 콘솔에서 실행해야 전체 결과를 얻습니다. 일반 사용자로 실행해도 완료되며, 관리자 권한이 필요한 항목은 `MANUAL`로 기록됩니다.
- 결과 디렉터리 옵션은 `-OutputDir DIR`이고 `-o DIR`로 줄여 지정합니다. 나머지 옵션은 Linux와 같은 뜻이며 이름만 다릅니다(`-AssetId`, `-Severity`, `-Risk`, `-Only`, `-Skip`, `-Full`, `-KeepAddresses`, `-MaskHostname`, `-Timeout`, `-List`, `-Version`). `-Baseline auto|server|pc`로 서버 항목과 PC 항목을 직접 선택합니다.
- 생성되는 파일, 상태 값, 종료 코드는 Linux와 같습니다. 결과 디렉터리에는 SYSTEM, Administrators, 스크립트를 실행한 사용자만 접근 권한이 있습니다.

## 여러 서버의 결과를 보고서로 취합

1. 각 서버의 결과 디렉터리를 보고서를 생성할 컴퓨터의 한 디렉터리 아래로 복사합니다(예: `results/H01/`, `results/H02/`). Linux의 결과 파일은 root만 읽을 수 있으므로 root 권한으로 복사합니다.
2. 보고서 도구를 실행합니다. `-o report`는 출력 디렉터리이며 그 안에 보고서 파일이 생성됩니다.

```sh
python3 posture_report.py results/ -o report --title "서버 점검" --cdx
```

지정한 경로 아래의 `results.json`을 모두 읽어 `report.html`(한국어, 단일 파일), `matrix.csv`, `findings.csv`를 생성합니다. `--cdx`를 지정하면 CycloneDX 1.7 형식의 `posture.cdx.json`도 생성합니다. 보고서 도구는 자산 ID(지정하지 않았으면 호스트 이름)로 호스트를 구분하고, 같은 ID의 결과가 여럿이면 가장 최근 결과만 사용합니다. 이름이 같은 서버의 결과가 합쳐지지 않도록 서버마다 고유한 `--asset-id`를 지정해 주세요. Python 3 표준 라이브러리만 사용합니다.

## 요구 사항

| 스크립트 | 필요 |
|---|---|
| `posture_check.sh` | bash 4.2 이상, coreutils, grep, sed, awk, find. jq와 Python은 필요하지 않습니다 |
| `posture_check.ps1` | Windows PowerShell 5.1(64비트 Windows에서는 64비트 PowerShell) |
| `posture_report.py` | Python 3(표준 라이브러리만) |

## 알려진 한계

- **도메인 가입 호스트와 그룹 정책**은 시험하지 않았습니다. 그룹 정책이 반영된 뒤 호스트에 실제로 적용된 값을 읽으며, 보고서에 도메인 가입 여부를 표시합니다.
- **엔드포인트 보안 제품(EDR)이 동작하는 호스트**와 PowerShell 실행 정책이 제한된 호스트는 시험하지 않았습니다.
- **대용량 서버**: 파일시스템 검사는 검사 범위의 크기와 관계없이 항목별 제한 시간까지만 진행하며, 제한 시간을 넘기면 `MANUAL`로 기록합니다. 대용량 파일시스템의 소요 시간 자료는 현재 판에 없습니다.
- **운영체제 지원 종료 여부**는 스크립트에 내장된 표(Linux 2026-10, Windows 2026-10-22 기준)로 판정합니다. 표에 없는 빌드는 `MANUAL`입니다.
- **Linux 배포판**: Debian·Ubuntu 계열과 RHEL 계열을 대상으로 합니다. 그 밖의 배포판에서도 실행되지만 `MANUAL` 결과가 더 많습니다.
- **로그온한 사용자만(Windows)**: 사용자별 설정과 사용자별 설치 프로그램은 점검 시점에 로그온해 있는 사용자의 프로필에서만 읽습니다. 로그온하지 않은 사용자의 설정은 점검하지 않습니다.

시험 방법, 결과 형식의 버전 규칙, 항목 추가 방법은 [영문 문서](README.md)에 있습니다.
