# opsbom posture: Linux·Windows 보안 설정 자동 점검 스크립트

[English](README.md) · [상위 README](../README.ko.md) · [폐쇄망 사용](../docs/offline.ko.md)

Linux, Windows Server, Windows 10·11 호스트의 보안 설정을 읽기 전용으로 점검하고, 여러 호스트의 결과를 한국어 HTML 보고서, CSV, CycloneDX 1.7 파일로 취합합니다.

> 과학기술정보통신부와 한국인터넷진흥원(KISA)의 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026년판, 이하 KISA 상세가이드)를 참고한 자동 점검 스크립트입니다. opsbom posture는 KISA나 그 밖의 기관이 발행, 검토, 보증한 도구가 아닙니다. 점검 결과는 한 시점에 한 호스트를 자동으로 점검한 결과이며 법령, 규정, 평가 제도에 따른 판정이 아닙니다. 모든 항목이 `PASS`여도 스크립트가 읽은 설정이 판정 기준과 일치한다는 뜻이며, 그 밖의 보안 상태를 보장하지 않습니다.

## 구성 파일

점검 대상 호스트에는 점검 스크립트 파일 1개만 있으면 됩니다. 보고서 도구는 결과를 취합하는 PC에서 실행합니다.

| 파일 / 디렉터리 | 역할 |
|---|---|
| `posture_check.sh` | Linux 호스트 1대 점검 → 결과 디렉터리에 `results.json` 등 생성 |
| `posture_check.ps1` | Windows 호스트 1대 점검 → 동일 형식 결과 생성 |
| `posture_report.py` | 1대 이상 호스트 결과를 `report.html`, `matrix.csv`, `findings.csv`, `posture.cdx.json`으로 취합 (`schema/`, `catalog/`와 함께 사용) |
| `catalog/`, `schema/` | 통제·항목 카탈로그, 조치 위험도 규칙, 결과 JSON 스키마(`posture-result.schema.json`) |
| `packs/`, `src/`, `tools/` | 점검 팩 소스와 빌드·관리 도구(`posturectl.py`, `build_posture.py`). 작성 방법은 [packs/README.md](packs/README.md)(영문) |

**용어**

- 「통제」는 여러 운영체제의 점검 항목을 공통 보안 주제(예: 비밀번호 정책, 계정 잠금)로 묶은 분류입니다.
- 「조치 위험도」는 설정을 변경할 때 운영 중인 서비스에 영향을 줄 가능성(`low`, `medium`, `high`)이며 취약점의 위험도와 다릅니다.

## 점검 항목

| 대상 OS | 항목 코드 | 비고 |
|---|---|---|
| Linux | `U-01` ~ `U-67` | KISA 상세가이드 「Unix 서버」 항목의 Linux 적용 (계정·파일/디렉터리·서비스·패치·로그 관리) |
| Linux 확장 | `X-01` ~ `X-05` | 컨테이너 런타임 그룹·API, SSH 비밀번호 로그인, 자격증명 파일 권한, 전체 인터페이스 수신 서비스 |
| Windows Server | `W-01` ~ `W-64` | OS 제품 유형에 따라 서버/PC 항목 자동 선택 |
| Windows 10, 11 | `PC-01` ~ `PC-18` | |

**대상**

- Linux와 Windows만 지원합니다. AIX, HP-UX, Solaris 같은 다른 Unix에서는 테스트하지 않았습니다.
- Linux에서는 호스트 서비스만 점검하고 컨테이너 안의 프로세스는 점검하지 않습니다.

**항목의 출처**

- U, W, PC 항목의 코드, 이름, 중요도(상, 중, 하)는 KISA 상세가이드 2026년판(2025-12-24 게시)과 같습니다.
- 점검 로직과 판정 기준 문구는 라운드버드가 작성했습니다.
- X 항목은 가이드에 없는 확장 항목입니다.

**판정 원칙**

- 읽지 못했거나 자동으로 판단할 수 없는 항목은 `PASS`가 아닌 `MANUAL`로 기록합니다.

## 다운로드와 검증

- 점검 스크립트는 항목 목록이 포함된 단일 파일로 동작합니다.
- [릴리스](https://github.com/roundbird-security/opsbom/releases)에 `.sig` 서명과 `SHA256SUMS`를 함께 게시합니다.
- 보고서 도구는 `schema/`, `catalog/`와 함께 `opsbom-posture-report.zip`에 들어 있습니다.
- 인터넷에 연결되지 않은 환경에서 사용하는 방법은 [폐쇄망 사용](../docs/offline.ko.md)에 있습니다.

### Linux (root 셸)

공개키 지문과 서명이 모두 일치할 때만 실행됩니다.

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

### Windows (관리자 권한 PowerShell 5.1)

SHA-256 해시가 `SHA256SUMS`와 일치할 때만 실행됩니다.

이 명령은 서명을 검증하지 않습니다. 서명은 OpenSSL이 설치된 환경에서 Linux 절차와 같은 명령으로 검증합니다. 파일 이름만 `posture_check.ps1`로 바꿉니다.

```powershell
$base = 'https://github.com/roundbird-security/opsbom/releases/latest/download'
Invoke-WebRequest "$base/posture_check.ps1" -OutFile posture_check.ps1
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$want = ((Select-String -Path SHA256SUMS -Pattern ' posture_check\.ps1$').Line -split '\s+')[0]
if ((Get-FileHash posture_check.ps1 -Algorithm SHA256).Hash -eq $want) {
    powershell -NoProfile -ExecutionPolicy Bypass -File .\posture_check.ps1 -o C:\posture-H01 -AssetId H01
} else { Write-Error 'SHA-256 mismatch: do not run this file' }
```

## 호스트에서의 동작

**변경 범위**

- 지정한 결과 디렉터리에만 파일을 기록합니다. Windows와 PowerShell이 스스로 남기는 사용자 프로필 캐시와 이벤트 로그는 예외입니다.
- 패키지, 서비스, 설정을 설치, 시작, 중지, 변경하지 않습니다.
- Linux 패키지 관리자는 모의 실행으로만 호출합니다.
- Linux 방화벽 규칙은 커널 모듈이 이미 로드된 경우에만 조회합니다.

**네트워크**

- 스크립트가 직접 여는 네트워크 연결은 없습니다.
- Windows에서 도메인 SID를 이름으로 변환하거나 네트워크 공유 경로를 읽을 때 운영체제가 네트워크에 접근합니다.
- Linux에서 SSSD, LDAP를 조회하거나 자동 마운트되는 홈 디렉터리를 확인할 때 운영체제가 네트워크에 접근합니다.

**실행 환경**

- 가장 낮은 CPU 우선순위로 실행합니다. Linux에서는 입출력 우선순위도 가장 낮게 요청합니다.
- Linux에서는 상속된 셸 옵션과 변수(`SHELLOPTS`, `BASHOPTS`, `POSIXLY_CORRECT`, `GLOBIGNORE`, `TMOUT` 등)를 초기화하고 `BASH_ENV`를 읽지 않습니다.

## 결과에 기록되는 내용

점검 결과(`results.json`, `results.csv`, `summary.txt`)와 취합 보고서에는 호스트 구성 정보가 포함되므로 민감 정보로 관리합니다.

| 기록함 | 기록하지 않음 |
|---|---|
| 호스트 이름(또는 `--asset-id`), OS 버전·커널 | IP 주소 (`<ipv4>`, `<ipv6>`로 마스킹; `--keep-addresses`로 유지 가능) |
| 계정·그룹 이름, 구성원, 마지막 로그인 | 비밀번호 해시 원문 (알고리즘별 개수만 기록) |
| 파일 경로·권한·소유자·그룹 | 개인키·자격증명 파일 내용 (권한·소유자만 기록) |
| NFS 공유 설정, 공유 이름·경로, NTP 서버명 | SNMP 커뮤니티 문자열 (개수·기본 이름 여부만 기록) |
| 수신 포트와 프로세스 이름 | 프로세스 명령줄 인자 |
| 예약 작업·시작 프로그램 이름 (Windows) | 예약 작업 인자, 자동 로그온 비밀번호, 로그온 배너 문구 (Windows) |

**호스트 이름 마스킹**

- `--asset-id`는 결과에서 호스트를 식별하는 값을 지정한 ID로 대체합니다.
- `--mask-hostname`(Windows는 `-MaskHostname`)을 함께 지정하면 증적 안의 호스트 이름도 `<host>`로 대체합니다.

## 실행 방법과 옵션

```sh
# Linux (root 전용 디렉터리에 스크립트를 두고 실행 권장)
sudo bash posture_check.sh -o /root/posture-H01 --asset-id H01
```

```powershell
# Windows (관리자 권한 PowerShell 5.1)
powershell -NoProfile -ExecutionPolicy Bypass -File posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

| Linux 옵션 | Windows 옵션 | 설명 |
|---|---|---|
| `-o DIR`, `--out DIR` | `-o DIR`, `-OutputDir DIR` | 결과 디렉터리 (상위 디렉터리는 있고 결과 디렉터리는 없어야 함. root로 실행하면 다른 사용자에게 쓰기 권한이 있는 상위 디렉터리는 거부) |
| `--asset-id ID` | `-AssetId ID` | 호스트 이름 대신 기록할 자산 ID (`[A-Za-z0-9._-]`, 64자 이하) |
| `--severity H,M,L` | `-Severity H,M,L` | 지정한 중요도(상·중·하) 항목만 점검 |
| `--risk low,medium,high` | `-Risk low,medium,high` | 지정한 조치 위험도 항목만 점검 |
| `--only IDS` / `--skip IDS` | `-Only IDS` / `-Skip IDS` | 지정한 항목만 점검하거나 제외 (쉼표 구분) |
| `--profile LIST` | `-Profile LIST` | 지정한 프로필 항목만 점검 (쉼표 구분) |
| `--full` | `-Full` | 검사 범위 확대. Linux는 U-15, U-23, U-25가 모든 로컬 파일시스템을 검사, Windows는 W-22, W-43, W-58이 하위 파일까지 검사 |
| `--keep-addresses` | `-KeepAddresses` | 증적 내 IP 주소 마스킹 해제 |
| `--mask-hostname` | `-MaskHostname` | 증적 내 호스트 이름을 `<host>`로 대체 (`--asset-id` 필요) |
| `--timeout SEC` | `-Timeout SEC` | 항목별 제한 시간 (기본 120초, 파일시스템 검사는 5배, Windows 최댓값 86400초) |
| — | `-Baseline auto\|server\|pc` | Windows 서버/PC 항목 세트 수동 선택 |
| `--list`, `--list-profiles`, `--list-packs` | `-List`, `-ListProfiles`, `-ListPacks` | 포함된 항목·프로필·점검 팩 목록 출력 |
| `-h`, `--help`, `--version` | `-Help`, `-Version` | 사용법·버전 출력 |

### 출력 파일·상태 값·종료 코드

**생성 파일**

- `results.json`(`opsbom-posture/1` 형식)
- `results.csv`
- `summary.txt`
- `stderr.log`(항목이 표준 오류로 출력한 내용이 있을 때만 생성)

**접근 권한**

- Linux는 디렉터리 700, 파일 600
- Windows는 SYSTEM, Administrators, 스크립트를 실행한 사용자만 접근

| 판정 상태 | 의미 |
|---|---|
| `PASS` | 설정이 판정 기준과 일치 |
| `FAIL` | 설정이 판정 기준과 불일치 |
| `MANUAL` | 담당자 확인 필요(가이드에서 담당자가 판단하도록 한 항목, 읽지 못한 값, 권한 부족, 제한 시간 초과) |
| `NA` | 해당 서비스를 사용하지 않음 |
| `ERROR` | 항목의 점검 실행이 비정상 종료 |

| 종료 코드 | 의미 |
|---|---|
| `0` | 점검 완료(판정 결과와 무관) |
| `2` | 사용법 오류 |
| `3` | 결과 기록 오류 |

**실행 권한**

- 관리자 권한이 없어도 실행되며, 권한이 필요한 항목은 `MANUAL`로 기록합니다.
- Linux 스크립트는 항목마다 자기 자신을 다시 실행하므로 root에게만 쓰기 권한이 있는 디렉터리(예: `/root`)에서 실행합니다.

## 결과를 한국어 보고서로 생성

1. 각 호스트의 결과 디렉터리를 취합용 PC의 한 디렉터리 아래로 모읍니다(예: `results/H01/`, `results/H02/`). Linux 결과 파일은 root만 읽을 수 있으므로 복사한 뒤 소유자를 변경합니다.
2. 보고서 도구를 실행합니다(Python 3 표준 라이브러리만 사용).

```sh
python3 posture_report.py results/ -o report --title "서버 점검" --cdx
```

지정 경로 아래의 모든 `results.json`을 취합해 `report.html`(단일 파일 한국어 보고서), `matrix.csv`, `findings.csv`를 생성합니다. `--cdx` 지정 시 CycloneDX 1.7 형식의 `posture.cdx.json`도 함께 생성합니다.

**호스트 구분**

- 자산 ID로 구분하며, 지정하지 않았으면 호스트 이름으로 구분합니다.
- 같은 ID의 결과가 여럿이면 가장 최근 결과만 사용합니다.
- 해당 ID와 결과 개수는 표준 오류와 `report.html`에 표시합니다.
- 서로 다른 서버의 결과가 섞이지 않도록 서버마다 고유한 `--asset-id`를 지정합니다.

**판정 요약**

- `report.html`과 `findings.csv`에 한국어로 표시합니다.
- 문장 전체를 한국어로 변환할 수 없으면 영어 원문을 표시합니다.
- `findings.csv`의 마지막 열 「판정 요약(원문)」에는 항상 원문을 기록합니다.
- 증적은 번역하지 않습니다.

**필요한 파일**

보고서 도구와 같은 디렉터리에 `schema/posture-result.schema.json`이 있어야 합니다. 한국어 문구는 같은 디렉터리의 `catalog/`에서 읽으며, `catalog/`가 없으면 결과에 기록된 영어 문구를 표시합니다.

**공식 빌드가 아닌 결과**

- 한국어 항목 문구와 판정 요약은 공식 빌드의 결과에만 적용하고, 그 밖의 결과에는 원문을 표시합니다.
- 점검 팩의 ID, 버전, SHA-256을 「점검 스크립트 빌드 정보」에 표시합니다.

## 점검 팩과 프로필 (`posturectl`)

- 점검 스크립트는 `packs/`의 점검 팩과 `src/`의 공통 코드를 합쳐 생성합니다.
- 점검 팩은 생성할 때만 포함되며, 실행 중에는 다른 파일의 코드를 불러오지 않습니다.
- 공식 점검 팩은 `kisa-2026`, `opsbom-x`입니다.
- 공식 프로필은 `kisa-2026-unix`, `kisa-2026-windows`, `kisa-2026-pc`, `opsbom-x`입니다.

```sh
python3 tools/posturectl.py pack list                                # 공식·추가 점검 팩 조회
python3 tools/posturectl.py pack add ../acme-web                     # 로컬 디렉터리에서 추가
python3 tools/posturectl.py pack add https://example.org/pack.git --ref v0.1.0
python3 tools/posturectl.py build --out-dir /tmp/custom              # 커스텀 점검 스크립트 생성
python3 tools/posturectl.py pack remove acme-web
```

**점검 팩의 보안**

- 점검 팩은 점검 대상 호스트에서 root(Windows는 Administrator) 권한으로 실행되는 코드입니다. 추가하기 전에 전체를 검토합니다.
- `pack lint`는 금지 목록과 대조하는 정적 검사이며 코드 검토나 실행 격리를 대신하지 않습니다.
- `pack add`는 SHA-256을 `packs.lock`에 기록하고, `build`는 먼저 `pack verify`를 실행합니다.
- 릴리스 스크립트의 출처는 `tool.build.official` 값이 아닌 서명과 `SHA256SUMS`로 확인합니다.

**관련 문서**

- [점검 팩 형식과 작성 규칙](packs/README.md)(영문)
- [git URL 규칙, 결과 필드, 테스트 방법](README.md)(영문)

## 요구 사항

| 스크립트 | 필요 환경 |
|---|---|
| `posture_check.sh` | bash 4.2+, coreutils, grep, sed, awk, find (`jq`·Python 불필요) |
| `posture_check.ps1` | Windows PowerShell 5.1 (64비트 Windows에서는 64비트 PowerShell) |
| `posture_report.py` | Python 3.6+ (표준 라이브러리만 사용) |
| `tools/*.py` | Python 3.9+ (표준 라이브러리만 사용, git URL 팩 추가 시 `git` 필요) |

## 알려진 한계

**테스트하지 않은 환경**

- 실제 운영 서버(컨테이너와 가상 머신에서만 테스트)
- 도메인 가입 호스트와 그룹 정책
- EDR이 동작하는 호스트
- PowerShell 실행 정책이 제한된 호스트

**점검 범위의 한계**

- Linux 점검은 Debian·Ubuntu 계열과 RHEL 계열을 기준으로 작성했으며, 그 밖의 배포판에서는 `MANUAL`이 더 많습니다.
- 파일시스템 검사가 제한 시간을 넘기면 `MANUAL`입니다.
- 운영체제 지원 종료 여부는 스크립트에 내장된 표(Linux 2026-10, Windows 2026-10-22 기준)로 판정하며, 표에 없는 빌드는 `MANUAL`입니다.
- Windows의 사용자별 설정은 점검 시점에 로그온한 사용자만 점검합니다.
- Linux 설정 파일은 실행하지 않고 읽으며, 스크립트가 판단하지 못하는 조건문이나 `eval`이 있으면 `MANUAL`입니다.

<details>
<summary>Linux 항목별 판정 조건</summary>

**설정 파일 읽기(U-01, U-12, U-30, U-48, U-53, U-62, U-66)**

- `/proc`, `/sys`, `/dev` 아래의 파일과 `~/.bashrc` 같은 사용자별 파일은 읽지 않습니다.
- 4단계보다 깊은 불러오기(sshd의 `Include`는 8단계), 64개를 넘는 불러오기, 64KiB를 넘는 줄, 텍스트가 아닌 파일은 `MANUAL`입니다.

**PAM과 비밀번호 품질(U-01, U-02, U-03, U-06, U-13, U-30)**

- PAM 파일의 줄은 Linux-PAM 1.6.0 이전 버전과 같은 방식으로 이으며, 스택에 포함된 다른 파일은 따라가지 않습니다.
- U-02는 설치된 libpwquality 버전이 설정을 읽는 방식대로 판정합니다.
- `enforcing = 0`은 `FAIL`입니다.
- 복잡도 모듈이 거부한 비밀번호를 뒤의 모듈이 다시 받아 설정할 수 있으면 `FAIL`입니다.
- 버전을 모르거나 파일을 읽지 못해 설정이 달라질 수 있으면 `MANUAL`입니다.

**로그 파일(U-67)**

- `wtmp`, `btmp`, `lastlog`는 그룹이 `utmp`이면 그룹 쓰기 권한(664 이하)을 허용합니다.
- `utmp`의 gid를 다른 그룹이 사용하거나 그룹에 구성원이 있거나 어느 계정의 기본 그룹이면 이 예외를 적용하지 않습니다.
- `sss`, `ldap` 등 외부 정보원 때문에 구성원을 모두 확인할 수 없고, 예외가 없으면 `FAIL`이 되는 경우 `MANUAL`입니다.

**홈 디렉터리(U-14, U-24, U-27, X-04)**

- 심볼릭 링크를 따라가지 않으며, U-24와 X-04는 점검 경로에 링크가 있으면 `MANUAL`입니다.
- 들어갈 수 없는 홈 디렉터리(예: NFS `root_squash`)가 있으면 `MANUAL`입니다.
- 확인한 뒤 열기 전에 바뀐 파일은 U-14와 U-27에서 `MANUAL`입니다.
- 다른 파일이 `FAIL`이면 결과는 `FAIL`입니다.

**자격증명 파일(X-04)**

- `~/.ssh`에서 다른 사용자가 읽을 수 있는 `.pem` 파일 중 `CERTIFICATE`, `TRUSTED CERTIFICATE` 블록만 있는 파일은 문제 항목으로 집계하지 않습니다.
- 1MiB를 넘는 파일, 소유자나 종류가 다른 파일, 열기 전에 바뀐 파일은 내용을 확인할 수 없으므로 집계합니다.

**SSH Match 블록(U-01, U-62, X-03)**

- 설정 파일의 `Match` 블록을 직접 읽어 판정합니다.
- 연결에 적용될 수 있는 블록이 설정을 약하게 하면 `FAIL`입니다.
- 조건을 판단하지 못하는 블록은 `MANUAL`입니다.

전체 조건은 [README.md](README.md)(영문)에 있습니다.

</details>

## 라이선스

- `posture/`와 생성한 점검 스크립트는 [GNU AGPL v3](LICENSE)(`AGPL-3.0-only`)
- 저장소의 나머지 파일은 [Apache License 2.0](../LICENSE)

추가하는 점검 팩의 라이선스는 AGPL-3.0-only와 결합할 수 있어야 합니다.

참고 가이드와 출처 고지는 [NOTICE](../NOTICE)에서 확인할 수 있습니다.
