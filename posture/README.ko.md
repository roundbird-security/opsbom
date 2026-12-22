# opsbom posture: 서버 보안 설정 자동 점검 스크립트

Linux와 Windows 서버의 보안 설정을 읽기 전용으로 점검하고, 여러 서버의 결과를 하나의 보고서로 모으는 도구입니다. [English](README.md)

> **고지.** KISA 상세가이드를 참고한 자동 점검 스크립트입니다. 참고한 가이드는 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(과학기술정보통신부·한국인터넷진흥원, 2026년판)이며, 이 문서에서는 KISA 상세가이드로 표기합니다. opsbom posture는 KISA나 그 밖의 기관이 발행, 검토, 보증한 것이 아닙니다. 점검 결과는 한 시점에 한 호스트를 자동으로 점검한 결과이며, 법령, 규정, 평가 제도에 따른 판정이 아닙니다. 모든 항목이 `PASS`여도 스크립트가 읽은 설정이 판정 기준과 일치한다는 뜻일 뿐이며, 그 밖의 보안 상태를 보장하지 않습니다.

| 파일 | 역할 | 기록 위치 |
|---|---|---|
| `posture_check.sh` | Linux 호스트 1대를 점검해 `results.json`을 저장 | 지정한 결과 디렉터리 |
| `posture_check.ps1` | Windows 호스트 1대를 점검해 `results.json`을 저장(같은 형식) | 지정한 결과 디렉터리 |
| `posture_report.py` | 여러 호스트의 결과를 HTML, CSV, CycloneDX로 취합. 실행하는 현재 디렉터리와 무관하며, 이 파일과 같은 디렉터리에 `schema/`가 있어야 합니다. 한국어 항목 문구는 같은 디렉터리의 `catalog/`에서 읽습니다 | 지정한 출력 디렉터리 |
| `catalog/` | 통제 목록, 생성된 점검 항목 목록, 조치 위험도 규칙(`catalog/README.md`) | |
| `src/` | 두 점검 스크립트의 공통 코드 조각(`src/linux/parts/`, `src/windows/parts/`, `assembly.txt`)과 공식 점검 묶음의 결과 식별자와 고지 문구(`src/linux/identity.tsv`, `src/windows/identity.tsv`) | |
| `packs/` | 점검 묶음. 점검 항목의 코드, 항목 목록의 행, 프로필을 담습니다. 작성 방법은 [packs/README.md](packs/README.md)(영문)에 있습니다 | |
| `tools/build_posture.py` | `src/`와 `packs/`에서 두 점검 스크립트, 점검 항목 목록 파일, 시험 기대값 파일을 생성 | 생성 대상 파일 |
| `tools/build_catalog.py` | `tools/build_posture.py`를 실행. `--check`를 지정하고 생성 대상 파일이 모두 최신이면 항목 수와 통제 수를 출력 | 생성 대상 파일 |
| `tools/posturectl.py` | 빌드용 컴퓨터에서 점검 묶음을 조회, 추가, 제거, 검증, 정적 검사하고, 선택한 점검 묶음으로 점검 스크립트를 생성하며, 새 점검 묶음과 항목의 기본 파일을 생성 | `packs/`, `packs.lock`, 지정한 출력 디렉터리 |
| `schema/posture-result.schema.json` | `results.json`의 형식 정의 | |

- **통제**: 여러 운영체제의 점검 항목을 공통 주제로 묶은 분류입니다(예: 비밀번호 정책, 계정 잠금).
- **조치 위험도**: 해당 항목을 조치(설정 변경)할 때 운영 중인 서비스에 영향을 줄 가능성입니다(`low`, `medium`, `high`). 취약점의 위험도가 아닙니다. 판정 규칙은 `catalog/README.md`에 있습니다.

opsbom posture는 설정을 읽고 보고하는 기능만 제공합니다. 호스트의 설정을 변경하는 도구는 포함하지 않습니다. 같은 저장소의 운영 명세서 수집기(`rsbom_builder.sh`, `rsbom_builder.ps1`, [상위 README](../README.ko.md) 참고)와는 별개이며, 수집기가 점검 스크립트를 호출하지 않습니다. `tools/` 아래의 도구는 빌드용 컴퓨터에서 실행합니다. 점검 대상 호스트에는 점검 스크립트 파일만 필요합니다.

## 점검 항목

| 대상 | 항목 | 비고 |
|---|---|---|
| Linux | U-01 ~ U-67 | KISA 상세가이드의 「Unix 서버」 항목을 Linux에 적용. 계정 관리, 파일 및 디렉터리 관리, 서비스 관리, 패치 관리, 로그 관리 |
| Linux 확장 항목 | X-01 ~ X-05 | 컨테이너 런타임 그룹과 API, SSH 비밀번호 로그인, 자격증명 파일 권한, 모든 인터페이스에서 수신하는 서비스 |
| Windows Server | W-01 ~ W-64 | |
| Windows 10, 11 | PC-01 ~ PC-18 | |

- **대상 운영체제**: Linux와 Windows만 대상입니다. AIX, HP-UX, Solaris 같은 다른 Unix에서는 시험하지 않았습니다.
- **항목의 출처**: U, W, PC 항목은 KISA 상세가이드 2026년판(2025-12-24 KISA 누리집 게시)을 참고해 작성했습니다. 항목 코드, 항목 이름, 중요도(상, 중, 하)는 가이드를 따릅니다. 점검 로직과 판정 기준 문구는 opsbom의 개발사인 주식회사 라운드버드가 작성했으며 가이드의 문구가 아닙니다. X 항목은 가이드에 없는 확장 항목입니다.
- **Windows 항목 선택**: 운영체제 제품 유형에 따라 서버 항목 또는 PC 항목을 자동으로 선택합니다.
- **읽지 못한 값은 `PASS`로 판정하지 않습니다.** 읽지 못했거나 자동으로 판단할 수 없는 항목은 `MANUAL`입니다.
- **호스트 서비스만 대상입니다(Linux).** 호스트에서 실행 중인 컨테이너 안의 프로세스는 점검 대상에 포함하지 않습니다.

## 내려받기와 검증

점검 스크립트는 파일 하나로 동작합니다. 점검 항목 목록이 스크립트에 포함되어 있어 `catalog/` 디렉터리가 필요하지 않습니다. 두 스크립트는 [릴리스](https://github.com/roundbird-security/opsbom/releases)에 서명과 함께 게시됩니다.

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

보고서 도구(`posture_report.py`)와 `catalog/`는 릴리스 태그의 소스 압축 파일과 저장소 복제본에 포함되어 있습니다.

## 호스트에서의 동작

- 결과 디렉터리 안에만 파일을 기록합니다. 결과 디렉터리의 상위 디렉터리는 미리 존재해야 합니다.
- 패키지, 서비스, 설정을 설치, 시작, 중지, 변경하는 명령을 실행하지 않습니다. Linux에서는 패키지 관리자를 모의 실행으로만 호출하고, 방화벽 규칙은 커널 모듈이 이미 로드돼 있을 때만 읽습니다.
- 스크립트가 직접 여는 네트워크 연결이 없습니다. 다만 다음 경우에는 운영체제가 네트워크에 접근합니다.
  - Windows 도메인 가입 호스트에서 SID를 이름으로 변환할 때, 네트워크 공유 경로를 읽을 때
  - Linux에서 SSSD, LDAP 같은 이름 서비스를 조회할 때, 자동 마운트되는 홈 디렉터리를 확인할 때
- 가장 낮은 CPU 우선순위로 실행합니다(Linux는 입출력 우선순위도 가장 낮게 요청).
- Linux에서는 실행한 환경에서 물려받은 셸 옵션과 변수 중 bash의 단어 확장, 패턴 비교, 입력 읽기, 명령 찾기를 바꾸는 것(`SHELLOPTS`, `BASHOPTS`, `POSIXLY_CORRECT`, `GLOBIGNORE`, `TMOUT` 등)을 시작할 때 기본값으로 되돌리며, 각 항목을 실행하는 bash는 `BASH_ENV`를 읽지 않습니다.
- **시험으로 확인한 범위**: Linux 이미지 6종의 컨테이너에서 결과 디렉터리 밖의 변경이 없음을 확인했습니다. Windows 가상 머신에서는 점검 전후의 보안 설정 요약이 같고, NTFS 변경 기록에 결과 디렉터리 밖의 쓰기가 없음을 확인했습니다(Windows와 PowerShell이 스스로 기록하는 캐시와 이벤트 로그는 제외). 실제 운영 서버는 시험 환경보다 변수가 많습니다.

## 결과에 기록되는 내용

점검 결과 파일(`results.json`, `results.csv`, `summary.txt`)과 이를 취합한 보고서 파일(`report.html`, `matrix.csv`, `findings.csv`, `posture.cdx.json`)에는 호스트의 구성 정보가 포함되어 있으므로 모두 민감 정보로 취급해 주세요.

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

스크립트는 항목마다 자기 자신을 새 프로세스로 다시 실행합니다. 실행 중에 다른 사용자가 파일을 변경하지 못하도록, 스크립트 파일을 root에게만 쓰기 권한이 있는 디렉터리(예: `/root`)에 두고 실행해 주세요.

| 옵션 | 의미 |
|---|---|
| `-o DIR`, `--out DIR` | 결과 디렉터리. 존재하지 않아야 하며 상위 디렉터리는 존재해야 합니다. root로 실행할 때는 다른 사용자에게 쓰기 권한이 있는 상위 디렉터리를 거부합니다 |
| `--asset-id ID` | 호스트 이름 대신 기록할 자산 ID(`[A-Za-z0-9._-]`, 64자 이하) |
| `--severity H,M,L` | 지정한 중요도(가이드의 상, 중, 하)의 항목만 점검 |
| `--risk low,medium,high` | 조치 위험도가 지정한 값인 항목만 점검 |
| `--only IDS`, `--skip IDS` | 점검하거나 제외할 항목 ID(쉼표로 구분) |
| `--profile LIST` | 지정한 프로필의 항목만 점검(쉼표로 구분). ID 앞뒤의 공백은 무시하며, 중간에 공백이 포함된 ID는 없는 프로필로 처리합니다. 없는 프로필을 지정하면 점검을 시작하기 전에 사용법 오류(종료 코드 2)로 종료 |
| `--full` | U-15, U-23, U-25가 모든 로컬 파일시스템을 검사(기본은 시스템 디렉터리만. 검사한 범위는 해당 항목의 증적에 기록) |
| `--keep-addresses` | 증적의 IP 주소를 유지 |
| `--mask-hostname` | 증적의 호스트 이름을 `<host>`로 대체(`--asset-id` 필요) |
| `--timeout SEC` | 항목별 제한 시간(기본 120초, 파일시스템 검사는 5배). 제한 시간을 넘긴 항목은 `MANUAL` |
| `--list`, `--version` | 선택된 항목 목록 출력, 버전 출력 |
| `--list-profiles` | 점검 스크립트에 포함된 프로필 목록(ID, 점검 묶음, 항목 수) 출력 |
| `--list-packs` | 점검 스크립트에 포함된 점검 묶음 목록(ID, 버전, 종류, 라이선스, 항목 수, SHA-256) 출력 |
| `-h`, `--help` | 사용법 출력 |

`--list`, `--list-profiles`, `--list-packs`, `--help`, `--version`을 지정하면 Linux 점검 스크립트는 점검 묶음의 코드에 도달하기 전에 종료합니다.

점검할 항목은 `--profile`, `--severity`, `--risk`, `--only` 조건에 모두 해당하는 항목에서 `--skip`으로 지정한 항목을 제외해 정합니다.

종료 코드는 `0`(완료. 점검 결과와 무관), `2`(사용법 오류), `3`(결과 기록 오류)입니다. 점검 결과는 종료 코드가 아니라 `results.json`에서 확인합니다. root 권한이 없어도 실행은 완료되며, root가 필요한 항목은 `MANUAL`로 기록됩니다.

결과 디렉터리(권한 700, 파일 600)에는 다음 파일이 생성됩니다.

| 파일 | 내용 |
|---|---|
| `results.json` | 점검 결과(`opsbom-posture/1` 형식) |
| `results.csv` | 항목별 한 행 |
| `summary.txt` | 기준 ID, 상태별 개수, `FAIL` 항목(중요도 상부터), 점검 스크립트에 포함된 점검 묶음에 따른 고지 문구 |
| `stderr.log` | 항목이 표준 오류로 출력한 내용이 있을 때만 생성 |

상태 값은 다섯 가지입니다.

| 상태 | 의미 |
|---|---|
| `PASS` | 설정이 판정 기준과 일치 |
| `FAIL` | 설정이 판정 기준과 불일치 |
| `MANUAL` | 담당자가 직접 확인해야 하는 경우(가이드에서 담당자가 판단하도록 한 항목, 값을 읽지 못함, root 권한 부족, 제한 시간 초과) |
| `NA` | 해당 서비스를 사용하지 않음 |
| `ERROR` | 항목의 점검 실행이 비정상 종료 |

기준 ID와 고지 문구는 점검 스크립트에 포함된 점검 묶음에 따라 다릅니다(`src/linux/identity.tsv`).

| 값 | 점검 묶음을 포함한 경우 | 포함하지 않은 경우 |
|---|---|---|
| `baseline.id`(`kisa-2026` 점검 묶음) | `OPSBOM-KISA-REF-UNIX-2026` | 빈 값. `summary.txt` 첫 줄에는 `-`로 표시 |
| `baseline.extension`(`opsbom-x` 점검 묶음) | `OPSBOM-X-1` | 필드를 기록하지 않음 |
| `summary.txt` 끝의 고지 문구(`kisa-2026` 점검 묶음) | KISA 상세가이드를 언급하는 고지 문구 | "A result is the outcome of an automated check, not a determination under any law, regulation or evaluation scheme." |
| `--help`의 사용법 앞 문구(`kisa-2026` 점검 묶음) | KISA 상세가이드를 언급하는 문구 | 위 행의 일반 고지 문구 |
| `--help`의 `--only`, `--full` 예시(`kisa-2026` 점검 묶음) | 점검 묶음의 항목을 예로 듦 | 항목을 예로 들지 않음 |

`kisa-2026` 점검 묶음 없이 생성한 점검 스크립트의 `results.json`, `results.csv`, `summary.txt`, 표준 오류 로그, `--help` 출력에는 KISA 관련 문구가 나타나지 않으며, 점검 스크립트 파일에도 `KISA` 문자열이 없습니다.

posture 디렉터리의 점검 묶음 구조로 생성한 점검 스크립트는 다음 필드를 기록합니다. 버전 1.0.0의 결과에는 이 필드가 없습니다. 버전 1.0.0의 스키마 파일은 정의하지 않은 필드를 허용하지 않으므로, 이 필드가 있는 결과를 거부합니다. 결과는 그 결과를 기록한 점검 스크립트와 같은 리비전의 `schema/posture-result.schema.json`으로 검증합니다.

| 필드 | 내용 |
|---|---|
| `profiles` | 실행할 때 지정한 `--profile` ID 목록. 옵션을 지정하지 않으면 빈 목록 |
| `tool.build.official` | `packs/official.txt`의 점검 묶음으로 posture 디렉터리에 생성한 스크립트일 때만 `true`. 점검 스크립트의 출처를 증명하는 값이 아닙니다(「점검 묶음과 프로필」 참고) |
| `tool.build.packs` | 스크립트에 포함된 점검 묶음별 ID, 버전, 종류, SHA-256 |
| `results[].pack` | 항목이 속한 점검 묶음의 ID |
| `results[].refs` | 다른 체계의 참조 ID(체계별 목록). 점검 묶음이 참조 ID를 지정한 항목에만 기록 |

`--profile`을 지정하면 `summary.txt`의 선택 조건 줄 끝에 `profile=<ID>`가 기록됩니다.

## Windows에서 실행

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File posture_check.ps1 -o C:\posture-H01 -AssetId H01
```

- Windows PowerShell 5.1에서 실행합니다. Windows Server 2016 이상과 Windows 10, 11에는 5.1이 기본으로 포함되어 있어 추가 설치가 필요하지 않습니다. 그 이전 버전의 Windows에서는 시험하지 않았습니다.
- 관리자 권한 콘솔에서 실행해야 전체 결과를 얻습니다. 일반 사용자로 실행해도 완료되며, 관리자 권한이 필요한 항목은 `MANUAL`로 기록됩니다.
- 결과 디렉터리 옵션은 `-OutputDir DIR`이고 `-o DIR`로 줄여 지정합니다. 나머지 옵션은 Linux와 같은 뜻이며 이름만 다릅니다(`-AssetId`, `-Severity`, `-Risk`, `-Only`, `-Skip`, `-Profile`, `-Full`, `-KeepAddresses`, `-MaskHostname`, `-Timeout`, `-List`, `-ListProfiles`, `-ListPacks`, `-Version`, `-Help`). `-Help`는 `-h`, `-?`로도 지정합니다. `-Profile`은 `-Baseline`으로 선택한 항목 안에서 적용되며, 값은 Linux와 같은 방식으로 쉼표로 나누고 앞뒤 공백을 제거합니다. `-Baseline auto|server|pc`로 서버 항목과 PC 항목을 직접 선택합니다.
- `-Timeout`의 최댓값은 86400초입니다. 항목은 하나의 실행 공간(runspace)에서 차례로 실행됩니다. 제한 시간을 넘긴 항목은 결과를 기다리지 않고 `MANUAL`로 기록하며, 그 항목은 백그라운드에서 계속 실행될 수 있습니다. 이때 다음 항목부터는 새 실행 공간을 사용합니다.
- Windows 점검 스크립트는 파일을 위에서 아래로 실행하며, 점검 묶음의 코드가 옵션 처리 부분보다 앞에 있습니다. `tools/build_posture.py`는 Windows 점검 묶음 코드의 최상위에 함수 정의와 `windows/vars.txt`에 등록한 변수의 리터럴 값 지정만 허용하며, PowerShell의 자동 변수와 기본 설정 변수(preference variable)는 이 변수로 등록할 수 없습니다. 따라서 `-List`, `-ListPacks`, `-ListProfiles`, `-Help`, `-Version`을 지정하면 점검 묶음의 함수를 정의하고 이 변수에 리터럴 값을 지정한 뒤 출력하고 종료합니다.
- `kisa-2026` 점검 묶음을 포함한 점검 스크립트는 `baseline.id`에 `-Baseline server`일 때 `OPSBOM-KISA-REF-WIN-2026`을, `-Baseline pc`일 때 `OPSBOM-KISA-REF-PC-2026`을 기록합니다. 포함하지 않은 점검 스크립트는 `baseline.id`에 빈 값을 기록하고 `summary.txt` 첫 줄에 `-`를 표시합니다(`src/windows/identity.tsv`). Windows 점검 스크립트는 `baseline.extension`을 기록하지 않습니다.
- `kisa-2026` 점검 묶음을 포함하면 `summary.txt` 끝에 KISA 상세가이드를 언급하는 영문 고지 문구와 괄호 안의 한국어 문구를 기록합니다. 포함하지 않으면 Linux와 같은 일반 고지 문구만 기록하며, `-Help` 출력에는 KISA 관련 문구와 이 점검 묶음의 항목이 나타나지 않고 점검 스크립트 파일에도 `KISA` 문자열이 없습니다.
- 생성되는 파일, 상태 값, 종료 코드는 Linux와 같습니다. 결과 디렉터리에는 SYSTEM, Administrators, 스크립트를 실행한 사용자만 접근 권한이 있습니다. 1.1.2부터 실행 시작 뒤 다른 사용자가 결과 디렉터리를 만들었으면 종료 코드 `3`으로 중단합니다.

## 점검 묶음과 프로필

- **점검 묶음**: `packs/` 아래의 디렉터리 하나입니다. Linux와 Windows의 점검 코드, 항목별 목록 행, 프로필을 담습니다. 형식은 [packs/README.md](packs/README.md)(영문)에 있습니다.
- **종류**: `baseline`은 설정을 판정 기준과 비교하는 점검 묶음이고, `advisory`는 알려진 취약점이 호스트에 있는지 확인하는 점검 묶음입니다. `advisory` 점검은 호스트를 조회하기만 해야 하며, 공격 코드를 실행하거나 다른 호스트에 연결해서는 안 됩니다. 종류는 `pack.tsv`에 기록하는 표시일 뿐이며, 점검 스크립트가 이 규칙을 강제하지 않습니다. `pack lint`는 목록에 있는 구문을 찾아 거부하지만 모든 경우를 찾지는 못합니다.
- **생성기 검사**: `tools/build_posture.py`는 선택한 모든 점검 묶음의 구성을 검사합니다. 또한 함수 정의와 리터럴 값 지정 외의 최상위 코드, 중괄호 묶음이 아닌 bash 함수 본문, 정수 리터럴이 아닌 최상위 첨자, 셸의 동작을 바꾸는 변수에 최상위에서 값을 지정하는 코드, 두 번 정의한 함수, 공통 코드가 호출하는 명령과 이름이 같은 점검 묶음 함수, 두 점검 묶음이나 점검 묶음과 공통 코드가 함께 값을 지정하는 최상위 변수를 거부합니다([packs/README.md](packs/README.md), 영문). 네트워크 접근, 동적 코드 실행, 설치, 호스트 변경, 표현에 관한 `pack lint` 규칙은 실행하지 않습니다.
- **공식 점검 묶음**: `kisa-2026`(U, W, PC 항목)과 `opsbom-x`(X 항목)이며 `packs/official.txt`에 등록돼 있습니다. 릴리스로 배포하는 점검 스크립트는 이 두 점검 묶음으로만 생성합니다.
- **프로필**: 점검 묶음 하나에 속한 항목 목록에 이름을 붙인 것입니다. `--profile`(Windows는 `-Profile`)에 프로필 ID를 쉼표로 구분해 지정합니다. 공식 빌드의 프로필은 `kisa-2026-unix`, `kisa-2026-windows`, `kisa-2026-pc`, `opsbom-x`이며, 각 스크립트의 프로필은 `--list-profiles`로 확인합니다. 프로필이 없는 점검 묶음도 생성할 수 있습니다.
- **점검 묶음은 생성 시점에만 포함됩니다.** `tools/build_posture.py`가 선택한 점검 묶음의 코드를 점검 스크립트 파일에 포함합니다. 점검 스크립트는 실행 중에 점검 묶음 파일을 읽거나 다른 곳의 코드를 불러오지 않습니다.
- **점검 묶음은 점검 대상 호스트에서 root(Windows는 Administrator) 권한으로 실행되는 코드입니다.** 점검 스크립트를 생성하기 전에 포함할 점검 묶음의 코드를 모두 검토해 주세요.
- **점검 묶음 추가**: `tools/posturectl.py pack add`는 디렉터리 또는 git 저장소의 태그나 전체 커밋 ID에서 점검 묶음을 `packs/<id>`로 복사하고, 출처, 커밋, SHA-256을 `packs.lock`에 기록합니다. `posturectl build`는 먼저 `pack verify`를 실행하며, `pack verify`가 문제(예: 기록한 SHA-256과 다른 점검 묶음)를 보고하면 생성을 중단합니다.
- **공식 빌드가 아닌 스크립트의 표시**: `packs/official.txt`와 다른 조합으로 생성한 점검 스크립트는 `--out-dir`로 지정한 디렉터리에만 기록됩니다. 공식 빌드가 아닌 점검 스크립트는 모든 `results.json`에 `tool.build.official: false`와 포함된 점검 묶음별 SHA-256을 기록하며, `--list-packs`도 같은 점검 묶음 목록을 출력합니다. 보고서 도구는 이 결과의 서버와 점검 묶음 목록을 보고서에 표시합니다(「여러 서버의 결과를 보고서로 취합」 참고).
- **`tool.build.official` 값의 의미**: 생성 도구가 점검 스크립트에 기록하는 값입니다. 점검 묶음 목록이 `packs/official.txt`와 같고 posture 디렉터리에 생성하면 `true`가 기록됩니다. `tool.build.official` 값은 점검 스크립트의 출처를 증명하지 않습니다. 저장소 복제본에서 점검 묶음을 수정한 뒤 posture 디렉터리에 생성해도 `true`가 기록됩니다. 릴리스로 배포한 점검 스크립트는 서명과 같은 릴리스의 `SHA256SUMS`로 확인합니다. 결과의 `tool.build.packs[].sha256` 값은 릴리스 점검 스크립트의 `--list-packs`가 출력하는 값과 비교할 수 있습니다.
- **정적 검사**: `posturectl pack lint`는 점검 묶음 코드의 네트워크 접근, 동적 코드 실행, 설치, 호스트 변경, 일부 표현, `packs/` 아래의 다른 점검 묶음이 정의한 이름을 찾아 거부합니다. 정적 검사는 bash와 PowerShell 코드를 단순화해 읽고 금지 목록과 대조하는 방식이므로, 목록에 없는 형태로 같은 동작을 작성한 코드는 통과합니다. 정적 검사는 점검 묶음 코드의 검토를 대신하지 않으며, 코드의 실행을 격리하지 않습니다. 검사를 통과한 점검 묶음도 전체 권한으로 실행됩니다.
- **opsbom posture가 제공하지 않는 기능**: 공식 점검 항목과 다른 표준의 대응표, 점검 묶음 서명, 점검 묶음 등록소, 실행 시점의 점검 묶음 불러오기. 점검 묶음은 자체 `mappings/`에 다른 체계의 참조 ID를 둘 수 있으며, 이 값은 결과에 `refs`로 기록됩니다.

```sh
python3 tools/posturectl.py pack list                                   # 공식 점검 묶음과 추가한 점검 묶음
python3 tools/posturectl.py pack add ../acme-web                        # 디렉터리에서 추가
python3 tools/posturectl.py pack add https://example.org/acme-web.git --ref v0.1.0
python3 tools/posturectl.py build --out-dir /tmp/custom                 # 공식 점검 묶음, 이어서 추가한 점검 묶음
python3 tools/posturectl.py pack remove acme-web
```

| 명령 | 동작 |
|---|---|
| `pack list` | 점검 묶음별 ID, 버전, 종류, 라이선스, 플랫폼별 항목 수, SHA-256, 출처(`official` 또는 기록한 출처) 출력 |
| `pack add SOURCE [--ref REF] [--path DIR] [--replace]` | 점검 묶음을 검증하고 정적 검사하며, 공식 점검 묶음과 기록된 점검 묶음에 이 점검 묶음을 더해 메모리에서 생성해 본 뒤 `packs/<id>`로 복사하고 `packs.lock`에 기록. 공식 ID와 이미 있는 ID는 거부하며, 추가한 점검 묶음은 `--replace`로 교체. git URL은 아래 설명 참고 |
| `pack remove ID` | `packs/<ID>`와 `packs.lock`의 해당 행을 삭제. 공식 점검 묶음은 거부 |
| `pack verify` | 추가한 점검 묶음의 SHA-256을 `packs.lock`과 비교하고, 공식 점검 묶음도 아니고 기록도 없는 디렉터리와 중단된 `pack add`가 남긴 `packs/.<id>.old`, `packs/.<id>.new`를 보고 |
| `pack lint DIR_OR_ID` | 정적 검사만 실행(`/`가 포함된 인자는 디렉터리로 처리) |
| `build [--packs LIST] --out-dir DIR [--platform linux\|windows]` | `pack verify`를 실행한 뒤 생성기를 실행. 기본 LIST는 공식 점검 묶음, 이어서 `packs.lock` 순서의 추가 점검 묶음 |
| `new pack ID --kind K --license SPDX [--publisher NAME] [--dir PARENT]` | `PARENT/ID/pack.tsv` 생성 |
| `new item PACK ID --platform P --control C --severity S --category C --title T [--profile NAME] [--risk R]` | 점검 코드를 작성하기 전까지 `MANUAL`을 기록하는 항목과 그 목록 행, `order.txt` 행, 프로필 행 생성 |

git URL에서 `pack add`를 실행하는 경우의 규칙은 다음과 같습니다.

- `--ref`에는 태그나 전체 커밋 ID를 지정합니다. 축약한 커밋 ID는 거부합니다. 태그나 분기의 이름과 같은 전체 커밋 ID도 거부합니다.
- URL에는 사용자 정보와 쿼리·프래그먼트 부분(`?`, `#`)을 포함할 수 없습니다. ssh 사용자 이름은 허용하며, `packs.lock`에는 기록하지 않습니다.
- 점검 묶음의 파일은 체크아웃 없이 해당 커밋의 객체에서 기록합니다. 저장소나 git 설정의 필터는 적용되지 않습니다. 점검 묶음 안이나 점검 묶음까지의 경로에 심볼릭 링크나 하위 모듈이 있으면 거부합니다. 파일별 크기(64 KiB), 점검 묶음 전체 크기(4 MiB), 파일 수(2,000개)는 파일을 읽기 전에 해당 커밋의 파일 목록으로 확인합니다.
- `--path`에는 저장소 안의 점검 묶음 디렉터리를 지정합니다.

중단된 실행이 `packs/.<id>.old`나 `packs/.<id>.new`를 남기면 해당 ID의 `pack add`는 중단되고 `pack verify`는 실패합니다. 두 명령 모두 해당 디렉터리 이름을 출력합니다.

`posturectl`의 종료 코드는 `0`(완료), `1`(검사 실패: `pack verify`, `pack lint`, `pack verify`로 중단된 생성), `2`(사용법 또는 구성 오류. 표준 오류에 한 줄 출력)입니다. `packs.lock`은 공식 저장소에 포함하지 않습니다. 이 파일이나 공식이 아닌 점검 묶음 디렉터리가 공식 저장소에 커밋되면 시험이 실패합니다.

## 여러 서버의 결과를 보고서로 취합

1. 각 서버의 결과 디렉터리를 보고서를 생성할 컴퓨터의 한 디렉터리 아래로 복사합니다(예: `results/H01/`, `results/H02/`). Linux의 결과 파일은 root만 읽을 수 있으므로 root 권한으로 복사합니다.
2. 보고서 도구를 실행합니다. `-o report`는 출력 디렉터리이며 그 안에 보고서 파일이 생성됩니다.

```sh
python3 posture_report.py results/ -o report --title "서버 점검" --cdx
```

지정한 경로 아래의 `results.json`을 모두 읽어 `report.html`(한국어, 단일 파일), `matrix.csv`, `findings.csv`를 생성합니다. `--cdx`를 지정하면 CycloneDX 1.7 형식의 `posture.cdx.json`도 생성합니다. 보고서 도구는 자산 ID(지정하지 않았으면 호스트 이름)로 호스트를 구분하고, 같은 ID의 결과가 여럿이면 가장 최근 결과만 사용합니다. 이름이 같은 서버의 결과가 합쳐지지 않도록 서버마다 고유한 `--asset-id`를 지정해 주세요. Python 3 표준 라이브러리만 사용합니다. 보고서 도구와 같은 디렉터리에 `schema/posture-result.schema.json`이 있어야 하며, 이 파일이 없으면 표준 오류에 한 줄을 출력하고 종료합니다. 한국어 항목 문구는 같은 디렉터리의 `catalog/`에서 읽으며, `catalog/`가 없으면 모든 결과에 결과 파일에 기록된 항목 이름을 표시합니다. 결과의 `pack`, `refs`, `profiles`, `tool.build` 값이 `schema/posture-result.schema.json`의 형식과 맞지 않으면 보고서 도구는 표준 오류에 한 줄을 출력하고 파일을 생성하지 않습니다.

보고서는 점검 묶음과 빌드 정보를 다음과 같이 표시합니다.

- **한국어 항목 문구**: `catalog/`의 한국어 항목 이름, 판단 기준, 유의 사항과 KISA 상세가이드 참고 점검 항목 기준은 `tool.build.official: true`를 기록한 점검 스크립트의 결과와 버전 1.0.0의 결과에만 적용합니다. 보고서 도구는 `catalog/`의 문구를 점검 묶음 ID와 항목 ID의 조합으로 찾습니다. 그 밖의 결과에는 결과 파일에 기록된 항목 이름(영문)을 표시하며, 판단 기준, 유의 사항, 적용 시 영향 문구가 없습니다.
- **같은 ID의 항목**: 다른 점검 묶음이나 다른 빌드의 항목이 공식 항목과 같은 ID를 사용하면 별도의 행으로 표시합니다. 이때 공식 빌드의 행은 ID만 표시하고, 나머지 행은 `<ID> (<점검 묶음>)`으로 표시합니다.
- **점검 스크립트 빌드 정보**: `tool.build.official: false`인 결과가 있으면 `report.html`에 「점검 스크립트 빌드 정보」 절이 생기며, 해당 서버별로 결과에 기록된 점검 묶음의 ID, 버전, SHA-256을 표시합니다. `tool.build.official: false`인 결과의 항목 상세에는 그 사실을 알리는 문장이 표시됩니다.
- **열**: `report.html`의 점검 대상 표에는 `--profile`로 실행한 결과가 있을 때 「프로필」 열이 생깁니다. `findings.csv`에는 결과에 `profiles`(빈 목록 제외), `pack`, `refs`가 있을 때 각각 「프로필」, 「점검 묶음」, 「참조」 열이 추가됩니다. 항목 상세에는 「점검 묶음 <ID>」와 「참조 <체계>: <참조 ID>」가 표시됩니다.
- **KISA 고지**: `report.html`은 `kisa-2026` 점검 묶음의 결과나 버전 1.0.0의 결과가 있을 때 KISA 상세가이드에 관한 고지 문구를 표시합니다. 그 밖의 보고서에는 가이드를 언급하지 않는 고지 문구를 표시합니다.
- **가이드 출처**: `report.html`의 항목 코드 출처 문장과 `posture.cdx.json`의 가이드 링크는 `tool.build.official: true`를 기록한 점검 스크립트의 `kisa-2026` 점검 묶음 결과나 버전 1.0.0의 결과가 있을 때만 표시합니다.
- **CycloneDX**: 공식 점검 묶음의 점검 항목 기준은 `definitions.standards`에 RoundBird 소유로 기록하며, `tool.build.official: true`를 기록한 점검 스크립트의 결과와 버전 1.0.0의 결과 항목을 담습니다. KISA 상세가이드 참고 점검 항목 기준에만 가이드 링크를 붙입니다. 다른 점검 묶음의 항목과 `tool.build.official: false`인 빌드의 항목은 점검 묶음별 기준 `std:pack:<ID>`에 기록하며, 그 설명에 결과 파일에 기록된 버전과 SHA-256을 모두 나열합니다. 버전이 하나이면 `version` 필드에도 기록합니다. 서버 구성요소에는 `hexamind:posture:buildOfficial`과 점검 묶음별 `hexamind:posture:pack:<ID>`(값 `<버전>@<SHA-256>`) 속성을, 점검 항목에는 `hexamind:posture:pack`과 `hexamind:posture:ref:<체계>` 속성을 기록합니다.

## 요구 사항

| 스크립트 | 필요 |
|---|---|
| `posture_check.sh` | bash 4.2 이상, coreutils, grep, sed, awk, find. jq와 Python은 필요하지 않습니다 |
| `posture_check.ps1` | Windows PowerShell 5.1(64비트 Windows에서는 64비트 PowerShell) |
| `posture_report.py` | Python 3(표준 라이브러리만) |
| `tools/*.py` | Python 3.9 이상(표준 라이브러리만). CI는 Python 3.9에서 이 파일을 컴파일하고 생성기, `pack list`, `pack lint`를 실행합니다. git 저장소에서 점검 묶음을 추가할 때는 `git` 프로그램도 필요 |

## 알려진 한계

- **도메인 가입 호스트와 그룹 정책**은 시험하지 않았습니다. 그룹 정책이 반영된 뒤 호스트에 실제로 적용된 값을 읽으며, 보고서에 도메인 가입 여부를 표시합니다.
- **엔드포인트 보안 제품(EDR)이 동작하는 호스트**와 PowerShell 실행 정책이 제한된 호스트는 시험하지 않았습니다.
- **대용량 서버**: 파일시스템 검사는 검사 범위의 크기와 관계없이 항목별 제한 시간까지만 진행하며, 제한 시간을 넘기면 `MANUAL`로 기록합니다. 대용량 파일시스템의 소요 시간 자료는 공개하지 않았습니다.
- **운영체제 지원 종료 여부**는 스크립트에 내장된 표(Linux 2026-10, Windows 2026-10-22 기준)로 판정합니다. 표에 없는 빌드는 `MANUAL`입니다.
- **설정 파일은 실행하지 않고 읽습니다(Linux U-01, U-12, U-30, U-48, U-53, U-62, U-66)**: 셸 시작 파일과 서비스 설정은 해당 프로그램이 읽는 순서대로 읽기만 하며, 실행하거나 불러오지 않습니다. `/proc`, `/sys`, `/dev` 아래의 파일은 설정 파일로 읽지 않습니다. U-12는 대화형 bash 로그인 셸이 읽는 순서(`/etc/profile`과 이 파일이 불러오는 파일을 불러올 때마다, 이어서 `/etc/bashrc`)를 따르며, 대화형 비로그인 셸에서만 실행되는 문장은 증적으로만 기록합니다. U-30은 로그인 셸에서 시작한 대화형 비로그인 셸(시스템 bashrc)도 따르며 그 값은 요약에 "interactive non-login shells"로 구분해 표시하고, 셸 시작 파일을 읽지 않는 세션(`-` 없는 `su`, sftp, cron 작업, 원격 명령)에 `pam_umask`가 지정하는 umask도 판정합니다. `~/.bashrc` 같은 사용자별 파일은 읽지 않습니다. 다음의 경우는 `MANUAL`이며 요약에 해당 파일과 줄을 표시합니다. 스크립트가 판단하지 않는 조건(일반적인 시작 파일 확인과 계정 조건 외의 셸 조건문, 해석하지 않는 sshd `Match` 조건, rsyslog 필터와 `if` 블록, 입력에 연결된 rsyslog 규칙 집합, 해석하지 않는 syslog-ng 수신원·수준 필터)에 따라 값이 달라지는 경우, `umask`나 `TMOUT`을 `eval` 등 간접 형태로 설정하는 경우, 읽기 한도를 넘는 입력(텍스트 파일이 아닌 불러오기 대상(바이너리, FIFO, `/proc` 아래 경로), 4단계보다 깊거나 64개를 넘는 불러오기, 64개를 넘는 파일 패턴, 64KiB를 넘는 줄, 1000줄 넘게 닫히지 않은 따옴표, 64개를 넘는 sshd·rsyslog 포함 파일)입니다. vsftpd `banner_file`을 읽을 수 없으면 U-53과 U-62 모두 `MANUAL`입니다. vsftpd는 그 파일을 읽을 수 없는 동안 모든 연결을 거부합니다.
- **PAM 파일(Linux U-01, U-02, U-03, U-06, U-13, U-30)**: 줄은 Linux-PAM 1.6.0 이전 버전과 같은 방식으로 잇습니다. 역슬래시로 끝나는 줄은 빈 줄과 주석 줄을 제외한 다음 줄로 이어집니다(1.6.0부터는 빈 줄이나 주석 줄에서 끝남). 스택에 포함된 다른 파일은 따라가지 않습니다.
- **비밀번호 품질 설정(Linux U-02)**: 비밀번호 스택의 PAM 파일(`system-auth`와 `password-auth`, 또는 `common-password`)마다 따로 판정하고 가장 나쁜 결과를 반영합니다. `pam_pwquality`는 인수를 우선하고, 나머지는 설치된 libpwquality가 `/etc/security/pwquality.conf`와 `/etc/security/pwquality.conf.d`에서 읽는 설정을 그 버전(패키지 버전)이 읽는 방식대로 반영합니다. 디렉터리는 1.3.0부터 읽고(Amazon Linux 2와 CentOS 7의 1.2.3은 읽지 않음), `enforce_for_root`와 `enforcing`은 그 버전이 아는 경우에만 반영하며, 알 수 없는 설정, 잘못된 정수, 지나치게 긴 줄이 처음 나타나는 곳에서 그 파일 읽기를 멈추고 디렉터리에서는 전체 읽기를 멈춥니다(이때 `pwquality.conf`는 읽지 않음). `enforcing = 0`은 `FAIL`입니다. 여기서 읽지 못한 것이 설정을 바꿀 수 있으면(버전을 모름, 읽을 수 없는 파일, 일부 버전만 아는 설정) `MANUAL`이며 요약에 파일과 줄을 표시합니다. `pam_cracklib`은 자신의 인수만 반영하며, 인수에 `enforce_for_root`가 있어야 root에도 적용됩니다. `[minlen=4]`처럼 대괄호로 묶은 인수는 Linux-PAM과 같이 대괄호를 제외한 내용으로 반영하며, 내용에 공백이 있고 판정 대상 설정을 지정하면 `MANUAL`입니다. 복잡도 모듈이 거부한 비밀번호는 그 제어 플래그가 `requisite`이거나(대괄호 제어 플래그는 `maxtries`와 `authtok_err`의 동작이 `die`), 뒤의 모든 모듈이 앞 모듈의 비밀번호를 사용(`use_authtok` 또는 `use_first_pass`)할 때만 거부가 유지됩니다. 그렇지 않으면 뒤에 있는 `pam_unix`, `pam_pwhistory`, `pam_pwquality`, `pam_cracklib`이 이 인수 없이 비밀번호를 다시 묻고 설정하므로 `FAIL`이고, 그 밖의 모듈이나 복잡도 모듈 뒤의 포함 파일이 있으면 `MANUAL`입니다.
- **로그 파일(Linux U-67)**: `/var/log/wtmp`, `btmp`, `lastlog`는 그룹이 `utmp`인 경우 그룹 쓰기 권한도 허용합니다(664 이하). Ubuntu와 RHEL의 기본 설정입니다. logrotate가 같은 권한으로 남기는 `/var/log`의 `wtmp`·`btmp` 순환 보관 파일(`.N` 또는 `-YYYYMMDD`, 뒤에 `.gz`, `.xz`, `.bz2`, `.zst`가 붙는 경우 포함)도 같습니다. 그 밖의 순환 보관 파일과 접근 ACL이 있거나 ACL을 읽을 수 없는 파일은 다른 로그 파일과 같은 기준으로 판정합니다(`getfacl`이 설치되어 있으면 `getfacl`, 없으면 `ls -l`이 권한 뒤에 표시하는 `+`로 확인). `utmp` 그룹 예외는 다음 조건을 모두 만족할 때만 적용합니다. 파일의 gid가 `getent group utmp`의 gid와 같고, 같은 gid를 사용하는 다른 그룹 항목이 없으며, 그룹에 구성원이 없고(`getent group` 목록과 `getent group utmp`에 병합된 구성원 기준) 어느 계정의 기본 그룹도 아니어야 합니다. 조건에 맞지 않으면 증적에 이유를 기록합니다. `/etc/nsswitch.conf`의 `passwd`, `group`, `initgroups` 줄에 `files`와 `systemd` 외의 정보원(`sss`, `ldap` 등)이 있고 그 모듈이 설치되어 있으면 `getent`가 그 정보원의 계정과 그룹을 모두 나열하지 않을 수 있습니다. 이때 이 예외가 없으면 `FAIL`이 되는 경우에는 `MANUAL`로 판정합니다.
- **자격증명 파일(Linux X-04)**: `~/.ssh`에서 다른 사용자가 읽을 수 있는 `.pem` 파일 중 `CERTIFICATE`나 `TRUSTED CERTIFICATE` 블록과 빈 줄만 있는 파일은 집계하지 않습니다. 블록 밖에 다른 내용(PuTTY 키, RFC 4716 키 등)이 있으면 집계합니다. 파일은 해당 계정 소유의 일반 파일인 경우에만 읽으며(최대 1MiB, 내용은 기록하지 않음), 1MiB를 넘는 파일과 소유자나 종류가 다른 파일은 집계합니다.
- **홈 디렉터리의 파일(Linux U-14, U-27, X-04)**: 시작 파일, `.rhosts`, `.pem` 파일은 root나 해당 계정 소유의 일반 파일인 경우에만 읽습니다(X-04는 해당 계정 소유만). 심볼릭 링크를 따라가지 않고 FIFO에서 기다리지 않도록 한 번만 열며, 확인한 파일과 연 파일이 같을 때만 읽습니다. 확인한 뒤 열기 전에 바뀐 파일은 읽지 않습니다(U-14와 U-27은 `MANUAL`, X-04는 집계). 확인과 열기 사이에 해당 계정이 파일 자리에 FIFO를 넣으면 그 FIFO는 읽기용으로 대기 없이 열리며, 이때 그 FIFO에 쓰려고 기다리던 프로세스가 진행됩니다. FIFO에서는 아무것도 읽지 않고 읽기 프로세스를 종료합니다. bash와 coreutils로는 FIFO를 열기 전에 거부할 수 없습니다. `dd`와 `/proc`이 필요합니다.
- **홈 디렉터리의 링크(Linux U-24, X-04)**: 소유자와 권한은 경로 자체에서 읽으며, 심볼릭 링크를 따라가지 않습니다. 점검 경로에 링크가 있으면 증적에 기록하고 `MANUAL`로 판정합니다. 다른 파일이 `FAIL`이면 결과는 `FAIL`입니다. X-04는 `.ssh`, `.aws`, `.docker`, `.kube` 디렉터리가 링크인 경우에도 같으며, 그 아래의 파일은 읽지 않습니다. X-04는 홈 디렉터리와 이 디렉터리에 한 번씩만 들어가 그 디렉터리를 기준으로 파일을 읽으므로, 점검 중에 링크로 바뀐 디렉터리를 따라가지 않습니다. 확인한 뒤 들어가기 전에 바뀐 디렉터리는 읽지 않습니다(`MANUAL`).
- **들어갈 수 없는 홈 디렉터리(Linux U-14, U-24, U-27, X-04)**: 존재하지만 점검 스크립트가 들어갈 수 없는 홈 디렉터리(root를 권한 없는 사용자로 바꾸는 네트워크 파일시스템(NFS `root_squash`)에 있는 다른 계정의 홈 등)는 증적에 읽지 못한 것으로 기록하고, 다른 파일이 `FAIL`이 아니면 `MANUAL`로 판정합니다. X-04는 들어갈 수 없는 `.ssh`, `.aws`, `.docker`, `.kube` 디렉터리와 목록을 읽을 수 없는 `.ssh`도 같게 처리합니다. U-31은 홈 디렉터리 자체의 소유자와 권한만 읽으므로 디렉터리에 들어가지 않아도 됩니다. 상위 디렉터리를 탐색할 수 없는 홈 디렉터리는 디렉터리로 확인되지 않아 건너뜁니다.
- **SSH Match 블록(Linux U-01, U-62, X-03)**: 연결 조건 없이 실행한 `sshd -T`는 `Match` 블록을 반영하지 않고, `Match LocalPort` 블록이 있으면 실패합니다(이때 전역 값은 설정 파일에서 읽음). U-01, U-62, X-03은 설정 파일의 `Match` 블록을 직접 읽습니다. 어떤 연결에든 적용될 수 있는 블록이 설정을 약하게 하면 `FAIL`이고, 점검 스크립트가 조건을 판단하지 못하는 블록은 `MANUAL`입니다. `LocalPort`는 `Port`나 `ListenAddress` 줄에 있는 포트와, sshd, systemd(소켓 활성화), inetd 또는 확인되지 않은 프로세스의 수신 소켓이 열린 포트에 적용합니다(sshd는 `/etc/sysconfig/sshd`의 `-p` 같은 명령줄 옵션의 포트에서도 수신함). 수신 소켓 목록을 읽을 수 없으면 모든 포트에 적용합니다.
- **Linux 배포판**: Debian·Ubuntu 계열과 RHEL 계열을 대상으로 합니다. 그 밖의 배포판에서도 실행되지만 `MANUAL` 결과가 더 많습니다.
- **로그온한 사용자만(Windows)**: 사용자별 설정과 사용자별 설치 프로그램은 점검 시점에 로그온해 있는 사용자의 프로필에서만 읽습니다. 로그온하지 않은 사용자의 설정은 점검하지 않습니다.

시험 방법, 결과 형식의 버전 규칙, 항목 추가 방법은 [영문 문서](README.md)에 있습니다. 점검 묶음의 파일 형식, 항목 작성 규칙, 정적 검사 규칙은 [packs/README.md](packs/README.md)(영문)에 있습니다. 생성 대상 파일(`posture_check.sh`, `posture_check.ps1`, `catalog/kisa-*.tsv`, `tests/expect/*.expect`)은 직접 수정하지 않고 `tools/build_posture.py`로 생성합니다.

## 라이선스

이 디렉터리의 파일은 GNU Affero General Public License 3판(`AGPL-3.0-only`, [LICENSE](LICENSE))으로 배포합니다. 수집기를 포함한 opsbom 저장소의 나머지 파일은 Apache License 2.0([../LICENSE](../LICENSE))으로 배포합니다. `tools/build_posture.py`나 `tools/posturectl.py build`로 만든 점검 스크립트에는 코어와 선택한 점검 묶음의 코드가 모두 들어가므로, 점검 스크립트 전체에 AGPL-3.0-only가 적용됩니다. 점검 묶음의 파일에는 그 묶음의 라이선스가 적용되며, 그 라이선스는 이렇게 결합하는 것을 허용해야 합니다([packs/README.md](packs/README.md)(영문)의 「Licenses and sources」). KISA 항목이 참고한 가이드의 출처는 [NOTICE](../NOTICE)에 있습니다.
