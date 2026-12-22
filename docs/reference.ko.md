# opsbom 참조 문서

[README](../README.ko.md) · [보안 설정 점검](../posture/README.ko.md) · [폐쇄망 사용](offline.ko.md) · [English](reference.md)

SBOM 수집기(`rsbom_builder.sh`, `rsbom_builder.ps1`)와 osquery 변환기(`obom/`)의 옵션, 판정 규칙, 출력 형식, 운영 방법을 설명합니다.

## 옵션

- 명령줄 옵션이 같은 기능의 환경변수보다 우선합니다.
- Linux에서는 알 수 없는 옵션, 옵션 이름 없는 값, 형식에 맞지 않는 자산 ID, 기록할 수 없는 출력 경로를 지정하면 수집을 시작하지 않고 종료 코드 `2`로 중단합니다.
- Windows에서는 자산 ID, 자산 중요도, 환경변수의 값이 형식에 맞지 않으면 종료 코드 `2`, 알 수 없는 옵션이나 옵션 이름 없는 값을 지정하면 `1`로 중단합니다.

| 용도 | Linux 옵션 | Windows 옵션 | 환경변수 | 기본값 |
|---|---|---|---|---|
| 출력 파일 경로 (`-`는 Linux stdout) | `-o`, `--output` | `-OutputFile` | `OUTPUT_FILE` (Linux) | `opsbom.cdx.json` |
| 호스트 표시 이름 | `--env-name` | `-EnvName` | `ENV_NAME` | 호스트 이름 |
| 자산 ID (`[A-Za-z0-9._-]`, 64자 이하) | `--asset-id` | `-AssetId` | `ASSET_ID` | 없음 |
| 호스트 이름 제외 | `--no-hostname` | `-NoHostname` | `HX_NO_HOSTNAME=1` | 기록함 |
| 기기 지문 제외 | `--no-fingerprint` | `-NoFingerprint` | `HX_NO_FINGERPRINT=1` | 기록함 |
| 하드웨어 정보 제외 | `--no-hardware` | `-NoHardware` | `HX_NO_HARDWARE=1` | 기록함 |
| 포트별 프로세스 이름 | `--ports-process` (켬) | `-NoProcessNames` (끔) | `SUDO_PORTS=1`, `HX_NO_PROCESS_NAMES=1` | Linux 꺼짐 / Windows 켜짐 |
| 실행 중 서비스 수집 | `--services` | `-CollectServices` | `HX_COLLECT_SERVICES=1` | 꺼짐 |
| 공인 IP 보유 여부 (Linux 메타데이터 실패 시 `unknown`) | `--public-ip` | `-CollectPublicIp` | `HX_COLLECT_PUBLIC_IP=1` | 꺼짐 |
| 자산 중요도 (`1` 낮음, `2` 보통, `3` 높음, `4` 매우 높음) | — | `-AssetImportance` | `HX_ASSET_IMPORTANCE` | 없음 |
| 업데이트 정책 (`Auto`만 활성, 그 외 비활성) | — | — | `ENV_UPDATE_POLICY` (Linux) | `unknown` |
| OS PURL·CPE 수동 지정 | — | — | `OS_PURL_OVERRIDE`, `OS_CPE_OVERRIDE` (Linux) | 자동 판별 |
| 마지막 패치 날짜 수동 지정 (`YYYY-MM-DD`) | — | — | `LAST_PATCH_DATE` (Linux) | 자동 판별 |
| `jq` 바이너리 경로 | — | — | `JQ_BIN` (Linux, 변환기) | `PATH`의 `jq` |
| 도움말·버전 | `-h`, `--help`, `--version` | `-Help`, `-Version` | — | — |

### 옵션별 동작

**호스트 이름**

- 호스트 이름에 IP 주소가 포함되어 있으면(예: `ip-10-0-0-5`) `--env-name`으로 다른 이름을 지정합니다.
- `--no-hostname`을 지정하면 `--env-name` 값, 자산 ID, `unnamed-host` 순으로 대체해 기록합니다.

**프로세스 이름**

- Linux에서는 root로 실행해도 `--ports-process`를 지정해야 기록합니다.
- root가 아니면 암호 없는 `sudo`를 사용할 수 있을 때 `sudo -n`으로 조회합니다.

**환경변수의 값**

- `HX_NO_HOSTNAME`, `HX_NO_FINGERPRINT`, `HX_NO_HARDWARE`는 `0` 또는 `1`만 허용하며, 다른 값이면 중단합니다.
- `HX_COLLECT_SERVICES`, `HX_COLLECT_PUBLIC_IP`에 다른 값을 지정하면 Linux에서는 경고를 출력하고 무시하며, Windows에서는 종료 코드 `2`로 중단합니다.
- `SUDO_PORTS`는 `1`일 때만 동작합니다.

**하드웨어와 패치 날짜**

- `--no-hardware`는 CPU, 펌웨어, 시스템 제품명, 제조사를 제외하고 `hardware.measured=false`를 기록합니다.
- Linux의 마지막 패치 날짜는 dpkg 로그의 마지막 `install` 또는 `upgrade` 날짜이며, 없으면 dpkg 상태 파일이나 rpm·apk 데이터베이스의 수정 시각입니다.
- Linux에서는 어떤 패키지를 설치해도 마지막 패치 날짜가 바뀝니다.
- Windows의 마지막 패치 날짜는 가장 최근에 설치된 핫픽스의 날짜입니다.

**제외할 수 없는 항목**

운영체제 버전, 커널 버전, 설치된 패키지, 열린 포트, 방화벽 상태, 마지막 패치 날짜는 항상 기록합니다. 패키지 이름과 버전에 패키지를 만든 조직이 드러날 수 있습니다.

**기본 출력 파일 이름**

- 1.2.0부터 `opsbom.cdx.json`
- 이전 버전은 Linux `cdx.json`, Windows `obom_windows.json`

## Linux 실행 권한

방화벽 규칙을 모두 읽으려면 root 권한으로 실행합니다. root가 아니면 `sudo -n true`를 한 번 실행해 보고, 암호 없이 성공하면 아래의 읽기 전용 명령만 `sudo -n`으로 실행합니다.

- `ufw status verbose`
- `firewall-cmd --state`, `firewall-cmd --get-active-zones`, `firewall-cmd --zone=<zone> --list-all`
- `nft list ruleset`
- `iptables -t filter -S`, `iptables -t nat -S`, `iptables-legacy`로 같은 두 명령, `ip6tables -t filter -S`, `ip6tables-legacy -t filter -S`
- `cat /proc/net/ip_tables_names`, `cat /proc/net/ip6_tables_names`
- `ss -tulnp`(`--ports-process`를 지정했을 때만 실행. `ss`가 없거나 실패하면 `netstat -tulpen`)

`root` 권한과 암호 없는 `sudo`가 모두 없으면 포트별 인바운드 허용 여부는 모두 `unknown`으로 기록되며, 방화벽 상태도 활성화된 `ufw`/`firewalld` 서비스가 확인되는 경우 외에는 `unknown`입니다.

## 기록 범위와 실행 보안

**기록 범위**

- SBOM에는 호스트 정보가 포함되어 있으므로 외부에 공개되지 않도록 관리해야 합니다.
- 호스트 IP 주소와 기기 식별자 원문은 기록하지 않습니다.
- 컨테이너 이미지 내부 패키지는 수집하지 않습니다.
- 포트의 `endpoints`에는 바인드 범위를 나타내는 값만 기록합니다. `any`는 `0.0.0.0`, `loopback`은 `127.0.0.1`이며 `interface`에는 값이 없습니다.

**기기 지문**

- 기기 ID(`/etc/machine-id` 또는 `/var/lib/dbus/machine-id`, Windows는 `MachineGuid`)에 고정 접두어를 붙여 계산한 SHA-256입니다.
- DMI·SMBIOS 시스템 UUID를 읽을 수 있으면 이를 포함한 두 번째 해시도 기록합니다.
- 접두어가 공개되어 있으므로 기기 ID를 아는 사람은 같은 값을 계산할 수 있습니다.

**네트워크**

- 전송 대상을 지정하지 않으면 `--public-ip`의 공인 IP 확인 외에는 네트워크 요청을 전송하지 않습니다.

**Linux의 하위 도구 실행**

- `pip`, `npm`, `gem`은 시스템 디렉터리(`/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`)에서 먼저 찾고, 없으면 실행한 사용자의 `PATH` 중 절대 경로에서 찾습니다.
- `PYTHONPATH`, `RUBYOPT`, `NODE_OPTIONS`, `CURL_HOME`, `BASH_ENV` 같은 로더 변수를 제거하고 `HOME`은 `/etc/passwd` 기준으로 재설정합니다.
- `curl`은 `~/.curlrc`를 읽지 않으며, root로 실행하면 상속된 `TMPDIR`을 사용하지 않습니다.

## 인바운드 허용 여부

열린 포트마다 바인드 범위(`loopback`, `any`, `interface`), 인바운드 허용 여부, 사유 코드를 기록합니다.

| 값 | 판정 기준 |
|---|---|
| `blocked` | 리스너가 사용하는 모든 주소 체계에 기본 차단이 적용되어 있고 허용 규칙이 없음 |
| `restricted` | 기본 차단이 적용되어 있으며, 해당 포트 허용 규칙이 모두 출발지 주소를 제한함(Windows에서는 로컬 주소, 인터페이스, 일부 프로필로 제한한 규칙도 포함) |
| `open-any` | 출발지 제한 없는 허용 규칙이 존재하거나 기본 차단이 없음 |
| `unknown` | 호스트 방화벽 규칙만으로 판정할 수 없는 모든 경우 (UDP 포트 포함) |

판정은 호스트 방화벽 규칙만 반영하며 클라우드 보안 그룹, 상위 방화벽, NAT는 반영하지 않습니다.

**Linux에서 `unknown`이 되는 경우**

- 권한 부족(`CAP_NET_ADMIN` 없음)
- 루프백이 아닌 IPv6 주소가 있는데 IPv4와 IPv6 중 한쪽에만 규칙이 있음
- 인터페이스, 목적지, 부정 조건이나 해석하지 못한 조건이 있는 규칙
- 서비스 이름 집합이 있거나 입력 체인이 여러 개임
- nftables와 legacy iptables 규칙이 서로 다름
- ufw가 직접 추가한 규칙과 섞여 있거나, 기본 허용에 거부 규칙이 있음
- ufw 애플리케이션 프로필
- 서비스를 나열한 firewalld 영역
- NAT 규칙에 나오는 포트

`network.firewallEnabled`는 ufw나 firewalld가 동작 중이면 `true`이고, 그 밖에 기본 차단 여부를 판정할 수 없으면 `unknown`입니다.

**Windows에서 `unknown`이 되는 경우**

- System이 소유한 포트(예: 139, 445, 5985)와 보호된 프로세스의 포트
- 조건을 해석하지 못한 규칙이 적용된 포트
- 타사 방화벽 제품이 등록되어 있거나 활성 인바운드 규칙이 5,000개를 넘으면 모든 포트

**Windows에서 반영하지 않는 것**

- VPN, 오버레이 클라이언트 같은 다른 필터링 공급자
- `HNetCfg.FwProducts`와 보안 센터에 등록되지 않은 타사 방화벽

## 보안 에이전트 동작 여부

제품 이름을 정해진 목록과 대조한 결과이며, `true`, `false`, `unknown` 중 하나로 기록합니다. 제품 이름은 기록하지 않습니다.

| 속성 | 운영체제 | 대조하는 제품 |
|---|---|---|
| `network.edrXdrEnabled` | Linux | CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint, Carbon Black, Trend Micro Deep Security, Sophos, Wazuh, Elastic Agent, Falco, Cybereason, Cortex XDR, ClamAV 실시간 감시(`clamonacc`. `clamd`만 실행 중이면 제외) |
| `network.edrXdrEnabled` | Windows | Microsoft Defender 바이러스 백신, 보안 센터가 실시간 감시 중으로 보고하는 백신(Windows 10, 11), Defender for Endpoint, CrowdStrike Falcon, SentinelOne, Carbon Black, Cylance, Cortex XDR, Wazuh, ESET |
| `network.ipsIdsEnabled` | Linux | Suricata, Snort, Zeek, CrowdSec, fail2ban, psad, OSSEC, Wazuh |
| `network.ipsIdsEnabled` | Windows | 대조하지 않음(항상 `unknown`) |

- Linux의 `false`는 보호 수단이 없다는 뜻이 아니라 목록의 제품을 찾지 못했다는 뜻입니다.
- Windows Server에는 보안 센터가 없어 목록에 없는 제품은 `unknown`입니다.
- 실제 설치본으로 테스트한 제품은 Microsoft Defender와 ClamAV이며 나머지는 테스트하지 않았습니다.

## SBOM 형식

| 내용 | CycloneDX 1.7 필드 |
|---|---|
| 호스트 | `metadata.component`(유형 `platform`, 1.2.0 이전은 `device`) |
| 패키지 | `components` |
| CPU, 펌웨어 | `components`(유형 `device`, `firmware`) |
| 열린 포트 | `services` |
| 수집기 고유 값 | `hexamind:obom:` 네임스페이스의 속성 |

`hexamind:obom:packages.measured`는 패키지 관리자(Linux: dpkg·rpm·apk·pacman, Windows: 레지스트리 Uninstall 키)를 읽었는지 나타냅니다. `true`가 아니면 `components`에 패키지가 없으며, 이는 설치된 패키지가 없다는 뜻이 아니라 측정하지 못했다는 뜻입니다.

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
    {
      "type": "library",
      "name": "libssl3t64",
      "version": "3.0.13-0ubuntu3.4",
      "purl": "pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3.4?arch=amd64&distro=ubuntu-24.04&upstream=openssl"
    }
  ],
  "services": [
    {
      "name": "sshd",
      "endpoints": ["tcp://0.0.0.0:22"],
      "properties": [
        { "name": "hexamind:obom:bindScope", "value": "any" },
        { "name": "hexamind:obom:allowance", "value": "restricted" }
      ]
    }
  ]
}
```

### 다른 도구로 SBOM 읽기

**형식 검증과 osv-scanner**(2026-12-05, Linux 배포판 15종의 컨테이너)

- 모든 SBOM이 공식 CycloneDX 1.7 JSON 스키마 검증을 통과했습니다.
- `cyclonedx-cli` 0.33.1로 확인한 SBOM 30개도 모두 통과했습니다.
- osv-scanner 2.7.1은 `.cdx.json`으로 끝나는 파일만 읽으며 Debian, Ubuntu, Alpine, PyPI, npm, RubyGems 패키지를 대조하고 RPM 패키지는 제외합니다.

**이미지 직접 스캔과 SBOM 스캔 비교**(2026-12-22, opsbom 1.2.0)

이전 이미지 8종을 직접 스캔한 결과와 그 안에서 수집한 SBOM을 스캔한 결과입니다. 스캐너와 데이터베이스는 같으며, `tests/scanners.sh`로 다시 비교할 수 있습니다.

| 이미지 | Trivy 0.77.0 (이미지 / SBOM) | grype 0.119.0 (이미지 / 그중 SBOM에서도 찾은 건수) |
|---|---|---|
| Ubuntu 24.04 | 319 / 319 | 347 / 340 |
| Debian 12 | 372 / 372 | 351 / 347 |
| Alpine 3.18 | 38 / 38 | 53 / 51 (`--add-cpes-if-none`) |
| Rocky Linux 9 | 690 / 690 | 1287 / 1287 |
| RHEL 9 (UBI) | 1231 / 1231 | 1248 / 1248 |
| Oracle Linux 9 | 2 / 2 | 23 / 23 |
| AlmaLinux 9 | 659 / 0 | 1289 / 1289 |
| Amazon Linux 2023 | 593 / 0 | 244 / 244 |

**Trivy**

- 패키지 URL의 네임스페이스가 Trivy가 정한 배포판 이름과 같을 때만 패키지를 읽습니다.
- AlmaLinux와 Amazon Linux는 이름이 달라 취약점이 있어도 표시되지 않습니다.
- 표에 없는 배포판은 측정하지 않았습니다.
- AlmaLinux, Amazon Linux와 표에 없는 배포판에서는 grype를 사용합니다.

**grype**

일부 Alpine 패키지를 CPE로만 대조하므로 `--add-cpes-if-none`이 필요합니다.

**Windows**

두 스캐너 모두 Windows Server 2022 SBOM을 오류 없이 읽지만, 운영체제와 프로그램을 식별하지 못해 결과가 0건입니다.

**스캐너 호환을 위해 기록하는 값**

- 비교표에서 Trivy가 읽은 6종은 운영체제 이름을 Trivy 식별자(`ubuntu`, `debian`, `alpine`, `rocky`, `redhat`, `oracle`)로 기록하고, 원래 이름은 `hexamind:obom:os.name`에 기록합니다.
- dpkg와 apk 패키지의 원본 패키지는 `aquasecurity:trivy:SrcName`, `aquasecurity:trivy:SrcVersion`에 기록합니다.
- 1.2.0부터 apk 패키지의 원본 패키지 이름이 다르면 패키지 URL에 `upstream=`을 추가합니다.

## osquery

osquery 5.0.0 이상을 운영하는 호스트에서는 수집기 대신 `obom/osquery-obom.pack.conf` 팩과 `obom/obom-convert.sh` 변환기를 사용할 수 있습니다. 팩을 `osquery.conf`의 `packs`에 등록한 뒤 스냅샷 로그를 변환합니다.

```sh
bash obom/obom-convert.sh --output host01.cdx.json
```

**입력과 출력**

- 기본 입력은 `/var/log/osquery/osqueryd.snapshots.log`이며 `--input` 또는 `OSQUERY_SNAPSHOT_LOG`로 변경할 수 있습니다.
- `--output`(또는 `-o`)을 지정하지 않으면 표준 출력에 기록합니다.
- `--env-name`, `--asset-id`, `--no-hostname`, `--no-fingerprint`, `--no-hardware`와 `HX_NO_HOSTNAME`, `HX_NO_FINGERPRINT`, `HX_NO_HARDWARE`는 수집기와 같습니다.

**수집기와의 차이**

- 패키지는 dpkg와 rpm만 기록합니다.
- 포트별 인바운드 허용 여부와 실행 중 서비스는 기록하지 않습니다.
- osquery가 읽은 프로세스 이름은 항상 기록합니다.
- 열린 포트의 바인드 주소와 인터페이스 주소는 osquery 로그에 남으며 SBOM에는 기록하지 않습니다.
- CPU는 브랜드 이름만 기록하고, 업데이트 정책은 항상 `unknown`입니다.
- 공인 IP 확인(`HX_COLLECT_PUBLIC_IP=1`)은 로그의 인터페이스 주소를 사용하며, 이 기능을 사용하지 않으면 팩에서 `obom_interface_addresses` 쿼리를 삭제해도 됩니다.

**쿼리 주기**

| 주기 | 항목 |
|---|---|
| 10분 | 포트, 인터페이스 주소, 방화벽, 보안 에이전트 |
| 1시간 | 플랫폼 정보 |
| 24시간 | 운영체제 버전, 커널, 시스템 정보, 패키지 |

모든 항목이 기록된 로그는 osqueryd를 시작하고 24시간이 지나야 생성됩니다.

**다른 호스트의 로그**

- 로그의 호스트 이름이 현재 호스트와 다르거나 둘 이상의 `hostIdentifier`가 섞여 있으면 변환을 거부합니다.
- `--allow-foreign-host`를 지정하면 가장 최근 `system_info`의 호스트를 변환하며, 다른 호스트의 로그이면 기기 지문과 마지막 패치 날짜를 제외합니다.

**버전**

- osquery 4.9에서는 팩이 실행되지 않으며 오류 메시지도 출력되지 않습니다.
- RPM 패키지 URL의 `upstream`과 Rocky Linux, AlmaLinux, CentOS, Oracle Linux 구분은 1.2.0부터 지원하므로 팩과 변환기를 함께 교체합니다.

**전송**

`--sink hexamind`로 전송하며, systemd 자격증명 `hx_api_key`에서도 키를 읽습니다.

## Hexamind Platform으로 전송

| Linux | Windows | 설명 |
|---|---|---|
| `HX_ENDPOINT` | `$env:HX_ENDPOINT` / `-Endpoint` | 서버 주소 (끝 `/` 제거 후 `/api/environments/ingest` 결합) |
| `HX_API_KEY` | `$env:HX_API_KEY` | 수집용 자격증명 (`-ApiKey`는 키가 명령줄에 노출되므로 권장하지 않음) |
| `HX_API_KEY_FILE` | `$env:HX_API_KEY_FILE` | 파일에서 키 로드 (Linux: root나 실행자가 소유하고 그룹과 다른 사용자에게 쓰기 권한이 없는 일반 파일. Windows: 관리자만 읽을 수 있게 직접 설정하며 스크립트는 확인하지 않음) |
| `HX_ALLOW_HTTP` | `$env:HX_ALLOW_HTTP` | `1`일 때만 테스트용 `http://` 허용 (그 외에는 루프백을 제외하고 HTTPS로만 전송) |
| — | `-SkipSend` | 전송 비활성화 |

- 전송 주소와 키가 모두 있을 때만 전송합니다.
- 본문은 키로 서명·암호화하며, 전송에 성공하면 로컬 SBOM 파일을 삭제합니다.
- 호스트 이름, 기기 지문, 자산 ID가 모두 없으면 전송하지 않고 로컬 파일을 유지합니다(종료 코드 `1`).
- 키가 노출되면 Hexamind Platform에서 즉시 비활성화합니다.

### Linux 종료 코드

| 코드 | 의미 |
|---|---|
| `0` | SBOM 기록 완료. 전송을 설정했으면 전송까지 완료 |
| `1` | `jq`가 없어 수집하지 못함. 또는 전송 실패나 전송 설정 오류(로컬 파일 유지) |
| `2` | 사용법 오류 |

전송과 관련해 종료 코드 `1`이 되는 경우

- 키와 주소 중 하나만 지정
- `openssl` 또는 `curl`이 없거나 필요한 버전보다 낮음
- 키 파일을 읽을 수 없거나, 비어 있거나, 소유자·권한·종류가 조건에 맞지 않음
- 주소가 `https://`가 아님
- 암호화에 실패했거나 서버 응답이 200이나 201이 아님
- 호스트 이름, 기기 지문, 자산 ID가 모두 없음

변환기의 `--sink hexamind`는 키 파일이 조건에 맞지 않으면 전송하지 않고 오류로 중단합니다.

### Windows 종료 코드

자산 ID, 자산 중요도, 환경변수의 값이 형식에 맞지 않으면 `2`입니다. 다음 경우에는 `1`입니다.

- 키와 주소 중 하나만 지정했거나 키 파일을 읽을 수 없음
- 전송에 사용할 수 없는 주소, 필요한 버전보다 낮은 .NET, 전송 실패
- 호스트 이름, 기기 지문, 자산 ID가 모두 없음
- 알 수 없는 옵션 또는 옵션 이름 없는 값
- SBOM 파일 저장 실패

### SBOM 파일 권한

- Linux에서는 수집기를 실행한 사용자만 파일을 읽을 수 있습니다(권한 600). `sudo`로 실행하면 소유자는 root입니다.
- 사용자 계정 소유로 저장하려면 `sudo bash rsbom_builder.sh -o - > opsbom.cdx.json`으로 실행합니다.
- Windows 로컬 드라이브에서는 현재 사용자, Administrators, SYSTEM만 접근할 수 있습니다.
- Windows의 UNC·네트워크 경로에는 해당 폴더의 접근 제어가 적용됩니다.

## 여러 호스트에서 실행

상주 프로그램과 예약 실행 기능이 없으므로 SSH, cron, systemd 타이머 같은 기존 도구로 실행합니다.

**자산 ID와 파일 이름**

- 호스트마다 바뀌지 않는 고유한 `--asset-id`(예: CMDB의 자산 ID, 클라우드 인스턴스 ID)를 지정합니다.
- 호스트 이름은 중복될 수 있고, 복제한 이미지는 기기 지문이 같습니다.
- 실행할 때마다 기존 파일을 교체하므로 호스트별로 다른 출력 파일(예: `-o /var/lib/opsbom/host01.cdx.json`)을 지정합니다.

**SSH로 실행**

- 대상 호스트에 `jq`가 설치되어 있고 `sudo`가 암호를 묻지 않아야 합니다.
- 원격 명령줄은 그 호스트의 다른 사용자에게 보이므로 `HX_API_KEY`를 입력하지 않습니다.

```sh
ssh host01 'sudo bash -s -- -o - --asset-id host01' < rsbom_builder.sh > host01.cdx.json
```

**cron으로 정기 전송**

키는 root가 소유한 권한 600 파일에 저장합니다. 다음은 `/etc/cron.d/opsbom`의 예입니다.

```sh
0 3 * * * root HX_API_KEY_FILE=/etc/opsbom/key HX_ENDPOINT=https://<Hexamind 주소> bash /usr/local/sbin/rsbom_builder.sh --asset-id host01 -o /var/lib/opsbom/host01.cdx.json
```

### Hexamind Platform의 호스트 구분

- 재사용 가능한 수집 키 하나를 여러 호스트에서 사용할 수 있습니다.
- 자산 ID, 기기 지문, 호스트 이름 순으로 기존 환경과 대조합니다.
- 기기 지문이 같은 호스트(복제한 이미지)는 환경 하나를 갱신합니다.
- 기기 지문이 다른 호스트가 같은 자산 ID를 사용하면 수집기가 경고를 출력합니다.
- 자산 ID 없이 이름이 다른 환경에 연결되면 Linux 수집기가 경고를 출력합니다.
- 출발지 주소별로 분당 전송 횟수를 제한하므로 같은 NAT를 사용하는 호스트는 실행 시각을 분산합니다.
- 플랜에 따라 환경 수가 제한될 수 있습니다.
- 만료되거나 비활성화된 키로 전송하면 서버가 HTTP 401로 응답합니다.
- 거부된 전송은 다시 시도하지 않고 종료 코드 `1`로 종료하며 로컬 파일을 유지합니다.

## 릴리스

최신(latest) 릴리스에는 다음 파일이 항상 포함됩니다.

- 수집기 `rsbom_builder.sh`, `rsbom_builder.ps1`
- osquery 변환기 `obom-convert.sh`, `osquery-obom.pack.conf`
- 보안 설정 점검 스크립트 `posture_check.sh`, `posture_check.ps1`
- 보고서 도구 `opsbom-posture-report.zip`(1.2.1부터)
- 검증 파일 `.sig`, `SHA256SUMS`, `rsbom-dist-pubkey.pem`, `rekor.json`

## 요구 사항

| 구성요소 | 필수 (최소 버전) | Hexamind 전송 시 추가 필요 |
|---|---|---|
| Linux 수집기 | bash 4.2, jq 1.5, `ss` 또는 `netstat` (포트 수집) | OpenSSL 1.1.1, curl 7.55 |
| Windows 수집기 | Windows PowerShell 5.1 | .NET Framework 4.7.2 |
| osquery 변환기 | osquery 5.0.0, bash, jq | OpenSSL 1.1.1, curl 7.55 |

- `ss`와 `netstat`이 모두 없으면 경고를 출력하고 열린 포트를 미측정으로 기록합니다.
- CentOS 7에서는 `jq`를 EPEL에서만 설치할 수 있습니다.
- 점검 스크립트와 보고서 도구의 요구 사항은 [점검 스크립트 안내](../posture/README.ko.md#요구-사항)에 있습니다.

## 테스트한 플랫폼

컨테이너와 가상 머신에서 테스트했으며, 실제 운영 서버, 도메인 가입 서버, EDR이 동작하는 서버에서는 테스트하지 않았습니다.

| 대상 | 테스트한 운영체제 |
|---|---|
| Linux 수집기(컨테이너) | Ubuntu 18.04 ~ 24.04, Rocky Linux 9, Amazon Linux 2와 2023, Alpine 3.20, openSUSE Leap 15.6 |
| Windows 수집기(PowerShell 5.1) | Windows Server 2019, 2022, 2025, Windows 10, 11 |
| Hexamind Platform으로 전송 | Ubuntu 24.04, Rocky Linux 9, Alpine 3.20, Debian 12, Windows Server 2022 |

- Windows Server 2016에서는 테스트하지 않았습니다.
- SSH 실행 예시는 `ssh` 대신 `docker exec -i`로 확인했습니다.
- Amazon Linux 2와 CentOS 7에서는 수집만 할 수 있습니다. 두 배포판의 OpenSSL 1.0.2로는 전송할 수 없습니다.
