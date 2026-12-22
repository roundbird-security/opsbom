# opsbom 참조 문서

OBOM 수집기(`rsbom_builder.sh`, `rsbom_builder.ps1`)와 osquery 변환기의 상세 설명입니다. 개요는 [README](../README.ko.md)에, 보안 설정 점검은 [점검 스크립트 안내](../posture/README.ko.md)에 있습니다. [English](reference.md)

## 옵션

수집기는 한 번 실행해 파일 하나를 저장하고 종료합니다. `--help`(Linux)와 `-Help`(Windows)는 명령줄 옵션을 출력합니다. 환경변수로만 지정하는 설정은 아래 표와 스크립트 머리말에 있습니다. 옵션은 같은 뜻의 환경변수보다 우선합니다. 알 수 없는 옵션을 지정하면 수집을 시작하지 않고 중단합니다.

| 용도 | Linux 옵션 | Windows 옵션 | 환경변수 | 기본값 |
|---|---|---|---|---|
| 산출물 경로 | `-o`, `--output` | `-OutputFile` | `OUTPUT_FILE`(Linux) | `opsbom.cdx.json` |
| 호스트에 기록할 이름 | `--env-name` | `-EnvName` | `ENV_NAME` | 호스트 이름 |
| 자산 ID(`[A-Za-z0-9._-]`, 64자 이내) | `--asset-id` | `-AssetId` | `ASSET_ID` | 없음 |
| 호스트 이름을 기록하지 않음 | `--no-hostname` | `-NoHostname` | `HX_NO_HOSTNAME=1` | 기록함 |
| 기기 지문을 기록하지 않음 | `--no-fingerprint` | `-NoFingerprint` | `HX_NO_FINGERPRINT=1` | 기록함 |
| 하드웨어 정보를 기록하지 않음 | `--no-hardware` | `-NoHardware` | `HX_NO_HARDWARE=1` | 기록함 |
| 포트를 사용하는 프로세스 이름 | `--ports-process`로 켬 | `-NoProcessNames`로 끔 | `SUDO_PORTS=1`, `HX_NO_PROCESS_NAMES=1` | Linux 꺼짐, Windows 켜짐 |
| 실행 중 서비스 | `--services` | `-CollectServices` | `HX_COLLECT_SERVICES=1` | 꺼짐 |
| 공인 주소 보유 여부(있음·없음. Linux에서는 클라우드 메타데이터 조회에 실패하면 `unknown`) | `--public-ip` | `-CollectPublicIp` | `HX_COLLECT_PUBLIC_IP=1` | 꺼짐 |
| 자산 중요도 `1`~`4`(낮음, 보통, 높음, 매우 높음) | | `-AssetImportance` | `HX_ASSET_IMPORTANCE` | 없음 |
| 업데이트 정책. `Auto`면 켜짐, 그 밖의 값이면 꺼짐으로 기록 | | | `ENV_UPDATE_POLICY`(Linux) | `unknown` |
| 운영체제의 패키지 URL·CPE 지정 | | | `OS_PURL_OVERRIDE`, `OS_CPE_OVERRIDE`(Linux) | 자동 판별 |
| 마지막 패치 날짜 지정(`YYYY-MM-DD`) | | | `LAST_PATCH_DATE`(Linux) | 자동 판별 |
| jq 프로그램 경로 | | | `JQ_BIN`(Linux, 변환기) | `PATH`의 `jq` |
| 도움말, 버전 | `-h`, `--help`, `--version` | `-Help`, `-Version` | | |

참고:

- 옵션 이름 없이 값만 지정하면 알 수 없는 옵션과 같이 실행을 중단합니다.
- `--env-name`: 호스트 이름에 주소가 들어 있으면(`ip-10-0-0-5`) 지정해 주세요.
- 형식에 맞지 않는 자산 ID를 지정해도 수집을 시작하지 않고 중단합니다.
- `-o -`(Linux)는 파일 대신 표준 출력으로 내보냅니다.
- `--no-hostname`은 이름 자리에 `--env-name` 값을 기록하고, 없으면 자산 ID, 그것도 없으면 `unnamed-host`를 기록합니다.
- `--no-hardware`는 CPU, 펌웨어, 시스템 제품명, 제조사를 기록하지 않고 `hardware.measured=false`를 남깁니다.
- 프로세스 이름을 기록하려면 root로 실행하는 경우에도 `--ports-process`를 지정해야 합니다. root가 아니면 수집기는 암호 없는 sudo가 가능할 때 sudo로 프로세스 이름을 읽습니다.
- `HX_NO_HOSTNAME`, `HX_NO_FINGERPRINT`, `HX_NO_HARDWARE`의 값은 `1` 또는 `0`이며, 다른 값이면 실행을 중단합니다. `HX_COLLECT_SERVICES`와 `HX_COLLECT_PUBLIC_IP`는 Linux에서는 다른 값을 경고와 함께 무시하고, Windows에서는 실행을 중단합니다(종료 코드 2). `SUDO_PORTS`는 값이 `1`일 때만 켜집니다.
- 사용법 오류는 수집을 시작하기 전에 종료 코드 `2`로 끝납니다. 알 수 없는 옵션, 옵션 이름 없는 값, 형식에 맞지 않는 자산 ID나 켜고 끄는 값, 디렉터리인 산출물 경로, 없거나 기록할 수 없는 산출물 디렉터리가 이에 해당합니다.
- 마지막 패치 날짜는 가장 최근에 패키지를 설치하거나 업그레이드한 날짜입니다. dpkg 로그의 마지막 `install`·`upgrade` 줄의 날짜를 사용하고, 그 줄이 없으면 dpkg 상태 파일이나 rpm·apk 데이터베이스의 수정 시각을 사용합니다. 어떤 패키지를 설치해도 이 값이 바뀝니다.
- 운영체제 이름과 버전, 커널 버전, 설치된 패키지, 열린 포트, 방화벽 상태, 마지막 패치 날짜는 항상 기록합니다. 패키지 이름과 버전에 그 패키지를 만든 조직이 드러날 수 있습니다.
- 호스트 이름, 기기 지문, 자산 ID가 모두 없는 결과는 Hexamind Platform에서 다른 호스트와 구분할 수 없어 전송하지 않습니다. 파일은 저장하고 종료 코드는 `1`입니다.

수집 옵션은 Hexamind Platform 없이도 동작합니다. Hexamind Platform이 필요한 설정은 [Hexamind Platform으로 전송](#hexamind-platform으로-전송)의 전송 설정뿐입니다. Linux 수집기와 변환기는 수집용 자격증명을 환경변수나 파일로만 받고, 옵션으로는 받지 않습니다. Windows 수집기에는 `-ApiKey`가 있지만 키가 명령줄에 남으므로 환경변수를 사용해 주세요.

## Linux 실행 권한

방화벽 정보를 빠짐없이 얻으려면 root로 실행해 주세요. root가 아니면 `sudo -n true`를 한 번 실행합니다. 암호 없이 성공하면 설치된 도구에 한해 아래의 읽기 전용 조회 명령만 `sudo -n`으로 실행해 방화벽을 읽습니다.

- `ufw status verbose`
- `firewall-cmd --state`, `firewall-cmd --get-active-zones`, `firewall-cmd --zone=<zone> --list-all`
- `nft list ruleset`
- `iptables -t filter -S`, `iptables -t nat -S`, `iptables-legacy`로 같은 두 명령, `ip6tables -t filter -S`
- `cat /proc/net/ip_tables_names`, `cat /proc/net/ip6_tables_names`
- `--ports-process`를 지정했을 때만: `ss -tulnp`(`ss`가 없거나 실패하면 `netstat -tulpen`)

root가 아니고 암호 없는 sudo도 없으면 포트별 허용 여부는 모두 `unknown`이고, 방화벽 상태도 동작 중인 ufw·firewalld 서비스로 확인되는 경우가 아니면 `unknown`입니다.

## 기록하는 것과 기록하지 않는 것

- 호스트의 IP 주소와 기기 식별자 원문은 OBOM에 기록하지 않습니다.
- 포트에는 바인드 범위가 남습니다. `endpoints`에는 그 범위를 나타내는 자리 표시 값만 들어갑니다. 범위가 `any`면 `0.0.0.0`, `loopback`이면 `127.0.0.1`이고 `interface`면 값이 없습니다.
- 전송 대상을 지정하지 않으면 옵션으로 활성화한 공인 주소 확인 외에는 네트워크 요청을 보내지 않습니다.
- 산출물에는 호스트 정보가 포함되어 있으므로 외부에 공개되지 않도록 관리해 주세요.
- 컨테이너 이미지 안의 패키지는 수집 범위가 아닙니다.
- 기기 지문은 기기 ID(`/etc/machine-id` 또는 `/var/lib/dbus/machine-id`, Windows는 `MachineGuid`)에 고정 접두어를 붙여 계산한 SHA-256입니다. DMI·SMBIOS 시스템 UUID를 읽을 수 있으면 그 값을 포함한 두 번째 해시도 기록합니다. 접두어는 공개돼 있으므로 기기 ID를 아는 사람은 같은 값을 계산할 수 있습니다.
- Linux에서 pip, npm, gem은 시스템 디렉터리(`/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`)에서 먼저 찾고, 그다음 스크립트를 실행한 사용자의 `PATH` 중 절대 경로 항목에서 찾습니다.
- 하위 도구에는 코드나 설정을 읽는 방식을 바꾸는 값을 넘기지 않습니다. `HOME`은 `/etc/passwd`에 있는 해당 계정의 홈 디렉터리로 다시 지정하고, `PYTHONPATH`, `RUBYOPT`, `NODE_OPTIONS`, `CURL_HOME`, `BASH_ENV` 같은 로더 변수는 제거합니다. curl은 `~/.curlrc`를 읽지 않으며, root로 실행하면 상속받은 `TMPDIR`을 사용하지 않습니다.

## 인바운드 허용 여부

열린 포트마다 바인드 범위(`loopback`, `any`, `interface`)와 인바운드 허용 여부를 짧은 사유 코드와 함께 기록합니다.

| 허용 여부 | 뜻 |
|---|---|
| `blocked` | 리스너가 사용하는 모든 주소 체계에 기본 차단이 적용돼 있고, 그 포트를 허용하는 규칙이 없음 |
| `restricted` | 위와 같되, 그 포트를 허용하는 규칙이 모두 출발지 주소를 조건으로 함 |
| `open-any` | 출발지 제한 없는 허용 규칙이 그 포트에 적용되거나, 리스너가 사용하는 주소 체계 중 기본 차단이 없는 것이 있음 |
| `unknown` | 수집기가 판정할 수 없는 모든 경우 |

판정은 수집기가 읽을 수 있었던 호스트 방화벽 규칙만 반영합니다. 클라우드 보안 그룹, 상위 방화벽, NAT를 거친 실제 도달 가능 여부는 반영하지 않습니다. 수집기가 평가하는 범위를 벗어난 규칙은 `unknown`으로 기록하므로, 규칙이 복잡한 호스트에서는 `unknown`이 많이 기록됩니다. UDP 포트는 항상 `unknown`입니다.

Linux에서 `unknown`이 되는 경우: 권한이 없거나 root 프로세스가 규칙을 읽지 못함(`CAP_NET_ADMIN` 없음), 호스트에 루프백이 아닌 IPv6 주소가 있는데 IPv4와 IPv6 중 한쪽에만 규칙이 있음, 인터페이스, 목적지, 부정 조건이나 해석하지 못한 조건이 있는 규칙, 서비스 이름 집합, 입력 체인이 여러 개, nft와 레거시 iptables 규칙이 서로 다름, ufw가 직접 넣은 규칙과 섞여 있거나 기본 허용에 거부 행이 있음, ufw 애플리케이션 프로필, 서비스를 나열한 firewalld 영역, NAT 규칙에 나오는 포트. 같은 경우에 `network.firewallEnabled`도 `unknown`입니다.

Windows에서는 활성 프로필의 Windows 방화벽 규칙으로 허용 여부를 계산하며, 규칙 조건을 리스너와 대응시킬 수 있을 때만 판정합니다. System이 소유한 포트(예: 139, 445, 5985), 보호된 프로세스의 포트, 조건을 해석하지 못한 규칙이 걸린 포트는 `unknown`입니다. 타사 방화벽 제품이 등록돼 있거나 활성 인바운드 규칙이 5,000개를 넘으면 모든 판정이 `unknown`입니다. VPN이나 오버레이 클라이언트 같은 다른 필터링 공급자는 판정에 반영하지 않습니다. 타사 방화벽 제품은 `HNetCfg.FwProducts`와 보안 센터에서 찾습니다. 어느 쪽에도 등록되지 않은 제품은 확인하지 못하며, 이때 판정은 Windows 방화벽 규칙만 반영합니다.

## 보안 에이전트 동작 여부

보안 에이전트 동작 여부는 제품 이름을 대조한 결과이며, 설치된 제품의 목록이 아닙니다. `network.edrXdrEnabled`와 `network.ipsIdsEnabled`는 `true`, `false`, `unknown` 중 하나이고 제품 이름은 기록하지 않습니다.

- Linux `edrXdrEnabled`: CrowdStrike Falcon, SentinelOne, Microsoft Defender for Endpoint, Carbon Black, Trend Micro Deep Security, Sophos, Wazuh, Elastic Agent, Falco, Cybereason, Cortex XDR의 systemd 유닛과 프로세스 이름, ClamAV 실시간 감시(`clamonacc`. `clamd`만 실행 중이면 해당하지 않음).
- Linux `ipsIdsEnabled`: Suricata, Snort, Zeek, CrowdSec, fail2ban, psad, OSSEC, Wazuh.
- Windows `edrXdrEnabled`: Microsoft Defender 바이러스 백신이 켜져 있음. 또는 Windows 10·11에서 보안 센터가 실시간 감시 중으로 보고하는 백신 제품이 있음. 또는 Defender for Endpoint, CrowdStrike Falcon, SentinelOne, Carbon Black, Cylance, Cortex XDR, Wazuh, ESET의 서비스가 실행 중임. Windows Server에는 보안 센터가 없어, 그 밖의 제품은 `unknown`으로 기록합니다.
- Windows `ipsIdsEnabled`: 항상 `unknown`.

Linux에서는 위 목록에 없는 제품이 `false`로 기록됩니다. `false`는 「보호 수단이 없다」가 아니라 「목록의 제품을 찾지 못했다」로 읽어 주세요. 실제 설치본으로 시험한 것은 Microsoft Defender와 ClamAV뿐이며, 나머지 이름은 시험하지 않았습니다.

## 산출물 형식

호스트(`metadata.component`, 유형 `platform`, 1.2.0 이전은 `device`), 패키지와 하드웨어(`components`, CPU는 `device` 유형, 시스템 펌웨어는 `firmware` 유형), 열린 포트(`services`)는 CycloneDX 표준 필드에 담습니다. 수집기 고유 값은 [Hexamind Platform](#hexamind-platform으로-전송)의 이름을 딴 `hexamind:obom:` 네임스페이스의 속성으로 기록합니다. 호스트 값은 `true`, `false`, `unknown` 중 하나입니다.

`hexamind:obom:packages.measured`는 패키지 목록을 읽었는지를 나타냅니다. Linux에서는 운영체제 패키지 관리자(dpkg, rpm, apk, pacman) 중 하나 이상이 패키지를 돌려주면 `true`이고, Windows에서는 레지스트리 Uninstall 키를 읽을 수 있었으면 `true`입니다. `true`가 아니면 `components`에 패키지가 없으며, 이는 "설치된 것이 없음"이 아니라 "측정하지 못함"을 뜻합니다.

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

### 다른 도구로 산출물 읽기

아래는 2026-12-05에 리눅스 배포판 15종의 컨테이너에서 만든 산출물로 확인한 결과입니다. 도구의 다른 버전에서는 결과가 다를 수 있습니다.

- 모든 산출물이 공식 CycloneDX 1.7 JSON 스키마 검증을 통과했습니다. `cyclonedx-cli` 0.33.1로도 확인한 산출물 30개도 통과했습니다.
- grype 0.119.0은 Debian·Ubuntu 산출물에서 같은 이미지를 직접 스캔했을 때와 비슷한 수의 취약점을 찾았습니다.
- Rocky Linux 9와 AlmaLinux 9 산출물에서도 같았습니다(1,188건과 768건, 이미지 직접 스캔은 1,173건과 753건). 수집기 산출물에는 수집기 실행에 필요해 설치한 `jq` 패키지가 추가로 포함되어 있습니다. RPM purl은 os-release ID를 이름공간으로 하고 `distro=<ID>-<VERSION_ID>`, `epoch`, `upstream=<소스 RPM>`을 포함합니다.
- osv-scanner 2.7.1은 파일 이름이 `.cdx.json`으로 끝날 때만 문서를 읽었으며, 1.2.0부터 기본 파일 이름이 이 조건에 맞습니다. Debian, Ubuntu, Alpine, PyPI, npm, RubyGems 패키지는 대조했고 RPM 패키지는 건너뛰었습니다.

아래는 2026-12-22에 1.2.0으로 배포판 8종의 이전 이미지에서 확인한 결과입니다. 이미지를 직접 스캔한 결과와 그 이미지 안에서 수집한 OBOM을 스캔한 결과를 같은 스캐너와 같은 데이터베이스로 비교했습니다. `tests/scanners.sh`로 같은 비교를 다시 실행할 수 있습니다.

| 이미지 | Trivy 0.77.0: 이미지, OBOM | grype 0.119.0: 이미지, 그중 OBOM에서도 찾은 건수 |
|---|---|---|
| Ubuntu 24.04 | 319, 319 | 347, 340 |
| Debian 12 | 372, 372 | 351, 347 |
| Alpine 3.18 | 38, 38 | 53, 51(`--add-cpes-if-none` 사용) |
| Rocky Linux 9 | 690, 690 | 1287, 1287 |
| RHEL 9(UBI) | 1231, 1231 | 1248, 1248 |
| Oracle Linux 9 | 2, 2 | 23, 23 |
| AlmaLinux 9 | 659, 0 | 1289, 1289 |
| Amazon Linux 2023 | 593, 0 | 244, 244 |

- Trivy는 패키지 URL의 이름공간이 Trivy가 정한 배포판 이름과 같을 때만 패키지를 읽습니다. AlmaLinux와 Amazon Linux는 이름이 달라 취약점이 있어도 Trivy가 운영체제 패키지의 취약점을 표시하지 않습니다. 표에 없는 배포판은 측정하지 않았습니다. 두 경우 모두 grype를 사용해 주세요.
- grype는 일부 Alpine 패키지를 CPE로만 대조합니다. 수집기는 패키지 CPE를 기록하지 않으므로 `--add-cpes-if-none`을 추가해 주세요.
- Trivy가 읽는 배포판 6종에서는 운영체제 구성요소의 이름을 Trivy 식별자(`ubuntu`, `debian`, `alpine`, `rocky`, `redhat`, `oracle`)로 기록하고, os-release의 이름은 `hexamind:obom:os.name` 속성에 기록합니다. 그 밖의 운영체제는 `name`에 os-release의 이름을 그대로 기록하며 이 속성이 없습니다.
- 1.2.0부터 apk 패키지의 원본 패키지 이름이 다르면 purl에 `upstream=<원본 패키지>`를 기록합니다. purl로 구성요소를 식별하는 도구는 이 패키지를 새 구성요소로 처리합니다.
- dpkg와 apk 패키지에는 Trivy가 대조할 때 사용하는 원본 패키지를 `aquasecurity:trivy:SrcName`, `aquasecurity:trivy:SrcVersion` 속성으로 기록합니다.
- Windows 산출물은 이 스캐너들로 취약점을 확인할 수 없습니다. Trivy와 grype는 Windows Server 2022 산출물을 오류 없이 읽었지만 운영체제와 프로그램을 식별하지 못해 결과가 0건이었습니다.

## osquery

osquery 5.0.0 이상을 이미 운영하는 호스트라면 `osquery.conf`의 `packs`에 `obom/osquery-obom.pack.conf`를 등록하고, `bash obom/obom-convert.sh --output host01.cdx.json`으로 스냅샷 로그를 OBOM으로 변환합니다(`--help` 참고). `--output`(또는 `-o`)을 지정하면 파일로 저장하고, 지정하지 않으면 표준 출력으로 내보냅니다. 변환기는 `--env-name`, `--asset-id`, `--no-hostname`, `--no-fingerprint`, `--no-hardware`와 `HX_NO_` 환경변수 세 개를 같은 뜻으로 받습니다. 변환기의 전송 싱크도 호스트 이름, 기기 지문, 자산 ID가 모두 없는 결과는 전송하지 않습니다. 결과는 수집기의 OBOM과 구조가 같지만 담는 내용이 적습니다.

- 패키지는 dpkg와 rpm만 기록합니다.
- 포트에는 바인드 범위와, osquery가 읽을 수 있었던 경우 프로세스 이름이 남습니다. 포트별 인바운드 허용 여부는 없습니다.
- CPU는 브랜드 이름만 기록합니다. 제품군, 모델, 스테핑, 마이크로코드, 취약점 완화 상태는 없습니다. 펌웨어의 제조사, 버전, 날짜는 기록합니다.
- 실행 중 서비스는 표시하지 않으며, 업데이트 정책은 항상 `unknown`입니다.
- 문서의 시각은 로그에 있는 가장 최근 스냅샷 시각입니다.
- 로그의 호스트 이름이 이 호스트와 다르거나(둘 다 정규화된 이름이면 전체 이름을, 아니면 첫 레이블을 비교) 로그에 둘 이상의 `hostIdentifier`가 섞여 있으면 변환을 거부합니다. `--allow-foreign-host`를 지정하면 가장 최근 `system_info` 줄의 호스트를 변환하고, 다른 호스트의 로그라면 기기 지문과 마지막 패치 날짜를 제외합니다.
- 공인 주소 확인(`HX_COLLECT_PUBLIC_IP=1`)은 로그에 있는 인터페이스 주소를 읽습니다. 변환기는 클라우드 메타데이터를 조회하지 않습니다.
- 변환기는 `/var/log/osquery/osqueryd.snapshots.log`를 읽으며, `OSQUERY_SNAPSHOT_LOG`나 `--input`으로 다른 파일을 지정할 수 있습니다. 전송 싱크는 `hx_api_key`라는 이름의 systemd 자격증명에서도 키를 읽습니다.

RPM purl의 `upstream`은 1.2.0 팩부터 기록합니다. 변환기를 바꿀 때 팩 파일도 함께 교체해 주세요. 이전 팩으로 만든 로그는 `upstream` 없이 변환됩니다.

osquery는 Rocky Linux, AlmaLinux, CentOS, Oracle Linux의 플랫폼을 모두 `rhel`로 보고합니다. 1.2.0부터 변환기는 운영체제 이름으로, Oracle Linux는 `oraclelinux-release` 패키지로 배포판을 구분하고 purl에 해당 배포판의 이름공간을 사용합니다. 이전에는 이 호스트들의 purl이 `pkg:rpm/redhat/`로 기록되었습니다.

팩의 `version` 필드에 따라 osquery 5.0.0 이상이 필요합니다. 시험에서 osquery 4.9는 오류 메시지 없이 팩을 건너뛰었습니다. 각 쿼리는 실행 주기가 처음 지난 시점에 실행됩니다. 주기는 포트, 인터페이스 주소, 방화벽, 보안 에이전트가 10분, 플랫폼 정보가 1시간, 운영체제 버전, 커널, 시스템 정보, 패키지가 24시간입니다. 따라서 모든 항목이 담긴 로그는 osqueryd를 시작하고 24시간이 지나야 생깁니다.

팩은 운영체제 이름과 버전, 커널 버전, 호스트 이름, 하드웨어 제조사와 모델, CPU 브랜드, 펌웨어, 열린 포트, 인터페이스 주소, INPUT 체인의 정책과 규칙 대상, firewalld 상태, 보안 에이전트의 프로세스와 유닛, deb·rpm 패키지를 조회합니다. 열린 포트의 바인드 주소와 인터페이스 주소는 osquery 자체의 스냅샷 로그에 기록되며, 변환기는 이를 OBOM으로 옮기지 않습니다. 공인 주소 확인을 사용하지 않으면 팩에서 `obom_interface_addresses` 쿼리를 삭제해 주세요.

팩은 Ubuntu 24.04 컨테이너의 osquery 5.24.1에서 실행했습니다. 쿼리 12개가 모두 스냅샷 줄을 기록했고, 변환한 문서의 패키지 목록은 같은 호스트에서 수집기가 만든 목록과 같았습니다. 팩은 osquery 5.12.1에서도 실행했으며, 그 결과를 변환한 문서를 Hexamind Platform으로 전송했습니다. 변환기의 자동 시험은 고정된 시험용 로그를 사용합니다.

## Hexamind Platform으로 전송

| Linux | Windows | 용도 |
|---|---|---|
| `HX_ENDPOINT` | `$env:HX_ENDPOINT` 또는 `-Endpoint` | 전송 주소. 끝의 `/`는 제거하고 `/api/environments/ingest`를 덧붙임 |
| `HX_API_KEY` | `$env:HX_API_KEY` | 수집용 자격증명. `-ApiKey`는 키가 명령줄에 남아 권장하지 않음 |
| `HX_API_KEY_FILE` | `$env:HX_API_KEY_FILE` | 파일에서 키를 읽음(정기 실행용). Linux: root 또는 현재 사용자가 소유하고 그룹과 다른 사용자에게 쓰기 권한이 없는 일반 파일. Windows: 관리자만 읽을 수 있는 파일 |
| `HX_ALLOW_HTTP` | `$env:HX_ALLOW_HTTP` | `1`이면 시험 서버용 `http://` 허용. 값이 `1`이 아니면 HTTPS로만 전송(루프백 제외) |
| | `-SkipSend` | 전송하지 않음 |

주소와 키가 모두 있을 때만 전송합니다. 전송 본문은 키로 서명·암호화되며, 전송에 성공하면 로컬 산출물 파일을 삭제합니다. osquery 변환기는 `--sink hexamind`로 전송합니다. 키가 노출되면 Hexamind Platform에서 즉시 비활성화해 주세요.

Linux 수집기의 종료 코드는 다음과 같습니다.

- `0`: OBOM 기록 완료, 전송 설정이 하나라도 있으면 전송까지 완료
- `1`(로컬 파일 유지): 키와 주소 중 하나만 지정함, `openssl` 또는 `curl`이 설치되지 않음(이 두 경우는 1.2.0 이전에 `0`), `HX_API_KEY_FILE`을 읽을 수 없거나 비어 있음, 일반 파일이 아님, root나 현재 사용자가 아닌 사용자가 소유함, 그룹이나 다른 사용자에게 쓰기 권한이 있음, 주소가 `https://`가 아님, OpenSSL이나 curl이 전송에 필요한 버전보다 낮음, 암호화 실패, 서버 응답이 200이나 201이 아님, 결과에 호스트 이름과 기기 지문, 자산 ID가 모두 없음

변환기의 `--sink hexamind`는 키 파일이 같은 확인을 통과하지 못하면 오류로 중단하고 아무것도 전송하지 않습니다.

Windows 수집기를 파일로 실행했을 때 종료 코드는 다음 경우에 `1`이고, 그 외에는 `0`입니다. 키와 주소 중 하나만 지정했거나 키 파일을 읽을 수 없을 때(1.2.0 이전에는 `0`), 주소가 전송에 사용할 수 없는 값일 때, .NET이 전송에 필요한 버전보다 낮을 때, 전송에 실패했을 때, 결과에 호스트 이름과 기기 지문, 자산 ID가 모두 없을 때, 산출물 파일을 저장하지 못했을 때입니다. `-SkipSend`를 지정하면 전송 설정을 사용하지 않습니다. 산출물 파일을 저장하지 못한 경우를 제외하면 결과는 로컬에 남습니다.

산출물 파일은 Linux에서 수집기를 실행한 사용자만 읽을 수 있습니다(권한 600). `sudo`로 실행하면 그 사용자는 root입니다. 수집기가 파일 소유자를 사용자 계정으로 바꾸는 `chown` 명령을 안내하며, `sudo bash rsbom_builder.sh -o - > opsbom.cdx.json`으로 실행하면 사용자 계정 소유의 파일로 저장됩니다. Windows에서는 로컬 드라이브일 때 현재 사용자, Administrators, SYSTEM만 접근할 수 있고, UNC·네트워크 경로에서는 그 폴더의 접근 제어를 따르고 기존 파일의 내용을 덮어씁니다. 그 외에는 산출물 경로에 있던 파일을 새 파일로 교체합니다. Windows에서 다른 프로그램이 그 파일을 삭제할 수 없는 상태로 열고 있으면 종료 코드 `1`로 끝납니다.

## 여러 호스트에서 실행

opsbom에는 상주 프로그램과 예약 실행 기능이 없습니다. SSH, cron, systemd 타이머처럼 이미 사용하는 도구로 실행합니다.

**호스트마다 식별자를 지정합니다.** 호스트마다 바뀌지 않는 고유한 `--asset-id`를 지정해 주세요. 예를 들어 CMDB의 자산 ID나 클라우드 인스턴스 ID를 사용합니다. 호스트 이름은 고유하지 않습니다. 호스트 이름이 `localhost`인데 자산 ID가 없으면 수집기가 경고를 출력합니다. 같은 이미지에서 복제해 기기 ID가 같은 호스트는 기기 지문도 같습니다. 컨테이너에는 대개 기기 ID가 없으며, 이 경우 기기 지문을 기록하지 않습니다.

**호스트마다 파일을 따로 둡니다.** 실행할 때마다 새 `serialNumber`를 가진 문서를 만들고 기존 산출물 파일을 교체합니다. 파일 이름에 호스트를 넣어 주세요(예: `-o /var/lib/opsbom/host01.cdx.json`). 바뀐 것이 없는 호스트에서 두 번 실행한 결과는 시각, 일련번호, 체크섬을 빼면 같습니다.

**SSH로 실행할 때**는 검증한 로컬 사본을 호스트에 복사하지 않고 실행할 수 있습니다. 호스트에 jq가 설치돼 있어야 하고, sudo가 암호를 묻지 않아야 합니다.

```sh
ssh host01 'sudo bash -s -- -o - --asset-id host01' < rsbom_builder.sh > host01.cdx.json
```

SSH 실행 명령은 `ssh` 대신 `docker exec -i`로 실행해 확인했습니다.

**정기 전송.** 키는 root가 소유한 권한 600 파일에 두고, cron 항목이나 systemd 유닛에서 `HX_API_KEY_FILE`을 지정합니다. `/etc/cron.d/opsbom`의 예:

```sh
0 3 * * * root HX_API_KEY_FILE=/etc/opsbom/key HX_ENDPOINT=https://<Hexamind 주소> bash /usr/local/sbin/rsbom_builder.sh --asset-id host01 -o /var/lib/opsbom/host01.cdx.json
```

SSH 명령줄에 `HX_API_KEY`를 넣지 마세요. 원격 셸의 명령줄은 그 호스트의 다른 사용자에게 보입니다.

**Hexamind Platform이 여러 호스트의 전송을 처리하는 방식**(2026-12-05 확인):

- 재사용 가능한 수집용 자격증명 하나를 여러 호스트에서 사용할 수 있습니다.
- `--asset-id`를 지정하면 Hexamind Platform은 같은 자산 ID를 가진 환경을 갱신합니다. 미리 등록한 자산도 자산 ID로 대응시킵니다.
- 자산 ID가 없으면 Hexamind Platform은 기기 지문으로, 그다음 이름으로 대응시킵니다.
- 기기 지문이 같은 두 기기(복제한 이미지)는 환경 하나를 갱신합니다.
- 같은 자산 ID를 기기 지문이 다른 두 번째 기기에서 사용하면 기존 환경을 갱신하고, 수집기가 자산 키 충돌 경고를 출력합니다.
- Hexamind Platform이 이 호스트의 이름과 다른 이름의 기존 환경에 대응시키면 수집기가 경고를 출력합니다.
- Hexamind Platform은 출발지 주소별 분당 전송 횟수를 제한하며, 플랜에 따라 환경 수를 제한할 수 있습니다. 거부된 전송은 서버의 메시지를 출력하고 종료 코드 `1`로 끝나며, 로컬 파일을 남기고 다시 시도하지 않습니다. NAT 주소 하나로 나가는 호스트는 실행 시각을 분산해 주세요.
- 비활성화되거나 만료된 키는 HTTP 401을 받습니다.

## 릴리스

최신(latest)으로 표시하는 릴리스에는 항상 수집기 파일을 지금의 이름 그대로(`rsbom_builder.sh`, `rsbom_builder.ps1`, `obom-convert.sh`, `osquery-obom.pack.conf`와 각 `.sig` 파일, `SHA256SUMS`, `rsbom-dist-pubkey.pem`) 포함합니다. 그래서 README의 `releases/latest/download` 주소는 계속 동작합니다. 수집기 파일을 포함하지 않는 릴리스는 최신으로 표시하지 않습니다. 점검 스크립트(`posture_check.sh`, `posture_check.ps1`)도 같은 릴리스에 서명과 함께 게시합니다.

## 요구 사항

| 스크립트 | 필수 | 전송 시 |
|---|---|---|
| Linux 수집기 | bash 4.2, jq 1.5. 열린 포트 수집에는 `ss`(iproute2) 또는 `netstat`(net-tools) | OpenSSL 1.1.1, curl 7.55 |
| Windows 수집기 | PowerShell 5.1 | .NET Framework 4.7.2 |
| osquery 변환기 | osquery, bash, jq | OpenSSL 1.1.1, curl 7.55 |

표의 버전은 최소 버전입니다. `ss`와 `netstat`이 모두 없으면 수집기가 경고를 출력하고 열린 포트를 미측정으로 기록합니다. Linux 수집기를 실행하는 모든 호스트에 jq가 필요하며, CentOS 7에서는 jq를 EPEL에서만 설치할 수 있습니다. README 빠른 시작의 배포본 확인 명령에는 OpenSSL과 curl이 필요하며, 최소 구성 컨테이너 이미지에는 둘 다 포함되어 있지 않습니다. 점검 스크립트와 보고서 도구는 전송 기능이 없으며, 요구 사항은 [점검 스크립트 안내](../posture/README.ko.md#요구-사항)에 있습니다.

## 시험한 플랫폼

시험은 컨테이너와 가상 머신에서 수행했으며, 실제 운영 서버, 도메인 가입 서버, EDR이 동작하는 서버에서는 수행하지 않았습니다.

Linux 수집기(컨테이너): Ubuntu 18.04~24.04, Rocky Linux 9, Amazon Linux 2와 2023, Alpine 3.20, openSUSE Leap 15.6. Windows 수집기(Windows PowerShell 5.1): Windows Server 2019, 2022, 2025, Windows 10과 11. Windows Server 2016은 시험하지 않았습니다.

Hexamind Platform으로의 전송은 Linux 수집기를 Ubuntu 24.04, Rocky Linux 9, Alpine 3.20, Debian 12에서, Windows 수집기를 Windows Server 2022에서 실행해 확인했습니다.

Linux 수집기는 Amazon Linux 2와 CentOS 7에서도 수집하지만, 두 배포판의 OpenSSL 1.0.2로는 전송할 수 없습니다. 이 경우 산출물 파일을 호스트 밖으로 옮겨 사용해 주세요.
