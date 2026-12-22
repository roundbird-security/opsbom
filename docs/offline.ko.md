# 폐쇄망에서 사용

[README](../README.ko.md) · [보안 설정 점검](../posture/README.ko.md) · [English](offline.md)

인터넷에 연결되지 않은 서버와 PC에서 SBOM을 수집하고 보안 설정을 점검하는 절차입니다.

## 1. 반입 파일 준비

인터넷이 연결된 PC에서 파일을 다운로드합니다. opsbom 파일은 [서명을 검증](../README.ko.md#배포본-검증)하고, jq 파일은 `sha256sum.txt`의 해시와 대조한 뒤 내부망으로 반입합니다.

| 파일 | 용도 | 출처 |
|---|---|---|
| `rsbom_builder.sh`, `rsbom_builder.ps1` | SBOM 수집 (Linux, Windows) | [opsbom 릴리스](https://github.com/roundbird-security/opsbom/releases/latest) (1.2.1+) |
| `posture_check.sh`, `posture_check.ps1` | 보안 설정 점검 (Linux, Windows) | opsbom 릴리스 |
| `opsbom-posture-report.zip` | 점검 결과 보고서 생성 (Python 3.6+) | opsbom 릴리스 |
| `SHA256SUMS` | opsbom 배포 파일 해시 목록 | opsbom 릴리스 |
| `jq-linux-amd64` (또는 `jq-linux-arm64`), `sha256sum.txt` | `jq`가 설치되지 않은 Linux 서버용 실행 파일 | [jq 1.8.1 릴리스](https://github.com/jqlang/jq/releases/tag/jq-1.8.1) |

## 2. 반입 후 해시 확인

### Linux

```sh
grep -E ' (rsbom_builder\.sh|posture_check\.sh|opsbom-posture-report\.zip)$' SHA256SUMS | sha256sum -c
grep ' jq-linux-amd64$' sha256sum.txt | sha256sum -c
```

### Windows (PowerShell)

```powershell
foreach ($f in 'rsbom_builder.ps1', 'posture_check.ps1', 'opsbom-posture-report.zip') {
    $want = ((Select-String -Path SHA256SUMS -Pattern " $([regex]::Escape($f))$").Line -split '\s+')[0]
    "$f $((Get-FileHash $f -Algorithm SHA256).Hash -eq $want)"
}
```

모든 항목이 Linux는 `OK`, Windows는 `True`로 출력되어야 합니다.

## 3. 호스트에서 실행

- 자산 ID(예: `web01`, `pc01`)는 호스트마다 다르게 지정합니다. 같으면 보고서에 최근 결과 1개만 표시됩니다.
- `-o`에는 존재하지 않는 디렉터리를 지정합니다.
- Linux에서는 파일을 root에게만 쓰기 권한이 있는 디렉터리(예: `/root`)로 옮기고 root 셸에서 실행합니다.

### Linux

```sh
sudo -i
cd /root
bash posture_check.sh -o /root/posture-web01 --asset-id web01
chmod +x jq-linux-amd64
JQ_BIN="$PWD/jq-linux-amd64" bash rsbom_builder.sh -o /root/web01.cdx.json
```

ARM64 서버에서는 `jq-linux-arm64`를 사용합니다. `jq`가 설치된 서버에서는 `chmod` 명령과 `JQ_BIN` 지정이 필요하지 않습니다.

### Windows (관리자 권한 PowerShell)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\posture_check.ps1 -o C:\posture-pc01 -AssetId pc01
powershell -NoProfile -ExecutionPolicy Bypass -File .\rsbom_builder.ps1 -OutputFile C:\pc01.cdx.json
```

## 4. 보고서 생성

각 호스트의 점검 결과 디렉터리를 `results/` 아래로 모은 뒤 보고서를 생성합니다. Linux 결과 파일은 `root` 소유이므로 복사한 뒤 소유자를 변경합니다.

```sh
mkdir -p results
sudo cp -r /root/posture-web01 results/
sudo chown -R "$(id -u):$(id -g)" results
python3 -m zipfile -e opsbom-posture-report.zip .
python3 opsbom-posture-report/posture_report.py results/ -o report
```

Windows에서는 `python3` 대신 `python`을 사용합니다. `report/report.html`은 인터넷 연결 없이 브라우저에서 열리고, `report/findings.csv`는 Excel에서 열 수 있습니다.

## 5. 결과 반출 시 확인 사항

**점검 결과와 보고서**

호스트 이름, 계정 이름, 파일 경로, 설정 값이 포함됩니다. IP 주소는 `<ipv4>`, `<ipv6>`로 바꿔 기록합니다. 증적에 나오는 호스트 이름까지 가리려면 점검할 때 `--mask-hostname`(Windows는 `-MaskHostname`)을 지정합니다. 전체 항목은 [점검 스크립트 안내](../posture/README.ko.md#결과에-기록되는-내용)에 있습니다.

**SBOM**

호스트 이름, 기기 지문(해시), 하드웨어 정보, 설치된 패키지, 열린 포트, 방화벽 상태가 포함됩니다. 앞의 세 항목은 [옵션](../README.ko.md#주요-옵션)으로 제외할 수 있습니다. 호스트의 IP 주소는 기록하지 않지만, 호스트 이름에 IP 주소가 들어 있으면 그대로 기록됩니다. 전체 항목은 [README](../README.ko.md#수집-항목)에 있습니다.
