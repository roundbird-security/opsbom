# Use on an isolated network

[README](../README.md) · [Security configuration check](../posture/README.md) · [한국어](offline.ko.md)

## Files to bring in

| File | For |
|---|---|
| `rsbom_builder.sh`, `rsbom_builder.ps1` | collecting the OBOM: Linux, Windows |
| `posture_check.sh`, `posture_check.ps1` | checking the security configuration: Linux, Windows |
| `opsbom-posture-report.zip` | the report over the check results (Python 3.6 or later) |
| `SHA256SUMS` | SHA-256 hashes of the opsbom files |
| `jq-linux-amd64` or `jq-linux-arm64`, `sha256sum.txt` | collecting the OBOM on a Linux host without jq |

Download the opsbom files (1.2.1 or later) from the [opsbom release](https://github.com/roundbird-security/opsbom/releases/latest) and the
jq files from the [jq 1.8.1 release](https://github.com/jqlang/jq/releases/tag/jq-1.8.1). Before bringing the files
in, verify the signatures of the opsbom files on a computer with internet access ([how](../README.md#verifying-a-release)) and compare
the jq files with the hashes in `sha256sum.txt`.

## Check the hashes

Linux:

```sh
grep -E ' (rsbom_builder\.sh|posture_check\.sh|opsbom-posture-report\.zip)$' SHA256SUMS | sha256sum -c
grep ' jq-linux-amd64$' sha256sum.txt | sha256sum -c
```

Windows:

```powershell
foreach ($f in 'rsbom_builder.ps1', 'posture_check.ps1', 'opsbom-posture-report.zip') {
    $want = ((Select-String -Path SHA256SUMS -Pattern " $([regex]::Escape($f))$").Line -split '\s+')[0]
    "$f $((Get-FileHash $f -Algorithm SHA256).Hash -eq $want)"
}
```

A matching file prints `OK` on Linux and `True` on Windows.

## Run on the servers and PCs

`web01` is the asset id; give every host its own. The report shows only the newest of the results with the same asset id.
`-o` names a directory that does not exist yet. On Linux, move the files to a
directory that only root can write to, such as `/root`, and run them in a root shell.

Linux:

```sh
sudo -i
cd /root
bash posture_check.sh -o /root/posture-web01 --asset-id web01
chmod +x jq-linux-amd64
JQ_BIN="$PWD/jq-linux-amd64" bash rsbom_builder.sh -o /root/web01.cdx.json
```

On an ARM64 server, use `jq-linux-arm64`. A server with jq installed needs neither the `chmod` command nor `JQ_BIN`.

Windows (elevated PowerShell):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\posture_check.ps1 -o C:\posture-pc01 -AssetId pc01
powershell -NoProfile -ExecutionPolicy Bypass -File .\rsbom_builder.ps1 -OutputFile C:\pc01.cdx.json
```

## Write the report

Copy the result directories of the check below `results/`. Only root can read the result files of Linux, so change the
owner of the copy. The report is in Korean.

```sh
mkdir -p results
sudo cp -r /root/posture-web01 results/
sudo chown -R "$(id -u):$(id -g)" results
python3 -m zipfile -e opsbom-posture-report.zip .
python3 opsbom-posture-report/posture_report.py results/ -o report
```

On Windows, use `python` instead of `python3`. `report/report.html` opens in a browser without other files, and
`report/findings.csv` in a spreadsheet program.

## Take the results out

The check results and the report contain host names, account names, file paths and configuration values. IP addresses are
recorded as `<ipv4>` and `<ipv6>`. With `--mask-hostname` (`-MaskHostname` on Windows) the check records the host name in
the evidence as `<host>`. The full list is in the [guide of the check scripts](../posture/README.md#what-reaches-the-output).

The OBOM contains the host name, the machine fingerprint (a hash), hardware details, installed packages, listening ports and
the firewall state; [options](../README.md#options) leave out the first three. The IP addresses of the host are not recorded, but a
host name that contains one is recorded as it is. The [README](../README.md#what-it-collects) has the full list.
