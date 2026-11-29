# Windows version. Run in an elevated PowerShell from the repo root:
#   .\scripts\load_data.ps1 -SplunkHome "C:\Program Files\Splunk"
param([string]$SplunkHome = "C:\Program Files\Splunk")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$splunk = Join-Path $SplunkHome "bin\splunk.exe"
if (-not (Test-Path "$root\data\windows_security.json")) { python "$root\generator\generate_logs.py" }

Copy-Item -Recurse -Force "$root\splunk_app\siem_threat_detection_lab" "$SplunkHome\etc\apps\"
& $splunk restart
& $splunk add oneshot "$root\data\windows_security.json" -index siem_lab -sourcetype siem:wineventlog
& $splunk add oneshot "$root\data\linux_secure.log"      -index siem_lab -sourcetype siem:linux:secure
& $splunk add oneshot "$root\data\network_traffic.csv"   -index siem_lab -sourcetype siem:network
Write-Host "Open http://localhost:8000/en-US/app/siem_threat_detection_lab/threat_detection"
