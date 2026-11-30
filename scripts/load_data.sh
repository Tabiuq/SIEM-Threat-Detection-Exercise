#!/usr/bin/env bash
# Install the lab app and load the generated data into index=siem_lab.
# Usage: SPLUNK_HOME=/opt/splunk ./scripts/load_data.sh
set -euo pipefail
SPLUNK_HOME="${SPLUNK_HOME:-/opt/splunk}"
SPLUNK="$SPLUNK_HOME/bin/splunk"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

[ -x "$SPLUNK" ] || { echo "Splunk not found at $SPLUNK_HOME (set SPLUNK_HOME)"; exit 1; }
[ -f "$ROOT/data/windows_security.json" ] || python3 "$ROOT/generator/generate_logs.py"

echo "[1/3] Installing app (creates index siem_lab, sourcetypes, dashboard, detections)"
cp -R "$ROOT/splunk_app/siem_threat_detection_lab" "$SPLUNK_HOME/etc/apps/"
"$SPLUNK" restart

echo "[2/3] Loading data (you'll be asked for your Splunk admin credentials)"
"$SPLUNK" add oneshot "$ROOT/data/windows_security.json" -index siem_lab -sourcetype siem:wineventlog
"$SPLUNK" add oneshot "$ROOT/data/linux_secure.log"      -index siem_lab -sourcetype siem:linux:secure
"$SPLUNK" add oneshot "$ROOT/data/network_traffic.csv"   -index siem_lab -sourcetype siem:network

echo "[3/3] Done. Give it ~30s to index, then open:"
echo "      http://localhost:8000/en-US/app/siem_threat_detection_lab/threat_detection"
