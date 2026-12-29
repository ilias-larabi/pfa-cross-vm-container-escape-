#!/bin/sh
IN="lab/advanced/detection/alertes-resume.json"
[ -f "$IN" ] || { echo "Fichier manquant: $IN"; exit 1; }

python3 - "$IN" <<'PY'
import json, sys

mapping = {
    "docker_exec_from_container": "T1611 / T1059",
    "nsenter_exec": "T1611 (Namespace Escape)",
    "strace_exec": "T1057 / T1036 (Process Inspection)",
    "modprobe_exec": "T1547.006 (Kernel Modules)",
    "mount_attempt": "T1611 (Mount / Escape Check)",
}

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)

by_key = data.get("by_key", {})
for k, tech in mapping.items():
    print(f"{k:28} | {tech:30} | count={by_key.get(k, 0)}")
PY
