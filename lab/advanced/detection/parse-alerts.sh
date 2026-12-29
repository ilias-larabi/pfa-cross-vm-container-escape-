#!/bin/sh
IN="lab/advanced/detection/alertes-correlees.log"
OUT="lab/advanced/detection/alertes-resume.json"
[ -f "$IN" ] || { echo "Fichier manquant: $IN"; exit 1; }

python3 - "$IN" "$OUT" <<'PY'
import json, re, sys
from collections import Counter

in_path, out_path = sys.argv[1], sys.argv[2]
keys = [
    "docker_exec_from_container",
    "nsenter_exec",
    "strace_exec",
    "modprobe_exec",
    "mount_attempt",
]
counts = Counter()
with open(in_path, "r", encoding="utf-8", errors="ignore") as f:
    for line in f:
        for k in keys:
            if f'key="{k}"' in line or k in line:
                counts[k] += 1
                break

report = {
    "source": in_path,
    "total_lines": sum(1 for _ in open(in_path, "r", encoding="utf-8", errors="ignore")),
    "by_key": dict(counts),
}
with open(out_path, "w", encoding="utf-8") as out:
    json.dump(report, out, indent=2)
print(json.dumps(report, indent=2))
PY
