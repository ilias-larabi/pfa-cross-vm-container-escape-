#!/bin/sh
IN="lab/advanced/detection/alertes-resume.json"
OUT="lab/advanced/detection/alertes-resume.csv"
[ -f "$IN" ] || { echo "Fichier manquant: $IN"; exit 1; }

python3 - "$IN" "$OUT" <<'PY'
import csv, json, sys
in_path, out_path = sys.argv[1], sys.argv[2]
with open(in_path, "r", encoding="utf-8") as f:
    data = json.load(f)
with open(out_path, "w", newline="", encoding="utf-8") as out:
    w = csv.writer(out)
    w.writerow(["key", "count"])
    for k, v in data.get("by_key", {}).items():
        w.writerow([k, v])
print("Exported:", out_path)
PY
