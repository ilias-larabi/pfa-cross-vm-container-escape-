#!/bin/sh
IN="lab/advanced/detection/alertes-correlees.log"
OUT="lab/advanced/detection/alertes-critiques.log"
[ -f "$IN" ] || { echo "Fichier manquant: $IN"; exit 1; }

grep -iE "syscall|execve|config_change|docker_exec_from_container|nsenter_exec|strace_exec|modprobe_exec|mount_attempt" "$IN" > "$OUT"
echo "Lignes critiques : $(wc -l < "$OUT")"
grep -oE 'key="?[^"[:space:]]+"?' "$OUT" | tr -d '"' | sort | uniq -c | sort -nr | head -n 10
