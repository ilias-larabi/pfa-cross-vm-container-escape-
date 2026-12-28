#!/bin/sh
# correlate-alerts.sh - regroupe auditd + detection reseau dans un journal unique
OUT="lab/advanced/detection/alertes-correlees.log"
echo "=== $(date) ===" >> "$OUT"
sudo ausearch -k docker_exec_from_container -k nsenter_exec -k strace_exec -k modprobe_exec -k mount_attempt --format text 2>/dev/null >> "$OUT"
[ -f /var/log/alertes-reseau.log ] && cat /var/log/alertes-reseau.log >> "$OUT"
echo "Alertes totales : $(wc -l < "$OUT")"
