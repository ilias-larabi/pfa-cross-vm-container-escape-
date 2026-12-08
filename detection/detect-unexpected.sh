#!/bin/sh
EXPECTED_SRC="${1:-reverse_proxy}"
TARGET_HOST="${2:-app_front}"
LOG_FILE="/tmp/alertes-reseau.log"

tcpdump -i eth0 -n -l host "$TARGET_HOST" 2>/dev/null | while read -r line; do
  echo "$line" | grep -q "$EXPECTED_SRC" || echo "ALERTE: $line" | tee -a "$LOG_FILE"
done
