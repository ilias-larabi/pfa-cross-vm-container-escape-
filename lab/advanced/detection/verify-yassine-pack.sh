#!/bin/sh
set -e
test -f lab/advanced/detection/audit-container.rules
for s in correlate-alerts.sh parse-alerts.sh check-runtime-health.sh filter-critical-alerts.sh; do
  test -x "lab/advanced/detection/$s"
  sh -n "lab/advanced/detection/$s"
done
test -f docs/playbook-reponse.md
echo "OK : pack Y1-Y8 valide"
