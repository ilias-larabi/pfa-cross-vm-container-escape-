#!/bin/sh
# posture-scorecard.sh <fichier-compose> <image>
COMPOSE="$1"; IMAGE="$2"
DENY=$(docker run --rm -v "$(pwd)":/project -w /project openpolicyagent/conftest \
  test "$COMPOSE" --policy policy/ --no-color 2>/dev/null | grep -c '^FAIL')
WARN=$(docker run --rm -v "$(pwd)":/project -w /project openpolicyagent/conftest \
  test "$COMPOSE" --policy policy/ --no-color 2>/dev/null | grep -c '^WARN')
CRIT=$(trivy image --quiet --severity CRITICAL,HIGH --format json "$IMAGE" 2>/dev/null \
  | grep -o '"VulnerabilityID"' | wc -l)
echo "| $COMPOSE | $IMAGE | $DENY | $WARN | $CRIT |"
