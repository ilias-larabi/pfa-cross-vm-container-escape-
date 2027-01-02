#!/bin/bash
# empreinte.sh <registre> <depot> <etiquette> - rend registre/depot@sha256:...
set -euo pipefail
case "$1" in
  ghcr.io) jeton="https://ghcr.io/token?scope=repository:$2:pull" ;;
  docker.io) jeton="https://auth.docker.io/token?service=registry.docker.io&scope=repository:$2:pull" ;;
  *) echo "registre non pris en charge" >&2; exit 1 ;;
esac
hote=$1; [ "$1" = docker.io ] && hote=registry-1.docker.io
T=$(curl -sf "$jeton" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
D=$(curl -sfI -H "Authorization: Bearer $T" \
  -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
  "https://$hote/v2/$2/manifests/$3" | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print $2}')
[ -n "$D" ] || { echo "image introuvable ou privee : $1/$2:$3" >&2; exit 1; }
echo "$1/$2@$D"
