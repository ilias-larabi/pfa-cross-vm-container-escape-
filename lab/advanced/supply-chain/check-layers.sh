#!/bin/bash
# check-layers.sh <image> - cherche le secret FACTICE du lab dans chaque couche d'une image
IMG="$1"; MOTIF="demo-secret-valeur-factice"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
docker save "$IMG" -o "$T/i.tar" && mkdir "$T/x" && tar -xf "$T/i.tar" -C "$T/x"
N=0
while read -r L; do
  tar -tf "$L" >/dev/null 2>&1 || continue
  for F in $(tar -tf "$L" | grep -E 'secret'); do
    if tar -xOf "$L" "$F" 2>/dev/null | grep -aq "$MOTIF"; then echo "  couche $(basename "$L" | cut -c1-12) : $F contient le secret"; N=$((N+1)); fi
  done
done < <(find "$T/x" -type f)
echo "$IMG : fichier visible dans le conteneur ? $(docker run --rm "$IMG" sh -c 'test -e /tmp/secret.txt && echo OUI || echo NON')"
echo "$IMG : couches contenant le secret = $N"
