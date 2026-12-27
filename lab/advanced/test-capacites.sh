#!/bin/bash
# Etapes 15 et 16 : effet reel des capacites Linux, a configuration egale par ailleurs
verdict(){ if docker run --rm "${@:2}" alpine sh -c "$1" >/dev/null 2>&1; then echo AUTORISE; else echo REFUSE; fi; }
FICHIER='echo x > /tmp/f && chmod 000 /tmp/f && cat /tmp/f'
RESEAU='GW=$(ip route | awk "/default/{print \$3}"); ! arping -c 1 -w 2 -I eth0 $GW 2>&1 | grep -qi "permitted"'
NOM='hostname test-pfa'
ligne(){ printf "%-34s %-14s %-12s %s\n" "$1" "$(verdict "$2")" "$(verdict "$2" --cap-drop ALL)" "$(verdict "$2" --cap-drop ALL --cap-add $3) ($3)"; }
printf "%-34s %-14s %-12s %s\n" "ACTION (root dans le conteneur)" "DOCKER DEFAUT" "DROP ALL" "DROP ALL + CAPACITE"
ligne "Lire un fichier en mode 000" "$FICHIER" DAC_OVERRIDE
ligne "Ouvrir un socket reseau brut"  "$RESEAU"  NET_RAW
ligne "Changer le nom de machine"     "$NOM"     SYS_ADMIN
