# ADR 0002 — `app_front` reste attaché à deux réseaux (DMZ + interne)

## Statut
Accepté

## Contexte
La segmentation réseau (Module B, Étapes 26-30) sépare le réseau `dmz` (exposé, contient
`attacker` et `app_front`) du réseau `interne` (contient `db_internal`). `app_front` doit
pourtant parler aux deux : il reçoit le trafic depuis la DMZ et interroge la base interne.
Le supprimer de l'un des deux réseaux casse le flux applicatif légitime. Le double
attachement fait donc de `app_front` un pivot réseau potentiel si `attacker` le compromet.

## Décision
`app_front` reste le seul service attaché aux deux réseaux, mais ce pivot est explicitement
contraint plutôt que supprimé :
- `cap_drop: [ALL]` et `security_opt: [no-new-privileges:true]` sur `app_front` (Étape 27),
  pour réduire ce qu'un attaquant ayant compromis le service peut faire une fois dessus.
- `db_internal` n'expose aucun port sur l'hôte (`expose:` et non `ports:`, Étape 29),
  seul `app_front` peut l'atteindre via le réseau `interne`.
- `ip_forward` n'est pas activable sans `CAP_NET_ADMIN` (Étape 28) : même avec un accès au
  conteneur `app_front`, un attaquant ne peut pas en faire un routeur entre les deux réseaux.
- La sonde B.5 journalise les connexions sortantes inhabituelles depuis `app_front` vers
  `interne`, ce qui donne un signal si le pivot est exploité malgré les contrôles ci-dessus.

## Conséquences
+ Flux applicatif légitime préservé sans réseau `interne` ouvert à `attacker`.
- `app_front` reste le point unique de défaillance de la segmentation : sa compromission
  reste le chemin le plus direct vers `db_internal` (cf. kill chain, étape 4).

## Risque résiduel
Si `app_front` est compromis au niveau applicatif (pas seulement réseau), l'attaquant
hérite de son accès au réseau `interne`. Ce risque est documenté dans le tableau STRIDE
(ligne `app_front -> db_internal`) et quantifié en DREAD (ICC non durci avant B.2, 10/15) ;
il n'est pas éliminé, seulement réduit par les contrôles ci-dessus.
