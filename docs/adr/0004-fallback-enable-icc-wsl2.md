# ADR 0004 — réseau dédié `dmz_probe` au lieu de `com.docker.network.bridge.enable_icc=false`

## Statut
Accepté

## Contexte
Le durcissement de la segmentation DMZ (Module B) veut empêcher la communication inter-
conteneurs (ICC) non souhaitée à l'intérieur du réseau `dmz`, pour qu'`attacker` ne puisse
pas dialoguer directement avec `app_front` en dehors des ports explicitement exposés.
Le mécanisme natif de Docker pour cela est l'option de réseau bridge
`com.docker.network.bridge.enable_icc=false`, qui s'appuie sur des règles `iptables` posées
via le module noyau `bridge-netfilter` (`br_netfilter`). Sous Docker Desktop + WSL2, le
noyau est fourni par Microsoft et `bridge-netfilter` n'est pas garanti disponible ni
chargeable de façon fiable (même limitation que pour `dummy.ko`, Module A, et pour Falco,
ADR 0001) : `enable_icc=false` peut silencieusement ne pas s'appliquer dans cet
environnement, ce qui donnerait un faux sentiment de sécurité au rapport.

## Décision
Au lieu de dépendre de `enable_icc=false`, la sonde de validation (`sonde_dmz`, Étape 26,
capture 38.png et B.5, capture 45.png) est placée sur un réseau Compose dédié
(`dmz_probe`) distinct du réseau `dmz` applicatif. Elle ne vérifie pas que `br_netfilter`
bloque l'ICC — hypothèse non garantie sous WSL2 — mais observe et journalise les tentatives
de connexion effectivement réussies entre conteneurs de la DMZ, ce qui donne une mesure
reproductible de l'isolation réelle plutôt qu'une mesure de la configuration demandée.

## Conséquences
+ Le résultat rapporté (« l'ICC est ou n'est pas bloquée ») reflète le comportement réel
  de l'environnement de test, pas une option Docker qui peut être un no-op silencieux sous
  WSL2.
- Ajoute un service et un réseau Compose supplémentaires (`sonde_dmz` / `dmz_probe`) par
  rapport à une solution qui se limiterait à une ligne `enable_icc=false` dans le fichier
  Compose.

## Risque résiduel
Si `bridge-netfilter` est disponible sur une autre machine d'exécution (hors WSL2),
`enable_icc=false` redeviendrait utilisable et donnerait une isolation native en plus de la
sonde ; cette ADR ne l'interdit pas, elle documente pourquoi le lab ne s'appuie pas dessus
comme seul mécanisme de preuve.
