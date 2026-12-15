# ADR 0003 — `userns-remap` activé globalement malgré son incompatibilité avec `--pid=host`

## Statut
Accepté

## Contexte
L'Étape 34 active `userns-remap` au niveau du démon Docker (`/etc/docker/daemon.json`,
`"userns-remap": "default"`) pour que l'UID root d'un conteneur soit mappé vers un UID non
privilégié côté hôte : une évasion de conteneur qui obtiendrait un accès root à l'intérieur
ne donne alors pas automatiquement un accès root sur l'hôte WSL2 (capture `49.png`).

Docker documente que `userns-remap` est incompatible avec plusieurs options utilisées
ailleurs dans ce projet, en particulier `--pid=host` (et `--net=host`, `--privileged`,
ainsi que le partage direct de certains volumes avec l'hôte) : un conteneur demandant ces
options refuse de démarrer, ou démarre sans l'isolation UID attendue, tant que
`userns-remap` est actif globalement.

## Décision
`userns-remap` reste activé par défaut sur le démon pour l'ensemble des services du lab.
Les quelques services qui ont historiquement besoin de `--pid=host` (scénarios d'évasion du
Module A) sont traités comme une exception documentée plutôt que comme une raison de
désactiver `userns-remap` globalement : soit ils restent sur une configuration Docker
distincte (contexte Module A, antérieur à l'Étape 34), soit ils ne sont pas inclus dans les
fichiers Compose durcis du Module C. On ne mélange pas les deux objectifs incompatibles
dans un même service.

## Conséquences
+ Les conteneurs du Module C bénéficient d'une isolation UID supplémentaire contre une
  évasion qui aboutirait autrement à un root hôte direct.
- Impossible d'activer `userns-remap` et `--pid=host` simultanément sur le même conteneur :
  les scénarios de démonstration qui avaient besoin de voir les processus de l'hôte
  (`--pid=host`) doivent rester sur une configuration antérieure, non durcie par
  `userns-remap`, ce qui crée deux profils de sécurité distincts dans le lab au lieu d'un
  seul.
- Remapping UID peut casser le partage de volumes avec des permissions figées sur l'hôte
  (fichiers créés par un conteneur n'appartiennent plus au même UID vu de l'hôte).

## Risque résiduel
Les services qui dépendent de `--pid=host` restent, par construction, hors du périmètre
`userns-remap` : leur isolation UID reste celle d'avant l'Étape 34. Documenté comme
limitation connue plutôt que contournée (cf. consigne « documenter la limite au lieu de
contourner »).
