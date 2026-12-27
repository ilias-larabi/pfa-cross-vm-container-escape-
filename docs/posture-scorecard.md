| Version | Compose | Image | Violations bloquantes | Warnings | CVE High/Critical |
| --- | --- | --- | --- | --- | --- |
| Avant hardening (commit 36707ae, parent de 694b781) | lab/advanced/baseline/compose-avant-hardening.yml | nginx:latest | 2 | 14 | 69 |
| Apres hardening (commit 694b781 et suivants, docker_proxy durci Etape 42) | lab/docker/docker-compose.yml | pfa-hardened:latest | 0 | 13 | 0 |

La ligne "Avant hardening" est extraite de `lab/docker/docker-compose.yml` tel qu'il existait au commit `36707ae` (Etape 6), juste avant le commit `694b781` ("Hardening correction des 4 scenarios vulnerables + preuves", 2026-12-06) qui a corrige `app_vuln` (docker.sock), `app_privileged` (privileged:true), `app_pidhost` (pid:host) et `app_volume` (montage `/`). Cette version est conservee sous `lab/advanced/baseline/compose-avant-hardening.yml` pour que Conftest puisse l'evaluer.

La ligne "Apres hardening" scanne `pfa-hardened:latest` (`lab/docker/hardened/Dockerfile`, utilisateur non-root dedie) plutot que `nginx:latest` : comparer `nginx:latest` a lui-meme ne mesurait aucun progres (69/69). Le compose actuel utilise encore `nginx:latest`/`alpine:latest` par service, ce scan n'est donc pas un scan direct de ces images mais une mesure de l'image durcie disponible pour la suite du projet.

## D'ou vient le warning en plus apres le hardening du commit 694b781 (14 -> 15), puis sa correction (15 -> 13)

Detail des warnings Conftest par service :

**Avant hardening, commit 36707ae (14 warnings, 7 services x 2) :**
| Service | cap_drop: [ALL] absent | no-new-privileges absent |
| --- | --- | --- |
| app | oui | oui |
| app_host | oui | oui |
| app_pidhost | oui | oui |
| app_privileged | oui | oui |
| app_volume | oui | oui |
| app_vuln | oui | oui |
| web | oui | oui |

**Apres hardening, commit 694b781 (15 warnings) :** `app_privileged` a gagne `cap_drop: [ALL]` (-1 warning) mais le nouveau service `docker_proxy` n'avait ni `cap_drop: [ALL]` ni `no-new-privileges:true` (+2 warnings). Solde : -1 + 2 = +1, soit 14 -> 15.

**Apres durcissement de `docker_proxy`, Etape 42 (13 warnings) :** `docker_proxy` a recu `security_opt: [no-new-privileges:true]` et `cap_drop: [ALL]` (avec `cap_add: [DAC_OVERRIDE]` pour rester fonctionnel, voir ADR 0006) ; ses 2 warnings disparaissent. Solde : 15 - 2 = 13.

| Service | cap_drop: [ALL] absent | no-new-privileges absent |
| --- | --- | --- |
| app | oui | oui |
| app_host | oui | oui |
| app_pidhost | oui | oui |
| app_privileged | **non (corrige, 694b781)** | oui |
| app_volume | oui | oui |
| app_vuln | oui | oui |
| docker_proxy | **non (corrige, Etape 42)** | **non (corrige, Etape 42)** |
| web | oui | oui |

Les warnings restants (`app`, `app_host`, `app_pidhost`, `app_volume`, `app_vuln`, `web`, et le `no-new-privileges` de `app_privileged`) concernent des services de demonstration du Module A (scenarios d'evasion volontairement non durcis pour la pedagogie) ; ils ne sont pas traites ici, hors perimetre de cette correction.

## Exception documentee : `docker_proxy` et `docker.sock`

Variables d'environnement actuelles de `docker_proxy` (`lab/docker/docker-compose.yml`) : `CONTAINERS: 1`, `POST: 0`. Seules ces deux variables sont definies explicitement ; toutes les autres permissions de `tecnativa/docker-socket-proxy` (EXEC, BUILD, VOLUMES, NETWORKS, etc.) restent a leur valeur par defaut de l'image, qui est `0` (refuse) pour la quasi-totalite des endpoints sensibles. Seul `POST` est verifie ici car c'est la variable qui controle les operations d'ecriture/creation sur l'API Docker, le risque principal d'un socket monte.

Le montage `:ro` (`/var/run/docker.sock:/var/run/docker.sock:ro`) **ne protege pas** le socket Docker : un montage en lecture seule empeche seulement d'ecrire sur le fichier de socket lui-meme, pas de s'y **connecter** et d'emettre des requetes sur l'API. La vraie protection vient de `tecnativa/docker-socket-proxy`, qui filtre les requetes au niveau applicatif : avec `POST: 0`, le proxy refuse toute requete de creation/modification.

`policy/compose.rego` encode cette distinction : la regle qui interdit le montage de `docker.sock` reste bloquante pour tout service, **sauf** `docker_proxy`, et seulement si `POST == 0`.

## Durcissement de `docker_proxy` (Etape 42) : cap_drop/no-new-privileges, teste en conditions reelles

`security_opt: [no-new-privileges:true]` et `cap_drop: [ALL]` ont ete ajoutes a `docker_proxy`. Premier test : le conteneur demarre mais toute requete echoue en `503 Service Unavailable` (HAProxy : connexion au backend socket refusee). Un conteneur de controle sans ce durcissement reproduit le meme `503` : la cause n'est pas le `cap_drop`, mais `userns-remap` (ADR 0003, Etape 34) qui remappe le root du conteneur vers un UID hote non privilegie, alors que `/var/run/docker.sock` reste possede par le vrai root hote (`nobody:nobody` vu depuis le conteneur). Aucune capacite classique (`SETUID`, `SETGID`, `CHOWN`, seules ou combinees) ne corrige cela : une capacite a l'interieur d'un user namespace ne s'applique pas aux ressources possedees par un UID hors de son mapping.

Correction retenue : `userns_mode: "host"` pour sortir `docker_proxy` du remap daemon-wide, puis ajout incremental d'une capacite a la fois pour que HAProxy demarre malgre `cap_drop: [ALL]` (`Cannot create pidfile` sans capacite) — seule `DAC_OVERRIDE` suffit. Capacites finales : `cap_drop: [ALL]` + `cap_add: [DAC_OVERRIDE]` + `security_opt: [no-new-privileges:true]` + `userns_mode: "host"`. Detail et risque residuel dans `docs/adr/0006-docker-proxy-userns-host.md (inclut le test de read_only: true, non retenu)`.

Verification en conditions reelles (`lab/docker/docker-compose.yml`, pas un conteneur de test isole) :
- lecture (`GET /containers/json` depuis un conteneur du reseau `lab_bridge`) : `HTTP_CODE=200`.
- ecriture (`POST /containers/create`) : `HTTP_CODE=403` (refusee par le proxy, `POST: 0`).
- logs HAProxy : demarrage propre (`Loading success`), aucune erreur.
