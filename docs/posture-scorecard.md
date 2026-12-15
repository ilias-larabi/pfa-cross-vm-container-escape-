| Version | Compose | Image | Violations bloquantes | Warnings | CVE High/Critical |
| --- | --- | --- | --- | --- | --- |
| Avant hardening (commit 36707ae, parent de 694b781) | lab/advanced/baseline/compose-avant-hardening.yml | nginx:latest | 2 | 14 | 69 |
| Apres hardening (commit 694b781 et suivants) | lab/docker/docker-compose.yml | pfa-hardened:latest | 0 | 15 | 0 |

La ligne "Avant hardening" est extraite de `lab/docker/docker-compose.yml` tel qu'il existait au commit `36707ae` (Etape 6), juste avant le commit `694b781` ("Hardening correction des 4 scenarios vulnerables + preuves", 2026-12-06) qui a corrige `app_vuln` (docker.sock), `app_privileged` (privileged:true), `app_pidhost` (pid:host) et `app_volume` (montage `/`). Cette version est conservee sous `lab/advanced/baseline/compose-avant-hardening.yml` pour que Conftest puisse l'evaluer.

La ligne "Apres hardening" scanne `pfa-hardened:latest` (`lab/docker/hardened/Dockerfile`, utilisateur non-root dedie) plutot que `nginx:latest` : comparer `nginx:latest` a lui-meme ne mesurait aucun progres (69/69). `pfa-hardened:latest` represente l'image durcie de reference du Module C ; le compose actuel utilise encore `nginx:latest`/`alpine:latest` par service, ce scan n'est donc pas un scan direct de ces images mais une mesure de l'image durcie disponible pour la suite du projet.

## D'ou vient le warning en plus (14 -> 15)

Detail des warnings Conftest par service, avant et apres hardening :

**Avant hardening (14 warnings, 7 services x 2) :**
| Service | cap_drop: [ALL] absent | no-new-privileges absent |
| --- | --- | --- |
| app | oui | oui |
| app_host | oui | oui |
| app_pidhost | oui | oui |
| app_privileged | oui | oui |
| app_volume | oui | oui |
| app_vuln | oui | oui |
| web | oui | oui |

**Apres hardening (15 warnings) :**
| Service | cap_drop: [ALL] absent | no-new-privileges absent |
| --- | --- | --- |
| app | oui | oui |
| app_host | oui | oui |
| app_pidhost | oui | oui |
| app_privileged | **non (corrige)** | oui |
| app_volume | oui | oui |
| app_vuln | oui | oui |
| docker_proxy | oui (nouveau service) | oui (nouveau service) |
| web | oui | oui |

Le hardening du commit `694b781` a ajoute `cap_drop: [ALL]` sur `app_privileged` (-1 warning) mais a aussi introduit le nouveau service `docker_proxy`, qui n'a ni `cap_drop: [ALL]` ni `no-new-privileges:true` (+2 warnings). Solde net : -1 + 2 = +1, soit 14 -> 15.

**Signalement (non corrige ici, a la demande) :** `docker_proxy` tourne sans `cap_drop: [ALL]` ni `no-new-privileges:true`, sans justification documentee dans le compose. A verifier si l'image `tecnativa/docker-socket-proxy` a besoin de capacites particulieres pour fonctionner ; sinon ces deux options devraient lui etre ajoutees comme aux autres services.

## Exception documentee : `docker_proxy` et `docker.sock`

Variables d'environnement actuelles de `docker_proxy` (`lab/docker/docker-compose.yml`) : `CONTAINERS: 1`, `POST: 0`. Seules ces deux variables sont definies explicitement ; toutes les autres permissions de `tecnativa/docker-socket-proxy` (EXEC, BUILD, VOLUMES, NETWORKS, etc.) restent a leur valeur par defaut de l'image, qui est `0` (refuse) pour la quasi-totalite des endpoints sensibles. Seul `POST` est verifie ici car c'est la variable qui controle les operations d'ecriture/creation sur l'API Docker, le risque principal d'un socket monte.

Correction par rapport a la note precedente : le montage `:ro` (`/var/run/docker.sock:/var/run/docker.sock:ro`) **ne protege pas** le socket Docker. Un montage en lecture seule empeche seulement d'ecrire sur le fichier de socket lui-meme ; il n'empeche pas un processus a l'interieur du conteneur de s'y **connecter** et d'emettre des requetes sur l'API Docker, en lecture comme en ecriture au niveau du protocole. La vraie protection vient de `tecnativa/docker-socket-proxy`, qui s'interpose entre le conteneur et le socket et **filtre les requetes au niveau applicatif** selon ses variables d'environnement : avec `POST: 0`, le proxy refuse toute requete de creation/modification (creation de conteneur, exec, etc.), meme si un client a l'interieur du conteneur `docker_proxy` a techniquement acces au socket monte.

`policy/compose.rego` encode desormais cette distinction explicitement : la regle qui interdit le montage de `docker.sock` reste bloquante pour tout service, **sauf** le service nomme `docker_proxy`, et seulement si sa variable d'environnement `POST` vaut `0`. Si `POST` passait a `1` (ou toute autre valeur), ou si un autre service montait `docker.sock`, la regle redevient bloquante sans modification de politique. Les captures `51.png` (Etape 41) et `52.png` (Etape 42) montrent `docker_proxy` ne plus apparaitre en `FAIL` que pour cette raison precise.
