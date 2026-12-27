# ADR 0006 — `docker_proxy` : sortie du `userns-remap` (`userns_mode: host`)

## Statut
Accepté

## Contexte
L'Étape 42 ajoute `security_opt: [no-new-privileges:true]` et `cap_drop: [ALL]` à
`docker_proxy` pour corriger le warning Conftest resté ouvert depuis l'Étape 41
("`docker_proxy` : `cap_drop: [ALL]` absent"). Après redémarrage, le conteneur
démarrait (`Up`, pas de crash) mais toute requête vers l'API Docker proxifiée
échouait en `503 Service Unavailable` (log HAProxy : `dockerbackend/dockersocket ...
SC--`, c'est-à-dire connexion au backend refusée).

Un test de contrôle sans `cap_drop`/`security_opt` (service `docker_proxy` tel qu'il
existait avant cette étape) reproduit le même `503` : la cause n'est donc **pas**
le durcissement ajouté, mais une interaction déjà existante avec `userns-remap`
(ADR 0003, Étape 34, `/etc/docker/daemon.json` : `"userns-remap": "default"`).
Avec `userns-remap` actif sur le démon, le root (UID 0) du conteneur `docker_proxy`
est en réalité remappé vers un UID hôte non privilégié. Le fichier
`/var/run/docker.sock`, vu depuis l'intérieur du conteneur, apparaît appartenir à
`nobody:nobody` au lieu de `root:docker` (confirmé par `docker exec docker_socket_proxy
ls -la /var/run/docker.sock`) : ni le propriétaire ni le groupe ne correspondent plus
à l'UID remappé du conteneur, et les permissions "other" (`---`) du socket
(`srw-rw----`) refusent toute connexion.

Essai de correction uniquement par `cap_add` (`SETUID`, `SETGID`, `CHOWN`, seuls ou
combinés), sans toucher au remap : échoue systématiquement avec le même `503`. Ces
capacités ne changent rien car le problème n'est pas un manque de capacité Linux
classique mais un mapping d'UID entre deux espaces de noms utilisateur distincts :
une capacité accordée à l'intérieur d'un user namespace ne s'applique qu'aux
ressources possédées par un UID de cet espace de noms, jamais à des ressources
appartenant à un UID hors mapping (ici, le vrai root hôte, propriétaire du socket).

## Décision
`docker_proxy` sort du `userns-remap` global pour ce seul service
(`userns_mode: "host"`, équivalent à `--userns=host`), ce qui restaure la
correspondance d'UID normale avec le socket monté. Avec le remap neutralisé,
`cap_drop: [ALL]` seul fait alors échouer le démarrage de HAProxy
(`Cannot create pidfile /run/haproxy.pid`) : essai incrémental d'une capacité à la
fois (`CHOWN`, `SETUID`, `SETGID`, puis combinaisons) — aucune ne suffit. Seule
`DAC_OVERRIDE` fait fonctionner le service.

Essai supplémentaire de `read_only: true` : échec immédiat au démarrage
(`docker-entrypoint.sh: line 23: can't create /tmp/haproxy.cfg: Read-only file
system`) — l'entrypoint de l'image `tecnativa/docker-socket-proxy` régénère sa
configuration HAProxy dans `/tmp` à chaque démarrage, ce qui est incompatible avec
un système de fichiers racine en lecture seule. Retiré pour cette raison : le gain
de surface d'attaque ne justifie pas de modifier l'image ou d'ajouter un volume
`tmpfs` dédié rien que pour ce lab.

Capacités et options finales retenues, le minimum qui fonctionne :
- `cap_drop: [ALL]`
- `cap_add: [DAC_OVERRIDE]`
- `security_opt: [no-new-privileges:true]`
- `userns_mode: "host"`
- `volumes: /var/run/docker.sock:/var/run/docker.sock:ro` (déjà présent)
- `environment: POST: 0` (déjà présent, filtre les écritures côté proxy)
- pas de port publié (`ports:`) — seul `networks: [lab_bridge]`, accès interne uniquement

Vérifié via `lab/docker/docker-compose.yml` (service réellement utilisé, pas
seulement un conteneur de test) :
- lecture (`GET /containers/json` depuis un conteneur du réseau `lab_bridge`) :
  `HTTP_CODE=200`, liste JSON des conteneurs retournée.
- écriture (`POST /containers/create`) : `HTTP_CODE=403`, refusée par le proxy
  (`POST: 0`), conforme au comportement attendu avant et après ce changement.
- logs HAProxy : démarrage propre (`Loading success`), aucune erreur de capacité.

## Conséquences
+ `docker_proxy` tourne désormais avec `cap_drop: [ALL]` effectif (une seule
  capacité explicitement réintroduite, justifiée et testée) au lieu de capacités
  par défaut non maîtrisées — le warning Conftest "`cap_drop: [ALL]` absent" est
  résolu pour ce service sans casser sa fonction.
- `docker_proxy` est le seul service du lab qui sort explicitement du
  `userns-remap` daemon-wide (ADR 0003) : c'est un compromis délibéré, documenté
  ici plutôt qu'un oubli — tout autre service qui aurait besoin du même
  contournement doit passer par la même analyse, pas par une copie aveugle de
  `userns_mode: host`.
- `DAC_OVERRIDE` reste une capacité large (elle contourne l'ensemble des
  vérifications de permissions DAC, pas seulement l'accès au socket Docker) :
  c'est un risque résiduel assumé, strictement borné par `cap_drop: [ALL]` pour
  tout le reste et par le filtrage applicatif du proxy (`POST: 0`, exception
  `docker.sock`/`policy/compose.rego` de l'Étape 41-42).
- `read_only: true` n'a pas pu être ajouté : limitation documentée plutôt que
  contournée (pas de patch d'image, pas de `tmpfs` ad hoc).

## Impact sur le rejeu des scénarios `docker.sock` (Étape 3)
Le scénario `app_vuln` (montage direct de `/var/run/docker.sock` dans un
conteneur applicatif, sans passer par le proxy) reste inchangé et toujours
bloquant côté `policy/compose.rego` (`deny` sur tout montage de `docker.sock` qui
n'est pas le service `docker_proxy` avec `POST: 0`) : ce durcissement ne modifie
pas la démonstration de l'Étape 3, il ne concerne que le chemin légitime
(`docker_proxy`) qui sert d'alternative sûre à ce montage direct.

## Risque résiduel
Avec `userns_mode: host`, un éventuel échappement du conteneur `docker_proxy`
retrouverait un root hôte non remappé (contrairement aux autres services qui
restent protégés par `userns-remap`, ADR 0003). Ce risque est jugé acceptable ici
car `docker_proxy` n'exécute aucun code applicatif arbitraire (seulement HAProxy,
configuration figée dans l'image), contrairement aux services `app_*` qui
restent, eux, sous `userns-remap` standard.

`DAC_OVERRIDE` est la même capacité que celle démontrée comme dangereuse dans le
scénario de l'Étape 15 (`CAP_DAC_OVERRIDE`) ; elle n'est acceptée ici que pour
`docker_proxy`, parce que `userns_mode: host` + `POST: 0` + `cap_drop: [ALL]` +
`no-new-privileges: true` + l'absence de tout port publié limitent fortement ce
qu'un conteneur compromis pourrait en faire.
