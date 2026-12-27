# Rapport Technique — Cross-VM / Cross-Container Escape & Hardening

## 1. Objectif du PFA
Évaluer les risques liés aux mauvaises configurations Docker permettant une élévation de privilèges ou une évasion vers l'hôte, démontrer le mouvement latéral entre conteneurs, puis appliquer des mesures de *hardening*, et enfin **mesurer** et **gouverner** la posture de sécurité (politique exécutable, scorecard, threat model, décisions tracées).

**Environnement** : Windows + WSL2 (Ubuntu 24.04), Docker Engine 29.10.1 installé directement dans Ubuntu, cgroups v2.

Le périmètre pratique porte sur les conteneurs ; l'évasion de machine virtuelle est traitée au niveau de l'état de l'art (voir `docs/contexte-etat-art.md`).

## 2. Module A — Évasion & durcissement conteneur (Étapes 1–24)

### 2.1 Scénarios testés et contre-mesures

* **Exposition du socket Docker (`/var/run/docker.sock`)**
  * Risque : contrôle complet du démon Docker de l'hôte depuis le conteneur.
  * Correction : suppression du montage direct, et accès médié par un proxy restreint (`docker_socket_proxy`, `POST: 0`, voir `docs/adr/0006-docker-proxy-userns-host.md`).
* **Mode `--privileged`**
  * Risque : accès quasi complet aux périphériques et capacités du noyau hôte.
  * Correction : suppression de `privileged: true` et application de `cap_drop: [ALL]`.
* **Partage du namespace PID (`pid: host`) + `SYS_PTRACE`**
  * Risque : visibilité et traçage (`strace`) des processus de l'hôte.
  * Correction : suppression de `pid: host` et retrait de `SYS_PTRACE`.
* **Montage de volume sensible (`/:/hostroot`)**
  * Risque : lecture puis écriture sur le système de fichiers de l'hôte.
  * Correction : suppression du montage racine, limitation à un répertoire dédié en lecture seule.
* **Capacités Linux dangereuses isolées** (`SYS_ADMIN`, `DAC_OVERRIDE`, `NET_RAW`, `SYS_MODULE`)
  * Risque : chaque capacité, seule, ouvre un vecteur (montage, contournement de permissions, sniffing, chargement de module noyau).
  * Correction : `cap_drop: [ALL]` puis ajout explicite et justifié du strict nécessaire. `56.png` compare trois actions sous trois configurations : tout est refusé avec `cap_drop: [ALL]`, et chaque capacité rétablie réautorise l'action correspondante (script `lab/advanced/test-capacites.sh`).
* **`/proc` + `core_pattern`, secrets en clair, Content Trust, utilisateur root** : scénarios étudiés avec leurs contre-mesures (secrets en fichier, exécution non-root). Le statut des preuves est précisé en section 6.1.

### 2.2 Audits
* **Trivy** : vulnérabilités `CRITICAL`/`HIGH`, export `lab/screenshots/trivy-alpine.json`.
* **Docker Bench for Security** : audit de configuration, `lab/screenshots/docker-bench.txt`.
* **Namespaces et cgroups v2** : inspection (`lsns`, `/proc/ns`) et limites mémoire/pids.

## 3. Module B — Réseau & mouvement latéral (Étapes 25–31)
* Réseau plat : tous les services joignables (3/3) — mouvement latéral trivial.
* Segmentation DMZ / interne : la base n'est plus joignable depuis l'attaquant (2/3).
* Publication de port : `ports:` reste sans effet tant que le service n'est rattaché qu'à un réseau `internal: true` (`43.png`). Dès que le même service rejoint aussi un réseau classique, le port devient joignable depuis l'hôte. Les trois cas sont comparés dans `55.png` (script `lab/advanced/test-exposition-port.sh`). Correction : réseau interne sans `ports:`, l'accès légitime entre conteneurs restant possible.
* Distinction double-attachement réseau vs forwarding IP réel (`ip_forward`, `CAP_NET_ADMIN`).
* Sonde `tcpdump` pour détecter les flux intra-segment anormaux.
* Synthèse MITRE et limite documentée de la matrice *Containers* (voir `docs/mitre-module-b.md`).

## 4. Module C — Isolation noyau & runtime (Étapes 32–34)
* **Seccomp personnalisé** : profil qui bloque explicitement (`SCMP_ACT_ERRNO`) une liste d'appels système servant aux évasions de conteneur — `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, chargement de modules noyau (`init_module`/`finit_module`), `ptrace`, `bpf`, etc. — tout en laissant nginx fonctionner (HTTP 200, preuve `46.png`). La tentative de `mount` depuis le conteneur est refusée (preuve `47.png`). Approche « liste de blocage ciblée » des primitives d'évasion ; une variante « deny-by-default » (liste blanche complète construite par `strace`) est une amélioration possible, documentée comme perspective.
* **AppArmor** : non utilisable sous WSL2, constaté et documenté plutôt que contourné.
* **`userns-remap`** : le root du conteneur n'est plus le root de l'hôte. Activation confirmée par `docker info` (option `userns`, `Docker Root Dir: /var/lib/docker/100000.100000`) ; `49.png` montre la configuration, `54.png` montre l'effet : UID 0 dans le conteneur, UID 100000 sur l'hôte.

## 5. Gouvernance & mesure (Étapes 35–43)
* **Threat model STRIDE** + priorisation **DREAD** : `docs/threat-model-stride.md`.
* **Kill chain** bout-en-bout reliant les preuves : `docs/kill-chain.md`.
* **Carte ATT&CK Navigator** : `docs/attack-layer.json` (preuve `50.png`).
* **Policy-as-code (OPA/Conftest)** : règles exécutables sur les fichiers Compose (preuve `51.png`).
* **Scorecard de posture** : violations bloquantes 2 → 0, visible dans `52.png`, avec le test du proxy Docker (lecture 200, écriture 403) ; CVE High/Critical 69 (`nginx:latest`) → 0 (image Alpine durcie), détail dans `docs/posture-scorecard.md`.
* **ADR** : décisions tracées (auditd vs Falco, segmentation, userns, fallback ICC) — `docs/adr/`.

## 6. Traçabilité des preuves

| Captures | Contenu |
| :--- | :--- |
| `01.png` – `13.png` | Déploiement, réseau, `docker.sock`, `--privileged`, PID/`SYS_PTRACE`, volumes, audits Trivy & Docker Bench |
| `15.png` – `23.png` | Scénarios par capacité (`SYS_ADMIN`, `DAC_OVERRIDE`, `NET_RAW`, `SYS_MODULE`), audit capacités |
| `24.png` – `36.png` | `hostNetwork`, `/proc`+`core_pattern`, secrets, Content Trust, namespaces, cgroups v2 |
| `37.png` – `45.png` | Module B : environnement réseau, segmentation, ICC, exposition de port, sonde |
| `46.png` – `49.png` | Module C : seccomp personnalisé, audit AppArmor, `userns-remap` |
| `50.png` – `53.png` | Gouvernance : ATT&CK Navigator, Conftest, scorecard, ADR |
| `54.png` | Namespaces hôte/conteneur distincts (Étape 23) et effet de `userns-remap` (Étape 34) ; remplace `33.png` et complète `49.png` |
| `55.png` | Exposition de port selon les réseaux rattachés (Étape 29) ; remplace `43.png` – `44.png` |
| `56.png` | Matrice des capacités Linux (Étapes 15 et 16) ; remplace `17.png` – `20.png` |

### 6.1 Statut des preuves à compléter

Une relecture des captures a montré que certaines n'établissent pas encore ce que l'étape annonce. Elles sont signalées ici plutôt que présentées comme acquises.

| Captures | Constat | Action |
| :--- | :--- | :--- |
| `26.png` – `27.png` | Résultat attendu non obtenu | Étape présentée comme étude, non comme démonstration |

## 7. Suite du projet (trinôme)
* **Zakaria** — supply chain : SBOM (Syft), scan (Grype), signature (Cosign), build durci, secrets — branche `feature/zakaria-supply-chain`.
* **Yassine** — détection runtime (auditd), télémétrie, CI/CD sécurisé, non-régression, playbook — branche `feature/yassine-detection-cicd`.
* **Finalisation** — synthèse finale (`docs/synthese-finale.md`), mise à jour de la carte ATT&CK et des ADR après merge des deux branches.
