# Rapport Technique — Cross-VM / Cross-Container Escape & Hardening

## 1. Objectif du PFA
Évaluer les risques liés aux mauvaises configurations Docker permettant une élévation de privilèges ou une évasion vers l'hôte, puis appliquer des mesures de *hardening* et valider la posture de sécurité via Trivy et Docker Bench for Security.

## 2. Scénarios testés et contre-mesures

* **Exposition du socket Docker (`/var/run/docker.sock`)**
  * Risque : contrôle complet du démon Docker de l'hôte depuis le conteneur
  * Correction : suppression du montage direct du socket dans le conteneur applicatif et utilisation d'un proxy restreint (`docker_socket_proxy` en `:ro` avec `POST: 0`)

* **Mode `--privileged`**
  * Risque : accès quasi complet aux périphériques et capacités du noyau hôte
  * Correction : suppression de `privileged: true` et application de `cap_drop: [ALL]`

* **Partage du namespace PID (`pid: "host"`) et `SYS_PTRACE`**
  * Risque : visibilité des processus de l'hôte et traçage/inspection (`strace`)
  * Correction : suppression de `pid: "host"` et retrait de `SYS_PTRACE`

* **Montage de volume sensible (`/:/hostroot`)**
  * Risque : lecture (`:ro`) puis écriture (`:rw`) sur le système de fichiers de l'hôte
  * Correction : suppression du montage racine `/` et limitation à un répertoire dédié en lecture seule (`./data:/data:ro`)

## 3. Audits et preuves
* **Trivy :** analyse des vulnérabilités (`CRITICAL` / `HIGH`) sur `alpine:latest` et `nginx:latest`, avec export JSON dans `lab/screenshots/trivy-alpine.json`
* **Docker Bench for Security :** audit complet (117 contrôles) enregistré dans `lab/screenshots/docker-bench.txt`

| Fichier | Description |
| :--- | :--- |
| `01.png` – `03.png` | Déploiement des conteneurs et tests réseau (`bridge` / `host`) |
| `05.png` | Container escape via `/var/run/docker.sock` |
| `06.png` | Container escape via `--privileged` |
| `07.png` | Partage du namespace PID hôte et capacité `SYS_PTRACE` |
| `08.png` – `09.png` | Volume sensible (`/:/hostroot`) en lecture (`:ro`) puis écriture (`:rw`) |
| `10.png` – `11.png` | Scan Trivy (`CRITICAL` / `HIGH`) et export `trivy-alpine.json` |
| `12a.png`, `12b.png`, `13.png` | Audit Docker Bench for Security et fichier `docker-bench.txt` |
