# PFA Red Teaming — Cross-VM / Cross-Container Escape & Hardening

Projet pratique sur l'isolement réseau et système sous Docker, les vecteurs d'évasion de conteneurs (*container escape*), le durcissement (*hardening*) des configurations et l'audit de sécurité (**Trivy** et **Docker Bench for Security**).

## Structure du dépôt

* `lab/docker/docker-compose.yml` : environnement Docker (scénarios vulnérables initiaux puis version durcie)
* `lab/screenshots/` : captures d'écran de validation (`01.png` à `13.png`) et rapports d'audit (`trivy-alpine.json`, `docker-bench.txt`)
* `docs/rapport.md` : rapport technique détaillé (méthodologie, scénarios, contre-mesures, audits et traçabilité des preuves)
* `scripts/` : scripts utilitaires du projet

## Étapes réalisées

1. Déploiement de l'environnement Docker (`web_bridge`, `app_normal`, `app_host_mode`, `app_vuln_socket`, `app_privileged`, `app_pid_host`, `app_volume_leak`)
2. Tests réseau (`bridge` vs `host`)
3. Évasion via montage de `/var/run/docker.sock`
4. Évasion via `--privileged`
5. Partage du namespace PID hôte (`pid: "host"`) et capacité `SYS_PTRACE`
6. Montage de volume sensible (`/:/hostroot` en `:ro` puis `:rw`)
7. Hardening des 4 scénarios et validation du blocage des attaques
8. Scan de vulnérabilités d'images avec **Trivy** (`CRITICAL`, `HIGH` et export JSON)
9. Audit de configuration avec **Docker Bench for Security** (`docker-bench.txt`)
10. Rédaction de la documentation (`README.md` et `docs/rapport.md`)
