# Chemin d'attaque reconstitué (Kill Chain bout-en-bout)

1. **Accès initial (Initial Access / Execution)** : `docker.sock` monté dans un conteneur compromis (Étape 3, capture `05.png`) — MITRE ATT&CK **T1610** (Deploy Container).
2. **Découverte (Discovery)** : scan réseau (`nmap`) depuis `attacker` sur le réseau plat avant segmentation (Étape 26, capture `38.png`) — MITRE ATT&CK **T1046** (Network Service Discovery) & **T1613** (Container and Resource Discovery).
3. **Tentative de contournement d'isolation (Privilege Escalation)** : activation de `ip_forward` sans `CAP_NET_ADMIN`, bloquée par le conteneur non privilégié (Étape 28, capture `41.png`) — MITRE ATT&CK **T1611** (Escape to Host).
4. **Exposition secondaire (Lateral Movement / Exfiltration)** : risque d'exposition du port de `db_internal` par `ports:`. Dans le lab, le port est resté injoignable depuis l'hôte (capture `43.png`), car le service n'était rattaché qu'à un réseau `internal: true` ; étape non démontrée, à refaire (voir `docs/rapport.md`, section 6.1).
5. **Détection (Detection)** : détection réseau via la sonde DMZ B.5 (capture `45.png`) + règles `auditd` (Guide Yassine Y1/Y5, captures à venir).
6. **Confinement (Containment)** : isolation et réponse à incident selon le playbook (Guide Yassine Y4).
7. **Durcissement & Remédiation (Mitigation)** : `cap_drop: [ALL]`, `expose:` au lieu de `ports:`, profil `seccomp` personnalisé (Étape 32, captures `46.png`–`47.png`), `userns-remap` (Étape 34, capture `49.png`) et signature d'image Cosign (Guide Zakaria Z3/Z5).
