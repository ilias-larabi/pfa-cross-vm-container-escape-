# Chemin d'attaque reconstitué (Kill Chain bout-en-bout)

1. **Accès initial (Initial Access / Execution)** : `docker.sock` monté dans un conteneur compromis (Étape 3, capture `05.png`) — MITRE ATT&CK **T1610** (Deploy Container).
2. **Découverte (Discovery)** : scan réseau (`nmap`) depuis `attacker` sur le réseau plat avant segmentation (Étape 26, capture `38.png`) — MITRE ATT&CK **T1046** (Network Service Discovery) & **T1613** (Container and Resource Discovery).
3. **Tentative de contournement d'isolation (Privilege Escalation)** : activation de `ip_forward` sans `CAP_NET_ADMIN`, bloquée par le conteneur non privilégié (Étape 28, capture `41.png`) — MITRE ATT&CK **T1611** (Escape to Host).
4. **Exposition secondaire (Lateral Movement / Exfiltration)** : port d'un service interne rendu joignable depuis l'hôte lorsqu'il est publié avec `ports:` et rattaché aussi à un réseau classique (Étape 29, capture `55.png`).
5. **Détection (Detection)** : IsolGuard, par les événements Docker et par `auditd` sur une vraie machine Linux (workflow « Plateforme de bout en bout »).
6. **Confinement (Containment)** : isolation et réponse à incident par `docker pause` automatique, puis suivi de l'incident dans le serveur central.
7. **Durcissement & Remédiation (Mitigation)** : `cap_drop: [ALL]`, `expose:` au lieu de `ports:`, profil `seccomp` personnalisé (Étape 32, captures `46.png`–`47.png`), `userns-remap` (Étape 34, capture `49.png`) et signature d'image Cosign, exigée par le contrôleur d'admission Kubernetes.
