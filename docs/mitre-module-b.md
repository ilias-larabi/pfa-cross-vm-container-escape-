# Module B — Synthèse MITRE ATT&CK (Étape 31)

| Scénario | Tactique | Technique(s) / Source | Note |
| :--- | :--- | :--- | :--- |
| **B.1** | Discovery | T1613 (*Container and Resource Discovery*), T1046 (*Network Service Discovery*) | Confirmées sur le matrix *Containers* |
| **B.2 / B.3** | Lateral Movement | Limite matrix *Containers* (seul T1550 présent) ; T1021 (*Remote Services*) issu du matrix *Enterprise* | Pas de technique de latéralisation purement topologique dans le matrix *Containers* |
| **B.4** | Discovery | T1046 (T1190 uniquement si exploitation d'une faille applicative sur le port exposé) | Constat d'exposition (`ports` vs `expose`) |
| **B.5** | Défense / Détection | DS0029 (*Network Traffic: Network Traffic Flow/Content*) | Source de données ATT&CK collectée par la sonde (`tcpdump` / Zeek) |
