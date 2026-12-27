# Threat Modeling STRIDE & Quantification DREAD — PFA Cross-VM / Container Escape

## 1. Analyse STRIDE de l'architecture

| Composant / flux | Spoofing | Tampering | Repudiation | Information Disclosure | Denial of Service | Elevation of Privilege | Mitigation & Étape |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `attacker` -> `app_front` (DMZ) | Faible (réseau isolé du lab) | — | Non journalisé avant B.5 | — | — | Possible via B.2 si ICC non durci | Segmentation réseau + sonde B.5 (Étapes 26–30) |
| `app_front` -> `db_internal` | Via DNS interne compromis (hors périmètre) | — | — | Si `ports:` publié par erreur (B.4) | — | Si `ip_forward` activable (B.3) | `internal: true`, `expose:` uniquement, `cap_drop: [ALL]` (Étapes 27–29) |
| `docker.sock` monté (Étape 3) | — | — | — | Élevée (accès total au démon) | — | Critique (root hôte) | Interdiction montage `docker.sock` + règle Conftest (Étapes 3 & 41) |
| Image non signée | Élevé (image falsifiée) | Élevé | — | — | — | Selon contenu de l'image | Signature & vérification Cosign (Guide Zakaria Z3/Z5) |
| Pipeline CI/CD (Étape 11) | — | Si secrets du workflow mal protégés | — | — | — | — | Gates CI/CD & non-régression (Guide Yassine Y3/Y7) |

## 2. Quantification des risques (DREAD — sur /15)

Critères notés de 1 (faible) à 3 (élevé) : **D**amage, **R**eproducibility, **E**xploitability, **A**ffected Users, **D**iscoverability.

| Risque | Damage | Reproducibility | Exploitability | Affected Users | Discoverability | Score /15 | Statut |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `docker.sock` monté (Étape 3) | 3 | 3 | 2 | 3 | 2 | **13/15** | Contre-mesure appliquée + politique OPA (Étape 41) |
| `ports:` publié par erreur (B.4) | 2 | 3 | 3 | 2 | 3 | **13/15** | `expose:` appliqué sur `db_internal` (Étape 29) ; démonstration de l'exposition à refaire |
| Image non signée avant Z3 | 3 | 3 | 2 | 2 | 1 | **11/15** | En cours (branche `feature/zakaria-supply-chain`) |
| ICC non durci avant B.2 | 2 | 3 | 2 | 1 | 2 | **10/15** | Corrigé (isolation réseaux DMZ/interne, Étape 27) |
| Secret en variable d'environnement (Z6) | 2 | 2 | 1 | 2 | 1 | **8/15** | En cours (branche `feature/zakaria-supply-chain`) |
