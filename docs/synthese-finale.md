# Synthèse finale — PFA Cross-VM / Container Escape

## Périmètre
- **Ilias** : Modules A–C (Étapes 1–34), Threat Modeling STRIDE/DREAD, Kill Chain, Gouvernance & Policy-as-Code (Étapes 35–43)
- **Zakaria** : Supply Chain Security, SBOM, Scan vulnérabilités, Signature Cosign, Gestion des secrets (`GUIDE_ZAKARIA.md`)
- **Yassine** : Détection runtime (`auditd`), Télémétrie, CI/CD sécurisé, Non-régression & Playbook (`GUIDE_YASSINE.md`)

## Résultats par axe
- **Évasion & durcissement conteneur (Modules A–C)** : voir captures `1.png`–`49.png` et `docs/mitre-module-b.md`
- **Gouvernance, ATT&CK Navigator, Conftest & ADR (Étapes 35–43)** : voir `docs/threat-model-stride.md`, `docs/kill-chain.md`, `docs/attack-layer.json`, `docs/posture-scorecard.md`, `docs/adr/` et captures `50.png`–`53.png`
- **Supply chain (Zakaria)** : SBOM, scan Grype, signature Cosign, build durci — voir `GUIDE_ZAKARIA.md` et `lab/screenshots/zakaria/` (`Z01.png`+)
- **Détection & CI/CD sécurisé (Yassine)** : `auditd`, corrélation, non-régression CI, playbook — voir `GUIDE_YASSINE.md` et `lab/screenshots/yassine/` (`Y01.png`+)

## Pipeline de sécurité final (après merge Zakaria + Yassine)
- **Scan statique & vulnérabilités** : `trivy-scan`, `gitleaks-scan`, `hadolint-scan` (Étape 11) + Policy-as-Code Conftest (Étape 41)
- **Non-régression** : `regression-check` (Y3)
- **Vérification de signature avant marquage « deployable »** : Cosign (Z3/Z5 et gate CI Y7)
- **Résultat** : toute image ou configuration qui échoue un seul de ces contrôles est bloquée avant déploiement.

## Limites documentées de l'environnement
WSL2 / Docker Desktop : indisponibilité de `bridge-netfilter` (contournée par réseau dédié `dmz_probe`), module AppArmor non monté dans `/sys/module/apparmor/parameters/enabled` (compensé par `cap_drop: [ALL]`, `no-new-privileges:true` et profil `seccomp` personnalisé) et chargement de modules noyau restreint (cf. `docs/adr/`).

## Répartition du travail (trinôme)
- **Ilias** : branche `main` — Modules A–C, Threat Modeling, Gouvernance, Policy-as-Code & ADR
- **Zakaria** : branche `feature/zakaria-supply-chain` — Supply Chain & Secrets
- **Yassine** : branche `feature/yassine-detection-cicd` — Détection, Télémétrie & CI/CD
