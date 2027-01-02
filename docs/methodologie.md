# Méthodologie

## 1. Principe directeur

Chaque scénario suit le même cycle, du risque à la preuve de correction, pour que le travail soit reproductible et vérifiable :

1. **Architecture et prérequis** — ce qui est déployé et pourquoi.
2. **Configuration vulnérable** — le défaut volontairement introduit.
3. **Démonstration contrôlée du risque** — l'attaque reproduite dans le lab isolé.
4. **Collecte de preuves** — capture d'écran numérotée (`NN.png`) versionnée.
5. **Analyse technique** — ce que l'attaque exploite réellement.
6. **Contre-mesure et durcissement** — la correction appliquée.
7. **Vérification après correction** — preuve que l'attaque échoue désormais.
8. **Cartographie MITRE ATT&CK** — technique(s) concernée(s).

## 2. Cadre éthique et de sécurité

- Toutes les expérimentations offensives restent strictement limitées à un **laboratoire isolé et autorisé** (WSL2, machines virtuelles VirtualBox locales et machines de test GitHub Actions du projet).
- Aucun mécanisme de persistance malveillante, aucune exfiltration de données réelles, aucune action sur un système externe.
- Preuves contrôlées, fichiers factices, tests reproductibles.

## 3. Environnement

- Windows + WSL2 (Ubuntu 24.04), avec Docker Engine (`docker-ce`) installé directement dans Ubuntu. Docker Desktop, présent sur le même poste, n'est pas utilisé pour ce projet.
- cgroups v2 ; `userns-remap` activé dans `/etc/docker/daemon.json` à partir de l'Étape 34.
- Docker Server 29.10.1, runc 1.5.3, libseccomp 2.5.5.
- VirtualBox 7.2.2 et Vagrant 2.4.9 pour les machines virtuelles, k3s pour Kubernetes.
- Outils libres et open source uniquement.

### Limites de l'environnement, documentées et non contournées
Quand une fonctionnalité exige un véritable hôte Linux, elle est signalée et une alternative est proposée plutôt que contournée :
- `bridge-netfilter` indisponible → réseau dédié `dmz_probe` (ADR 0004).
- Module AppArmor non monté sous WSL2 → compensé par `cap_drop: [ALL]`, `no-new-privileges:true` et profil seccomp personnalisé.
- Chargement de modules noyau restreint → documenté (voir `docs/adr/`).

## 4. Organisation du dépôt

| Dossier / fichier | Contenu |
| --- | --- |
| `lab/docker/` | Environnement Docker : scénarios Module A, version durcie |
| `lab/advanced/` | Namespaces/cgroups, réseau segmenté (Module B), seccomp, baseline |
| `lab/screenshots/` | Preuves numérotées `01.png`–`53.png` + rapports d'audit |
| `isolguard/` | Plateforme IsolGuard : code, tests, infrastructure VM et Kubernetes |
| `policy/` | Politique OPA/Conftest (Étape 41) |
| `docs/` | Rapport, méthodologie, état de l'art, threat model, kill chain, ADR |

## 5. Traçabilité

Chaque étape correspond à un **commit** daté et à une **preuve** (`NN.png`). L'historique Git (`git log --oneline`) sert de journal de bord vérifiable, du déploiement initial (Étape 1) à la gouvernance (Étape 43).

## 6. Répartition du travail (trinôme)

| Membre | Branche | Périmètre |
| --- | --- | --- |
| Ilias | `main` | Modules A–C (Étapes 1–34), threat modeling, gouvernance, policy-as-code, ADR (Étapes 35–43), IsolGuard (VM, serveur central, admission Kubernetes) |
| Zakaria | `feature/zakaria-supply-chain` | Supply chain : SBOM, scan, signature Cosign, secrets |
| Yassine | `feature/yassine-detection-cicd` | Détection runtime, télémétrie, CI/CD sécurisé, playbook |

Chaque membre travaille sur sa branche et ses propres dossiers de preuves, puis ouvre une Pull Request vers `main`.
