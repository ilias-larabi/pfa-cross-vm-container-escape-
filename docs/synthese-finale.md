# Synthèse finale

## Répartition
- **Ilias** : scénarios de conteneurs et durcissement, segmentation, gouvernance, infrastructure VM, moteur d'audit, serveur central, admission Kubernetes.
- **Zakaria** : inventaire (SBOM), analyse des vulnérabilités, image durcie, secrets, signature et provenance en CI.
- **Yassine** : règles auditd, corrélation et export des alertes, mapping MITRE, playbook. Branche `feature/yassine-detection-cicd`, non fusionnée à ce jour.

## Contrôles automatiques

| Workflow | Contrôle | Effet d'un échec |
|---|---|---|
| `security.yml` | Trivy, Gitleaks | CI rouge |
| `politique.yml` | politique Conftest sur les fichiers Compose, avec contrôle négatif | CI rouge |
| `supply-chain-ci.yml` | construction, scan, signature, attestations, vérification | CI rouge |
| `isolguard-ci.yml` | tests, détection sur de vrais conteneurs | CI rouge |
| `plateforme-e2e.yml` | serveur, agent, auditd, k3s et refus des pods | CI rouge |
| Contrôleur d'admission | signature et configuration de chaque pod | pod refusé |

## Ce que la plateforme prouve
- Image signée par la CI du projet : admise et démarrée par Kubernetes.
- Image publique non signée, ou image signée avec une configuration dangereuse : refusée.
- Contrôleur d'admission arrêté : aucun nouveau pod admis.
- Conteneur `privileged` : détecté, mis en pause, et présent dans un incident du serveur central.

## Limites
- WSL2 : ni AppArmor ni auditd. Ces contrôles demandent une vraie machine Linux, d'où les VM.
- Évasion d'hyperviseur : état de l'art uniquement.
- Captures `26`, `27` et `45` : résultat attendu non obtenu. Elles ne servent pas de preuve.
- Autres limites de la plateforme : `docs/conception-isolguard.md`, section 8.
