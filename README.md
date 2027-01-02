# IsolGuard — Isolation des machines virtuelles, des conteneurs et de Kubernetes

Projet de fin d'année, cybersécurité, EMSI Casablanca. Ilias Larabi, Zakaria Saadeddine, Yassine El Mostachrik.

IsolGuard audite, impose et surveille l'isolation à trois niveaux : machines virtuelles, conteneurs et Kubernetes.
Le projet part d'un laboratoire où les erreurs de configuration sont reproduites, mesurées, puis corrigées.

| Niveau | Risque démontré | Protection | Contrôle par IsolGuard |
|---|---|---|---|
| Machines virtuelles | accès d'une VM à une autre sur un réseau plat | segmentation, partages avec l'hôte retirés | audit VirtualBox, règle R01 |
| Conteneurs | `docker.sock`, `privileged`, montages, capacités | moindre privilège, seccomp, `userns-remap` | audit, détection, mise en pause |
| Kubernetes | image non signée, pod dangereux | signature en CI, contrôle d'admission | refus avant démarrage |

## Résultats mesurés

| Mesure | Avant | Après | Preuve |
|---|---|---|---|
| Accès de `vm-dmz` à `vm-db` | joignable | injoignable | `P01`, `P03a` |
| Score d'isolation des VM | 51/100 | 100/100 | `P01`, `P03b`, `P05` |
| Violations bloquantes (Conftest) | 2 | 0 | `52.png` |
| CVE High/Critical (`nginx:latest`, puis image durcie) | 69 | 0 | `docs/posture-scorecard.md` |
| Root du conteneur, vu de l'hôte | UID 0 | UID 100000 | `54.png` |

Un score de 100 signifie qu'aucune règle d'IsolGuard n'est enfreinte, pas que le système est invulnérable.

## Dépôt

| Chemin | Contenu |
|---|---|
| `isolguard/` | La plateforme : code Python, tests, infrastructure Vagrant, installation k3s |
| `lab/docker/`, `lab/advanced/` | Scénarios de conteneurs, segmentation, seccomp, supply chain |
| `lab/screenshots/` | Preuves : `01`–`56` (conteneurs), `plateforme/` (VM), `zakaria/` (supply chain) |
| `policy/` | Politique Conftest sur les fichiers Compose |
| `docs/` | Conception, rapport technique, STRIDE/DREAD, kill chain, décisions (ADR) |
| `.github/workflows/` | Sécurité, supply chain signée, tests d'IsolGuard, plateforme de bout en bout |

## Par où commencer

1. `docs/conception-isolguard.md` : besoins, architecture, limites
2. `docs/rapport.md` : rapport technique
3. Onglet **Actions**, « Plateforme de bout en bout » : serveur, agent, auditd et Kubernetes testés sur une vraie machine Linux
4. `isolguard/README.md` : utilisation

## Cadre éthique

Toutes les expérimentations sont limitées à un laboratoire isolé et autorisé. Aucune persistance malveillante, aucune
exfiltration de données réelles, aucune action sur un système externe. L'évasion d'hyperviseur est traitée en état de
l'art (`docs/contexte-etat-art.md`), sans démonstration.
