# PFA Red Teaming — Cross-VM / Cross-Container Escape & Hardening

Projet de fin d'année (EMSI Casablanca, cybersécurité) sur l'isolation des conteneurs Docker : vecteurs d'évasion (*container escape*), isolation réseau et mouvement latéral, durcissement système et noyau, mesure de la posture de sécurité et gouvernance.

Travail en **trinôme** (Ilias, Zakaria, Yassine). Ce dépôt (`main`) couvre la partie d'Ilias ; les parties supply chain (Zakaria) et détection/CI-CD (Yassine) arrivent sur leurs branches dédiées.

## Périmètre

- **Pratique** : isolation des conteneurs (reproductible et mesurable sous WSL2 + Docker Engine natif dans Ubuntu).
- **État de l'art** : évasion de machine virtuelle (surface d'attaque hyperviseur, ex. VENOM), documentée mais non reproduite en lab — voir `docs/contexte-etat-art.md`.

## Structure du dépôt

| Chemin | Contenu |
| --- | --- |
| `lab/docker/` | Environnement Docker : scénarios vulnérables du Module A puis version durcie, image durcie (`hardened/`) |
| `lab/advanced/` | Namespaces/cgroups, réseau segmenté (Module B), profil seccomp, baseline avant durcissement |
| `lab/screenshots/` | Preuves numérotées `01.png`–`53.png` + audits (`trivy-alpine.json`, `docker-bench.txt`) |
| `policy/` | Politique OPA/Conftest exécutable sur les fichiers Compose |
| `docs/` | Rapport, méthodologie, état de l'art, threat model STRIDE/DREAD, kill chain, ADR, mapping MITRE |

## Modules et étapes

- **Module A — Évasion & durcissement conteneur (Étapes 1–24)** : réseau bridge/host, `docker.sock`, `--privileged`, namespace PID + `SYS_PTRACE`, volumes sensibles, capacités Linux (`SYS_ADMIN`, `DAC_OVERRIDE`, `NET_RAW`, `SYS_MODULE`), `/proc`+`core_pattern`, secrets, Content Trust, namespaces, cgroups v2, audit Trivy et Docker Bench.
- **Module B — Réseau & mouvement latéral (Étapes 25–31)** : réseau plat vs segmentation DMZ/interne, ICC, double-attachement vs forwarding IP, exposition de port vs `internal: true`, sonde de détection, synthèse MITRE.
- **Module C — Isolation noyau & runtime (Étapes 32–34)** : profil seccomp personnalisé, audit AppArmor (limite WSL2), `userns-remap`.
- **Gouvernance & mesure (Étapes 35–43)** : threat model STRIDE/DREAD, kill chain, carte ATT&CK Navigator, policy-as-code Conftest, scorecard de posture, Architecture Decision Records.

## Documents clés

- `docs/rapport.md` — rapport technique détaillé
- `docs/methodologie.md` — démarche suivie
- `docs/contexte-etat-art.md` — contexte et état de l'art
- `docs/threat-model-stride.md` — STRIDE + DREAD
- `docs/kill-chain.md` — chemin d'attaque reconstitué
- `docs/posture-scorecard.md` — mesure avant/après
- `docs/adr/` — décisions d'architecture (0001–0004, 0006)
- `docs/attack-layer.json` — couche ATT&CK Navigator

## Cadre éthique

Toutes les expérimentations offensives restent limitées à un laboratoire local isolé et autorisé. Aucune persistance malveillante, aucune exfiltration de données réelles, aucune action sur un système externe.
