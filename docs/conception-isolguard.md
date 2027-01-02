# IsolGuard — Dossier de conception

## 1. Problématique
Une entreprise fait cohabiter machines virtuelles, conteneurs et Kubernetes. Une erreur de configuration à un seul niveau
peut ouvrir un passage vers les autres. Les outils existants traitent souvent un niveau à la fois.
**Comment mesurer, imposer et surveiller l'isolation à ces trois niveaux depuis un même point ?**

## 2. Besoins

| N° | Besoin fonctionnel | Réalisé par |
|---|---|---|
| F1 | Auditer VM et conteneurs, noter chaque cible sur 100 | `regles.py`, `collecte.py` |
| F2 | Signaler deux zones différentes sur un même réseau | règle R01 |
| F3 | Proposer la correction de chaque constat | `corriger` |
| F4 | Refuser un pod dangereux ou non signé avant son démarrage | `admission.py` |
| F5 | Détecter un conteneur critique et le mettre en pause | `surveillance.py` |
| F6 | Collecter les alertes de l'hôte (auditd) | `hote.py` |
| F7 | Centraliser plusieurs machines et regrouper les alertes en incidents | `serveur.py`, `correlation.py` |
| F8 | Suivre un incident et garder la trace des actions | page Incident |
| F9 | Produire un rapport | page Rapport |
| F10 | Mesurer détection, fausses alertes et délais | `evaluation.py` |

| N° | Besoin non fonctionnel | Réponse |
|---|---|---|
| N1 | Ne pas perdre d'alerte si le serveur est arrêté | journal local, envoi repris, doublons ignorés |
| N2 | Authentifier chaque machine | un jeton par agent, seule son empreinte SHA-256 est stockée |
| N3 | Authentifier le serveur | empreinte du certificat fixée à l'enrôlement |
| N4 | Protéger l'interface | scrypt, session HttpOnly, jeton anti-CSRF, blocage après 5 échecs, échappement |
| N5 | Rester sûr en cas de panne du contrôleur | `failurePolicy: Fail` |
| N6 | Déployer de façon reproductible | Vagrant et scripts, aucune dépendance Python |

## 3. Architecture
```mermaid
flowchart LR
  subgraph Hote["Hôte Windows / VirtualBox"]
    H["Audit hyperviseur"]
    subgraph Z1["Zone DMZ"]
      DMZ["vm-dmz<br/>agent"]
    end
    subgraph Z2["Zone application"]
      APP["vm-app<br/>Docker, auditd, agent"]
    end
    subgraph Z3["Zone interne"]
      DB["vm-db<br/>agent"]
    end
    subgraph Z4["Zone Kubernetes"]
      K3S["vm-k3s<br/>k3s, admission, agent"]
    end
    SOC["vm-soc<br/>serveur central"]
  end
  DMZ --- APP --- DB
  DMZ -. HTTPS .-> SOC
  APP -. HTTPS .-> SOC
  DB -. HTTPS .-> SOC
  K3S -. HTTPS .-> SOC
  H -. import .-> SOC
  CI["GitHub Actions<br/>image signée"] --> K3S
```
Chaque machine a son propre réseau d'administration vers `vm-soc`. Un réseau d'administration commun relierait
`vm-dmz` à `vm-db` et annulerait la segmentation.

## 4. Déroulement d'une alerte
```mermaid
sequenceDiagram
  participant C as Conteneur
  participant A as Agent (vm-app)
  participant S as Serveur (vm-soc)
  participant U as Analyste
  C->>A: démarrage avec privileged
  A->>A: audit : constat critique
  A->>C: docker pause
  A->>A: journal local
  A->>S: envoi HTTPS (jeton)
  S->>S: contrôle, dédoublonnage, corrélation
  U->>S: ouvre l'incident, change le statut
  S->>S: trace de l'action
```

## 5. Données du serveur
```mermaid
erDiagram
  AGENTS ||--o{ AUDITS : envoie
  AGENTS ||--o{ ALERTES : envoie
  AGENTS ||--o{ INCIDENTS : concerne
  INCIDENTS ||--o{ ALERTES : regroupe
  INCIDENTS ||--o{ ACTIONS : trace
  COMPTES ||--o{ ACTIONS : effectue
```
Corrélation : une alerte rejoint l'incident non clos de la même machine si elle survient à moins de dix minutes.
Sinon elle ouvre un incident, sauf si elle est faible.

## 6. Répartition
- **Ilias** : infrastructure, audit, segmentation, admission Kubernetes, serveur central.
- **Zakaria** : chaîne d'approvisionnement, image durcie, signature en CI (utilisée par l'admission).
- **Yassine** : détection auditd, corrélation, playbook.

## 7. Validation
- Tests unitaires et de bout en bout : `python3 -m unittest`, lancés aussi en CI. Chaîne complète sur une vraie machine Linux : workflow « Plateforme de bout en bout ».
- Évaluation sur de vrais conteneurs : `isolguard evaluer`.
- Preuves : captures `P*`, `Y*` et `Z*` dans `lab/screenshots/`.

## 8. Limites
- Audit de configuration : aucune faille d'hyperviseur ou de noyau n'est recherchée.
- L'évasion d'hyperviseur est traitée en état de l'art. La partie pratique porte sur l'isolation entre VM.
- La réponse intervient après le démarrage du conteneur. Seule l'admission empêche le démarrage.
- La corrélation se fait par machine et par temps. Elle ne relie pas une attaque entre deux machines.
- L'audit de l'hyperviseur est importé à la main.
- Un seul serveur, sans haute disponibilité.
