# IsolGuard

Audite, durcit et surveille l'isolation des **machines virtuelles** (VirtualBox) et des **conteneurs** (Docker).
Python 3 seul, sans dépendance.

| Commande | Rôle |
|---|---|
| `python3 -m isolguard audit` | Constats, gravité, score sur 100 ; `--seuil 80` pour bloquer une CI |
| `python3 -m isolguard corriger` | Affiche les corrections, sans les appliquer |
| `python3 -m isolguard surveiller --repondre` | Détecte un conteneur critique au démarrage et le met en pause |
| `sudo python3 -m isolguard hote` | Importe les alertes auditd de l'hôte (règles : `infra/isolguard.rules`) |
| `python3 -m isolguard evaluer` | Mesure détection, fausses alertes et délais sur 20 essais |
| `python3 -m isolguard tableau` | Tableau de bord sur `http://127.0.0.1:8090` |

Chaque cible part de 100 points : critique −40, haute −20, moyenne −8, faible −3. Une cible qui a un constat critique
ne dépasse pas 49. Le score global est la moyenne des cibles.

La règle R01 signale deux cibles de zones différentes sur un même réseau. Zones : `--zones infra/zones.json` pour les
VM, étiquette `isolguard.zone` pour les conteneurs. `_autorises` liste les couples de zones reliées volontairement.

## Limites
- Audit de configuration : aucune faille de l'hyperviseur ou du noyau n'est recherchée ni exploitée.
- Un réglage que VirtualBox n'affiche pas est marqué « non vérifié », jamais « conforme ».
- La réponse a lieu après le démarrage du conteneur : elle limite l'exposition, elle ne l'empêche pas.
- La réponse automatique est désactivée par défaut. Étiquette `isolguard.ignore=true` pour exclure un conteneur.

Tests : `python3 -m unittest`
