# ADR 0001 — auditd plutôt que Falco pour la détection runtime

## Statut
Accepté

## Contexte
Falco repose sur un module noyau ou une sonde eBPF. Sous Docker Desktop + WSL2, le noyau
est fourni par Microsoft et le chargement de modules est peu fiable (cf. `dummy.ko`, Module A).

## Décision
auditd comme mécanisme principal (Y1/Y5) ; Falco seulement en test optionnel.

## Conséquences
+ Fonctionne dans l'environnement réel du projet, règles versionnées et testables.
- Moins de contexte conteneur natif que Falco (pas d'enrichissement automatique par nom de conteneur).

## Risque résiduel
Détection moins fine des actions internes aux conteneurs ; compensée par la sonde réseau B.5
et le suivi des événements Docker (Y11).
