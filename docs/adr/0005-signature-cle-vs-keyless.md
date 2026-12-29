# ADR 0005 — Signature des images : clé locale (Z3) et keyless en CI (Z5)

## Statut
Accepté

## Contexte
Cosign permet de signer avec une paire de clés ou sans clé, à partir d'une identité OIDC.
Le lab utilise un registre local (Z3) et un pipeline GitHub Actions qui publie sur GHCR (Z5).

## Décision
- En local : paire de clés. La clé privée reste hors du dépôt (`.gitignore`).
- En CI : signature keyless. L'identité vérifiée est celle du workflow GitHub.

## Conséquences
+ En CI, aucune clé privée longue durée à stocker ou à renouveler.
+ La vérification précise quel workflow a signé, pas seulement quelle clé.
- La signature keyless dépend des services Sigstore et inscrit l'identité du workflow dans un journal public.
- La clé du lab a été utilisée avec un mot de passe vide : acceptable pour une démonstration, pas en production.
