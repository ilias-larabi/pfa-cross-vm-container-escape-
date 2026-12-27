# Contexte et état de l'art

## 1. Contexte du projet

La conteneurisation (Docker, containerd) s'est imposée pour déployer des applications de façon légère et reproductible. Contrairement à une machine virtuelle, un conteneur ne virtualise pas le matériel : tous les conteneurs d'un hôte partagent le **même noyau Linux**. L'isolation repose sur des mécanismes du noyau (namespaces, cgroups, capabilities, seccomp, LSM comme AppArmor/SELinux) et non sur une frontière matérielle.

Cette architecture apporte performance et densité, mais déplace la surface d'attaque : une mauvaise configuration ou une faille du noyau peut permettre à un processus de sortir de son conteneur (*container escape*) et d'atteindre l'hôte ou les conteneurs voisins. C'est l'objet de ce PFA : démontrer ces vecteurs dans un laboratoire isolé, puis appliquer et mesurer un durcissement.

## 2. Conteneurs vs machines virtuelles : frontière d'isolation

| Critère | Machine virtuelle | Conteneur |
| --- | --- | --- |
| Frontière d'isolation | Hyperviseur + matériel virtualisé | Noyau partagé + namespaces/cgroups |
| Noyau | Un noyau par VM | Noyau de l'hôte partagé |
| Surface d'attaque principale | Hyperviseur, émulation de périphériques | Noyau, configuration du runtime, capabilities |
| Coût d'une évasion | Élevé (bug hyperviseur) | Plus faible (mauvaise config fréquente) |

**Périmètre pratique de ce projet.** Le laboratoire porte sur l'isolation des **conteneurs**, parce qu'elle est reproductible et mesurable sur un seul poste (WSL2 + Docker Engine natif dans Ubuntu). L'évasion de **machine virtuelle** est traitée ici au niveau de l'état de l'art (section 3.3) et non démontrée en pratique : elle exige un hyperviseur dédié et sort du périmètre matériel disponible.

## 3. État de l'art des vecteurs d'évasion

### 3.1 Évasion de conteneur par mauvaise configuration
Les causes les plus fréquentes, toutes reproduites dans le lab (Module A) :
- Montage du socket Docker (`/var/run/docker.sock`) dans un conteneur, qui donne le contrôle du démon de l'hôte.
- Mode `--privileged`, qui lève l'essentiel des restrictions de capacités et d'accès aux périphériques.
- Partage du namespace PID de l'hôte (`pid: host`) et capacité `SYS_PTRACE`.
- Montage de la racine de l'hôte (`/`) dans le conteneur.
- Capacités Linux dangereuses isolées (`SYS_ADMIN`, `DAC_OVERRIDE`, `NET_RAW`, `SYS_MODULE`).

### 3.2 Évasion par faille du runtime ou du noyau
Au-delà de la configuration, des vulnérabilités ont visé le runtime lui-même, par exemple **CVE-2019-5736** (écrasement du binaire `runc` depuis un conteneur, menant à une exécution de code sur l'hôte). Ces failles rappellent que le noyau partagé est la frontière réelle, d'où l'intérêt de défenses en profondeur (seccomp, user namespaces, LSM).

### 3.3 Évasion de machine virtuelle (documentée, hors lab)
Côté VM, l'évasion vise l'hyperviseur ou l'émulation de périphériques. L'exemple de référence est **VENOM (CVE-2015-3456)**, un débordement dans le contrôleur de disquette virtuel (QEMU/KVM) permettant une exécution de code sur l'hôte depuis la VM invitée. Le coût d'exploitation y est plus élevé que pour un conteneur mal configuré, ce qui justifie, pour ce projet, de concentrer la démonstration pratique sur les conteneurs.

## 4. Référentiels et outils mobilisés
- **MITRE ATT&CK** — matrice *Containers* pour la cartographie des techniques (T1610, T1611, T1613, T1046…), complétée par la matrice *Enterprise* et les *Data Sources* (voir `docs/mitre-module-b.md`, `docs/kill-chain.md`, `docs/attack-layer.json`).
- **Trivy**, **Docker Bench for Security** — audit d'images et de configuration.
- **OPA/Conftest** — politique de sécurité exécutable sur les fichiers Compose (Étape 41).
- **STRIDE / DREAD** — modélisation et priorisation des menaces (`docs/threat-model-stride.md`).

## 5. Positionnement du projet
Le projet ne se limite pas à démontrer des attaques : il applique une contre-mesure à chaque scénario, puis **mesure** la posture de sécurité de façon reproductible (scorecard, politique Conftest, carte ATT&CK) et **trace les décisions** d'architecture (ADR). L'objectif est une démarche d'ingénierie complète : attaque → durcissement → vérification → mesure → gouvernance.
