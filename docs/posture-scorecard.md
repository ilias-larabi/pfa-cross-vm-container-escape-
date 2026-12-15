| Version | Compose | Image | Violations bloquantes | Warnings | CVE High/Critical |
| --- | --- | --- | --- | --- | --- |
| Avant hardening (commit 36707ae, parent de 694b781) | lab/advanced/baseline/compose-avant-hardening.yml | nginx:latest | 2 | 14 | 69 |
| Apres hardening (commit 694b781 et suivants) | lab/docker/docker-compose.yml | nginx:latest | 1 | 15 | 69 |

La ligne "Avant hardening" est extraite de `lab/docker/docker-compose.yml` tel qu'il existait au commit `36707ae` (Etape 6), juste avant le commit `694b781` ("Hardening correction des 4 scenarios vulnerables + preuves", 2026-12-06) qui a corrige `app_vuln` (docker.sock), `app_privileged` (privileged:true), `app_pidhost` (pid:host) et `app_volume` (montage `/`). Cette version est conservee sous `lab/advanced/baseline/compose-avant-hardening.yml` pour que Conftest puisse l'evaluer (le fichier `lab/docker/docker-compose.yml` courant est deja la version corrigee et ne reproduit plus ces violations).

La violation bloquante restante sur la ligne "Apres hardening" (`docker_proxy`) est une exception documentee : ce service monte `docker.sock` en lecture seule (`:ro`) via `tecnativa/docker-socket-proxy`, le patron recommande pour exposer l'API Docker sans donner un acces complet au demon ; la regle Conftest ne distingue pas encore `:ro` de l'acces complet (Etape 41), ce qui reste a affiner.
