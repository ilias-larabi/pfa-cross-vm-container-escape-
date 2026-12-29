# Playbook de reponse - Detection et confinement (PFA)

## 1. Declencheurs
- Alertes `auditd` : `docker_exec_from_container`, `nsenter_exec`, `strace_exec`, `modprobe_exec`, `mount_attempt`
- Journal correle : `lab/advanced/detection/alertes-correlees.log` (via `correlate-alerts.sh`)

## 2. Triage rapide (0-5 min)
1. Verifier l'horodatage et la commande (`EXECVE` / `SYSCALL`) dans `alertes-correlees.log`.
2. Identifier le conteneur ou le processus parent (`pid`, `ppid`, `exe`).
3. Confirmer s'il s'agit d'un test autorise ou d'une tentative d'echappement.

## 3. Confinement
- Isoler / arreter le conteneur suspect (`docker stop <id>` ou script de confinement).
- Revoquer les sessions / cles compromis si necessaire.

## 4. Remediations et preuves
- Conserver les logs `auditd` et captures (`Y01.png`, `Y02.png`, `Y03.png`).
- Verifier la non-regression via le job `regression-check` dans `.github/workflows/security.yml`.
