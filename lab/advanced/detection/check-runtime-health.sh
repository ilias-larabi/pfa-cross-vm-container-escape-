#!/bin/sh
systemctl is-active --quiet auditd && echo "auditd: ACTIVE" || echo "auditd: DOWN"
sudo auditctl -l | grep -E "docker_exec_from_container|nsenter_exec|strace_exec|modprobe_exec|mount_attempt" | wc -l | xargs -I{} echo "rules_loaded: {}"
