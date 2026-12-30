#!/bin/bash
# provision.sh <soc|dmz|app|db|k3s> - peut etre relance sans risque
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
ROLE=$1
apt-get update -q
apt-get install -y -q curl openssl python3
[ "$ROLE" = soc ] || apt-get install -y -q auditd strace
if [ "$ROLE" = app ]; then
  apt-get install -y -q docker.io
  usermod -aG docker vagrant
fi

# IsolGuard : code dans /opt, commande `isolguard`
rm -rf /opt/isolguard && install -d /opt/isolguard && install -d -m 700 /var/lib/isolguard
python3 -m zipfile -e /tmp/IsolGuard.zip /tmp/ig && cp -r /tmp/ig/isolguard/. /opt/isolguard/ && rm -rf /tmp/ig
cat > /usr/local/bin/isolguard <<'EOF'
#!/bin/sh
cd /opt/isolguard && exec env ISOLGUARD_DB="${ISOLGUARD_DB:-/var/lib/isolguard/local.db}" python3 -m isolguard "$@"
EOF
chmod 755 /usr/local/bin/isolguard

service() { # service <nom> <arguments> <condition>
  cat > "/etc/systemd/system/$1.service" <<EOF
[Unit]
Description=$1
After=network-online.target docker.service
Wants=network-online.target
$3
[Service]
ExecStart=/usr/local/bin/isolguard $2
Environment=PYTHONUNBUFFERED=1
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$1"
}

if [ "$ROLE" = soc ]; then
  [ -f /var/lib/isolguard/serveur.crt ] || isolguard serveur init > /var/lib/isolguard/mot-de-passe.txt
  service isolguard-serveur "serveur lancer --adresse 0.0.0.0" ""
  systemctl restart isolguard-serveur
else
  cp /opt/isolguard/infra/isolguard.rules /etc/audit/rules.d/
  augenrules --load >/dev/null 2>&1 || true
  service isolguard-agent "agent --repondre" "ConditionPathExists=/etc/isolguard/agent.json"
  if [ -f /etc/isolguard/agent.json ]; then systemctl restart isolguard-agent; else systemctl stop isolguard-agent; fi
fi

cat > /usr/local/bin/tester-db <<'EOF'
#!/bin/bash
# Teste l'acces au service de vm-db, dans les deux modes reseau et par le reseau d'administration
etat=INJOIGNABLE
for ip in ${DB_IPS:-10.10.0.30 10.10.2.30 10.20.3.2}; do
  if curl -s -m 4 -o /dev/null "http://$ip:8080/"; then etat="JOIGNABLE ($ip)"; fi
done
echo "$(hostname) -> vm-db:8080 : $etat"
EOF
chmod 755 /usr/local/bin/tester-db

if [ "$ROLE" = db ]; then
  install -d /srv/demo
  echo "service interne de demonstration" > /srv/demo/index.html
  cat > /etc/systemd/system/demo-db.service <<'EOF'
[Unit]
Description=Service interne de demonstration
[Service]
ExecStart=/usr/bin/python3 -m http.server 8080 --directory /srv/demo
DynamicUser=yes
Restart=always
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now demo-db
fi
echo "PROVISION $ROLE OK"
