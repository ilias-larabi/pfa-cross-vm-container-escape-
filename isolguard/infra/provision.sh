#!/bin/bash
# provision.sh <dmz|app|db>
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q curl auditd strace

cat > /usr/local/bin/tester-db <<'EOF'
#!/bin/bash
# Teste l'acces au service de vm-db, dans les deux modes reseau
etat=INJOIGNABLE
for ip in ${DB_IPS:-10.10.0.30 10.10.2.30}; do
  if curl -s -m 4 -o /dev/null "http://$ip:8080/"; then etat="JOIGNABLE ($ip)"; fi
done
echo "$(hostname) -> vm-db:8080 : $etat"
EOF
chmod 755 /usr/local/bin/tester-db

case "$1" in
  app)
    apt-get install -y -q docker.io python3
    usermod -aG docker vagrant
    ;;
  db)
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
    ;;
esac
