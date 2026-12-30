#!/bin/bash
# installer.sh - k3s, cosign et le controleur d'admission IsolGuard (a lancer avec sudo dans vm-k3s)
set -euo pipefail
K3S=v1.37.4+k3s1
COSIGN=v3.1.7
COSIGN_SHA256=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
IDENTITE="https://github.com/ilias-larabi/pfa-cross-vm-container-escape-/.github/workflows/supply-chain-ci.yml@refs/heads/main"
ICI=$(cd "$(dirname "$0")" && pwd)
CONF=/etc/isolguard

echo "[1/4] k3s $K3S"
if ! command -v k3s >/dev/null; then
  curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="$K3S" sh -s - --disable traefik --disable metrics-server --write-kubeconfig-mode 644
fi

echo "[2/4] cosign $COSIGN"
curl -sSfL -o /tmp/cosign "https://github.com/sigstore/cosign/releases/download/$COSIGN/cosign-linux-amd64"
echo "$COSIGN_SHA256  /tmp/cosign" | sha256sum -c -
install -m 755 /tmp/cosign /usr/local/bin/cosign

echo "[3/4] certificat et service"
install -d -m 700 "$CONF"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 -subj "/CN=isolguard" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$CONF/tls.key" -out "$CONF/tls.crt" 2>/dev/null
rm -rf /opt/isolguard && install -d /opt/isolguard && cp -r "$ICI/../../isolguard" /opt/isolguard/
cat > /etc/systemd/system/isolguard-admission.service <<EOF
[Unit]
Description=Controleur d'admission IsolGuard
Before=k3s.service
[Service]
WorkingDirectory=/opt/isolguard
Environment=HOME=$CONF ISOLGUARD_DB=$CONF/isolguard.db PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 -m isolguard admission --certificat $CONF/tls.crt --cle $CONF/tls.key --identite $IDENTITE
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable isolguard-admission
systemctl restart isolguard-admission

echo "[4/4] enregistrement aupres de Kubernetes"
until k3s kubectl get --raw /readyz >/dev/null 2>&1; do sleep 2; done
sed "s|CA_BUNDLE|$(base64 -w0 "$CONF/tls.crt")|" "$ICI/webhook.yaml" | k3s kubectl apply -f -
k3s kubectl create namespace demo --dry-run=client -o yaml | k3s kubectl apply -f -
echo "PRET"
