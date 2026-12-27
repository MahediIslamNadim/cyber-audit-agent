#!/usr/bin/env bash
set -euo pipefail

# One-Command Ubuntu VPS Production Deployment (No Docker)
# Usage: sudo bash deploy.sh [domain_name]

APP_USER="cyberagent"
APP_DIR="/home/${APP_USER}/cyber-audit-agent"
REPO_URL="https://github.com/MahediIslamNadim/cyber-audit-agent.git"
DOMAIN="${1:-_}"

echo "=== [1/8] Installing Ubuntu system dependencies ==="
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip nginx git ufw

echo "=== [2/8] Creating dedicated non-root user (${APP_USER}) ==="
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  adduser --disabled-password --gecos "" "${APP_USER}"
fi
usermod -aG adm "${APP_USER}" || true

echo "=== [3/8] Cloning / Updating repository ==="
if [ -d "${APP_DIR}/.git" ]; then
  sudo -u "${APP_USER}" git -C "${APP_DIR}" pull --ff-only origin main
else
  sudo -u "${APP_USER}" git clone "${REPO_URL}" "${APP_DIR}"
fi
chmod +x "${APP_DIR}/scripts/daily_update.sh" || true

echo "=== [4/8] Setting up Python venv & packages ==="
sudo -u "${APP_USER}" bash -c "
  cd '${APP_DIR}'
  python3 -m venv venv
  source venv/bin/activate
  pip install --upgrade pip -q
  pip install -r requirements.txt -q
  mkdir -p sample_code
"

if [ ! -f "${APP_DIR}/.env" ]; then
  JWT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  ADMIN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(12))')"
  cp "${APP_DIR}/.env.example" "${APP_DIR}/.env"
  sed -i "s|change_this_to_a_long_random_64_char_secret_key|${JWT_SECRET}|g" "${APP_DIR}/.env"
  sed -i "s|ChangeMeStrongPass!123|${ADMIN_PASS}|g" "${APP_DIR}/.env"
  chown "${APP_USER}:${APP_USER}" "${APP_DIR}/.env"
  chmod 600 "${APP_DIR}/.env"
  echo ">>> Generated initial Admin Password (user: admin): ${ADMIN_PASS}"
fi

echo "=== [5/8] Configuring scoped sudoers for auto-install, HITL & daily updates ==="
cat <<EOF > /etc/sudoers.d/cyberagent
${APP_USER} ALL=(ALL) NOPASSWD: /usr/bin/apt-get, /usr/sbin/ufw, /usr/bin/systemctl reload nginx, /usr/bin/systemctl restart cyberagent
EOF
chmod 0440 /etc/sudoers.d/cyberagent

echo "=== [6/8] Installing systemd 24/7 service ==="
cat <<EOF > /etc/systemd/system/cyberagent.service
[Unit]
Description=Cybersecurity Multi-Agent Audit Platform
After=network.target

[Service]
User=${APP_USER}
Group=${APP_USER}
WorkingDirectory=${APP_DIR}
Environment="PATH=${APP_DIR}/venv/bin:/usr/local/bin:/usr/bin:/bin"
ExecStart=${APP_DIR}/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000
Restart=always
RestartSec=5
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

echo "=== [7/8] Installing systemd Daily Auto-Update Timer (03:30 daily) ==="
cat <<EOF > /etc/systemd/system/cyberagent-update.service
[Unit]
Description=Daily Safe Auto-Update for Cybersecurity AI Agent
After=network-online.target

[Service]
Type=oneshot
User=${APP_USER}
WorkingDirectory=${APP_DIR}
ExecStart=/usr/bin/env bash ${APP_DIR}/scripts/daily_update.sh
EOF

cat <<EOF > /etc/systemd/system/cyberagent-update.timer
[Unit]
Description=Run cyberagent-update daily at 03:30

[Timer]
OnCalendar=*-*-* 03:30:00
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable cyberagent
systemctl restart cyberagent
systemctl enable --now cyberagent-update.timer

echo "=== [8/8] Configuring Nginx Reverse Proxy (HTTP + WebSocket) ==="
cat <<EOF > /etc/nginx/sites-available/cyber-agent
server {
    listen 80;
    server_name ${DOMAIN};

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 3600s;
    }
}
EOF

ln -sf /etc/nginx/sites-available/cyber-agent /etc/nginx/sites-enabled/cyber-agent
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl restart nginx

ufw allow OpenSSH || true
ufw allow 'Nginx Full' || true

echo ""
echo "=== Deployment Complete! ==="
echo "1. Service status: sudo systemctl status cyberagent"
echo "2. Daily timer:    sudo systemctl list-timers cyberagent-update.timer"
echo "3. Health check:   curl http://127.0.0.1:8000/health"
echo "4. Web Interface:  http://${DOMAIN}/login  (then open /setup to configure your freellmapi VPS)"
if [ "${DOMAIN}" != "_" ]; then
  echo "5. Enable HTTPS:   sudo apt install certbot python3-certbot-nginx -y && sudo certbot --nginx -d ${DOMAIN}"
fi
