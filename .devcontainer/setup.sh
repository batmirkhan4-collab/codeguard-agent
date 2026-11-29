#!/usr/bin/env bash
# Runs once when a Codespace is created: installs Python packages and the scanners.
set -e
pip install --user -r requirements.txt
curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz | tar xz -C /tmp gitleaks
sudo mv /tmp/gitleaks /usr/local/bin/
sudo curl -sSL -o /usr/local/bin/osv-scanner https://github.com/google/osv-scanner/releases/download/v2.0.0/osv-scanner_linux_amd64
sudo chmod +x /usr/local/bin/osv-scanner
[ -f .env ] || cp .env.example .env
echo "✅ CodeGuard is ready. Put your keys in .env, then run: bash start.sh"
