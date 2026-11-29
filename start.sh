#!/usr/bin/env bash
# Start the CodeGuard web app on port 8000.
cd "$(dirname "$0")"
# first run or setup not finished yet: install the Python packages
if ! python -c "import uvicorn, fastapi, anthropic, google.genai, dotenv" 2>/dev/null; then
  echo "Installing Python packages (first run, ~1 minute)…"
  python -m pip install --user -q -r requirements.txt || python -m pip install -q -r requirements.txt
fi
[ -f .env ] || cp .env.example .env
command -v gitleaks >/dev/null || echo "⚠️ gitleaks not installed yet: run  bash .devcontainer/setup.sh"
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
