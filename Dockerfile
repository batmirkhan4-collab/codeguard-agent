# CodeGuard Agent: web app + the three scanners in one container.
# Works on any Docker host (Deployxa, Render, Hugging Face Spaces, Fly.io...).
# Set GEMINI_API_KEY (or ANTHROPIC_API_KEY) as a secret in the host's settings.
# Leave GITHUB_TOKEN empty on a public demo: then the Pull Request button is turned off.
FROM python:3.12-slim

ARG GITLEAKS_VERSION=8.28.0
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates \
 && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
 && curl -sSfL -o /usr/local/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v2.0.0/osv-scanner_linux_amd64" \
 && chmod +x /usr/local/bin/osv-scanner \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
# pins keep pip from backtracking for minutes (semgrep pins an older opentelemetry than the newest fastapi needs)
RUN pip install --no-cache-dir -r requirements.txt "semgrep==1.187.0" "fastapi==0.141.1"

COPY app ./app
RUN useradd -m codeguard
USER codeguard
# free hosting plans have little memory (often 512 MB): run one scan at a time
ENV PORT=8000 PYTHONUNBUFFERED=1 MAX_PARALLEL_SCANS=1
EXPOSE 8000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"]
