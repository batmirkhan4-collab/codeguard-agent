# 🛡️ CodeGuard Agent

**Paste a GitHub repo, get real security bugs explained in plain English, with ready fixes.**

CodeGuard combines real static analysis tools with Claude:

1. **Find** – [semgrep](https://semgrep.dev) (SQL injection, XSS, command injection…), [gitleaks](https://github.com/gitleaks/gitleaks) (hardcoded secrets) and [osv-scanner](https://github.com/google/osv-scanner) (dependencies with known CVEs) scan the code. Findings come from these tools, so they are real, not AI guesses.
2. **Explain** – Claude reads each finding with the surrounding code, filters likely false positives, and explains the risk so a beginner understands it.
3. **Fix** – Claude writes a concrete patch for each issue.

Built for GenHacks 2026 (track: AI, Agentic Systems, Cybersecurity & Dev Tools).

## Run locally

Needs Python 3.10+ and git.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt     # also installs semgrep
cp .env.example .env                # then paste a Claude or free Gemini key into .env (optional)
uvicorn app.main:app --reload
```

Open http://localhost:8000 and paste a repo URL.

**AI engines (pick one, or none):**
- `ANTHROPIC_API_KEY` → Claude (`claude-opus-5-5`), the best explanations and fixes.
- `GEMINI_API_KEY` → Google Gemini (`gemini-3.5-flash`), **free tier, no credit card**: get a key at https://aistudio.google.com/apikey. Note: Google may use free-tier prompts to improve its products, which is fine here because only public code is sent.
- If both are set, Claude is used first and Gemini is the backup.

**No API key? It still works.** Without `ANTHROPIC_API_KEY` (or if the Claude call fails) CodeGuard runs in **offline mode**: every finding gets a built-in plain-language explanation and fix for its vulnerability type (`app/offline.py`). With a key, Claude writes explanations and fixes for your actual code and flags false positives.

**On Windows**, the easiest way is GitHub Codespaces (Code → Codespaces → Create codespace), because semgrep works best on Linux.

Optional but recommended: install [gitleaks](https://github.com/gitleaks/gitleaks#installing) and [osv-scanner](https://google.github.io/osv-scanner/installation/). Missing tools are skipped and shown as "not installed".

## Open a Pull Request with the fix 🔧

With an AI key (Claude or Gemini) every finding gets an **"Open Pull Request with fix"** button.
CodeGuard then acts as an agent:

1. reads the file from GitHub,
2. asks the AI for the smallest safe edit (search/replace, never a whole-file rewrite),
3. applies it only if the original code is found exactly once (otherwise nothing changes),
4. creates a branch, commits, and opens a pull request for a human to review. Nothing is merged automatically.

Add `GITHUB_TOKEN` to `.env`: a [fine-grained token](https://github.com/settings/personal-access-tokens/new) for your repo with **Contents** and **Pull requests** set to *Read and write*. PRs can only be opened on repos the token can write to.

## Try it

`demo-vulnerable-app/` is a tiny Flask app with bugs planted on purpose (secret, SQL injection, XSS, command injection, old dependencies). Push this repo to GitHub and scan your own repo URL to see every scanner fire.

## Stack

FastAPI · plain HTML/JS · semgrep · gitleaks · osv-scanner · Claude (`claude-opus-5-5`) or Gemini (`gemini-3.5-flash`) with structured JSON output

## Roadmap

- [x] Scan → explain → fix
- [x] "Open a Pull Request" button that applies the fix
- [ ] Deploy online
