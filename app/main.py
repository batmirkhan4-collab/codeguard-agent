"""CodeGuard Agent web server.

Run:  uvicorn app.main:app --host 0.0.0.0 --port 8000
Then open http://localhost:8000

A scan can take a few minutes (cloning, three scanners, the AI step), longer than
proxies like GitHub Codespaces keep a request open. So POST /api/scan only starts
a background job and returns its id; the page then polls GET /api/scan/{id}.
"""

import os
import shutil
import subprocess
import threading
import uuid
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

load_dotenv()

from app import ai, gemini, github_pr, offline, scanners  # noqa: E402  (after load_dotenv so the API key is set)

app = FastAPI(title="CodeGuard Agent")
STATIC = Path(__file__).parent / "static"
JOBS: dict[str, dict] = {}   # job id -> {"state": running|done|error, "step": str, "result"/"error": ...}
MAX_JOBS = 300                # forget the oldest jobs so memory does not grow forever
# A public demo server is small: only run a few scans at the same time.
SCAN_SLOTS = threading.BoundedSemaphore(int(os.getenv("MAX_PARALLEL_SCANS", "2")))


def _new_job(step: str) -> str:
    while len(JOBS) >= MAX_JOBS:
        JOBS.pop(next(iter(JOBS)))
    job_id = uuid.uuid4().hex[:12]
    JOBS[job_id] = {"state": "running", "step": step}
    return job_id


def pr_enabled() -> bool:
    """The PR button needs an AI key and a GitHub token. Public demos leave GITHUB_TOKEN empty."""
    return bool(os.getenv("GITHUB_TOKEN") and (os.getenv("ANTHROPIC_API_KEY") or os.getenv("GEMINI_API_KEY")))


class ScanRequest(BaseModel):
    repo_url: str


class FixRequest(BaseModel):
    repo_url: str
    finding: dict


@app.api_route("/health", methods=["GET", "HEAD"])
def health():
    """For hosting platforms that check whether the app is up."""
    return {"ok": True}


@app.api_route("/", methods=["GET", "HEAD"])   # some hosts check the site with a HEAD request
def index():
    return FileResponse(STATIC / "index.html")


@app.post("/api/scan")
def start_scan(req: ScanRequest):
    if not scanners.GITHUB_URL.match(req.repo_url.strip()):
        raise HTTPException(400, "Please paste a public GitHub repo URL like https://github.com/owner/repo")
    if not SCAN_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "The server is busy with other scans. Please try again in a minute.")
    job_id = _new_job("Cloning the repo…")
    threading.Thread(target=run_scan, args=(job_id, req.repo_url), daemon=True).start()
    return {"job_id": job_id}


@app.post("/api/fix")
def start_fix(req: FixRequest):
    """Open a pull request that fixes one finding (runs in the background like a scan)."""
    engine = ai if os.getenv("ANTHROPIC_API_KEY") else gemini if os.getenv("GEMINI_API_KEY") else None
    if engine is None:
        raise HTTPException(400, "Fixing needs an AI: add ANTHROPIC_API_KEY or GEMINI_API_KEY to .env.")
    if not os.getenv("GITHUB_TOKEN"):
        raise HTTPException(400, "Opening pull requests is turned off here (no GITHUB_TOKEN). "
                                 "Run CodeGuard yourself with your own token to use it (see README).")
    job_id = _new_job("Starting…")

    def run():
        job = JOBS[job_id]
        try:
            url = github_pr.open_fix_pr(req.repo_url, req.finding, engine, step=lambda s: job.update(step=s))
            job.update(state="done", result={"pr_url": url})
            print(f"[codeguard] opened {url}", flush=True)
        except github_pr.FixError as e:
            job.update(state="error", error=str(e))
        except Exception as e:
            print(f"[codeguard] fix failed: {e!r}", flush=True)
            job.update(state="error", error=f"Fix failed: {type(e).__name__}: {e}"[:300])

    threading.Thread(target=run, daemon=True).start()
    return {"job_id": job_id}


@app.post("/api/preview")
def start_preview(req: FixRequest):
    """Show the AI fix as a diff, without touching GitHub (works on the public demo)."""
    engine = ai if os.getenv("ANTHROPIC_API_KEY") else gemini if os.getenv("GEMINI_API_KEY") else None
    if engine is None:
        raise HTTPException(400, "Showing a fix needs an AI: add ANTHROPIC_API_KEY or GEMINI_API_KEY to .env.")
    job_id = _new_job("Starting…")

    def run():
        job = JOBS[job_id]
        try:
            job.update(state="done", result=github_pr.preview_fix(req.repo_url, req.finding, engine,
                                                                  step=lambda s: job.update(step=s)))
        except github_pr.FixError as e:
            job.update(state="error", error=str(e))
        except Exception as e:
            print(f"[codeguard] preview failed: {e!r}", flush=True)
            job.update(state="error", error=f"Could not write a fix: {type(e).__name__}"[:300])

    threading.Thread(target=run, daemon=True).start()
    return {"job_id": job_id}


@app.get("/api/scan/{job_id}")
def scan_status(job_id: str):
    if job_id not in JOBS:
        raise HTTPException(404, "Unknown scan (the server may have restarted). Please scan again.")
    return JOBS[job_id]


def run_scan(job_id: str, repo_url: str):
    try:
        _run_scan(JOBS[job_id], repo_url)
    finally:
        SCAN_SLOTS.release()


def _run_scan(job: dict, repo_url: str):
    print(f"[codeguard] scanning {repo_url}", flush=True)
    try:
        repo = scanners.clone_repo(repo_url)
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or b"").decode(errors="replace").strip().splitlines()
        print(f"[codeguard] git clone failed: {detail}", flush=True)
        job.update(state="error", error="Could not clone the repo. Is it public? "
                                        + (f"(git: {detail[-1][:200]})" if detail else ""))
        return
    except Exception as e:
        job.update(state="error", error=str(e))
        return

    try:
        job["step"] = "Running scanners (semgrep, gitleaks, osv-scanner)…"
        findings, status = scanners.scan(repo)
        print(f"[codeguard] scanners: {status}", flush=True)
        raw = [f.to_dict() for f in findings]

        # try the AI engines in order; if one has no key or fails, use the next one
        review, mode, errors = None, "offline", []
        for name, key, engine in [("claude", "ANTHROPIC_API_KEY", ai),
                                  ("gemini", "GEMINI_API_KEY", gemini)]:
            if review is None and raw and os.getenv(key):
                job["step"] = f"AI ({name.capitalize()}) is explaining {len(raw)} findings and writing fixes…"
                try:
                    review, mode = engine.explain(raw), name
                except Exception as e:  # bad key, no credits, rate limit, network error
                    print(f"[codeguard] {name} failed: {e!r}", flush=True)
                    errors.append(f"{name} failed: {type(e).__name__}")
        if review is None:
            review = offline.explain(raw)
            if errors:
                review["summary"] += " (" + "; ".join(errors) + ")"

        by_index = {item["index"]: item for item in review.get("items", [])}
        merged = [{**f, "ai": by_index.get(i)} for i, f in enumerate(raw)]
        total = status.pop("total", len(raw))
        job.update(state="done", result={"repo": repo_url, "mode": mode, "tools": status, "total": total,
                                         "summary": review["summary"], "findings": merged,
                                         "pr_enabled": pr_enabled()})
        print(f"[codeguard] done ({mode})", flush=True)
    except Exception as e:
        print(f"[codeguard] scan failed: {e!r}", flush=True)
        job.update(state="error", error=f"Scan failed: {e}")
    finally:
        shutil.rmtree(repo.parent, ignore_errors=True)
