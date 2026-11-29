"""CodeGuard Agent web server.

Run:  uvicorn app.main:app --reload
Then open http://localhost:8000
"""

import os
import shutil
import subprocess
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

load_dotenv()

from app import ai, gemini, offline, scanners  # noqa: E402  (after load_dotenv so the API key is set)

app = FastAPI(title="CodeGuard Agent")
STATIC = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    repo_url: str


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.post("/api/scan")
def scan(req: ScanRequest):
    print(f"[codeguard] scanning {req.repo_url}", flush=True)
    try:
        repo = scanners.clone_repo(req.repo_url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except subprocess.CalledProcessError:
        raise HTTPException(400, "Could not clone the repo. Is it public?")

    try:
        findings, status = scanners.scan(repo)
        print(f"[codeguard] scanners: {status}", flush=True)
        raw = [f.to_dict() for f in findings]
        # try the AI engines in order; if one has no key or fails, use the next one
        review, mode, errors = None, "offline", []
        for name, key, engine in [("claude", "ANTHROPIC_API_KEY", ai),
                                  ("gemini", "GEMINI_API_KEY", gemini)]:
            if review is None and os.getenv(key):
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
        return {"repo": req.repo_url, "mode": mode, "tools": status, "total": total, "summary": review["summary"], "findings": merged}
    finally:
        shutil.rmtree(repo.parent, ignore_errors=True)
