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

from app import ai, offline, scanners  # noqa: E402  (after load_dotenv so the API key is set)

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
        mode = "offline"
        if os.getenv("ANTHROPIC_API_KEY"):
            try:
                review, mode = ai.explain(raw), "claude"
            except Exception as e:  # bad key, no credits, network error: fall back to offline mode
                review = offline.explain(raw)
                review["summary"] += f" (Claude step failed: {type(e).__name__})"
        else:
            review = offline.explain(raw)

        by_index = {item["index"]: item for item in review.get("items", [])}
        merged = [{**f, "ai": by_index.get(i)} for i, f in enumerate(raw)]
        total = status.pop("total", len(raw))
        return {"repo": req.repo_url, "mode": mode, "tools": status, "total": total, "summary": review["summary"], "findings": merged}
    finally:
        shutil.rmtree(repo.parent, ignore_errors=True)
