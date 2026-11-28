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

from app import ai, scanners  # noqa: E402  (after load_dotenv so the API key is set)

app = FastAPI(title="CodeGuard Agent")
STATIC = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    repo_url: str


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.post("/api/scan")
def scan(req: ScanRequest):
    try:
        repo = scanners.clone_repo(req.repo_url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except subprocess.CalledProcessError:
        raise HTTPException(400, "Could not clone the repo. Is it public?")

    try:
        findings, status = scanners.scan(repo)
        raw = [f.to_dict() for f in findings]
        if not os.getenv("ANTHROPIC_API_KEY"):
            review = {"summary": "No ANTHROPIC_API_KEY in .env, so only raw scanner results are shown.", "items": []}
        else:
            try:
                review = ai.explain(raw)
            except Exception as e:  # bad key, network error, ...: still show scanner results
                review = {"summary": f"AI step failed ({type(e).__name__}); raw scanner results shown.", "items": []}

        by_index = {item["index"]: item for item in review.get("items", [])}
        merged = [{**f, "ai": by_index.get(i)} for i, f in enumerate(raw)]
        return {"repo": req.repo_url, "tools": status, "summary": review["summary"], "findings": merged}
    finally:
        shutil.rmtree(repo.parent, ignore_errors=True)
