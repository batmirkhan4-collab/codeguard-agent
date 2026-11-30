"""Free fallback AI: Google Gemini (free tier, key from https://aistudio.google.com, no credit card).

Same jobs and same JSON formats as app/ai.py (Claude). Used only when there is no
ANTHROPIC_API_KEY but there is a GEMINI_API_KEY.
Note: on Google's free tier, prompts may be used to improve Google's products,
so only public code is sent (CodeGuard scans public repos only).
"""

import json
import os
import time

import httpx

try:  # newer google-genai versions use the httpx2 package: catch its network errors too
    import httpx2
    NETWORK_ERRORS = (httpx.TransportError, httpx2.TransportError)
except ImportError:
    NETWORK_ERRORS = (httpx.TransportError,)

from google import genai
from google.genai import types

from app.ai import FIX_SCHEMA, FIX_SYSTEM, SCHEMA, SYSTEM, fix_prompt

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
BACKUP_MODEL = "gemini-3.1-flash-lite"   # free tier is sometimes "overloaded" (503): try a lighter model


def _generate(system: str, prompt: str, schema: dict) -> dict:
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    config = types.GenerateContentConfig(
        system_instruction=system,
        response_mime_type="application/json",
        response_json_schema=schema,
    )
    last_error = None
    for model in (MODEL, MODEL, BACKUP_MODEL):   # retry once, then switch model
        try:
            response = client.models.generate_content(model=model, contents=prompt, config=config)
            return json.loads(response.text)
        except (genai.errors.ServerError, *NETWORK_ERRORS) as e:  # overloaded (5xx) or dropped connection
            last_error = e
            print(f"[codeguard] gemini {model} busy, retrying...", flush=True)
            time.sleep(3)
    raise last_error


def explain(findings: list[dict]) -> dict:
    if not findings:
        return {"summary": "No issues were found by the scanners.", "items": []}
    numbered = [{"index": i, **f} for i, f in enumerate(findings)]
    return _generate(SYSTEM, "Findings from the scanners:\n" + json.dumps(numbered, indent=1), SCHEMA)


def fix(finding: dict, file_text: str) -> dict:
    return _generate(FIX_SYSTEM, fix_prompt(finding, file_text), FIX_SCHEMA)
