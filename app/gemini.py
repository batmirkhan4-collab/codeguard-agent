"""Free fallback AI: Google Gemini (free tier, key from https://aistudio.google.com, no credit card).

Same job and same JSON format as app/ai.py (Claude). Used only when there is no
ANTHROPIC_API_KEY but there is a GEMINI_API_KEY.
Note: on Google's free tier, prompts may be used to improve Google's products,
so only public code is sent (CodeGuard scans public repos only).
"""

import json
import os
import time

from google import genai
from google.genai import types

from app.ai import SCHEMA, SYSTEM

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
BACKUP_MODEL = "gemini-3.1-flash-lite"   # free tier is sometimes "overloaded" (503): try a lighter model


def explain(findings: list[dict]) -> dict:
    if not findings:
        return {"summary": "No issues were found by the scanners.", "items": []}

    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    numbered = [{"index": i, **f} for i, f in enumerate(findings)]
    config = types.GenerateContentConfig(
        system_instruction=SYSTEM,
        response_mime_type="application/json",
        response_json_schema=SCHEMA,
    )
    prompt = "Findings from the scanners:\n" + json.dumps(numbered, indent=1)
    last_error = None
    for model in (MODEL, MODEL, BACKUP_MODEL):   # retry once, then switch model
        try:
            response = client.models.generate_content(model=model, contents=prompt, config=config)
            return json.loads(response.text)
        except genai.errors.ServerError as e:  # 5xx: overloaded / temporary
            last_error = e
            print(f"[codeguard] gemini {model} busy, retrying...", flush=True)
            time.sleep(3)
    raise last_error
