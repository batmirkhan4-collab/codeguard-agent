"""Free fallback AI: Google Gemini (free tier, key from https://aistudio.google.com, no credit card).

Same job and same JSON format as app/ai.py (Claude). Used only when there is no
ANTHROPIC_API_KEY but there is a GEMINI_API_KEY.
Note: on Google's free tier, prompts may be used to improve Google's products,
so only public code is sent (CodeGuard scans public repos only).
"""

import json
import os

from google import genai
from google.genai import types

from app.ai import SCHEMA, SYSTEM

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")


def explain(findings: list[dict]) -> dict:
    if not findings:
        return {"summary": "No issues were found by the scanners.", "items": []}

    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    numbered = [{"index": i, **f} for i, f in enumerate(findings)]
    response = client.models.generate_content(
        model=MODEL,
        contents="Findings from the scanners:\n" + json.dumps(numbered, indent=1),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM,
            response_mime_type="application/json",
            response_json_schema=SCHEMA,
        ),
    )
    return json.loads(response.text)
