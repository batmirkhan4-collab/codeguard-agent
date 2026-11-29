"""Claude explains each real finding in plain language and proposes a fix.

The LLM never invents findings: it only receives what the scanners found,
and it may mark a finding as a likely false positive.
"""

import json
import os

import anthropic

MODEL = os.getenv("CODEGUARD_MODEL", "claude-opus-5-5")

SYSTEM = """You are CodeGuard, a friendly application-security reviewer.
You receive findings produced by static analysis tools (semgrep, gitleaks, osv-scanner)
together with the code around each one. For every finding:
- decide if it is a real problem or a likely false positive, judging from the code shown;
- explain the risk in 1-3 plain sentences a junior developer understands (what an attacker could do);
- give a concrete fix: a short corrected code snippet, or the exact upgrade/config change.
Never invent new findings and never repeat secret values.
Secret values found by gitleaks are hidden as [REDACTED-REAL-SECRET] before you see them:
that marker means a real-looking secret was there, not a placeholder. Keep the scanner's severity
unless the code clearly shows it should be lower."""

SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "index": {"type": "integer"},
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                    "false_positive": {"type": "boolean"},
                    "explanation": {"type": "string"},
                    "fix": {"type": "string"},
                },
                "required": ["index", "title", "severity", "false_positive", "explanation", "fix"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["summary", "items"],
    "additionalProperties": False,
}

client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY


def explain(findings: list[dict]) -> dict:
    if not findings:
        return {"summary": "No issues were found by the scanners.", "items": []}

    numbered = [{"index": i, **f} for i, f in enumerate(findings)]
    response = client.beta.messages.create(
        model=MODEL,
        max_tokens=16000,
        system=SYSTEM,
        output_config={"effort": "medium", "format": {"type": "json_schema", "schema": SCHEMA}},
        # if a safety classifier declines (security code can look "cyber"), retry on a fallback model
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        messages=[{
            "role": "user",
            "content": "Findings from the scanners:\n" + json.dumps(numbered, indent=1),
        }],
    )
    if response.stop_reason == "refusal":
        return {"summary": "The AI declined to review this repo; raw scanner results are shown.", "items": []}
    text = next(b.text for b in response.content if b.type == "text")
    return json.loads(text)
