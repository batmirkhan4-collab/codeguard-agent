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
that marker means a real-looking secret was there, not a placeholder.
Keep the scanner's severity unless the code clearly shows it should be lower."""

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

# ---------- fixing: the AI returns small search/replace edits, never a whole file ----------

FIX_SYSTEM = """You are CodeGuard, an application-security engineer who writes minimal, safe patches.
You get one security finding and the full content of the file it is in.
Return the smallest edits that fix the vulnerability without changing behaviour for normal users.
Rules:
- Each edit replaces `old` with `new`. `old` must be copied EXACTLY from the file (same spaces and
  indentation) and must appear only once in the file: include a neighbouring line if needed.
- Use at most 3 edits, e.g. one for the fix and one to add a missing import at the top.
- For a hardcoded secret, read it from an environment variable instead (os.environ / process.env);
  never put any secret value in `new`, title or body.
- Do not reformat or touch unrelated code. Keep the file's language and style.
- title: a short commit/PR title like "Fix SQL injection in get_user".
- body: 2-4 sentences for the pull request: what was wrong, what changed, anything to check."""

FIX_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "body": {"type": "string"},
        "edits": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                "required": ["old", "new"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["title", "body", "edits"],
    "additionalProperties": False,
}


def fix_prompt(finding: dict, file_text: str) -> str:
    about = {k: finding.get(k) for k in ("tool", "rule", "severity", "file", "line", "message")}
    if finding.get("ai"):
        about["explanation"] = finding["ai"].get("explanation")
        about["suggested_fix"] = finding["ai"].get("fix")
    return (f"Finding:\n{json.dumps(about, indent=1)}\n\n"
            f"Full content of {finding['file']}:\n<file>\n{file_text}\n</file>")


_client = None


def _generate(system: str, prompt: str, schema: dict) -> dict:
    global _client
    _client = _client or anthropic.Anthropic()  # reads ANTHROPIC_API_KEY
    response = _client.beta.messages.create(
        model=MODEL,
        max_tokens=16000,
        system=system,
        output_config={"effort": "medium", "format": {"type": "json_schema", "schema": schema}},
        # if a safety classifier declines (security code can look "cyber"), retry on a fallback model
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        messages=[{"role": "user", "content": prompt}],
    )
    if response.stop_reason == "refusal":
        raise RuntimeError("Claude declined this request")
    text = next(b.text for b in response.content if b.type == "text")
    return json.loads(text)


def explain(findings: list[dict]) -> dict:
    if not findings:
        return {"summary": "No issues were found by the scanners.", "items": []}
    numbered = [{"index": i, **f} for i, f in enumerate(findings)]
    return _generate(SYSTEM, "Findings from the scanners:\n" + json.dumps(numbered, indent=1), SCHEMA)


def fix(finding: dict, file_text: str) -> dict:
    return _generate(FIX_SYSTEM, fix_prompt(finding, file_text), FIX_SCHEMA)
