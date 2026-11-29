"""Open a GitHub Pull Request with an AI-written fix.

Flow: read the file from GitHub -> AI returns small search/replace edits -> apply them
(only if each `old` text is found exactly once) -> new branch -> commit -> pull request.

Needs GITHUB_TOKEN in .env: a fine-grained token with access to the repo and
"Contents: Read and write" + "Pull requests: Read and write" permissions.
The PR is never merged automatically: a human reviews it.
"""

import base64
import os
import re
import time

import httpx

API = "https://api.github.com"
MAX_FILE_BYTES = 200_000


class FixError(Exception):
    """A problem we can explain to the user in one sentence."""


def parse_repo(url: str) -> tuple[str, str]:
    m = re.match(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", url.strip())
    if not m:
        raise FixError("Not a GitHub repo URL.")
    return m.group(1), m.group(2)


def apply_edits(text: str, edits: list[dict]) -> str:
    if not edits:
        raise FixError("The AI did not propose any change.")
    for e in edits:
        count = text.count(e["old"])
        if count != 1 or not e["old"]:
            raise FixError(f"The AI's edit did not match the file exactly ({count} matches), so nothing was changed. Try again.")
        text = text.replace(e["old"], e["new"], 1)
    return text


def _client(token: str, transport=None) -> httpx.Client:
    return httpx.Client(base_url=API, timeout=30, transport=transport, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "codeguard-agent",
    })


def _check(r: httpx.Response, what: str):
    if r.status_code in (401, 403):
        raise FixError(f"GitHub refused to {what} ({r.status_code}). Check that GITHUB_TOKEN has access to this "
                       "repo with Contents and Pull requests set to 'Read and write'.")
    if r.status_code == 404:
        raise FixError(f"GitHub could not {what} (404). The token may not have access to this repo.")
    if r.status_code >= 400:
        raise FixError(f"GitHub error while trying to {what}: {r.status_code} {r.text[:200]}")
    return r.json()


def open_fix_pr(repo_url: str, finding: dict, engine, step=lambda s: None, transport=None) -> str:
    """Returns the URL of the new pull request. `engine` is app.ai or app.gemini."""
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        raise FixError("Add GITHUB_TOKEN to .env to open pull requests (see README).")
    owner, repo = parse_repo(repo_url)
    path = finding["file"]

    with _client(token, transport) as gh:
        step("Reading the file from GitHub…")
        base = _check(gh.get(f"/repos/{owner}/{repo}"), "read the repo")["default_branch"]
        f = _check(gh.get(f"/repos/{owner}/{repo}/contents/{path}", params={"ref": base}), f"read {path}")
        if f.get("size", 0) > MAX_FILE_BYTES:
            raise FixError("This file is too big to fix automatically.")
        text = base64.b64decode(f["content"]).decode("utf-8", errors="strict")

        step("AI is writing the fix…")
        patch = engine.fix(finding, text)
        new_text = apply_edits(text, patch["edits"])
        if new_text == text:
            raise FixError("The AI's fix did not change anything.")

        step("Creating a branch and committing the fix…")
        sha = _check(gh.get(f"/repos/{owner}/{repo}/git/ref/heads/{base}"), "read the main branch")["object"]["sha"]
        branch = f"codeguard/fix-{finding.get('rule', 'issue')[:30]}-{int(time.time())}"
        branch = re.sub(r"[^\w./-]", "-", branch)
        _check(gh.post(f"/repos/{owner}/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha}),
               "create a branch")
        _check(gh.put(f"/repos/{owner}/{repo}/contents/{path}", json={
            "message": patch["title"],
            "content": base64.b64encode(new_text.encode()).decode(),
            "sha": f["sha"],
            "branch": branch,
        }), "commit the fix")

        step("Opening the pull request…")
        body = (f"{patch['body']}\n\n"
                f"**Finding:** `{finding.get('rule')}` found by {finding.get('tool')} "
                f"in `{path}` line {finding.get('line')} (severity: {finding.get('severity')}).\n\n"
                "_This fix was written by AI. Please review and test it before merging._\n\n"
                "🛡️ Opened by [CodeGuard Agent](https://github.com/batmirkhan4-collab/codeguard-agent)")
        pr = _check(gh.post(f"/repos/{owner}/{repo}/pulls", json={
            "title": f"🛡️ {patch['title']}", "head": branch, "base": base, "body": body,
        }), "open the pull request")
        return pr["html_url"]
