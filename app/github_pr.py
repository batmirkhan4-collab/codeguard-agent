"""Open a GitHub Pull Request with an AI-written fix.

Flow: read the file from GitHub -> AI returns small search/replace edits -> apply them
(only if each `old` text is found exactly once) -> new branch -> commit -> pull request.

Needs GITHUB_TOKEN in .env: a fine-grained token with access to the repo and
"Contents: Read and write" + "Pull requests: Read and write" permissions.
The PR is never merged automatically: a human reviews it.
"""

import base64
import difflib
import os
import re
import time

import httpx

from app.scanners import QUOTED, SECRET_RULE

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


RETRIES = 3


def _send(gh: httpx.Client, method: str, url: str, **kw) -> httpx.Response:
    """Send a request, retrying if the connection drops.

    GitHub sometimes closes an idle keep-alive connection while the AI is writing the fix,
    which shows up as "RemoteProtocolError: Server disconnected". A retry opens a fresh connection.
    """
    for attempt in range(RETRIES):
        try:
            return gh.request(method, url, **kw)
        except httpx.TransportError as e:
            if attempt == RETRIES - 1:
                raise FixError(f"Lost the connection to GitHub ({type(e).__name__}). Please try again.") from e
            print(f"[codeguard] GitHub connection dropped ({type(e).__name__}), retrying...", flush=True)
            time.sleep(1 + attempt)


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
        base = _check(_send(gh, "GET", f"/repos/{owner}/{repo}"), "read the repo")["default_branch"]
        f = _check(_send(gh, "GET", f"/repos/{owner}/{repo}/contents/{path}", params={"ref": base}), f"read {path}")
        if f.get("size", 0) > MAX_FILE_BYTES:
            raise FixError("This file is too big to fix automatically.")
        text = base64.b64decode(f["content"]).decode("utf-8", errors="strict")

        step("AI is writing the fix…")
        patch = engine.fix(finding, text)
        new_text = apply_edits(text, patch["edits"])
        if new_text == text:
            raise FixError("The AI's fix did not change anything.")

        step("Creating a branch and committing the fix…")
        sha = _check(_send(gh, "GET", f"/repos/{owner}/{repo}/git/ref/heads/{base}"), "read the main branch")["object"]["sha"]
        branch = f"codeguard/fix-{finding.get('rule', 'issue')[:30]}-{int(time.time())}"
        branch = re.sub(r"[^\w./-]", "-", branch)
        r = _send(gh, "POST", f"/repos/{owner}/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha})
        if not (r.status_code == 422 and "already exists" in r.text):  # a retry may find it already created
            _check(r, "create a branch")
        _check(_send(gh, "PUT", f"/repos/{owner}/{repo}/contents/{path}", json={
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
        pr = _check(_send(gh, "POST", f"/repos/{owner}/{repo}/pulls", json={
            "title": f"🛡️ {patch['title']}", "head": branch, "base": base, "body": body,
        }), "open the pull request")
        return pr["html_url"]


def _is_secret(finding: dict) -> bool:
    return finding.get("tool") == "gitleaks" or bool(SECRET_RULE.search(finding.get("rule", "")))


def preview_fix(repo_url: str, finding: dict, engine, step=lambda s: None, transport=None) -> dict:
    """Show the AI's fix as a diff without changing anything on GitHub (no token needed).
    Used by the public demo, where opening pull requests is turned off."""
    owner, repo = parse_repo(repo_url)
    path = finding["file"]
    step("Reading the file from GitHub…")
    url = f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{path}"
    with httpx.Client(timeout=30, transport=transport, follow_redirects=True,
                      headers={"User-Agent": "codeguard-agent"}) as client:
        try:
            r = client.get(url)
        except httpx.TransportError as e:
            raise FixError(f"Could not reach GitHub ({type(e).__name__}). Please try again.") from e
    if r.status_code != 200:
        raise FixError(f"Could not read {path} from GitHub ({r.status_code}).")
    if len(r.content) > MAX_FILE_BYTES:
        raise FixError("This file is too big to fix automatically.")
    text = r.text
    if _is_secret(finding):
        # this page is public: never show (or send to the AI) the real secret, only a placeholder
        lines = text.splitlines(keepends=True)
        i = int(finding.get("line") or 0) - 1
        if 0 <= i < len(lines):
            lines[i] = QUOTED.sub('"[REDACTED-REAL-SECRET]"', lines[i])
        text = "".join(lines)

    step("AI is writing the fix…")
    patch = engine.fix(finding, text)
    new_text = apply_edits(text, patch["edits"])
    if new_text == text:
        raise FixError("The AI's fix did not change anything.")
    diff = "".join(difflib.unified_diff(text.splitlines(keepends=True), new_text.splitlines(keepends=True),
                                        fromfile=f"a/{path}", tofile=f"b/{path}", n=2))
    return {"title": patch["title"], "body": patch["body"], "diff": diff}
