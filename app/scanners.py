"""Static security scanners.

Findings come from real tools (semgrep, gitleaks, osv-scanner), not from the LLM.
Each scanner is optional: if a tool is not installed, it is skipped and reported.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, asdict
from pathlib import Path

GITHUB_URL = re.compile(r"^https://github\.com/[\w.-]+/[\w.-]+/?$")
MAX_FINDINGS = 40          # keep the LLM step cheap and the UI readable
SCAN_TIMEOUT = 300         # seconds per tool
OSV_TIMEOUT = int(os.getenv("OSV_TIMEOUT", "90"))  # dependency check must not hold the whole scan
SEMGREP_CONFIG = os.getenv("CODEGUARD_SEMGREP_CONFIG", "p/default")  # rules from semgrep.dev registry


@dataclass
class Finding:
    tool: str              # which scanner found it
    rule: str              # rule id, e.g. "python.lang.security.audit.formatted-sql-query"
    severity: str          # critical | high | medium | low
    file: str              # path relative to repo root
    line: int
    message: str           # scanner's own description
    snippet: str = ""      # a few lines of code around the issue

    def to_dict(self):
        return asdict(self)


def clone_repo(url: str) -> Path:
    """Shallow-clone a public GitHub repo into a temp dir."""
    url = url.strip()
    if not GITHUB_URL.match(url):
        raise ValueError("Please paste a public GitHub repo URL like https://github.com/owner/repo")
    target = Path(tempfile.mkdtemp(prefix="codeguard-")) / "repo"
    subprocess.run(
        ["git", "clone", "--depth", "1", "--quiet", url.rstrip("/") + ".git", str(target)],
        check=True, timeout=120, capture_output=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},  # never ask for a password
    )
    return target


def _snippet(repo: Path, rel: str, line: int, ctx: int = 3) -> str:
    try:
        lines = (repo / rel).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    start, end = max(0, line - 1 - ctx), min(len(lines), line + ctx)
    return "\n".join(f"{i + 1:>4} | {lines[i]}" for i in range(start, end))


def _run(cmd: list[str], cwd: Path, ok_codes=(0, 1), timeout: int = SCAN_TIMEOUT) -> str:
    """Run a tool and return stdout. Exit code 1 usually means "issues found", which is fine."""
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"timed out after {timeout} seconds") from None
    if proc.returncode not in ok_codes or not proc.stdout.strip() and proc.returncode != 0:
        last = (proc.stderr.strip().splitlines() or ["unknown error"])[-1]
        raise RuntimeError(last[:200])
    return proc.stdout


# ---------- semgrep: code bugs (SQL injection, XSS, command injection, ...) ----------

def run_semgrep(repo: Path) -> list[Finding]:
    out = _run(["semgrep", "scan", "--config", SEMGREP_CONFIG, "--json", "--quiet",
                "--metrics", "off", "."], repo)
    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    data = json.loads(out or "{}")
    if not data.get("results") and data.get("errors"):
        raise RuntimeError(str(data["errors"][0].get("message", "semgrep failed"))[:200])
    findings = []
    for r in data.get("results", []):
        rel, line = r["path"], r["start"]["line"]
        rule = r["check_id"].split(".")[-1]
        snippet = _snippet(repo, rel, line)
        if SECRET_RULE.search(rule):
            snippet = _mask_secrets(snippet, line)
        findings.append(Finding(
            tool="semgrep",
            rule=rule,
            severity=sev_map.get(r["extra"].get("severity", ""), "medium"),
            file=rel, line=line,
            message=r["extra"].get("message", "").strip(),
            snippet=snippet,
        ))
    return findings


SECRET_RULE = re.compile(r"secret|password|passwd|api.?key|token|credential|private.?key", re.I)
QUOTED = re.compile(r"""(["'])[^"'\s]{8,}\1""")


def _mask_secrets(snippet: str, line: int) -> str:
    """Hide long quoted strings on the flagged line, so the UI and the AI never see the secret."""
    out = []
    for row in snippet.splitlines():
        if row.lstrip().startswith(f"{line} |"):
            row = QUOTED.sub('"[REDACTED-REAL-SECRET]"', row)
        out.append(row)
    return "\n".join(out)


# ---------- gitleaks: hardcoded secrets (API keys, passwords, tokens) ----------

def run_gitleaks(repo: Path) -> list[Finding]:
    report = repo.parent / "gitleaks.json"
    _run(["gitleaks", "dir", ".", "--report-format", "json",
          "--report-path", str(report), "--no-banner", "--exit-code", "0"], repo)
    if not report.exists():
        return []
    findings = []
    for r in json.loads(report.read_text() or "[]"):
        rel = r["File"].removeprefix("./")
        findings.append(Finding(
            tool="gitleaks", rule=r.get("RuleID", "secret"), severity="critical",
            file=rel, line=r.get("StartLine", 1),
            message=f"Hardcoded secret: {r.get('Description', '')}",
            # never echo the secret itself
            snippet=_snippet(repo, rel, r.get("StartLine", 1), ctx=1).replace(r.get("Secret", "") or "\0", "[REDACTED-REAL-SECRET]"),
        ))
    return findings


# ---------- osv-scanner: dependencies with known CVEs ----------

def run_osv(repo: Path) -> list[Finding]:
    # --no-resolve: check only the versions written in the manifests. Resolving every transitive
    # dependency takes minutes on a small server.
    out = _run(["osv-scanner", "scan", "source", "-r", "--no-resolve", "--format", "json", "."], repo,
               timeout=OSV_TIMEOUT)
    findings = []
    for res in json.loads(out or "{}").get("results", []):
        rel = _relative(repo, res.get("source", {}).get("path", ""))
        for pkg in res.get("packages", []):
            vulns = pkg.get("vulnerabilities", [])
            if not vulns:
                continue
            name = pkg["package"]["name"]
            version = pkg["package"].get("version", "?")
            ids = [v["id"] for v in vulns]
            # one finding per vulnerable package, not per CVE (an old package can have dozens)
            summary = next((v.get("summary") for v in vulns if v.get("summary")), "known vulnerabilities")
            findings.append(Finding(
                tool="osv-scanner", rule=f"vulnerable-dependency-{name}", severity="high",
                file=rel, line=1,
                message=(f"{name}=={version} has {len(ids)} known vulnerabilit{'y' if len(ids) == 1 else 'ies'} "
                         f"({', '.join(ids[:5])}{', …' if len(ids) > 5 else ''}). Example: {summary}"),
            ))
    return findings


def _relative(repo: Path, path: str) -> str:
    """osv-scanner reports absolute paths (with / even on Windows): make them relative to the repo."""
    try:
        return Path(path).resolve().relative_to(repo.resolve()).as_posix()
    except (ValueError, OSError):
        return path


SCANNERS = {"semgrep": run_semgrep, "gitleaks": run_gitleaks, "osv-scanner": run_osv}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def scan(repo: Path) -> tuple[list[Finding], dict]:
    """Run every installed scanner. Returns (findings, status per tool)."""
    findings, status = [], {}

    def run_one(name, fn):
        if not shutil.which(name):
            return name, None, "not installed (skipped)"
        try:
            found = fn(repo)
            return name, found, f"ok, {len(found)} findings"
        except Exception as e:  # one broken tool must not kill the whole scan
            return name, None, f"error: {e}"

    # the tools are independent, so run them at the same time
    with ThreadPoolExecutor(max_workers=len(SCANNERS)) as pool:
        for name, found, state in pool.map(lambda item: run_one(*item), SCANNERS.items()):
            status[name] = state
            findings += found or []
    # the same line is often flagged by several rules or tools (e.g. a secret found by both
    # gitleaks and semgrep): keep one finding per file+line, the most severe one.
    # Dependency findings all point at line 1 of a lockfile, so those are keyed by rule instead.
    seen, unique = set(), []
    for f in sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9)):
        f.file = f.file.replace("\\", "/")  # Windows paths -> GitHub-style paths (needed for PRs)
        key = (f.file, f.rule) if f.tool == "osv-scanner" else (f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    status["total"] = len(unique)
    return unique[:MAX_FINDINGS], status
