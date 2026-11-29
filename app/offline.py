"""Offline explanations: used when there is no Claude API key (or the AI step fails).

Each finding is matched to a known vulnerability type by keywords in the scanner's
rule id and message, and gets a ready-made plain-language explanation and fix.
No network, no cost.
"""

# (keywords, title, explanation, fix) - first match wins, so specific types go first
KNOWLEDGE = [
    (["secret", "api-key", "api_key", "token", "password", "private-key", "credential", "stripe", "aws"],
     "Hardcoded secret",
     "A password or API key is written directly in the code. Anyone who can read the repo "
     "(on a public GitHub: the whole internet) can copy it and use your account, spend your money, or read your data.",
     "1. Revoke this key now and create a new one (it is already public).\n"
     "2. Keep secrets in environment variables:\n\n"
     "    import os\n"
     "    API_KEY = os.environ[\"API_KEY\"]\n\n"
     "3. Put them in a .env file and add .env to .gitignore."),

    (["sql", "sqli"],
     "SQL injection",
     "User input is glued straight into a database query. An attacker can type something like "
     "' OR '1'='1 and read, change or delete any data in the database.",
     "Use parameterized queries, so input is never treated as SQL:\n\n"
     "    db.execute(\"SELECT * FROM users WHERE name = ?\", (name,))"),

    (["command", "shell", "subprocess", "os-system", "exec"],
     "Command injection",
     "User input ends up in a system command. An attacker can add ; rm -rf / or similar "
     "and run any command on your server.",
     "Pass arguments as a list and never use shell=True with user input:\n\n"
     "    subprocess.run([\"ping\", \"-c\", \"1\", host], check=True)\n\n"
     "Also validate the input (e.g. allow only hostnames/IPs)."),

    (["xss", "html", "innerhtml", "template", "unescaped", "raw-html", "mark_safe"],
     "Cross-site scripting (XSS)",
     "User input is put into a web page without escaping. An attacker can inject JavaScript that "
     "runs in other users' browsers and steals their sessions or data.",
     "Escape output or use a template engine that escapes by default:\n\n"
     "    from markupsafe import escape\n"
     "    return \"<h1>Hello \" + escape(name) + \"</h1>\"\n\n"
     "In JavaScript use textContent instead of innerHTML."),

    (["debug"],
     "Debug mode enabled",
     "Debug mode shows detailed errors and, in Flask, an interactive console. "
     "If this runs in production, an attacker can run code on the server.",
     "Turn debug off in production, e.g. read it from an environment variable:\n\n"
     "    app.run(debug=os.getenv(\"FLASK_DEBUG\") == \"1\")"),

    (["pickle", "yaml.load", "deserializ", "marshal"],
     "Unsafe deserialization",
     "Loading untrusted data with pickle/yaml.load can execute code hidden inside that data.",
     "Use safe formats and loaders: json.loads(...) or yaml.safe_load(...)."),

    (["md5", "sha1", "weak-hash", "insecure-hash", "ecb-mode"],
     "Weak cryptography",
     "This algorithm is broken or too weak; protected data can be cracked.",
     "For passwords use bcrypt/argon2; for hashing use SHA-256 or better; for encryption use AES-GCM."),

    (["path-traversal", "traversal", "open-redirect", "redirect"],
     "Path traversal / open redirect",
     "User input controls a file path or redirect URL, so an attacker can read other files "
     "or send users to a malicious site.",
     "Allow only known values (an allowlist) and normalize paths before use."),

    (["ssl", "tls", "verify", "certificate"],
     "TLS verification disabled",
     "The code turns off certificate checks, so traffic can be intercepted and changed.",
     "Remove verify=False and keep certificate verification on."),

    (["cve-", "ghsa-", "pysec-", "osv"],
     "Vulnerable dependency",
     "This library version has a publicly known security bug. Attackers have ready-made exploits for these.",
     "Upgrade the package to the latest version in requirements.txt / package.json, then re-run the scan."),
]

GENERIC = ("Security issue",
           "The scanner flagged this code as risky. Read the message below and check how user input reaches this line.",
           "Validate and sanitize input, and follow the scanner's rule documentation for the recommended fix.")


def explain(findings: list[dict]) -> dict:
    items = []
    for i, f in enumerate(findings):
        haystack = f"{f['tool']} {f['rule']} {f['message']}".lower()
        if f["tool"] == "gitleaks":
            haystack += " secret"
        if f["tool"] == "osv-scanner":
            haystack += " osv"
        title, explanation, fix = next(
            ((t, e, x) for keys, t, e, x in KNOWLEDGE if any(k in haystack for k in keys)), GENERIC)
        items.append({"index": i, "title": title, "severity": f["severity"], "false_positive": False,
                      "explanation": explanation, "fix": fix})
    summary = (f"{len(findings)} issues found. Offline mode: built-in explanations "
               "(add ANTHROPIC_API_KEY to .env for code-specific explanations and fixes by Claude).")
    return {"summary": summary if findings else "No issues were found by the scanners.", "items": items}
