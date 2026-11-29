"""Offline explanations: used when there is no Claude API key (or the AI step fails).

Each finding is matched to a known vulnerability type by keywords, first in the
scanner's rule id (precise), then in its message (fuzzy). It gets a ready-made
plain-language explanation and fix. No network, no cost.
"""

# (keywords, title, explanation, fix) - first match wins, so specific types go first
KNOWLEDGE = [
    (["secret", "api-key", "api_key", "token", "password", "private-key", "credential", "stripe", "aws"],
     "Hardcoded secret",
     "A password or API key is written directly in the code. Anyone who can read the repo "
     "(on a public GitHub: the whole internet) can copy it and use your account, spend your money, or read your data.",
     "1. If it is a real key, revoke it now and create a new one (it is already public).\n"
     "2. Keep secrets in environment variables:\n\n"
     "    import os\n"
     "    SECRET_KEY = os.environ[\"SECRET_KEY\"]\n\n"
     "3. Put them in a .env file and add .env to .gitignore."),

    (["sql", "sqli"],
     "SQL injection",
     "User input is glued straight into a database query. An attacker can type something like "
     "' OR '1'='1 and read, change or delete any data in the database.",
     "Use parameterized queries, so input is never treated as SQL:\n\n"
     "    db.execute(\"SELECT * FROM users WHERE name = ?\", (name,))"),

    (["pickle", "yaml", "deserializ", "marshal", "jsonpickle", "shelve"],
     "Unsafe deserialization",
     "Loading untrusted data with pickle or yaml.load can run code hidden inside that data. "
     "An attacker who controls the input can take over the server.",
     "Never unpickle data from users. Use safe formats and loaders:\n\n"
     "    data = json.loads(text)\n"
     "    data = yaml.safe_load(file)"),

    (["eval", "exec-detected", "code-injection"],
     "Code injection (eval/exec)",
     "eval()/exec() runs a string as Python code. If the string comes from a user, they can run "
     "any code on your server, e.g. __import__('os').system('rm -rf /').",
     "Remove eval. To read numbers or lists use a safe parser:\n\n"
     "    import ast\n"
     "    value = ast.literal_eval(text)"),

    (["subprocess", "shell", "command", "os-system", "popen", "spawn"],
     "Command injection",
     "User input ends up in a system command. An attacker can add ; rm -rf / or similar "
     "and run any command on your server.",
     "Pass arguments as a list and never use shell=True with user input:\n\n"
     "    subprocess.run([\"ping\", \"-c\", \"1\", host], check=True)\n\n"
     "Also validate the input (e.g. allow only hostnames/IPs)."),

    (["xss", "innerhtml", "unescaped", "raw-html", "mark_safe", "autoescape", "html"],
     "Cross-site scripting (XSS)",
     "User input is put into a web page without escaping. An attacker can inject JavaScript that "
     "runs in other users' browsers and steals their sessions or data.",
     "Escape output or use a template engine that escapes by default:\n\n"
     "    from markupsafe import escape\n"
     "    return \"<h1>Hello \" + escape(name) + \"</h1>\"\n\n"
     "In JavaScript use textContent instead of innerHTML."),

    (["missing-user", "run-as-root", "root"],
     "Container runs as root",
     "The Docker container runs as the root user. If an attacker breaks into the app, "
     "they get full control of the container and an easier path to the host.",
     "Create a normal user in the Dockerfile and switch to it before CMD:\n\n"
     "    RUN useradd -m appuser\n"
     "    USER appuser"),

    (["debug"],
     "Debug mode enabled",
     "Debug mode shows detailed errors and, in Flask, an interactive console. "
     "If this runs in production, an attacker can run code on the server.",
     "Turn debug off in production, e.g. read it from an environment variable:\n\n"
     "    app.run(debug=os.getenv(\"FLASK_DEBUG\") == \"1\")"),

    (["nan-injection", "nan"],
     "NaN injection",
     "float() on user input accepts the text 'nan'. NaN breaks comparisons (amount <= 0 is False "
     "for NaN), so checks like 'amount must be positive' can be bypassed.",
     "Reject NaN and infinity explicitly:\n\n"
     "    import math\n"
     "    amount = float(text)\n"
     "    if not math.isfinite(amount) or amount <= 0: raise ValueError"),

    (["md5", "sha1", "weak-hash", "insecure-hash", "ecb-mode", "insecure-cipher"],
     "Weak cryptography",
     "This algorithm is broken or too weak; protected data can be cracked.",
     "For passwords use bcrypt/argon2; for hashing use SHA-256 or better; for encryption use AES-GCM."),

    (["csrf"],
     "Missing CSRF protection",
     "Another website can make a logged-in user's browser send this request without them knowing.",
     "Enable CSRF protection (e.g. Flask-WTF CSRFProtect, Django's CsrfViewMiddleware) for forms."),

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
           "The scanner flagged this code as risky; see the scanner's note below for details.",
           "Check how user input reaches this line, validate it, and follow the scanner rule's recommended fix.")


def _match(text: str):
    return next(((t, e, x) for keys, t, e, x in KNOWLEDGE if any(k in text for k in keys)), None)


def classify(f: dict) -> tuple[str, str, str]:
    if f["tool"] == "gitleaks":
        return KNOWLEDGE[0][1:]
    if f["tool"] == "osv-scanner":
        return KNOWLEDGE[-1][1:]
    # the rule id is precise ("avoid-pickle"), the message is fuzzy, so try the rule first
    return _match(f["rule"].lower()) or _match(f["message"].lower()) or GENERIC


def explain(findings: list[dict]) -> dict:
    items = []
    for i, f in enumerate(findings):
        title, explanation, fix = classify(f)
        items.append({"index": i, "title": title, "severity": f["severity"], "false_positive": False,
                      "explanation": explanation, "fix": fix})
    summary = ("Offline mode: built-in explanations "
               "(add ANTHROPIC_API_KEY or a free GEMINI_API_KEY to .env for AI explanations of your actual code).")
    return {"summary": summary if findings else "No issues were found by the scanners.", "items": items}
