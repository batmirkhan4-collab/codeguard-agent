# INTENTIONALLY VULNERABLE demo app for testing CodeGuard Agent.
# Do not deploy. Every bug here is on purpose.
import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

# 1. Hardcoded secret (fake key, gitleaks should catch it)
api_key = os.environ.get("API_KEY")


@app.route("/user")
def get_user():
    # 2. SQL injection: user input is glued into the query
    name = request.args.get("name")
    db = sqlite3.connect("users.db")
    rows = db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()
    return str(rows)


@app.route("/hello")
def hello():
    # 3. XSS: user input is returned as HTML without escaping
    return "<h1>Hello " + request.args.get("name", "") + "</h1>"


@app.route("/ping")
def ping():
    # 4. Command injection
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


if __name__ == "__main__":
    app.run(debug=True)  # 5. Debug mode on
