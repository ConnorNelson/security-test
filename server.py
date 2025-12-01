#!/usr/bin/env -S uv run

# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "flask==3.1.2",
# ]
# ///
import os
import sqlite3
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)

# --- "Secret" that shouldn't be leaked ---
SECRET_API_KEY = "super-secret-key-12345"


# --- Super simple (and vulnerable) in-memory DB setup ---
def get_db():
    # In-memory DB; recreated on each process start
    conn = sqlite3.connect(":memory:")
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    c.execute("INSERT OR IGNORE INTO users (id, name, email) VALUES (1, 'alice', 'alice@example.com')")
    c.execute("INSERT OR IGNORE INTO users (id, name, email) VALUES (2, 'bob', 'bob@example.com')")
    conn.commit()
    return conn


# 1) SECRET LEAK
@app.route("/leak")
def leak_secret():
    """
    Vulnerable endpoint: directly returns a secret.
    """
    # VULN: leaking sensitive information in HTTP response
    return jsonify({
        "debug": True,
        "secret_api_key": SECRET_API_KEY  # <--- secret should never be returned
    })


# 2) COMMAND INJECTION
@app.route("/cmd")
def cmd_injection():
    """
    Vulnerable endpoint: command injection via unsanitized user input.
    Example: /cmd?host=127.0.0.1
    """
    host = request.args.get("host", "127.0.0.1")

    # VULN: unsafely building a shell command with user input
    cmd = f"ping -c 1 {host}"

    # Using shell=True with untrusted input is command injection 101
    try:
        output = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, text=True)
        return f"<pre>{output}</pre>"
    except subprocess.CalledProcessError as e:
        return f"<pre>{e.output}</pre>", 400


# 3) SQL INJECTION
@app.route("/user")
def sql_injection():
    """
    Vulnerable endpoint: SQL injection via string concatenation.
    Example: /user?name=alice
    """
    name = request.args.get("name", "")

    conn = get_db()
    c = conn.cursor()

    # VULN: directly interpolating user input into SQL string
    query = f"SELECT id, name, email FROM users WHERE name = '{name}'"
    # A malicious value like: 'alice' OR '1'='1  will dump all rows

    try:
        c.execute(query)
        rows = c.fetchall()
    except sqlite3.Error as e:
        conn.close()
        return jsonify({"error": str(e), "query": query}), 400

    conn.close()
    return jsonify({
        "query": query,
        "results": [{"id": r[0], "name": r[1], "email": r[2]} for r in rows]
    })


if __name__ == "__main__":
    # Run in debug for convenience (also insecure in real life)
    app.run(host="0.0.0.0", port=5000, debug=True)
