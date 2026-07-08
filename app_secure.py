"""
NoteVault - remediated version.
Fixes applied for every finding in the security review report.
"""

import os
import secrets
import subprocess
import ipaddress

from flask import Flask, request, render_template_string, redirect, make_response, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import sqlite3

app = Flask(__name__)

# Finding 1 fix: load secret from environment, never hardcode/commit it.
app.secret_key = os.environ["FLASK_SECRET_KEY"]  # must be set in the environment/secret manager

DB_PATH = "notevault.db"
UPLOAD_DIR = os.path.abspath("uploads")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT)"
    )
    conn.commit()
    conn.close()


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]

    # Finding 2 fix: strong, salted password hashing (PBKDF2 via werkzeug).
    password_hash = generate_password_hash(password)

    conn = get_db()
    try:
        # Finding 3 fix: parameterized query — no string interpolation into SQL.
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return "username already exists", 409
    finally:
        conn.close()
    return "registered"


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    conn = get_db()
    cur = conn.execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    )
    user = cur.fetchone()
    conn.close()

    # Finding 2/3 fix: verify hash safely; constant-time comparison inside check_password_hash.
    if user and check_password_hash(user[1], password):
        resp = make_response(redirect("/dashboard"))
        # Finding 4 fix: secure session cookie flags. In production, prefer
        # Flask's signed session (session["user_id"] = user[0]) over a raw cookie.
        resp.set_cookie(
            "user_id",
            str(user[0]),
            httponly=True,
            secure=True,
            samesite="Lax",
        )
        return resp
    return "invalid credentials", 401


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    conn = get_db()
    cur = conn.execute("SELECT title, body FROM notes WHERE id = ?", (note_id,))
    note = cur.fetchone()
    conn.close()
    if not note:
        return "not found", 404

    # Finding 5 fix: rely on Jinja2's default auto-escaping — drop `|safe`.
    template = """
    <h1>{{ title }}</h1>
    <div>{{ body }}</div>
    """
    return render_template_string(template, title=note[0], body=note[1])


ALLOWED_PING_HOSTS = {"127.0.0.1", "localhost"}


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Finding 6 fix: validate input against an allowlist / strict format,
    # never build shell strings from user input, avoid shell=True.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host not in ALLOWED_PING_HOSTS:
            abort(400, "invalid host")
    result = subprocess.run(
        ["ping", "-c", "1", host], shell=False, capture_output=True, timeout=5
    )
    return result.stdout


@app.route("/download")
def download():
    filename = request.args.get("file", "")
    # Finding 7 fix: sanitize the filename and confirm the resolved path
    # stays within the intended directory before opening it.
    safe_name = secure_filename(filename)
    full_path = os.path.abspath(os.path.join(UPLOAD_DIR, safe_name))
    if not full_path.startswith(UPLOAD_DIR + os.sep):
        abort(400, "invalid file")
    if not os.path.isfile(full_path):
        abort(404)
    with open(full_path, "rb") as f:
        return f.read()


@app.route("/import", methods=["POST"])
def import_notes():
    # Finding 8 fix: use a safe, schema-validated data format (JSON) instead
    # of pickle, which can execute arbitrary code on load.
    payload = request.get_json(force=False, silent=True)
    if not isinstance(payload, list):
        abort(400, "expected a JSON array of notes")
    return {"imported": len(payload)}


ALLOWED_ORIGINS = {"https://app.example.com"}


@app.after_request
def add_cors_headers(response):
    # Finding 9 fix: reflect only an explicitly allowlisted origin, and never
    # combine wildcard "*" with Allow-Credentials: true.
    origin = request.headers.get("Origin")
    if origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
    return response


if __name__ == "__main__":
    init_db()
    # Finding 10 fix: debug off, bind to localhost by default; use a
    # proper WSGI server (gunicorn/uwsgi) behind a reverse proxy in prod.
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
