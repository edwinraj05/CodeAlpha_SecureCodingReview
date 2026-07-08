"""
NoteVault - a tiny notes & user-management demo app.
INTENTIONALLY VULNERABLE — used as the subject of a secure code review.
"""

import sqlite3
import subprocess
import hashlib
import pickle
import os

from flask import Flask, request, render_template_string, redirect, make_response

app = Flask(__name__)

# --- Finding 1: hardcoded secret key committed to source ---------------------
app.secret_key = "s3cr3t-key-12345"

DB_PATH = "notevault.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)"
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

    # --- Finding 2: weak, unsalted password hashing (MD5) ---------------------
    hashed = hashlib.md5(password.encode()).hexdigest()

    conn = get_db()
    # --- Finding 3: SQL injection via string formatting ------------------------
    query = "INSERT INTO users (username, password) VALUES ('%s', '%s')" % (username, hashed)
    conn.execute(query)
    conn.commit()
    conn.close()
    return "registered"


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    hashed = hashlib.md5(password.encode()).hexdigest()

    conn = get_db()
    # --- Finding 3 (again): classic SQL injection in login ---------------------
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{hashed}'"
    cur = conn.execute(query)
    user = cur.fetchone()
    conn.close()

    if user:
        resp = make_response(redirect("/dashboard"))
        # --- Finding 4: session/auth cookie without Secure/HttpOnly/SameSite ---
        resp.set_cookie("user_id", str(user[0]))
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

    # --- Finding 5: reflected/stored XSS — user content rendered unescaped ----
    template = """
    <h1>{{ title|safe }}</h1>
    <div>{{ body|safe }}</div>
    """
    return render_template_string(template, title=note[0], body=note[1])


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # --- Finding 6: OS command injection via shell=True ------------------------
    result = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
    return result.stdout


@app.route("/download")
def download():
    filename = request.args.get("file")
    # --- Finding 7: path traversal — no sanitization of user-supplied path -----
    path = os.path.join("uploads", filename)
    with open(path, "rb") as f:
        return f.read()


@app.route("/import", methods=["POST"])
def import_notes():
    data = request.get_data()
    # --- Finding 8: insecure deserialization via pickle -------------------------
    notes = pickle.loads(data)
    return {"imported": len(notes)}


@app.after_request
def add_cors_headers(response):
    # --- Finding 9: overly permissive CORS -------------------------------------
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


if __name__ == "__main__":
    init_db()
    # --- Finding 10: debug mode enabled in what could reach production ---------
    app.run(host="0.0.0.0", port=5000, debug=True)
