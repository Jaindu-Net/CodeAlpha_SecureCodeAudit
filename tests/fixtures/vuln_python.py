"""Deliberately vulnerable Python fixture for SAST accuracy testing (NEVER EXECUTE)."""

import hashlib
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, render_template_string, request

app = Flask(__name__)

BACKUP_API_SECRET = "DemoFixtureBackupSecretKey99887766554433"


@app.route("/user")
def get_user():
    uid = request.args.get("id", "1")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return str(cur.fetchall())


@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    cmd = f"ping -c 1 {host}"
    return str(subprocess.run(cmd, shell=True, capture_output=True))


def load_payload(raw_yaml: str, raw_pickle: bytes, expr: str):
    cfg = yaml.load(raw_yaml)
    obj = pickle.loads(raw_pickle)
    val = eval(expr)
    return cfg, obj, val


def hash_password_weak(pw: str) -> str:
    return hashlib.md5(pw.encode("utf-8")).hexdigest()


def insecure_fetch(url: str):
    return requests.get(url, verify=False, timeout=5)


@app.route("/greet")
def greet():
    name = request.args.get("name", "<script>alert('xss_test')</script>")
    return render_template_string(f"<h1>Hello {name}</h1>")


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
