"""Positive and negative test cases for rules/python-custom.yaml."""

import hashlib
import os
import pickle
import subprocess

import requests
import yaml


def unsafe_examples(cursor, user_id, cmd, raw_data, payload, app):
    # ruleid: scaudit.python.unsafe-yaml-load
    cfg = yaml.load(raw_data)

    # ok: scaudit.python.unsafe-yaml-load
    safe_cfg = yaml.load(raw_data, Loader=yaml.SafeLoader)

    # ruleid: scaudit.python.pickle-deserialization
    obj = pickle.loads(payload)

    # ruleid: scaudit.python.dynamic-eval-exec
    val = eval(raw_data)

    # ruleid: scaudit.python.subprocess-shell-true
    subprocess.run(cmd, shell=True)

    # ok: scaudit.python.subprocess-shell-true
    subprocess.run(["echo", "ok"], shell=False)

    # ruleid: scaudit.python.subprocess-shell-true
    os.system(cmd)

    # ruleid: scaudit.python.sql-string-formatting
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

    # ok: scaudit.python.sql-string-formatting
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

    # ruleid: scaudit.python.requests-verify-false
    requests.get("https://example.com", verify=False)

    # ok: scaudit.python.requests-verify-false
    requests.get("https://example.com", verify=True)

    # ruleid: scaudit.python.flask-debug-true
    app.run(debug=True)

    # ruleid: scaudit.python.weak-hash-md5-sha1
    digest = hashlib.md5(b"password").hexdigest()

    # ok: scaudit.python.weak-hash-md5-sha1
    nonsec = hashlib.md5(b"cache-key", usedforsecurity=False).hexdigest()
    return cfg, safe_cfg, obj, val, digest, nonsec
