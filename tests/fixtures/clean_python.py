"""Clean Python fixture serving as a negative control (zero high/critical issues)."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import subprocess

import requests
import yaml


def safe_query(conn: sqlite3.Connection, user_id: int) -> list[tuple]:
    cur = conn.cursor()
    cur.execute("SELECT id, username FROM users WHERE id = ?", (user_id,))
    return cur.fetchall()


def safe_parse_config(raw_yaml: str, raw_json: str) -> tuple[dict, dict]:
    cfg = yaml.safe_load(raw_yaml)
    data = json.loads(raw_json)
    return cfg, data


def safe_subprocess(host: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["ping", "-c", "1", host], shell=False, check=False, text=True)


def safe_cache_digest(key: str) -> str:
    return hashlib.md5(key.encode("utf-8"), usedforsecurity=False).hexdigest()


def safe_token() -> str:
    return secrets.token_urlsafe(32)


def safe_request(url: str) -> requests.Response:
    return requests.get(url, verify=True, timeout=10)
