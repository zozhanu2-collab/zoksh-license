#!/usr/bin/env python3
"""
ZOKSH License Server
- إنشاء مفاتيح
- إضافة أيام
- تفعيل / إيقاف
- معرفة إذا العميل أونلاين أو أوفلاين
"""

from flask import Flask, request, jsonify
from datetime import datetime, timedelta, timezone
import sqlite3, jwt, secrets, os

app = Flask(__name__)
SECRET = os.environ.get("ZOKSH_SECRET", secrets.token_hex(32))
DB = "zoksh_keys.db"
ADMIN_TOKEN = os.environ.get("ZOKSH_ADMIN", "zoksh-admin-2026")

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS keys (
                key TEXT PRIMARY KEY,
                hwid TEXT,
                expires_at TEXT,
                enabled INTEGER DEFAULT 1,
                last_seen TEXT,
                online INTEGER DEFAULT 0,
                note TEXT
            )
        """)
init_db()

def utcnow():
    return datetime.now(timezone.utc)

@app.route("/api/v1/activate", methods=["POST"])
def activate():
    data = request.json or {}
    key = (data.get("key") or "").strip().upper()
    hwid = (data.get("hwid") or "").strip()
    if not key or not hwid:
        return jsonify({"ok": False, "err": "key and hwid required"}), 400

    with get_db() as c:
        row = c.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
        if not row:
            return jsonify({"ok": False, "err": "invalid key"}), 403
        if not row["enabled"]:
            return jsonify({"ok": False, "err": "key disabled by admin"}), 403

        exp = datetime.fromisoformat(row["expires_at"])
        if exp < utcnow():
            return jsonify({"ok": False, "err": "key expired"}), 403

        if row["hwid"] and row["hwid"] != hwid:
            return jsonify({"ok": False, "err": "hwid mismatch"}), 403

        c.execute(
            "UPDATE keys SET hwid=?, last_seen=?, online=1 WHERE key=?",
            (hwid, utcnow().isoformat(), key)
        )

        token = jwt.encode({
            "key": key,
            "hwid": hwid,
            "exp": exp.timestamp()
        }, SECRET, algorithm="HS256")

        return jsonify({
            "ok": True,
            "token": token,
            "expires_at": row["expires_at"],
            "days_left": max(0, (exp - utcnow()).days)
        })

@app.route("/api/v1/heartbeat", methods=["POST"])
def heartbeat():
    data = request.json or {}
    token = data.get("token")
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
    except Exception:
        return jsonify({"ok": False, "err": "invalid token"}), 403

    with get_db() as c:
        row = c.execute("SELECT * FROM keys WHERE key=?", (payload["key"],)).fetchone()
        if not row or not row["enabled"]:
            return jsonify({"ok": False, "err": "disabled"}), 403
        c.execute(
            "UPDATE keys SET last_seen=?, online=1 WHERE key=?",
            (utcnow().isoformat(), payload["key"])
        )
        return jsonify({"ok": True, "enabled": True})

# ========== Admin endpoints ==========

@app.route("/api/v1/admin/create", methods=["POST"])
def admin_create():
    if request.headers.get("X-Admin") != ADMIN_TOKEN:
        return jsonify({"err": "unauthorized"}), 401
    data = request.json or {}
    days = int(data.get("days", 30))
    note = data.get("note", "")
    key = "ZOKSH-" + secrets.token_hex(8).upper()
    exp = (utcnow() + timedelta(days=days)).isoformat()
    with get_db() as c:
        c.execute("INSERT INTO keys (key, expires_at, note) VALUES (?,?,?)", (key, exp, note))
    return jsonify({"ok": True, "key": key, "expires_at": exp, "days": days})

@app.route("/api/v1/admin/add_days", methods=["POST"])
def admin_add_days():
    if request.headers.get("X-Admin") != ADMIN_TOKEN:
        return jsonify({"err": "unauthorized"}), 401
    data = request.json or {}
    key = (data.get("key") or "").upper()
    days = int(data.get("days", 0))
    with get_db() as c:
        row = c.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
        if not row:
            return jsonify({"err": "key not found"}), 404
        exp = datetime.fromisoformat(row["expires_at"]) + timedelta(days=days)
        c.execute("UPDATE keys SET expires_at=? WHERE key=?", (exp.isoformat(), key))
    return jsonify({"ok": True, "new_expires": exp.isoformat()})

@app.route("/api/v1/admin/set_enabled", methods=["POST"])
def admin_set_enabled():
    if request.headers.get("X-Admin") != ADMIN_TOKEN:
        return jsonify({"err": "unauthorized"}), 401
    data = request.json or {}
    key = (data.get("key") or "").upper()
    enabled = 1 if data.get("enabled", True) else 0
    with get_db() as c:
        c.execute("UPDATE keys SET enabled=? WHERE key=?", (enabled, key))
    return jsonify({"ok": True, "enabled": bool(enabled)})

@app.route("/api/v1/admin/list", methods=["GET"])
def admin_list():
    if request.headers.get("X-Admin") != ADMIN_TOKEN:
        return jsonify({"err": "unauthorized"}), 401
    with get_db() as c:
        rows = c.execute(
            "SELECT key, hwid, expires_at, enabled, last_seen, online, note FROM keys"
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route("/api/v1/admin/mark_offline", methods=["POST"])
def mark_offline():
    if request.headers.get("X-Admin") != ADMIN_TOKEN:
        return jsonify({"err": "unauthorized"}), 401
    cutoff = (utcnow() - timedelta(minutes=3)).isoformat()
    with get_db() as c:
        c.execute("UPDATE keys SET online=0 WHERE last_seen < ? OR last_seen IS NULL", (cutoff,))
    return jsonify({"ok": True})

if __name__ == "__main__":
    print("=" * 50)
    print("ZOKSH License Server running on http://0.0.0.0:8787")
    print("Admin token:", ADMIN_TOKEN)
    print("=" * 50)
    app.run(host="0.0.0.0", port=8787, debug=False)
