import os
import psycopg2
from flask import Flask, jsonify, request

app = Flask(__name__)


def get_db_connection():
    return psycopg2.connect(
        host=os.environ.get("DB_HOST", "db"),
        database=os.environ.get("DB_NAME", "appdb"),
        user=os.environ.get("DB_USER", "admin"),
        password=os.environ.get("DB_PASS", "secretpass"),
    )


def ensure_schema(cur):
    cur.execute(
        "CREATE TABLE IF NOT EXISTS items (id SERIAL PRIMARY KEY, name TEXT NOT NULL);"
    )


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/items", methods=["GET"])
def get_items():
    conn = get_db_connection()
    cur = conn.cursor()
    ensure_schema(cur)
    cur.execute("SELECT id, name FROM items ORDER BY id ASC;")
    rows = cur.fetchall()
    conn.commit()
    cur.close()
    conn.close()
    return jsonify([{"id": r[0], "name": r[1]} for r in rows]), 200


@app.route("/items", methods=["POST"])
def add_item():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "default")).strip() or "default"
    conn = get_db_connection()
    cur = conn.cursor()
    ensure_schema(cur)
    cur.execute("INSERT INTO items (name) VALUES (%s) RETURNING id;", (name,))
    item_id = cur.fetchone()[0]
    conn.commit()
    cur.close()
    conn.close()
    return jsonify({"id": item_id, "name": name}), 201


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
