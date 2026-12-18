import os
import sqlite3
from flask import g, current_app
from werkzeug.security import generate_password_hash

SCHEMA = '''
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vehicles (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 vehicle_id TEXT UNIQUE NOT NULL,
 model TEXT NOT NULL,
 current_version TEXT NOT NULL DEFAULT '1.0.0',
 last_update TEXT,
 status TEXT NOT NULL DEFAULT 'READY'
);
CREATE TABLE IF NOT EXISTS updates (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 update_id TEXT UNIQUE NOT NULL,
 vehicle_id TEXT NOT NULL,
 filename TEXT NOT NULL,
 version TEXT NOT NULL,
 release_notes TEXT,
 created_at TEXT NOT NULL,
 timestamp INTEGER NOT NULL,
 sha3_256 TEXT NOT NULL,
 signature_b64 TEXT NOT NULL,
 nonce_b64 TEXT NOT NULL,
 package_path TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'PUBLISHED',
 FOREIGN KEY(vehicle_id) REFERENCES vehicles(vehicle_id)
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 timestamp TEXT NOT NULL,
 actor TEXT,
 vehicle_id TEXT,
 update_id TEXT,
 event_type TEXT NOT NULL,
 status TEXT NOT NULL,
 message TEXT NOT NULL
);
'''

def get_db():
    if 'db' not in g:
        path = os.path.join(current_app.config['BASE_DIR'], 'autoguard.db')
        g.db = sqlite3.connect(path)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
    return g.db

def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()

def init_app(app):
    app.teardown_appcontext(close_db)

def init_database(app):
    db = get_db()
    db.executescript(SCHEMA)
    # Demo users
    for username, password, role in [
        ('manufacturer', 'manufacturer123', 'manufacturer'),
        ('admin', 'admin123', 'admin'),
    ]:
        db.execute(
            'INSERT OR IGNORE INTO users(username,password_hash,role) VALUES(?,?,?)',
            (username, generate_password_hash(password), role)
        )
    # Demo vehicle
    db.execute('''INSERT OR IGNORE INTO vehicles(vehicle_id, model, current_version, status)
                  VALUES(?,?,?,?)''', ('CAR-001', 'AutoGuard-X1', '1.0.0', 'READY'))
    db.commit()
