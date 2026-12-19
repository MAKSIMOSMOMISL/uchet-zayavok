import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash

DB_PATH = "service_desk.db"

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        email TEXT,
        role TEXT NOT NULL DEFAULT 'requester',  -- requester / executor / admin
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS categories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        category_id INTEGER REFERENCES categories(id),
        priority TEXT NOT NULL DEFAULT 'medium',  -- low / medium / high
        status TEXT NOT NULL DEFAULT 'new',        -- new / in_progress / review / closed / rejected
        requester_id INTEGER NOT NULL REFERENCES users(id),
        executor_id INTEGER REFERENCES users(id),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS attachments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        filename TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        size INTEGER NOT NULL,
        uploaded_by INTEGER NOT NULL REFERENCES users(id),
        uploaded_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ticket_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id),
        action TEXT NOT NULL,
        field TEXT,
        old_value TEXT,
        new_value TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS action_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER REFERENCES users(id),
        action TEXT NOT NULL,
        details TEXT,
        created_at TEXT NOT NULL
    );
    """)
    conn.execute("INSERT OR IGNORE INTO categories(name) VALUES ('Общие')")
    #временное: создание админа(до релиза)
    has_admin = conn.execute(
        "SELECT 1 FROM users WHERE username='admin'"
    ).fetchone()
    if not has_admin:
        conn.execute(
            "INSERT INTO users(username, password_hash, email, role, created_at) VALUES (?,?,?,?,?)",
            ("admin", generate_password_hash("admin"), "", "admin", now())
        )

    conn.commit()
    conn.close()

def now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

def log_action(conn, user_id, action, details=""):
    conn.execute(
        "INSERT INTO action_log(user_id, action, details, created_at) VALUES (?,?,?,?)",
        (user_id, action, details, now())
    )