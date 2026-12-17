import os
import sqlite3
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory, abort
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from models import get_db, init_db, now, log_action

app = Flask(__name__)
app.secret_key = "dev-secret-change-me"
app.config["UPLOAD_FOLDER"] = "uploads"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB

ALLOWED_EXT = {"png", "jpg", "jpeg", "pdf", "txt", "docx"}
STATUS_FLOW = {
    "new":         ["in_progress", "rejected"],
    "in_progress": ["review", "rejected"],
    "review":      ["closed", "in_progress", "rejected"],
    "closed":      [],
    "rejected":    [],
}
ROLE_LABEL = {"requester": "Заявитель", "executor": "Исполнитель", "admin": "Администратор"}
STATUS_LABEL = {"new": "Новая", "in_progress": "В работе", "review": "На проверке",
                "closed": "Закрыта", "rejected": "Отклонена"}

@app.context_processor
def inject_globals():
    return {"ROLE_LABEL": ROLE_LABEL, "STATUS_LABEL": STATUS_LABEL}

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
init_db()

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Пожалуйста, войдите, чтобы открыть эту страницу."
login_manager.login_message_category = "info"

class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.email = row["email"]
        self.role = row["role"]

@login_manager.user_loader
def load_user(uid):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return User(row) if row else None

def role_required(*roles):
    def deco(f):
        @wraps(f)
        @login_required
        def wrapper(*a, **kw):
            if current_user.role not in roles:
                abort(403)
            return f(*a, **kw)
        return wrapper
    return deco


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            login_user(User(row))
            log_action(conn, row["id"], "login", "")
            conn.commit()
            conn.close()
            return redirect(url_for("tickets"))
        conn.close()
        flash("Неверный логин или пароль")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def tickets():
    conn = get_db()
    if current_user.role == "admin":
        rows = conn.execute("""SELECT t.*, c.name AS category, u.username AS requester
                               FROM tickets t LEFT JOIN categories c ON t.category_id=c.id
                               LEFT JOIN users u ON t.requester_id=u.id
                               ORDER BY t.created_at DESC""").fetchall()
    elif current_user.role == "executor":
        rows = conn.execute("""SELECT t.*, c.name AS category, u.username AS requester
                               FROM tickets t LEFT JOIN categories c ON t.category_id=c.id
                               LEFT JOIN users u ON t.requester_id=u.id
                               WHERE t.executor_id=? OR t.status='new'
                               ORDER BY t.created_at DESC""", (current_user.id,)).fetchall()
    else:
        rows = conn.execute("""SELECT t.*, c.name AS category, u.username AS requester
                               FROM tickets t LEFT JOIN categories c ON t.category_id=c.id
                               LEFT JOIN users u ON t.requester_id=u.id
                               WHERE t.requester_id=? ORDER BY t.created_at DESC""", (current_user.id,)).fetchall()

    stats = conn.execute("""
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN status='new' THEN 1 ELSE 0 END) AS new_cnt,
          SUM(CASE WHEN status='in_progress' THEN 1 ELSE 0 END) AS prog_cnt,
          SUM(CASE WHEN status='review' THEN 1 ELSE 0 END) AS review_cnt,
          SUM(CASE WHEN status='closed' THEN 1 ELSE 0 END) AS closed_cnt,
          SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END) AS rejected_cnt
        FROM tickets
    """).fetchone()
    users_cnt = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    conn.close()
    return render_template("tickets.html", tickets=rows,
                           STATUS_LABEL=STATUS_LABEL, stats=stats, users_cnt=users_cnt)

@app.route("/ticket/new", methods=["GET", "POST"])
@login_required
def ticket_new():
    conn = get_db()
    if request.method == "POST":
        title = request.form["title"].strip()
        description = request.form.get("description", "").strip()
        category_id = request.form.get("category_id") or None
        priority = request.form.get("priority", "medium")
        cur = conn.execute(
            """INSERT INTO tickets(title, description, category_id, priority, status,
                                    requester_id, created_at, updated_at)
               VALUES (?,?,?,?, 'new', ?,?,?)""",
            (title, description, category_id, priority, current_user.id, now(), now())
        )
        tid = cur.lastrowid
        conn.execute(
            "INSERT INTO ticket_history(ticket_id, user_id, action, created_at) VALUES (?,?,?,?)",
            (tid, current_user.id, "Создана заявка", now())
        )
        log_action(conn, current_user.id, "ticket_create", f"#{tid}")
        conn.commit()
        conn.close()
        return redirect(url_for("ticket_detail", tid=tid))
    cats = conn.execute("SELECT * FROM categories ORDER BY name").fetchall()
    conn.close()
    return render_template("ticket_form.html", categories=cats)

@app.route("/ticket/<int:tid>")
@login_required
def ticket_detail(tid):
    conn = get_db()
    t = conn.execute("""SELECT t.*, c.name AS category, u.username AS requester, e.username AS executor
                        FROM tickets t LEFT JOIN categories c ON t.category_id=c.id
                        LEFT JOIN users u ON t.requester_id=u.id
                        LEFT JOIN users e ON t.executor_id=e.id
                        WHERE t.id=?""", (tid,)).fetchone()
    if not t:
        conn.close()
        abort(404)
    history = conn.execute("""SELECT h.*, u.username FROM ticket_history h
                              LEFT JOIN users u ON h.user_id=u.id
                              WHERE h.ticket_id=? ORDER BY h.created_at DESC""", (tid,)).fetchall()
    atts = conn.execute("SELECT * FROM attachments WHERE ticket_id=? ORDER BY uploaded_at DESC", (tid,)).fetchall()
    executors = conn.execute("SELECT * FROM users WHERE role IN ('executor','admin')").fetchall()
    conn.close()
    return render_template("ticket_detail.html", t=t, history=history, atts=atts,
                           executors=executors, STATUS_LABEL=STATUS_LABEL,
                           ROLE_LABEL=ROLE_LABEL, STATUS_FLOW=STATUS_FLOW)

@app.route("/ticket/<int:tid>/status", methods=["POST"])
@login_required
def ticket_status(tid):
    new_status = request.form["status"]
    conn = get_db()
    t = conn.execute("SELECT * FROM tickets WHERE id=?", (tid,)).fetchone()
    if not t or new_status not in STATUS_FLOW.get(t["status"], []):
        flash("Недопустимый переход статуса")
        conn.close()
        return redirect(url_for("ticket_detail", tid=tid))
    conn.execute("UPDATE tickets SET status=?, updated_at=? WHERE id=?", (new_status, now(), tid))
    conn.execute("""INSERT INTO ticket_history(ticket_id, user_id, action, field, old_value, new_value, created_at)
                    VALUES (?,?,?,?,?,?,?)""",
                 (tid, current_user.id, "Смена статуса", "status", t["status"], new_status, now()))
    log_action(conn, current_user.id, "status_change", f"#{tid}: {t['status']}->{new_status}")
    conn.commit()
    conn.close()
    flash("Статус обновлён")
    return redirect(url_for("ticket_detail", tid=tid))

@app.route("/ticket/<int:tid>/assign", methods=["POST"])
@role_required("admin", "executor")
def ticket_assign(tid):
    executor_id = request.form.get("executor_id") or None
    conn = get_db()
    t = conn.execute("SELECT * FROM tickets WHERE id=?", (tid,)).fetchone()
    if not t:
        conn.close()
        abort(404)
    conn.execute("UPDATE tickets SET executor_id=?, updated_at=? WHERE id=?", (executor_id, now(), tid))
    conn.execute("""INSERT INTO ticket_history(ticket_id, user_id, action, field, old_value, new_value, created_at)
                    VALUES (?,?,?,?,?,?,?)""",
                 (tid, current_user.id, "Назначен исполнитель", "executor_id",
                  str(t["executor_id"]), str(executor_id), now()))
    log_action(conn, current_user.id, "assign", f"#{tid} -> {executor_id}")
    conn.commit()
    conn.close()
    return redirect(url_for("ticket_detail", tid=tid))

@app.route("/ticket/<int:tid>/upload", methods=["POST"])
@login_required
def upload(tid):
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Файл не выбран")
        return redirect(url_for("ticket_detail", tid=tid))
    ext = f.filename.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EXT:
        flash("Недопустимый тип файла")
        return redirect(url_for("ticket_detail", tid=tid))
    f.seek(0, os.SEEK_END)
    size = f.tell()
    f.seek(0)
    if size > app.config["MAX_CONTENT_LENGTH"]:
        flash("Файл слишком большой")
        return redirect(url_for("ticket_detail", tid=tid))
    stored = f"{now().replace(':','').replace(' ','_')}_{secure_filename(f.filename)}"
    f.save(os.path.join(app.config["UPLOAD_FOLDER"], stored))
    conn = get_db()
    conn.execute("""INSERT INTO attachments(ticket_id, filename, stored_name, size, uploaded_by, uploaded_at)
                    VALUES (?,?,?,?,?,?)""", (tid, f.filename, stored, size, current_user.id, now()))
    conn.execute("""INSERT INTO ticket_history(ticket_id, user_id, action, new_value, created_at)
                    VALUES (?,?,?,?,?)""", (tid, current_user.id, "Загружено вложение", f.filename, now()))
    log_action(conn, current_user.id, "upload", f"#{tid} {f.filename}")
    conn.commit()
    conn.close()
    return redirect(url_for("ticket_detail", tid=tid))

@app.route("/download/<int:aid>")
@login_required
def download(aid):
    conn = get_db()
    a = conn.execute("SELECT * FROM attachments WHERE id=?", (aid,)).fetchone()
    conn.close()
    if not a:
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], a["stored_name"], as_attachment=True,
                               download_name=a["filename"])

@app.route("/admin", methods=["GET", "POST"])
@role_required("admin")
def admin():
    conn = get_db()
    try:
        if request.method == "POST":
            action = request.form.get("action")
            if action == "add_category":
                name = request.form["name"].strip()
                if name:
                    conn.execute("INSERT OR IGNORE INTO categories(name) VALUES (?)", (name,))
            elif action == "delete_category":
                cid = request.form["category_id"]
                cat = conn.execute("SELECT name FROM categories WHERE id=?", (cid,)).fetchone()
                used = conn.execute(
                    "SELECT COUNT(*) AS c FROM tickets WHERE category_id=?", (cid,)
                ).fetchone()["c"]
                if used:
                    flash(f"Категорию «{cat['name']}» нельзя удалить: к ней привязано заявок — {used}. "
                          f"Сначала удалите или переназначьте эти заявки.")
                else:
                    conn.execute("DELETE FROM categories WHERE id=?", (cid,))
            elif action == "set_role":
                uid = request.form["user_id"]
                role = request.form["role"]
                if role in ROLE_LABEL:
                    conn.execute("UPDATE users SET role=? WHERE id=?", (role, uid))
            elif action == "add_user":
                username = request.form["username"].strip()
                password = request.form["password"]
                email = request.form.get("email", "").strip()
                role = request.form.get("role", "requester")
                if username and password and role in ROLE_LABEL:
                    try:
                        conn.execute(
                            "INSERT INTO users(username, password_hash, email, role, created_at) VALUES (?,?,?,?,?)",
                            (username, generate_password_hash(password), email, role, now())
                        )
                        log_action(conn, current_user.id, "user_create", username)
                    except sqlite3.IntegrityError:
                        flash("Пользователь уже существует")
            conn.commit()

        users = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
        cats = conn.execute("SELECT * FROM categories ORDER BY name").fetchall()
        logs = conn.execute("""SELECT l.*, u.username FROM action_log l
                               LEFT JOIN users u ON l.user_id=u.id
                               ORDER BY l.created_at DESC LIMIT 100""").fetchall()
    except Exception as e:
        conn.rollback()
        flash(f"Ошибка при выполнении операции: {e}")
        return redirect(url_for("admin"))
    finally:
        conn.close()

    return render_template("admin.html", users=users, cats=cats, logs=logs, ROLE_LABEL=ROLE_LABEL)
        

if __name__ == "__main__":
    app.run(debug=True)