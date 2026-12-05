import os
import sys
import socket
import json
import time
import secrets
from datetime import datetime
from flask import Flask, request, session, redirect, render_template, Response, g
from werkzeug.security import check_password_hash
import config
import db

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
recent_fails = {}  # ip -> times of failed logins (for the app lockout)


def write_log(data):
    data["time"] = datetime.now().isoformat(timespec="seconds")
    if config.DEMO_MODE and "X-Fake-Time" in request.headers:
        data["time"] = request.headers["X-Fake-Time"]  # insider.py pretends it's 2am
    with open(config.LOG, "a") as f:
        f.write(json.dumps(data) + "\n")


def log_login(username, result):
    write_log({"event": "login", "ip": g.ip, "username": username, "result": result,
               "user_agent": request.headers.get("User-Agent", "")})


@app.before_request
def before():
    g.db = db.connect()
    g.ip = request.remote_addr
    if config.DEMO_MODE and "X-Forwarded-For" in request.headers:
        g.ip = request.headers["X-Forwarded-For"]  # our scripts fake many IPs from one laptop
    # mitigation: a blocked IP is refused on every page, so a session it already has is useless too.
    # (/login does its own check below so the attempt is logged as a login)
    if request.path != "/login" and g.db.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (g.ip,)).fetchone():
        write_log({"event": "blocked_request", "ip": g.ip, "username": "", "path": request.path})
        return "Your IP has been blocked.", 403


@app.teardown_request
def after(error):
    g.db.close()


def current_user():
    token = session.get("token")
    user = g.db.execute("SELECT users.* FROM sessions JOIN users ON users.username = sessions.username"
                        " WHERE token = ?", (token,)).fetchone()
    if user and (user["is_locked"] or user["must_reset"]):
        # the account was locked after this session started: end the session
        g.db.execute("DELETE FROM sessions WHERE token = ?", (token,))
        g.db.commit()
        session.clear()
        return None
    return user


@app.route("/")
def home():
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form["username"].strip().lower()
    password = request.form["password"]
    user = g.db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    # check blocked IP and locked account before looking at the password
    if g.db.execute("SELECT * FROM blocked_ips WHERE ip = ?", (g.ip,)).fetchone():
        log_login(username, "blocked")
        return render_template("login.html", error="Your IP has been blocked."), 403
    if user and (user["is_locked"] or user["must_reset"]):
        log_login(username, "locked")
        return render_template("login.html", error="This account is locked. Please contact NilePay."), 423

    # hardening: the app itself stops an IP after too many fails, even without the detector
    if config.APP_LOCKOUT:
        recent = [t for t in recent_fails.get(g.ip, []) if t > time.time() - config.WINDOW]
        if len(recent) >= config.FAIL_LIMIT:
            log_login(username, "blocked")
            return render_template("login.html", error="Too many attempts. Try again later."), 429

    if not user or not check_password_hash(user["password_hash"], password):
        recent_fails.setdefault(g.ip, []).append(time.time())
        log_login(username, "fail")
        return render_template("login.html", error="Wrong username or password."), 401

    token = secrets.token_hex(16)
    g.db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (token, username, g.ip))
    g.db.commit()
    session["token"] = token
    log_login(username, "success")
    return redirect("/admin/alerts" if user["role"] == "admin" else "/account")


@app.route("/account")
def account():
    user = current_user()
    if not user:
        return redirect("/login")
    txs = g.db.execute("SELECT * FROM transactions WHERE user_id = ? ORDER BY date DESC", (user["id"],)).fetchall()
    write_log({"event": "view_account", "ip": g.ip, "username": user["username"]})
    masked_id = "**********" + user["national_id"][-4:]
    return render_template("account.html", user=user, txs=txs, masked_id=masked_id)


@app.route("/account/logins")
def login_history():
    # self-service transparency: a customer can see their own recent sign-in activity and spot
    # a login they don't recognise. We read it from the log and show only this user's lines.
    user = current_user()
    if not user:
        return redirect("/login")
    history = []
    if os.path.exists(config.LOG):
        with open(config.LOG, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if e.get("event") == "login" and e.get("username") == user["username"]:
                    history.append({"time": e.get("time", ""), "ip": e.get("ip", ""),
                                    "result": e.get("result", ""),
                                    "device": (e.get("user_agent") or "")[:60]})
    history.reverse()  # newest first
    return render_template("logins.html", user=user, history=history[:25])


@app.route("/account/export")
def export():
    user = current_user()
    if not user:
        return redirect("/login")
    txs = g.db.execute("SELECT * FROM transactions WHERE user_id = ?", (user["id"],)).fetchall()
    write_log({"event": "export_statement", "ip": g.ip, "username": user["username"]})
    csv = f"name,{user['full_name']}\nphone,{user['phone']}\nbalance,{user['balance']}\n\ndate,description,amount\n"
    for t in txs:
        csv += f"{t['date']},{t['description']},{t['amount']}\n"
    return Response(csv, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=statement.csv"})


@app.route("/transfer", methods=["POST"])
def transfer():
    user = current_user()
    if not user:
        return redirect("/login")
    to = request.form["to"].strip().lower()
    try:
        amount = float(request.form["amount"])
    except ValueError:
        return redirect("/account")
    receiver = g.db.execute("SELECT * FROM users WHERE username = ?", (to,)).fetchone()
    if receiver and 0 < amount <= user["balance"]:
        today = datetime.now().strftime("%Y-%m-%d")
        g.db.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, user["id"]))
        g.db.execute("UPDATE users SET balance = balance + ? WHERE id = ?", (amount, receiver["id"]))
        g.db.execute("INSERT INTO transactions (user_id, amount, date, description) VALUES (?, ?, ?, ?)",
                     (user["id"], -amount, today, "Transfer to " + to))
        g.db.commit()
        write_log({"event": "transfer", "ip": g.ip, "username": user["username"], "to": to, "amount": amount})
    return redirect("/account")


@app.route("/staff/export")
def staff_export():
    user = current_user()
    if not user or user["role"] != "staff":
        return "Staff only", 403
    # x_mule is the attacker's account from the brute force demo, not a real customer
    query = "SELECT * FROM users WHERE role = 'customer' AND username != 'x_mule'"
    if config.LEAST_PRIVILEGE:
        # least privilege: read-only connection (can't change anything, national IDs come back empty)
        # and at most STAFF_EXPORT_LIMIT customers per export
        conn = db.connect_read_only()
        customers = conn.execute(query + " LIMIT ?", (config.STAFF_EXPORT_LIMIT,)).fetchall()
        conn.close()
    else:
        customers = g.db.execute(query).fetchall()
    write_log({"event": "staff_export", "ip": g.ip, "username": user["username"], "rows": len(customers)})
    csv = "username,name,national_id,phone,balance\n"
    for c in customers:
        csv += f"{c['username']},{c['full_name']},{c['national_id'] or 'hidden'},{c['phone']},{c['balance']}\n"
    return Response(csv, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=all_customers.csv"})


@app.route("/logout")
def logout():
    g.db.execute("DELETE FROM sessions WHERE token = ?", (session.get("token"),))
    g.db.commit()
    session.clear()
    return redirect("/login")


@app.route("/admin/alerts")
def admin():
    if config.LEAST_PRIVILEGE:
        user = current_user()
        if not user:
            return redirect("/login")
        if user["role"] != "admin":
            write_log({"event": "denied", "ip": g.ip, "username": user["username"], "path": request.path})
            return "Admin only", 403
    conn = db.connect_read_only() if config.LEAST_PRIVILEGE else g.db  # this page only reads
    alerts = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
    blocked = conn.execute("SELECT * FROM blocked_ips").fetchall()
    locked = conn.execute("SELECT * FROM users WHERE is_locked = 1").fetchall()
    if conn is not g.db:
        conn.close()  # the read-only connection is ours to close (Windows keeps open files locked)
    return render_template("admin.html", alerts=alerts, blocked=blocked, locked=locked,
                           fail_limit=config.FAIL_LIMIT, window=config.WINDOW)


if __name__ == "__main__":
    # refuse to start if another copy is already running, otherwise we would overwrite app.pid
    # with our pid and restore.py would then stop the wrong process
    probe = socket.socket()
    if probe.connect_ex((config.HOST, config.PORT)) == 0:
        sys.exit(f"Port {config.PORT} is already in use - is the app already running? Stop it first.")
    probe.close()
    db.setup()
    os.makedirs("logs", exist_ok=True)
    open("app.pid", "w").write(str(os.getpid()))  # restore.py uses this to stop the app
    app.run(host=config.HOST, port=config.PORT)
