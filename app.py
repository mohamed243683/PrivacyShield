import os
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


@app.teardown_request
def after(error):
    g.db.close()


def current_user():
    token = session.get("token")
    return g.db.execute("SELECT users.* FROM sessions JOIN users ON users.username = sessions.username"
                        " WHERE token = ?", (token,)).fetchone()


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
    return redirect("/account")


@app.route("/account")
def account():
    user = current_user()
    if not user:
        return redirect("/login")
    txs = g.db.execute("SELECT * FROM transactions WHERE user_id = ? ORDER BY date DESC", (user["id"],)).fetchall()
    write_log({"event": "view_account", "ip": g.ip, "username": user["username"]})
    masked_id = "**********" + user["national_id"][-4:]
    return render_template("account.html", user=user, txs=txs, masked_id=masked_id)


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
    amount = float(request.form["amount"])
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
    customers = g.db.execute("SELECT * FROM users WHERE role = 'customer' AND username != 'x_mule'").fetchall()
    write_log({"event": "staff_export", "ip": g.ip, "username": user["username"], "rows": len(customers)})
    csv = "username,name,national_id,phone,balance\n"
    for c in customers:
        csv += f"{c['username']},{c['full_name']},{c['national_id']},{c['phone']},{c['balance']}\n"
    return Response(csv, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=all_customers.csv"})


@app.route("/logout")
def logout():
    g.db.execute("DELETE FROM sessions WHERE token = ?", (session.get("token"),))
    g.db.commit()
    session.clear()
    return redirect("/login")


@app.route("/admin/alerts")
def admin():
    alerts = g.db.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
    blocked = g.db.execute("SELECT * FROM blocked_ips").fetchall()
    locked = g.db.execute("SELECT * FROM users WHERE is_locked = 1").fetchall()
    return render_template("admin.html", alerts=alerts, blocked=blocked, locked=locked,
                           fail_limit=config.FAIL_LIMIT, window=config.WINDOW)


if __name__ == "__main__":
    db.setup()
    os.makedirs("logs", exist_ok=True)
    open("app.pid", "w").write(str(os.getpid()))  # restore.py uses this to stop the app
    app.run(host=config.HOST, port=config.PORT)
