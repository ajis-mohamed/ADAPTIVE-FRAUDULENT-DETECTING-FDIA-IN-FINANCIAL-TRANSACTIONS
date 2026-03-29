from pathlib import Path
import sqlite3
from datetime import datetime

from flask import Flask, render_template, request, redirect, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "supersecretkey"

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent

ROOT_DB = ROOT_DIR / "database.db"
LEGACY_DB = BASE_DIR / "database.db"
DB_PATH = ROOT_DB if ROOT_DB.exists() else LEGACY_DB


def get_db():
    return sqlite3.connect(str(DB_PATH))


@app.route("/")
def home():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return render_template("home.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cur.fetchone()
        db.close()

        if user and check_password_hash(user[4], password):
            session["user"] = username
            return redirect(url_for("dashboard"))

        return render_template("login.html", error="Invalid Username or Password")

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        mobile = request.form["mobile"].strip()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if password != confirm_password:
            return render_template("register.html", error="Passwords do not match!")

        hashed_password = generate_password_hash(password)

        db = get_db()
        cur = db.cursor()
        cur.execute(
            "SELECT * FROM users WHERE username=? OR email=? OR mobile=?",
            (username, email, mobile),
        )
        existing = cur.fetchone()

        if existing:
            db.close()
            return render_template("register.html", error="User already exists!")

        cur.execute(
            """
            INSERT INTO users (username, email, mobile, password)
            VALUES (?, ?, ?, ?)
            """,
            (username, email, mobile, hashed_password),
        )
        db.commit()
        db.close()

        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=session["user"])


@app.route("/transaction", methods=["GET", "POST"])
def transaction():
    if "user" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        receiver = request.form["mobile"].strip()
        raw_amount = request.form["amount"].strip()

        try:
            amount = float(raw_amount)
            if amount <= 0:
                raise ValueError
        except ValueError:
            return render_template("transaction.html", error="Enter a valid amount greater than 0.")

        sender = session["user"]
        ip = request.remote_addr
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        db = get_db()
        cur = db.cursor()

        cur.execute("SELECT * FROM users WHERE mobile=?", (receiver,))
        rec_user = cur.fetchone()
        receiver_msg = None
        if not rec_user:
            receiver_msg = "Receiver is not registered. Amount has been queued for external contact."

        cur.execute("SELECT mobile FROM users WHERE username=?", (sender,))
        sender_mobile = cur.fetchone()[0]
        if receiver == sender_mobile:
            db.close()
            return render_template("transaction.html", error="Cannot send to yourself!")

        # Web 1 stays transaction-only (no ML scoring).
        cur.execute(
            """
            INSERT INTO transactions (sender, receiver, amount, ip, timestamp, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (sender, receiver, amount, ip, timestamp, "success"),
        )
        db.commit()
        db.close()

        if receiver_msg:
            return render_template("transaction.html", msg="Transaction Successful", notice=receiver_msg)
        return render_template("transaction.html", msg="Transaction Successful")

    return render_template("transaction.html")


@app.route("/logs")
def logs():
    if "user" not in session:
        return redirect(url_for("login"))

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM transactions ORDER BY id DESC")
    data = cur.fetchall()
    db.close()

    return render_template("logs.html", data=data)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True, port=8000)
