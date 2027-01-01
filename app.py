import os
import psycopg2
from psycopg2.extras import DictCursor
import secrets
import re
import unicodedata
import time
import json
import urllib.request
import urllib.error
import base64
import hmac
import hashlib
import warnings
import smtplib
from email.message import EmailMessage

from io import BytesIO
from flask import Flask, request, session, redirect, render_template, abort, g, Response
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=12 * 1024 * 1024
)

if os.environ.get("HTTPS") == "1":
    app.config["SESSION_COOKIE_SECURE"] = True

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is required. Add your Neon PostgreSQL connection string in Render Environment.")

class DBConnection:
    """Small adapter retaining the existing execute/fetch interface on PostgreSQL."""
    def __init__(self, connection):
        self.connection = connection

    def execute(self, sql, params=()):
        sql = sql.replace("?", "%s")
        cur = self.connection.cursor()
        cur.execute(sql, params or ())
        return cur

    def commit(self):
        self.connection.commit()

    def rollback(self):
        self.connection.rollback()

    def close(self):
        self.connection.close()


def db():
    if "db" not in g:
        connection = psycopg2.connect(DATABASE_URL, cursor_factory=DictCursor, sslmode="require")
        g.db = DBConnection(connection)
    return g.db


# Pillow safety limit. Large phone photos are resized before saving.
Image.MAX_IMAGE_PIXELS = 80000000



@app.teardown_appcontext
def close_db(error):
    if "db" in g:
        g.db.close()


# PostgreSQL tables and safe upgrades. This is safe to run on every start.
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    pw TEXT NOT NULL,
    gender TEXT NOT NULL,
    verified INTEGER DEFAULT 0,
    banned INTEGER DEFAULT 0,
    admin INTEGER DEFAULT 0,
    adult_verified INTEGER NOT NULL DEFAULT 0,
    gender_locked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS profile_photos(
    uid BIGINT PRIMARY KEY, image BYTEA NOT NULL, updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS selfies(
    uid BIGINT PRIMARY KEY, image BYTEA, status TEXT NOT NULL, submitted TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages(
    id BIGSERIAL PRIMARY KEY, sender BIGINT, receiver BIGINT, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blocks(uid BIGINT, other BIGINT, PRIMARY KEY(uid, other));
CREATE TABLE IF NOT EXISTS reports(
    id BIGSERIAL PRIMARY KEY, uid BIGINT, other BIGINT, reason TEXT,
    status TEXT NOT NULL DEFAULT 'pending', reviewed TIMESTAMP
);
CREATE TABLE IF NOT EXISTS calls(
    id TEXT PRIMARY KEY, caller BIGINT NOT NULL, callee BIGINT NOT NULL,
    status TEXT NOT NULL, created DOUBLE PRECISION NOT NULL, started DOUBLE PRECISION,
    paid_at DOUBLE PRECISION, order_id TEXT UNIQUE, payment_id TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS signals(
    id BIGSERIAL PRIMARY KEY, call_id TEXT NOT NULL, sender BIGINT NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS wallet_orders(
    id TEXT PRIMARY KEY, uid BIGINT NOT NULL, payment_id TEXT UNIQUE, credited INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS token_ledger(
    id BIGSERIAL PRIMARY KEY, uid BIGINT NOT NULL, delta INTEGER NOT NULL,
    reference TEXT UNIQUE NOT NULL, created TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS earning_ledger(
    id BIGSERIAL PRIMARY KEY, uid BIGINT NOT NULL, delta INTEGER NOT NULL,
    reference TEXT UNIQUE NOT NULL, created TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS withdrawals(
    id BIGSERIAL PRIMARY KEY, uid BIGINT NOT NULL, tokens INTEGER NOT NULL,
    upi_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
    created TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS password_resets(
    email TEXT PRIMARY KEY, otp_hash TEXT NOT NULL, expires DOUBLE PRECISION NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, created DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS live_rooms(
    id BIGSERIAL PRIMARY KEY, host BIGINT NOT NULL, title TEXT NOT NULL DEFAULT 'Saathi Live',
    visibility TEXT NOT NULL DEFAULT 'public', status TEXT NOT NULL DEFAULT 'live',
    created DOUBLE PRECISION NOT NULL, ended DOUBLE PRECISION
);
CREATE TABLE IF NOT EXISTS live_access(
    room_id BIGINT NOT NULL, uid BIGINT NOT NULL, purchased DOUBLE PRECISION NOT NULL,
    PRIMARY KEY(room_id, uid)
);
CREATE TABLE IF NOT EXISTS live_signals(
    id BIGSERIAL PRIMARY KEY, room_id BIGINT NOT NULL, sender BIGINT NOT NULL,
    target BIGINT NOT NULL, payload TEXT NOT NULL, created DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS live_gifts(
    id BIGSERIAL PRIMARY KEY, room_id BIGINT NOT NULL, sender BIGINT NOT NULL,
    host BIGINT NOT NULL, gift TEXT NOT NULL, tokens INTEGER NOT NULL,
    created DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS app_settings(
    key TEXT PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS live_comments(
    id BIGSERIAL PRIMARY KEY, room_id BIGINT NOT NULL, uid BIGINT NOT NULL,
    body TEXT NOT NULL, created DOUBLE PRECISION NOT NULL
);

"""

with app.app_context():
    d = db()
    for statement in SCHEMA.split(";"):
        if statement.strip():
            d.execute(statement)
    d.commit()

    def columns(table):
        return {r["column_name"] for r in d.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?",
            (table,)
        ).fetchall()}

    user_cols = columns("users")
    if "adult_verified" not in user_cols:
        d.execute("ALTER TABLE users ADD COLUMN adult_verified INTEGER NOT NULL DEFAULT 0")
    if "gender_locked" not in user_cols:
        d.execute("ALTER TABLE users ADD COLUMN gender_locked INTEGER NOT NULL DEFAULT 0")
    report_cols = columns("reports")
    if "status" not in report_cols:
        d.execute("ALTER TABLE reports ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'")
    if "reviewed" not in report_cols:
        d.execute("ALTER TABLE reports ADD COLUMN reviewed TIMESTAMP")
    withdrawal_cols = columns("withdrawals")
    if "upi_id" not in withdrawal_cols:
        d.execute("ALTER TABLE withdrawals ADD COLUMN upi_id TEXT NOT NULL DEFAULT ''")

    d.execute("""
        UPDATE users SET verified=0
        WHERE admin=0
        AND (
            id NOT IN (SELECT uid FROM selfies WHERE status='approved')
            OR id NOT IN (SELECT uid FROM profile_photos)
        )
    """)
    d.commit()

    admin_email = os.environ.get("ADMIN_EMAIL")
    admin_password = os.environ.get("ADMIN_PASSWORD")
    if admin_email and admin_password:
        d.execute(
            """INSERT INTO users(name,email,pw,gender,verified,admin,adult_verified)
               VALUES(?,?,?, ?,1,1,1) ON CONFLICT(email) DO NOTHING""",
            ("Admin", admin_email.lower(), generate_password_hash(admin_password), "Admin")
        )
        d.commit()


def me():
    return db().execute(
        "SELECT * FROM users WHERE id=? AND banned=0",
        (session.get("uid", 0),)
    ).fetchone()


@app.before_request
def csrf_protection():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)

    if request.method == "POST":
        supplied = request.form.get("csrf", "")
        if not secrets.compare_digest(supplied, session["csrf"]):
            abort(403)


@app.context_processor
def inject_template_context():
    u = me()

    if u:
        user = dict(u)
        user["profile_photo"] = bool(
            db().execute(
                "SELECT 1 FROM profile_photos WHERE uid=?",
                (u["id"],)
            ).fetchone()
        )
    else:
        user = None

    return {"csrf": session.get("csrf"), "user": user}


@app.route("/", methods=["GET", "POST"])
def home():
    u = me()

    if not u:
        return redirect("/login")

    people = []

    if u["verified"]:
        people = db().execute("""
            SELECT users.id, users.name, users.gender,
                   CASE WHEN profile_photos.uid IS NULL THEN 0 ELSE 1 END AS profile_photo
            FROM users
            LEFT JOIN profile_photos ON profile_photos.uid=users.id
            WHERE users.verified=1 AND users.banned=0 AND users.admin=0
              AND users.id<>?
              AND users.id NOT IN (SELECT other FROM blocks WHERE uid=?)
              AND users.id NOT IN (SELECT uid FROM blocks WHERE other=?)
        """, (u["id"], u["id"], u["id"])).fetchall()

    selfie = db().execute(
        "SELECT status FROM selfies WHERE uid=?",
        (u["id"],)
    ).fetchone()

    profile_photo = bool(
        db().execute(
            "SELECT 1 FROM profile_photos WHERE uid=?",
            (u["id"],)
        ).fetchone()
    )

    return render_template(
        "page.html",
        page="home",
        people=people,
        selfie=selfie,
        profile_photo=profile_photo
    )


@app.get("/me")
def my_profile_page():
    u = me()
    if not u:
        return redirect("/login")
    settle_user(u["id"])
    return render_template(
        "page.html",
        page="me",
        token_balance=balance(u["id"]),
        earning_balance=earnings(u["id"])
    )


@app.get("/nearby")
def nearby_page():
    u = me()
    if not u:
        return redirect("/login")
    # Location is not currently stored by Saathi Chat, so open the verified
    # discovery list without claiming distance-based sorting.
    return redirect("/#verifiedProfiles")


@app.get("/settings")
def settings_page():
    u = me()
    if not u:
        return redirect("/login")
    return render_template("page.html", page="settings")


@app.route("/register", methods=["GET"])
def register():
    return render_template("page.html", page="register", error="")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        mode = request.form.get("mode")

        if mode == "register":
            name = request.form.get("name", "").strip()
            gender = request.form.get("gender", "")

            if (not name or len(name) > 60 or "@" not in email
                    or len(email) > 254
                    or len(password) < 8
                    or gender not in ("Male", "Female", "Other")
                    or not request.form.get("adult")):
                error = "सभी जानकारी सही भरें, पासवर्ड कम से कम 8 अक्षर का हो और उम्र 18+ हो।"
            else:
                try:
                    cur = db().execute(
                        "INSERT INTO users(name,email,pw,gender) VALUES(?,?,?,?) RETURNING id",
                        (name, email, generate_password_hash(password), gender)
                    )
                    db().commit()
                    session.clear()
                    session["uid"] = cur.fetchone()["id"]
                    return redirect("/")
                except psycopg2.IntegrityError:
                    error = "यह ईमेल पहले से रजिस्टर्ड है।"

        else:
            u = db().execute(
                "SELECT * FROM users WHERE email=? AND banned=0",
                (email,)
            ).fetchone()

            if u and check_password_hash(u["pw"], password):
                session.clear()
                session["uid"] = u["id"]
                return redirect("/")

            error = "ईमेल या पासवर्ड गलत है।"

    return render_template("page.html", page="login", error=error)


def send_password_otp(to_email, otp):
    """Send a short-lived password reset OTP using Gmail SMTP settings."""
    mail_user = os.environ.get("MAIL_USERNAME", "").strip()
    mail_password = os.environ.get("MAIL_PASSWORD", "").strip()
    mail_server = os.environ.get("MAIL_SERVER", "smtp.gmail.com").strip()
    mail_port = int(os.environ.get("MAIL_PORT", "587"))
    mail_from = os.environ.get("MAIL_FROM", mail_user).strip()

    if not mail_user or not mail_password or not mail_from:
        raise RuntimeError("Email service is not configured")

    message = EmailMessage()
    message["Subject"] = "Saathi Chat - Password Reset OTP"
    message["From"] = mail_from
    message["To"] = to_email
    message.set_content(
        "Saathi Chat password reset\n\n"
        f"Your OTP is: {otp}\n\n"
        "This OTP is valid for 10 minutes. Do not share it with anyone. "
        "If you did not request this, ignore this email."
    )

    if mail_port == 465:
        with smtplib.SMTP_SSL(mail_server, mail_port, timeout=15) as smtp:
            smtp.login(mail_user, mail_password)
            smtp.send_message(message)
    else:
        with smtplib.SMTP(mail_server, mail_port, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
            smtp.login(mail_user, mail_password)
            smtp.send_message(message)


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    error = ""
    notice = ""
    otp_sent = False

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
            error = "कृपया सही Email ID डालें।"
        else:
            user_row = db().execute(
                "SELECT id FROM users WHERE email=? AND banned=0", (email,)
            ).fetchone()
            # Same response for registered and unregistered addresses.
            notice = "यदि यह Email ID Saathi Chat पर रजिस्टर्ड है, तो OTP भेज दिया गया है।"
            otp_sent = True
            session["pw_reset_email"] = email

            if user_row:
                previous = db().execute(
                    "SELECT created FROM password_resets WHERE email=?", (email,)
                ).fetchone()
                if previous and time.time() - previous["created"] < 60:
                    pass  # Avoid repeatedly sending OTPs.
                else:
                    otp = f"{secrets.randbelow(1000000):06d}"
                    db().execute(
                        "INSERT INTO password_resets(email,otp_hash,expires,attempts,created) "
                        "VALUES(?,?,?,0,?) ON CONFLICT(email) DO UPDATE SET "
                        "otp_hash=excluded.otp_hash, expires=excluded.expires, "
                        "attempts=0, created=excluded.created",
                        (email, generate_password_hash(otp), time.time() + 600, time.time())
                    )
                    db().commit()
                    try:
                        send_password_otp(email, otp)
                    except Exception:
                        db().execute("DELETE FROM password_resets WHERE email=?", (email,))
                        db().commit()
                        session.pop("pw_reset_email", None)
                        otp_sent = False
                        notice = "अभी Email नहीं भेज पाए। कृपया बाद में फिर कोशिश करें।"

    return render_template(
        "page.html", page="forgot", error=error, notice=notice, otp_sent=otp_sent
    )


@app.post("/reset-password")
def reset_password():
    email = session.get("pw_reset_email", "")
    otp = request.form.get("otp", "").strip()
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    def show_error(message):
        return render_template(
            "page.html", page="forgot", error=message, otp_sent=True
        )

    if not email:
        return render_template(
            "page.html", page="forgot", error="पहले OTP मंगवाएँ।", otp_sent=False
        ), 400

    if len(new_password) < 8:
        return show_error("नया पासवर्ड कम से कम 8 अक्षर का होना चाहिए।")
    if new_password != confirm_password:
        return show_error("दोनों पासवर्ड एक जैसे नहीं हैं।")

    reset_row = db().execute(
        "SELECT * FROM password_resets WHERE email=?", (email,)
    ).fetchone()

    if (not reset_row or reset_row["expires"] < time.time()
            or reset_row["attempts"] >= 5
            or not otp.isdigit() or len(otp) != 6
            or not check_password_hash(reset_row["otp_hash"], otp)):
        if reset_row and reset_row["expires"] >= time.time() and reset_row["attempts"] < 5:
            db().execute(
                "UPDATE password_resets SET attempts=attempts+1 WHERE email=?", (email,)
            )
            db().commit()
        return show_error("OTP गलत या Expire हो गया है। नया OTP मंगवाएँ।")

    db().execute(
        "UPDATE users SET pw=? WHERE email=? AND banned=0",
        (generate_password_hash(new_password), email)
    )
    db().execute("DELETE FROM password_resets WHERE email=?", (email,))
    db().commit()
    session.pop("pw_reset_email", None)
    return render_template(
        "page.html", page="login", error="पासवर्ड सफलतापूर्वक बदल गया। अब Login करें।"
    )


@app.post("/logout")
def logout():
    session.clear()
    return redirect("/login")


def partner(uid):
    u = me()

    p = db().execute(
        "SELECT * FROM users WHERE id=? AND verified=1 AND banned=0 AND admin=0",
        (uid,)
    ).fetchone()

    if (not u or not u["verified"] or not p or u["id"] == uid
            or db().execute(
                "SELECT 1 FROM blocks WHERE (uid=? AND other=?) OR (uid=? AND other=?)",
                (u["id"], uid, uid, u["id"])
            ).fetchone()):
        abort(403)

    return u, p


def contact_sharing(message):
    message = unicodedata.normalize("NFKC", message).casefold()

    message = "".join(
        str(unicodedata.decimal(c)) if c.isdecimal() else c
        for c in message if unicodedata.category(c) != "Cf"
    )

    if re.search(r"(?:\d[\s().+\-_/]*){7,}", message):
        return True

    if re.search(
        r"whats\s*app|wa\.me|chat\.whatsapp|api\.whatsapp|t\.me/|telegram|"
        r"instagram\.com|facebook\.com|messenger\.com|[\w.+-]+@[\w.-]+\.[a-z]{2,}",
        message
    ):
        return True

    return False


@app.route("/chat/<int:uid>", methods=["GET", "POST"])
def chat(uid):
    u, p = partner(uid)
    warning = None

    if request.method == "POST":
        body = request.form.get("body", "").strip()

        if contact_sharing(body):
            warning = "मोबाइल नंबर या संपर्क लिंक शेयर करना मना है। मैसेज बदलें।"

        elif body and len(body) <= 2000:
            db().execute(
                "INSERT INTO messages(sender,receiver,body) VALUES(?,?,?)",
                (u["id"], uid, body)
            )
            db().commit()
            return redirect("/chat/" + str(uid))

    msgs = db().execute("""
        SELECT * FROM messages
        WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?)
        ORDER BY id DESC LIMIT 100
    """, (u["id"], uid, uid, u["id"])).fetchall()[::-1]

    return render_template(
        "page.html",
        page="chat",
        p=p,
        msgs=msgs,
        warning=warning
    )


@app.post("/block/<int:uid>")
def block(uid):
    u, p = partner(uid)

    db().execute(
        "INSERT INTO blocks VALUES(?,?) ON CONFLICT(uid,other) DO NOTHING",
        (u["id"], uid)
    )
    db().commit()

    return redirect("/")


@app.get("/blocked")
def blocked_users():
    u = me()
    if not u:
        return redirect("/login")

    blocked = db().execute("""
        SELECT users.id, users.name, users.gender
        FROM blocks
        JOIN users ON users.id = blocks.other
        WHERE blocks.uid=? AND users.banned=0
        ORDER BY users.name
    """, (u["id"],)).fetchall()

    return render_template("page.html", page="blocked", blocked=blocked)


@app.post("/unblock/<int:uid>")
def unblock(uid):
    u = me()
    if not u:
        return redirect("/login")

    # Unblocking is always free: no wallet or token deduction is performed.
    db().execute(
        "DELETE FROM blocks WHERE uid=? AND other=?",
        (u["id"], uid)
    )
    db().commit()
    return redirect("/blocked")


@app.post("/report/<int:uid>")
def report(uid):
    u, p = partner(uid)

    reason = request.form.get("reason", "").strip()[:500]

    if reason:
        db().execute(
            "INSERT INTO reports(uid,other,reason) VALUES(?,?,?)",
            (u["id"], uid, reason)
        )
        db().commit()

    return redirect("/")


@app.route("/admin", methods=["GET", "POST"])
def admin():
    u = me()

    if not u or not u["admin"]:
        abort(403)

    if request.method == "POST":
        uid = request.form.get("uid", type=int)
        action = request.form.get("action")

        if action in ("report_ban", "report_dismiss"):
            rid = request.form.get("rid", type=int)

            report_row = db().execute(
                "SELECT other FROM reports WHERE id=? AND status='pending'",
                (rid,)
            ).fetchone()

            if not report_row:
                abort(400)

            if action == "report_ban":
                db().execute(
                    "UPDATE users SET banned=1 WHERE id=? AND admin=0",
                    (report_row["other"],)
                )

            db().execute(
                "UPDATE reports SET status=?, reviewed=CURRENT_TIMESTAMP WHERE id=?",
                ("banned" if action == "report_ban" else "dismissed", rid)
            )

        elif action == "set_gender":
            selected_gender = request.form.get("gender", "")
            if selected_gender not in ("Male", "Female"):
                abort(400, description="कृपया Male या Female चुनें।")
            db().execute(
                "UPDATE users SET gender=?, gender_locked=1 WHERE id=? AND admin=0 AND banned=0",
                (selected_gender, uid)
            )

        elif action == "verify":
            gender_ready = db().execute(
                "SELECT 1 FROM users WHERE id=? AND gender_locked=1 AND gender IN ('Male','Female')",
                (uid,)
            ).fetchone()
            if not gender_ready:
                abort(400, description="पहले Admin द्वारा Male/Female चुनकर Lock करें।")
            pending = db().execute("""
                SELECT 1 FROM selfies
                WHERE uid=? AND status='pending' AND image IS NOT NULL
            """, (uid,)).fetchone()

            if not pending:
                abort(400)

            db().execute("""
                UPDATE users SET verified=1
                WHERE id=? AND admin=0 AND banned=0
                  AND id IN (SELECT uid FROM profile_photos)
            """, (uid,))

            db().execute(
                "UPDATE selfies SET status='approved',image=NULL WHERE uid=?",
                (uid,)
            )

        elif action == "reject":
            db().execute(
                "UPDATE selfies SET status='rejected',image=NULL WHERE uid=?",
                (uid,)
            )

            db().execute(
                "UPDATE users SET verified=0 WHERE id=? AND admin=0",
                (uid,)
            )

        elif action == "adult_verify":
            db().execute(
                "UPDATE users SET adult_verified=1 WHERE id=? AND admin=0 AND verified=1 AND banned=0",
                (uid,)
            )

        elif action == "adult_revoke":
            db().execute(
                "UPDATE users SET adult_verified=0 WHERE id=? AND admin=0",
                (uid,)
            )

        elif action == "ban":
            db().execute(
                "UPDATE users SET banned=1 WHERE id=? AND admin=0",
                (uid,)
            )

        elif action == "unverify":
            db().execute(
                "UPDATE users SET verified=0 WHERE id=? AND admin=0",
                (uid,)
            )

        db().commit()
        return redirect("/admin")

    users = db().execute("""
        SELECT users.*,
               s.status AS selfie_status,
               CASE WHEN p.uid IS NULL THEN 0 ELSE 1 END AS profile_photo
        FROM users
        LEFT JOIN selfies AS s ON users.id=s.uid
        LEFT JOIN profile_photos AS p ON users.id=p.uid
        WHERE users.admin=0
    """).fetchall()

    reports = db().execute("""
        SELECT r.*, u.name AS reporter_name, p.name AS target_name
        FROM reports r
        LEFT JOIN users u ON u.id=r.uid
        LEFT JOIN users p ON p.id=r.other
        ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END, r.id DESC
    """).fetchall()

    return render_template(
        "page.html",
        page="admin",
        users=users,
        reports=reports
    )


# PHOTO UPLOAD: accept JPG, PNG and WEBP; resize large images automatically.
MAX_PHOTO_SIZE = 10 * 1024 * 1024


def read_image_upload(file_storage):
    raw = file_storage.read(MAX_PHOTO_SIZE + 1)

    if not raw:
        abort(400, description="कृपया फोटो चुनें।")

    if len(raw) > MAX_PHOTO_SIZE:
        abort(400, description="फोटो 10 MB से छोटी होनी चाहिए।")

    try:
        # Some very large images trigger a Pillow warning. They are resized
        # after loading; Pillow's hard decompression-bomb limit still applies.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)

            im = Image.open(BytesIO(raw))

            if im.format not in ("JPEG", "PNG", "WEBP"):
                abort(400, description="केवल JPG, JPEG, PNG या WEBP फोटो अपलोड करें।")

            im.load()

            # Apply the orientation saved by mobile camera apps.
            im = ImageOps.exif_transpose(im)

            # Flatten transparent PNG/WEBP onto a white background.
            if im.mode in ("RGBA", "LA") or (
                im.mode == "P" and "transparency" in im.info
            ):
                rgba = im.convert("RGBA")
                background = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                background.alpha_composite(rgba)
                im = background.convert("RGB")
            else:
                im = im.convert("RGB")

            # Resize before storing so large phone-camera dimensions are accepted.
            im.thumbnail((1200, 1200), Image.Resampling.LANCZOS)

            output = BytesIO()
            im.save(output, format="JPEG", quality=85, optimize=True)
            return output.getvalue()

    except (
        UnidentifiedImageError,
        OSError,
        ValueError,
        Image.DecompressionBombError
    ):
        abort(400, description="फोटो सही नहीं है। दूसरी JPG, JPEG, PNG या WEBP फोटो चुनें।")


@app.post("/profile-photo")
def profile_photo_upload():
    u = me()

    if not u or u["admin"] or u["verified"]:
        abort(403)

    photo = request.files.get("profile_photo")

    if not photo or not photo.filename:
        photo = request.files.get("camera_photo")

    if not photo or not photo.filename:
        abort(400, description="Gallery या Camera से फोटो चुनें।")

    image_data = read_image_upload(photo)

    d = db()

    d.execute("""
        INSERT INTO profile_photos(uid,image) VALUES(?,?)
        ON CONFLICT(uid) DO UPDATE SET image=excluded.image, updated=CURRENT_TIMESTAMP
    """, (u["id"], image_data))

    d.execute(
        "UPDATE users SET verified=0 WHERE id=? AND admin=0",
        (u["id"],)
    )

    d.execute("""
        UPDATE selfies SET status='rejected', image=NULL
        WHERE uid=? AND status='approved'
    """, (u["id"],))

    d.commit()

    return redirect("/")


@app.get("/profile-photo/<int:uid>")
def view_profile_photo(uid):
    row = db().execute(
        "SELECT image FROM profile_photos WHERE uid=?",
        (uid,)
    ).fetchone()

    if not row or not row["image"]:
        abort(404)

    viewer = me()

    owner = db().execute(
        "SELECT verified,banned FROM users WHERE id=? AND admin=0",
        (uid,)
    ).fetchone()

    if not owner or owner["banned"] or (
        not owner["verified"] and (not viewer or not viewer["admin"])
    ):
        abort(403)

    return Response(
        row["image"],
        mimetype="image/jpeg",
        headers={"Cache-Control": "no-store"}
    )


@app.get("/admin/profile-photo/<int:uid>")
def admin_profile_photo(uid):
    u = me()

    if not u or not u["admin"]:
        abort(403)

    row = db().execute(
        "SELECT image FROM profile_photos WHERE uid=?",
        (uid,)
    ).fetchone()

    if not row or not row["image"]:
        abort(404)

    return Response(
        row["image"],
        mimetype="image/jpeg",
        headers={"Cache-Control": "no-store"}
    )


@app.post("/selfie")
def selfie_upload():
    u = me()

    if not u or u["admin"] or u["verified"]:
        abort(403)

    if not db().execute(
        "SELECT 1 FROM profile_photos WHERE uid=?",
        (u["id"],)
    ).fetchone():
        abort(400, description="पहले प्रोफाइल फोटो अपलोड करें।")

    if not request.form.get("consent"):
        abort(400, description="सेल्फी भेजने की सहमति आवश्यक है।")

    selfie_file = request.files.get("selfie")

    if not selfie_file or not selfie_file.filename:
        abort(400, description="कृपया मोबाइल Camera से Live Selfie लें।")

    image_data = read_image_upload(selfie_file)

    db().execute("""
        INSERT INTO selfies(uid,image,status) VALUES(?,?,'pending')
        ON CONFLICT(uid) DO UPDATE SET
          image=excluded.image, status='pending', submitted=CURRENT_TIMESTAMP
    """, (u["id"], image_data))

    db().commit()

    return redirect("/")


@app.get("/admin/selfie/<int:uid>")
def view_selfie(uid):
    u = me()

    if not u or not u["admin"]:
        abort(403)

    row = db().execute(
        "SELECT image FROM selfies WHERE uid=? AND status='pending'",
        (uid,)
    ).fetchone()

    if not row or not row["image"]:
        abort(404)

    return Response(
        row["image"],
        mimetype="image/jpeg",
        headers={"Cache-Control": "no-store"}
    )


# Video calls
def call_for(call_id):
    u = me()

    if not u:
        abort(403)

    call_row = db().execute(
        "SELECT * FROM calls WHERE id=?",
        (call_id,)
    ).fetchone()

    if not call_row or u["id"] not in (call_row["caller"], call_row["callee"]):
        abort(404)

    other_id = (
        call_row["callee"] if u["id"] == call_row["caller"]
        else call_row["caller"]
    )

    _, other = partner(other_id)

    if not u["adult_verified"] or not other["adult_verified"]:
        abort(403)

    return u, call_row


def deadline(call_row):
    if call_row["paid_at"]:
        return call_row["paid_at"] + 300

    if call_row["started"]:
        return call_row["started"] + 60

    return None


def call_state(call_row):
    now = time.time()
    end = deadline(call_row)

    if call_row["status"] == "ended":
        return "ended"

    if not call_row["started"] and now > call_row["created"] + 120:
        return "ended"

    if end and now >= end:
        return "payment" if not call_row["paid_at"] else "ended"

    return call_row["status"]


@app.post("/call/invite/<int:uid>")
def invite_call(uid):
    u, p = partner(uid)

    if not u["adult_verified"] or not p["adult_verified"]:
        abort(403)

    call_id = secrets.token_urlsafe(24)

    db().execute(
        "INSERT INTO calls(id,caller,callee,status,created) VALUES(?,?,?,'invited',?)",
        (call_id, u["id"], uid, time.time())
    )

    db().commit()

    return redirect("/call/" + call_id)


@app.get("/call/<call_id>")
def call_page(call_id):
    u, call_row = call_for(call_id)

    return render_template(
        "call.html",
        cid=call_id,
        caller=call_row["caller"] == u["id"],
        other=call_row["callee"] if call_row["caller"] == u["id"] else call_row["caller"]
    )


@app.get("/incoming")
def incoming():
    u = me()

    if not u or not u["verified"] or not u["adult_verified"]:
        abort(403)

    rows = db().execute("""
        SELECT c.id, u.name
        FROM calls c JOIN users u ON u.id=c.caller
        WHERE c.callee=? AND c.status='invited' AND c.created>?
          AND u.banned=0 AND u.verified=1
    """, (u["id"], time.time() - 120)).fetchall()

    return {"calls": [dict(row) for row in rows]}


@app.post("/call/<call_id>/action")
def call_action(call_id):
    u, call_row = call_for(call_id)
    action = request.form.get("action")
    state = call_state(call_row)

    if action == "end":
        settle_earning(call_row)
        db().execute(
            "UPDATE calls SET status='ended' WHERE id=?",
            (call_id,)
        )

    elif action == "accept" and u["id"] == call_row["callee"] and state == "invited":
        db().execute(
            "UPDATE calls SET status='accepted' WHERE id=? AND status='invited'",
            (call_id,)
        )

    elif action == "start" and u["id"] == call_row["caller"] and state == "accepted":
        db().execute(
            "UPDATE calls SET started=? WHERE id=? AND started IS NULL",
            (time.time(), call_id)
        )

    else:
        abort(400)

    db().commit()

    return {"ok": True}


@app.get("/call/<call_id>/state")
def call_status(call_id):
    u, call_row = call_for(call_id)

    settle_earning(call_row)
    state = call_state(call_row)
    after = request.args.get("after", 0, type=int)

    signals = db().execute("""
        SELECT id,payload FROM signals
        WHERE call_id=? AND sender<>? AND id>?
        ORDER BY id LIMIT 100
    """, (call_id, u["id"], after)).fetchall() if state == "accepted" else []

    ice_servers = [{"urls": "stun:stun.l.google.com:19302"}]

    if os.environ.get("TURN_URL"):
        ice_servers.append({
            "urls": os.environ["TURN_URL"],
            "username": os.environ.get("TURN_USERNAME", ""),
            "credential": os.environ.get("TURN_PASSWORD", "")
        })

    end_time = deadline(call_row)

    return {
        "state": state,
        "remaining": max(0, int((end_time or time.time()) - time.time() + 0.999)),
        "paid": bool(call_row["paid_at"]),
        "started": bool(call_row["started"]),
        "signals": [
            {"id": row["id"], "payload": json.loads(row["payload"])}
            for row in signals
        ],
        "ice": ice_servers
    }


@app.post("/call/<call_id>/signal")
def signal(call_id):
    u, call_row = call_for(call_id)

    if call_state(call_row) != "accepted":
        abort(403)

    payload = request.form.get("payload", "")

    if len(payload) > 50000:
        abort(400)

    try:
        obj = json.loads(payload)

        if obj.get("type") not in ("offer", "answer", "ice", "ready"):
            abort(400)

    except (ValueError, AttributeError):
        abort(400)

    db().execute(
        "INSERT INTO signals(call_id,sender,payload) VALUES(?,?,?)",
        (call_id, u["id"], payload)
    )

    db().commit()

    return {"ok": True}


# Razorpay
def razor(path, data=None):
    key = os.environ.get("RAZORPAY_KEY_ID", "")
    secret = os.environ.get("RAZORPAY_KEY_SECRET")

    if not key or not secret:
        abort(503, description="Payment gateway not configured")

    auth = base64.b64encode((key + ":" + secret).encode()).decode()

    req = urllib.request.Request(
        "https://api.razorpay.com/v1/" + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={
            "Authorization": "Basic " + auth,
            "Content-Type": "application/json"
        }
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return json.load(response)

    except (urllib.error.URLError, ValueError):
        abort(502, description="Payment gateway unavailable")


# Wallet
def balance(uid):
    return db().execute(
        "SELECT COALESCE(SUM(delta),0) FROM token_ledger WHERE uid=?",
        (uid,)
    ).fetchone()[0]


@app.get("/wallet")
def wallet():
    u = me()

    if not u or u["admin"]:
        abort(403)

    return render_template("wallet.html", balance=balance(u["id"]))


@app.post("/wallet/order")
def wallet_order():
    u = me()

    if not u or u["admin"] or not u["verified"] or not u["adult_verified"]:
        abort(403)

    result = razor("orders", {
        "amount": 5000,
        "currency": "INR",
        "receipt": secrets.token_hex(12)
    })

    order_id = result["id"]

    db().execute(
        "INSERT INTO wallet_orders(id,uid) VALUES(?,?)",
        (order_id, u["id"])
    )

    db().commit()

    return {
        "order_id": order_id,
        "key": os.environ.get("RAZORPAY_KEY_ID", ""),
        "amount": 5000,
        "currency": "INR"
    }


@app.post("/wallet/confirm")
def wallet_confirm():
    u = me()

    if not u or u["admin"]:
        abort(403)

    order_id = request.form.get("order_id", "")
    payment_id = request.form.get("payment_id", "")
    signature = request.form.get("signature", "")
    secret = os.environ.get("RAZORPAY_KEY_SECRET", "")

    order = db().execute(
        "SELECT * FROM wallet_orders WHERE id=? AND uid=?",
        (order_id, u["id"])
    ).fetchone()

    if not order or not secret or not re.fullmatch(r"pay_[A-Za-z0-9]+", payment_id):
        abort(400)

    expected = hmac.new(
        secret.encode(),
        (order_id + "|" + payment_id).encode(),
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(expected, signature):
        abort(400)

    payment = razor("payments/" + payment_id)

    if (payment.get("order_id") != order_id
            or payment.get("amount") != 5000
            or payment.get("currency") != "INR"
            or payment.get("status") != "captured"):
        return {"error": "Payment not captured; retry confirmation."}, 409

    d = db()

    try:
        changed = d.execute("""
            UPDATE wallet_orders SET credited=1,payment_id=?
            WHERE id=? AND uid=? AND credited=0
        """, (payment_id, order_id, u["id"])).rowcount

        if changed:
            d.execute(
                "INSERT INTO token_ledger(uid,delta,reference) VALUES(?,250,?)",
                (u["id"], "payment:" + payment_id)
            )

        d.commit()

    except psycopg2.IntegrityError:
        d.rollback()
        abort(409)

    return {"ok": True, "balance": balance(u["id"])}


@app.post("/call/<call_id>/spend")
def spend(call_id):
    u, call_row = call_for(call_id)

    if u["id"] != call_row["caller"]:
        abort(403)

    d = db()
    d.execute("BEGIN")
    d.execute("SELECT id FROM users WHERE id=? FOR UPDATE", (u["id"],))

    call_row = d.execute(
        "SELECT * FROM calls WHERE id=?",
        (call_id,)
    ).fetchone()

    if call_row["paid_at"] and call_row["status"] == "accepted":
        d.commit()
        return {"ok": True, "balance": balance(u["id"])}

    if call_state(call_row) != "payment" or time.time() > call_row["started"] + 180:
        d.rollback()
        abort(403)

    if balance(u["id"]) < 50:
        d.rollback()
        return {"error": "No tokens"}, 409

    d.execute(
        "INSERT INTO token_ledger(uid,delta,reference) VALUES(?,-50,?)",
        (u["id"], "call:" + call_id)
    )

    d.execute(
        "UPDATE calls SET paid_at=? WHERE id=?",
        (time.time(), call_id)
    )

    d.commit()

    return {"ok": True, "balance": balance(u["id"])}


# Creator earnings
def settle_earning(call_row):
    if (call_row["paid_at"] and call_row["status"] == "accepted"
            and time.time() >= call_row["paid_at"] + 300):

        db().execute(
            "INSERT INTO earning_ledger(uid,delta,reference) VALUES(?,250,?) ON CONFLICT(reference) DO NOTHING",
            (call_row["callee"], "call:" + call_row["id"])
        )

        db().commit()


def settle_user(uid):
    rows = db().execute("""
        SELECT * FROM calls
        WHERE callee=? AND paid_at IS NOT NULL AND status='accepted' AND paid_at+300<=?
    """, (uid, time.time())).fetchall()

    for call_row in rows:
        settle_earning(call_row)


def earnings(uid):
    return db().execute(
        "SELECT COALESCE(SUM(delta),0) FROM earning_ledger WHERE uid=?",
        (uid,)
    ).fetchone()[0]


@app.get("/earnings")
def earning_page():
    u = me()

    if not u or u["admin"]:
        abort(403)

    settle_user(u["id"])

    rows = db().execute(
        "SELECT * FROM withdrawals WHERE uid=? ORDER BY id DESC",
        (u["id"],)
    ).fetchall()

    return render_template(
        "earnings.html",
        balance=earnings(u["id"]),
        rows=rows
    )


@app.post("/earnings/withdraw")
def withdraw():
    u = me()

    if not u or u["admin"] or not u["verified"] or not u["adult_verified"]:
        abort(403)

    upi = request.form.get("upi_id", "").strip()

    if not re.fullmatch(r"[A-Za-z0-9._-]{2,256}@[A-Za-z][A-Za-z0-9.-]{1,63}", upi):
        abort(400, description="Valid UPI ID required")

    amount = request.form.get("tokens", type=int)

    if not amount or amount < 50 or amount % 50 or amount > 1000000:
        abort(400)

    settle_user(u["id"])

    d = db()
    d.execute("BEGIN")
    d.execute("SELECT id FROM users WHERE id=? FOR UPDATE", (u["id"],))

    if earnings(u["id"]) < amount:
        d.rollback()
        abort(400)

    cur = d.execute(
        "INSERT INTO withdrawals(uid,tokens,upi_id) VALUES(?,?,?) RETURNING id",
        (u["id"], amount, upi)
    )

    d.execute(
        "INSERT INTO earning_ledger(uid,delta,reference) VALUES(?,?,?)",
        (u["id"], -amount, "withdraw:" + str(cur.fetchone()["id"]))
    )

    d.commit()

    return redirect("/earnings")


@app.route("/admin/withdrawals", methods=["GET", "POST"])
def admin_withdrawals():
    u = me()

    if not u or not u["admin"]:
        abort(403)

    if request.method == "POST":
        withdrawal_id = request.form.get("wid", type=int)
        action = request.form.get("action")

        if action not in ("paid", "reject"):
            abort(400)

        d = db()
        d.execute("BEGIN")

        row = d.execute(
            "SELECT * FROM withdrawals WHERE id=? AND status='pending' FOR UPDATE",
            (withdrawal_id,)
        ).fetchone()

        if not row:
            d.rollback()
            abort(400)

        if action == "reject":
            d.execute(
                "INSERT INTO earning_ledger(uid,delta,reference) VALUES(?,?,?)",
                (row["uid"], row["tokens"], "refund:" + str(withdrawal_id))
            )

        d.execute(
            "UPDATE withdrawals SET status=? WHERE id=?",
            ("paid" if action == "paid" else "rejected", withdrawal_id)
        )

        d.commit()

        return redirect("/admin/withdrawals")

    rows = db().execute("""
        SELECT w.*,u.name FROM withdrawals w
        JOIN users u ON u.id=w.uid
        ORDER BY w.id DESC
    """).fetchall()

    return render_template("withdrawals.html", rows=rows)


# -----------------------------------------------------------------------------
# Saathi Live + Gifts (additive module; existing routes and billing are untouched)
# -----------------------------------------------------------------------------
def live_setting(key, default):
    row = db().execute("SELECT value FROM app_settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else str(default)

def live_prices():
    return {
        "private": max(0, int(live_setting("private_live_tokens", 100))),
        "rose": max(1, int(live_setting("gift_rose", 10))),
        "heart": max(1, int(live_setting("gift_heart", 25))),
        "crown": max(1, int(live_setting("gift_crown", 100))),
    }

def live_room(room_id):
    return db().execute("SELECT * FROM live_rooms WHERE id=? AND status='live'", (room_id,)).fetchone()

def live_can_enter(room, uid):
    if not room: return False
    if room["host"] == uid: return True
    if room["visibility"] == "public": return True
    return bool(db().execute("SELECT 1 FROM live_access WHERE room_id=? AND uid=?", (room["id"], uid)).fetchone())

@app.get("/live")
def live_home():
    u = me()
    if not u: return redirect("/login")
    rooms = db().execute("""SELECT r.id,r.host,r.title,r.visibility,r.created,u.name AS host_name
        FROM live_rooms r JOIN users u ON u.id=r.host
        WHERE r.status='live' AND u.banned=0 ORDER BY r.created DESC""").fetchall()
    return render_template("live.html", mode="home", rooms=rooms, prices=live_prices())

@app.post("/live/start")
def live_start():
    u = me()
    if not u or u["admin"] or not u["verified"] or not u["adult_verified"]: abort(403)
    existing = db().execute("SELECT id FROM live_rooms WHERE host=? AND status='live'", (u["id"],)).fetchone()
    if existing: return redirect(f"/live/{existing['id']}")
    title = (request.form.get("title") or "Saathi Live").strip()[:80] or "Saathi Live"
    visibility = request.form.get("visibility", "public")
    if visibility not in ("public", "private"): abort(400)
    cur = db().execute("INSERT INTO live_rooms(host,title,visibility,status,created) VALUES(?,?,?,'live',?) RETURNING id", (u["id"],title,visibility,time.time()))
    rid = cur.fetchone()[0]
    db().commit()
    return redirect(f"/live/{rid}")

@app.get("/live/<int:room_id>")
def live_view(room_id):
    u = me()
    if not u: return redirect("/login")
    room = live_room(room_id)
    if not room: abort(404)
    if not live_can_enter(room, u["id"]):
        return render_template("live.html", mode="locked", room=room, prices=live_prices(), balance=balance(u["id"]))
    host = db().execute("SELECT name FROM users WHERE id=?", (room["host"],)).fetchone()
    return render_template("live.html", mode="room", room=room, host=host, prices=live_prices(), is_host=(room["host"]==u["id"]), session_uid=u["id"], token_balance=balance(u["id"]))

@app.post("/live/<int:room_id>/unlock")
def live_unlock(room_id):
    u = me(); room = live_room(room_id)
    if not u or not room or room["visibility"] != "private" or room["host"] == u["id"]: abort(400)
    price = live_prices()["private"]
    d = db()
    d.execute("SELECT id FROM users WHERE id=? FOR UPDATE", (u["id"],))
    if d.execute("SELECT 1 FROM live_access WHERE room_id=? AND uid=?", (room_id,u["id"])).fetchone(): return redirect(f"/live/{room_id}")
    if balance(u["id"]) < price: abort(400, description="Wallet में पर्याप्त Tokens नहीं हैं।")
    ref = f"private-live:{room_id}:{u['id']}"
    d.execute("INSERT INTO token_ledger(uid,delta,reference) VALUES(?,?,?) ON CONFLICT(reference) DO NOTHING", (u["id"],-price,ref))
    d.execute("INSERT INTO live_access(room_id,uid,purchased) VALUES(?,?,?) ON CONFLICT(room_id,uid) DO NOTHING", (room_id,u["id"],time.time()))
    d.commit()
    return redirect(f"/live/{room_id}")

@app.post("/live/<int:room_id>/end")
def live_end(room_id):
    u=me(); room=live_room(room_id)
    if not u or not room or room["host"] != u["id"]: abort(403)
    db().execute("UPDATE live_rooms SET status='ended',ended=? WHERE id=?", (time.time(),room_id))
    db().commit()
    return redirect("/live")

@app.get("/live/<int:room_id>/state")
def live_state(room_id):
    u=me(); room=live_room(room_id)
    if not u or not live_can_enter(room,u["id"]): abort(403)
    viewers=db().execute("SELECT COUNT(DISTINCT sender) FROM live_signals WHERE room_id=? AND created>? AND sender<>?", (room_id,time.time()-35,room["host"])).fetchone()[0]
    return {"live":True,"viewers":int(viewers or 0),"title":room["title"]}

@app.route("/live/<int:room_id>/signal", methods=["GET","POST"])
def live_signal(room_id):
    u=me(); room=live_room(room_id)
    if not u or not live_can_enter(room,u["id"]): abort(403)
    if request.method == "POST":
        try: target=int(request.form.get("target", "0")); payload=request.form.get("payload", "")
        except ValueError: abort(400)
        if target<=0 or len(payload)>12000: abort(400)
        target_ok = (u["id"] != room["host"] and target == room["host"]) or (u["id"] == room["host"] and target != room["host"])
        if not target_ok: abort(403)
        # A viewer may signal only to host; host may signal only to an authorized active viewer.
        if u["id"] != room["host"] and target != room["host"]: abort(403)
        if u["id"] == room["host"] and not live_can_enter(room,target): abort(403)
        db().execute("INSERT INTO live_signals(room_id,sender,target,payload,created) VALUES(?,?,?,?,?)", (room_id,u["id"],target,payload,time.time()))
        db().commit(); return {"ok":True}
    after=request.args.get("after", "0", type=int)
    rows=db().execute("SELECT id,sender,payload FROM live_signals WHERE room_id=? AND target=? AND id>? ORDER BY id LIMIT 80", (room_id,u["id"],after)).fetchall()
    return {"signals":[{"id":r["id"],"sender":r["sender"],"payload":r["payload"]} for r in rows]}

@app.route("/live/<int:room_id>/chat", methods=["GET", "POST"])
def live_chat(room_id):
    u=me(); room=live_room(room_id)
    if not u or not live_can_enter(room,u["id"]): abort(403)
    d=db()
    if request.method == "POST":
        body=(request.form.get("body") or "").strip()
        if not body or len(body)>240: abort(400)
        d.execute("INSERT INTO live_comments(room_id,uid,body,created) VALUES(?,?,?,?)", (room_id,u["id"],body,time.time()))
        d.commit()
        return {"ok":True}
    after=request.args.get("after", "0", type=int)
    rows=d.execute("""SELECT c.id,c.body,u.name FROM live_comments c JOIN users u ON u.id=c.uid
        WHERE c.room_id=? AND c.id>? ORDER BY c.id ASC LIMIT 60""", (room_id,after)).fetchall()
    return {"comments":[{"id":r["id"],"name":r["name"],"body":r["body"]} for r in rows]}


@app.post("/live/<int:room_id>/gift")
def live_gift(room_id):
    u=me(); room=live_room(room_id)
    if not u or not live_can_enter(room,u["id"]): abort(403)
    if room["host"]==u["id"]: abort(400,description="आप खुद को Gift नहीं भेज सकते।")
    gift=request.form.get("gift", "")
    prices=live_prices()
    if gift not in ("rose","heart","crown"): abort(400)
    amount=prices[gift]; d=db()
    d.execute("SELECT id FROM users WHERE id=? FOR UPDATE", (u["id"],))
    if balance(u["id"]) < amount: abort(400,description="Wallet में पर्याप्त Tokens नहीं हैं।")
    cur=d.execute("INSERT INTO live_gifts(room_id,sender,host,gift,tokens,created) VALUES(?,?,?,?,?,?) RETURNING id", (room_id,u["id"],room["host"],gift,amount,time.time()))
    gift_id=cur.fetchone()[0]
    d.execute("INSERT INTO token_ledger(uid,delta,reference) VALUES(?,?,?)", (u["id"],-amount,f"live-gift:{gift_id}:sender"))
    d.execute("INSERT INTO earning_ledger(uid,delta,reference) VALUES(?,?,?)", (room["host"],amount,f"live-gift:{gift_id}:host"))
    d.commit()
    return {"ok":True,"gift":gift,"tokens":amount,"message":"Gift भेज दिया गया!"}

@app.route("/admin/live-settings", methods=["GET","POST"])
def admin_live_settings():
    u=me()
    if not u or not u["admin"]: abort(403)
    if request.method=="POST":
        vals={"private_live_tokens":request.form.get("private_live_tokens", "100"),"gift_rose":request.form.get("gift_rose", "10"),"gift_heart":request.form.get("gift_heart", "25"),"gift_crown":request.form.get("gift_crown", "100")}
        for key,val in vals.items():
            if not val.isdigit() or int(val)<1 or int(val)>100000: abort(400)
            db().execute("INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", (key,val))
        db().commit()
        return redirect("/admin/live-settings?saved=1")
    return render_template("live.html",mode="settings",prices=live_prices(),saved=(request.args.get("saved")=="1"))

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000))
    )

