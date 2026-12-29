import hmac
import json
import logging
import os
import secrets
import time
import uuid
from collections import defaultdict
from functools import wraps
import mimetypes
from pathlib import Path
from urllib.parse import urlparse

import psycopg
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

load_dotenv()

from db import get_conn, init_database

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ymr_ml_portal")

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

GITHUB_DOWNLOAD_URL = "https://github.com/ymrdrillsosa/Ymr-s-Too-Very-Basic-Machine-Learning-Tool"
ALLOWED_DATASET_EXTS = {"csv", "xlsx", "zip"}
ALLOWED_MODEL_EXTS = {"keras", "h5", "pkl", "joblib", "zip", "json", "txt"}
ALLOWED_IMAGE_EXTS = {"png", "jpg", "jpeg", "webp"}

# Rate limiting: max 5 failed login attempts per IP within 300 seconds
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 300
_failed_logins = defaultdict(list)

app = Flask(__name__)

# Zero hardcoded secrets: read from environment or generate ephemeral runtime key
_env_secret = os.getenv("SECRET_KEY", "").strip()
if not _env_secret:
    logger.warning("SECRET_KEY env var not set; using ephemeral runtime key.")
    _env_secret = secrets.token_hex(32)

app.config["SECRET_KEY"] = _env_secret
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB limit
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
if os.getenv("RENDER", "").lower() == "true":
    app.config["SESSION_COOKIE_SECURE"] = True

_db_bootstrapped = False


def _ensure_db_ready():
    global _db_bootstrapped
    if not _db_bootstrapped and os.getenv("AUTO_INIT_DB", "true").lower() == "true":
        try:
            init_database()
            _db_bootstrapped = True
        except Exception as exc:
            logger.warning("Auto DB init skipped or deferred: %s", exc)


def _get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.before_request
def before_any_request():
    _ensure_db_ready()
    # Enforce CSRF token validation on all state-changing POST requests
    if request.method == "POST":
        sent_token = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
        expected_token = session.get("csrf_token", "")
        if not expected_token or not sent_token or not hmac.compare_digest(sent_token, expected_token):
            logger.warning("CSRF validation failed on %s from %s", request.path, request.remote_addr)
            abort(403)


@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' https: data:; "
        "script-src 'self' 'unsafe-inline'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    return response


@app.context_processor
def inject_globals():
    return {
        "github_download_url": GITHUB_DOWNLOAD_URL,
        "current_user": session.get("user"),
        "current_admin": session.get("admin"),
        "csrf_token": _get_csrf_token(),
    }


@app.template_filter("mask_email")
def mask_email_filter(email: str) -> str:
    """Masks PII email addresses (e.g., yusuf@example.com -> y***@example.com)."""
    if not email or "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    prefix = local[:2] if len(local) > 2 else local[:1]
    return f"{prefix}***@{domain}"


# ---------------------------------------------------------------------------
# Graceful Degradation & Global Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(psycopg.Error)
def handle_db_error(exc):
    logger.exception("PostgreSQL error handled gracefully: %s", exc)
    return (
        render_template(
            "error.html",
            code=503,
            title="Database Temporarily Unavailable",
            message=(
                "We could not complete your request because the database connection failed or a query error occurred. "
                "Your transaction was safely rolled back and the incident has been logged."
            ),
        ),
        503,
    )


@app.errorhandler(400)
def handle_400(exc):
    logger.warning("400 Bad Request on %s: %s", request.path, exc)
    return (
        render_template(
            "error.html",
            code=400,
            title="Invalid Request",
            message="The submitted input could not be processed. Please check your form fields and try again.",
        ),
        400,
    )


@app.errorhandler(403)
def handle_403(exc):
    logger.warning("403 Forbidden on %s", request.path)
    return (
        render_template(
            "error.html",
            code=403,
            title="Access Denied (403)",
            message="You do not have permission for this action, or your security (CSRF) token expired. Please refresh and try again.",
        ),
        403,
    )


@app.errorhandler(404)
def handle_404(exc):
    return (
        render_template(
            "error.html",
            code=404,
            title="Page Not Found",
            message="The page or record you requested does not exist or was removed.",
        ),
        404,
    )


@app.errorhandler(413)
def handle_413(exc):
    return (
        render_template(
            "error.html",
            code=413,
            title="File Too Large",
            message="Uploaded files must be 50 MB or smaller. For larger datasets, paste an external cloud download URL.",
        ),
        413,
    )


@app.errorhandler(429)
def handle_429(exc):
    return (
        render_template(
            "error.html",
            code=429,
            title="Too Many Attempts",
            message="Too many failed login attempts detected from your address. Please wait a few minutes before trying again.",
        ),
        429,
    )


@app.errorhandler(Exception)
def handle_unexpected_error(exc):
    logger.exception("Unhandled exception caught cleanly on %s: %s", request.path, exc)
    return (
        render_template(
            "error.html",
            code=500,
            title="Something Went Wrong",
            message="An unexpected server error occurred. The error has been logged and no partial data was saved.",
        ),
        500,
    )


# ---------------------------------------------------------------------------
# Auth Decorators & Security Helpers
# ---------------------------------------------------------------------------
def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            flash("Superadmin authentication required.", "warning")
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)

    return wrapper


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    return (forwarded.split(",")[0].strip() if forwarded else request.remote_addr) or "unknown"


def _is_rate_limited(bucket: str) -> bool:
    key = f"{bucket}:{_client_ip()}"
    now = time.time()
    recent = [t for t in _failed_logins[key] if now - t < LOGIN_WINDOW_SECONDS]
    _failed_logins[key] = recent
    return len(recent) >= LOGIN_MAX_ATTEMPTS


def _record_failed_login(bucket: str) -> None:
    key = f"{bucket}:{_client_ip()}"
    _failed_logins[key].append(time.time())


def _clear_failed_logins(bucket: str) -> None:
    _failed_logins.pop(f"{bucket}:{_client_ip()}", None)


def _is_safe_http_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def _ext(filename: str) -> str:
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def _save_upload(file_storage, allowed_exts):
    if not file_storage or not file_storage.filename:
        return None, None
    ext = _ext(file_storage.filename)
    if ext not in allowed_exts:
        return None, f"Unsupported file format '.{ext}'. Allowed: {', '.join(sorted(allowed_exts))}."
    safe_name = secure_filename(file_storage.filename)
    unique_name = f"{uuid.uuid4().hex[:10]}_{safe_name}"
    dest = UPLOAD_DIR / unique_name
    file_storage.save(dest)
    size_kb = max(1, int(dest.stat().st_size / 1024))
    return (f"/uploads/{unique_name}", size_kb), None


MAX_DB_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB persistent storage limit in Neon


def _read_upload_bytes(file_storage, allowed_exts):
    if not file_storage or not file_storage.filename:
        return None, None
    ext = _ext(file_storage.filename)
    if ext not in allowed_exts:
        return None, f"Unsupported file format '.{ext}'. Allowed: {', '.join(sorted(allowed_exts))}."
    data = file_storage.read()
    if not data:
        return None, "Uploaded file is empty."
    if len(data) > MAX_DB_UPLOAD_BYTES:
        return None, "Direct uploads are limited to 15 MB. For larger files, paste an external download URL."
    safe_name = secure_filename(file_storage.filename) or f"file.{ext}"
    size_kb = max(1, len(data) // 1024)
    return (safe_name, data, size_kb), None


def _parse_kv_json(keys, values):
    result = {}
    for k, v in zip(keys, values):
        k = (k or "").strip()[:60]
        v = (v or "").strip()[:120]
        if not k:
            continue
        try:
            num = float(v)
            result[k] = int(num) if num.is_integer() and "." not in v else num
        except ValueError:
            result[k] = v
    return result or None


# ---------------------------------------------------------------------------
# Public Pages: Home, Info Panel, ML Basics
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM users")
            user_count = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) AS c FROM datasets WHERE is_public = TRUE")
            dataset_count = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) AS c FROM projects WHERE is_public = TRUE")
            project_count = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) AS c FROM comments")
            comment_count = cur.fetchone()["c"]

            cur.execute(
                """
                SELECT p.*, u.username AS author_name, t.name AS tag_name, d.name AS dataset_name,
                       (SELECT COUNT(*) FROM comments c WHERE c.project_id = p.id) AS comment_count
                FROM projects p
                JOIN users u ON u.id = p.user_id
                LEFT JOIN tags t ON t.id = p.tag_id
                LEFT JOIN datasets d ON d.id = p.dataset_id
                WHERE p.is_public = TRUE
                ORDER BY p.created_at DESC
                LIMIT 6
                """
            )
            recent_projects = cur.fetchall()

            cur.execute(
                """
                SELECT d.*, u.username AS author_name
                FROM datasets d
                JOIN users u ON u.id = d.user_id
                WHERE d.is_public = TRUE
                ORDER BY d.created_at DESC
                LIMIT 4
                """
            )
            recent_datasets = cur.fetchall()

    stats = {
        "users": user_count,
        "datasets": dataset_count,
        "projects": project_count,
        "comments": comment_count,
    }
    return render_template(
        "index.html",
        stats=stats,
        recent_projects=recent_projects,
        recent_datasets=recent_datasets,
    )


@app.route("/how-to-use")
def how_to_use():
    return render_template("how_to_use.html")


@app.route("/ml-basics")
def ml_basics():
    return render_template("ml_basics.html")


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename, as_attachment=_ext(filename) not in ALLOWED_IMAGE_EXTS)


# ---------------------------------------------------------------------------
# User Authentication & Profile
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        bio = request.form.get("bio", "").strip()[:400] or None

        if len(username) < 3 or len(username) > 50 or len(password) < 6 or "@" not in email:
            flash("Username (3–50 chars), valid email, and password (min 6 chars) are required.", "danger")
            return render_template("auth_register.html")

        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO users (username, email, password_hash, bio, role)
                        VALUES (%s, %s, %s, %s, 'user')
                        RETURNING id, username, email, role
                        """,
                        (username, email, generate_password_hash(password), bio),
                    )
                    user = cur.fetchone()
            session["user"] = dict(user)
            flash(f"Welcome, {user['username']}! Your account is ready.", "success")
            return redirect(url_for("index"))
        except psycopg.errors.UniqueViolation:
            flash("That username or email is already registered.", "danger")

    return render_template("auth_register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if _is_rate_limited("user_login"):
            logger.warning("Rate limit exceeded on /login for IP %s", _client_ip())
            abort(429)

        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, password_hash, role
                    FROM users
                    WHERE username = %s OR LOWER(email) = LOWER(%s)
                    """,
                    (identifier, identifier),
                )
                user = cur.fetchone()

        if user and check_password_hash(user["password_hash"], password):
            _clear_failed_logins("user_login")
            session["user"] = {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "role": user["role"],
            }
            flash(f"Logged in as {user['username']}.", "success")
            next_url = request.args.get("next", "")
            # Prevent open-redirect attacks: only allow relative internal paths
            if not next_url.startswith("/") or next_url.startswith("//"):
                next_url = url_for("index")
            return redirect(next_url)

        _record_failed_login("user_login")
        flash("Invalid username/email or password.", "danger")

    return render_template("auth_login.html")


@app.route("/logout")
def logout():
    session.pop("user", None)
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/profile")
@login_required
def profile():
    uid = session["user"]["id"]
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, username, email, bio, created_at FROM users WHERE id = %s", (uid,))
            user_info = cur.fetchone()
            cur.execute(
                """
                SELECT p.*, t.name AS tag_name, d.name AS dataset_name
                FROM projects p
                LEFT JOIN tags t ON t.id = p.tag_id
                LEFT JOIN datasets d ON d.id = p.dataset_id
                WHERE p.user_id = %s
                ORDER BY p.created_at DESC
                """,
                (uid,),
            )
            my_projects = cur.fetchall()
            cur.execute(
                "SELECT * FROM datasets WHERE user_id = %s ORDER BY created_at DESC",
                (uid,),
            )
            my_datasets = cur.fetchall()
    return render_template(
        "profile.html",
        user_info=user_info,
        my_projects=my_projects,
        my_datasets=my_datasets,
    )


# ---------------------------------------------------------------------------
# Datasets CRUD
# ---------------------------------------------------------------------------
@app.route("/datasets")
def datasets():
    q = request.args.get("q", "").strip()[:100]
    data_type = request.args.get("data_type", "").strip()
    file_format = request.args.get("file_format", "").strip()

    conditions = ["d.is_public = TRUE"]
    params = []

    if q:
        conditions.append("(d.name ILIKE %s OR COALESCE(d.description, '') ILIKE %s)")
        params.extend([f"%{q}%", f"%{q}%"])
    if data_type in ("tabular", "image"):
        conditions.append("d.data_type = %s")
        params.append(data_type)
    if file_format in ("csv", "xlsx", "zip"):
        conditions.append("d.file_format = %s")
        params.append(file_format)

    where_sql = " AND ".join(conditions)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT d.*, u.username AS author_name,
                       (SELECT COUNT(*) FROM projects p WHERE p.dataset_id = d.id) AS project_count
                FROM datasets d
                JOIN users u ON u.id = d.user_id
                WHERE {where_sql}
                ORDER BY d.created_at DESC
                """,
                params,
            )
            dataset_list = cur.fetchall()

    return render_template(
        "datasets.html",
        datasets=dataset_list,
        q=q,
        data_type=data_type,
        file_format=file_format,
    )


@app.route("/datasets/new", methods=["GET", "POST"])
@login_required
def dataset_new():
    if request.method == "POST":
        name = request.form.get("name", "").strip()[:120]
        description = request.form.get("description", "").strip()[:1500] or None
        file_format = request.form.get("file_format", "csv").strip().lower()
        data_type = request.form.get("data_type", "tabular").strip().lower()
        external_url = request.form.get("file_url", "").strip()
        is_public = request.form.get("is_public") == "on"

        if not name:
            flash("Dataset name is required.", "danger")
            return render_template("dataset_new.html")

        file_path = None
        file_name = None
        file_data = None
        file_size_kb = None

        uploaded = request.files.get("dataset_file")
        if uploaded and uploaded.filename:
            saved, err = _read_upload_bytes(uploaded, ALLOWED_DATASET_EXTS)
            if err:
                flash(err, "danger")
                return render_template("dataset_new.html")
            file_name, file_data, file_size_kb = saved
            file_format = _ext(file_name)
            file_path = "db://stored"
        elif external_url:
            if not _is_safe_http_url(external_url):
                flash("External URL must be a valid http:// or https:// address.", "danger")
                return render_template("dataset_new.html")
            file_path = external_url[:500]
            raw_size = request.form.get("file_size_kb", "").strip()
            file_size_kb = int(raw_size) if raw_size.isdigit() else None
        else:
            flash("Upload a .csv/.xlsx/.zip file or provide a download URL.", "danger")
            return render_template("dataset_new.html")

        if file_format not in ALLOWED_DATASET_EXTS:
            file_format = "csv"
        if data_type not in ("tabular", "image"):
            data_type = "tabular"

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO datasets (user_id, name, description, file_format, data_type, file_path, file_name, file_data, file_size_kb, is_public)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        session["user"]["id"],
                        name,
                        description,
                        file_format,
                        data_type,
                        file_path,
                        file_name,
                        file_data,
                        file_size_kb,
                        is_public,
                    ),
                )
                ds_id = cur.fetchone()["id"]
                if file_data is not None:
                    cur.execute(
                        "UPDATE datasets SET file_path = %s WHERE id = %s",
                        (url_for("dataset_download", dataset_id=ds_id), ds_id),
                    )
        flash("Dataset published successfully.", "success")
        return redirect(url_for("datasets"))

    return render_template("dataset_new.html")


@app.route("/datasets/<int:dataset_id>/download")
def dataset_download(dataset_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, user_id, name, file_format, file_path, file_name, file_data, is_public FROM datasets WHERE id = %s",
                (dataset_id,),
            )
            ds = cur.fetchone()
    if not ds:
        abort(404)
    is_owner = session.get("user") and session["user"]["id"] == ds["user_id"]
    is_admin = bool(session.get("admin"))
    if not ds["is_public"] and not is_owner and not is_admin:
        abort(403)

    if ds["file_data"] is not None:
        fname = ds["file_name"] or f"{secure_filename(ds['name']) or 'dataset'}.{ds['file_format']}"
        mime = mimetypes.guess_type(fname)[0] or "application/octet-stream"
        return Response(
            bytes(ds["file_data"]),
            mimetype=mime,
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    fpath = ds["file_path"] or ""
    if fpath.startswith("http://") or fpath.startswith("https://"):
        return redirect(fpath)
    if fpath.startswith("/uploads/"):
        local_name = fpath[len("/uploads/"):]
        if (UPLOAD_DIR / local_name).is_file():
            return send_from_directory(UPLOAD_DIR, local_name, as_attachment=True)

    flash(
        "This older dataset file was cleared during a Render restart. Please re-upload it — new uploads are now saved permanently in Neon.",
        "warning",
    )
    return redirect(url_for("datasets"))


@app.route("/datasets/<int:dataset_id>/edit", methods=["GET", "POST"])
@login_required
def dataset_edit(dataset_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM datasets WHERE id = %s", (dataset_id,))
            ds = cur.fetchone()
    if not ds:
        abort(404)
    is_owner = ds["user_id"] == session["user"]["id"]
    is_admin = bool(session.get("admin"))
    if not is_owner and not is_admin:
        abort(403)

    if request.method == "POST":
        name = request.form.get("name", "").strip()[:120]
        description = request.form.get("description", "").strip()[:1500] or None
        file_format = request.form.get("file_format", ds["file_format"]).strip().lower()
        data_type = request.form.get("data_type", ds["data_type"]).strip().lower()
        external_url = request.form.get("file_url", "").strip()
        is_public = request.form.get("is_public") == "on"

        if not name:
            flash("Dataset name is required.", "danger")
            return render_template("dataset_edit.html", dataset=ds)

        if file_format not in ALLOWED_DATASET_EXTS:
            file_format = ds["file_format"]
        if data_type not in ("tabular", "image"):
            data_type = ds["data_type"]

        file_path = ds["file_path"]
        file_name = ds["file_name"]
        file_data = ds["file_data"]
        file_size_kb = ds["file_size_kb"]

        uploaded = request.files.get("dataset_file")
        if uploaded and uploaded.filename:
            saved, err = _read_upload_bytes(uploaded, ALLOWED_DATASET_EXTS)
            if err:
                flash(err, "danger")
                return render_template("dataset_edit.html", dataset=ds)
            file_name, file_data, file_size_kb = saved
            file_format = _ext(file_name)
            file_path = url_for("dataset_download", dataset_id=dataset_id)
        elif external_url and external_url != ds["file_path"]:
            if not _is_safe_http_url(external_url):
                flash("External URL must be a valid http:// or https:// address.", "danger")
                return render_template("dataset_edit.html", dataset=ds)
            file_path = external_url[:500]
            file_name = None
            file_data = None
            raw_size = request.form.get("file_size_kb", "").strip()
            file_size_kb = int(raw_size) if raw_size.isdigit() else file_size_kb
        else:
            raw_size = request.form.get("file_size_kb", "").strip()
            if raw_size.isdigit():
                file_size_kb = int(raw_size)

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE datasets
                    SET name = %s, description = %s, file_format = %s, data_type = %s,
                        file_path = %s, file_name = %s, file_data = %s,
                        file_size_kb = %s, is_public = %s
                    WHERE id = %s
                    """,
                    (
                        name,
                        description,
                        file_format,
                        data_type,
                        file_path,
                        file_name,
                        file_data,
                        file_size_kb,
                        is_public,
                        dataset_id,
                    ),
                )
        flash("Dataset updated successfully.", "success")
        return redirect(url_for("profile"))

    return render_template("dataset_edit.html", dataset=ds)


@app.route("/datasets/<int:dataset_id>/delete", methods=["POST"])
@login_required
def dataset_delete(dataset_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id FROM datasets WHERE id = %s", (dataset_id,))
            row = cur.fetchone()
            if not row:
                abort(404)
            if row["user_id"] != session["user"]["id"]:
                abort(403)
            cur.execute("DELETE FROM datasets WHERE id = %s", (dataset_id,))
    flash("Dataset deleted.", "info")
    return redirect(url_for("profile"))


# ---------------------------------------------------------------------------
# Projects & Comments CRUD
# ---------------------------------------------------------------------------
@app.route("/projects")
def projects():
    q = request.args.get("q", "").strip()[:100]
    tag_id = request.args.get("tag_id", "").strip()
    model_type = request.args.get("model_type", "").strip()

    conditions = ["p.is_public = TRUE"]
    params = []

    if q:
        conditions.append(
            "(p.title ILIKE %s OR p.algorithm ILIKE %s OR COALESCE(p.description, '') ILIKE %s)"
        )
        params.extend([f"%{q}%", f"%{q}%", f"%{q}%"])
    if tag_id.isdigit():
        conditions.append("p.tag_id = %s")
        params.append(int(tag_id))
    if model_type in ("classic_ml", "neural_network"):
        conditions.append("p.model_type = %s")
        params.append(model_type)

    where_sql = " AND ".join(conditions)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM tags ORDER BY name ASC")
            tags = cur.fetchall()
            cur.execute(
                f"""
                SELECT p.*, u.username AS author_name, t.name AS tag_name, d.name AS dataset_name,
                       (SELECT COUNT(*) FROM comments c WHERE c.project_id = p.id) AS comment_count
                FROM projects p
                JOIN users u ON u.id = p.user_id
                LEFT JOIN tags t ON t.id = p.tag_id
                LEFT JOIN datasets d ON d.id = p.dataset_id
                WHERE {where_sql}
                ORDER BY p.created_at DESC
                """,
                params,
            )
            project_list = cur.fetchall()

    return render_template(
        "projects.html",
        projects=project_list,
        tags=tags,
        q=q,
        tag_id=tag_id,
        model_type=model_type,
    )


@app.route("/projects/new", methods=["GET", "POST"])
@login_required
def project_new():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM tags ORDER BY name ASC")
            tags = cur.fetchall()
            cur.execute(
                """
                SELECT id, name, file_format, data_type
                FROM datasets
                WHERE is_public = TRUE OR user_id = %s
                ORDER BY created_at DESC
                """,
                (session["user"]["id"],),
            )
            dataset_options = cur.fetchall()

    if request.method == "POST":
        title = request.form.get("title", "").strip()[:150]
        description = request.form.get("description", "").strip()[:2000] or None
        model_type = request.form.get("model_type", "classic_ml").strip()
        algorithm = request.form.get("algorithm", "").strip()[:80]
        raw_dataset_id = request.form.get("dataset_id", "").strip()
        raw_tag_id = request.form.get("tag_id", "").strip()
        is_public = request.form.get("is_public") == "on"

        if not title or not algorithm:
            flash("Project title and algorithm/architecture name are required.", "danger")
            return render_template("project_new.html", tags=tags, datasets=dataset_options)

        dataset_id = int(raw_dataset_id) if raw_dataset_id.isdigit() else None
        tag_id = int(raw_tag_id) if raw_tag_id.isdigit() else None
        if model_type not in ("classic_ml", "neural_network"):
            model_type = "classic_ml"

        # Model file or validated http(s) URL
        model_file_path = request.form.get("model_file_url", "").strip() or None
        model_file_name = None
        model_file_data = None
        if model_file_path and not _is_safe_http_url(model_file_path):
            flash("Model URL must be a valid http:// or https:// address.", "danger")
            return render_template("project_new.html", tags=tags, datasets=dataset_options)
        model_upload = request.files.get("model_file")
        if model_upload and model_upload.filename:
            saved, err = _read_upload_bytes(model_upload, ALLOWED_MODEL_EXTS)
            if err:
                flash(err, "danger")
                return render_template("project_new.html", tags=tags, datasets=dataset_options)
            model_file_name, model_file_data, _ = saved
            model_file_path = "db://stored"

        # Plot image or validated http(s) URL
        plot_image_path = request.form.get("plot_image_url", "").strip() or None
        plot_image_name = None
        plot_image_data = None
        if plot_image_path and not _is_safe_http_url(plot_image_path):
            flash("Plot image URL must be a valid http:// or https:// address.", "danger")
            return render_template("project_new.html", tags=tags, datasets=dataset_options)
        plot_upload = request.files.get("plot_image")
        if plot_upload and plot_upload.filename:
            saved, err = _read_upload_bytes(plot_upload, ALLOWED_IMAGE_EXTS)
            if err:
                flash(err, "danger")
                return render_template("project_new.html", tags=tags, datasets=dataset_options)
            plot_image_name, plot_image_data, _ = saved
            plot_image_path = "db://stored"

        metrics_dict = _parse_kv_json(
            request.form.getlist("metric_key[]"),
            request.form.getlist("metric_val[]"),
        )
        hyper_dict = _parse_kv_json(
            request.form.getlist("param_key[]"),
            request.form.getlist("param_val[]"),
        )

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO projects (
                        user_id, dataset_id, tag_id, title, description, model_type,
                        algorithm, model_file_path, model_file_name, model_file_data,
                        metrics_json, hyperparameters_json,
                        plot_image_path, plot_image_name, plot_image_data, is_public
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        session["user"]["id"],
                        dataset_id,
                        tag_id,
                        title,
                        description,
                        model_type,
                        algorithm,
                        model_file_path[:500] if model_file_path else None,
                        model_file_name,
                        model_file_data,
                        json.dumps(metrics_dict) if metrics_dict else None,
                        json.dumps(hyper_dict) if hyper_dict else None,
                        plot_image_path[:500] if plot_image_path else None,
                        plot_image_name,
                        plot_image_data,
                        is_public,
                    ),
                )
                new_id = cur.fetchone()["id"]
                if model_file_data is not None:
                    cur.execute(
                        "UPDATE projects SET model_file_path = %s WHERE id = %s",
                        (url_for("project_download_model", project_id=new_id), new_id),
                    )
                if plot_image_data is not None:
                    cur.execute(
                        "UPDATE projects SET plot_image_path = %s WHERE id = %s",
                        (url_for("project_plot_image", project_id=new_id), new_id),
                    )

        flash("Project published!", "success")
        return redirect(url_for("project_detail", project_id=new_id))

    return render_template("project_new.html", tags=tags, datasets=dataset_options)


@app.route("/projects/<int:project_id>")
def project_detail(project_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT p.*, u.username AS author_name, u.bio AS author_bio,
                       t.name AS tag_name, d.name AS dataset_name,
                       d.file_format AS dataset_format, d.file_path AS dataset_path
                FROM projects p
                JOIN users u ON u.id = p.user_id
                LEFT JOIN tags t ON t.id = p.tag_id
                LEFT JOIN datasets d ON d.id = p.dataset_id
                WHERE p.id = %s
                """,
                (project_id,),
            )
            project = cur.fetchone()
            if not project:
                abort(404)

            is_owner = session.get("user") and session["user"]["id"] == project["user_id"]
            is_admin = bool(session.get("admin"))
            if not project["is_public"] and not is_owner and not is_admin:
                abort(403)

            cur.execute(
                """
                SELECT c.*, u.username AS author_name
                FROM comments c
                JOIN users u ON u.id = c.user_id
                WHERE c.project_id = %s
                ORDER BY c.created_at DESC
                """,
                (project_id,),
            )
            comments = cur.fetchall()

    return render_template("project_detail.html", project=project, comments=comments)


@app.route("/projects/<int:project_id>/comments", methods=["POST"])
@login_required
def add_comment(project_id):
    content = request.form.get("content", "").strip()[:1000]
    if not content:
        flash("Comment cannot be empty.", "warning")
        return redirect(url_for("project_detail", project_id=project_id))

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO comments (user_id, project_id, content) VALUES (%s, %s, %s)",
                (session["user"]["id"], project_id, content),
            )
    flash("Comment posted.", "success")
    return redirect(url_for("project_detail", project_id=project_id))


@app.route("/projects/<int:project_id>/download-model")
def project_download_model(project_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, user_id, title, model_file_path, model_file_name, model_file_data, is_public FROM projects WHERE id = %s",
                (project_id,),
            )
            proj = cur.fetchone()
    if not proj:
        abort(404)
    is_owner = session.get("user") and session["user"]["id"] == proj["user_id"]
    is_admin = bool(session.get("admin"))
    if not proj["is_public"] and not is_owner and not is_admin:
        abort(403)
    if proj["model_file_data"] is not None:
        fname = proj["model_file_name"] or f"model_{project_id}.keras"
        mime = mimetypes.guess_type(fname)[0] or "application/octet-stream"
        return Response(
            bytes(proj["model_file_data"]),
            mimetype=mime,
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )
    fpath = proj["model_file_path"] or ""
    if fpath.startswith("http://") or fpath.startswith("https://"):
        return redirect(fpath)
    if fpath.startswith("/uploads/") and (UPLOAD_DIR / fpath[len("/uploads/"):]).is_file():
        return send_from_directory(UPLOAD_DIR, fpath[len("/uploads/"):], as_attachment=True)
    flash("Model file is unavailable (cleared on restart). Please re-upload it.", "warning")
    return redirect(url_for("project_detail", project_id=project_id))


@app.route("/projects/<int:project_id>/plot")
def project_plot_image(project_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, user_id, plot_image_path, plot_image_name, plot_image_data, is_public FROM projects WHERE id = %s",
                (project_id,),
            )
            proj = cur.fetchone()
    if not proj:
        abort(404)
    is_owner = session.get("user") and session["user"]["id"] == proj["user_id"]
    is_admin = bool(session.get("admin"))
    if not proj["is_public"] and not is_owner and not is_admin:
        abort(403)
    if proj["plot_image_data"] is not None:
        fname = proj["plot_image_name"] or "plot.png"
        mime = mimetypes.guess_type(fname)[0] or "image/png"
        return Response(bytes(proj["plot_image_data"]), mimetype=mime)
    fpath = proj["plot_image_path"] or ""
    if fpath.startswith("http://") or fpath.startswith("https://"):
        return redirect(fpath)
    if fpath.startswith("/uploads/") and (UPLOAD_DIR / fpath[len("/uploads/"):]).is_file():
        return send_from_directory(UPLOAD_DIR, fpath[len("/uploads/"):])
    abort(404)


@app.route("/projects/<int:project_id>/edit", methods=["GET", "POST"])
@login_required
def project_edit(project_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM projects WHERE id = %s", (project_id,))
            proj = cur.fetchone()
            if not proj:
                abort(404)
            is_owner = proj["user_id"] == session["user"]["id"]
            is_admin = bool(session.get("admin"))
            if not is_owner and not is_admin:
                abort(403)
            cur.execute("SELECT * FROM tags ORDER BY name ASC")
            tags = cur.fetchall()
            cur.execute(
                """
                SELECT id, name, file_format, data_type
                FROM datasets
                WHERE is_public = TRUE OR user_id = %s
                ORDER BY created_at DESC
                """,
                (session["user"]["id"],),
            )
            dataset_options = cur.fetchall()

    if request.method == "POST":
        title = request.form.get("title", "").strip()[:150]
        description = request.form.get("description", "").strip()[:2000] or None
        model_type = request.form.get("model_type", proj["model_type"]).strip()
        algorithm = request.form.get("algorithm", "").strip()[:80]
        raw_dataset_id = request.form.get("dataset_id", "").strip()
        raw_tag_id = request.form.get("tag_id", "").strip()
        is_public = request.form.get("is_public") == "on"

        if not title or not algorithm:
            flash("Project title and algorithm/architecture name are required.", "danger")
            return render_template("project_edit.html", project=proj, tags=tags, datasets=dataset_options)

        dataset_id = int(raw_dataset_id) if raw_dataset_id.isdigit() else None
        tag_id = int(raw_tag_id) if raw_tag_id.isdigit() else None
        if model_type not in ("classic_ml", "neural_network"):
            model_type = proj["model_type"]

        model_file_path = proj["model_file_path"]
        model_file_name = proj["model_file_name"]
        model_file_data = proj["model_file_data"]
        model_url = request.form.get("model_file_url", "").strip()
        model_upload = request.files.get("model_file")
        if model_upload and model_upload.filename:
            saved, err = _read_upload_bytes(model_upload, ALLOWED_MODEL_EXTS)
            if err:
                flash(err, "danger")
                return render_template("project_edit.html", project=proj, tags=tags, datasets=dataset_options)
            model_file_name, model_file_data, _ = saved
            model_file_path = url_for("project_download_model", project_id=project_id)
        elif model_url and model_url != (proj["model_file_path"] or ""):
            if not _is_safe_http_url(model_url):
                flash("Model URL must be a valid http:// or https:// address.", "danger")
                return render_template("project_edit.html", project=proj, tags=tags, datasets=dataset_options)
            model_file_path = model_url[:500]
            model_file_name = None
            model_file_data = None

        plot_image_path = proj["plot_image_path"]
        plot_image_name = proj["plot_image_name"]
        plot_image_data = proj["plot_image_data"]
        plot_url = request.form.get("plot_image_url", "").strip()
        plot_upload = request.files.get("plot_image")
        if plot_upload and plot_upload.filename:
            saved, err = _read_upload_bytes(plot_upload, ALLOWED_IMAGE_EXTS)
            if err:
                flash(err, "danger")
                return render_template("project_edit.html", project=proj, tags=tags, datasets=dataset_options)
            plot_image_name, plot_image_data, _ = saved
            plot_image_path = url_for("project_plot_image", project_id=project_id)
        elif plot_url and plot_url != (proj["plot_image_path"] or ""):
            if not _is_safe_http_url(plot_url):
                flash("Plot image URL must be a valid http:// or https:// address.", "danger")
                return render_template("project_edit.html", project=proj, tags=tags, datasets=dataset_options)
            plot_image_path = plot_url[:500]
            plot_image_name = None
            plot_image_data = None

        metrics_dict = _parse_kv_json(
            request.form.getlist("metric_key[]"),
            request.form.getlist("metric_val[]"),
        )
        hyper_dict = _parse_kv_json(
            request.form.getlist("param_key[]"),
            request.form.getlist("param_val[]"),
        )

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE projects
                    SET dataset_id = %s, tag_id = %s, title = %s, description = %s,
                        model_type = %s, algorithm = %s,
                        model_file_path = %s, model_file_name = %s, model_file_data = %s,
                        metrics_json = %s::jsonb, hyperparameters_json = %s::jsonb,
                        plot_image_path = %s, plot_image_name = %s, plot_image_data = %s,
                        is_public = %s
                    WHERE id = %s
                    """,
                    (
                        dataset_id,
                        tag_id,
                        title,
                        description,
                        model_type,
                        algorithm,
                        model_file_path,
                        model_file_name,
                        model_file_data,
                        json.dumps(metrics_dict) if metrics_dict else None,
                        json.dumps(hyper_dict) if hyper_dict else None,
                        plot_image_path,
                        plot_image_name,
                        plot_image_data,
                        is_public,
                        project_id,
                    ),
                )
        flash("Project updated successfully.", "success")
        return redirect(url_for("project_detail", project_id=project_id))

    return render_template("project_edit.html", project=proj, tags=tags, datasets=dataset_options)


@app.route("/projects/<int:project_id>/delete", methods=["POST"])
@login_required
def project_delete(project_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id FROM projects WHERE id = %s", (project_id,))
            row = cur.fetchone()
            if not row:
                abort(404)
            if row["user_id"] != session["user"]["id"]:
                abort(403)
            cur.execute("DELETE FROM projects WHERE id = %s", (project_id,))
    flash("Project deleted.", "info")
    return redirect(url_for("profile"))


# ---------------------------------------------------------------------------
# Dedicated Admin (Superuser) Panel — backed by `admins` table
# ---------------------------------------------------------------------------
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("admin"):
        return redirect(url_for("admin_dashboard"))

    if request.method == "POST":
        if _is_rate_limited("admin_login"):
            logger.warning("Rate limit exceeded on /admin/login for IP %s", _client_ip())
            abort(429)

        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, password_hash, full_name, is_superadmin
                    FROM admins
                    WHERE username = %s OR LOWER(email) = LOWER(%s)
                    """,
                    (identifier, identifier),
                )
                admin = cur.fetchone()
                if admin and check_password_hash(admin["password_hash"], password):
                    _clear_failed_logins("admin_login")
                    cur.execute("UPDATE admins SET last_login_at = NOW() WHERE id = %s", (admin["id"],))
                    session["admin"] = {
                        "id": admin["id"],
                        "username": admin["username"],
                        "email": admin["email"],
                        "full_name": admin["full_name"],
                        "is_superadmin": admin["is_superadmin"],
                    }
                    logger.info("Superadmin '%s' logged in.", admin["username"])
                    flash(f"Superadmin session started ({admin['username']}).", "success")
                    return redirect(url_for("admin_dashboard"))

        _record_failed_login("admin_login")
        flash("Invalid superadmin credentials.", "danger")

    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.pop("admin", None)
    flash("Admin session closed.", "info")
    return redirect(url_for("index"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.*,
                       (SELECT COUNT(*) FROM projects p WHERE p.user_id = u.id) AS project_count,
                       (SELECT COUNT(*) FROM datasets d WHERE d.user_id = u.id) AS dataset_count
                FROM users u
                ORDER BY u.created_at DESC
                """
            )
            users = cur.fetchall()

            cur.execute(
                """
                SELECT p.*, u.username AS author_name, t.name AS tag_name
                FROM projects p
                JOIN users u ON u.id = p.user_id
                LEFT JOIN tags t ON t.id = p.tag_id
                ORDER BY p.created_at DESC
                """
            )
            projects_list = cur.fetchall()

            cur.execute(
                """
                SELECT d.*, u.username AS author_name
                FROM datasets d
                JOIN users u ON u.id = d.user_id
                ORDER BY d.created_at DESC
                """
            )
            datasets_list = cur.fetchall()

            cur.execute(
                """
                SELECT c.*, u.username AS author_name, p.title AS project_title
                FROM comments c
                JOIN users u ON u.id = c.user_id
                JOIN projects p ON p.id = c.project_id
                ORDER BY c.created_at DESC
                """
            )
            comments_list = cur.fetchall()

            cur.execute("SELECT * FROM tags ORDER BY name ASC")
            tags_list = cur.fetchall()

            cur.execute(
                "SELECT id, username, email, full_name, is_superadmin, last_login_at, created_at FROM admins ORDER BY id ASC"
            )
            admins_list = cur.fetchall()

    return render_template(
        "admin_dashboard.html",
        users=users,
        projects=projects_list,
        datasets=datasets_list,
        comments=comments_list,
        tags=tags_list,
        admins=admins_list,
    )


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM users WHERE id = %s", (user_id,))
    flash("User and their associated records were removed.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/projects/<int:project_id>/delete", methods=["POST"])
@admin_required
def admin_delete_project(project_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM projects WHERE id = %s", (project_id,))
    flash("Project removed by superadmin.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/projects/<int:project_id>/toggle", methods=["POST"])
@admin_required
def admin_toggle_project(project_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE projects SET is_public = NOT is_public WHERE id = %s", (project_id,))
    flash("Project visibility updated.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/datasets/<int:dataset_id>/delete", methods=["POST"])
@admin_required
def admin_delete_dataset(dataset_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM datasets WHERE id = %s", (dataset_id,))
    flash("Dataset removed by superadmin.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/comments/<int:comment_id>/delete", methods=["POST"])
@admin_required
def admin_delete_comment(comment_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM comments WHERE id = %s", (comment_id,))
    flash("Comment removed.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/tags/add", methods=["POST"])
@admin_required
def admin_add_tag():
    name = request.form.get("name", "").strip()[:50]
    description = request.form.get("description", "").strip()[:255] or None
    if not name:
        flash("Tag name is required.", "warning")
        return redirect(url_for("admin_dashboard"))
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("INSERT INTO tags (name, description) VALUES (%s, %s)", (name, description))
        flash(f"Tag '{name}' added.", "success")
    except psycopg.errors.UniqueViolation:
        flash(f"Tag '{name}' already exists.", "warning")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/tags/<int:tag_id>/delete", methods=["POST"])
@admin_required
def admin_delete_tag(tag_id):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM tags WHERE id = %s", (tag_id,))
    flash("Tag deleted.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/admins/add", methods=["POST"])
@admin_required
def admin_add_admin():
    username = request.form.get("username", "").strip()[:50]
    email = request.form.get("email", "").strip().lower()[:120]
    full_name = request.form.get("full_name", "").strip()[:100] or "Superadmin"
    password = request.form.get("password", "")

    if len(username) < 3 or len(password) < 6 or "@" not in email:
        flash("Valid username, email, and password (min 6 chars) are required.", "danger")
        return redirect(url_for("admin_dashboard"))

    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO admins (username, email, password_hash, full_name, is_superadmin)
                    VALUES (%s, %s, %s, %s, TRUE)
                    """,
                    (username, email, generate_password_hash(password), full_name),
                )
        flash(f"Superadmin '{username}' created.", "success")
    except psycopg.errors.UniqueViolation:
        flash("An admin with that username or email already exists.", "danger")
    return redirect(url_for("admin_dashboard"))


if __name__ == "__main__":
    app.run(debug=False, port=int(os.getenv("PORT", "5000")))
