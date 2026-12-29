import json
import os
import uuid
from functools import wraps
from pathlib import Path

import psycopg
from dotenv import load_dotenv
from flask import (
    Flask,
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

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

GITHUB_DOWNLOAD_URL = "https://github.com/ymrdrillsosa/Ymr-s-Too-Very-Basic-Machine-Learning-Tool"
ALLOWED_DATASET_EXTS = {"csv", "xlsx", "zip"}
ALLOWED_MODEL_EXTS = {"keras", "h5", "pkl", "joblib", "zip", "json", "txt"}
ALLOWED_IMAGE_EXTS = {"png", "jpg", "jpeg", "webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-secret-change-in-production")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB limit

_db_bootstrapped = False


def _ensure_db_ready():
    global _db_bootstrapped
    if not _db_bootstrapped and os.getenv("AUTO_INIT_DB", "true").lower() == "true":
        try:
            init_database()
            _db_bootstrapped = True
        except Exception as exc:
            app.logger.warning("Auto DB init skipped or failed: %s", exc)


@app.before_request
def before_any_request():
    _ensure_db_ready()


@app.context_processor
def inject_globals():
    return {
        "github_download_url": GITHUB_DOWNLOAD_URL,
        "current_user": session.get("user"),
        "current_admin": session.get("admin"),
    }


# ---------------------------------------------------------------------------
# Auth Decorators & Helpers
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


def _parse_kv_json(keys, values):
    result = {}
    for k, v in zip(keys, values):
        k = (k or "").strip()
        v = (v or "").strip()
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
    return send_from_directory(UPLOAD_DIR, filename)


# ---------------------------------------------------------------------------
# User Authentication & Profile
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        bio = request.form.get("bio", "").strip() or None

        if len(username) < 3 or len(password) < 6 or "@" not in email:
            flash("Username (min 3 chars), valid email, and password (min 6 chars) are required.", "danger")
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
            session["user"] = {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "role": user["role"],
            }
            flash(f"Logged in as {user['username']}.", "success")
            next_url = request.args.get("next") or url_for("index")
            return redirect(next_url)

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
    q = request.args.get("q", "").strip()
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
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip() or None
        file_format = request.form.get("file_format", "csv").strip().lower()
        data_type = request.form.get("data_type", "tabular").strip().lower()
        external_url = request.form.get("file_url", "").strip()
        is_public = request.form.get("is_public") == "on"

        if not name:
            flash("Dataset name is required.", "danger")
            return render_template("dataset_new.html")

        file_path = None
        file_size_kb = None

        uploaded = request.files.get("dataset_file")
        if uploaded and uploaded.filename:
            saved, err = _save_upload(uploaded, ALLOWED_DATASET_EXTS)
            if err:
                flash(err, "danger")
                return render_template("dataset_new.html")
            file_path, file_size_kb = saved
            file_format = _ext(uploaded.filename)
        elif external_url:
            if not (external_url.startswith("http://") or external_url.startswith("https://")):
                flash("External URL must start with http:// or https://", "danger")
                return render_template("dataset_new.html")
            file_path = external_url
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
                    INSERT INTO datasets (user_id, name, description, file_format, data_type, file_path, file_size_kb, is_public)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        session["user"]["id"],
                        name,
                        description,
                        file_format,
                        data_type,
                        file_path,
                        file_size_kb,
                        is_public,
                    ),
                )
        flash("Dataset published successfully.", "success")
        return redirect(url_for("datasets"))

    return render_template("dataset_new.html")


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
    return redirect(request.referrer or url_for("profile"))


# ---------------------------------------------------------------------------
# Projects & Comments CRUD
# ---------------------------------------------------------------------------
@app.route("/projects")
def projects():
    q = request.args.get("q", "").strip()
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
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip() or None
        model_type = request.form.get("model_type", "classic_ml").strip()
        algorithm = request.form.get("algorithm", "").strip()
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

        # Model file or URL
        model_file_path = request.form.get("model_file_url", "").strip() or None
        model_upload = request.files.get("model_file")
        if model_upload and model_upload.filename:
            saved, err = _save_upload(model_upload, ALLOWED_MODEL_EXTS)
            if err:
                flash(err, "danger")
                return render_template("project_new.html", tags=tags, datasets=dataset_options)
            model_file_path = saved[0]

        # Plot image or URL
        plot_image_path = request.form.get("plot_image_url", "").strip() or None
        plot_upload = request.files.get("plot_image")
        if plot_upload and plot_upload.filename:
            saved, err = _save_upload(plot_upload, ALLOWED_IMAGE_EXTS)
            if err:
                flash(err, "danger")
                return render_template("project_new.html", tags=tags, datasets=dataset_options)
            plot_image_path = saved[0]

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
                        algorithm, model_file_path, metrics_json, hyperparameters_json,
                        plot_image_path, is_public
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s)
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
                        model_file_path,
                        json.dumps(metrics_dict) if metrics_dict else None,
                        json.dumps(hyper_dict) if hyper_dict else None,
                        plot_image_path,
                        is_public,
                    ),
                )
                new_id = cur.fetchone()["id"]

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
    content = request.form.get("content", "").strip()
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
                    cur.execute("UPDATE admins SET last_login_at = NOW() WHERE id = %s", (admin["id"],))
                    session["admin"] = {
                        "id": admin["id"],
                        "username": admin["username"],
                        "email": admin["email"],
                        "full_name": admin["full_name"],
                        "is_superadmin": admin["is_superadmin"],
                    }
                    flash(f"Superadmin session started ({admin['username']}).", "success")
                    return redirect(url_for("admin_dashboard"))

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

            cur.execute("SELECT id, username, email, full_name, is_superadmin, last_login_at, created_at FROM admins ORDER BY id ASC")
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
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip() or None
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
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    full_name = request.form.get("full_name", "").strip() or "Superadmin"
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
    app.run(debug=True, port=int(os.getenv("PORT", "5000")))
