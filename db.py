import os
from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = BASE_DIR / "neon_schema.sql"


def get_database_url() -> str:
    url = os.getenv("DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError(
            "DATABASE_URL is not set. Add your Neon PostgreSQL connection string to .env or Render Environment Variables."
        )
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    return url


@contextmanager
def get_conn():
    """Yields a PostgreSQL connection with dict_row factory and auto-commit/rollback."""
    conn = psycopg.connect(get_database_url(), row_factory=dict_row)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_database() -> None:
    """Executes neon_schema.sql and seeds the initial superuser in `admins` if needed."""
    sql_text = SCHEMA_PATH.read_text(encoding="utf-8")
    admin_user = os.getenv("ADMIN_USERNAME", "superadmin").strip() or "superadmin"
    admin_email = os.getenv("ADMIN_EMAIL", "admin@ymrml.local").strip() or "admin@ymrml.local"
    admin_pass = os.getenv("ADMIN_PASSWORD", "Admin1234!").strip() or "Admin1234!"

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql_text)
            cur.execute("SELECT id FROM admins WHERE username = %s OR email = %s", (admin_user, admin_email))
            if cur.fetchone() is None:
                cur.execute(
                    """
                    INSERT INTO admins (username, email, password_hash, full_name, is_superadmin)
                    VALUES (%s, %s, %s, %s, TRUE)
                    """,
                    (admin_user, admin_email, generate_password_hash(admin_pass), "Portal Superadmin"),
                )
