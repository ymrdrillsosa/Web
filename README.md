# Ymr's Too Very Basic Machine Learning Tool — Companion Web Portal

Python (Flask) + Neon (PostgreSQL) web portal designed to accompany the **Ymr's Too Very Basic Machine Learning Tool** desktop application.

## System Architecture

```mermaid
flowchart LR
    U[Browser / User] -->|HTTPS| R[Render Web Service\nGunicorn + Flask]
    R -->|Parameterized SQL\nSSL/TLS| N[(Neon PostgreSQL\n6 Relational Tables)]
    D[Desktop App\nPySide6 + Sklearn + Keras] -.->|Exports Datasets,\n.keras Models & Plots| U
    U -->|Download App| G[GitHub Desktop Repo]
```

### Layered Design
- **Presentation Layer (`templates/`, `static/`)**: Jinja2 templates with automatic XSS escaping, responsive yellow (`#fccf31`) & white (`#ffffff`) 3D UI.
- **Application & Security Layer (`app.py`)**: Route handlers, CSRF validation, HTTP security headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`), login rate limiting, strict file extension allowlists, and global error handlers (`error.html`).
- **Data Access Layer (`db.py`, `neon_schema.sql`)**: Parameterized `psycopg` queries with automatic transaction commit/rollback across 6 tables: `users`, `admins`, `tags`, `datasets`, `projects`, and `comments`.

## Security, Safety & Ethics Practices
- **SQL Injection & XSS**: Parameterized `%s` queries everywhere; Jinja2 auto-escaping; strict `http://`/`https://` URL validation; `secure_filename()` + extension allowlists.
- **Zero Hardcoded Secrets**: `DATABASE_URL`, `SECRET_KEY`, and `ADMIN_*` credentials are loaded exclusively from environment variables (`.env` is excluded via `.gitignore`).
- **Graceful Degradation**: `get_conn()` rolls back failed transactions automatically; global handlers catch `psycopg.Error` (HTTP 503) and unexpected exceptions (HTTP 500) with structured server logging and a user-friendly error screen.
- **Privacy & Ethics**: Passwords hashed with Werkzeug's `scrypt` + per-password salt; email addresses masked (`mask_email`) in admin views and hidden on public pages; algorithmic bias & overfitting guidance provided on `/ml-basics`.

## 1. Run Locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python init_db.py
python app.py
```

## 2. Deploy to GitHub → Neon → Render

1. **Neon**: Create a PostgreSQL database and copy the `DATABASE_URL` (`postgresql://...?sslmode=require`).
2. **GitHub**: Push this folder to a GitHub repository (`main` branch).
3. **Render**: Create a **Web Service** connected to your GitHub repo:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120`
   - **Environment Variables**: `DATABASE_URL`, `SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `AUTO_INIT_DB=true`.
