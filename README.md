# Ymr's Too Very Basic Machine Learning Tool — Companion Web Portal

Python (Flask) + Neon (PostgreSQL) web portal designed to accompany the **Ymr's Too Very Basic Machine Learning Tool** desktop application.

## Features
- **6 Relational PostgreSQL Tables (Neon)**: `users`, `admins` (dedicated superuser table), `tags`, `datasets`, `projects`, and `comments`.
- **Signature Theme & Logo**: Yellow (`#fccf31`) and white (`#ffffff`) 3D tactile UI matching the desktop app, paired with the custom recolored dragon logo.
- **Navigation Bar**: Direct **Download App** link to [GitHub Desktop Repo](https://github.com/ymrdrillsosa/Ymr-s-Too-Very-Basic-Machine-Learning-Tool), plus **Projects**, **Datasets**, **How to Use** (App Info Panel), **ML Basics** (Theoretical Guide), and **Admin**.
- **Superadmin Panel (`/admin`)**: Authenticated via the `admins` table to manage users, projects, datasets, comments, tags, and additional superadmins.

---

## 1. Run Locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and fill in your Neon `DATABASE_URL`, `SECRET_KEY`, and initial `ADMIN_*` credentials:

```bash
cp .env.example .env
python init_db.py
python app.py
```

Open `http://127.0.0.1:5000`.

---

## 2. Deploy to GitHub → Neon → Render

### Step A: Create Database on Neon
1. Create a free PostgreSQL project at [neon.tech](https://neon.tech).
2. Copy the **Connection String** (`postgresql://...?sslmode=require`).
3. *(Optional)* Run `neon_schema.sql` in Neon's **SQL Editor** — or let the app create all 6 tables automatically on first boot (`AUTO_INIT_DB=true`).

### Step B: Push This Folder to GitHub
```bash
git init
git add .
git commit -m "Initial commit: Ymr ML Portal"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-web-repo>.git
git push -u origin main
```

### Step C: Deploy on Render
1. In [render.com](https://render.com), click **New + → Web Service** (or **Blueprint** using `render.yaml`) and connect your GitHub repository.
2. Verify settings:
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120`
3. Add **Environment Variables**:
   - `DATABASE_URL`: your Neon connection string
   - `SECRET_KEY`: a long random string
   - `ADMIN_USERNAME`: e.g. `superadmin`
   - `ADMIN_EMAIL`: e.g. `admin@ymrml.local`
   - `ADMIN_PASSWORD`: your strong superuser password
   - `AUTO_INIT_DB`: `true`
4. Click **Deploy Web Service**. Every future `git push` to `main` automatically redeploys the site.
