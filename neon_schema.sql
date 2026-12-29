-- ============================================================================
-- Ymr's Too Very Basic Machine Learning Tool — Companion Web Portal
-- Database: Neon (PostgreSQL)
-- Tables (6): users, admins, tags, datasets, projects, comments
-- ============================================================================

-- 1. USERS (Regular portal members)
CREATE TABLE IF NOT EXISTS users (
    id            SERIAL PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    email         VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    bio           TEXT,
    role          VARCHAR(20)  NOT NULL DEFAULT 'user'
                  CHECK (role IN ('user', 'admin')),
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- 2. ADMINS (Dedicated Superuser accounts managing users, projects, datasets, comments, tags)
CREATE TABLE IF NOT EXISTS admins (
    id            SERIAL PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    email         VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name     VARCHAR(100),
    is_superadmin BOOLEAN      NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- 3. TAGS
CREATE TABLE IF NOT EXISTS tags (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(50)  NOT NULL UNIQUE,
    description VARCHAR(255)
);

-- 4. DATASETS (Persistent BYTEA storage in Neon OR external cloud URL)
CREATE TABLE IF NOT EXISTS datasets (
    id           SERIAL PRIMARY KEY,
    user_id      INT          NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         VARCHAR(120) NOT NULL,
    description  TEXT,
    file_format  VARCHAR(10)  NOT NULL
                 CHECK (file_format IN ('csv', 'xlsx', 'zip')),
    data_type    VARCHAR(20)  NOT NULL
                 CHECK (data_type IN ('tabular', 'image')),
    file_path    VARCHAR(500) NOT NULL,
    file_name    VARCHAR(255),
    file_data    BYTEA,
    file_size_kb INT          CHECK (file_size_kb IS NULL OR file_size_kb >= 0),
    is_public    BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- 5. PROJECTS (Persistent BYTEA model/plot storage in Neon OR external URL)
CREATE TABLE IF NOT EXISTS projects (
    id                   SERIAL PRIMARY KEY,
    user_id              INT          NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    dataset_id           INT          REFERENCES datasets(id) ON DELETE SET NULL,
    tag_id               INT          REFERENCES tags(id) ON DELETE SET NULL,
    title                VARCHAR(150) NOT NULL,
    description          TEXT,
    model_type           VARCHAR(30)  NOT NULL
                         CHECK (model_type IN ('classic_ml', 'neural_network')),
    algorithm            VARCHAR(80)  NOT NULL,
    model_file_path      VARCHAR(500),
    model_file_name      VARCHAR(255),
    model_file_data      BYTEA,
    metrics_json         JSONB,
    hyperparameters_json JSONB,
    plot_image_path      VARCHAR(500),
    plot_image_name      VARCHAR(255),
    plot_image_data      BYTEA,
    is_public            BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- 6. COMMENTS
CREATE TABLE IF NOT EXISTS comments (
    id         SERIAL PRIMARY KEY,
    user_id    INT         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id INT         NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    content    TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Safe migrations for existing Neon databases
ALTER TABLE datasets ADD COLUMN IF NOT EXISTS file_name VARCHAR(255);
ALTER TABLE datasets ADD COLUMN IF NOT EXISTS file_data BYTEA;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS model_file_name VARCHAR(255);
ALTER TABLE projects ADD COLUMN IF NOT EXISTS model_file_data BYTEA;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS plot_image_name VARCHAR(255);
ALTER TABLE projects ADD COLUMN IF NOT EXISTS plot_image_data BYTEA;

-- ============================================================================
-- INDEXES (Foreign keys & common lookups)
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_datasets_user_id    ON datasets(user_id);
CREATE INDEX IF NOT EXISTS idx_projects_user_id    ON projects(user_id);
CREATE INDEX IF NOT EXISTS idx_projects_dataset_id ON projects(dataset_id);
CREATE INDEX IF NOT EXISTS idx_projects_tag_id     ON projects(tag_id);
CREATE INDEX IF NOT EXISTS idx_comments_project_id ON comments(project_id);
CREATE INDEX IF NOT EXISTS idx_comments_user_id    ON comments(user_id);

-- ============================================================================
-- SEED DEFAULT TAGS
-- ============================================================================
INSERT INTO tags (name, description) VALUES
    ('Regression',     'Classic machine learning regression models'),
    ('Classification', 'Classic machine learning classification models'),
    ('ANN',            'Artificial Neural Networks for 1D tabular data'),
    ('CNN',            'Convolutional Neural Networks for 2D image data'),
    ('Tabular',        'Structured CSV/XLSX tabular datasets and models'),
    ('Image',          'Image folder and computer vision datasets and models')
ON CONFLICT (name) DO NOTHING;
