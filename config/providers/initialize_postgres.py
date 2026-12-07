from src.database.postgres import Database

from dotenv import load_dotenv
import psycopg
import os

load_dotenv()

SCHEMA_LOCK_ID = 727_100_001

SCHEMA = """
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    slug CITEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    email CITEXT NOT NULL UNIQUE,
    google_sub TEXT UNIQUE,
    picture_url TEXT,
    role TEXT NOT NULL CHECK (role IN ('admin', 'editor', 'viewer')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending', 'disabled')),
    created_by UUID REFERENCES users(id),
    updated_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS users_organization_idx ON users (organization_id);

ALTER TABLE users ADD COLUMN IF NOT EXISTS access TEXT NOT NULL DEFAULT 'all' CHECK (access IN ('all', 'credentials', 'envs'));

CREATE TABLE IF NOT EXISTS credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    company TEXT NOT NULL,
    service TEXT NOT NULL,
    email CITEXT NOT NULL,
    secret_ciphertext TEXT NOT NULL,
    secret_updated_by UUID NOT NULL REFERENCES users(id),
    secret_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by UUID NOT NULL REFERENCES users(id),
    updated_by UUID REFERENCES users(id),
    deleted_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS credentials_organization_active_idx ON credentials (organization_id, company, service) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS credential_secret_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    credential_id UUID NOT NULL REFERENCES credentials(id),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    secret_ciphertext TEXT NOT NULL,
    set_by UUID REFERENCES users(id),
    set_at TIMESTAMPTZ NOT NULL,
    replaced_by UUID NOT NULL REFERENCES users(id),
    replaced_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS credential_secret_versions_credential_idx ON credential_secret_versions (credential_id, replaced_at DESC);

CREATE TABLE IF NOT EXISTS env_files (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    project TEXT NOT NULL,
    environment TEXT NOT NULL,
    variables TEXT[] NOT NULL DEFAULT '{}',
    content_ciphertext TEXT NOT NULL,
    content_updated_by UUID NOT NULL REFERENCES users(id),
    content_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by UUID NOT NULL REFERENCES users(id),
    updated_by UUID REFERENCES users(id),
    deleted_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS env_files_organization_active_idx ON env_files (organization_id, lower(project), lower(environment)) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS env_file_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_file_id UUID NOT NULL REFERENCES env_files(id),
    organization_id UUID NOT NULL REFERENCES organizations(id),
    content_ciphertext TEXT NOT NULL,
    variables TEXT[] NOT NULL DEFAULT '{}',
    set_by UUID REFERENCES users(id),
    set_at TIMESTAMPTZ NOT NULL,
    replaced_by UUID NOT NULL REFERENCES users(id),
    replaced_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS env_file_versions_env_file_idx ON env_file_versions (env_file_id, replaced_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    organization_id UUID REFERENCES organizations(id),
    user_id UUID REFERENCES users(id),
    credential_id UUID REFERENCES credentials(id),
    target_user_id UUID REFERENCES users(id),
    action TEXT NOT NULL,
    changed_fields TEXT[] NOT NULL DEFAULT '{}',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_logs_organization_idx ON audit_logs (organization_id, id DESC);
CREATE INDEX IF NOT EXISTS audit_logs_credential_idx ON audit_logs (credential_id, id DESC);
CREATE INDEX IF NOT EXISTS audit_logs_user_idx ON audit_logs (user_id, id DESC);
CREATE INDEX IF NOT EXISTS audit_logs_organization_created_idx ON audit_logs (organization_id, created_at DESC);

ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS env_file_id UUID REFERENCES env_files(id);

CREATE INDEX IF NOT EXISTS audit_logs_env_file_idx ON audit_logs (env_file_id, id DESC);

CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();
"""

def initialize_postgres() -> dict:
    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise RuntimeError("DATABASE_URL is not configured")

    with psycopg.connect(database_url) as connection:
        connection.execute("SELECT pg_advisory_xact_lock(%s)", (SCHEMA_LOCK_ID,))
        connection.execute(SCHEMA)
        connection.commit()

    return {
        "database": Database(database_url)
    }
