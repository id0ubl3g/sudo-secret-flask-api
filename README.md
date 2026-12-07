# Sudo Secret Flask API

<!-- markdownlint-disable MD033 -->

<div align="center">
  <img src=".github/sudo-secret-logo.png" alt="Sudo Secret Logo" width="130">
  <h1><b>Sudo Secret Flask API</b></h1>
  <p>Flask API for a company password vault with Google Workspace sign-in, encrypted secrets and a full audit trail.</p>
  <p>
    <img src="https://img.shields.io/github/last-commit/id0ubl3g/sudo-secret-flask-api?style=flat&logo=git&logoColor=white&color=0080ff" alt="Last Commit">
    <img src="https://img.shields.io/github/languages/top/id0ubl3g/sudo-secret-flask-api?style=flat&color=0080ff" alt="Top Language">
    <img src="https://img.shields.io/github/languages/count/id0ubl3g/sudo-secret-flask-api?style=flat&color=0080ff" alt="Languages Count">
  </p>
</div>

<!-- markdownlint-enable MD033 -->

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Manual Installation (Ubuntu/Debian)](#manual-installation-ubuntudebian)
  - [Install Docker](#install-docker)
- [Environment Configuration](#environment-configuration)
- [Running the Application](#running-the-application)
- [Deploying to a Server](#deploying-to-a-server)
- [Backups](#backups)
- [API Documentation](#api-documentation)
  - [Endpoints](#endpoints)
  - [Core Endpoints](#core-endpoints)
    - [Google Sign-In Endpoint](#google-sign-in-endpoint)
    - [Refresh Session Endpoint](#refresh-session-endpoint)
    - [Approve User Endpoint](#approve-user-endpoint)
    - [Create Credential Endpoint](#create-credential-endpoint)
    - [Update Credential Endpoint](#update-credential-endpoint)
    - [Reveal Credential Endpoint](#reveal-credential-endpoint)
    - [Credential Activity Endpoint](#credential-activity-endpoint)
  - [Example Use Case](#example-use-case)
    - [From Sign-In to Reading a Password](#from-sign-in-to-reading-a-password)
- [How Sign-In Works](#how-sign-in-works)
- [How Access Requests Work](#how-access-requests-work)
- [How a Session Works](#how-a-session-works)
- [How Roles and Permissions Work](#how-roles-and-permissions-work)
- [How Encryption Works](#how-encryption-works)
- [How Password History Works](#how-password-history-works)
- [How Auditing Works](#how-auditing-works)
- [How Rate Limiting Works](#how-rate-limiting-works)
- [License](#license)

## Overview

The Sudo Secret Flask API is a backend developed with Flask that keeps the shared passwords of a company in one place. Each credential holds the company, the service, the login email and the password, and the password is stored encrypted with Fernet (AES-128-CBC with HMAC-SHA256). Users sign in with their Google Workspace account through Google Identity Services: the API checks the Google ID token, accepts only the domains listed in the environment and links each account by its Google `sub`. Sessions live in Redis with short access tokens and a rotating refresh token in an `HttpOnly` cookie. Every sign-in, change, view and copy of a password is written to an append-only audit log in PostgreSQL, and older passwords are kept encrypted so administrators can still read them.

## Features

- Google Workspace sign-in through Google Identity Services: the API verifies the ID token signature, issuer, audience, expiration and `email_verified`, and keeps no passwords of its own
- A Google ID token works only once: its SHA-256 is stored in Redis until it expires, so a captured token cannot be replayed
- Only the domains in `ALLOWED_DOMAINS` can sign in, and the Google `hd` claim must match the email domain, so personal Gmail accounts are refused
- Access requests: a new person from an allowed domain is created as `pending` and waits for an administrator to approve them with a role or reject them
- Three roles (`viewer`, `editor`, `admin`) mapped to fine-grained permissions, checked against the database on every request, plus a per-user access to credentials, envs or both
- Sessions in Redis with 10-minute access tokens and a rotating refresh token in an `HttpOnly`, `SameSite=Strict` cookie protected by a CSRF token, with an absolute limit of 8 hours
- Refresh token reuse detection that revokes the whole session
- Disabling a user or changing their role revokes every session of that user at once, and administrators can revoke the sessions of any user
- Passwords encrypted at rest with `MultiFernet`, which allows adding a new key without losing access to secrets encrypted with the older ones
- Passwords are never returned in lists: they are read one at a time through the reveal and copy endpoints, and each read is audited
- Password history: every replaced password is kept encrypted, with who set it and who replaced it, and administrators can reveal or copy it
- Soft delete for credentials, so the history and the audit log stay intact
- Envs: the `.env` files of each project and environment, encrypted with the same keys as the passwords and versioned the same way. Only the variable names stay readable, so the list can show `KEY=••••` without decrypting anything, and the audit log records which variables were added, changed or removed, never their values
- Append-only audit log in PostgreSQL, enforced by a trigger that refuses any `UPDATE` or `DELETE`, with the IP and user agent of each action
- Online presence and last seen time for each user, shown in the user list
- Rate limiting backed by Redis per route, a sign-in block after repeated failures and a temporary block for clients that keep hitting the limits
- Security headers on every response and `Cache-Control: no-store` on every API response
- Everything runs in Docker Compose, with Caddy serving HTTPS, the frontend build and the API in production

## Project Structure

```plaintext
└── sudo-secret-flask-api/
  ├── .github/
  │   └── sudo-secret-logo.png
  ├── config/
  │   ├── providers/
  │   │   ├── initialize_encryption.py
  │   │   ├── initialize_google_identity.py
  │   │   ├── initialize_postgres.py
  │   │   └── initialize_redis.py
  │   ├── audit_config.py
  │   ├── input_config.py
  │   ├── limits_config.py
  │   ├── path_config.py
  │   ├── permissions_config.py
  │   └── session_config.py
  ├── src/
  │   ├── api/
  │   │   └── app.py
  │   ├── cli/
  │   │   └── bootstrap.py
  │   ├── database/
  │   │   └── postgres.py
  │   ├── services/
  │   │   ├── account_service.py
  │   │   ├── audit_service.py
  │   │   ├── credential_service.py
  │   │   ├── env_service.py
  │   │   ├── errors.py
  │   │   ├── google_identity_service.py
  │   │   ├── metrics_service.py
  │   │   ├── presence_service.py
  │   │   └── session_service.py
  │   └── utils/
  │       ├── json_provider.py
  │       └── system_utils.py
  ├── .dockerignore
  ├── .env.example
  ├── .gitignore
  ├── Caddyfile
  ├── docker-compose.yml
  ├── Dockerfile
  ├── LICENSE
  ├── Makefile
  ├── README.md
  ├── requirements.txt
  └── run.py
```

The React frontend lives in `frontend/`, its own repository, which this repository ignores.

## Prerequisites

To run the Sudo Secret Flask API, use Ubuntu 22.04, 24.04 or 26.04 (or a similar Debian-based system) with Python 3.10 or higher, which `make env` uses to generate the secrets. The environment must include Docker and Docker Compose for the API, PostgreSQL, Redis and Caddy, Node.js and npm to run and build the frontend, a Google Workspace domain and an OAuth 2.0 client of the **Web application** type created in Google Cloud Console > APIs & Services > Credentials.

In the OAuth client, add these addresses to **Authorized JavaScript origins**:

- `http://localhost:5173` for development
- `https://<APP_DOMAIN>` for production

## Manual Installation (Ubuntu/Debian)

Update the system and install the base dependencies:

```sh
sudo apt update && sudo apt upgrade -y
sudo apt install -y python3 python3-venv python3-pip git make nodejs npm
```

### Install Docker

Install Docker and Docker Compose from the Ubuntu repositories:

```sh
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

Log out and back in so the `docker` group applies.

## Environment Configuration

Create the `.env` and generate the missing secrets:

```sh
make env
```

`make env` copies `.env.example` to `.env` when it does not exist and fills `JWT_SECRET_KEY`, `CREDENTIALS_ENCRYPTION_KEYS`, `POSTGRES_PASSWORD` and `REDIS_PASSWORD` when they are empty. It never replaces a value that is already set, so it is safe to run again.

Configure the remaining variables in `.env`:

| Variable | Description |
| -------- | ----------- |
| `APP_DOMAIN` | Domain of the site, for example `secret.example.com`. Caddy gets the HTTPS certificate for it. `localhost` when empty |
| `ALLOWED_DOMAINS` | Comma-separated email domains allowed to sign in, for example `example.com,example.com.br`. Required: the API refuses to start without it |
| `GOOGLE_CLIENT_ID` | Client ID of the Google OAuth client. The API checks that each Google ID token was issued for it, and `make frontend-install` copies it to the frontend as `VITE_GOOGLE_CLIENT_ID` |
| `JWT_SECRET_KEY` | Secret used to sign the access and refresh tokens (HS256). Must have at least 32 characters, or the API refuses to start. Generated by `make env` |
| `CREDENTIALS_ENCRYPTION_KEYS` | Comma-separated Fernet keys that encrypt the passwords. The first one encrypts, and all of them are tried to decrypt. Generated by `make env`; see [How Encryption Works](#how-encryption-works) before changing it |
| `POSTGRES_USER` | PostgreSQL user, `sudo_secret` by default |
| `POSTGRES_PASSWORD` | PostgreSQL password. Generated by `make env` |
| `POSTGRES_DB` | PostgreSQL database, `sudo_secret` by default |
| `REDIS_USERNAME` | Redis username, `default` by default |
| `REDIS_PASSWORD` | Redis password. `docker-compose.yml` starts Redis with `--requirepass`. Generated by `make env` |
| `CORS_ORIGINS` | Comma-separated origins allowed to call the API from another origin. Leave it empty when the frontend is served from the same origin, as with Caddy and the Vite proxy |
| `COOKIE_SECURE` | Sends the refresh cookies only over HTTPS, `true` by default. Set `false` only to test with plain HTTP outside the browser, since browsers already accept secure cookies on `localhost` |
| `PROXY_COUNT` | How many proxies in front of the API set `X-Forwarded-For` and `X-Forwarded-Proto`, `1` by default (Caddy in production, the Vite proxy in development). The client IP used for rate limits and the audit log comes from it. `0` uses the socket address |
| `LOG_LEVEL` | Log level of the API, `INFO` by default |

`docker-compose.yml` sets `DATABASE_URL`, `REDIS_HOST` and `REDIS_PORT` for the API container on its own.

The `.env` holds the encryption keys. Without them the passwords in the database cannot be read, so keep a copy of it somewhere safe and never commit it.

## Running the Application

```sh
git clone https://github.com/id0ubl3g/sudo-secret-flask-api
cd sudo-secret-flask-api
make env
make run
make bootstrap ORGANIZATION="Example" SLUG=example NAME="Full Name" EMAIL=admin@example.com
make frontend
```

The `make run` command builds the API image and starts PostgreSQL, Redis and the Flask API (Gunicorn with 4 workers) on `http://127.0.0.1:5000` in Docker, waiting until every container is healthy. The API creates its tables on start. Containers restart automatically.

`make bootstrap` creates the organization and its first administrator. The email must belong to `ALLOWED_DOMAINS`, and running it again with the same email makes that user an active administrator again. That person then signs in with Google and approves everyone else.

`make frontend` starts the frontend on `http://localhost:5173`, with `/api` and `/health` proxied to the API.

| Command | Description |
| ------- | ----------- |
| `make env` | Create `.env` from `.env.example` and generate the missing secrets |
| `make run` | Build and start the API, PostgreSQL and Redis containers |
| `make deploy` | Build the frontend and start the stack with Caddy serving HTTPS, see [Deploying to a Server](#deploying-to-a-server) |
| `make stop` | Stop all containers, Caddy included |
| `make restart` | Rebuild and restart only the API container |
| `make logs` | Follow the API logs |
| `make bootstrap ORGANIZATION=<name> SLUG=<slug> NAME=<name> EMAIL=<email>` | Create the organization and its first administrator |
| `make install` | Create the local virtual environment and install the dependencies |
| `make frontend-install` | Create `frontend/.env` with the Google client ID and install the frontend dependencies |
| `make frontend` | Start the frontend dev server from `frontend/` |
| `make frontend-build` | Build the frontend into `frontend/dist` |
| `make psql` | Open `psql` on the database |
| `make redis-cli` | Open `redis-cli` on Redis |
| `make backup` | Save a dump of the database to `backups/`, see [Backups](#backups) |

## Deploying to a Server

On the server, with Docker, git, make and Node.js installed:

1. Point `APP_DOMAIN` to the server's IP.
2. Add `https://<APP_DOMAIN>` to the authorized JavaScript origins of the Google OAuth client.
3. Clone this repository and the frontend into `frontend/`.
4. Copy the `.env` or run `make env`, and set `APP_DOMAIN`, `ALLOWED_DOMAINS` and `GOOGLE_CLIENT_ID`. Keep `COOKIE_SECURE=true` and `PROXY_COUNT=1`.

```sh
make deploy
make bootstrap ORGANIZATION="Example" SLUG=example NAME="Full Name" EMAIL=admin@example.com
```

`make deploy` builds the frontend into `frontend/dist` and starts the stack with the `prod` profile, which adds Caddy. Caddy gets the HTTPS certificate for `APP_DOMAIN`, sends `/api/*` and `/health` to the API, serves the frontend for every other path and adds HSTS and the other security headers.

| Ports | Used by |
| ----- | ------- |
| `80`, `443` TCP and `443` UDP | Caddy: site and API |

The API port `5000` is bound to `127.0.0.1` only, so it is never reachable from outside the server.

## Backups

```sh
make backup
```

`make backup` saves a `pg_dump` of the database in the custom format to `backups/postgres-<date>.dump`. Redis keeps only sessions, rate limits and presence, so it needs no backup: restoring without it only signs everyone out.

A dump is useless without the keys in `CREDENTIALS_ENCRYPTION_KEYS`, since the passwords inside it are encrypted. Keep the `.env` with every dump, but not next to it.

To restore a dump into the running stack:

```sh
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < backups/postgres-<date>.dump
```

## API Documentation

### Endpoints

| Method | Endpoint | Permission | Description |
| ------ | -------- | ---------- | ----------- |
| `GET` | `/health` | None | Returns `{"status": "healthy"}`. |
| `POST` | `/api/auth/google` | None | Signs in with a Google ID token and starts a session. |
| `POST` | `/api/auth/refresh` | Refresh cookie | Rotates the refresh token and returns a new access token. |
| `POST` | `/api/auth/logout` | Signed in | Ends the current session and clears the refresh cookies. |
| `GET` | `/api/auth/me` | Signed in | Returns the profile of the signed-in user with its permissions. |
| `GET` | `/api/accounts/users` | `users:read` | Lists the users of the organization, pending ones first, with `online` and `last_seen_at`. |
| `GET` | `/api/accounts/users/<user_id>` | `users:read` | Returns one user. |
| `PATCH` | `/api/accounts/users/<user_id>` | `users:manage` | Changes the `name`, `role` or `access` of a user. A new role or access revokes the user's sessions. |
| `POST` | `/api/accounts/users/<user_id>/disable` | `users:manage` | Disables a user and revokes their sessions. |
| `POST` | `/api/accounts/users/<user_id>/enable` | `users:manage` | Enables a disabled user. |
| `POST` | `/api/accounts/users/<user_id>/approve` | `users:manage` | Approves a pending access request with a `role` and, optionally, an `access`. |
| `POST` | `/api/accounts/users/<user_id>/reject` | `users:manage` | Rejects a pending access request, leaving the user disabled. |
| `DELETE` | `/api/accounts/users/<user_id>/sessions` | `users:manage` | Revokes every session of a user. |
| `GET` | `/api/credentials` | `credentials:read` | Lists the credentials, without passwords. `search` filters by company, service or email (up to 100 characters). |
| `GET` | `/api/credentials/options` | `credentials:read` | Lists the companies and services already in use, with how many credentials each has. |
| `POST` | `/api/credentials` | `credentials:write` | Creates a credential. |
| `GET` | `/api/credentials/<credential_id>` | `credentials:read` | Returns one credential, without the password. |
| `PATCH` | `/api/credentials/<credential_id>` | `credentials:write` | Changes any field of a credential. A new password keeps the old one in the history. |
| `DELETE` | `/api/credentials/<credential_id>` | `credentials:delete` | Deletes a credential (soft delete). |
| `POST` | `/api/credentials/<credential_id>/reveal` | `credentials:reveal` | Returns the password to show it on screen. |
| `POST` | `/api/credentials/<credential_id>/copy` | `credentials:reveal` | Returns the password to copy it. |
| `POST` | `/api/credentials/<credential_id>/versions/<version_id>/reveal` | `credentials:history` | Returns a previous password to show it on screen. |
| `POST` | `/api/credentials/<credential_id>/versions/<version_id>/copy` | `credentials:history` | Returns a previous password to copy it. |
| `GET` | `/api/credentials/<credential_id>/activity` | `credentials:history` | Lists the last 20 changes of a credential. |
| `GET` | `/api/envs` | `envs:read` | Lists the `.env` files with their variable names, without values. `search` filters by project, environment or variable name. |
| `GET` | `/api/envs/options` | `envs:read` | Lists the projects and environments already in use, plus `development`, `staging` and `production`. |
| `POST` | `/api/envs` | `envs:write` | Creates a `.env` from `project`, `environment` and `content` (up to 32 KB, at least one `KEY=value`). |
| `GET` | `/api/envs/<env_file_id>` | `envs:read` | Returns one `.env`, without values. |
| `PATCH` | `/api/envs/<env_file_id>` | `envs:write` | Changes the project, the environment or the content. New content keeps the old one in the history. |
| `DELETE` | `/api/envs/<env_file_id>` | `envs:delete` | Deletes a `.env` (soft delete). |
| `POST` | `/api/envs/<env_file_id>/reveal` | `envs:reveal` | Returns the content to show it on screen. |
| `POST` | `/api/envs/<env_file_id>/copy` | `envs:reveal` | Returns the content to copy it. |
| `POST` | `/api/envs/<env_file_id>/download` | `envs:reveal` | Returns the content to save it as a file. |
| `POST` | `/api/envs/<env_file_id>/versions/<version_id>/reveal` | `envs:history` | Returns a previous version to show it on screen. |
| `POST` | `/api/envs/<env_file_id>/versions/<version_id>/copy` | `envs:history` | Returns a previous version to copy it. |
| `GET` | `/api/envs/<env_file_id>/activity` | `envs:history` | Lists the last 20 changes of a `.env`, with the variables added, changed and removed. |
| `GET` | `/api/audit/summary` | `audit:read` | Returns password views, copies, deletions and changes of the period: totals, per user, per credential, per hour of the day and per day. |
| `GET` | `/api/audit/users` | `audit:read` | Lists every user of the organization with their logins, failed logins, views, copies, changes, deletions and last action in the period. |
| `GET` | `/api/audit/users/<user_id>` | `audit:read` | Returns one user's activity in the period: totals, first and last login, devices and IPs, logins and password reads per hour of the day, and the credentials they read. |
| `GET` | `/api/audit/events` | `audit:read` | Lists the events of the period, newest first, 50 per page (`limit` up to 100). `scope=all` includes sign-ins and user administration, otherwise only credential events. Filters: `action` (`view`, `copy`, `delete`, `change`, and with `scope=all` also `env`, `login`, `login_failed`, `admin`), `user_id` (with `scope=all`, also events done to that user) and `credential_id`. Pass `next_before` from a page as `before` to get the next one. |
| `GET` | `/api/audit/events/export` | `audit:read` | Downloads the same events as CSV, up to 10,000 rows, and writes `audit.export` to the audit log. |

The `/api/audit` routes take the period as `days` (1 to 180, 180 by default) or as `from` and `to` dates (`YYYY-MM-DD`) inside the last 180 days. Days and hours follow `AUDIT_TIMEZONE`.

Every endpoint under `/api` except `/api/auth/google` and `/api/auth/refresh` requires the access token in the `Authorization: Bearer <token>` header. `/api/auth/refresh` reads the refresh token from its cookie and requires the `X-CSRF-TOKEN` header. Every endpoint is limited to the organization of the signed-in user: an id from another organization answers `404`.

Successful responses carry `data` and, on changes, `message`. Errors answer `{"error": ...}`. A request body must be a JSON object with only the listed fields: any other field answers `400` with the fields refused. Bodies are limited to 64 KB.

### Core Endpoints

#### Google Sign-In Endpoint

- **URL**: `/api/auth/google`
- **Method**: `POST`
- **Description**: Verifies the Google ID token, checks the domain and the account and starts a session. Returns the access token and the profile, and sets the refresh token in the `refresh_token_cookie` cookie (`HttpOnly`, path `/api/auth`) and its CSRF token in the `csrf_refresh_token` cookie (readable by the page, path `/`). A first sign-in from an allowed domain creates an access request and answers `403` with `code` set to `access_requested`; later sign-ins answer `approval_pending` until an administrator decides. Answers `401` for an invalid, expired or reused token, `403` for a domain, account or organization that is not allowed and `503` when Google cannot be reached. Limited to 10 requests per minute per IP.

##### Request Body Google Sign-In:

- **Content-Type**: `application/json`
- **Request Fields**:
  - `credential`: Google ID token returned by Google Identity Services (required).
    - Type: `String`, up to 4096 characters

###### Example Request Google Sign-In

```sh
curl -X POST "http://127.0.0.1:5000/api/auth/google" \
-H "Content-Type: application/json" \
-c cookies.txt \
-d '{"credential": "{google_id_token}"}'
```

###### Example Response Google Sign-In

```json
{
  "message": "Authentication completed successfully",
  "access_token": "{access_token}",
  "expires_in": 600,
  "user": {
    "id": "0b6f8f4e-2f0c-4a43-9f6a-1c2d3e4f5a6b",
    "name": "Full Name",
    "email": "admin@example.com",
    "picture_url": "https://lh3.googleusercontent.com/a/...",
    "role": "admin",
    "status": "active",
    "google_linked": true,
    "created_at": "2026-12-03T14:00:00+00:00",
    "updated_at": "2026-12-03T14:00:00+00:00",
    "last_login_at": "2026-12-04T09:00:00+00:00",
    "access_attempts": 0,
    "organization": {
      "id": "6f1c2a0e-6c55-4a43-9d2e-8f5b8f1a3c7d",
      "name": "Example",
      "slug": "example"
    },
    "permissions": [
      "credentials:delete",
      "credentials:history",
      "credentials:read",
      "credentials:reveal",
      "credentials:write",
      "envs:delete",
      "envs:history",
      "envs:read",
      "envs:reveal",
      "envs:write",
      "users:manage",
      "users:read",
      "audit:read"
    ]
  }
}
```

###### Example Response Access Request

```json
{
  "error": "Your access request is awaiting administrator approval",
  "code": "access_requested"
}
```

#### Refresh Session Endpoint

- **URL**: `/api/auth/refresh`
- **Method**: `POST`
- **Description**: Rotates the refresh token of the session and returns a new access token with the same body as the sign-in. The new refresh token expires when the session does, 8 hours after the sign-in, so refreshing never extends a session. Answers `401` and clears the cookies when the session ended, the user was disabled or the refresh token was already used. Limited to 30 requests per minute.
- **Security**: `refresh_token_cookie` cookie and the value of the `csrf_refresh_token` cookie in the `X-CSRF-TOKEN` header.

###### Example Request Refresh Session

```sh
curl -X POST "http://127.0.0.1:5000/api/auth/refresh" \
-b cookies.txt -c cookies.txt \
-H "X-CSRF-TOKEN: {csrf_refresh_token}"
```

#### Approve User Endpoint

- **URL**: `/api/accounts/users/<user_id>/approve`
- **Method**: `POST`
- **Description**: Approves a pending access request: the user becomes `active` with the given role and can sign in. Answers `409` when the user is not pending and `403` for the administrator's own account.
- **Security**: JWT Bearer token with `users:manage`.

##### Request Body Approve User:

- **Content-Type**: `application/json`
- **Request Fields**:
  - `role`: Role of the user (required).
    - Type: `String`, `viewer`, `editor` or `admin`
  - `access`: Areas the user can open (optional, `all` by default). Ignored for administrators.
    - Type: `String`, `all`, `credentials` or `envs`

###### Example Request Approve User

```sh
curl -X POST "http://127.0.0.1:5000/api/accounts/users/{user_id}/approve" \
-H "Content-Type: application/json" \
-H "Authorization: Bearer {token}" \
-d '{"role": "editor", "access": "envs"}'
```

#### Create Credential Endpoint

- **URL**: `/api/credentials`
- **Method**: `POST`
- **Description**: Creates a credential and encrypts its password. Returns the credential without the password. The email is stored in lowercase, and spaces around the company, service and email are removed; the password is stored exactly as sent. A company or service that matches an existing one apart from letter case takes the existing spelling.
- **Security**: JWT Bearer token with `credentials:write`.

##### Request Body Create Credential:

- **Content-Type**: `application/json`
- **Request Fields**:
  - `company`: Company the credential belongs to (required).
    - Type: `String`, 1 to 120 characters
    - **Example**: `Example Bank`
  - `service`: Service or system (required).
    - Type: `String`, 1 to 120 characters
    - **Example**: `Internet Banking`
  - `email`: Login email of the service (required).
    - Type: `String`, a valid email of up to 254 characters
  - `secret`: Password (required).
    - Type: `String`, 1 to 4096 characters

###### Example Request Create Credential

```sh
curl -X POST "http://127.0.0.1:5000/api/credentials" \
-H "Content-Type: application/json" \
-H "Authorization: Bearer {token}" \
-d '{"company": "Example Bank", "service": "Internet Banking", "email": "finance@example.com", "secret": "{password}"}'
```

###### Example Response Create Credential

```json
{
  "message": "Credential created successfully",
  "data": {
    "id": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
    "company": "Example Bank",
    "service": "Internet Banking",
    "email": "finance@example.com",
    "created_at": "2026-12-04T09:10:00+00:00",
    "updated_at": "2026-12-04T09:10:00+00:00",
    "created_by": "0b6f8f4e-2f0c-4a43-9f6a-1c2d3e4f5a6b",
    "created_by_name": "Full Name",
    "updated_by": "0b6f8f4e-2f0c-4a43-9f6a-1c2d3e4f5a6b",
    "updated_by_name": "Full Name",
    "secret_updated_at": "2026-12-04T09:10:00+00:00",
    "secret_updated_by": "0b6f8f4e-2f0c-4a43-9f6a-1c2d3e4f5a6b",
    "secret_updated_by_name": "Full Name"
  }
}
```

#### Update Credential Endpoint

- **URL**: `/api/credentials/<credential_id>`
- **Method**: `PATCH`
- **Description**: Changes only the fields sent. A field sent with its current value is not counted as a change, and a request with no change writes nothing. A new password moves the current one to the history, see [How Password History Works](#how-password-history-works).
- **Security**: JWT Bearer token with `credentials:write`.

##### Request Body Update Credential:

- **Content-Type**: `application/json`
- **Request Fields**: any of `company`, `service`, `email` and `secret`, with the same rules as [Create Credential](#create-credential-endpoint).

###### Example Request Update Credential

```sh
curl -X PATCH "http://127.0.0.1:5000/api/credentials/{credential_id}" \
-H "Content-Type: application/json" \
-H "Authorization: Bearer {token}" \
-d '{"secret": "{new_password}"}'
```

#### Reveal Credential Endpoint

- **URL**: `/api/credentials/<credential_id>/reveal`
- **Method**: `POST`
- **Description**: Decrypts and returns the password, writing `credential.view` to the audit log in the same transaction. `/copy` does the same and writes `credential.copy`, so the log tells a password shown on screen from one copied. Limited to 30 requests per minute.
- **Security**: JWT Bearer token with `credentials:reveal`.

###### Example Request Reveal Credential

```sh
curl -X POST "http://127.0.0.1:5000/api/credentials/{credential_id}/reveal" \
-H "Authorization: Bearer {token}"
```

###### Example Response Reveal Credential

```json
{
  "data": {
    "secret": "{password}"
  }
}
```

#### Credential Activity Endpoint

- **URL**: `/api/credentials/<credential_id>/activity`
- **Method**: `GET`
- **Description**: Lists the last 20 creations, changes and deletions of a credential, newest first, with who did each one. Each item carries `action`, `changed_fields`, `created_at`, `user_name` and `user_email`. Changes to the company, service or email carry `field_changes` with the values before and after; the creation carries `initial_values`. A password change carries `previous_version_id`, `previous_set_at` and `previous_set_by_name` for the password it replaced, and the creation carries `initial_version_id` once its first password was replaced. Those ids go to the version endpoints to reveal or copy the old password.
- **Security**: JWT Bearer token with `credentials:history`.

###### Example Request Credential Activity

```sh
curl "http://127.0.0.1:5000/api/credentials/{credential_id}/activity" \
-H "Authorization: Bearer {token}"
```

### Example Use Case

#### From Sign-In to Reading a Password

The Google ID token comes from Google Identity Services in the browser, so sign in through the frontend once and copy it from the `POST /api/auth/google` request in the browser developer tools. It is accepted only once and expires in about an hour.

```sh
API=http://127.0.0.1:5000/api

TOKEN=$(curl -s -X POST "$API/auth/google" \
  -H "Content-Type: application/json" \
  -c cookies.txt \
  -d '{"credential": "{google_id_token}"}' | jq -r .access_token)

curl -s "$API/auth/me" -H "Authorization: Bearer $TOKEN" | jq '.data | {name, role, permissions}'

CREDENTIAL_ID=$(curl -s -X POST "$API/credentials" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
  -d '{"company": "Example Bank", "service": "Internet Banking", "email": "finance@example.com", "secret": "First#Pass1"}' | jq -r .data.id)

curl -s "$API/credentials?search=bank" -H "Authorization: Bearer $TOKEN" | jq '.data[] | {id, company, service, email}'

curl -s -X POST "$API/credentials/$CREDENTIAL_ID/reveal" -H "Authorization: Bearer $TOKEN" | jq -r .data.secret

curl -s -X PATCH "$API/credentials/$CREDENTIAL_ID" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
  -d '{"secret": "Second#Pass2"}'

VERSION_ID=$(curl -s "$API/credentials/$CREDENTIAL_ID/activity" -H "Authorization: Bearer $TOKEN" | jq -r '.data[0].previous_version_id')

curl -s -X POST "$API/credentials/$CREDENTIAL_ID/versions/$VERSION_ID/reveal" -H "Authorization: Bearer $TOKEN" | jq -r .data.secret

CSRF=$(grep csrf_refresh_token cookies.txt | awk '{print $7}')

TOKEN=$(curl -s -X POST "$API/auth/refresh" -b cookies.txt -c cookies.txt \
  -H "X-CSRF-TOKEN: $CSRF" | jq -r .access_token)

curl -s -X POST "$API/auth/logout" -H "Authorization: Bearer $TOKEN"
```

The refresh cookies are marked `Secure`. If curl does not send them back over plain HTTP, run these against the HTTPS domain or set `COOKIE_SECURE=false` while testing locally.

## How Sign-In Works

1. The frontend shows the Google button from Google Identity Services and receives an ID token signed by Google. It sends that token to `POST /api/auth/google`.
2. The API checks the token with Google's public keys, which are cached by their HTTP cache headers: the signature, an issuer of `accounts.google.com`, an audience equal to `GOOGLE_CLIENT_ID` and the expiration, with 10 seconds of clock tolerance. The token must also carry a `sub`, an email and `email_verified` set to `true`.
3. The SHA-256 of the token is stored in Redis with `SET NX` until the token expires. A second sign-in with the same token is refused as a replay.
4. The email domain must be in `ALLOWED_DOMAINS`, and the `hd` claim, which Google sets only for Google Workspace accounts, must be that same domain.
5. The user is found by the Google `sub`. When no user has that `sub`, the API looks for a user with the same email that was never linked, such as the administrator created by `make bootstrap`, and links it on this first sign-in (`account.google_linked`). Because the link is the `sub`, a user whose email changes in Google Workspace keeps the same account, and the new email is saved (`account.email_changed`).
6. The organization must be `active` and the user must be `active`. A `pending` user gets `403` with `approval_pending`, and a `disabled` one gets `403` with a generic message.
7. The user's profile picture is kept only when it is an `https` address on `googleusercontent.com`.
8. On success the API starts a session, see [How a Session Works](#how-a-session-works), and writes `auth.login` to the audit log. Refused sign-ins are written as `auth.login_rejected` (invalid token) or `auth.login_denied` (domain or account not allowed) with the reason, which is never sent to the client.

## How Access Requests Work

1. When someone from an allowed domain signs in for the first time and no user matches their `sub` or email, the API creates them as a `pending` `viewer`, with the name and picture from Google, and answers `403` with `access_requested`. This happens only when there is exactly one active organization; otherwise the sign-in is refused as `account_not_registered`.
2. While pending, each new sign-in answers `approval_pending` and writes `account.access_attempt`. The user list returns `access_attempts`, the number of requests and attempts, and lists pending users first.
3. An administrator approves the request with a role (`user.approve`), which makes the user `active`, or rejects it (`user.reject`), which makes the user `disabled`. Pending users cannot be enabled or disabled directly: that answers `409`.
4. A rejected user can be enabled later like any disabled user.

## How a Session Works

1. A sign-in creates a session in Redis under `session:<id>` with the user, the organization, the id (`jti`) of the current refresh token, the IP, the user agent and the times it was created and last rotated. The session id is also added to `user_sessions:<user_id>`. Both keys expire 8 hours after the sign-in (`SESSION_ABSOLUTE_EXPIRES`).
2. The access token is a JWT signed with HS256 that lasts 10 minutes (`ACCESS_TOKEN_EXPIRES`), with the user in `sub`, the session in `sid`, the organization in `org` and the role in `role`, plus issuer `sudo-secret` and audience `sudo-secret-api`. The frontend keeps it in memory and sends it in the `Authorization` header.
3. On every request the API checks that the session still exists in Redis for that user and organization, and loads the user from PostgreSQL, refusing users or organizations that are no longer active. Ending a session therefore takes effect on the next request, without waiting for the access token to expire. Permissions come from the role in the database, never from the token.
4. The refresh token lives in the `refresh_token_cookie` cookie, `HttpOnly`, `SameSite=Strict`, `Secure` and sent only to `/api/auth`. Refreshing also requires the `X-CSRF-TOKEN` header with the value of the `csrf_refresh_token` cookie, which a page on another site cannot read.
5. Each refresh replaces the refresh token in a Lua script that runs atomically in Redis: it only succeeds when the token sent is the current one. The new refresh token expires when the session does.
6. If an older refresh token comes back, the session is revoked at once, since that token was likely stolen (`refresh_token_reuse_detected` in the logs). The only exception is the token replaced in the last 10 seconds (`REFRESH_REUSE_GRACE_SECONDS`), which is refused without revoking, so two tabs refreshing at the same moment do not sign the user out.
7. Logout deletes the session and clears the cookies. Disabling a user, changing their role or using **revoke sessions** deletes every session in `user_sessions:<user_id>`.
8. Each authenticated request marks the user online for 2 minutes (`PRESENCE_TTL_SECONDS`) and saves the last seen time for 90 days. The user list shows both.

## How Roles and Permissions Work

Roles and their permissions are defined in `config/permissions_config.py`. Each role includes the permissions of the one before it:

| Role | Permissions |
| ---- | ----------- |
| `viewer` | `credentials:read`, `credentials:reveal`, `envs:read`, `envs:reveal`: list credentials and `.env` files, and show, copy or download their secrets |
| `editor` | Everything above and `credentials:write`, `envs:write`: create and change credentials and `.env` files |
| `admin` | Everything above and `credentials:delete`, `credentials:history`, `envs:delete`, `envs:history`, `users:read`, `users:manage`, `audit:read`: delete credentials and `.env` files, see their activity and old versions, manage users and see the access metrics |

On top of the role, each user has an `access` that limits the areas they reach: `all` (credentials and envs, the default), `credentials` or `envs`. It removes the `credentials:*` or `envs:*` permissions of the other area, so an `editor` with `access` set to `envs` can create and change `.env` files but cannot list or read any password. Administrators always have `all`, so the control panel is never left out of reach. Changing a user's access revokes their sessions and is written to the audit log with the old and new value, like a change of role.

Administrators cannot change, disable or revoke the sessions of their own account, so an organization is never left without an administrator by mistake. `GET /api/auth/me` returns the permissions of the signed-in user so the frontend can hide what they cannot do; the API checks them again on every request.

## How Encryption Works

1. Passwords are encrypted with [Fernet](https://github.com/fernet/spec/blob/master/Spec.md) from the `cryptography` library before they reach the database, and only the `secret_ciphertext` column holds them. The company, service and email are stored as plain text so they can be searched.
2. Passwords are encrypted and not hashed (as with bcrypt or Argon2) because a hash only goes one way: the vault has to show the original password back to the team, so the encryption must be reversible, and whoever holds the key can read every password.
3. Fernet encrypts with AES-128 in CBC mode, with a random 128-bit IV for each password and PKCS7 padding, and signs the version, the timestamp, the IV and the ciphertext with HMAC-SHA256 (encrypt-then-MAC). A ciphertext changed in the database fails the signature check and is never decrypted: the API answers `500` and logs `credential_decryption_failed`.
4. Each key is 32 random bytes in URL-safe base64: the first 16 bytes sign and the last 16 encrypt. `make env` generates it with `os.urandom(32)`.
5. `CREDENTIALS_ENCRYPTION_KEYS` accepts several keys separated by commas, loaded into a `MultiFernet`. The first key encrypts every new password, and every key is tried to decrypt.
6. To change the key, put a new one first and keep the old ones after it. Passwords are encrypted again with the new key only when they change, so never remove a key while passwords encrypted with it remain, including the old ones in the history.
7. Passwords are decrypted only by the reveal and copy endpoints, one at a time, and to compare a new password with the current one during an update. Lists and single credentials never carry them, and the audit log never stores them.
8. The keys live in `.env` on the server. Anyone with both the database and the `.env` can read every password, so keep the `.env` readable only by its owner and store its copies apart from the database dumps.

Other uses of cryptography in the API:

| Where | What |
| ----- | ---- |
| Google ID token | RSA signature checked with Google's public keys |
| Replay protection | SHA-256 of the Google ID token kept in Redis until it expires |
| Access and refresh tokens | JWT signed with HMAC-SHA256 (`JWT_SECRET_KEY`) |

## How Password History Works

1. When an update brings a password different from the current one, the current encrypted password is copied as is to `credential_secret_versions`, with who set it, when, and who replaced it. It is never decrypted and encrypted again in this step.
2. The credential gets the new password, and `secret_updated_at` and `secret_updated_by` change. The `credential.update` entry of the audit log keeps the id of the saved version in `previous_version_id`.
3. Administrators find the versions through the activity endpoint and read them through `/versions/<version_id>/reveal` or `/copy`, which write `credential.view_previous` or `credential.copy_previous` to the audit log.
4. Deleting a credential only sets `deleted_at` and `deleted_by`. It disappears from every endpoint, including its history, but stays in the database with its versions and its audit entries.

## How Auditing Works

1. Every action is written to `audit_logs` with the organization, who did it, the credential or user it touched, the fields changed, extra details in `metadata`, the IP and the user agent.
2. Actions that change data are written in the same transaction as the change, and reading a password is written in the same transaction as the read, so there is never a change or a read without its record.
3. A trigger refuses every `UPDATE` and `DELETE` on `audit_logs`, so the log can only grow, even through the API's own database user.
4. Actions recorded:

| Action | When |
| ------ | ---- |
| `organization.bootstrap` | `make bootstrap` created or refreshed the organization and its administrator |
| `auth.login`, `auth.logout` | A session started or ended |
| `auth.login_rejected`, `auth.login_denied` | A sign-in was refused, with the reason |
| `account.access_requested`, `account.access_attempt` | A new user asked for access, or tried again while pending |
| `account.google_linked`, `account.email_changed` | A user was linked to their Google account, or their email changed in Google Workspace |
| `user.approve`, `user.reject` | An access request was decided |
| `user.update`, `user.enable`, `user.disable`, `user.sessions_revoked` | An administrator changed a user |
| `credential.create`, `credential.update`, `credential.delete` | A credential was created, changed or deleted |
| `credential.view`, `credential.copy` | A password was shown or copied |
| `credential.view_previous`, `credential.copy_previous` | An old password was shown or copied |
| `audit.export` | An administrator exported the audit log as CSV |

5. Administrators read the log back through the `/api/audit` routes, over a window of up to 180 days set in `config/audit_config.py`. The window only limits what is shown: older records stay in the log.

## How Rate Limiting Works

1. Limits are kept in Redis by Flask-Limiter and keyed by the user when signed in and by the client IP otherwise. Responses carry the `X-RateLimit-*` headers. The values live in `config/limits_config.py`:

| Route | Limit |
| ----- | ----- |
| Every route by default | 120 per minute |
| `/health` | 60 per minute |
| `/api/auth/google` | 10 per minute per IP |
| `/api/auth/refresh` | 30 per minute |
| Reads | 200 per minute |
| Changes | 60 per minute |
| Reveal and copy of passwords | 30 per minute |

2. Five refused sign-ins from the same IP within 15 minutes block sign-in from that IP for 15 minutes. A successful sign-in clears the count. Requests still waiting for approval are not counted as failures.
3. A client that keeps hitting the limits is warned on the third time within 5 minutes and blocked for 30 minutes on the fourth, answering `403` with the minutes left.

## License

This project is licensed under the terms of the [Apache License 2.0](http://www.apache.org/licenses/LICENSE-2.0). See the [LICENSE](./LICENSE) file for details.
