# ZeroVault

**Zero-knowledge password manager** built with Flask and the browser's WebCrypto API.

Your master password never leaves the browser. Vault entries are encrypted client-side with
AES-256-GCM before they are sent to the server, which stores only ciphertext it cannot decrypt.

## Features

- **Zero-knowledge architecture** — encryption/decryption happens entirely in the browser; the server never sees the master password, encryption keys, or entry data
- **AES-256-GCM** encryption with a fresh random IV per entry (WebCrypto, 12-byte IV)
- **Key derivation** with PBKDF2-HMAC-SHA-256 (600,000 iterations) — one master password yields a separate auth key and encryption key
- **Argon2id** hashing of the auth key on the server (with automatic upgrade from legacy scrypt hashes)
- **Password generator** with length/charset options, entropy estimate, and strength meter
- **Breach checking** via the Have I Been Pwned k-anonymity API (only the first 5 hex chars of the SHA-1 hash ever leave the browser)
- **Vault organization** — folders/tags, client-side search, copy-to-clipboard, reveal-on-demand passwords
- **Encrypted export/import** (`zerovault-encrypted-v1` format) — backups stay encrypted at rest
- **Session hygiene** — auto-lock after 15 minutes of inactivity, auto-hide revealed passwords (15 s), auto-clear clipboard (30 s)
- **Hardened HTTP stack** — CSP (Flask-Talisman), CSRF protection (Flask-WTF), rate limiting (Flask-Limiter), SameSite/HttpOnly cookies, login rate limits with anti-enumeration dummy salts
- **Audit log** for security-relevant events (logins, failed logins, deletions) with locked-down file permissions
- **Light & dark themes** with `prefers-color-scheme` support

## How it works

```
 Master password
       │
       ▼
 PBKDF2-HMAC-SHA-256 (600k iterations, 32-byte salt)      ← browser only
       │
       ├─► auth key (32 B) ──────────────► server: Argon2id hash  → users.auth_key_hash
       │
       └─► encryption key (32 B, AES-256-GCM)               ← never leaves the browser
                │
                ▼
        entry JSON {title, username, password, url, notes, tags, folder}
                │  AES-256-GCM + random IV
                ▼
        server stores {iv, encrypted_data}  →  vault_entries
```

1. **Registration** — the browser generates a random salt and derives 64 bytes via PBKDF2. The first half is the *auth key* (proof of password knowledge, sent to the server and hashed with Argon2id); the second half is the *encryption key* (kept in `sessionStorage` only).
2. **Login / unlock** — the server returns the account salt, the browser re-derives both keys and sends only the auth key for verification. A wrong password can never decrypt anything even if the database leaks.
3. **Entries** — each record is encrypted as one JSON blob with AES-256-GCM before upload. The server stores just `iv` + `encrypted_data`.

> **Important:** because the server cannot decrypt anything, a lost master password means lost data. There is no recovery flow by design.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python ≥ 3.11, Flask 3 |
| Database | SQLite (WAL mode, raw `sqlite3`) |
| Crypto (server) | `argon2-cffi` (Argon2id), HMAC-SHA-256 |
| Crypto (client) | WebCrypto API (PBKDF2, AES-GCM), SHA-1 for HIBP |
| Security | Flask-Login, Flask-WTF (CSRF), Flask-Limiter, Flask-Talisman |
| Validation | Pydantic v2 |
| Frontend | Vanilla JS (ES modules), Jinja2 templates, CSS (light/dark themes) |
| Server | Flask dev server / Gunicorn |
| Packaging | [uv](https://github.com/astral-sh/uv) |

## Getting started

### Prerequisites

- Python 3.11+
- [uv](https://docs.astral.sh/uv/getting-started/installation/) (recommended) or plain `pip`

### Install & run (development)

```bash
git clone <repo-url> password_manager
cd password_manager

uv sync                # create .venv and install dependencies
uv run python main.py  # starts dev server on http://127.0.0.1:5000
```

Without uv:

```bash
python -m venv .venv
source .venv/bin/activate
pip install flask gunicorn argon2-cffi flask-login flask-wtf flask-limiter flask-talisman pydantic
python main.py
```

The SQLite database, secret key, and audit log are created automatically on first start inside
`instance/` (permissions are tightened to `0700`/`0600`).

### Run (production)

```bash
gunicorn --workers 4 --bind 0.0.0.0:8000 main:app
```

Put it behind HTTPS (e.g. a reverse proxy). Set `SESSION_COOKIE_SECURE=1` (the default outside
`FLASK_ENV=development`) and `TRUSTED_PROXY_COUNT=1` when running behind a proxy so client IPs
and HTTPS detection work correctly with rate limiting.

## Configuration

All configuration is done via environment variables.

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | auto-generated in `instance/secret_key` | Flask session secret (`secrets.token_hex(32)` is written on first run if unset) |
| `DATABASE_PATH` | `instance/vault.db` | Path to the SQLite database |
| `SESSION_COOKIE_SECURE` | `1` unless `FLASK_ENV=development` | Send session cookies only over HTTPS |
| `FLASK_ENV` | `""` (`development` when run via `python main.py`) | Runtime environment |
| `FLASK_DEBUG` | `""` | `1`/`true` enables the Flask debug mode (never in production) |
| `TRUSTED_PROXY_COUNT` | `0` | Number of trusted reverse proxies (enables `ProxyFix` when > 0) |

## Project structure

```
.
├── main.py                  # entrypoint: create_app() + dev server / gunicorn target
├── pyproject.toml           # dependencies & uv metadata
├── app/
│   └── __init__.py          # application factory (extensions, blueprints, security headers)
├── logic/
│   ├── config.py            # Config class, env handling, secret key resolution
│   ├── database.py          # SQLite access, schema bootstrap, User model
│   ├── security.py          # Argon2id hashing, legacy scrypt verify, anti-enumeration dummy salt
│   ├── schemas.py           # Pydantic request validation models
│   ├── audit.py             # audit event logging
│   └── extensions.py        # csrf, limiter, login_manager, talisman instances
├── routes/
│   ├── views.py             # HTML pages: /, /login, /register
│   ├── auth.py              # auth API: salt, register, login, logout
│   └── vault.py             # vault API: entry CRUD
├── frontend/
│   ├── templates/           # Jinja2 templates (base, login, register, dashboard)
│   └── static/
│       ├── js/              # crypto.js (WebCrypto), vault.js, generator.js, api.js, ...
│       └── css/             # styles + light/dark themes
└── instance/                # runtime data (gitignored): vault.db, secret_key, audit.log
```

## API overview

All `/api/*` endpoints return JSON and require an authenticated session except where noted.
Mutating requests must include the `X-CSRF-Token` header.

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/salt` | — | Client salt for a username (dummy salt for unknown users; 60 req/min) |
| `POST` | `/api/register` | — | Create account (`username`, `auth_key`, `salt`); 10 req/min |
| `POST` | `/api/login` | — | Verify auth key and open session; 20 req/min |
| `POST` | `/api/logout` | ✓ | End session |
| `GET` | `/api/entries` | ✓ | List entries (`id`, `iv`, `encrypted_data`, `updated_at`) |
| `POST` | `/api/entries` | ✓ | Create entry (max 5,000 per user, 1 MB payload) |
| `PUT` | `/api/entries/<id>` | ✓ | Update entry |
| `DELETE` | `/api/entries/<id>` | ✓ | Delete entry (audited) |

### Data model

| `users` | `vault_entries` |
|---|---|
| `id`, `username` (unique), `auth_key_hash` (Argon2id), `salt`, `created_at` | `id`, `user_id` (FK, cascade), `iv`, `encrypted_data`, `created_at`, `updated_at` |

Entry contents (`title`, `username`, `password`, `url`, `notes`, `tags`, `folder`) exist **only
inside the ciphertext** — the database holds no plaintext columns for them.

## Security notes

- The auth key sent to the server proves knowledge of the master password but cannot be used to decrypt the vault — even a compromised server learns nothing useful from it.
- `/api/salt` returns a deterministic HMAC-based dummy salt for unknown usernames to prevent account enumeration.
- CSRF tokens are issued per session and sent via the `X-CSRF-Token` header on every mutating request.
- A strict CSP (`default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`) is enforced; the only external endpoint allowed is `api.pwnedpasswords.com`.
- Session cookies are `HttpOnly`, `SameSite=Lax`, secure by default; sessions last 12 hours; session state is cleared before login to prevent fixation.
- The audit log records registrations, logins (success/failure), logouts, and entry deletions.

## Roadmap / known limitations

- No automated tests or CI yet
- No account recovery — by design (zero-knowledge), but a passphrase hint or recovery-key flow could be added
- No multi-device key exchange beyond re-entering the master password
- Schema changes require manual migration (`CREATE TABLE IF NOT EXISTS` only)
- Single SQLite database — fine for personal/small-team use, not for horizontal scaling

## License

No license has been chosen yet. All rights reserved until a license is added.
