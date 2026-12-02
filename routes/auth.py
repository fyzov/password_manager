import sqlite3
from datetime import UTC, datetime

from flask import Blueprint, current_app, jsonify, request, session
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import generate_csrf
from pydantic import ValidationError

from logic.audit import audit
from logic.database import User, execute_db, query_db
from logic.extensions import limiter
from logic.schemas import LoginPayload, RegisterPayload, validation_error_message
from logic.security import (
    as_text,
    get_dummy_salt,
    hash_auth_key,
    needs_rehash,
    verify_auth_key,
)

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/api/salt", methods=["GET"])
@limiter.limit("60 per minute")
def get_salt():
    username = as_text(request.args.get("username"))
    if not username:
        return jsonify({"error": "Username is required."}), 400

    row = query_db("SELECT salt FROM users WHERE username = ?", (username,), one=True)
    salt = (
        row["salt"]
        if row
        else get_dummy_salt(username, current_app.config["SECRET_KEY"])
    )

    return jsonify({"salt": salt})


@auth_bp.route("/api/register", methods=["POST"])
@limiter.limit("10 per minute")
def register():
    client_ip = request.remote_addr or "unknown"
    try:
        payload = RegisterPayload.model_validate(request.get_json(silent=True) or {})
    except ValidationError as exc:
        return jsonify({"error": validation_error_message(exc)}), 400

    auth_hash = hash_auth_key(payload.auth_key)
    now_iso = datetime.now(UTC).isoformat()
    try:
        user_id = execute_db(
            "INSERT INTO users (username, auth_key_hash, salt, created_at) VALUES (?, ?, ?, ?)",
            (payload.username, auth_hash, payload.salt, now_iso),
        )
    except sqlite3.IntegrityError:
        audit("register_taken", username=payload.username, ip=client_ip)
        return jsonify({"error": "Username already taken."}), 409

    user = User(
        id=user_id,
        username=payload.username,
        auth_key_hash=auth_hash,
        salt=payload.salt,
        created_at=now_iso,
    )

    session.clear()
    login_user(user)
    session.permanent = True

    audit("register_success", username=payload.username, ip=client_ip)

    return jsonify(
        {
            "success": True,
            "username": user.username,
            "csrf_token": generate_csrf(),
        }
    ), 201


@auth_bp.route("/api/login", methods=["POST"])
@limiter.limit("20 per minute")
def login():
    client_ip = request.remote_addr or "unknown"
    try:
        payload = LoginPayload.model_validate(request.get_json(silent=True) or {})
    except ValidationError as exc:
        return jsonify({"error": validation_error_message(exc)}), 400

    row = query_db(
        "SELECT id, username, auth_key_hash, salt, created_at FROM users WHERE username = ?",
        (payload.username,),
        one=True,
    )

    stored_hash = row["auth_key_hash"] if row else None
    is_valid = verify_auth_key(stored_hash, payload.auth_key)

    if not row or not is_valid:
        audit("login_failed", username=payload.username, ip=client_ip)
        return jsonify({"error": "Invalid credentials."}), 401

    if needs_rehash(stored_hash):
        execute_db(
            "UPDATE users SET auth_key_hash = ? WHERE id = ?",
            (hash_auth_key(payload.auth_key), row["id"]),
        )

    user = User(
        id=row["id"],
        username=row["username"],
        auth_key_hash=row["auth_key_hash"],
        salt=row["salt"],
        created_at=row["created_at"],
    )

    session.clear()
    login_user(user)
    session.permanent = True

    audit("login_success", username=payload.username, ip=client_ip)

    return jsonify(
        {
            "success": True,
            "username": user.username,
            "csrf_token": generate_csrf(),
        }
    )


@auth_bp.route("/api/logout", methods=["POST"])
@login_required
def logout():
    username = current_user.username
    client_ip = request.remote_addr or "unknown"
    logout_user()
    session.clear()
    audit("logout", username=username, ip=client_ip)
    return jsonify({"success": True})
