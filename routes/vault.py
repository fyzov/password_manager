from datetime import UTC, datetime

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required
from pydantic import ValidationError

from logic.audit import audit
from logic.database import execute_db, query_db
from logic.schemas import INVALID_PAYLOAD_ERROR, VaultEntryPayload

vault_bp = Blueprint("vault", __name__)

MAX_ENTRIES_PER_USER = 5_000


@vault_bp.route("/api/entries", methods=["GET"])
@login_required
def list_entries():
    rows = query_db(
        "SELECT id, iv, encrypted_data, updated_at FROM vault_entries WHERE user_id = ? ORDER BY updated_at DESC",
        (current_user.id,),
    )

    return jsonify(
        [
            {
                "id": row["id"],
                "iv": row["iv"],
                "encrypted_data": row["encrypted_data"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]
    )


@vault_bp.route("/api/entries", methods=["POST"])
@login_required
def create_entry():
    try:
        payload = VaultEntryPayload.model_validate(request.get_json(silent=True) or {})
    except ValidationError:
        return jsonify({"error": INVALID_PAYLOAD_ERROR}), 400

    count_row = query_db(
        "SELECT COUNT(*) AS cnt FROM vault_entries WHERE user_id = ?",
        (current_user.id,),
        one=True,
    )
    if int(count_row["cnt"]) >= MAX_ENTRIES_PER_USER:
        return jsonify({"error": "Entry limit reached for this vault."}), 400

    now_iso = datetime.now(UTC).isoformat()
    entry_id = execute_db(
        "INSERT INTO vault_entries (user_id, iv, encrypted_data, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        (current_user.id, payload.iv, payload.encrypted_data, now_iso, now_iso),
    )

    return jsonify({"id": entry_id}), 201


@vault_bp.route("/api/entries/<int:entry_id>", methods=["PUT"])
@login_required
def update_entry(entry_id: int):
    entry = query_db(
        "SELECT id FROM vault_entries WHERE id = ? AND user_id = ?",
        (entry_id, current_user.id),
        one=True,
    )
    if not entry:
        return jsonify({"error": "Entry not found."}), 404

    try:
        payload = VaultEntryPayload.model_validate(request.get_json(silent=True) or {})
    except ValidationError:
        return jsonify({"error": INVALID_PAYLOAD_ERROR}), 400

    now_iso = datetime.now(UTC).isoformat()
    execute_db(
        "UPDATE vault_entries SET iv = ?, encrypted_data = ?, updated_at = ? WHERE id = ? AND user_id = ?",
        (payload.iv, payload.encrypted_data, now_iso, entry_id, current_user.id),
    )

    return jsonify({"success": True})


@vault_bp.route("/api/entries/<int:entry_id>", methods=["DELETE"])
@login_required
def delete_entry(entry_id: int):
    entry = query_db(
        "SELECT id FROM vault_entries WHERE id = ? AND user_id = ?",
        (entry_id, current_user.id),
        one=True,
    )
    if not entry:
        return jsonify({"error": "Entry not found."}), 404

    execute_db(
        "DELETE FROM vault_entries WHERE id = ? AND user_id = ?",
        (entry_id, current_user.id),
    )

    audit("entry_deleted", user_id=current_user.id, entry_id=entry_id)
    return jsonify({"success": True})
