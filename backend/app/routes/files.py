import json
import os
import re
import uuid
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, g, current_app, send_file
from app.extensions import db, limiter
from app.models.conversation import Conversation
from app.models.encrypted_file import EncryptedFile
from app.middleware.auth import login_required, csrf_required

files_bp = Blueprint("files", __name__, url_prefix="/api/files")

ALLOWED_MIME_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "text/plain",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}


def sanitize_filename(name: str) -> str:
    base = os.path.basename(name or "encrypted.bin")
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base)
    return cleaned[:120] or "encrypted.bin"


@files_bp.route("/upload", methods=["POST"])
@login_required
@csrf_required
@limiter.limit("20 per minute")
def upload_encrypted_file():
    conv_uuid = request.form.get("conversation_id")
    metadata_raw = request.form.get("metadata_blob")
    content_hash = request.form.get("content_hash")
    declared_mime = request.form.get("declared_mime", "application/octet-stream")
    file_obj = request.files.get("ciphertext_blob")

    if not conv_uuid or not metadata_raw or not content_hash or not file_obj:
        return jsonify({"error": "Missing required encrypted file fields."}), 400

    if declared_mime not in ALLOWED_MIME_TYPES:
        return jsonify({"error": f"Unsupported file MIME type: {declared_mime}"}), 400

    conv = Conversation.query.filter_by(conversation_uuid=conv_uuid).first()
    if not conv or not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Conversation not found or forbidden."}), 403

    raw_bytes = file_obj.read()
    max_bytes = current_app.config.get("MAX_FILE_BYTES", 10 * 1024 * 1024) + 65536
    if len(raw_bytes) == 0 or len(raw_bytes) > max_bytes:
        return jsonify({"error": "Encrypted file size is out of allowed bounds (max 10 MB)."}), 413

    try:
        meta = json.loads(metadata_raw)
        if "file_key" in meta or "key" in meta:
            return jsonify({"error": "Security policy violation: never upload file keys to the server."}), 400
    except json.JSONDecodeError:
        return jsonify({"error": "Invalid metadata_blob JSON."}), 400

    upload_dir = current_app.config["UPLOAD_FOLDER"]
    os.makedirs(upload_dir, exist_ok=True)
    file_uuid = str(uuid.uuid4())
    storage_path = os.path.join(upload_dir, f"{file_uuid}.enc")
    with open(storage_path, "wb") as f:
        f.write(raw_bytes)

    rec = EncryptedFile(
        file_uuid=file_uuid,
        conversation_id=conv.id,
        uploader_id=g.current_user.id,
        storage_path=storage_path,
        ciphertext_size=len(raw_bytes),
        metadata_blob=json.dumps(
            {
                "sanitized_name": sanitize_filename(meta.get("name", "file.bin")),
                "declared_mime": declared_mime,
                "iv": meta.get("iv"),
                "original_size": meta.get("original_size"),
                "chunk_count": meta.get("chunk_count", 1),
            }
        ),
        content_hash=content_hash[:128],
    )
    db.session.add(rec)
    db.session.commit()

    return jsonify({"file": rec.to_dict()}), 201


@files_bp.route("/conversation/<string:conv_uuid>", methods=["GET"])
@login_required
def list_conversation_files(conv_uuid: str):
    conv = Conversation.query.filter_by(conversation_uuid=conv_uuid).first()
    if not conv or not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Conversation not found or forbidden."}), 403
    files = (
        EncryptedFile.query.filter_by(conversation_id=conv.id, deleted_at=None)
        .order_by(EncryptedFile.created_at.desc())
        .all()
    )
    return jsonify({"files": [f.to_dict() for f in files]}), 200


@files_bp.route("/<string:file_uuid>/download", methods=["GET"])
@login_required
def download_encrypted_file(file_uuid: str):
    rec = EncryptedFile.query.filter_by(file_uuid=file_uuid, deleted_at=None).first()
    if not rec:
        return jsonify({"error": "Encrypted file not found."}), 404
    conv = db.session.get(Conversation, rec.conversation_id)
    if not conv or not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Forbidden: not a conversation participant."}), 403
    if not os.path.exists(rec.storage_path):
        return jsonify({"error": "Encrypted file blob missing on storage."}), 404
    return send_file(rec.storage_path, as_attachment=True, download_name=f"{rec.file_uuid}.enc")


@files_bp.route("/<string:file_uuid>", methods=["DELETE"])
@login_required
@csrf_required
def delete_encrypted_file(file_uuid: str):
    rec = EncryptedFile.query.filter_by(file_uuid=file_uuid, deleted_at=None).first()
    if not rec:
        return jsonify({"error": "Encrypted file not found."}), 404
    if rec.uploader_id != g.current_user.id:
        return jsonify({"error": "Forbidden: only the uploader can delete this file."}), 403

    rec.deleted_at = datetime.now(timezone.utc)
    if os.path.exists(rec.storage_path):
        try:
            os.remove(rec.storage_path)
        except OSError:
            pass
    db.session.commit()
    return jsonify({"message": "Encrypted file deleted."}), 200
