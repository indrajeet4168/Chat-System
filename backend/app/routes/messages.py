from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, g, current_app
from marshmallow import Schema, fields, ValidationError, validate
from sqlalchemy.exc import IntegrityError
from app.extensions import db, limiter, socketio
from app.models.conversation import Conversation
from app.models.message import Message
from app.middleware.auth import login_required, csrf_required

messages_bp = Blueprint("messages", __name__, url_prefix="/api")


class SendMessageSchema(Schema):
    v = fields.Int(required=True, validate=validate.Equal(1))
    message_id = fields.Str(required=True, validate=validate.Length(min=8, max=64))
    conversation_id = fields.Str(required=True, validate=validate.Length(min=8, max=64))
    session_id = fields.Str(required=True, validate=validate.Length(min=8, max=128))
    recipient_id = fields.Int(required=True)
    seq = fields.Int(required=True, validate=validate.Range(min=1))
    nonce = fields.Str(required=True, validate=validate.Length(min=12, max=64))
    ciphertext = fields.Str(required=True, validate=validate.Length(min=16, max=24576))
    aad_metadata = fields.Str(required=True, validate=validate.Length(min=2, max=4096))
    content_type = fields.Str(load_default="text", validate=validate.OneOf(["text", "file"]))


@messages_bp.route("/conversations/<string:conv_uuid>/messages", methods=["GET"])
@login_required
def get_messages(conv_uuid: str):
    conv = Conversation.query.filter_by(conversation_uuid=conv_uuid).first()
    if not conv:
        return jsonify({"error": "Conversation not found."}), 404
    if not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Forbidden: not a participant."}), 403

    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 50, type=int)))

    pagination = (
        Message.query.filter_by(conversation_id=conv.id)
        .order_by(Message.sent_at.asc(), Message.id.asc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    return (
        jsonify(
            {
                "messages": [m.to_envelope_dict(conv.conversation_uuid) for m in pagination.items],
                "page": page,
                "per_page": per_page,
                "total": pagination.total,
                "pages": pagination.pages,
            }
        ),
        200,
    )


@messages_bp.route("/messages", methods=["POST"])
@login_required
@csrf_required
@limiter.limit("60 per minute")
def send_message():
    try:
        data = SendMessageSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    if len(data["ciphertext"]) > current_app.config["MAX_CIPHERTEXT_BYTES"]:
        return jsonify({"error": "Encrypted payload exceeds maximum allowed size."}), 413

    conv = Conversation.query.filter_by(conversation_uuid=data["conversation_id"]).first()
    if not conv:
        return jsonify({"error": "Conversation not found."}), 404
    if not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Forbidden: not a participant."}), 403
    if not conv.has_participant(data["recipient_id"]) or data["recipient_id"] == g.current_user.id:
        return jsonify({"error": "Invalid recipient for this conversation."}), 400

    msg = Message(
        message_uuid=data["message_id"],
        conversation_id=conv.id,
        sender_id=g.current_user.id,
        recipient_id=data["recipient_id"],
        ciphertext=data["ciphertext"],
        nonce=data["nonce"],
        aad_metadata=data["aad_metadata"],
        sequence_number=data["seq"],
        session_id=data["session_id"],
        content_type=data["content_type"],
        message_status="sent",
    )
    conv.updated_at = datetime.now(timezone.utc)
    db.session.add(msg)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Duplicate message_id or sequence_number rejected."}), 409

    envelope = msg.to_envelope_dict(conv.conversation_uuid)
    socketio.emit("receive_encrypted_message", envelope, room=f"user_{data['recipient_id']}")
    return jsonify({"message": envelope}), 201


@messages_bp.route("/messages/<string:message_uuid>/delivered", methods=["POST"])
@login_required
@csrf_required
def mark_delivered(message_uuid: str):
    msg = Message.query.filter_by(message_uuid=message_uuid).first()
    if not msg:
        return jsonify({"error": "Message not found."}), 404
    if msg.recipient_id != g.current_user.id:
        return jsonify({"error": "Forbidden."}), 403
    if msg.message_status == "sent":
        msg.message_status = "delivered"
        msg.delivered_at = datetime.now(timezone.utc)
        db.session.commit()
        socketio.emit(
            "message_delivered",
            {
                "message_id": msg.message_uuid,
                "delivered_at": msg.delivered_at.isoformat(),
            },
            room=f"user_{msg.sender_id}",
        )
    return jsonify({"status": msg.message_status}), 200


@messages_bp.route("/messages/<string:message_uuid>/read", methods=["POST"])
@login_required
@csrf_required
def mark_read(message_uuid: str):
    msg = Message.query.filter_by(message_uuid=message_uuid).first()
    if not msg:
        return jsonify({"error": "Message not found."}), 404
    if msg.recipient_id != g.current_user.id:
        return jsonify({"error": "Forbidden."}), 403
    now = datetime.now(timezone.utc)
    if msg.message_status != "read":
        if not msg.delivered_at:
            msg.delivered_at = now
        msg.message_status = "read"
        msg.read_at = now
        db.session.commit()
        socketio.emit(
            "message_read",
            {
                "message_id": msg.message_uuid,
                "read_at": msg.read_at.isoformat(),
            },
            room=f"user_{msg.sender_id}",
        )
    return jsonify({"status": msg.message_status}), 200
