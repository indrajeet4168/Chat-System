import json
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify, g
from marshmallow import Schema, fields, ValidationError
from app.extensions import db, socketio
from app.models.conversation import Conversation
from app.models.key_exchange import KeyExchangeRecord
from app.middleware.auth import login_required, csrf_required
from app.services.security_logger import record_security_event

key_exchange_bp = Blueprint("key_exchange", __name__, url_prefix="/api/key-exchange")


class OfferSchema(Schema):
    conversation_id = fields.Str(required=True)
    session_id = fields.Str(required=True)
    ephemeral_pub = fields.Str(required=True)
    transcript = fields.Dict(required=True)
    signature = fields.Str(required=True)


class AnswerSchema(Schema):
    conversation_id = fields.Str(required=True)
    session_id = fields.Str(required=True)
    ephemeral_pub = fields.Str(required=True)
    transcript = fields.Dict(required=True)
    signature = fields.Str(required=True)


class ConfirmSchema(Schema):
    conversation_id = fields.Str(required=True)
    session_id = fields.Str(required=True)
    mac = fields.Str(required=True)
    role = fields.Str(required=True)


@key_exchange_bp.route("/initiate", methods=["POST"])
@key_exchange_bp.route("/offer", methods=["POST"])
@login_required
@csrf_required
def offer():
    try:
        data = OfferSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    conv = Conversation.query.filter_by(conversation_uuid=data["conversation_id"]).first()
    if not conv or not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Conversation not found or forbidden."}), 403

    peer = conv.other_participant(g.current_user.id)
    sig_meta = json.dumps({"offer_transcript": data["transcript"], "offer_signature": data["signature"]})
    rec = KeyExchangeRecord(
        conversation_id=conv.id,
        initiator_id=g.current_user.id,
        responder_id=peer.id,
        session_id=data["session_id"],
        initiator_ephemeral_public_key=data["ephemeral_pub"],
        signature_metadata=sig_meta,
        verification_status="offered",
    )
    db.session.add(rec)
    db.session.commit()

    record_security_event(
        event_type="key_exchange_offer",
        description=f"Authenticated X25519 key exchange offer initiated for session {data['session_id'][:8]}...",
        severity="info",
        user_id=g.current_user.id,
        conversation_id=conv.id,
    )

    payload = {
        "conversation_id": conv.conversation_uuid,
        "session_id": data["session_id"],
        "initiator_id": g.current_user.id,
        "ephemeral_pub": data["ephemeral_pub"],
        "transcript": data["transcript"],
        "signature": data["signature"],
    }
    socketio.emit("key_exchange_offer", payload, room=f"user_{peer.id}")
    return jsonify({"record": rec.to_dict()}), 201


@key_exchange_bp.route("/answer", methods=["POST"])
@login_required
@csrf_required
def answer():
    try:
        data = AnswerSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    rec = KeyExchangeRecord.query.filter_by(session_id=data["session_id"]).first()
    if not rec or rec.responder_id != g.current_user.id:
        return jsonify({"error": "Key exchange session not found or forbidden."}), 403

    conv = db.session.get(Conversation, rec.conversation_id)
    meta = json.loads(rec.signature_metadata or "{}")
    meta["answer_transcript"] = data["transcript"]
    meta["answer_signature"] = data["signature"]

    rec.responder_ephemeral_public_key = data["ephemeral_pub"]
    rec.signature_metadata = json.dumps(meta)
    rec.verification_status = "answered"
    db.session.commit()

    payload = {
        "conversation_id": conv.conversation_uuid,
        "session_id": data["session_id"],
        "responder_id": g.current_user.id,
        "ephemeral_pub": data["ephemeral_pub"],
        "transcript": data["transcript"],
        "signature": data["signature"],
    }
    socketio.emit("key_exchange_answer", payload, room=f"user_{rec.initiator_id}")
    return jsonify({"record": rec.to_dict()}), 200


@key_exchange_bp.route("/confirm", methods=["POST"])
@login_required
@csrf_required
def confirm():
    try:
        data = ConfirmSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    rec = KeyExchangeRecord.query.filter_by(session_id=data["session_id"]).first()
    if not rec or g.current_user.id not in (rec.initiator_id, rec.responder_id):
        return jsonify({"error": "Key exchange session not found or forbidden."}), 403

    conv = db.session.get(Conversation, rec.conversation_id)
    meta = json.loads(rec.signature_metadata or "{}")
    confirmations = meta.setdefault("confirmations", {})
    confirmations[str(g.current_user.id)] = data["mac"]
    rec.signature_metadata = json.dumps(meta)

    if len(confirmations) >= 2:
        rec.verification_status = "confirmed"
        rec.confirmed_at = datetime.now(timezone.utc)
        record_security_event(
            event_type="key_exchange_confirmed",
            description=f"SCP-1 session {rec.session_id[:8]}... confirmed by both participants.",
            severity="info",
            user_id=g.current_user.id,
            conversation_id=conv.id,
            verification_status="verified",
        )
    db.session.commit()

    peer_id = rec.responder_id if g.current_user.id == rec.initiator_id else rec.initiator_id
    socketio.emit(
        "key_exchange_confirm",
        {
            "conversation_id": conv.conversation_uuid,
            "session_id": rec.session_id,
            "sender_id": g.current_user.id,
            "mac": data["mac"],
            "role": data["role"],
        },
        room=f"user_{peer_id}",
    )
    return jsonify({"record": rec.to_dict()}), 200


@key_exchange_bp.route("/pending/<string:conv_uuid>", methods=["GET"])
@login_required
def pending_for_conversation(conv_uuid: str):
    conv = Conversation.query.filter_by(conversation_uuid=conv_uuid).first()
    if not conv or not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Conversation not found or forbidden."}), 403
    latest = (
        KeyExchangeRecord.query.filter_by(conversation_id=conv.id)
        .order_by(KeyExchangeRecord.created_at.desc())
        .first()
    )
    return jsonify({"record": latest.to_dict() if latest else None}), 200
