from datetime import datetime, timezone
from flask import request
from flask_socketio import join_room, emit
from app.extensions import socketio, db
from app.middleware.auth import get_authenticated_session
from app.models.conversation import Conversation
from app.models.message import Message
from app.models.user import User
from app.services.presence import presence_registry, mark_user_last_seen
from app.utils.security import contains_forbidden_key_fields


def _relevant_peer_ids(user_id: int) -> list[int]:
    convs = Conversation.query.filter(
        (Conversation.participant_one_id == user_id) | (Conversation.participant_two_id == user_id)
    ).all()
    peers = []
    for c in convs:
        other_id = c.participant_two_id if c.participant_one_id == user_id else c.participant_one_id
        peers.append(other_id)
    return peers


@socketio.on("connect")
def handle_connect():
    user, _ = get_authenticated_session()
    if not user:
        return False  # Reject unauthenticated sockets

    join_room(f"user_{user.id}")
    went_online = presence_registry.connect(user.id, request.sid)
    if went_online:
        for peer_id in _relevant_peer_ids(user.id):
            emit("user_online", {"user_id": user.id}, room=f"user_{peer_id}")


@socketio.on("disconnect")
def handle_disconnect():
    user_id, went_offline = presence_registry.disconnect(request.sid)
    if user_id and went_offline:
        mark_user_last_seen(db, User, user_id)
        now_iso = datetime.now(timezone.utc).isoformat()
        for peer_id in _relevant_peer_ids(user_id):
            emit("user_offline", {"user_id": user_id, "last_seen": now_iso}, room=f"user_{peer_id}")


@socketio.on("typing_start")
def handle_typing_start(data):
    user, _ = get_authenticated_session()
    if not user or not isinstance(data, dict):
        return
    conv_uuid = data.get("conversation_id")
    conv = Conversation.query.filter_by(conversation_uuid=conv_uuid).first()
    if not conv or not conv.has_participant(user.id):
        return
    peer = conv.other_participant(user.id)
    emit(
        "typing_start",
        {"conversation_id": conv_uuid, "user_id": user.id},
        room=f"user_{peer.id}",
    )


@socketio.on("typing_stop")
def handle_typing_stop(data):
    user, _ = get_authenticated_session()
    if not user or not isinstance(data, dict):
        return
    conv_uuid = data.get("conversation_id")
    conv = Conversation.query.filter_by(conversation_uuid=conv_uuid).first()
    if not conv or not conv.has_participant(user.id):
        return
    peer = conv.other_participant(user.id)
    emit(
        "typing_stop",
        {"conversation_id": conv_uuid, "user_id": user.id},
        room=f"user_{peer.id}",
    )


@socketio.on("send_encrypted_message")
def handle_send_encrypted_message(data):
    user, _ = get_authenticated_session()
    if not user or not isinstance(data, dict):
        return {"error": "Unauthorized or invalid payload."}

    forbidden = contains_forbidden_key_fields(data)
    if forbidden:
        return {"error": f"Security policy violation: forbidden field '{forbidden}'."}

    conv = Conversation.query.filter_by(conversation_uuid=data.get("conversation_id")).first()
    if not conv or not conv.has_participant(user.id):
        return {"error": "Forbidden."}

    peer = conv.other_participant(user.id)
    msg = Message(
        message_uuid=data["message_id"],
        conversation_id=conv.id,
        sender_id=user.id,
        recipient_id=peer.id,
        ciphertext=data["ciphertext"],
        nonce=data["nonce"],
        aad_metadata=data["aad_metadata"],
        sequence_number=data["seq"],
        session_id=data["session_id"],
        content_type=data.get("content_type", "text"),
        message_status="sent",
    )
    conv.updated_at = datetime.now(timezone.utc)
    db.session.add(msg)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        return {"error": "Duplicate message or invalid envelope."}

    envelope = msg.to_envelope_dict(conv.conversation_uuid)
    emit("message_stored", {"message_id": msg.message_uuid, "sent_at": envelope["sent_at"]})
    emit("receive_encrypted_message", envelope, room=f"user_{peer.id}")
    return {"ok": True, "message": envelope}


@socketio.on("message_delivered")
def handle_message_delivered(data):
    user, _ = get_authenticated_session()
    if not user or not isinstance(data, dict):
        return
    msg = Message.query.filter_by(message_uuid=data.get("message_id")).first()
    if msg and msg.recipient_id == user.id and msg.message_status == "sent":
        msg.message_status = "delivered"
        msg.delivered_at = datetime.now(timezone.utc)
        db.session.commit()
        emit(
            "message_delivered",
            {"message_id": msg.message_uuid, "delivered_at": msg.delivered_at.isoformat()},
            room=f"user_{msg.sender_id}",
        )


@socketio.on("message_read")
def handle_message_read(data):
    user, _ = get_authenticated_session()
    if not user or not isinstance(data, dict):
        return
    msg = Message.query.filter_by(message_uuid=data.get("message_id")).first()
    if msg and msg.recipient_id == user.id and msg.message_status != "read":
        now = datetime.now(timezone.utc)
        if not msg.delivered_at:
            msg.delivered_at = now
        msg.message_status = "read"
        msg.read_at = now
        db.session.commit()
        emit(
            "message_read",
            {"message_id": msg.message_uuid, "read_at": msg.read_at.isoformat()},
            room=f"user_{msg.sender_id}",
        )
