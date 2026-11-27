from flask import Blueprint, request, jsonify, g
from marshmallow import Schema, fields, ValidationError
from app.extensions import db
from app.models.conversation import Conversation
from app.models.message import Message
from app.models.user import User
from app.middleware.auth import login_required, csrf_required
from app.services.presence import presence_registry

conversations_bp = Blueprint("conversations", __name__, url_prefix="/api/conversations")


class CreateConversationSchema(Schema):
    recipient_id = fields.Int(required=True)


def _serialize_conversation(conv: Conversation, current_user_id: int):
    other = conv.other_participant(current_user_id)
    last_msg = (
        Message.query.filter_by(conversation_id=conv.id)
        .order_by(Message.sent_at.desc())
        .first()
    )
    unread_count = Message.query.filter(
        Message.conversation_id == conv.id,
        Message.recipient_id == current_user_id,
        Message.message_status != "read",
    ).count()

    return {
        "id": conv.id,
        "conversation_uuid": conv.conversation_uuid,
        "participant_one_id": conv.participant_one_id,
        "participant_two_id": conv.participant_two_id,
        "peer": other.to_public_dict(is_online=presence_registry.is_online(other.id)) if other else None,
        "last_message": last_msg.to_envelope_dict(conv.conversation_uuid) if last_msg else None,
        "unread_count": unread_count,
        "created_at": conv.created_at.isoformat() if conv.created_at else None,
        "updated_at": conv.updated_at.isoformat() if conv.updated_at else None,
    }


@conversations_bp.route("", methods=["POST"])
@login_required
@csrf_required
def create_or_get_conversation():
    try:
        data = CreateConversationSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    recipient_id = data["recipient_id"]
    if recipient_id == g.current_user.id:
        return jsonify({"error": "Cannot create a conversation with yourself."}), 400

    peer = User.query.get(recipient_id)
    if not peer:
        return jsonify({"error": "Recipient not found."}), 404

    p1, p2 = sorted([g.current_user.id, recipient_id])
    conv = Conversation.query.filter_by(participant_one_id=p1, participant_two_id=p2).first()
    created = False
    if not conv:
        conv = Conversation(participant_one_id=p1, participant_two_id=p2)
        db.session.add(conv)
        db.session.commit()
        created = True

    return jsonify({"conversation": _serialize_conversation(conv, g.current_user.id)}), (201 if created else 200)


@conversations_bp.route("", methods=["GET"])
@login_required
def list_conversations():
    uid = g.current_user.id
    convs = (
        Conversation.query.filter(
            (Conversation.participant_one_id == uid) | (Conversation.participant_two_id == uid)
        )
        .order_by(Conversation.updated_at.desc())
        .all()
    )
    return jsonify({"conversations": [_serialize_conversation(c, uid) for c in convs]}), 200


@conversations_bp.route("/<string:conv_uuid>", methods=["GET"])
@login_required
def get_conversation(conv_uuid: str):
    conv = Conversation.query.filter_by(conversation_uuid=conv_uuid).first()
    if not conv:
        return jsonify({"error": "Conversation not found."}), 404
    if not conv.has_participant(g.current_user.id):
        return jsonify({"error": "Forbidden: not a participant."}), 403
    return jsonify({"conversation": _serialize_conversation(conv, g.current_user.id)}), 200
