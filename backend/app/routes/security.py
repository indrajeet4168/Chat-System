from datetime import datetime, timedelta, timezone
from flask import Blueprint, request, jsonify, g
from marshmallow import Schema, fields, ValidationError, validate
from sqlalchemy import func
from app.extensions import db, socketio
from app.models.user import User
from app.models.conversation import Conversation
from app.models.message import Message
from app.models.key_exchange import KeyExchangeRecord
from app.models.security_event import SecurityEvent
from app.middleware.auth import login_required, csrf_required
from app.services.presence import presence_registry
from app.services.security_logger import record_security_event

security_bp = Blueprint("security", __name__, url_prefix="/api/security")


class ReportSecurityEventSchema(Schema):
    event_type = fields.Str(required=True, validate=validate.Length(min=2, max=64))
    event_description = fields.Str(required=True, validate=validate.Length(min=2, max=512))
    severity = fields.Str(load_default="medium", validate=validate.OneOf(["info", "low", "medium", "high", "critical"]))
    conversation_id = fields.Str(load_default=None, allow_none=True)
    verification_status = fields.Str(load_default="rejected", validate=validate.Length(max=32))
    is_simulation = fields.Bool(load_default=False)


@security_bp.route("/events", methods=["GET"])
@login_required
def get_events():
    severity = request.args.get("severity")
    sim_param = request.args.get("simulation")
    limit = min(200, max(1, request.args.get("limit", 100, type=int)))

    query = SecurityEvent.query
    if not g.current_user.is_admin:
        query = query.filter(
            (SecurityEvent.user_id == g.current_user.id) | (SecurityEvent.is_simulation == True)
        )

    if severity and severity != "all":
        query = query.filter(SecurityEvent.severity == severity)
    if sim_param == "true":
        query = query.filter(SecurityEvent.is_simulation == True)
    elif sim_param == "false":
        query = query.filter(SecurityEvent.is_simulation == False)

    events = query.order_by(SecurityEvent.timestamp.desc()).limit(limit).all()
    return jsonify({"events": [e.to_dict() for e in events]}), 200


@security_bp.route("/report", methods=["POST"])
@login_required
@csrf_required
def report_event():
    """Metadata-only client security reporting endpoint (e.g. GCM tampering, replay, MITM simulation)."""
    try:
        data = ReportSecurityEventSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    conv_id = None
    if data.get("conversation_id"):
        conv = Conversation.query.filter_by(conversation_uuid=data["conversation_id"]).first()
        if conv and conv.has_participant(g.current_user.id):
            conv_id = conv.id

    evt = record_security_event(
        event_type=data["event_type"],
        description=data["event_description"],
        severity=data["severity"],
        user_id=g.current_user.id,
        conversation_id=conv_id,
        verification_status=data["verification_status"],
        is_simulation=data["is_simulation"],
    )

    if data["severity"] in ("high", "critical") and not data["is_simulation"]:
        socketio.emit("security_alert", evt.to_dict(), room=f"user_{g.current_user.id}")

    return jsonify({"event": evt.to_dict()}), 201


@security_bp.route("/statistics", methods=["GET"])
@login_required
def get_statistics():
    sim_param = request.args.get("simulation")
    uid = g.current_user.id
    is_admin = bool(g.current_user.is_admin)

    registered_users = User.query.filter_by(account_status="active").count()
    online_users = presence_registry.online_count()

    if is_admin:
        active_conversations = Conversation.query.count()
        total_encrypted_messages = Message.query.count()
        successful_kex = KeyExchangeRecord.query.filter_by(verification_status="confirmed").count()
        failed_kex = KeyExchangeRecord.query.filter(KeyExchangeRecord.verification_status == "failed").count()
    else:
        active_conversations = Conversation.query.filter(
            (Conversation.participant_one_id == uid) | (Conversation.participant_two_id == uid)
        ).count()
        total_encrypted_messages = Message.query.filter(
            (Message.sender_id == uid) | (Message.recipient_id == uid)
        ).count()
        successful_kex = KeyExchangeRecord.query.filter(
            ((KeyExchangeRecord.initiator_id == uid) | (KeyExchangeRecord.responder_id == uid)),
            KeyExchangeRecord.verification_status == "confirmed",
        ).count()
        failed_kex = KeyExchangeRecord.query.filter(
            ((KeyExchangeRecord.initiator_id == uid) | (KeyExchangeRecord.responder_id == uid)),
            KeyExchangeRecord.verification_status == "failed",
        ).count()

    evt_q = SecurityEvent.query
    if not is_admin:
        evt_q = evt_q.filter((SecurityEvent.user_id == uid) | (SecurityEvent.is_simulation == True))
    if sim_param == "true":
        evt_q = evt_q.filter(SecurityEvent.is_simulation == True)
    elif sim_param == "false":
        evt_q = evt_q.filter(SecurityEvent.is_simulation == False)

    failed_auth_attempts = evt_q.filter(SecurityEvent.event_type.in_(["login_failed", "login_locked"])).count()
    detected_attacks = evt_q.filter(
        SecurityEvent.event_type.in_(
            [
                "mitm_detected",
                "replay_detected",
                "tampering_detected",
                "signature_invalid",
                "identity_key_changed",
                "aad_mismatch",
            ]
        )
    ).count()
    rejected_tampered_messages = evt_q.filter(
        SecurityEvent.event_type.in_(["tampering_detected", "gcm_auth_failed"])
    ).count()

    # Delivery statistics
    msg_q = Message.query
    if not is_admin:
        msg_q = msg_q.filter((Message.sender_id == uid) | (Message.recipient_id == uid))
    sent_only = msg_q.filter_by(message_status="sent").count()
    delivered = msg_q.filter_by(message_status="delivered").count()
    read = msg_q.filter_by(message_status="read").count()

    # Recent 7-day buckets for charts
    now = datetime.now(timezone.utc)
    days = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(6, -1, -1)]
    msg_by_day = {d: 0 for d in days}
    attack_by_day = {d: 0 for d in days}

    cutoff = now - timedelta(days=7)
    for m in msg_q.filter(Message.sent_at >= cutoff).all():
        d = m.sent_at.strftime("%Y-%m-%d")
        if d in msg_by_day:
            msg_by_day[d] += 1

    for e in evt_q.filter(
        SecurityEvent.timestamp >= cutoff,
        SecurityEvent.severity.in_(["medium", "high", "critical"]),
    ).all():
        d = e.timestamp.strftime("%Y-%m-%d")
        if d in attack_by_day:
            attack_by_day[d] += 1

    timeline = [
        {
            "date": d[5:],
            "encrypted_messages": msg_by_day[d],
            "security_incidents": attack_by_day[d],
        }
        for d in days
    ]

    return (
        jsonify(
            {
                "scope": "global_admin" if is_admin else "user",
                "cards": {
                    "registered_users": registered_users,
                    "online_users": online_users,
                    "active_conversations": active_conversations,
                    "total_encrypted_messages": total_encrypted_messages,
                    "successful_key_exchanges": successful_kex,
                    "failed_key_exchanges": failed_kex,
                    "failed_auth_attempts": failed_auth_attempts,
                    "detected_attacks": detected_attacks,
                    "rejected_tampered_messages": rejected_tampered_messages,
                },
                "delivery_stats": [
                    {"status": "Sent", "count": sent_only},
                    {"status": "Delivered", "count": delivered},
                    {"status": "Read", "count": read},
                ],
                "key_exchange_stats": [
                    {"name": "Confirmed", "value": successful_kex},
                    {"name": "Failed / Rejected", "value": failed_kex + evt_q.filter_by(event_type="signature_invalid").count()},
                ],
                "timeline": timeline,
            }
        ),
        200,
    )
