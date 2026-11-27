from app.extensions import db
from app.models.security_event import SecurityEvent


def record_security_event(
    event_type: str,
    description: str,
    severity: str = "info",
    user_id: int | None = None,
    conversation_id: int | None = None,
    verification_status: str = "recorded",
    is_simulation: bool = False,
):
    """Record metadata-only security events. Never include plaintext, passwords, or keys."""
    evt = SecurityEvent(
        user_id=user_id,
        event_type=event_type,
        event_description=description[:512],
        severity=severity,
        related_conversation_id=conversation_id,
        verification_status=verification_status,
        is_simulation=is_simulation,
    )
    db.session.add(evt)
    db.session.commit()
    return evt
