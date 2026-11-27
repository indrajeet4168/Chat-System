from datetime import datetime, timezone
from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class SecurityEvent(db.Model):
    __tablename__ = "security_events"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)
    event_description = db.Column(db.String(512), nullable=False)
    severity = db.Column(db.String(16), nullable=False, default="info", index=True)  # info, low, medium, high, critical
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    related_conversation_id = db.Column(
        db.Integer, db.ForeignKey("conversations.id", ondelete="SET NULL"), nullable=True
    )
    verification_status = db.Column(db.String(32), nullable=False, default="recorded")
    is_simulation = db.Column(db.Boolean, nullable=False, default=False, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "event_type": self.event_type,
            "event_description": self.event_description,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "related_conversation_id": self.related_conversation_id,
            "verification_status": self.verification_status,
            "is_simulation": self.is_simulation,
        }
