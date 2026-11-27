import uuid
from datetime import datetime, timezone
from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class Conversation(db.Model):
    __tablename__ = "conversations"

    id = db.Column(db.Integer, primary_key=True)
    conversation_uuid = db.Column(
        db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()), index=True
    )
    participant_one_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    participant_two_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    participant_one = db.relationship("User", foreign_keys=[participant_one_id])
    participant_two = db.relationship("User", foreign_keys=[participant_two_id])

    __table_args__ = (
        db.UniqueConstraint("participant_one_id", "participant_two_id", name="uq_conversation_participants"),
    )

    def has_participant(self, user_id: int) -> bool:
        return user_id in (self.participant_one_id, self.participant_two_id)

    def other_participant(self, user_id: int):
        if user_id == self.participant_one_id:
            return self.participant_two
        if user_id == self.participant_two_id:
            return self.participant_one
        return None
