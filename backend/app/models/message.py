from datetime import datetime, timezone
from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class Message(db.Model):
    """
    Stores end-to-end encrypted message envelopes only.
    `ciphertext` contains the AES-256-GCM ciphertext concatenated with its 16-byte authentication tag (base64url encoded).
    Plaintext is NEVER stored or seen by the server.
    """

    __tablename__ = "messages"

    id = db.Column(db.Integer, primary_key=True)
    message_uuid = db.Column(db.String(64), unique=True, nullable=False, index=True)
    conversation_id = db.Column(
        db.Integer, db.ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False
    )
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    ciphertext = db.Column(db.Text, nullable=False)
    nonce = db.Column(db.String(64), nullable=False)
    aad_metadata = db.Column(db.Text, nullable=False)
    sequence_number = db.Column(db.Integer, nullable=False)
    session_id = db.Column(db.String(128), nullable=False)
    content_type = db.Column(db.String(16), nullable=False, default="text")
    sent_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    delivered_at = db.Column(db.DateTime(timezone=True), nullable=True)
    read_at = db.Column(db.DateTime(timezone=True), nullable=True)
    message_status = db.Column(db.String(16), nullable=False, default="sent")

    __table_args__ = (
        db.UniqueConstraint("session_id", "sender_id", "sequence_number", name="uq_session_sender_seq"),
        db.Index("ix_messages_conv_sent", "conversation_id", "sent_at"),
    )

    def to_envelope_dict(self, conversation_uuid: str):
        return {
            "v": 1,
            "id": self.id,
            "message_id": self.message_uuid,
            "conversation_id": conversation_uuid,
            "session_id": self.session_id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "seq": self.sequence_number,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "aad_metadata": self.aad_metadata,
            "content_type": self.content_type,
            "sent_at": self.sent_at.isoformat() if self.sent_at else None,
            "delivered_at": self.delivered_at.isoformat() if self.delivered_at else None,
            "read_at": self.read_at.isoformat() if self.read_at else None,
            "message_status": self.message_status,
        }
