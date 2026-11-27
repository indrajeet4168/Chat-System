from datetime import datetime, timezone
from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class KeyExchangeRecord(db.Model):
    __tablename__ = "key_exchange_records"

    id = db.Column(db.Integer, primary_key=True)
    conversation_id = db.Column(
        db.Integer, db.ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    initiator_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    responder_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    session_id = db.Column(db.String(128), unique=True, nullable=False, index=True)
    initiator_ephemeral_public_key = db.Column(db.Text, nullable=False)
    responder_ephemeral_public_key = db.Column(db.Text, nullable=True)
    signature_metadata = db.Column(db.Text, nullable=False)  # JSON string of transcripts + Ed25519 signatures
    algorithm = db.Column(db.String(64), nullable=False, default="X25519-HKDF-SHA256-AES256GCM-Ed25519")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    confirmed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    verification_status = db.Column(db.String(32), nullable=False, default="offered")

    def to_dict(self):
        return {
            "id": self.id,
            "conversation_id": self.conversation_id,
            "initiator_id": self.initiator_id,
            "responder_id": self.responder_id,
            "session_id": self.session_id,
            "initiator_ephemeral_public_key": self.initiator_ephemeral_public_key,
            "responder_ephemeral_public_key": self.responder_ephemeral_public_key,
            "signature_metadata": self.signature_metadata,
            "algorithm": self.algorithm,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "confirmed_at": self.confirmed_at.isoformat() if self.confirmed_at else None,
            "verification_status": self.verification_status,
        }
