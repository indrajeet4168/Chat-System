import uuid
from datetime import datetime, timezone
from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class EncryptedFile(db.Model):
    __tablename__ = "encrypted_files"

    id = db.Column(db.Integer, primary_key=True)
    file_uuid = db.Column(
        db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()), index=True
    )
    conversation_id = db.Column(
        db.Integer, db.ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    uploader_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    storage_path = db.Column(db.String(512), nullable=False)
    ciphertext_size = db.Column(db.Integer, nullable=False)
    metadata_blob = db.Column(db.Text, nullable=False)  # Opaque JSON (nonce/chunk info, sanitized mime/size) - NO file keys
    content_hash = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    deleted_at = db.Column(db.DateTime(timezone=True), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "file_uuid": self.file_uuid,
            "conversation_id": self.conversation_id,
            "uploader_id": self.uploader_id,
            "ciphertext_size": self.ciphertext_size,
            "metadata_blob": self.metadata_blob,
            "content_hash": self.content_hash,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "deleted_at": self.deleted_at.isoformat() if self.deleted_at else None,
        }
