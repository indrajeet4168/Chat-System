from datetime import datetime, timezone
from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    public_signing_key = db.Column(db.Text, nullable=False)
    public_key_fingerprint = db.Column(db.String(128), nullable=False)
    key_version = db.Column(db.Integer, nullable=False, default=1)
    profile_image = db.Column(db.String(512), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=True)
    account_status = db.Column(db.String(32), nullable=False, default="active")
    is_admin = db.Column(db.Boolean, nullable=False, default=False)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    def to_public_dict(self, is_online: bool = False):
        return {
            "id": self.id,
            "full_name": self.full_name,
            "username": self.username,
            "public_signing_key": self.public_signing_key,
            "public_key_fingerprint": self.public_key_fingerprint,
            "key_version": self.key_version,
            "profile_image": self.profile_image,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "account_status": self.account_status,
            "is_online": is_online,
        }

    def to_self_dict(self, is_online: bool = True):
        data = self.to_public_dict(is_online=is_online)
        data["email"] = self.email
        data["is_admin"] = self.is_admin
        return data
