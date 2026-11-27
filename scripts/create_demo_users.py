import base64
import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from app import create_app
from app.extensions import db
from app.models.user import User
from app.utils.security import hash_password, compute_key_fingerprint


def ensure_user(username: str, full_name: str, email: str, env_var: str):
    existing = User.query.filter_by(username=username).first()
    if existing:
        print(f"User '{username}' already exists.")
        return
    pw = os.environ.get(env_var) or f"{secrets.token_urlsafe(14)}A1!"
    pub_raw = os.urandom(32)
    pub_b64 = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("ascii")
    fp = compute_key_fingerprint(pub_b64)
    user = User(
        full_name=full_name,
        username=username,
        email=email,
        password_hash=hash_password(pw),
        public_signing_key=pub_b64,
        public_key_fingerprint=fp,
        is_admin=False,
    )
    db.session.add(user)
    db.session.commit()
    print(f"Created demo user '{username}' (password from {env_var} or generated): {pw}")


def main():
    app = create_app()
    with app.app_context():
        db.create_all()
        ensure_user("alice", "Alice Vance", "alice@securechat.local", "DEMO_ALICE_PASSWORD")
        ensure_user("bob", "Bob Mercer", "bob@securechat.local", "DEMO_BOB_PASSWORD")


if __name__ == "__main__":
    main()
