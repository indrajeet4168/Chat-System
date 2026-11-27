import os
import sys
import secrets

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from app import create_app
from app.extensions import db
from app.models.user import User
from app.utils.security import hash_password, compute_key_fingerprint
import base64


def main():
    app = create_app()
    with app.app_context():
        db.create_all()
        print("Database tables initialized successfully.")

        admin = User.query.filter_by(username="secadmin").first()
        if not admin:
            admin_pw = os.environ.get("DEMO_ADMIN_PASSWORD") or secrets.token_urlsafe(16) + "A1!"
            pub_raw = os.urandom(32)
            pub_b64 = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("ascii")
            fp = compute_key_fingerprint(pub_b64)
            admin = User(
                full_name="Security Administrator",
                username="secadmin",
                email="secadmin@securechat.local",
                password_hash=hash_password(admin_pw),
                public_signing_key=pub_b64,
                public_key_fingerprint=fp,
                is_admin=True,
            )
            db.session.add(admin)
            db.session.commit()
            print(f"Admin user 'secadmin' created. Generated password: {admin_pw}")
        else:
            print("Admin user 'secadmin' already exists.")


if __name__ == "__main__":
    main()
