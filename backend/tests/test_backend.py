import base64
import hashlib
import os
import pytest
from config import TestConfig
from app import create_app
from app.extensions import db
from app.models.message import Message
from app.models.user import User


def make_pubkey():
    raw = os.urandom(32)
    b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    fp = hashlib.sha256(raw).hexdigest().upper()
    return b64, fp


@pytest.fixture
def client():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()


def register_user(client, username="alice", email="alice@example.com", password="StrongPassword!123"):
    pub, fp = make_pubkey()
    return client.post(
        "/api/auth/register",
        json={
            "full_name": f"{username.title()} User",
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
            "public_signing_key": pub,
            "public_key_fingerprint": fp,
        },
    )


def get_csrf(client):
    res = client.get("/api/auth/csrf")
    return res.get_json()["csrf_token"]


def test_registration_and_duplicate_and_weak_password(client):
    # Weak password rejected
    pub, fp = make_pubkey()
    r_weak = client.post(
        "/api/auth/register",
        json={
            "full_name": "Weak User",
            "username": "weakuser",
            "email": "weak@example.com",
            "password": "short",
            "confirm_password": "short",
            "public_signing_key": pub,
            "public_key_fingerprint": fp,
        },
    )
    assert r_weak.status_code == 400

    # Valid registration succeeds
    r1 = register_user(client, "alice", "alice@example.com")
    assert r1.status_code == 201
    assert r1.get_json()["user"]["username"] == "alice"

    # Duplicate username rejected
    r_dup = register_user(client, "alice", "alice2@example.com")
    assert r_dup.status_code == 409

    # Duplicate email rejected
    r_dup_email = register_user(client, "alice2", "alice@example.com")
    assert r_dup_email.status_code == 409


def test_login_logout_and_session_revocation(client):
    register_user(client, "alice", "alice@example.com", "StrongPassword!123")
    csrf = get_csrf(client)
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})

    # Bad login fails
    r_bad = client.post("/api/auth/login", json={"identifier": "alice", "password": "WrongPassword!123"})
    assert r_bad.status_code == 401

    # Good login succeeds
    r_ok = client.post("/api/auth/login", json={"identifier": "alice", "password": "StrongPassword!123"})
    assert r_ok.status_code == 200
    csrf2 = r_ok.get_json()["csrf_token"]

    # Authenticated access works
    assert client.get("/api/users").status_code == 200

    # Logout revokes session
    r_out = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf2})
    assert r_out.status_code == 200
    assert client.get("/api/users").status_code == 401


def test_conversation_authorization_and_ciphertext_only_storage(client):
    # Register Alice
    r_a = register_user(client, "alice", "alice@example.com")
    alice_id = r_a.get_json()["user"]["id"]
    csrf_a = r_a.get_json()["csrf_token"]

    # Register Bob in separate client
    app = client.application
    bob_client = app.test_client()
    r_b = register_user(bob_client, "bob", "bob@example.com")
    bob_id = r_b.get_json()["user"]["id"]

    # Register Eve (non-participant)
    eve_client = app.test_client()
    register_user(eve_client, "eve", "eve@example.com")

    # Alice creates conversation with Bob
    r_conv = client.post(
        "/api/conversations",
        json={"recipient_id": bob_id},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert r_conv.status_code == 201
    conv_uuid = r_conv.get_json()["conversation"]["conversation_uuid"]

    # Eve cannot read conversation or messages
    assert eve_client.get(f"/api/conversations/{conv_uuid}").status_code == 403
    assert eve_client.get(f"/api/conversations/{conv_uuid}/messages").status_code == 403

    # Alice sends encrypted envelope
    r_msg = client.post(
        "/api/messages",
        json={
            "v": 1,
            "message_id": "11111111-1111-4111-8111-111111111111",
            "conversation_id": conv_uuid,
            "session_id": "sess_test_123456",
            "recipient_id": bob_id,
            "seq": 1,
            "nonce": "bm9uY2VfMTJieXRlcw",
            "ciphertext": "Y2lwaGVydGV4dF9hbmRfZ2NtX3RhZ19ieXRlcw",
            "aad_metadata": '{"v":1}',
            "content_type": "text",
        },
        headers={"X-CSRF-Token": csrf_a},
    )
    assert r_msg.status_code == 201

    # Assert stored row contains no plaintext
    with app.app_context():
        row = Message.query.first()
        assert row is not None
        assert "Hello" not in row.ciphertext
        assert row.sender_id == alice_id

    # Bob marks delivered and read
    csrf_b = r_b.get_json()["csrf_token"]
    assert (
        bob_client.post(
            "/api/messages/11111111-1111-4111-8111-111111111111/delivered",
            headers={"X-CSRF-Token": csrf_b},
        ).status_code
        == 200
    )
    assert (
        bob_client.post(
            "/api/messages/11111111-1111-4111-8111-111111111111/read",
            headers={"X-CSRF-Token": csrf_b},
        ).status_code
        == 200
    )


def test_server_rejects_key_material_fields(client):
    register_user(client, "alice", "alice@example.com")
    csrf = get_csrf(client)
    res = client.post(
        "/api/security/report",
        json={
            "event_type": "test",
            "event_description": "test",
            "private_key": "SHOULD_NEVER_BE_SENT",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 400
    assert "Security policy violation" in res.get_json()["error"]
