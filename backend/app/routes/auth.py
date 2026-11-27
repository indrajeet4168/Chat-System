from datetime import datetime, timedelta, timezone
import logging
from flask import Blueprint, request, jsonify, make_response, current_app, g
from marshmallow import Schema, fields, ValidationError, validate
from app.extensions import db, limiter
from app.models.user import User
from app.models.session import UserSession, PasswordResetToken
from app.utils.security import (
    hash_password,
    verify_password,
    validate_password_policy,
    compute_key_fingerprint,
    hash_token,
    generate_token,
    truncate_ip,
)
from app.middleware.auth import (
    SESSION_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    login_required,
    csrf_required,
    get_authenticated_session,
)
from app.services.security_logger import record_security_event
from app.services.presence import presence_registry

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")
logger = logging.getLogger(__name__)


class RegisterSchema(Schema):
    full_name = fields.Str(required=True, validate=validate.Length(min=2, max=120))
    username = fields.Str(
        required=True,
        validate=[
            validate.Length(min=3, max=32),
            validate.Regexp(r"^[a-zA-Z0-9_.-]+$", error="Username may only contain letters, numbers, _, ., -"),
        ],
    )
    email = fields.Email(required=True, validate=validate.Length(max=255))
    password = fields.Str(required=True)
    confirm_password = fields.Str(required=True)
    public_signing_key = fields.Str(required=True, validate=validate.Length(min=40, max=64))
    public_key_fingerprint = fields.Str(required=True, validate=validate.Length(equal=64))


class LoginSchema(Schema):
    identifier = fields.Str(required=True, validate=validate.Length(min=1, max=255))
    password = fields.Str(required=True, validate=validate.Length(min=1, max=128))


class ForgotPasswordSchema(Schema):
    email = fields.Email(required=True)


class ResetPasswordSchema(Schema):
    token = fields.Str(required=True)
    password = fields.Str(required=True)
    confirm_password = fields.Str(required=True)


def _issue_session_cookies(resp, user: User):
    raw_session = generate_token(32)
    raw_csrf = generate_token(24)
    ttl = current_app.config["PERMANENT_SESSION_LIFETIME"]
    sess = UserSession(
        user_id=user.id,
        session_identifier=hash_token(raw_session),
        expires_at=datetime.now(timezone.utc) + ttl,
        user_agent=(request.headers.get("User-Agent") or "")[:256],
        ip=truncate_ip(request.remote_addr),
    )
    db.session.add(sess)
    db.session.commit()

    secure_cookie = current_app.config.get("SESSION_COOKIE_SECURE", False)
    max_age = int(ttl.total_seconds())
    resp.set_cookie(
        SESSION_COOKIE_NAME,
        raw_session,
        httponly=True,
        samesite="Lax",
        secure=secure_cookie,
        max_age=max_age,
        path="/",
    )
    resp.set_cookie(
        CSRF_COOKIE_NAME,
        raw_csrf,
        httponly=False,
        samesite="Lax",
        secure=secure_cookie,
        max_age=max_age,
        path="/",
    )
    return raw_csrf


@auth_bp.route("/csrf", methods=["GET"])
def get_csrf():
    csrf_token = request.cookies.get(CSRF_COOKIE_NAME) or generate_token(24)
    resp = make_response(jsonify({"csrf_token": csrf_token}), 200)
    resp.set_cookie(
        CSRF_COOKIE_NAME,
        csrf_token,
        httponly=False,
        samesite="Lax",
        secure=current_app.config.get("SESSION_COOKIE_SECURE", False),
        path="/",
    )
    return resp


@auth_bp.route("/register", methods=["POST"])
@limiter.limit("10 per minute")
def register():
    try:
        data = RegisterSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    if data["password"] != data["confirm_password"]:
        return jsonify({"error": "Passwords do not match."}), 400

    ok, msg = validate_password_policy(data["password"])
    if not ok:
        return jsonify({"error": msg}), 400

    username = data["username"].strip().lower()
    email = data["email"].strip().lower()

    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username is already taken."}), 409
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email is already registered."}), 409

    try:
        computed_fp = compute_key_fingerprint(data["public_signing_key"])
    except Exception:
        return jsonify({"error": "Invalid Ed25519 public signing key."}), 400

    if computed_fp != data["public_key_fingerprint"].upper():
        return jsonify({"error": "Public key fingerprint mismatch."}), 400

    user = User(
        full_name=data["full_name"].strip(),
        username=username,
        email=email,
        password_hash=hash_password(data["password"]),
        public_signing_key=data["public_signing_key"],
        public_key_fingerprint=computed_fp,
        key_version=1,
        is_admin=False,
    )
    db.session.add(user)
    db.session.commit()

    record_security_event(
        event_type="user_registered",
        description=f"Account created for @{user.username} with Ed25519 identity key.",
        severity="info",
        user_id=user.id,
        verification_status="verified",
    )

    resp_data = {"user": user.to_self_dict(is_online=False)}
    resp = make_response(jsonify(resp_data), 201)
    csrf_token = _issue_session_cookies(resp, user)
    resp.set_data(jsonify({"user": user.to_self_dict(is_online=False), "csrf_token": csrf_token}).get_data())
    return resp


@auth_bp.route("/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    try:
        data = LoginSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    ident = data["identifier"].strip().lower()
    user = User.query.filter((User.username == ident) | (User.email == ident)).first()

    now = datetime.now(timezone.utc)
    if user and user.locked_until:
        locked = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if locked > now:
            record_security_event(
                event_type="login_locked",
                description=f"Login blocked while account @{user.username} is temporarily locked.",
                severity="medium",
                user_id=user.id,
                verification_status="blocked",
            )
            return jsonify({"error": "Account temporarily locked due to failed attempts. Try again later."}), 429

    if not user or not verify_password(user.password_hash, data["password"]):
        if user:
            user.failed_login_count = (user.failed_login_count or 0) + 1
            if user.failed_login_count >= 5:
                user.locked_until = now + timedelta(minutes=5)
            db.session.commit()
            record_security_event(
                event_type="login_failed",
                description=f"Failed login attempt for @{user.username}.",
                severity="medium",
                user_id=user.id,
                verification_status="failed",
            )
        else:
            record_security_event(
                event_type="login_failed",
                description="Failed login attempt for unknown identifier.",
                severity="low",
                verification_status="failed",
            )
        return jsonify({"error": "Invalid credentials."}), 401

    user.failed_login_count = 0
    user.locked_until = None
    db.session.commit()

    record_security_event(
        event_type="login_success",
        description=f"User @{user.username} authenticated successfully.",
        severity="info",
        user_id=user.id,
        verification_status="verified",
    )

    resp = make_response("", 200)
    csrf_token = _issue_session_cookies(resp, user)
    resp.set_data(
        jsonify(
            {
                "user": user.to_self_dict(is_online=presence_registry.is_online(user.id)),
                "csrf_token": csrf_token,
            }
        ).get_data()
    )
    resp.headers["Content-Type"] = "application/json"
    return resp


@auth_bp.route("/logout", methods=["POST"])
@login_required
@csrf_required
def logout():
    sess = g.current_session
    sess.revoked_at = datetime.now(timezone.utc)
    db.session.commit()
    record_security_event(
        event_type="logout",
        description=f"User @{g.current_user.username} logged out.",
        severity="info",
        user_id=g.current_user.id,
    )
    resp = make_response(jsonify({"message": "Logged out."}), 200)
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@auth_bp.route("/me", methods=["GET"])
def me():
    user, sess = get_authenticated_session()
    if not user:
        return jsonify({"authenticated": False, "user": None}), 200
    csrf_token = request.cookies.get(CSRF_COOKIE_NAME) or generate_token(24)
    resp = make_response(
        jsonify(
            {
                "authenticated": True,
                "user": user.to_self_dict(is_online=presence_registry.is_online(user.id)),
                "csrf_token": csrf_token,
            }
        ),
        200,
    )
    if not request.cookies.get(CSRF_COOKIE_NAME):
        resp.set_cookie(
            CSRF_COOKIE_NAME,
            csrf_token,
            httponly=False,
            samesite="Lax",
            secure=current_app.config.get("SESSION_COOKIE_SECURE", False),
            path="/",
        )
    return resp


@auth_bp.route("/sessions", methods=["GET"])
@login_required
def list_sessions():
    token = request.cookies.get(SESSION_COOKIE_NAME) or ""
    curr_hash = hash_token(token)
    sessions = (
        UserSession.query.filter_by(user_id=g.current_user.id)
        .order_by(UserSession.created_at.desc())
        .limit(20)
        .all()
    )
    return jsonify({"sessions": [s.to_dict(curr_hash) for s in sessions]}), 200


@auth_bp.route("/sessions/<int:session_id>/revoke", methods=["POST"])
@login_required
@csrf_required
def revoke_session(session_id: int):
    sess = UserSession.query.filter_by(id=session_id, user_id=g.current_user.id).first()
    if not sess:
        return jsonify({"error": "Session not found."}), 404
    sess.revoked_at = datetime.now(timezone.utc)
    db.session.commit()
    return jsonify({"message": "Session revoked."}), 200


@auth_bp.route("/forgot-password", methods=["POST"])
@limiter.limit("5 per minute")
def forgot_password():
    try:
        data = ForgotPasswordSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    email = data["email"].strip().lower()
    user = User.query.filter_by(email=email).first()
    if user:
        raw_token = generate_token(32)
        reset = PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )
        db.session.add(reset)
        db.session.commit()
        logger.info("[DEV PASSWORD RESET LINK] http://localhost:5173/reset-password?token=%s", raw_token)
        record_security_event(
            event_type="password_reset_requested",
            description=f"Password reset token issued for @{user.username}.",
            severity="info",
            user_id=user.id,
        )

    return (
        jsonify(
            {
                "message": "If an account exists for that email, a single-use reset link has been generated. Note: resetting your password does NOT recover local private keys."
            }
        ),
        200,
    )


@auth_bp.route("/reset-password", methods=["POST"])
@limiter.limit("5 per minute")
def reset_password():
    try:
        data = ResetPasswordSchema().load(request.get_json(silent=True) or {})
    except ValidationError as err:
        return jsonify({"error": "Validation failed.", "details": err.messages}), 400

    if data["password"] != data["confirm_password"]:
        return jsonify({"error": "Passwords do not match."}), 400
    ok, msg = validate_password_policy(data["password"])
    if not ok:
        return jsonify({"error": msg}), 400

    token_hash = hash_token(data["token"])
    rec = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
    now = datetime.now(timezone.utc)
    if not rec or rec.used_at is not None:
        return jsonify({"error": "Invalid or already used reset token."}), 400
    exp = rec.expires_at if rec.expires_at.tzinfo else rec.expires_at.replace(tzinfo=timezone.utc)
    if exp < now:
        return jsonify({"error": "Reset token has expired."}), 400

    user = User.query.get(rec.user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404

    user.password_hash = hash_password(data["password"])
    rec.used_at = now
    UserSession.query.filter_by(user_id=user.id, revoked_at=None).update({"revoked_at": now})
    db.session.commit()

    record_security_event(
        event_type="password_reset_completed",
        description=f"Password reset completed for @{user.username}; existing sessions revoked.",
        severity="medium",
        user_id=user.id,
    )
    return jsonify({"message": "Password updated. All existing sessions have been revoked."}), 200
