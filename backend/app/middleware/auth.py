from functools import wraps
from flask import request, jsonify, g
from app.models.session import UserSession
from app.models.user import User
from app.utils.security import hash_token, constant_time_compare, contains_forbidden_key_fields

SESSION_COOKIE_NAME = "sc_session"
CSRF_COOKIE_NAME = "sc_csrf"


def get_authenticated_session():
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None, None
    token_hash = hash_token(token)
    sess = UserSession.query.filter_by(session_identifier=token_hash).first()
    if not sess or not sess.is_active():
        return None, None
    user = User.query.get(sess.user_id)
    if not user or user.account_status != "active":
        return None, None
    return user, sess


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user, sess = get_authenticated_session()
        if not user:
            return jsonify({"error": "Authentication required."}), 401
        g.current_user = user
        g.current_session = sess
        return fn(*args, **kwargs)

    return wrapper


def csrf_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME)
            header_csrf = request.headers.get("X-CSRF-Token")
            if not cookie_csrf or not header_csrf or not constant_time_compare(cookie_csrf, header_csrf):
                return jsonify({"error": "CSRF validation failed."}), 403
        return fn(*args, **kwargs)

    return wrapper


def reject_secret_fields_middleware():
    """Global before_request check ensuring no endpoint ever accepts raw key material or plaintext fields."""
    if request.is_json:
        data = request.get_json(silent=True)
        if data is not None:
            forbidden = contains_forbidden_key_fields(data)
            if forbidden:
                return (
                    jsonify(
                        {
                            "error": f"Security policy violation: server must never receive '{forbidden}'."
                        }
                    ),
                    400,
                )
