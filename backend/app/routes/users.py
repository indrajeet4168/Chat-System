from flask import Blueprint, request, jsonify, g
from app.models.user import User
from app.middleware.auth import login_required
from app.services.presence import presence_registry

users_bp = Blueprint("users", __name__, url_prefix="/api/users")


@users_bp.route("", methods=["GET"])
@login_required
def list_users():
    users = (
        User.query.filter(User.id != g.current_user.id, User.account_status == "active")
        .order_by(User.username.asc())
        .all()
    )
    return (
        jsonify(
            {"users": [u.to_public_dict(is_online=presence_registry.is_online(u.id)) for u in users]}
        ),
        200,
    )


@users_bp.route("/search", methods=["GET"])
@login_required
def search_users():
    q = (request.args.get("q") or "").strip().lower()
    query = User.query.filter(User.id != g.current_user.id, User.account_status == "active")
    if q:
        pattern = f"%{q}%"
        query = query.filter(
            (User.username.ilike(pattern)) | (User.full_name.ilike(pattern))
        )
    users = query.order_by(User.username.asc()).limit(25).all()
    return (
        jsonify(
            {"users": [u.to_public_dict(is_online=presence_registry.is_online(u.id)) for u in users]}
        ),
        200,
    )


@users_bp.route("/<int:user_id>", methods=["GET"])
@login_required
def get_user(user_id: int):
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404
    return jsonify({"user": user.to_public_dict(is_online=presence_registry.is_online(user.id))}), 200


@users_bp.route("/<int:user_id>/public-key", methods=["GET"])
@login_required
def get_public_key(user_id: int):
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404
    return (
        jsonify(
            {
                "user_id": user.id,
                "username": user.username,
                "public_signing_key": user.public_signing_key,
                "public_key_fingerprint": user.public_key_fingerprint,
                "key_version": user.key_version,
            }
        ),
        200,
    )
