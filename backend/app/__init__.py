import os
import logging
from flask import Flask, jsonify
from flask_cors import CORS
from config import Config
from app.extensions import db, migrate, socketio, limiter
from app.middleware.auth import reject_secret_fields_middleware
from app.middleware.headers import apply_security_headers


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    os.makedirs(os.path.join(app.root_path, "..", "instance"), exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    db.init_app(app)
    migrate.init_app(app, db)
    limiter.init_app(app)

    CORS(
        app,
        origins=[app.config["CORS_ORIGIN"]],
        supports_credentials=True,
        allow_headers=["Content-Type", "X-CSRF-Token"],
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )

    socketio.init_app(
        app,
        cors_allowed_origins=[app.config["CORS_ORIGIN"]],
        manage_session=False,
    )

    from app import models  # noqa: F401
    from app.routes.auth import auth_bp
    from app.routes.users import users_bp
    from app.routes.conversations import conversations_bp
    from app.routes.messages import messages_bp
    from app.routes.key_exchange import key_exchange_bp
    from app.routes.security import security_bp
    from app.routes.files import files_bp
    from app.sockets import events  # noqa: F401

    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(conversations_bp)
    app.register_blueprint(messages_bp)
    app.register_blueprint(key_exchange_bp)
    app.register_blueprint(security_bp)
    app.register_blueprint(files_bp)

    app.before_request(reject_secret_fields_middleware)
    app.after_request(apply_security_headers)

    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "protocol": "SCP-1"}), 200

    @app.errorhandler(429)
    def ratelimit_handler(e):
        return jsonify({"error": "Rate limit exceeded. Please slow down and try again."}), 429

    return app
