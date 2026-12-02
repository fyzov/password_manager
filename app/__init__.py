import os

from flask import Flask, jsonify, redirect, request, url_for

from logic.audit import init_audit
from logic.config import BASE_DIR, Config
from logic.database import close_db, get_user_by_id, init_db
from logic.extensions import csrf, limiter, login_manager, talisman
from routes import auth_bp, vault_bp, views_bp


def create_app(config_class: type = Config) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "frontend" / "templates"),
        static_folder=str(BASE_DIR / "frontend" / "static"),
    )
    app.config.from_object(config_class)

    init_db(app)
    init_audit(app.config["INSTANCE_PATH"])

    app.teardown_appcontext(close_db)

    trust = int(os.environ.get("TRUSTED_PROXY_COUNT", "0") or 0)
    if trust > 0:
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=trust, x_proto=trust)

    # Initialize security extensions
    csrf.init_app(app)
    limiter.init_app(app)
    talisman.init_app(
        app,
        content_security_policy=app.config.get("CONTENT_SECURITY_POLICY", ""),
        force_https=app.config.get("SESSION_COOKIE_SECURE", False),
    )

    login_manager.init_app(app)
    login_manager.user_loader(get_user_by_id)

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Unauthorized"}), 401
        return redirect(url_for("views.login_page"))

    app.register_blueprint(views_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(vault_bp)

    return app
