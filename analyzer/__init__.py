"""Application factory used by the CLI, WSGI and integration tests."""

import hmac
import os
import secrets
import tempfile
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from werkzeug.exceptions import HTTPException

from database import User, db

from .model import BotnetModel
from .storage import ScanQueue

ROOT = Path(__file__).resolve().parent.parent
limiter = Limiter(key_func=get_remote_address, default_limits=["200 per day", "50 per hour"])
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = None


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def local_key(directory):
    path = Path(directory) / "session.key"
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
            temp.write(secrets.token_bytes(32))
        try:
            os.link(temp.name, path)
        except FileExistsError:
            pass
        finally:
            os.unlink(temp.name)
    return path.read_bytes()


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def create_app(config=None):
    app = Flask(
        __name__,
        template_folder=str(ROOT / "templates"),
        static_folder=str(ROOT / "static"),
        instance_path=str(ROOT / "instance"),
    )
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI="sqlite:///android_analyzer.db",
        MAX_APK_BYTES=600 * 1024**2,
        WORK_DIR=app.instance_path,
        PARSE_TIMEOUT=180,
        SESSION_COOKIE_SAMESITE="Lax",
        RATELIMIT_STORAGE_URI="memory://",
    )
    app.config.update(config or {})
    if app.config["MAX_CONTENT_LENGTH"] is None:
        # Allow room for the multipart headers and form fields around the APK.
        app.config["MAX_CONTENT_LENGTH"] = app.config["MAX_APK_BYTES"] + 1024**2
    Path(app.config["WORK_DIR"]).mkdir(parents=True, exist_ok=True)
    if not app.secret_key:
        app.secret_key = local_key(app.config["WORK_DIR"])
    db.init_app(app)
    with app.app_context():
        db.create_all()
    login_manager.init_app(app)
    limiter.init_app(app)
    app.extensions["botnet_model"] = BotnetModel(ROOT / "research" / "botnet_model.json")
    app.extensions["scan_queue"] = ScanQueue()

    from .auth import bp as auth
    from .legacy import import_legacy
    from .routes import bp as workspace

    app.register_blueprint(auth)
    app.register_blueprint(workspace)
    app.cli.add_command(import_legacy)
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.get("/health")
    @limiter.exempt
    def health():
        return jsonify(status="ok")

    @app.before_request
    def protect_forms():
        if request.method == "POST":
            supplied = request.headers.get("X-CSRF-Token") or request.form.get("_csrf", "")
            expected = session.get("_csrf")
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                abort(400, description="Your form expired. Reload the page and try again.")

    @app.errorhandler(HTTPException)
    def http_error(error):
        if request.path == "/upload" and request.accept_mimetypes.best == "text/html":
            return render_template("error.html", error=error), error.code
        if request.path.startswith("/api/") or request.path in {
            "/upload",
            "/clear",
            "/download",
            "/download_manifest",
        }:
            return jsonify(error=error.description), error.code
        return render_template("error.html", error=error), error.code

    return app
