from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError

from database import User, db, utcnow

from . import limiter

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("workspace.index"))
    if request.method == "POST":
        user = User.query.filter_by(username=request.form.get("username", "").strip()).first()
        if user and user.check_password(request.form.get("password", "")):
            session.clear()
            login_user(user, remember=bool(request.form.get("remember")))
            user.last_login = utcnow()
            db.session.commit()
            destination = request.args.get("next", "")
            # Only return to a named workspace page with an optional query.
            if (
                destination.partition("?")[0]
                in {"/", "/analysis", "/predict", "/privacy_score", "/explore", "/view_manifest"}
                and destination.isprintable()
            ):
                return redirect(destination)
            return redirect(url_for("workspace.index"))
        flash("Incorrect username or password.", "error")
    return render_template("account.html", register=False)


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("workspace.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        if not 1 <= len(username) <= 80 or len(email) > 120:
            flash("Check the username and email lengths.", "error")
        elif len(password) < 8 or password != request.form.get("confirm_password"):
            flash("Enter matching passwords of at least eight characters.", "error")
        else:
            user = User(username=username, email=email or None)
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                flash("That username or email is already in use.", "error")
            else:
                flash("Account created. Sign in to analyze an APK.", "success")
                return redirect(url_for("auth.login"))
    return render_template("account.html", register=True)


@bp.route("/logout", methods=["GET", "POST"])
@login_required
def logout():
    if request.method == "GET":
        return render_template("logout.html")
    logout_user()
    session.pop("_csrf", None)
    return redirect(url_for("auth.login"))
