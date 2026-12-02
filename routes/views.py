from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import current_user

views_bp = Blueprint("views", __name__)


@views_bp.route("/")
def index():
    if current_user.is_authenticated:
        return render_template("dashboard.html")
    return redirect(url_for("views.login_page"))


@views_bp.route("/login")
def login_page():
    if current_user.is_authenticated and not request.args.get("unlock"):
        return redirect(url_for("views.index"))
    return render_template("login.html")


@views_bp.route("/register")
def register_page():
    if current_user.is_authenticated:
        return redirect(url_for("views.index"))
    return render_template("register.html")
