"""Browser-facing pages for the WolfEye dashboard."""

from __future__ import annotations

from functools import wraps

from flask import Blueprint, redirect, render_template, session, url_for

main_bp = Blueprint("main", __name__)


def browser_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)
    return wrapped


@main_bp.get("/")
@browser_login_required
def dashboard():
    return render_template("dashboard.html")


@main_bp.get("/iocs")
@browser_login_required
def iocs():
    return render_template("iocs.html")


@main_bp.get("/alerts")
@browser_login_required
def alerts():
    return render_template("alerts.html")


@main_bp.get("/detections")
@browser_login_required
def detections():
    return render_template("detections.html")


@main_bp.get("/map")
@browser_login_required
def map_view():
    return render_template("map.html")


@main_bp.get("/reports")
@browser_login_required
def reports():
    return render_template("reports.html")


@main_bp.get("/operations")
@browser_login_required
def operations():
    return render_template("operations.html")


@main_bp.get("/login")
def login():
    return render_template("login.html")
