"""
app/routes/auth.py
-------------------
Session-based authentication endpoints.

POST /api/auth/login   — accepts username + password, creates session
POST /api/auth/logout  — clears session
GET  /api/auth/me      — returns current session user info

Roles:
    readonly  → demo account; all GET endpoints
    admin     → write endpoints (playbooks, etc.)
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from functools import wraps
from typing import Callable

from flask import Blueprint, g, jsonify, request, session
from werkzeug.security import check_password_hash

from app import db, limiter
from app.models.user import User
from app.services.audit_events import add_audit_event

logger = logging.getLogger(__name__)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


# ---------------------------------------------------------------------------
# Decorators (reused by other blueprints)
# ---------------------------------------------------------------------------

def login_required(f: Callable) -> Callable:
    """Require any authenticated session (readonly or admin)."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required"}), 401
        return f(*args, **kwargs)
    return decorated


def analyst_required(f: Callable) -> Callable:
    """Require an analyst or admin-role session."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required"}), 401
        role = session.get("user_role")
        if role not in {"analyst", "admin"}:
            return jsonify({"error": "Analyst or admin access required"}), 403
        return f(*args, **kwargs)
    return decorated


def admin_required(f: Callable) -> Callable:
    """Require an admin-role session."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required"}), 401
        if session.get("user_role") != "admin":
            return jsonify({"error": "Admin access required"}), 403
        return f(*args, **kwargs)
    return decorated


def registered_node_required(f: Callable) -> Callable:
    """Authenticate a registered data-plane node using its stored token hash."""
    @wraps(f)
    def decorated(*args, **kwargs):
        from app.models.node import Node

        node_name = request.headers.get("X-WolfEye-Node", "").strip()
        token = request.headers.get("X-WolfEye-Node-Token", "")
        node = Node.query.filter_by(name=node_name, active=True).first() if node_name else None
        if node is None or not token or not check_password_hash(node.token_hash, token):
            return jsonify({"error": "Valid registered node credentials required"}), 401
        g.wolfeye_node = node
        return f(*args, **kwargs)
    return decorated


def node_or_login_required(f: Callable) -> Callable:
    """Allow a logged-in user or a registered node to read policy state."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" in session:
            return f(*args, **kwargs)
        return registered_node_required(f)(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@auth_bp.route("/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    """
    Authenticate a user and create a session.

    Request body (JSON):
        {"username": "...", "password": "..."}

    Returns 200 with user info on success, 401 on bad credentials.
    """
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    user = User.query.filter_by(username=username).first()
    if user is None or not user.check_password(password):
        logger.warning("Failed login attempt for username=%r", username)
        add_audit_event(
            "auth.login_failed",
            "authentication",
            actor_type="anonymous",
        )
        db.session.commit()
        return jsonify({"error": "Invalid credentials"}), 401

    session.clear()
    user.last_login = datetime.now(timezone.utc)
    session.permanent = True
    session["user_id"] = user.id
    session["username"] = user.username
    session["user_role"] = user.role
    add_audit_event(
        "auth.login_succeeded",
        "user",
        user.id,
        after={"role": user.role},
    )
    db.session.commit()

    logger.info("User %r logged in (role=%s)", username, user.role)
    return jsonify({"message": "Login successful", "user": user.to_dict()}), 200


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Clear the current session."""
    username = session.get("username", "unknown")
    add_audit_event("auth.logout", "user", session.get("user_id"))
    db.session.commit()
    session.clear()
    logger.info("User %r logged out", username)
    return jsonify({"message": "Logged out successfully"}), 200


@auth_bp.route("/me", methods=["GET"])
@login_required
def me():
    """Return the currently authenticated user's info."""
    user = User.query.get(session["user_id"])
    if user is None:
        session.clear()
        return jsonify({"error": "User not found"}), 404
    return jsonify({"user": user.to_dict()}), 200
