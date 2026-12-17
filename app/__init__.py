"""
WolfEye — Flask Application Factory
=====================================
All extensions are created here and lazily initialised inside create_app()
so that the app can be instantiated multiple times during testing without
side-effects (standard Flask pattern).
"""

from __future__ import annotations

import logging
import os
import importlib

from flask import Flask
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import text

# ---------------------------------------------------------------------------
# Extension instances (initialised without an app — bound later via init_app)
# ---------------------------------------------------------------------------

db = SQLAlchemy()
limiter = Limiter(key_func=get_remote_address)
migrate = Migrate(compare_type=True)
csrf = CSRFProtect()


def create_app(
    config_name: str | None = None,
    *,
    inline_enabled: bool | None = None,
) -> Flask:
    """
    Application factory.

    Args:
        config_name: ``"development"`` | ``"production"`` | ``"testing"``.
            Falls back to ``FLASK_ENV`` env var, then ``development``.

    Returns:
        A fully configured :class:`Flask` application instance.
    """
    app = Flask(__name__, instance_relative_config=True)

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------
    from app.config import config_map  # local import avoids circular refs

    env = config_name or os.getenv("FLASK_ENV", "development")
    cfg = config_map.get(env, config_map["development"])
    app.config.from_object(cfg)
    if inline_enabled is not None:
        app.config["INLINE_ENABLED"] = inline_enabled
        if inline_enabled:
            app.config["WEB_WORKERS"] = 1
    _validate_runtime_config(app)
    if env == "production":
        _validate_production_config(app)

    # Ensure the instance folder exists (SQLite database lives here in dev)
    os.makedirs(app.instance_path, exist_ok=True)

    # ------------------------------------------------------------------
    # Extensions
    # ------------------------------------------------------------------
    db.init_app(app)
    migrate.init_app(app, db)
    limiter.init_app(app)
    csrf.init_app(app)
    if app.config.get("CORS_ORIGINS"):
        CORS(app, origins=app.config["CORS_ORIGINS"], supports_credentials=True)

    # ------------------------------------------------------------------
    # Blueprints
    # ------------------------------------------------------------------
    from app.routes.auth import auth_bp
    from app.routes.alerts import alerts_bp
    from app.routes.iocs import iocs_bp
    from app.routes.stats import stats_bp
    from app.routes.system import system_bp
    from app.routes.observations import observations_bp
    from app.routes.integrations import integrations_bp
    from app.routes.main import main_bp
    from app.routes.enforcement import enforcement_bp
    from app.routes.review import review_bp
    from app.routes.detections import detections_bp

    for bp in (
        main_bp,
        auth_bp,
        iocs_bp,
        alerts_bp,
        stats_bp,
        system_bp,
        observations_bp,
        integrations_bp,
        enforcement_bp,
        review_bp,
        detections_bp,
    ):
        app.register_blueprint(bp)

    # ------------------------------------------------------------------
    # Database — create tables on first run
    # ------------------------------------------------------------------
    with app.app_context():
        # Import models so SQLAlchemy is aware of them before create_all()
        importlib.import_module("app.models")
        if app.config.get("AUTO_CREATE_SCHEMA", False):
            db.create_all()
            _migrate_sqlite_schema()
        if (
            app.config.get("AUTO_CREATE_SCHEMA", False)
            and app.config.get("SEED_DEFAULT_USERS", False)
        ):
            _seed_default_users(app)

    if app.config.get("INLINE_ENABLED") and not app.config.get("TESTING"):
        from core.lists import EnforcementLists

        from app.services.inline_middleware import (
            FlaskInlineMiddleware,
            build_policy,
            refresh_lists,
        )

        remote_settings = (
            bool(app.config.get("CONTROL_PLANE_URL")),
            bool(app.config.get("NODE_TOKEN")),
        )
        if remote_settings[0] != remote_settings[1]:
            raise RuntimeError(
                "Remote inline nodes require both CONTROL_PLANE_URL and NODE_TOKEN."
            )
        remote_node = all(remote_settings)
        lists = EnforcementLists()
        if not remote_node:
            from app.services.policy import build_policy_payload, latest_policy

            with app.app_context():
                active_policy = latest_policy()
                if active_policy is None:
                    from app.services.policy import create_policy_snapshot

                    active_policy = create_policy_snapshot("system")
                    db.session.commit()
                refresh_lists(
                    lists,
                    build_policy_payload(active_policy.version_number),
                )
            from app.services.node_sync import start_local_policy_sync

            start_local_policy_sync(app, lists)
        policy = build_policy(app.config, lists=lists)
        app.wsgi_app = FlaskInlineMiddleware(
            app.wsgi_app,
            policy,
            mode=app.config.get("NODE_MODE", "gateway"),
            node_id=app.config.get("NODE_NAME", "default-node"),
            upstream_urls=tuple(app.config.get("UPSTREAM_URLS", ())),
            upstream_timeout=app.config.get("UPSTREAM_TIMEOUT_SECONDS", 30),
        )
        if remote_node:
            from app.services.node_sync import start_policy_sync

            start_policy_sync(app, policy.lists)

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    )

    return app


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _migrate_sqlite_schema() -> None:
    """Apply additive schema changes for existing local SQLite databases.

    ``db.create_all()`` does not update tables that already exist. Keeping
    these migrations here makes local upgrades safe without requiring users
    to delete their development database.
    """
    if db.engine.dialect.name != "sqlite":
        return

    migrations = {
        "ioc": {
            "risk_score": "FLOAT",
            "score_method": "VARCHAR(32) NOT NULL DEFAULT 'unset'",
        },
        "alert": {
            "risk_score": "FLOAT",
        },
        "audit_log": {
            "actor_type": "VARCHAR(32) NOT NULL DEFAULT 'system'",
            "node_id": "INTEGER",
        },
        "enrichment": {
            "vt_updated_at": "DATETIME",
            "abuseipdb_updated_at": "DATETIME",
            "shodan_updated_at": "DATETIME",
        },
    }

    with db.engine.begin() as connection:
        for table, columns in migrations.items():
            existing = {
                row[1]
                for row in connection.execute(text(f"PRAGMA table_info({table})"))
            }
            for column, definition in columns.items():
                if column not in existing:
                    connection.execute(
                        text(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
                    )

            if table == "ioc" and "risk_score" not in existing:
                connection.execute(
                    text(
                        "UPDATE ioc SET risk_score = anomaly_score "
                        "WHERE risk_score IS NULL"
                    )
                )
            if table == "ioc" and "score_method" not in existing:
                connection.execute(
                    text(
                        "UPDATE ioc SET score_method = 'heuristic' "
                        "WHERE risk_score IS NOT NULL AND score_method = 'unset'"
                    )
                )
            if table == "alert" and "risk_score" not in existing:
                connection.execute(
                    text(
                        "UPDATE alert SET risk_score = anomaly_score "
                        "WHERE risk_score IS NULL"
                    )
                )


def _seed_default_users(app: Flask) -> None:
    """Create the demo and admin users if they do not already exist."""
    from app.models.user import User

    demo_username = app.config.get("DEMO_USERNAME", "demo")
    demo_password = app.config.get("DEMO_PASSWORD", "wolfeye-demo")
    analyst_username = app.config.get("ANALYST_USERNAME", "analyst")
    analyst_password = app.config.get("ANALYST_PASSWORD", "wolfeye-analyst")
    admin_username = app.config.get("ADMIN_USERNAME", "admin")
    admin_password = app.config.get("ADMIN_PASSWORD", "change-me-admin-password")

    if not User.query.filter_by(username=demo_username).first():
        demo = User(
            username=demo_username,
            role="readonly",
        )
        demo.set_password(demo_password)
        db.session.add(demo)

    if not User.query.filter_by(username=analyst_username).first():
        analyst = User(
            username=analyst_username,
            role="analyst",
        )
        analyst.set_password(analyst_password)
        db.session.add(analyst)

    if not User.query.filter_by(username=admin_username).first():
        admin = User(
            username=admin_username,
            role="admin",
        )
        admin.set_password(admin_password)
        db.session.add(admin)

    db.session.commit()


def _validate_production_config(app: Flask) -> None:
    """Fail closed when required production secrets or persistence are absent."""
    secret_key = app.config.get("SECRET_KEY", "")
    database_uri = str(app.config.get("SQLALCHEMY_DATABASE_URI", ""))
    if (
        not secret_key
        or len(secret_key) < 32
        or "change-me" in secret_key.lower()
        or secret_key == "dev-secret-key-change-in-prod"
    ):
        raise RuntimeError("Production requires a SECRET_KEY of at least 32 characters.")
    if database_uri.startswith("postgres://"):
        database_uri = database_uri.replace("postgres://", "postgresql+psycopg://", 1)
    elif database_uri.startswith("postgresql://"):
        database_uri = database_uri.replace("postgresql://", "postgresql+psycopg://", 1)
    if not database_uri.startswith("postgresql+psycopg://"):
        raise RuntimeError("Production requires a PostgreSQL DATABASE_URL.")
    app.config["SQLALCHEMY_DATABASE_URI"] = database_uri


def _validate_runtime_config(app: Flask) -> None:
    """Reject multi-worker configurations whose state is process-local."""
    threshold = float(app.config.get("AUTO_BLOCK_MIN_SCORE", 0.75))
    if not 0.0 <= threshold <= 1.0:
        raise RuntimeError("AUTO_BLOCK_MIN_SCORE must be between 0 and 1.")
    ttl = int(app.config.get("AUTO_BLOCK_TTL_SECONDS", 3600))
    if not 1 <= ttl <= 365 * 24 * 60 * 60:
        raise RuntimeError("AUTO_BLOCK_TTL_SECONDS must be between 1 and 31536000.")
    if app.config.get("TESTING"):
        return
    if app.config.get("WEB_WORKERS", 1) > 1 and app.config.get(
        "RATELIMIT_STORAGE_URI", "memory://"
    ).startswith("memory://"):
        raise RuntimeError(
            "Multiple web workers require a shared RATELIMIT_STORAGE_URI."
        )
    if app.config.get("WEB_WORKERS", 1) > 1 and app.config.get("INLINE_ENABLED"):
        raise RuntimeError(
            "Inline enforcement state is process-local; INLINE_ENABLED requires one web worker."
        )
