from __future__ import annotations

from datetime import datetime, timezone

from app import db
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import CheckConstraint, Index


class JobStatus:
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class BackgroundJob(db.Model):
    """Durable work item shared by the scheduler and worker processes."""

    __tablename__ = "background_job"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'running', 'succeeded', 'failed')",
            name="ck_background_job_status",
        ),
        Index("ix_background_job_status_available", "status", "available_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    job_type: Mapped[str] = mapped_column(db.String(100), nullable=False, index=True)
    payload_json: Mapped[str] = mapped_column(db.Text, nullable=False, default="{}")
    result_json: Mapped[str | None] = mapped_column(db.Text, nullable=True)
    status: Mapped[str] = mapped_column(
        db.String(24), nullable=False, default=JobStatus.PENDING
    )
    priority: Mapped[int] = mapped_column(db.Integer, nullable=False, default=0)
    attempt_count: Mapped[int] = mapped_column(db.Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(db.Integer, nullable=False, default=5)
    available_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    locked_at: Mapped[datetime | None] = mapped_column(
        db.DateTime(timezone=True), nullable=True
    )
    locked_by: Mapped[str | None] = mapped_column(db.String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        db.DateTime(timezone=True), nullable=True
    )
    last_error_code: Mapped[str | None] = mapped_column(db.String(64), nullable=True)
    last_error_summary: Mapped[str | None] = mapped_column(db.String(512), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(
        db.String(255), nullable=True, unique=True
    )


class ProcessHeartbeat(db.Model):
    """Last-known health for independently managed service processes."""

    __tablename__ = "process_heartbeat"

    process_id: Mapped[str] = mapped_column(db.String(128), primary_key=True)
    process_type: Mapped[str] = mapped_column(db.String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(db.String(24), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_error_summary: Mapped[str | None] = mapped_column(db.String(512), nullable=True)
