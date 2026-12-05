from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app import db


class ModelRegistry(db.Model):
    """Version and integrity metadata for an installed inference model."""

    __tablename__ = "model_registry"
    __table_args__ = (
        UniqueConstraint("model_name", "model_version", name="uq_model_name_version"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    model_name: Mapped[str] = mapped_column(db.String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(db.String(64), nullable=False)
    artifact_path: Mapped[str] = mapped_column(db.String(512), nullable=False)
    artifact_checksum: Mapped[str] = mapped_column(db.String(128), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(db.String(64), nullable=False)
    preprocessing_version: Mapped[str] = mapped_column(db.String(64), nullable=False)
    status: Mapped[str] = mapped_column(db.String(32), nullable=False, default="available")
    created_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    activated_at: Mapped[datetime | None] = mapped_column(
        db.DateTime(timezone=True), nullable=True
    )
    created_by: Mapped[str | None] = mapped_column(db.String(128), nullable=True)


class InferenceResult(db.Model):
    """Persisted inference result or explicit skip outcome for a flow."""

    __tablename__ = "inference_result"
    __table_args__ = (
        Index("ix_inference_result_created_at", "created_at"),
        Index("ix_inference_result_status_created", "inference_status", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    flow_record_id: Mapped[int] = mapped_column(
        db.Integer, db.ForeignKey("flow_record.id", ondelete="CASCADE"), nullable=False
    )
    model_registry_id: Mapped[int | None] = mapped_column(
        db.Integer, db.ForeignKey("model_registry.id", ondelete="SET NULL"), nullable=True
    )
    prediction_class: Mapped[str | None] = mapped_column(db.String(64), nullable=True)
    confidence: Mapped[float | None] = mapped_column(db.Float, nullable=True)
    inference_status: Mapped[str] = mapped_column(db.String(32), nullable=False)
    skip_reason: Mapped[str | None] = mapped_column(db.String(255), nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(db.Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class PolicyVersion(db.Model):
    """Immutable snapshot of deterministic enforcement policy."""

    __tablename__ = "policy_version"

    id: Mapped[int] = mapped_column(primary_key=True)
    version_number: Mapped[int] = mapped_column(db.Integer, nullable=False, unique=True)
    policy_json: Mapped[str] = mapped_column(db.Text, nullable=False)
    checksum: Mapped[str] = mapped_column(db.String(128), nullable=False)
    created_by: Mapped[str] = mapped_column(db.String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    status: Mapped[str] = mapped_column(db.String(32), nullable=False, default="active")
    rollback_of: Mapped[int | None] = mapped_column(
        db.Integer, db.ForeignKey("policy_version.id"), nullable=True
    )


class NodePolicyStatus(db.Model):
    """Desired and acknowledged policy version for each registered node."""

    __tablename__ = "node_policy_status"
    __table_args__ = (
        UniqueConstraint("node_id", name="uq_node_policy_status_node"),
        Index("ix_node_policy_sync_status", "sync_status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(
        db.Integer, db.ForeignKey("node.id", ondelete="CASCADE"), nullable=False
    )
    desired_version: Mapped[int | None] = mapped_column(
        db.Integer, db.ForeignKey("policy_version.version_number"), nullable=True
    )
    applied_version: Mapped[int | None] = mapped_column(db.Integer, nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(
        db.DateTime(timezone=True), nullable=True
    )
    last_ack_at: Mapped[datetime | None] = mapped_column(
        db.DateTime(timezone=True), nullable=True
    )
    sync_status: Mapped[str] = mapped_column(db.String(32), nullable=False, default="pending")
    last_error: Mapped[str | None] = mapped_column(db.Text, nullable=True)


class IntegrationSync(db.Model):
    """Operational history for feed and sharing-provider synchronization."""

    __tablename__ = "integration_sync"
    __table_args__ = (
        Index("ix_integration_sync_provider_started", "provider", "started_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(db.String(64), nullable=False)
    sync_type: Mapped[str] = mapped_column(db.String(64), nullable=False)
    status: Mapped[str] = mapped_column(db.String(32), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        db.DateTime(timezone=True), nullable=True
    )
    records_processed: Mapped[int] = mapped_column(db.Integer, nullable=False, default=0)
    records_created: Mapped[int] = mapped_column(db.Integer, nullable=False, default=0)
    records_updated: Mapped[int] = mapped_column(db.Integer, nullable=False, default=0)
    error_summary: Mapped[str | None] = mapped_column(db.String(512), nullable=True)


class AuditEvent(db.Model):
    """Append-oriented security audit record for sensitive actions."""

    __tablename__ = "audit_event"
    __table_args__ = (
        Index("ix_audit_event_resource", "resource_type", "resource_id"),
        Index("ix_audit_event_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    actor_user_id: Mapped[int | None] = mapped_column(
        db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), nullable=True
    )
    actor_type: Mapped[str] = mapped_column(db.String(32), nullable=False)
    action: Mapped[str] = mapped_column(db.String(100), nullable=False)
    resource_type: Mapped[str] = mapped_column(db.String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(db.String(128), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(db.String(128), nullable=True)
    before_json: Mapped[str | None] = mapped_column(db.Text, nullable=True)
    after_json: Mapped[str | None] = mapped_column(db.Text, nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(db.String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        db.DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
