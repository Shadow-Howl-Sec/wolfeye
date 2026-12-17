"""Validated flow-feature inference and persisted outcomes."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import time
from functools import lru_cache
from pathlib import Path
from datetime import datetime, timezone
from typing import Any

from flask import current_app
from sqlalchemy import select

from app import db
from app.models.alert import Alert
from app.models.flow_record import FlowRecord
from app.models.review_item import ReviewItem
from app.models.runtime import InferenceResult, ModelRegistry
from app.models.threat_detection import ThreatDetection
from app.services.jobs import PermanentJobError, enqueue_job

logger = logging.getLogger(__name__)
MODEL_NAME = "wolfeye-cnn-lstm"


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as artifact:
        for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@lru_cache(maxsize=1)
def _artifact_descriptor() -> dict[str, Any] | None:
    from ml.cnn_lstm.config import (
        LABEL_ENCODER_PATH,
        MODEL_PATH,
        PREPROCESSING_INFO_PATH,
        SCALER_PATH,
    )

    required = (MODEL_PATH, LABEL_ENCODER_PATH, PREPROCESSING_INFO_PATH, SCALER_PATH)
    if not all(Path(path).is_file() for path in required):
        return None
    with Path(PREPROCESSING_INFO_PATH).open("r", encoding="utf-8") as file:
        metadata = json.load(file)
    feature_names = metadata.get("feature_names")
    if (
        metadata.get("num_features") != 52
        or not isinstance(feature_names, list)
        or len(feature_names) != 52
        or len(set(feature_names)) != 52
    ):
        raise ValueError("model preprocessing metadata must define 52 unique features")
    schema_digest = hashlib.sha256("\n".join(feature_names).encode("utf-8")).hexdigest()
    model_checksum = _sha256_file(MODEL_PATH)
    preprocessing_digest = hashlib.sha256()
    for path in (SCALER_PATH, LABEL_ENCODER_PATH, PREPROCESSING_INFO_PATH):
        with Path(path).open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                preprocessing_digest.update(chunk)
    return {
        "model_path": MODEL_PATH,
        "model_checksum": model_checksum,
        "model_version": f"sha256-{model_checksum[:16]}",
        "feature_names": feature_names,
        "feature_schema_version": f"cicids2017-{schema_digest[:16]}",
        "preprocessing_version": f"sha256-{preprocessing_digest.hexdigest()[:16]}",
    }


def ensure_active_model() -> ModelRegistry | None:
    descriptor = _artifact_descriptor()
    if descriptor is None:
        return None
    model = db.session.scalar(
        select(ModelRegistry).where(
            ModelRegistry.model_name == MODEL_NAME,
            ModelRegistry.model_version == descriptor["model_version"],
        )
    )
    if model is None:
        for active in db.session.scalars(
            select(ModelRegistry).where(
                ModelRegistry.model_name == MODEL_NAME,
                ModelRegistry.status == "active",
            )
        ).all():
            active.status = "inactive"
        model = ModelRegistry(
            model_name=MODEL_NAME,
            model_version=descriptor["model_version"],
            artifact_path=descriptor["model_path"],
            artifact_checksum=descriptor["model_checksum"],
            feature_schema_version=descriptor["feature_schema_version"],
            preprocessing_version=descriptor["preprocessing_version"],
            status="active",
            activated_at=datetime.now(timezone.utc),
            created_by="system",
        )
        db.session.add(model)
        db.session.flush()
    else:
        for active in db.session.scalars(
            select(ModelRegistry).where(
                ModelRegistry.model_name == MODEL_NAME,
                ModelRegistry.status == "active",
                ModelRegistry.id != model.id,
            )
        ).all():
            active.status = "inactive"
        model.status = "active"
        model.activated_at = datetime.now(timezone.utc)
    return model


def validate_feature_payload(payload: Any) -> tuple[dict[str, float] | None, str | None]:
    descriptor = _artifact_descriptor()
    if descriptor is None:
        return None, "model artifacts are unavailable"
    if not isinstance(payload, dict):
        return None, "missing schema-tagged flow features"
    if payload.get("schema_version") != descriptor["feature_schema_version"]:
        return None, "flow feature schema version is missing or incompatible"
    if payload.get("feature_names") != descriptor["feature_names"]:
        return None, "flow feature order does not match the model schema"
    values = payload.get("values")
    if not isinstance(values, dict) or set(values) != set(descriptor["feature_names"]):
        return None, "flow feature values must contain exactly the 52 named model features"
    result: dict[str, float] = {}
    for name in descriptor["feature_names"]:
        value = values[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None, f"flow feature {name} is not numeric"
        numeric = float(value)
        if not math.isfinite(numeric):
            return None, f"flow feature {name} is not finite"
        result[name] = numeric
    return result, None


def queue_or_skip_flow_inference(
    flow: FlowRecord,
    feature_payload: Any,
) -> InferenceResult:
    model = ensure_active_model()
    result = InferenceResult(
        flow_record_id=flow.id,
        model_registry_id=model.id if model else None,
        inference_status="pending",
    )
    db.session.add(result)
    db.session.flush()

    if model is None:
        result.inference_status = "skipped"
        result.skip_reason = "model artifacts are unavailable"
    elif not current_app.config.get("FLOW_FEATURES_PARITY_VALIDATED", False):
        result.inference_status = "skipped"
        result.skip_reason = "live CICIDS2017 feature parity has not been validated"
    elif current_app.config.get("FLOW_MODEL_MODE", "shadow") not in {"shadow", "advisory"}:
        result.inference_status = "skipped"
        result.skip_reason = "flow model mode must be shadow or advisory"
    else:
        _, reason = validate_feature_payload(feature_payload)
        if reason:
            result.inference_status = "skipped"
            result.skip_reason = reason
        else:
            enqueue_job(
                "flow_inference",
                {"flow_record_id": flow.id, "inference_result_id": result.id},
                idempotency_key=f"flow-inference:{flow.id}",
            )
    return result


def process_flow_inference(app: Any, flow_record_id: int, inference_result_id: int) -> dict[str, Any]:
    with app.app_context():
        flow = db.session.get(FlowRecord, flow_record_id)
        result = db.session.get(InferenceResult, inference_result_id)
        if flow is None or result is None or result.flow_record_id != flow_record_id:
            raise PermanentJobError("flow inference references a missing record")
        if result.inference_status != "pending":
            return {"status": result.inference_status}
        try:
            stored = json.loads(flow.features)
        except (TypeError, ValueError) as exc:
            raise PermanentJobError("flow record feature metadata is invalid") from exc
        features, reason = validate_feature_payload(stored.get("model_features"))
        if reason or features is None:
            result.inference_status = "skipped"
            result.skip_reason = reason or "flow features are invalid"
            db.session.commit()
            return {"status": result.inference_status, "reason": result.skip_reason}
        if not app.config.get("FLOW_FEATURES_PARITY_VALIDATED", False):
            result.inference_status = "skipped"
            result.skip_reason = "live CICIDS2017 feature parity has not been validated"
            db.session.commit()
            return {"status": result.inference_status, "reason": result.skip_reason}
        if app.config.get("FLOW_MODEL_MODE", "shadow") not in {"shadow", "advisory"}:
            result.inference_status = "skipped"
            result.skip_reason = "flow model mode must be shadow or advisory"
            db.session.commit()
            return {"status": result.inference_status, "reason": result.skip_reason}

        model = db.session.get(ModelRegistry, result.model_registry_id)
        if model is None or model.status != "active":
            result.inference_status = "skipped"
            result.skip_reason = "active model registry entry is unavailable"
            db.session.commit()
            return {"status": result.inference_status, "reason": result.skip_reason}
        started = time.perf_counter()
        try:
            from ml.cnn_lstm.inference_model import IntrusionPredictor

            predictor = IntrusionPredictor()
            if (
                predictor.model_checksum != model.artifact_checksum
                or predictor.feature_schema_version != model.feature_schema_version
            ):
                raise ValueError("loaded model artifacts do not match the registry")
            prediction = predictor.predict_sample(features)
        except (FileNotFoundError, ImportError, OSError, TypeError, ValueError) as exc:
            result.latency_ms = (time.perf_counter() - started) * 1000
            result.inference_status = "failed"
            result.skip_reason = f"inference failed ({type(exc).__name__})"
            db.session.commit()
            logger.error("Flow inference failed (%s)", type(exc).__name__)
            return {"status": result.inference_status}

        result.latency_ms = (time.perf_counter() - started) * 1000
        result.prediction_class = prediction["prediction"]
        result.confidence = float(prediction["confidence_pct"]) / 100.0
        result.inference_status = "succeeded"
        result.skip_reason = None
        prediction_class = (result.prediction_class or "").strip().lower()
        if (
            app.config.get("FLOW_MODEL_MODE", "shadow") == "advisory"
            and prediction_class
            and result.confidence >= app.config.get("FLOW_ALERT_CONFIDENCE", 0.90)
            and prediction_class not in {"benign", "normal", "normal traffic"}
        ):
            _record_advisory_review(flow_record_id, result)
        db.session.commit()
        return {
            "status": result.inference_status,
            "prediction": result.prediction_class,
            "confidence": result.confidence,
        }


def _record_advisory_review(flow_record_id: int, result: InferenceResult) -> None:
    detection = db.session.scalar(
        select(ThreatDetection)
        .where(ThreatDetection.flow_record_id == flow_record_id)
        .order_by(ThreatDetection.id.desc())
        .limit(1)
    )
    if detection is None or detection.alert_id is None:
        return
    alert = db.session.get(Alert, detection.alert_id)
    if alert is None:
        return
    item = db.session.scalar(
        select(ReviewItem).where(ReviewItem.alert_id == alert.id).limit(1)
    )
    if item is not None and item.status != "open":
        return

    evidence = {
        "ioc_id": alert.ioc.id,
        "ioc_value": alert.ioc.value,
        "ioc_type": alert.ioc.type,
        "risk_score": alert.ioc.risk_score,
        "anomaly_score": alert.ioc.anomaly_score,
        "severity": alert.severity,
        "status": alert.status,
        "created_at": alert.created_at.isoformat(),
        "source": alert.ioc.source,
        "model_inference": {
            "inference_result_id": result.id,
            "flow_record_id": flow_record_id,
            "prediction_class": result.prediction_class,
            "confidence": result.confidence,
        },
    }
    if item is None:
        db.session.add(
            ReviewItem(
                alert_id=alert.id,
                subject=alert.ioc.value,
                evidence_json=json.dumps(evidence),
                status="open",
            )
        )
    else:
        try:
            previous = json.loads(item.evidence_json or "{}")
        except ValueError:
            previous = {"previous_evidence_raw": item.evidence_json}
        if not isinstance(previous, dict):
            previous = {"previous_evidence": previous}
        item.evidence_json = json.dumps({**previous, **evidence})
