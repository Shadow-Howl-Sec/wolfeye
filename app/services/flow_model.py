"""Optional live CNN-LSTM scoring for complete CICIDS2017 flow vectors."""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


class LiveFlowModel:
    """Lazy model adapter that preserves shadow-mode safety."""

    def __init__(
        self,
        mode: str = "shadow",
        *,
        feature_parity_validated: bool = False,
    ) -> None:
        if mode not in {"shadow", "advisory"}:
            raise ValueError("flow model mode must be shadow or advisory")
        self.mode = mode
        self.feature_parity_validated = feature_parity_validated
        self._predictor: Any = None

    def __call__(self, request: Any) -> dict[str, Any] | None:
        from app.services.inference import validate_feature_payload

        payload = request.metadata.get("flow_features")
        features, reason = validate_feature_payload(payload)
        if reason or features is None:
            return {"status": "skipped", "skip_reason": reason or "invalid flow features"}
        if not self.feature_parity_validated:
            return {
                "status": "skipped",
                "skip_reason": "live CICIDS2017 feature parity has not been validated",
            }
        try:
            if self._predictor is None:
                from ml.cnn_lstm.inference_model import IntrusionPredictor

                self._predictor = IntrusionPredictor()
            result = self._predictor.predict_sample(features)
        except (FileNotFoundError, ImportError, OSError, TypeError, ValueError) as exc:
            logger.error("Live flow inference failed (%s)", type(exc).__name__)
            return {
                "status": "failed",
                "skip_reason": f"inference failed ({type(exc).__name__})",
            }
        result["status"] = "succeeded"
        result["mode"] = self.mode
        logger.info(
            "Live flow model result: prediction=%s confidence=%s mode=%s",
            result.get("prediction"),
            result.get("confidence_pct"),
            self.mode,
        )
        return result
