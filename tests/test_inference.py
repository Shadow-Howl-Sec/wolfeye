import json
import unittest
from unittest.mock import patch

from app import create_app, db
from app.models.alert import Alert
from app.models.background_job import BackgroundJob
from app.models.flow_record import FlowRecord
from app.models.ioc import IOC
from app.models.review_item import ReviewItem
from app.models.runtime import InferenceResult, ModelRegistry
from app.models.threat_detection import ThreatDetection
from app.services.inference import (
    _artifact_descriptor,
    process_flow_inference,
    queue_or_skip_flow_inference,
    validate_feature_payload,
)


class InferenceTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_feature_contract_requires_exact_named_finite_values(self):
        descriptor = _artifact_descriptor()
        if descriptor is None:
            self.skipTest("model artifacts are not installed")
        payload = {
            "schema_version": descriptor["feature_schema_version"],
            "feature_names": descriptor["feature_names"],
            "values": {name: 0.0 for name in descriptor["feature_names"]},
        }
        values, reason = validate_feature_payload(payload)
        self.assertIsNone(reason)
        self.assertEqual(list(values), descriptor["feature_names"])

        payload["values"].pop(descriptor["feature_names"][0])
        values, reason = validate_feature_payload(payload)
        self.assertIsNone(values)
        self.assertIn("exactly the 52", reason)

        payload["values"] = {name: 0.0 for name in descriptor["feature_names"]}
        payload["values"][descriptor["feature_names"][0]] = float("nan")
        values, reason = validate_feature_payload(payload)
        self.assertIsNone(values)
        self.assertIn("not finite", reason)

    def test_unvalidated_live_features_are_persisted_as_skipped(self):
        with self.app.app_context():
            descriptor = _artifact_descriptor()
            if descriptor is None:
                self.skipTest("model artifacts are not installed")
            flow = FlowRecord(
                flow_id="test-flow",
                features="{}",
                protocol="tcp",
            )
            db.session.add(flow)
            db.session.flush()
            feature_payload = {
                "schema_version": descriptor["feature_schema_version"],
                "feature_names": descriptor["feature_names"],
                "values": {name: 0.0 for name in descriptor["feature_names"]},
            }
            result = queue_or_skip_flow_inference(flow, feature_payload)
            db.session.commit()

            self.assertEqual(result.inference_status, "skipped")
            self.assertIn("parity has not been validated", result.skip_reason)
            self.assertIsNotNone(
                db.session.get(ModelRegistry, result.model_registry_id)
            )
            self.assertEqual(InferenceResult.query.count(), 1)
            self.assertEqual(BackgroundJob.query.filter_by(job_type="flow_inference").count(), 0)

    def test_inference_requires_shadow_or_advisory_mode(self):
        with self.app.app_context():
            descriptor = _artifact_descriptor()
            if descriptor is None:
                self.skipTest("model artifacts are not installed")
            flow = FlowRecord(
                flow_id="invalid-mode-flow",
                features="{}",
                protocol="tcp",
            )
            db.session.add(flow)
            db.session.flush()
            self.app.config["FLOW_FEATURES_PARITY_VALIDATED"] = True
            self.app.config["FLOW_MODEL_MODE"] = "disabled"
            payload = {
                "schema_version": descriptor["feature_schema_version"],
                "feature_names": descriptor["feature_names"],
                "values": {name: 0.0 for name in descriptor["feature_names"]},
            }

            result = queue_or_skip_flow_inference(flow, payload)

            self.assertEqual(result.inference_status, "skipped")
            self.assertEqual(
                result.skip_reason,
                "flow model mode must be shadow or advisory",
            )
            self.assertEqual(
                BackgroundJob.query.filter_by(job_type="flow_inference").count(),
                0,
            )

    def test_validated_flow_job_persists_advisory_prediction(self):
        descriptor = _artifact_descriptor()
        if descriptor is None:
            self.skipTest("model artifacts are not installed")
        payload = {
            "schema_version": descriptor["feature_schema_version"],
            "feature_names": descriptor["feature_names"],
            "values": {name: 0.0 for name in descriptor["feature_names"]},
        }
        with self.app.app_context():
            self.app.config["FLOW_FEATURES_PARITY_VALIDATED"] = True
            self.app.config["FLOW_MODEL_MODE"] = "advisory"
            flow = FlowRecord(
                flow_id="validated-flow",
                features=json.dumps({"model_features": payload}),
                protocol="tcp",
            )
            db.session.add(flow)
            db.session.flush()
            ioc = IOC(value="198.51.100.10", type="ip", source="test")
            db.session.add(ioc)
            db.session.flush()
            alert = Alert(
                ioc_id=ioc.id,
                risk_score=0.9,
                anomaly_score=0.9,
                severity="critical",
                status="open",
            )
            db.session.add(alert)
            db.session.flush()
            db.session.add(ThreatDetection(
                flow_record_id=flow.id,
                alert_id=alert.id,
                source_ip="203.0.113.10",
                destination_ip=ioc.value,
                protocol="tcp",
                threat_type="test",
                severity="critical",
                score=0.9,
            ))
            db.session.add(ReviewItem(
                alert_id=alert.id,
                subject=ioc.value,
                evidence_json=json.dumps({
                    "existing_context": "keep this evidence",
                }),
                status="open",
            ))
            result = queue_or_skip_flow_inference(flow, payload)
            db.session.commit()
            self.assertEqual(result.inference_status, "pending")
            flow_id = flow.id
            result_id = result.id
            BackgroundJob.query.filter_by(job_type="flow_inference").one()

        predictor = type(
            "Predictor",
            (),
            {
                "model_checksum": descriptor["model_checksum"],
                "feature_schema_version": descriptor["feature_schema_version"],
                "predict_sample": lambda self, features: {
                    "prediction": "DDoS",
                    "confidence_pct": 91.0,
                },
            },
        )
        with patch("ml.cnn_lstm.inference_model.IntrusionPredictor", predictor):
            output = process_flow_inference(self.app, flow_id, result_id)

        self.assertEqual(output["status"], "succeeded")
        with self.app.app_context():
            persisted = db.session.get(InferenceResult, result_id)
            self.assertEqual(persisted.prediction_class, "DDoS")
            self.assertEqual(persisted.confidence, 0.91)
            item = ReviewItem.query.one()
            self.assertEqual(
                json.loads(item.evidence_json)["model_inference"]["inference_result_id"],
                result_id,
            )
            evidence = json.loads(item.evidence_json)
            self.assertEqual(evidence["existing_context"], "keep this evidence")

    def test_shadow_prediction_does_not_create_review_item(self):
        descriptor = _artifact_descriptor()
        if descriptor is None:
            self.skipTest("model artifacts are not installed")
        payload = {
            "schema_version": descriptor["feature_schema_version"],
            "feature_names": descriptor["feature_names"],
            "values": {name: 0.0 for name in descriptor["feature_names"]},
        }
        with self.app.app_context():
            self.app.config["FLOW_FEATURES_PARITY_VALIDATED"] = True
            self.app.config["FLOW_MODEL_MODE"] = "shadow"
            flow = FlowRecord(
                flow_id="shadow-flow",
                features=json.dumps({"model_features": payload}),
                protocol="tcp",
            )
            db.session.add(flow)
            db.session.flush()
            ioc = IOC(value="198.51.100.11", type="ip", source="test")
            db.session.add(ioc)
            db.session.flush()
            alert = Alert(
                ioc_id=ioc.id,
                risk_score=0.9,
                anomaly_score=0.9,
                severity="critical",
                status="open",
            )
            db.session.add(alert)
            db.session.flush()
            db.session.add(ThreatDetection(
                flow_record_id=flow.id,
                alert_id=alert.id,
                source_ip="203.0.113.11",
                destination_ip=ioc.value,
                protocol="tcp",
                threat_type="test",
                severity="critical",
                score=0.9,
            ))
            result = queue_or_skip_flow_inference(flow, payload)
            db.session.commit()
            flow_id = flow.id
            result_id = result.id

        predictor = type(
            "Predictor",
            (),
            {
                "model_checksum": descriptor["model_checksum"],
                "feature_schema_version": descriptor["feature_schema_version"],
                "predict_sample": lambda self, features: {
                    "prediction": "DDoS",
                    "confidence_pct": 91.0,
                },
            },
        )
        with patch("ml.cnn_lstm.inference_model.IntrusionPredictor", predictor):
            output = process_flow_inference(self.app, flow_id, result_id)

        self.assertEqual(output["status"], "succeeded")
        with self.app.app_context():
            self.assertEqual(ReviewItem.query.count(), 0)


if __name__ == "__main__":
    unittest.main()
