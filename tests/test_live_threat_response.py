import json
import unittest
from unittest.mock import patch

from app import create_app, db
from app.models.allow_entry import AllowEntry
from app.models.background_job import BackgroundJob
from app.models.block_entry import BlockEntry
from app.models.enrichment_model import Enrichment
from app.models.ioc import IOC
from app.models.review_item import ReviewItem
from app.models.runtime import PolicyVersion
from app.services.alerting import run_alerting
from app.services.jobs import process_next_job


class LiveThreatResponseTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")
        self.app.config["AUTO_BLOCK_MIN_SCORE"] = 0.75
        self.app.config["AUTO_BLOCK_TTL_SECONDS"] = 3600
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_high_risk_public_indicator_gets_expiring_policy_block(self):
        with self.app.app_context():
            ioc = IOC(
                value="8.8.8.8",
                type="ip",
                source="threatfox",
                risk_score=0.75,
                anomaly_score=0.75,
                score_method="heuristic",
            )
            db.session.add(ioc)
            db.session.commit()

            result = run_alerting(self.app)
            repeated = run_alerting(self.app)

            entry = BlockEntry.query.filter_by(value=ioc.value).one()
            policy = PolicyVersion.query.filter_by(status="active").one()
            self.assertEqual(entry.source, "auto_intel")
            self.assertIsNotNone(entry.expires_at)
            self.assertEqual(result["auto_blocks_created"], 1)
            self.assertEqual(repeated["auto_blocks_created"], 0)
            self.assertEqual(result["review_items_open"], 0)
            self.assertEqual(BlockEntry.query.filter_by(value=ioc.value).count(), 1)
            self.assertEqual(
                json.loads(policy.policy_json)["blocklist"][0]["value"],
                ioc.value,
            )

    def test_lower_risk_alert_includes_enrichment_in_analyst_review(self):
        with self.app.app_context():
            ioc = IOC(
                value="example.org",
                type="domain",
                source="threatfox",
                risk_score=0.7,
                anomaly_score=0.3,
                score_method="heuristic",
            )
            ioc.enrichment = Enrichment(vt_detections=2, vt_total_engines=70)
            db.session.add(ioc)
            db.session.commit()

            result = run_alerting(self.app)

            item = ReviewItem.query.one()
            evidence = json.loads(item.evidence_json)
            self.assertEqual(result["review_items_open"], 1)
            self.assertEqual(evidence["risk_score"], 0.7)
            self.assertEqual(evidence["enrichment"]["vt_detections"], 2)
            self.assertEqual(BlockEntry.query.count(), 0)

    def test_allowlisted_indicator_is_not_auto_blocked(self):
        with self.app.app_context():
            ioc = IOC(
                value="1.1.1.1",
                type="ip",
                source="threatfox",
                risk_score=0.9,
                anomaly_score=0.9,
                score_method="heuristic",
            )
            db.session.add(ioc)
            db.session.add(AllowEntry(kind="ip", value=ioc.value, reason="trusted"))
            db.session.commit()

            run_alerting(self.app)

            self.assertEqual(BlockEntry.query.count(), 0)
            self.assertEqual(ReviewItem.query.count(), 1)

    def test_packet_analysis_score_alone_does_not_auto_block(self):
        with self.app.app_context():
            ioc = IOC(
                value="8.8.4.4",
                type="ip",
                source="packet_analysis",
                risk_score=0.95,
                anomaly_score=0.95,
                score_method="heuristic",
            )
            db.session.add(ioc)
            db.session.commit()

            run_alerting(self.app)

            self.assertEqual(BlockEntry.query.count(), 0)
            self.assertEqual(ReviewItem.query.count(), 1)

    def test_protected_network_indicator_is_not_auto_blocked(self):
        self.app.config["PROTECTED_NETWORKS"] = ["8.8.8.0/24"]
        with self.app.app_context():
            ioc = IOC(
                value="8.8.8.8",
                type="ip",
                source="threatfox",
                risk_score=0.9,
                anomaly_score=0.9,
                score_method="heuristic",
            )
            db.session.add(ioc)
            db.session.commit()

            run_alerting(self.app)

            self.assertEqual(BlockEntry.query.count(), 0)
            self.assertEqual(ReviewItem.query.count(), 1)

    def test_live_lookup_is_queued_and_worker_refreshes_target_ioc(self):
        login = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "change-me-admin-password"},
        )
        self.assertEqual(login.status_code, 200)
        with self.app.app_context():
            ioc = IOC(value="9.9.9.9", type="ip", source="manual")
            db.session.add(ioc)
            db.session.commit()
            ioc_id = ioc.id

        queued = self.client.post(f"/api/iocs/{ioc_id}/enrich")
        self.assertEqual(queued.status_code, 202)
        job_id = queued.get_json()["job"]["id"]

        with (
            patch(
                "app.services.enrichment_service._enrich_virustotal",
                return_value={"vt_detections": 3, "vt_total_engines": 70},
            ),
            patch("app.services.enrichment_service._enrich_abuseipdb", return_value=None),
            patch("app.services.enrichment_service._enrich_shodan", return_value=None),
        ):
            self.assertTrue(process_next_job(self.app, "test-worker"))

        status = self.client.get(f"/api/iocs/enrichment-jobs/{job_id}")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.get_json()["status"], "succeeded")
        with self.app.app_context():
            ioc = db.session.get(IOC, ioc_id)
            self.assertEqual(ioc.enrichment.vt_detections, 3)
            self.assertAlmostEqual(ioc.risk_score, 0.15)
            self.assertEqual(
                BackgroundJob.query.filter_by(job_type="ioc_enrichment").count(),
                1,
            )


if __name__ == "__main__":
    unittest.main()
