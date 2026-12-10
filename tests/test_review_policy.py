import json
import unittest

from app import create_app, db
from app.models.alert import Alert, AlertStatus
from app.models.audit_log import AuditAction, AuditLog
from app.models.block_entry import BlockEntry
from app.models.ioc import IOC
from app.models.review_item import ReviewItem
from app.models.runtime import AuditEvent, PolicyVersion


class ReviewPolicyTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")
        self.client = self.app.test_client()
        response = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "change-me-admin-password"},
        )
        self.assertEqual(response.status_code, 200)

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_review_block_creates_entry_policy_version_and_audit_atomically(self):
        with self.app.app_context():
            ioc = IOC(value="198.51.100.28", type="ip", source="test")
            alert = Alert(ioc=ioc, risk_score=0.9, severity="critical")
            item = ReviewItem(
                alert=alert,
                subject=ioc.value,
                evidence_json="{}",
                status="open",
            )
            db.session.add(item)
            db.session.commit()
            review_id = item.id

        response = self.client.post(
            f"/api/review/{review_id}/block",
            json={"reason": "analyst confirmed"},
        )

        self.assertEqual(response.status_code, 200)
        policy_version = response.get_json()["policy_version"]
        with self.app.app_context():
            entry = BlockEntry.query.filter_by(value="198.51.100.28").one()
            policy = PolicyVersion.query.filter_by(version_number=policy_version).one()
            self.assertEqual(json.loads(policy.policy_json)["blocklist"][0]["value"], entry.value)
            self.assertEqual(
                Alert.query.one().status,
                AlertStatus.INVESTIGATING,
            )
            self.assertEqual(ReviewItem.query.one().status, "blocked")
            self.assertEqual(
                AuditLog.query.filter_by(action=AuditAction.BLOCK_CREATED).count(),
                1,
            )
            self.assertTrue(
                AuditEvent.query.filter_by(
                    action="review.blocked",
                    resource_id=str(review_id),
                ).one()
            )


if __name__ == "__main__":
    unittest.main()
