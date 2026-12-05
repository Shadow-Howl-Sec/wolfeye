import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from app import create_app, db
from app.models.ioc import IOC
from app.models.runtime import IntegrationSync
from app.services.ingestion import (
    FeedSyncError,
    _normalize_ioc,
    run_ingestion,
)


class IngestionTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_normalizes_and_rejects_supported_indicator_types(self):
        self.assertEqual(
            _normalize_ioc("  2001:0db8::1 ", "ip", "test")["value"],
            "2001:db8::1",
        )
        self.assertEqual(
            _normalize_ioc("Example.COM.", "domain", "test")["value"],
            "example.com",
        )
        self.assertEqual(
            _normalize_ioc("HTTPS://Example.COM/path#fragment", "url", "test")["value"],
            "https://example.com/path",
        )
        self.assertEqual(_normalize_ioc("A" * 64, "hash", "test")["value"], "a" * 64)
        with self.assertRaises(ValueError):
            _normalize_ioc("not an ip", "ip", "test")
        with self.assertRaises(ValueError):
            _normalize_ioc("not-a-hash", "hash", "test")

    def test_provider_failure_is_recorded_and_successful_provider_data_is_preserved(self):
        urlhaus_data = [{
            "value": "http://malware.example/path",
            "type": "url",
            "source": "urlhaus",
            "first_seen": datetime.now(timezone.utc),
        }]
        with (
            patch("app.services.ingestion.fetch_urlhaus", return_value=urlhaus_data),
            patch(
                "app.services.ingestion.fetch_threatfox",
                side_effect=FeedSyncError("provider unavailable"),
            ),
            patch("app.services.ingestion.fetch_malwarebazaar", return_value=[]),
            patch("app.services.ingestion.fetch_feodo_tracker", return_value=[]),
        ):
            with self.assertRaisesRegex(FeedSyncError, "threatfox"):
                run_ingestion(self.app)

        with self.app.app_context():
            self.assertEqual(IOC.query.filter_by(value="http://malware.example/path").count(), 1)
            syncs = {sync.provider: sync for sync in IntegrationSync.query.all()}
            self.assertEqual(syncs["urlhaus"].status, "succeeded")
            self.assertEqual(syncs["threatfox"].status, "failed")
            self.assertEqual(syncs["threatfox"].records_created, 0)
            self.assertEqual(syncs["malwarebazaar"].status, "succeeded")


if __name__ == "__main__":
    unittest.main()
