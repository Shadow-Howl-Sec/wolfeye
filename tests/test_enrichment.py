import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app import create_app, db
from app.models.enrichment_model import Enrichment
from app.models.ioc import IOC
from app.models.runtime import IntegrationSync
from app.services.enrichment_service import (
    ProviderEnrichmentError,
    enrich_ioc,
    run_enrichment,
)


class EnrichmentTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_provider_failure_preserves_existing_enrichment_fields(self):
        with self.app.app_context():
            ioc = IOC()
            ioc.value = "203.0.113.12"
            ioc.type = "ip"
            ioc.source = "manual"
            enrichment = Enrichment()
            enrichment.vt_detections = 8
            enrichment.raw_vt_json = '{"existing":true}'
            enrichment.last_updated = datetime.now(timezone.utc) - timedelta(days=2)
            ioc.enrichment = enrichment
            db.session.add(ioc)
            db.session.commit()
            counts = {
                provider: {"succeeded": 0, "failed": 0, "skipped": 0}
                for provider in ("virustotal", "abuseipdb", "shodan")
            }

            with (
                patch(
                    "app.services.enrichment_service._enrich_virustotal",
                    side_effect=ProviderEnrichmentError("unavailable"),
                ),
                patch("app.services.enrichment_service._enrich_abuseipdb", return_value=None),
                patch(
                    "app.services.enrichment_service._enrich_shodan",
                    return_value={"shodan_ports": "[443]", "shodan_org": "Example"},
                ),
            ):
                self.assertTrue(enrich_ioc(ioc, {}, counts))

            db.session.refresh(ioc.enrichment)
            self.assertEqual(ioc.enrichment.vt_detections, 8)
            self.assertEqual(ioc.enrichment.raw_vt_json, '{"existing":true}')
            self.assertEqual(ioc.enrichment.shodan_ports, "[443]")
            self.assertEqual(counts["virustotal"]["failed"], 1)
            self.assertEqual(counts["shodan"]["succeeded"], 1)

    def test_all_provider_outages_are_recorded_and_raise_for_worker_retry(self):
        with self.app.app_context():
            ioc = IOC()
            ioc.value = "203.0.113.13"
            ioc.type = "ip"
            ioc.source = "manual"
            db.session.add(ioc)
            db.session.commit()

        with (
            patch(
                "app.services.enrichment_service._enrich_virustotal",
                side_effect=ProviderEnrichmentError("unavailable"),
            ),
            patch(
                "app.services.enrichment_service._enrich_abuseipdb",
                side_effect=ProviderEnrichmentError("unavailable"),
            ),
            patch(
                "app.services.enrichment_service._enrich_shodan",
                side_effect=ProviderEnrichmentError("unavailable"),
            ),
        ):
            with self.assertRaises(ProviderEnrichmentError):
                run_enrichment(self.app)

        with self.app.app_context():
            statuses = {
                row.provider: row
                for row in IntegrationSync.query.filter_by(sync_type="enrichment").all()
            }
            self.assertEqual(statuses["virustotal"].status, "failed")
            self.assertEqual(statuses["abuseipdb"].status, "failed")
            self.assertEqual(statuses["shodan"].status, "failed")
            self.assertIsNone(IOC.query.filter_by(value="203.0.113.13").one().enrichment)


if __name__ == "__main__":
    unittest.main()
