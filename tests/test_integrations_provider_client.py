import unittest
from unittest.mock import Mock, patch

from app import create_app, db
from app.models.ioc import IOC
from app.services.integrations import _pull_misp, _pull_opencti, publish_misp


class SharedProviderTransportTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_misp_sync_uses_shared_provider_client(self):
        response = Mock()
        response.json.return_value = {"response": []}
        config = {
            "MISP_URL": "https://misp.example",
            "MISP_KEY": "test-key",
            "MISP_VERIFY_SSL": True,
        }

        with self.app.app_context(), patch(
            "app.services.integrations.provider_client.request",
            return_value=response,
        ) as request:
            result = _pull_misp(config)

        self.assertEqual(result["fetched"], 0)
        request.assert_called_once()
        self.assertEqual(request.call_args.args[:3], (
            "misp",
            "POST",
            "https://misp.example/events/restSearch",
        ))
        self.assertEqual(request.call_args.kwargs["headers"]["Authorization"], "test-key")
        self.assertNotIn("metadata", request.call_args.kwargs["json"])

    def test_misp_sync_imports_event_attributes(self):
        response = Mock()
        response.json.return_value = {
            "response": [{
                "Event": {
                    "id": "event-1",
                    "Attribute": [{"type": "ip-dst", "value": "203.0.113.45"}],
                },
            }],
        }
        config = {
            "MISP_URL": "https://misp.example",
            "MISP_KEY": "test-key",
            "MISP_VERIFY_SSL": True,
        }

        with self.app.app_context(), patch(
            "app.services.integrations.provider_client.request",
            return_value=response,
        ):
            result = _pull_misp(config)
            imported = IOC.query.filter_by(value="203.0.113.45").one()

        self.assertEqual(result["fetched"], 1)
        self.assertEqual(imported.type, "ip")

    def test_misp_publish_disables_automatic_transport_retries(self):
        response = Mock()
        response.json.return_value = {"Event": {"id": "event-2"}}
        config = {
            "MISP_URL": "https://misp.example",
            "MISP_KEY": "test-key",
            "MISP_VERIFY_SSL": True,
        }

        with self.app.app_context(), patch(
            "app.services.integrations.provider_client.request",
            return_value=response,
        ) as request:
            ioc = IOC()
            ioc.value = "203.0.113.46"
            ioc.type = "ip"
            ioc.source = "manual"
            db.session.add(ioc)
            db.session.flush()
            event_id = publish_misp(ioc, config)

        self.assertEqual(event_id, "event-2")
        self.assertFalse(request.call_args.kwargs["retry"])

    def test_opencti_sync_uses_shared_provider_client(self):
        response = Mock()
        response.json.return_value = {"data": {"indicators": {"edges": []}}}
        config = {
            "OPENCTI_URL": "https://opencti.example",
            "OPENCTI_TOKEN": "test-token",
        }

        with self.app.app_context(), patch(
            "app.services.integrations.provider_client.request",
            return_value=response,
        ) as request:
            result = _pull_opencti(config)

        self.assertEqual(result["fetched"], 0)
        request.assert_called_once()
        self.assertEqual(request.call_args.args[:3], (
            "opencti",
            "POST",
            "https://opencti.example/graphql",
        ))
        self.assertEqual(
            request.call_args.kwargs["headers"]["Authorization"],
            "Bearer test-token",
        )


if __name__ == "__main__":
    unittest.main()
