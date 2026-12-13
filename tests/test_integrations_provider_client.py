import unittest
from unittest.mock import Mock, patch

from app import create_app, db
from app.services.integrations import _pull_misp, _pull_opencti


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
