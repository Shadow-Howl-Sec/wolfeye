import unittest
from unittest.mock import patch

import requests

from app.services.provider_client import ProviderClient


class ProviderClientTests(unittest.TestCase):
    def test_get_responses_are_cached_and_return_independent_response_objects(self):
        client = ProviderClient(cache_seconds=10)
        response = requests.Response()
        response.status_code = 200
        response.url = "https://provider.example/api"
        response._content = b'{"ok": true}'
        response.encoding = "utf-8"

        with patch.object(client._session, "request", return_value=response) as send:
            first = client.get("provider", response.url, timeout=1)
            second = client.get("provider", response.url, timeout=1)

        self.assertEqual(send.call_count, 1)
        self.assertIsNot(first, second)
        self.assertEqual(second.json(), {"ok": True})


if __name__ == "__main__":
    unittest.main()
