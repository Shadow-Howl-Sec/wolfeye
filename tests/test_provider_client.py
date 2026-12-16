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

    def test_live_get_can_bypass_the_shared_response_cache(self):
        client = ProviderClient(cache_seconds=10)
        first_response = requests.Response()
        first_response.status_code = 200
        first_response.url = "https://provider.example/api"
        first_response._content = b'{"revision": 1}'
        live_response = requests.Response()
        live_response.status_code = 200
        live_response.url = first_response.url
        live_response._content = b'{"revision": 2}'

        with patch.object(
            client._session,
            "request",
            side_effect=[first_response, live_response],
        ) as send:
            cached = client.get("provider", first_response.url, timeout=1)
            repeated = client.get("provider", first_response.url, timeout=1)
            live = client.get(
                "provider",
                first_response.url,
                timeout=1,
                use_cache=False,
            )

        self.assertEqual(send.call_count, 2)
        self.assertEqual(cached.json(), {"revision": 1})
        self.assertEqual(repeated.json(), {"revision": 1})
        self.assertEqual(live.json(), {"revision": 2})


if __name__ == "__main__":
    unittest.main()
