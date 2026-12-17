import unittest
from unittest.mock import Mock, patch

from werkzeug.datastructures import Headers
from werkzeug.test import EnvironBuilder

from app.services.inline_middleware import FlaskInlineMiddleware, build_policy
from core.lists import EnforcementLists, ListEntry


class GatewayProxyTests(unittest.TestCase):
    def test_allowed_gateway_request_is_forwarded_to_configured_upstream(self):
        policy = build_policy({
            "FLOW_MODEL_MODE": "disabled",
            "BLOCKING_ENABLED": True,
            "PROTECTED_NETWORKS": (),
            "OWN_NETWORKS": (),
        })
        middleware = FlaskInlineMiddleware(
            lambda environ, start_response: [],
            policy,
            mode="gateway",
            upstream_urls=("https://origin.example",),
        )
        upstream = Mock(status_code=200, reason="OK")
        upstream.headers = {
            "Content-Type": "text/plain",
            "Content-Length": "2",
        }
        upstream.iter_content.return_value = iter([b"ok"])
        builder = EnvironBuilder(
            path="/api/data?source=test",
            method="GET",
            environ_base={"REMOTE_ADDR": "203.0.113.20"},
            headers=Headers([("X-Forwarded-For", "spoofed")]),
        )
        response_data = {}

        with patch(
            "app.services.inline_middleware.requests.request",
            return_value=upstream,
        ) as send:
            response_iter = middleware(
                builder.get_environ(),
                lambda status, headers: response_data.update(
                    status=status,
                    headers=dict(headers),
                ),
            )
            body = b"".join(response_iter)
            response_iter.close()

        self.assertEqual(body, b"ok")
        self.assertEqual(response_data["status"], "200 OK")
        self.assertEqual(
            send.call_args.args[:2],
            ("GET", "https://origin.example/api/data?source=test"),
        )
        self.assertEqual(send.call_args.kwargs["headers"]["X-Forwarded-For"], "203.0.113.20")
        self.assertNotIn("Content-Length", response_data["headers"])
        upstream.close.assert_called_once()

    def test_blocked_request_is_not_forwarded(self):
        lists = EnforcementLists()
        lists.replace(
            allowlist=[],
            blocklist=[ListEntry(kind="ip", value="203.0.113.20")],
            version=1,
        )
        policy = build_policy({
            "FLOW_MODEL_MODE": "disabled",
            "BLOCKING_ENABLED": True,
            "PROTECTED_NETWORKS": (),
            "OWN_NETWORKS": (),
        }, lists=lists)
        middleware = FlaskInlineMiddleware(
            lambda environ, start_response: [],
            policy,
            mode="gateway",
            upstream_urls=("https://origin.example",),
        )
        builder = EnvironBuilder(
            path="/api/data",
            environ_base={"REMOTE_ADDR": "203.0.113.20"},
        )
        response_data = {}

        with patch("app.services.inline_middleware.requests.request") as send:
            response_iter = middleware(
                builder.get_environ(),
                lambda status, headers: response_data.update(status=status),
            )
            body = b"".join(response_iter)

        self.assertEqual(response_data["status"], "403 Forbidden")
        self.assertIn(b"blocked by WolfEye", body)
        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
