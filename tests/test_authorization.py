import re
import unittest
from unittest.mock import patch

from app import create_app, db
from app.config import TestingConfig, config_map


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_browser_pages_and_read_apis_require_authentication(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertEqual(self.client.get("/api/iocs").status_code, 401)
        self.assertEqual(self.client.get("/api/stats/summary").status_code, 401)
        self.assertEqual(self.client.get("/api/system/ping").status_code, 200)

    def test_authenticated_readonly_user_can_read_but_not_write(self):
        response = self.client.post(
            "/api/auth/login",
            json={"username": "demo", "password": "wolfeye-demo"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/stats/summary").status_code, 200)
        self.assertEqual(
            self.client.post("/api/detections/analyze", json={"src_ip": "203.0.113.9"}).status_code,
            403,
        )

    def test_analyst_can_read_audit_history(self):
        response = self.client.post(
            "/api/auth/login",
            json={"username": "analyst", "password": "wolfeye-analyst"},
        )
        self.assertEqual(response.status_code, 200)

        response = self.client.get("/api/system/audit?limit=10")
        self.assertEqual(response.status_code, 200)
        actions = [event["action"] for event in response.get_json()["data"]]
        self.assertIn("auth.login_succeeded", actions)
        self.assertEqual(self.client.get("/api/system/health").status_code, 200)
        self.assertEqual(self.client.get("/api/integrations/sync-history").status_code, 200)
        self.assertEqual(self.client.get("/api/enforcement/nodes").status_code, 200)
        self.assertEqual(self.client.get("/operations").status_code, 200)

    def test_login_requires_csrf_when_enabled(self):
        class CsrfEnabledTestingConfig(TestingConfig):
            WTF_CSRF_ENABLED = True

        with patch.dict(config_map, {"testing": CsrfEnabledTestingConfig}):
            app = create_app("testing")
        client = app.test_client()

        self.assertEqual(
            client.post(
                "/api/auth/login",
                json={"username": "demo", "password": "wolfeye-demo"},
            ).status_code,
            400,
        )
        page = client.get("/login")
        match = re.search(
            r'<meta name="csrf-token" content="([^"]+)"', page.get_data(as_text=True)
        )
        self.assertIsNotNone(match)
        assert match is not None
        token = match.group(1)
        response = client.post(
            "/api/auth/login",
            json={"username": "demo", "password": "wolfeye-demo"},
            headers={"X-CSRFToken": token},
        )
        self.assertEqual(response.status_code, 200)
        with app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_agent_token_bypasses_csrf_but_admin_session_requires_it(self):
        self.app.config["LOCAL_INGEST_TOKEN"] = "agent-test-token"
        payload = {"events": [{}]}
        agent_response = self.client.post(
            "/api/observations",
            json=payload,
            headers={"X-WolfEye-Agent-Token": "agent-test-token"},
        )
        self.assertEqual(agent_response.status_code, 202)

        admin_login = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "change-me-admin-password"},
        )
        self.assertEqual(admin_login.status_code, 200)
        self.assertEqual(
            self.client.post("/api/observations", json=payload).status_code,
            400,
        )
        page = self.client.get("/login")
        match = re.search(
            r'<meta name="csrf-token" content="([^"]+)"', page.get_data(as_text=True)
        )
        self.assertIsNotNone(match)
        assert match is not None
        response = self.client.post(
            "/api/observations",
            json=payload,
            headers={"X-CSRFToken": match.group(1)},
        )
        self.assertEqual(response.status_code, 202)


if __name__ == "__main__":
    unittest.main()
