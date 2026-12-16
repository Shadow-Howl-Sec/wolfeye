import unittest
from unittest.mock import Mock, patch

from app import create_app, db
from app.models.block_entry import BlockEntry
from app.services.node_sync import sync_local_policy_once, sync_policy_once
from app.services.inline_middleware import refresh_lists
from app.services.policy import create_policy_snapshot
from core.lists import EnforcementLists


class PolicySyncTests(unittest.TestCase):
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

    def test_registered_node_fetches_and_acknowledges_checksum_verified_policy(self):
        registered = self.client.post(
            "/api/enforcement/nodes",
            json={"name": "edge-west", "mode": "gateway"},
        )
        self.assertEqual(registered.status_code, 201)
        node = registered.get_json()["node"]
        token = registered.get_json()["token"]
        headers = {
            "X-WolfEye-Node": node["name"],
            "X-WolfEye-Node-Token": token,
        }

        snapshot_response = self.client.get("/api/enforcement/lists", headers=headers)
        self.assertEqual(snapshot_response.status_code, 200)
        snapshot = snapshot_response.get_json()
        self.assertTrue(snapshot["checksum"])

        lists = EnforcementLists()
        refresh_lists(lists, snapshot)
        self.assertEqual(lists.version, snapshot["version"])
        self.assertTrue(lists.blocking_enabled)

        wrong_ack = self.client.post(
            "/api/enforcement/policy/ack",
            json={"version": snapshot["version"], "checksum": "wrong"},
            headers=headers,
        )
        self.assertEqual(wrong_ack.status_code, 409)
        ack = self.client.post(
            "/api/enforcement/policy/ack",
            json={"version": snapshot["version"], "checksum": snapshot["checksum"]},
            headers=headers,
        )
        self.assertEqual(ack.status_code, 200)

    def test_policy_mutations_are_versioned_emergency_disable_and_rollback(self):
        created = self.client.post(
            "/api/enforcement/blocks",
            json={"kind": "domain", "value": "malware.example"},
        )
        self.assertEqual(created.status_code, 201)
        original_version = created.get_json()["policy_version"]

        disabled = self.client.post("/api/enforcement/policy/emergency-disable")
        self.assertEqual(disabled.status_code, 200)
        disabled_snapshot = self.client.get("/api/enforcement/policy").get_json()
        self.assertFalse(disabled_snapshot["blocking_enabled"])

        rollback = self.client.post(
            f"/api/enforcement/policy/rollback/{original_version}"
        )
        self.assertEqual(rollback.status_code, 200)
        restored = self.client.get("/api/enforcement/policy").get_json()
        self.assertGreater(restored["version"], original_version)
        self.assertTrue(restored["blocking_enabled"])
        self.assertEqual(
            [entry["value"] for entry in restored["blocklist"]],
            ["malware.example"],
        )

    def test_policy_checksum_and_stale_snapshots_are_rejected(self):
        first = {
            "version": 2,
            "blocking_enabled": True,
            "allowlist": [],
            "blocklist": [],
        }
        import hashlib
        import json

        first["checksum"] = hashlib.sha256(
            json.dumps(first, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        lists = EnforcementLists()
        refresh_lists(lists, first)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            refresh_lists(lists, {**first, "checksum": "tampered"})
        stale = {**first, "version": 1}
        stale["checksum"] = hashlib.sha256(
            json.dumps(
                {key: value for key, value in stale.items() if key != "checksum"},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        with self.assertRaisesRegex(ValueError, "stale"):
            refresh_lists(lists, stale)

    def test_node_sync_fetches_valid_snapshot_then_acknowledges(self):
        registration = self.client.post(
            "/api/enforcement/nodes",
            json={"name": "edge-east", "mode": "host"},
        ).get_json()
        node_headers = {
            "X-WolfEye-Node": registration["node"]["name"],
            "X-WolfEye-Node-Token": registration["token"],
        }
        snapshot = self.client.get(
            "/api/enforcement/lists",
            headers=node_headers,
        ).get_json()
        get_response = Mock()
        get_response.json.return_value = snapshot
        ack_response = Mock(status_code=200)
        lists = EnforcementLists()
        config = {
            "CONTROL_PLANE_URL": "https://control.example",
            "NODE_NAME": registration["node"]["name"],
            "NODE_TOKEN": registration["token"],
            "ENFORCEMENT_POLL_SECONDS": 5,
        }

        with (
            patch("app.services.node_sync.requests.get", return_value=get_response),
            patch("app.services.node_sync.requests.post", return_value=ack_response) as post,
        ):
            version = sync_policy_once(config, lists)

        self.assertEqual(version, snapshot["version"])
        self.assertEqual(lists.version, snapshot["version"])
        self.assertEqual(post.call_args.kwargs["json"]["checksum"], snapshot["checksum"])

    def test_local_node_refreshes_lists_from_latest_database_policy(self):
        with self.app.app_context():
            db.session.add(BlockEntry(kind="ip", value="8.8.8.8", active=True))
            policy = create_policy_snapshot("system")
            db.session.commit()
            policy_version = policy.version_number

        lists = EnforcementLists()
        version = sync_local_policy_once(self.app, lists)

        self.assertEqual(version, policy_version)
        self.assertTrue(lists.is_blocked("8.8.8.8"))


if __name__ == "__main__":
    unittest.main()
