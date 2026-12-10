import unittest
from unittest.mock import patch

from flask import Flask

from app import _validate_runtime_config, create_app, db
from app.config import TestingConfig, config_map


class SchedulerStartupTests(unittest.TestCase):
    def test_application_factory_does_not_start_scheduler(self):
        class NonTestingInMemoryConfig(TestingConfig):
            TESTING = False

        with (
            patch.dict(config_map, {"testing": NonTestingInMemoryConfig}),
            patch("app.services.scheduler.start_scheduler") as start_scheduler,
        ):
            app = create_app("testing")

        start_scheduler.assert_not_called()
        with app.app_context():
            db.engine.dispose()

    def test_multiple_workers_require_shared_rate_limit_storage(self):
        app = Flask(__name__)
        app.config.update(
            TESTING=False,
            WEB_WORKERS=2,
            RATELIMIT_STORAGE_URI="memory://",
            INLINE_ENABLED=False,
        )

        with self.assertRaisesRegex(RuntimeError, "shared RATELIMIT_STORAGE_URI"):
            _validate_runtime_config(app)

    def test_shared_rate_limit_storage_does_not_share_inline_state(self):
        app = Flask(__name__)
        app.config.update(
            TESTING=False,
            WEB_WORKERS=2,
            RATELIMIT_STORAGE_URI="redis://localhost:6379/0",
            INLINE_ENABLED=True,
        )

        with self.assertRaisesRegex(RuntimeError, "process-local"):
            _validate_runtime_config(app)


if __name__ == "__main__":
    unittest.main()
