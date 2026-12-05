import unittest
from unittest.mock import patch

from app import create_app, db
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


if __name__ == "__main__":
    unittest.main()
