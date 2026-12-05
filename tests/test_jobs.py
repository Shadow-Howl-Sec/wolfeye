import unittest
from datetime import datetime, timedelta, timezone

from app import create_app, db
from app.models.background_job import BackgroundJob, JobStatus
from app.services.jobs import (
    claim_next_job,
    enqueue_job,
    fail_job,
    recover_stale_jobs,
    touch_job_lock,
)


class BackgroundJobTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app("testing")
        with self.app.app_context():
            db.drop_all()
            db.create_all()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_enqueue_is_idempotent(self):
        with self.app.app_context():
            first = enqueue_job("ingestion", idempotency_key="feed:one")
            second = enqueue_job("ingestion", idempotency_key="feed:one")

            self.assertEqual(first.id, second.id)
            self.assertEqual(BackgroundJob.query.count(), 1)

    def test_claim_increments_attempt_and_failure_schedules_retry(self):
        with self.app.app_context():
            enqueue_job("ingestion")
            job = claim_next_job("worker-test")

            self.assertEqual(job.status, JobStatus.RUNNING)
            self.assertEqual(job.attempt_count, 1)
            self.assertEqual(job.locked_by, "worker-test")

            fail_job(job, RuntimeError("provider details must not be stored"))

            db.session.refresh(job)
            self.assertEqual(job.status, JobStatus.PENDING)
            self.assertEqual(job.last_error_code, "RuntimeError")
            self.assertNotIn("provider details", job.last_error_summary)
            self.assertIsNone(job.locked_by)

    def test_stale_job_is_requeued_or_marked_failed_at_attempt_limit(self):
        with self.app.app_context():
            retryable = enqueue_job("enrichment", max_attempts=2)
            exhausted = enqueue_job("scoring", max_attempts=1)
            for job in (retryable, exhausted):
                job.status = JobStatus.RUNNING
                job.attempt_count = job.max_attempts
                job.locked_at = datetime.now(timezone.utc) - timedelta(minutes=10)
            retryable.attempt_count = 1
            db.session.commit()

            recovered = recover_stale_jobs(stale_after_seconds=60)

            self.assertEqual(recovered, 2)
            self.assertEqual(retryable.status, JobStatus.PENDING)
            self.assertEqual(exhausted.status, JobStatus.FAILED)
            self.assertEqual(exhausted.last_error_code, "StaleJobLock")

    def test_job_lock_refresh_and_fencing_prevent_stale_worker_updates(self):
        with self.app.app_context():
            queued = enqueue_job("enrichment")
            stale_claim = claim_next_job("worker-old")
            stale_claim_id = stale_claim.id
            stale_owner = stale_claim.locked_by
            stale_claim.locked_at = datetime.now(timezone.utc) - timedelta(minutes=10)
            db.session.commit()

            self.assertEqual(recover_stale_jobs(stale_after_seconds=60), 1)
            current_claim = claim_next_job("worker-new")
            self.assertTrue(touch_job_lock(current_claim.id, "worker-new"))
            self.assertFalse(touch_job_lock(current_claim.id, "worker-old"))

            stale_copy = BackgroundJob(
                id=stale_claim_id,
                status=JobStatus.RUNNING,
                attempt_count=1,
                max_attempts=3,
                locked_by=stale_owner,
            )
            self.assertFalse(fail_job(stale_copy, RuntimeError("stale worker")))
            db.session.refresh(current_claim)
            self.assertEqual(current_claim.status, JobStatus.RUNNING)
            self.assertEqual(current_claim.locked_by, "worker-new")
            self.assertEqual(queued.id, current_claim.id)


if __name__ == "__main__":
    unittest.main()
