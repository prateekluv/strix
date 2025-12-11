import logging
from typing import Any

from strix.cloud.db import db
from strix.cloud.models import ScanRun


logger = logging.getLogger(__name__)

class JobManager:
    def __init__(self) -> None:
        # In a real implementation with Redis, this would initialize the queue connection
        pass

    async def enqueue_scan(self, scan_run: ScanRun) -> str:
        """
        Enqueue a scan run for processing.
        In this implementation, we just save it to the DB with status 'queued'.
        """
        scan_run.status = "queued"
        db.save_scan_run(scan_run)
        logger.info(f"Enqueued scan run: {scan_run.id}")
        return scan_run.id

    async def get_next_job(self) -> ScanRun | None:
        """
        Get the next queued job.
        """
        queued_runs = db.get_queued_scan_runs()
        if not queued_runs:
            return None

        # Sort by created_at to FIFO
        queued_runs.sort(key=lambda x: x.created_at)

        # Pick the first one

        # Mark as running? No, the worker should do that to handle concurrency correctly
        # but with a poll-based approach, there is a race condition.
        # For this exercise, we assume single worker or acceptable race.
        return queued_runs[0]

    async def mark_running(self, scan_run: ScanRun) -> None:
        scan_run.status = "running"
        db.save_scan_run(scan_run)

    async def mark_completed(self, scan_run: ScanRun, result: dict[str, Any]) -> None:
        scan_run.status = "completed"
        scan_run.result = result
        db.save_scan_run(scan_run)

    async def mark_failed(self, scan_run: ScanRun, error: str) -> None:
        scan_run.status = "failed"
        scan_run.error = error
        db.save_scan_run(scan_run)

    async def mark_retry(self, scan_run: ScanRun, error: str) -> None:
        scan_run.status = "queued"  # Put back in queue
        scan_run.retry_count += 1
        scan_run.error = error
        db.save_scan_run(scan_run)

job_manager = JobManager()
