import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from strix.cloud.models import ScanRun, Vulnerability
from strix.cloud.worker import CloudTracer, archive_workspace, process_job


class TestCloudWorker(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        # Reset DB for each test (since we use sqlite in a file, we might want to use :memory:
        # for tests but the code uses a hardcoded file path or global instance.
        # Ideally we should be able to configure DB path.
        # For now, let's mock the DB methods in the tests or use patching.
        self.mock_db_save = patch("strix.cloud.jobs.db.save_scan_run").start()
        self.mock_db_add_vuln = patch("strix.cloud.worker.db.add_vulnerability").start()
        self.mock_db_add_event = patch("strix.cloud.worker.db.add_scan_event").start()
        self.mock_db_add_artifact = patch("strix.cloud.worker.db.add_artifact").start()

        self.scan_run = ScanRun(
            id="test-scan-id",
            run_name="test-run",
            org_id="org-1",
            targets=[{"type": "web_application", "details": {"target_url": "http://example.com"}}],
            status="queued",
        )

    def tearDown(self) -> None:
        patch.stopall()

    @patch("strix.cloud.worker.StrixAgent")
    @patch("strix.cloud.worker.get_runtime")
    async def test_process_job_success(
        self, mock_get_runtime: MagicMock, mock_agent_cls: MagicMock
    ) -> None:
        # Setup mocks
        mock_agent_instance = mock_agent_cls.return_value
        mock_agent_instance.execute_scan = AsyncMock(return_value={"success": True})

        mock_runtime = MagicMock()
        mock_get_runtime.return_value = mock_runtime
        mock_runtime.client.containers.list.return_value = []

        # Run
        await process_job(self.scan_run)

        # Verify Agent called
        mock_agent_cls.assert_called_once()
        mock_agent_instance.execute_scan.assert_called_once()

        # Verify status updates
        # Check calls to save_scan_run.
        # First call should set status to running
        # Last call should set status to completed

        # Note: self.scan_run object is modified in place by job_manager
        assert self.scan_run.status == "completed"
        assert self.scan_run.result == {"success": True}

    @patch("strix.cloud.worker.StrixAgent")
    @patch("strix.cloud.worker.get_runtime")
    async def test_process_job_failure_retry(
        self, mock_get_runtime: MagicMock, mock_agent_cls: MagicMock
    ) -> None:
        # Setup mocks to fail
        mock_agent_instance = mock_agent_cls.return_value
        mock_agent_instance.execute_scan = AsyncMock(side_effect=RuntimeError("Simulated failure"))

        mock_runtime = MagicMock()
        mock_get_runtime.return_value = mock_runtime
        mock_runtime.client.containers.list.return_value = []

        # Run
        await process_job(self.scan_run)

        # Verify retry
        assert self.scan_run.status == "queued"
        assert self.scan_run.retry_count == 1
        assert self.scan_run.error == "Scan failed with exception (check logs)"

    @patch("strix.cloud.worker.StrixAgent")
    @patch("strix.cloud.worker.get_runtime")
    async def test_process_job_failure_max_retries(
        self, mock_get_runtime: MagicMock, mock_agent_cls: MagicMock
    ) -> None:
        # Setup mocks to fail
        mock_agent_instance = mock_agent_cls.return_value
        mock_agent_instance.execute_scan = AsyncMock(side_effect=RuntimeError("Simulated failure"))

        mock_runtime = MagicMock()
        mock_get_runtime.return_value = mock_runtime
        mock_runtime.client.containers.list.return_value = []

        self.scan_run.retry_count = 3

        # Run
        await process_job(self.scan_run)

        # Verify failure
        assert self.scan_run.status == "failed"
        assert self.scan_run.error == "Scan failed with exception (check logs)"

    def test_cloud_tracer_vulnerability_persistence(self) -> None:
        tracer = CloudTracer("run-name", "scan-id")

        tracer.add_vulnerability_report("Test Vuln", "Content", "high")

        # Verify DB called
        self.mock_db_add_vuln.assert_called_once()
        args, _ = self.mock_db_add_vuln.call_args
        vuln = args[0]
        assert isinstance(vuln, Vulnerability)
        assert vuln.title == "Test Vuln"
        assert vuln.scan_run_id == "scan-id"

        # Verify ScanEvent
        self.mock_db_add_event.assert_called()
        # Find the event for vulnerability found
        found_event = False
        for call in self.mock_db_add_event.call_args_list:
            event = call[0][0]
            if event.type == "vulnerability_found":
                found_event = True
                assert event.data["title"] == "Test Vuln"
        assert found_event

    @patch("strix.cloud.worker.tarfile")
    @patch("strix.cloud.worker.Path")
    async def test_archive_workspace(self, mock_path: MagicMock, mock_tarfile: MagicMock) -> None:  # noqa: ARG002
        tracer = MagicMock()
        tracer.get_run_dir.return_value = MagicMock()

        mock_tar_ctx = MagicMock()
        mock_tarfile.open.return_value.__enter__.return_value = mock_tar_ctx

        await archive_workspace(self.scan_run, tracer)

        # Verify artifact created
        self.mock_db_add_artifact.assert_called()
        args, _ = self.mock_db_add_artifact.call_args_list[0]
        artifact = args[0]
        assert artifact.type == "workspace_archive"
        assert artifact.scan_run_id == "test-scan-id"


if __name__ == "__main__":
    unittest.main()
