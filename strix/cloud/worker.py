import asyncio
import logging
import os
import tarfile
from pathlib import Path
from typing import Any

from strix.agents import StrixAgent
from strix.cloud.db import db
from strix.cloud.jobs import job_manager
from strix.cloud.models import Artifact, ScanEvent, ScanRun, Vulnerability
from strix.llm.config import LLMConfig
from strix.runtime import get_runtime
from strix.runtime.docker_runtime import DockerRuntime
from strix.telemetry.tracer import Tracer, set_global_tracer


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("strix.cloud.worker")

STORAGE_ROOT = os.getenv("STORAGE_ROOT", "strix_storage")

class CloudTracer(Tracer):
    def __init__(self, run_name: str, scan_run_id: str):
        super().__init__(run_name)
        self.scan_run_id = scan_run_id
        self.storage_path = Path(STORAGE_ROOT) / scan_run_id
        self.storage_path.mkdir(parents=True, exist_ok=True)

    def get_run_dir(self) -> Path:
        return self.storage_path

    def add_vulnerability_report(self, title: str, content: str, severity: str) -> str:
        report_id = super().add_vulnerability_report(title, content, severity)

        # Persist to DB
        vuln = Vulnerability(
            id=report_id,
            scan_run_id=self.scan_run_id,
            title=title,
            content=content,
            severity=severity,
            file_path=f"vulnerabilities/{report_id}.md"
        )
        db.add_vulnerability(vuln)

        # Add ScanEvent
        event = ScanEvent(
            scan_run_id=self.scan_run_id,
            type="vulnerability_found",
            data={
                "report_id": report_id,
                "title": title,
                "severity": severity
            }
        )
        db.add_scan_event(event)

        return report_id

    def log_tool_execution_start(self, agent_id: str, tool_name: str, args: dict[str, Any]) -> int:
        execution_id = super().log_tool_execution_start(agent_id, tool_name, args)

        event = ScanEvent(
            scan_run_id=self.scan_run_id,
            type="tool_execution_start",
            data={
                "execution_id": execution_id,
                "agent_id": agent_id,
                "tool_name": tool_name,
                "args": str(args) # Convert to string to avoid serialization issues
            }
        )
        db.add_scan_event(event)
        return execution_id

    def update_tool_execution(
        self, execution_id: int, status: str, result: Any | None = None
    ) -> None:
        super().update_tool_execution(execution_id, status, result)

        event = ScanEvent(
            scan_run_id=self.scan_run_id,
            type="tool_execution_update",
            data={
                "execution_id": execution_id,
                "status": status,
                "result": str(result)[:1000] # Truncate result if too long
            }
        )
        db.add_scan_event(event)

    def update_agent_status(
        self, agent_id: str, status: str, error_message: str | None = None
    ) -> None:
        super().update_agent_status(agent_id, status, error_message)

        event = ScanEvent(
            scan_run_id=self.scan_run_id,
            type="agent_status_change",
            data={
                "agent_id": agent_id,
                "status": status,
                "error_message": error_message
            }
        )
        db.add_scan_event(event)

async def archive_workspace(scan_run: ScanRun, tracer: CloudTracer) -> None:
    # Archive the run directory
    run_dir = tracer.get_run_dir()
    archive_path = Path(STORAGE_ROOT) / f"{scan_run.id}_workspace.tar.gz"

    try:
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(run_dir, arcname=scan_run.id)

        artifact = Artifact(
            scan_run_id=scan_run.id,
            type="workspace_archive",
            path=str(archive_path)
        )
        db.add_artifact(artifact)

        # Add report artifact
        report_path = run_dir / "penetration_test_report.md"
        if report_path.exists():
            artifact = Artifact(
                scan_run_id=scan_run.id,
                type="report",
                path=str(report_path)
            )
            db.add_artifact(artifact)

    except Exception:
        logger.exception("Failed to archive workspace")

async def process_job(scan_run: ScanRun) -> None:
    logger.info(f"Processing scan run {scan_run.id}")

    await job_manager.mark_running(scan_run)

    # Configure Agent
    # We construct config similar to main.py
    # NOTE: scan_run.targets is already a list of dicts.
    # But main.py expects targets_info to include type, details, original.
    # ScanRun.targets should have this structure.

    scan_config = {
        "scan_id": scan_run.id,
        "targets": scan_run.targets,
        "user_instructions": scan_run.instructions or "",
        "run_name": scan_run.run_name,
    }

    # Setup LLM Config
    # If scan_run has llm_config, merge it with defaults.
    # Here we just assume default or whatever is in scan_run.
    llm_config = LLMConfig()
    # TODO: Apply organization-specific credentials if present in scan_run

    agent_config = {
        "llm_config": llm_config,
        "max_iterations": 300, # Could be configurable
        "non_interactive": True,
    }

    # Setup Tracer
    tracer = CloudTracer(scan_run.run_name, scan_run.id)
    tracer.set_scan_config(scan_config)
    set_global_tracer(tracer)

    runtime = get_runtime()

    try:
        agent = StrixAgent(agent_config)
        result = await agent.execute_scan(scan_config)

        success = result.get("success", True)

        tracer.set_final_scan_result(tracer.final_scan_result or "Scan completed.", success=success)

        await archive_workspace(scan_run, tracer)

        if success:
            await job_manager.mark_completed(scan_run, result)
        else:
            error_msg = str(result.get("error", "Unknown error"))
            await job_manager.mark_failed(scan_run, error_msg)

    except Exception:
        logger.exception("Scan failed with exception")
        # Retry logic could be more sophisticated
        if scan_run.retry_count < 3:
            logger.info(f"Retrying scan run {scan_run.id}")
            # We can't easily get the exception object in bare except, but logger.exception logs it.
            # We will just pass generic error message or rely on logs.
            await job_manager.mark_retry(scan_run, "Scan failed with exception (check logs)")
        else:
            await job_manager.mark_failed(scan_run, "Scan failed with exception (check logs)")

    finally:
        # Cleanup Sandbox
        try:
            if isinstance(runtime, DockerRuntime):
                # We can't access runtime.client easily if it's private in some versions
                # but here public.

                # Use Any to bypass strict checking if needed or just access
                client = getattr(runtime, "client", None)
                if client:
                    containers = client.containers.list(
                        all=True, filters={"label": f"strix-scan-id={scan_run.id}"}
                    )
                    for container in containers:
                        await runtime.destroy_sandbox(container.id)
        except Exception:
            logger.exception("Failed to cleanup sandbox")

        tracer.cleanup()


async def worker_loop() -> None:
    logger.info("Worker started. Waiting for jobs...")
    while True:
        try:
            job = await job_manager.get_next_job()
            if job:
                await process_job(job)
            else:
                await asyncio.sleep(5)
        except KeyboardInterrupt:
            logger.info("Worker stopping...")
            break
        except Exception:
            logger.exception("Worker loop error")
            await asyncio.sleep(5)

if __name__ == "__main__":
    asyncio.run(worker_loop())
