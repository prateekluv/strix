from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def get_utc_now() -> datetime:
    return datetime.now(UTC)


class ScanTarget(BaseModel):
    target: str
    target_type: str = "unknown"
    details: dict[str, Any] = Field(default_factory=dict)


class ScanRun(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    status: str = "queued"
    targets: list[dict[str, Any]]
    instructions: str | None = None
    run_name: str
    org_id: str
    llm_config: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=get_utc_now)
    updated_at: datetime = Field(default_factory=get_utc_now)
    result: dict[str, Any] | None = None
    error: str | None = None
    retry_count: int = 0
    workspace_path: str | None = None


class ScanEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    scan_run_id: str
    type: str
    data: dict[str, Any]
    timestamp: datetime = Field(default_factory=get_utc_now)


class Vulnerability(BaseModel):
    id: str
    scan_run_id: str
    title: str
    content: str
    severity: str
    timestamp: datetime = Field(default_factory=get_utc_now)
    file_path: str | None = None


class Artifact(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    scan_run_id: str
    type: str
    path: str
    url: str | None = None
    created_at: datetime = Field(default_factory=get_utc_now)
