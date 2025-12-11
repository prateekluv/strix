"""Database models for Strix Cloud SaaS backend."""

from datetime import datetime

from sqlmodel import Column, DateTime, Field, Relationship, SQLModel, String


class User(SQLModel, table=True):
    """User account model."""

    __tablename__ = "users"

    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(sa_column=Column(String, unique=True, index=True))
    username: str = Field(sa_column=Column(String, unique=True, index=True))
    hashed_password: str
    full_name: str | None = None
    is_active: bool = Field(default=True)
    is_superuser: bool = Field(default=False)
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )
    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow),
    )

    memberships: list["Membership"] = Relationship(back_populates="user")
    api_tokens: list["ApiToken"] = Relationship(back_populates="user")


class Organization(SQLModel, table=True):
    """Organization model for team management."""

    __tablename__ = "organizations"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    slug: str = Field(sa_column=Column(String, unique=True, index=True))
    description: str | None = None
    default_llm_provider: str | None = None
    default_llm_model: str | None = None
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )
    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow),
    )

    memberships: list["Membership"] = Relationship(back_populates="organization")
    projects: list["Project"] = Relationship(back_populates="organization")
    provider_credentials: list["ProviderCredentials"] = Relationship(
        back_populates="organization"
    )


class Membership(SQLModel, table=True):
    """Organization membership model."""

    __tablename__ = "memberships"

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id")
    organization_id: int = Field(foreign_key="organizations.id")
    role: str = Field(default="member")
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )

    user: User = Relationship(back_populates="memberships")
    organization: Organization = Relationship(back_populates="memberships")


class Project(SQLModel, table=True):
    """Project model for organizing scan targets."""

    __tablename__ = "projects"

    id: int | None = Field(default=None, primary_key=True)
    organization_id: int = Field(foreign_key="organizations.id", index=True)
    name: str = Field(index=True)
    slug: str
    description: str | None = None
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )
    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow),
    )

    organization: Organization = Relationship(back_populates="projects")
    targets: list["Target"] = Relationship(back_populates="project")
    scan_runs: list["ScanRun"] = Relationship(back_populates="project")


class Target(SQLModel, table=True):
    """Scan target model (code repo, URL, IP, etc.)."""

    __tablename__ = "targets"

    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="projects.id", index=True)
    name: str = Field(index=True)
    target_type: str
    value: str
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )

    project: Project = Relationship(back_populates="targets")
    scan_targets: list["ScanTarget"] = Relationship(back_populates="target")


class ScanRun(SQLModel, table=True):
    """Scan run (batch) model."""

    __tablename__ = "scan_runs"

    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="projects.id", index=True)
    status: str = Field(default="pending")
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )

    project: Project = Relationship(back_populates="scan_runs")
    scan_targets: list["ScanTarget"] = Relationship(back_populates="scan_run")
    scan_events: list["ScanEvent"] = Relationship(back_populates="scan_run")
    vulnerabilities: list["Vulnerability"] = Relationship(back_populates="scan_run")


class ScanTarget(SQLModel, table=True):
    """Target within a scan run."""

    __tablename__ = "scan_targets"

    id: int | None = Field(default=None, primary_key=True)
    scan_run_id: int = Field(foreign_key="scan_runs.id", index=True)
    target_id: int = Field(foreign_key="targets.id", index=True)
    status: str = Field(default="pending")
    started_at: datetime | None = None
    completed_at: datetime | None = None

    scan_run: ScanRun = Relationship(back_populates="scan_targets")
    target: Target = Relationship(back_populates="scan_targets")


class ScanEvent(SQLModel, table=True):
    """Event logged during a scan."""

    __tablename__ = "scan_events"

    id: int | None = Field(default=None, primary_key=True)
    scan_run_id: int = Field(foreign_key="scan_runs.id", index=True)
    event_type: str
    message: str
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )

    scan_run: ScanRun = Relationship(back_populates="scan_events")


class Vulnerability(SQLModel, table=True):
    """Vulnerability finding from a scan."""

    __tablename__ = "vulnerabilities"

    id: int | None = Field(default=None, primary_key=True)
    scan_run_id: int = Field(foreign_key="scan_runs.id", index=True)
    title: str = Field(index=True)
    description: str | None = None
    severity: str
    cwe_id: str | None = None
    cvss_score: float | None = None
    proof_of_concept: str | None = None
    remediation: str | None = None
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )

    scan_run: ScanRun = Relationship(back_populates="vulnerabilities")


class ApiToken(SQLModel, table=True):
    """API token for programmatic access."""

    __tablename__ = "api_tokens"

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    token_hash: str = Field(sa_column=Column(String, unique=True, index=True))
    name: str
    is_active: bool = Field(default=True)
    last_used_at: datetime | None = None
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )
    expires_at: datetime | None = None

    user: User = Relationship(back_populates="api_tokens")


class ProviderCredentials(SQLModel, table=True):
    """Stored credentials for external providers (LLM, scanning, etc)."""

    __tablename__ = "provider_credentials"

    id: int | None = Field(default=None, primary_key=True)
    organization_id: int = Field(foreign_key="organizations.id", index=True)
    provider_name: str = Field(index=True)
    credential_name: str
    encrypted_value: str
    is_active: bool = Field(default=True)
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(DateTime, default=datetime.utcnow),
    )

    organization: Organization = Relationship(back_populates="provider_credentials")
