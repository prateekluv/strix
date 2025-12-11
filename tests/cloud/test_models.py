"""Tests for database models."""

from collections.abc import AsyncGenerator

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlmodel import SQLModel

from strix.cloud.models import (
    ApiToken,
    Membership,
    Organization,
    Project,
    ProviderCredentials,
    ScanEvent,
    ScanRun,
    ScanTarget,
    Target,
    User,
    Vulnerability,
)


@pytest.fixture
async def async_session() -> AsyncGenerator[AsyncSession, None]:
    """Create an in-memory SQLite database for testing."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)

    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)

    async_session_local: sessionmaker = sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )

    async with async_session_local() as session:
        yield session

    await engine.dispose()


@pytest.mark.asyncio
async def test_create_user(async_session: AsyncSession) -> None:
    """Test creating a user."""
    user = User(
        email="test@example.com",
        username="testuser",
        hashed_password="hashed_password",
        full_name="Test User",
        is_active=True,
    )
    async_session.add(user)
    await async_session.commit()
    await async_session.refresh(user)

    assert user.id is not None
    assert user.email == "test@example.com"
    assert user.username == "testuser"
    assert user.is_active is True


@pytest.mark.asyncio
async def test_create_organization(async_session: AsyncSession) -> None:
    """Test creating an organization."""
    org = Organization(
        name="Test Org",
        slug="test-org",
        description="A test organization",
        default_llm_provider="openai",
        default_llm_model="gpt-4",
    )
    async_session.add(org)
    await async_session.commit()
    await async_session.refresh(org)

    assert org.id is not None
    assert org.name == "Test Org"
    assert org.slug == "test-org"


@pytest.mark.asyncio
async def test_user_organization_membership(async_session: AsyncSession) -> None:
    """Test user-organization membership relationship."""
    user = User(
        email="test@example.com",
        username="testuser",
        hashed_password="hashed_password",
    )
    org = Organization(
        name="Test Org",
        slug="test-org",
    )

    membership = Membership(
        user=user,
        organization=org,
        role="owner",
    )

    async_session.add(user)
    async_session.add(org)
    async_session.add(membership)
    await async_session.commit()

    assert user.id is not None
    assert org.id is not None
    assert membership.user_id == user.id
    assert membership.organization_id == org.id
    assert membership.role == "owner"


@pytest.mark.asyncio
async def test_project_with_targets(async_session: AsyncSession) -> None:
    """Test creating a project with targets."""
    org = Organization(
        name="Test Org",
        slug="test-org",
    )
    project = Project(
        organization=org,
        name="Test Project",
        slug="test-project",
        description="A test project",
    )

    target1 = Target(
        project=project,
        name="GitHub Repo",
        target_type="repository",
        value="https://github.com/example/repo",
    )

    target2 = Target(
        project=project,
        name="Web App",
        target_type="url",
        value="https://example.com",
    )

    async_session.add(org)
    async_session.add(project)
    async_session.add(target1)
    async_session.add(target2)
    await async_session.commit()

    assert project.id is not None
    assert target1.project_id == project.id
    assert target2.project_id == project.id


@pytest.mark.asyncio
async def test_scan_run_with_targets_and_events(async_session: AsyncSession) -> None:
    """Test creating a scan run with targets and events."""
    org = Organization(
        name="Test Org",
        slug="test-org",
    )
    project = Project(
        organization=org,
        name="Test Project",
        slug="test-project",
    )

    target = Target(
        project=project,
        name="Test Target",
        target_type="url",
        value="https://example.com",
    )

    scan_run = ScanRun(
        project=project,
        status="pending",
    )

    scan_target = ScanTarget(
        scan_run=scan_run,
        target=target,
        status="pending",
    )

    scan_event = ScanEvent(
        scan_run=scan_run,
        event_type="tool_execution",
        message="Starting reconnaissance",
    )

    async_session.add(org)
    async_session.add(project)
    async_session.add(target)
    async_session.add(scan_run)
    async_session.add(scan_target)
    async_session.add(scan_event)
    await async_session.commit()

    assert scan_run.id is not None
    assert scan_run.status == "pending"
    assert scan_target.scan_run_id == scan_run.id
    assert scan_event.scan_run_id == scan_run.id


@pytest.mark.asyncio
async def test_vulnerabilities_in_scan_run(async_session: AsyncSession) -> None:
    """Test creating vulnerabilities in a scan run."""
    org = Organization(
        name="Test Org",
        slug="test-org",
    )
    project = Project(
        organization=org,
        name="Test Project",
        slug="test-project",
    )

    scan_run = ScanRun(
        project=project,
        status="completed",
    )

    vuln1 = Vulnerability(
        scan_run=scan_run,
        title="SQL Injection",
        description="Potential SQL injection vulnerability",
        severity="high",
        cwe_id="CWE-89",
        cvss_score=7.5,
    )

    vuln2 = Vulnerability(
        scan_run=scan_run,
        title="Cross-Site Scripting",
        description="Potential XSS vulnerability",
        severity="medium",
        cwe_id="CWE-79",
        cvss_score=5.0,
    )

    async_session.add(org)
    async_session.add(project)
    async_session.add(scan_run)
    async_session.add(vuln1)
    async_session.add(vuln2)
    await async_session.commit()

    assert scan_run.id is not None
    assert vuln1.scan_run_id == scan_run.id
    assert vuln2.scan_run_id == scan_run.id
    assert vuln1.severity == "high"
    assert vuln2.severity == "medium"


@pytest.mark.asyncio
async def test_api_token(async_session: AsyncSession) -> None:
    """Test creating an API token for a user."""
    user = User(
        email="test@example.com",
        username="testuser",
        hashed_password="hashed_password",
    )

    token = ApiToken(
        user=user,
        token_hash="hashed_token_value",
        name="API Token 1",
        is_active=True,
    )

    async_session.add(user)
    async_session.add(token)
    await async_session.commit()

    assert user.id is not None
    assert token.user_id == user.id
    assert token.name == "API Token 1"


@pytest.mark.asyncio
async def test_provider_credentials(async_session: AsyncSession) -> None:
    """Test creating provider credentials for an organization."""
    org = Organization(
        name="Test Org",
        slug="test-org",
    )

    cred = ProviderCredentials(
        organization=org,
        provider_name="openai",
        credential_name="api_key",
        encrypted_value="encrypted_key_value",
        is_active=True,
    )

    async_session.add(org)
    async_session.add(cred)
    await async_session.commit()

    assert org.id is not None
    assert cred.organization_id == org.id
    assert cred.provider_name == "openai"


@pytest.mark.asyncio
async def test_complete_workflow(async_session: AsyncSession) -> None:
    """Test a complete workflow: user -> org -> project -> targets -> scan."""
    # Create user and organization
    user = User(
        email="test@example.com",
        username="testuser",
        hashed_password="hashed_password",
        full_name="Test User",
    )

    org = Organization(
        name="Test Company",
        slug="test-company",
        default_llm_provider="openai",
        default_llm_model="gpt-4",
    )

    membership = Membership(
        user=user,
        organization=org,
        role="owner",
    )

    # Create project with targets
    project = Project(
        organization=org,
        name="Security Audit",
        slug="security-audit",
    )

    target = Target(
        project=project,
        name="Production API",
        target_type="url",
        value="https://api.example.com",
    )

    # Create scan run
    scan_run = ScanRun(
        project=project,
        status="pending",
    )

    scan_target = ScanTarget(
        scan_run=scan_run,
        target=target,
        status="pending",
    )

    # Add everything to session
    async_session.add(user)
    async_session.add(org)
    async_session.add(membership)
    async_session.add(project)
    async_session.add(target)
    async_session.add(scan_run)
    async_session.add(scan_target)
    await async_session.commit()

    # Verify IDs
    assert user.id is not None
    assert org.id is not None
    assert project.id is not None
    assert target.id is not None
    assert scan_run.id is not None
    assert scan_target.id is not None
    assert membership.id is not None

    # Verify relationships via foreign keys
    assert membership.user_id == user.id
    assert membership.organization_id == org.id
    assert project.organization_id == org.id
    assert target.project_id == project.id
    assert scan_run.project_id == project.id
    assert scan_target.scan_run_id == scan_run.id
    assert scan_target.target_id == target.id
