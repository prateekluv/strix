"""Database connection and session management."""

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlmodel import SQLModel

from strix.cloud.config import get_settings


async def get_async_engine() -> AsyncEngine:
    """Create and return the async database engine."""
    settings = get_settings()

    # Convert sqlite to async variant
    database_url = settings.database_url
    if database_url.startswith("sqlite://"):
        database_url = database_url.replace("sqlite://", "sqlite+aiosqlite:///")

    return create_async_engine(
        database_url,
        echo=settings.debug,
        future=True,
    )


async def init_db() -> None:
    """Initialize the database by creating all tables."""
    engine = await get_async_engine()

    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)

    await engine.dispose()


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Get a database session for dependency injection."""
    engine = await get_async_engine()
    async_session_factory: sessionmaker = sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )

    async with async_session_factory() as session:
        yield session

    await engine.dispose()
