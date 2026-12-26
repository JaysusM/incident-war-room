"""Programmatic Alembic migration runner (forward upgrade & backward downgrade)."""

import os
from pathlib import Path

from alembic import command
from alembic.config import Config

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MIGRATIONS_DIR = _PROJECT_ROOT / "migrations"


def resolve_migrations_dir(explicit: Path | None = None) -> Path:
    """Resolve the Alembic migrations directory across repo, Docker, and wheel installs."""
    if explicit is not None:
        return explicit
    env_override = os.environ.get("WARROOM_MIGRATIONS_DIR", "").strip()
    if env_override:
        return Path(env_override)
    if DEFAULT_MIGRATIONS_DIR.is_dir():
        return DEFAULT_MIGRATIONS_DIR
    cwd_candidate = Path.cwd() / "migrations"
    if cwd_candidate.is_dir():
        return cwd_candidate
    return DEFAULT_MIGRATIONS_DIR


def build_alembic_config(
    db_path: Path | str,
    *,
    migrations_dir: Path | None = None,
) -> Config:
    """Create an Alembic `Config` targeting `db_path` and the `migrations/` folder."""
    raw = str(db_path)
    if raw == ":memory:":
        url = "sqlite:///:memory:"
    else:
        resolved = Path(db_path).resolve()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{resolved.as_posix()}"

    cfg = Config()
    cfg.set_main_option("script_location", str(resolve_migrations_dir(migrations_dir)))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["configure_logger"] = False
    return cfg


def upgrade_database(db_path: Path | str, *, revision: str = "head") -> None:
    """Apply migrations forward up to `revision` (default: `head`)."""
    command.upgrade(build_alembic_config(db_path), revision)


def downgrade_database(db_path: Path | str, *, revision: str = "base") -> None:
    """Revert migrations backward down to `revision` (e.g. `-1` or `base`)."""
    command.downgrade(build_alembic_config(db_path), revision)
