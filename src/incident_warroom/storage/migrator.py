"""Programmatic Alembic migration runner (forward upgrade & backward downgrade)."""

from pathlib import Path

from alembic import command
from alembic.config import Config

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MIGRATIONS_DIR = _PROJECT_ROOT / "migrations"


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
    cfg.set_main_option("script_location", str(migrations_dir or DEFAULT_MIGRATIONS_DIR))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["configure_logger"] = False
    return cfg


def upgrade_database(db_path: Path | str, *, revision: str = "head") -> None:
    """Apply migrations forward up to `revision` (default: `head`)."""
    command.upgrade(build_alembic_config(db_path), revision)


def downgrade_database(db_path: Path | str, *, revision: str = "base") -> None:
    """Revert migrations backward down to `revision` (e.g. `-1` or `base`)."""
    command.downgrade(build_alembic_config(db_path), revision)
