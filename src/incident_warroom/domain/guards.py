"""Client-side read-only SQL sanity guard and protected repository path validator."""

import fnmatch
import re
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from typing import Any, Final, cast

from incident_warroom.domain.errors import ProtectedPathError, UnsafeQueryError

# Repository paths that bot-proposed PRs/MRs may NEVER modify.
# Note: Python `fnmatch` matches `/` with `*`, so `.gitlab/*` covers nested subdirectories.
PROTECTED_PATH_PATTERNS: Final[tuple[str, ...]] = (
    ".gitlab-ci.yml",
    ".gitlab-ci.yaml",
    ".gitlab/*",
    ".github/workflows/*",
    ".github/actions/*",
    ".circleci/*",
    "Jenkinsfile",
    "Dockerfile",
    "Dockerfile.*",
    "docker-compose.yml",
    "docker-compose.yaml",
    "docker-compose.*.yml",
    "docker-compose.*.yaml",
    "*.tf",
    "*.tfvars",
    "terraform/*",
    "k8s/*",
    "helm/*",
    "infra/*",
    ".warroom/*",
    "repo-graph.json",
    ".env",
    ".env.*",
)

_SQL_ALLOWED_START = re.compile(r"^\s*(SELECT|WITH|EXPLAIN|SHOW|DESCRIBE)\b", re.IGNORECASE)
_SQL_FORBIDDEN_KEYWORDS = re.compile(
    r"\b("
    r"INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|MERGE|"
    r"GRANT|REVOKE|COPY|CALL|EXEC|EXECUTE|ATTACH|DETACH|VACUUM|PRAGMA|SET"
    r")\b",
    re.IGNORECASE,
)
_SQL_LINE_COMMENT = re.compile(r"--[^\n]*")
_SQL_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQL_STRING_LITERAL = re.compile(r"'(?:''|[^'])*'")
_SQL_DOLLAR_LITERAL = re.compile(r"\$((?:[A-Za-z_][A-Za-z0-9_]*)?)\$.*?\$\1\$", re.DOTALL)

# Candidate argument keys used by Database MCP servers for SQL queries.
SQL_ARGUMENT_KEYS: Final[frozenset[str]] = frozenset(
    {"query", "sql", "statement", "command", "sql_query", "raw_sql"}
)


def validate_readonly_sql(query: str) -> str:
    """Fast-fail client-side check that `query` is a single read-only SQL statement.

    Table- and view-level PII isolation must be enforced at the Database / MCP
    RBAC layer via a least-privilege read-only database role.
    """
    stripped = query.strip()
    if not stripped:
        raise UnsafeQueryError("SQL query must not be empty.")

    without_comments = _SQL_LINE_COMMENT.sub(" ", _SQL_BLOCK_COMMENT.sub(" ", stripped)).strip()
    without_dollars = _SQL_DOLLAR_LITERAL.sub("''", without_comments)
    without_literals = _SQL_STRING_LITERAL.sub("''", without_dollars)
    body = without_literals[:-1] if without_literals.endswith(";") else without_literals

    if ";" in body:
        raise UnsafeQueryError("Multi-statement SQL queries are forbidden in read-only mode.")
    if not _SQL_ALLOWED_START.match(body):
        raise UnsafeQueryError(
            "Read-only SQL guard only permits SELECT, WITH, EXPLAIN, SHOW, or DESCRIBE statements."
        )
    if (match := _SQL_FORBIDDEN_KEYWORDS.search(body)) is not None:
        raise UnsafeQueryError(f"SQL keyword '{match.group(1).upper()}' is forbidden.")
    return stripped


def validate_database_arguments(arguments: Mapping[str, Any]) -> None:
    """Validate every SQL-bearing argument key (e.g. `query`, `sql`, `statement`) as read-only."""
    for key, value in arguments.items():
        if key.strip().lower() in SQL_ARGUMENT_KEYS and value is not None:
            validate_readonly_sql(str(value))


def validate_pr_paths(
    paths: Iterable[str],
    *,
    protected_patterns: Iterable[str] = PROTECTED_PATH_PATTERNS,
) -> list[str]:
    """Ensure bot-proposed PR/MR file paths do not touch CI/CD, infra, or secret files."""
    normalized_paths: list[str] = []
    patterns = tuple(protected_patterns)

    for raw_path in paths:
        cleaned = raw_path.strip().replace("\\", "/")
        if not cleaned:
            raise ProtectedPathError(raw_path, "File path must not be empty.")
        if cleaned.startswith("/") or re.match(r"^[a-zA-Z]:/", cleaned):
            raise ProtectedPathError(cleaned, f"Absolute path '{cleaned}' is forbidden.")

        posix_path = PurePosixPath(cleaned)
        if ".." in posix_path.parts:
            raise ProtectedPathError(cleaned, f"Path traversal in '{cleaned}' is forbidden.")

        canonical = posix_path.as_posix()
        if canonical in {"", "."}:
            raise ProtectedPathError(raw_path, "File path must not be empty.")

        lower_canonical = canonical.lower()
        basename = posix_path.name.lower()
        if basename == ".env.example":
            normalized_paths.append(canonical)
            continue

        for pattern in patterns:
            lower_pattern = pattern.lower()
            if fnmatch.fnmatch(lower_canonical, lower_pattern) or fnmatch.fnmatch(
                basename, lower_pattern
            ):
                raise ProtectedPathError(
                    canonical,
                    f"Modifying protected path '{canonical}' (matches '{pattern}') is forbidden.",
                )

        normalized_paths.append(canonical)

    return normalized_paths


def extract_action_paths(arguments: dict[str, Any]) -> list[str]:
    """Extract candidate repository file paths from a proposed VCS write action."""
    extracted: list[str] = []
    for key in ("files", "file_paths", "changed_files", "file_changes"):
        raw = arguments.get(key)
        if isinstance(raw, list):
            for item in cast(list[object], raw):
                if isinstance(item, str):
                    extracted.append(item)
                elif isinstance(item, dict):
                    item_dict = cast(dict[object, object], item)
                    if "path" in item_dict:
                        extracted.append(str(item_dict["path"]))
    if isinstance(arguments.get("path"), str):
        extracted.append(str(arguments["path"]))
    return extracted
