"""Optional `repo-graph.json` pre-check loader and query-scoped prompt formatter."""

import json
import logging
import re
import time
from collections.abc import Callable
from typing import Any, Final, cast

from incident_warroom.agent.redaction import RedactionFilter
from incident_warroom.domain.models import IncidentEvent, McpToolDescriptor
from incident_warroom.mcp.registry import McpRegistry
from incident_warroom.mcp.schemas import DiscoveredToolset, McpServerName

logger = logging.getLogger(__name__)

_VCS_SERVERS: Final[tuple[McpServerName, ...]] = (McpServerName.GITHUB, McpServerName.GITLAB)
_FILE_READ_TOOL_PRIORITY: Final[tuple[str, ...]] = (
    "get_file_contents",
    "get_repository_file",
    "get_file",
    "read_file",
)
_TOKEN_RE = re.compile(r"[a-zA-Z0-9_./-]{3,}")
_STOPWORDS: Final[frozenset[str]] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "when",
        "what",
        "check",
        "find",
        "fix",
        "error",
        "errors",
        "bug",
        "issue",
        "code",
        "repo",
        "file",
        "files",
        "propose",
        "github",
        "gitlab",
    }
)


def _find_vcs_file_tool(
    discovered: DiscoveredToolset,
) -> tuple[McpServerName, McpToolDescriptor] | None:
    """Select the preferred read-only VCS file-reading tool from discovered tools."""
    by_server_and_name: dict[tuple[McpServerName, str], McpToolDescriptor] = {}
    for descriptor in discovered.readonly_tools:
        try:
            server = McpServerName(descriptor.server.strip().lower())
        except ValueError:
            continue
        if server in _VCS_SERVERS:
            by_server_and_name[(server, descriptor.name.strip().lower())] = descriptor

    for server in _VCS_SERVERS:
        for tool_name in _FILE_READ_TOOL_PRIORITY:
            if (server, tool_name) in by_server_and_name:
                return server, by_server_and_name[(server, tool_name)]
    return None


def _build_file_read_arguments(
    descriptor: McpToolDescriptor,
    *,
    repository: str,
    graph_path: str,
) -> dict[str, Any]:
    """Build schema-aware arguments for reading `graph_path` from `repository`."""
    props_raw = descriptor.input_schema.get("properties")
    props: dict[str, Any] = (
        {str(k): v for k, v in cast(dict[object, Any], props_raw).items()}
        if isinstance(props_raw, dict)
        else {}
    )
    args: dict[str, Any] = {}

    if "/" in repository:
        owner, repo = repository.split("/", 1)
    else:
        owner, repo = "", repository

    if "owner" in props and "repo" in props:
        args["owner"] = owner
        args["repo"] = repo
    elif "project_id" in props:
        args["project_id"] = repository
    elif "repository" in props:
        args["repository"] = repository
    elif owner and repo:
        args["owner"] = owner
        args["repo"] = repo

    if "file_path" in props:
        args["file_path"] = graph_path
    else:
        args["path"] = graph_path
    return args


def _extract_raw_graph_text(data: dict[str, Any]) -> str | None:
    """Extract raw JSON text from a normalized VCS MCP file-read result."""
    if data.get("error"):
        return None
    if isinstance(data.get("nodes"), list):
        return json.dumps(data, sort_keys=True)
    for key in ("content", "text", "body"):
        raw = data.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _extract_query_terms(event: IncidentEvent) -> set[str]:
    text = f"{event.title} {event.summary} {event.service}"
    terms: set[str] = set()
    for match in _TOKEN_RE.findall(text.lower()):
        if match not in _STOPWORDS:
            terms.add(match)
        for part in re.split(r"[/._-]+", match):
            if len(part) >= 3 and part not in _STOPWORDS:
                terms.add(part)
    return terms


def _node_relevance_score(node: dict[str, Any], terms: set[str]) -> int:
    path = str(node.get("path", "")).lower()
    summary = str(node.get("summary", "")).lower()
    symbols = " ".join(str(s).lower() for s in node.get("symbols", []) if isinstance(s, str))
    routes = " ".join(str(r).lower() for r in node.get("routes", []) if isinstance(r, str))

    score = 0
    for term in terms:
        if term in path:
            score += 4
        if term in symbols or term in routes:
            score += 3
        if term in summary:
            score += 1
    return score


def format_repo_graph_for_prompt(
    raw_content: str,
    event: IncidentEvent,
    *,
    max_chars: int = 4_000,
    max_nodes: int = 20,
    redactor: RedactionFilter | None = None,
) -> str | None:
    """Parse, relevance-slice, redact, and bound `repo-graph.json` for the Turn-1 prompt."""
    try:
        parsed_any: Any = json.loads(raw_content)
    except json.JSONDecodeError:
        return None

    if not isinstance(parsed_any, dict):
        return None
    parsed = {str(k): v for k, v in cast(dict[object, Any], parsed_any).items()}
    active_redactor = redactor or RedactionFilter()

    raw_nodes = parsed.get("nodes")
    if not isinstance(raw_nodes, list):
        compact = json.dumps(parsed, sort_keys=True, default=str)
        if len(compact) > max_chars:
            compact = f"{compact[:max_chars]}... [truncated]"
        return active_redactor.redact_text(compact)

    nodes: list[dict[str, Any]] = []
    for item in cast(list[object], raw_nodes):
        if isinstance(item, dict):
            normalized = {str(k): v for k, v in cast(dict[object, Any], item).items()}
            if normalized.get("path"):
                nodes.append(normalized)
    if not nodes:
        return None

    by_path = {str(node["path"]): node for node in nodes}
    if len(nodes) <= max_nodes:
        selected_nodes = nodes
    else:
        terms = _extract_query_terms(event)

        def _sort_key(node: dict[str, Any]) -> tuple[int, str]:
            return (-_node_relevance_score(node, terms), str(node.get("path", "")))

        ranked = sorted(nodes, key=_sort_key)
        chosen_paths: list[str] = []
        seen: set[str] = set()
        seed_limit = max(1, max_nodes // 2)
        for node in ranked[:seed_limit]:
            path = str(node["path"])
            if path not in seen:
                seen.add(path)
                chosen_paths.append(path)
            for dep in node.get("imports", []):
                dep_path = str(dep)
                if dep_path in by_path and dep_path not in seen and len(chosen_paths) < max_nodes:
                    seen.add(dep_path)
                    chosen_paths.append(dep_path)
            for rev in node.get("imported_by", []):
                rev_path = str(rev)
                if rev_path in by_path and rev_path not in seen and len(chosen_paths) < max_nodes:
                    seen.add(rev_path)
                    chosen_paths.append(rev_path)
        for node in ranked:
            if len(chosen_paths) >= max_nodes:
                break
            path = str(node["path"])
            if path not in seen:
                seen.add(path)
                chosen_paths.append(path)
        selected_nodes = [by_path[p] for p in chosen_paths]

    header_parts = [f"Repository graph ({len(selected_nodes)}/{len(nodes)} files shown)"]
    if parsed.get("repository"):
        header_parts.append(f"repo={parsed['repository']}")
    if parsed.get("commit_sha"):
        header_parts.append(f"commit={str(parsed['commit_sha'])[:12]}")
    lines = [" | ".join(header_parts)]

    for node in selected_nodes:
        path = str(node["path"])
        parts: list[str] = [f"- {path}"]
        if node.get("protected"):
            parts.append("[PROTECTED]")
        symbols = [str(s) for s in node.get("symbols", []) if isinstance(s, str)][:8]
        if symbols:
            parts.append(f"symbols=[{', '.join(symbols)}]")
        routes = [str(r) for r in node.get("routes", []) if isinstance(r, str)][:5]
        if routes:
            parts.append(f"routes=[{', '.join(routes)}]")
        imports = [str(imp) for imp in node.get("imports", []) if isinstance(imp, str)][:6]
        if imports:
            parts.append(f"imports=[{', '.join(imports)}]")
        summary = str(node.get("summary", "")).strip()
        if summary:
            parts.append(f"— {summary[:140]}")
        candidate_line = " ".join(parts)
        if sum(len(line) + 1 for line in lines) + len(candidate_line) > max_chars:
            lines.append("... [truncated to stay within prompt budget]")
            break
        lines.append(candidate_line)

    return active_redactor.redact_text("\n".join(lines))


class RepoGraphLoader:
    """Checks for an optional `repo-graph.json` inside the named repo via VCS MCP."""

    def __init__(
        self,
        *,
        graph_path: str = "repo-graph.json",
        cache_ttl_seconds: float = 300.0,
        max_prompt_chars: int = 4_000,
        max_cache_entries: int = 128,
        clock: Callable[[], float] = time.monotonic,
        redactor: RedactionFilter | None = None,
    ) -> None:
        self._graph_path = graph_path.strip() or "repo-graph.json"
        self._cache_ttl_seconds = max(0.0, cache_ttl_seconds)
        self._max_prompt_chars = max_prompt_chars
        self._max_cache_entries = max(1, max_cache_entries)
        self._clock = clock
        self._redactor = redactor or RedactionFilter()
        self._cache: dict[tuple[str, str, str], tuple[float, str]] = {}

    def _prune_cache(self, now: float) -> None:
        expired = [
            key for key, (ts, _) in self._cache.items() if (now - ts) > self._cache_ttl_seconds
        ]
        for key in expired:
            del self._cache[key]
        while len(self._cache) >= self._max_cache_entries:
            oldest_key = next(iter(self._cache))
            del self._cache[oldest_key]

    async def load_prompt_map(
        self,
        event: IncidentEvent,
        registry: McpRegistry,
        discovered: DiscoveredToolset,
    ) -> str | None:
        """Fetch and format `repo-graph.json` if present; return `None` silently otherwise."""
        if not event.repository or not event.repository.strip():
            return None

        match = _find_vcs_file_tool(discovered)
        if match is None:
            return None

        server, descriptor = match
        repository = event.repository.strip()
        cache_key = (server.value, repository, self._graph_path)
        now = self._clock()

        cached = self._cache.get(cache_key)
        if cached is not None and (now - cached[0]) <= self._cache_ttl_seconds:
            raw_content = cached[1]
        else:
            args = _build_file_read_arguments(
                descriptor,
                repository=repository,
                graph_path=self._graph_path,
            )
            try:
                result = await registry.run_readonly_tool(server, descriptor.name, args)
            except Exception as exc:
                logger.debug(
                    "Optional %s pre-check skipped for %s: %s",
                    self._graph_path,
                    repository,
                    exc,
                )
                return None

            if not result.ok or result.data is None:
                return None

            extracted = _extract_raw_graph_text(result.data)
            if extracted is None:
                return None
            raw_content = extracted
            if self._cache_ttl_seconds > 0.0:
                self._prune_cache(now)
                self._cache[cache_key] = (now, raw_content)

        formatted = format_repo_graph_for_prompt(
            raw_content,
            event,
            max_chars=self._max_prompt_chars,
            redactor=self._redactor,
        )
        if formatted is not None:
            logger.info(
                "[%s] Loaded %s for %s (%d chars injected)",
                event.event_id,
                self._graph_path,
                repository,
                len(formatted),
            )
        return formatted
