"""Deterministic citation grounding against raw MCP evidence."""

import re
from typing import Any, cast

from incident_warroom.domain.models import Citation
from incident_warroom.mcp.schemas import AggregatedContext

_HEX_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_EMBEDDED_HEX_RE = re.compile(r"\b[0-9a-f]{7,40}\b", re.IGNORECASE)
_PATH_LINE_SUFFIX_RE = re.compile(r"(?::\d+(?:-\d+)?|#L\d+(?:-L?\d+)?)$", re.IGNORECASE)


def _normalize_source_key(raw_source: str) -> str:
    cleaned = raw_source.strip().lower()
    if "__" in cleaned:
        cleaned = cleaned.split("__", 1)[0]
    if ":" in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    return cleaned.strip()


def _collect_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))
    elif isinstance(value, dict):
        typed_dict = cast(dict[object, Any], value)
        for key, item in typed_dict.items():
            out.append(str(key))
            _collect_strings(item, out)
    elif isinstance(value, list):
        typed_list = cast(list[Any], value)
        for item in typed_list:
            _collect_strings(item, out)


class CitationVerifier:
    """Deterministically verifies that cited SHAs/paths/IDs exist in raw MCP evidence."""

    def verify(self, citations: list[Citation], context: AggregatedContext) -> list[Citation]:
        """Mark citations as verified only when backed by evidence in `context`."""
        source_indexes: dict[str, tuple[set[str], set[str]]] = {}
        for source_name, payload in context.evidence.items():
            raw_strings: list[str] = []
            _collect_strings(payload, raw_strings)
            normalized_values = {s.strip().lower() for s in raw_strings if s.strip()}
            shas: set[str] = set()
            for text in raw_strings:
                for match in _EMBEDDED_HEX_RE.findall(text):
                    shas.add(match.lower())
            source_indexes[source_name.strip().lower()] = (normalized_values, shas)

        verified_list: list[Citation] = []
        for citation in citations:
            source_key = _normalize_source_key(citation.source)
            index = source_indexes.get(source_key)
            is_verified = (
                False
                if index is None
                else self._matches_evidence(citation.identifier, index[0], index[1])
            )
            verified_list.append(
                citation.model_copy(
                    update={"source": source_key or citation.source, "verified": is_verified}
                )
            )
        return verified_list

    @staticmethod
    def _matches_evidence(identifier: str, values: set[str], shas: set[str]) -> bool:
        target = identifier.strip().lower()
        if not target:
            return False
        if CitationVerifier._matches_target(target, values, shas):
            return True

        # Allow file-path citations with line suffixes (e.g. `src/app.py:12` or `src/app.py#L12`)
        # when the underlying file path itself appears verbatim in the gathered evidence.
        stripped_line = _PATH_LINE_SUFFIX_RE.sub("", target)
        if stripped_line and stripped_line != target:
            return CitationVerifier._matches_target(stripped_line, values, shas)
        return False

    @staticmethod
    def _matches_target(target: str, values: set[str], shas: set[str]) -> bool:
        if target in values:
            return True

        # Support full SHA <-> >=7-char prefix matching for Git commits.
        if _HEX_SHA_RE.match(target):
            return any(sha.startswith(target) or target.startswith(sha) for sha in shas)

        # Match exact token inside a longer evidence string (e.g., file path or trace line).
        escaped = re.escape(target)
        boundary_pattern = re.compile(rf"(?<![a-z0-9_./-]){escaped}(?![a-z0-9_./-])")
        return any(boundary_pattern.search(val) is not None for val in values)
