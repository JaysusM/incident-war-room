"""Unit tests for deterministic `CitationVerifier` grounding against raw MCP evidence."""

from incident_warroom.agent.citations import CitationVerifier
from incident_warroom.domain.models import Citation
from incident_warroom.mcp.schemas import AggregatedContext


def test_citation_verifier_grounds_shas_paths_ids_and_views() -> None:
    """Valid SHAs (full & 7-char prefix), paths, trace IDs, issue keys, and views verify True."""
    context = AggregatedContext(
        incident_id="inc-10",
        evidence={
            "github": {
                "commits": [
                    {
                        "sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
                        "file": "src/checkout/pricing.py",
                    }
                ],
            },
            "server_logs": {"traces": ["trace-9981", "ERROR in src/checkout/pricing.py"]},
            "sentry": {"issue_id": "SEN-404"},
            "linear": {"issues": [{"key": "ENG-123"}]},
            "database": {"view": "v_order_diagnostics"},
        },
    )
    verifier = CitationVerifier()

    citations = [
        Citation(source="github", identifier="a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"),
        Citation(source="github", identifier="a1b2c3d"),
        Citation(source="github", identifier="src/checkout/pricing.py"),
        Citation(source="server_logs", identifier="trace-9981"),
        Citation(source="sentry", identifier="SEN-404"),
        Citation(source="linear", identifier="ENG-123"),
        Citation(source="database", identifier="v_order_diagnostics"),
        # Fabricated / ungrounded claims
        Citation(source="github", identifier="deadbeef9999"),
        Citation(source="sentry", identifier="SEN-999"),
        Citation(source="gitlab", identifier="a1b2c3d"),
    ]

    verified = verifier.verify(citations, context)
    assert [c.verified for c in verified] == [
        True,
        True,
        True,
        True,
        True,
        True,
        True,
        False,
        False,
        False,
    ]


def test_citation_verifier_marks_all_unverified_when_evidence_empty() -> None:
    """Degraded/empty evidence never marks any citation as verified."""
    context = AggregatedContext(incident_id="inc-empty", evidence={}, degraded_servers=["github"])
    verifier = CitationVerifier()

    verified = verifier.verify(
        [Citation(source="github", identifier="abc1234", verified=True)],
        context,
    )
    assert verified[0].verified is False


def test_citation_verifier_normalizes_tool_qualified_sources_and_line_suffixes() -> None:
    """Normalizes `server:tool` / `server__tool` sources and `path:line` / `#Lline` suffixes."""
    context = AggregatedContext(
        incident_id="inc-norm",
        evidence={
            "github": {"files": ["src/checkout/pricing.py"]},
            "server_logs": {"traces": ["trace-checkout-9f41a"]},
        },
    )
    verifier = CitationVerifier()

    verified = verifier.verify(
        [
            Citation(source="github:get_file_contents", identifier="src/checkout/pricing.py:12"),
            Citation(source="github__get_file_contents", identifier="src/checkout/pricing.py#L12"),
            Citation(source="server_logs:query_logs", identifier="trace-checkout-9f41a"),
            Citation(source="github:get_file_contents", identifier="src/missing.py:99"),
        ],
        context,
    )

    assert [(c.source, c.verified) for c in verified] == [
        ("github", True),
        ("github", True),
        ("server_logs", True),
        ("github", False),
    ]
