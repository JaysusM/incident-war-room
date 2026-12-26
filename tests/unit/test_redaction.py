"""Unit tests for deterministic `RedactionFilter` secret and PII scrubbing."""

from incident_warroom.agent.redaction import RedactionFilter
from incident_warroom.domain.models import (
    ActionRisk,
    Citation,
    InvestigationReport,
    ProposedAction,
    build_idempotency_key,
)


def test_redaction_filter_scrubs_tokens_urls_and_emails() -> None:
    """Scrubs Bearer tokens, DB URLs, provider keys, password assignments, and emails."""
    redactor = RedactionFilter()
    raw = (
        "Failed with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret "
        "connecting to postgresql://admin:s3cr3t@db.internal:5432/prod "
        "using ghp_1234567890abcdefghij123456 and glpat-abcdefghijklmnop1234 "
        "and AKIAIOSFODNN7EXAMPLE and sk-proj-1234567890abcdefghij "
        "password=mySuperSecret123 for customer alice@example.com"
    )
    scrubbed = redactor.redact_text(raw)

    for leaked in (
        "eyJhbGciOiJIUzI1NiJ9.secret",
        "admin:s3cr3t",
        "ghp_1234567890abcdefghij123456",
        "glpat-abcdefghijklmnop1234",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-proj-1234567890abcdefghij",
        "mySuperSecret123",
        "alice@example.com",
    ):
        assert leaked not in scrubbed

    assert "[REDACTED_CONNECTION_STRING]" in scrubbed
    assert "[REDACTED_GITHUB_TOKEN]" in scrubbed
    assert "[REDACTED_GITLAB_TOKEN]" in scrubbed
    assert "[REDACTED_AWS_KEY]" in scrubbed
    assert "[REDACTED_API_KEY]" in scrubbed
    assert "[REDACTED_EMAIL]" in scrubbed


def test_redaction_filter_scrubs_report_and_proposed_pr_actions() -> None:
    """`redact_report()` scrubs non-technical, technical, and proposed PR fields recursively."""
    redactor = RedactionFilter()
    action = ProposedAction(
        action_id="act-1",
        incident_id="inc-1",
        tool_name="create_pull_request",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Fix leak for bob@corp.io",
        arguments={
            "title": "Fix auth",
            "description": "Saw token Bearer topsecretvalue12345",
            "api_key": "raw-secret",
            "files": ["src/auth.py"],
        },
        idempotency_key=build_idempotency_key(
            incident_id="inc-1",
            target_server="github",
            tool_name="create_pull_request",
            arguments={"files": ["src/auth.py"]},
        ),
    )
    report = InvestigationReport(
        incident_id="inc-1",
        root_cause_summary="Crash for bob@corp.io",
        non_technical_summary="Affected user bob@corp.io on checkout.",
        technical_report="DB URL mysql://root:pass123@10.0.0.5/app failed.",
        confidence=0.8,
        proposed_actions=[action],
    )

    scrubbed = redactor.redact_report(report)
    assert "bob@corp.io" not in scrubbed.root_cause_summary
    assert "bob@corp.io" not in scrubbed.non_technical_summary
    assert "pass123" not in scrubbed.technical_report
    assert "bob@corp.io" not in scrubbed.proposed_actions[0].description
    assert "topsecretvalue12345" not in str(scrubbed.proposed_actions[0].arguments["description"])
    assert scrubbed.proposed_actions[0].arguments["api_key"] == "[REDACTED]"
    assert scrubbed.proposed_actions[0].arguments["files"] == ["src/auth.py"]


def test_redaction_filter_scrubs_pem_jwt_citations_and_preserves_code_expressions() -> None:
    """Scrubs PEM keys, JWTs, citation URLs, and hardcoded literals without breaking PR code."""
    redactor = RedactionFilter()
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeydata1234567890\n"
        "-----END RSA PRIVATE KEY-----"
    )
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    scrubbed_text = redactor.redact_text(f"Key:\n{pem}\nJWT: {jwt}")
    assert "MIIEowIBAAKCAQEA" not in scrubbed_text
    assert "[REDACTED_PRIVATE_KEY]" in scrubbed_text
    assert jwt not in scrubbed_text
    assert "[REDACTED_JWT]" in scrubbed_text

    code = (
        "import os\n"
        'api_key = os.getenv("API_KEY")\n'
        "password = config.password\n"
        'hardcoded_password = "MyHardcodedSecret99!"\n'
        'owner = "alice@example.com"\n'
    )
    action = ProposedAction(
        action_id="act-code",
        incident_id="inc-code",
        tool_name="create_pull_request",
        target_server="github",
        risk=ActionRisk.WRITE,
        description="Update client",
        arguments={
            "files": ["src/client.py"],
            "file_changes": [{"path": "src/client.py", "content": code}],
        },
        idempotency_key=build_idempotency_key(
            incident_id="inc-code",
            target_server="github",
            tool_name="create_pull_request",
            arguments={"files": ["src/client.py"]},
        ),
    )
    report = InvestigationReport(
        incident_id="inc-code",
        root_cause_summary="Checked logs",
        confidence=0.9,
        citations=[
            Citation(
                source="sentry",
                identifier="alice@example.com",
                url="https://sentry.io/issues/1/?token=secretToken999&env=prod",
                verified=True,
            )
        ],
        proposed_actions=[action],
    )

    scrubbed_report = redactor.redact_report(report)
    assert scrubbed_report.citations[0].identifier == "[REDACTED_EMAIL]"
    assert scrubbed_report.citations[0].url is not None
    assert "secretToken999" not in scrubbed_report.citations[0].url
    assert "&env=prod" in scrubbed_report.citations[0].url

    scrubbed_code = str(scrubbed_report.proposed_actions[0].arguments["file_changes"][0]["content"])
    assert 'api_key = os.getenv("API_KEY")' in scrubbed_code
    assert "password = config.password" in scrubbed_code
    assert "MyHardcodedSecret99!" not in scrubbed_code
    assert "alice@example.com" not in scrubbed_code
