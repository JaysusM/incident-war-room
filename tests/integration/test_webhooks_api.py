"""End-to-end offline integration tests for FastAPI investigation, webhook, and approval routes."""

import asyncio
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from incident_warroom.api.app import build_default_container, create_app
from incident_warroom.config import RuntimeMode, Settings
from incident_warroom.mcp.mocks import OfflineFakeMcpServer
from incident_warroom.mcp.schemas import McpServerName


def _sign(body: bytes, secret: str, *, prefix: str = "") -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"{prefix}{digest}"


def _build_test_settings(tmp_path: Path) -> Settings:
    return Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "api_test.db",
        authorized_approvers="discord:alice,api:dev-1",
        chat_webhook_secret=SecretStr("chat-secret"),
        github_webhook_secret=SecretStr("gh-secret"),
        sentry_webhook_secret=SecretStr("sentry-secret"),
    )


async def test_chat_webhook_end_to_end_hmac_idempotency_and_approval_flow(tmp_path: Path) -> None:
    """Chat webhook -> offline triage -> SQLite enqueue -> RBAC approval -> idempotent PR."""
    settings = _build_test_settings(tmp_path)
    container = build_default_container(settings)
    app = create_app(settings, container=container)

    payload = {
        "message_id": "msg-101",
        "channel_id": "chan-ops",
        "sender": "support-bob",
        "service": "checkout",
        "repository": "org/checkout",
        "text": "Checkout fails with 500 when promo code SAVE20 is used.",
    }
    raw_body = json.dumps(payload).encode("utf-8")

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Invalid HMAC signature rejected with 401.
        bad = await client.post(
            "/webhooks/chat/webhook",
            content=raw_body,
            headers={
                "Content-Type": "application/json",
                "X-Warroom-Signature-256": "sha256=badsignature",
            },
        )
        assert bad.status_code == 401

        # Valid signed chat webhook runs offline investigation and enqueues PENDING PR action.
        good_headers = {
            "Content-Type": "application/json",
            "X-Warroom-Signature-256": _sign(raw_body, "chat-secret", prefix="sha256="),
        }
        first = await client.post("/webhooks/chat/webhook", content=raw_body, headers=good_headers)
        assert first.status_code == 200
        body = first.json()
        assert body["incident_id"] == "chat-webhook-msg-101"
        assert body["report"]["non_technical_summary"]
        assert body["report"]["technical_report"]
        assert len(body["pending_action_ids"]) == 1
        action_id = body["pending_action_ids"][0]

        # Duplicate webhook delivery reuses idempotency key without creating a duplicate action.
        duplicate = await client.post(
            "/webhooks/chat/webhook", content=raw_body, headers=good_headers
        )
        assert duplicate.status_code == 200
        assert duplicate.json()["pending_action_ids"] == [action_id]

        # Unauthorized actor trying to approve gets 403 and executes zero PR writes.
        denied = await client.post(
            f"/actions/{action_id}/decision",
            json={"actor": "discord:mallory", "decision": "approve"},
        )
        assert denied.status_code == 403

        github_fake = container.registry._providers[McpServerName.GITHUB]  # pyright: ignore[reportPrivateUsage]
        assert isinstance(github_fake, OfflineFakeMcpServer)
        assert github_fake.tool_calls == []

        # Authorized actor approves -> PR created once (`executed`).
        approved = await client.post(
            f"/actions/{action_id}/decision",
            json={"actor": "api:dev-1", "decision": "approve", "platform": "api"},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "executed"
        assert len(github_fake.tool_calls) == 1
        assert github_fake.tool_calls[0].tool_name == "create_pull_request"

        # Double-clicking approve returns 409 Conflict and never creates a second PR.
        replay = await client.post(
            f"/actions/{action_id}/decision",
            json={"actor": "api:dev-1", "decision": "approve", "platform": "api"},
        )
        assert replay.status_code == 409
        assert len(github_fake.tool_calls) == 1

        # Nonexistent action returns 404.
        missing = await client.post(
            "/actions/act-does-not-exist/decision",
            json={"actor": "api:dev-1", "decision": "dismiss"},
        )
        assert missing.status_code == 404

        # Read-only ops & audit endpoints expose persisted actions and immutable audit log.
        actions_list = await client.get("/actions")
        assert actions_list.status_code == 200
        assert any(a["action_id"] == action_id for a in actions_list.json())

        action_detail = await client.get(f"/actions/{action_id}")
        assert action_detail.status_code == 200
        assert action_detail.json()["status"] == "executed"
        assert action_detail.json()["result_url"] == "https://offline.local/github/pr/1"
        assert (await client.get("/actions/act-missing")).status_code == 404

        # Invalid chat webhook body returns 422 instead of 500.
        invalid_body = json.dumps({"message_id": "bad-1", "channel_id": "c"}).encode("utf-8")
        invalid_resp = await client.post(
            "/webhooks/chat/webhook",
            content=invalid_body,
            headers={
                "Content-Type": "application/json",
                "X-Warroom-Signature-256": _sign(invalid_body, "chat-secret", prefix="sha256="),
            },
        )
        assert invalid_resp.status_code == 422

        inc_audit = await client.get("/incidents/chat-webhook-msg-101/audit")
        assert inc_audit.status_code == 200
        event_types = [e["event_type"] for e in inc_audit.json()]
        assert event_types == [
            "action_enqueued",
            "approval_denied",
            "action_approved",
            "action_executed",
        ]

        recent_audit = await client.get("/audit", params={"limit": 10})
        assert recent_audit.status_code == 200
        assert len(recent_audit.json()) >= 4


async def test_manual_github_and_sentry_webhook_endpoints(tmp_path: Path) -> None:
    """Manual `/investigations`, `/webhooks/github`, and `/webhooks/sentry` work offline."""
    settings = _build_test_settings(tmp_path)
    app = create_app(settings)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        manual = await client.post(
            "/investigations",
            json={
                "event_id": "man-1",
                "title": "Invoice PDF fails",
                "service": "billing",
                "repository": "org/billing",
            },
        )
        assert manual.status_code == 200
        assert manual.json()["incident_id"] == "man-1"

        gh_payload: dict[str, Any] = {
            "action": "opened",
            "repository": {"name": "checkout", "full_name": "org/checkout"},
            "issue": {"id": 55, "title": "Crash on empty cart", "body": "Traceback..."},
        }
        gh_body = json.dumps(gh_payload).encode("utf-8")
        assert (
            await client.post(
                "/webhooks/github",
                content=gh_body,
                headers={"X-Hub-Signature-256": "sha256=wrong"},
            )
        ).status_code == 401
        gh_ok = await client.post(
            "/webhooks/github",
            content=gh_body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Delivery": "deliv-55",
                "X-Hub-Signature-256": _sign(gh_body, "gh-secret", prefix="sha256="),
            },
        )
        assert gh_ok.status_code == 200
        assert gh_ok.json()["incident_id"] == "gh-deliv-55"

        sentry_payload: dict[str, Any] = {
            "data": {
                "issue": {
                    "id": "9001",
                    "title": "ZeroDivisionError",
                    "culprit": "pricing.py",
                    "project": {"slug": "checkout"},
                }
            }
        }
        sentry_body = json.dumps(sentry_payload).encode("utf-8")
        assert (
            await client.post(
                "/webhooks/sentry",
                content=sentry_body,
                headers={"Sentry-Hook-Signature": "wrong"},
            )
        ).status_code == 401
        sentry_ok = await client.post(
            "/webhooks/sentry",
            content=sentry_body,
            headers={
                "Content-Type": "application/json",
                "Sentry-Hook-Signature": _sign(sentry_body, "sentry-secret"),
            },
        )
        assert sentry_ok.status_code == 200
        assert sentry_ok.json()["incident_id"] == "sentry-9001"


async def test_api_bearer_auth_and_live_fail_closed_webhooks(tmp_path: Path) -> None:
    """Bearer auth gates protected endpoints, and live mode fails closed when secrets are unset."""
    # 1. Explicit API_AUTH_TOKEN enforces Bearer auth while keeping /health public.
    authed_settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "authed.db",
        authorized_approvers="api:dev-1",
        api_auth_token=SecretStr("top-secret-api-token"),
    )
    authed_app = create_app(authed_settings)
    async with AsyncClient(
        transport=ASGITransport(app=authed_app),
        base_url="http://testserver",
    ) as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/actions")).status_code == 401
        assert (await client.get("/audit")).status_code == 401
        assert (
            await client.post(
                "/investigations",
                json={"title": "Test", "service": "api"},
                headers={"Authorization": "Bearer wrong-token"},
            )
        ).status_code == 401

        auth_headers = {"Authorization": "Bearer top-secret-api-token"}
        ok_inv = await client.post(
            "/investigations",
            json={"event_id": "auth-1", "title": "Auth test", "service": "api"},
            headers=auth_headers,
        )
        assert ok_inv.status_code == 200
        action_id = ok_inv.json()["pending_action_ids"][0]

        assert (
            await client.post(
                f"/actions/{action_id}/decision",
                json={"actor": "api:dev-1", "decision": "dismiss"},
            )
        ).status_code == 401
        assert (
            await client.post(
                f"/actions/{action_id}/decision",
                json={"actor": "api:dev-1", "decision": "dismiss"},
                headers=auth_headers,
            )
        ).status_code == 200
        assert (await client.get("/actions", headers=auth_headers)).status_code == 200
        assert (await client.get("/audit", headers=auth_headers)).status_code == 200

    # 2. Live mode without API_AUTH_TOKEN or webhook secrets fails closed (401).
    live_unconfigured = Settings(
        warroom_mode=RuntimeMode.LIVE,
        database_path=tmp_path / "live_unconfigured.db",
        api_auth_token=None,
        chat_webhook_secret=None,
        github_webhook_secret=None,
        sentry_webhook_secret=None,
    )
    live_app = create_app(live_unconfigured)
    async with AsyncClient(
        transport=ASGITransport(app=live_app),
        base_url="http://testserver",
    ) as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/actions")).status_code == 401
        assert (await client.get("/audit")).status_code == 401
        assert (
            await client.post(
                "/webhooks/chat/webhook",
                json={"message_id": "m1", "channel_id": "c1", "sender": "u1", "text": "bug"},
            )
        ).status_code == 401
        assert (await client.post("/webhooks/github", json={"action": "opened"})).status_code == 401
        assert (await client.post("/webhooks/sentry", json={"event_id": "s1"})).status_code == 401


async def test_async_webhook_202_polling_idempotency_and_metrics(tmp_path: Path) -> None:
    """Async webhooks return `202 Accepted`, poll to `completed`, and export Prometheus metrics."""
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "async_metrics.db",
        authorized_approvers="api:dev-1",
        api_auth_token=SecretStr("ops-token"),
        github_webhook_secret=SecretStr("gh-secret"),
    )
    container = build_default_container(settings)
    app = create_app(settings, container=container)
    auth_headers = {"Authorization": "Bearer ops-token"}

    gh_payload: dict[str, Any] = {
        "action": "opened",
        "repository": {"name": "checkout", "full_name": "acme/checkout"},
        "issue": {"id": 88, "title": "Async webhook test", "body": "Traceback..."},
    }
    gh_body = json.dumps(gh_payload).encode("utf-8")
    gh_headers = {
        "Content-Type": "application/json",
        "X-GitHub-Delivery": "deliv-async-88",
        "X-Hub-Signature-256": _sign(gh_body, "gh-secret", prefix="sha256="),
        "Prefer": "respond-async",
    }

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # Unauthenticated /metrics rejected when API_AUTH_TOKEN is set.
        assert (await client.get("/metrics")).status_code == 401

        accepted = await client.post("/webhooks/github", content=gh_body, headers=gh_headers)
        assert accepted.status_code == 202
        job_body = accepted.json()
        assert job_body["incident_id"] == "gh-deliv-async-88"
        assert job_body["status"] in {"queued", "running", "completed"}
        assert job_body["poll_url"] == "/investigations/gh-deliv-async-88"

        # Duplicate webhook retry reuses the tracked job without spawning a duplicate.
        dup = await client.post("/webhooks/github", content=gh_body, headers=gh_headers)
        assert dup.status_code == 202
        assert dup.json()["incident_id"] == "gh-deliv-async-88"

        # Poll GET /investigations/{id} until completed.
        final_job: dict[str, Any] = {}
        for _ in range(50):
            poll = await client.get(job_body["poll_url"], headers=auth_headers)
            assert poll.status_code == 200
            final_job = poll.json()
            if final_job["status"] == "completed":
                break
            await asyncio.sleep(0.02)
        assert final_job["status"] == "completed"
        assert final_job["result"]["incident_id"] == "gh-deliv-async-88"
        assert len(final_job["result"]["pending_action_ids"]) == 1

        # Unknown investigation returns 404.
        assert (
            await client.get("/investigations/unknown-id", headers=auth_headers)
        ).status_code == 404

        # Prometheus metrics endpoint exposes investigation, MCP cutoff, and action metrics.
        metrics_resp = await client.get("/metrics", headers=auth_headers)
        assert metrics_resp.status_code == 200
        assert "text/plain" in metrics_resp.headers["content-type"]
        text = metrics_resp.text
        assert 'warroom_investigations_total{outcome="completed",source="github"} 1' in text
        assert 'warroom_mcp_cutoff_state{server="github"} 0' in text
        assert 'warroom_actions_total{event="pending"} 1' in text
        assert "warroom_active_background_jobs 0" in text


async def test_action_expiration_410_sweep_status_filter_and_reconcile_endpoints(
    tmp_path: Path,
) -> None:
    """API enforces `410 Gone` on expired actions, supports sweep/status filter, and reconciles."""
    from incident_warroom.domain.models import ApprovalStatus

    now = [datetime(2026, 12, 29, 14, 0, 0, tzinfo=UTC)]
    settings = Settings(
        warroom_mode=RuntimeMode.OFFLINE,
        database_path=tmp_path / "ops_lifecycle.db",
        authorized_approvers="api:lead",
        action_ttl_seconds=60.0,
    )
    container = build_default_container(settings)
    container.approval_gate._clock = lambda: now[0]  # pyright: ignore[reportPrivateUsage]
    app = create_app(settings, container=container)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        inv1 = await client.post(
            "/investigations",
            json={"event_id": "exp-1", "title": "Bug 1", "service": "api"},
        )
        action1_id = inv1.json()["pending_action_ids"][0]

        inv2 = await client.post(
            "/investigations",
            json={"event_id": "exp-2", "title": "Bug 2", "service": "api"},
        )
        action2_id = inv2.json()["pending_action_ids"][0]

        # Advance past 60s TTL -> decision on action1 returns 410 Gone.
        now[0] += timedelta(seconds=120)
        gone = await client.post(
            f"/actions/{action1_id}/decision",
            json={"actor": "api:lead", "decision": "approve"},
        )
        assert gone.status_code == 410

        # Sweep expires remaining stale pending action2.
        swept = await client.post("/actions/expire-stale")
        assert swept.status_code == 200
        assert swept.json() == {"expired_count": 1, "expired_action_ids": [action2_id]}

        expired_list = await client.get("/actions", params={"status": "expired"})
        assert expired_list.status_code == 200
        assert {a["action_id"] for a in expired_list.json()} == {action1_id, action2_id}

        # Create a fresh action, simulate mid-execution crash in APPROVED, then reconcile via API.
        inv3 = await client.post(
            "/investigations",
            json={"event_id": "rec-1", "title": "Bug 3", "service": "api"},
        )
        action3_id = inv3.json()["pending_action_ids"][0]
        await container.store.transition_action(
            action3_id,
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.APPROVED,
            actor="api:lead",
        )

        # Unauthorized reconcile -> 403.
        denied = await client.post(
            f"/actions/{action3_id}/reconcile",
            json={"actor": "api:intern", "outcome": "failed"},
        )
        assert denied.status_code == 403

        # Authorized reconcile -> 200 EXECUTED with result_url.
        ok = await client.post(
            f"/actions/{action3_id}/reconcile",
            json={
                "actor": "api:lead",
                "outcome": "executed",
                "result_url": "https://github.com/acme/api/pull/77",
                "reason": "PR existed after restart",
            },
        )
        assert ok.status_code == 200
        assert ok.json()["status"] == "executed"
        assert ok.json()["result_url"] == "https://github.com/acme/api/pull/77"

        # Reconciling again returns 409 Conflict.
        replay = await client.post(
            f"/actions/{action3_id}/reconcile",
            json={"actor": "api:lead", "outcome": "failed"},
        )
        assert replay.status_code == 409
