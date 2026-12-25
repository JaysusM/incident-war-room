"""LLM model ID normalization, offline `TestModel` factory, and fallback wiring."""

from collections.abc import Sequence
from typing import Final

from pydantic_ai.models import Model
from pydantic_ai.models.fallback import FallbackModel
from pydantic_ai.models.test import TestModel

from incident_warroom.agent.schemas import AgentInvestigationDraft, DraftProposedPullRequest

RETRYABLE_LLM_STATUS_CODES: Final[frozenset[int]] = frozenset({429, 500, 502, 503, 504})


def normalize_model_id(model: Model | str) -> Model | str:
    """Normalize legacy provider prefixes to canonical `pydantic-ai` v2 model IDs."""
    if not isinstance(model, str):
        return model
    stripped = model.strip()
    if stripped.startswith("google-gla:"):
        return f"google:{stripped.removeprefix('google-gla:')}"
    if stripped.startswith("google-vertex:"):
        return f"google-cloud:{stripped.removeprefix('google-vertex:')}"
    return stripped


def default_offline_model() -> TestModel:
    """Build the deterministic offline `TestModel` used in `WARROOM_MODE=offline`."""
    return TestModel(
        custom_output_args=AgentInvestigationDraft(
            root_cause_summary=(
                "Potential application regression identified from read-only context."
            ),
            non_technical_summary=(
                "An issue affecting the reported service was investigated using read-only "
                "repository and log data. A candidate fix is ready for developer review."
            ),
            technical_report=(
                "Reviewed available read-only MCP evidence. Pending developer review before "
                "opening a Pull Request on a bot/fix-* branch."
            ),
            confidence=0.65,
            citations=[],
            proposed_pr=DraftProposedPullRequest(
                target_server="github",
                title="Fix reported regression",
                description="Draft fix prepared for developer review.",
                files=["src/app.py"],
            ),
        ).model_dump(),
        model_name="test",
    )


def resolve_agent_model(
    model: Model | str | None,
    fallback_models: Sequence[Model | str] | None = None,
) -> tuple[Model | str, str]:
    """Resolve the primary/fallback model and return `(resolved_model, primary_model_name)`."""
    primary_model: Model | str = (
        default_offline_model() if model is None or model == "test" else normalize_model_id(model)
    )
    normalized_fallbacks = [normalize_model_id(m) for m in (fallback_models or ())]
    resolved_model: Model | str = (
        FallbackModel(primary_model, *normalized_fallbacks)
        if normalized_fallbacks and not isinstance(primary_model, TestModel)
        else primary_model
    )
    primary_name = (
        primary_model
        if isinstance(primary_model, str)
        else getattr(primary_model, "model_name", type(primary_model).__name__)
    )
    return resolved_model, primary_name
