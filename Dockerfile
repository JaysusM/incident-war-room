# Production multi-stage image for self-hosting `incident-warroom`.
# Build locally: docker build -t incident-war-room:local .

FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.6.12 /uv /uvx /bin/

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock README.md alembic.ini ./
COPY src ./src
COPY migrations ./migrations

RUN uv sync --frozen --no-dev


FROM python:3.12-slim AS runtime

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    API_HOST="0.0.0.0" \
    API_PORT="8000" \
    DATABASE_PATH="/app/data/incident_warroom.db"

RUN groupadd --system --gid 1000 warroom && \
    useradd --system --uid 1000 --gid warroom --home /app warroom && \
    mkdir -p /app/data && \
    chown -R warroom:warroom /app

COPY --from=builder --chown=warroom:warroom /app/.venv /app/.venv
COPY --from=builder --chown=warroom:warroom /app/alembic.ini /app/alembic.ini
COPY --from=builder --chown=warroom:warroom /app/migrations /app/migrations
COPY --from=builder --chown=warroom:warroom /app/src /app/src

USER warroom

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

CMD ["uvicorn", "--factory", "incident_warroom.api.app:create_app", "--host", "0.0.0.0", "--port", "8000"]
