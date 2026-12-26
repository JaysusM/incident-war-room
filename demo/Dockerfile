FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.6.12 /uv /uvx /bin/

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

COPY pyproject.toml uv.lock README.md alembic.ini ./
COPY src ./src
COPY migrations ./migrations

RUN uv sync --frozen --no-dev && \
    uv pip install --python .venv/bin/python "psycopg[binary]>=3.2,<4"

COPY demo ./demo

EXPOSE 8000

CMD ["uvicorn", "--factory", "incident_warroom.api.app:create_app", "--host", "0.0.0.0", "--port", "8000"]
