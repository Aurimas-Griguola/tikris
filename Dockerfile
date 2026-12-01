# syntax=docker/dockerfile:1

# Stage 1: Build the React + Vite frontend bundle
FROM node:22-alpine AS frontend-builder

WORKDIR /src/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build


# Stage 2: Minimal Python 3.14 runtime with WeasyPrint native libs
FROM python:3.14-slim AS runtime

# Set TIKRIS_TRUST_PROXY_HEADERS=false if exposing the container directly without a reverse proxy
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_NO_DEV=1 \
    TIKRIS_ENV=production \
    TIKRIS_DATABASE_URL=sqlite+aiosqlite:////app/data/tikris.db \
    TIKRIS_TRUST_PROXY_HEADERS=true \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf-2.0-0 \
    libffi8 \
    shared-mime-info \
    fonts-dejavu-core \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

COPY pyproject.toml uv.lock* ./
RUN uv sync --no-dev --no-install-project --python /usr/local/bin/python3

COPY backend/ ./backend/
COPY alembic/ ./alembic/
COPY alembic.ini ./alembic.ini
COPY --from=frontend-builder /src/frontend/dist ./frontend/dist

RUN mkdir -p /app/data && chmod 0777 /app/data

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD sh -c "curl -fsS http://127.0.0.1:${PORT:-8000}/healthz >/dev/null || exit 1"

CMD ["sh", "-c", "uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
