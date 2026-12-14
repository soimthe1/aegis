# Production image: API (+ built UI) and worker share one image; the command selects the role.
# Build context is the repository root:
#   docker build -f docker/Dockerfile -t aegis-manager .
# config/, data/ and every .env* stay out of the image (see .dockerignore); they arrive at run time.
# Vulnerability data lives in PostgreSQL, never in this image.

# ---- 1. build the static UI ------------------------------------------------
FROM node:20-slim AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- 2. runtime ------------------------------------------------------------
FROM python:3.11-slim

# 7-Zip (official CLI) for bundle archives; nothing else is installed at run time.
RUN apt-get update \
    && apt-get install -y --no-install-recommends 7zip \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin pgvm

WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/alembic.ini ./alembic.ini
COPY backend/alembic ./alembic
COPY backend/app ./app
COPY --from=ui /ui/dist ./ui
RUN mkdir -p /app/data /app/logs && chown -R pgvm:pgvm /app/data /app/logs

ENV APP_ENV=prod PYTHONUNBUFFERED=1
USER pgvm
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/api/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--no-server-header"]
