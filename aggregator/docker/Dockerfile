# Production image: API/UI (uvicorn) and worker share this image; docker-compose.prod.yaml picks the command.
# Build context is the MONOREPO root (the contract schema lives in <root>/docs/contracts):
#   docker build -f aggregator/docker/Dockerfile -t aegis-aggregator .
# The root .dockerignore keeps .venv, data/, config/, tools/ and every .env* out of the context.
# Configuration and secrets arrive at run time (docker-compose.prod.yaml).
FROM python:3.11-slim

# WORKDIR must stay /app: the app reads /app/config (mounted) and writes /app/data, /app/logs (mounted).
WORKDIR /app

# Debian package 7zip = the official 7-Zip CLI (Debian 13 installs it as 7z/7za/7zr; older releases as 7zz).
# archive.seven_zip: auto finds either.
RUN apt-get update \
    && apt-get install -y --no-install-recommends 7zip \
    && rm -rf /var/lib/apt/lists/* \
    && (command -v 7zz || command -v 7z)

COPY aggregator/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY aggregator/alembic.ini ./
COPY aggregator/migrations ./migrations
COPY aggregator/aggregator ./aggregator
# The manifest JSON Schema of the bundle contract, validated before every signature.
COPY docs/contracts/offline-bundle-v1.schema.json ./docs/contracts/

# Unprivileged user. Mounted ./data and ./logs must be writable by uid 10001 (FIRST_DEPLOYMENT.md step 2).
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /app/data /app/logs && chown app:app /app/data /app/logs
USER app

ENV APP_ENV=prod PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
CMD ["uvicorn", "aggregator.main:app", "--host", "0.0.0.0", "--port", "8000"]
