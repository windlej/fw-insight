# --- Web UI ---------------------------------------------------------------
FROM node:22-alpine AS frontend
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ .
RUN npm run build

# --- Application ----------------------------------------------------------
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Native libraries for WeasyPrint (PDF export) and a font to render text with.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpango-1.0-0 \
        libpangoft2-1.0-0 \
        libharfbuzz-subset0 \
        fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY core/ core/
COPY parsers/ parsers/
COPY api/ api/
COPY cli/ cli/
COPY report/ report/
RUN pip install .

COPY --from=frontend /app/web/dist /app/static

ENV FW_INSIGHT_STATIC_DIR=/app/static \
    STORAGE_PATH=/app/data/fw-insight.db \
    MAX_RULES=5000

RUN useradd --system --uid 10001 --home-dir /app fwinsight \
    && mkdir -p /app/data \
    && chown fwinsight /app/data
USER fwinsight

VOLUME /app/data
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"

CMD ["fw-insight", "serve", "--host", "0.0.0.0", "--port", "8080"]
