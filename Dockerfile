# syntax=docker/dockerfile:1
# Multi-stage build for ZeroWave API.
# Stage 1: install dependencies into a virtualenv.
# Stage 2: copy venv into a slim runtime image, run as non-root.

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    VENV_PATH=/opt/venv

WORKDIR /app

# Install system deps needed for psycopg2-binary build (if used).
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libpq-dev \
        && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv $VENV_PATH
ENV PATH="$VENV_PATH/bin:$PATH"

COPY requirements.txt .
RUN pip install -r requirements.txt

# Stage 2: runtime image.
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    VENV_PATH=/opt/venv

WORKDIR /app

# Create non-root user.
RUN groupadd -r zerowave && useradd -r -g zerowave -s /bin/false -d /app zerowave

# Copy virtualenv from builder.
COPY --from=builder $VENV_PATH $VENV_PATH

# Copy application code.
COPY zerowave ./zerowave
COPY scripts ./scripts
COPY README.md ./

# Static files for the SOC dashboard.
COPY zerowave/static ./zerowave/static

# Healthcheck: hit the /metrics endpoint.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/metrics')" || exit 1

USER zerowave

EXPOSE 8000

CMD ["uvicorn", "zerowave.app:app", "--host", "0.0.0.0", "--port", "8000"]
