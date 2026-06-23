# Stage 1: Base
FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Sistem bağımlılıkları
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Stage 2: Dependencies 
FROM base AS dependencies

COPY pyproject.toml .
# Bağımlılıkları ayrı katmanda kur — cache'i verimli kullanır
RUN pip install -e ".[dev]"

# Stage 3: Production 
FROM dependencies AS production

COPY firewall/ ./firewall/
COPY alembic/ ./alembic/
COPY alembic.ini .

RUN groupadd -r firewall && useradd -r -g firewall firewall \
    && mkdir -p /app/logs /app/models \
    && chown -R firewall:firewall /app

USER firewall

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

CMD ["uvicorn", "firewall.api.app:app", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--workers", "2", \
     "--log-config", "/dev/null"]

# Stage 4: Dashboard 
FROM dependencies AS dashboard

RUN pip install streamlit plotly pandas

COPY dashboard/ ./dashboard/
COPY firewall/ ./firewall/

RUN groupadd -r firewall && useradd -r -g firewall firewall
USER firewall

EXPOSE 8501

CMD ["streamlit", "run", "dashboard/app.py", \
     "--server.port", "8501", \
     "--server.address", "0.0.0.0", \
     "--server.headless", "true"]

# Stage 5: Development 
FROM dependencies AS development

RUN pip install -e ".[dev,dashboard]"

COPY . .

CMD ["uvicorn", "firewall.api.app:app", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--reload"]