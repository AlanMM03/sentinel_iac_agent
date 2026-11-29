FROM python:3.12-slim

#Copiamos el gestor de uv desde su imagen oficial
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Evita archivos .pyc y fuerza logs en tiempo real hacia Cloud Logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1
   
WORKDIR /app

#Creamos usuario sin privilegios (Estándar CIS Docker Benchmark)
RUN useradd --create-home --shell /bin/bash appuser 

#Instalamos las dependencias para aprovechar la caché de capas de Docker
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

#Copiamos el codigo fuente de la aplicación: El servidor MCP y las Skills
COPY --chown=appuser:appuser app/ ./app/
COPY --chown=appuser:appuser mcp_server/ ./mcp_server/
COPY --chown=appuser:appuser skills/ ./skills/

#Cambiamos el usuario para que no sea por defecto root
USER appuser

#HealthCheck para monitoreo del contenedor
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://localhost:{os.getenv(\"PORT\", \"8080\")}/health')" || exit 1

# Arranque compatible con el puerto dinámico de Google Cloud Run
CMD ["sh", "-c", "uv run --no-sync uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080}"]